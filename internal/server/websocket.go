package server

import (
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"go.uber.org/zap"

	"wsw/internal/event"
	"wsw/internal/middleware"
)

// Browsers cannot set an Authorization header on WebSocket handshakes, so
// the token is sent as a subprotocol: ["wsw.v1", "bearer.<token>"].
const wsProtocol = "wsw.v1"

func (s *Server) websocket(c *gin.Context) {
	token := ""
	for _, p := range websocket.Subprotocols(c.Request) {
		if t, ok := strings.CutPrefix(p, "bearer."); ok {
			token = t
		}
	}
	if !middleware.TokenValid(token, s.cfg.Auth.Token) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	f := event.Filter{}
	if v := c.Query("scan_id"); v != "" {
		if _, err := uuid.Parse(v); err != nil {
			badRequest(c, "invalid scan_id")
			return
		}
		f.ScanID = v
	}
	if v := c.Query("project_id"); v != "" {
		if _, err := uuid.Parse(v); err != nil {
			badRequest(c, "invalid project_id")
			return
		}
		f.ProjectID = v
	}

	allowed := map[string]bool{}
	for _, o := range s.cfg.Server.AllowedOrigins {
		allowed[o] = true
	}
	up := websocket.Upgrader{
		Subprotocols: []string{wsProtocol},
		CheckOrigin: func(r *http.Request) bool {
			o := r.Header.Get("Origin")
			return o == "" || allowed[o] || sameHost(o, r.Host)
		},
	}
	conn, err := up.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		return
	}
	defer conn.Close()

	events, cancel := s.bus.Subscribe(f, 1024)
	defer cancel()

	// Reader: detect client close; we ignore client messages.
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		conn.SetReadLimit(1024)
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		conn.SetPongHandler(func(string) error { return conn.SetReadDeadline(time.Now().Add(60 * time.Second)) })
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}()

	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-closed:
			return
		case <-ping.C:
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		case e, ok := <-events:
			if !ok {
				return
			}
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := conn.WriteJSON(e); err != nil {
				s.log.Debug("websocket write", zap.Error(err))
				return
			}
		}
	}
}

func sameHost(origin, host string) bool {
	o := strings.TrimPrefix(strings.TrimPrefix(origin, "https://"), "http://")
	return o == host
}
