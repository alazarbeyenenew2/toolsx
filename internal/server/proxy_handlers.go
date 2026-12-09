package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"wsw/internal/history"
	"wsw/internal/proxy"
)

func (s *Server) proxyStatus(c *gin.Context) {
	c.JSON(http.StatusOK, s.statusBody())
}

func (s *Server) statusBody() gin.H {
	st := s.px.Status()
	public := s.cfg.Proxy.PublicAddr
	if public == "" {
		public = s.cfg.Proxy.Addr
	}
	return gin.H{"status": st, "browser_proxy": public, "allow_private_networks": s.cfg.Spider.AllowPrivateNetworks}
}

func (s *Server) proxyStart(c *gin.Context) {
	set := proxy.DefaultSettings()
	if err := c.ShouldBindJSON(&set); err != nil {
		badRequest(c, "invalid JSON body")
		return
	}
	if _, err := s.projects.Get(c.Request.Context(), set.ProjectID); err != nil {
		s.fail(c, err)
		return
	}
	if err := s.px.Start(c.Request.Context(), s.cfg.Proxy.Addr, set); err != nil {
		if errors.Is(err, proxy.ErrRunning) || errors.Is(err, proxy.ErrNoProject) {
			s.fail(c, err)
			return
		}
		badRequest(c, err.Error())
		return
	}
	c.JSON(http.StatusOK, s.statusBody())
}

func (s *Server) proxyStop(c *gin.Context) {
	if err := s.px.Stop(c.Request.Context()); err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, s.statusBody())
}

func (s *Server) proxySettings(c *gin.Context) {
	set := s.px.Status().Settings
	if err := c.ShouldBindJSON(&set); err != nil {
		badRequest(c, "invalid JSON body")
		return
	}
	if _, err := s.px.UpdateSettings(c.Request.Context(), set); err != nil {
		badRequest(c, err.Error())
		return
	}
	c.JSON(http.StatusOK, s.statusBody())
}

func (s *Server) listIntercepts(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"items": s.px.Interceptor().List()})
}

func (s *Server) resolveIntercept(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	var d proxy.Decision
	if err := c.ShouldBindJSON(&d); err != nil {
		badRequest(c, "invalid JSON body")
		return
	}
	if d.Raw != "" {
		// Validate edits before releasing the held message.
		pending := false
		for _, p := range s.px.Interceptor().List() {
			if p.ID == id {
				pending = true
				var err error
				if p.Kind == proxy.KindRequest {
					_, err = proxy.ParseRequest(d.Raw)
				} else {
					_, _, _, err = proxy.ParseResponse(d.Raw)
				}
				if err != nil {
					badRequest(c, err.Error())
					return
				}
			}
		}
		if !pending {
			s.fail(c, proxy.ErrPendingNotFound)
			return
		}
	}
	if err := s.px.Interceptor().Resolve(id, d); err != nil {
		s.fail(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func projectQuery(c *gin.Context) (uuid.UUID, bool) {
	id, err := uuid.Parse(c.Query("project_id"))
	if err != nil {
		badRequest(c, "project_id query parameter is required")
		return uuid.Nil, false
	}
	return id, true
}

func (s *Server) listHistory(c *gin.Context) {
	pid, ok := projectQuery(c)
	if !ok {
		return
	}
	f, err := history.ParseFilter(pid, c.Request.URL.Query())
	if err != nil {
		badRequest(c, err.Error())
		return
	}
	page, err := s.history.List(c.Request.Context(), f)
	if errors.Is(err, history.ErrBadSearch) {
		badRequest(c, err.Error())
		return
	}
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, page)
}

func (s *Server) historyHosts(c *gin.Context) {
	pid, ok := projectQuery(c)
	if !ok {
		return
	}
	hosts, err := s.history.Hosts(c.Request.Context(), pid)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": hosts})
}

func (s *Server) clearHistory(c *gin.Context) {
	pid, ok := projectQuery(c)
	if !ok {
		return
	}
	n, err := s.history.Clear(c.Request.Context(), pid)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"deleted": n})
}

func (s *Server) getHistory(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	d, err := s.history.Get(c.Request.Context(), id)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, d)
}

// replayHistory re-sends a stored request; an optional {"raw": "..."}
// replaces it (edited replay).
func (s *Server) replayHistory(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	var body struct {
		Raw string `json:"raw"`
	}
	_ = c.ShouldBindJSON(&body)
	pid, raw, err := s.history.Request(c.Request.Context(), id)
	if err != nil {
		s.fail(c, err)
		return
	}
	if body.Raw != "" {
		raw = body.Raw
	}
	ex, err := s.px.Replay(c.Request.Context(), pid, raw)
	if err != nil {
		badRequest(c, err.Error())
		return
	}
	d, err := s.history.Get(c.Request.Context(), ex.ID)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"id": ex.ID, "status": ex.Status, "error": ex.Error})
		return
	}
	c.JSON(http.StatusOK, d)
}

func (s *Server) caInfo(c *gin.Context) {
	c.JSON(http.StatusOK, s.ca.Info())
}

// caGenerate creates the CA. The caller must explicitly confirm, and
// replacing an existing CA additionally requires regenerate=true.
func (s *Server) caGenerate(c *gin.Context) {
	var body struct {
		Confirm    bool `json:"confirm"`
		Regenerate bool `json:"regenerate"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || !body.Confirm {
		badRequest(c, `explicit confirmation required: {"confirm": true}`)
		return
	}
	info, err := s.ca.Generate(body.Regenerate)
	if err != nil {
		s.fail(c, err)
		return
	}
	s.log.Info("proxy CA generated")
	c.JSON(http.StatusCreated, info)
}

// caCertificate downloads the public certificate only (never the key).
func (s *Server) caCertificate(c *gin.Context) {
	format := strings.ToLower(c.DefaultQuery("format", "pem"))
	var (
		data []byte
		err  error
		ct   string
		ext  string
	)
	switch format {
	case "pem", "crt":
		data, err = s.ca.CertificatePEM()
		ct, ext = "application/x-pem-file", "crt"
	case "der", "cer":
		data, err = s.ca.CertificateDER()
		ct, ext = "application/pkix-cert", "cer"
	default:
		badRequest(c, "format must be pem or der")
		return
	}
	if err != nil {
		s.fail(c, err)
		return
	}
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="toolsx-proxy-ca.%s"`, ext))
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, ct, data)
}
