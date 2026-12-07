// Command wstail prints real-time events from the workbench WebSocket.
//
//	WSW_AUTH_TOKEN=... go run ./scripts/wstail -scan <scan-id>
package main

import (
	"flag"
	"fmt"
	"log"
	"net/url"
	"os"
	"time"

	"github.com/gorilla/websocket"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8090", "API address")
	scan := flag.String("scan", "", "scan id filter")
	project := flag.String("project", "", "project id filter")
	dur := flag.Duration("for", 0, "stop after this long (0 = forever)")
	flag.Parse()
	q := url.Values{}
	if *scan != "" {
		q.Set("scan_id", *scan)
	}
	if *project != "" {
		q.Set("project_id", *project)
	}
	u := url.URL{Scheme: "ws", Host: *addr, Path: "/api/v1/ws", RawQuery: q.Encode()}
	d := websocket.Dialer{Subprotocols: []string{"wsw.v1", "bearer." + os.Getenv("WSW_AUTH_TOKEN")}}
	conn, _, err := d.Dial(u.String(), nil)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	if *dur > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(*dur))
	}
	for {
		_, msg, err := conn.ReadMessage()
		if err != nil {
			return
		}
		fmt.Println(string(msg))
	}
}
