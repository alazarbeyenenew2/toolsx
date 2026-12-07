// Command demosite serves a small local website used to verify the spider
// manually: HTML links, forms, JavaScript API calls, robots.txt, a sitemap,
// an OpenAPI document, redirects and auth-protected endpoints.
//
//	go run ./scripts/demosite -addr 127.0.0.1:9900
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"time"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:9900", "listen address (keep it on loopback)")
	flag.Parse()
	base := "http://" + *addr
	mux := http.NewServeMux()

	page := func(title, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintf(w, `<!doctype html><html><head><title>%s</title>
<link rel="stylesheet" href="/static/site.css"><script src="/static/app.js" defer></script></head>
<body><nav><a href="/">Home</a> <a href="/products">Products</a> <a href="/about">About</a> <a href="/login">Login</a> <a href="/old-blog">Blog</a></nav>%s</body></html>`, title, body)
		}
	}
	mux.HandleFunc("/{$}", page("Home", `<h1>Demo shop</h1><img src="/images/logo.png">
<a href="/products?category=books&sort=asc">Books</a> <a href="/docs/manual.pdf">Manual</a>
<a href="https://external.example.org/partner">Partner (out of scope)</a>
<form action="/search" method="get"><input name="q" required><select name="in"><option>all</option><option>titles</option></select></form>`))
	mux.HandleFunc("/products", page("Products", `<ul><li><a href="/products/1">Item 1</a></li><li><a href="/products/2">Item 2</a></li></ul>`))
	mux.HandleFunc("/products/{id}", page("Product", `<form action="/cart" method="post"><input type="hidden" name="product_id" value="1"><input type="number" name="qty" required></form>`))
	mux.HandleFunc("/about", page("About", `<p>About us</p><iframe src="/embed/map"></iframe>`))
	mux.HandleFunc("/embed/map", page("Map", ``))
	mux.HandleFunc("/search", page("Search", `<p>No results</p>`))
	mux.HandleFunc("/login", page("Login", `<form action="/session" method="post" enctype="application/x-www-form-urlencoded">
<input name="username" required><input type="password" name="password" required><input type="checkbox" name="remember"></form>`))
	mux.HandleFunc("/old-blog", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/blog/", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/blog/", page("Blog", `<a href="/blog/2026/hello-world">Hello</a>`))
	mux.HandleFunc("/blog/2026/hello-world", page("Post", `<p>Post</p>`))
	mux.HandleFunc("/admin/", func(w http.ResponseWriter, r *http.Request) { http.Error(w, "forbidden", http.StatusForbidden) })
	mux.HandleFunc("/static/site.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		fmt.Fprint(w, `body{font-family:sans-serif;background:url(/images/bg.jpg)}`)
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `const API_BASE = "/api/v1";
async function load(){ const r = await fetch("/api/v1/products?limit=10"); return r.json(); }
function me(){ return fetch("/api/v1/me", {credentials:"include"}); }
function order(id){ return fetch(`+"`/api/v1/orders/${id}`"+`, {method:"DELETE"}); }
function save(p){ return axios.put("/api/v1/profile", p); }
const ws = new WebSocket("ws://`+*addr+`/ws/notifications");
const spec = "/openapi.json";`)
	})
	img := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Write([]byte("\x89PNG\r\n\x1a\n"))
	}
	mux.HandleFunc("/images/", img)
	mux.HandleFunc("/docs/manual.pdf", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pdf")
		w.Write([]byte("%PDF-1.4 demo"))
	})
	writeJSON := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/api/v1/products", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(40 * time.Millisecond)
		writeJSON(w, 200, []map[string]any{{"id": 1, "name": "Book"}, {"id": 2, "name": "Pen"}})
	})
	mux.HandleFunc("/api/v1/me", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="demo"`)
		writeJSON(w, 401, map[string]string{"error": "authentication required"})
	})
	mux.HandleFunc("/api/v1/health", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 500, map[string]string{"error": "db down"}) })
	mux.HandleFunc("/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{
			"openapi": "3.0.0",
			"paths": map[string]any{
				"/api/v1/products":      map[string]any{"get": map[string]any{"parameters": []any{map[string]any{"name": "limit", "in": "query", "schema": map[string]any{"type": "integer"}}}}},
				"/api/v1/products/{id}": map[string]any{"get": map[string]any{}, "patch": map[string]any{"requestBody": map[string]any{"content": map[string]any{"application/json": map[string]any{}}}}},
				"/api/v1/health":        map[string]any{"get": map[string]any{}},
			},
		})
	})
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "User-agent: *\nDisallow: /admin/\nAllow: /\nSitemap: %s/sitemap.xml\n", base)
	})
	mux.HandleFunc("/sitemap.xml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		fmt.Fprintf(w, `<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url><loc>%[1]s/</loc></url><url><loc>%[1]s/careers</loc></url><url><loc>%[1]s/legal/privacy</loc></url></urlset>`, base)
	})
	mux.HandleFunc("/careers", page("Careers", ``))
	mux.HandleFunc("/legal/privacy", page("Privacy", ``))

	log.Printf("demo site on %s", base)
	log.Fatal(http.ListenAndServe(*addr, mux))
}
