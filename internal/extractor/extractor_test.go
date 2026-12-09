package extractor

import (
	"net/http"
	"net/url"
	"testing"
)

func linkSet(ls []Link) map[string]Link {
	m := map[string]Link{}
	for _, l := range ls {
		m[l.URL] = l
	}
	return m
}

func TestHTMLExtraction(t *testing.T) {
	page := `<!doctype html><html><head>
<base href="/app/">
<link rel="stylesheet" href="css/site.css">
<link rel="canonical" href="https://example.com/app/home">
<meta http-equiv="refresh" content="5; url=/next">
<script src="/static/main.js"></script>
<script>fetch("/api/v1/me").then(r => r.json())</script>
<style>body{background:url('/img/bg.png')}</style>
</head><body>
<a href="about">About</a>
<a href="javascript:void(0)">nope</a>
<img src="logo.png" srcset="logo-2x.png 2x, logo-3x.png 3x">
<iframe src="/embed"></iframe>
<video src="/v.mp4"><source src="/v.webm"></video>
<form action="/login" method="post"><input name="user" required><input type="password" name="pass"></form>
</body></html>`
	base, _ := url.Parse("https://example.com/index.html")
	res, eff := HTML([]byte(page), base)
	if eff.String() != "https://example.com/app/" {
		t.Fatalf("base href not applied: %s", eff)
	}
	got := linkSet(res.Links)
	want := map[string]string{
		"css/site.css":                 "html:stylesheet",
		"https://example.com/app/home": "html:canonical",
		"/next":                        "html:meta-refresh",
		"/static/main.js":              "html:script",
		"/api/v1/me":                   "javascript:fetch",
		"/img/bg.png":                  "css",
		"about":                        "html:a",
		"logo.png":                     "html:img",
		"logo-3x.png":                  "html:img",
		"/embed":                       "html:iframe",
		"/v.webm":                      "html:media",
		"/login":                       "form",
		"javascript:void(0)":           "html:a", // filtered later by normalisation
	}
	for u, src := range want {
		l, ok := got[u]
		if !ok {
			t.Errorf("missing %s", u)
			continue
		}
		if l.Source != src {
			t.Errorf("%s: source %s want %s", u, l.Source, src)
		}
	}
	if got["/login"].Method != "POST" {
		t.Errorf("form method not propagated")
	}
}

func TestFormExtraction(t *testing.T) {
	page := `<form id="f" action="/search" enctype="multipart/form-data">
<input name="q" required><select name="sort"><option value="asc">A</option><option>desc</option></select>
<textarea name="notes"></textarea><button name="go">Go</button></form>
<input form="f" name="outside" type="hidden">
<form method="put"><input name="x"></form>`
	base, _ := url.Parse("https://example.com/page")
	res, _ := HTML([]byte(page), base)
	if len(res.Forms) != 2 {
		t.Fatalf("forms: %d", len(res.Forms))
	}
	f := res.Forms[0]
	if f.Method != "GET" || f.Action != "/search" || f.ContentType != "multipart/form-data" {
		t.Fatalf("form meta: %+v", f)
	}
	fields := map[string]Field{}
	for _, fl := range f.Fields {
		fields[fl.Name] = fl
	}
	if !fields["q"].Required || fields["q"].Type != "text" {
		t.Errorf("q: %+v", fields["q"])
	}
	if fields["sort"].Type != "select" || len(fields["sort"].Options) != 2 || fields["sort"].Options[1] != "desc" {
		t.Errorf("sort: %+v", fields["sort"])
	}
	if fields["notes"].Type != "textarea" || fields["go"].Type != "submit" || fields["outside"].Type != "hidden" {
		t.Errorf("fields: %+v", fields)
	}
	if res.Forms[1].Method != "GET" || res.Forms[1].Action != "https://example.com/page" {
		t.Errorf("unsupported method/empty action handling: %+v", res.Forms[1])
	}
}

func TestJavaScriptExtraction(t *testing.T) {
	src := `
import { x } from "./lib/util.js";
const API = "/api/v2";
const BASE = "https://api.example.com/v1/";
const mime = "application/json";
const re = /\/not\/a\/url/g;
const ratio = a / b / c;
fetch("/api/users", { method: "POST", body: JSON.stringify(x) });
fetch(` + "`/api/items/${id}/detail`" + `);
axios.get("/api/orders");
axios.delete("/api/orders/1");
$.getJSON("data/list.json");
const xhr = new XMLHttpRequest(); xhr.open("PUT", "/api/profile");
const ws = new WebSocket("wss://example.com/live");
const lazy = import("./chunks/admin.js");
const s = "hello world";
const date = "12/05/2026";
`
	got := linkSet(JavaScript([]byte(src)))
	check := func(u, src, method string, inferred bool) {
		t.Helper()
		l, ok := got[u]
		if !ok {
			t.Errorf("missing %q (have %v)", u, keys(got))
			return
		}
		if l.Source != src || l.Method != method || l.Inferred != inferred {
			t.Errorf("%s: got %+v", u, l)
		}
	}
	check("./lib/util.js", "javascript:import", "", false)
	check("/api/v2", "javascript:api", "", false)
	check("https://api.example.com/v1/", "javascript:api", "", false)
	check("/api/users", "javascript:fetch", "POST", true)
	check("/api/items/{param}/detail", "javascript:fetch", "", false)
	check("/api/orders", "javascript:axios", "GET", false)
	check("/api/orders/1", "javascript:axios", "DELETE", true)
	check("data/list.json", "javascript:axios", "GET", false)
	check("/api/profile", "javascript:xhr", "PUT", true)
	check("wss://example.com/live", "javascript:websocket", "", false)
	check("./chunks/admin.js", "javascript:import", "", false)
	if !got["/api/items/{param}/detail"].Templated {
		t.Errorf("template literal should be marked templated")
	}
	for _, bad := range []string{"application/json", "hello world", "12/05/2026", "PUT", "/not/a/url"} {
		if _, ok := got[bad]; ok {
			t.Errorf("false positive %q", bad)
		}
	}
}

func keys(m map[string]Link) []string {
	var k []string
	for s := range m {
		k = append(k, s)
	}
	return k
}

func TestRobots(t *testing.T) {
	body := `User-agent: OtherBot
Disallow: /

User-agent: *
Disallow: /admin
Disallow: /*.bak$
Allow: /admin/public
Sitemap: https://example.com/sitemap.xml`
	r, links, maps := ParseRobots([]byte(body), "ToolsX-Spider/1.0")
	if len(maps) != 1 || maps[0] != "https://example.com/sitemap.xml" {
		t.Fatalf("sitemaps: %v", maps)
	}
	cases := map[string]bool{"/": true, "/admin": false, "/admin/x": false, "/admin/public/a": true, "/x.bak": false, "/x.bak?y": true}
	for p, want := range cases {
		if r.Allowed(p) != want {
			t.Errorf("%s: want %v", p, want)
		}
	}
	if len(linkSet(links)) < 3 {
		t.Errorf("expected robots paths as links: %v", links)
	}
	other, _, _ := ParseRobots([]byte(body), "OtherBot")
	if other.Allowed("/anything") {
		t.Errorf("specific group should apply")
	}
}

func TestSitemap(t *testing.T) {
	idx := `<?xml version="1.0"?><sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<sitemap><loc>https://e.com/s1.xml</loc></sitemap></sitemapindex>`
	ls := Sitemap([]byte(idx))
	if len(ls) != 1 || ls[0].Source != "sitemap-index" {
		t.Fatalf("index: %+v", ls)
	}
	set := `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc> https://e.com/a </loc></url><url><loc>https://e.com/b</loc></url></urlset>`
	ls = Sitemap([]byte(set))
	if len(ls) != 2 || ls[0].URL != "https://e.com/a" || ls[0].Source != "sitemap" {
		t.Fatalf("urlset: %+v", ls)
	}
	if !IsSitemap("/sitemap.xml", "", nil) || IsSitemap("/feed.xml", "text/xml", []byte("<rss>")) {
		t.Fatal("IsSitemap")
	}
}

func TestHeaders(t *testing.T) {
	h := http.Header{}
	h.Set("Location", "/moved")
	h.Add("Link", `</style.css>; rel=preload, <https://e.com/next>; rel="next"`)
	got := linkSet(Headers(h))
	if got["/moved"].Source != "header:location" || got["/style.css"].Source != "header:link" || got["https://e.com/next"].URL == "" {
		t.Fatalf("headers: %+v", got)
	}
}

func TestOpenAPI(t *testing.T) {
	spec := `openapi: 3.0.0
servers:
  - url: https://api.example.com/v1
paths:
  /users:
    get:
      parameters:
        - name: limit
          in: query
          schema: {type: integer}
    post:
      requestBody:
        content:
          application/json: {}
  /users/{id}:
    parameters:
      - name: id
        in: path
        required: true
    delete: {}
`
	base, _ := url.Parse("https://example.com/openapi.yaml")
	if !IsOpenAPI("/openapi.yaml", "application/yaml", []byte(spec)) {
		t.Fatal("not detected")
	}
	ls := OpenAPI([]byte(spec), base)
	if len(ls) != 3 {
		t.Fatalf("ops: %+v", ls)
	}
	byKey := map[string]Link{}
	for _, l := range ls {
		byKey[l.Method+" "+l.URL] = l
	}
	g := byKey["GET https://api.example.com/v1/users"]
	if !g.Inferred || len(g.Params) != 1 || g.Params[0].Type != "integer" {
		t.Errorf("get users: %+v", g)
	}
	d := byKey["DELETE https://api.example.com/v1/users/{id}"]
	if !d.Templated || len(d.Params) != 1 || !d.Params[0].Required {
		t.Errorf("delete: %+v", d)
	}
	if byKey["POST https://api.example.com/v1/users"].Detail == "" {
		t.Errorf("post should note request body")
	}

	swagger := `{"swagger":"2.0","host":"legacy.example.com","basePath":"/api","paths":{"/ping":{"get":{}}}}`
	ls = OpenAPI([]byte(swagger), base)
	if len(ls) != 1 || ls[0].URL != "https://legacy.example.com/api/ping" {
		t.Fatalf("swagger: %+v", ls)
	}
}
