package extractor

import (
	"regexp"
	"strings"

	"github.com/tdewolff/parse/v2"
	"github.com/tdewolff/parse/v2/js"
)

// MaxJSLinks caps the number of references taken from one script so huge
// bundles cannot flood the queue.
const MaxJSLinks = 2000

type jsTok struct {
	tt   js.TokenType
	text string
	// for string/template literals: decoded static value
	str       string
	templated bool
}

var httpMethods = map[string]bool{"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "HEAD": true, "OPTIONS": true}

var (
	absURLRe   = regexp.MustCompile(`^(?i)(https?|wss?)://[^\s"'<>\\^` + "`" + `{|}]+$`)
	absPathRe  = regexp.MustCompile(`^/[A-Za-z0-9_\-~.%{}:@!$&'()*+,;=/?\[\]]*$`)
	relPathRe  = regexp.MustCompile(`^[A-Za-z0-9_\-.~]+(/[A-Za-z0-9_\-.~%{}:@]*)+(\?[^\s]*)?$`)
	mimeLikeRe = regexp.MustCompile(`^(?i)(application|text|image|audio|video|font|multipart|model|message)/[a-z0-9.+\-]+$`)
	fileExtRe  = regexp.MustCompile(`(?i)\.(js|mjs|json|php|aspx?|jsp|html?|xml|txt|css|map|graphql)(\?|$)`)
	apiWordRe  = regexp.MustCompile(`(?i)(^|/)(api|graphql|rest|v[0-9]+|rpc|auth|oauth|login|logout|users?|admin)(/|$|\?)`)
)

// JavaScript statically tokenises a script and extracts URL-like string
// and template literals, tagging those used in fetch(), XMLHttpRequest,
// axios-style clients, WebSocket/EventSource constructors and imports.
// The script is never executed.
func JavaScript(src []byte) []Link {
	toks := tokenize(src)
	var out []Link
	seen := map[string]bool{}
	emit := func(l Link) {
		key := l.Method + " " + l.URL + " " + l.Source
		if seen[key] || len(out) >= MaxJSLinks {
			return
		}
		seen[key] = true
		out = append(out, l)
	}

	for i, t := range toks {
		if t.str == "" && !t.templated {
			continue
		}
		val := strings.TrimSpace(t.str)
		ctx, method := callContext(toks, i)

		// XMLHttpRequest: xhr.open("METHOD", "url")
		if ctx == "xhr-method" {
			continue // the method string itself
		}
		if !looksLikeURL(val, ctx != "") {
			continue
		}
		l := Link{URL: val, Source: "javascript:literal", Templated: t.templated}
		switch ctx {
		case "fetch":
			l.Source = "javascript:fetch"
			if m := fetchMethod(toks, i); m != "" {
				method = m
			}
		case "xhr":
			l.Source = "javascript:xhr"
		case "client":
			l.Source = "javascript:axios"
		case "websocket":
			l.Source = "javascript:websocket"
		case "import":
			l.Source = "javascript:import"
		default:
			if apiWordRe.MatchString(val) && !fileExtRe.MatchString(val) {
				l.Source = "javascript:api"
			}
		}
		if method != "" && method != "GET" {
			l.Method = method
			l.Inferred = true
		} else if method == "GET" {
			l.Method = "GET"
		}
		emit(l)
	}
	return out
}

// callContext inspects the tokens preceding literal i to decide how it is
// used. It returns a context name and an inferred HTTP method.
func callContext(toks []jsTok, i int) (string, string) {
	prev := func(n int) jsTok {
		if i-n < 0 {
			return jsTok{}
		}
		return toks[i-n]
	}
	p1, p2, p3, p4 := prev(1), prev(2), prev(3), prev(4)

	// import x from "..." / export ... from "..."
	if p1.text == "from" || (p1.text == "import" && p1.tt != js.OpenParenToken) {
		return "import", ""
	}
	if p1.tt == js.OpenParenToken {
		switch {
		case p2.text == "fetch":
			return "fetch", ""
		case p2.text == "import" || p2.text == "require" || p2.text == "importScripts":
			return "import", ""
		case (p2.text == "WebSocket" || p2.text == "EventSource") && p3.text == "new":
			return "websocket", ""
		case p2.text == "open" && p3.tt == js.DotToken:
			if httpMethods[strings.ToUpper(toks[i].str)] {
				return "xhr-method", ""
			}
		case p3.tt == js.DotToken && isClientMethod(p2.text):
			m := strings.ToUpper(p2.text)
			if m == "REQUEST" || m == "AJAX" || m == "GETJSON" {
				m = ""
				if strings.EqualFold(p2.text, "getJSON") {
					m = "GET"
				}
			}
			_ = p4
			return "client", m
		case p2.tt == js.IdentifierToken && (p2.text == "axios" || p2.text == "ky" || p2.text == "got" || p2.text == "superagent"):
			return "client", ""
		}
	}
	// xhr.open("POST", "url")
	if p1.tt == js.CommaToken && p2.str != "" && httpMethods[strings.ToUpper(p2.str)] &&
		p3.tt == js.OpenParenToken && prev(4).text == "open" {
		return "xhr", strings.ToUpper(p2.str)
	}
	// { url: "..." } inside a client config object
	if p1.tt == js.ColonToken && (p2.text == "url" || p2.str == "url" || p2.text == "baseURL" || p2.text == "endpoint") {
		return "client", ""
	}
	return "", ""
}

func isClientMethod(name string) bool {
	switch strings.ToLower(name) {
	case "get", "post", "put", "patch", "delete", "head", "options", "request", "ajax", "getjson":
		return true
	}
	return false
}

// fetchMethod looks inside fetch(url, { method: "X" }) for a method.
func fetchMethod(toks []jsTok, i int) string {
	depth := 0
	for j := i + 1; j < len(toks) && j < i+60; j++ {
		switch toks[j].tt {
		case js.OpenParenToken, js.OpenBraceToken, js.OpenBracketToken:
			depth++
		case js.CloseParenToken, js.CloseBraceToken, js.CloseBracketToken:
			depth--
			if depth < 0 {
				return ""
			}
		}
		if (toks[j].text == "method" || toks[j].str == "method") && j+2 < len(toks) && toks[j+1].tt == js.ColonToken {
			if m := strings.ToUpper(toks[j+2].str); httpMethods[m] {
				return m
			}
		}
	}
	return ""
}

func looksLikeURL(s string, strongContext bool) bool {
	if len(s) < 2 || len(s) > 2048 || strings.ContainsAny(s, " \t\n\r<>\"\\") {
		return false
	}
	if absURLRe.MatchString(s) {
		return true
	}
	if strings.HasPrefix(s, "//") {
		return len(s) > 3 && strings.Contains(s[2:], ".")
	}
	if absPathRe.MatchString(s) {
		// Reject things like "/" alone or regex-ish fragments.
		return s != "/" || strongContext
	}
	if mimeLikeRe.MatchString(s) {
		return false
	}
	if strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") {
		return true
	}
	if relPathRe.MatchString(s) {
		return strongContext || fileExtRe.MatchString(s) || apiWordRe.MatchString(s)
	}
	return strongContext && fileExtRe.MatchString(s)
}

// tokenize lexes the script into significant tokens. Division vs regular
// expression ambiguity is resolved with the usual previous-token heuristic.
func tokenize(src []byte) []jsTok {
	l := js.NewLexer(parse.NewInputBytes(src))
	var toks []jsTok
	var tmpl strings.Builder
	inTemplate := false
	tmplHasExpr := false
	for {
		tt, data := l.Next()
		switch tt {
		case js.ErrorToken:
			return toks
		case js.WhitespaceToken, js.LineTerminatorToken, js.CommentToken, js.CommentLineTerminatorToken:
			continue
		case js.DivToken, js.DivEqToken:
			if regexAllowed(toks) {
				if rt, _ := l.RegExp(); rt == js.ErrorToken {
					return toks
				}
				toks = append(toks, jsTok{tt: js.RegExpToken})
				continue
			}
		case js.StringToken:
			toks = append(toks, jsTok{tt: tt, str: unquote(string(data))})
			continue
		case js.TemplateToken:
			s := string(data)
			toks = append(toks, jsTok{tt: tt, str: s[1 : len(s)-1]})
			continue
		case js.TemplateStartToken:
			s := string(data)
			tmpl.Reset()
			tmpl.WriteString(s[1 : len(s)-2])
			tmpl.WriteString("{param}")
			inTemplate, tmplHasExpr = true, true
			continue
		case js.TemplateMiddleToken:
			s := string(data)
			if inTemplate {
				tmpl.WriteString(s[1 : len(s)-2])
				tmpl.WriteString("{param}")
			}
			continue
		case js.TemplateEndToken:
			s := string(data)
			if inTemplate {
				tmpl.WriteString(s[1 : len(s)-1])
				v := tmpl.String()
				// A template that starts with an expression is usually a
				// base URL + path; keep the static path part.
				v = strings.TrimPrefix(v, "{param}")
				toks = append(toks, jsTok{tt: js.TemplateToken, str: v, templated: tmplHasExpr && strings.Contains(v, "{param}")})
			}
			inTemplate = false
			continue
		}
		if inTemplate {
			continue // tokens inside ${ } expressions
		}
		toks = append(toks, jsTok{tt: tt, text: string(data)})
	}
}

func regexAllowed(toks []jsTok) bool {
	if len(toks) == 0 {
		return true
	}
	p := toks[len(toks)-1]
	switch p.tt {
	case js.IdentifierToken, js.StringToken, js.TemplateToken, js.RegExpToken,
		js.CloseParenToken, js.CloseBracketToken, js.CloseBraceToken,
		js.ThisToken, js.TrueToken, js.FalseToken, js.NullToken, js.SuperToken:
		return false
	}
	if js.IsNumeric(p.tt) {
		return false
	}
	return true
}

func unquote(s string) string {
	if len(s) < 2 {
		return ""
	}
	s = s[1 : len(s)-1]
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case '/':
				b.WriteByte('/')
			case 'u':
				if i+4 < len(s) && s[i+1:i+5] == "002f" || i+4 < len(s) && s[i+1:i+5] == "002F" {
					b.WriteByte('/')
					i += 4
				} else {
					b.WriteString(`\u`)
				}
			default:
				b.WriteByte(s[i])
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
