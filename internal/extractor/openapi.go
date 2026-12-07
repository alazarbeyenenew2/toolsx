package extractor

import (
	"bytes"
	"encoding/json"
	"net/url"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// IsOpenAPI reports whether a body looks like an OpenAPI/Swagger document.
func IsOpenAPI(path, contentType string, body []byte) bool {
	head := body
	if len(head) > 4096 {
		head = head[:4096]
	}
	if !(bytes.Contains(head, []byte(`"openapi"`)) || bytes.Contains(head, []byte(`"swagger"`)) ||
		bytes.Contains(head, []byte("openapi:")) || bytes.Contains(head, []byte("swagger:"))) {
		return false
	}
	ct := strings.ToLower(contentType)
	p := strings.ToLower(path)
	return strings.Contains(ct, "json") || strings.Contains(ct, "yaml") ||
		strings.HasSuffix(p, ".json") || strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml") ||
		strings.Contains(ct, "text/plain")
}

type oaParam struct {
	Name     string `json:"name" yaml:"name"`
	In       string `json:"in" yaml:"in"`
	Required bool   `json:"required" yaml:"required"`
	Type     string `json:"type" yaml:"type"`
	Schema   struct {
		Type string `json:"type" yaml:"type"`
	} `json:"schema" yaml:"schema"`
}

type oaOperation struct {
	Parameters  []oaParam `json:"parameters" yaml:"parameters"`
	RequestBody *struct {
		Content map[string]any `json:"content" yaml:"content"`
	} `json:"requestBody" yaml:"requestBody"`
}

type oaDoc struct {
	OpenAPI  string `json:"openapi" yaml:"openapi"`
	Swagger  string `json:"swagger" yaml:"swagger"`
	Host     string `json:"host" yaml:"host"`
	BasePath string `json:"basePath" yaml:"basePath"`
	Schemes  []string
	Servers  []struct {
		URL string `json:"url" yaml:"url"`
	} `json:"servers" yaml:"servers"`
	Paths map[string]map[string]json.RawMessage `json:"paths" yaml:"-"`
}

// OpenAPI parses an OpenAPI 3 or Swagger 2 document (JSON or YAML) and
// returns one link per operation. Methods are always marked as inferred:
// the crawler records them but never sends non-GET requests automatically.
func OpenAPI(body []byte, docURL *url.URL) []Link {
	raw := map[string]any{}
	trim := bytes.TrimSpace(body)
	if len(trim) > 0 && trim[0] == '{' {
		if json.Unmarshal(trim, &raw) != nil {
			return nil
		}
	} else if yaml.Unmarshal(trim, &raw) != nil {
		return nil
	}
	// Normalise via JSON so YAML and JSON share one decoding path.
	js, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	var doc oaDoc
	if json.Unmarshal(js, &doc) != nil || (doc.OpenAPI == "" && doc.Swagger == "") {
		return nil
	}

	base := "/"
	if len(doc.Servers) > 0 && doc.Servers[0].URL != "" {
		base = doc.Servers[0].URL
	} else if doc.Swagger != "" {
		if doc.Host != "" {
			scheme := "https"
			if docURL != nil {
				scheme = docURL.Scheme
			}
			base = scheme + "://" + doc.Host + doc.BasePath
		} else if doc.BasePath != "" {
			base = doc.BasePath
		}
	}
	base = strings.TrimSuffix(base, "/")

	paths := make([]string, 0, len(doc.Paths))
	for p := range doc.Paths {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	var out []Link
	for _, p := range paths {
		item := doc.Paths[p]
		var shared []oaParam
		if rawParams, ok := item["parameters"]; ok {
			_ = json.Unmarshal(rawParams, &shared)
		}
		for method, rawOp := range item {
			m := strings.ToUpper(method)
			if !httpMethods[m] && m != "TRACE" {
				continue
			}
			var op oaOperation
			_ = json.Unmarshal(rawOp, &op)
			l := Link{
				URL:       base + p,
				Source:    "openapi",
				Method:    m,
				Inferred:  true,
				Templated: strings.Contains(p, "{"),
			}
			for _, prm := range append(append([]oaParam{}, shared...), op.Parameters...) {
				t := prm.Schema.Type
				if t == "" {
					t = prm.Type
				}
				l.Params = append(l.Params, Param{Name: prm.Name, Location: prm.In, Type: t, Required: prm.Required})
			}
			if op.RequestBody != nil {
				l.Detail = "has request body"
				l.Params = append(l.Params, Param{Name: "body", Location: "body"})
			}
			out = append(out, l)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].URL != out[j].URL {
			return out[i].URL < out[j].URL
		}
		return out[i].Method < out[j].Method
	})
	return out
}
