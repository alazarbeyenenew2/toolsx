// Package extractor pulls URLs, forms and metadata out of HTTP responses
// using static analysis only. Nothing here executes page scripts.
package extractor

// Link is a reference to another resource found in a response.
type Link struct {
	// URL is the raw reference (relative or absolute) as found.
	URL string `json:"url"`
	// Source identifies where it was found, e.g. "html:a", "javascript:fetch".
	Source string `json:"source"`
	// Method is the HTTP method implied by the context ("" means GET).
	Method string `json:"method,omitempty"`
	// Inferred is true when Method was inferred from code or a spec and the
	// crawler must not send it automatically.
	Inferred bool `json:"inferred,omitempty"`
	// Templated marks URLs containing unresolved placeholders (e.g. {id}).
	Templated bool `json:"templated,omitempty"`
	// Params are parameter hints (e.g. from OpenAPI).
	Params []Param `json:"params,omitempty"`
	Detail string  `json:"detail,omitempty"`
}

// Param describes a request parameter.
type Param struct {
	Name     string `json:"name"`
	Location string `json:"location"` // query, path, body, header, cookie
	Type     string `json:"type,omitempty"`
	Required bool   `json:"required,omitempty"`
}

// Form is an HTML form. Forms are recorded, never submitted.
type Form struct {
	Action      string  `json:"action"`
	Method      string  `json:"method"`
	ContentType string  `json:"content_type"`
	Fields      []Field `json:"fields"`
}

// Field is a form input, select or textarea.
type Field struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	Required bool     `json:"required"`
	Options  []string `json:"options,omitempty"`
}

// Result aggregates everything extracted from one response.
type Result struct {
	Links []Link
	Forms []Form
	// Sitemaps lists sitemap URLs referenced (robots.txt, sitemap index).
	Sitemaps []string
	// Disallow lists robots.txt rules applicable to the crawler.
	Robots *Robots
}
