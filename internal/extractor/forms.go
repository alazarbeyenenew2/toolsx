package extractor

import (
	"strings"

	"github.com/PuerkitoBio/goquery"
)

// Forms extracts every form with its fields. Inputs associated with a form
// through the form="id" attribute are included.
func Forms(doc *goquery.Document) []Form {
	var forms []Form
	doc.Find("form").Each(func(_ int, s *goquery.Selection) {
		f := Form{
			Action:      strings.TrimSpace(s.AttrOr("action", "")),
			Method:      strings.ToUpper(strings.TrimSpace(s.AttrOr("method", "GET"))),
			ContentType: strings.ToLower(strings.TrimSpace(s.AttrOr("enctype", ""))),
		}
		if f.Method != "GET" && f.Method != "POST" && f.Method != "DIALOG" {
			f.Method = "GET" // HTML only supports GET/POST; others fall back to GET
		}
		if f.Method == "DIALOG" {
			return // dialog forms never hit the network
		}
		if f.ContentType == "" {
			f.ContentType = "application/x-www-form-urlencoded"
		}

		fields := s.Find("input, select, textarea, button[name]")
		if id, ok := s.Attr("id"); ok && id != "" {
			fields = fields.AddSelection(doc.Find(`[form="` + id + `"]`))
		}
		seen := map[string]bool{}
		fields.Each(func(_ int, in *goquery.Selection) {
			name := strings.TrimSpace(in.AttrOr("name", ""))
			tag := goquery.NodeName(in)
			typ := strings.ToLower(in.AttrOr("type", ""))
			switch tag {
			case "select":
				typ = "select"
			case "textarea":
				typ = "textarea"
			case "button":
				if typ == "" {
					typ = "submit"
				}
			default:
				if typ == "" {
					typ = "text"
				}
			}
			if name == "" || seen[name+"|"+typ] {
				return
			}
			seen[name+"|"+typ] = true
			fl := Field{Name: name, Type: typ}
			_, fl.Required = in.Attr("required")
			if tag == "select" {
				in.Find("option").Each(func(_ int, o *goquery.Selection) {
					v, ok := o.Attr("value")
					if !ok {
						v = strings.TrimSpace(o.Text())
					}
					fl.Options = append(fl.Options, v)
				})
			}
			f.Fields = append(f.Fields, fl)
		})
		forms = append(forms, f)
	})
	return forms
}
