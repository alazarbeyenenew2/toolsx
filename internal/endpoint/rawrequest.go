package endpoint

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/google/uuid"

	"wsw/internal/proxy"
)

var ErrNotSendable = errors.New("this endpoint cannot be sent as an HTTP request")

// skipHeaders are recomputed by the sender or meaningless to replay.
var skipHeaders = map[string]bool{"host": true, "content-length": true, "accept-encoding": true, "connection": true}

// RawRequest builds an editable raw HTTP request for an endpoint from what
// the inventory knows: method and URL, request headers of the latest
// observation (redacted credentials are dropped, not replayed as
// "[redacted]"), and a body pre-filled from known form fields or body
// parameters.
func (s *Service) RawRequest(ctx context.Context, id uuid.UUID) (uuid.UUID, string, error) {
	d, err := s.Get(ctx, id)
	if err != nil {
		return uuid.Nil, "", err
	}
	e := d.Endpoint
	if e.Scheme != "http" && e.Scheme != "https" {
		return uuid.Nil, "", ErrNotSendable
	}
	h := http.Header{}
	if o := d.LatestObservation; o != nil {
		var m map[string]string
		_ = json.Unmarshal(o.RequestHeaders, &m)
		for k, v := range m {
			if skipHeaders[strings.ToLower(k)] || v == "[redacted]" {
				continue
			}
			h.Set(k, v)
		}
	}
	if h.Get("User-Agent") == "" {
		h.Set("User-Agent", "ToolsX-Repeater")
	}
	if h.Get("Accept") == "" {
		h.Set("Accept", "*/*")
	}

	var body []byte
	if e.Method != http.MethodGet && e.Method != http.MethodHead {
		vals := url.Values{}
		ct := ""
		if len(d.Forms) > 0 {
			f := d.Forms[0]
			ct = f.ContentType
			for _, fl := range f.Fields {
				v := ""
				var opts []string
				_ = json.Unmarshal(fl.Options, &opts)
				if len(opts) > 0 {
					v = opts[0]
				}
				vals.Add(fl.Name, v)
			}
		} else {
			for _, p := range d.Parameters {
				if p.ParameterLocation == "body" && p.ParameterName != "body" {
					vals.Add(p.ParameterName, "")
				}
			}
		}
		if len(vals) > 0 {
			if strings.HasPrefix(ct, "multipart/") {
				const boundary = "WSWRepeaterBoundary"
				var b strings.Builder
				for k, vs := range vals {
					for _, v := range vs {
						b.WriteString("--" + boundary + "\r\nContent-Disposition: form-data; name=\"" + k + "\"\r\n\r\n" + v + "\r\n")
					}
				}
				b.WriteString("--" + boundary + "--\r\n")
				body = []byte(b.String())
				h.Set("Content-Type", "multipart/form-data; boundary="+boundary)
			} else {
				body = []byte(vals.Encode())
				h.Set("Content-Type", "application/x-www-form-urlencoded")
			}
		}
	}
	return e.ProjectID, proxy.FormatRequest(e.Method, e.URL, h, body), nil
}
