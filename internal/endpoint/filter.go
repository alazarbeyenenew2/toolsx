// Package endpoint implements the endpoint inventory: filtered listing,
// details, observation history, classification overrides and export.
package endpoint

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

// Filter holds all inventory filters. Every set field narrows the result
// (filters combine with AND; comma-separated values within one filter
// combine with OR).
type Filter struct {
	ProjectID    uuid.UUID
	ScanID       *uuid.UUID
	Targets      []string // scan target URLs (repeatable ?target=)
	Statuses     []int
	StatusGroups []int // 2,3,4,5
	Methods      []string
	Types        []string
	ContentType  string
	URLContains  string
	URLExcludes  string
	ExtExcludes  []string // file extensions to hide (without dot)
	StatusExcl   []int    // exact status codes to hide
	GroupsExcl   []int    // status groups to hide (2,3,4,5)
	Hosts        []string
	Sources      []string
	AuthStatuses []string
	MinRespSize  *int64
	MaxRespSize  *int64
	MinReqSize   *int64
	MaxReqSize   *int64
	MinDuration  *int64
	MaxDuration  *int64
	HasQuery     *bool
	HasBody      *bool
	Observed     *bool
	Sort         string
	Desc         bool
	Page         int
	Limit        int
}

// sortColumns whitelists sortable columns (never interpolate user input).
var sortColumns = map[string]string{
	"url":           "e.normalized_url",
	"method":        "e.method",
	"type":          "COALESCE(e.classification_override, e.classification)",
	"status":        "e.last_status_code",
	"content_type":  "e.last_content_type",
	"request_size":  "e.last_request_size",
	"response_size": "e.last_response_size",
	"duration":      "e.last_response_time_ms",
	"source":        "e.first_source",
	"discovered":    "e.created_at",
	"observed":      "e.last_observed_at",
	"host":          "e.host",
	"confidence":    "e.classification_confidence",
}

const MaxLimit = 500

// ParseFilter reads filters from URL query parameters.
func ParseFilter(projectID uuid.UUID, q url.Values) (Filter, error) {
	f := Filter{ProjectID: projectID, Sort: "discovered", Desc: true, Page: 1, Limit: 50}
	var err error
	list := func(k string) []string {
		var out []string
		for _, v := range q[k] {
			for _, p := range strings.Split(v, ",") {
				if p = strings.TrimSpace(p); p != "" {
					out = append(out, p)
				}
			}
		}
		return out
	}
	for _, s := range list("status") {
		if g, ok := strings.CutSuffix(strings.ToLower(s), "xx"); ok {
			n, e := strconv.Atoi(g)
			if e != nil || n < 1 || n > 5 {
				return f, fmt.Errorf("invalid status group %q", s)
			}
			f.StatusGroups = append(f.StatusGroups, n)
			continue
		}
		n, e := strconv.Atoi(s)
		if e != nil {
			return f, fmt.Errorf("invalid status %q", s)
		}
		f.Statuses = append(f.Statuses, n)
	}
	for _, s := range list("status_group") {
		n, e := strconv.Atoi(strings.TrimSuffix(strings.ToLower(s), "xx"))
		if e != nil || n < 1 || n > 5 {
			return f, fmt.Errorf("invalid status_group %q", s)
		}
		f.StatusGroups = append(f.StatusGroups, n)
	}
	for _, m := range list("method") {
		f.Methods = append(f.Methods, strings.ToUpper(m))
	}
	f.Types = list("type")
	f.Hosts = list("host")
	f.Sources = list("source")
	f.AuthStatuses = list("auth_status")
	// Target URLs may contain commas, so they are repeated, not split.
	for _, t := range q["target"] {
		if t = strings.TrimSpace(t); t != "" {
			f.Targets = append(f.Targets, t)
		}
	}
	f.ContentType = strings.TrimSpace(q.Get("content_type"))
	f.URLContains = strings.TrimSpace(q.Get("url_contains"))
	f.URLExcludes = strings.TrimSpace(q.Get("url_excludes"))
	for _, e := range list("ext_exclude") {
		f.ExtExcludes = append(f.ExtExcludes, strings.ToLower(strings.TrimPrefix(e, ".")))
	}
	for _, s := range list("status_exclude") {
		if g, ok := strings.CutSuffix(strings.ToLower(s), "xx"); ok {
			n, e := strconv.Atoi(g)
			if e != nil || n < 1 || n > 5 {
				return f, fmt.Errorf("invalid status_exclude group %q", s)
			}
			f.GroupsExcl = append(f.GroupsExcl, n)
			continue
		}
		n, e := strconv.Atoi(s)
		if e != nil {
			return f, fmt.Errorf("invalid status_exclude %q", s)
		}
		f.StatusExcl = append(f.StatusExcl, n)
	}
	if s := q.Get("scan_id"); s != "" {
		id, e := uuid.Parse(s)
		if e != nil {
			return f, fmt.Errorf("invalid scan_id")
		}
		f.ScanID = &id
	}
	ints := []struct {
		key string
		dst **int64
	}{
		{"min_response_size", &f.MinRespSize}, {"max_response_size", &f.MaxRespSize},
		{"min_request_size", &f.MinReqSize}, {"max_request_size", &f.MaxReqSize},
		{"min_duration", &f.MinDuration}, {"max_duration", &f.MaxDuration},
	}
	for _, it := range ints {
		if v := q.Get(it.key); v != "" {
			n, e := strconv.ParseInt(v, 10, 64)
			if e != nil || n < 0 {
				return f, fmt.Errorf("invalid %s", it.key)
			}
			*it.dst = &n
		}
	}
	bools := []struct {
		key string
		dst **bool
	}{{"has_query", &f.HasQuery}, {"has_body", &f.HasBody}, {"observed", &f.Observed}}
	for _, it := range bools {
		if v := q.Get(it.key); v != "" {
			b, e := strconv.ParseBool(v)
			if e != nil {
				return f, fmt.Errorf("invalid %s", it.key)
			}
			*it.dst = &b
		}
	}
	if s := q.Get("sort"); s != "" {
		if _, ok := sortColumns[s]; !ok {
			return f, fmt.Errorf("invalid sort %q", s)
		}
		f.Sort = s
	}
	if o := strings.ToLower(q.Get("order")); o != "" {
		if o != "asc" && o != "desc" {
			return f, fmt.Errorf("invalid order")
		}
		f.Desc = o == "desc"
	}
	if v := q.Get("page"); v != "" {
		if f.Page, err = strconv.Atoi(v); err != nil || f.Page < 1 {
			return f, fmt.Errorf("invalid page")
		}
	}
	if v := q.Get("limit"); v != "" {
		if f.Limit, err = strconv.Atoi(v); err != nil || f.Limit < 1 || f.Limit > MaxLimit {
			return f, fmt.Errorf("limit must be 1..%d", MaxLimit)
		}
	}
	return f, nil
}

// where builds the WHERE clause and positional args.
func (f Filter) where() (string, []any) {
	var conds []string
	var args []any
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	conds = append(conds, "e.project_id = "+arg(f.ProjectID))
	if f.ScanID != nil {
		p := arg(*f.ScanID)
		conds = append(conds, "(EXISTS (SELECT 1 FROM endpoint_sources s WHERE s.endpoint_id = e.id AND s.scan_id = "+p+
			") OR EXISTS (SELECT 1 FROM endpoint_observations o WHERE o.endpoint_id = e.id AND o.scan_id = "+p+"))")
	}
	if len(f.Targets) > 0 {
		p := arg(f.Targets)
		conds = append(conds, "(EXISTS (SELECT 1 FROM endpoint_sources s JOIN scans sc ON sc.id = s.scan_id WHERE s.endpoint_id = e.id AND sc.target_url = ANY("+p+
			")) OR EXISTS (SELECT 1 FROM endpoint_observations o JOIN scans sc ON sc.id = o.scan_id WHERE o.endpoint_id = e.id AND sc.target_url = ANY("+p+")))")
	}
	var statusConds []string
	if len(f.Statuses) > 0 {
		statusConds = append(statusConds, "e.last_status_code = ANY("+arg(f.Statuses)+")")
	}
	for _, g := range f.StatusGroups {
		statusConds = append(statusConds, fmt.Sprintf("e.last_status_code BETWEEN %d AND %d", g*100, g*100+99))
	}
	if len(statusConds) > 0 {
		conds = append(conds, "("+strings.Join(statusConds, " OR ")+")")
	}
	if len(f.Methods) > 0 {
		conds = append(conds, "e.method = ANY("+arg(f.Methods)+")")
	}
	if len(f.Types) > 0 {
		conds = append(conds, "COALESCE(e.classification_override, e.classification) = ANY("+arg(f.Types)+")")
	}
	if f.ContentType != "" {
		conds = append(conds, "e.last_content_type ILIKE "+arg("%"+likeEscape(f.ContentType)+"%"))
	}
	if f.URLContains != "" {
		conds = append(conds, "e.normalized_url ILIKE "+arg("%"+likeEscape(f.URLContains)+"%"))
	}
	if f.URLExcludes != "" {
		conds = append(conds, "e.normalized_url NOT ILIKE "+arg("%"+likeEscape(f.URLExcludes)+"%"))
	}
	if len(f.ExtExcludes) > 0 {
		// Hide URLs whose path ends in one of these extensions (before any
		// query string or fragment). Matched case-insensitively via regex.
		var alts []string
		for _, e := range f.ExtExcludes {
			alts = append(alts, regexp.QuoteMeta(e))
		}
		conds = append(conds, "e.normalized_url !~* "+arg(`\.(`+strings.Join(alts, "|")+`)($|\?|#)`))
	}
	if len(f.StatusExcl) > 0 {
		conds = append(conds, "(e.last_status_code IS NULL OR e.last_status_code <> ALL("+arg(f.StatusExcl)+"))")
	}
	for _, g := range f.GroupsExcl {
		conds = append(conds, fmt.Sprintf("(e.last_status_code IS NULL OR e.last_status_code NOT BETWEEN %d AND %d)", g*100, g*100+99))
	}
	if len(f.Hosts) > 0 {
		conds = append(conds, "e.host = ANY("+arg(f.Hosts)+")")
	}
	if len(f.Sources) > 0 {
		// Match the discovery source family (e.g. "javascript" matches
		// "javascript:fetch") across all recorded sources.
		var pats []string
		for _, s := range f.Sources {
			pats = append(pats, likeEscape(s)+"%")
		}
		conds = append(conds, "EXISTS (SELECT 1 FROM endpoint_sources s WHERE s.endpoint_id = e.id AND s.source_type LIKE ANY("+arg(pats)+"))")
	}
	if len(f.AuthStatuses) > 0 {
		conds = append(conds, "e.auth_status = ANY("+arg(f.AuthStatuses)+")")
	}
	rng := func(col string, min, max *int64) {
		if min != nil {
			conds = append(conds, col+" >= "+arg(*min))
		}
		if max != nil {
			conds = append(conds, col+" <= "+arg(*max))
		}
	}
	rng("e.last_response_size", f.MinRespSize, f.MaxRespSize)
	rng("e.last_request_size", f.MinReqSize, f.MaxReqSize)
	rng("e.last_response_time_ms", f.MinDuration, f.MaxDuration)
	if f.HasQuery != nil {
		conds = append(conds, "e.has_query = "+arg(*f.HasQuery))
	}
	if f.HasBody != nil {
		conds = append(conds, "e.has_body = "+arg(*f.HasBody))
	}
	if f.Observed != nil {
		if *f.Observed {
			conds = append(conds, "e.observation_count > 0")
		} else {
			conds = append(conds, "e.observation_count = 0")
		}
	}
	return strings.Join(conds, " AND "), args
}

func (f Filter) orderBy() string {
	dir := "ASC"
	if f.Desc {
		dir = "DESC"
	}
	return sortColumns[f.Sort] + " " + dir + " NULLS LAST, e.id"
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}
