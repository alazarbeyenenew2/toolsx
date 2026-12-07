package server

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"wsw/internal/report"
)

func (s *Server) vulnTypes(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"items": report.Catalog, "severities": report.Severities, "statuses": report.Statuses})
}

func (s *Server) listFindings(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	list, err := s.report.List(c.Request.Context(), id)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": list})
}

func (s *Server) createFinding(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	if _, err := s.projects.Get(c.Request.Context(), id); err != nil {
		s.fail(c, err)
		return
	}
	var in report.CreateInput
	if err := c.ShouldBindJSON(&in); err != nil {
		badRequest(c, "invalid JSON body")
		return
	}
	f, err := s.report.Create(c.Request.Context(), id, in)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusCreated, f)
}

func (s *Server) getFinding(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	f, err := s.report.Get(c.Request.Context(), id)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, f)
}

func (s *Server) updateFinding(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	var in report.Input
	if err := c.ShouldBindJSON(&in); err != nil {
		badRequest(c, "invalid JSON body")
		return
	}
	f, err := s.report.Update(c.Request.Context(), id, in)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, f)
}

func (s *Server) deleteFinding(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	if err := s.report.Delete(c.Request.Context(), id); err != nil {
		s.fail(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (s *Server) addEvidence(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	var in report.EvidenceInput
	if err := c.ShouldBindJSON(&in); err != nil {
		badRequest(c, "invalid JSON body")
		return
	}
	f, err := s.report.AddEvidence(c.Request.Context(), id, in)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, f)
}

func (s *Server) getReportSettings(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	p, err := s.projects.Get(c.Request.Context(), id)
	if err != nil {
		s.fail(c, err)
		return
	}
	st, err := s.report.Settings(c.Request.Context(), id, p.Name)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"settings": st, "default_methodology": report.DefaultMethodology})
}

func (s *Server) saveReportSettings(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	if _, err := s.projects.Get(c.Request.Context(), id); err != nil {
		s.fail(c, err)
		return
	}
	var in report.Settings
	if err := c.ShouldBindJSON(&in); err != nil {
		badRequest(c, "invalid JSON body")
		return
	}
	st, err := s.report.SaveSettings(c.Request.Context(), id, in)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"settings": st, "default_methodology": report.DefaultMethodology})
}

var unsafeFileChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// generateReport renders the report. ?format=html|md|json, ?download=1
// sets an attachment filename.
func (s *Server) generateReport(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	p, err := s.projects.Get(ctx, id)
	if err != nil {
		s.fail(c, err)
		return
	}
	info := report.ProjectInfo{Name: p.Name, Description: p.Description, ScanCount: p.ScanCount}
	for _, sc := range p.Scopes {
		h := sc.AllowedHost
		if sc.ScopeType == "subdomains" {
			h = "*." + h
		}
		info.Scope = append(info.Scope, h)
	}
	if targets, err := s.scans.Targets(ctx, id); err == nil {
		for _, t := range targets {
			info.Targets = append(info.Targets, t.TargetURL)
		}
	}
	if f, _, err := s.endpoints.Facets(ctx, id); err == nil {
		info.Endpoints, info.APIEndpoints, info.Webpages = f.Total, f.Api, f.Webpage
	}
	format := c.DefaultQuery("format", "html")
	if format != "html" && format != "md" && format != "json" {
		badRequest(c, "format must be html, md or json")
		return
	}
	body, ct, err := s.report.Generate(ctx, id, info, format)
	if err != nil {
		s.fail(c, err)
		return
	}
	if c.Query("download") == "1" {
		name := unsafeFileChars.ReplaceAllString(strings.ToLower(p.Name), "-")
		file := fmt.Sprintf("%s-security-report-%s.%s", strings.Trim(name, "-"), time.Now().UTC().Format("20060102"), format)
		c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, file, url.PathEscape(file)))
	}
	// The report embeds attacker-controlled text (escaped); lock it down anyway.
	c.Header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'")
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, ct, body)
}
