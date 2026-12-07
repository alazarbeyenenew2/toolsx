package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"wsw/internal/endpoint"
	"wsw/internal/project"
	"wsw/internal/spider"
)

func paramID(c *gin.Context) (uuid.UUID, bool) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		badRequest(c, "invalid id")
		return uuid.Nil, false
	}
	return id, true
}

func (s *Server) createProject(c *gin.Context) {
	var in project.CreateInput
	if err := c.ShouldBindJSON(&in); err != nil {
		badRequest(c, "invalid JSON body")
		return
	}
	p, err := s.projects.Create(c.Request.Context(), in)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusCreated, p)
}

func (s *Server) listProjects(c *gin.Context) {
	ps, err := s.projects.List(c.Request.Context())
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": ps})
}

func (s *Server) getProject(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	p, err := s.projects.Get(c.Request.Context(), id)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, p)
}

func (s *Server) deleteProject(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
	defer cancel()
	s.scans.StopProject(ctx, id)
	if st := s.px.Status(); st.Running && st.Settings.ProjectID == id {
		_ = s.px.Stop(ctx)
	}
	if err := s.projects.Delete(ctx, id); err != nil {
		s.fail(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (s *Server) startScan(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	cfg := spider.DefaultConfig()
	// Decode on top of defaults so omitted fields keep default values.
	dec := json.NewDecoder(c.Request.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		badRequest(c, "invalid scan configuration: "+err.Error())
		return
	}
	if _, err := cfg.Validate(); err != nil {
		badRequest(c, err.Error())
		return
	}
	sc, err := s.scans.Start(c.Request.Context(), id, cfg)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusCreated, sc)
}

func (s *Server) listScans(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	if limit < 1 || limit > 500 {
		limit = 50
	}
	list, err := s.scans.List(c.Request.Context(), id, int32(limit))
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": list})
}

func (s *Server) getScan(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	sc, err := s.scans.Get(c.Request.Context(), id)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, sc)
}

func (s *Server) pauseScan(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	if err := s.scans.Pause(id); err != nil {
		s.fail(c, err)
		return
	}
	s.getScan(c)
}

func (s *Server) resumeScan(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	if err := s.scans.Resume(id); err != nil {
		s.fail(c, err)
		return
	}
	s.getScan(c)
}

func (s *Server) stopScan(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
	defer cancel()
	if err := s.scans.Stop(ctx, id); err != nil {
		s.fail(c, err)
		return
	}
	s.getScan(c)
}

func (s *Server) scanStatistics(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	st, err := s.scans.Statistics(c.Request.Context(), id)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.Data(http.StatusOK, "application/json", st)
}

func (s *Server) scanEvents(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	after, _ := strconv.ParseInt(c.DefaultQuery("after", "0"), 10, 64)
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "200"))
	if limit < 1 || limit > 1000 {
		limit = 200
	}
	evs, err := s.scans.Events(c.Request.Context(), id, after, int32(limit))
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": evs})
}

func (s *Server) listEndpoints(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	f, err := endpoint.ParseFilter(id, c.Request.URL.Query())
	if err != nil {
		badRequest(c, err.Error())
		return
	}
	page, err := s.endpoints.List(c.Request.Context(), f)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, page)
}

func (s *Server) exportEndpoints(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	f, err := endpoint.ParseFilter(id, c.Request.URL.Query())
	if err != nil {
		badRequest(c, err.Error())
		return
	}
	format := c.DefaultQuery("format", "csv")
	if format != "csv" && format != "json" {
		badRequest(c, "format must be csv or json")
		return
	}
	var buf bytes.Buffer
	if err := s.endpoints.Export(c.Request.Context(), f, format, &buf); err != nil {
		s.fail(c, err)
		return
	}
	ct := map[string]string{"csv": "text/csv; charset=utf-8", "json": "application/json"}[format]
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="endpoints-%s.%s"`, time.Now().UTC().Format("20060102-150405"), format))
	c.Data(http.StatusOK, ct, buf.Bytes())
}

func (s *Server) facets(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	f, hosts, err := s.endpoints.Facets(c.Request.Context(), id)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"counts": f, "hosts": hosts})
}

func (s *Server) getEndpoint(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	d, err := s.endpoints.Get(c.Request.Context(), id)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, d)
}

func (s *Server) endpointObservations(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	if limit < 1 || limit > 1000 {
		limit = 100
	}
	obs, err := s.endpoints.Observations(c.Request.Context(), id, int32(limit))
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": obs})
}

func (s *Server) endpointSources(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	src, err := s.endpoints.Sources(c.Request.Context(), id)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": src})
}

func (s *Server) overrideClassification(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	var body struct {
		Classification string `json:"classification"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		badRequest(c, "invalid JSON body")
		return
	}
	e, err := s.endpoints.SetOverride(c.Request.Context(), id, body.Classification)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, e)
}

// startBatch starts one scan per target URL with a shared configuration:
// {"targets": ["https://a/", "https://b/"], "config": {…spider config…}}.
// Scans beyond the concurrency limit are queued.
func (s *Server) startBatch(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	var body struct {
		Targets []string        `json:"targets"`
		Config  json.RawMessage `json:"config"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		badRequest(c, "invalid JSON body")
		return
	}
	cfg := spider.DefaultConfig()
	if len(body.Config) > 0 {
		dec := json.NewDecoder(bytes.NewReader(body.Config))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			badRequest(c, "invalid scan configuration: "+err.Error())
			return
		}
	}
	scans, err := s.scans.StartBatch(c.Request.Context(), id, cfg, body.Targets)
	if err != nil {
		if len(scans) > 0 {
			// Some scans were created before a later target failed.
			c.JSON(http.StatusMultiStatus, gin.H{"items": scans, "error": err.Error()})
			return
		}
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"items": scans})
}

func (s *Server) listTargets(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	ts, err := s.scans.Targets(c.Request.Context(), id)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": ts})
}
