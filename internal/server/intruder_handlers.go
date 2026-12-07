package server

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"wsw/internal/intruder"
)

// failIntruder maps intruder errors: unknown ids are 404, everything else
// (validation, config, state) is a 400 the UI can show inline.
func (s *Server) failIntruder(c *gin.Context, err error) {
	switch {
	case errors.Is(err, intruder.ErrNotFound), errors.Is(err, intruder.ErrResultNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	}
}

func (s *Server) listIntruder(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	items, err := s.intruder.List(c.Request.Context(), id)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (s *Server) createIntruder(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	if _, err := s.projects.Get(c.Request.Context(), id); err != nil {
		s.fail(c, err)
		return
	}
	var in intruder.CreateInput
	if err := c.ShouldBindJSON(&in); err != nil {
		badRequest(c, "invalid JSON body")
		return
	}
	a, err := s.intruder.Create(c.Request.Context(), id, in)
	if err != nil {
		s.failIntruder(c, err)
		return
	}
	c.JSON(http.StatusCreated, a)
}

func (s *Server) getIntruder(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	a, err := s.intruder.Get(c.Request.Context(), id)
	if err != nil {
		s.failIntruder(c, err)
		return
	}
	c.JSON(http.StatusOK, a)
}

func (s *Server) updateIntruder(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	var in struct {
		Name   *string          `json:"name"`
		Raw    *string          `json:"raw_template"`
		Config *intruder.Config `json:"config"`
	}
	if err := c.ShouldBindJSON(&in); err != nil {
		badRequest(c, "invalid JSON body")
		return
	}
	a, err := s.intruder.Update(c.Request.Context(), id, in.Name, in.Raw, in.Config)
	if err != nil {
		s.failIntruder(c, err)
		return
	}
	c.JSON(http.StatusOK, a)
}

func (s *Server) deleteIntruder(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	if err := s.intruder.Delete(c.Request.Context(), id); err != nil {
		s.failIntruder(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (s *Server) duplicateIntruder(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	a, err := s.intruder.Duplicate(c.Request.Context(), id)
	if err != nil {
		s.failIntruder(c, err)
		return
	}
	c.JSON(http.StatusCreated, a)
}

func (s *Server) previewIntruder(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	p, err := s.intruder.Preview(c.Request.Context(), id)
	if err != nil {
		s.failIntruder(c, err)
		return
	}
	c.JSON(http.StatusOK, p)
}

func (s *Server) startIntruder(c *gin.Context)  { s.intruderAction(c, "start") }
func (s *Server) pauseIntruder(c *gin.Context)  { s.intruderAction(c, "pause") }
func (s *Server) resumeIntruder(c *gin.Context) { s.intruderAction(c, "resume") }
func (s *Server) stopIntruder(c *gin.Context)   { s.intruderAction(c, "stop") }

func (s *Server) intruderAction(c *gin.Context, action string) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	var (
		a   intruder.Attack
		err error
	)
	switch action {
	case "start":
		a, err = s.intruder.Start(ctx, id)
	case "resume":
		a, err = s.intruder.Resume(ctx, id)
	case "pause":
		err = s.intruder.Pause(ctx, id)
	case "stop":
		err = s.intruder.Stop(ctx, id)
	}
	if err != nil {
		s.failIntruder(c, err)
		return
	}
	if action == "pause" || action == "stop" {
		a, err = s.intruder.Get(ctx, id)
		if err != nil {
			s.failIntruder(c, err)
			return
		}
	}
	c.JSON(http.StatusOK, a)
}

func (s *Server) intruderResults(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	f := intruder.ResultFilter{
		Status:      c.Query("status"),
		OnlyMatched: c.Query("matched") == "true",
		OnlyAnomaly: c.Query("anomaly") == "true",
		Search:      c.Query("search"),
		Sort:        c.DefaultQuery("sort", "idx"),
		Order:       c.DefaultQuery("order", "asc"),
	}
	f.Page, _ = strconv.Atoi(c.DefaultQuery("page", "1"))
	f.Limit, _ = strconv.Atoi(c.DefaultQuery("limit", "100"))
	if v := c.Query("min_length"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			f.MinLength = &n
		}
	}
	if v := c.Query("max_length"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			f.MaxLength = &n
		}
	}
	rows, total, err := s.intruder.Results(c.Request.Context(), id, f)
	if err != nil {
		s.failIntruder(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": rows, "total": total, "page": f.Page})
}

func (s *Server) intruderResult(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	idx, err := strconv.ParseInt(c.Param("idx"), 10, 64)
	if err != nil {
		badRequest(c, "invalid result index")
		return
	}
	r, err := s.intruder.Result(c.Request.Context(), id, idx)
	if err != nil {
		s.failIntruder(c, err)
		return
	}
	c.JSON(http.StatusOK, r)
}

func (s *Server) exportIntruder(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	a, err := s.intruder.Get(c.Request.Context(), id)
	if err != nil {
		s.failIntruder(c, err)
		return
	}
	format := c.DefaultQuery("format", "csv")
	ctx := c.Request.Context()
	fname := fmt.Sprintf("intruder-%s.%s", id.String()[:8], format)
	c.Header("Content-Disposition", "attachment; filename="+fname)

	if format == "json" {
		c.Header("Content-Type", "application/json")
		c.Writer.WriteString("[")
		first := true
		_ = s.intruder.ExportRows(ctx, id, func(r intruder.ResultRow) error {
			if !first {
				c.Writer.WriteString(",")
			}
			first = false
			b, _ := json.Marshal(r)
			c.Writer.Write(b)
			return nil
		})
		c.Writer.WriteString("]")
		return
	}

	c.Header("Content-Type", "text/csv")
	w := csv.NewWriter(c.Writer)
	header := []string{"index"}
	for i := range a.Config.Sets {
		header = append(header, fmt.Sprintf("payload%d", i+1))
	}
	header = append(header, "status", "length", "words", "lines", "duration_ms", "anomaly", "error")
	header = append(header, a.MatchNames...)
	header = append(header, a.ExtractNames...)
	_ = w.Write(header)
	_ = s.intruder.ExportRows(ctx, id, func(r intruder.ResultRow) error {
		rec := []string{strconv.FormatInt(r.Idx, 10)}
		rec = append(rec, r.Payloads...)
		// Pad payload columns if a row has fewer (shouldn't happen).
		for len(rec) < 1+len(a.Config.Sets) {
			rec = append(rec, "")
		}
		status := ""
		if r.Status != nil {
			status = strconv.Itoa(int(*r.Status))
		}
		rec = append(rec, status, strconv.FormatInt(r.Length, 10), strconv.Itoa(int(r.Words)),
			strconv.Itoa(int(r.Lines)), strconv.Itoa(int(r.DurationMs)), strconv.Itoa(int(r.Anomaly)), r.Error)
		for _, m := range r.Matches {
			rec = append(rec, strconv.FormatBool(m))
		}
		rec = append(rec, r.Extracts...)
		return w.Write(rec)
	})
	w.Flush()
}

// uploadIntruderPayloadFile parses an uploaded text file into payload items
// the client stores in a "file" payload set.
func (s *Server) uploadIntruderPayloadFile(c *gin.Context) {
	const maxFile = 8 << 20
	r := io.LimitReader(c.Request.Body, maxFile+1)
	data, err := io.ReadAll(r)
	if err != nil {
		badRequest(c, "could not read file")
		return
	}
	if len(data) > maxFile {
		badRequest(c, "file too large (max 8 MB)")
		return
	}
	var items []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if line != "" {
			items = append(items, line)
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "count": len(items)})
}
