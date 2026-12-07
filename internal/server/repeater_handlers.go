package server

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"wsw/internal/repeater"
)

// ErrNotEditable is returned when an intercepted message cannot be copied
// to Repeater (binary body or a response).
var ErrNotEditable = errors.New("only text requests can be sent to Repeater")

func (s *Server) listRepeaterTabs(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	tabs, err := s.repeater.List(c.Request.Context(), id)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": tabs})
}

func (s *Server) createRepeaterTab(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	if _, err := s.projects.Get(c.Request.Context(), id); err != nil {
		s.fail(c, err)
		return
	}
	var in repeater.CreateInput
	if err := c.ShouldBindJSON(&in); err != nil {
		badRequest(c, "invalid JSON body")
		return
	}
	t, err := s.repeater.Create(c.Request.Context(), id, in)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusCreated, t)
}

func (s *Server) updateRepeaterTab(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	var in repeater.UpdateInput
	if err := c.ShouldBindJSON(&in); err != nil {
		badRequest(c, "invalid JSON body")
		return
	}
	t, err := s.repeater.Update(c.Request.Context(), id, in)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, t)
}

func (s *Server) deleteRepeaterTab(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	if err := s.repeater.Delete(c.Request.Context(), id); err != nil {
		s.fail(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (s *Server) sendRepeater(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	var body struct {
		Raw             *string `json:"raw"`
		FollowRedirects *bool   `json:"follow_redirects"`
	}
	_ = c.ShouldBindJSON(&body)
	run, err := s.repeater.Send(c.Request.Context(), id, body.Raw, body.FollowRedirects)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, run)
}

func (s *Server) listRepeaterRuns(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	runs, err := s.repeater.Runs(c.Request.Context(), id)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": runs})
}

func (s *Server) getRepeaterRun(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	r, err := s.repeater.Run(c.Request.Context(), id)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, r)
}

func (s *Server) endpointRawRequest(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	_, raw, err := s.endpoints.RawRequest(c.Request.Context(), id)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"raw": raw})
}
