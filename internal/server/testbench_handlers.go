package server

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"wsw/internal/testbench"
)

// failTestbench maps testbench errors: unknown ids are 404, everything else 400.
func (s *Server) failTestbench(c *gin.Context, err error) {
	if errors.Is(err, testbench.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
}

func (s *Server) listTestItems(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	items, err := s.testbench.List(c.Request.Context(), id)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (s *Server) createTestItem(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	if _, err := s.projects.Get(c.Request.Context(), id); err != nil {
		s.fail(c, err)
		return
	}
	var in testbench.CreateInput
	if err := c.ShouldBindJSON(&in); err != nil {
		badRequest(c, "invalid JSON body")
		return
	}
	it, err := s.testbench.Create(c.Request.Context(), id, in)
	if err != nil {
		s.failTestbench(c, err)
		return
	}
	c.JSON(http.StatusCreated, it)
}

func (s *Server) updateTestItem(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	var in testbench.UpdateInput
	if err := c.ShouldBindJSON(&in); err != nil {
		badRequest(c, "invalid JSON body")
		return
	}
	it, err := s.testbench.Update(c.Request.Context(), id, in)
	if err != nil {
		s.failTestbench(c, err)
		return
	}
	c.JSON(http.StatusOK, it)
}

func (s *Server) deleteTestItem(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	if err := s.testbench.Delete(c.Request.Context(), id); err != nil {
		s.failTestbench(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}
