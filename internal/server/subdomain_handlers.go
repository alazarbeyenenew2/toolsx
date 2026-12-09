package server

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"wsw/internal/subdomain"
)

// failSubdomain maps subdomain-discovery errors.
func (s *Server) failSubdomain(c *gin.Context, err error) {
	switch {
	case errors.Is(err, subdomain.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, subdomain.ErrInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, subdomain.ErrNotRunning):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, subdomain.ErrTooMany):
		c.JSON(http.StatusTooManyRequests, gin.H{"error": err.Error()})
	default:
		s.fail(c, err)
	}
}

func (s *Server) listSubdomains(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	items, err := s.subdomains.List(c.Request.Context(), id)
	if err != nil {
		s.failSubdomain(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "builtin_size": len(subdomain.Builtin)})
}

func (s *Server) startSubdomains(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	if _, err := s.projects.Get(c.Request.Context(), id); err != nil {
		s.fail(c, err)
		return
	}
	var req subdomain.StartRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		badRequest(c, "invalid JSON body")
		return
	}
	sc, err := s.subdomains.Start(c.Request.Context(), id, req)
	if err != nil {
		s.failSubdomain(c, err)
		return
	}
	c.JSON(http.StatusCreated, sc)
}

func (s *Server) getSubdomains(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	sc, err := s.subdomains.Get(c.Request.Context(), id)
	if err != nil {
		s.failSubdomain(c, err)
		return
	}
	c.JSON(http.StatusOK, sc)
}

func (s *Server) stopSubdomains(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	if err := s.subdomains.Stop(id); err != nil {
		s.failSubdomain(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (s *Server) deleteSubdomains(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	if err := s.subdomains.Delete(c.Request.Context(), id); err != nil {
		s.failSubdomain(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}
