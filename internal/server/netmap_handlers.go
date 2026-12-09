package server

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"wsw/internal/netmap"
)

// failNetmap maps network-mapping errors.
func (s *Server) failNetmap(c *gin.Context, err error) {
	switch {
	case errors.Is(err, netmap.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, netmap.ErrInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, netmap.ErrNotRunning):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, netmap.ErrTooMany):
		c.JSON(http.StatusTooManyRequests, gin.H{"error": err.Error()})
	default:
		s.fail(c, err)
	}
}

func (s *Server) netmapDefaults(c *gin.Context) {
	p := s.netmap.Policy()
	c.JSON(http.StatusOK, gin.H{
		"allow_private_networks": p.AllowPrivateNetworks,
		"max_concurrent_scans":   p.MaxConcurrentScans,
		"port_presets":           netmap.PortPresets,
		"limits": gin.H{"hosts": netmap.MaxHosts, "probes": netmap.MaxProbes, "concurrency": netmap.MaxConcurrency,
			"timeout_ms": netmap.MaxTimeout.Milliseconds()},
	})
}

func (s *Server) listNetmap(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	items, err := s.netmap.List(c.Request.Context(), id)
	if err != nil {
		s.failNetmap(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (s *Server) startNetmap(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	if _, err := s.projects.Get(c.Request.Context(), id); err != nil {
		s.fail(c, err)
		return
	}
	var req netmap.StartRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		badRequest(c, "invalid JSON body")
		return
	}
	sc, err := s.netmap.Start(c.Request.Context(), id, req)
	if err != nil {
		s.failNetmap(c, err)
		return
	}
	c.JSON(http.StatusCreated, sc)
}

func (s *Server) getNetmap(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	sc, err := s.netmap.Get(c.Request.Context(), id)
	if err != nil {
		s.failNetmap(c, err)
		return
	}
	c.JSON(http.StatusOK, sc)
}

func (s *Server) stopNetmap(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	if err := s.netmap.Stop(id); err != nil {
		s.failNetmap(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (s *Server) deleteNetmap(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	if err := s.netmap.Delete(c.Request.Context(), id); err != nil {
		s.failNetmap(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}
