package server

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"wsw/internal/aiassist"
)

func (s *Server) aiProviders(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"items": s.ai.Providers(c.Request.Context())})
}

func (s *Server) aiChat(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, aiassist.MaxPromptBytes+64*1024)
	var in aiassist.ChatRequest
	if err := c.ShouldBindJSON(&in); err != nil {
		badRequest(c, "invalid JSON body")
		return
	}
	results, err := s.ai.Chat(c.Request.Context(), in)
	if err != nil {
		if errors.Is(err, aiassist.ErrInvalid) || errors.Is(err, aiassist.ErrUnknownProvider) {
			badRequest(c, err.Error())
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "ai request failed"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"results": results})
}
