package server

import (
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"wsw/internal/wordlist"
)

func (s *Server) listWordlists(c *gin.Context) {
	list, err := s.wordlists.List(c.Request.Context())
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": list})
}

// createWordlist accepts either multipart/form-data (file, name,
// description) or JSON {"name","description","content"}.
func (s *Server) createWordlist(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, wordlist.MaxUploadBytes+64*1024)
	var name, desc, content string
	if strings.HasPrefix(c.ContentType(), "multipart/") {
		fh, err := c.FormFile("file")
		if err != nil {
			badRequest(c, "multipart field 'file' is required (max 10 MB)")
			return
		}
		f, err := fh.Open()
		if err != nil {
			badRequest(c, "cannot read upload")
			return
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, wordlist.MaxUploadBytes+1))
		if err != nil {
			badRequest(c, "cannot read upload")
			return
		}
		content = string(b)
		name = c.PostForm("name")
		if strings.TrimSpace(name) == "" {
			name = strings.TrimSuffix(fh.Filename, ".txt")
		}
		desc = c.PostForm("description")
	} else {
		var body struct {
			Name        string `json:"name"`
			Description string `json:"description"`
			Content     string `json:"content"`
		}
		if err := c.ShouldBindJSON(&body); err != nil {
			badRequest(c, "invalid JSON body (or upload exceeds 10 MB)")
			return
		}
		name, desc, content = body.Name, body.Description, body.Content
	}
	if !utf8.ValidString(content) {
		badRequest(c, "wordlist must be UTF-8 text")
		return
	}
	w, pr, err := s.wordlists.Create(c.Request.Context(), name, desc, content)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"wordlist": w, "import": pr})
}

func (s *Server) getWordlist(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	w, err := s.wordlists.Get(c.Request.Context(), id)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, w)
}

func (s *Server) deleteWordlist(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	if err := s.wordlists.Delete(c.Request.Context(), id); err != nil {
		s.fail(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}
