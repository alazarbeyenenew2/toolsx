package server

import (
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"wsw/internal/jwt"
	"wsw/internal/wordlist"
)

// crackJWT brute-forces a JWT's HMAC secret against the built-in common-secret
// list plus, optionally, extra candidates. Extra candidates come from either a
// directly uploaded wordlist (multipart/form-data, parsed verbatim) or a saved
// wordlist referenced by id (JSON body). The empty secret is always tried.
func (s *Server) crackJWT(c *gin.Context) {
	var token, wordlistID string
	var uploaded []string

	if strings.HasPrefix(c.ContentType(), "multipart/") {
		// Directly uploaded secrets list: taken verbatim, not path-normalised.
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, wordlist.MaxUploadBytes+64*1024)
		token = c.PostForm("token")
		fh, err := c.FormFile("wordlist")
		if err != nil {
			badRequest(c, "multipart field 'wordlist' is required (max 10 MB)")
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
		if len(b) > wordlist.MaxUploadBytes {
			badRequest(c, "wordlist exceeds 10 MB")
			return
		}
		if !utf8.Valid(b) {
			badRequest(c, "wordlist must be UTF-8 text")
			return
		}
		uploaded = jwt.ParseSecrets(string(b))
	} else {
		var in struct {
			Token      string `json:"token"`
			WordlistID string `json:"wordlist_id"`
		}
		if err := c.ShouldBindJSON(&in); err != nil {
			badRequest(c, "invalid JSON body")
			return
		}
		token, wordlistID = in.Token, in.WordlistID
	}

	tok, err := jwt.Parse(token)
	if err != nil {
		badRequest(c, err.Error())
		return
	}

	candidates := jwt.BuiltinSecrets
	wordlistCount := 0
	switch {
	case len(uploaded) > 0:
		wordlistCount = len(uploaded)
		candidates = append(append([]string{}, candidates...), uploaded...)
	case wordlistID != "":
		id, e := uuid.Parse(wordlistID)
		if e != nil {
			badRequest(c, "invalid wordlist_id")
			return
		}
		_, entries, e := s.wordlists.Entries(c.Request.Context(), id)
		if e != nil {
			s.fail(c, e)
			return
		}
		wordlistCount = len(entries)
		candidates = append(append([]string{}, candidates...), entries...)
	}

	res, err := jwt.Crack(tok, candidates)
	if err != nil {
		badRequest(c, err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"cracked": res.Cracked, "secret": res.Secret, "alg": res.Alg, "tried": res.Tried,
		"builtin_count": len(jwt.BuiltinSecrets), "wordlist_count": wordlistCount,
	})
}
