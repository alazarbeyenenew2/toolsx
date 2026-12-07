package server

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"wsw/internal/jwt"
)

// crackJWT brute-forces a JWT's HMAC secret using the built-in common-secret
// list plus, optionally, a saved wordlist.
func (s *Server) crackJWT(c *gin.Context) {
	var in struct {
		Token      string `json:"token"`
		WordlistID string `json:"wordlist_id"`
	}
	if err := c.ShouldBindJSON(&in); err != nil {
		badRequest(c, "invalid JSON body")
		return
	}
	tok, err := jwt.Parse(in.Token)
	if err != nil {
		badRequest(c, err.Error())
		return
	}

	candidates := jwt.BuiltinSecrets
	wordlistCount := 0
	if in.WordlistID != "" {
		id, e := uuid.Parse(in.WordlistID)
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
