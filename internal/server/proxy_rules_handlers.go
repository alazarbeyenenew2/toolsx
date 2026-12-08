package server

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"wsw/internal/proxy"
	"wsw/internal/storage"
)

func (s *Server) proxyRuleStore() *storage.ProxyRules { return storage.NewProxyRules(s.pool) }

// listProxyRules returns the project's match/replace rules.
func (s *Server) listProxyRules(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	if _, err := s.projects.Get(c.Request.Context(), id); err != nil {
		s.fail(c, err)
		return
	}
	rules, err := s.proxyRuleStore().LoadRules(c.Request.Context(), id)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": rules})
}

// saveProxyRules replaces the project's rules (ordered) and applies them to
// the running proxy when it records into this project.
func (s *Server) saveProxyRules(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	var in struct {
		Items []proxy.MatchRule `json:"items"`
	}
	if err := c.ShouldBindJSON(&in); err != nil {
		badRequest(c, "invalid JSON body")
		return
	}
	if _, err := s.projects.Get(c.Request.Context(), id); err != nil {
		s.fail(c, err)
		return
	}
	rules, err := proxy.NormalizeRules(in.Items)
	if err != nil {
		badRequest(c, err.Error())
		return
	}
	if err := s.proxyRuleStore().SaveRules(c.Request.Context(), id, rules); err != nil {
		s.fail(c, err)
		return
	}
	s.px.SetRules(id, rules)
	c.JSON(http.StatusOK, gin.H{"items": rules})
}
