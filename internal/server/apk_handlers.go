package server

import (
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"

	"github.com/gin-gonic/gin"

	"wsw/internal/apk"
)

// failAPK maps APK service errors: unknown ids are 404, bad input is 400,
// and an unavailable decompiler is 409 (the feature is simply off).
func (s *Server) failAPK(c *gin.Context, err error) {
	switch {
	case errors.Is(err, apk.ErrNotFound), errors.Is(err, apk.ErrClassNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, apk.ErrNoDecompile), errors.Is(err, apk.ErrNoFile):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, apk.ErrBadClass), errors.Is(err, apk.ErrEmpty):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, apk.ErrDecompileFailed):
		// The real jadx message is actionable; surface it rather than a 500.
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
	default:
		s.fail(c, err)
	}
}

// uploadAPK accepts a multipart APK file and stores its analysis.
func (s *Server) uploadAPK(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	if _, err := s.projects.Get(c.Request.Context(), id); err != nil {
		s.fail(c, err)
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, apk.MaxUploadBytes+1<<20)
	fh, err := c.FormFile("file")
	if err != nil {
		badRequest(c, "multipart field 'file' is required (an .apk, max 300 MB)")
		return
	}
	if fh.Size > apk.MaxUploadBytes {
		badRequest(c, "APK exceeds the 300 MB limit")
		return
	}
	f, err := fh.Open()
	if err != nil {
		badRequest(c, "cannot read upload")
		return
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, apk.MaxUploadBytes+1))
	if err != nil {
		badRequest(c, "cannot read upload")
		return
	}
	a, err := s.apk.Create(c.Request.Context(), id, fh.Filename, raw)
	if err != nil {
		s.failAPK(c, err)
		return
	}
	c.JSON(http.StatusCreated, a)
}

func (s *Server) listAPK(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	items, err := s.apk.List(c.Request.Context(), id)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "jadx": s.apk.JadxAvailable()})
}

func (s *Server) getAPK(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	a, err := s.apk.Get(c.Request.Context(), id)
	if err != nil {
		s.failAPK(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"analysis": a, "jadx": s.apk.JadxAvailable()})
}

func (s *Server) deleteAPK(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	if err := s.apk.Delete(c.Request.Context(), id); err != nil {
		s.failAPK(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

type apkHostRow struct {
	Host      string `json:"host"`
	LiveCount int    `json:"live_count"`
}

// apkCorrelation cross-references the APK's statically-declared hosts with the
// hosts actually seen in this project's live proxy traffic, so a tester can see
// which endpoints the running app exercised and which live hosts were never
// declared statically (often built at runtime).
func (s *Server) apkCorrelation(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	a, err := s.apk.Get(c.Request.Context(), id)
	if err != nil {
		s.failAPK(c, err)
		return
	}
	counts, err := s.history.HostCounts(c.Request.Context(), a.ProjectID)
	if err != nil {
		s.fail(c, err)
		return
	}

	declaredSet := apkDeclaredHosts(a.Result)
	declared := make([]apkHostRow, 0, len(declaredSet))
	hit := 0
	for h := range declaredSet {
		n := counts[h]
		if n > 0 {
			hit++
		}
		declared = append(declared, apkHostRow{Host: h, LiveCount: n})
	}
	sort.Slice(declared, func(i, j int) bool {
		if declared[i].LiveCount != declared[j].LiveCount {
			return declared[i].LiveCount > declared[j].LiveCount
		}
		return declared[i].Host < declared[j].Host
	})

	newHosts := make([]apkHostRow, 0)
	liveTotal := 0
	for h, n := range counts {
		liveTotal += n
		if !declaredSet[h] {
			newHosts = append(newHosts, apkHostRow{Host: h, LiveCount: n})
		}
	}
	sort.Slice(newHosts, func(i, j int) bool {
		if newHosts[i].LiveCount != newHosts[j].LiveCount {
			return newHosts[i].LiveCount > newHosts[j].LiveCount
		}
		return newHosts[i].Host < newHosts[j].Host
	})

	st := s.px.Status()
	public := s.cfg.Proxy.PublicAddr
	if public == "" {
		public = s.cfg.Proxy.Addr
	}
	c.JSON(http.StatusOK, gin.H{
		"proxy":     gin.H{"status": st, "browser_proxy": public},
		"declared":  declared,
		"new_hosts": newHosts,
		"summary":   gin.H{"declared": len(declared), "hit": hit, "new_hosts": len(newHosts), "live_total": liveTotal},
	})
}

// apkDeclaredHosts gathers the hosts an APK references statically: the hosts of
// discovered http(s)/ws URLs plus deep-link hosts, normalised without a port.
func apkDeclaredHosts(res *apk.Result) map[string]bool {
	out := map[string]bool{}
	if res == nil {
		return out
	}
	for _, e := range res.Endpoints {
		if h := stripPort(e.Host); h != "" {
			out[h] = true
		}
	}
	for _, comp := range res.Components {
		for _, link := range comp.DeepLinks {
			if i := strings.Index(link, "://"); i >= 0 {
				host := link[i+3:]
				if j := strings.IndexAny(host, "/?#"); j >= 0 {
					host = host[:j]
				}
				if h := stripPort(host); h != "" {
					out[h] = true
				}
			}
		}
	}
	return out
}

func stripPort(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if i := strings.LastIndexByte(host, ':'); i >= 0 && !strings.Contains(host[i:], "]") {
		host = host[:i]
	}
	return host
}

// apkSource returns the decompiled Java for one class (jadx required).
func (s *Server) apkSource(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	class := c.Query("class")
	if class == "" {
		badRequest(c, "query parameter 'class' is required")
		return
	}
	src, err := s.apk.Source(c.Request.Context(), id, class)
	if err != nil {
		s.failAPK(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"class": class, "source": src})
}
