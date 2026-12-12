// Package server exposes the REST and WebSocket API. Handlers only parse
// input, call services and map errors; business logic lives elsewhere.
package server

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.uber.org/zap"

	"wsw/internal/aiassist"
	"wsw/internal/apk"
	"wsw/internal/config"
	"wsw/internal/endpoint"
	"wsw/internal/event"
	"wsw/internal/history"
	"wsw/internal/intruder"
	"wsw/internal/middleware"
	"wsw/internal/netmap"
	"wsw/internal/pcap"
	"wsw/internal/project"
	"wsw/internal/proxy"
	"wsw/internal/repeater"
	"wsw/internal/report"
	"wsw/internal/scan"
	"wsw/internal/spider"
	"wsw/internal/subdomain"
	"wsw/internal/testbench"
	"wsw/internal/wordlist"
)

type Server struct {
	cfg        config.Config
	log        *zap.Logger
	pool       *pgxpool.Pool
	projects   *project.Service
	scans      *scan.Manager
	endpoints  *endpoint.Service
	bus        *event.Bus
	ca         *proxy.CA
	wordlists  *wordlist.Service
	px         *proxy.Proxy
	history    *history.Service
	repeater   *repeater.Service
	report     *report.Service
	intruder   *intruder.Service
	testbench  *testbench.Service
	apk        *apk.Service
	pcap       *pcap.Service
	netmap     *netmap.Service
	subdomains *subdomain.Service
	ai         *aiassist.Service
}

// Deps groups the services the HTTP layer uses.
type Deps struct {
	Pool       *pgxpool.Pool
	Projects   *project.Service
	Scans      *scan.Manager
	Endpoints  *endpoint.Service
	Bus        *event.Bus
	CA         *proxy.CA
	Wordlists  *wordlist.Service
	Proxy      *proxy.Proxy
	History    *history.Service
	Repeater   *repeater.Service
	Report     *report.Service
	Intruder   *intruder.Service
	Testbench  *testbench.Service
	APK        *apk.Service
	PCAP       *pcap.Service
	NetMap     *netmap.Service
	Subdomains *subdomain.Service
	AI         *aiassist.Service
}

func New(cfg config.Config, log *zap.Logger, d Deps) *Server {
	return &Server{cfg: cfg, log: log, pool: d.Pool, projects: d.Projects, scans: d.Scans, endpoints: d.Endpoints, bus: d.Bus,
		ca: d.CA, wordlists: d.Wordlists, px: d.Proxy, history: d.History, repeater: d.Repeater, report: d.Report, intruder: d.Intruder, testbench: d.Testbench, apk: d.APK, pcap: d.PCAP, netmap: d.NetMap, subdomains: d.Subdomains, ai: d.AI}
}

// Handler builds the HTTP router.
func (s *Server) Handler() http.Handler {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(gin.Recovery(), middleware.Logger(s.log), middleware.SecurityHeaders(), middleware.CORS(s.cfg.Server.AllowedOrigins))

	r.GET("/api/v1/health", s.health)
	// WebSocket authenticates inside the handshake handler.
	r.GET("/api/v1/ws", s.websocket)

	api := r.Group("/api/v1", middleware.BearerAuth(s.cfg.Auth.Token))
	api.GET("/config/spider-defaults", s.spiderDefaults)

	api.POST("/projects", s.createProject)
	api.GET("/projects", s.listProjects)
	api.GET("/projects/:id", s.getProject)
	api.DELETE("/projects/:id", s.deleteProject)
	api.POST("/projects/:id/scans", s.startScan)
	api.GET("/projects/:id/scans", s.listScans)
	api.POST("/projects/:id/scans/batch", s.startBatch)
	api.GET("/projects/:id/targets", s.listTargets)
	api.GET("/projects/:id/endpoints", s.listEndpoints)
	api.GET("/projects/:id/endpoints/export", s.exportEndpoints)
	api.GET("/projects/:id/facets", s.facets)

	api.GET("/scans/:id", s.getScan)
	api.POST("/scans/:id/pause", s.pauseScan)
	api.POST("/scans/:id/resume", s.resumeScan)
	api.POST("/scans/:id/stop", s.stopScan)
	api.GET("/scans/:id/statistics", s.scanStatistics)
	api.GET("/scans/:id/events", s.scanEvents)

	api.GET("/endpoints/:id", s.getEndpoint)
	api.GET("/endpoints/:id/observations", s.endpointObservations)
	api.GET("/endpoints/:id/sources", s.endpointSources)
	api.PATCH("/endpoints/:id/classification", s.overrideClassification)

	// Proxy: CA, listener control, interception, history and replay.
	px := api.Group("/proxy")
	px.GET("/status", s.proxyStatus)
	px.GET("/ca", s.caInfo)
	px.POST("/ca", s.caGenerate)
	px.GET("/ca/certificate", s.caCertificate)
	px.POST("/start", s.proxyStart)
	px.POST("/stop", s.proxyStop)
	px.PUT("/settings", s.proxySettings)
	px.POST("/interception", s.proxySettings) // alias from the original API design
	px.GET("/intercepts", s.listIntercepts)
	px.POST("/intercepts/:id", s.resolveIntercept)
	px.GET("/history", s.listHistory)
	px.DELETE("/history", s.clearHistory)
	px.GET("/hosts", s.historyHosts)
	px.GET("/history/:id", s.getHistory)
	px.POST("/history/:id/replay", s.replayHistory)
	api.GET("/projects/:id/proxy/rules", s.listProxyRules)
	api.PUT("/projects/:id/proxy/rules", s.saveProxyRules)

	api.GET("/projects/:id/repeater", s.listRepeaterTabs)
	api.POST("/projects/:id/repeater", s.createRepeaterTab)
	api.PATCH("/repeater/:id", s.updateRepeaterTab)
	api.DELETE("/repeater/:id", s.deleteRepeaterTab)
	api.POST("/repeater/:id/send", s.sendRepeater)
	api.GET("/repeater/:id/runs", s.listRepeaterRuns)
	api.GET("/repeater-runs/:id", s.getRepeaterRun)
	api.GET("/endpoints/:id/raw-request", s.endpointRawRequest)

	api.GET("/projects/:id/intruder", s.listIntruder)
	api.POST("/projects/:id/intruder", s.createIntruder)
	api.GET("/intruder/:id", s.getIntruder)
	api.PATCH("/intruder/:id", s.updateIntruder)
	api.DELETE("/intruder/:id", s.deleteIntruder)
	api.POST("/intruder/:id/duplicate", s.duplicateIntruder)
	api.GET("/intruder/:id/preview", s.previewIntruder)
	api.POST("/intruder/:id/start", s.startIntruder)
	api.POST("/intruder/:id/pause", s.pauseIntruder)
	api.POST("/intruder/:id/resume", s.resumeIntruder)
	api.POST("/intruder/:id/stop", s.stopIntruder)
	api.GET("/intruder/:id/results", s.intruderResults)
	api.GET("/intruder/:id/results/:idx", s.intruderResult)
	api.GET("/intruder/:id/export", s.exportIntruder)
	api.POST("/intruder-payload-file", s.uploadIntruderPayloadFile)

	api.GET("/projects/:id/testbench", s.listTestItems)
	api.POST("/projects/:id/testbench", s.createTestItem)
	api.PATCH("/testbench/:id", s.updateTestItem)
	api.DELETE("/testbench/:id", s.deleteTestItem)

	api.POST("/jwt/crack", s.crackJWT)

	api.GET("/projects/:id/apk", s.listAPK)
	api.POST("/projects/:id/apk", s.uploadAPK)
	api.GET("/apk/:id", s.getAPK)
	api.DELETE("/apk/:id", s.deleteAPK)
	api.GET("/apk/:id/source", s.apkSource)
	api.GET("/apk/:id/correlation", s.apkCorrelation)

	api.GET("/projects/:id/pcap", s.listPcap)
	api.POST("/projects/:id/pcap", s.uploadPcap)
	api.GET("/pcap/:id", s.getPcap)
	api.DELETE("/pcap/:id", s.deletePcap)
	api.GET("/pcap/:id/traffic", s.pcapTraffic)
	api.GET("/pcap/:id/packets/:frame", s.pcapPacket)
	api.GET("/pcap/:id/flows/:flow/stream", s.pcapStream)
	api.POST("/pcap/:id/export", s.pcapExport)
	api.GET("/capture/interfaces", s.liveEnv)
	api.GET("/projects/:id/capture", s.listLive)
	api.POST("/projects/:id/capture", s.startLive)
	api.GET("/capture/:id", s.getLive)
	api.POST("/capture/:id/stop", s.stopLive)
	api.POST("/capture/:id/snapshot", s.snapshotLive)
	api.DELETE("/capture/:id", s.discardLive)

	api.GET("/netmap/defaults", s.netmapDefaults)
	api.GET("/projects/:id/netmap", s.listNetmap)
	api.POST("/projects/:id/netmap", s.startNetmap)
	api.GET("/netmap/:id", s.getNetmap)
	api.POST("/netmap/:id/stop", s.stopNetmap)
	api.DELETE("/netmap/:id", s.deleteNetmap)

	api.GET("/projects/:id/subdomains", s.listSubdomains)
	api.POST("/projects/:id/subdomains", s.startSubdomains)
	api.GET("/subdomains/:id", s.getSubdomains)
	api.POST("/subdomains/:id/stop", s.stopSubdomains)
	api.DELETE("/subdomains/:id", s.deleteSubdomains)

	api.GET("/ai/providers", s.aiProviders)
	api.POST("/ai/chat", s.aiChat)

	api.GET("/report/vuln-types", s.vulnTypes)
	api.GET("/projects/:id/findings", s.listFindings)
	api.POST("/projects/:id/findings", s.createFinding)
	api.GET("/findings/:id", s.getFinding)
	api.PATCH("/findings/:id", s.updateFinding)
	api.DELETE("/findings/:id", s.deleteFinding)
	api.POST("/findings/:id/evidence", s.addEvidence)
	api.GET("/projects/:id/report-settings", s.getReportSettings)
	api.PUT("/projects/:id/report-settings", s.saveReportSettings)
	api.GET("/projects/:id/report", s.generateReport)

	api.GET("/wordlists", s.listWordlists)
	api.POST("/wordlists", s.createWordlist)
	api.GET("/wordlists/:id", s.getWordlist)
	api.DELETE("/wordlists/:id", s.deleteWordlist)

	r.NoRoute(s.static())
	return r
}

func (s *Server) health(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 2e9)
	defer cancel()
	dbOK := s.pool.Ping(ctx) == nil
	status := http.StatusOK
	if !dbOK {
		status = http.StatusServiceUnavailable
	}
	c.JSON(status, gin.H{"status": map[bool]string{true: "ok", false: "degraded"}[dbOK], "database": dbOK})
}

func (s *Server) spiderDefaults(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"defaults":               spider.DefaultConfig(),
		"allow_private_networks": s.cfg.Spider.AllowPrivateNetworks,
		"require_project_scope":  s.cfg.Spider.RequireProjectScope,
		"limits": gin.H{"workers": spider.MaxWorkersLimit, "max_urls": spider.MaxURLsLimit,
			"max_depth": spider.MaxDepthLimit, "requests_per_second": spider.MaxRPSLimit},
	})
}

// static serves the built frontend (single-container deployments) with an
// SPA fallback to index.html.
func (s *Server) static() gin.HandlerFunc {
	dir := s.cfg.Server.StaticDir
	return func(c *gin.Context) {
		if dir == "" || strings.HasPrefix(c.Request.URL.Path, "/api/") || c.Request.Method != http.MethodGet {
			c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
			return
		}
		clean := filepath.Clean("/" + c.Request.URL.Path)
		p := filepath.Join(dir, clean)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			c.File(p)
			return
		}
		c.File(filepath.Join(dir, "index.html"))
	}
}

// fail maps service errors to HTTP responses.
func (s *Server) fail(c *gin.Context, err error) {
	var status int
	switch {
	case errors.Is(err, project.ErrNotFound), errors.Is(err, scan.ErrNotFound), errors.Is(err, endpoint.ErrNotFound):
		status = http.StatusNotFound
	case errors.Is(err, project.ErrInvalid), errors.Is(err, endpoint.ErrInvalidOverride), errors.Is(err, scan.ErrInvalidTargets):
		status = http.StatusBadRequest
	case errors.Is(err, history.ErrNotReplayable):
		status = http.StatusConflict
	case errors.Is(err, wordlist.ErrNotFound):
		status = http.StatusNotFound
	case errors.Is(err, wordlist.ErrInvalid):
		status = http.StatusBadRequest
	case errors.Is(err, report.ErrNotFound):
		status = http.StatusNotFound
	case errors.Is(err, report.ErrInvalid):
		status = http.StatusBadRequest
	case errors.Is(err, repeater.ErrNotFound), errors.Is(err, repeater.ErrRunNotFound):
		status = http.StatusNotFound
	case errors.Is(err, intruder.ErrNotFound), errors.Is(err, intruder.ErrResultNotFound):
		status = http.StatusNotFound
	case errors.Is(err, repeater.ErrInvalid), errors.Is(err, repeater.ErrTooManyTabs), errors.Is(err, endpoint.ErrNotSendable), errors.Is(err, ErrNotEditable):
		status = http.StatusBadRequest
	case errors.Is(err, history.ErrNotFound), errors.Is(err, proxy.ErrPendingNotFound):
		status = http.StatusNotFound
	case errors.Is(err, proxy.ErrBadAction), errors.Is(err, proxy.ErrNoProject):
		status = http.StatusBadRequest
	case errors.Is(err, proxy.ErrCAExists), errors.Is(err, proxy.ErrCAMissing), errors.Is(err, proxy.ErrRunning), errors.Is(err, proxy.ErrNotRunning):
		status = http.StatusConflict
	case errors.Is(err, scan.ErrNotActive):
		status = http.StatusConflict
	case errors.Is(err, scan.ErrTooManyScans):
		status = http.StatusTooManyRequests
	case errors.Is(err, scan.ErrNoScope), errors.Is(err, spider.ErrBlockedDestination), errors.Is(err, spider.ErrOutOfScope):
		status = http.StatusUnprocessableEntity
	default:
		s.log.Error("request failed", zap.String("path", c.FullPath()), zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal error"})
		return
	}
	c.JSON(status, gin.H{"error": err.Error()})
}

func badRequest(c *gin.Context, msg string) {
	c.JSON(http.StatusBadRequest, gin.H{"error": msg})
}
