// Command api runs the ToolsX API server.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"wsw/internal/aiassist"
	"wsw/internal/apk"
	"wsw/internal/config"
	"wsw/internal/endpoint"
	"wsw/internal/event"
	"wsw/internal/history"
	"wsw/internal/intruder"
	"wsw/internal/netmap"
	"wsw/internal/pcap"
	"wsw/internal/project"
	"wsw/internal/proxy"
	"wsw/internal/repeater"
	"wsw/internal/report"
	"wsw/internal/scan"
	"wsw/internal/server"
	"wsw/internal/storage"
	"wsw/internal/subdomain"
	"wsw/internal/testbench"
	"wsw/internal/wordlist"
)

func main() {
	cfgFile := flag.String("config", "", "optional YAML config file")
	flag.Parse()
	if err := run(*cfgFile); err != nil {
		fmt.Fprintln(os.Stderr, "fatal:", err)
		os.Exit(1)
	}
}

func run(cfgFile string) error {
	cfg, err := config.Load(cfgFile)
	if err != nil {
		return err
	}
	log, err := newLogger(cfg)
	if err != nil {
		return err
	}
	defer log.Sync()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := storage.Migrate(cfg.Database.URL); err != nil {
		return err
	}
	pool, err := storage.Connect(ctx, cfg.Database.URL)
	if err != nil {
		return err
	}
	defer pool.Close()

	ca, err := proxy.OpenCA(cfg.Proxy.CADir)
	if err != nil {
		return fmt.Errorf("open proxy CA: %w", err)
	}
	wordlists := wordlist.NewService(pool)

	bus := event.NewBus()
	projects := project.NewService(pool)
	projects.SetLogger(log)
	if err := projects.PurgeDeleted(ctx); err != nil {
		return err
	}
	endpoints := endpoint.NewService(pool)
	scans := scan.NewManager(pool, projects, wordlists, bus, log, scan.Options{
		MaxConcurrentScans:   cfg.Spider.MaxConcurrentScans,
		RequireProjectScope:  cfg.Spider.RequireProjectScope,
		AllowPrivateNetworks: cfg.Spider.AllowPrivateNetworks,
	})
	if err := scans.RecoverInterrupted(ctx); err != nil {
		return err
	}

	hist := history.NewService(pool)
	px := proxy.New(proxy.Options{
		CA: ca, Recorder: hist, Inventory: storage.NewProxyInventory(pool), Publisher: bus, Log: log,
		AllowPrivateNetworks: cfg.Spider.AllowPrivateNetworks,
		SelfPorts:            []int{portOf(cfg.Server.Addr), portOf(cfg.Proxy.Addr)},
		BodyRetention:        cfg.Proxy.BodyRetention,
		Scope:                proxyScope(projects, scans),
		Rules:                storage.NewProxyRules(pool),
	})
	defer px.Stop(context.Background()) //nolint:errcheck

	rep := repeater.NewService(pool, px, repeater.Sources{
		History:  hist.Request,
		Endpoint: endpoints.RawRequest,
		Intercept: func(id uuid.UUID) (string, error) {
			for _, p := range px.Interceptor().List() {
				if p.ID == id {
					if p.Kind != proxy.KindRequest || !p.Editable {
						return "", server.ErrNotEditable
					}
					return p.Raw, nil
				}
			}
			return "", proxy.ErrPendingNotFound
		},
	})

	findings := report.NewService(pool, report.Sources{
		RepeaterRun: func(ctx context.Context, id uuid.UUID) (uuid.UUID, report.Evidence, string, *uuid.UUID, error) {
			r, pid, err := rep.RunWithProject(ctx, id)
			if err != nil {
				return uuid.Nil, report.Evidence{}, "", nil, err
			}
			var hdr map[string][]string
			_ = json.Unmarshal(r.ResponseHeaders, &hdr)
			body, trunc := "", false
			if r.ResponseBody != nil {
				body, trunc = r.ResponseBody.Data, r.ResponseBody.Truncated
				if r.ResponseBody.Encoding != "text" {
					body = "[binary response body omitted]"
				}
			}
			status := 0
			if r.Status != nil {
				status = int(*r.Status)
			}
			ev := report.ExchangeEvidence("Repeater request and response", "Repeater, "+r.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"),
				r.RawRequest, status, hdr, body, trunc)
			return pid, ev, r.FinalURL, r.EndpointID, nil
		},
		History: func(ctx context.Context, id uuid.UUID) (uuid.UUID, report.Evidence, string, *uuid.UUID, error) {
			d, err := hist.Get(ctx, id)
			if err != nil {
				return uuid.Nil, report.Evidence{}, "", nil, err
			}
			var reqH, respH map[string][]string
			_ = json.Unmarshal(d.RequestHeaders, &reqH)
			_ = json.Unmarshal(d.ResponseHeaders, &respH)
			reqBody := d.RequestBody.Data
			if d.RequestBody.Encoding != "text" {
				reqBody = "[binary request body omitted]"
			}
			raw := proxy.FormatRequest(d.Method, d.URL, reqH, []byte(reqBody))
			body := d.ResponseBody.Data
			if d.ResponseBody.Encoding != "text" {
				body = "[binary response body omitted]"
			}
			status := 0
			if d.Status != nil {
				status = int(*d.Status)
			}
			ev := report.ExchangeEvidence("Captured request and response", "HTTP History, "+d.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"),
				raw, status, respH, body, d.ResponseBody.Truncated)
			return d.ProjectID, ev, d.URL, d.EndpointID, nil
		},
		Endpoint: func(ctx context.Context, id uuid.UUID) (uuid.UUID, string, error) {
			d, err := endpoints.Get(ctx, id)
			if err != nil {
				return uuid.Nil, "", err
			}
			return d.Endpoint.ProjectID, d.Endpoint.Method + " " + d.Endpoint.URL, nil
		},
	})

	// Shared source resolvers, reused by Intruder and Testbench.
	repeaterRaw := func(ctx context.Context, id uuid.UUID) (uuid.UUID, string, error) {
		r, pid, err := rep.RunWithProject(ctx, id)
		if err != nil {
			return uuid.Nil, "", err
		}
		return pid, r.RawRequest, nil
	}
	interceptRaw := func(id uuid.UUID) (string, error) {
		for _, p := range px.Interceptor().List() {
			if p.ID == id {
				if p.Kind != proxy.KindRequest || !p.Editable {
					return "", server.ErrNotEditable
				}
				return p.Raw, nil
			}
		}
		return "", proxy.ErrPendingNotFound
	}
	intr := intruder.NewService(pool, px,
		func(ctx context.Context, id uuid.UUID) ([]string, error) {
			_, entries, err := wordlists.Entries(ctx, id)
			return entries, err
		},
		intruder.Sources{
			History:     hist.Request,
			Endpoint:    endpoints.RawRequest,
			RepeaterRun: repeaterRaw,
			Intercept:   interceptRaw,
		}, bus, log)
	if err := intr.RecoverInterrupted(context.Background()); err != nil {
		log.Warn("intruder: recover interrupted", zap.Error(err))
	}

	tb := testbench.NewService(pool, testbench.Sources{
		History:     hist.Request,
		Endpoint:    endpoints.RawRequest,
		RepeaterRun: repeaterRaw,
		Intercept:   interceptRaw,
	})

	apkSvc := apk.NewService(pool, cfg.APK.DataDir, cfg.APK.JadxPath)
	pcapSvc := pcap.NewService(pool, cfg.PCAP.DataDir)
	pcapSvc.SetLiveCapture(cfg.PCAP.LiveCapture)
	defer pcapSvc.CloseLive()

	nm := netmap.NewService(pool, bus, log, netmap.Config{
		AllowPrivateNetworks: cfg.NetMap.AllowPrivateNetworks,
		MaxConcurrentScans:   cfg.NetMap.MaxConcurrentScans,
	})
	if err := nm.RecoverInterrupted(ctx); err != nil {
		log.Warn("netmap: recover interrupted", zap.Error(err))
	}
	subs := subdomain.NewService(pool, bus, log, func(ctx context.Context, id uuid.UUID) ([]string, error) {
		_, entries, err := wordlists.Entries(ctx, id)
		return entries, err
	})
	if err := subs.RecoverInterrupted(ctx); err != nil {
		log.Warn("subdomain: recover interrupted", zap.Error(err))
	}

	srv := &http.Server{
		Addr: cfg.Server.Addr,
		Handler: server.New(cfg, log, server.Deps{
			Pool: pool, Projects: projects, Scans: scans, Endpoints: endpoints, Bus: bus,
			CA: ca, Wordlists: wordlists, Proxy: px, History: hist, Repeater: rep, Report: findings, Intruder: intr, Testbench: tb, APK: apkSvc, PCAP: pcapSvc, NetMap: nm, Subdomains: subs,
			AI: aiassist.NewService(aiassist.ProvidersFromConfig(cfg), cfg.AI.MaxTokens),
		}).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		log.Info("api listening", zap.String("addr", cfg.Server.Addr),
			zap.Bool("allow_private_networks", cfg.Spider.AllowPrivateNetworks))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case <-ctx.Done():
	case err := <-errCh:
		return err
	}
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	scans.Shutdown(shutdownCtx)
	nm.Shutdown(shutdownCtx)
	subs.Shutdown(shutdownCtx)
	return srv.Shutdown(shutdownCtx)
}

func newLogger(cfg config.Config) (*zap.Logger, error) {
	var zc zap.Config
	if cfg.Log.Development {
		zc = zap.NewDevelopmentConfig()
	} else {
		zc = zap.NewProductionConfig()
	}
	lvl, err := zapcore.ParseLevel(cfg.Log.Level)
	if err != nil {
		return nil, err
	}
	zc.Level = zap.NewAtomicLevelAt(lvl)
	return zc.Build()
}

func portOf(addr string) int {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(p)
	return n
}

// proxyScope builds the proxy's in-scope matcher from the project's scope
// entries plus the hosts of every target scanned in the project.
func proxyScope(projects *project.Service, scans *scan.Manager) proxy.ScopeProvider {
	return func(ctx context.Context, id uuid.UUID) (*proxy.HostMatcher, error) {
		p, err := projects.Get(ctx, id)
		if err != nil {
			return nil, err
		}
		entries := project.AllowedHosts(p.Scopes)
		targets, err := scans.Targets(ctx, id)
		if err != nil {
			return nil, err
		}
		for _, t := range targets {
			if u, err := url.Parse(t.TargetURL); err == nil && u.Host != "" {
				entries = append(entries, u.Host)
			}
		}
		return proxy.NewHostMatcher(entries), nil
	}
}
