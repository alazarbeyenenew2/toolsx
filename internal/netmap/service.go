package netmap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.uber.org/zap"

	"wsw/internal/event"
	"wsw/internal/spider"
)

// Event types published while a scan runs.
const (
	EventProgress = "netmap.progress"
	EventHost     = "netmap.host"
	EventStatus   = "netmap.status"
)

// Scan statuses.
const (
	StatusRunning     = "running"
	StatusCompleted   = "completed"
	StatusStopped     = "stopped"
	StatusFailed      = "failed"
	StatusInterrupted = "interrupted"
)

// Options control one scan. Zero values are replaced by defaults.
type Options struct {
	Ports       string `json:"ports"`
	Discovery   *bool  `json:"discovery,omitempty"`
	Banners     *bool  `json:"banners,omitempty"`
	ReverseDNS  *bool  `json:"reverse_dns,omitempty"`
	Concurrency int    `json:"concurrency"`
	TimeoutMS   int    `json:"timeout_ms"`
}

func boolOr(b *bool, d bool) bool {
	if b == nil {
		return d
	}
	return *b
}

func ptr(b bool) *bool { return &b }

func (o *Options) normalize() error {
	if o.Ports == "" {
		o.Ports = "top100"
	}
	o.Discovery = ptr(boolOr(o.Discovery, true))
	o.Banners = ptr(boolOr(o.Banners, true))
	o.ReverseDNS = ptr(boolOr(o.ReverseDNS, true))
	if o.Concurrency == 0 {
		o.Concurrency = 200
	}
	if o.TimeoutMS == 0 {
		o.TimeoutMS = 1000
	}
	if o.Concurrency < 1 || o.Concurrency > MaxConcurrency {
		return invalid("concurrency must be 1–%d", MaxConcurrency)
	}
	if o.TimeoutMS < 100 || time.Duration(o.TimeoutMS)*time.Millisecond > MaxTimeout {
		return invalid("timeout must be 100–%d ms", MaxTimeout.Milliseconds())
	}
	return nil
}

// StartRequest is the body of a new scan.
type StartRequest struct {
	Name    string  `json:"name"`
	Targets string  `json:"targets"`
	Options Options `json:"options"`
}

// Scan is one network mapping run.
type Scan struct {
	ID         uuid.UUID  `json:"id"`
	ProjectID  uuid.UUID  `json:"project_id"`
	Name       string     `json:"name"`
	Targets    string     `json:"targets"`
	Options    Options    `json:"options"`
	Status     string     `json:"status"`
	TotalHosts int        `json:"total_hosts"`
	DoneHosts  int        `json:"done_hosts"`
	UpHosts    int        `json:"up_hosts"`
	OpenPorts  int        `json:"open_ports"`
	Error      string     `json:"error,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	Hosts      []Host     `json:"hosts,omitempty"`
}

// Host is a live host and its open ports.
type Host struct {
	IP        string    `json:"ip"`
	Hostname  string    `json:"hostname,omitempty"`
	LatencyMS float64   `json:"latency_ms"`
	Ports     []Port    `json:"ports"`
	FoundAt   time.Time `json:"found_at"`
}

// Config holds server-side policy.
type Config struct {
	AllowPrivateNetworks bool
	MaxConcurrentScans   int
}

// Publisher receives live events.
type Publisher interface{ Publish(event.Event) }

// Service runs scans and stores their results.
type Service struct {
	pool     *pgxpool.Pool
	bus      Publisher
	log      *zap.Logger
	cfg      Config
	resolver Resolver
	dial     dialFunc

	mu      sync.Mutex
	running map[uuid.UUID]context.CancelFunc
	wg      sync.WaitGroup
}

func NewService(pool *pgxpool.Pool, bus Publisher, log *zap.Logger, cfg Config) *Service {
	if cfg.MaxConcurrentScans <= 0 {
		cfg.MaxConcurrentScans = 2
	}
	guard := spider.NetGuard{AllowPrivate: cfg.AllowPrivateNetworks}
	d := &net.Dialer{Control: guard.Control}
	return &Service{pool: pool, bus: bus, log: log, cfg: cfg, resolver: net.DefaultResolver,
		dial: d.DialContext, running: map[uuid.UUID]context.CancelFunc{}}
}

// Policy reports the server's network policy for the UI.
func (s *Service) Policy() Config { return s.cfg }

// RecoverInterrupted marks scans left running by a previous process.
func (s *Service) RecoverInterrupted(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `UPDATE netmap_scans SET status=$1, finished_at=now(), error='server restarted during the scan'
		WHERE status=$2`, StatusInterrupted, StatusRunning)
	return err
}

// Start validates the request, stores the scan and runs it in the background.
func (s *Service) Start(ctx context.Context, projectID uuid.UUID, req StartRequest) (Scan, error) {
	if err := req.Options.normalize(); err != nil {
		return Scan{}, err
	}
	ports, err := ParsePorts(req.Options.Ports)
	if err != nil {
		return Scan{}, err
	}
	targets, err := ParseTargets(ctx, req.Targets, s.resolver)
	if err != nil {
		return Scan{}, err
	}
	if len(targets)*len(ports) > MaxProbes {
		return Scan{}, invalid("%d hosts × %d ports is more than %d probes; narrow the targets or ports", len(targets), len(ports), MaxProbes)
	}
	if err := s.checkPolicy(targets); err != nil {
		return Scan{}, err
	}

	s.mu.Lock()
	if len(s.running) >= s.cfg.MaxConcurrentScans {
		s.mu.Unlock()
		return Scan{}, fmt.Errorf("%w (max %d at a time)", ErrTooMany, s.cfg.MaxConcurrentScans)
	}
	now := time.Now().UTC()
	sc := Scan{ID: uuid.New(), ProjectID: projectID, Name: strings.TrimSpace(req.Name), Targets: strings.TrimSpace(req.Targets),
		Options: req.Options, Status: StatusRunning, TotalHosts: len(targets), CreatedAt: now, StartedAt: &now}
	if sc.Name == "" {
		sc.Name = summarize(sc.Targets)
	}
	opts, _ := json.Marshal(sc.Options)
	if _, err := s.pool.Exec(ctx, `INSERT INTO netmap_scans (id, project_id, name, targets, options, status, total_hosts, created_at, started_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, sc.ID, projectID, sc.Name, sc.Targets, opts, sc.Status, sc.TotalHosts, now, now); err != nil {
		s.mu.Unlock()
		return Scan{}, err
	}
	runCtx, cancel := context.WithCancel(context.Background())
	s.running[sc.ID] = cancel
	s.wg.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.wg.Done()
		s.run(runCtx, sc, targets, ports)
	}()
	return sc, nil
}

func summarize(t string) string {
	parts := splitSpec(t)
	if len(parts) <= 2 {
		return strings.Join(parts, ", ")
	}
	return fmt.Sprintf("%s, %s +%d more", parts[0], parts[1], len(parts)-2)
}

// checkPolicy applies the destination guard. Network mapping does not use
// the project scope: targets are whatever the user enters.
func (s *Service) checkPolicy(targets []Target) error {
	guard := spider.NetGuard{AllowPrivate: s.cfg.AllowPrivateNetworks}
	for _, t := range targets {
		if err := guard.CheckIP(t.IP); err != nil {
			return err
		}
	}
	return nil
}

type progress struct {
	done, up, open atomic.Int64
}

func (s *Service) publish(sc Scan, typ string, data any) {
	if s.bus != nil {
		s.bus.Publish(event.Event{Type: typ, ScanID: sc.ID.String(), ProjectID: sc.ProjectID.String(), Data: data})
	}
}

func (s *Service) run(ctx context.Context, sc Scan, targets []Target, ports []int) {
	timeout := time.Duration(sc.Options.TimeoutMS) * time.Millisecond
	sem := make(chan struct{}, sc.Options.Concurrency)
	var pr progress

	snapshot := func() map[string]any {
		return map[string]any{"scan_id": sc.ID.String(), "total": sc.TotalHosts, "done": pr.done.Load(), "up": pr.up.Load(), "open_ports": pr.open.Load()}
	}
	flush := func(c context.Context) {
		_, err := s.pool.Exec(c, `UPDATE netmap_scans SET done_hosts=$2, up_hosts=$3, open_ports=$4 WHERE id=$1`,
			sc.ID, pr.done.Load(), pr.up.Load(), pr.open.Load())
		if err != nil {
			s.log.Warn("netmap: progress update", zap.Error(err))
		}
	}
	s.publish(sc, EventStatus, map[string]any{"scan_id": sc.ID.String(), "status": StatusRunning})

	stopTicker := make(chan struct{})
	tickerDone := make(chan struct{})
	go func() {
		defer close(tickerDone)
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-stopTicker:
				return
			case <-t.C:
				flush(context.Background())
				s.publish(sc, EventProgress, snapshot())
			}
		}
	}()

	hostWorkers := sc.Options.Concurrency / 4
	if hostWorkers < 1 {
		hostWorkers = 1
	}
	if hostWorkers > 64 {
		hostWorkers = 64
	}
	jobs := make(chan Target)
	var wg sync.WaitGroup
	for i := 0; i < hostWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range jobs {
				h, ok := s.scanHost(ctx, sc.Options, t, ports, timeout, sem)
				if ok && ctx.Err() == nil {
					if err := s.saveHost(context.Background(), sc.ID, h); err != nil {
						s.log.Warn("netmap: save host", zap.Error(err))
					}
					pr.up.Add(1)
					pr.open.Add(int64(len(h.Ports)))
					s.publish(sc, EventHost, map[string]any{"scan_id": sc.ID.String(), "host": h})
				}
				if ctx.Err() == nil {
					pr.done.Add(1)
				}
			}
		}()
	}
feed:
	for _, t := range targets {
		select {
		case jobs <- t:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	close(stopTicker)
	<-tickerDone

	status := StatusCompleted
	if ctx.Err() != nil {
		status = StatusStopped
	}
	flush(context.Background())
	if _, err := s.pool.Exec(context.Background(), `UPDATE netmap_scans SET status=$2, finished_at=now() WHERE id=$1`, sc.ID, status); err != nil {
		s.log.Warn("netmap: finish", zap.Error(err))
	}
	s.mu.Lock()
	if cancel, ok := s.running[sc.ID]; ok {
		cancel()
		delete(s.running, sc.ID)
	}
	s.mu.Unlock()
	data := snapshot()
	data["status"] = status
	s.publish(sc, EventStatus, data)
}

// scanHost discovers whether t is up and scans its ports. ok is false when
// the host never answered.
func (s *Service) scanHost(ctx context.Context, o Options, t Target, ports []int, timeout time.Duration, sem chan struct{}) (Host, bool) {
	h := Host{IP: t.IP.String(), Hostname: t.Name}
	var (
		mu     sync.Mutex
		alive  bool
		minRTT time.Duration
		open   []Port
	)
	answered := func(rtt time.Duration) {
		mu.Lock()
		if !alive || rtt < minRTT {
			minRTT = rtt
		}
		alive = true
		mu.Unlock()
	}
	isAlive := func() bool { mu.Lock(); defer mu.Unlock(); return alive }

	probe := func(port int, grabBanner bool, wg *sync.WaitGroup) {
		defer wg.Done()
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return
		}
		conn, res, rtt := connect(ctx, s.dial, t.IP, port, timeout)
		<-sem
		switch res {
		case probeClosed:
			answered(rtt)
		case probeOpen:
			answered(rtt)
			var p Port
			if grabBanner {
				select {
				case sem <- struct{}{}:
					p = grab(ctx, s.dial, conn, t.IP, port, timeout)
					<-sem
				case <-ctx.Done():
					conn.Close()
					return
				}
			} else {
				conn.Close()
				p = Port{Port: port, Service: guess(port)}
			}
			mu.Lock()
			open = append(open, p)
			mu.Unlock()
		}
	}

	if *o.Discovery {
		// Probe a few common ports; any answer (even a refusal) means up.
		var wg sync.WaitGroup
		for _, p := range discoveryPorts {
			wg.Add(1)
			go probe(p, false, &wg)
		}
		wg.Wait()
		if !isAlive() || ctx.Err() != nil {
			return h, false
		}
		open = nil // rescanned below with banners when requested
	}
	var wg sync.WaitGroup
	for _, p := range ports {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go probe(p, *o.Banners, &wg)
	}
	wg.Wait()
	if ctx.Err() != nil {
		return h, false
	}
	if !*o.Discovery && len(open) == 0 {
		return h, false // without discovery only hosts with open ports are reported
	}
	if !alive {
		return h, false
	}
	sort.Slice(open, func(i, j int) bool { return open[i].Port < open[j].Port })
	if open == nil {
		open = []Port{}
	}
	h.Ports = open
	h.LatencyMS = float64(minRTT.Microseconds()) / 1000
	h.FoundAt = time.Now().UTC()
	if *o.ReverseDNS {
		lctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		names, _ := net.DefaultResolver.LookupAddr(lctx, h.IP)
		cancel()
		if len(names) > 0 {
			ptr := strings.TrimSuffix(names[0], ".")
			if h.Hostname == "" {
				h.Hostname = ptr
			}
		}
	}
	return h, true
}

func (s *Service) saveHost(ctx context.Context, scanID uuid.UUID, h Host) error {
	ports, _ := json.Marshal(h.Ports)
	_, err := s.pool.Exec(ctx, `INSERT INTO netmap_hosts (scan_id, ip, hostname, latency_ms, ports, found_at) VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (scan_id, ip) DO UPDATE SET hostname=EXCLUDED.hostname, latency_ms=EXCLUDED.latency_ms, ports=EXCLUDED.ports`,
		scanID, h.IP, h.Hostname, h.LatencyMS, ports, h.FoundAt)
	return err
}

// Stop cancels a running scan.
func (s *Service) Stop(id uuid.UUID) error {
	s.mu.Lock()
	cancel, ok := s.running[id]
	s.mu.Unlock()
	if !ok {
		return ErrNotRunning
	}
	cancel()
	return nil
}

// Shutdown stops every scan and waits for them to record their state.
func (s *Service) Shutdown(ctx context.Context) {
	s.mu.Lock()
	for _, c := range s.running {
		c()
	}
	s.mu.Unlock()
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

const scanCols = `id, project_id, name, targets, options, status, total_hosts, done_hosts, up_hosts, open_ports, error, created_at, started_at, finished_at`

func scanRow(r pgx.Row) (Scan, error) {
	var sc Scan
	var opts []byte
	err := r.Scan(&sc.ID, &sc.ProjectID, &sc.Name, &sc.Targets, &opts, &sc.Status, &sc.TotalHosts, &sc.DoneHosts, &sc.UpHosts,
		&sc.OpenPorts, &sc.Error, &sc.CreatedAt, &sc.StartedAt, &sc.FinishedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return sc, ErrNotFound
	}
	if err != nil {
		return sc, err
	}
	_ = json.Unmarshal(opts, &sc.Options)
	return sc, nil
}

// List returns a project's scans, newest first.
func (s *Service) List(ctx context.Context, projectID uuid.UUID) ([]Scan, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+scanCols+` FROM netmap_scans WHERE project_id=$1 ORDER BY created_at DESC LIMIT 200`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Scan{}
	for rows.Next() {
		sc, err := scanRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

// Get returns a scan with its hosts.
func (s *Service) Get(ctx context.Context, id uuid.UUID) (Scan, error) {
	sc, err := scanRow(s.pool.QueryRow(ctx, `SELECT `+scanCols+` FROM netmap_scans WHERE id=$1`, id))
	if err != nil {
		return sc, err
	}
	rows, err := s.pool.Query(ctx, `SELECT ip, hostname, latency_ms, ports, found_at FROM netmap_hosts WHERE scan_id=$1`, id)
	if err != nil {
		return sc, err
	}
	defer rows.Close()
	sc.Hosts = []Host{}
	for rows.Next() {
		var h Host
		var ports []byte
		if err := rows.Scan(&h.IP, &h.Hostname, &h.LatencyMS, &ports, &h.FoundAt); err != nil {
			return sc, err
		}
		_ = json.Unmarshal(ports, &h.Ports)
		if h.Ports == nil {
			h.Ports = []Port{}
		}
		sc.Hosts = append(sc.Hosts, h)
	}
	sort.Slice(sc.Hosts, func(i, j int) bool {
		a, _ := netip.ParseAddr(sc.Hosts[i].IP)
		b, _ := netip.ParseAddr(sc.Hosts[j].IP)
		return a.Less(b)
	})
	return sc, rows.Err()
}

// Delete stops (if needed) and removes a scan.
func (s *Service) Delete(ctx context.Context, id uuid.UUID) error {
	_ = s.Stop(id)
	tag, err := s.pool.Exec(ctx, `DELETE FROM netmap_scans WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
