package pcap

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// Live capture: listen on a server network interface, write a classic pcap
// as packets arrive, show a rolling tail, and analyse the file on stop (or
// as a snapshot while it keeps running). The native backend is a Linux
// AF_PACKET socket in pure Go; dumpcap / tcpdump are used as fallbacks when
// the API lacks CAP_NET_RAW, on other OSes, or when a BPF capture filter is set.

var (
	ErrLiveDisabled  = errors.New("live capture is disabled on this server (pcap.live_capture=false)")
	ErrLiveNotFound  = errors.New("live capture not found")
	ErrLiveInvalid   = errors.New("invalid live capture request")
	ErrLiveBusy      = errors.New("too many live captures running")
	ErrLiveNoPackets = errors.New("no packets captured yet")
	errNativeUnsup   = errors.New("native capture is not supported on this OS")
)

const (
	maxLiveSessions = 4
	liveTail        = 1000 // packets kept for the rolling view
	liveSnap        = 262144
)

// Iface is a capturable network interface.
type Iface struct {
	Name     string   `json:"name"`
	Index    int      `json:"index"`
	MTU      int      `json:"mtu"`
	MAC      string   `json:"mac,omitempty"`
	Addrs    []string `json:"addrs"`
	Up       bool     `json:"up"`
	Loopback bool     `json:"loopback"`
}

// LiveEnv describes what this server can capture with.
type LiveEnv struct {
	Enabled    bool    `json:"enabled"`
	Interfaces []Iface `json:"interfaces"`
	Native     bool    `json:"native"`   // AF_PACKET usable right now
	Tools      []string `json:"tools"`   // external capture tools found
	Filter     bool    `json:"filter"`   // BPF capture filters available
	Hint       string  `json:"hint,omitempty"`
}

// LiveOptions configures a capture.
type LiveOptions struct {
	Iface      string `json:"iface"`
	Promisc    bool   `json:"promisc"`
	Filter     string `json:"filter"`      // BPF (external tools only)
	MaxPackets int64  `json:"max_packets"` // 0 = unlimited
	MaxSeconds int    `json:"max_seconds"` // 0 = unlimited
	MaxMB      int64  `json:"max_mb"`      // 0 = upload limit
	Name       string `json:"name"`
}

// LivePkt is one row of the rolling tail.
type LivePkt struct {
	Seq int64   `json:"seq"`
	T   float64 `json:"t"`
	Src string  `json:"src"`
	Dst string  `json:"dst"`
	SP  uint16  `json:"sp,omitempty"`
	DP  uint16  `json:"dp,omitempty"`
	P   string  `json:"p"`
	L   int     `json:"l"`
	N   string  `json:"n"`
}

// LiveInfo is the public state of a live capture.
type LiveInfo struct {
	ID        uuid.UUID   `json:"id"`
	ProjectID uuid.UUID   `json:"project_id"`
	Name      string      `json:"name"`
	Options   LiveOptions `json:"options"`
	Backend   string      `json:"backend"`
	Link      string      `json:"link"`
	Status    string      `json:"status"` // running | analyzing | done | error
	Error     string      `json:"error,omitempty"`
	StartedAt time.Time   `json:"started_at"`
	EndedAt   *time.Time  `json:"ended_at,omitempty"`
	Elapsed   float64     `json:"elapsed"`
	Packets   int64       `json:"packets"`
	Bytes     int64       `json:"bytes"`
	FileBytes int64       `json:"file_bytes"`
	CaptureID *uuid.UUID  `json:"capture_id,omitempty"`
	Snapshots []uuid.UUID `json:"snapshots,omitempty"`
	Protocols []ProtoStat `json:"protocols"`
}

// LiveView is LiveInfo plus the tail packets newer than the caller's cursor.
type LiveView struct {
	LiveInfo
	Tail []LivePkt `json:"tail"`
}

// source yields captured frames until closed.
type source interface {
	Link() uint32
	Backend() string
	Read() (Frame, error) // io.EOF once stopped
	Close()
}

type liveSession struct {
	svc  *Service
	path string
	src  source
	done chan struct{}
	stop sync.Once

	mu       sync.Mutex
	info     LiveInfo
	f        *os.File
	w        *bufio.Writer
	written  int64
	tail     []LivePkt
	protos   map[string]*ProtoStat
	t0       int64
	snapN    int
	finished time.Time
	discard  bool
}

func (s *Service) liveDir() string { return filepath.Join(s.dataDir, "live") }

// SetLiveCapture enables or disables live capture.
func (s *Service) SetLiveCapture(on bool) { s.liveOn = on }

// LiveEnvironment lists interfaces and capture backends.
func (s *Service) LiveEnvironment() LiveEnv {
	env := LiveEnv{Enabled: s.liveOn, Interfaces: listIfaces(), Native: nativeProbe() == nil}
	for _, t := range []string{"dumpcap", "tcpdump"} {
		if _, err := exec.LookPath(t); err == nil {
			env.Tools = append(env.Tools, t)
		}
	}
	env.Filter = len(env.Tools) > 0
	if !env.Native && len(env.Tools) == 0 {
		env.Hint = "The API process cannot open raw sockets and no dumpcap/tcpdump was found. Grant it CAP_NET_RAW " +
			"(sudo setcap cap_net_raw,cap_net_admin+eip <api binary>), run it as root, or install Wireshark's dumpcap."
	} else if !env.Native {
		env.Hint = "Native capture needs CAP_NET_RAW; using " + env.Tools[0] + " instead (it must itself have capture permission)."
	}
	return env
}

func listIfaces() []Iface {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := []Iface{{Name: "any", Up: true, Addrs: []string{}}}
	for _, it := range ifs {
		x := Iface{Name: it.Name, Index: it.Index, MTU: it.MTU, MAC: it.HardwareAddr.String(), Up: it.Flags&net.FlagUp != 0,
			Loopback: it.Flags&net.FlagLoopback != 0, Addrs: []string{}}
		if as, err := it.Addrs(); err == nil {
			for _, a := range as {
				x.Addrs = append(x.Addrs, a.String())
			}
		}
		out = append(out, x)
	}
	sort.SliceStable(out[1:], func(i, j int) bool {
		a, b := out[1+i], out[1+j]
		if a.Up != b.Up {
			return a.Up
		}
		if a.Loopback != b.Loopback {
			return !a.Loopback
		}
		return a.Index < b.Index
	})
	return out
}

func validIface(name string) bool {
	if name == "any" {
		return true
	}
	_, err := net.InterfaceByName(name)
	return err == nil
}

func validFilter(f string) bool {
	if len(f) > 1024 || strings.HasPrefix(strings.TrimSpace(f), "-") {
		return false
	}
	for _, r := range f {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// StartLive opens the interface and starts capturing.
func (s *Service) StartLive(projectID uuid.UUID, o LiveOptions) (LiveInfo, error) {
	if !s.liveOn {
		return LiveInfo{}, ErrLiveDisabled
	}
	o.Iface = strings.TrimSpace(o.Iface)
	o.Filter = strings.TrimSpace(o.Filter)
	if o.Iface == "" {
		o.Iface = "any"
	}
	if !validIface(o.Iface) {
		return LiveInfo{}, fmt.Errorf("%w: unknown interface %q", ErrLiveInvalid, o.Iface)
	}
	if !validFilter(o.Filter) {
		return LiveInfo{}, fmt.Errorf("%w: capture filter", ErrLiveInvalid)
	}
	if o.MaxPackets < 0 || o.MaxSeconds < 0 || o.MaxMB < 0 {
		return LiveInfo{}, fmt.Errorf("%w: negative limit", ErrLiveInvalid)
	}
	if o.MaxMB == 0 || o.MaxMB > MaxUploadBytes>>20 {
		o.MaxMB = MaxUploadBytes >> 20
	}
	s.liveMu.Lock()
	running := 0
	for _, l := range s.live {
		if l.status() == "running" {
			running++
		}
	}
	s.liveMu.Unlock()
	if running >= maxLiveSessions {
		return LiveInfo{}, ErrLiveBusy
	}

	src, err := openSource(o)
	if err != nil {
		return LiveInfo{}, err
	}
	if err := os.MkdirAll(s.liveDir(), 0o700); err != nil {
		src.Close()
		return LiveInfo{}, err
	}
	id := uuid.New()
	path := filepath.Join(s.liveDir(), id.String()+".pcap")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600) //nolint:gosec // server-owned path
	if err != nil {
		src.Close()
		return LiveInfo{}, err
	}
	now := time.Now().UTC()
	name := sanitizeName(o.Name)
	if strings.TrimSpace(o.Name) == "" {
		name = fmt.Sprintf("live-%s-%s.pcap", o.Iface, now.Local().Format("20060102-150405"))
	} else if !strings.HasSuffix(strings.ToLower(name), ".pcap") {
		name += ".pcap"
	}
	l := &liveSession{svc: s, path: path, src: src, done: make(chan struct{}), f: f, w: bufio.NewWriterSize(f, 256<<10),
		protos: map[string]*ProtoStat{},
		info: LiveInfo{ID: id, ProjectID: projectID, Name: name, Options: o, Backend: src.Backend(), Link: LinkName(src.Link()),
			Status: "running", StartedAt: now}}
	if err := l.writeHeader(); err != nil {
		src.Close()
		_ = f.Close()
		_ = os.Remove(path)
		return LiveInfo{}, err
	}
	s.liveMu.Lock()
	s.live[id] = l
	s.liveMu.Unlock()
	go l.run()
	if o.MaxSeconds > 0 {
		time.AfterFunc(time.Duration(o.MaxSeconds)*time.Second, func() { l.halt() })
	}
	return l.snapshotInfo(), nil
}

// openSource picks a backend: native AF_PACKET unless a BPF filter is wanted
// or it lacks permission, then dumpcap, then tcpdump.
func openSource(o LiveOptions) (source, error) {
	var errs []string
	if o.Filter == "" {
		src, err := openNative(o.Iface, o.Promisc)
		if err == nil {
			return src, nil
		}
		errs = append(errs, "native: "+err.Error())
	}
	for _, t := range []string{"dumpcap", "tcpdump"} {
		p, err := exec.LookPath(t)
		if err != nil {
			continue
		}
		src, err := openExec(t, p, o)
		if err == nil {
			return src, nil
		}
		errs = append(errs, t+": "+err.Error())
	}
	if len(errs) == 0 {
		errs = append(errs, "BPF capture filters need dumpcap or tcpdump installed")
	}
	return nil, fmt.Errorf("cannot capture on %s (%s). Grant the API CAP_NET_RAW (sudo setcap cap_net_raw,cap_net_admin+eip <api binary>), "+
		"run it as root, or give dumpcap/tcpdump capture permission", o.Iface, strings.Join(errs, "; "))
}

func (l *liveSession) writeHeader() error {
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:], 0xa1b23c4d) // nanosecond pcap
	binary.LittleEndian.PutUint16(hdr[4:], 2)
	binary.LittleEndian.PutUint16(hdr[6:], 4)
	binary.LittleEndian.PutUint32(hdr[16:], liveSnap)
	binary.LittleEndian.PutUint32(hdr[20:], l.src.Link())
	n, err := l.w.Write(hdr)
	l.written += int64(n)
	return err
}

func (l *liveSession) status() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.info.Status
}

func (l *liveSession) halt() { l.stop.Do(l.src.Close) }

func (l *liveSession) run() {
	defer close(l.done)
	rec := make([]byte, 16)
	maxBytes := l.info.Options.MaxMB << 20
	var runErr error
	for {
		fr, err := l.src.Read()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				runErr = err
			}
			break
		}
		data := fr.Data
		if len(data) > liveSnap {
			data = data[:liveSnap]
		}
		l.mu.Lock()
		if l.info.Packets == 0 {
			l.t0 = fr.TS
		}
		binary.LittleEndian.PutUint32(rec[0:], uint32(fr.TS/1e9))
		binary.LittleEndian.PutUint32(rec[4:], uint32(fr.TS%1e9))
		binary.LittleEndian.PutUint32(rec[8:], uint32(len(data)))
		binary.LittleEndian.PutUint32(rec[12:], uint32(fr.OrigLen))
		_, err1 := l.w.Write(rec)
		_, err2 := l.w.Write(data)
		if err1 != nil || err2 != nil {
			l.mu.Unlock()
			runErr = errors.Join(err1, err2)
			break
		}
		l.written += int64(16 + len(data))
		l.info.Packets++
		l.info.Bytes += int64(fr.OrigLen)
		l.observe(fr, data)
		full := (l.info.Options.MaxPackets > 0 && l.info.Packets >= l.info.Options.MaxPackets) || l.written >= maxBytes
		l.mu.Unlock()
		if full {
			l.halt()
		}
	}
	l.halt()
	l.mu.Lock()
	ferr := l.w.Flush()
	if cerr := l.f.Close(); ferr == nil {
		ferr = cerr
	}
	end := time.Now().UTC()
	l.info.EndedAt = &end
	if l.discard {
		l.info.Status = "discarded"
		l.finished = end
		l.mu.Unlock()
		_ = os.Remove(l.path)
		return
	}
	if runErr == nil {
		runErr = ferr
	}
	if runErr != nil && l.info.Packets == 0 {
		l.info.Status, l.info.Error = "error", runErr.Error()
		l.finished = end
		l.mu.Unlock()
		_ = os.Remove(l.path)
		return
	}
	if runErr != nil {
		l.info.Error = "capture stopped: " + runErr.Error()
	}
	l.info.Status = "analyzing"
	l.mu.Unlock()
	l.analyze()
}

// observe updates the tail and protocol counters (l.mu held).
func (l *liveSession) observe(fr Frame, data []byte) {
	d := Decode(data, fr.Link, false)
	src, dst := d.Src, d.Dst
	if src == "" {
		src, dst = d.SrcMAC, d.DstMAC
	}
	ps := l.protos[d.App]
	if ps == nil {
		ps = &ProtoStat{Name: d.App}
		l.protos[d.App] = ps
	}
	ps.Packets++
	ps.Bytes += int64(fr.OrigLen)
	p := LivePkt{Seq: l.info.Packets, T: round6(float64(fr.TS-l.t0) / 1e9), Src: src, Dst: dst, SP: d.SrcPort, DP: d.DstPort,
		P: d.App, L: fr.OrigLen, N: truncate(d.Info, 200)}
	if len(l.tail) >= liveTail {
		copy(l.tail, l.tail[len(l.tail)-liveTail/2:])
		l.tail = l.tail[:liveTail/2]
	}
	l.tail = append(l.tail, p)
}

func (l *liveSession) analyze() {
	defer func() { _ = os.Remove(l.path) }()
	l.mu.Lock()
	pkts := l.info.Packets
	l.mu.Unlock()
	fail := func(err error) {
		l.mu.Lock()
		l.info.Status, l.info.Error = "error", err.Error()
		l.finished = time.Now()
		l.mu.Unlock()
	}
	if pkts == 0 {
		fail(ErrLiveNoPackets)
		return
	}
	f, err := os.Open(l.path) //nolint:gosec // server-owned path
	if err != nil {
		fail(err)
		return
	}
	defer f.Close()
	c, err := l.svc.Create(context.Background(), l.info.ProjectID, l.info.Name, f)
	if err != nil {
		fail(err)
		return
	}
	l.mu.Lock()
	l.info.Status, l.info.CaptureID = "done", &c.ID
	l.finished = time.Now()
	l.mu.Unlock()
}

func (l *liveSession) snapshotInfo() LiveInfo {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.infoLocked()
}

func (l *liveSession) infoLocked() LiveInfo {
	in := l.info
	in.FileBytes = l.written
	end := time.Now()
	if in.EndedAt != nil {
		end = *in.EndedAt
	}
	in.Elapsed = round6(end.Sub(in.StartedAt).Seconds())
	in.Snapshots = append([]uuid.UUID(nil), l.info.Snapshots...)
	in.Protocols = make([]ProtoStat, 0, len(l.protos))
	for _, p := range l.protos {
		in.Protocols = append(in.Protocols, *p)
	}
	sort.Slice(in.Protocols, func(i, j int) bool { return in.Protocols[i].Packets > in.Protocols[j].Packets })
	return in
}

func (s *Service) liveSession(id uuid.UUID) (*liveSession, error) {
	s.liveMu.Lock()
	defer s.liveMu.Unlock()
	// Drop finished sessions nobody collected.
	for k, l := range s.live {
		l.mu.Lock()
		stale := !l.finished.IsZero() && time.Since(l.finished) > 30*time.Minute
		l.mu.Unlock()
		if stale {
			delete(s.live, k)
		}
	}
	l := s.live[id]
	if l == nil {
		return nil, ErrLiveNotFound
	}
	return l, nil
}

// ListLive returns a project's live captures.
func (s *Service) ListLive(projectID uuid.UUID) []LiveInfo {
	s.liveMu.Lock()
	ls := make([]*liveSession, 0, len(s.live))
	for _, l := range s.live {
		ls = append(ls, l)
	}
	s.liveMu.Unlock()
	out := []LiveInfo{}
	for _, l := range ls {
		if in := l.snapshotInfo(); in.ProjectID == projectID {
			out = append(out, in)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.Before(out[j].StartedAt) })
	return out
}

// GetLive returns state plus tail packets with seq > since (at most limit).
func (s *Service) GetLive(id uuid.UUID, since int64, limit int) (LiveView, error) {
	l, err := s.liveSession(id)
	if err != nil {
		return LiveView{}, err
	}
	if limit <= 0 || limit > liveTail {
		limit = liveTail
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	v := LiveView{LiveInfo: l.infoLocked(), Tail: []LivePkt{}}
	i := sort.Search(len(l.tail), func(i int) bool { return l.tail[i].Seq > since })
	if len(l.tail)-i > limit {
		i = len(l.tail) - limit
	}
	v.Tail = append(v.Tail, l.tail[i:]...)
	return v, nil
}

// StopLive ends a capture; analysis continues in the background.
func (s *Service) StopLive(id uuid.UUID) (LiveInfo, error) {
	l, err := s.liveSession(id)
	if err != nil {
		return LiveInfo{}, err
	}
	l.halt()
	select {
	case <-l.done:
	case <-time.After(5 * time.Second):
	}
	return l.snapshotInfo(), nil
}

// DiscardLive stops a capture without saving it and forgets it.
func (s *Service) DiscardLive(id uuid.UUID) error {
	l, err := s.liveSession(id)
	if err != nil {
		return err
	}
	s.liveMu.Lock()
	delete(s.live, id)
	s.liveMu.Unlock()
	l.mu.Lock()
	running := l.info.Status == "running"
	l.discard = true
	l.mu.Unlock()
	if running {
		l.halt()
		<-l.done
	}
	return nil
}

// SnapshotLive analyses everything captured so far as a new capture while
// the live capture keeps running.
func (s *Service) SnapshotLive(ctx context.Context, id uuid.UUID) (Capture, error) {
	l, err := s.liveSession(id)
	if err != nil {
		return Capture{}, err
	}
	l.mu.Lock()
	if l.info.Status != "running" {
		l.mu.Unlock()
		return Capture{}, fmt.Errorf("%w: capture is not running", ErrLiveInvalid)
	}
	if l.info.Packets == 0 {
		l.mu.Unlock()
		return Capture{}, ErrLiveNoPackets
	}
	if err := l.w.Flush(); err != nil {
		l.mu.Unlock()
		return Capture{}, err
	}
	size := l.written
	l.snapN++
	name := strings.TrimSuffix(l.info.Name, ".pcap") + fmt.Sprintf("-snapshot%d.pcap", l.snapN)
	l.mu.Unlock()
	f, err := os.Open(l.path) //nolint:gosec // server-owned path
	if err != nil {
		return Capture{}, err
	}
	defer f.Close()
	c, err := s.Create(ctx, l.info.ProjectID, name, io.NewSectionReader(f, 0, size))
	if err != nil {
		return Capture{}, err
	}
	l.mu.Lock()
	l.info.Snapshots = append(l.info.Snapshots, c.ID)
	l.mu.Unlock()
	return c, nil
}

// CloseLive stops every running capture (server shutdown).
func (s *Service) CloseLive() {
	s.liveMu.Lock()
	ls := make([]*liveSession, 0, len(s.live))
	for _, l := range s.live {
		ls = append(ls, l)
	}
	s.liveMu.Unlock()
	for _, l := range ls {
		l.halt()
	}
}

// ---------------------------------------------------------------------------
// External tool backend (dumpcap / tcpdump writing classic pcap to stdout).

type execSource struct {
	tool   string
	cmd    *exec.Cmd
	rd     *Reader
	link   uint32
	stderr *capBuf
	once   sync.Once
	waited chan struct{}
}

type capBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (c *capBuf) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.b.Len() < 8<<10 {
		c.b.Write(p)
	}
	return len(p), nil
}

func (c *capBuf) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.TrimSpace(c.b.String())
}

func openExec(tool, path string, o LiveOptions) (source, error) {
	var args []string
	switch tool {
	case "dumpcap":
		args = []string{"-i", o.Iface, "-P", "-q", "-w", "-"}
		if !o.Promisc {
			args = append(args, "-p")
		}
		if o.Filter != "" {
			args = append(args, "-f", o.Filter)
		}
	default:
		args = []string{"-i", o.Iface, "-U", "-n", "-s", "0", "-w", "-"}
		if !o.Promisc {
			args = append(args, "-p")
		}
		if o.Filter != "" {
			args = append(args, "--", o.Filter)
		}
	}
	cmd := exec.Command(path, args...) //nolint:gosec // fixed tool, validated args, no shell
	setDeathSig(cmd)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	e := &execSource{tool: tool, cmd: cmd, stderr: &capBuf{}, waited: make(chan struct{})}
	cmd.Stderr = e.stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	go func() { _ = cmd.Wait(); close(e.waited) }()
	type hdr struct {
		rd  *Reader
		err error
	}
	ch := make(chan hdr, 1)
	go func() { rd, err := NewReader(out); ch <- hdr{rd, err} }()
	select {
	case h := <-ch:
		if h.err != nil || h.rd.format != "pcap" {
			e.kill()
			<-e.waited
			msg := e.stderr.String()
			if msg == "" {
				msg = "exited without writing a capture"
			}
			return nil, errors.New(lastLine(msg))
		}
		e.rd, e.link = h.rd, h.rd.link
		return e, nil
	case <-time.After(10 * time.Second):
		e.kill()
		<-e.waited
		return nil, errors.New("timed out waiting for capture to start: " + lastLine(e.stderr.String()))
	}
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return truncate(strings.TrimSpace(lines[len(lines)-1]), 300)
}

func (e *execSource) Link() uint32    { return e.link }
func (e *execSource) Backend() string { return e.tool }

func (e *execSource) Read() (Frame, error) {
	f, err := e.rd.Next()
	if err != nil {
		select {
		case <-e.waited:
		case <-time.After(3 * time.Second):
			e.kill()
		}
		return Frame{}, io.EOF
	}
	return f, nil
}

func (e *execSource) kill() {
	if e.cmd.Process != nil {
		_ = e.cmd.Process.Kill()
	}
}

func (e *execSource) Close() {
	e.once.Do(func() {
		if e.cmd.Process == nil {
			return
		}
		_ = e.cmd.Process.Signal(os.Interrupt) // lets the tool flush its last packets
		go func() {
			select {
			case <-e.waited:
			case <-time.After(3 * time.Second):
				e.kill()
			}
		}()
	})
}
