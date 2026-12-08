package pcap

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// MaxUploadBytes bounds an uploaded capture.
const MaxUploadBytes = 1 << 30

var (
	ErrNotFound  = errors.New("capture analysis not found")
	ErrEmpty     = errors.New("empty upload")
	ErrNoPacket  = errors.New("packet not found")
	ErrNoFlow    = errors.New("conversation not found")
	ErrNoTraffic = errors.New("the packet data for this capture is no longer stored")
)

// Capture is one uploaded and analysed capture file.
type Capture struct {
	ID        uuid.UUID `json:"id"`
	ProjectID uuid.UUID `json:"project_id"`
	FileName  string    `json:"file_name"`
	SizeBytes int64     `json:"size_bytes"`
	SHA256    string    `json:"sha256"`
	Packets   int       `json:"packets"`
	Duration  float64   `json:"duration"`
	CreatedAt time.Time `json:"created_at"`
	Result    *Result   `json:"result,omitempty"`
}

// Service stores analyses in Postgres and the capture + packet index on disk.
type Service struct {
	pool    *pgxpool.Pool
	dataDir string

	mu    sync.Mutex
	cache map[uuid.UUID]*Traffic // small LRU-ish cache of decoded traffic
	order []uuid.UUID

	liveOn bool
	liveMu sync.Mutex
	live   map[uuid.UUID]*liveSession
}

func NewService(pool *pgxpool.Pool, dataDir string) *Service {
	s := &Service{pool: pool, dataDir: dataDir, cache: map[uuid.UUID]*Traffic{}, liveOn: true, live: map[uuid.UUID]*liveSession{}}
	_ = os.RemoveAll(s.liveDir()) // partial captures from a previous run
	return s
}

func (s *Service) capPath(id uuid.UUID) string { return filepath.Join(s.dataDir, id.String()+".pcap") }
func (s *Service) trPath(id uuid.UUID) string {
	return filepath.Join(s.dataDir, id.String()+".traffic.json")
}

// Create stores and analyses an uploaded capture streamed from r.
func (s *Service) Create(ctx context.Context, projectID uuid.UUID, fileName string, r io.Reader) (Capture, error) {
	if err := os.MkdirAll(s.dataDir, 0o700); err != nil {
		return Capture{}, err
	}
	id := uuid.New()
	path := s.capPath(id)
	out, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600) //nolint:gosec // server-owned path
	if err != nil {
		return Capture{}, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(r, MaxUploadBytes+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	cleanup := func() { _ = os.Remove(path); _ = os.Remove(s.trPath(id)) }
	if err != nil {
		cleanup()
		return Capture{}, err
	}
	if n == 0 {
		cleanup()
		return Capture{}, ErrEmpty
	}
	if n > MaxUploadBytes {
		cleanup()
		return Capture{}, fmt.Errorf("%w: capture exceeds %d MB", ErrFormat, MaxUploadBytes>>20)
	}
	in, err := os.Open(path) //nolint:gosec // server-owned path
	if err != nil {
		cleanup()
		return Capture{}, err
	}
	res, tr, err := Analyze(in)
	_ = in.Close()
	if err != nil {
		cleanup()
		return Capture{}, err
	}
	if err := s.writeTraffic(id, tr); err != nil {
		cleanup()
		return Capture{}, err
	}
	resJSON, err := json.Marshal(res)
	if err != nil {
		cleanup()
		return Capture{}, err
	}
	c := Capture{ID: id, ProjectID: projectID, FileName: sanitizeName(fileName), SizeBytes: n, SHA256: hex.EncodeToString(h.Sum(nil)),
		Packets: res.Packets, Duration: res.Duration, CreatedAt: time.Now().UTC(), Result: res}
	_, err = s.pool.Exec(ctx,
		`INSERT INTO pcap_analyses (id, project_id, file_name, size_bytes, sha256, packets, duration, result, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		c.ID, c.ProjectID, c.FileName, c.SizeBytes, c.SHA256, c.Packets, c.Duration, resJSON, c.CreatedAt)
	if err != nil {
		cleanup()
		return Capture{}, err
	}
	s.remember(id, tr)
	return c, nil
}

func (s *Service) writeTraffic(id uuid.UUID, tr *Traffic) error {
	f, err := os.OpenFile(s.trPath(id), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) //nolint:gosec // server-owned path
	if err != nil {
		return err
	}
	w := bufio.NewWriterSize(f, 1<<20)
	if err := json.NewEncoder(w).Encode(tr); err != nil {
		_ = f.Close()
		return err
	}
	if err := w.Flush(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func (s *Service) remember(id uuid.UUID, tr *Traffic) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.cache[id]; !ok {
		s.order = append(s.order, id)
	}
	s.cache[id] = tr
	for len(s.order) > 3 {
		delete(s.cache, s.order[0])
		s.order = s.order[1:]
	}
}

// Traffic loads the per-packet/per-flow data for a capture.
func (s *Service) Traffic(id uuid.UUID) (*Traffic, error) {
	s.mu.Lock()
	tr := s.cache[id]
	s.mu.Unlock()
	if tr != nil {
		return tr, nil
	}
	f, err := os.Open(s.trPath(id)) //nolint:gosec // server-owned path
	if err != nil {
		return nil, ErrNoTraffic
	}
	defer f.Close()
	tr = &Traffic{}
	if err := json.NewDecoder(bufio.NewReaderSize(f, 1<<20)).Decode(tr); err != nil {
		return nil, err
	}
	s.remember(id, tr)
	return tr, nil
}

// TrafficFile returns the path of the stored traffic JSON for direct serving.
func (s *Service) TrafficFile(id uuid.UUID) (string, error) {
	p := s.trPath(id)
	if _, err := os.Stat(p); err != nil {
		return "", ErrNoTraffic
	}
	return p, nil
}

// List returns a project's captures without the heavy result.
func (s *Service) List(ctx context.Context, projectID uuid.UUID) ([]Capture, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, project_id, file_name, size_bytes, sha256, packets, duration, created_at
		 FROM pcap_analyses WHERE project_id = $1 ORDER BY created_at DESC`, projectID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Capture, error) {
		var c Capture
		return c, r.Scan(&c.ID, &c.ProjectID, &c.FileName, &c.SizeBytes, &c.SHA256, &c.Packets, &c.Duration, &c.CreatedAt)
	})
}

// Get returns one capture including the analysis summary.
func (s *Service) Get(ctx context.Context, id uuid.UUID) (Capture, error) {
	var c Capture
	var resJSON []byte
	err := s.pool.QueryRow(ctx,
		`SELECT id, project_id, file_name, size_bytes, sha256, packets, duration, result, created_at
		 FROM pcap_analyses WHERE id = $1`, id).
		Scan(&c.ID, &c.ProjectID, &c.FileName, &c.SizeBytes, &c.SHA256, &c.Packets, &c.Duration, &resJSON, &c.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Capture{}, ErrNotFound
	}
	if err != nil {
		return Capture{}, err
	}
	var res Result
	if err := json.Unmarshal(resJSON, &res); err != nil {
		return Capture{}, err
	}
	c.Result = &res
	return c, nil
}

// Delete removes a capture and its files.
func (s *Service) Delete(ctx context.Context, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM pcap_analyses WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	s.mu.Lock()
	delete(s.cache, id)
	s.mu.Unlock()
	_ = os.Remove(s.capPath(id))
	_ = os.Remove(s.trPath(id))
	return nil
}

func (s *Service) packet(id uuid.UUID, frame int) (Pkt, error) {
	tr, err := s.Traffic(id)
	if err != nil {
		return Pkt{}, err
	}
	i := frame - 1
	if i < 0 || i >= len(tr.Packets) || tr.Packets[i].I != frame {
		return Pkt{}, ErrNoPacket
	}
	return tr.Packets[i], nil
}

// PacketDetail is a fully dissected frame.
type PacketDetail struct {
	Packet Pkt     `json:"packet"`
	Layers []Layer `json:"layers"`
	Hex    string  `json:"hex"`
}

// Packet dissects one frame (1-based number).
func (s *Service) Packet(id uuid.UUID, frame int) (PacketDetail, error) {
	p, err := s.packet(id, frame)
	if err != nil {
		return PacketDetail{}, err
	}
	d, raw, err := FrameDetail(s.capPath(id), p)
	if err != nil {
		return PacketDetail{}, ErrNoTraffic
	}
	return PacketDetail{Packet: p, Layers: d.Layers, Hex: hex.EncodeToString(raw)}, nil
}

// Follow reassembles one conversation.
func (s *Service) Follow(id uuid.UUID, flowID int) (*Stream, error) {
	tr, err := s.Traffic(id)
	if err != nil {
		return nil, err
	}
	if flowID < 0 || flowID >= len(tr.Flows) {
		return nil, ErrNoFlow
	}
	return FollowTCP(s.capPath(id), tr.Flows[flowID], tr.Packets)
}

// Export writes the chosen frames (by number) as a pcap file.
func (s *Service) Export(ctx context.Context, id uuid.UUID, frames []int, w io.Writer) error {
	c, err := s.Get(ctx, id)
	if err != nil {
		return err
	}
	tr, err := s.Traffic(id)
	if err != nil {
		return err
	}
	var sel []Pkt
	seen := map[int]bool{}
	for _, fn := range frames {
		i := fn - 1
		if i >= 0 && i < len(tr.Packets) && !seen[fn] {
			seen[fn] = true
			sel = append(sel, tr.Packets[i])
		}
	}
	return WritePcap(w, s.capPath(id), sel, c.Result.Start.UnixNano())
}

// ParseFrames parses "1,2,5-9" into frame numbers (bounded).
func ParseFrames(spec string, limit int) []int {
	var out []int
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if a, b, ok := strings.Cut(part, "-"); ok {
			x, e1 := strconv.Atoi(a)
			y, e2 := strconv.Atoi(b)
			if e1 != nil || e2 != nil || y < x {
				continue
			}
			for i := x; i <= y && len(out) < limit; i++ {
				out = append(out, i)
			}
		} else if x, err := strconv.Atoi(part); err == nil {
			out = append(out, x)
		}
		if len(out) >= limit {
			break
		}
	}
	return out
}

func sanitizeName(name string) string {
	name = filepath.Base(strings.TrimSpace(name))
	if name == "" || name == "." || name == "/" {
		return "capture.pcap"
	}
	if len(name) > 200 {
		name = name[:200]
	}
	return name
}

func itoa(i int) string { return strconv.Itoa(i) }
func ftoa(f float64) string {
	return strconv.FormatFloat(f, 'f', 6, 64)
}
