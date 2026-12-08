package apk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrNotFound        = errors.New("apk analysis not found")
	ErrNoDecompile     = errors.New("source view unavailable: jadx is not installed")
	ErrBadClass        = errors.New("invalid class name")
	ErrNoFile          = errors.New("the APK file for this analysis is no longer stored")
	ErrClassNotFound   = errors.New("no decompiled source")
	ErrDecompileFailed = errors.New("decompile failed")
)

var classNameRe = regexp.MustCompile(`^[A-Za-z0-9_.$]+$`)

// Analysis is one uploaded-and-parsed APK.
type Analysis struct {
	ID        uuid.UUID `json:"id"`
	ProjectID uuid.UUID `json:"project_id"`
	FileName  string    `json:"file_name"`
	SizeBytes int64     `json:"size_bytes"`
	SHA256    string    `json:"sha256"`
	Package   string    `json:"package"`
	CreatedAt time.Time `json:"created_at"`
	Result    *Result   `json:"result,omitempty"`
}

// Service stores analyses and, when jadx is available, decompiles classes.
type Service struct {
	pool     *pgxpool.Pool
	dataDir  string
	jadxPath string
	mu       sync.Mutex
	locks    map[uuid.UUID]*sync.Mutex // one decompile at a time per analysis
}

// NewService builds the APK service. jadxPath may be "" to disable source view.
func NewService(pool *pgxpool.Pool, dataDir, jadxPath string) *Service {
	return &Service{pool: pool, dataDir: dataDir, jadxPath: jadxPath, locks: map[uuid.UUID]*sync.Mutex{}}
}

// JadxAvailable reports whether the Java source view is usable.
func (s *Service) JadxAvailable() bool { return s.jadxPath != "" }

// Create analyses raw APK bytes and stores the result for the project.
func (s *Service) Create(ctx context.Context, projectID uuid.UUID, fileName string, raw []byte) (Analysis, error) {
	if len(raw) == 0 {
		return Analysis{}, ErrEmpty
	}
	res, sha, err := Analyze(raw)
	if err != nil {
		return Analysis{}, err
	}
	resJSON, err := json.Marshal(res)
	if err != nil {
		return Analysis{}, err
	}
	a := Analysis{
		ID: uuid.New(), ProjectID: projectID, FileName: sanitizeName(fileName),
		SizeBytes: int64(len(raw)), SHA256: sha, Package: res.Package, CreatedAt: time.Now().UTC(),
	}
	_, err = s.pool.Exec(ctx,
		`INSERT INTO apk_analyses (id, project_id, file_name, size_bytes, sha256, package, result, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		a.ID, a.ProjectID, a.FileName, a.SizeBytes, a.SHA256, a.Package, resJSON, a.CreatedAt)
	if err != nil {
		return Analysis{}, err
	}
	// Keep the APK on disk only if we can decompile it later.
	if s.JadxAvailable() {
		if err := s.saveAPK(a.ID, raw); err != nil {
			res.Warnings = append(res.Warnings, "could not store APK for source view: "+err.Error())
		}
	}
	a.Result = &res
	return a, nil
}

// List returns a project's analyses, newest first, without the heavy result.
func (s *Service) List(ctx context.Context, projectID uuid.UUID) ([]Analysis, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, project_id, file_name, size_bytes, sha256, package, created_at
		 FROM apk_analyses WHERE project_id = $1 ORDER BY created_at DESC`, projectID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Analysis, error) {
		var a Analysis
		return a, r.Scan(&a.ID, &a.ProjectID, &a.FileName, &a.SizeBytes, &a.SHA256, &a.Package, &a.CreatedAt)
	})
}

// Get returns one analysis including its full parsed result.
func (s *Service) Get(ctx context.Context, id uuid.UUID) (Analysis, error) {
	var a Analysis
	var resJSON []byte
	err := s.pool.QueryRow(ctx,
		`SELECT id, project_id, file_name, size_bytes, sha256, package, result, created_at
		 FROM apk_analyses WHERE id = $1`, id).
		Scan(&a.ID, &a.ProjectID, &a.FileName, &a.SizeBytes, &a.SHA256, &a.Package, &resJSON, &a.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Analysis{}, ErrNotFound
	}
	if err != nil {
		return Analysis{}, err
	}
	var res Result
	if err := json.Unmarshal(resJSON, &res); err != nil {
		return Analysis{}, err
	}
	a.Result = &res
	return a, nil
}

// Delete removes an analysis and any stored APK/sources.
func (s *Service) Delete(ctx context.Context, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM apk_analyses WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	_ = os.Remove(s.apkPath(id))
	_ = os.RemoveAll(s.srcDir(id))
	return nil
}

// Source returns the decompiled Java for a class, running jadx on first use.
func (s *Service) Source(ctx context.Context, id uuid.UUID, class string) (string, error) {
	if !s.JadxAvailable() {
		return "", ErrNoDecompile
	}
	class = strings.TrimSpace(class)
	if !classNameRe.MatchString(class) || strings.Contains(class, "..") {
		return "", ErrBadClass
	}
	if _, err := os.Stat(s.apkPath(id)); err != nil {
		return "", ErrNoFile
	}
	if err := s.ensureDecompiled(ctx, id); err != nil {
		return "", err
	}
	// jadx writes sources/<path>/Outer.java; nested classes share that file.
	top := class
	if i := strings.IndexByte(top, '$'); i >= 0 {
		top = top[:i]
	}
	rel := filepath.FromSlash(strings.ReplaceAll(top, ".", "/")) + ".java"
	path := filepath.Join(s.srcDir(id), "sources", rel)
	b, err := os.ReadFile(path) //nolint:gosec // path built from a validated class name
	if err != nil {
		return "", fmt.Errorf("%w: %s (it may be a framework class jadx did not emit)", ErrClassNotFound, class)
	}
	return string(b), nil
}

func (s *Service) ensureDecompiled(ctx context.Context, id uuid.UUID) error {
	lock := s.lockFor(id)
	lock.Lock()
	defer lock.Unlock()
	dir := s.srcDir(id)
	if fi, err := os.Stat(filepath.Join(dir, "sources")); err == nil && fi.IsDir() {
		return nil // already decompiled
	}
	cctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	// jadx stores plugin config under $XDG_CONFIG_HOME (or $HOME/.config) and
	// aborts if it cannot create it. The service user often has no writable
	// home, so point both at a server-owned directory.
	cfg := filepath.Join(s.dataDir, "jadx-home")
	if err := os.MkdirAll(cfg, 0o700); err != nil {
		return fmt.Errorf("%w: cannot create jadx config dir: %v", ErrDecompileFailed, err)
	}
	// Keep debug info and imports: they make the decompiled Java far more
	// readable (recovered variable names, clean imports). --no-res skips the
	// resource decode we do not need.
	// #nosec G204 -- jadxPath is operator config; apk/out paths are server-owned.
	cmd := exec.CommandContext(cctx, s.jadxPath, "-d", dir, "--no-res", "--escape-unicode", s.apkPath(id))
	cmd.Env = append(os.Environ(), "HOME="+cfg, "XDG_CONFIG_HOME="+cfg)
	// Bound jadx's JVM so a large APK cannot OOM-kill the container. Operators
	// can override by setting JAVA_TOOL_OPTIONS themselves.
	if os.Getenv("JAVA_TOOL_OPTIONS") == "" {
		cmd.Env = append(cmd.Env, "JAVA_TOOL_OPTIONS=-Xmx2g")
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		// jadx exits non-zero on partial failures but still writes sources.
		if fi, e2 := os.Stat(filepath.Join(dir, "sources")); e2 == nil && fi.IsDir() {
			return nil
		}
		if cctx.Err() == context.DeadlineExceeded {
			return fmt.Errorf("%w: jadx timed out decompiling this APK", ErrDecompileFailed)
		}
		return fmt.Errorf("%w: %s", ErrDecompileFailed, jadxError(string(out)))
	}
	return nil
}

func (s *Service) lockFor(id uuid.UUID) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.locks[id]
	if !ok {
		l = &sync.Mutex{}
		s.locks[id] = l
	}
	return l
}

func (s *Service) saveAPK(id uuid.UUID, raw []byte) error {
	if err := os.MkdirAll(s.dataDir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(s.apkPath(id), raw, 0o600)
}

func (s *Service) apkPath(id uuid.UUID) string { return filepath.Join(s.dataDir, id.String()+".apk") }
func (s *Service) srcDir(id uuid.UUID) string  { return filepath.Join(s.dataDir, id.String()+"-src") }

func sanitizeName(name string) string {
	name = filepath.Base(strings.TrimSpace(name))
	if name == "" || name == "." || name == "/" {
		return "upload.apk"
	}
	if len(name) > 200 {
		name = name[:200]
	}
	return name
}

// jadxError pulls the most informative line out of jadx's output: the root
// cause if present, otherwise the first reported error, otherwise the tail.
func jadxError(out string) string {
	lines := strings.Split(out, "\n")
	for _, l := range lines {
		if i := strings.Index(l, "Caused by:"); i >= 0 {
			return strings.TrimSpace(l[i:])
		}
	}
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "ERROR") || strings.Contains(t, "Exception") {
			return t
		}
	}
	out = strings.TrimSpace(out)
	if out == "" {
		return "unknown jadx error"
	}
	if i := strings.LastIndexByte(out, '\n'); i >= 0 {
		return strings.TrimSpace(out[i+1:])
	}
	return out
}
