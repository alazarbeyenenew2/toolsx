package intruder

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"wsw/internal/proxy"
)

// fakeSender records concurrency and returns a canned response, without a
// real network or database.
type fakeSender struct {
	inFlight atomic.Int32
	maxSeen  atomic.Int32
	count    atomic.Int64
	delay    time.Duration
}

func (f *fakeSender) Send(ctx context.Context, _ uuid.UUID, raw string, _ proxy.SendOptions) (*proxy.Exchange, error) {
	n := f.inFlight.Add(1)
	for {
		m := f.maxSeen.Load()
		if n <= m || f.maxSeen.CompareAndSwap(m, n) {
			break
		}
	}
	defer f.inFlight.Add(-1)
	if f.delay > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(f.delay):
		}
	}
	f.count.Add(1)
	return &proxy.Exchange{
		Status: http.StatusOK, ResponseSize: int64(len(raw)),
		ResponseHeaders: http.Header{"Content-Type": {"text/plain"}}, ResponseBody: []byte("ok " + raw),
	}, nil
}

func TestEngineConcurrencyLimit(t *testing.T) {
	fs := &fakeSender{delay: 5 * time.Millisecond}
	// No store writes: use a nil pool store with an in-memory stub.
	e := newTestService(fs)

	tpl, _ := ParseTemplate("GET /?x=§p§ HTTP/1.1\n\n")
	cfg := Config{Attack: BatteringRam, Concurrency: 4, Sets: []PayloadSet{{Kind: KindNumbers, From: "1", To: "40", Step: "1"}}}
	cfg.Defaults()
	gen, an, err := cfg.Build(context.Background(), tpl.Positions(), nil)
	if err != nil {
		t.Fatal(err)
	}
	a := Attack{ID: uuid.New(), ProjectID: uuid.New(), RawTemplate: "GET /?x=§p§ HTTP/1.1\n\n", Config: cfg}

	done := e.runSync(a, gen, an, tpl, -1)
	<-done
	if fs.count.Load() != 40 {
		t.Fatalf("sent %d requests, want 40", fs.count.Load())
	}
	if m := fs.maxSeen.Load(); m > 4 {
		t.Fatalf("max concurrency %d exceeded limit 4", m)
	}
}

func TestEngineStop(t *testing.T) {
	fs := &fakeSender{delay: 20 * time.Millisecond}
	e := newTestService(fs)
	raw := "GET /?x=§p§ HTTP/1.1\n\n"
	tpl, _ := ParseTemplate(raw)
	cfg := Config{Attack: BatteringRam, Concurrency: 2, Sets: []PayloadSet{{Kind: KindNumbers, From: "1", To: "100000", Step: "1"}}}
	cfg.Defaults()
	gen, an, _ := cfg.Build(context.Background(), tpl.Positions(), nil)
	a := Attack{ID: uuid.New(), ProjectID: uuid.New(), RawTemplate: raw, Config: cfg}

	done := e.runSync(a, gen, an, tpl, -1)
	time.Sleep(50 * time.Millisecond)
	e.stopRun(a.ID)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("attack did not stop promptly")
	}
	if fs.count.Load() >= 100000 {
		t.Fatal("attack was not actually stopped early")
	}
}
