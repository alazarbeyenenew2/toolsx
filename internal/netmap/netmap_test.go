package netmap

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"go.uber.org/zap"
)

type fakeResolver map[string][]netip.Addr

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := f[host]; ok {
		return a, nil
	}
	return nil, errors.New("no such host")
}

func TestParseTargets(t *testing.T) {
	res := fakeResolver{"router.lan": {netip.MustParseAddr("192.168.1.1")}}
	got, err := ParseTargets(context.Background(), "192.168.1.0/30, 192.168.1.1-3\nrouter.lan 10.0.0.5", res)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.0.0.5", "192.168.1.1", "192.168.1.2", "192.168.1.3"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i, w := range want {
		if got[i].IP.String() != w {
			t.Fatalf("target %d = %s, want %s", i, got[i].IP, w)
		}
	}
	if got[1].Name != "router.lan" {
		t.Fatalf("hostname not kept: %+v", got[1])
	}
	for _, bad := range []string{"", "10.0.0.0/8", "10.0.0.9-3", "not_a host", "nope.invalid"} {
		if _, err := ParseTargets(context.Background(), bad, res); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: want ErrInvalid, got %v", bad, err)
		}
	}
}

func TestParsePorts(t *testing.T) {
	p, err := ParsePorts("443, 22,8000-8002,22")
	if err != nil || len(p) != 5 || p[0] != 22 || p[4] != 8002 {
		t.Fatalf("got %v %v", p, err)
	}
	if p, _ := ParsePorts(""); len(p) != len(PortPresets["top100"]) {
		t.Fatal("default should be top100")
	}
	if p, _ := ParsePorts("all"); len(p) != 65535 {
		t.Fatal("all should be 65535 ports")
	}
	for _, bad := range []string{"0", "70000", "90-80", "x"} {
		if _, err := ParsePorts(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: want ErrInvalid", bad)
		}
	}
}

func TestIdentify(t *testing.T) {
	cases := []struct {
		port        int
		banner, svc string
		product     string
	}{
		{22, "SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n", "ssh", "OpenSSH_9.6p1"},
		{8080, "HTTP/1.1 200 OK\r\nServer: nginx/1.25\r\n\r\n", "http", "nginx/1.25"},
		{21, "220 (vsFTPd 3.0.5)\r\n", "ftp", "(vsFTPd 3.0.5)"},
		{110, "+OK Dovecot ready.\r\n", "pop3", ""},
		{3306, "\x4a\x00\x00\x00\x0a8.0.36\x00rest", "mysql", "8.0.36"},
	}
	for _, c := range cases {
		p := Port{Port: c.port}
		identify(&p, []byte(c.banner))
		if p.Service != c.svc || p.Product != c.product {
			t.Errorf("%q: got %s/%q want %s/%q", c.banner, p.Service, p.Product, c.svc, c.product)
		}
	}
}

func TestScanHostFindsOpenPortAndBanner(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("SSH-2.0-TestSSH_1.0\r\n"))
			c.Close()
		}
	}()
	open := ln.Addr().(*net.TCPAddr).Port
	// A port that is (almost certainly) closed: bind then release it.
	tmp, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := tmp.Addr().(*net.TCPAddr).Port
	tmp.Close()

	s := NewService(nil, nil, zap.NewNop(), Config{AllowPrivateNetworks: true})
	o := Options{Ports: strconv.Itoa(open) + "," + strconv.Itoa(closed), Discovery: ptr(false)}
	if err := o.normalize(); err != nil {
		t.Fatal(err)
	}
	ports, _ := ParsePorts(o.Ports)
	h, ok := s.scanHost(context.Background(), o, Target{IP: netip.MustParseAddr("127.0.0.1")}, ports, time.Second, make(chan struct{}, 10))
	if !ok || len(h.Ports) != 1 || h.Ports[0].Port != open || h.Ports[0].Service != "ssh" || h.Ports[0].Product != "TestSSH_1.0" {
		t.Fatalf("got ok=%v %+v", ok, h)
	}
}

func TestGuardBlocksMetadataAndPrivateWhenDisabled(t *testing.T) {
	s := NewService(nil, nil, zap.NewNop(), Config{AllowPrivateNetworks: false})
	for _, ip := range []string{"169.254.169.254", "10.0.0.1"} {
		err := s.checkPolicy([]Target{{IP: netip.MustParseAddr(ip)}})
		if err == nil {
			t.Errorf("%s should be blocked", ip)
		}
	}
}
