package pcap

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var (
	macA = []byte{0x02, 0, 0, 0, 0, 0x0a}
	macB = []byte{0x02, 0, 0, 0, 0, 0x0b}
	macX = []byte{0x02, 0, 0, 0, 0, 0xee}
)

func ip4(s string) []byte { a := netip.MustParseAddr(s).As4(); return a[:] }

func eth(dst, src []byte, et uint16, payload []byte) []byte {
	b := append(append(append([]byte{}, dst...), src...), byte(et>>8), byte(et))
	return append(b, payload...)
}

func ipv4(src, dst string, proto byte, payload []byte) []byte {
	h := make([]byte, 20)
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:], uint16(20+len(payload)))
	h[8], h[9] = 64, proto
	copy(h[12:], ip4(src))
	copy(h[16:], ip4(dst))
	return append(h, payload...)
}

func tcp(sp, dp uint16, seq, ack uint32, flags byte, payload []byte) []byte {
	h := make([]byte, 20)
	binary.BigEndian.PutUint16(h[0:], sp)
	binary.BigEndian.PutUint16(h[2:], dp)
	binary.BigEndian.PutUint32(h[4:], seq)
	binary.BigEndian.PutUint32(h[8:], ack)
	h[12], h[13] = 5<<4, flags
	binary.BigEndian.PutUint16(h[14:], 65535)
	return append(h, payload...)
}

func udp(sp, dp uint16, payload []byte) []byte {
	h := make([]byte, 8)
	binary.BigEndian.PutUint16(h[0:], sp)
	binary.BigEndian.PutUint16(h[2:], dp)
	binary.BigEndian.PutUint16(h[4:], uint16(8+len(payload)))
	return append(h, payload...)
}

func dnsQuery(id uint16, name string, resp bool, answer string) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:], id)
	if resp {
		b[2] = 0x81
		b[3] = 0x80
		binary.BigEndian.PutUint16(b[6:], 1)
	}
	binary.BigEndian.PutUint16(b[4:], 1)
	for _, l := range strings.Split(name, ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	b = append(b, 0, 0, 1, 0, 1)
	if resp {
		b = append(b, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
		b = append(b, ip4(answer)...)
	}
	return b
}

func arpReply(senderMAC []byte, senderIP string, targetMAC []byte, targetIP string) []byte {
	b := []byte{0, 1, 8, 0, 6, 4, 0, 2}
	b = append(b, senderMAC...)
	b = append(b, ip4(senderIP)...)
	b = append(b, targetMAC...)
	b = append(b, ip4(targetIP)...)
	return b
}

type frame struct {
	ts   int64
	data []byte
}

func sampleFrames() []frame {
	var fs []frame
	t := int64(1_700_000_000) * 1e9
	add := func(d []byte) { t += 1e6; fs = append(fs, frame{t, d}) }
	c, s := "192.168.1.10", "93.184.216.34"
	// DNS
	add(eth(macB, macA, 0x0800, ipv4(c, "192.168.1.1", 17, udp(5555, 53, dnsQuery(7, "example.com", false, "")))))
	add(eth(macA, macB, 0x0800, ipv4("192.168.1.1", c, 17, udp(53, 5555, dnsQuery(7, "example.com", true, s)))))
	// TCP handshake + HTTP with Basic auth
	add(eth(macB, macA, 0x0800, ipv4(c, s, 6, tcp(40000, 80, 1000, 0, tcpSYN, nil))))
	add(eth(macA, macB, 0x0800, ipv4(s, c, 6, tcp(80, 40000, 5000, 1001, tcpSYN|tcpACK, nil))))
	add(eth(macB, macA, 0x0800, ipv4(c, s, 6, tcp(40000, 80, 1001, 5001, tcpACK, nil))))
	req := []byte("GET /admin HTTP/1.1\r\nHost: example.com\r\nAuthorization: Basic YWRtaW46aHVudGVyMg==\r\nUser-Agent: sqlmap/1.7\r\n\r\n")
	add(eth(macB, macA, 0x0800, ipv4(c, s, 6, tcp(40000, 80, 1001, 5001, tcpACK|tcpPSH, req))))
	add(eth(macB, macA, 0x0800, ipv4(c, s, 6, tcp(40000, 80, 1001, 5001, tcpACK|tcpPSH, req)))) // retransmission
	resp := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nhello")
	add(eth(macA, macB, 0x0800, ipv4(s, c, 6, tcp(80, 40000, 5001, 1001+uint32(len(req)), tcpACK|tcpPSH, resp))))
	// ARP conflict for the gateway
	add(eth(macA, macB, 0x0806, arpReply(macB, "192.168.1.1", macA, c)))
	add(eth(macA, macX, 0x0806, arpReply(macX, "192.168.1.1", macA, c)))
	// Port scan: 20 SYNs, port 22 open, the rest RST
	for p := uint16(20); p < 40; p++ {
		add(eth(macB, macX, 0x0800, ipv4("192.168.1.66", c, 6, tcp(61000, p, 1, 0, tcpSYN, nil))))
		if p == 22 {
			add(eth(macX, macB, 0x0800, ipv4(c, "192.168.1.66", 6, tcp(p, 61000, 9, 2, tcpSYN|tcpACK, nil))))
		} else {
			add(eth(macX, macB, 0x0800, ipv4(c, "192.168.1.66", 6, tcp(p, 61000, 0, 2, tcpRST|tcpACK, nil))))
		}
	}
	return fs
}

func writeClassic(fs []frame) []byte {
	var b bytes.Buffer
	h := make([]byte, 24)
	binary.LittleEndian.PutUint32(h[0:], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(h[4:], 2)
	binary.LittleEndian.PutUint16(h[6:], 4)
	binary.LittleEndian.PutUint32(h[16:], 65535)
	binary.LittleEndian.PutUint32(h[20:], 1)
	b.Write(h)
	for _, f := range fs {
		r := make([]byte, 16)
		binary.LittleEndian.PutUint32(r[0:], uint32(f.ts/1e9))
		binary.LittleEndian.PutUint32(r[4:], uint32(f.ts%1e9/1e3))
		binary.LittleEndian.PutUint32(r[8:], uint32(len(f.data)))
		binary.LittleEndian.PutUint32(r[12:], uint32(len(f.data)))
		b.Write(r)
		b.Write(f.data)
	}
	return b.Bytes()
}

func writeNG(fs []frame) []byte {
	var b bytes.Buffer
	le := binary.LittleEndian
	block := func(typ uint32, body []byte) {
		for len(body)%4 != 0 {
			body = append(body, 0)
		}
		n := uint32(12 + len(body))
		h := make([]byte, 8)
		le.PutUint32(h[0:], typ)
		le.PutUint32(h[4:], n)
		b.Write(h)
		b.Write(body)
		t := make([]byte, 4)
		le.PutUint32(t, n)
		b.Write(t)
	}
	shb := make([]byte, 16)
	le.PutUint32(shb[0:], 0x1A2B3C4D)
	le.PutUint16(shb[4:], 1)
	for i := 8; i < 16; i++ {
		shb[i] = 0xff
	}
	block(0x0A0D0D0A, shb)
	idb := make([]byte, 8)
	le.PutUint16(idb[0:], 1)
	// if_tsresol = 9 (nanoseconds)
	idb = append(idb, 9, 0, 1, 0, 9, 0, 0, 0, 0, 0, 0, 0)
	block(1, idb)
	for _, f := range fs {
		e := make([]byte, 20)
		ts := uint64(f.ts)
		le.PutUint32(e[4:], uint32(ts>>32))
		le.PutUint32(e[8:], uint32(ts))
		le.PutUint32(e[12:], uint32(len(f.data)))
		le.PutUint32(e[16:], uint32(len(f.data)))
		block(6, append(e, f.data...))
	}
	return b.Bytes()
}

func checkResult(t *testing.T, res *Result, tr *Traffic) {
	t.Helper()
	fs := sampleFrames()
	if res.Packets != len(fs) || len(tr.Packets) != len(fs) {
		t.Fatalf("packets = %d/%d, want %d", res.Packets, len(tr.Packets), len(fs))
	}
	if res.Start.Unix() != 1_700_000_000 {
		t.Errorf("start = %v", res.Start)
	}
	if len(res.DNS) != 1 || res.DNS[0].Name != "example.com" || len(res.DNS[0].Answers) != 1 || res.DNS[0].RCode != "NOERROR" {
		t.Fatalf("dns = %+v", res.DNS)
	}
	var srv *Host
	for _, h := range res.Hosts {
		if h.Addr == "93.184.216.34" {
			srv = h
		}
	}
	if srv == nil || len(srv.Names) == 0 || srv.Names[0] != "example.com" || srv.Scope != "public" {
		t.Fatalf("server host = %+v", srv)
	}
	if len(res.HTTP) != 1 || res.HTTP[0].Status != 200 || res.HTTP[0].URI != "/admin" {
		t.Fatalf("http = %+v", res.HTTP)
	}
	found := false
	for _, c := range res.Creds {
		if c.Kind == "HTTP Basic auth" && c.User == "admin" && c.Secret == "hunter2" {
			found = true
		}
	}
	if !found {
		t.Fatalf("basic auth not found: %+v", res.Creds)
	}
	if res.TCPRetrans != 1 || !tr.Packets[6].Re {
		t.Errorf("retrans = %d, pkt7.Re=%v", res.TCPRetrans, tr.Packets[6].Re)
	}
	// relative sequence numbers
	if tr.Packets[2].Sq != 0 || tr.Packets[3].Ak != 1 || tr.Packets[2].TF != "S" || tr.Packets[3].TF != "SA" {
		t.Errorf("seq/flags: %+v %+v", tr.Packets[2], tr.Packets[3])
	}
	f := tr.Flows[tr.Packets[2].F]
	if f.App != "HTTP" || f.State != "open" || f.Name != "example.com" || f.BP != 80 {
		t.Errorf("flow = %+v", f)
	}
	titles := map[string]string{}
	for _, in := range res.Insights {
		titles[in.Title] = in.Detail
	}
	need := []string{"TCP port scan", "Conflicting ARP claims for 192.168.1.1", "1 credential(s) sent in cleartext"}
	for _, n := range need {
		if _, ok := titles[n]; !ok {
			t.Errorf("missing insight %q; have %v", n, titles)
		}
	}
	if !strings.Contains(titles["TCP port scan"], "(open): 22") {
		t.Errorf("scan detail = %q", titles["TCP port scan"])
	}
	var ua bool
	for k := range titles {
		if strings.HasPrefix(k, "Scripted/tool User-Agent: sqlmap") {
			ua = true
		}
	}
	if !ua {
		t.Errorf("sqlmap UA not flagged")
	}
}

func TestAnalyzeClassic(t *testing.T) {
	res, tr, err := Analyze(bytes.NewReader(writeClassic(sampleFrames())))
	if err != nil {
		t.Fatal(err)
	}
	if res.Format != "pcap" {
		t.Errorf("format = %s", res.Format)
	}
	checkResult(t, res, tr)
}

func TestAnalyzePcapNG(t *testing.T) {
	res, tr, err := Analyze(bytes.NewReader(writeNG(sampleFrames())))
	if err != nil {
		t.Fatal(err)
	}
	if res.Format != "pcapng" {
		t.Errorf("format = %s", res.Format)
	}
	checkResult(t, res, tr)
}

func TestFollowDetailExport(t *testing.T) {
	raw := writeNG(sampleFrames())
	path := filepath.Join(t.TempDir(), "c.pcapng")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	res, tr, err := Analyze(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	st, err := FollowTCP(path, tr.Flows[tr.Packets[5].F], tr.Packets)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Chunks) != 2 || !strings.HasPrefix(string(st.Chunks[0].Data), "GET /admin") || string(st.Chunks[1].Data[len(st.Chunks[1].Data)-5:]) != "hello" {
		t.Fatalf("stream = %+v", st)
	}
	if strings.Count(string(st.Chunks[0].Data), "GET /admin") != 1 {
		t.Errorf("retransmission was not de-duplicated")
	}
	d, b, err := FrameDetail(path, tr.Packets[5])
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != tr.Packets[5].CL {
		t.Errorf("frame bytes = %d", len(b))
	}
	var names []string
	for _, l := range d.Layers {
		names = append(names, l.Name)
	}
	if strings.Join(names, "|") != "Frame 6|Ethernet II|Internet Protocol Version 4|Transmission Control Protocol|Hypertext Transfer Protocol" {
		t.Errorf("layers = %v", names)
	}
	var out bytes.Buffer
	if err := WritePcap(&out, path, []Pkt{tr.Packets[2], tr.Packets[3]}, res.Start.UnixNano()); err != nil {
		t.Fatal(err)
	}
	res2, _, err := Analyze(bytes.NewReader(out.Bytes()))
	if err != nil || res2.Packets != 2 {
		t.Fatalf("re-read export: %v %+v", err, res2)
	}
}

func TestClientHelloJA3(t *testing.T) {
	// Minimal ClientHello: TLS1.2 legacy, 2 ciphers (+GREASE), SNI, groups, supported_versions 1.3.
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)                                        // session id
	body = append(body, 0, 6, 0x0a, 0x0a, 0x13, 0x01, 0xc0, 0x2f) // ciphers
	body = append(body, 1, 0)                                     // compression
	sni := []byte{0, 0, 0, 14, 0, 12, 0, 0, 9}
	sni = append(sni, "a.example"...)
	groups := []byte{0, 10, 0, 4, 0, 2, 0, 29}
	sv := []byte{0, 43, 0, 3, 2, 3, 4}
	ext := append(append(sni, groups...), sv...)
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	hs := append([]byte{1, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	h := parseClientHello(hs)
	if h == nil || h.SNI != "a.example" || h.Version != 0x0304 || h.Ciphers != 2 {
		t.Fatalf("hello = %+v", h)
	}
	if h.JA3 != "771,4865-49199,0-10-43,29," {
		t.Errorf("ja3 = %q", h.JA3)
	}
}

func TestParseFrames(t *testing.T) {
	got := ParseFrames("1, 3-5,x,9", 100)
	if len(got) != 5 || got[0] != 1 || got[3] != 5 || got[4] != 9 {
		t.Errorf("got %v", got)
	}
	if n := len(ParseFrames("1-1000000", 10)); n != 10 {
		t.Errorf("limit not applied: %d", n)
	}
}

func TestRejectsGarbage(t *testing.T) {
	if _, _, err := Analyze(bytes.NewReader([]byte("hello world, not a capture at all"))); err == nil {
		t.Fatal("expected error")
	}
}
