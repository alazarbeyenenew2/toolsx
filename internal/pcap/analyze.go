package pcap

import (
	"crypto/md5" //nolint:gosec // JA3 is defined over MD5; not used for security
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

func md5hex(s string) string {
	h := md5.Sum([]byte(s)) //nolint:gosec
	return hex.EncodeToString(h[:])
}

// Caps keep one pathological capture from producing unbounded results.
const (
	MaxListPackets = 400_000
	maxFlows       = 150_000
	maxHosts       = 50_000
	maxRecords     = 20_000
)

// Pkt is the compact per-packet record sent to the UI (short JSON keys keep a
// few hundred thousand packets transferable).
type Pkt struct {
	I   int     `json:"i"`            // frame number (1-based)
	T   float64 `json:"t"`            // seconds since first packet
	S   int     `json:"s"`            // source host index (-1: none)
	D   int     `json:"d"`            // destination host index
	SP  uint16  `json:"sp,omitempty"` // source port
	DP  uint16  `json:"dp,omitempty"`
	P   string  `json:"p"`            // protocol label
	L   int     `json:"l"`            // length on the wire
	F   int     `json:"f"`            // flow index (-1: none)
	Dir uint8   `json:"r,omitempty"`  // 1 = server→client
	N   string  `json:"n"`            // info
	TF  string  `json:"tf,omitempty"` // TCP flags, compact
	Sq  uint32  `json:"sq,omitempty"` // relative seq
	Ak  uint32  `json:"ak,omitempty"` // relative ack
	W   uint16  `json:"w,omitempty"`  // TCP window
	PL  int     `json:"pl,omitempty"` // payload length
	Re  bool    `json:"re,omitempty"` // TCP retransmission
	O   int64   `json:"o"`            // file offset of frame data
	CL  int     `json:"cl"`           // captured length
	LT  uint32  `json:"lt"`           // link type
}

// Host is one endpoint seen in the capture.
type Host struct {
	ID        int      `json:"id"`
	Addr      string   `json:"addr"`
	Kind      string   `json:"kind"` // ipv4, ipv6, mac
	Scope     string   `json:"scope"`
	MAC       string   `json:"mac,omitempty"`
	Names     []string `json:"names"`
	Hostname  string   `json:"hostname,omitempty"`
	PktsOut   int      `json:"pkts_out"`
	PktsIn    int      `json:"pkts_in"`
	BytesOut  int64    `json:"bytes_out"`
	BytesIn   int64    `json:"bytes_in"`
	First     float64  `json:"first"`
	Last      float64  `json:"last"`
	Protocols []string `json:"protocols"`
	Ports     []uint16 `json:"ports"` // ports this host served on
	Peers     int      `json:"peers"`
	TTL       uint8    `json:"ttl,omitempty"`
	OSGuess   string   `json:"os_guess,omitempty"`

	protos map[string]bool
	ports  map[uint16]bool
	peers  map[int]bool
}

// Flow is one conversation (TCP/UDP 5-tuple, or an address pair for others).
type Flow struct {
	ID        int     `json:"id"`
	Proto     string  `json:"proto"`
	App       string  `json:"app"`
	A         int     `json:"a"` // client host
	B         int     `json:"b"` // server host
	AP        uint16  `json:"ap,omitempty"`
	BP        uint16  `json:"bp,omitempty"`
	PktsAB    int     `json:"pkts_ab"`
	PktsBA    int     `json:"pkts_ba"`
	BytesAB   int64   `json:"bytes_ab"`
	BytesBA   int64   `json:"bytes_ba"`
	PayloadAB int64   `json:"payload_ab"`
	PayloadBA int64   `json:"payload_ba"`
	Start     float64 `json:"start"`
	End       float64 `json:"end"`
	State     string  `json:"state"`
	Retrans   int     `json:"retrans"`
	Name      string  `json:"name,omitempty"` // SNI / HTTP host / DNS query
	RTT       float64 `json:"rtt,omitempty"`  // handshake RTT, ms

	syn, synAck, fin, rst bool
	isn                   [2]uint32
	haveISN               [2]bool
	maxEnd                [2]uint32
	haveEnd               [2]bool
	synTS                 float64
	pendingHTTP           []int
}

// DNSRecord is one DNS transaction.
type DNSRecord struct {
	T       float64     `json:"t"`
	Pkt     int         `json:"pkt"`
	Client  int         `json:"client"`
	Server  int         `json:"server"`
	Proto   string      `json:"proto"`
	ID      uint16      `json:"id"`
	Name    string      `json:"name"`
	Type    string      `json:"type"`
	RCode   string      `json:"rcode"`
	Answers []DNSAnswer `json:"answers"`
	Latency float64     `json:"latency_ms"`
	done    bool
}

// HTTPRecord is one HTTP/1.x request (and its response, when seen).
type HTTPRecord struct {
	T           float64 `json:"t"`
	Pkt         int     `json:"pkt"`
	Flow        int     `json:"flow"`
	Client      int     `json:"client"`
	Server      int     `json:"server"`
	Method      string  `json:"method"`
	Host        string  `json:"host"`
	URI         string  `json:"uri"`
	UserAgent   string  `json:"user_agent,omitempty"`
	ContentType string  `json:"content_type,omitempty"`
	Status      int     `json:"status,omitempty"`
	RespType    string  `json:"resp_type,omitempty"`
	RespPkt     int     `json:"resp_pkt,omitempty"`
	Latency     float64 `json:"latency_ms,omitempty"`
}

// TLSRecord summarises one TLS handshake.
type TLSRecord struct {
	T       float64  `json:"t"`
	Pkt     int      `json:"pkt"`
	Flow    int      `json:"flow"`
	Client  int      `json:"client"`
	Server  int      `json:"server"`
	SNI     string   `json:"sni"`
	Offered string   `json:"offered"`
	Version string   `json:"version,omitempty"`
	ALPN    []string `json:"alpn,omitempty"`
	JA3     string   `json:"ja3"`
	JA3Hash string   `json:"ja3_hash"`
	JA3S    string   `json:"ja3s,omitempty"`
	Cipher  string   `json:"cipher,omitempty"`
}

// Credential is a secret seen in cleartext.
type Credential struct {
	T      float64 `json:"t"`
	Pkt    int     `json:"pkt"`
	Flow   int     `json:"flow"`
	Proto  string  `json:"proto"`
	Kind   string  `json:"kind"`
	User   string  `json:"user,omitempty"`
	Secret string  `json:"secret"`
	Client int     `json:"client"`
	Server int     `json:"server"`
}

// Insight is an automatic finding.
type Insight struct {
	Severity string `json:"severity"` // high, medium, low, info
	Category string `json:"category"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Hosts    []int  `json:"hosts,omitempty"`
	Flows    []int  `json:"flows,omitempty"`
	Packets  []int  `json:"packets,omitempty"`
}

// ProtoStat counts packets/bytes per protocol label.
type ProtoStat struct {
	Name    string `json:"name"`
	Packets int    `json:"packets"`
	Bytes   int64  `json:"bytes"`
}

// Result is the stored analysis summary.
type Result struct {
	Format     string        `json:"format"`
	LinkTypes  []string      `json:"link_types"`
	Packets    int           `json:"packets"`
	Bytes      int64         `json:"bytes"`
	Start      time.Time     `json:"start"`
	End        time.Time     `json:"end"`
	Duration   float64       `json:"duration"`
	Listed     int           `json:"listed"` // packets in the browsable list
	Protocols  []ProtoStat   `json:"protocols"`
	Hosts      []*Host       `json:"hosts"`
	DNS        []*DNSRecord  `json:"dns"`
	HTTP       []*HTTPRecord `json:"http"`
	TLS        []*TLSRecord  `json:"tls"`
	Creds      []Credential  `json:"credentials"`
	Insights   []Insight     `json:"insights"`
	Warnings   []string      `json:"warnings"`
	FlowCount  int           `json:"flow_count"`
	TCPRetrans int           `json:"tcp_retrans"`
}

// Traffic is the heavy per-packet/per-flow data, stored beside the summary.
type Traffic struct {
	Flows   []*Flow `json:"flows"`
	Packets []Pkt   `json:"packets"`
}

type analyzer struct {
	res       *Result
	tr        *Traffic
	hostIdx   map[string]int
	flowIdx   map[string]int
	t0        int64
	protos    map[string]*ProtoStat
	links     map[uint32]bool
	dnsPend   map[string]*DNSRecord
	tlsByFlow map[int]*TLSRecord
	arpMACs   map[string]map[string]bool // ip -> MACs claiming it
	macIPs    map[string]map[string]bool // mac -> IPs it claimed
	icmpBig   []int
	uaSeen    map[string]int
	names     map[string][]string
	frame     int
}

// Analyze reads a whole capture and builds the result.
func Analyze(src io.Reader) (*Result, *Traffic, error) {
	rd, err := NewReader(src)
	if err != nil {
		return nil, nil, err
	}
	a := &analyzer{
		res: &Result{Format: rd.Format()}, tr: &Traffic{},
		hostIdx: map[string]int{}, flowIdx: map[string]int{}, protos: map[string]*ProtoStat{},
		links: map[uint32]bool{}, dnsPend: map[string]*DNSRecord{}, tlsByFlow: map[int]*TLSRecord{},
		arpMACs: map[string]map[string]bool{}, macIPs: map[string]map[string]bool{}, uaSeen: map[string]int{}, names: map[string][]string{},
	}
	for {
		f, err := rd.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if a.frame == 0 {
				return nil, nil, err
			}
			a.res.Warnings = append(a.res.Warnings, fmt.Sprintf("stopped after %d packets: %v", a.frame, err))
			break
		}
		a.add(f)
	}
	if a.frame == 0 {
		return nil, nil, errors.New("capture contains no packets")
	}
	a.finish()
	return a.res, a.tr, nil
}

func (a *analyzer) host(addr, kind, mac string, t float64) int {
	if addr == "" {
		return -1
	}
	if i, ok := a.hostIdx[addr]; ok {
		h := a.res.Hosts[i]
		h.Last = t
		if h.MAC == "" && mac != "" {
			h.MAC = mac
		}
		return i
	}
	if len(a.res.Hosts) >= maxHosts {
		return -1
	}
	h := &Host{ID: len(a.res.Hosts), Addr: addr, Kind: kind, MAC: mac, First: t, Last: t, Names: []string{},
		protos: map[string]bool{}, ports: map[uint16]bool{}, peers: map[int]bool{}}
	h.Scope = scopeOf(addr, kind)
	if h.Scope == "broadcast" || h.Scope == "multicast" {
		h.MAC = ""
	}
	for _, n := range a.names[addr] {
		addName(h, n)
	}
	a.hostIdx[addr] = h.ID
	a.res.Hosts = append(a.res.Hosts, h)
	return h.ID
}

func scopeOf(addr, kind string) string {
	if kind == "mac" {
		if addr == "ff:ff:ff:ff:ff:ff" {
			return "broadcast"
		}
		return "local"
	}
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return "public"
	}
	switch {
	case ip.Is4() && ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return "broadcast"
	case ip.Is4() && ip.As4()[3] == 255 && ip.IsPrivate():
		return "broadcast"
	case ip.IsMulticast():
		return "multicast"
	case ip.IsLoopback():
		return "loopback"
	case ip.IsPrivate(), ip.IsLinkLocalUnicast(), ip.IsUnspecified():
		return "private"
	case ip.Is4() && ip.As4()[0] == 100 && ip.As4()[1]&0xc0 == 64: // CGNAT
		return "private"
	}
	return "public"
}

func (a *analyzer) add(f Frame) {
	a.frame++
	if a.frame == 1 {
		a.t0 = f.TS
		a.res.Start = time.Unix(0, f.TS).UTC()
	}
	t := float64(f.TS-a.t0) / 1e9
	if t < 0 {
		t = 0
	}
	if f.TS > 0 && time.Unix(0, f.TS).After(a.res.End) {
		a.res.End = time.Unix(0, f.TS).UTC()
	}
	a.res.Packets++
	a.res.Bytes += int64(f.OrigLen)
	a.links[f.Link] = true

	d := Decode(f.Data, f.Link, false)
	kind := "ipv4"
	switch d.Net {
	case "IPv6":
		kind = "ipv6"
	case "", "LLC":
		kind = "mac"
	}
	if d.Net == "" && d.Src == "" {
		d.Src, d.Dst = d.SrcMAC, d.DstMAC
	}
	srcMAC, dstMAC := d.SrcMAC, d.DstMAC
	if kind == "mac" {
		srcMAC, dstMAC = "", ""
	}
	si := a.host(d.Src, kind, srcMAC, t)
	di := a.host(d.Dst, kind, dstMAC, t)

	ps := a.protos[d.App]
	if ps == nil {
		ps = &ProtoStat{Name: d.App}
		a.protos[d.App] = ps
	}
	ps.Packets++
	ps.Bytes += int64(f.OrigLen)

	if si >= 0 {
		h := a.res.Hosts[si]
		h.PktsOut++
		h.BytesOut += int64(f.OrigLen)
		h.protos[d.App] = true
		if di >= 0 {
			h.peers[di] = true
		}
		if d.TTL > 0 && h.TTL == 0 {
			h.TTL = d.TTL
		}
	}
	if di >= 0 {
		h := a.res.Hosts[di]
		h.PktsIn++
		h.BytesIn += int64(f.OrigLen)
		h.protos[d.App] = true
		if si >= 0 {
			h.peers[si] = true
		}
	}

	p := Pkt{I: a.frame, T: round6(t), S: si, D: di, SP: d.SrcPort, DP: d.DstPort, P: d.App, L: f.OrigLen, F: -1,
		N: d.Info, O: f.Offset, CL: len(f.Data), LT: f.Link, PL: len(d.Payload)}
	if d.L4 != "TCP" && d.L4 != "UDP" {
		p.PL = 0
	}

	fi, dir := a.flow(d, si, di, t, f.OrigLen)
	p.F, p.Dir = fi, dir
	var fl *Flow
	if fi >= 0 {
		fl = a.tr.Flows[fi]
	}
	if d.TCP != nil && fl != nil {
		a.tcp(&p, d, fl, dir, t)
	}
	a.app(&p, d, fl, si, di, t)

	if d.ARP != nil {
		a.claim(d.ARP.SenderIP, d.ARP.SenderMAC)
	}
	if (d.ICMPType == 8 || d.ICMPType == 128) && d.L4 != "" && len(d.Payload) > 512 && len(a.icmpBig) < 200 {
		a.icmpBig = append(a.icmpBig, a.frame)
	}
	if len(a.tr.Packets) < MaxListPackets {
		a.tr.Packets = append(a.tr.Packets, p)
	}
}

func round6(f float64) float64 { return math.Round(f*1e6) / 1e6 }

func (a *analyzer) claim(ip, mac string) {
	if ip == "0.0.0.0" || mac == "" || mac == "00:00:00:00:00:00" {
		return
	}
	if a.arpMACs[ip] == nil {
		a.arpMACs[ip] = map[string]bool{}
	}
	a.arpMACs[ip][mac] = true
	if a.macIPs[mac] == nil {
		a.macIPs[mac] = map[string]bool{}
	}
	a.macIPs[mac][ip] = true
}

// flow finds or creates the conversation for a packet. dir is 0 when the
// packet goes client→server.
func (a *analyzer) flow(d *Decoded, si, di int, t float64, n int) (int, uint8) {
	if si < 0 || di < 0 {
		return -1, 0
	}
	proto := d.L4
	if proto == "" {
		proto = d.App
	}
	var key string
	lo, hi := si, di
	lp, hp := d.SrcPort, d.DstPort
	if lo > hi || (lo == hi && lp > hp) {
		lo, hi, lp, hp = hi, lo, hp, lp
	}
	if proto == "TCP" || proto == "UDP" {
		key = fmt.Sprintf("%s|%d:%d|%d:%d", proto, lo, lp, hi, hp)
	} else {
		key = fmt.Sprintf("%s|%d|%d", proto, lo, hi)
	}
	idx, ok := a.flowIdx[key]
	if !ok {
		if len(a.tr.Flows) >= maxFlows {
			return -1, 0
		}
		f := &Flow{ID: len(a.tr.Flows), Proto: proto, App: "", A: si, B: di, AP: d.SrcPort, BP: d.DstPort, Start: t, End: t}
		// Decide who is the client.
		switch {
		case d.TCP != nil && d.TCP.Flags&(tcpSYN|tcpACK) == tcpSYN|tcpACK:
			f.A, f.B, f.AP, f.BP = di, si, d.DstPort, d.SrcPort
		case d.TCP != nil && d.TCP.Flags&tcpSYN != 0:
			// SYN: sender is the client
		case proto == "TCP" || proto == "UDP":
			if serverish(proto, d.SrcPort, d.DstPort) {
				f.A, f.B, f.AP, f.BP = di, si, d.DstPort, d.SrcPort
			}
		}
		if proto == "TCP" && d.TCP != nil && d.TCP.Flags&tcpSYN == 0 {
			f.State = "midstream"
		}
		idx = f.ID
		a.flowIdx[key] = idx
		a.tr.Flows = append(a.tr.Flows, f)
	}
	f := a.tr.Flows[idx]
	f.End = t
	var dir uint8
	if si != f.A || (si == di && d.SrcPort != f.AP) {
		dir = 1
	}
	pl := int64(len(d.Payload))
	if dir == 0 {
		f.PktsAB++
		f.BytesAB += int64(n)
		f.PayloadAB += pl
	} else {
		f.PktsBA++
		f.BytesBA += int64(n)
		f.PayloadBA += pl
	}
	if app := d.App; app != "" && app != "TCP" && app != "UDP" && f.App == "" {
		f.App = app
	}
	return idx, dir
}

// serverish reports whether src looks like the server side of a first-seen
// packet (well-known source port, ephemeral destination).
func serverish(proto string, sp, dp uint16) bool {
	sk, dk := ServiceName(proto, sp) != "", ServiceName(proto, dp) != ""
	if sk != dk {
		return sk
	}
	return sp < dp && sp < 1024
}

func seqLess(a, b uint32) bool { return int32(a-b) < 0 }

func (a *analyzer) tcp(p *Pkt, d *Decoded, f *Flow, dir uint8, t float64) {
	tc := d.TCP
	flags := tc.Flags
	other := 1 - dir
	if !f.haveISN[dir] {
		f.isn[dir], f.haveISN[dir] = tc.Seq, true
	}
	p.TF = tcpFlagShort(flags)
	p.W = tc.Window
	p.Sq = tc.Seq - f.isn[dir]
	if flags&tcpACK != 0 && f.haveISN[other] {
		p.Ak = tc.Ack - f.isn[other]
	}
	switch {
	case flags&tcpSYN != 0 && flags&tcpACK == 0:
		if f.syn && dir == 0 {
			p.Re = true
		}
		f.syn = true
		f.synTS = t
	case flags&tcpSYN != 0 && flags&tcpACK != 0:
		if !f.synAck && f.syn {
			f.RTT = math.Round((t-f.synTS)*1e6) / 1e3
		}
		f.synAck = true
		if dir == 1 {
			a.res.Hosts[f.B].ports[f.BP] = true
		}
	}
	if flags&tcpFIN != 0 {
		f.fin = true
	}
	if flags&tcpRST != 0 {
		f.rst = true
	}
	// Retransmission: payload that ends at or before data already seen.
	segLen := uint32(len(d.Payload))
	if flags&(tcpSYN|tcpFIN) != 0 {
		segLen++
	}
	if segLen > 0 {
		end := tc.Seq + segLen
		if f.haveEnd[dir] && !seqLess(f.maxEnd[dir], end) && len(d.Payload) > 0 {
			p.Re = true
		}
		if !f.haveEnd[dir] || seqLess(f.maxEnd[dir], end) {
			f.maxEnd[dir], f.haveEnd[dir] = end, true
		}
	}
	if p.Re {
		f.Retrans++
		a.res.TCPRetrans++
	}
	if d.App == "TCP" || d.Info == "" {
		info := fmt.Sprintf("%d → %d [%s] Seq=%d", d.SrcPort, d.DstPort, TCPFlagNames(flags), p.Sq)
		if flags&tcpACK != 0 {
			info += " Ack=" + strconv.FormatUint(uint64(p.Ak), 10)
		}
		info += fmt.Sprintf(" Win=%d Len=%d", tc.Window, len(d.Payload))
		p.N = info
	}
	if p.Re {
		p.N = "[TCP Retransmission] " + p.N
	}
}

func (a *analyzer) app(p *Pkt, d *Decoded, f *Flow, si, di int, t float64) {
	if p.Re {
		return // a retransmitted segment repeats data already parsed
	}
	fid := -1
	if f != nil {
		fid = f.ID
	}
	if d.DNS != nil && si >= 0 && di >= 0 {
		m := d.DNS
		if !m.Response {
			if len(a.res.DNS) < maxRecords && len(m.Qs) > 0 {
				r := &DNSRecord{T: p.T, Pkt: p.I, Client: si, Server: di, Proto: d.App, ID: m.ID, Name: m.Qs[0].Name, Type: DNSTypeName(m.Qs[0].Type), Answers: []DNSAnswer{}}
				a.res.DNS = append(a.res.DNS, r)
				a.dnsPend[fmt.Sprintf("%d|%d|%d", m.ID, si, di)] = r
			}
			if f != nil && f.Name == "" && len(m.Qs) > 0 {
				f.Name = m.Qs[0].Name
			}
		} else {
			key := fmt.Sprintf("%d|%d|%d", m.ID, di, si)
			r := a.dnsPend[key]
			if r == nil && len(a.res.DNS) < maxRecords && len(m.Qs) > 0 {
				r = &DNSRecord{T: p.T, Pkt: p.I, Client: di, Server: si, Proto: d.App, ID: m.ID, Name: m.Qs[0].Name, Type: DNSTypeName(m.Qs[0].Type)}
				a.res.DNS = append(a.res.DNS, r)
			}
			if r != nil && !r.done {
				r.done = true
				delete(a.dnsPend, key)
				r.RCode = RCodeName(m.RCode)
				r.Answers = m.Answers
				if r.Answers == nil {
					r.Answers = []DNSAnswer{}
				}
				if r.Pkt != p.I {
					r.Latency = math.Round((p.T-r.T)*1e6) / 1e3
				}
			}
			for _, ans := range m.Answers {
				if ans.Type == "A" || ans.Type == "AAAA" {
					if hi, ok := a.hostIdx[ans.Value]; ok {
						addName(a.res.Hosts[hi], ans.Name)
					} else if len(a.names[ans.Value]) < 8 {
						// Remember the name for when this address shows up.
						a.names[ans.Value] = append(a.names[ans.Value], ans.Name)
					}
				}
			}
		}
	}
	if d.HTTP != nil && f != nil {
		m := d.HTTP
		if m.Request {
			host := m.Headers["host"]
			if f.Name == "" && host != "" {
				f.Name = host
			}
			if host != "" && di >= 0 {
				addName(a.res.Hosts[di], stripPortStr(host))
			}
			if len(a.res.HTTP) < maxRecords {
				r := &HTTPRecord{T: p.T, Pkt: p.I, Flow: fid, Client: si, Server: di, Method: m.Method, Host: host, URI: truncate(m.URI, 2000),
					UserAgent: m.Headers["user-agent"], ContentType: m.Headers["content-type"]}
				a.res.HTTP = append(a.res.HTTP, r)
				f.pendingHTTP = append(f.pendingHTTP, len(a.res.HTTP)-1)
			}
			if ua := m.Headers["user-agent"]; ua != "" {
				a.uaSeen[ua]++
			}
			a.httpCreds(p, m, fid, si, di)
		} else if len(f.pendingHTTP) > 0 {
			r := a.res.HTTP[f.pendingHTTP[0]]
			f.pendingHTTP = f.pendingHTTP[1:]
			r.Status, r.RespType, r.RespPkt = m.Status, m.Headers["content-type"], p.I
			r.Latency = math.Round((p.T-r.T)*1e6) / 1e3
		}
	}
	if d.TLS != nil && f != nil {
		h := d.TLS
		if h.Client {
			if f.Name == "" && h.SNI != "" {
				f.Name = h.SNI
			}
			if h.SNI != "" && di >= 0 {
				addName(a.res.Hosts[di], h.SNI)
			}
			if len(a.res.TLS) < maxRecords {
				r := &TLSRecord{T: p.T, Pkt: p.I, Flow: fid, Client: si, Server: di, SNI: h.SNI, Offered: TLSVersionName(h.Version), ALPN: h.ALPN, JA3: h.JA3, JA3Hash: h.JA3Hash}
				a.res.TLS = append(a.res.TLS, r)
				a.tlsByFlow[fid] = r
			}
		} else if r := a.tlsByFlow[fid]; r != nil {
			r.Version = TLSVersionName(h.Version)
			r.JA3S = h.JA3Hash
			r.Cipher = fmt.Sprintf("0x%04x", h.Cipher)
			if len(h.ALPN) > 0 {
				r.ALPN = h.ALPN
			}
		}
	}
	if d.DHCP != nil && d.DHCP.Hostname != "" {
		for _, h := range a.res.Hosts {
			if h.MAC == d.DHCP.ClientMAC && h.Kind != "mac" && h.Scope == "private" {
				h.Hostname = d.DHCP.Hostname
			}
		}
		if d.DHCP.YourIP != "0.0.0.0" {
			if hi, ok := a.hostIdx[d.DHCP.YourIP]; ok {
				a.res.Hosts[hi].Hostname = d.DHCP.Hostname
			}
		}
	}
	if f != nil && p.Dir == 0 && len(d.Payload) > 0 && d.L4 == "TCP" {
		a.lineCreds(p, d, f)
	}
}

func addName(h *Host, n string) {
	n = strings.TrimSuffix(strings.ToLower(n), ".")
	if n == "" || len(h.Names) >= 8 {
		return
	}
	for _, x := range h.Names {
		if x == n {
			return
		}
	}
	h.Names = append(h.Names, n)
}

func stripPortStr(h string) string {
	if i := strings.LastIndexByte(h, ':'); i >= 0 && !strings.Contains(h[i:], "]") {
		return h[:i]
	}
	return h
}

func (a *analyzer) cred(c Credential) {
	if len(a.res.Creds) < 2000 {
		a.res.Creds = append(a.res.Creds, c)
	}
}

var userKeys = []string{"username", "user", "login", "email", "user_name", "userid", "uname", "account"}
var passKeys = []string{"password", "passwd", "pass", "pwd", "secret", "passphrase"}

func (a *analyzer) httpCreds(p *Pkt, m *HTTPMsg, fid, si, di int) {
	base := Credential{T: p.T, Pkt: p.I, Flow: fid, Proto: "HTTP", Client: si, Server: di}
	if auth := m.Headers["authorization"]; auth != "" {
		scheme, val, _ := strings.Cut(auth, " ")
		switch strings.ToLower(scheme) {
		case "basic":
			c := base
			c.Kind = "HTTP Basic auth"
			if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(val)); err == nil {
				u, pw, _ := strings.Cut(string(raw), ":")
				c.User, c.Secret = u, pw
			} else {
				c.Secret = val
			}
			a.cred(c)
		case "bearer":
			c := base
			c.Kind, c.Secret = "Bearer token", truncate(strings.TrimSpace(val), 400)
			a.cred(c)
		default:
			c := base
			c.Kind, c.Secret = "Authorization: "+scheme, truncate(val, 400)
			a.cred(c)
		}
	}
	// Credentials in the query string or a form body.
	var vals url.Values
	if i := strings.IndexByte(m.URI, '?'); i >= 0 {
		vals, _ = url.ParseQuery(m.URI[i+1:])
	}
	if strings.Contains(m.Headers["content-type"], "x-www-form-urlencoded") && len(m.Body) > 0 {
		if bv, err := url.ParseQuery(string(m.Body)); err == nil {
			if vals == nil {
				vals = bv
			} else {
				for k, v := range bv {
					vals[k] = v
				}
			}
		}
	}
	if vals == nil {
		return
	}
	lower := map[string]string{}
	for k, v := range vals {
		if len(v) > 0 {
			lower[strings.ToLower(k)] = v[0]
		}
	}
	for _, pk := range passKeys {
		if pw, ok := lower[pk]; ok && pw != "" {
			c := base
			c.Kind, c.Secret = "Form password ("+m.Method+" "+truncate(strings.SplitN(m.URI, "?", 2)[0], 80)+")", pw
			for _, uk := range userKeys {
				if u, ok := lower[uk]; ok {
					c.User = u
					break
				}
			}
			a.cred(c)
			return
		}
	}
}

// lineCreds finds credentials in line-based cleartext protocols.
func (a *analyzer) lineCreds(p *Pkt, d *Decoded, f *Flow) {
	app := f.App
	if app == "" {
		app = portLabel("TCP", f.AP, f.BP)
	}
	if app != "FTP" && app != "POP3" && app != "IMAP" && app != "SMTP" && app != "Telnet" {
		return
	}
	if !printable(d.Payload) {
		return
	}
	line := strings.TrimSpace(firstLine(d.Payload))
	up := strings.ToUpper(line)
	base := Credential{T: p.T, Pkt: p.I, Flow: f.ID, Proto: app, Client: f.A, Server: f.B}
	switch {
	case strings.HasPrefix(up, "USER "):
		c := base
		c.Kind, c.User, c.Secret = app+" USER", strings.TrimSpace(line[5:]), ""
		a.cred(c)
	case strings.HasPrefix(up, "PASS "):
		c := base
		c.Kind, c.Secret = app+" PASS", strings.TrimSpace(line[5:])
		for i := len(a.res.Creds) - 1; i >= 0; i-- { // pair with the USER line
			if a.res.Creds[i].Flow == f.ID && a.res.Creds[i].Secret == "" {
				c.User = a.res.Creds[i].User
				a.res.Creds = append(a.res.Creds[:i], a.res.Creds[i+1:]...)
				break
			}
		}
		a.cred(c)
	case strings.HasPrefix(up, "AUTH PLAIN "):
		c := base
		c.Kind = app + " AUTH PLAIN"
		if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(line[11:])); err == nil {
			parts := strings.Split(string(raw), "\x00")
			if len(parts) == 3 {
				c.User, c.Secret = parts[1], parts[2]
			}
		}
		if c.Secret == "" {
			c.Secret = line[11:]
		}
		a.cred(c)
	default:
		// IMAP: "tag LOGIN user pass"
		fs := strings.Fields(line)
		if app == "IMAP" && len(fs) >= 4 && strings.EqualFold(fs[1], "LOGIN") {
			c := base
			c.Kind, c.User, c.Secret = "IMAP LOGIN", strings.Trim(fs[2], `"`), strings.Trim(fs[3], `"`)
			a.cred(c)
		}
	}
}

func (a *analyzer) finish() {
	r := a.res
	r.Duration = round6(float64(r.End.Sub(r.Start)) / 1e9)
	if r.Duration < 0 {
		r.Duration = 0
	}
	r.Listed = len(a.tr.Packets)
	r.FlowCount = len(a.tr.Flows)
	for l := range a.links {
		r.LinkTypes = append(r.LinkTypes, LinkName(l))
	}
	sort.Strings(r.LinkTypes)
	for _, p := range a.protos {
		r.Protocols = append(r.Protocols, *p)
	}
	sort.Slice(r.Protocols, func(i, j int) bool { return r.Protocols[i].Packets > r.Protocols[j].Packets })

	for _, f := range a.tr.Flows {
		if f.App == "" {
			if l := portLabel(f.Proto, f.AP, f.BP); l != "" && (f.Proto == "TCP" || f.Proto == "UDP") {
				f.App = l
			} else {
				f.App = f.Proto
			}
		}
		if f.Proto == "TCP" {
			switch {
			case f.rst && !f.synAck && f.syn:
				f.State = "rejected"
			case f.syn && !f.synAck && !f.rst:
				f.State = "no reply"
			case f.rst:
				f.State = "reset"
			case f.fin:
				f.State = "closed"
			case f.State == "midstream":
			default:
				f.State = "open"
			}
		}
	}
	for _, h := range r.Hosts {
		for p := range h.protos {
			h.Protocols = append(h.Protocols, p)
		}
		sort.Strings(h.Protocols)
		for p := range h.ports {
			h.Ports = append(h.Ports, p)
		}
		sort.Slice(h.Ports, func(i, j int) bool { return h.Ports[i] < h.Ports[j] })
		h.Peers = len(h.peers)
		h.OSGuess = osFromTTL(h.TTL, h.Scope)
		if h.Protocols == nil {
			h.Protocols = []string{}
		}
		if h.Ports == nil {
			h.Ports = []uint16{}
		}
	}
	a.insights()
	if r.DNS == nil {
		r.DNS = []*DNSRecord{}
	}
	if r.HTTP == nil {
		r.HTTP = []*HTTPRecord{}
	}
	if r.TLS == nil {
		r.TLS = []*TLSRecord{}
	}
	if r.Creds == nil {
		r.Creds = []Credential{}
	}
	if r.Insights == nil {
		r.Insights = []Insight{}
	}
	if r.Warnings == nil {
		r.Warnings = []string{}
	}
	if r.Packets > MaxListPackets {
		r.Warnings = append(r.Warnings, fmt.Sprintf("packet list limited to the first %d of %d packets; statistics cover all packets", MaxListPackets, r.Packets))
	}
	if len(a.tr.Flows) >= maxFlows {
		r.Warnings = append(r.Warnings, fmt.Sprintf("conversation table limited to %d flows", maxFlows))
	}
}

// osFromTTL guesses an OS family from the observed initial TTL. It is only a
// hint and is shown only for local hosts, where hop count is ~0.
func osFromTTL(ttl uint8, scope string) string {
	if ttl == 0 || scope != "private" {
		return ""
	}
	switch {
	case ttl > 128:
		return "Network device / Solaris (TTL 255)"
	case ttl > 64:
		return "Windows (TTL 128)"
	default:
		return "Linux / macOS / Android (TTL 64)"
	}
}

func capInts(v []int, n int) []int {
	if len(v) > n {
		return v[:n]
	}
	return v
}

func (a *analyzer) hname(i int) string {
	if i < 0 || i >= len(a.res.Hosts) {
		return "?"
	}
	h := a.res.Hosts[i]
	if len(h.Names) > 0 {
		return fmt.Sprintf("%s (%s)", h.Addr, h.Names[0])
	}
	return h.Addr
}

func (a *analyzer) insights() {
	r := a.res
	add := func(in Insight) { r.Insights = append(r.Insights, in) }
	flows := a.tr.Flows

	// --- Scans ---------------------------------------------------------
	type pair struct{ a, b int }
	portsByPair := map[pair]map[uint16]bool{}
	openByPair := map[pair]map[uint16]bool{}
	flowsByPair := map[pair][]int{}
	hostsBySrcPort := map[pair]map[int]bool{} // (src, port) -> dsts
	for _, f := range flows {
		if f.Proto != "TCP" || !f.syn || f.PayloadAB+f.PayloadBA > 0 {
			continue
		}
		k := pair{f.A, f.B}
		if portsByPair[k] == nil {
			portsByPair[k], openByPair[k] = map[uint16]bool{}, map[uint16]bool{}
		}
		portsByPair[k][f.BP] = true
		if f.synAck {
			openByPair[k][f.BP] = true
		}
		flowsByPair[k] = append(flowsByPair[k], f.ID)
		sk := pair{f.A, int(f.BP)}
		if hostsBySrcPort[sk] == nil {
			hostsBySrcPort[sk] = map[int]bool{}
		}
		hostsBySrcPort[sk][f.B] = true
	}
	for k, ports := range portsByPair {
		if len(ports) < 15 {
			continue
		}
		var open []string
		for p := range openByPair[k] {
			open = append(open, strconv.Itoa(int(p)))
		}
		sort.Slice(open, func(i, j int) bool { x, _ := strconv.Atoi(open[i]); y, _ := strconv.Atoi(open[j]); return x < y })
		detail := fmt.Sprintf("%s probed %d TCP ports on %s with connection attempts that carried no data.", a.hname(k.a), len(ports), a.hname(k.b))
		if len(open) > 0 {
			detail += " Ports that answered SYN-ACK (open): " + strings.Join(capStr(open, 40), ", ") + "."
		} else {
			detail += " No port answered SYN-ACK."
		}
		add(Insight{Severity: "high", Category: "Reconnaissance", Title: "TCP port scan", Detail: detail, Hosts: []int{k.a, k.b}, Flows: capInts(flowsByPair[k], 200)})
	}
	for k, dsts := range hostsBySrcPort {
		if len(dsts) < 15 {
			continue
		}
		var hs []int
		for h := range dsts {
			hs = append(hs, h)
		}
		sort.Ints(hs)
		add(Insight{Severity: "medium", Category: "Reconnaissance", Title: fmt.Sprintf("Host sweep on port %d", k.b),
			Detail: fmt.Sprintf("%s attempted TCP port %d on %d different hosts.", a.hname(k.a), k.b, len(dsts)), Hosts: append([]int{k.a}, capInts(hs, 50)...)})
	}
	pingTargets := map[int]map[int]bool{}
	for _, f := range flows {
		if f.Proto == "ICMP" || f.Proto == "ICMPv6" {
			if pingTargets[f.A] == nil {
				pingTargets[f.A] = map[int]bool{}
			}
			pingTargets[f.A][f.B] = true
		}
	}
	for src, dsts := range pingTargets {
		if len(dsts) >= 20 {
			add(Insight{Severity: "medium", Category: "Reconnaissance", Title: "ICMP sweep",
				Detail: fmt.Sprintf("%s sent ICMP to %d hosts — typical of a ping sweep.", a.hname(src), len(dsts)), Hosts: []int{src}})
		}
	}

	// --- Credentials and cleartext ------------------------------------
	if len(r.Creds) > 0 {
		kinds := map[string]int{}
		var pk []int
		for _, c := range r.Creds {
			kinds[c.Kind]++
			pk = append(pk, c.Pkt)
		}
		var ks []string
		for k, n := range kinds {
			ks = append(ks, fmt.Sprintf("%s ×%d", k, n))
		}
		sort.Strings(ks)
		add(Insight{Severity: "high", Category: "Credentials", Title: fmt.Sprintf("%d credential(s) sent in cleartext", len(r.Creds)),
			Detail: "Secrets readable by anyone on the path: " + strings.Join(ks, ", ") + ". See the Credentials tab.", Packets: capInts(pk, 200)})
	}
	cleartext := map[string][]int{}
	for _, f := range flows {
		switch f.App {
		case "Telnet", "FTP", "POP3", "IMAP", "SMTP", "Redis", "LDAP", "SNMP", "TFTP", "VNC":
			if f.PayloadAB+f.PayloadBA > 0 {
				cleartext[f.App] = append(cleartext[f.App], f.ID)
			}
		}
	}
	for app, fs := range cleartext {
		sev := "medium"
		if app == "Telnet" || app == "FTP" || app == "TFTP" {
			sev = "high"
		}
		add(Insight{Severity: sev, Category: "Cleartext", Title: app + " traffic is unencrypted",
			Detail: fmt.Sprintf("%d %s conversation(s) carry data without encryption. Follow the stream to read their contents.", len(fs), app), Flows: capInts(fs, 200)})
	}
	if n := len(r.HTTP); n > 0 {
		var fs []int
		seen := map[int]bool{}
		for _, h := range r.HTTP {
			if !seen[h.Flow] {
				seen[h.Flow] = true
				fs = append(fs, h.Flow)
			}
		}
		add(Insight{Severity: "low", Category: "Cleartext", Title: fmt.Sprintf("%d plaintext HTTP request(s)", n),
			Detail: "HTTP without TLS exposes URLs, cookies and bodies and can be modified in transit.", Flows: capInts(fs, 200)})
	}

	// --- ARP ------------------------------------------------------------
	for ip, macs := range a.arpMACs {
		if len(macs) > 1 {
			var ms []string
			for m := range macs {
				ms = append(ms, m)
			}
			sort.Strings(ms)
			var hs []int
			if hi, ok := a.hostIdx[ip]; ok {
				hs = []int{hi}
			}
			add(Insight{Severity: "high", Category: "Spoofing", Title: "Conflicting ARP claims for " + ip,
				Detail: fmt.Sprintf("%d different MAC addresses claimed %s: %s. This is the signature of ARP spoofing / man-in-the-middle (or a failover pair).", len(ms), ip, strings.Join(ms, ", ")), Hosts: hs})
		}
	}
	for m, ips := range a.macIPs {
		if len(ips) >= 5 {
			add(Insight{Severity: "medium", Category: "Spoofing", Title: "One MAC claims many IPs",
				Detail: fmt.Sprintf("%s answered ARP for %d different IPs — a router doing proxy ARP, or an attacker poisoning caches.", m, len(ips))})
		}
	}

	// --- DNS ------------------------------------------------------------
	nx := map[int]int{}
	subs := map[string]map[string]bool{}
	var longNames []int
	for _, d := range r.DNS {
		if d.RCode == "NXDOMAIN" {
			nx[d.Client]++
		}
		labels := strings.Split(d.Name, ".")
		if len(labels) >= 3 {
			base := strings.Join(labels[len(labels)-2:], ".")
			if subs[base] == nil {
				subs[base] = map[string]bool{}
			}
			if len(subs[base]) < 5000 {
				subs[base][strings.Join(labels[:len(labels)-2], ".")] = true
			}
		}
		for _, l := range labels {
			if len(l) >= 40 && entropy(l) > 3.8 {
				longNames = append(longNames, d.Pkt)
				break
			}
		}
	}
	for c, n := range nx {
		if n >= 15 {
			add(Insight{Severity: "medium", Category: "DNS", Title: "Many failed lookups (NXDOMAIN)",
				Detail: fmt.Sprintf("%s received %d NXDOMAIN answers — consistent with DGA malware, typos or misconfiguration.", a.hname(c), n), Hosts: []int{c}})
		}
	}
	for base, s := range subs {
		if len(s) >= 40 {
			hi := 0
			for sub := range s {
				if entropy(sub) > 3.5 && len(sub) > 20 {
					hi++
				}
			}
			if hi*2 >= len(s) {
				add(Insight{Severity: "high", Category: "DNS", Title: "Possible DNS tunneling via " + base,
					Detail: fmt.Sprintf("%d unique, mostly high-entropy subdomains of %s were queried. Data can be smuggled in query names.", len(s), base)})
			}
		}
	}
	if len(longNames) > 0 {
		add(Insight{Severity: "medium", Category: "DNS", Title: "High-entropy DNS labels",
			Detail: fmt.Sprintf("%d queries contain long random-looking labels (≥40 chars). Often encoded data or DGA domains.", len(longNames)), Packets: capInts(longNames, 200)})
	}

	// --- TLS ------------------------------------------------------------
	oldTLS := map[string][]int{}
	for _, t := range r.TLS {
		v := t.Version
		if v == "" {
			v = t.Offered
		}
		switch v {
		case "SSL 3.0", "TLS 1.0", "TLS 1.1":
			oldTLS[v] = append(oldTLS[v], t.Flow)
		}
	}
	for v, fs := range oldTLS {
		sev := "medium"
		if v == "SSL 3.0" {
			sev = "high"
		}
		add(Insight{Severity: sev, Category: "TLS", Title: "Deprecated protocol " + v,
			Detail: fmt.Sprintf("%d handshake(s) negotiated or offered at most %s, which is deprecated and vulnerable.", len(fs), v), Flows: capInts(fs, 200)})
	}
	ja3 := map[string]int{}
	for _, t := range r.TLS {
		ja3[t.JA3Hash]++
	}
	if len(ja3) > 0 {
		add(Insight{Severity: "info", Category: "TLS", Title: fmt.Sprintf("%d distinct TLS client fingerprint(s) (JA3)", len(ja3)),
			Detail: "Each JA3 hash identifies a TLS client implementation. Compare against threat-intel JA3 blocklists; an unexpected one can reveal malware or tooling."})
	}

	// --- Non-standard ports --------------------------------------------
	odd := map[string][]int{}
	for _, f := range flows {
		std := map[string][]uint16{"HTTP": {80, 8080, 8000, 8008, 8888, 3128}, "TLS": {443, 8443, 993, 995, 465, 636, 853, 5223, 5228}, "SSH": {22}}
		if ports, ok := std[f.App]; ok && f.Proto == "TCP" {
			okp := false
			for _, p := range ports {
				if f.BP == p {
					okp = true
				}
			}
			if !okp {
				odd[fmt.Sprintf("%s on port %d", f.App, f.BP)] = append(odd[fmt.Sprintf("%s on port %d", f.App, f.BP)], f.ID)
			}
		}
	}
	for k, fs := range odd {
		add(Insight{Severity: "low", Category: "Anomaly", Title: k, Detail: fmt.Sprintf("%d conversation(s) run %s — services on unusual ports are worth a look (C2, proxies, dev servers).", len(fs), k), Flows: capInts(fs, 200)})
	}

	// --- Beaconing -----------------------------------------------------
	type bk struct {
		a, b int
		port uint16
		app  string
	}
	starts := map[bk][]float64{}
	ids := map[bk][]int{}
	for _, f := range flows {
		if f.Proto != "TCP" && f.Proto != "UDP" {
			continue
		}
		if f.App == "DNS" || f.App == "mDNS" || f.App == "NTP" || f.App == "SSDP" || f.App == "LLMNR" || f.App == "NBNS" || f.App == "DHCP" {
			continue
		}
		k := bk{f.A, f.B, f.BP, f.App}
		starts[k] = append(starts[k], f.Start)
		ids[k] = append(ids[k], f.ID)
	}
	for k, ts := range starts {
		if len(ts) < 8 {
			continue
		}
		sort.Float64s(ts)
		var iv []float64
		for i := 1; i < len(ts); i++ {
			iv = append(iv, ts[i]-ts[i-1])
		}
		mean, sd := meanSD(iv)
		if mean >= 1 && sd/mean < 0.2 {
			add(Insight{Severity: "medium", Category: "Beaconing", Title: fmt.Sprintf("Periodic connections every ~%.1fs", mean),
				Detail: fmt.Sprintf("%s opened %d %s connections to %s:%d at a near-constant interval (jitter %.0f%%). Regular check-ins are typical of C2 beacons or polling agents.",
					a.hname(k.a), len(ts), k.app, a.hname(k.b), k.port, sd/mean*100), Hosts: []int{k.a, k.b}, Flows: capInts(ids[k], 200)})
		}
	}

	// --- Volume ----------------------------------------------------------
	for _, f := range flows {
		if f.BytesAB >= 20<<20 && f.BytesAB > 3*f.BytesBA && f.B >= 0 && r.Hosts[f.B].Scope == "public" {
			add(Insight{Severity: "medium", Category: "Exfiltration", Title: "Large upload to external host",
				Detail: fmt.Sprintf("%s sent %s to %s:%d (%s) — far more than it received.", a.hname(f.A), human(f.BytesAB), a.hname(f.B), f.BP, f.App), Hosts: []int{f.A, f.B}, Flows: []int{f.ID}})
		}
	}
	if len(a.icmpBig) > 0 {
		add(Insight{Severity: "low", Category: "Anomaly", Title: "Large ICMP echo payloads",
			Detail: fmt.Sprintf("%d echo requests carry more than 512 bytes — normal pings are small; large ones can indicate ICMP tunneling.", len(a.icmpBig)), Packets: a.icmpBig})
	}

	// --- Tools in User-Agents -----------------------------------------
	tools := []string{"sqlmap", "nikto", "nmap", "masscan", "gobuster", "dirbuster", "wfuzz", "ffuf", "hydra", "zgrab", "nuclei", "python-requests", "curl/", "wget/", "powershell", "go-http-client"}
	for ua, n := range a.uaSeen {
		l := strings.ToLower(ua)
		for _, t := range tools {
			if strings.Contains(l, t) {
				sev := "info"
				if t == "sqlmap" || t == "nikto" || t == "nmap" || t == "masscan" || t == "gobuster" || t == "dirbuster" || t == "wfuzz" || t == "ffuf" || t == "hydra" || t == "nuclei" {
					sev = "high"
				}
				add(Insight{Severity: sev, Category: "Tooling", Title: "Scripted/tool User-Agent: " + truncate(ua, 60),
					Detail: fmt.Sprintf("%d HTTP request(s) used the User-Agent %q.", n, truncate(ua, 200))})
				break
			}
		}
	}

	// --- TCP health -----------------------------------------------------
	var noReply, rejected []int
	for _, f := range flows {
		switch f.State {
		case "no reply":
			noReply = append(noReply, f.ID)
		case "rejected":
			rejected = append(rejected, f.ID)
		}
	}
	if len(noReply) >= 5 {
		add(Insight{Severity: "low", Category: "Network health", Title: fmt.Sprintf("%d unanswered connection attempts", len(noReply)),
			Detail: "SYNs that never got a reply: filtered ports, dead hosts or packet loss.", Flows: capInts(noReply, 200)})
	}
	if len(rejected) >= 5 && len(portsByPair) == 0 {
		add(Insight{Severity: "low", Category: "Network health", Title: fmt.Sprintf("%d refused connections", len(rejected)),
			Detail: "Connection attempts answered with RST (closed port).", Flows: capInts(rejected, 200)})
	}
	var tcpPkts int
	if ps := a.protos["TCP"]; ps != nil {
		tcpPkts = ps.Packets
	}
	for _, n := range []string{"HTTP", "TLS", "SSH", "FTP", "SMTP", "IMAP", "POP3", "Telnet", "HTTPS", "SMB", "RDP"} {
		if ps := a.protos[n]; ps != nil {
			tcpPkts += ps.Packets
		}
	}
	if tcpPkts > 200 && float64(r.TCPRetrans)/float64(tcpPkts) > 0.03 {
		add(Insight{Severity: "low", Category: "Network health", Title: fmt.Sprintf("High TCP retransmission rate (%.1f%%)", float64(r.TCPRetrans)/float64(tcpPkts)*100),
			Detail: fmt.Sprintf("%d retransmitted segments — loss, congestion or a struggling link.", r.TCPRetrans)})
	}

	sevRank := map[string]int{"high": 0, "medium": 1, "low": 2, "info": 3}
	sort.SliceStable(r.Insights, func(i, j int) bool { return sevRank[r.Insights[i].Severity] < sevRank[r.Insights[j].Severity] })
}

func capStr(v []string, n int) []string {
	if len(v) > n {
		return append(v[:n:n], "…")
	}
	return v
}

func meanSD(v []float64) (float64, float64) {
	if len(v) == 0 {
		return 0, 0
	}
	var s float64
	for _, x := range v {
		s += x
	}
	m := s / float64(len(v))
	var ss float64
	for _, x := range v {
		ss += (x - m) * (x - m)
	}
	return m, math.Sqrt(ss / float64(len(v)))
}

func entropy(s string) float64 {
	if s == "" {
		return 0
	}
	var c [256]int
	for i := 0; i < len(s); i++ {
		c[s[i]]++
	}
	var e float64
	n := float64(len(s))
	for _, x := range c {
		if x > 0 {
			p := float64(x) / n
			e -= p * math.Log2(p)
		}
	}
	return e
}

func human(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}
