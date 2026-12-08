package pcap

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Field is one dissected field with the byte range it occupies in the frame,
// so the UI can highlight it in the hex view.
type Field struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Start int    `json:"start"`
	End   int    `json:"end"`
}

// Layer is one protocol layer of a dissected frame.
type Layer struct {
	Name    string  `json:"name"`
	Summary string  `json:"summary"`
	Start   int     `json:"start"`
	End     int     `json:"end"`
	Fields  []Field `json:"fields"`
}

// TCPInfo is the TCP header state needed for analysis.
type TCPInfo struct {
	Seq, Ack uint32
	Flags    uint8
	Window   uint16
}

const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpPSH = 0x08
	tcpACK = 0x10
	tcpURG = 0x20
)

// ARPInfo is a decoded ARP message.
type ARPInfo struct {
	Op                  uint16
	SenderMAC, SenderIP string
	TargetMAC, TargetIP string
}

// DNSMsg is a decoded DNS message.
type DNSMsg struct {
	ID       uint16
	Response bool
	RCode    uint8
	Qs       []DNSQuestion
	Answers  []DNSAnswer
}

type DNSQuestion struct {
	Name string
	Type uint16
}

type DNSAnswer struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
	TTL   uint32 `json:"ttl"`
}

// HTTPMsg is the head of an HTTP/1.x request or response.
type HTTPMsg struct {
	Request bool
	Method  string
	URI     string
	Version string
	Status  int
	Reason  string
	Headers map[string]string // lower-cased names
	Body    []byte            // whatever body bytes sit in this segment
}

// TLSHello is a decoded ClientHello or ServerHello.
type TLSHello struct {
	Client  bool
	Version uint16 // highest offered / negotiated
	SNI     string
	ALPN    []string
	Ciphers int
	JA3     string
	JA3Hash string
	Cipher  uint16 // server-selected
}

// DHCPInfo is a minimal decoded DHCP message.
type DHCPInfo struct {
	MsgType   uint8
	ClientMAC string
	Hostname  string
	YourIP    string
	XID       uint32
}

// Decoded is the result of dissecting one frame.
type Decoded struct {
	SrcMAC, DstMAC   string
	Net              string // IPv4, IPv6, ARP or ""
	Src, Dst         string // IP addresses, or MACs for non-IP frames
	TTL              uint8
	Fragment         bool
	L4               string // TCP, UDP, ICMP, ICMPv6 or ""
	SrcPort, DstPort uint16
	TCP              *TCPInfo
	Payload          []byte
	ICMPType         uint8
	ICMPCode         uint8
	App              string // highest protocol label
	Info             string
	ARP              *ARPInfo
	DNS              *DNSMsg
	HTTP             *HTTPMsg
	TLS              *TLSHello
	DHCP             *DHCPInfo
	Layers           []Layer
}

type dissector struct {
	data   []byte
	detail bool
	d      *Decoded
	cur    *Layer
}

// Decode dissects a frame. With detail it also builds the field tree.
func Decode(data []byte, link uint32, detail bool) *Decoded {
	ds := &dissector{data: data, detail: detail, d: &Decoded{}}
	ds.link(link)
	if ds.d.App == "" {
		switch {
		case ds.d.L4 != "":
			ds.d.App = ds.d.L4
		case ds.d.Net != "":
			ds.d.App = ds.d.Net
		default:
			ds.d.App = "Other"
		}
	}
	return ds.d
}

func (s *dissector) layer(name string, start, end int, summary string) {
	if !s.detail {
		return
	}
	if end > len(s.data) {
		end = len(s.data)
	}
	s.d.Layers = append(s.d.Layers, Layer{Name: name, Summary: summary, Start: start, End: end})
	s.cur = &s.d.Layers[len(s.d.Layers)-1]
}

func (s *dissector) field(name, value string, start, end int) {
	if !s.detail || s.cur == nil {
		return
	}
	if end > len(s.data) {
		end = len(s.data)
	}
	s.cur.Fields = append(s.cur.Fields, Field{Name: name, Value: value, Start: start, End: end})
}

func mac(b []byte) string {
	if len(b) < 6 {
		return ""
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}

func (s *dissector) link(link uint32) {
	b := s.data
	switch link {
	case 1: // Ethernet
		if len(b) < 14 {
			s.d.Info = "Truncated Ethernet frame"
			return
		}
		s.d.DstMAC, s.d.SrcMAC = mac(b[0:6]), mac(b[6:12])
		et := binary.BigEndian.Uint16(b[12:14])
		off := 14
		s.layer("Ethernet II", 0, 14, fmt.Sprintf("Src: %s, Dst: %s", s.d.SrcMAC, s.d.DstMAC))
		s.field("Destination", s.d.DstMAC, 0, 6)
		s.field("Source", s.d.SrcMAC, 6, 12)
		for (et == 0x8100 || et == 0x88a8) && len(b) >= off+4 {
			vlan := binary.BigEndian.Uint16(b[off:off+2]) & 0x0fff
			s.field("802.1Q VLAN", strconv.Itoa(int(vlan)), off, off+2)
			et = binary.BigEndian.Uint16(b[off+2 : off+4])
			off += 4
		}
		s.field("Type", etherTypeName(et), off-2, off)
		if et < 0x0600 { // 802.3 length field (LLC): STP, CDP, ...
			s.d.Src, s.d.Dst = s.d.SrcMAC, s.d.DstMAC
			s.d.App = "LLC"
			if len(b) >= off+3 && b[off] == 0x42 && b[off+1] == 0x42 {
				s.d.App = "STP"
			}
			s.d.Info = "IEEE 802.3 frame"
			return
		}
		s.ether(et, off)
	case 0, 108: // BSD / OpenBSD loopback
		if len(b) < 4 {
			return
		}
		fam := binary.LittleEndian.Uint32(b[0:4])
		if fam > 0xffff {
			fam = binary.BigEndian.Uint32(b[0:4])
		}
		s.layer("Null/Loopback", 0, 4, "Family: "+strconv.Itoa(int(fam)))
		switch fam {
		case 2:
			s.ipv4(4)
		case 24, 28, 30:
			s.ipv6(4)
		}
	case 12, 14, 101, 228, 229:
		s.rawIP(0)
	case 113: // Linux SLL
		if len(b) < 16 {
			return
		}
		alen := int(binary.BigEndian.Uint16(b[4:6]))
		if alen == 6 {
			s.d.SrcMAC = mac(b[6:12])
		}
		s.layer("Linux cooked capture", 0, 16, "")
		s.field("Packet type", strconv.Itoa(int(binary.BigEndian.Uint16(b[0:2]))), 0, 2)
		if s.d.SrcMAC != "" {
			s.field("Source", s.d.SrcMAC, 6, 12)
		}
		s.ether(binary.BigEndian.Uint16(b[14:16]), 16)
	case 276: // Linux SLL2
		if len(b) < 20 {
			return
		}
		if b[11] == 6 {
			s.d.SrcMAC = mac(b[12:18])
		}
		s.layer("Linux cooked capture v2", 0, 20, "")
		s.field("Protocol", etherTypeName(binary.BigEndian.Uint16(b[0:2])), 0, 2)
		s.field("Interface index", strconv.Itoa(int(binary.BigEndian.Uint32(b[4:8]))), 4, 8)
		s.ether(binary.BigEndian.Uint16(b[0:2]), 20)
	case 105, 127:
		s.d.App = "802.11"
		s.d.Info = "IEEE 802.11 wireless frame"
	default:
		s.d.Info = "Unsupported link type " + LinkName(link)
	}
}

func (s *dissector) rawIP(off int) {
	if len(s.data) <= off {
		return
	}
	switch s.data[off] >> 4 {
	case 4:
		s.ipv4(off)
	case 6:
		s.ipv6(off)
	}
}

func etherTypeName(et uint16) string {
	switch et {
	case 0x0800:
		return "IPv4 (0x0800)"
	case 0x86dd:
		return "IPv6 (0x86dd)"
	case 0x0806:
		return "ARP (0x0806)"
	case 0x8100:
		return "802.1Q (0x8100)"
	case 0x88cc:
		return "LLDP (0x88cc)"
	case 0x888e:
		return "EAPOL (0x888e)"
	}
	return fmt.Sprintf("0x%04x", et)
}

func (s *dissector) ether(et uint16, off int) {
	switch et {
	case 0x0800:
		s.ipv4(off)
	case 0x86dd:
		s.ipv6(off)
	case 0x0806:
		s.arp(off)
	case 0x88cc:
		s.d.App, s.d.Info = "LLDP", "Link Layer Discovery Protocol"
		s.d.Src, s.d.Dst = s.d.SrcMAC, s.d.DstMAC
	case 0x888e:
		s.d.App, s.d.Info = "EAPOL", "802.1X authentication"
		s.d.Src, s.d.Dst = s.d.SrcMAC, s.d.DstMAC
	default:
		s.d.Src, s.d.Dst = s.d.SrcMAC, s.d.DstMAC
		s.d.Info = "Ethertype " + etherTypeName(et)
	}
}

func (s *dissector) arp(off int) {
	b := s.data
	if len(b) < off+28 {
		return
	}
	a := &ARPInfo{
		Op:        binary.BigEndian.Uint16(b[off+6 : off+8]),
		SenderMAC: mac(b[off+8 : off+14]),
		SenderIP:  netip.AddrFrom4([4]byte(b[off+14 : off+18])).String(),
		TargetMAC: mac(b[off+18 : off+24]),
		TargetIP:  netip.AddrFrom4([4]byte(b[off+24 : off+28])).String(),
	}
	s.d.ARP, s.d.Net, s.d.App = a, "ARP", "ARP"
	s.d.Src, s.d.Dst = a.SenderIP, a.TargetIP
	switch a.Op {
	case 1:
		if a.SenderIP == a.TargetIP {
			s.d.Info = "Gratuitous ARP for " + a.SenderIP
		} else {
			s.d.Info = fmt.Sprintf("Who has %s? Tell %s", a.TargetIP, a.SenderIP)
		}
	case 2:
		s.d.Info = fmt.Sprintf("%s is at %s", a.SenderIP, a.SenderMAC)
	default:
		s.d.Info = "ARP opcode " + strconv.Itoa(int(a.Op))
	}
	s.layer("Address Resolution Protocol", off, off+28, map[uint16]string{1: "request", 2: "reply"}[a.Op])
	s.field("Opcode", strconv.Itoa(int(a.Op)), off+6, off+8)
	s.field("Sender MAC", a.SenderMAC, off+8, off+14)
	s.field("Sender IP", a.SenderIP, off+14, off+18)
	s.field("Target MAC", a.TargetMAC, off+18, off+24)
	s.field("Target IP", a.TargetIP, off+24, off+28)
}

func (s *dissector) ipv4(off int) {
	b := s.data
	if len(b) < off+20 {
		s.d.Info = "Truncated IPv4"
		return
	}
	ihl := int(b[off]&0x0f) * 4
	if ihl < 20 || len(b) < off+ihl {
		s.d.Info = "Bad IPv4 header"
		return
	}
	total := int(binary.BigEndian.Uint16(b[off+2 : off+4]))
	end := off + total
	if total < ihl || end > len(b) {
		end = len(b)
	}
	proto := b[off+9]
	src := netip.AddrFrom4([4]byte(b[off+12 : off+16])).String()
	dst := netip.AddrFrom4([4]byte(b[off+16 : off+20])).String()
	flagsFrag := binary.BigEndian.Uint16(b[off+6 : off+8])
	fragOff := flagsFrag & 0x1fff
	s.d.Net, s.d.Src, s.d.Dst, s.d.TTL = "IPv4", src, dst, b[off+8]
	s.layer("Internet Protocol Version 4", off, end, fmt.Sprintf("Src: %s, Dst: %s", src, dst))
	s.field("Header length", strconv.Itoa(ihl)+" bytes", off, off+1)
	s.field("DSCP/ECN", fmt.Sprintf("0x%02x", b[off+1]), off+1, off+2)
	s.field("Total length", strconv.Itoa(total), off+2, off+4)
	s.field("Identification", fmt.Sprintf("0x%04x", binary.BigEndian.Uint16(b[off+4:off+6])), off+4, off+6)
	var fl []string
	if flagsFrag&0x4000 != 0 {
		fl = append(fl, "DF")
	}
	if flagsFrag&0x2000 != 0 {
		fl = append(fl, "MF")
	}
	s.field("Flags", strings.Join(fl, ", "), off+6, off+7)
	s.field("Fragment offset", strconv.Itoa(int(fragOff)*8), off+6, off+8)
	s.field("TTL", strconv.Itoa(int(b[off+8])), off+8, off+9)
	s.field("Protocol", ipProtoName(proto), off+9, off+10)
	s.field("Checksum", fmt.Sprintf("0x%04x", binary.BigEndian.Uint16(b[off+10:off+12])), off+10, off+12)
	s.field("Source", src, off+12, off+16)
	s.field("Destination", dst, off+16, off+20)
	if fragOff != 0 {
		s.d.Fragment = true
		s.d.App = "IPv4"
		s.d.Info = fmt.Sprintf("Fragmented IP protocol (proto=%s, off=%d)", ipProtoName(proto), int(fragOff)*8)
		return
	}
	if flagsFrag&0x2000 != 0 {
		s.d.Fragment = true
	}
	s.l4(proto, off+ihl, end, false)
}

func (s *dissector) ipv6(off int) {
	b := s.data
	if len(b) < off+40 {
		s.d.Info = "Truncated IPv6"
		return
	}
	plen := int(binary.BigEndian.Uint16(b[off+4 : off+6]))
	end := off + 40 + plen
	if end > len(b) || plen == 0 {
		end = len(b)
	}
	next := b[off+6]
	src := netip.AddrFrom16([16]byte(b[off+8 : off+24])).String()
	dst := netip.AddrFrom16([16]byte(b[off+24 : off+40])).String()
	s.d.Net, s.d.Src, s.d.Dst, s.d.TTL = "IPv6", src, dst, b[off+7]
	s.layer("Internet Protocol Version 6", off, end, fmt.Sprintf("Src: %s, Dst: %s", src, dst))
	s.field("Payload length", strconv.Itoa(plen), off+4, off+6)
	s.field("Next header", ipProtoName(next), off+6, off+7)
	s.field("Hop limit", strconv.Itoa(int(b[off+7])), off+7, off+8)
	s.field("Source", src, off+8, off+24)
	s.field("Destination", dst, off+24, off+40)
	p := off + 40
	for i := 0; i < 8; i++ {
		switch next {
		case 0, 43, 60: // hop-by-hop, routing, destination options
			if len(b) < p+8 {
				return
			}
			s.field("Extension header", ipProtoName(next), p, p+int(b[p+1])*8+8)
			next, p = b[p], p+int(b[p+1])*8+8
		case 44: // fragment
			if len(b) < p+8 {
				return
			}
			s.d.Fragment = true
			fo := binary.BigEndian.Uint16(b[p+2:p+4]) >> 3
			s.field("Fragment header", fmt.Sprintf("offset %d", fo*8), p, p+8)
			if fo != 0 {
				s.d.App, s.d.Info = "IPv6", "IPv6 fragment"
				return
			}
			next, p = b[p], p+8
		case 51: // AH
			if len(b) < p+2 {
				return
			}
			next, p = b[p], p+(int(b[p+1])+2)*4
		default:
			s.l4(next, p, end, true)
			return
		}
		if p > end {
			return
		}
	}
}

func ipProtoName(p uint8) string {
	switch p {
	case 1:
		return "ICMP (1)"
	case 2:
		return "IGMP (2)"
	case 6:
		return "TCP (6)"
	case 17:
		return "UDP (17)"
	case 41:
		return "IPv6 encap (41)"
	case 47:
		return "GRE (47)"
	case 50:
		return "ESP (50)"
	case 51:
		return "AH (51)"
	case 58:
		return "ICMPv6 (58)"
	case 89:
		return "OSPF (89)"
	case 132:
		return "SCTP (132)"
	}
	return strconv.Itoa(int(p))
}

func (s *dissector) l4(proto uint8, off, end int, v6 bool) {
	b := s.data
	if off > end || end > len(b) {
		return
	}
	switch proto {
	case 6:
		if end-off < 20 {
			s.d.Info = "Truncated TCP"
			return
		}
		h := b[off:end]
		doff := int(h[12]>>4) * 4
		if doff < 20 || doff > len(h) {
			doff = 20
		}
		t := &TCPInfo{
			Seq: binary.BigEndian.Uint32(h[4:8]), Ack: binary.BigEndian.Uint32(h[8:12]),
			Flags: h[13], Window: binary.BigEndian.Uint16(h[14:16]),
		}
		s.d.L4, s.d.TCP = "TCP", t
		s.d.SrcPort, s.d.DstPort = binary.BigEndian.Uint16(h[0:2]), binary.BigEndian.Uint16(h[2:4])
		s.d.Payload = h[doff:]
		s.layer("Transmission Control Protocol", off, off+doff,
			fmt.Sprintf("Src Port: %d, Dst Port: %d, Seq: %d, Len: %d", s.d.SrcPort, s.d.DstPort, t.Seq, len(s.d.Payload)))
		s.field("Source port", strconv.Itoa(int(s.d.SrcPort)), off, off+2)
		s.field("Destination port", strconv.Itoa(int(s.d.DstPort)), off+2, off+4)
		s.field("Sequence number (raw)", strconv.FormatUint(uint64(t.Seq), 10), off+4, off+8)
		s.field("Acknowledgment (raw)", strconv.FormatUint(uint64(t.Ack), 10), off+8, off+12)
		s.field("Header length", strconv.Itoa(doff)+" bytes", off+12, off+13)
		s.field("Flags", TCPFlagNames(t.Flags), off+13, off+14)
		s.field("Window", strconv.Itoa(int(t.Window)), off+14, off+16)
		s.field("Checksum", fmt.Sprintf("0x%04x", binary.BigEndian.Uint16(h[16:18])), off+16, off+18)
		if doff > 20 {
			s.field("Options", tcpOptions(h[20:doff]), off+20, off+doff)
		}
		s.tcpApp(off + doff)
	case 17:
		if end-off < 8 {
			s.d.Info = "Truncated UDP"
			return
		}
		h := b[off:end]
		s.d.L4 = "UDP"
		s.d.SrcPort, s.d.DstPort = binary.BigEndian.Uint16(h[0:2]), binary.BigEndian.Uint16(h[2:4])
		s.d.Payload = h[8:]
		s.layer("User Datagram Protocol", off, off+8, fmt.Sprintf("Src Port: %d, Dst Port: %d", s.d.SrcPort, s.d.DstPort))
		s.field("Source port", strconv.Itoa(int(s.d.SrcPort)), off, off+2)
		s.field("Destination port", strconv.Itoa(int(s.d.DstPort)), off+2, off+4)
		s.field("Length", strconv.Itoa(int(binary.BigEndian.Uint16(h[4:6]))), off+4, off+6)
		s.field("Checksum", fmt.Sprintf("0x%04x", binary.BigEndian.Uint16(h[6:8])), off+6, off+8)
		s.d.Info = fmt.Sprintf("%d → %d Len=%d", s.d.SrcPort, s.d.DstPort, len(s.d.Payload))
		s.udpApp(off + 8)
	case 1, 58:
		if end-off < 4 {
			return
		}
		s.d.ICMPType, s.d.ICMPCode = b[off], b[off+1]
		name := "ICMP"
		if proto == 58 || v6 {
			name = "ICMPv6"
		}
		s.d.L4, s.d.App = name, name
		s.d.Info = icmpInfo(name, b[off], b[off+1], b[off:end])
		s.layer(map[string]string{"ICMP": "Internet Control Message Protocol", "ICMPv6": "Internet Control Message Protocol v6"}[name], off, end, s.d.Info)
		s.field("Type", strconv.Itoa(int(b[off])), off, off+1)
		s.field("Code", strconv.Itoa(int(b[off+1])), off+1, off+2)
		s.field("Checksum", fmt.Sprintf("0x%04x", binary.BigEndian.Uint16(b[off+2:off+4])), off+2, off+4)
		if (b[off] == 8 || b[off] == 0 || b[off] == 128 || b[off] == 129) && end-off >= 8 {
			s.field("Identifier", strconv.Itoa(int(binary.BigEndian.Uint16(b[off+4:off+6]))), off+4, off+6)
			s.field("Sequence", strconv.Itoa(int(binary.BigEndian.Uint16(b[off+6:off+8]))), off+6, off+8)
		}
		s.d.Payload = b[off+4 : end]
	case 2:
		s.d.App, s.d.Info = "IGMP", "Internet Group Management Protocol"
	case 47:
		s.d.App, s.d.Info = "GRE", "Generic Routing Encapsulation"
	case 50:
		s.d.App, s.d.Info = "ESP", "IPsec Encapsulating Security Payload"
	case 89:
		s.d.App, s.d.Info = "OSPF", "Open Shortest Path First"
	default:
		s.d.Info = "IP protocol " + ipProtoName(proto)
	}
}

func tcpOptions(b []byte) string {
	var out []string
	for i := 0; i < len(b); {
		k := b[i]
		if k == 0 {
			break
		}
		if k == 1 {
			i++
			continue
		}
		if i+1 >= len(b) || int(b[i+1]) < 2 || i+int(b[i+1]) > len(b) {
			break
		}
		l := int(b[i+1])
		v := b[i+2 : i+l]
		switch k {
		case 2:
			if len(v) == 2 {
				out = append(out, "MSS="+strconv.Itoa(int(binary.BigEndian.Uint16(v))))
			}
		case 3:
			if len(v) == 1 {
				out = append(out, "WS="+strconv.Itoa(1<<v[0]))
			}
		case 4:
			out = append(out, "SACK_PERM")
		case 5:
			out = append(out, "SACK")
		case 8:
			out = append(out, "TS")
		default:
			out = append(out, "opt"+strconv.Itoa(int(k)))
		}
		i += l
	}
	return strings.Join(out, " ")
}

// TCPFlagNames renders flags Wireshark-style: "SYN, ACK".
func TCPFlagNames(f uint8) string {
	var out []string
	for _, x := range []struct {
		bit  uint8
		name string
	}{{tcpSYN, "SYN"}, {tcpFIN, "FIN"}, {tcpRST, "RST"}, {tcpPSH, "PSH"}, {tcpACK, "ACK"}, {tcpURG, "URG"}} {
		if f&x.bit != 0 {
			out = append(out, x.name)
		}
	}
	return strings.Join(out, ", ")
}

// tcpFlagShort renders flags compactly: "SA", "PA", "FA", "R".
func tcpFlagShort(f uint8) string {
	var sb strings.Builder
	for _, x := range []struct {
		bit uint8
		c   byte
	}{{tcpSYN, 'S'}, {tcpFIN, 'F'}, {tcpRST, 'R'}, {tcpPSH, 'P'}, {tcpACK, 'A'}, {tcpURG, 'U'}} {
		if f&x.bit != 0 {
			sb.WriteByte(x.c)
		}
	}
	return sb.String()
}

func icmpInfo(name string, typ, code uint8, b []byte) string {
	if name == "ICMP" {
		switch typ {
		case 0:
			return "Echo (ping) reply"
		case 8:
			return "Echo (ping) request"
		case 3:
			return "Destination unreachable (" + unreachName(code) + ")"
		case 5:
			return "Redirect"
		case 11:
			return "Time-to-live exceeded"
		}
		return fmt.Sprintf("Type %d code %d", typ, code)
	}
	switch typ {
	case 1:
		return "Destination unreachable"
	case 3:
		return "Time exceeded"
	case 128:
		return "Echo (ping) request"
	case 129:
		return "Echo (ping) reply"
	case 133:
		return "Router Solicitation"
	case 134:
		return "Router Advertisement"
	case 135:
		if len(b) >= 24 {
			return "Neighbor Solicitation for " + netip.AddrFrom16([16]byte(b[8:24])).String()
		}
		return "Neighbor Solicitation"
	case 136:
		if len(b) >= 24 {
			return "Neighbor Advertisement " + netip.AddrFrom16([16]byte(b[8:24])).String()
		}
		return "Neighbor Advertisement"
	case 143:
		return "Multicast Listener Report v2"
	}
	return fmt.Sprintf("Type %d code %d", typ, code)
}

func unreachName(code uint8) string {
	switch code {
	case 0:
		return "Network unreachable"
	case 1:
		return "Host unreachable"
	case 3:
		return "Port unreachable"
	case 13:
		return "Administratively prohibited"
	}
	return "code " + strconv.Itoa(int(code))
}

// portApp names well-known services by port.
var tcpPorts = map[uint16]string{
	20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 88: "Kerberos",
	110: "POP3", 111: "RPC", 135: "MSRPC", 139: "NetBIOS", 143: "IMAP", 179: "BGP", 389: "LDAP", 443: "HTTPS",
	445: "SMB", 465: "SMTPS", 587: "SMTP", 636: "LDAPS", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1883: "MQTT",
	2049: "NFS", 3306: "MySQL", 3389: "RDP", 5060: "SIP", 5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM",
	6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 9200: "Elasticsearch", 27017: "MongoDB",
}

var udpPorts = map[uint16]string{
	53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 123: "NTP", 137: "NBNS", 138: "NetBIOS", 161: "SNMP", 162: "SNMP",
	443: "QUIC", 500: "IKE", 514: "Syslog", 546: "DHCPv6", 547: "DHCPv6", 1900: "SSDP", 3478: "STUN", 4500: "IPsec-NAT",
	5353: "mDNS", 5355: "LLMNR", 51820: "WireGuard",
}

// ServiceName names a TCP/UDP port, or "".
func ServiceName(l4 string, port uint16) string {
	if l4 == "UDP" {
		return udpPorts[port]
	}
	return tcpPorts[port]
}

func portLabel(l4 string, a, b uint16) string {
	if n := ServiceName(l4, a); n != "" && (a < b || ServiceName(l4, b) == "") {
		return n
	}
	return ServiceName(l4, b)
}

var httpMethods = []string{"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "}

func (s *dissector) tcpApp(off int) {
	p := s.d.Payload
	sp, dp := s.d.SrcPort, s.d.DstPort
	label := portLabel("TCP", sp, dp)
	if len(p) == 0 {
		return
	}
	switch {
	case isHTTP(p):
		s.http(off)
		return
	case len(p) >= 5 && p[0] >= 0x14 && p[0] <= 0x18 && p[1] == 3 && p[2] <= 4:
		s.tls(off)
		return
	case bytesHasPrefix(p, "SSH-"):
		s.d.App = "SSH"
		line := firstLine(p)
		s.d.Info = "Protocol: " + line
		s.layer("SSH Protocol", off, off+len(p), line)
		s.field("Banner", line, off, off+len(line))
		return
	case (sp == 53 || dp == 53) && len(p) > 14:
		s.dns(off+2, p[2:], "DNS")
		return
	}
	switch label {
	case "FTP", "SMTP", "POP3", "IMAP", "Telnet", "Redis":
		if label == "Telnet" || printable(p) {
			s.d.App = label
			line := firstLine(p)
			s.d.Info = label + ": " + truncate(line, 120)
			s.layer(label, off, off+len(p), "")
			s.field("Line", truncate(line, 400), off, off+len(line))
		}
	case "SSH", "HTTPS", "RDP", "SMB", "MySQL", "PostgreSQL", "MSSQL", "LDAP", "Kerberos", "MongoDB", "VNC", "MQTT", "BGP":
		s.d.App = label
		s.layer(label, off, off+len(p), fmt.Sprintf("%d bytes", len(p)))
	}
}

func (s *dissector) udpApp(off int) {
	p := s.d.Payload
	sp, dp := s.d.SrcPort, s.d.DstPort
	is := func(port uint16) bool { return sp == port || dp == port }
	switch {
	case is(53) || is(5353) || is(5355) || is(137):
		label := "DNS"
		if is(5353) {
			label = "mDNS"
		} else if is(5355) {
			label = "LLMNR"
		} else if is(137) {
			label = "NBNS"
		}
		s.dns(off, p, label)
	case is(67) || is(68):
		s.dhcp(off, p)
	case is(123) && len(p) >= 48:
		s.d.App = "NTP"
		mode := p[0] & 7
		s.d.Info = "NTP " + map[uint8]string{1: "symmetric active", 2: "symmetric passive", 3: "client", 4: "server", 5: "broadcast"}[mode]
		s.layer("Network Time Protocol", off, off+len(p), s.d.Info)
		s.field("Version", strconv.Itoa(int(p[0]>>3&7)), off, off+1)
		s.field("Mode", strconv.Itoa(int(mode)), off, off+1)
		s.field("Stratum", strconv.Itoa(int(p[1])), off+1, off+2)
	case is(1900):
		s.d.App = "SSDP"
		s.d.Info = truncate(firstLine(p), 120)
		s.layer("Simple Service Discovery Protocol", off, off+len(p), "")
		s.field("Request line", s.d.Info, off, off+len(firstLine(p)))
	case is(443):
		s.d.App = "QUIC"
		if len(p) > 0 && p[0]&0x80 != 0 {
			s.d.Info = "QUIC long header"
			if len(p) >= 5 {
				s.d.Info += fmt.Sprintf(", version 0x%08x", binary.BigEndian.Uint32(p[1:5]))
			}
		} else {
			s.d.Info = "QUIC short header (protected payload)"
		}
		s.layer("QUIC", off, off+len(p), s.d.Info)
	case is(3478):
		s.d.App, s.d.Info = "STUN", "STUN message"
	default:
		if l := portLabel("UDP", sp, dp); l != "" {
			s.d.App = l
			s.layer(l, off, off+len(p), fmt.Sprintf("%d bytes", len(p)))
		}
	}
}

func bytesHasPrefix(b []byte, p string) bool { return len(b) >= len(p) && string(b[:len(p)]) == p }

func isHTTP(p []byte) bool {
	if bytesHasPrefix(p, "HTTP/1.") {
		return true
	}
	for _, m := range httpMethods {
		if bytesHasPrefix(p, m) {
			return true
		}
	}
	return false
}

func firstLine(p []byte) string {
	n := len(p)
	if n > 2048 {
		n = 2048
	}
	for i := 0; i < n; i++ {
		if p[i] == '\r' || p[i] == '\n' {
			return string(p[:i])
		}
	}
	return string(p[:n])
}

func printable(p []byte) bool {
	n := len(p)
	if n > 64 {
		n = 64
	}
	for _, c := range p[:n] {
		if (c < 0x20 || c > 0x7e) && c != '\r' && c != '\n' && c != '\t' {
			return false
		}
	}
	return n > 0
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func (s *dissector) http(off int) {
	p := s.d.Payload
	headEnd := strings.Index(string(p[:min(len(p), 16384)]), "\r\n\r\n")
	head := p
	var body []byte
	if headEnd >= 0 {
		head, body = p[:headEnd], p[headEnd+4:]
	}
	lines := strings.Split(string(head), "\r\n")
	m := &HTTPMsg{Headers: map[string]string{}, Body: body}
	parts := strings.SplitN(lines[0], " ", 3)
	if strings.HasPrefix(lines[0], "HTTP/") {
		m.Version = parts[0]
		if len(parts) > 1 {
			m.Status, _ = strconv.Atoi(parts[1])
		}
		if len(parts) > 2 {
			m.Reason = parts[2]
		}
	} else {
		m.Request = true
		m.Method = parts[0]
		if len(parts) > 1 {
			m.URI = parts[1]
		}
		if len(parts) > 2 {
			m.Version = parts[2]
		}
	}
	s.d.App, s.d.HTTP = "HTTP", m
	s.d.Info = truncate(lines[0], 160)
	s.layer("Hypertext Transfer Protocol", off, off+len(p), truncate(lines[0], 100))
	pos := off
	for i, l := range lines {
		if i > 0 {
			if k, v, ok := strings.Cut(l, ":"); ok {
				m.Headers[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
				s.field(strings.TrimSpace(k), truncate(strings.TrimSpace(v), 400), pos, pos+len(l))
			}
		} else {
			s.field("Start line", l, pos, pos+len(l))
		}
		pos += len(l) + 2
	}
	if len(body) > 0 {
		s.field("Body", fmt.Sprintf("%d bytes in this segment", len(body)), off+headEnd+4, off+len(p))
	}
}

func (s *dissector) tls(off int) {
	p := s.d.Payload
	s.d.App = "TLS"
	recType := p[0]
	ver := binary.BigEndian.Uint16(p[1:3])
	rlen := int(binary.BigEndian.Uint16(p[3:5]))
	name := map[uint8]string{20: "Change Cipher Spec", 21: "Alert", 22: "Handshake", 23: "Application Data", 24: "Heartbeat"}[recType]
	s.d.Info = name
	s.layer("Transport Layer Security", off, off+min(len(p), 5+rlen), TLSVersionName(ver)+" "+name)
	s.field("Content type", name, off, off+1)
	s.field("Record version", TLSVersionName(ver), off+1, off+3)
	s.field("Length", strconv.Itoa(rlen), off+3, off+5)
	if recType != 22 || len(p) < 9 {
		if recType == 24 {
			s.d.Info = "Heartbeat"
		}
		return
	}
	hs := p[5:]
	if len(hs) > rlen {
		hs = hs[:rlen]
	}
	hsType := hs[0]
	switch hsType {
	case 1:
		s.d.TLS = parseClientHello(hs)
		s.d.Info = "Client Hello"
		if s.d.TLS != nil && s.d.TLS.SNI != "" {
			s.d.Info += " (SNI=" + s.d.TLS.SNI + ")"
		}
	case 2:
		s.d.TLS = parseServerHello(hs)
		s.d.Info = "Server Hello"
	case 11:
		s.d.Info = "Certificate"
	case 12:
		s.d.Info = "Server Key Exchange"
	case 14:
		s.d.Info = "Server Hello Done"
	case 16:
		s.d.Info = "Client Key Exchange"
	default:
		if ver >= 0x0303 && rlen > 0 && hsType > 24 {
			s.d.Info = "Encrypted Handshake Message"
		}
	}
	s.field("Handshake type", s.d.Info, off+5, off+6)
	if t := s.d.TLS; t != nil {
		s.field("Version", TLSVersionName(t.Version), off+9, off+11)
		if t.SNI != "" {
			s.field("Server Name (SNI)", t.SNI, off+5, off+5+len(hs))
		}
		if len(t.ALPN) > 0 {
			s.field("ALPN", strings.Join(t.ALPN, ", "), off+5, off+5+len(hs))
		}
		if t.Client {
			s.field("Cipher suites offered", strconv.Itoa(t.Ciphers), off+5, off+5+len(hs))
			s.field("JA3", t.JA3Hash, off+5, off+5+len(hs))
			s.field("JA3 string", t.JA3, off+5, off+5+len(hs))
		} else {
			s.field("Cipher suite", fmt.Sprintf("0x%04x", t.Cipher), off+5, off+5+len(hs))
			s.field("JA3S", t.JA3Hash, off+5, off+5+len(hs))
		}
	}
}

// TLSVersionName names a TLS protocol version.
func TLSVersionName(v uint16) string {
	switch v {
	case 0x0300:
		return "SSL 3.0"
	case 0x0301:
		return "TLS 1.0"
	case 0x0302:
		return "TLS 1.1"
	case 0x0303:
		return "TLS 1.2"
	case 0x0304:
		return "TLS 1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

func isGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

func joinU16(v []uint16) string {
	s := make([]string, len(v))
	for i, x := range v {
		s[i] = strconv.Itoa(int(x))
	}
	return strings.Join(s, "-")
}

func parseClientHello(hs []byte) *TLSHello {
	if len(hs) < 4+2+32+1 {
		return nil
	}
	b := hs[4:]
	t := &TLSHello{Client: true, Version: binary.BigEndian.Uint16(b[0:2])}
	legacy := t.Version
	p := 34
	if p >= len(b) {
		return t
	}
	p += 1 + int(b[p]) // session id
	if p+2 > len(b) {
		return t
	}
	cl := int(binary.BigEndian.Uint16(b[p : p+2]))
	p += 2
	if p+cl > len(b) {
		return t
	}
	var ciphers []uint16
	for i := 0; i+1 < cl; i += 2 {
		c := binary.BigEndian.Uint16(b[p+i : p+i+2])
		if !isGREASE(c) {
			ciphers = append(ciphers, c)
		}
	}
	t.Ciphers = len(ciphers)
	p += cl
	if p >= len(b) {
		return t
	}
	p += 1 + int(b[p]) // compression
	var exts, curves []uint16
	var formats []uint16
	if p+2 <= len(b) {
		el := int(binary.BigEndian.Uint16(b[p : p+2]))
		p += 2
		end := min(p+el, len(b))
		for p+4 <= end {
			et := binary.BigEndian.Uint16(b[p : p+2])
			l := int(binary.BigEndian.Uint16(b[p+2 : p+4]))
			p += 4
			if p+l > end {
				break
			}
			v := b[p : p+l]
			if !isGREASE(et) {
				exts = append(exts, et)
			}
			switch et {
			case 0: // server_name
				if len(v) >= 5 && v[2] == 0 {
					n := int(binary.BigEndian.Uint16(v[3:5]))
					if 5+n <= len(v) {
						t.SNI = string(v[5 : 5+n])
					}
				}
			case 10: // supported_groups
				for i := 2; i+1 < len(v); i += 2 {
					g := binary.BigEndian.Uint16(v[i : i+2])
					if !isGREASE(g) {
						curves = append(curves, g)
					}
				}
			case 11:
				for i := 1; i < len(v); i++ {
					formats = append(formats, uint16(v[i]))
				}
			case 16: // ALPN
				for i := 2; i < len(v); {
					n := int(v[i])
					if i+1+n > len(v) {
						break
					}
					t.ALPN = append(t.ALPN, string(v[i+1:i+1+n]))
					i += 1 + n
				}
			case 43: // supported_versions
				for i := 1; i+1 < len(v); i += 2 {
					sv := binary.BigEndian.Uint16(v[i : i+2])
					if !isGREASE(sv) && sv > t.Version {
						t.Version = sv
					}
				}
			}
			p += l
		}
	}
	t.JA3 = fmt.Sprintf("%d,%s,%s,%s,%s", legacy, joinU16(ciphers), joinU16(exts), joinU16(curves), joinU16(formats))
	t.JA3Hash = md5hex(t.JA3)
	return t
}

func parseServerHello(hs []byte) *TLSHello {
	if len(hs) < 4+2+32+1 {
		return nil
	}
	b := hs[4:]
	t := &TLSHello{Version: binary.BigEndian.Uint16(b[0:2])}
	legacy := t.Version
	p := 34
	p += 1 + int(b[p])
	if p+3 > len(b) {
		return t
	}
	t.Cipher = binary.BigEndian.Uint16(b[p : p+2])
	p += 3
	var exts []uint16
	if p+2 <= len(b) {
		el := int(binary.BigEndian.Uint16(b[p : p+2]))
		p += 2
		end := min(p+el, len(b))
		for p+4 <= end {
			et := binary.BigEndian.Uint16(b[p : p+2])
			l := int(binary.BigEndian.Uint16(b[p+2 : p+4]))
			p += 4
			if p+l > end {
				break
			}
			exts = append(exts, et)
			if et == 43 && l == 2 {
				t.Version = binary.BigEndian.Uint16(b[p : p+2])
			}
			if et == 16 && l > 3 {
				n := int(b[p+2])
				if 3+n <= l {
					t.ALPN = []string{string(b[p+3 : p+3+n])}
				}
			}
			p += l
		}
	}
	t.JA3 = fmt.Sprintf("%d,%d,%s", legacy, t.Cipher, joinU16(exts))
	t.JA3Hash = md5hex(t.JA3)
	return t
}

var dnsTypes = map[uint16]string{1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 41: "OPT", 65: "HTTPS", 64: "SVCB", 255: "ANY"}

// DNSTypeName names a DNS RR type.
func DNSTypeName(t uint16) string {
	if n, ok := dnsTypes[t]; ok {
		return n
	}
	return "TYPE" + strconv.Itoa(int(t))
}

var rcodes = map[uint8]string{0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}

// RCodeName names a DNS response code.
func RCodeName(c uint8) string {
	if n, ok := rcodes[c]; ok {
		return n
	}
	return "RCODE" + strconv.Itoa(int(c))
}

func dnsName(msg []byte, p int) (string, int) {
	var labels []string
	end := -1
	for jumps := 0; p < len(msg) && jumps < 20; {
		l := int(msg[p])
		switch {
		case l == 0:
			if end < 0 {
				end = p + 1
			}
			return strings.Join(labels, "."), end
		case l&0xc0 == 0xc0:
			if p+1 >= len(msg) {
				return strings.Join(labels, "."), len(msg)
			}
			if end < 0 {
				end = p + 2
			}
			p = int(binary.BigEndian.Uint16(msg[p:p+2]) & 0x3fff)
			jumps++
		default:
			if p+1+l > len(msg) {
				return strings.Join(labels, "."), len(msg)
			}
			labels = append(labels, string(msg[p+1:p+1+l]))
			p += 1 + l
		}
	}
	if end < 0 {
		end = len(msg)
	}
	return strings.Join(labels, "."), end
}

func (s *dissector) dns(off int, p []byte, label string) {
	if len(p) < 12 {
		return
	}
	m := &DNSMsg{ID: binary.BigEndian.Uint16(p[0:2]), Response: p[2]&0x80 != 0, RCode: p[3] & 0x0f}
	qd := int(binary.BigEndian.Uint16(p[4:6]))
	an := int(binary.BigEndian.Uint16(p[6:8]))
	s.d.App, s.d.DNS = label, m
	s.layer(map[string]string{"DNS": "Domain Name System", "mDNS": "Multicast DNS", "LLMNR": "Link-local Multicast Name Resolution", "NBNS": "NetBIOS Name Service"}[label], off, off+len(p), "")
	s.field("Transaction ID", fmt.Sprintf("0x%04x", m.ID), off, off+2)
	s.field("Flags", fmt.Sprintf("0x%04x (%s)", binary.BigEndian.Uint16(p[2:4]), map[bool]string{true: "response", false: "query"}[m.Response]), off+2, off+4)
	if m.Response {
		s.field("Reply code", RCodeName(m.RCode), off+3, off+4)
	}
	pos := 12
	for i := 0; i < qd && i < 16 && pos < len(p); i++ {
		start := pos
		name, np := dnsName(p, pos)
		if np+4 > len(p) {
			break
		}
		q := DNSQuestion{Name: name, Type: binary.BigEndian.Uint16(p[np : np+2])}
		m.Qs = append(m.Qs, q)
		pos = np + 4
		s.field("Query", name+" "+DNSTypeName(q.Type), off+start, off+pos)
	}
	for i := 0; i < an && i < 64 && pos < len(p); i++ {
		start := pos
		name, np := dnsName(p, pos)
		if np+10 > len(p) {
			break
		}
		typ := binary.BigEndian.Uint16(p[np : np+2])
		ttl := binary.BigEndian.Uint32(p[np+4 : np+8])
		rl := int(binary.BigEndian.Uint16(p[np+8 : np+10]))
		rd := np + 10
		if rd+rl > len(p) {
			break
		}
		a := DNSAnswer{Name: name, Type: DNSTypeName(typ), TTL: ttl}
		switch typ {
		case 1:
			if rl == 4 {
				a.Value = netip.AddrFrom4([4]byte(p[rd : rd+4])).String()
			}
		case 28:
			if rl == 16 {
				a.Value = netip.AddrFrom16([16]byte(p[rd : rd+16])).String()
			}
		case 5, 2, 12:
			a.Value, _ = dnsName(p, rd)
		case 15:
			if rl > 2 {
				a.Value, _ = dnsName(p, rd+2)
			}
		case 16:
			if rl > 1 {
				a.Value = truncate(string(p[rd+1:rd+rl]), 200)
			}
		default:
			a.Value = fmt.Sprintf("%d bytes", rl)
		}
		m.Answers = append(m.Answers, a)
		pos = rd + rl
		s.field("Answer", fmt.Sprintf("%s %s %s (ttl %d)", name, a.Type, a.Value, ttl), off+start, off+pos)
	}
	var sb strings.Builder
	if m.Response {
		sb.WriteString("Standard query response")
	} else {
		sb.WriteString("Standard query")
	}
	fmt.Fprintf(&sb, " 0x%04x", m.ID)
	for _, q := range m.Qs {
		sb.WriteString(" " + DNSTypeName(q.Type) + " " + q.Name)
	}
	if m.Response && m.RCode != 0 {
		sb.WriteString(" " + RCodeName(m.RCode))
	}
	for i, a := range m.Answers {
		if i >= 4 {
			sb.WriteString(" …")
			break
		}
		sb.WriteString(" " + a.Type + " " + a.Value)
	}
	s.d.Info = sb.String()
	if s.cur != nil {
		s.cur.Summary = s.d.Info
	}
}

func (s *dissector) dhcp(off int, p []byte) {
	if len(p) < 240 || binary.BigEndian.Uint32(p[236:240]) != 0x63825363 {
		s.d.App, s.d.Info = "DHCP", "DHCP (malformed)"
		return
	}
	d := &DHCPInfo{XID: binary.BigEndian.Uint32(p[4:8]), ClientMAC: mac(p[28:34]),
		YourIP: netip.AddrFrom4([4]byte(p[16:20])).String()}
	s.layer("Dynamic Host Configuration Protocol", off, off+len(p), "")
	s.field("Transaction ID", fmt.Sprintf("0x%08x", d.XID), off+4, off+8)
	s.field("Your IP", d.YourIP, off+16, off+20)
	s.field("Client MAC", d.ClientMAC, off+28, off+34)
	for i := 240; i+1 < len(p); {
		code := p[i]
		if code == 255 {
			break
		}
		if code == 0 {
			i++
			continue
		}
		l := int(p[i+1])
		if i+2+l > len(p) {
			break
		}
		v := p[i+2 : i+2+l]
		switch code {
		case 53:
			if l == 1 {
				d.MsgType = v[0]
			}
		case 12:
			d.Hostname = string(v)
			s.field("Host name", d.Hostname, off+i, off+i+2+l)
		case 50:
			if l == 4 {
				s.field("Requested IP", netip.AddrFrom4([4]byte(v)).String(), off+i, off+i+2+l)
			}
		}
		i += 2 + l
	}
	names := map[uint8]string{1: "Discover", 2: "Offer", 3: "Request", 4: "Decline", 5: "ACK", 6: "NAK", 7: "Release", 8: "Inform"}
	s.d.App, s.d.DHCP = "DHCP", d
	s.d.Info = fmt.Sprintf("DHCP %s - Transaction ID 0x%08x", names[d.MsgType], d.XID)
	if d.Hostname != "" {
		s.d.Info += " (" + d.Hostname + ")"
	}
	if s.cur != nil {
		s.cur.Summary = s.d.Info
	}
}

// HexPreview renders bytes as a short hex string.
func HexPreview(b []byte, n int) string {
	if len(b) > n {
		b = b[:n]
	}
	return hex.EncodeToString(b)
}
