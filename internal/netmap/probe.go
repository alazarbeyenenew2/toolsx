package netmap

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

// Port is one open TCP port with what was learned about it.
type Port struct {
	Port    int      `json:"port"`
	Service string   `json:"service"`
	Product string   `json:"product,omitempty"`
	Banner  string   `json:"banner,omitempty"`
	TLS     *TLSCert `json:"tls,omitempty"`
}

// TLSCert summarises the certificate a TLS service presented.
type TLSCert struct {
	Version    string   `json:"version"`
	Subject    string   `json:"subject"`
	Issuer     string   `json:"issuer"`
	DNSNames   []string `json:"dns_names,omitempty"`
	NotAfter   string   `json:"not_after"`
	SelfSigned bool     `json:"self_signed"`
}

type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// probeResult classifies a TCP connect attempt.
type probeResult int

const (
	probeFiltered probeResult = iota // timeout / unreachable: no answer
	probeClosed                      // RST: host is up, port closed
	probeOpen
)

func connect(ctx context.Context, dial dialFunc, ip netip.Addr, port int, timeout time.Duration) (net.Conn, probeResult, time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	c, err := dial(ctx, "tcp", hostPort(ip, port))
	rtt := time.Since(start)
	if err == nil {
		return c, probeOpen, rtt
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return nil, probeClosed, rtt
	}
	return nil, probeFiltered, rtt
}

// tlsPorts are tried with a TLS handshake when they send nothing first.
var tlsPorts = map[int]bool{443: true, 465: true, 636: true, 853: true, 989: true, 990: true, 992: true, 993: true, 994: true, 995: true,
	2376: true, 4443: true, 5986: true, 6443: true, 8443: true, 9443: true, 10250: true}

// httpPorts get an HTTP request when they stay silent.
var httpPorts = map[int]bool{80: true, 81: true, 591: true, 593: true, 3000: true, 5000: true, 5601: true, 7001: true, 8000: true,
	8008: true, 8080: true, 8081: true, 8088: true, 8888: true, 9000: true, 9090: true, 9200: true, 10000: true}

// grab reads what the service says, nudging it with HTTP or TLS when it
// waits for the client to talk first.
func grab(ctx context.Context, dial dialFunc, conn net.Conn, ip netip.Addr, port int, timeout time.Duration) Port {
	p := Port{Port: port}
	defer conn.Close()
	wait := timeout
	if wait > 2*time.Second {
		wait = 2 * time.Second
	}
	if !tlsPorts[port] {
		b := readSome(conn, wait)
		if len(b) == 0 && (httpPorts[port] || port >= 1024) {
			_, _ = conn.Write([]byte("HEAD / HTTP/1.0\r\nHost: " + ip.String() + "\r\nUser-Agent: ToolsX-NetMap\r\n\r\n"))
			b = readSome(conn, wait)
		}
		if len(b) > 0 {
			p.Banner = clean(b)
			identify(&p, b)
			return p
		}
	}
	// Try TLS on a fresh connection.
	c2, res, _ := connect(ctx, dial, ip, port, timeout)
	if res != probeOpen {
		p.Service = guess(port)
		return p
	}
	defer c2.Close()
	tc := tls.Client(c2, &tls.Config{InsecureSkipVerify: true, ServerName: "", MinVersion: tls.VersionTLS10}) //nolint:gosec // we inspect, not trust
	_ = tc.SetDeadline(time.Now().Add(timeout + time.Second))
	if err := tc.HandshakeContext(ctx); err != nil {
		p.Service = guess(port)
		return p
	}
	st := tc.ConnectionState()
	if len(st.PeerCertificates) > 0 {
		crt := st.PeerCertificates[0]
		p.TLS = &TLSCert{
			Version: tls.VersionName(st.Version), Subject: crt.Subject.String(), Issuer: crt.Issuer.String(),
			DNSNames: crt.DNSNames, NotAfter: crt.NotAfter.UTC().Format(time.RFC3339),
			SelfSigned: crt.Subject.String() == crt.Issuer.String(),
		}
		if len(p.TLS.DNSNames) > 20 {
			p.TLS.DNSNames = p.TLS.DNSNames[:20]
		}
	}
	_, _ = tc.Write([]byte("HEAD / HTTP/1.0\r\nHost: " + ip.String() + "\r\nUser-Agent: ToolsX-NetMap\r\n\r\n"))
	b := readSome(tc, wait)
	if len(b) > 0 {
		p.Banner = clean(b)
		identify(&p, b)
	}
	if p.Service == "" {
		p.Service = guessOr(port, "tls")
	}
	if p.Service == "http" || p.Service == "http-proxy" {
		p.Service = "https"
	}
	return p
}

func readSome(c net.Conn, wait time.Duration) []byte {
	_ = c.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 2048)
	n, _ := c.Read(buf)
	if n > 0 && n < 256 {
		// Many services send their greeting in pieces.
		_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		m, _ := c.Read(buf[n:])
		n += m
	}
	return buf[:n]
}

// clean keeps a printable excerpt of a banner.
func clean(b []byte) string {
	if len(b) > 512 {
		b = b[:512]
	}
	var sb strings.Builder
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		b = b[size:]
		switch {
		case r == '\r':
		case r == '\n' || r == '\t' || (r >= 0x20 && r != 0x7f && r != utf8.RuneError):
			sb.WriteRune(r)
		default:
			sb.WriteByte('.')
		}
	}
	return strings.TrimSpace(sb.String())
}

var (
	reSSH    = regexp.MustCompile(`^SSH-[\d.]+-(\S+)`)
	reServer = regexp.MustCompile(`(?im)^Server:\s*(.+)$`)
	reFTP    = regexp.MustCompile(`(?i)^220[ -].*\b(ftp|filezilla|vsftpd|proftpd|pure-ftpd)`)
	reSMTP   = regexp.MustCompile(`(?i)^220[ -].*\b(smtp|esmtp|postfix|exim|sendmail)`)
)

// identify names the service from its banner.
func identify(p *Port, b []byte) {
	s := string(b)
	switch {
	case reSSH.MatchString(s):
		p.Service = "ssh"
		p.Product = reSSH.FindStringSubmatch(s)[1]
	case strings.HasPrefix(s, "HTTP/"):
		p.Service = "http"
		if m := reServer.FindStringSubmatch(s); m != nil {
			p.Product = strings.TrimSpace(m[1])
		}
	case reFTP.MatchString(s):
		p.Service = "ftp"
		p.Product = firstLine(s)[4:]
	case reSMTP.MatchString(s):
		p.Service = "smtp"
		p.Product = firstLine(s)[4:]
	case strings.HasPrefix(s, "220"):
		p.Service = guessOr(p.Port, "ftp/smtp")
		p.Product = strings.TrimSpace(firstLine(s)[3:])
	case strings.HasPrefix(s, "+OK"):
		p.Service = "pop3"
	case strings.HasPrefix(s, "* OK"):
		p.Service = "imap"
	case strings.HasPrefix(s, "-NOAUTH") || strings.HasPrefix(s, "-ERR") && p.Port == 6379 || strings.HasPrefix(s, "-DENIED"):
		p.Service = "redis"
	case len(b) > 5 && b[4] == 0x0a && bytes.IndexByte(b[5:], 0) > 0:
		// MySQL/MariaDB initial handshake: protocol 10, then a NUL-terminated version.
		p.Service = "mysql"
		p.Product = string(b[5 : 5+bytes.IndexByte(b[5:], 0)])
	case strings.HasPrefix(s, "RFB "):
		p.Service = "vnc"
		p.Product = strings.TrimSpace(s)
	case strings.Contains(s, "<?xml") || strings.HasPrefix(s, "<"):
		p.Service = guessOr(p.Port, "http")
	default:
		p.Service = guess(p.Port)
	}
	p.Product = strings.TrimSpace(p.Product)
	if len(p.Product) > 120 {
		p.Product = p.Product[:120]
	}
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	if len(s) < 4 {
		return s + "    "
	}
	return s
}

func guessOr(port int, fallback string) string {
	if g := guess(port); g != "unknown" {
		return g
	}
	return fallback
}

var wellKnown = map[int]string{
	7: "echo", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 81: "http", 88: "kerberos",
	110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 179: "bgp", 389: "ldap", 443: "https",
	445: "smb", 465: "smtps", 514: "shell", 515: "printer", 548: "afp", 554: "rtsp", 587: "submission", 631: "ipp",
	636: "ldaps", 873: "rsync", 990: "ftps", 993: "imaps", 995: "pop3s", 1080: "socks", 1433: "mssql", 1521: "oracle",
	1723: "pptp", 1883: "mqtt", 1900: "upnp", 2049: "nfs", 2375: "docker", 2376: "docker-tls", 3000: "http", 3128: "squid",
	3306: "mysql", 3389: "rdp", 5000: "http", 5060: "sip", 5432: "postgresql", 5601: "kibana", 5672: "amqp",
	5900: "vnc", 5985: "winrm", 5986: "winrm-tls", 6379: "redis", 6443: "kubernetes", 8000: "http", 8008: "http",
	8080: "http-proxy", 8081: "http", 8443: "https", 8888: "http", 9000: "http", 9090: "http", 9100: "jetdirect",
	9200: "elasticsearch", 9443: "https", 10250: "kubelet", 11211: "memcached", 27017: "mongodb",
}

func guess(port int) string {
	if s, ok := wellKnown[port]; ok {
		return s
	}
	return "unknown"
}
