// Package subdomain discovers subdomains of a domain from certificate
// transparency logs and DNS brute force, filtering wildcard DNS answers.
package subdomain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var (
	ErrInvalid    = errors.New("invalid subdomain discovery request")
	ErrNotFound   = errors.New("subdomain scan not found")
	ErrNotRunning = errors.New("subdomain scan is not running")
	ErrTooMany    = errors.New("too many subdomain scans running")
)

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// NormalizeDomain lower-cases d and strips schemes, paths, ports, "*." and
// trailing dots. It requires at least two labels.
func NormalizeDomain(d string) (string, error) {
	d = strings.ToLower(strings.TrimSpace(d))
	if i := strings.Index(d, "://"); i >= 0 {
		d = d[i+3:]
	}
	if i := strings.IndexAny(d, "/?#:"); i >= 0 {
		d = d[:i]
	}
	d = strings.TrimSuffix(strings.TrimPrefix(d, "*."), ".")
	if !strings.Contains(d, ".") || len(d) > 253 {
		return "", invalid("enter a domain such as example.com")
	}
	for _, l := range strings.Split(d, ".") {
		if !ValidLabel(l) {
			return "", invalid("%q is not a valid domain", d)
		}
	}
	return d, nil
}

// ValidLabel reports whether l is a usable DNS label.
func ValidLabel(l string) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for _, r := range l {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// labelsFrom turns wordlist entries into subdomain prefixes. Entries may be
// single labels ("api") or dotted prefixes ("dev.api").
func labelsFrom(entries []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		e = strings.Trim(strings.ToLower(strings.TrimSpace(e)), "./")
		if e == "" || seen[e] {
			continue
		}
		ok := true
		for _, l := range strings.Split(e, ".") {
			if !ValidLabel(l) {
				ok = false
				break
			}
		}
		if ok {
			seen[e] = true
			out = append(out, e)
		}
	}
	return out
}

// CTFetcher queries certificate transparency for names under a domain.
type CTFetcher func(ctx context.Context, domain string) ([]string, error)

// CrtSh queries crt.sh. It sends the domain to a third-party service.
func CrtSh(client *http.Client) CTFetcher {
	return func(ctx context.Context, domain string) ([]string, error) {
		ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		u := "https://crt.sh/?output=json&q=" + url.QueryEscape("%."+domain)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "ToolsX-Subdomains")
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("crt.sh: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("crt.sh returned HTTP %d", resp.StatusCode)
		}
		var rows []struct {
			NameValue string `json:"name_value"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&rows); err != nil {
			return nil, fmt.Errorf("crt.sh: bad response: %w", err)
		}
		var names []string
		for _, r := range rows {
			names = append(names, strings.Split(r.NameValue, "\n")...)
		}
		return FilterNames(names, domain), nil
	}
}

// FilterNames keeps distinct, valid names that are the domain or below it,
// with wildcard prefixes removed.
func FilterNames(names []string, domain string) []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range names {
		n = strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(n)), "*."), ".")
		if n == "" || seen[n] || (n != domain && !strings.HasSuffix(n, "."+domain)) {
			continue
		}
		valid := true
		for _, l := range strings.Split(n, ".") {
			if !ValidLabel(l) {
				valid = false
				break
			}
		}
		if valid {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

// Builtin is a compact list of common subdomain labels.
var Builtin = []string{
	"www", "mail", "webmail", "smtp", "pop", "pop3", "imap", "mx", "mx1", "mx2", "ns", "ns1", "ns2", "ns3", "dns", "dns1", "dns2",
	"api", "api2", "api-v1", "apis", "gateway", "gw", "app", "apps", "web", "portal", "admin", "administrator", "panel", "cpanel",
	"whm", "plesk", "dashboard", "console", "manage", "manager", "management", "login", "auth", "sso", "id", "identity", "oauth",
	"accounts", "account", "my", "secure", "vpn", "remote", "rdp", "citrix", "owa", "exchange", "autodiscover", "lync", "sip",
	"dev", "develop", "development", "test", "testing", "qa", "uat", "stage", "staging", "stg", "preprod", "pre", "prod",
	"production", "demo", "sandbox", "beta", "alpha", "preview", "new", "old", "legacy", "v1", "v2", "v3", "internal", "intranet",
	"extranet", "corp", "office", "hr", "crm", "erp", "jira", "confluence", "wiki", "docs", "doc", "help", "support", "helpdesk",
	"status", "monitor", "monitoring", "grafana", "kibana", "prometheus", "zabbix", "nagios", "elastic", "elasticsearch", "logs",
	"log", "git", "gitlab", "github", "bitbucket", "svn", "jenkins", "ci", "cd", "build", "drone", "sonar", "nexus", "artifactory",
	"registry", "docker", "k8s", "kube", "kubernetes", "rancher", "argo", "vault", "consul", "db", "database", "mysql", "postgres",
	"sql", "redis", "mongo", "cache", "search", "solr", "static", "assets", "img", "images", "media", "cdn", "files", "file",
	"upload", "uploads", "download", "downloads", "s3", "storage", "backup", "backups", "ftp", "sftp", "shop", "store", "pay",
	"payment", "payments", "billing", "checkout", "cart", "blog", "news", "forum", "community", "events", "careers", "jobs",
	"m", "mobile", "wap", "partner", "partners", "vendor", "vendors", "client", "clients", "customer", "customers", "cloud",
	"aws", "azure", "gcp", "proxy", "edge", "lb", "origin", "relay", "smtp2", "mail2", "email", "newsletter", "marketing",
	"analytics", "stats", "track", "tracking", "ads", "go", "link", "links", "chat", "meet", "video", "calendar", "ws", "socket",
	"graphql", "rest", "service", "services", "svc", "backend", "frontend", "server", "server1", "host", "node", "node1",
	"web1", "web2", "app1", "app2", "test1", "test2", "dev1", "dev2", "localhost", "router", "firewall", "fw", "printer",
	"nas", "home", "public", "private", "admin2", "en", "us", "eu", "uk", "de", "fr", "asia",
}
