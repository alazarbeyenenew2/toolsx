// Package config loads application configuration from an optional YAML
// file and WSW_* environment variables (environment wins).
package config

import (
	"errors"
	"strings"

	"github.com/spf13/viper"
)

type Config struct {
	Server struct {
		Addr           string   `mapstructure:"addr"`
		AllowedOrigins []string `mapstructure:"allowed_origins"`
		StaticDir      string   `mapstructure:"static_dir"`
	} `mapstructure:"server"`
	Database struct {
		URL string `mapstructure:"url"`
	} `mapstructure:"database"`
	Auth struct {
		// Token is the bearer token required by every API call.
		Token string `mapstructure:"token"`
	} `mapstructure:"auth"`
	Log struct {
		Level       string `mapstructure:"level"`
		Development bool   `mapstructure:"development"`
	} `mapstructure:"log"`
	Proxy struct {
		// CADir holds ca.crt and ca.key (0600). Keep it out of shared folders.
		CADir string `mapstructure:"ca_dir"`
		// Addr is the interception proxy listener. Keep it on loopback: the
		// proxy must never become an open proxy.
		Addr string `mapstructure:"addr"`
		// PublicAddr is what browsers should be configured with (differs
		// from Addr inside Docker).
		PublicAddr    string `mapstructure:"public_addr"`
		BodyRetention int    `mapstructure:"body_retention"`
	} `mapstructure:"proxy"`
	Spider struct {
		MaxConcurrentScans   int  `mapstructure:"max_concurrent_scans"`
		AllowPrivateNetworks bool `mapstructure:"allow_private_networks"`
		RequireProjectScope  bool `mapstructure:"require_project_scope"`
	} `mapstructure:"spider"`
	APK struct {
		// DataDir stores uploaded APKs and decompiled sources (only used when
		// JadxPath is set). Keep it out of shared folders.
		DataDir string `mapstructure:"data_dir"`
		// JadxPath is the path to the jadx binary. Empty disables the Java
		// source view; manifest/DEX/cert analysis still works without it.
		JadxPath string `mapstructure:"jadx_path"`
	} `mapstructure:"apk"`
	PCAP struct {
		// DataDir stores uploaded captures and their per-packet index. Keep it
		// out of shared folders: captures can contain credentials.
		DataDir string `mapstructure:"data_dir"`
		// LiveCapture lets API clients sniff the server's network interfaces
		// (needs CAP_NET_RAW, or dumpcap/tcpdump with capture permission).
		LiveCapture bool `mapstructure:"live_capture"`
	} `mapstructure:"pcap"`
	NetMap struct {
		// AllowPrivateNetworks lets network mapping scans reach RFC1918 and
		// loopback addresses (on by default: mapping is mostly for LANs).
		// Link-local and cloud metadata addresses are always blocked.
		AllowPrivateNetworks bool `mapstructure:"allow_private_networks"`
		MaxConcurrentScans   int  `mapstructure:"max_concurrent_scans"`
	} `mapstructure:"netmap"`
}

// Load reads configuration. file may be empty.
func Load(file string) (Config, error) {
	v := viper.New()
	v.SetDefault("server.addr", "127.0.0.1:8090")
	v.SetDefault("server.allowed_origins", []string{"http://localhost:5173", "http://127.0.0.1:5173"})
	v.SetDefault("server.static_dir", "")
	v.SetDefault("database.url", "postgres://wsw:wsw@localhost:5433/wsw?sslmode=disable")
	v.SetDefault("auth.token", "")
	v.SetDefault("log.level", "info")
	v.SetDefault("log.development", false)
	v.SetDefault("proxy.ca_dir", "data/ca")
	v.SetDefault("proxy.addr", "127.0.0.1:8081")
	v.SetDefault("proxy.public_addr", "")
	v.SetDefault("proxy.body_retention", 256*1024)
	v.SetDefault("spider.max_concurrent_scans", 3)
	v.SetDefault("spider.allow_private_networks", false)
	v.SetDefault("spider.require_project_scope", true)
	v.SetDefault("apk.data_dir", "data/apk")
	v.SetDefault("apk.jadx_path", "")
	v.SetDefault("pcap.data_dir", "data/pcap")
	v.SetDefault("pcap.live_capture", true)
	v.SetDefault("netmap.allow_private_networks", true)
	v.SetDefault("netmap.max_concurrent_scans", 2)

	v.SetEnvPrefix("WSW")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()

	if file != "" {
		v.SetConfigFile(file)
		if err := v.ReadInConfig(); err != nil {
			return Config{}, err
		}
	}
	var c Config
	if err := v.Unmarshal(&c); err != nil {
		return c, err
	}
	// Comma-separated env var support for lists.
	if raw := v.GetString("server.allowed_origins"); raw != "" && len(c.Server.AllowedOrigins) <= 1 && strings.Contains(raw, ",") {
		c.Server.AllowedOrigins = strings.Split(raw, ",")
	}
	if len(c.Auth.Token) < 16 {
		return c, errors.New("WSW_AUTH_TOKEN must be set to a random value of at least 16 characters")
	}
	return c, nil
}
