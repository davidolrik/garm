// Package config is the daemon's own configuration: where things live and how
// the web app is reached. What agents may do is policy, not config.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
)

const DefaultPath = "/etc/garm/garm.toml"

type Web struct {
	// Listen addresses, host:port. Bind to LAN/VPN interfaces only.
	Listen []string `toml:"listen"`
	// Origin is the public URL people open, e.g. https://garm.example.com.
	// Passkeys are bound to it. The web app is off when it is empty.
	Origin string `toml:"origin"`
	// TLS certificate and key (PEM). Without them the listener speaks plain
	// HTTP, for a reverse proxy that terminates TLS or for localhost.
	TLSCert string `toml:"tls_cert"`
	TLSKey  string `toml:"tls_key"`
	// Contact for push services, a mailto: or https: URL.
	PushContact string `toml:"push_contact"`
}

type Audit struct {
	MaxSizeMB int `toml:"max_size_mb"`
	Keep      int `toml:"keep"`
}

type Bootstrap struct {
	// The admin created on first start, and the Unix account it maps to.
	User string `toml:"user"`
	UID  *int   `toml:"uid"`
}

type SSH struct {
	Listen  string `toml:"listen"`
	HostKey string `toml:"host_key"`
}

type Config struct {
	SSH        SSH       `toml:"ssh"`
	StateDir   string    `toml:"state_dir"`
	RuntimeDir string    `toml:"runtime_dir"`
	PolicyDir  string    `toml:"policy_dir"`
	KnownHosts string    `toml:"known_hosts"`
	Web        Web       `toml:"web"`
	Audit      Audit     `toml:"audit"`
	Bootstrap  Bootstrap `toml:"bootstrap"`
}

func env(name string, into *string) {
	if v := os.Getenv(name); v != "" {
		*into = v
	}
}

// Load reads path (optional when it is the default and missing), then applies
// GARM_* environment overrides.
func Load(path string) (*Config, error) {
	c := &Config{
		StateDir:   "/var/lib/garm",
		RuntimeDir: "/run/garm",
		PolicyDir:  "/etc/garm",
	}
	explicit := path != ""
	if !explicit {
		path = DefaultPath
		env("GARM_CONFIG", &path)
		explicit = path != DefaultPath
	}
	md, err := toml.DecodeFile(path, c)
	switch {
	case err == nil:
		if und := md.Undecoded(); len(und) > 0 {
			return nil, fmt.Errorf("%s: unknown setting %s", path, und[0])
		}
	case errors.Is(err, os.ErrNotExist) && !explicit:
	default:
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	env("GARM_STATE_DIR", &c.StateDir)
	env("GARM_RUNTIME_DIR", &c.RuntimeDir)
	env("GARM_POLICY_DIR", &c.PolicyDir)
	env("GARM_KNOWN_HOSTS", &c.KnownHosts)
	env("GARM_SSH_LISTEN", &c.SSH.Listen)
	env("GARM_SSH_HOST_KEY", &c.SSH.HostKey)
	env("GARM_WEB_ORIGIN", &c.Web.Origin)
	env("GARM_TLS_CERT", &c.Web.TLSCert)
	env("GARM_TLS_KEY", &c.Web.TLSKey)
	env("GARM_BOOTSTRAP_USER", &c.Bootstrap.User)
	if v := os.Getenv("GARM_WEB_LISTEN"); v != "" {
		c.Web.Listen = strings.Split(v, ",")
	}
	if v := os.Getenv("GARM_BOOTSTRAP_UID"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("GARM_BOOTSTRAP_UID: %w", err)
		}
		c.Bootstrap.UID = &n
	}
	if c.KnownHosts == "" {
		c.KnownHosts = filepath.Join(c.PolicyDir, "known_hosts")
	}
	if c.Bootstrap.User == "" {
		c.Bootstrap.User = "admin"
	}
	c.Web.Origin = strings.TrimRight(c.Web.Origin, "/")
	if c.Web.Origin != "" {
		u, err := url.Parse(c.Web.Origin)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.Path != "" {
			return nil, fmt.Errorf("web.origin %q must look like https://garm.example.com", c.Web.Origin)
		}
		if u.Scheme == "http" && u.Hostname() != "localhost" {
			return nil, fmt.Errorf("web.origin %q: passkeys need https (plain http only works for localhost)", c.Web.Origin)
		}
		if len(c.Web.Listen) == 0 {
			c.Web.Listen = []string{":8443"}
		}
	}
	if (c.Web.TLSCert == "") != (c.Web.TLSKey == "") {
		return nil, errors.New("set both web.tls_cert and web.tls_key, or neither")
	}
	return c, nil
}

func (c *Config) ControlSocket() string { return filepath.Join(c.RuntimeDir, "control.sock") }
func (c *Config) SessionDir() string    { return filepath.Join(c.RuntimeDir, "sessions") }
func (c *Config) SessionSocket(owner, name string) string {
	return filepath.Join(c.SessionDir(), owner, name+".sock")
}

// RPID is the passkey relying-party ID: the origin's hostname.
func (c *Config) RPID() string {
	u, err := url.Parse(c.Web.Origin)
	if err != nil {
		return ""
	}
	return u.Hostname()
}
