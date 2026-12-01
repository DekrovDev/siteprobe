package targets

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Target represents a normalized URL/host to probe.
type Target struct {
	Raw    string `json:"raw"`
	URL    string `json:"url"`
	Scheme string `json:"scheme"`
	Host   string `json:"host"`
	Port   string `json:"port"`
	IsIP   bool   `json:"is_ip"`
}

// Parse normalizes a domain or URL string into a Target.
func Parse(raw string) (Target, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Target{}, fmt.Errorf("empty target")
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}

	u, err := url.Parse(s)
	if err != nil {
		return Target{}, fmt.Errorf("invalid target %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return Target{}, fmt.Errorf("unsupported scheme %q in %q", u.Scheme, raw)
	}
	host := u.Hostname()
	if host == "" {
		return Target{}, fmt.Errorf("missing host in %q", raw)
	}

	port := u.Port()
	if port == "" {
		if u.Scheme == "http" {
			port = "80"
		} else {
			port = "443"
		}
	}

	return Target{
		Raw:    raw,
		URL:    u.String(),
		Scheme: u.Scheme,
		Host:   host,
		Port:   port,
		IsIP:   net.ParseIP(host) != nil,
	}, nil
}

// LoadFromFile reads targets from a text file (ignoring blank lines and # comments).
func LoadFromFile(path string) ([]Target, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []Target
	sc := bufio.NewScanner(bytes.NewReader(data))
	lineNum := 0
	for sc.Scan() {
		lineNum++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Strip inline comment if preceded by whitespace
		if idx := strings.Index(line, " #"); idx != -1 {
			line = strings.TrimSpace(line[:idx])
		}
		t, err := Parse(line)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, lineNum, err)
		}
		out = append(out, t)
	}
	return out, sc.Err()
}

// DiscoverLocal checks for .siteprobe or CNAME in dir when no explicit targets are passed.
func DiscoverLocal(dir string) ([]Target, string, error) {
	sp := filepath.Join(dir, ".siteprobe")
	if _, err := os.Stat(sp); err == nil {
		ts, err := LoadFromFile(sp)
		return ts, ".siteprobe", err
	}
	cname := filepath.Join(dir, "CNAME")
	if _, err := os.Stat(cname); err == nil {
		ts, err := LoadFromFile(cname)
		return ts, "CNAME", err
	}
	return nil, "", nil
}
