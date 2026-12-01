package probe

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/DekrovDev/siteprobe/internal/targets"
)

// Status represents overall health of a probed target.
type Status string

const (
	StatusPass Status = "PASS"
	StatusWarn Status = "WARN"
	StatusFail Status = "FAIL"
)

// Options configures probing behavior.
type Options struct {
	Timeout    time.Duration
	WarnDays   int
	FullDNS    bool
	Workers    int
	Now        time.Time
}

// DNSInfo holds resolved DNS records.
type DNSInfo struct {
	IPv4    []string `json:"ipv4,omitempty"`
	IPv6    []string `json:"ipv6,omitempty"`
	CNAME   string   `json:"cname,omitempty"`
	MX      []string `json:"mx,omitempty"`
	TXT     []string `json:"txt,omitempty"`
	TimeMs  int64    `json:"time_ms"`
	Error   string   `json:"error,omitempty"`
}

// TLSInfo holds inspected TLS certificate details.
type TLSInfo struct {
	Checked    bool      `json:"checked"`
	Valid      bool      `json:"valid"`
	Version    string    `json:"version,omitempty"`
	Subject    string    `json:"subject,omitempty"`
	Issuer     string    `json:"issuer,omitempty"`
	NotBefore  time.Time `json:"not_before,omitempty"`
	NotAfter   time.Time `json:"not_after,omitempty"`
	DaysLeft   int       `json:"days_left"`
	SANs       []string  `json:"sans,omitempty"`
	HandshakeMs int64    `json:"handshake_ms"`
	Error      string    `json:"error,omitempty"`
}

// HTTPInfo holds HTTP response & timing details.
type HTTPInfo struct {
	StatusCode    int    `json:"status_code"`
	StatusText    string `json:"status_text,omitempty"`
	FinalURL      string `json:"final_url,omitempty"`
	Redirects     int    `json:"redirects"`
	ConnectMs     int64  `json:"connect_ms"`
	TTFBMs        int64  `json:"ttfb_ms"`
	TotalMs       int64  `json:"total_ms"`
	HSTS          bool   `json:"hsts"`
	Server        string `json:"server,omitempty"`
	Error         string `json:"error,omitempty"`
}

// Result holds the complete probe report for one target.
type Result struct {
	Target   targets.Target `json:"target"`
	Status   Status         `json:"status"`
	Warnings []string       `json:"warnings,omitempty"`
	Errors   []string       `json:"errors,omitempty"`
	DNS      DNSInfo        `json:"dns"`
	TLS      TLSInfo        `json:"tls"`
	HTTP     HTTPInfo       `json:"http"`
}

// Summary aggregates results across all probed targets.
type Summary struct {
	TotalMs   int64    `json:"total_ms"`
	PassCount int      `json:"pass_count"`
	WarnCount int      `json:"warn_count"`
	FailCount int      `json:"fail_count"`
	Results   []Result `json:"results"`
}

// ExitCode returns 0 if clean, 1 on failures (or warnings if strict=true).
func (s *Summary) ExitCode(strict bool) int {
	if s.FailCount > 0 {
		return 1
	}
	if strict && s.WarnCount > 0 {
		return 1
	}
	return 0
}

// All probes all targets concurrently and returns a Summary.
func All(ctx context.Context, list []targets.Target, opts Options) *Summary {
	if opts.Timeout <= 0 {
		opts.Timeout = 8 * time.Second
	}
	if opts.WarnDays <= 0 {
		opts.WarnDays = 14
	}
	if opts.Workers <= 0 {
		opts.Workers = 8
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}

	start := time.Now()
	results := make([]Result, len(list))

	type job struct {
		idx int
		t   targets.Target
	}
	ch := make(chan job, len(list))
	for i, t := range list {
		ch <- job{idx: i, t: t}
	}
	close(ch)

	workers := opts.Workers
	if len(list) < workers {
		workers = len(list)
	}
	if workers < 1 {
		workers = 1
	}

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range ch {
				results[j.idx] = One(ctx, j.t, opts)
			}
		}()
	}
	wg.Wait()

	sum := &Summary{
		TotalMs: time.Since(start).Milliseconds(),
		Results: results,
	}
	for _, r := range results {
		switch r.Status {
		case StatusPass:
			sum.PassCount++
		case StatusWarn:
			sum.WarnCount++
		case StatusFail:
			sum.FailCount++
		}
	}
	return sum
}

// One probes DNS, TLS, and HTTP/TTFB for a single target.
func One(ctx context.Context, t targets.Target, opts Options) Result {
	res := Result{
		Target: t,
		Status: StatusPass,
	}

	// 1. DNS
	if !t.IsIP {
		res.DNS = inspectDNS(ctx, t.Host, opts.Timeout, opts.FullDNS)
		if res.DNS.Error != "" {
			res.Errors = append(res.Errors, "DNS: "+res.DNS.Error)
		}
	} else {
		res.DNS = DNSInfo{IPv4: []string{t.Host}}
	}

	// 2. TLS (for https)
	if t.Scheme == "https" {
		res.TLS = inspectTLS(ctx, t.Host, t.Port, opts.Timeout, opts.Now)
		if !res.TLS.Valid {
			res.Errors = append(res.Errors, "TLS: "+res.TLS.Error)
		} else if res.TLS.DaysLeft <= 0 {
			res.Errors = append(res.Errors, fmt.Sprintf("TLS certificate expired %d day(s) ago", -res.TLS.DaysLeft))
		} else if res.TLS.DaysLeft <= opts.WarnDays {
			res.Warnings = append(res.Warnings, fmt.Sprintf("TLS certificate expires in %d day(s)", res.TLS.DaysLeft))
		}
	}

	// 3. HTTP / TTFB
	res.HTTP = inspectHTTP(ctx, t.URL, opts.Timeout)
	if res.HTTP.Error != "" {
		res.Errors = append(res.Errors, "HTTP: "+res.HTTP.Error)
	} else if res.HTTP.StatusCode >= 500 {
		res.Errors = append(res.Errors, fmt.Sprintf("HTTP %d %s", res.HTTP.StatusCode, res.HTTP.StatusText))
	} else if res.HTTP.StatusCode >= 400 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("HTTP %d %s", res.HTTP.StatusCode, res.HTTP.StatusText))
	}

	if len(res.Errors) > 0 {
		res.Status = StatusFail
	} else if len(res.Warnings) > 0 {
		res.Status = StatusWarn
	}
	return res
}

func inspectDNS(ctx context.Context, host string, timeout time.Duration, full bool) DNSInfo {
	dCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	r := net.DefaultResolver
	ips, err := r.LookupIPAddr(dCtx, host)
	elapsed := time.Since(start).Milliseconds()

	info := DNSInfo{TimeMs: elapsed}
	if err != nil {
		info.Error = err.Error()
		return info
	}

	for _, ip := range ips {
		if v4 := ip.IP.To4(); v4 != nil {
			info.IPv4 = append(info.IPv4, v4.String())
		} else {
			info.IPv6 = append(info.IPv6, ip.IP.String())
		}
	}
	sort.Strings(info.IPv4)
	sort.Strings(info.IPv6)

	if full {
		if cname, err := r.LookupCNAME(dCtx, host); err == nil && cname != "" && strings.TrimSuffix(cname, ".") != host {
			info.CNAME = strings.TrimSuffix(cname, ".")
		}
		if mxs, err := r.LookupMX(dCtx, host); err == nil {
			for _, mx := range mxs {
				info.MX = append(info.MX, fmt.Sprintf("%s (pri %d)", strings.TrimSuffix(mx.Host, "."), mx.Pref))
			}
		}
		if txts, err := r.LookupTXT(dCtx, host); err == nil {
			info.TXT = append(info.TXT, txts...)
		}
	}

	return info
}

func inspectTLS(ctx context.Context, host, port string, timeout time.Duration, now time.Time) TLSInfo {
	info := TLSInfo{Checked: true}
	addr := net.JoinHostPort(host, port)

	dialer := &net.Dialer{Timeout: timeout}
	tCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	conn, err := (&tls.Dialer{
		NetDialer: dialer,
		Config:    &tls.Config{ServerName: host},
	}).DialContext(tCtx, "tcp", addr)

	if err == nil {
		info.HandshakeMs = time.Since(start).Milliseconds()
		info.Valid = true
		tlsConn := conn.(*tls.Conn)
		populateCertInfo(&info, tlsConn.ConnectionState(), now)
		_ = conn.Close()
		return info
	}

	// Verification failed; retry with InsecureSkipVerify to still inspect cert details.
	info.Valid = false
	info.Error = err.Error()

	tCtx2, cancel2 := context.WithTimeout(ctx, timeout)
	defer cancel2()
	conn2, err2 := (&tls.Dialer{
		NetDialer: dialer,
		Config:    &tls.Config{ServerName: host, InsecureSkipVerify: true},
	}).DialContext(tCtx2, "tcp", addr)
	if err2 == nil {
		info.HandshakeMs = time.Since(start).Milliseconds()
		tlsConn := conn2.(*tls.Conn)
		populateCertInfo(&info, tlsConn.ConnectionState(), now)
		_ = conn2.Close()
	}
	return info
}

func populateCertInfo(info *TLSInfo, state tls.ConnectionState, now time.Time) {
	info.Version = tlsVersionName(state.Version)
	if len(state.PeerCertificates) == 0 {
		return
	}
	leaf := state.PeerCertificates[0]
	info.Subject = leaf.Subject.CommonName
	info.Issuer = leaf.Issuer.CommonName
	if info.Issuer == "" && len(leaf.Issuer.Organization) > 0 {
		info.Issuer = leaf.Issuer.Organization[0]
	}
	info.NotBefore = leaf.NotBefore
	info.NotAfter = leaf.NotAfter
	info.DaysLeft = int(leaf.NotAfter.Sub(now).Hours() / 24)
	info.SANs = append([]string(nil), leaf.DNSNames...)
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func inspectHTTP(ctx context.Context, rawURL string, timeout time.Duration) HTTPInfo {
	var info HTTPInfo
	redirects := 0

	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			redirects = len(via)
			if len(via) >= 10 {
				return fmt.Errorf("stopped after 10 redirects")
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	req.Header.Set("User-Agent", "siteprobe/0.1")

	var (
		reqStart     = time.Now()
		connectStart time.Time
		connectDone  time.Duration
		ttfb         time.Duration
	)

	trace := &httptrace.ClientTrace{
		ConnectStart: func(_, _ string) {
			if connectStart.IsZero() {
				connectStart = time.Now()
			}
		},
		ConnectDone: func(_, _ string, _ error) {
			if !connectStart.IsZero() && connectDone == 0 {
				connectDone = time.Since(connectStart)
			}
		},
		GotFirstResponseByte: func() {
			if ttfb == 0 {
				ttfb = time.Since(reqStart)
			}
		},
	}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))

	resp, err := client.Do(req)
	total := time.Since(reqStart)
	info.TotalMs = total.Milliseconds()
	info.ConnectMs = connectDone.Milliseconds()
	info.TTFBMs = ttfb.Milliseconds()
	info.Redirects = redirects

	if err != nil {
		info.Error = err.Error()
		return info
	}
	defer resp.Body.Close()
	_, _ = io.CopyN(io.Discard, resp.Body, 4096)

	info.StatusCode = resp.StatusCode
	info.StatusText = http.StatusText(resp.StatusCode)
	info.FinalURL = resp.Request.URL.String()
	info.HSTS = resp.Header.Get("Strict-Transport-Security") != ""
	info.Server = resp.Header.Get("Server")
	return info
}
