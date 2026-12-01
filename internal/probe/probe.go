package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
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
	Timeout     time.Duration
	WarnDays    int
	FullDNS     bool
	CheckRDAP   bool
	CheckSEO    bool
	ExpectText  string
	Workers     int
	Now         time.Time
	RDAPBaseURL string // overridable for tests; defaults to "https://rdap.org/domain/"
}

// DNSInfo holds resolved DNS records and email hygiene checks.
type DNSInfo struct {
	IPv4      []string `json:"ipv4,omitempty"`
	IPv6      []string `json:"ipv6,omitempty"`
	CNAME     string   `json:"cname,omitempty"`
	NS        []string `json:"ns,omitempty"`
	MX        []string `json:"mx,omitempty"`
	TXT       []string `json:"txt,omitempty"`
	HasSPF    bool     `json:"has_spf"`
	HasDMARC  bool     `json:"has_dmarc"`
	TimeMs    int64    `json:"time_ms"`
	Error     string   `json:"error,omitempty"`
}

// TLSInfo holds inspected TLS certificate & chain details.
type TLSInfo struct {
	Checked      bool      `json:"checked"`
	Valid        bool      `json:"valid"`
	Version      string    `json:"version,omitempty"`
	ALPN         string    `json:"alpn,omitempty"`
	KeyAlgorithm string    `json:"key_algorithm,omitempty"`
	ChainLength  int       `json:"chain_length"`
	WeakKey      bool      `json:"weak_key,omitempty"`
	Subject      string    `json:"subject,omitempty"`
	Issuer       string    `json:"issuer,omitempty"`
	NotBefore    time.Time `json:"not_before,omitempty"`
	NotAfter     time.Time `json:"not_after,omitempty"`
	DaysLeft     int       `json:"days_left"`
	SANs         []string  `json:"sans,omitempty"`
	HandshakeMs  int64     `json:"handshake_ms"`
	Error        string    `json:"error,omitempty"`
}

// SecurityHeaders audits presence of key HTTP security headers.
type SecurityHeaders struct {
	Score   int      `json:"score"`
	Max     int      `json:"max"`
	Present []string `json:"present,omitempty"`
	Missing []string `json:"missing,omitempty"`
}

// HTTPInfo holds HTTP response, timing, compression, and redirect details.
type HTTPInfo struct {
	StatusCode        int             `json:"status_code"`
	StatusText        string          `json:"status_text,omitempty"`
	FinalURL          string          `json:"final_url,omitempty"`
	Redirects         int             `json:"redirects"`
	HTTPToHTTPS       string          `json:"http_to_https,omitempty"` // "ok", "no-redirect", "error", or ""
	Compression       string          `json:"compression,omitempty"`   // "br", "gzip", "none"
	ConnectMs         int64           `json:"connect_ms"`
	TTFBMs            int64           `json:"ttfb_ms"`
	TotalMs           int64           `json:"total_ms"`
	Server            string          `json:"server,omitempty"`
	SecurityHeaders   SecurityHeaders `json:"security_headers"`
	ExpectMatched     *bool           `json:"expect_matched,omitempty"`
	RobotsStatus      int             `json:"robots_status,omitempty"`
	SitemapStatus     int             `json:"sitemap_status,omitempty"`
	Error             string          `json:"error,omitempty"`
}

// RDAPInfo holds domain registration expiry from RDAP.
type RDAPInfo struct {
	Checked    bool      `json:"checked"`
	Domain     string    `json:"domain,omitempty"`
	ExpiresAt  time.Time `json:"expires_at,omitempty"`
	DaysLeft   int       `json:"days_left"`
	Registrar  string    `json:"registrar,omitempty"`
	Error      string    `json:"error,omitempty"`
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
	RDAP     RDAPInfo       `json:"rdap"`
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
	if opts.RDAPBaseURL == "" {
		opts.RDAPBaseURL = "https://rdap.org/domain/"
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

// One probes DNS, TLS, HTTP/TTFB, headers, HTTP->HTTPS, RDAP, and optional SEO/content for one target.
func One(ctx context.Context, t targets.Target, opts Options) Result {
	if opts.Timeout <= 0 {
		opts.Timeout = 8 * time.Second
	}
	if opts.WarnDays <= 0 {
		opts.WarnDays = 14
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	if opts.RDAPBaseURL == "" {
		opts.RDAPBaseURL = "https://rdap.org/domain/"
	}

	res := Result{
		Target: t,
		Status: StatusPass,
	}

	var wg sync.WaitGroup

	// 1. DNS
	wg.Add(1)
	go func() {
		defer wg.Done()
		if !t.IsIP {
			res.DNS = inspectDNS(ctx, t.Host, opts.Timeout, opts.FullDNS)
		} else {
			res.DNS = DNSInfo{IPv4: []string{t.Host}}
		}
	}()

	// 2. TLS (for https)
	if t.Scheme == "https" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res.TLS = inspectTLS(ctx, t.Host, t.Port, opts.Timeout, opts.Now)
		}()
	}

	// 3. HTTP / TTFB / Headers / Expect / Compression / SEO / HTTP->HTTPS
	wg.Add(1)
	go func() {
		defer wg.Done()
		res.HTTP = inspectHTTP(ctx, t, opts)
	}()

	// 4. RDAP domain expiry
	if opts.CheckRDAP && !t.IsIP && t.Host != "localhost" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res.RDAP = inspectRDAP(ctx, t.Host, opts)
		}()
	}

	wg.Wait()

	// Evaluate errors & warnings
	if res.DNS.Error != "" {
		res.Errors = append(res.Errors, "DNS: "+res.DNS.Error)
	}

	if res.TLS.Checked {
		if !res.TLS.Valid {
			res.Errors = append(res.Errors, "TLS: "+res.TLS.Error)
		} else if res.TLS.DaysLeft <= 0 {
			res.Errors = append(res.Errors, fmt.Sprintf("TLS certificate expired %d day(s) ago", -res.TLS.DaysLeft))
		} else if res.TLS.DaysLeft <= opts.WarnDays {
			res.Warnings = append(res.Warnings, fmt.Sprintf("TLS certificate expires in %d day(s)", res.TLS.DaysLeft))
		}
		if res.TLS.WeakKey {
			res.Warnings = append(res.Warnings, fmt.Sprintf("TLS weak key algorithm: %s", res.TLS.KeyAlgorithm))
		}
	}

	if res.HTTP.Error != "" {
		res.Errors = append(res.Errors, "HTTP: "+res.HTTP.Error)
	} else {
		if res.HTTP.StatusCode >= 500 {
			res.Errors = append(res.Errors, fmt.Sprintf("HTTP %d %s", res.HTTP.StatusCode, res.HTTP.StatusText))
		} else if res.HTTP.StatusCode >= 400 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("HTTP %d %s", res.HTTP.StatusCode, res.HTTP.StatusText))
		}
		if res.HTTP.ExpectMatched != nil && !*res.HTTP.ExpectMatched {
			res.Errors = append(res.Errors, fmt.Sprintf("expected text %q not found in response body", opts.ExpectText))
		}
		if res.HTTP.HTTPToHTTPS == "no-redirect" {
			res.Warnings = append(res.Warnings, "HTTP (port 80) does not redirect to HTTPS")
		}
	}

	if res.RDAP.Checked && res.RDAP.Error == "" && !res.RDAP.ExpiresAt.IsZero() {
		if res.RDAP.DaysLeft <= 0 {
			res.Errors = append(res.Errors, fmt.Sprintf("domain %s expired %d day(s) ago", res.RDAP.Domain, -res.RDAP.DaysLeft))
		} else if res.RDAP.DaysLeft <= opts.WarnDays {
			res.Warnings = append(res.Warnings, fmt.Sprintf("domain %s expires in %d day(s)", res.RDAP.Domain, res.RDAP.DaysLeft))
		}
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
		if nss, err := r.LookupNS(dCtx, apexDomain(host)); err == nil {
			for _, ns := range nss {
				info.NS = append(info.NS, strings.TrimSuffix(ns.Host, "."))
			}
			sort.Strings(info.NS)
		}
		if mxs, err := r.LookupMX(dCtx, host); err == nil {
			for _, mx := range mxs {
				info.MX = append(info.MX, fmt.Sprintf("%s (pri %d)", strings.TrimSuffix(mx.Host, "."), mx.Pref))
			}
		}
		if txts, err := r.LookupTXT(dCtx, host); err == nil {
			info.TXT = append(info.TXT, txts...)
			for _, t := range txts {
				if strings.HasPrefix(strings.ToLower(t), "v=spf1") {
					info.HasSPF = true
				}
			}
		}
		if dmarc, err := r.LookupTXT(dCtx, "_dmarc."+apexDomain(host)); err == nil {
			for _, t := range dmarc {
				if strings.HasPrefix(strings.ToLower(t), "v=dmarc1") {
					info.HasDMARC = true
				}
			}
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
		Config: &tls.Config{
			ServerName: host,
			NextProtos: []string{"h2", "http/1.1"},
		},
	}).DialContext(tCtx, "tcp", addr)

	if err == nil {
		info.HandshakeMs = time.Since(start).Milliseconds()
		info.Valid = true
		tlsConn := conn.(*tls.Conn)
		populateCertInfo(&info, tlsConn.ConnectionState(), now)
		_ = conn.Close()
		return info
	}

	info.Valid = false
	info.Error = err.Error()

	tCtx2, cancel2 := context.WithTimeout(ctx, timeout)
	defer cancel2()
	conn2, err2 := (&tls.Dialer{
		NetDialer: dialer,
		Config: &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2", "http/1.1"},
		},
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
	info.ALPN = state.NegotiatedProtocol
	info.ChainLength = len(state.PeerCertificates)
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
	info.KeyAlgorithm, info.WeakKey = inspectPublicKey(leaf)
}

func inspectPublicKey(cert *x509.Certificate) (string, bool) {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		bits := pub.N.BitLen()
		return fmt.Sprintf("RSA %d", bits), bits < 2048
	case *ecdsa.PublicKey:
		bits := pub.Curve.Params().BitSize
		return fmt.Sprintf("ECDSA P-%d", bits), bits < 256
	case ed25519.PublicKey:
		return "Ed25519", false
	default:
		return cert.PublicKeyAlgorithm.String(), false
	}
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

func inspectHTTP(ctx context.Context, t targets.Target, opts Options) HTTPInfo {
	var info HTTPInfo
	redirects := 0

	tr := &http.Transport{
		DisableCompression: true, // lets us observe raw Content-Encoding (br/gzip) accurately
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Timeout:   opts.Timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			redirects = len(via)
			if len(via) >= 10 {
				return fmt.Errorf("stopped after 10 redirects")
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.URL, nil)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	req.Header.Set("User-Agent", "siteprobe/0.2")
	req.Header.Set("Accept-Encoding", "br, gzip")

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

	bodyLimit := int64(4096)
	if opts.ExpectText != "" {
		bodyLimit = 256 * 1024
	}
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, bodyLimit))

	info.StatusCode = resp.StatusCode
	info.StatusText = http.StatusText(resp.StatusCode)
	info.FinalURL = resp.Request.URL.String()
	info.Server = resp.Header.Get("Server")

	enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	if enc == "" {
		info.Compression = "none"
	} else {
		info.Compression = enc
	}

	info.SecurityHeaders = auditSecurityHeaders(resp.Header)

	if opts.ExpectText != "" {
		matched := strings.Contains(string(bodyBytes), opts.ExpectText)
		info.ExpectMatched = &matched
	}

	// Check HTTP -> HTTPS redirect for standard port 443 HTTPS targets
	if t.Scheme == "https" && t.Port == "443" && !t.IsIP {
		info.HTTPToHTTPS = checkHTTPRedirect(ctx, t.Host, opts.Timeout)
	}

	// Optional SEO basics (robots.txt & sitemap.xml)
	if opts.CheckSEO {
		base := fmt.Sprintf("%s://%s", resp.Request.URL.Scheme, resp.Request.URL.Host)
		info.RobotsStatus = headStatus(ctx, client, base+"/robots.txt")
		info.SitemapStatus = headStatus(ctx, client, base+"/sitemap.xml")
	}

	return info
}

func auditSecurityHeaders(h http.Header) SecurityHeaders {
	checks := []struct {
		name string
		ok   bool
	}{
		{"Strict-Transport-Security", h.Get("Strict-Transport-Security") != ""},
		{"Content-Security-Policy", h.Get("Content-Security-Policy") != ""},
		{"X-Content-Type-Options", strings.EqualFold(strings.TrimSpace(h.Get("X-Content-Type-Options")), "nosniff")},
		{"X-Frame-Options", h.Get("X-Frame-Options") != "" || strings.Contains(strings.ToLower(h.Get("Content-Security-Policy")), "frame-ancestors")},
		{"Referrer-Policy", h.Get("Referrer-Policy") != ""},
		{"Permissions-Policy", h.Get("Permissions-Policy") != ""},
	}
	sh := SecurityHeaders{Max: len(checks)}
	for _, c := range checks {
		if c.ok {
			sh.Score++
			sh.Present = append(sh.Present, c.name)
		} else {
			sh.Missing = append(sh.Missing, c.name)
		}
	}
	return sh
}

func checkHTTPRedirect(ctx context.Context, host string, timeout time.Duration) string {
	c := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+host+"/", nil)
	if err != nil {
		return "error"
	}
	req.Header.Set("User-Agent", "siteprobe/0.2")
	resp, err := c.Do(req)
	if err != nil {
		return "error"
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc := strings.ToLower(resp.Header.Get("Location"))
		if strings.HasPrefix(loc, "https://") {
			return "ok"
		}
	}
	return "no-redirect"
}

func headStatus(ctx context.Context, client *http.Client, urlStr string) int {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, urlStr, nil)
	if err != nil {
		return 0
	}
	req.Header.Set("User-Agent", "siteprobe/0.2")
	resp, err := client.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

type rdapResponse struct {
	Events []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
	Entities []struct {
		Roles      []string `json:"roles"`
		VCardArray []any    `json:"vcardArray"`
	} `json:"entities"`
}

func inspectRDAP(ctx context.Context, host string, opts Options) RDAPInfo {
	domain := apexDomain(host)
	info := RDAPInfo{
		Checked: true,
		Domain:  domain,
	}

	rCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	client := &http.Client{Timeout: opts.Timeout}
	req, err := http.NewRequestWithContext(rCtx, http.MethodGet, opts.RDAPBaseURL+domain, nil)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "siteprobe/0.2")

	resp, err := client.Do(req)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		info.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return info
	}

	var parsed rdapResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512*1024)).Decode(&parsed); err != nil {
		info.Error = err.Error()
		return info
	}

	for _, ev := range parsed.Events {
		if ev.Action == "expiration" {
			if ts, parseErr := time.Parse(time.RFC3339, ev.Date); parseErr == nil {
				info.ExpiresAt = ts
				info.DaysLeft = int(ts.Sub(opts.Now).Hours() / 24)
			}
			break
		}
	}

	for _, ent := range parsed.Entities {
		for _, role := range ent.Roles {
			if role == "registrar" {
				info.Registrar = extractVCardFN(ent.VCardArray)
				break
			}
		}
	}

	return info
}

func extractVCardFN(vcard []any) string {
	if len(vcard) < 2 {
		return ""
	}
	props, ok := vcard[1].([]any)
	if !ok {
		return ""
	}
	for _, p := range props {
		arr, ok := p.([]any)
		if !ok || len(arr) < 4 {
			continue
		}
		if key, ok := arr[0].(string); ok && key == "fn" {
			if val, ok := arr[3].(string); ok {
				return val
			}
		}
	}
	return ""
}

func apexDomain(host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	parts := strings.Split(host, ".")
	if len(parts) <= 2 {
		return host
	}
	return parts[len(parts)-2] + "." + parts[len(parts)-1]
}
