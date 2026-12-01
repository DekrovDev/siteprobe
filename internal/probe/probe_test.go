package probe

import (
	"compress/gzip"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DekrovDev/siteprobe/internal/targets"
)

func TestProbeHTTPStatusesRedirectsHeadersSEOAndTLS(t *testing.T) {
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redir":
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		case "/robots.txt":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("User-agent: *\n"))
			return
		case "/sitemap.xml":
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		gz := gzip.NewWriter(w)
		_, _ = gz.Write([]byte("hello dekrov world"))
		_ = gz.Close()
	}))
	defer okSrv.Close()

	warnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer warnSrv.Close()

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failSrv.Close()

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("plain body"))
	}))
	defer tlsSrv.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := ln.Addr().String()
	ln.Close()

	rawTargets := []string{
		okSrv.URL + "/redir",
		warnSrv.URL,
		failSrv.URL,
		tlsSrv.URL,
		"http://" + deadAddr,
	}

	var list []targets.Target
	for _, raw := range rawTargets {
		tgt, parseErr := targets.Parse(raw)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		list = append(list, tgt)
	}

	sum := All(context.Background(), list, Options{
		Timeout:  2 * time.Second,
		WarnDays: 14,
		CheckSEO: true,
	})

	if len(sum.Results) != 5 {
		t.Fatalf("expected 5 results, got %d", len(sum.Results))
	}

	// 0: okSrv with redirect, gzip, 4/6 security headers (HSTS, CSP, nosniff, frame-ancestors), SEO
	r0 := sum.Results[0]
	if r0.Status != StatusPass || r0.HTTP.StatusCode != 200 || r0.HTTP.Redirects != 1 {
		t.Errorf("unexpected r0 status/redir: %+v", r0)
	}
	if r0.HTTP.Compression != "gzip" {
		t.Errorf("expected compression=gzip, got %q", r0.HTTP.Compression)
	}
	if r0.HTTP.SecurityHeaders.Score != 4 || r0.HTTP.SecurityHeaders.Max != 6 {
		t.Errorf("expected security score 4/6, got %+v", r0.HTTP.SecurityHeaders)
	}
	if r0.HTTP.RobotsStatus != 200 || r0.HTTP.SitemapStatus != 404 {
		t.Errorf("expected robots=200 sitemap=404, got %d/%d", r0.HTTP.RobotsStatus, r0.HTTP.SitemapStatus)
	}

	// 1: warnSrv 404
	r1 := sum.Results[1]
	if r1.Status != StatusWarn || r1.HTTP.StatusCode != 404 {
		t.Errorf("unexpected r1: %+v", r1)
	}

	// 2: failSrv 500
	r2 := sum.Results[2]
	if r2.Status != StatusFail || r2.HTTP.StatusCode != 500 {
		t.Errorf("unexpected r2: %+v", r2)
	}

	// 3: self-signed TLS server -> TLS.Checked=true, TLS.Valid=false, cert inspected + KeyAlgorithm populated
	r3 := sum.Results[3]
	if !r3.TLS.Checked || r3.TLS.Valid || r3.TLS.NotAfter.IsZero() || r3.TLS.KeyAlgorithm == "" {
		t.Errorf("expected self-signed TLS cert details to be inspected, got %+v", r3.TLS)
	}

	// 4: closed port -> StatusFail
	r4 := sum.Results[4]
	if r4.Status != StatusFail || r4.HTTP.Error == "" {
		t.Errorf("unexpected r4: %+v", r4)
	}
}

func TestExpectTextAndRDAP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("Welcome to Dekrov Studio"))
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	expDate := now.Add(10 * 24 * time.Hour).Format(time.RFC3339)

	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{
			"events": [{"eventAction":"expiration","eventDate":"` + expDate + `"}],
			"entities": [{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Cloudflare, Inc."]]]}]
		}`))
	}))
	defer rdapSrv.Close()

	tgt, _ := targets.Parse(srv.URL)

	// Missing expected text -> StatusFail
	resFail := One(context.Background(), tgt, Options{
		Timeout:    2 * time.Second,
		ExpectText: "NOT_PRESENT",
	})
	if resFail.Status != StatusFail || resFail.HTTP.ExpectMatched == nil || *resFail.HTTP.ExpectMatched {
		t.Fatalf("expected ExpectMatched=false and StatusFail, got %+v", resFail)
	}

	// Matching expected text -> StatusPass
	resPass := One(context.Background(), tgt, Options{
		Timeout:    2 * time.Second,
		ExpectText: "Dekrov Studio",
	})
	if resPass.Status != StatusPass || resPass.HTTP.ExpectMatched == nil || !*resPass.HTTP.ExpectMatched {
		t.Fatalf("expected ExpectMatched=true and StatusPass, got %+v", resPass)
	}

	// RDAP expiry warning check directly via inspectRDAP
	rdapInfo := inspectRDAP(context.Background(), "ai.dekrov.com", Options{
		Timeout:     2 * time.Second,
		Now:         now,
		RDAPBaseURL: rdapSrv.URL + "/",
	})
	if rdapInfo.Domain != "dekrov.com" || rdapInfo.DaysLeft != 10 || rdapInfo.Registrar != "Cloudflare, Inc." {
		t.Fatalf("unexpected RDAP info: %+v", rdapInfo)
	}
}
