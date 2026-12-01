package probe

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DekrovDev/siteprobe/internal/targets"
)

func TestProbeHTTPStatusesRedirectsAndTLS(t *testing.T) {
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redir" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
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
	}))
	defer tlsSrv.Close()

	// Closed port for unreachable test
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
	})

	if len(sum.Results) != 5 {
		t.Fatalf("expected 5 results, got %d", len(sum.Results))
	}

	// 0: okSrv with redirect
	r0 := sum.Results[0]
	if r0.Status != StatusPass || r0.HTTP.StatusCode != 200 || r0.HTTP.Redirects != 1 || !r0.HTTP.HSTS {
		t.Errorf("unexpected r0: %+v", r0)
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

	// 3: self-signed TLS server -> TLS.Checked=true, TLS.Valid=false, cert NotAfter still inspected!
	r3 := sum.Results[3]
	if !r3.TLS.Checked || r3.TLS.Valid || r3.TLS.NotAfter.IsZero() {
		t.Errorf("expected self-signed TLS cert details to be inspected, got %+v", r3.TLS)
	}

	// 4: closed port -> StatusFail
	r4 := sum.Results[4]
	if r4.Status != StatusFail || r4.HTTP.Error == "" {
		t.Errorf("unexpected r4: %+v", r4)
	}

	if sum.PassCount != 1 || sum.WarnCount != 1 || sum.FailCount != 3 {
		t.Errorf("unexpected summary counts: pass=%d warn=%d fail=%d", sum.PassCount, sum.WarnCount, sum.FailCount)
	}
	if sum.ExitCode(false) != 1 || sum.ExitCode(true) != 1 {
		t.Errorf("expected ExitCode 1")
	}
}
