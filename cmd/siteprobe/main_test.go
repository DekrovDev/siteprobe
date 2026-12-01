package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestCLIEndToEnd(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tmp := t.TempDir()
	listFile := filepath.Join(tmp, "sites.txt")
	if err := os.WriteFile(listFile, []byte(srv.URL+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	if code := run([]string{"--file", listFile, "--json", "--strict"}); code != 0 {
		t.Fatalf("expected exit 0, got %d", code)
	}

	if code := run([]string{"version"}); code != 0 {
		t.Fatalf("expected version exit 0, got %d", code)
	}

	if code := run([]string{"help"}); code != 0 {
		t.Fatalf("expected help exit 0, got %d", code)
	}

	if code := run([]string{"ftp://invalid.local"}); code != 2 {
		t.Fatalf("expected invalid scheme exit 2, got %d", code)
	}
}
