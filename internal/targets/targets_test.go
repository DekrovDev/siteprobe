package targets

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseTargets(t *testing.T) {
	t1, err := Parse("dekrov.com")
	if err != nil {
		t.Fatal(err)
	}
	if t1.Scheme != "https" || t1.Host != "dekrov.com" || t1.Port != "443" || t1.IsIP {
		t.Fatalf("unexpected target: %+v", t1)
	}

	t2, err := Parse("http://127.0.0.1:8080/health")
	if err != nil {
		t.Fatal(err)
	}
	if t2.Scheme != "http" || t2.Host != "127.0.0.1" || t2.Port != "8080" || !t2.IsIP {
		t.Fatalf("unexpected target: %+v", t2)
	}

	if _, err := Parse("ftp://example.com"); err == nil {
		t.Fatal("expected error for unsupported scheme")
	}
	if _, err := Parse("   "); err == nil {
		t.Fatal("expected error for empty target")
	}
}

func TestLoadFromFileAndDiscoverLocal(t *testing.T) {
	tmp := t.TempDir()
	content := "# My sites\ndekrov.com\n\nai.dekrov.com # main\n"
	if err := os.WriteFile(filepath.Join(tmp, ".siteprobe"), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	list, label, err := DiscoverLocal(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if label != ".siteprobe" || len(list) != 2 {
		t.Fatalf("expected 2 targets from .siteprobe, got label=%q len=%d", label, len(list))
	}
	if list[0].Host != "dekrov.com" || list[1].Host != "ai.dekrov.com" {
		t.Fatalf("unexpected targets: %+v", list)
	}
}
