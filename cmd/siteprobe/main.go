package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/DekrovDev/siteprobe/internal/probe"
	"github.com/DekrovDev/siteprobe/internal/targets"
)

const version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "version", "-v", "--version":
			fmt.Printf("siteprobe v%s\n", version)
			return 0
		case "help", "-h", "--help":
			printUsage()
			return 0
		}
	}

	fs := flag.NewFlagSet("siteprobe", flag.ContinueOnError)
	filePath := fs.String("file", "", "file containing domains/URLs (one per line)")
	timeout := fs.Duration("timeout", 8*time.Second, "per-target timeout")
	warnDays := fs.Int("warn-days", 14, "warn if TLS cert expires within N days")
	fullDNS := fs.Bool("full-dns", false, "also query CNAME, MX, and TXT records")
	strict := fs.Bool("strict", false, "treat warnings as failures (exit 1)")
	asJSON := fs.Bool("json", false, "output JSON")

	valueFlags := map[string]bool{
		"file":      true,
		"timeout":   true,
		"warn-days": true,
	}
	if err := fs.Parse(reorderArgs(args, valueFlags)); err != nil {
		return 2
	}

	var list []targets.Target
	var sourceLabel string

	if *filePath != "" {
		loaded, err := targets.LoadFromFile(*filePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		list = append(list, loaded...)
		sourceLabel = *filePath
	}

	for _, raw := range fs.Args() {
		t, err := targets.Parse(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 2
		}
		list = append(list, t)
	}

	if len(list) == 0 && *filePath == "" {
		discovered, label, err := targets.DiscoverLocal(".")
		if err != nil {
			fmt.Fprintf(os.Stderr, "error reading %s: %v\n", label, err)
			return 1
		}
		list = discovered
		sourceLabel = label
	}

	if len(list) == 0 {
		printUsage()
		return 2
	}

	sum := probe.All(context.Background(), list, probe.Options{
		Timeout:  *timeout,
		WarnDays: *warnDays,
		FullDNS:  *fullDNS,
	})

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(sum); err != nil {
			fmt.Fprintf(os.Stderr, "json error: %v\n", err)
			return 1
		}
		return sum.ExitCode(*strict)
	}

	if sourceLabel != "" {
		fmt.Printf("siteprobe (%s) [%dms]\n\n", sourceLabel, sum.TotalMs)
	} else {
		fmt.Printf("siteprobe [%dms]\n\n", sum.TotalMs)
	}

	for _, r := range sum.Results {
		httpSummary := "HTTP err"
		if r.HTTP.Error == "" {
			httpSummary = fmt.Sprintf("HTTP %d (%dms TTFB / %dms total)", r.HTTP.StatusCode, r.HTTP.TTFBMs, r.HTTP.TotalMs)
			if r.HTTP.Redirects > 0 {
				httpSummary += fmt.Sprintf(" [%d redir]", r.HTTP.Redirects)
			}
		}

		tlsSummary := "plain HTTP"
		if r.TLS.Checked {
			if r.TLS.Valid {
				tlsSummary = fmt.Sprintf("%s · %dd left (%s)", r.TLS.Version, r.TLS.DaysLeft, r.TLS.Issuer)
			} else if r.TLS.NotAfter.IsZero() {
				tlsSummary = "TLS invalid"
			} else {
				tlsSummary = fmt.Sprintf("TLS invalid (%dd left)", r.TLS.DaysLeft)
			}
		}

		dnsSummary := ""
		if len(r.DNS.IPv4) > 0 {
			dnsSummary = r.DNS.IPv4[0]
			if len(r.DNS.IPv4) > 1 {
				dnsSummary += fmt.Sprintf(" +%d", len(r.DNS.IPv4)-1)
			}
		} else if len(r.DNS.IPv6) > 0 {
			dnsSummary = r.DNS.IPv6[0]
		} else if r.DNS.Error != "" {
			dnsSummary = "DNS err"
		}

		fmt.Printf("  %-4s  %-28s  %-22s  %-34s  %s\n",
			r.Status, r.Target.Host, dnsSummary, tlsSummary, httpSummary)

		if *fullDNS && r.DNS.Error == "" {
			if r.DNS.CNAME != "" {
				fmt.Printf("        CNAME: %s\n", r.DNS.CNAME)
			}
			if len(r.DNS.MX) > 0 {
				fmt.Printf("        MX:    %s\n", strings.Join(r.DNS.MX, ", "))
			}
			if len(r.DNS.TXT) > 0 {
				fmt.Printf("        TXT:   %d record(s)\n", len(r.DNS.TXT))
			}
		}
		for _, w := range r.Warnings {
			fmt.Printf("        WARN:  %s\n", w)
		}
		for _, e := range r.Errors {
			fmt.Printf("        ERR:   %s\n", e)
		}
	}

	fmt.Printf("\nSummary: %d passed, %d warning(s), %d failed\n",
		sum.PassCount, sum.WarnCount, sum.FailCount)
	return sum.ExitCode(*strict)
}

func printUsage() {
	fmt.Print(`siteprobe - Fast parallel DNS, SSL/TLS, and HTTP/TTFB checker

Usage:
  siteprobe <domain|url> [more...] [flags]
  siteprobe --file domains.txt [flags]

Flags:
  --file <path>      Read targets from a file (or auto-reads .siteprobe / CNAME)
  --timeout <dur>    Per-target timeout (default 8s)
  --warn-days <n>    Warn if TLS cert expires within N days (default 14)
  --full-dns         Also query CNAME, MX, and TXT records
  --strict           Treat warnings as failures (exit 1)
  --json             Output machine-readable JSON
  --version          Print version
`)
}

func reorderArgs(args []string, valueFlags map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if !strings.Contains(name, "=") && valueFlags[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}
