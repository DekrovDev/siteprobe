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

const version = "0.2.0"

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
	warnDays := fs.Int("warn-days", 14, "warn if TLS cert or domain expires within N days")
	fullDNS := fs.Bool("full-dns", false, "query CNAME, NS, MX, TXT, SPF, and DMARC")
	checkRDAP := fs.Bool("rdap", false, "check domain registration expiry via RDAP")
	checkSEO := fs.Bool("seo", false, "check robots.txt and sitemap.xml")
	allChecks := fs.Bool("all", false, "enable all deep checks (--full-dns --rdap --seo)")
	expectText := fs.String("expect", "", "require substring in HTTP response body")
	strict := fs.Bool("strict", false, "treat warnings as failures (exit 1)")
	asJSON := fs.Bool("json", false, "output JSON")

	valueFlags := map[string]bool{
		"file":      true,
		"timeout":   true,
		"warn-days": true,
		"expect":    true,
	}
	if err := fs.Parse(reorderArgs(args, valueFlags)); err != nil {
		return 2
	}

	if *allChecks {
		*fullDNS = true
		*checkRDAP = true
		*checkSEO = true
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
		Timeout:    *timeout,
		WarnDays:   *warnDays,
		FullDNS:    *fullDNS,
		CheckRDAP:  *checkRDAP,
		CheckSEO:   *checkSEO,
		ExpectText: *expectText,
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
		fmt.Printf("siteprobe v%s (%s) [%dms]\n\n", version, sourceLabel, sum.TotalMs)
	} else {
		fmt.Printf("siteprobe v%s [%dms]\n\n", version, sum.TotalMs)
	}

	for _, r := range sum.Results {
		httpSummary := "HTTP err"
		if r.HTTP.Error == "" {
			httpSummary = fmt.Sprintf("HTTP %d (%dms TTFB, %s, sec %d/%d)",
				r.HTTP.StatusCode, r.HTTP.TTFBMs, r.HTTP.Compression,
				r.HTTP.SecurityHeaders.Score, r.HTTP.SecurityHeaders.Max)
			if r.HTTP.Redirects > 0 {
				httpSummary += fmt.Sprintf(" [%d redir]", r.HTTP.Redirects)
			}
		}

		tlsSummary := "plain HTTP"
		if r.TLS.Checked {
			if r.TLS.Valid {
				alpn := ""
				if r.TLS.ALPN != "" {
					alpn = " " + r.TLS.ALPN
				}
				tlsSummary = fmt.Sprintf("%s%s · %dd (%s, %s)", r.TLS.Version, alpn, r.TLS.DaysLeft, r.TLS.KeyAlgorithm, r.TLS.Issuer)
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

		fmt.Printf("  %-4s  %-22s  %-19s  %-38s  %s\n",
			r.Status, r.Target.Host, dnsSummary, tlsSummary, httpSummary)

		if r.HTTP.HTTPToHTTPS != "" {
			fmt.Printf("        HTTP->HTTPS: %s\n", r.HTTP.HTTPToHTTPS)
		}
		if len(r.HTTP.SecurityHeaders.Missing) > 0 && (*allChecks || *strict) {
			fmt.Printf("        Missing Sec: %s\n", strings.Join(r.HTTP.SecurityHeaders.Missing, ", "))
		}
		if *checkRDAP && r.RDAP.Checked {
			if r.RDAP.Error != "" {
				fmt.Printf("        RDAP:  unavailable (%s)\n", r.RDAP.Error)
			} else if !r.RDAP.ExpiresAt.IsZero() {
				fmt.Printf("        RDAP:  %s expires in %dd (%s)\n", r.RDAP.Domain, r.RDAP.DaysLeft, r.RDAP.Registrar)
			}
		}
		if *fullDNS && r.DNS.Error == "" {
			if r.DNS.CNAME != "" {
				fmt.Printf("        CNAME: %s\n", r.DNS.CNAME)
			}
			if len(r.DNS.NS) > 0 {
				fmt.Printf("        NS:    %s\n", strings.Join(r.DNS.NS, ", "))
			}
			fmt.Printf("        Email: SPF=%v DMARC=%v\n", r.DNS.HasSPF, r.DNS.HasDMARC)
		}
		if *checkSEO && r.HTTP.Error == "" {
			fmt.Printf("        SEO:   robots.txt=%d sitemap.xml=%d\n", r.HTTP.RobotsStatus, r.HTTP.SitemapStatus)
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
	fmt.Printf(`siteprobe v%s - Fast parallel DNS, SSL/TLS, RDAP, Security Headers & HTTP/TTFB checker

Usage:
  siteprobe <domain|url> [more...] [flags]
  siteprobe --file domains.txt [flags]

Flags:
  --all              Enable all deep checks (--full-dns --rdap --seo)
  --file <path>      Read targets from a file (or auto-reads .siteprobe / CNAME)
  --full-dns         Query CNAME, NS, MX, TXT, SPF, and DMARC
  --rdap             Check domain registration expiry via RDAP
  --seo              Check robots.txt and sitemap.xml status
  --expect <text>    Require substring in HTTP response body
  --warn-days <n>    Warn if TLS cert or domain expires within N days (default 14)
  --timeout <dur>    Per-target timeout (default 8s)
  --strict           Treat warnings as failures (exit 1)
  --json             Output machine-readable JSON
  --version          Print version
`, version)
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
