# siteprobe

Fast, zero-dependency CLI for checking your domains' **DNS**, **SSL/TLS certificates**, and **HTTP / TTFB** latency in parallel.

## Features

- **Parallel probing**: Checks multiple domains/URLs concurrently in a single fast pass.
- **SSL/TLS inspection**: Verifies certificate validity, TLS version, issuer, SANs, and days remaining before expiry (with configurable `--warn-days`). Even if verification fails (expired/self-signed), it still inspects and reports the certificate details.
- **DNS resolution**: Resolves IPv4/IPv6 + optional `--full-dns` (`CNAME`, `MX`, `TXT`).
- **HTTP & TTFB timing**: Measures connect time, TTFB, total response time, redirects, HTTP status, and HSTS header.
- **Auto-discovery**: Reads targets from CLI args, `--file domains.txt`, or `.siteprobe` / `CNAME` in the current directory.
- **CI-ready**: Supports `--json` and `--strict` exit codes.

## Usage

```bash
siteprobe dekrov.com ai.dekrov.com links.dekrov.com
siteprobe --file domains.txt --full-dns --warn-days 21
siteprobe dekrov.com --json
```

## Links

- All links: [links.dekrov.com](https://links.dekrov.com)
