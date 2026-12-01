# siteprobe

Fast, zero-dependency CLI for checking your domains' **DNS**, **SSL/TLS certificates**, **RDAP domain expiry**, **Security Headers**, **HTTP→HTTPS redirects**, and **HTTP / TTFB** latency in parallel.

## Features (v0.2.0)

- **Parallel probing**: Checks multiple domains/URLs concurrently in a single fast pass.
- **Deep SSL/TLS inspection**: Verifies certificate validity, TLS version, ALPN (`h2`), public key algorithm & strength (flags weak RSA < 2048 / ECDSA < 256), chain length, issuer, SANs, and days remaining before expiry (`--warn-days`).
- **RDAP domain expiry (`--rdap`)**: Checks when the domain registration itself expires and shows the registrar.
- **DNS & Email hygiene (`--full-dns`)**: Resolves IPv4/IPv6, `CNAME`, `NS`, `MX`, `TXT`, plus `SPF` (`v=spf1`) and `DMARC` (`_dmarc`) checks.
- **Security Headers & Compression**: Audits `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, and `br`/`gzip` compression.
- **HTTP → HTTPS & Content/SEO (`--seo`, `--expect`)**: Verifies port 80 redirects to HTTPS, checks `robots.txt` & `sitemap.xml`, and optionally asserts expected body text.
- **Auto-discovery & CI**: Reads targets from CLI args, `--file`, or `.siteprobe` / `CNAME`; supports `--all`, `--json`, and `--strict`.

## Usage

```bash
siteprobe dekrov.com ai.dekrov.com links.dekrov.com --all
siteprobe dekrov.com --expect "Dekrov" --json
siteprobe --file domains.txt --all --warn-days 30
```

## Links

- All links: [links.dekrov.com](https://links.dekrov.com)
