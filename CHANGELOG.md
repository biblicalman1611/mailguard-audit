# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-02

### Added

- Dual-resolver DNS-over-HTTPS lookups (Cloudflare and Google) with divergence detection.
- SPF evaluation: recursive include and redirect walking, the RFC 7208 limit of 10 DNS
  lookups, void lookup counting, loop detection, terminal policy grading, and an ASCII
  rendering of the lookup chain.
- DMARC policy discovery, parsing and spoofing-risk grading, including subdomain policy
  inheritance and RFC 7489 section 7.1 report destination authorization.
- Optional DKIM selector probing with RSA key size measurement.
- MX hygiene checks, including null MX handling and dangling MX hosts.
- MTA-STS and TLS-RPT checks.
- Text, JSON, Markdown and SARIF 2.1.0 reports.
- Offline `--zone-file` mode for auditing a planned record set before publishing it.
