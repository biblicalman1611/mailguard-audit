# Security policy

## Reporting a vulnerability in mailguard-audit

Please report security problems privately. Do not open a public issue for them.

- Email: adam@fifthandseven.com
- Or use GitHub private vulnerability reporting on this repository (Security tab, "Report a vulnerability").

Include the version (`mailguard-audit --version`), the command line you ran, and what you
expected to happen. If the problem depends on specific DNS records, a zone file that
reproduces it with `--zone-file` is the most useful thing you can send.

You can expect an acknowledgement within 5 business days. Fixes are released as a new
version and credited to the reporter unless you ask otherwise.

## What counts as a vulnerability here

- A crafted DNS answer or MTA-STS policy file that makes the tool crash, hang, consume
  unbounded memory or issue an unbounded number of DNS queries.
- A crafted answer that causes a wrong PASS: the tool reports a domain as protected when
  the published records do not protect it.
- Terminal escape sequences or markup from DNS data that reach a report in a way that
  could mislead the reader or attack a downstream renderer.
- Any way to make the tool send traffic other than what is described below.

A missing check or a disagreement about severity is a normal issue, not a vulnerability.

## What the tool sends, and to whom

mailguard-audit is passive. For each audited domain it makes:

1. DNS-over-HTTPS queries (TXT, MX, A, AAAA) to `cloudflare-dns.com` and `dns.google`.
   The names you audit are therefore visible to those two resolver operators.
2. At most one HTTPS GET to `https://mta-sts.<domain>/.well-known/mta-sts.txt`, and only
   when the domain publishes an `_mta-sts` TXT record. This is the same request every
   sending mail server makes. Skip it with `--no-mta-sts`.

It never opens an SMTP connection, never sends mail, never attempts authentication and
never contacts the audited domain's mail servers. With `--zone-file` it makes no network
requests at all.

## Acceptable use

Only audit domains you own or have written authorization to assess. The data read is
public DNS, but an audit report describes weaknesses, and it should go to the people
responsible for the domain.

## Supported versions

The latest released version receives security fixes.
