# mailguard-audit

[![CI](https://github.com/biblicalman1611/mailguard-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/biblicalman1611/mailguard-audit/actions/workflows/ci.yml)

Passive email authentication and anti-spoofing posture auditor. Point it at a domain and it
tells you whether someone else can send mail as that domain, why, and which DNS records to
publish to stop it.

- **SPF**: recursive include and redirect walking, the RFC 7208 limit of 10 DNS lookups,
  void lookups, loops, dangling includes, and grading of the terminating `all`.
- **DMARC**: policy discovery and parsing (`p`, `sp`, `pct`, `adkim`, `aspf`, `rua`, `ruf`),
  spoofing-risk grade, and authorization of external report destinations.
- **DKIM** (opt-in): probes common selectors and measures the published key size.
- **MTA-STS and TLS-RPT**: DNS record, HTTPS policy file, and MX coverage.
- **MX hygiene**: dangling hosts, aliases, address literals, null MX.
- **Dual-resolver DNS**: every record is read over DNS-over-HTTPS from Cloudflare (1.1.1.1)
  and Google (8.8.8.8), and disagreement between them is reported.
- **Output**: text, JSON, Markdown, and SARIF 2.1.0.

Node.js 20 or newer. No runtime dependencies and no development dependencies: the whole
tool is the code in this repository plus the Node.js standard library.

## Why this exists

Most domains that get spoofed have an SPF record. What they lack is enforcement: a DMARC
policy stuck at `p=none`, an SPF record that quietly exceeds 10 lookups and evaluates to
`permerror`, or an `include:` that points at a vendor domain nobody renewed. Each of those is
visible in public DNS, and each has a specific fix. This tool reads the records the way a
receiving mail server does and prints the fix as a DNS record you can paste.

## Install

The package is not published to the npm registry. Install it from this repository so you
know exactly which code you are running:

```sh
git clone https://github.com/biblicalman1611/mailguard-audit.git
cd mailguard-audit
node bin/mailguard-audit.js --help
```

Or install the command globally from GitHub:

```sh
npm install -g github:biblicalman1611/mailguard-audit
mailguard-audit --help
```

## Usage

```sh
# Audit one domain (SPF, DMARC, MX, MTA-STS, TLS-RPT)
mailguard-audit example.com

# Also probe common DKIM selectors, plus one you know about
mailguard-audit example.com --dkim --selector s2026a

# Several domains, Markdown report for a ticket
mailguard-audit example.com example.org --format markdown --output audit.md

# JSON for scripts
mailguard-audit example.com --format json | jq '.results[0].summary'

# Gate a pipeline: exit 1 on any finding of medium severity or worse
mailguard-audit example.com --fail-on medium

# Check a planned record set before you publish it (no network access)
mailguard-audit example.com --zone-file planned-records.json
```

| Option | Meaning |
| --- | --- |
| `-f, --format <fmt>` | `text` (default), `json`, `markdown`, `sarif` |
| `-o, --output <file>` | Write the report to a file |
| `--dkim` | Probe common DKIM selectors |
| `--selector <name>` | Probe a specific DKIM selector (repeatable) |
| `--no-mta-sts` | Skip MTA-STS and TLS-RPT |
| `--resolver <name>` | `both` (default), `cloudflare`, `google` |
| `--zone-file <file>` | Offline mode: read records from JSON |
| `--timeout <ms>` | Per-request timeout, default 5000 |
| `--fail-on <severity>` | `critical`, `high` (default), `medium`, `low`, `never` |
| `--sarif-artifact <path>` | Repository file to anchor SARIF results to |
| `--no-color`, `-q, --quiet` | Output control |

Exit codes: `0` no finding at or above `--fail-on`, `1` at least one such finding, `2` usage
error or the audit could not run.

## Sample output

This is the real output of the tool for the bundled weak example. The records live in
[`examples/weak.zone.json`](examples/weak.zone.json) and use only reserved documentation
names (RFC 2606) and addresses (RFC 5737, RFC 3849), so the run is fully offline and
reproducible:

```sh
node bin/mailguard-audit.js example.com --zone-file examples/weak.zone.json --dkim
```

```text
mailguard-audit 0.1.0  example.com
Spoofing risk: HIGH    Findings: 4 high, 2 medium, 4 low

DNS      resolvers: zone-file    queries: 68    divergent answers: 0
SPF      v=spf1 mx a include:_spf.example.net include:sender.example.org include:old-vendor.example.net ~all
         lookups 11/10, void lookups 2/2, terminal ~all (softfail)
         example.com  [total 11 lookups, ~all]
         |-- mx  [1 lookup]
         |-- a  [1 lookup, void: no address records]
         |-- include:_spf.example.net  [4 lookups, ~all]
         |   |-- include:_netblocks.example.net  [1 lookup, ~all]
         |   |-- include:_netblocks2.example.net  [1 lookup, ~all]
         |   `-- include:_netblocks3.example.net  [1 lookup, ~all]
         |-- include:sender.example.org  [4 lookups, -all]
         |   |-- a:out.sender.example.org  [1 lookup]
         |   |-- mx  [1 lookup]
         |   `-- include:spf.relay.example.org  [1 lookup, -all]
         `-- include:old-vendor.example.net  [NO SPF RECORD]
DMARC    v=DMARC1; p=none; rua=mailto:reports@dmarc-vendor.example.org
         grade HIGH: policy none, subdomains none, pct 100, adkim r, aspf r, rua 1, ruf 0
DKIM     selector1: rsa 1024 bits
MX       10 mail.example.com -> 192.0.2.25
         20 backup.example.net -> NO ADDRESS RECORDS
MTA-STS  id 20260101000000, mode testing, max_age 86400, mx mail.example.com
TLS-RPT  no record

Findings

[HIGH] MG-DMARC-004  DMARC policy is p=none (monitoring only)
  Receivers report authentication failures but deliver the mail anyway. Messages that spoof the
  domain in the From header reach inboxes.
  Evidence:
    v=DMARC1; p=none; rua=mailto:reports@dmarc-vendor.example.org
  Fix:
    Review the aggregate reports until every legitimate sender passes SPF or DKIM with alignment.
    Then enforce:
    _dmarc.example.com. IN TXT "v=DMARC1; p=quarantine; rua=mailto:reports@dmarc-vendor.example.org"
    Target state:
    _dmarc.example.com. IN TXT "v=DMARC1; p=reject; rua=mailto:reports@dmarc-vendor.example.org"
  Ref: https://www.rfc-editor.org/rfc/rfc7489#section-6.3

[HIGH] MG-MX-001  MX host backup.example.net has no address records
  Mail routed to this host cannot be delivered. If the name sits under a domain that has lapsed or
  can be claimed by someone else, that party can receive mail for this domain.
  Fix:
    Remove the MX record for backup.example.net or restore its A/AAAA records.
  Ref: https://www.rfc-editor.org/rfc/rfc5321#section-5.1

[HIGH] MG-SPF-007  SPF needs 11 DNS lookups (limit is 10)
  RFC 7208 section 4.6.4 caps include, a, mx, ptr, exists and redirect at 10 lookups per evaluation.
  Past the cap receivers return permerror, so legitimate mail fails SPF and, under an enforcing
  DMARC policy, can be rejected.
  Fix:
    Remove includes for services that no longer send mail, replace a/mx mechanisms with ip4/ip6
    ranges where the addresses are stable, or move bulk senders to a subdomain with its own SPF
    record.
    Largest contributors: _spf.example.net (4), sender.example.org (4), old-vendor.example.net (1)
  Ref: https://www.rfc-editor.org/rfc/rfc7208#section-4.6.4
```

Seven more findings follow. The complete output is in
[`examples/weak.output.txt`](examples/weak.output.txt), and the output for a fully hardened
domain is in [`examples/hardened.output.txt`](examples/hardened.output.txt). A test in the
suite fails if either file drifts from what the tool actually prints.

## How grading works

**Spoofing risk** is the headline. It is the worst severity among the SPF and DMARC findings:
`CRITICAL`, `HIGH`, `MEDIUM` or `PASS`. If a lookup needed for that verdict failed, the risk
is `UNKNOWN`. A failed lookup is never reported as a missing record or as a pass.

**DMARC grade**

| Grade | Condition | What a spoofed message experiences |
| --- | --- | --- |
| CRITICAL | No record, several records, or no usable policy | Delivered. Receivers have no instruction. |
| HIGH | `p=none` | Delivered. The failure is only reported. |
| MEDIUM | `p=quarantine`, or `pct` below 100, or `sp` weaker than `p` | Usually lands in spam, or only part of the mail is covered. |
| PASS | `p=reject` for all mail and for subdomains | Rejected. |

**SPF terminal policy**

| Record ends in | Result | Severity |
| --- | --- | --- |
| `+all`, or an include that resolves to `+all` | Everyone passes | CRITICAL |
| `?all`, or no `all` and no `redirect` | Neutral | HIGH |
| `~all` | Softfail | LOW (INFO when DMARC enforces) |
| `-all` | Fail | no finding |

### How SPF lookups are counted

`include`, `a`, `mx`, `ptr`, `exists` and `redirect` each cost one DNS lookup, in the record
itself and in every record it pulls in. `ip4`, `ip6` and `all` cost nothing. The auditor has
no connecting IP address, so it reports the worst case: every term up to the terminating
`all` is evaluated. That is the count that matters, because a sender that matches nothing
early is exactly the one that walks the whole chain. More than 10 lookups, or more than 2
lookups that return no data, is `permerror` (RFC 7208 section 4.6.4).

Macros (`%{i}` and friends) are counted but not expanded, since they depend on the message
being evaluated. Recursion is bounded: the walk stops at depth 12 or 40 lookups, so a
hostile include chain cannot turn the auditor into a query amplifier.

### Dual-resolver cross-check

Each question is sent to both resolvers in parallel. If the answers differ the tool emits
`MG-DNS-001` with both answers as evidence. Causes range from a change that is still
propagating to split-horizon DNS to tampering on one resolution path, and in every case
some receivers see a different policy than you intended. Address records are compared by
presence only, because geo-steered DNS legitimately returns different addresses. If one
resolver is down the audit continues on the other and says so.

## Offline mode: audit records before you publish them

`--zone-file` replaces the network with a JSON file. Use it to review a planned change, to
reproduce a finding, or to run the tool in a pipeline with no outbound access.

```json
{
  "records": {
    "example.com": {
      "MX": ["10 mx1.example.com."],
      "TXT": ["v=spf1 ip4:192.0.2.0/28 -all"]
    },
    "mx1.example.com": { "A": ["192.0.2.1"] },
    "_dmarc.example.com": { "TXT": ["v=DMARC1; p=reject; rua=mailto:dmarc-reports@example.com"] },
    "_mta-sts.example.com": { "TXT": ["v=STSv1; id=20260101000000"] }
  },
  "http": {
    "https://mta-sts.example.com/.well-known/mta-sts.txt": "version: STSv1\nmode: enforce\nmx: mx1.example.com\nmax_age: 604800\n"
  }
}
```

A name that is absent answers NXDOMAIN. A name that is present without the requested type
answers with no data.

## SARIF and GitHub code scanning

`--format sarif` produces SARIF 2.1.0 with one rule per check and a `security-severity`
score per rule. DNS findings have no source file, so each result carries a logical location
(the DNS name and record type). GitHub code scanning only displays results that point at a
file in the repository, so pass `--sarif-artifact` with the file that manages the domain
(a zone file, a Terraform file, or a README if nothing else fits).

```yaml
name: Email authentication audit
on:
  schedule:
    - cron: "17 6 * * 1"
  workflow_dispatch:

permissions:
  contents: read
  security-events: write

jobs:
  mailguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0
        with:
          node-version: 22
      # Pin the auditor to a commit you have reviewed.
      - run: npm install -g "github:biblicalman1611/mailguard-audit#<commit-sha>"
      - run: >
          mailguard-audit example.com
          --format sarif --output mailguard.sarif
          --sarif-artifact dns/example.com.tf
          --fail-on never
      - uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
        with:
          sarif_file: mailguard.sarif
```

## Library use

```js
import { auditDomain, parseSpf, parseDmarc, renderMarkdown } from 'mailguard-audit';

const result = await auditDomain('example.com', { dkim: true });
console.log(result.summary.spoofingRisk);            // "HIGH"
console.log(result.spf.lookups, result.spf.treeText);
for (const finding of result.findings) {
  console.log(finding.severity, finding.ruleId, finding.title);
}

// The parsers are pure functions and need no network.
parseSpf('v=spf1 include:_spf.example.net ~all').terms;
parseDmarc('v=DMARC1; p=quarantine; pct=50').policy;
```

`auditDomain` accepts an injected `resolver` and `httpGet`, which is how the test suite runs
with no network and how you can point the auditor at an internal resolver.

## Rule reference

Severity can be adjusted by context. For example `MG-SPF-001` drops to MEDIUM when DMARC is
already enforcing, and `MG-TLSRPT-001` is INFO for a domain without MTA-STS.

| Rule | Default severity | What it means |
| --- | --- | --- |
| `MG-DNS-001` | MEDIUM | Public resolvers returned different answers for the same record. |
| `MG-DNS-002` | LOW | A lookup failed on every resolver, so part of the audit could not be completed. |
| `MG-SPF-001` | HIGH | The domain publishes no SPF record. |
| `MG-SPF-002` | HIGH | More than one SPF record is published, which is a permanent error. |
| `MG-SPF-003` | HIGH | The SPF record contains a term that receivers cannot parse. |
| `MG-SPF-004` | CRITICAL | The SPF policy authorizes every host on the internet (+all). |
| `MG-SPF-005` | HIGH | The SPF policy ends in a neutral result, so unauthorized senders are not rejected. |
| `MG-SPF-006` | LOW | The SPF policy ends in ~all (softfail) and relies on DMARC for enforcement. |
| `MG-SPF-007` | HIGH | Evaluating the SPF record needs more than 10 DNS lookups, which is a permanent error. |
| `MG-SPF-008` | LOW | The SPF record is within one lookup of the 10 lookup limit. |
| `MG-SPF-009` | MEDIUM | More than two SPF lookups return no data (void lookups). |
| `MG-SPF-010` | HIGH | The SPF include or redirect chain refers back to itself. |
| `MG-SPF-011` | HIGH | An include or redirect target publishes no usable SPF record. |
| `MG-SPF-012` | LOW | The record uses the ptr mechanism, which RFC 7208 says should not be published. |
| `MG-SPF-013` | MEDIUM | An ip4 or ip6 mechanism authorizes a very large address range. |
| `MG-SPF-014` | LOW | The record contains terms that are never evaluated. |
| `MG-SPF-015` | LOW | The SPF record is large enough to risk truncation over UDP. |
| `MG-DMARC-001` | CRITICAL | No DMARC policy is published, so receivers have no instruction to stop spoofed mail. |
| `MG-DMARC-002` | CRITICAL | More than one DMARC record is published, so receivers apply no policy at all. |
| `MG-DMARC-003` | HIGH | The DMARC record has a syntax problem that changes or voids the policy. |
| `MG-DMARC-004` | HIGH | The DMARC policy is p=none, which monitors but does not block spoofed mail. |
| `MG-DMARC-005` | MEDIUM | The DMARC policy is p=quarantine, so spoofed mail is still delivered to spam folders. |
| `MG-DMARC-006` | MEDIUM | The pct tag applies the DMARC policy to only part of the failing mail. |
| `MG-DMARC-007` | MEDIUM | The subdomain policy (sp) is weaker than the domain policy. |
| `MG-DMARC-008` | LOW | No rua address is set, so the domain owner receives no aggregate reports. |
| `MG-DMARC-009` | LOW | An external report destination has not published the required authorization record. |
| `MG-DMARC-010` | INFO | The policy that applies is inherited from a parent domain. |
| `MG-DKIM-001` | INFO | No DKIM key was found at the probed selectors. Selectors are arbitrary, so this is inconclusive. |
| `MG-DKIM-002` | HIGH | A DKIM RSA key is shorter than 1024 bits and must not be trusted by verifiers. |
| `MG-DKIM-003` | MEDIUM | A DKIM RSA key is shorter than the recommended 2048 bits. |
| `MG-DKIM-004` | LOW | A DKIM key is flagged as testing (t=y), so receivers may ignore failures. |
| `MG-DKIM-005` | INFO | A DKIM selector publishes an empty key, which marks it as revoked. |
| `MG-DKIM-006` | MEDIUM | A DKIM key record could not be parsed. |
| `MG-STS-001` | LOW | No MTA-STS policy is published, so inbound SMTP TLS can be downgraded by an active attacker. |
| `MG-STS-002` | MEDIUM | The MTA-STS DNS record exists but the HTTPS policy file is missing or invalid. |
| `MG-STS-003` | LOW | The MTA-STS policy mode is not enforce. |
| `MG-STS-004` | HIGH | An MX host is not covered by the MTA-STS policy. |
| `MG-STS-005` | LOW | The MTA-STS max_age is short enough to weaken downgrade protection. |
| `MG-STS-006` | MEDIUM | The _mta-sts TXT record is malformed or published more than once. |
| `MG-TLSRPT-001` | LOW | No SMTP TLS reporting record is published. |
| `MG-TLSRPT-002` | LOW | The SMTP TLS reporting record is malformed. |
| `MG-MX-001` | HIGH | An MX target has no address records. |
| `MG-MX-002` | LOW | An MX target is an alias, which the DNS specification forbids. |
| `MG-MX-003` | MEDIUM | An MX record contains an IP address instead of a host name. |
| `MG-MX-004` | MEDIUM | A null MX record is published together with other MX records. |
| `MG-MX-005` | MEDIUM | An MX target resolves to a private, loopback or otherwise non-routable address. |
| `MG-MX-006` | INFO | The domain publishes no MX record. |

## Scope and limits

Stated plainly, so you know what a clean report does and does not mean:

- **DNS only.** The tool never connects to a mail server. It does not test STARTTLS, MX
  certificates, open relays or anything else that needs SMTP.
- **Static SPF evaluation.** Lookup counts are the worst case for a sender that matches no
  early mechanism. Macros are not expanded.
- **DKIM probing is inconclusive when it finds nothing.** Selectors are arbitrary and DNS
  cannot list them. `MG-DKIM-001` is INFO for that reason. Read the `s=` tag from a real
  message and pass it with `--selector`.
- **No Public Suffix List.** DMARC discovery walks up the DNS tree instead, and the
  organizational domain used for the external report destination check is approximated
  from the last two labels (three under suffixes such as `co.uk`). Unusual suffixes can
  produce a false `MG-DMARC-009` or miss one.
- **Not covered:** DNSSEC validation state, DANE/TLSA, BIMI, ARC, and reverse DNS of sending
  hosts.
- **Resolver view.** Results reflect what two public resolvers return. Split-horizon zones
  can look different from inside your network.

## What the tool sends

DNS-over-HTTPS queries to `cloudflare-dns.com` and `dns.google`, and at most one HTTPS GET
for the MTA-STS policy file of a domain that advertises one. Nothing else. The names you
audit are visible to those resolver operators. Details are in [SECURITY.md](SECURITY.md).

DNS answers are treated as untrusted input: control characters and bidirectional override
characters are escaped before they can reach your terminal or a rendered report.

## Authorized use

Audit domains you own or have written authorization to assess. Everything read here is
public DNS data, but the report is a list of weaknesses and belongs with the people
responsible for the domain.

## Development

```sh
node --test          # runs offline: no test touches the network
npm run demo         # the weak example shown above
```

## License

MIT. See [LICENSE](LICENSE).

Written by Adam Johnson, [Fifth & Seven](https://fifthandseven.com/security), Bismarck, ND.
Security contact: adam@fifthandseven.com
