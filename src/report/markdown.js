// Markdown report, suitable for tickets, pull requests and client write-ups.

import { SEVERITIES } from '../rules.js';

// Record content comes from DNS. Backticks are neutralized so a hostile record
// cannot close a code span or fence and inject markup into the report.
function inert(text) {
  return String(text ?? '').replace(/`/g, "'");
}

function cell(text) {
  return String(text ?? '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
}

function evidenceBlock(evidence) {
  if (evidence === null || evidence === undefined) return null;
  if (typeof evidence === 'string') return evidence;
  if (Array.isArray(evidence) && evidence.every((item) => typeof item === 'string')) return evidence.join('\n');
  return JSON.stringify(evidence, null, 2);
}

export function renderResultMarkdown(result) {
  const out = [];
  const { summary } = result;
  out.push(`# Email authentication audit: ${result.domain}`);
  out.push('');
  out.push(`Generated ${result.generatedAt} by ${result.tool.name} ${result.tool.version} using resolvers ${result.resolvers.join(', ')}.`);
  out.push('');
  out.push(`**Spoofing risk: ${summary.spoofingRisk}**`);
  out.push('');
  out.push('| Severity | Findings |');
  out.push('| --- | --- |');
  for (const severity of SEVERITIES) out.push(`| ${severity.toUpperCase()} | ${summary.counts[severity]} |`);
  out.push('');

  out.push('## Posture');
  out.push('');
  out.push('| Control | State |');
  out.push('| --- | --- |');
  out.push(`| SPF | ${cell(result.spf.found
    ? `\`${inert(result.spf.record)}\` (${result.spf.lookups}/${result.spf.lookupLimit} lookups, terminal ${result.spf.terminal.qualifier}all)`
    : result.spf.status === 'multiple' ? 'multiple records (permerror)' : result.spf.status === 'error' ? 'lookup failed' : 'no record')} |`);
  out.push(`| DMARC | ${cell(result.dmarc.record
    ? `\`${inert(result.dmarc.record)}\` (grade ${result.dmarc.grade}${result.dmarc.inherited ? `, inherited from ${result.dmarc.source}` : ''})`
    : `no usable record (grade ${result.dmarc.grade})`)} |`);
  if (result.dkim) {
    out.push(`| DKIM | ${cell(result.dkim.keys.length === 0
      ? `no key at ${result.dkim.probed} probed selectors (inconclusive)`
      : result.dkim.keys.map((key) => `${key.selector}: ${key.revoked ? 'revoked' : key.errors.length > 0 ? 'malformed' : `${key.keyType} ${key.bits} bits`}`).join('; '))} |`);
  }
  out.push(`| MX | ${cell(result.mx.records.length === 0 ? 'no record'
    : result.mx.nullMx && result.mx.hosts.length === 0 ? 'null MX'
      : result.mx.hosts.map((host) => `${host.preference} ${host.exchange}`).join('; '))} |`);
  if (result.mtaSts) {
    out.push(`| MTA-STS | ${cell(!result.mtaSts.record ? 'no record'
      : result.mtaSts.policy && result.mtaSts.policy.errors.length === 0
        ? `mode ${result.mtaSts.policy.mode}, max_age ${result.mtaSts.policy.maxAge}`
        : 'record present, policy unavailable or invalid')} |`);
  }
  if (result.tlsRpt) out.push(`| TLS-RPT | ${cell(result.tlsRpt.record ? result.tlsRpt.rua.join(', ') : 'no record')} |`);
  out.push(`| DNS cross-check | ${summary.divergences === 0 ? 'resolvers agree' : `${summary.divergences} divergent answers`} (${summary.dnsQueries ?? 'n/a'} queries) |`);
  out.push('');

  if (result.spf.treeText) {
    out.push('## SPF lookup chain');
    out.push('');
    out.push('```text');
    out.push(inert(result.spf.treeText));
    out.push('```');
    out.push('');
  }

  out.push('## Findings');
  out.push('');
  if (result.findings.length === 0) {
    out.push('No findings.');
    out.push('');
    return out.join('\n');
  }
  for (const item of result.findings) {
    out.push(`### ${item.severity.toUpperCase()}: ${inert(item.title)}`);
    out.push('');
    out.push(`Rule \`${item.ruleId}\` ([reference](${item.reference}))`);
    out.push('');
    if (item.detail) {
      out.push(inert(item.detail));
      out.push('');
    }
    const evidence = evidenceBlock(item.evidence);
    if (evidence) {
      out.push('Evidence:');
      out.push('');
      out.push('```text');
      out.push(inert(evidence));
      out.push('```');
      out.push('');
    }
    if (item.remediation) {
      out.push('Remediation:');
      out.push('');
      out.push('```text');
      out.push(inert(item.remediation));
      out.push('```');
      out.push('');
    }
  }
  return out.join('\n');
}

export function renderMarkdown(report) {
  return `${report.results.map(renderResultMarkdown).join('\n---\n\n')}`;
}
