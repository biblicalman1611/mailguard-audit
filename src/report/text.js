// Plain text report for terminals.

import { SEVERITIES } from '../rules.js';

const ANSI = Object.freeze({
  reset: '\u001b[0m',
  bold: '\u001b[1m',
  dim: '\u001b[2m',
  red: '\u001b[31m',
  green: '\u001b[32m',
  yellow: '\u001b[33m',
  magenta: '\u001b[35m',
  cyan: '\u001b[36m',
});

const SEVERITY_COLOR = Object.freeze({
  critical: 'magenta',
  high: 'red',
  medium: 'yellow',
  low: 'cyan',
  info: 'dim',
});

const RISK_COLOR = Object.freeze({ CRITICAL: 'magenta', HIGH: 'red', MEDIUM: 'yellow', PASS: 'green', UNKNOWN: 'dim' });

function painter(enabled) {
  return (style, text) => (enabled ? `${ANSI[style]}${text}${ANSI.reset}` : text);
}

function indent(text, spaces) {
  const pad = ' '.repeat(spaces);
  return String(text).split('\n').map((line) => `${pad}${line}`).join('\n');
}

function wrap(text, width, spaces) {
  const pad = ' '.repeat(spaces);
  const out = [];
  for (const paragraph of String(text).split('\n')) {
    let line = '';
    for (const word of paragraph.split(' ')) {
      if (line !== '' && line.length + word.length + 1 > width - spaces) {
        out.push(pad + line);
        line = word;
      } else {
        line = line === '' ? word : `${line} ${word}`;
      }
    }
    out.push(pad + line);
  }
  return out.join('\n');
}

function formatEvidence(evidence) {
  if (evidence === null || evidence === undefined) return null;
  if (typeof evidence === 'string') return evidence;
  if (Array.isArray(evidence) && evidence.every((item) => typeof item === 'string')) return evidence.join('\n');
  return JSON.stringify(evidence);
}

function section(label, lines) {
  const [first, ...rest] = lines;
  return [`${label.padEnd(9)}${first}`, ...rest.map((line) => indent(line, 9))].join('\n');
}

export function renderResultText(result, { color = false } = {}) {
  const paint = painter(color);
  const out = [];
  const { summary } = result;

  out.push(paint('bold', `${result.tool.name} ${result.tool.version}  ${result.domain}`));
  const countText = SEVERITIES.filter((severity) => summary.counts[severity] > 0)
    .map((severity) => `${summary.counts[severity]} ${severity}`).join(', ') || 'none';
  out.push(`Spoofing risk: ${paint(RISK_COLOR[summary.spoofingRisk] ?? 'bold', summary.spoofingRisk)}    Findings: ${countText}`);
  out.push('');

  out.push(section('DNS', [
    `resolvers: ${result.resolvers.join(', ')}    queries: ${summary.dnsQueries ?? 'n/a'}    divergent answers: ${summary.divergences}`,
  ]));

  if (result.spf.found) {
    const { terminal } = result.spf;
    out.push(section('SPF', [
      result.spf.record,
      `lookups ${result.spf.lookups}/${result.spf.lookupLimit}, void lookups ${result.spf.voidLookups}/${result.spf.voidLookupLimit}, ` +
        `terminal ${terminal.qualifier}all (${terminal.result}${terminal.source === 'all' ? '' : `, via ${terminal.source}`})`,
      ...result.spf.treeText.split('\n'),
    ]));
  } else {
    out.push(section('SPF', [result.spf.status === 'multiple' ? `${result.spf.records.length} records published (permerror)` : result.spf.status === 'error' ? 'lookup failed' : 'no record']));
  }

  if (result.dmarc.found && result.dmarc.policy) {
    const { policy } = result.dmarc;
    out.push(section('DMARC', [
      result.dmarc.record,
      `grade ${result.dmarc.grade}: policy ${result.dmarc.effectivePolicy ?? 'invalid'}` +
        `${result.dmarc.inherited ? ` (inherited from ${result.dmarc.source})` : `, subdomains ${policy.sp ?? policy.p ?? 'invalid'}`}` +
        `, pct ${policy.pct}, adkim ${policy.adkim}, aspf ${policy.aspf}, rua ${policy.rua.length}, ruf ${policy.ruf.length}`,
    ]));
  } else if (result.dmarc.found) {
    out.push(section('DMARC', [`${result.dmarc.records.length} records published, no policy applies (grade ${result.dmarc.grade})`]));
  } else {
    out.push(section('DMARC', [`no record (grade ${result.dmarc.grade})`]));
  }

  if (result.dkim) {
    const lines = result.dkim.keys.length === 0
      ? [`no key at ${result.dkim.probed} probed selectors (inconclusive)`]
      : result.dkim.keys.map((key) => `${key.selector}: ${key.revoked ? 'revoked' : key.errors.length > 0 ? 'malformed' : `${key.keyType} ${key.bits} bits`}${key.testing ? ', testing' : ''}${key.alias ? ` (alias of ${key.alias})` : ''}`);
    out.push(section('DKIM', lines));
  }

  if (result.mx.records.length === 0) out.push(section('MX', ['no record']));
  else if (result.mx.nullMx && result.mx.hosts.length === 0) out.push(section('MX', ['null MX (domain declares that it receives no mail)']));
  else {
    out.push(section('MX', result.mx.hosts.map((host) =>
      `${host.preference} ${host.exchange} -> ${host.ipLiteral ? 'address literal' : host.resolves === false ? 'NO ADDRESS RECORDS' : host.resolves === null ? 'lookup failed' : host.addresses.join(', ')}`)));
  }

  if (result.mtaSts) {
    const sts = result.mtaSts;
    out.push(section('MTA-STS', [
      !sts.record ? 'no record'
        : sts.policy && sts.policy.errors.length === 0
          ? `id ${sts.id}, mode ${sts.policy.mode}, max_age ${sts.policy.maxAge}, mx ${sts.policy.mx.join(' ')}`
          : `record present (id ${sts.id ?? 'missing'}), policy file ${sts.fetch ? 'unavailable or invalid' : 'not fetched'}`,
    ]));
  }
  if (result.tlsRpt) {
    out.push(section('TLS-RPT', [result.tlsRpt.record ? result.tlsRpt.rua.join(', ') || 'record present, no rua' : 'no record']));
  }

  out.push('');
  if (result.findings.length === 0) {
    out.push(paint('green', 'No findings.'));
    return out.join('\n');
  }
  out.push(paint('bold', 'Findings'));
  for (const item of result.findings) {
    out.push('');
    out.push(`${paint(SEVERITY_COLOR[item.severity], `[${item.severity.toUpperCase()}]`)} ${item.ruleId}  ${paint('bold', item.title)}`);
    if (item.detail) out.push(wrap(item.detail, 100, 2));
    const evidence = formatEvidence(item.evidence);
    if (evidence) out.push(indent(`Evidence:\n${indent(evidence, 2)}`, 2));
    if (item.remediation) {
      out.push('  Fix:');
      for (const line of item.remediation.split('\n')) {
        // Wrap prose, but keep DNS records and indented policy lines on one line so they stay copy-pasteable.
        const literal = /^\s/.test(line) || /\sIN (TXT|MX|A|AAAA)\s/.test(line) || /^https?:\/\//.test(line);
        out.push(literal ? indent(line, 4) : wrap(line, 100, 4));
      }
    }
    out.push(paint('dim', `  Ref: ${item.reference}`));
  }
  return out.join('\n');
}

export function renderText(report, options = {}) {
  return `${report.results.map((result) => renderResultText(result, options)).join('\n\n' + '='.repeat(78) + '\n\n')}\n`;
}
