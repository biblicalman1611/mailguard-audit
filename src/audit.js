// Audit orchestration: run every check for one domain and assemble the result.

import { domainToASCII } from 'node:url';
import { readFileSync } from 'node:fs';
import { RESOLVERS, createCrossCheckResolver, createDohResolver, normalizeName } from './doh.js';
import { compareSeverity, finding, severityRank, SEVERITIES } from './rules.js';
import { evaluateSpf, renderSpfTree, spfFindings } from './spf.js';
import { discoverDmarc, dmarcFindings, effectivePolicy, gradeDmarc, isEnforcing, verifyReportDestinations } from './dmarc.js';
import { COMMON_SELECTORS, dkimFindings, probeDkim } from './dkim.js';
import { inspectMx, mxFindings } from './mx.js';
import { createHttpGet, inspectMtaSts, inspectTlsRpt, mtaStsFindings, tlsRptFindings } from './transport.js';

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
export const VERSION = pkg.version;
export const TOOL_NAME = pkg.name;
export const TOOL_URI = 'https://github.com/biblicalman1611/mailguard-audit';
export const USER_AGENT = `${TOOL_NAME}/${VERSION} (+${TOOL_URI})`;

const HOSTNAME = /^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;

/**
 * Validate and normalize a domain name argument.
 * Accepts internationalized names (converted to A-labels). Rejects URLs,
 * addresses and anything else that is not a multi-label DNS name.
 */
export function normalizeDomain(input) {
  const trimmed = normalizeName(String(input ?? ''));
  if (trimmed === '' || /[\s/@:]/.test(trimmed)) {
    throw new TypeError(`"${input}" is not a domain name. Pass a bare domain such as example.com.`);
  }
  const ascii = domainToASCII(trimmed);
  if (ascii === '' || !HOSTNAME.test(ascii)) {
    throw new TypeError(`"${input}" is not a valid domain name.`);
  }
  return ascii;
}

/** Build the default cross-checking resolver (Cloudflare and Google over DoH). */
export function createDefaultResolver({ resolvers = ['cloudflare', 'google'], timeoutMs = 5000, fetchImpl } = {}) {
  const chosen = resolvers.map((name) => {
    const definition = RESOLVERS[name];
    if (!definition) throw new TypeError(`Unknown resolver "${name}". Choose from: ${Object.keys(RESOLVERS).join(', ')}.`);
    return createDohResolver({ ...definition, timeoutMs, fetchImpl });
  });
  return createCrossCheckResolver(chosen);
}

function summarizeTree(node) {
  return {
    domain: node.domain,
    via: node.via,
    status: node.status,
    record: node.record,
    lookups: node.totalLookups,
    all: node.allQualifier,
    lookupTerms: node.entries.filter((entry) => entry.kind === 'term').map((entry) => ({ term: entry.raw, note: entry.note })),
    children: node.children.map(summarizeTree),
  };
}

function riskFromFindings(findings, incomplete) {
  if (incomplete) return 'UNKNOWN';
  const worst = findings.reduce((rank, item) => Math.max(rank, severityRank(item.severity)), -1);
  if (worst >= severityRank('critical')) return 'CRITICAL';
  if (worst >= severityRank('high')) return 'HIGH';
  if (worst >= severityRank('medium')) return 'MEDIUM';
  return 'PASS';
}

/**
 * Audit the email authentication posture of one domain.
 *
 * @param {string} domain
 * @param {object} [options]
 * @param {object} [options.resolver]   resolver with query(name, type); defaults to dual DoH
 * @param {Function} [options.httpGet]  policy fetcher; defaults to an HTTPS GET
 * @param {boolean} [options.dkim]      probe DKIM selectors (default false)
 * @param {string[]} [options.selectors] extra DKIM selectors to probe
 * @param {boolean} [options.mtaSts]    check MTA-STS and TLS-RPT (default true)
 * @param {number} [options.timeoutMs]  per-request timeout
 * @param {Date} [options.now]          clock override for reproducible output
 */
export async function auditDomain(domain, options = {}) {
  const name = normalizeDomain(domain);
  const resolver = options.resolver ?? createDefaultResolver({ timeoutMs: options.timeoutMs });
  const httpGet = options.httpGet ?? createHttpGet({ timeoutMs: options.timeoutMs, userAgent: USER_AGENT });
  const now = options.now ?? new Date();
  const wantTransport = options.mtaSts !== false;
  const wantDkim = options.dkim === true || (options.selectors?.length ?? 0) > 0;

  const mx = await inspectMx(name, resolver);
  const dmarc = await discoverDmarc(name, resolver);
  const reportChecks = dmarc.found && dmarc.parsed ? await verifyReportDestinations(dmarc, resolver) : [];
  const spf = await evaluateSpf(name, resolver);

  let dkim = null;
  if (wantDkim) {
    const selectors = options.dkim === true ? [...COMMON_SELECTORS, ...(options.selectors ?? [])] : options.selectors;
    dkim = await probeDkim(name, resolver, { selectors });
  }

  let mtaSts = null;
  let tlsRpt = null;
  if (wantTransport && mx.receivesMail === true) {
    mtaSts = await inspectMtaSts(name, resolver, httpGet);
    tlsRpt = await inspectTlsRpt(name, resolver);
  }

  const context = { dmarcEnforced: isEnforcing(dmarc), receivesMail: mx.receivesMail };
  const authFindings = [
    ...spfFindings(spf, context),
    ...dmarcFindings(dmarc, { reportChecks, receivesMail: mx.receivesMail }),
  ];
  const findings = [
    ...authFindings,
    ...(dkim ? dkimFindings(dkim) : []),
    ...mxFindings(mx),
    ...(mtaSts ? mtaStsFindings(mtaSts, mx) : []),
    ...(tlsRpt ? tlsRptFindings(tlsRpt, { mtaStsPresent: (mtaSts?.records.length ?? 0) > 0 }) : []),
  ];

  for (const divergence of resolver.divergences ?? []) {
    findings.push(finding('MG-DNS-001', {
      title: `Resolvers disagree on ${divergence.type} ${divergence.name}`,
      detail: 'The same question got different answers from independent public resolvers. Common causes are a change that is still propagating, split-horizon or geo-steered DNS, a filtering resolver, and tampering on one resolution path. Mail receivers that use the other resolver see a different policy than you intend.',
      remediation: 'Query each authoritative name server directly (dig @ns1... +norecurse) and confirm they serve identical records. If a change was just published, rerun after the old TTL has expired.',
      evidence: divergence.answers,
      location: { name: divergence.name, type: divergence.type },
    }));
  }

  const failed = [
    ...[mx.error, dmarc.error, mtaSts?.error, tlsRpt?.error].filter(Boolean),
    ...spf.observations.lookupErrors,
    ...(dkim?.errors ?? []).map((entry) => ({ name: `${entry.selector}._domainkey.${name}`, type: 'TXT', error: entry.error })),
  ];
  if (failed.length > 0) {
    findings.push(finding('MG-DNS-002', {
      title: `${failed.length} lookup${failed.length === 1 ? '' : 's'} failed on every resolver`,
      detail: 'These checks are incomplete. Absence of a finding for the affected records does not mean they are healthy.',
      remediation: 'Rerun the audit. If the failures persist, check the authoritative name servers and DNSSEC validation for the zone.',
      evidence: failed.map((entry) => `${entry.type ?? 'TXT'} ${entry.name}: ${entry.error}`),
      location: { name, type: 'DNS' },
    }));
  }

  findings.sort((a, b) => compareSeverity(a.severity, b.severity) || a.ruleId.localeCompare(b.ruleId));

  const counts = Object.fromEntries(SEVERITIES.map((severity) => [severity, 0]));
  for (const item of findings) counts[item.severity] += 1;
  const authIncomplete = Boolean(dmarc.error) || spf.status === 'error';

  return {
    domain: name,
    generatedAt: now.toISOString(),
    tool: { name: TOOL_NAME, version: VERSION },
    resolvers: resolver.resolverNames ?? [resolver.name],
    summary: {
      spoofingRisk: riskFromFindings(authFindings, authIncomplete),
      dmarcGrade: dmarc.error ? 'UNKNOWN' : gradeDmarc(dmarc),
      worstSeverity: findings.length > 0 ? findings[0].severity : null,
      counts,
      dnsQueries: resolver.stats?.queries ?? null,
      divergences: resolver.divergences?.length ?? 0,
    },
    spf: {
      found: spf.found,
      status: spf.status,
      record: spf.record,
      records: spf.records,
      lookups: spf.lookups,
      lookupLimit: spf.lookupLimit,
      voidLookups: spf.voidLookups,
      voidLookupLimit: spf.voidLookupLimit,
      terminal: spf.terminal,
      tree: summarizeTree(spf.tree),
      treeText: spf.found ? renderSpfTree(spf.tree) : null,
    },
    dmarc: {
      found: dmarc.found,
      source: dmarc.source,
      inherited: dmarc.inherited,
      record: dmarc.record,
      records: dmarc.records,
      policy: dmarc.parsed?.policy ?? null,
      effectivePolicy: effectivePolicy(dmarc),
      grade: dmarc.error ? 'UNKNOWN' : gradeDmarc(dmarc),
      errors: dmarc.parsed?.errors ?? [],
      warnings: dmarc.parsed?.warnings ?? [],
      reportDestinations: reportChecks,
    },
    dkim: dkim && {
      probed: dkim.probed.length,
      keys: dkim.keys.map((key) => ({
        selector: key.selector,
        name: key.name,
        alias: key.alias,
        keyType: key.keyType,
        bits: key.bits,
        testing: key.testing,
        revoked: key.revoked,
        errors: key.errors,
      })),
    },
    mx: {
      records: mx.records,
      nullMx: mx.nullMx,
      receivesMail: mx.receivesMail,
      hosts: mx.hosts,
    },
    mtaSts: mtaSts && {
      record: mtaSts.record,
      id: mtaSts.id,
      policyUrl: mtaSts.policyUrl,
      fetch: mtaSts.fetch,
      policy: mtaSts.policy,
    },
    tlsRpt: tlsRpt && { record: tlsRpt.record, rua: tlsRpt.rua, errors: tlsRpt.errors },
    dns: {
      divergences: resolver.divergences ?? [],
      failures: resolver.failures ?? [],
    },
    findings,
  };
}

/** True when the result contains a finding at or above the given severity. */
export function hasFindingAtOrAbove(result, threshold) {
  if (threshold === 'never') return false;
  const limit = severityRank(threshold);
  return result.findings.some((item) => severityRank(item.severity) >= limit);
}
