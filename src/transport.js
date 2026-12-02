// Inbound transport security: MTA-STS (RFC 8461) and SMTP TLS reporting (RFC 8460).

import { finding } from './rules.js';
import { normalizeName } from './doh.js';
import { visibleControlsKeepNewlines } from './sanitize.js';

const ONE_DAY = 86400;
const MAX_POLICY_BYTES = 64 * 1024;

function parseSemicolonTags(text) {
  const tags = {};
  for (const part of String(text).split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const name = part.slice(0, eq).trim().toLowerCase();
    if (name !== '' && !(name in tags)) tags[name] = part.slice(eq + 1).trim();
  }
  return tags;
}

export function isMtaStsRecord(text) {
  return /^v=STSv1\s*(;|$)/.test(String(text).trim());
}

export function isTlsRptRecord(text) {
  return /^v=TLSRPTv1\s*(;|$)/.test(String(text).trim());
}

/** Parse the body of /.well-known/mta-sts.txt (RFC 8461 section 3.2). */
export function parseMtaStsPolicy(body) {
  const policy = { version: null, mode: null, mx: [], maxAge: null, errors: [] };
  for (const rawLine of visibleControlsKeepNewlines(body).split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line === '') continue;
    const colon = line.indexOf(':');
    if (colon === -1) {
      policy.errors.push(`"${line}" is not a key: value line`);
      continue;
    }
    const key = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    if (key === 'version') policy.version = value;
    else if (key === 'mode') policy.mode = value.toLowerCase();
    else if (key === 'mx') policy.mx.push(value.toLowerCase());
    else if (key === 'max_age') {
      if (/^\d{1,10}$/.test(value)) policy.maxAge = Number(value);
      else policy.errors.push(`max_age "${value}" is not an integer`);
    }
  }
  if (policy.version !== 'STSv1') policy.errors.push('version must be STSv1');
  if (!['enforce', 'testing', 'none'].includes(policy.mode)) policy.errors.push('mode must be enforce, testing or none');
  if (policy.maxAge === null) policy.errors.push('max_age is required');
  if (policy.mode !== 'none' && policy.mx.length === 0) policy.errors.push('at least one mx entry is required');
  return policy;
}

/** RFC 8461 section 4.1: a wildcard matches exactly one left-most label. */
export function mxMatchesPattern(host, pattern) {
  const name = normalizeName(host);
  const rule = normalizeName(pattern);
  if (rule.startsWith('*.')) {
    const suffix = rule.slice(1);
    if (!name.endsWith(suffix)) return false;
    const label = name.slice(0, name.length - suffix.length);
    return label !== '' && !label.includes('.');
  }
  return name === rule;
}

/**
 * Default policy fetcher. A plain GET of a public well-known file over HTTPS
 * with certificate validation. Redirects are not followed (RFC 8461 section 3.3).
 */
export function createHttpGet({ fetchImpl, timeoutMs = 8000, userAgent } = {}) {
  const doFetch = fetchImpl ?? globalThis.fetch;
  return async function httpGet(url) {
    try {
      const response = await doFetch(url, {
        redirect: 'manual',
        headers: userAgent ? { 'user-agent': userAgent, accept: 'text/plain' } : { accept: 'text/plain' },
        signal: AbortSignal.timeout(timeoutMs),
      });
      const text = await response.text();
      return {
        status: response.status,
        contentType: response.headers.get('content-type') ?? '',
        body: text.slice(0, MAX_POLICY_BYTES),
        error: null,
      };
    } catch (error) {
      const cause = error?.cause?.code ?? error?.cause?.message;
      return { status: 0, contentType: '', body: '', error: cause ? `${error.message} (${cause})` : String(error?.message ?? error) };
    }
  };
}

/** Policy fetcher for offline mode: serves bodies from a map and never touches the network. */
export function createStaticHttpGet(documents = {}) {
  return async function httpGet(url) {
    const entry = documents[url];
    if (entry === undefined) return { status: 404, contentType: '', body: '', error: null };
    if (typeof entry === 'string') return { status: 200, contentType: 'text/plain', body: entry, error: null };
    return {
      status: entry.status ?? 200,
      contentType: entry.contentType ?? 'text/plain',
      body: entry.body ?? '',
      error: entry.error ?? null,
    };
  };
}

/**
 * Inspect MTA-STS for a domain.
 * @param {string} domain
 * @param {{ query: Function }} resolver
 * @param {Function} httpGet async (url) => { status, contentType, body, error }
 */
export async function inspectMtaSts(domain, resolver, httpGet) {
  const root = normalizeName(domain);
  const name = `_mta-sts.${root}`;
  const result = {
    domain: root,
    recordName: name,
    records: [],
    record: null,
    id: null,
    policyUrl: `https://mta-sts.${root}/.well-known/mta-sts.txt`,
    fetch: null,
    policy: null,
    error: null,
  };
  const response = await resolver.query(name, 'TXT');
  if (response.error) {
    result.error = { name, type: 'TXT', error: response.error };
    return result;
  }
  result.records = response.answers.filter(isMtaStsRecord);
  if (result.records.length !== 1) return result;
  result.record = result.records[0];
  result.id = parseSemicolonTags(result.record).id ?? null;

  if (typeof httpGet !== 'function') return result;
  const fetched = await httpGet(result.policyUrl);
  result.fetch = { status: fetched.status, contentType: fetched.contentType, error: fetched.error };
  if (!fetched.error && fetched.status === 200) result.policy = parseMtaStsPolicy(fetched.body);
  return result;
}

export function mtaStsFindings(sts, mx) {
  const findings = [];
  if (sts.error) return findings;
  const location = { name: sts.recordName, type: 'TXT' };
  const domain = sts.domain;

  if (sts.records.length === 0) {
    findings.push(finding('MG-STS-001', {
      title: 'No MTA-STS policy is published',
      detail: 'SMTP between mail servers uses opportunistic TLS. Without MTA-STS (or DANE), an attacker on the network path can strip STARTTLS or redirect delivery with a forged MX answer, and sending servers will fall back to cleartext.',
      remediation: 'Publish the DNS record and host the policy file over HTTPS. Start in testing mode with TLS reporting enabled, then switch to enforce:\n' +
        `${sts.recordName}. IN TXT "v=STSv1; id=1"   (change the id whenever the policy file changes)\n` +
        `${sts.policyUrl}:\n  version: STSv1\n  mode: testing\n` +
        (mx?.hosts?.length ? mx.hosts.map((host) => `  mx: ${host.exchange}\n`).join('') : '  mx: <your MX host>\n') +
        '  max_age: 604800',
      location,
    }));
    return findings;
  }

  if (sts.records.length > 1 || !sts.id) {
    findings.push(finding('MG-STS-006', {
      title: sts.records.length > 1 ? 'More than one _mta-sts TXT record is published' : 'The _mta-sts TXT record has no id',
      detail: 'Senders treat a missing id or several records as if no MTA-STS policy existed (RFC 8461 section 3.1).',
      remediation: `Publish exactly one record of the form:\n${sts.recordName}. IN TXT "v=STSv1; id=<change this value whenever the policy changes>"`,
      evidence: sts.records,
      location,
    }));
    if (sts.records.length > 1) return findings;
  }

  if (!sts.fetch) return findings; // policy fetch disabled

  if (!sts.policy) {
    findings.push(finding('MG-STS-002', {
      title: 'MTA-STS policy file could not be retrieved',
      detail: `The DNS record advertises a policy, but ${sts.policyUrl} ` +
        (sts.fetch.error ? `failed (${sts.fetch.error}).` : `answered HTTP ${sts.fetch.status}.`) +
        ' Senders that have no cached copy deliver without MTA-STS protection.',
      remediation: `Serve the policy at exactly that URL with a valid certificate for mta-sts.${domain}, HTTP 200, Content-Type text/plain, and no redirect.`,
      evidence: sts.fetch,
      location: { name: sts.policyUrl, type: 'HTTPS' },
    }));
    return findings;
  }

  if (sts.policy.errors.length > 0) {
    findings.push(finding('MG-STS-002', {
      title: 'MTA-STS policy file is invalid',
      detail: 'Senders discard a policy they cannot parse.',
      remediation: 'Correct the policy file. Required keys are version, mode, max_age and at least one mx line.',
      evidence: sts.policy.errors,
      location: { name: sts.policyUrl, type: 'HTTPS' },
    }));
    return findings;
  }

  if (sts.policy.mode !== 'enforce') {
    findings.push(finding('MG-STS-003', {
      title: `MTA-STS mode is ${sts.policy.mode}`,
      detail: sts.policy.mode === 'testing'
        ? 'In testing mode senders report failures but still deliver over an unvalidated or cleartext connection.'
        : 'Mode none tells senders to stop applying MTA-STS for this domain.',
      remediation: 'After TLS reports show no failures, change the policy file to "mode: enforce" and update the id in the DNS record.',
      location: { name: sts.policyUrl, type: 'HTTPS' },
    }));
  }

  if (sts.policy.mode !== 'none' && mx?.hosts?.length) {
    const uncovered = mx.hosts.filter((host) => !sts.policy.mx.some((pattern) => mxMatchesPattern(host.exchange, pattern)));
    if (uncovered.length > 0) {
      findings.push(finding('MG-STS-004', {
        severity: sts.policy.mode === 'enforce' ? 'high' : 'medium',
        title: 'MX host is not listed in the MTA-STS policy',
        detail: sts.policy.mode === 'enforce'
          ? 'Senders that honor the policy refuse to deliver to an MX host that the policy does not list, so mail routed to these hosts is deferred and eventually bounced.'
          : 'When the policy moves to enforce, senders will refuse to deliver to these hosts.',
        remediation: `Add the hosts to the policy file and update the id in the DNS record:\n${uncovered.map((host) => `  mx: ${host.exchange}`).join('\n')}`,
        evidence: [`policy mx: ${sts.policy.mx.join(', ')}`, `not covered: ${uncovered.map((host) => host.exchange).join(', ')}`],
        location: { name: sts.policyUrl, type: 'HTTPS' },
      }));
    }
  }

  if (sts.policy.mode === 'enforce' && sts.policy.maxAge < ONE_DAY) {
    findings.push(finding('MG-STS-005', {
      title: `MTA-STS max_age is ${sts.policy.maxAge} seconds`,
      detail: 'A sender only resists a downgrade while it holds a cached policy. With a lifetime under one day, an attacker who can block the policy fetch for a short time removes the protection.',
      remediation: 'Use a max_age of at least 604800 (one week). RFC 8461 allows up to 31557600.',
      location: { name: sts.policyUrl, type: 'HTTPS' },
    }));
  }
  return findings;
}

/** Inspect the SMTP TLS reporting record. */
export async function inspectTlsRpt(domain, resolver) {
  const root = normalizeName(domain);
  const name = `_smtp._tls.${root}`;
  const result = { domain: root, recordName: name, records: [], record: null, rua: [], errors: [], error: null };
  const response = await resolver.query(name, 'TXT');
  if (response.error) {
    result.error = { name, type: 'TXT', error: response.error };
    return result;
  }
  result.records = response.answers.filter(isTlsRptRecord);
  if (result.records.length !== 1) {
    if (result.records.length > 1) result.errors.push('more than one TLSRPT record is published');
    return result;
  }
  result.record = result.records[0];
  const tags = parseSemicolonTags(result.record);
  result.rua = (tags.rua ?? '').split(',').map((uri) => uri.trim()).filter((uri) => uri !== '');
  if (result.rua.length === 0) result.errors.push('the rua tag is missing');
  for (const uri of result.rua) {
    if (!/^(mailto:[^@\s]+@[^@\s]+|https:\/\/\S+)$/i.test(uri)) result.errors.push(`rua "${uri}" must be a mailto: or https: URI`);
  }
  return result;
}

export function tlsRptFindings(tlsRpt, { mtaStsPresent = false } = {}) {
  const findings = [];
  if (tlsRpt.error) return findings;
  const location = { name: tlsRpt.recordName, type: 'TXT' };
  if (tlsRpt.records.length === 0) {
    findings.push(finding('MG-TLSRPT-001', {
      severity: mtaStsPresent ? 'low' : 'info',
      title: 'No SMTP TLS reporting record is published',
      detail: mtaStsPresent
        ? 'MTA-STS is deployed without TLS reporting, so delivery failures caused by the policy (or by an attack) are invisible to the domain owner.'
        : 'TLS reporting lets sending servers tell you when they cannot negotiate TLS with your MX hosts. It is the safe way to observe an MTA-STS rollout.',
      remediation: `Publish a report address:\n${tlsRpt.recordName}. IN TXT "v=TLSRPTv1; rua=mailto:tls-reports@${tlsRpt.domain}"`,
      location,
    }));
  } else if (tlsRpt.errors.length > 0) {
    findings.push(finding('MG-TLSRPT-002', {
      title: 'SMTP TLS reporting record is malformed',
      detail: 'Senders ignore a TLSRPT record they cannot parse.',
      remediation: `Publish exactly one record of the form:\n${tlsRpt.recordName}. IN TXT "v=TLSRPTv1; rua=mailto:tls-reports@${tlsRpt.domain}"`,
      evidence: tlsRpt.errors,
      location,
    }));
  }
  return findings;
}
