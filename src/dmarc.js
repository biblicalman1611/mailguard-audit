// DMARC (RFC 7489) policy discovery, parsing and spoofing-risk grading.

import { finding } from './rules.js';
import { normalizeName } from './doh.js';

const POLICIES = new Set(['none', 'quarantine', 'reject']);
const POLICY_STRENGTH = Object.freeze({ none: 0, quarantine: 1, reject: 2 });
const KNOWN_TAGS = new Set(['v', 'p', 'sp', 'pct', 'adkim', 'aspf', 'rua', 'ruf', 'fo', 'rf', 'ri', 'np', 'psd', 't']);

// Second-level labels that act as public suffixes under two-letter country
// codes (co.uk, com.au, ...). This is a deliberate, documented approximation:
// the tool ships no Public Suffix List so that it stays dependency free.
const SECOND_LEVEL_SUFFIX_LABELS = new Set(['co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'or', 'ne', 'go', 'mil']);

export function isDmarcRecord(text) {
  return /^v\s*=\s*DMARC1\s*(;|$)/i.test(String(text).trim());
}

/** Approximate the organizational domain without a Public Suffix List. */
export function approximateOrgDomain(domain) {
  const labels = normalizeName(domain).split('.');
  if (labels.length <= 2) return labels.join('.');
  const tld = labels[labels.length - 1];
  const second = labels[labels.length - 2];
  const take = tld.length === 2 && SECOND_LEVEL_SUFFIX_LABELS.has(second) ? 3 : 2;
  return labels.slice(-take).join('.');
}

function parseReportUris(value, errors, tag) {
  const uris = [];
  for (const part of value.split(',')) {
    const raw = part.trim();
    if (raw === '') continue;
    const entry = { uri: raw, scheme: null, address: null, domain: null, sizeLimit: null };
    const match = /^([a-z][a-z0-9+.-]*):(.+)$/i.exec(raw);
    if (!match) {
      errors.push(`${tag}: "${raw}" is not a URI (expected mailto:address)`);
      uris.push(entry);
      continue;
    }
    entry.scheme = match[1].toLowerCase();
    let rest = match[2];
    const size = /!(\d+[kmgt]?)$/i.exec(rest);
    if (size) {
      entry.sizeLimit = size[1].toLowerCase();
      rest = rest.slice(0, size.index);
    }
    if (entry.scheme === 'mailto') {
      const at = rest.lastIndexOf('@');
      if (at <= 0 || at === rest.length - 1) {
        errors.push(`${tag}: "${raw}" is not a valid mailto address`);
      } else {
        entry.address = rest;
        entry.domain = normalizeName(rest.slice(at + 1));
      }
    }
    uris.push(entry);
  }
  return uris;
}

/**
 * Parse a DMARC record.
 * @returns {{ record: string, valid: boolean, errors: string[], warnings: string[], tags: object, policy: object }}
 */
export function parseDmarc(record) {
  const text = String(record).trim();
  const result = {
    record: text,
    valid: true,
    errors: [],
    warnings: [],
    tags: {},
    order: [],
    policy: {
      p: null,
      sp: null,
      pct: 100,
      adkim: 'r',
      aspf: 'r',
      rua: [],
      ruf: [],
      fo: '0',
      ri: 86400,
    },
  };

  const parts = text.split(';').map((part) => part.trim()).filter((part) => part !== '');
  parts.forEach((part, index) => {
    const eq = part.indexOf('=');
    if (eq === -1) {
      result.errors.push(`"${part}" is not a tag=value pair`);
      return;
    }
    const name = part.slice(0, eq).trim().toLowerCase();
    const value = part.slice(eq + 1).trim();
    if (index === 0 && name !== 'v') result.errors.push('the v tag must come first');
    if (name in result.tags) {
      result.errors.push(`tag "${name}" appears more than once`);
      return;
    }
    if (!KNOWN_TAGS.has(name)) result.warnings.push(`unknown tag "${name}" is ignored by receivers`);
    result.tags[name] = value;
    result.order.push(name);
  });

  const { tags, policy } = result;
  if ((tags.v ?? '').toUpperCase() !== 'DMARC1') result.errors.push('v must be DMARC1');

  if (tags.rua !== undefined) policy.rua = parseReportUris(tags.rua, result.errors, 'rua');
  if (tags.ruf !== undefined) policy.ruf = parseReportUris(tags.ruf, result.errors, 'ruf');

  if (tags.p === undefined) {
    result.errors.push('the required p tag is missing');
  } else if (POLICIES.has(tags.p.toLowerCase())) {
    policy.p = tags.p.toLowerCase();
  } else {
    result.errors.push(`p=${tags.p} is not one of none, quarantine, reject`);
  }
  // RFC 7489 section 6.6.3: a record whose p is missing or invalid is still
  // honored as p=none when it carries a usable rua address.
  if (policy.p === null && policy.rua.some((uri) => uri.address !== null)) {
    policy.p = 'none';
    policy.pFallback = true;
  }

  if (tags.sp !== undefined) {
    if (POLICIES.has(tags.sp.toLowerCase())) policy.sp = tags.sp.toLowerCase();
    else result.errors.push(`sp=${tags.sp} is not one of none, quarantine, reject`);
  }

  if (tags.pct !== undefined) {
    if (/^\d{1,3}$/.test(tags.pct) && Number(tags.pct) <= 100) policy.pct = Number(tags.pct);
    else result.errors.push(`pct=${tags.pct} is not an integer between 0 and 100`);
  }

  for (const name of ['adkim', 'aspf']) {
    if (tags[name] === undefined) continue;
    const value = tags[name].toLowerCase();
    if (value === 'r' || value === 's') policy[name] = value;
    else result.errors.push(`${name}=${tags[name]} must be r or s`);
  }

  if (tags.fo !== undefined) policy.fo = tags.fo;
  if (tags.ri !== undefined) {
    if (/^\d+$/.test(tags.ri)) policy.ri = Number(tags.ri);
    else result.errors.push(`ri=${tags.ri} is not an integer`);
  }

  result.valid = result.errors.length === 0;
  return result;
}

/** Rebuild a record with some tags replaced or removed (value undefined removes the tag). */
export function rebuildDmarcRecord(parsed, overrides = {}) {
  const tags = { ...parsed.tags };
  const order = [...parsed.order];
  for (const [name, value] of Object.entries(overrides)) {
    if (value === undefined) {
      delete tags[name];
      const index = order.indexOf(name);
      if (index !== -1) order.splice(index, 1);
    } else {
      if (!(name in tags)) {
        // Keep v first and p second, append everything else.
        if (name === 'p') order.splice(Math.min(1, order.length), 0, name);
        else order.push(name);
      }
      tags[name] = value;
    }
  }
  return order.map((name) => `${name}=${tags[name]}`).join('; ');
}

/**
 * Find the DMARC policy that applies to a domain.
 *
 * The exact name is queried first. If nothing is published there the parents
 * are queried from the nearest upward, stopping before the top-level label.
 * RFC 7489 looks only at the organizational domain (found with the Public
 * Suffix List); walking the tree reaches the same record for ordinary domains
 * and matches the discovery method adopted by the DMARC revision work.
 */
export async function discoverDmarc(domain, resolver) {
  const root = normalizeName(domain);
  const labels = root.split('.');
  const candidates = [root];
  for (let i = 1; labels.length - i >= 2; i += 1) candidates.push(labels.slice(i).join('.'));

  const result = {
    domain: root,
    found: false,
    source: null,
    inherited: false,
    records: [],
    record: null,
    parsed: null,
    queried: [],
    error: null,
  };

  for (const candidate of candidates) {
    const name = `_dmarc.${candidate}`;
    const response = await resolver.query(name, 'TXT');
    result.queried.push(name);
    if (response.error) {
      result.error = { name, error: response.error };
      return result;
    }
    const records = response.answers.filter(isDmarcRecord);
    if (records.length === 0) continue;
    result.found = true;
    result.source = candidate;
    result.inherited = candidate !== root;
    result.records = records;
    if (records.length === 1) {
      result.record = records[0];
      result.parsed = parseDmarc(records[0]);
    }
    return result;
  }
  return result;
}

/** The policy receivers apply to mail using exactly this domain in From. */
export function effectivePolicy(discovery) {
  if (!discovery.found || !discovery.parsed) return null;
  const { p, sp } = discovery.parsed.policy;
  if (discovery.inherited) return sp ?? p;
  return p;
}

/** The policy receivers apply to subdomains of the domain that holds the record. */
export function subdomainPolicy(parsed) {
  return parsed.policy.sp ?? parsed.policy.p;
}

/**
 * Grade spoofing exposure from the DMARC policy alone.
 *   CRITICAL  no usable policy: receivers have no instruction at all
 *   HIGH      p=none: failures are reported but spoofed mail is delivered
 *   MEDIUM    partial enforcement: quarantine, pct below 100, or weaker sp
 *   PASS      p=reject applied to all mail and to subdomains
 */
export function gradeDmarc(discovery) {
  if (!discovery.found || !discovery.parsed) return 'CRITICAL';
  const { policy } = discovery.parsed;
  const applied = effectivePolicy(discovery);
  if (applied === null) return 'CRITICAL';
  if (applied === 'none') return 'HIGH';
  if (applied === 'quarantine' || policy.pct < 100) return 'MEDIUM';
  if (!discovery.inherited && POLICY_STRENGTH[subdomainPolicy(discovery.parsed)] < POLICY_STRENGTH[policy.p]) return 'MEDIUM';
  return 'PASS';
}

export function isEnforcing(discovery) {
  const applied = effectivePolicy(discovery);
  return applied === 'quarantine' || applied === 'reject';
}

/**
 * Check RFC 7489 section 7.1 authorization for report addresses hosted by a
 * different organization. Without the authorization record, compliant
 * receivers do not send reports to that address.
 */
export async function verifyReportDestinations(discovery, resolver) {
  const checks = [];
  if (!discovery.parsed) return checks;
  const policyDomain = discovery.source;
  const ownOrg = approximateOrgDomain(policyDomain);
  const seen = new Set();
  for (const [tag, uris] of [['rua', discovery.parsed.policy.rua], ['ruf', discovery.parsed.policy.ruf]]) {
    for (const uri of uris) {
      if (!uri.domain || approximateOrgDomain(uri.domain) === ownOrg) continue;
      const name = `${policyDomain}._report._dmarc.${uri.domain}`;
      if (seen.has(`${tag} ${name}`)) continue;
      seen.add(`${tag} ${name}`);
      const response = await resolver.query(name, 'TXT');
      checks.push({
        tag,
        uri: uri.uri,
        destination: uri.domain,
        name,
        authorized: response.error ? null : response.answers.some((answer) => /^v\s*=\s*DMARC1/i.test(answer)),
        error: response.error ?? null,
      });
    }
  }
  return checks;
}

function zoneLine(name, value) {
  return `${name}. IN TXT "${value}"`;
}

/**
 * Turn DMARC discovery into findings.
 * @param {object} discovery result of discoverDmarc
 * @param {{ reportChecks?: object[], receivesMail?: boolean }} [context]
 */
export function dmarcFindings(discovery, context = {}) {
  const findings = [];
  const { domain } = discovery;
  const recordName = `_dmarc.${discovery.source ?? domain}`;
  const location = { name: recordName, type: 'TXT' };

  if (discovery.error) return findings; // surfaced as MG-DNS-002 by the auditor

  if (!discovery.found) {
    findings.push(finding('MG-DMARC-001', {
      title: 'No DMARC record is published',
      detail: `No policy was found at _dmarc.${domain} or at any parent domain. SPF and DKIM alone do not protect the visible From address, so anyone can send mail that appears to come from ${domain} and receivers have no instruction to stop it.`,
      remediation: context.receivesMail === false
        ? `For a domain that never sends mail, go straight to reject:\n${zoneLine(`_dmarc.${domain}`, 'v=DMARC1; p=reject;')}`
        : 'Start in monitoring mode with a report address you read, then move to quarantine and reject once reports show every legitimate sender passing:\n' +
          `${zoneLine(`_dmarc.${domain}`, `v=DMARC1; p=none; rua=mailto:dmarc-reports@${domain}`)}\n` +
          `Target state:\n${zoneLine(`_dmarc.${domain}`, `v=DMARC1; p=reject; rua=mailto:dmarc-reports@${domain}`)}`,
      location: { name: `_dmarc.${domain}`, type: 'TXT' },
    }));
    return findings;
  }

  if (discovery.records.length > 1) {
    findings.push(finding('MG-DMARC-002', {
      title: `${discovery.records.length} DMARC records are published at ${recordName}`,
      detail: 'RFC 7489 section 6.6.3 tells receivers to stop policy discovery when more than one record remains, so no DMARC policy is applied at all.',
      remediation: 'Delete all but one record.',
      evidence: discovery.records,
      location,
    }));
    return findings;
  }

  const { parsed } = discovery;
  const { policy } = parsed;

  if (discovery.inherited) {
    findings.push(finding('MG-DMARC-010', {
      title: `DMARC policy is inherited from ${discovery.source}`,
      detail: `${domain} has no record of its own. The ${policy.sp ? 'sp' : 'p'} value of the record at ${recordName} applies.`,
      remediation: `No action needed if that is intended. Publish a record at _dmarc.${domain} to set a different policy for this name.`,
      evidence: discovery.record,
      location,
    }));
  }

  if (parsed.errors.length > 0) {
    findings.push(finding('MG-DMARC-003', {
      severity: policy.p === null ? 'critical' : 'high',
      title: 'DMARC record has syntax errors',
      detail: policy.p === null
        ? 'The record has no usable policy, so receivers ignore it and the domain is treated as having no DMARC.'
        : policy.pFallback
          ? 'The p tag is missing or invalid. Because a rua address is present, receivers fall back to p=none.'
          : 'Receivers may ignore the malformed tags or the whole record.',
      remediation: 'Fix the errors listed in the evidence and republish a single well formed record.',
      evidence: parsed.errors,
      location,
    }));
  }

  const applied = effectivePolicy(discovery);
  const appliedTag = discovery.inherited && policy.sp ? 'sp' : 'p';

  if (applied === 'none') {
    findings.push(finding('MG-DMARC-004', {
      title: `DMARC policy is ${appliedTag}=none (monitoring only)`,
      detail: 'Receivers report authentication failures but deliver the mail anyway. Messages that spoof the domain in the From header reach inboxes.',
      remediation: (policy.rua.length === 0
        ? 'Add a rua address first so you can see who is sending as the domain. '
        : 'Review the aggregate reports until every legitimate sender passes SPF or DKIM with alignment. ') +
        `Then enforce:\n${zoneLine(recordName, rebuildDmarcRecord(parsed, { [appliedTag]: 'quarantine', pct: undefined }))}\n` +
        `Target state:\n${zoneLine(recordName, rebuildDmarcRecord(parsed, { [appliedTag]: 'reject', pct: undefined }))}`,
      evidence: discovery.record,
      location,
    }));
  } else if (applied === 'quarantine') {
    findings.push(finding('MG-DMARC-005', {
      title: `DMARC policy is ${appliedTag}=quarantine`,
      detail: 'Spoofed mail is accepted and placed in spam or junk folders, where recipients can still open it.',
      remediation: `Once reports are clean, move to reject:\n${zoneLine(recordName, rebuildDmarcRecord(parsed, { [appliedTag]: 'reject', pct: undefined }))}`,
      evidence: discovery.record,
      location,
    }));
  }

  if (applied !== null && applied !== 'none' && policy.pct < 100) {
    findings.push(finding('MG-DMARC-006', {
      title: `DMARC policy applies to only ${policy.pct}% of failing mail`,
      detail: `With pct=${policy.pct}, about ${100 - policy.pct}% of spoofed messages get the next weaker treatment instead of ${applied}.`,
      remediation: `Remove the pct tag once the rollout is complete:\n${zoneLine(recordName, rebuildDmarcRecord(parsed, { pct: undefined }))}`,
      evidence: discovery.record,
      location,
    }));
  }

  if (!discovery.inherited && policy.p !== null && policy.sp !== null && POLICY_STRENGTH[policy.sp] < POLICY_STRENGTH[policy.p]) {
    findings.push(finding('MG-DMARC-007', {
      title: `Subdomain policy sp=${policy.sp} is weaker than p=${policy.p}`,
      detail: `Mail spoofing any subdomain (for example billing.${domain}), including names that do not exist, is handled with ${policy.sp} instead of ${policy.p}.`,
      remediation: `Drop the sp tag so subdomains inherit p=${policy.p}, and give real sending subdomains their own records if they need something different:\n${zoneLine(recordName, rebuildDmarcRecord(parsed, { sp: undefined }))}`,
      evidence: discovery.record,
      location,
    }));
  }

  if (policy.rua.filter((uri) => uri.address !== null).length === 0) {
    findings.push(finding('MG-DMARC-008', {
      title: 'No aggregate report address (rua)',
      detail: 'Without aggregate reports you cannot see which servers send as the domain, whether legitimate mail is failing, or when someone is spoofing you.',
      remediation: `Add a mailbox or a report processing service:\n${zoneLine(recordName, rebuildDmarcRecord(parsed, { rua: `mailto:dmarc-reports@${discovery.source}` }))}`,
      evidence: discovery.record,
      location,
    }));
  }

  for (const check of context.reportChecks ?? []) {
    if (check.authorized !== false) continue;
    findings.push(finding('MG-DMARC-009', {
      title: `Report destination ${check.destination} has not authorized reports for ${discovery.source}`,
      detail: `${check.tag}=${check.uri} points at another organization. RFC 7489 section 7.1 requires that organization to publish a TXT record at ${check.name}; without it, compliant receivers do not send the reports.`,
      remediation: `Ask the operator of ${check.destination} to publish:\n${zoneLine(check.name, 'v=DMARC1;')}\nOr switch to a report address inside your own domain.`,
      location: { name: check.name, type: 'TXT' },
    }));
  }

  return findings;
}
