// DKIM (RFC 6376) public key discovery by selector probing.
//
// DKIM selectors are arbitrary labels chosen by the sender, and DNS offers no
// way to list them. Probing a set of selectors that common mail platforms use
// by default finds many keys, but an empty result proves nothing. Reports say
// so explicitly instead of grading the absence as a failure.

import { createPublicKey } from 'node:crypto';
import { finding } from './rules.js';
import { normalizeName } from './doh.js';

// Generic names plus selectors that widely used mail platforms assign by
// default (Microsoft 365, Google Workspace, SendGrid, Mailchimp, Mailgun,
// Proton, Fastmail, Zoho and similar). Platforms that generate a random or
// date based selector per customer cannot be covered by a static list; pass
// those with --selector.
export const COMMON_SELECTORS = Object.freeze([
  'default', 'dkim', 'dk', 'mail', 'email', 'smtp', 'selector', 'key1', 'key2',
  'selector1', 'selector2',
  'google',
  's1', 's2', 'smtpapi',
  'k1', 'k2', 'k3', 'mandrill', 'mte1', 'mte2',
  'mx', 'mg', 'mailo', 'pic',
  'protonmail', 'protonmail2', 'protonmail3',
  'fm1', 'fm2', 'fm3',
  'zoho', 'zmail',
  'resend', 'mailjet', 'sig1', 'brevo1', 'brevo2',
  'kl', 'kl2', 'ctct1', 'ctct2', 'cm', 'ml', 'litesrv',
  'zendesk1', 'zendesk2',
]);

function parseTags(text) {
  const tags = {};
  for (const part of String(text).split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const name = part.slice(0, eq).trim().toLowerCase();
    if (name === '' || name in tags) continue;
    tags[name] = part.slice(eq + 1).trim();
  }
  return tags;
}

function rsaBits(der) {
  for (const type of ['spki', 'pkcs1']) {
    try {
      const key = createPublicKey({ key: der, format: 'der', type });
      if (key.asymmetricKeyType === 'rsa') return key.asymmetricKeyDetails?.modulusLength ?? null;
    } catch {
      // try the next encoding
    }
  }
  return null;
}

/**
 * Parse a DKIM key record (the TXT value at selector._domainkey.domain).
 * Returns null when the text is not a DKIM key record at all, which is how
 * wildcard TXT answers (for example an SPF record) are filtered out.
 */
export function parseDkimKey(text) {
  const tags = parseTags(text);
  if (!('p' in tags)) return null;
  if (tags.v !== undefined && tags.v.toUpperCase() !== 'DKIM1') return null;

  const key = {
    record: String(text),
    version: tags.v ?? null,
    keyType: (tags.k ?? 'rsa').toLowerCase(),
    flags: (tags.t ?? '').split(':').map((flag) => flag.trim().toLowerCase()).filter((flag) => flag !== ''),
    revoked: false,
    bits: null,
    errors: [],
  };
  key.testing = key.flags.includes('y');

  const material = tags.p.replace(/\s+/g, '');
  if (material === '') {
    key.revoked = true;
    return key;
  }
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(material)) {
    key.errors.push('p is not valid base64');
    return key;
  }
  const der = Buffer.from(material, 'base64');
  if (key.keyType === 'rsa') {
    key.bits = rsaBits(der);
    if (key.bits === null) key.errors.push('p does not decode to an RSA public key');
  } else if (key.keyType === 'ed25519') {
    if (der.length === 32) key.bits = 256;
    else key.errors.push(`ed25519 keys are 32 bytes, found ${der.length}`);
  } else {
    key.errors.push(`unsupported key type k=${key.keyType}`);
  }
  return key;
}

/**
 * Probe selectors for a domain.
 * @param {string} domain
 * @param {{ query: Function }} resolver
 * @param {{ selectors?: string[], concurrency?: number }} [options]
 */
export async function probeDkim(domain, resolver, { selectors = COMMON_SELECTORS, concurrency = 8 } = {}) {
  const root = normalizeName(domain);
  const unique = [...new Set(selectors.map((selector) => String(selector).trim().toLowerCase()).filter((selector) => selector !== ''))];
  const keys = [];
  const errors = [];

  for (let i = 0; i < unique.length; i += concurrency) {
    const batch = unique.slice(i, i + concurrency);
    const responses = await Promise.all(batch.map((selector) => resolver.query(`${selector}._domainkey.${root}`, 'TXT')));
    responses.forEach((response, index) => {
      const selector = batch[index];
      if (response.error) {
        errors.push({ selector, error: response.error });
        return;
      }
      for (const answer of response.answers) {
        const parsed = parseDkimKey(answer);
        if (parsed) keys.push({ selector, name: `${selector}._domainkey.${root}`, alias: response.cnames[0] ?? null, ...parsed });
      }
    });
  }
  return { domain: root, probed: unique, keys, errors };
}

export function dkimFindings(probe) {
  const findings = [];
  if (probe.keys.length === 0) {
    findings.push(finding('MG-DKIM-001', {
      title: `No DKIM key found at ${probe.probed.length} probed selectors`,
      detail: 'Selectors are arbitrary, so the domain may still sign mail with a selector that was not probed. Check the DKIM-Signature header (s= tag) of a real message to learn the selector in use.',
      remediation: 'If the domain sends mail, enable DKIM signing with a 2048 bit key at each sending service and rerun with --selector <name>.',
      location: { name: `*._domainkey.${probe.domain}`, type: 'TXT' },
    }));
    return findings;
  }
  for (const key of probe.keys) {
    const location = { name: key.name, type: 'TXT' };
    if (key.errors.length > 0) {
      findings.push(finding('MG-DKIM-006', {
        title: `DKIM key at selector "${key.selector}" is malformed`,
        detail: 'Receivers cannot verify signatures made with this selector.',
        remediation: 'Republish the key record exactly as issued by the sending service. Check for truncation and stray quotes.',
        evidence: key.errors,
        location,
      }));
      continue;
    }
    if (key.revoked) {
      findings.push(finding('MG-DKIM-005', {
        title: `DKIM selector "${key.selector}" is revoked (empty p tag)`,
        detail: 'An empty key tells receivers the selector was withdrawn. This is the correct way to retire a key.',
        remediation: 'No action needed unless mail is still being signed with this selector.',
        location,
      }));
      continue;
    }
    if (key.keyType === 'rsa' && key.bits < 1024) {
      findings.push(finding('MG-DKIM-002', {
        title: `DKIM key at selector "${key.selector}" is only ${key.bits} bits`,
        detail: 'RFC 8301 requires verifiers to treat RSA keys shorter than 1024 bits as invalid, and keys of this size can be factored at modest cost, which lets an attacker forge signatures.',
        remediation: 'Generate a 2048 bit key at the sending service, publish it under a new selector, switch signing over, then revoke this selector.',
        location,
      }));
    } else if (key.keyType === 'rsa' && key.bits < 2048) {
      findings.push(finding('MG-DKIM-003', {
        title: `DKIM key at selector "${key.selector}" is ${key.bits} bits`,
        detail: 'RFC 8301 sets 1024 bits as the minimum and says signers should use at least 2048 bits.',
        remediation: 'Rotate to a 2048 bit key under a new selector, then revoke this one.',
        location,
      }));
    }
    if (key.testing) {
      findings.push(finding('MG-DKIM-004', {
        title: `DKIM selector "${key.selector}" is in testing mode (t=y)`,
        detail: 'The testing flag tells receivers not to treat a failed signature differently from an unsigned message.',
        remediation: 'Remove t=y from the key record once signing is confirmed to work.',
        location,
      }));
    }
  }
  return findings;
}
