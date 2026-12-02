// DNS-over-HTTPS resolution with dual-resolver cross-checking.
//
// Every lookup is a read-only query for public DNS data, sent to public
// recursive resolvers (Cloudflare 1.1.1.1 and Google 8.8.8.8) over their JSON
// DoH endpoints. Nothing is ever sent to the audited domain's own mail servers.

import { visibleControls } from './sanitize.js';

export const TYPE_CODES = Object.freeze({ A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28 });

const RCODE_NAMES = Object.freeze({
  0: 'NOERROR',
  1: 'FORMERR',
  2: 'SERVFAIL',
  3: 'NXDOMAIN',
  4: 'NOTIMP',
  5: 'REFUSED',
});

export const RESOLVERS = Object.freeze({
  cloudflare: Object.freeze({
    name: 'cloudflare',
    label: 'Cloudflare (1.1.1.1)',
    url: 'https://cloudflare-dns.com/dns-query',
  }),
  google: Object.freeze({
    name: 'google',
    label: 'Google (8.8.8.8)',
    url: 'https://dns.google/resolve',
  }),
});

// Record types whose answers legitimately differ between resolvers (geo DNS,
// round robin, CDN steering). For these only presence is compared, not content.
const PRESENCE_ONLY_TYPES = new Set(['A', 'AAAA']);

/** Lower-case a DNS name and drop the trailing root dot. */
export function normalizeName(name) {
  const lowered = String(name).trim().toLowerCase();
  if (lowered === '.') return '.';
  return lowered.replace(/\.$/, '');
}

/**
 * Decode TXT rdata as returned by DoH JSON APIs.
 *
 * Cloudflare returns presentation format: one or more quoted character-strings
 * ("part one" "part two") that must be concatenated without a separator
 * (RFC 7208 section 3.3). Google returns the already-joined text. Both forms
 * are accepted, including \" and \DDD escapes.
 */
export function decodeTxt(data) {
  const raw = String(data).trim();
  if (!raw.startsWith('"')) return raw;
  let out = '';
  let i = 0;
  while (i < raw.length) {
    if (raw[i] !== '"') {
      i += 1;
      continue;
    }
    i += 1;
    while (i < raw.length && raw[i] !== '"') {
      if (raw[i] === '\\' && i + 1 < raw.length) {
        const digits = raw.slice(i + 1, i + 4);
        if (/^\d{3}$/.test(digits)) {
          out += String.fromCharCode(Number(digits));
          i += 4;
        } else {
          out += raw[i + 1];
          i += 2;
        }
      } else {
        out += raw[i];
        i += 1;
      }
    }
    i += 1;
  }
  return out;
}

/**
 * Normalize rdata so that answers from different resolvers compare equal.
 * Control characters are made visible here, at the point where untrusted DNS
 * data enters the program, so no later code path can print them raw.
 */
export function normalizeAnswer(type, data) {
  return visibleControls(normalizeRdata(type, data));
}

function normalizeRdata(type, data) {
  const value = String(data).trim();
  switch (type) {
    case 'TXT':
      return decodeTxt(value);
    case 'MX': {
      const match = /^(\d+)\s+(\S+)$/.exec(value);
      if (!match) return value.toLowerCase();
      return `${Number(match[1])} ${normalizeName(match[2])}`;
    }
    case 'CNAME':
    case 'NS':
      return normalizeName(value);
    case 'AAAA':
      return value.toLowerCase();
    default:
      return value;
  }
}

function emptyResult(resolver, name, type) {
  return { resolver, name, type, rcode: 'NOERROR', answers: [], cnames: [], authenticated: false };
}

/**
 * Create a resolver backed by one DoH JSON endpoint.
 *
 * @param {object} options
 * @param {string} options.name       short identifier used in reports
 * @param {string} options.url        DoH JSON endpoint
 * @param {Function} [options.fetchImpl] fetch implementation (injectable for tests)
 * @param {number} [options.timeoutMs]   per-request timeout
 * @param {number} [options.retries]     extra attempts after a transport error
 */
export function createDohResolver({ name, label, url, fetchImpl, timeoutMs = 5000, retries = 1 }) {
  const doFetch = fetchImpl ?? globalThis.fetch;
  if (typeof doFetch !== 'function') {
    throw new TypeError('A fetch implementation is required (Node.js 20 or newer provides one).');
  }

  async function attempt(qname, type) {
    const endpoint = new URL(url);
    endpoint.searchParams.set('name', qname);
    endpoint.searchParams.set('type', type);
    const response = await doFetch(endpoint, {
      headers: { accept: 'application/dns-json' },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const body = await response.json();
    const result = emptyResult(name, qname, type);
    result.rcode = RCODE_NAMES[body.Status] ?? `RCODE${body.Status}`;
    result.authenticated = body.AD === true;
    const wanted = TYPE_CODES[type];
    for (const record of body.Answer ?? []) {
      if (record.type === wanted) result.answers.push(normalizeAnswer(type, record.data));
      else if (record.type === TYPE_CODES.CNAME) result.cnames.push(visibleControls(normalizeName(record.data)));
    }
    if (result.rcode !== 'NOERROR' && result.rcode !== 'NXDOMAIN') {
      result.error = result.rcode;
    }
    return result;
  }

  return {
    name,
    label: label ?? name,
    async query(qname, type) {
      const target = normalizeName(qname);
      if (!(type in TYPE_CODES)) throw new TypeError(`Unsupported record type: ${type}`);
      let lastError;
      for (let i = 0; i <= retries; i += 1) {
        try {
          return await attempt(target, type);
        } catch (error) {
          lastError = error;
        }
      }
      const failed = emptyResult(name, target, type);
      failed.rcode = 'ERROR';
      failed.error = lastError?.name === 'TimeoutError' ? 'timeout' : String(lastError?.message ?? lastError);
      return failed;
    },
  };
}

/**
 * Create an offline resolver from a plain object. Used by --zone-file (audit a
 * planned record set before publishing it) and by the test suite.
 *
 * Zone shape: { "example.com": { "TXT": ["v=spf1 -all"], "MX": ["10 mx.example.com"] } }
 * A name that is absent answers NXDOMAIN. A name that is present without the
 * requested type answers NOERROR with no data. A "CNAME" entry is reported as
 * an alias on every query for that name.
 */
export function createStaticResolver(zone, { name = 'static', label } = {}) {
  const table = new Map();
  for (const [owner, types] of Object.entries(zone ?? {})) {
    table.set(normalizeName(owner), types ?? {});
  }
  return {
    name,
    label: label ?? name,
    async query(qname, type) {
      const target = normalizeName(qname);
      if (!(type in TYPE_CODES)) throw new TypeError(`Unsupported record type: ${type}`);
      const result = emptyResult(name, target, type);
      const entry = table.get(target);
      if (!entry) {
        result.rcode = 'NXDOMAIN';
        return result;
      }
      if (entry.ERROR) {
        result.rcode = 'ERROR';
        result.error = String(entry.ERROR);
        return result;
      }
      result.answers = (entry[type] ?? []).map((data) => normalizeAnswer(type, data));
      if (type !== 'CNAME') result.cnames = (entry.CNAME ?? []).map(normalizeName);
      return result;
    },
  };
}

function comparable(result) {
  if (PRESENCE_ONLY_TYPES.has(result.type)) return result.answers.length > 0 ? 'present' : 'absent';
  return JSON.stringify([...result.answers].sort());
}

/**
 * Query several resolvers in parallel and cross-check the answers.
 *
 * The merged result uses the first resolver that answered. When resolvers
 * disagree the event is recorded in `divergences` so the audit can surface it:
 * a mismatch can mean propagation lag, split-horizon DNS, a filtering resolver
 * or tampering on one of the paths, and each of those deserves a human look.
 */
export function createCrossCheckResolver(resolvers) {
  if (!Array.isArray(resolvers) || resolvers.length === 0) {
    throw new TypeError('At least one resolver is required.');
  }
  const cache = new Map();
  const divergences = [];
  const failures = [];
  const stats = { queries: 0, upstreamQueries: 0 };

  async function run(target, type) {
    stats.queries += 1;
    stats.upstreamQueries += resolvers.length;
    const perResolver = await Promise.all(resolvers.map((resolver) => resolver.query(target, type)));
    const healthy = perResolver.filter((result) => !result.error);
    for (const result of perResolver) {
      if (result.error) failures.push({ name: target, type, resolver: result.resolver, error: result.error });
    }
    if (healthy.length === 0) {
      return {
        name: target,
        type,
        rcode: 'ERROR',
        answers: [],
        cnames: [],
        error: perResolver.map((result) => `${result.resolver}: ${result.error}`).join('; '),
        divergent: false,
        perResolver,
      };
    }
    const distinct = new Set(healthy.map(comparable));
    const divergent = distinct.size > 1;
    if (divergent) {
      divergences.push({
        name: target,
        type,
        answers: healthy.map((result) => ({
          resolver: result.resolver,
          rcode: result.rcode,
          answers: [...result.answers].sort(),
        })),
      });
    }
    const primary = healthy[0];
    return {
      name: target,
      type,
      rcode: primary.rcode,
      answers: primary.answers,
      cnames: primary.cnames,
      authenticated: healthy.every((result) => result.authenticated === true),
      divergent,
      degraded: healthy.length < perResolver.length,
      perResolver,
    };
  }

  return {
    name: resolvers.map((resolver) => resolver.name).join('+'),
    label: resolvers.map((resolver) => resolver.label ?? resolver.name).join(' + '),
    resolverNames: resolvers.map((resolver) => resolver.name),
    divergences,
    failures,
    stats,
    query(qname, type) {
      const target = normalizeName(qname);
      const key = `${type} ${target}`;
      if (!cache.has(key)) cache.set(key, run(target, type));
      return cache.get(key);
    },
  };
}
