// SPF (RFC 7208) record parsing and static evaluation.
//
// The evaluator walks the include/redirect chain the way a receiving mail
// server would, but without a connecting IP address. It therefore reports the
// worst case: every mechanism up to the terminating "all" is assumed to be
// evaluated. That is the number that matters operationally, because a sender
// that falls through to the end of the record is exactly the one that trips
// the 10 lookup limit.

import { isIPv4, isIPv6 } from 'node:net';
import { finding } from './rules.js';
import { normalizeName } from './doh.js';

export const LOOKUP_LIMIT = 10;
export const VOID_LOOKUP_LIMIT = 2;
const MAX_DEPTH = 12;
// Keep walking past the limit so the report can show the real total, but stop
// well before a hostile or broken chain can cause unbounded DNS traffic.
const HARD_LOOKUP_CAP = 40;
const RECORD_SIZE_WARNING = 450;

const QUALIFIER_NAMES = Object.freeze({ '+': 'pass', '-': 'fail', '~': 'softfail', '?': 'neutral' });
const MECHANISMS = new Set(['all', 'include', 'a', 'mx', 'ptr', 'ip4', 'ip6', 'exists']);

export function qualifierName(qualifier) {
  return QUALIFIER_NAMES[qualifier] ?? 'unknown';
}

/** True when a TXT string is an SPF record (version tag followed by space or end). */
export function isSpfRecord(text) {
  return /^v=spf1(?: |$)/i.test(String(text));
}

function parseCidr(text, max) {
  if (!/^\d{1,3}$/.test(text)) return null;
  const value = Number(text);
  return value <= max ? value : null;
}

function splitDualCidr(rest) {
  // a and mx accept "domain/ip4-cidr//ip6-cidr" with every part optional.
  let target = rest;
  let cidr4 = null;
  let cidr6 = null;
  let error = null;
  const dual = target.indexOf('//');
  if (dual !== -1) {
    cidr6 = parseCidr(target.slice(dual + 2), 128);
    if (cidr6 === null) error = 'invalid IPv6 prefix length';
    target = target.slice(0, dual);
  }
  const slash = target.lastIndexOf('/');
  if (slash !== -1) {
    cidr4 = parseCidr(target.slice(slash + 1), 32);
    if (cidr4 === null) error = 'invalid IPv4 prefix length';
    target = target.slice(0, slash);
  }
  return { target, cidr4, cidr6, error };
}

function parseTerm(raw) {
  const term = { raw, kind: 'mechanism', qualifier: '+', name: '', value: null, cidr4: null, cidr6: null, error: null };

  const modifier = /^([a-z][a-z0-9_.-]*)=(.*)$/i.exec(raw);
  if (modifier) {
    term.kind = 'modifier';
    term.name = modifier[1].toLowerCase();
    term.value = modifier[2];
    term.qualifier = null;
    if ((term.name === 'redirect' || term.name === 'exp') && term.value === '') {
      term.error = `${term.name}= requires a domain`;
    }
    return term;
  }

  const mechanism = /^([+\-~?]?)([a-z][a-z0-9]*)(.*)$/i.exec(raw);
  if (!mechanism) {
    term.kind = 'unknown';
    term.error = 'not a valid SPF term';
    return term;
  }
  term.qualifier = mechanism[1] || '+';
  term.name = mechanism[2].toLowerCase();
  const rest = mechanism[3];

  if (!MECHANISMS.has(term.name)) {
    term.kind = 'unknown';
    term.error = `unknown mechanism "${term.name}"`;
    return term;
  }

  switch (term.name) {
    case 'all':
      if (rest !== '') term.error = 'all takes no argument';
      break;
    case 'include':
    case 'exists':
      if (!rest.startsWith(':') || rest.length < 2) term.error = `${term.name} requires a domain`;
      else term.value = rest.slice(1);
      break;
    case 'ptr':
      if (rest !== '' && (!rest.startsWith(':') || rest.length < 2)) term.error = 'malformed ptr argument';
      else if (rest !== '') term.value = rest.slice(1);
      break;
    case 'a':
    case 'mx': {
      if (rest !== '' && !rest.startsWith(':') && !rest.startsWith('/')) {
        term.error = `malformed ${term.name} argument`;
        break;
      }
      const parsed = splitDualCidr(rest.startsWith(':') ? rest.slice(1) : rest);
      if (parsed.error) term.error = parsed.error;
      else if (rest.startsWith(':') && parsed.target === '') term.error = `${term.name}: requires a domain after the colon`;
      term.value = parsed.target === '' ? null : parsed.target;
      term.cidr4 = parsed.cidr4;
      term.cidr6 = parsed.cidr6;
      break;
    }
    case 'ip4': {
      if (!rest.startsWith(':')) {
        term.error = 'ip4 requires an address';
        break;
      }
      const [address, prefix, extra] = rest.slice(1).split('/');
      if (!isIPv4(address) || extra !== undefined) term.error = 'invalid IPv4 address';
      else if (prefix !== undefined) {
        term.cidr4 = parseCidr(prefix, 32);
        if (term.cidr4 === null) term.error = 'invalid IPv4 prefix length';
      }
      term.value = address;
      break;
    }
    case 'ip6': {
      if (!rest.startsWith(':')) {
        term.error = 'ip6 requires an address';
        break;
      }
      const [address, prefix, extra] = rest.slice(1).split('/');
      if (!isIPv6(address) || extra !== undefined) term.error = 'invalid IPv6 address';
      else if (prefix !== undefined) {
        term.cidr6 = parseCidr(prefix, 128);
        if (term.cidr6 === null) term.error = 'invalid IPv6 prefix length';
      }
      term.value = address;
      break;
    }
    default:
      break;
  }
  return term;
}

/**
 * Parse one SPF record into terms.
 * @returns {{ record: string, valid: boolean, terms: object[], errors: string[] }}
 */
export function parseSpf(record) {
  const text = String(record).trim();
  const result = { record: text, valid: true, terms: [], errors: [] };
  if (!isSpfRecord(text)) {
    result.valid = false;
    result.errors.push('record does not start with v=spf1');
    return result;
  }
  const seenModifiers = new Set();
  for (const raw of text.split(/ +/).slice(1)) {
    if (raw === '') continue;
    const term = parseTerm(raw);
    if (term.kind === 'modifier' && (term.name === 'redirect' || term.name === 'exp')) {
      if (seenModifiers.has(term.name)) term.error = `${term.name}= appears more than once`;
      seenModifiers.add(term.name);
    }
    if (term.error) {
      result.valid = false;
      result.errors.push(`${raw}: ${term.error}`);
    }
    result.terms.push(term);
  }
  return result;
}

function hasMacro(value) {
  return typeof value === 'string' && value.includes('%');
}

function newNode(domain, via) {
  return {
    domain,
    via,
    status: 'ok',
    record: null,
    terms: [],
    children: [],
    entries: [],
    ownLookups: 0,
    totalLookups: 0,
    allQualifier: null,
    effectiveQualifier: null,
  };
}

async function hasAddress(resolver, name) {
  const a = await resolver.query(name, 'A');
  if (a.error) return null;
  if (a.answers.length > 0) return true;
  const aaaa = await resolver.query(name, 'AAAA');
  if (aaaa.error) return null;
  return aaaa.answers.length > 0;
}

async function walk(domain, via, stack, resolver, state) {
  const node = newNode(domain, via);

  if (stack.includes(domain)) {
    node.status = 'loop';
    state.loops.push([...stack, domain]);
    return node;
  }
  if (stack.length >= MAX_DEPTH || state.lookups > HARD_LOOKUP_CAP) {
    node.status = 'truncated';
    state.truncated = true;
    return node;
  }

  const response = await resolver.query(domain, 'TXT');
  if (response.error) {
    node.status = 'error';
    state.lookupErrors.push({ name: domain, type: 'TXT', error: response.error });
    return node;
  }
  const records = response.answers.filter(isSpfRecord);
  if (records.length === 0) {
    node.status = 'missing';
    if (via !== 'root') {
      if (response.answers.length === 0) state.voids.push({ term: `${via}:${domain}`, name: domain, type: 'TXT' });
      state.dangling.push({ domain, via, parent: stack[stack.length - 1] });
    }
    return node;
  }
  if (records.length > 1) {
    node.status = 'multiple';
    node.records = records;
    state.multiple.push({ domain, via, records });
    return node;
  }

  node.record = records[0];
  const parsed = parseSpf(node.record);
  node.terms = parsed.terms;
  for (const error of parsed.errors) state.syntaxErrors.push({ domain, error });
  if (Buffer.byteLength(node.record, 'utf8') > RECORD_SIZE_WARNING) {
    state.oversized.push({ domain, bytes: Buffer.byteLength(node.record, 'utf8') });
  }

  const path = [...stack, domain];
  let redirect = null;
  let sawAll = false;

  for (const term of parsed.terms) {
    if (term.kind === 'modifier') {
      if (term.name === 'redirect' && !term.error) redirect = term;
      continue;
    }
    if (term.kind !== 'mechanism' || term.error) continue;
    if (sawAll) {
      state.unreachable.push({ domain, term: term.raw, reason: 'follows the all mechanism' });
      continue;
    }

    switch (term.name) {
      case 'all':
        sawAll = true;
        node.allQualifier = term.qualifier;
        break;
      case 'include': {
        state.lookups += 1;
        node.ownLookups += 1;
        if (hasMacro(term.value)) {
          state.macros.push({ domain, term: term.raw });
          node.entries.push({ kind: 'term', raw: term.raw, note: 'macro, not expanded' });
          break;
        }
        const child = await walk(normalizeName(term.value), 'include', path, resolver, state);
        node.children.push(child);
        node.entries.push({ kind: 'node', node: child });
        if (child.effectiveQualifier === '+') {
          state.passAll.push({ domain: child.domain, via: 'include', parent: domain });
        }
        break;
      }
      case 'a': {
        state.lookups += 1;
        node.ownLookups += 1;
        if (hasMacro(term.value)) {
          state.macros.push({ domain, term: term.raw });
          node.entries.push({ kind: 'term', raw: term.raw, note: 'macro, not expanded' });
          break;
        }
        const target = normalizeName(term.value ?? domain);
        const found = await hasAddress(resolver, target);
        if (found === false) state.voids.push({ term: term.raw, name: target, type: 'A/AAAA', domain });
        if (found === null) state.lookupErrors.push({ name: target, type: 'A', error: 'lookup failed' });
        node.entries.push({ kind: 'term', raw: term.raw, note: found === false ? 'void: no address records' : null });
        break;
      }
      case 'mx': {
        state.lookups += 1;
        node.ownLookups += 1;
        if (hasMacro(term.value)) {
          state.macros.push({ domain, term: term.raw });
          node.entries.push({ kind: 'term', raw: term.raw, note: 'macro, not expanded' });
          break;
        }
        const target = normalizeName(term.value ?? domain);
        const mx = await resolver.query(target, 'MX');
        let note = null;
        if (mx.error) state.lookupErrors.push({ name: target, type: 'MX', error: mx.error });
        else if (mx.answers.length === 0) {
          state.voids.push({ term: term.raw, name: target, type: 'MX', domain });
          note = 'void: no MX records';
        } else if (mx.answers.length > LOOKUP_LIMIT) {
          state.mxOverflow.push({ domain, term: term.raw, count: mx.answers.length });
          note = `${mx.answers.length} MX names, more than 10`;
        }
        node.entries.push({ kind: 'term', raw: term.raw, note });
        break;
      }
      case 'ptr':
        state.lookups += 1;
        node.ownLookups += 1;
        state.ptr.push({ domain, term: term.raw });
        node.entries.push({ kind: 'term', raw: term.raw, note: 'deprecated mechanism' });
        break;
      case 'exists':
        state.lookups += 1;
        node.ownLookups += 1;
        if (hasMacro(term.value)) state.macros.push({ domain, term: term.raw });
        node.entries.push({ kind: 'term', raw: term.raw, note: hasMacro(term.value) ? 'macro, not expanded' : null });
        break;
      case 'ip4':
        if (term.cidr4 !== null && term.cidr4 < 16) state.broad.push({ domain, term: term.raw, prefix: term.cidr4, family: 4 });
        break;
      case 'ip6':
        if (term.cidr6 !== null && term.cidr6 < 32) state.broad.push({ domain, term: term.raw, prefix: term.cidr6, family: 6 });
        break;
      default:
        break;
    }
  }

  node.effectiveQualifier = node.allQualifier;

  if (redirect) {
    if (sawAll) {
      state.unreachable.push({ domain, term: redirect.raw, reason: 'redirect is ignored when an all mechanism is present' });
    } else {
      state.lookups += 1;
      node.ownLookups += 1;
      if (hasMacro(redirect.value)) {
        state.macros.push({ domain, term: redirect.raw });
        node.entries.push({ kind: 'term', raw: redirect.raw, note: 'macro, not expanded' });
      } else {
        const child = await walk(normalizeName(redirect.value), 'redirect', path, resolver, state);
        node.children.push(child);
        node.entries.push({ kind: 'node', node: child });
        node.effectiveQualifier = child.effectiveQualifier;
        node.redirectedTo = child.domain;
      }
    }
  }

  node.totalLookups = node.ownLookups + node.children.reduce((sum, child) => sum + child.totalLookups, 0);
  return node;
}

/**
 * Evaluate the SPF policy of a domain.
 *
 * @param {string} domain
 * @param {{ query: Function }} resolver
 * @returns {Promise<object>} evaluation with the include tree, lookup totals and raw observations
 */
export async function evaluateSpf(domain, resolver) {
  const root = normalizeName(domain);
  const state = {
    lookups: 0,
    voids: [],
    loops: [],
    dangling: [],
    multiple: [],
    syntaxErrors: [],
    unreachable: [],
    ptr: [],
    broad: [],
    macros: [],
    oversized: [],
    passAll: [],
    mxOverflow: [],
    lookupErrors: [],
    truncated: false,
  };
  const tree = await walk(root, 'root', [], resolver, state);

  let terminal;
  if (tree.status !== 'ok') terminal = { qualifier: null, result: 'none', source: null };
  else if (tree.allQualifier) terminal = { qualifier: tree.allQualifier, result: qualifierName(tree.allQualifier), source: 'all' };
  else if (tree.redirectedTo && tree.effectiveQualifier) {
    terminal = { qualifier: tree.effectiveQualifier, result: qualifierName(tree.effectiveQualifier), source: `redirect=${tree.redirectedTo}` };
  } else terminal = { qualifier: '?', result: 'neutral', source: 'default' };

  return {
    domain: root,
    found: tree.status === 'ok',
    status: tree.status,
    record: tree.record,
    records: tree.records ?? (tree.record ? [tree.record] : []),
    tree,
    lookups: state.lookups,
    lookupLimit: LOOKUP_LIMIT,
    voidLookups: state.voids.length,
    voidLookupLimit: VOID_LOOKUP_LIMIT,
    terminal,
    observations: state,
  };
}

function zoneLine(name, value) {
  return `${name}. IN TXT "${value}"`;
}

function heaviestIncludes(tree) {
  return tree.children
    .filter((child) => child.via === 'include')
    .map((child) => ({ domain: child.domain, lookups: child.totalLookups + 1 }))
    .sort((a, b) => b.lookups - a.lookups);
}

/**
 * Turn an SPF evaluation into findings.
 * @param {object} evaluation result of evaluateSpf
 * @param {{ dmarcEnforced?: boolean, receivesMail?: boolean }} [context]
 */
export function spfFindings(evaluation, context = {}) {
  const { domain, tree, observations: seen } = evaluation;
  const findings = [];
  const location = { name: domain, type: 'TXT' };

  if (evaluation.status === 'error') return findings; // surfaced as MG-DNS-002 by the auditor

  if (evaluation.status === 'missing') {
    const parked = context.receivesMail === false;
    findings.push(finding('MG-SPF-001', {
      severity: context.dmarcEnforced ? 'medium' : 'high',
      title: 'No SPF record is published',
      detail: `${domain} has no TXT record starting with "v=spf1". Receivers cannot tell which servers may send mail for this domain` +
        (context.dmarcEnforced ? ', and DMARC can only pass through DKIM alignment.' : '.'),
      remediation: parked
        ? `If the domain never sends mail, publish a deny-all record:\n${zoneLine(domain, 'v=spf1 -all')}`
        : 'List every service that sends mail for the domain, then publish one record. Template (replace the include with your real senders):\n' +
          `${zoneLine(domain, 'v=spf1 mx include:_spf.your-mail-provider.example -all')}\n` +
          `If the domain never sends mail:\n${zoneLine(domain, 'v=spf1 -all')}`,
      location,
    }));
    return findings;
  }

  if (evaluation.status === 'multiple') {
    findings.push(finding('MG-SPF-002', {
      title: `${evaluation.records.length} SPF records are published`,
      detail: 'RFC 7208 section 3.2 requires exactly one SPF record. With several, receivers return permerror and SPF cannot pass.',
      remediation: 'Merge the mechanisms into a single TXT record and delete the others.',
      evidence: evaluation.records,
      location,
    }));
    return findings;
  }

  for (const entry of seen.multiple) {
    findings.push(finding('MG-SPF-002', {
      title: `${entry.via} target ${entry.domain} publishes ${entry.records.length} SPF records`,
      detail: 'Evaluation of this branch ends in permerror, which makes the whole SPF check fail for mail that reaches it.',
      remediation: `Ask the owner of ${entry.domain} to publish a single record, or remove the ${entry.via} from your record.`,
      evidence: entry.records,
      location: { name: entry.domain, type: 'TXT' },
    }));
  }

  if (seen.syntaxErrors.length > 0) {
    findings.push(finding('MG-SPF-003', {
      title: 'SPF record contains invalid terms',
      detail: 'Receivers stop with permerror when they reach a term they cannot parse, so mail that depends on later terms fails SPF.',
      remediation: 'Correct or remove the invalid terms listed in the evidence.',
      evidence: seen.syntaxErrors.map((entry) => `${entry.domain}: ${entry.error}`),
      location,
    }));
  }

  for (const entry of seen.passAll) {
    findings.push(finding('MG-SPF-004', {
      title: `include:${entry.domain} resolves to +all`,
      detail: `The included record at ${entry.domain} passes every sender, so the include mechanism in ${entry.parent} matches the entire internet.`,
      remediation: `Remove include:${entry.domain} from the record at ${entry.parent} and replace it with the specific senders you rely on.`,
      location: { name: entry.domain, type: 'TXT' },
    }));
  }

  const strictRecord = (evaluation.record ?? 'v=spf1').replace(/\s+[+?~]?all\b.*$/i, '').trim();
  const viaRedirect = String(evaluation.terminal.source ?? '').startsWith('redirect=');
  const tighten = (lead) => (viaRedirect
    ? `The terminating policy is inherited through ${evaluation.terminal.source}. Change the all mechanism in that record, or stop redirecting to it.`
    : `${lead}\n${zoneLine(domain, `${strictRecord} -all`)}`);
  switch (evaluation.terminal.qualifier) {
    case '+':
      findings.push(finding('MG-SPF-004', {
        title: 'SPF policy ends in +all',
        detail: 'Every host on the internet is authorized to send as this domain. This is equivalent to having no SPF protection and it makes spoofed mail pass SPF.',
        remediation: tighten('Replace +all with -all once the legitimate senders are listed:'),
        evidence: evaluation.record,
        location,
      }));
      break;
    case '?':
      findings.push(finding('MG-SPF-005', {
        title: evaluation.terminal.source === 'default'
          ? 'SPF record has no terminating all mechanism'
          : 'SPF policy ends in ?all (neutral)',
        detail: evaluation.terminal.source === 'default'
          ? 'Without an all mechanism or redirect the default result is neutral (RFC 7208 section 4.7), so unlisted senders are treated the same as if no policy existed.'
          : 'A neutral result tells receivers to treat unlisted senders as if no policy existed.',
        remediation: tighten('End the record with -all (or ~all while you are still inventorying senders):'),
        evidence: evaluation.record,
        location,
      }));
      break;
    case '~':
      findings.push(finding('MG-SPF-006', {
        severity: context.dmarcEnforced ? 'info' : 'low',
        title: 'SPF policy ends in ~all (softfail)',
        detail: context.dmarcEnforced
          ? 'Softfail is acceptable here because an enforcing DMARC policy tells receivers what to do with unauthenticated mail.'
          : 'Softfail marks unlisted senders as suspicious but most receivers still accept the message. Protection depends on an enforcing DMARC policy, which this domain does not have.',
        remediation: context.dmarcEnforced
          ? 'No change required. Moving to -all is optional once every sender is confirmed.'
          : tighten('Enforce DMARC (p=quarantine or p=reject), and consider -all once every sender is listed:'),
        evidence: evaluation.record,
        location,
      }));
      break;
    default:
      break;
  }

  if (evaluation.lookups > LOOKUP_LIMIT) {
    const heavy = heaviestIncludes(tree).slice(0, 5);
    findings.push(finding('MG-SPF-007', {
      title: `SPF needs ${evaluation.lookups}${seen.truncated ? '+' : ''} DNS lookups (limit is ${LOOKUP_LIMIT})`,
      detail: 'RFC 7208 section 4.6.4 caps include, a, mx, ptr, exists and redirect at 10 lookups per evaluation. Past the cap receivers return permerror, so legitimate mail fails SPF and, under an enforcing DMARC policy, can be rejected.',
      remediation: 'Remove includes for services that no longer send mail, replace a/mx mechanisms with ip4/ip6 ranges where the addresses are stable, or move bulk senders to a subdomain with its own SPF record.' +
        (heavy.length > 0 ? `\nLargest contributors: ${heavy.map((entry) => `${entry.domain} (${entry.lookups})`).join(', ')}` : ''),
      location,
    }));
  } else if (evaluation.lookups >= LOOKUP_LIMIT - 1) {
    findings.push(finding('MG-SPF-008', {
      title: `SPF uses ${evaluation.lookups} of ${LOOKUP_LIMIT} DNS lookups`,
      detail: 'One more include added by you or by a provider inside its own record will push evaluation into permerror.',
      remediation: 'Trim unused includes now so that there is headroom for provider side changes.',
      location,
    }));
  }

  if (evaluation.voidLookups > VOID_LOOKUP_LIMIT) {
    findings.push(finding('MG-SPF-009', {
      title: `${evaluation.voidLookups} SPF lookups return no data (limit is ${VOID_LOOKUP_LIMIT})`,
      detail: 'Receivers that enforce the void lookup limit of RFC 7208 section 4.6.4 return permerror.',
      remediation: 'Remove the mechanisms that point at names with no records.',
      evidence: seen.voids.map((entry) => `${entry.term} (${entry.type} ${entry.name})`),
      location,
    }));
  }

  for (const loop of seen.loops) {
    findings.push(finding('MG-SPF-010', {
      title: 'SPF include chain is circular',
      detail: 'The chain refers back to a domain that is already being evaluated. Receivers burn the lookup budget and return permerror.',
      remediation: `Break the cycle by removing the reference to ${loop[loop.length - 1]} from ${loop[loop.length - 2]}.`,
      evidence: loop.join(' -> '),
      location: { name: loop[loop.length - 2], type: 'TXT' },
    }));
  }

  for (const entry of seen.dangling) {
    findings.push(finding('MG-SPF-011', {
      title: `${entry.via} target ${entry.domain} has no SPF record`,
      detail: entry.via === 'include'
        ? 'An include whose target has no SPF record is a permerror (RFC 7208 section 5.2). If the target domain has lapsed, whoever registers it can authorize their own servers to send as your domain.'
        : 'A redirect whose target has no SPF record is a permerror (RFC 7208 section 6.1).',
      remediation: `Remove ${entry.via === 'include' ? `include:${entry.domain}` : `redirect=${entry.domain}`} from the record at ${entry.parent}, or restore the target record.`,
      location: { name: entry.domain, type: 'TXT' },
    }));
  }

  if (seen.ptr.length > 0) {
    findings.push(finding('MG-SPF-012', {
      title: 'SPF record uses the ptr mechanism',
      detail: 'ptr is slow, unreliable and places load on the reverse DNS servers. RFC 7208 section 5.5 says it should not be published, and some large receivers skip it.',
      remediation: 'Replace ptr with explicit ip4/ip6 ranges or an include for the sending service.',
      evidence: seen.ptr.map((entry) => `${entry.domain}: ${entry.term}`),
      location,
    }));
  }

  if (seen.broad.length > 0) {
    findings.push(finding('MG-SPF-013', {
      title: 'SPF authorizes a very large address range',
      detail: 'Any host inside these ranges passes SPF for the domain. Ranges this wide usually cover shared hosting or cloud address space that other tenants can send from.',
      remediation: 'Narrow each range to the addresses your own mail servers actually use.',
      evidence: seen.broad.map((entry) => `${entry.domain}: ${entry.term}`),
      location,
    }));
  }

  if (seen.unreachable.length > 0) {
    findings.push(finding('MG-SPF-014', {
      title: 'SPF record contains terms that are never evaluated',
      detail: 'Evaluation stops at the all mechanism, so anything after it (and any redirect alongside it) has no effect. This usually means the record does not do what its author intended.',
      remediation: 'Move the all mechanism to the end of the record and delete terms that are not needed.',
      evidence: seen.unreachable.map((entry) => `${entry.domain}: ${entry.term} (${entry.reason})`),
      location,
    }));
  }

  if (seen.oversized.length > 0) {
    findings.push(finding('MG-SPF-015', {
      title: 'SPF record is large',
      detail: 'RFC 7208 section 3.4 recommends keeping the answer small enough to fit a 512 octet DNS response. Larger answers need TCP fallback, which some networks block.',
      remediation: 'Shorten the record, or split senders across subdomains.',
      evidence: seen.oversized.map((entry) => `${entry.domain}: ${entry.bytes} bytes`),
      location,
    }));
  }

  return findings;
}

/**
 * Render the lookup chain as an indented ASCII tree. Every line below the root
 * is a term that costs DNS lookups, in evaluation order.
 */
export function renderSpfTree(tree) {
  const lines = [];
  const plural = (count) => `${count} lookup${count === 1 ? '' : 's'}`;
  const describeNode = (node) => {
    const isRoot = node.via === 'root';
    const label = isRoot ? node.domain : `${node.via === 'redirect' ? 'redirect=' : 'include:'}${node.domain}`;
    switch (node.status) {
      case 'ok': {
        const cost = isRoot ? `total ${plural(node.totalLookups)}` : plural(node.totalLookups + 1);
        const policy = node.allQualifier ? `, ${node.allQualifier}all` : '';
        return `${label}  [${cost}${policy}]`;
      }
      case 'loop':
        return `${label}  [LOOP: already in this chain]`;
      case 'missing':
        return `${label}  [NO SPF RECORD]`;
      case 'multiple':
        return `${label}  [MULTIPLE SPF RECORDS]`;
      case 'truncated':
        return `${label}  [not followed: depth or lookup cap reached]`;
      default:
        return `${label}  [lookup failed]`;
    }
  };
  const visit = (node, prefix) => {
    node.entries.forEach((entry, index) => {
      const last = index === node.entries.length - 1;
      const branch = `${prefix}${last ? '`-- ' : '|-- '}`;
      if (entry.kind === 'term') {
        lines.push(`${branch}${entry.raw}  [1 lookup${entry.note ? `, ${entry.note}` : ''}]`);
      } else {
        lines.push(`${branch}${describeNode(entry.node)}`);
        visit(entry.node, `${prefix}${last ? '    ' : '|   '}`);
      }
    });
  };
  lines.push(describeNode(tree));
  visit(tree, '');
  return lines.join('\n');
}
