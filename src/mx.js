// MX hygiene checks: resolvability, aliasing, IP literals, null MX handling.

import { isIP, isIPv4, isIPv6 } from 'node:net';
import { finding } from './rules.js';
import { normalizeName } from './doh.js';

/** Parse a normalized "preference exchange" answer. */
export function parseMx(answer) {
  const match = /^(\d+)\s+(\S+)$/.exec(String(answer).trim());
  if (!match) return null;
  return { preference: Number(match[1]), exchange: normalizeName(match[2]) };
}

function ipv4ToInt(address) {
  return address.split('.').reduce((acc, octet) => (acc * 256) + Number(octet), 0);
}

const NON_PUBLIC_V4 = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16],
  ['198.18.0.0', 15], ['224.0.0.0', 4], ['240.0.0.0', 4],
].map(([base, bits]) => ({ base: ipv4ToInt(base), bits }));

/** True for addresses that are not reachable from the public internet. */
export function isNonPublicAddress(address) {
  if (isIPv4(address)) {
    const value = ipv4ToInt(address);
    return NON_PUBLIC_V4.some(({ base, bits }) => {
      const size = 2 ** (32 - bits);
      return value >= base && value < base + size;
    });
  }
  if (isIPv6(address)) {
    const lower = address.toLowerCase();
    if (lower === '::' || lower === '::1') return true;
    const first = parseInt(lower.split(':')[0] || '0', 16);
    if ((first & 0xfe00) === 0xfc00) return true; // fc00::/7 unique local
    if ((first & 0xffc0) === 0xfe80) return true; // fe80::/10 link local
    return false;
  }
  return false;
}

/**
 * Inspect the MX set of a domain.
 * @returns {Promise<object>} { domain, records, nullMx, receivesMail, hosts, error }
 */
export async function inspectMx(domain, resolver) {
  const root = normalizeName(domain);
  const result = { domain: root, records: [], nullMx: false, receivesMail: null, hosts: [], error: null };

  const response = await resolver.query(root, 'MX');
  if (response.error) {
    result.error = { name: root, type: 'MX', error: response.error };
    return result;
  }
  result.records = response.answers.map(parseMx).filter((record) => record !== null)
    .sort((a, b) => a.preference - b.preference || a.exchange.localeCompare(b.exchange));
  result.nullMx = result.records.some((record) => record.exchange === '.');
  const real = result.records.filter((record) => record.exchange !== '.');
  result.receivesMail = real.length > 0 ? true : result.nullMx ? false : null;

  for (const record of real) {
    const host = { ...record, ipLiteral: isIP(record.exchange) !== 0, alias: null, addresses: [], resolves: null };
    if (!host.ipLiteral) {
      const a = await resolver.query(record.exchange, 'A');
      const aaaa = await resolver.query(record.exchange, 'AAAA');
      if (a.error && aaaa.error) {
        host.resolves = null;
        host.error = a.error;
      } else {
        host.addresses = [...(a.error ? [] : a.answers), ...(aaaa.error ? [] : aaaa.answers)];
        host.resolves = host.addresses.length > 0;
        host.alias = a.cnames?.[0] ?? aaaa.cnames?.[0] ?? null;
      }
    }
    result.hosts.push(host);
  }
  return result;
}

export function mxFindings(mx) {
  const findings = [];
  if (mx.error) return findings; // surfaced as MG-DNS-002 by the auditor
  const location = { name: mx.domain, type: 'MX' };

  if (mx.records.length === 0) {
    findings.push(finding('MG-MX-006', {
      title: 'No MX record is published',
      detail: 'Senders fall back to the A/AAAA record of the domain (RFC 5321 section 5.1). If the domain is not meant to receive mail, say so explicitly.',
      remediation: `If the domain receives no mail, publish a null MX (RFC 7505):\n${mx.domain}. IN MX 0 .`,
      location,
    }));
    return findings;
  }

  if (mx.nullMx && mx.records.length > 1) {
    findings.push(finding('MG-MX-004', {
      title: 'Null MX is published alongside other MX records',
      detail: 'RFC 7505 requires a null MX to be the only MX record. Mixed sets are ambiguous and senders handle them inconsistently.',
      remediation: 'Keep either the null MX (domain receives no mail) or the real MX hosts, not both.',
      evidence: mx.records.map((record) => `${record.preference} ${record.exchange}`),
      location,
    }));
  }

  for (const host of mx.hosts) {
    const hostLocation = { name: host.exchange, type: 'A' };
    if (host.ipLiteral) {
      findings.push(finding('MG-MX-003', {
        title: `MX points at an IP address (${host.exchange})`,
        detail: 'The MX exchange must be a host name. Many senders refuse to deliver to an address literal.',
        remediation: `Create an address record for a mail host name and point the MX at it:\nmail.${mx.domain}. IN ${isIPv6(host.exchange) ? 'AAAA' : 'A'} ${host.exchange}\n${mx.domain}. IN MX ${host.preference} mail.${mx.domain}.`,
        location,
      }));
      continue;
    }
    if (host.resolves === false) {
      findings.push(finding('MG-MX-001', {
        title: `MX host ${host.exchange} has no address records`,
        detail: 'Mail routed to this host cannot be delivered. If the name sits under a domain that has lapsed or can be claimed by someone else, that party can receive mail for this domain.',
        remediation: `Remove the MX record for ${host.exchange} or restore its A/AAAA records.`,
        location: hostLocation,
      }));
      continue;
    }
    if (host.alias) {
      findings.push(finding('MG-MX-002', {
        title: `MX host ${host.exchange} is a CNAME`,
        detail: `RFC 2181 section 10.3 requires the MX target to be a name with address records, not an alias (here to ${host.alias}). Some senders fail delivery.`,
        remediation: `Point the MX directly at the canonical host name:\n${mx.domain}. IN MX ${host.preference} ${host.alias}.`,
        location: hostLocation,
      }));
    }
    const internal = host.addresses.filter(isNonPublicAddress);
    if (internal.length > 0) {
      findings.push(finding('MG-MX-005', {
        title: `MX host ${host.exchange} resolves to a non-public address`,
        detail: 'Senders on the internet cannot reach this address, and the record discloses internal addressing.',
        remediation: 'Publish the public address of the mail gateway, or remove this MX from public DNS.',
        evidence: internal,
        location: hostLocation,
      }));
    }
  }
  return findings;
}
