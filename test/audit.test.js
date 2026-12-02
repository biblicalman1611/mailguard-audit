import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { auditDomain, hasFindingAtOrAbove, normalizeDomain } from '../src/audit.js';
import { createCrossCheckResolver, createStaticResolver } from '../src/doh.js';
import { createStaticHttpGet } from '../src/transport.js';

const NOW = new Date('2026-01-15T12:00:00Z');
const loadExample = (name) => JSON.parse(readFileSync(new URL(`../examples/${name}.zone.json`, import.meta.url), 'utf8'));
const ruleIds = (result) => result.findings.map((item) => item.ruleId).sort();

function auditZone(domain, records, { http = {}, ...options } = {}) {
  return auditDomain(domain, {
    resolver: createCrossCheckResolver([createStaticResolver(records)]),
    httpGet: createStaticHttpGet(http),
    now: NOW,
    ...options,
  });
}

describe('normalizeDomain', () => {
  test('normalizes case, trailing dot and internationalized names', () => {
    assert.equal(normalizeDomain('Example.COM.'), 'example.com');
    assert.equal(normalizeDomain(' mail.example.co.uk '), 'mail.example.co.uk');
    assert.equal(normalizeDomain('b\u00fccher.example'), 'xn--bcher-kva.example');
  });

  for (const input of ['', 'localhost', 'https://example.com', 'example.com/path', 'user@example.com', 'exa mple.com', '192.0.2.1', '-bad.example.com', 'example..com', 'a'.repeat(64) + '.com']) {
    test(`rejects ${JSON.stringify(input)}`, () => {
      assert.throws(() => normalizeDomain(input), TypeError);
    });
  }
});

describe('auditDomain on the bundled example zones', () => {
  test('the weak example produces the documented findings', async () => {
    const zone = loadExample('weak');
    const result = await auditZone('example.com', zone.records, { http: zone.http, dkim: true });
    assert.equal(result.summary.spoofingRisk, 'HIGH');
    assert.equal(result.summary.dmarcGrade, 'HIGH');
    assert.deepEqual(ruleIds(result), [
      'MG-DKIM-003',
      'MG-DMARC-004',
      'MG-DMARC-009',
      'MG-MX-001',
      'MG-SPF-006',
      'MG-SPF-007',
      'MG-SPF-011',
      'MG-STS-003',
      'MG-STS-004',
      'MG-TLSRPT-001',
    ]);
    assert.deepEqual(result.summary.counts, { critical: 0, high: 4, medium: 2, low: 4, info: 0 });
    assert.equal(result.spf.lookups, 11);
    assert.equal(result.generatedAt, '2026-01-15T12:00:00.000Z');
  });

  test('findings are ordered by severity', async () => {
    const zone = loadExample('weak');
    const result = await auditZone('example.com', zone.records, { http: zone.http, dkim: true });
    const order = ['critical', 'high', 'medium', 'low', 'info'];
    const ranks = result.findings.map((item) => order.indexOf(item.severity));
    assert.deepEqual(ranks, [...ranks].sort((a, b) => a - b));
  });

  test('the hardened example is clean', async () => {
    const zone = loadExample('hardened');
    const result = await auditZone('example.org', zone.records, { http: zone.http, dkim: true });
    assert.deepEqual(result.findings, []);
    assert.equal(result.summary.spoofingRisk, 'PASS');
    assert.equal(result.summary.worstSeverity, null);
    assert.equal(result.dkim.keys[0].bits, 2048);
    assert.equal(result.mtaSts.policy.mode, 'enforce');
  });
});

describe('auditDomain scenarios', () => {
  test('a domain with nothing published is critical', async () => {
    const result = await auditZone('example.com', { 'example.com': { A: ['192.0.2.1'] } });
    assert.equal(result.summary.spoofingRisk, 'CRITICAL');
    assert.deepEqual(ruleIds(result), ['MG-DMARC-001', 'MG-MX-006', 'MG-SPF-001']);
    assert.equal(result.mtaSts, null, 'transport checks are skipped when the domain has no MX');
    assert.equal(result.tlsRpt, null);
  });

  test('a parked domain with null MX, deny-all SPF and reject DMARC is clean', async () => {
    const result = await auditZone('example.com', {
      'example.com': { MX: ['0 .'], TXT: ['v=spf1 -all'] },
      '_dmarc.example.com': { TXT: ['v=DMARC1; p=reject; rua=mailto:agg@example.com'] },
    });
    assert.deepEqual(result.findings, []);
    assert.equal(result.mx.receivesMail, false);
    assert.equal(result.mtaSts, null);
  });

  test('missing SPF is downgraded to medium when DMARC enforces', async () => {
    const result = await auditZone('example.com', {
      'example.com': { MX: ['0 .'] },
      '_dmarc.example.com': { TXT: ['v=DMARC1; p=reject; rua=mailto:agg@example.com'] },
    });
    assert.deepEqual(result.findings.map((item) => [item.ruleId, item.severity]), [['MG-SPF-001', 'medium']]);
    assert.equal(result.summary.spoofingRisk, 'MEDIUM');
  });

  test('~all is informational under an enforcing DMARC policy and the risk is PASS', async () => {
    const result = await auditZone('example.com', {
      'example.com': { MX: ['0 .'], TXT: ['v=spf1 ip4:192.0.2.1 ~all'] },
      '_dmarc.example.com': { TXT: ['v=DMARC1; p=reject; rua=mailto:agg@example.com'] },
    });
    assert.deepEqual(result.findings.map((item) => [item.ruleId, item.severity]), [['MG-SPF-006', 'info']]);
    assert.equal(result.summary.spoofingRisk, 'PASS');
  });

  test('DKIM is only probed on request, and --selector alone probes just that selector', async () => {
    const records = { 'example.com': { MX: ['0 .'], TXT: ['v=spf1 -all'] }, '_dmarc.example.com': { TXT: ['v=DMARC1; p=reject; rua=mailto:a@example.com'] } };
    assert.equal((await auditZone('example.com', records)).dkim, null);
    const single = await auditZone('example.com', records, { selectors: ['mysel'] });
    assert.equal(single.dkim.probed, 1);
    assert.deepEqual(ruleIds(single), ['MG-DKIM-001']);
  });

  test('transport checks can be disabled', async () => {
    const result = await auditZone('example.com', {
      'example.com': { MX: ['10 mx.example.com.'], TXT: ['v=spf1 mx -all'] },
      'mx.example.com': { A: ['192.0.2.1'] },
      '_dmarc.example.com': { TXT: ['v=DMARC1; p=reject; rua=mailto:a@example.com'] },
    }, { mtaSts: false });
    assert.equal(result.mtaSts, null);
    assert.deepEqual(result.findings, []);
  });
});

describe('resolver mismatch', () => {
  const base = {
    'example.com': { MX: ['0 .'], TXT: ['v=spf1 -all'] },
    '_dmarc.example.com': { TXT: ['v=DMARC1; p=reject; rua=mailto:agg@example.com'] },
  };

  test('a DMARC record that differs between resolvers is reported with both answers', async () => {
    const tampered = { ...base, '_dmarc.example.com': { TXT: ['v=DMARC1; p=none'] } };
    const result = await auditDomain('example.com', {
      resolver: createCrossCheckResolver([
        createStaticResolver(base, { name: 'cloudflare' }),
        createStaticResolver(tampered, { name: 'google' }),
      ]),
      httpGet: createStaticHttpGet(),
      now: NOW,
    });
    assert.deepEqual(result.resolvers, ['cloudflare', 'google']);
    assert.equal(result.summary.divergences, 1);
    const divergence = result.findings.find((item) => item.ruleId === 'MG-DNS-001');
    assert.equal(divergence.severity, 'medium');
    assert.equal(divergence.title, 'Resolvers disagree on TXT _dmarc.example.com');
    assert.deepEqual(divergence.evidence, [
      { resolver: 'cloudflare', rcode: 'NOERROR', answers: ['v=DMARC1; p=reject; rua=mailto:agg@example.com'] },
      { resolver: 'google', rcode: 'NOERROR', answers: ['v=DMARC1; p=none'] },
    ]);
  });

  test('an SPF record visible on only one resolver is reported', async () => {
    const partial = { ...base, 'example.com': { MX: ['0 .'] } };
    const result = await auditDomain('example.com', {
      resolver: createCrossCheckResolver([
        createStaticResolver(base, { name: 'cloudflare' }),
        createStaticResolver(partial, { name: 'google' }),
      ]),
      httpGet: createStaticHttpGet(),
      now: NOW,
    });
    assert.deepEqual(ruleIds(result), ['MG-DNS-001']);
    assert.equal(result.findings[0].location.name, 'example.com');
  });

  test('identical zones on both resolvers report no divergence', async () => {
    const result = await auditDomain('example.com', {
      resolver: createCrossCheckResolver([
        createStaticResolver(base, { name: 'cloudflare' }),
        createStaticResolver(base, { name: 'google' }),
      ]),
      httpGet: createStaticHttpGet(),
      now: NOW,
    });
    assert.deepEqual(result.findings, []);
    assert.equal(result.summary.divergences, 0);
  });
});

describe('incomplete audits', () => {
  test('failed lookups are reported and the spoofing risk is UNKNOWN, never PASS', async () => {
    const result = await auditZone('example.com', {
      'example.com': { MX: ['0 .'], TXT: ['v=spf1 -all'] },
      '_dmarc.example.com': { ERROR: 'SERVFAIL' },
    });
    assert.equal(result.summary.spoofingRisk, 'UNKNOWN');
    assert.equal(result.summary.dmarcGrade, 'UNKNOWN');
    assert.deepEqual(ruleIds(result), ['MG-DNS-002']);
    assert.match(result.findings[0].evidence[0], /TXT _dmarc\.example\.com: static: SERVFAIL/);
  });

  test('a failed SPF lookup does not produce a "no SPF record" finding', async () => {
    const result = await auditZone('example.com', {
      'example.com': { ERROR: 'timeout' },
      '_dmarc.example.com': { TXT: ['v=DMARC1; p=reject; rua=mailto:a@example.com'] },
    });
    assert.equal(result.summary.spoofingRisk, 'UNKNOWN');
    assert.ok(!ruleIds(result).includes('MG-SPF-001'));
    assert.ok(ruleIds(result).includes('MG-DNS-002'));
  });
});

describe('hasFindingAtOrAbove', () => {
  const result = { findings: [{ severity: 'medium' }, { severity: 'low' }] };

  test('compares against the threshold', () => {
    assert.equal(hasFindingAtOrAbove(result, 'critical'), false);
    assert.equal(hasFindingAtOrAbove(result, 'high'), false);
    assert.equal(hasFindingAtOrAbove(result, 'medium'), true);
    assert.equal(hasFindingAtOrAbove(result, 'low'), true);
  });

  test('never disables the gate', () => {
    assert.equal(hasFindingAtOrAbove(result, 'never'), false);
  });
});
