import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { createCrossCheckResolver, createStaticResolver } from '../src/doh.js';
import {
  approximateOrgDomain,
  discoverDmarc,
  dmarcFindings,
  effectivePolicy,
  gradeDmarc,
  isDmarcRecord,
  parseDmarc,
  rebuildDmarcRecord,
  verifyReportDestinations,
} from '../src/dmarc.js';

const resolverFor = (zone) => createCrossCheckResolver([createStaticResolver(zone)]);
const ruleIds = (findings) => findings.map((item) => item.ruleId).sort();

async function run(zone, domain = 'example.com', context = {}) {
  const resolver = resolverFor(zone);
  const discovery = await discoverDmarc(domain, resolver);
  const reportChecks = await verifyReportDestinations(discovery, resolver);
  return { discovery, reportChecks, findings: dmarcFindings(discovery, { reportChecks, ...context }) };
}

const dmarcZone = (record, extra = {}) => ({ '_dmarc.example.com': { TXT: [record] }, ...extra });

describe('isDmarcRecord', () => {
  test('requires the version tag first', () => {
    assert.equal(isDmarcRecord('v=DMARC1; p=none'), true);
    assert.equal(isDmarcRecord('v = DMARC1 ; p=none'), true);
    assert.equal(isDmarcRecord('v=DMARC1'), true);
    assert.equal(isDmarcRecord('p=none; v=DMARC1'), false);
    assert.equal(isDmarcRecord('v=DMARC12; p=none'), false);
    assert.equal(isDmarcRecord('v=spf1 -all'), false);
  });
});

describe('parseDmarc', () => {
  test('parses every policy tag', () => {
    const parsed = parseDmarc('v=DMARC1; p=quarantine; sp=reject; pct=50; adkim=s; aspf=s; rua=mailto:agg@example.com,mailto:other@example.net!10m; ruf=mailto:forensic@example.com; fo=1; ri=3600');
    assert.equal(parsed.valid, true);
    assert.deepEqual(
      { p: parsed.policy.p, sp: parsed.policy.sp, pct: parsed.policy.pct, adkim: parsed.policy.adkim, aspf: parsed.policy.aspf, fo: parsed.policy.fo, ri: parsed.policy.ri },
      { p: 'quarantine', sp: 'reject', pct: 50, adkim: 's', aspf: 's', fo: '1', ri: 3600 },
    );
    assert.deepEqual(parsed.policy.rua.map((uri) => [uri.address, uri.domain, uri.sizeLimit]), [
      ['agg@example.com', 'example.com', null],
      ['other@example.net', 'example.net', '10m'],
    ]);
    assert.equal(parsed.policy.ruf.length, 1);
  });

  test('applies RFC 7489 defaults', () => {
    const { policy } = parseDmarc('v=DMARC1; p=reject');
    assert.deepEqual([policy.sp, policy.pct, policy.adkim, policy.aspf, policy.ri], [null, 100, 'r', 'r', 86400]);
  });

  test('accepts upper-case values and a trailing semicolon', () => {
    const parsed = parseDmarc('v=DMARC1; p=REJECT; ADKIM=S;');
    assert.equal(parsed.valid, true);
    assert.equal(parsed.policy.p, 'reject');
    assert.equal(parsed.policy.adkim, 's');
  });

  for (const [record, pattern] of [
    ['v=DMARC1; p=block', /p=block is not one of/],
    ['v=DMARC1; p=reject; sp=maybe', /sp=maybe is not one of/],
    ['v=DMARC1; p=reject; pct=150', /pct=150/],
    ['v=DMARC1; p=reject; pct=abc', /pct=abc/],
    ['v=DMARC1; p=reject; adkim=x', /adkim=x must be r or s/],
    ['v=DMARC1; p=reject; p=none', /appears more than once/],
    ['v=DMARC1; p=reject; rua=dmarc@example.com', /is not a URI/],
    ['v=DMARC1; p=reject; rua=mailto:nobody', /not a valid mailto address/],
    ['v=DMARC1; p=reject; bogus', /is not a tag=value pair/],
    ['v=DMARC1', /required p tag is missing/],
  ]) {
    test(`reports an error for ${record}`, () => {
      const parsed = parseDmarc(record);
      assert.equal(parsed.valid, false);
      assert.match(parsed.errors.join('; '), pattern);
    });
  }

  test('falls back to p=none when p is unusable but rua is present', () => {
    const parsed = parseDmarc('v=DMARC1; p=rejct; rua=mailto:agg@example.com');
    assert.equal(parsed.valid, false);
    assert.equal(parsed.policy.p, 'none');
    assert.equal(parsed.policy.pFallback, true);
  });

  test('has no policy when p is unusable and rua is absent', () => {
    assert.equal(parseDmarc('v=DMARC1; p=rejct').policy.p, null);
  });

  test('unknown tags are warnings, not errors', () => {
    const parsed = parseDmarc('v=DMARC1; p=reject; future=1');
    assert.equal(parsed.valid, true);
    assert.match(parsed.warnings[0], /unknown tag "future"/);
  });
});

describe('rebuildDmarcRecord', () => {
  test('replaces, removes and appends tags while keeping order', () => {
    const parsed = parseDmarc('v=DMARC1; p=none; pct=20; rua=mailto:a@example.com');
    assert.equal(rebuildDmarcRecord(parsed, { p: 'reject', pct: undefined }), 'v=DMARC1; p=reject; rua=mailto:a@example.com');
    assert.equal(rebuildDmarcRecord(parsed, { sp: 'reject' }), 'v=DMARC1; p=none; pct=20; rua=mailto:a@example.com; sp=reject');
  });
});

describe('approximateOrgDomain', () => {
  test('uses two labels, or three under a country-code second-level suffix', () => {
    assert.equal(approximateOrgDomain('example.com'), 'example.com');
    assert.equal(approximateOrgDomain('a.b.example.com'), 'example.com');
    assert.equal(approximateOrgDomain('mail.example.co.uk'), 'example.co.uk');
    assert.equal(approximateOrgDomain('shop.example.com.au'), 'example.com.au');
    assert.equal(approximateOrgDomain('Mail.Example.ORG.'), 'example.org');
  });
});

describe('discoverDmarc', () => {
  test('finds the record at the exact domain', async () => {
    const { discovery } = await run(dmarcZone('v=DMARC1; p=reject'));
    assert.equal(discovery.found, true);
    assert.equal(discovery.inherited, false);
    assert.equal(discovery.source, 'example.com');
    assert.equal(effectivePolicy(discovery), 'reject');
  });

  test('walks up to the parent and applies sp for a subdomain', async () => {
    const { discovery, findings } = await run(dmarcZone('v=DMARC1; p=reject; sp=none; rua=mailto:a@example.com'), 'news.mail.example.com');
    assert.equal(discovery.inherited, true);
    assert.equal(discovery.source, 'example.com');
    assert.deepEqual(discovery.queried, ['_dmarc.news.mail.example.com', '_dmarc.mail.example.com', '_dmarc.example.com']);
    assert.equal(effectivePolicy(discovery), 'none');
    assert.equal(gradeDmarc(discovery), 'HIGH');
    assert.deepEqual(ruleIds(findings), ['MG-DMARC-004', 'MG-DMARC-010']);
    assert.match(findings.find((item) => item.ruleId === 'MG-DMARC-004').title, /sp=none/);
  });

  test('inherits p when the parent has no sp', async () => {
    const { discovery, findings } = await run(dmarcZone('v=DMARC1; p=reject; rua=mailto:a@example.com'), 'mail.example.com');
    assert.equal(effectivePolicy(discovery), 'reject');
    assert.equal(gradeDmarc(discovery), 'PASS');
    assert.deepEqual(ruleIds(findings), ['MG-DMARC-010']);
  });

  test('never queries the bare top-level domain', async () => {
    const { discovery } = await run({}, 'a.example.com');
    assert.deepEqual(discovery.queried, ['_dmarc.a.example.com', '_dmarc.example.com']);
    assert.equal(discovery.found, false);
  });

  test('ignores TXT records at _dmarc that are not DMARC', async () => {
    const { discovery } = await run({ '_dmarc.example.com': { TXT: ['v=spf1 -all', 'hello'] } });
    assert.equal(discovery.found, false);
  });

  test('a failed lookup is reported as an error, not as a missing record', async () => {
    const { discovery, findings } = await run({ '_dmarc.example.com': { ERROR: 'SERVFAIL' } });
    assert.equal(discovery.found, false);
    assert.equal(discovery.error.name, '_dmarc.example.com');
    assert.deepEqual(findings, []);
  });
});

describe('gradeDmarc', () => {
  const grade = async (record) => gradeDmarc((await run(record === null ? {} : dmarcZone(record))).discovery);

  test('CRITICAL with no record', async () => assert.equal(await grade(null), 'CRITICAL'));
  test('CRITICAL when the record has no usable policy', async () => assert.equal(await grade('v=DMARC1; p=rejct'), 'CRITICAL'));
  test('HIGH for p=none', async () => assert.equal(await grade('v=DMARC1; p=none; rua=mailto:a@example.com'), 'HIGH'));
  test('HIGH for the p=none fallback', async () => assert.equal(await grade('v=DMARC1; rua=mailto:a@example.com'), 'HIGH'));
  test('MEDIUM for p=quarantine', async () => assert.equal(await grade('v=DMARC1; p=quarantine'), 'MEDIUM'));
  test('MEDIUM for p=reject with pct below 100', async () => assert.equal(await grade('v=DMARC1; p=reject; pct=25'), 'MEDIUM'));
  test('MEDIUM for p=reject with weaker sp', async () => assert.equal(await grade('v=DMARC1; p=reject; sp=none'), 'MEDIUM'));
  test('PASS for p=reject', async () => assert.equal(await grade('v=DMARC1; p=reject'), 'PASS'));
  test('PASS for p=reject with pct=100 and sp=reject', async () => assert.equal(await grade('v=DMARC1; p=reject; sp=reject; pct=100'), 'PASS'));

  test('CRITICAL when two records are published', async () => {
    const { discovery } = await run({ '_dmarc.example.com': { TXT: ['v=DMARC1; p=reject', 'v=DMARC1; p=none'] } });
    assert.equal(gradeDmarc(discovery), 'CRITICAL');
  });
});

describe('dmarcFindings', () => {
  test('missing record is critical with a staged rollout', async () => {
    const { findings } = await run({});
    assert.deepEqual(findings.map((item) => [item.ruleId, item.severity]), [['MG-DMARC-001', 'critical']]);
    assert.match(findings[0].remediation, /_dmarc\.example\.com\. IN TXT "v=DMARC1; p=none; rua=mailto:dmarc-reports@example\.com"/);
    assert.match(findings[0].remediation, /p=reject/);
  });

  test('missing record on a non-mail domain goes straight to reject', async () => {
    const { findings } = await run({}, 'example.com', { receivesMail: false });
    assert.match(findings[0].remediation, /"v=DMARC1; p=reject;"/);
    assert.doesNotMatch(findings[0].remediation, /p=none/);
  });

  test('two records are critical', async () => {
    const { findings } = await run({ '_dmarc.example.com': { TXT: ['v=DMARC1; p=reject', 'v=DMARC1; p=none'] } });
    assert.deepEqual(findings.map((item) => [item.ruleId, item.severity]), [['MG-DMARC-002', 'critical']]);
  });

  test('p=none is high and the fix keeps the existing report address', async () => {
    const { findings } = await run(dmarcZone('v=DMARC1; p=none; rua=mailto:agg@example.com; fo=1'));
    assert.deepEqual(findings.map((item) => [item.ruleId, item.severity]), [['MG-DMARC-004', 'high']]);
    assert.match(findings[0].remediation, /"v=DMARC1; p=quarantine; rua=mailto:agg@example\.com; fo=1"/);
    assert.match(findings[0].remediation, /"v=DMARC1; p=reject; rua=mailto:agg@example\.com; fo=1"/);
  });

  test('p=none without rua also reports the missing report address', async () => {
    const { findings } = await run(dmarcZone('v=DMARC1; p=none'));
    assert.deepEqual(ruleIds(findings), ['MG-DMARC-004', 'MG-DMARC-008']);
  });

  test('p=quarantine is medium', async () => {
    const { findings } = await run(dmarcZone('v=DMARC1; p=quarantine; rua=mailto:agg@example.com'));
    assert.deepEqual(findings.map((item) => [item.ruleId, item.severity]), [['MG-DMARC-005', 'medium']]);
  });

  test('pct below 100 is flagged and the fix removes the tag', async () => {
    const { findings } = await run(dmarcZone('v=DMARC1; p=reject; pct=10; rua=mailto:agg@example.com'));
    assert.deepEqual(ruleIds(findings), ['MG-DMARC-006']);
    assert.match(findings[0].title, /only 10%/);
    assert.match(findings[0].remediation, /"v=DMARC1; p=reject; rua=mailto:agg@example\.com"/);
  });

  test('pct is not reported for p=none, where it has no effect', async () => {
    const { findings } = await run(dmarcZone('v=DMARC1; p=none; pct=10; rua=mailto:agg@example.com'));
    assert.deepEqual(ruleIds(findings), ['MG-DMARC-004']);
  });

  test('sp weaker than p is flagged', async () => {
    const { findings } = await run(dmarcZone('v=DMARC1; p=reject; sp=quarantine; rua=mailto:agg@example.com'));
    assert.deepEqual(ruleIds(findings), ['MG-DMARC-007']);
  });

  test('sp stronger than p is not flagged as weak', async () => {
    const { findings } = await run(dmarcZone('v=DMARC1; p=quarantine; sp=reject; rua=mailto:agg@example.com'));
    assert.deepEqual(ruleIds(findings), ['MG-DMARC-005']);
  });

  test('p=reject with rua is clean', async () => {
    const { findings } = await run(dmarcZone('v=DMARC1; p=reject; rua=mailto:agg@example.com'));
    assert.deepEqual(findings, []);
  });

  test('syntax errors are reported, critical when no policy survives', async () => {
    const broken = await run(dmarcZone('v=DMARC1; p=rejct'));
    assert.deepEqual(broken.findings.map((item) => [item.ruleId, item.severity]), [['MG-DMARC-003', 'critical'], ['MG-DMARC-008', 'low']]);
    const fallback = await run(dmarcZone('v=DMARC1; p=rejct; rua=mailto:agg@example.com'));
    assert.deepEqual(ruleIds(fallback.findings), ['MG-DMARC-003', 'MG-DMARC-004']);
    assert.equal(fallback.findings[0].severity, 'high');
  });
});

describe('external report destinations (RFC 7489 section 7.1)', () => {
  const record = 'v=DMARC1; p=reject; rua=mailto:agg@reports.example.net';

  test('an external destination without the authorization record is flagged', async () => {
    const { reportChecks, findings } = await run(dmarcZone(record));
    assert.deepEqual(reportChecks.map((check) => [check.name, check.authorized]), [['example.com._report._dmarc.reports.example.net', false]]);
    assert.deepEqual(ruleIds(findings), ['MG-DMARC-009']);
    assert.match(findings[0].remediation, /example\.com\._report\._dmarc\.reports\.example\.net\. IN TXT "v=DMARC1;"/);
  });

  test('an authorized external destination is clean', async () => {
    const { reportChecks, findings } = await run(dmarcZone(record, {
      'example.com._report._dmarc.reports.example.net': { TXT: ['v=DMARC1;'] },
    }));
    assert.equal(reportChecks[0].authorized, true);
    assert.deepEqual(findings, []);
  });

  test('destinations inside the same organization are not checked', async () => {
    const { reportChecks } = await run(dmarcZone('v=DMARC1; p=reject; rua=mailto:agg@reports.example.com'), 'mail.example.com');
    assert.deepEqual(reportChecks, []);
  });

  test('a failed authorization lookup is unknown, not a finding', async () => {
    const { reportChecks, findings } = await run(dmarcZone(record, {
      'example.com._report._dmarc.reports.example.net': { ERROR: 'timeout' },
    }));
    assert.equal(reportChecks[0].authorized, null);
    assert.deepEqual(findings, []);
  });
});
