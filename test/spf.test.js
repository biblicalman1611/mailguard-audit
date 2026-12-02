import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { createCrossCheckResolver, createStaticResolver } from '../src/doh.js';
import { evaluateSpf, isSpfRecord, parseSpf, renderSpfTree, spfFindings } from '../src/spf.js';

const resolverFor = (zone) => createCrossCheckResolver([createStaticResolver(zone)]);
const ruleIds = (findings) => findings.map((item) => item.ruleId).sort();

async function run(zone, domain = 'example.com', context = {}) {
  const evaluation = await evaluateSpf(domain, resolverFor(zone));
  return { evaluation, findings: spfFindings(evaluation, context) };
}

describe('isSpfRecord', () => {
  test('matches the version tag followed by a space or end of record', () => {
    assert.equal(isSpfRecord('v=spf1 -all'), true);
    assert.equal(isSpfRecord('V=SPF1'), true);
    assert.equal(isSpfRecord('v=spf10 -all'), false);
    assert.equal(isSpfRecord('spf2.0/pra -all'), false);
    assert.equal(isSpfRecord('google-site-verification=abc'), false);
  });
});

describe('parseSpf', () => {
  test('parses qualifiers, mechanisms and arguments', () => {
    const parsed = parseSpf('v=spf1 +mx a:mail.example.com/28 ip4:192.0.2.0/24 ip6:2001:db8::/32 ~include:_spf.example.net -all');
    assert.equal(parsed.valid, true);
    assert.deepEqual(parsed.terms.map((term) => [term.qualifier, term.name, term.value]), [
      ['+', 'mx', null],
      ['+', 'a', 'mail.example.com'],
      ['+', 'ip4', '192.0.2.0'],
      ['+', 'ip6', '2001:db8::'],
      ['~', 'include', '_spf.example.net'],
      ['-', 'all', null],
    ]);
    assert.equal(parsed.terms[1].cidr4, 28);
    assert.equal(parsed.terms[2].cidr4, 24);
    assert.equal(parsed.terms[3].cidr6, 32);
  });

  test('parses dual CIDR lengths on a and mx', () => {
    const parsed = parseSpf('v=spf1 a/24//64 mx:example.net/28//56 -all');
    assert.equal(parsed.valid, true);
    assert.deepEqual([parsed.terms[0].value, parsed.terms[0].cidr4, parsed.terms[0].cidr6], [null, 24, 64]);
    assert.deepEqual([parsed.terms[1].value, parsed.terms[1].cidr4, parsed.terms[1].cidr6], ['example.net', 28, 56]);
  });

  test('parses modifiers and mechanism names case-insensitively', () => {
    const parsed = parseSpf('v=spf1 INCLUDE:_spf.example.net redirect=_spf.example.org exp=explain.example.org custom=1');
    assert.equal(parsed.valid, true);
    assert.equal(parsed.terms[0].name, 'include');
    assert.deepEqual(parsed.terms.slice(1).map((term) => [term.kind, term.name]), [
      ['modifier', 'redirect'], ['modifier', 'exp'], ['modifier', 'custom'],
    ]);
  });

  test('tolerates repeated spaces between terms', () => {
    assert.equal(parseSpf('v=spf1   mx    -all').terms.length, 2);
  });

  for (const [record, pattern] of [
    ['v=spf1 ip4:300.1.1.1 -all', /invalid IPv4 address/],
    ['v=spf1 ip4:192.0.2.0/33 -all', /invalid IPv4 prefix length/],
    ['v=spf1 ip6:not-an-address -all', /invalid IPv6 address/],
    ['v=spf1 ip6:2001:db8::/129 -all', /invalid IPv6 prefix length/],
    ['v=spf1 include: -all', /include requires a domain/],
    ['v=spf1 include -all', /include requires a domain/],
    ['v=spf1 all:example.com', /all takes no argument/],
    ['v=spf1 mailgun.org -all', /unknown mechanism/],
    ['v=spf1 ipv4:192.0.2.1 -all', /unknown mechanism/],
    ['v=spf1 a:/24 -all', /requires a domain after the colon/],
    ['v=spf1 redirect=a.example redirect=b.example', /appears more than once/],
    ['v=spf1 redirect=', /requires a domain/],
  ]) {
    test(`rejects ${record}`, () => {
      const parsed = parseSpf(record);
      assert.equal(parsed.valid, false);
      assert.match(parsed.errors.join('; '), pattern);
    });
  }

  test('refuses text that is not an SPF record', () => {
    assert.equal(parseSpf('hello world').valid, false);
  });
});

describe('evaluateSpf: terminal policy', () => {
  test('-all with no lookups is clean', async () => {
    const { evaluation, findings } = await run({ 'example.com': { TXT: ['v=spf1 ip4:192.0.2.0/24 -all'] } });
    assert.equal(evaluation.found, true);
    assert.equal(evaluation.lookups, 0);
    assert.deepEqual(evaluation.terminal, { qualifier: '-', result: 'fail', source: 'all' });
    assert.deepEqual(findings, []);
  });

  test('+all is critical', async () => {
    const { findings } = await run({ 'example.com': { TXT: ['v=spf1 mx +all'], MX: ['10 mx.example.com'] } });
    assert.deepEqual(ruleIds(findings), ['MG-SPF-004']);
    assert.equal(findings[0].severity, 'critical');
    assert.match(findings[0].remediation, /example\.com\. IN TXT "v=spf1 mx -all"/);
  });

  test('a bare "all" defaults to the + qualifier and is critical', async () => {
    const { findings } = await run({ 'example.com': { TXT: ['v=spf1 all'] } });
    assert.deepEqual(ruleIds(findings), ['MG-SPF-004']);
  });

  test('?all is high', async () => {
    const { findings } = await run({ 'example.com': { TXT: ['v=spf1 ip4:192.0.2.1 ?all'] } });
    assert.deepEqual(ruleIds(findings), ['MG-SPF-005']);
    assert.equal(findings[0].severity, 'high');
  });

  test('a record with no all and no redirect defaults to neutral', async () => {
    const { evaluation, findings } = await run({ 'example.com': { TXT: ['v=spf1 ip4:192.0.2.1'] } });
    assert.deepEqual(evaluation.terminal, { qualifier: '?', result: 'neutral', source: 'default' });
    assert.deepEqual(ruleIds(findings), ['MG-SPF-005']);
    assert.match(findings[0].title, /no terminating all/);
  });

  test('~all is low without DMARC enforcement and informational with it', async () => {
    const zone = { 'example.com': { TXT: ['v=spf1 ip4:192.0.2.1 ~all'] } };
    const without = await run(zone, 'example.com', { dmarcEnforced: false });
    assert.deepEqual(without.findings.map((item) => [item.ruleId, item.severity]), [['MG-SPF-006', 'low']]);
    const withDmarc = await run(zone, 'example.com', { dmarcEnforced: true });
    assert.deepEqual(withDmarc.findings.map((item) => [item.ruleId, item.severity]), [['MG-SPF-006', 'info']]);
  });
});

describe('evaluateSpf: record discovery', () => {
  test('missing record is high, or medium when DMARC already enforces', async () => {
    const zone = { 'example.com': { TXT: ['unrelated=1'] } };
    const plain = await run(zone);
    assert.equal(plain.evaluation.found, false);
    assert.deepEqual(plain.findings.map((item) => [item.ruleId, item.severity]), [['MG-SPF-001', 'high']]);
    const enforced = await run(zone, 'example.com', { dmarcEnforced: true });
    assert.equal(enforced.findings[0].severity, 'medium');
  });

  test('missing record on a domain with null MX recommends a deny-all record', async () => {
    const { findings } = await run({ 'example.com': {} }, 'example.com', { receivesMail: false });
    assert.match(findings[0].remediation, /example\.com\. IN TXT "v=spf1 -all"/);
    assert.doesNotMatch(findings[0].remediation, /include:/);
  });

  test('two SPF records are a permerror', async () => {
    const { evaluation, findings } = await run({ 'example.com': { TXT: ['v=spf1 -all', 'v=spf1 mx -all'] } });
    assert.equal(evaluation.status, 'multiple');
    assert.deepEqual(ruleIds(findings), ['MG-SPF-002']);
    assert.equal(findings[0].evidence.length, 2);
  });

  test('a failed lookup produces no SPF verdict at all', async () => {
    const { evaluation, findings } = await run({ 'example.com': { ERROR: 'SERVFAIL' } });
    assert.equal(evaluation.status, 'error');
    assert.deepEqual(findings, []);
    assert.equal(evaluation.observations.lookupErrors.length, 1);
  });
});

describe('evaluateSpf: DNS lookup accounting (RFC 7208 section 4.6.4)', () => {
  const leaf = (n) => ({ [`s${n}.example.net`]: { TXT: ['v=spf1 ip4:192.0.2.1 -all'] } });

  function zoneWithIncludes(count) {
    const zone = {};
    const terms = [];
    for (let i = 1; i <= count; i += 1) {
      Object.assign(zone, leaf(i));
      terms.push(`include:s${i}.example.net`);
    }
    zone['example.com'] = { TXT: [`v=spf1 ${terms.join(' ')} -all`] };
    return zone;
  }

  test('counts include, a, mx, ptr, exists and redirect, but not ip4, ip6 or all', async () => {
    const { evaluation } = await run({
      'example.com': {
        TXT: ['v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 a mx ptr exists:%{i}.rbl.example.net include:s1.example.net redirect=other.example.org'],
        A: ['192.0.2.1'],
        MX: ['10 mx.example.com'],
      },
      'other.example.org': { TXT: ['v=spf1 -all'] },
      ...leaf(1),
    });
    assert.equal(evaluation.lookups, 6);
  });

  test('8 lookups is fine', async () => {
    const { evaluation, findings } = await run(zoneWithIncludes(8));
    assert.equal(evaluation.lookups, 8);
    assert.deepEqual(findings, []);
  });

  test('9 lookups warns about headroom', async () => {
    const { findings } = await run(zoneWithIncludes(9));
    assert.deepEqual(ruleIds(findings), ['MG-SPF-008']);
  });

  test('exactly 10 lookups is still valid but warned', async () => {
    const { evaluation, findings } = await run(zoneWithIncludes(10));
    assert.equal(evaluation.lookups, 10);
    assert.deepEqual(ruleIds(findings), ['MG-SPF-008']);
  });

  test('11 lookups overflows the limit', async () => {
    const { evaluation, findings } = await run(zoneWithIncludes(11));
    assert.equal(evaluation.lookups, 11);
    assert.deepEqual(ruleIds(findings), ['MG-SPF-007']);
    assert.equal(findings[0].severity, 'high');
    assert.match(findings[0].title, /11 DNS lookups \(limit is 10\)/);
  });

  test('nested includes are counted through the whole chain', async () => {
    const { evaluation, findings } = await run({
      'example.com': { TXT: ['v=spf1 include:a.example.net include:b.example.net -all'] },
      'a.example.net': { TXT: ['v=spf1 include:a1.example.net include:a2.example.net include:a3.example.net -all'] },
      'a1.example.net': { TXT: ['v=spf1 include:a1x.example.net -all'] },
      'a1x.example.net': { TXT: ['v=spf1 ip4:192.0.2.1 -all'] },
      'a2.example.net': { TXT: ['v=spf1 ip4:192.0.2.2 -all'] },
      'a3.example.net': { TXT: ['v=spf1 ip4:192.0.2.3 -all'] },
      'b.example.net': { TXT: ['v=spf1 mx a include:b1.example.net include:b2.example.net -all'], MX: ['10 mx.b.example.net'], A: ['192.0.2.9'] },
      'b1.example.net': { TXT: ['v=spf1 ip4:192.0.2.4 -all'] },
      'b2.example.net': { TXT: ['v=spf1 ip4:192.0.2.5 -all'] },
    });
    // example.com: 2 includes. a.example.net: 3 includes plus 1 nested. b.example.net: mx, a and 2 includes.
    assert.equal(evaluation.lookups, 10);
    assert.equal(evaluation.tree.children[0].totalLookups, 4);
    assert.equal(evaluation.tree.children[1].totalLookups, 4);
    assert.deepEqual(ruleIds(findings), ['MG-SPF-008']);
  });

  test('the overflow finding names the heaviest includes', async () => {
    const zone = zoneWithIncludes(9);
    zone['s1.example.net'] = { TXT: ['v=spf1 include:deep1.example.net include:deep2.example.net -all'] };
    zone['deep1.example.net'] = { TXT: ['v=spf1 ip4:192.0.2.1 -all'] };
    zone['deep2.example.net'] = { TXT: ['v=spf1 ip4:192.0.2.2 -all'] };
    const { findings } = await run(zone);
    assert.deepEqual(ruleIds(findings), ['MG-SPF-007']);
    assert.match(findings[0].remediation, /Largest contributors: s1\.example\.net \(3\)/);
  });

  test('terms after all are not counted and are reported as unreachable', async () => {
    const { evaluation, findings } = await run({
      'example.com': { TXT: ['v=spf1 -all include:s1.example.net'] },
      ...leaf(1),
    });
    assert.equal(evaluation.lookups, 0);
    assert.deepEqual(ruleIds(findings), ['MG-SPF-014']);
  });
});

describe('evaluateSpf: include chain defects', () => {
  test('a circular include chain is detected and does not recurse forever', async () => {
    const { evaluation, findings } = await run({
      'example.com': { TXT: ['v=spf1 include:a.example.net -all'] },
      'a.example.net': { TXT: ['v=spf1 include:b.example.net -all'] },
      'b.example.net': { TXT: ['v=spf1 include:example.com -all'] },
    });
    assert.equal(evaluation.lookups, 3);
    assert.ok(ruleIds(findings).includes('MG-SPF-010'));
    const loop = findings.find((item) => item.ruleId === 'MG-SPF-010');
    assert.equal(loop.evidence, 'example.com -> a.example.net -> b.example.net -> example.com');
    assert.match(loop.remediation, /removing the reference to example\.com from b\.example\.net/);
  });

  test('a record that includes itself is detected', async () => {
    const { findings } = await run({ 'example.com': { TXT: ['v=spf1 include:example.com -all'] } });
    assert.ok(ruleIds(findings).includes('MG-SPF-010'));
  });

  test('a redirect loop is detected', async () => {
    const { findings } = await run({
      'example.com': { TXT: ['v=spf1 redirect=a.example.net'] },
      'a.example.net': { TXT: ['v=spf1 redirect=example.com'] },
    });
    assert.ok(ruleIds(findings).includes('MG-SPF-010'));
  });

  test('the same include used twice is not a loop but is counted twice', async () => {
    const { evaluation, findings } = await run({
      'example.com': { TXT: ['v=spf1 include:s.example.net include:s.example.net -all'] },
      's.example.net': { TXT: ['v=spf1 ip4:192.0.2.1 -all'] },
    });
    assert.equal(evaluation.lookups, 2);
    assert.deepEqual(findings, []);
  });

  test('an include whose target does not exist is flagged and counts as a void lookup', async () => {
    const { evaluation, findings } = await run({ 'example.com': { TXT: ['v=spf1 include:gone.example.net -all'] } });
    assert.equal(evaluation.voidLookups, 1);
    assert.deepEqual(ruleIds(findings), ['MG-SPF-011']);
    assert.equal(findings[0].severity, 'high');
  });

  test('an include whose target has TXT data but no SPF is flagged without a void lookup', async () => {
    const { evaluation, findings } = await run({
      'example.com': { TXT: ['v=spf1 include:other.example.net -all'] },
      'other.example.net': { TXT: ['some-verification=1'] },
    });
    assert.equal(evaluation.voidLookups, 0);
    assert.deepEqual(ruleIds(findings), ['MG-SPF-011']);
  });

  test('more than two void lookups is flagged', async () => {
    const { evaluation, findings } = await run({
      'example.com': { TXT: ['v=spf1 a:gone1.example.net a:gone2.example.net mx:gone3.example.net -all'] },
    });
    assert.equal(evaluation.voidLookups, 3);
    assert.deepEqual(ruleIds(findings), ['MG-SPF-009']);
    assert.equal(findings[0].evidence.length, 3);
  });

  test('two void lookups stays within the limit', async () => {
    const { findings } = await run({
      'example.com': { TXT: ['v=spf1 a:gone1.example.net a:gone2.example.net -all'] },
    });
    assert.deepEqual(findings, []);
  });

  test('an a mechanism with only an AAAA record is not void', async () => {
    const { evaluation } = await run({
      'example.com': { TXT: ['v=spf1 a:v6only.example.net -all'] },
      'v6only.example.net': { AAAA: ['2001:db8::1'] },
    });
    assert.equal(evaluation.voidLookups, 0);
  });

  test('an include that resolves to +all is critical even when the parent ends in -all', async () => {
    const { findings } = await run({
      'example.com': { TXT: ['v=spf1 include:open.example.net -all'] },
      'open.example.net': { TXT: ['v=spf1 +all'] },
    });
    assert.deepEqual(findings.map((item) => [item.ruleId, item.severity]), [['MG-SPF-004', 'critical']]);
    assert.match(findings[0].title, /include:open\.example\.net resolves to \+all/);
  });

  test('an included record with several SPF records is flagged at the target', async () => {
    const { findings } = await run({
      'example.com': { TXT: ['v=spf1 include:dup.example.net -all'] },
      'dup.example.net': { TXT: ['v=spf1 -all', 'v=spf1 ~all'] },
    });
    assert.deepEqual(ruleIds(findings), ['MG-SPF-002']);
    assert.equal(findings[0].location.name, 'dup.example.net');
  });
});

describe('evaluateSpf: redirect', () => {
  test('the terminal policy comes from the redirect target', async () => {
    const { evaluation, findings } = await run({
      'example.com': { TXT: ['v=spf1 redirect=_spf.example.net'] },
      '_spf.example.net': { TXT: ['v=spf1 ip4:192.0.2.0/24 -all'] },
    });
    assert.equal(evaluation.lookups, 1);
    assert.deepEqual(evaluation.terminal, { qualifier: '-', result: 'fail', source: 'redirect=_spf.example.net' });
    assert.deepEqual(findings, []);
  });

  test('a weak policy behind a redirect is attributed to the target record', async () => {
    const { findings } = await run({
      'example.com': { TXT: ['v=spf1 redirect=_spf.example.net'] },
      '_spf.example.net': { TXT: ['v=spf1 ?all'] },
    });
    assert.deepEqual(ruleIds(findings), ['MG-SPF-005']);
    assert.match(findings[0].remediation, /inherited through redirect=_spf\.example\.net/);
  });

  test('redirect is ignored and reported when the record also has all', async () => {
    const { evaluation, findings } = await run({
      'example.com': { TXT: ['v=spf1 -all redirect=_spf.example.net'] },
      '_spf.example.net': { TXT: ['v=spf1 +all'] },
    });
    assert.equal(evaluation.lookups, 0);
    assert.equal(evaluation.terminal.qualifier, '-');
    assert.deepEqual(ruleIds(findings), ['MG-SPF-014']);
  });

  test('a redirect to a domain without SPF is flagged', async () => {
    const { findings } = await run({ 'example.com': { TXT: ['v=spf1 redirect=gone.example.net'] } });
    assert.ok(ruleIds(findings).includes('MG-SPF-011'));
  });
});

describe('evaluateSpf: hygiene', () => {
  test('ptr is flagged', async () => {
    const { findings } = await run({ 'example.com': { TXT: ['v=spf1 ptr -all'] } });
    assert.deepEqual(ruleIds(findings), ['MG-SPF-012']);
  });

  test('very wide address ranges are flagged', async () => {
    const { findings } = await run({ 'example.com': { TXT: ['v=spf1 ip4:10.0.0.0/8 ip4:192.0.2.0/24 ip6:2001:db8::/16 -all'] } });
    assert.deepEqual(ruleIds(findings), ['MG-SPF-013']);
    assert.equal(findings[0].evidence.length, 2);
  });

  test('syntax errors are flagged with the offending term', async () => {
    const { findings } = await run({ 'example.com': { TXT: ['v=spf1 ip4:192.0.2.999 -all'] } });
    assert.deepEqual(ruleIds(findings), ['MG-SPF-003']);
    assert.match(findings[0].evidence[0], /ip4:192\.0\.2\.999/);
  });

  test('macros are counted but never expanded or queried', async () => {
    const asked = [];
    const base = createStaticResolver({ 'example.com': { TXT: ['v=spf1 exists:%{ir}.%{v}.spf.example.net include:%{d}.spf.example.net -all'] } });
    const spy = { name: 'spy', query: (name, type) => { asked.push(`${type} ${name}`); return base.query(name, type); } };
    const evaluation = await evaluateSpf('example.com', createCrossCheckResolver([spy]));
    assert.equal(evaluation.lookups, 2);
    assert.deepEqual(asked, ['TXT example.com']);
  });

  test('a very large record is flagged', async () => {
    const ranges = Array.from({ length: 30 }, (_, i) => `ip4:198.51.100.${i}/32`).join(' ');
    const { findings } = await run({ 'example.com': { TXT: [`v=spf1 ${ranges} -all`] } });
    assert.deepEqual(ruleIds(findings), ['MG-SPF-015']);
  });

  test('a hostile chain cannot trigger unbounded lookups', async () => {
    const zone = {};
    for (let i = 0; i < 200; i += 1) {
      zone[`n${i}.example.net`] = { TXT: [`v=spf1 include:n${i + 1}.example.net include:m${i}.example.net -all`] };
      zone[`m${i}.example.net`] = { TXT: ['v=spf1 a mx -all'] };
    }
    zone['example.com'] = { TXT: ['v=spf1 include:n0.example.net -all'] };
    const resolver = resolverFor(zone);
    const evaluation = await evaluateSpf('example.com', resolver);
    assert.ok(evaluation.lookups > 10);
    assert.ok(resolver.stats.queries < 200, `made ${resolver.stats.queries} queries`);
    assert.equal(evaluation.observations.truncated, true);
  });
});

describe('renderSpfTree', () => {
  test('draws the lookup chain in evaluation order', async () => {
    const { evaluation } = await run({
      'example.com': { TXT: ['v=spf1 mx include:_spf.example.net include:gone.example.net ~all'], MX: ['10 mx.example.com'] },
      '_spf.example.net': { TXT: ['v=spf1 include:_netblocks.example.net -all'] },
      '_netblocks.example.net': { TXT: ['v=spf1 ip4:192.0.2.0/24 -all'] },
    });
    assert.equal(renderSpfTree(evaluation.tree), [
      'example.com  [total 4 lookups, ~all]',
      '|-- mx  [1 lookup]',
      '|-- include:_spf.example.net  [2 lookups, -all]',
      '|   `-- include:_netblocks.example.net  [1 lookup, -all]',
      '`-- include:gone.example.net  [NO SPF RECORD]',
    ].join('\n'));
  });
});
