import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createCrossCheckResolver, createStaticResolver } from '../src/doh.js';
import { COMMON_SELECTORS, dkimFindings, parseDkimKey, probeDkim } from '../src/dkim.js';
import { inspectMx, isNonPublicAddress, mxFindings, parseMx } from '../src/mx.js';

// Public halves of throwaway keys generated for this test suite. No private key exists anywhere.
const keys = JSON.parse(readFileSync(new URL('./fixtures/dkim-public-keys.json', import.meta.url), 'utf8'));
const resolverFor = (zone) => createCrossCheckResolver([createStaticResolver(zone)]);
const ruleIds = (findings) => findings.map((item) => item.ruleId).sort();

describe('parseDkimKey', () => {
  test('measures RSA key sizes from the published key', () => {
    assert.equal(parseDkimKey(`v=DKIM1; k=rsa; p=${keys.rsa2048}`).bits, 2048);
    assert.equal(parseDkimKey(`v=DKIM1; k=rsa; p=${keys.rsa1024}`).bits, 1024);
    assert.equal(parseDkimKey(`v=DKIM1; p=${keys.rsa512}`).bits, 512);
  });

  test('defaults to RSA when k is absent and v is optional', () => {
    const key = parseDkimKey(`p=${keys.rsa2048}`);
    assert.equal(key.keyType, 'rsa');
    assert.equal(key.bits, 2048);
  });

  test('accepts base64 that was split with whitespace', () => {
    const split = `${keys.rsa2048.slice(0, 100)} ${keys.rsa2048.slice(100)}`;
    assert.equal(parseDkimKey(`v=DKIM1; k=rsa; p=${split}`).bits, 2048);
  });

  test('recognizes Ed25519 keys', () => {
    const key = parseDkimKey(`v=DKIM1; k=ed25519; p=${keys.ed25519}`);
    assert.deepEqual([key.keyType, key.bits, key.errors], ['ed25519', 256, []]);
  });

  test('an empty p tag means the key is revoked', () => {
    assert.equal(parseDkimKey('v=DKIM1; p=').revoked, true);
  });

  test('reads the testing flag', () => {
    assert.equal(parseDkimKey(`v=DKIM1; t=y:s; p=${keys.rsa2048}`).testing, true);
    assert.equal(parseDkimKey(`v=DKIM1; t=s; p=${keys.rsa2048}`).testing, false);
  });

  test('reports keys that do not decode', () => {
    assert.match(parseDkimKey('v=DKIM1; p=!!!notbase64').errors[0], /not valid base64/);
    assert.match(parseDkimKey('v=DKIM1; k=rsa; p=AAAA').errors[0], /does not decode to an RSA public key/);
    assert.match(parseDkimKey('v=DKIM1; k=ed25519; p=AAAA').errors[0], /32 bytes/);
  });

  test('ignores TXT data that is not a DKIM key, such as a wildcard SPF answer', () => {
    assert.equal(parseDkimKey('v=spf1 -all'), null);
    assert.equal(parseDkimKey('v=DKIM2; p=abc'), null);
  });
});

describe('probeDkim', () => {
  test('finds keys at probed selectors and reports aliases', async () => {
    const probe = await probeDkim('example.com', resolverFor({
      'selector1._domainkey.example.com': { TXT: [`v=DKIM1; k=rsa; p=${keys.rsa2048}`], CNAME: ['selector1-example-com._domainkey.provider.example.net.'] },
      'custom._domainkey.example.com': { TXT: [`v=DKIM1; k=rsa; p=${keys.rsa1024}`] },
    }), { selectors: [...COMMON_SELECTORS, 'custom', 'CUSTOM'] });
    assert.deepEqual(probe.keys.map((key) => [key.selector, key.bits]), [['selector1', 2048], ['custom', 1024]]);
    assert.equal(probe.keys[0].alias, 'selector1-example-com._domainkey.provider.example.net');
    assert.equal(probe.probed.filter((selector) => selector === 'custom').length, 1, 'selectors are de-duplicated');
  });

  test('a wildcard TXT record does not produce false keys', async () => {
    const zone = {};
    for (const selector of COMMON_SELECTORS) zone[`${selector}._domainkey.example.com`] = { TXT: ['v=spf1 -all'] };
    const probe = await probeDkim('example.com', resolverFor(zone));
    assert.deepEqual(probe.keys, []);
  });
});

describe('dkimFindings', () => {
  const probeWith = (records) => probeDkim('example.com', resolverFor(
    Object.fromEntries(Object.entries(records).map(([selector, record]) => [`${selector}._domainkey.example.com`, { TXT: [record] }])),
  ), { selectors: Object.keys(records).length > 0 ? Object.keys(records) : ['default'] });

  test('no key found is informational and says the result is inconclusive', async () => {
    const findings = dkimFindings(await probeWith({}));
    assert.deepEqual(findings.map((item) => [item.ruleId, item.severity]), [['MG-DKIM-001', 'info']]);
    assert.match(findings[0].detail, /may still sign mail with a selector that was not probed/);
  });

  test('grades key sizes', async () => {
    const findings = dkimFindings(await probeWith({
      weak: `v=DKIM1; p=${keys.rsa512}`,
      legacy: `v=DKIM1; p=${keys.rsa1024}`,
      good: `v=DKIM1; p=${keys.rsa2048}`,
      modern: `v=DKIM1; k=ed25519; p=${keys.ed25519}`,
    }));
    assert.deepEqual(findings.map((item) => [item.ruleId, item.severity, item.location.name]), [
      ['MG-DKIM-002', 'high', 'weak._domainkey.example.com'],
      ['MG-DKIM-003', 'medium', 'legacy._domainkey.example.com'],
    ]);
  });

  test('flags testing mode, revoked and malformed keys', async () => {
    const findings = dkimFindings(await probeWith({
      testing: `v=DKIM1; t=y; p=${keys.rsa2048}`,
      retired: 'v=DKIM1; p=',
      broken: 'v=DKIM1; p=AAAA',
    }));
    assert.deepEqual(ruleIds(findings), ['MG-DKIM-004', 'MG-DKIM-005', 'MG-DKIM-006']);
  });
});

describe('parseMx and isNonPublicAddress', () => {
  test('parses preference and exchange', () => {
    assert.deepEqual(parseMx('10 Mail.Example.com.'), { preference: 10, exchange: 'mail.example.com' });
    assert.deepEqual(parseMx('0 .'), { preference: 0, exchange: '.' });
    assert.equal(parseMx('garbage'), null);
  });

  test('classifies private, loopback, link-local and CGNAT space as non-public', () => {
    for (const address of ['10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1', '127.0.0.1', '169.254.10.10', '100.64.0.1', '0.0.0.0', '::1', 'fd00::1', 'fe80::1']) {
      assert.equal(isNonPublicAddress(address), true, address);
    }
    for (const address of ['192.0.2.1', '172.32.0.1', '8.8.8.8', '100.63.255.255', '2001:db8::1', '2606:4700::1111']) {
      assert.equal(isNonPublicAddress(address), false, address);
    }
  });
});

describe('inspectMx and mxFindings', () => {
  const run = async (zone) => {
    const mx = await inspectMx('example.com', resolverFor(zone));
    return { mx, findings: mxFindings(mx) };
  };

  test('healthy MX set is clean and sorted by preference', async () => {
    const { mx, findings } = await run({
      'example.com': { MX: ['20 mx2.example.com.', '10 mx1.example.com.'] },
      'mx1.example.com': { A: ['192.0.2.1'] },
      'mx2.example.com': { AAAA: ['2001:db8::2'] },
    });
    assert.deepEqual(mx.hosts.map((host) => host.exchange), ['mx1.example.com', 'mx2.example.com']);
    assert.equal(mx.receivesMail, true);
    assert.deepEqual(findings, []);
  });

  test('no MX is informational', async () => {
    const { mx, findings } = await run({ 'example.com': { A: ['192.0.2.1'] } });
    assert.equal(mx.receivesMail, null);
    assert.deepEqual(findings.map((item) => [item.ruleId, item.severity]), [['MG-MX-006', 'info']]);
  });

  test('null MX marks the domain as not receiving mail', async () => {
    const { mx, findings } = await run({ 'example.com': { MX: ['0 .'] } });
    assert.equal(mx.nullMx, true);
    assert.equal(mx.receivesMail, false);
    assert.deepEqual(findings, []);
  });

  test('null MX mixed with real MX hosts is flagged', async () => {
    const { findings } = await run({
      'example.com': { MX: ['0 .', '10 mx1.example.com.'] },
      'mx1.example.com': { A: ['192.0.2.1'] },
    });
    assert.deepEqual(ruleIds(findings), ['MG-MX-004']);
  });

  test('an MX host with no address records is high', async () => {
    const { findings } = await run({ 'example.com': { MX: ['10 gone.example.net.'] } });
    assert.deepEqual(findings.map((item) => [item.ruleId, item.severity]), [['MG-MX-001', 'high']]);
  });

  test('an MX host that is a CNAME is flagged with the canonical name in the fix', async () => {
    const { findings } = await run({
      'example.com': { MX: ['10 mail.example.com.'] },
      'mail.example.com': { CNAME: ['real.example.net.'], A: ['192.0.2.1'] },
    });
    assert.deepEqual(ruleIds(findings), ['MG-MX-002']);
    assert.match(findings[0].remediation, /example\.com\. IN MX 10 real\.example\.net\./);
  });

  test('an MX that is an address literal is flagged', async () => {
    const { findings } = await run({ 'example.com': { MX: ['10 192.0.2.25'] } });
    assert.deepEqual(ruleIds(findings), ['MG-MX-003']);
    assert.match(findings[0].remediation, /mail\.example\.com\. IN A 192\.0\.2\.25/);
  });

  test('an MX host on a private address is flagged', async () => {
    const { findings } = await run({
      'example.com': { MX: ['10 mx.example.com.'] },
      'mx.example.com': { A: ['10.0.0.5'] },
    });
    assert.deepEqual(ruleIds(findings), ['MG-MX-005']);
    assert.deepEqual(findings[0].evidence, ['10.0.0.5']);
  });

  test('a failed MX lookup yields an error and no findings', async () => {
    const { mx, findings } = await run({ 'example.com': { ERROR: 'SERVFAIL' } });
    assert.equal(mx.error.error, 'static: SERVFAIL');
    assert.deepEqual(findings, []);
  });
});
