import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import {
  createCrossCheckResolver,
  createDohResolver,
  createStaticResolver,
  decodeTxt,
  normalizeAnswer,
  normalizeName,
} from '../src/doh.js';

function jsonResponse(body, status = 200) {
  return { ok: status >= 200 && status < 300, status, json: async () => body };
}

describe('decodeTxt', () => {
  test('returns unquoted data unchanged', () => {
    assert.equal(decodeTxt('v=spf1 -all'), 'v=spf1 -all');
  });

  test('strips quotes from a single character-string', () => {
    assert.equal(decodeTxt('"v=spf1 -all"'), 'v=spf1 -all');
  });

  test('joins multiple character-strings without a separator (RFC 7208 section 3.3)', () => {
    assert.equal(decodeTxt('"v=spf1 include:_spf.exa" "mple.net -all"'), 'v=spf1 include:_spf.example.net -all');
  });

  test('decodes escaped quotes, backslashes and decimal escapes', () => {
    assert.equal(decodeTxt('"say \\"hi\\" \\\\ \\065"'), 'say "hi" \\ A');
  });
});

describe('normalizeAnswer', () => {
  test('lower-cases MX exchanges and removes the root dot', () => {
    assert.equal(normalizeAnswer('MX', '10 Mail.Example.COM.'), '10 mail.example.com');
  });

  test('keeps the null MX exchange', () => {
    assert.equal(normalizeAnswer('MX', '0 .'), '0 .');
  });

  test('normalizeName handles the root and trailing dots', () => {
    assert.equal(normalizeName('Example.COM.'), 'example.com');
    assert.equal(normalizeName('.'), '.');
  });
});

describe('createDohResolver', () => {
  test('sends name and type and keeps only answers of the requested type', async () => {
    const calls = [];
    const resolver = createDohResolver({
      name: 'mock',
      url: 'https://doh.example/dns-query',
      fetchImpl: async (url, init) => {
        calls.push({ url: String(url), accept: init.headers.accept });
        return jsonResponse({
          Status: 0,
          AD: true,
          Answer: [
            { name: 'sel._domainkey.example.com.', type: 5, data: 'sel.provider.example.net.' },
            { name: 'sel.provider.example.net.', type: 16, data: '"v=DKIM1; p=abc"' },
          ],
        });
      },
    });
    const result = await resolver.query('SEL._domainkey.Example.com.', 'TXT');
    assert.equal(calls.length, 1);
    assert.match(calls[0].url, /name=sel\._domainkey\.example\.com&type=TXT$/);
    assert.equal(calls[0].accept, 'application/dns-json');
    assert.deepEqual(result.answers, ['v=DKIM1; p=abc']);
    assert.deepEqual(result.cnames, ['sel.provider.example.net']);
    assert.equal(result.rcode, 'NOERROR');
    assert.equal(result.authenticated, true);
    assert.equal(result.error, undefined);
  });

  test('NXDOMAIN is a clean negative answer, not an error', async () => {
    const resolver = createDohResolver({ name: 'mock', url: 'https://doh.example/q', fetchImpl: async () => jsonResponse({ Status: 3 }) });
    const result = await resolver.query('missing.example.com', 'TXT');
    assert.equal(result.rcode, 'NXDOMAIN');
    assert.deepEqual(result.answers, []);
    assert.equal(result.error, undefined);
  });

  test('SERVFAIL is reported as an error so it is never mistaken for "no record"', async () => {
    const resolver = createDohResolver({ name: 'mock', url: 'https://doh.example/q', fetchImpl: async () => jsonResponse({ Status: 2 }) });
    const result = await resolver.query('broken.example.com', 'TXT');
    assert.equal(result.error, 'SERVFAIL');
  });

  test('retries once after a transport failure', async () => {
    let attempts = 0;
    const resolver = createDohResolver({
      name: 'mock',
      url: 'https://doh.example/q',
      fetchImpl: async () => {
        attempts += 1;
        if (attempts === 1) throw new Error('socket hang up');
        return jsonResponse({ Status: 0, Answer: [{ type: 16, data: '"ok"' }] });
      },
    });
    const result = await resolver.query('example.com', 'TXT');
    assert.equal(attempts, 2);
    assert.deepEqual(result.answers, ['ok']);
  });

  test('gives up with an error result after the retries are used', async () => {
    const resolver = createDohResolver({
      name: 'mock',
      url: 'https://doh.example/q',
      retries: 1,
      fetchImpl: async () => jsonResponse({}, 503),
    });
    const result = await resolver.query('example.com', 'TXT');
    assert.equal(result.rcode, 'ERROR');
    assert.equal(result.error, 'HTTP 503');
  });

  test('rejects unsupported record types', async () => {
    const resolver = createDohResolver({ name: 'mock', url: 'https://doh.example/q', fetchImpl: async () => jsonResponse({ Status: 0 }) });
    await assert.rejects(() => resolver.query('example.com', 'ANY'), /Unsupported record type/);
  });
});

describe('createStaticResolver', () => {
  const resolver = createStaticResolver({
    'Example.com.': { TXT: ['"v=spf1 -all"'], MX: ['10 MX.example.com.'] },
    'broken.example.com': { ERROR: 'SERVFAIL' },
  });

  test('answers from the table with normalized data', async () => {
    assert.deepEqual((await resolver.query('example.com', 'TXT')).answers, ['v=spf1 -all']);
    assert.deepEqual((await resolver.query('EXAMPLE.COM', 'MX')).answers, ['10 mx.example.com']);
  });

  test('distinguishes NODATA from NXDOMAIN', async () => {
    assert.equal((await resolver.query('example.com', 'AAAA')).rcode, 'NOERROR');
    assert.equal((await resolver.query('nope.example.com', 'TXT')).rcode, 'NXDOMAIN');
  });

  test('can simulate a failing name', async () => {
    assert.equal((await resolver.query('broken.example.com', 'TXT')).error, 'SERVFAIL');
  });
});

describe('createCrossCheckResolver', () => {
  test('agreeing resolvers produce no divergence', async () => {
    const zone = { 'example.com': { TXT: ['v=spf1 -all'] } };
    const resolver = createCrossCheckResolver([
      createStaticResolver(zone, { name: 'one' }),
      createStaticResolver(zone, { name: 'two' }),
    ]);
    const result = await resolver.query('example.com', 'TXT');
    assert.equal(result.divergent, false);
    assert.deepEqual(resolver.divergences, []);
    assert.deepEqual(resolver.resolverNames, ['one', 'two']);
  });

  test('answer order does not count as divergence', async () => {
    const resolver = createCrossCheckResolver([
      createStaticResolver({ 'example.com': { TXT: ['a', 'b'] } }, { name: 'one' }),
      createStaticResolver({ 'example.com': { TXT: ['b', 'a'] } }, { name: 'two' }),
    ]);
    assert.equal((await resolver.query('example.com', 'TXT')).divergent, false);
  });

  test('different TXT content is flagged with both answers kept as evidence', async () => {
    const resolver = createCrossCheckResolver([
      createStaticResolver({ '_dmarc.example.com': { TXT: ['v=DMARC1; p=reject'] } }, { name: 'one' }),
      createStaticResolver({ '_dmarc.example.com': { TXT: ['v=DMARC1; p=none'] } }, { name: 'two' }),
    ]);
    const result = await resolver.query('_dmarc.example.com', 'TXT');
    assert.equal(result.divergent, true);
    assert.equal(resolver.divergences.length, 1);
    assert.deepEqual(resolver.divergences[0].answers.map((entry) => entry.resolver), ['one', 'two']);
    assert.deepEqual(result.answers, ['v=DMARC1; p=reject'], 'the first healthy resolver is used for evaluation');
  });

  test('a record that exists on only one resolver is flagged', async () => {
    const resolver = createCrossCheckResolver([
      createStaticResolver({ 'example.com': { TXT: ['v=spf1 -all'] } }, { name: 'one' }),
      createStaticResolver({}, { name: 'two' }),
    ]);
    assert.equal((await resolver.query('example.com', 'TXT')).divergent, true);
  });

  test('address records compare by presence only, since geo DNS returns different addresses', async () => {
    const resolver = createCrossCheckResolver([
      createStaticResolver({ 'mail.example.com': { A: ['192.0.2.1'] } }, { name: 'one' }),
      createStaticResolver({ 'mail.example.com': { A: ['198.51.100.7'] } }, { name: 'two' }),
    ]);
    assert.equal((await resolver.query('mail.example.com', 'A')).divergent, false);
  });

  test('address records still diverge when one resolver has none', async () => {
    const resolver = createCrossCheckResolver([
      createStaticResolver({ 'mail.example.com': { A: ['192.0.2.1'] } }, { name: 'one' }),
      createStaticResolver({ 'mail.example.com': {} }, { name: 'two' }),
    ]);
    assert.equal((await resolver.query('mail.example.com', 'A')).divergent, true);
  });

  test('one failing resolver degrades the result without inventing a divergence', async () => {
    const resolver = createCrossCheckResolver([
      createStaticResolver({ 'example.com': { ERROR: 'timeout' } }, { name: 'one' }),
      createStaticResolver({ 'example.com': { TXT: ['v=spf1 -all'] } }, { name: 'two' }),
    ]);
    const result = await resolver.query('example.com', 'TXT');
    assert.equal(result.error, undefined);
    assert.equal(result.degraded, true);
    assert.equal(result.divergent, false);
    assert.deepEqual(result.answers, ['v=spf1 -all']);
    assert.equal(resolver.failures.length, 1);
  });

  test('when every resolver fails the result carries an error', async () => {
    const zone = { 'example.com': { ERROR: 'timeout' } };
    const resolver = createCrossCheckResolver([
      createStaticResolver(zone, { name: 'one' }),
      createStaticResolver(zone, { name: 'two' }),
    ]);
    const result = await resolver.query('example.com', 'TXT');
    assert.match(result.error, /one: timeout; two: timeout/);
  });

  test('repeated questions are answered from cache', async () => {
    let upstream = 0;
    const counting = {
      name: 'counting',
      async query(name, type) {
        upstream += 1;
        return { resolver: 'counting', name, type, rcode: 'NOERROR', answers: ['x'], cnames: [] };
      },
    };
    const resolver = createCrossCheckResolver([counting]);
    await resolver.query('example.com', 'TXT');
    await resolver.query('EXAMPLE.com.', 'TXT');
    await resolver.query('example.com', 'MX');
    assert.equal(upstream, 2);
    assert.equal(resolver.stats.queries, 2);
  });

  test('requires at least one resolver', () => {
    assert.throws(() => createCrossCheckResolver([]), /At least one resolver/);
  });
});
