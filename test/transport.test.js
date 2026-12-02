import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { createCrossCheckResolver, createStaticResolver } from '../src/doh.js';
import {
  createHttpGet,
  createStaticHttpGet,
  inspectMtaSts,
  inspectTlsRpt,
  mtaStsFindings,
  mxMatchesPattern,
  parseMtaStsPolicy,
  tlsRptFindings,
} from '../src/transport.js';

const resolverFor = (zone) => createCrossCheckResolver([createStaticResolver(zone)]);
const ruleIds = (findings) => findings.map((item) => item.ruleId).sort();
const POLICY_URL = 'https://mta-sts.example.com/.well-known/mta-sts.txt';
const mxHosts = (...names) => ({ hosts: names.map((exchange, index) => ({ exchange, preference: (index + 1) * 10 })) });

async function runSts({ txt, policy, mx = mxHosts('mx1.example.com') }) {
  const zone = txt === undefined ? {} : { '_mta-sts.example.com': { TXT: Array.isArray(txt) ? txt : [txt] } };
  const httpGet = createStaticHttpGet(policy === undefined ? {} : { [POLICY_URL]: policy });
  const sts = await inspectMtaSts('example.com', resolverFor(zone), httpGet);
  return { sts, findings: mtaStsFindings(sts, mx) };
}

const policyText = ({ mode = 'enforce', mx = ['mx1.example.com'], maxAge = 604800 } = {}) =>
  `version: STSv1\r\nmode: ${mode}\r\n${mx.map((host) => `mx: ${host}\r\n`).join('')}max_age: ${maxAge}\r\n`;

describe('parseMtaStsPolicy', () => {
  test('parses a policy with CRLF line endings', () => {
    const policy = parseMtaStsPolicy(policyText({ mx: ['mx1.example.com', '*.example.net'] }));
    assert.deepEqual(policy, { version: 'STSv1', mode: 'enforce', mx: ['mx1.example.com', '*.example.net'], maxAge: 604800, errors: [] });
  });

  test('reports missing and invalid keys', () => {
    const policy = parseMtaStsPolicy('version: STSv2\nmode: strict\nmax_age: soon\nnot a pair\n');
    assert.deepEqual(policy.errors, [
      'max_age "soon" is not an integer',
      '"not a pair" is not a key: value line',
      'version must be STSv1',
      'mode must be enforce, testing or none',
      'max_age is required',
      'at least one mx entry is required',
    ]);
  });

  test('mode none needs no mx line', () => {
    assert.deepEqual(parseMtaStsPolicy('version: STSv1\nmode: none\nmax_age: 86400\n').errors, []);
  });
});

describe('mxMatchesPattern (RFC 8461 section 4.1)', () => {
  test('exact names match case-insensitively', () => {
    assert.equal(mxMatchesPattern('MX1.example.com.', 'mx1.example.com'), true);
    assert.equal(mxMatchesPattern('mx2.example.com', 'mx1.example.com'), false);
  });

  test('a wildcard matches exactly one left-most label', () => {
    assert.equal(mxMatchesPattern('mx1.example.com', '*.example.com'), true);
    assert.equal(mxMatchesPattern('a.b.example.com', '*.example.com'), false);
    assert.equal(mxMatchesPattern('example.com', '*.example.com'), false);
    assert.equal(mxMatchesPattern('mx1.badexample.com', '*.example.com'), false);
  });
});

describe('MTA-STS findings', () => {
  test('no record is low and the fix lists the real MX hosts', async () => {
    const { findings } = await runSts({ mx: mxHosts('mx1.example.com', 'mx2.example.com') });
    assert.deepEqual(findings.map((item) => [item.ruleId, item.severity]), [['MG-STS-001', 'low']]);
    assert.match(findings[0].remediation, /mx: mx1\.example\.com\n {2}mx: mx2\.example\.com/);
  });

  test('a complete enforce policy is clean', async () => {
    const { sts, findings } = await runSts({ txt: 'v=STSv1; id=20260101', policy: policyText() });
    assert.equal(sts.id, '20260101');
    assert.deepEqual(findings, []);
  });

  test('record present but policy file missing is medium', async () => {
    const { findings } = await runSts({ txt: 'v=STSv1; id=1' });
    assert.deepEqual(findings.map((item) => [item.ruleId, item.severity]), [['MG-STS-002', 'medium']]);
    assert.match(findings[0].detail, /answered HTTP 404/);
  });

  test('a redirect is not followed and counts as unavailable', async () => {
    const { findings } = await runSts({ txt: 'v=STSv1; id=1', policy: { status: 301, body: '' } });
    assert.match(findings[0].detail, /answered HTTP 301/);
  });

  test('a TLS or network failure is reported with its cause', async () => {
    const { findings } = await runSts({ txt: 'v=STSv1; id=1', policy: { error: 'certificate has expired' } });
    assert.match(findings[0].detail, /failed \(certificate has expired\)/);
  });

  test('an unparseable policy file is medium', async () => {
    const { findings } = await runSts({ txt: 'v=STSv1; id=1', policy: '<html>Not found</html>' });
    assert.deepEqual(ruleIds(findings), ['MG-STS-002']);
    assert.match(findings[0].title, /invalid/);
  });

  test('testing mode is low', async () => {
    const { findings } = await runSts({ txt: 'v=STSv1; id=1', policy: policyText({ mode: 'testing' }) });
    assert.deepEqual(ruleIds(findings), ['MG-STS-003']);
  });

  test('an MX host outside an enforce policy is high', async () => {
    const { findings } = await runSts({
      txt: 'v=STSv1; id=1',
      policy: policyText({ mx: ['*.example.com'] }),
      mx: mxHosts('mx1.example.com', 'backup.example.net'),
    });
    assert.deepEqual(findings.map((item) => [item.ruleId, item.severity]), [['MG-STS-004', 'high']]);
    assert.match(findings[0].remediation, /mx: backup\.example\.net/);
    assert.doesNotMatch(findings[0].remediation, /mx1\.example\.com/);
  });

  test('the same mismatch in testing mode is medium', async () => {
    const { findings } = await runSts({
      txt: 'v=STSv1; id=1',
      policy: policyText({ mode: 'testing' }),
      mx: mxHosts('other.example.net'),
    });
    assert.deepEqual(findings.map((item) => [item.ruleId, item.severity]), [['MG-STS-003', 'low'], ['MG-STS-004', 'medium']]);
  });

  test('a short max_age in enforce mode is low', async () => {
    const { findings } = await runSts({ txt: 'v=STSv1; id=1', policy: policyText({ maxAge: 3600 }) });
    assert.deepEqual(ruleIds(findings), ['MG-STS-005']);
  });

  test('two records, or a record without id, are malformed', async () => {
    const two = await runSts({ txt: ['v=STSv1; id=1', 'v=STSv1; id=2'], policy: policyText() });
    assert.deepEqual(ruleIds(two.findings), ['MG-STS-006']);
    const noId = await runSts({ txt: 'v=STSv1;', policy: policyText() });
    assert.deepEqual(ruleIds(noId.findings), ['MG-STS-006']);
  });

  test('a lookup failure yields no findings', async () => {
    const sts = await inspectMtaSts('example.com', resolverFor({ '_mta-sts.example.com': { ERROR: 'SERVFAIL' } }), createStaticHttpGet());
    assert.ok(sts.error);
    assert.deepEqual(mtaStsFindings(sts, mxHosts('mx1.example.com')), []);
  });
});

describe('createHttpGet', () => {
  test('requests without following redirects and returns status, type and body', async () => {
    let seen;
    const httpGet = createHttpGet({
      userAgent: 'test-agent',
      fetchImpl: async (url, init) => {
        seen = { url, init };
        return { status: 200, headers: new Headers({ 'content-type': 'text/plain; charset=utf-8' }), text: async () => 'version: STSv1\n' };
      },
    });
    const response = await httpGet(POLICY_URL);
    assert.equal(seen.init.redirect, 'manual');
    assert.equal(seen.init.headers['user-agent'], 'test-agent');
    assert.deepEqual(response, { status: 200, contentType: 'text/plain; charset=utf-8', body: 'version: STSv1\n', error: null });
  });

  test('turns a thrown error into an error result with its cause', async () => {
    const httpGet = createHttpGet({
      fetchImpl: async () => { throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'CERT_HAS_EXPIRED' } }); },
    });
    const response = await httpGet(POLICY_URL);
    assert.equal(response.status, 0);
    assert.equal(response.error, 'fetch failed (CERT_HAS_EXPIRED)');
  });
});

describe('TLS-RPT', () => {
  const run = async (records, options) => {
    const zone = records ? { '_smtp._tls.example.com': { TXT: records } } : {};
    const tlsRpt = await inspectTlsRpt('example.com', resolverFor(zone));
    return { tlsRpt, findings: tlsRptFindings(tlsRpt, options) };
  };

  test('a valid record is clean', async () => {
    const { tlsRpt, findings } = await run(['v=TLSRPTv1; rua=mailto:tls@example.com,https://reports.example.net/v1']);
    assert.deepEqual(tlsRpt.rua, ['mailto:tls@example.com', 'https://reports.example.net/v1']);
    assert.deepEqual(findings, []);
  });

  test('missing record is low with MTA-STS and informational without', async () => {
    assert.equal((await run(null, { mtaStsPresent: true })).findings[0].severity, 'low');
    assert.equal((await run(null, { mtaStsPresent: false })).findings[0].severity, 'info');
  });

  test('a record without rua, with a bad URI, or published twice is malformed', async () => {
    assert.deepEqual(ruleIds((await run(['v=TLSRPTv1;'])).findings), ['MG-TLSRPT-002']);
    assert.deepEqual(ruleIds((await run(['v=TLSRPTv1; rua=tls@example.com'])).findings), ['MG-TLSRPT-002']);
    assert.deepEqual(ruleIds((await run(['v=TLSRPTv1; rua=mailto:a@example.com', 'v=TLSRPTv1; rua=mailto:b@example.com'])).findings), ['MG-TLSRPT-002']);
  });
});
