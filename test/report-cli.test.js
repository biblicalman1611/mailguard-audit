import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFile } from 'node:child_process';
import { auditDomain } from '../src/audit.js';
import { createCrossCheckResolver, createStaticResolver } from '../src/doh.js';
import { createStaticHttpGet } from '../src/transport.js';
import { RULES } from '../src/rules.js';
import { renderText } from '../src/report/text.js';
import { renderMarkdown } from '../src/report/markdown.js';
import { renderSarif } from '../src/report/sarif.js';
import { main, EXIT_ERROR, EXIT_FINDINGS, EXIT_OK } from '../src/cli.js';

const NOW = new Date('2026-01-15T12:00:00Z');
const WEAK_ZONE = fileURLToPath(new URL('../examples/weak.zone.json', import.meta.url));
const HARDENED_ZONE = fileURLToPath(new URL('../examples/hardened.zone.json', import.meta.url));
const BIN = fileURLToPath(new URL('../bin/mailguard-audit.js', import.meta.url));
const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

async function weakReport() {
  const zone = JSON.parse(readFileSync(WEAK_ZONE, 'utf8'));
  const result = await auditDomain('example.com', {
    resolver: createCrossCheckResolver([createStaticResolver(zone.records, { name: 'zone-file' })]),
    httpGet: createStaticHttpGet(zone.http),
    dkim: true,
    now: NOW,
  });
  return { tool: { name: pkg.name, version: pkg.version }, generatedAt: NOW.toISOString(), results: [result] };
}

function capture() {
  const chunks = [];
  return { write: (chunk) => { chunks.push(String(chunk)); return true; }, text: () => chunks.join(''), isTTY: false };
}

async function cli(args, io = {}) {
  const stdout = capture();
  const stderr = capture();
  const code = await main(args, { stdout, stderr, env: {}, now: NOW, ...io });
  return { code, stdout: stdout.text(), stderr: stderr.text() };
}

describe('rule catalogue', () => {
  test('rule ids are unique and well formed', () => {
    const ids = RULES.map((rule) => rule.id);
    assert.equal(new Set(ids).size, ids.length);
    for (const rule of RULES) {
      assert.match(rule.id, /^MG-[A-Z]+-\d{3}$/);
      assert.match(rule.name, /^[A-Z][A-Za-z0-9]+$/);
      assert.match(rule.helpUri, /^https:\/\/www\.rfc-editor\.org\/rfc\/rfc\d+/);
      assert.ok(['critical', 'high', 'medium', 'low', 'info'].includes(rule.severity));
    }
  });
});

describe('text report', () => {
  test('contains the summary, the SPF chain and copy-pasteable fixes', async () => {
    const text = renderText(await weakReport());
    assert.match(text, /^mailguard-audit \d+\.\d+\.\d+ {2}example\.com\n/);
    assert.match(text, /Spoofing risk: HIGH {4}Findings: 4 high, 2 medium, 4 low/);
    assert.match(text, /lookups 11\/10, void lookups 2\/2, terminal ~all \(softfail\)/);
    assert.match(text, /\|-- include:_spf\.example\.net {2}\[4 lookups, ~all\]/);
    assert.match(text, /\[HIGH\] MG-DMARC-004/);
    assert.match(text, /^ {4}_dmarc\.example\.com\. IN TXT "v=DMARC1; p=reject; rua=mailto:reports@dmarc-vendor\.example\.org"$/m);
    assert.doesNotMatch(text, /\u001b\[/, 'no ANSI codes unless color is requested');
  });

  test('adds ANSI colors only on request', async () => {
    assert.match(renderText(await weakReport(), { color: true }), /\u001b\[31m\[HIGH\]\u001b\[0m/);
  });
});

describe('markdown report', () => {
  test('contains the posture table, the SPF chain and fenced remediation', async () => {
    const markdown = renderMarkdown(await weakReport());
    assert.match(markdown, /^# Email authentication audit: example\.com$/m);
    assert.match(markdown, /\*\*Spoofing risk: HIGH\*\*/);
    assert.match(markdown, /\| HIGH \| 4 \|/);
    assert.match(markdown, /\| DMARC \| `v=DMARC1; p=none; rua=mailto:reports@dmarc-vendor\.example\.org` \(grade HIGH\) \|/);
    assert.match(markdown, /## SPF lookup chain\n\n```text\nexample\.com {2}\[total 11 lookups, ~all\]/);
    assert.match(markdown, /### HIGH: SPF needs 11 DNS lookups \(limit is 10\)/);
    assert.equal((markdown.match(/```/g) ?? []).length % 2, 0, 'code fences are balanced');
  });
});

describe('SARIF report', () => {
  test('is valid SARIF 2.1.0 in structure', async () => {
    const report = await weakReport();
    const sarif = JSON.parse(renderSarif(report));
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.$schema, 'https://json.schemastore.org/sarif-2.1.0.json');
    assert.equal(sarif.runs.length, 1);
    const [run] = sarif.runs;
    assert.equal(run.tool.driver.name, 'mailguard-audit');
    assert.equal(run.tool.driver.version, pkg.version);
    assert.equal(run.tool.driver.rules.length, RULES.length);
    assert.equal(run.results.length, report.results[0].findings.length);
    for (const result of run.results) {
      assert.equal(run.tool.driver.rules[result.ruleIndex].id, result.ruleId);
      assert.ok(['error', 'warning', 'note'].includes(result.level));
      assert.ok(result.message.text.length > 0);
      assert.equal(result.locations[0].physicalLocation, undefined);
      assert.equal(result.locations[0].logicalLocations[0].kind, 'resource');
      assert.match(result.partialFingerprints['mailguardFinding/v1'], /^[0-9a-f]{32}$/);
    }
    for (const rule of run.tool.driver.rules) {
      assert.match(rule.properties['security-severity'], /^\d\.\d$/);
      assert.ok(rule.properties.tags.includes('security'));
    }
  });

  test('maps severities to SARIF levels', async () => {
    const report = await weakReport();
    const sarif = JSON.parse(renderSarif(report));
    const levelOf = (ruleId) => sarif.runs[0].results.find((result) => result.ruleId === ruleId).level;
    assert.equal(levelOf('MG-DMARC-004'), 'error');
    assert.equal(levelOf('MG-DKIM-003'), 'warning');
    assert.equal(levelOf('MG-SPF-006'), 'note');
  });

  test('anchors results to a repository file when asked, for GitHub code scanning', async () => {
    const sarif = JSON.parse(renderSarif(await weakReport(), { sarifArtifact: 'dns\\example.com.tf' }));
    for (const result of sarif.runs[0].results) {
      assert.deepEqual(result.locations[0].physicalLocation, {
        artifactLocation: { uri: 'dns/example.com.tf' },
        region: { startLine: 1 },
      });
    }
  });

  test('fingerprints are stable across runs and distinct per finding', async () => {
    const first = JSON.parse(renderSarif(await weakReport())).runs[0].results.map((result) => result.partialFingerprints['mailguardFinding/v1']);
    const second = JSON.parse(renderSarif(await weakReport())).runs[0].results.map((result) => result.partialFingerprints['mailguardFinding/v1']);
    assert.deepEqual(first, second);
    assert.equal(new Set(first).size, first.length);
  });
});

describe('output hygiene', () => {
  test('no report format emits em dashes or en dashes', async () => {
    const report = await weakReport();
    for (const rendered of [renderText(report), renderMarkdown(report), renderSarif(report), JSON.stringify(report)]) {
      assert.doesNotMatch(rendered, /[\u2013\u2014]/);
    }
  });
});

describe('CLI', () => {
  let dir;
  before(async () => { dir = await mkdtemp(join(tmpdir(), 'mailguard-')); });
  after(async () => { await rm(dir, { recursive: true, force: true }); });

  test('--help prints usage and exits 0', async () => {
    const { code, stdout } = await cli(['--help']);
    assert.equal(code, EXIT_OK);
    assert.match(stdout, /Usage:\n {2}mailguard-audit <domain>/);
    assert.match(stdout, /Only audit domains you own or are authorized to assess\./);
  });

  test('--version prints the package version', async () => {
    const { code, stdout } = await cli(['-V']);
    assert.equal(code, EXIT_OK);
    assert.equal(stdout, `${pkg.version}\n`);
  });

  for (const [args, pattern] of [
    [[], /No domain given/],
    [['example.com', '--format', 'xml'], /--format must be one of/],
    [['example.com', '--fail-on', 'severe'], /--fail-on must be one of/],
    [['example.com', '--resolver', 'quad9'], /--resolver must be one of/],
    [['example.com', '--timeout', '5'], /--timeout must be an integer/],
    [['example.com', '--selector', 'bad selector'], /not a valid DKIM selector/],
    [['https://example.com/'], /is not a domain name/],
    [['example.com', '--bogus'], /Unknown option/],
    [['example.com', '--zone-file', '/nonexistent/zone.json'], /Cannot read zone file/],
  ]) {
    test(`usage error: ${args.join(' ') || '(no arguments)'}`, async () => {
      const { code, stdout, stderr } = await cli(args);
      assert.equal(code, EXIT_ERROR);
      assert.equal(stdout, '');
      assert.match(stderr, pattern);
    });
  }

  test('exits 1 when a finding meets the default threshold', async () => {
    const { code, stdout } = await cli(['example.com', '--zone-file', WEAK_ZONE, '--dkim']);
    assert.equal(code, EXIT_FINDINGS);
    assert.match(stdout, /Spoofing risk: HIGH/);
  });

  test('--fail-on changes the gate', async () => {
    assert.equal((await cli(['example.com', '--zone-file', WEAK_ZONE, '--fail-on', 'critical'])).code, EXIT_OK);
    assert.equal((await cli(['example.com', '--zone-file', WEAK_ZONE, '--fail-on', 'never'])).code, EXIT_OK);
    assert.equal((await cli(['example.com', '--zone-file', WEAK_ZONE, '--fail-on', 'low'])).code, EXIT_FINDINGS);
  });

  test('a clean domain exits 0, and --quiet prints nothing', async () => {
    const loud = await cli(['example.org', '--zone-file', HARDENED_ZONE, '--dkim']);
    assert.equal(loud.code, EXIT_OK);
    assert.match(loud.stdout, /No findings\./);
    const quiet = await cli(['example.org', '--zone-file', HARDENED_ZONE, '--dkim', '--quiet']);
    assert.equal(quiet.code, EXIT_OK);
    assert.equal(quiet.stdout, '');
  });

  test('--format json emits one result per domain, de-duplicated', async () => {
    const { code, stdout } = await cli(['example.com', 'EXAMPLE.com.', 'example.org', '--zone-file', WEAK_ZONE, '--format', 'json', '--fail-on', 'never']);
    assert.equal(code, EXIT_OK);
    const report = JSON.parse(stdout);
    assert.deepEqual(report.results.map((result) => result.domain), ['example.com', 'example.org']);
    assert.equal(report.tool.name, 'mailguard-audit');
    assert.equal(report.generatedAt, NOW.toISOString());
  });

  test('--format sarif with --sarif-artifact produces anchored results', async () => {
    const { stdout } = await cli(['example.com', '--zone-file', WEAK_ZONE, '-f', 'sarif', '--sarif-artifact', 'dns/zone.tf']);
    const sarif = JSON.parse(stdout);
    assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, 'dns/zone.tf');
  });

  test('--format markdown renders markdown', async () => {
    const { stdout } = await cli(['example.com', '--zone-file', WEAK_ZONE, '-f', 'markdown']);
    assert.match(stdout, /^# Email authentication audit: example\.com/);
  });

  test('--output writes the report to a file and keeps stdout empty', async () => {
    const target = join(dir, 'report.json');
    const { code, stdout } = await cli(['example.com', '--zone-file', WEAK_ZONE, '-f', 'json', '-o', target]);
    assert.equal(code, EXIT_FINDINGS);
    assert.equal(stdout, '');
    assert.equal(JSON.parse(await readFile(target, 'utf8')).results[0].domain, 'example.com');
  });

  test('a zone file may be a bare record map', async () => {
    const target = join(dir, 'bare.json');
    await writeFile(target, JSON.stringify({
      'example.net': { MX: ['0 .'], TXT: ['v=spf1 -all'] },
      '_dmarc.example.net': { TXT: ['v=DMARC1; p=reject; rua=mailto:agg@example.net'] },
    }));
    const { code, stdout } = await cli(['example.net', '--zone-file', target]);
    assert.equal(code, EXIT_OK);
    assert.match(stdout, /No findings\./);
  });

  test('a zone file that is not a JSON object is a usage error', async () => {
    const target = join(dir, 'array.json');
    await writeFile(target, '[]');
    const { code, stderr } = await cli(['example.net', '--zone-file', target]);
    assert.equal(code, EXIT_ERROR);
    assert.match(stderr, /must contain a JSON object/);
  });

  test('zone-file mode never touches the network', async () => {
    const original = globalThis.fetch;
    let called = false;
    globalThis.fetch = async () => { called = true; throw new Error('network access attempted'); };
    try {
      const { code } = await cli(['example.com', '--zone-file', WEAK_ZONE, '--dkim']);
      assert.equal(code, EXIT_FINDINGS);
      assert.equal(called, false);
    } finally {
      globalThis.fetch = original;
    }
  });

  test('the installed binary runs end to end', async () => {
    const { code, stdout } = await new Promise((resolve) => {
      execFile(process.execPath, [BIN, 'example.com', '--zone-file', WEAK_ZONE, '--format', 'json'], (error, out) => {
        resolve({ code: error ? error.code : 0, stdout: out });
      });
    });
    assert.equal(code, EXIT_FINDINGS);
    assert.equal(JSON.parse(stdout).results[0].summary.spoofingRisk, 'HIGH');
  });
});
