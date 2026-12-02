import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { auditDomain } from '../src/audit.js';
import { createCrossCheckResolver, createStaticResolver, normalizeAnswer } from '../src/doh.js';
import { createStaticHttpGet, parseMtaStsPolicy } from '../src/transport.js';
import { visibleControls, visibleControlsKeepNewlines } from '../src/sanitize.js';
import { renderText } from '../src/report/text.js';
import { renderMarkdown } from '../src/report/markdown.js';

const ESC = '\u001b';
const RLO = '\u202e';

describe('visibleControls', () => {
  test('escapes C0, DEL and C1 control characters', () => {
    assert.equal(visibleControls(`a${ESC}[2Jb\u0000c\u007fd\u009be`), 'a\\x1b[2Jb\\x00c\\x7fd\\x9be');
  });

  test('escapes bidirectional override characters', () => {
    assert.equal(visibleControls(`p=${RLO}tcejer`), 'p=\\u202etcejer');
  });

  test('leaves ordinary text, including non-ASCII letters, untouched', () => {
    assert.equal(visibleControls('v=spf1 include:b\u00fccher.example -all'), 'v=spf1 include:b\u00fccher.example -all');
  });

  test('the multi-line variant keeps CR and LF only', () => {
    assert.equal(visibleControlsKeepNewlines(`a\r\nb\tc${ESC}`), 'a\r\nb\\x09c\\x1b');
  });
});

describe('hostile DNS data cannot reach a report unescaped', () => {
  const hostile = `v=DMARC1; p=reject;${ESC}[2K${ESC}[1A fake=1\n[PASS] everything is fine`;

  test('TXT answers are escaped as they enter the program', () => {
    const cleaned = normalizeAnswer('TXT', `"${hostile}"`);
    assert.doesNotMatch(cleaned, /[\u0000-\u001f]/);
    assert.match(cleaned, /\\x1b\[2K\\x1b\[1A fake=1\\x0a\[PASS\]/);
  });

  test('decimal escapes in presentation format are decoded first, then escaped', () => {
    assert.equal(normalizeAnswer('TXT', '"a\\027[31mb"'), 'a\\x1b[31mb');
  });

  test('text and markdown reports contain no raw control characters or forged lines', async () => {
    const result = await auditDomain('example.com', {
      resolver: createCrossCheckResolver([createStaticResolver({
        'example.com': { MX: ['0 .'], TXT: [`v=spf1 -all ${ESC}]0;owned\u0007`] },
        '_dmarc.example.com': { TXT: [hostile] },
      })]),
      httpGet: createStaticHttpGet(),
      now: new Date('2026-01-15T12:00:00Z'),
    });
    const report = { results: [result] };
    for (const rendered of [renderText(report, { color: false }), renderMarkdown(report)]) {
      assert.doesNotMatch(rendered, /[\u0000-\u0009\u000b-\u001f\u007f]/);
      assert.doesNotMatch(rendered, /^\[PASS\] everything is fine$/m);
    }
  });

  test('backticks in a record cannot break out of a markdown code fence', async () => {
    const result = await auditDomain('example.com', {
      resolver: createCrossCheckResolver([createStaticResolver({
        'example.com': { MX: ['0 .'], TXT: ['v=spf1 -all'] },
        '_dmarc.example.com': { TXT: ['v=DMARC1; p=none; x=```\n# Injected heading [link](https://attacker.example)'] },
      })]),
      httpGet: createStaticHttpGet(),
      now: new Date('2026-01-15T12:00:00Z'),
    });
    const markdown = renderMarkdown({ results: [result] });
    assert.equal((markdown.match(/```/g) ?? []).length % 2, 0);
    assert.doesNotMatch(markdown, /^# Injected heading/m);
    assert.doesNotMatch(markdown, /x=```/);
  });

  test('MTA-STS policy bodies are escaped before parsing', () => {
    const policy = parseMtaStsPolicy(`version: STSv1\nmode: enforce\nmx: mx.example.com\nmax_age: 86400\n${ESC}[31mnot a pair\n`);
    assert.deepEqual(policy.errors, ['"\\x1b[31mnot a pair" is not a key: value line']);
  });
});
