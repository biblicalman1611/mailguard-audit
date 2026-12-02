import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { main } from '../src/cli.js';
import { RULES } from '../src/rules.js';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const read = (relative) => readFileSync(join(ROOT, relative), 'utf8');

async function cliText(args) {
  const chunks = [];
  const sink = { write: (chunk) => { chunks.push(String(chunk)); return true; }, isTTY: false };
  await main(args, { stdout: sink, stderr: sink, env: {} });
  return chunks.join('');
}

function listFiles(dir, out = []) {
  for (const entry of readdirSync(dir)) {
    if (entry === 'node_modules' || entry === '.git') continue;
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) listFiles(full, out);
    else out.push(full);
  }
  return out;
}

describe('documentation stays honest', () => {
  test('examples/weak.output.txt is exactly what the tool prints', async () => {
    const actual = await cliText(['example.com', '--zone-file', join(ROOT, 'examples/weak.zone.json'), '--dkim']);
    assert.equal(actual, read('examples/weak.output.txt'));
  });

  test('examples/hardened.output.txt is exactly what the tool prints', async () => {
    const actual = await cliText(['example.org', '--zone-file', join(ROOT, 'examples/hardened.zone.json'), '--dkim']);
    assert.equal(actual, read('examples/hardened.output.txt'));
  });

  test('the README sample is an excerpt of the real output', () => {
    const readme = read('README.md');
    const sample = /```text\n(mailguard-audit [\s\S]*?)\n```/.exec(readme);
    assert.ok(sample, 'README contains a sample output block');
    assert.ok(read('examples/weak.output.txt').startsWith(sample[1]), 'README sample matches the start of examples/weak.output.txt');
  });

  test('the README documents every rule with its catalogue severity', () => {
    const readme = read('README.md');
    for (const rule of RULES) {
      assert.ok(readme.includes(`| \`${rule.id}\` | ${rule.severity.toUpperCase()} | ${rule.description} |`), `README row for ${rule.id}`);
    }
  });

  test('the example zones use only reserved documentation names', () => {
    for (const name of ['weak', 'hardened']) {
      const zone = JSON.parse(read(`examples/${name}.zone.json`));
      for (const owner of Object.keys(zone.records)) {
        assert.match(owner, /(^|\.)example\.(com|net|org)$/, owner);
      }
    }
  });

  test('no file in the repository contains an em dash or en dash', () => {
    const offenders = listFiles(ROOT).filter((file) => /[\u2013\u2014]/.test(readFileSync(file, 'utf8')));
    assert.deepEqual(offenders, []);
  });
});
