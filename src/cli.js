// Command line interface.

import { parseArgs } from 'node:util';
import { readFile, writeFile } from 'node:fs/promises';
import { TOOL_NAME, TOOL_URI, VERSION, auditDomain, createDefaultResolver, hasFindingAtOrAbove, normalizeDomain } from './audit.js';
import { createCrossCheckResolver, createStaticResolver } from './doh.js';
import { createStaticHttpGet } from './transport.js';
import { renderText } from './report/text.js';
import { renderMarkdown } from './report/markdown.js';
import { renderSarif } from './report/sarif.js';

const FORMATS = ['text', 'json', 'markdown', 'sarif'];
const FAIL_ON = ['critical', 'high', 'medium', 'low', 'never'];
const RESOLVER_CHOICES = { both: ['cloudflare', 'google'], cloudflare: ['cloudflare'], google: ['google'] };

export const EXIT_OK = 0;
export const EXIT_FINDINGS = 1;
export const EXIT_ERROR = 2;

const HELP = `${TOOL_NAME} ${VERSION}
Passive email authentication and anti-spoofing posture auditor.

Usage:
  mailguard-audit <domain> [domain...] [options]

Checks:
  SPF, DMARC, MX hygiene, MTA-STS and TLS-RPT by default. DKIM selector
  probing is opt-in. All DNS data is read from public resolvers over
  DNS-over-HTTPS and cross-checked between Cloudflare and Google.

Options:
  -f, --format <fmt>        text, json, markdown or sarif (default: text)
  -o, --output <file>       write the report to a file instead of stdout
      --dkim                probe common DKIM selectors
      --selector <name>     probe this DKIM selector (repeatable)
      --no-mta-sts          skip the MTA-STS and TLS-RPT checks
      --resolver <name>     both, cloudflare or google (default: both)
      --zone-file <file>    offline mode: read records from a JSON file and
                            make no network requests (see README)
      --timeout <ms>        per-request timeout (default: 5000)
      --fail-on <severity>  exit 1 when a finding at or above this severity
                            exists: critical, high, medium, low, never
                            (default: high)
      --sarif-artifact <p>  repository file to anchor SARIF results to
      --no-color            disable ANSI colors
  -q, --quiet               print nothing when there are no findings
  -V, --version             print the version
  -h, --help                print this help

Exit codes:
  0  no finding at or above --fail-on
  1  at least one finding at or above --fail-on
  2  usage error or the audit could not run

Only audit domains you own or are authorized to assess.
${TOOL_URI}
`;

class UsageError extends Error {}

function parse(argv) {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        format: { type: 'string', short: 'f', default: 'text' },
        output: { type: 'string', short: 'o' },
        dkim: { type: 'boolean', default: false },
        selector: { type: 'string', multiple: true },
        'no-mta-sts': { type: 'boolean', default: false },
        resolver: { type: 'string', default: 'both' },
        'zone-file': { type: 'string' },
        timeout: { type: 'string', default: '5000' },
        'fail-on': { type: 'string', default: 'high' },
        'sarif-artifact': { type: 'string' },
        'no-color': { type: 'boolean', default: false },
        quiet: { type: 'boolean', short: 'q', default: false },
        version: { type: 'boolean', short: 'V', default: false },
        help: { type: 'boolean', short: 'h', default: false },
      },
    });
  } catch (error) {
    throw new UsageError(error.message);
  }
  const { values, positionals } = parsed;
  if (values.help || values.version) return { values, domains: [] };

  if (!FORMATS.includes(values.format)) throw new UsageError(`--format must be one of: ${FORMATS.join(', ')}`);
  if (!FAIL_ON.includes(values['fail-on'])) throw new UsageError(`--fail-on must be one of: ${FAIL_ON.join(', ')}`);
  if (!(values.resolver in RESOLVER_CHOICES)) throw new UsageError(`--resolver must be one of: ${Object.keys(RESOLVER_CHOICES).join(', ')}`);
  const timeoutMs = Number(values.timeout);
  if (!Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 60000) {
    throw new UsageError('--timeout must be an integer between 100 and 60000 milliseconds');
  }
  for (const selector of values.selector ?? []) {
    if (!/^[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?$/i.test(selector)) throw new UsageError(`"${selector}" is not a valid DKIM selector`);
  }
  if (positionals.length === 0) throw new UsageError('No domain given. Try: mailguard-audit example.com');

  const domains = [];
  for (const input of positionals) {
    let domain;
    try {
      domain = normalizeDomain(input);
    } catch (error) {
      throw new UsageError(error.message);
    }
    if (!domains.includes(domain)) domains.push(domain);
  }
  return { values: { ...values, timeoutMs }, domains };
}

async function loadZoneFile(path) {
  let data;
  try {
    data = JSON.parse(await readFile(path, 'utf8'));
  } catch (error) {
    throw new UsageError(`Cannot read zone file ${path}: ${error.message}`);
  }
  if (data === null || typeof data !== 'object' || Array.isArray(data)) {
    throw new UsageError(`Zone file ${path} must contain a JSON object.`);
  }
  const records = data.records ?? data;
  return { records, http: data.http ?? {} };
}

/**
 * Run the CLI.
 * @param {string[]} argv arguments without the node binary and script path
 * @param {object} [io]   { stdout, stderr, env } overrides for tests
 * @returns {Promise<number>} process exit code
 */
export async function main(argv, io = {}) {
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;
  const env = io.env ?? process.env;

  let options;
  try {
    options = parse(argv);
  } catch (error) {
    stderr.write(`${TOOL_NAME}: ${error.message}\nRun with --help for usage.\n`);
    return EXIT_ERROR;
  }
  const { values, domains } = options;
  if (values.help) {
    stdout.write(HELP);
    return EXIT_OK;
  }
  if (values.version) {
    stdout.write(`${VERSION}\n`);
    return EXIT_OK;
  }

  try {
    const zone = values['zone-file'] ? await loadZoneFile(values['zone-file']) : null;
    const results = [];
    for (const domain of domains) {
      // A fresh resolver per domain keeps divergence and query statistics scoped to that domain.
      const resolver = io.createResolver
        ? io.createResolver(domain)
        : zone
          ? createCrossCheckResolver([createStaticResolver(zone.records, { name: 'zone-file' })])
          : createDefaultResolver({ resolvers: RESOLVER_CHOICES[values.resolver], timeoutMs: values.timeoutMs });
      results.push(await auditDomain(domain, {
        resolver,
        httpGet: io.httpGet ?? (zone ? createStaticHttpGet(zone.http) : undefined),
        dkim: values.dkim,
        selectors: values.selector,
        mtaSts: !values['no-mta-sts'],
        timeoutMs: values.timeoutMs,
        now: io.now,
      }));
    }

    const report = {
      tool: { name: TOOL_NAME, version: VERSION, informationUri: TOOL_URI },
      generatedAt: (io.now ?? new Date()).toISOString(),
      results,
    };

    const totalFindings = results.reduce((sum, result) => sum + result.findings.length, 0);
    const useColor = values.format === 'text' && !values.output && !values['no-color'] &&
      !('NO_COLOR' in env) && stdout.isTTY === true;

    let rendered;
    switch (values.format) {
      case 'json':
        rendered = `${JSON.stringify(report, null, 2)}\n`;
        break;
      case 'markdown':
        rendered = renderMarkdown(report);
        break;
      case 'sarif':
        rendered = renderSarif(report, { sarifArtifact: values['sarif-artifact'] });
        break;
      default:
        rendered = renderText(report, { color: useColor });
    }

    if (values.output) await writeFile(values.output, rendered, 'utf8');
    else if (!(values.quiet && totalFindings === 0 && values.format === 'text')) stdout.write(rendered);

    return results.some((result) => hasFindingAtOrAbove(result, values['fail-on'])) ? EXIT_FINDINGS : EXIT_OK;
  } catch (error) {
    stderr.write(`${TOOL_NAME}: ${error.message}\n`);
    return EXIT_ERROR;
  }
}
