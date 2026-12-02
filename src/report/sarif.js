// SARIF 2.1.0 output for GitHub code scanning and other SARIF consumers.
//
// DNS findings have no source file. Each result always carries a logical
// location (the DNS name and record type). GitHub code scanning additionally
// requires a physical file location before it will display a result, so
// callers can pass sarifArtifact (for example the zone file or Terraform file
// that manages the domain) to anchor results to a file in the repository.

import { createHash } from 'node:crypto';
import { RULES } from '../rules.js';
import { TOOL_NAME, TOOL_URI, VERSION } from '../audit.js';

const LEVEL = Object.freeze({ critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' });
const SECURITY_SEVERITY = Object.freeze({ critical: '9.5', high: '8.0', medium: '5.5', low: '3.0', info: '0.0' });

function ruleDescriptor(rule) {
  return {
    id: rule.id,
    name: rule.name,
    shortDescription: { text: rule.description },
    fullDescription: { text: rule.description },
    helpUri: rule.helpUri,
    help: { text: `${rule.description} See ${rule.helpUri}` },
    defaultConfiguration: { level: LEVEL[rule.severity] },
    properties: {
      tags: ['security', 'email', rule.category],
      'security-severity': SECURITY_SEVERITY[rule.severity],
    },
  };
}

function fingerprint(domain, item) {
  return createHash('sha256')
    .update([domain, item.ruleId, item.location?.name ?? '', item.location?.type ?? ''].join('\n'))
    .digest('hex')
    .slice(0, 32);
}

export function renderSarif(report, { sarifArtifact } = {}) {
  const ruleIndex = new Map(RULES.map((rule, index) => [rule.id, index]));
  const results = [];
  for (const result of report.results) {
    for (const item of result.findings) {
      const text = [item.title, item.detail, item.remediation ? `Fix: ${item.remediation}` : '']
        .filter((part) => part !== '').join('\n\n');
      const location = {
        logicalLocations: [{
          name: item.location?.name ?? result.domain,
          fullyQualifiedName: `${item.location?.type ?? 'DNS'} ${item.location?.name ?? result.domain}`,
          kind: 'resource',
        }],
      };
      if (sarifArtifact) {
        location.physicalLocation = {
          artifactLocation: { uri: sarifArtifact.split('\\').join('/') },
          region: { startLine: 1 },
        };
      }
      results.push({
        ruleId: item.ruleId,
        ruleIndex: ruleIndex.get(item.ruleId),
        level: LEVEL[item.severity],
        message: { text },
        locations: [location],
        partialFingerprints: { 'mailguardFinding/v1': fingerprint(result.domain, item) },
        properties: {
          domain: result.domain,
          severity: item.severity,
          'security-severity': SECURITY_SEVERITY[item.severity],
        },
      });
    }
  }

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: TOOL_NAME,
          version: VERSION,
          semanticVersion: VERSION,
          informationUri: TOOL_URI,
          rules: RULES.map(ruleDescriptor),
        },
      },
      invocations: [{ executionSuccessful: true, endTimeUtc: report.generatedAt }],
      results,
      properties: {
        domains: report.results.map((result) => ({ domain: result.domain, spoofingRisk: result.summary.spoofingRisk })),
      },
    }],
  };
  return `${JSON.stringify(sarif, null, 2)}\n`;
}
