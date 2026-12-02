// Rule catalogue. Every finding the auditor can emit is declared here so that
// reports, SARIF output and documentation stay in sync.

export const SEVERITIES = Object.freeze(['critical', 'high', 'medium', 'low', 'info']);

const RANK = Object.freeze({ critical: 4, high: 3, medium: 2, low: 1, info: 0 });

export function severityRank(severity) {
  return RANK[severity] ?? -1;
}

export function compareSeverity(a, b) {
  return severityRank(b) - severityRank(a);
}

const RFC = (number, section) =>
  `https://www.rfc-editor.org/rfc/rfc${number}${section ? `#section-${section}` : ''}`;

const defs = [
  // DNS transport
  ['MG-DNS-001', 'ResolverDivergence', 'medium', 'dns',
    'Public resolvers returned different answers for the same record.', RFC(8484)],
  ['MG-DNS-002', 'CheckIncomplete', 'low', 'dns',
    'A lookup failed on every resolver, so part of the audit could not be completed.', RFC(8484)],

  // SPF (RFC 7208)
  ['MG-SPF-001', 'SpfMissing', 'high', 'spf',
    'The domain publishes no SPF record.', RFC(7208, '3')],
  ['MG-SPF-002', 'SpfMultipleRecords', 'high', 'spf',
    'More than one SPF record is published, which is a permanent error.', RFC(7208, '3.2')],
  ['MG-SPF-003', 'SpfSyntaxError', 'high', 'spf',
    'The SPF record contains a term that receivers cannot parse.', RFC(7208, '4.6')],
  ['MG-SPF-004', 'SpfPassAll', 'critical', 'spf',
    'The SPF policy authorizes every host on the internet (+all).', RFC(7208, '5.1')],
  ['MG-SPF-005', 'SpfNeutralPolicy', 'high', 'spf',
    'The SPF policy ends in a neutral result, so unauthorized senders are not rejected.', RFC(7208, '4.7')],
  ['MG-SPF-006', 'SpfSoftfail', 'low', 'spf',
    'The SPF policy ends in ~all (softfail) and relies on DMARC for enforcement.', RFC(7208, '8.5')],
  ['MG-SPF-007', 'SpfLookupLimitExceeded', 'high', 'spf',
    'Evaluating the SPF record needs more than 10 DNS lookups, which is a permanent error.', RFC(7208, '4.6.4')],
  ['MG-SPF-008', 'SpfLookupLimitNear', 'low', 'spf',
    'The SPF record is within one lookup of the 10 lookup limit.', RFC(7208, '4.6.4')],
  ['MG-SPF-009', 'SpfVoidLookupLimit', 'medium', 'spf',
    'More than two SPF lookups return no data (void lookups).', RFC(7208, '4.6.4')],
  ['MG-SPF-010', 'SpfIncludeLoop', 'high', 'spf',
    'The SPF include or redirect chain refers back to itself.', RFC(7208, '4.6.4')],
  ['MG-SPF-011', 'SpfDanglingInclude', 'high', 'spf',
    'An include or redirect target publishes no usable SPF record.', RFC(7208, '5.2')],
  ['MG-SPF-012', 'SpfPtrMechanism', 'low', 'spf',
    'The record uses the ptr mechanism, which RFC 7208 says should not be published.', RFC(7208, '5.5')],
  ['MG-SPF-013', 'SpfBroadRange', 'medium', 'spf',
    'An ip4 or ip6 mechanism authorizes a very large address range.', RFC(7208, '5.6')],
  ['MG-SPF-014', 'SpfUnreachableTerms', 'low', 'spf',
    'The record contains terms that are never evaluated.', RFC(7208, '5.1')],
  ['MG-SPF-015', 'SpfRecordTooLarge', 'low', 'spf',
    'The SPF record is large enough to risk truncation over UDP.', RFC(7208, '3.4')],

  // DMARC (RFC 7489)
  ['MG-DMARC-001', 'DmarcMissing', 'critical', 'dmarc',
    'No DMARC policy is published, so receivers have no instruction to stop spoofed mail.', RFC(7489, '6.6.3')],
  ['MG-DMARC-002', 'DmarcMultipleRecords', 'critical', 'dmarc',
    'More than one DMARC record is published, so receivers apply no policy at all.', RFC(7489, '6.6.3')],
  ['MG-DMARC-003', 'DmarcSyntaxError', 'high', 'dmarc',
    'The DMARC record has a syntax problem that changes or voids the policy.', RFC(7489, '6.3')],
  ['MG-DMARC-004', 'DmarcPolicyNone', 'high', 'dmarc',
    'The DMARC policy is p=none, which monitors but does not block spoofed mail.', RFC(7489, '6.3')],
  ['MG-DMARC-005', 'DmarcPolicyQuarantine', 'medium', 'dmarc',
    'The DMARC policy is p=quarantine, so spoofed mail is still delivered to spam folders.', RFC(7489, '6.3')],
  ['MG-DMARC-006', 'DmarcPartialEnforcement', 'medium', 'dmarc',
    'The pct tag applies the DMARC policy to only part of the failing mail.', RFC(7489, '6.3')],
  ['MG-DMARC-007', 'DmarcWeakSubdomainPolicy', 'medium', 'dmarc',
    'The subdomain policy (sp) is weaker than the domain policy.', RFC(7489, '6.3')],
  ['MG-DMARC-008', 'DmarcNoAggregateReports', 'low', 'dmarc',
    'No rua address is set, so the domain owner receives no aggregate reports.', RFC(7489, '7.2')],
  ['MG-DMARC-009', 'DmarcUnauthorizedReportDestination', 'low', 'dmarc',
    'An external report destination has not published the required authorization record.', RFC(7489, '7.1')],
  ['MG-DMARC-010', 'DmarcInheritedPolicy', 'info', 'dmarc',
    'The policy that applies is inherited from a parent domain.', RFC(7489, '6.6.3')],

  // DKIM (RFC 6376, RFC 8301)
  ['MG-DKIM-001', 'DkimNoSelectorFound', 'info', 'dkim',
    'No DKIM key was found at the probed selectors. Selectors are arbitrary, so this is inconclusive.', RFC(6376, '3.6.2')],
  ['MG-DKIM-002', 'DkimKeyTooShort', 'high', 'dkim',
    'A DKIM RSA key is shorter than 1024 bits and must not be trusted by verifiers.', RFC(8301, '3.2')],
  ['MG-DKIM-003', 'DkimKeyWeak', 'medium', 'dkim',
    'A DKIM RSA key is shorter than the recommended 2048 bits.', RFC(8301, '3.2')],
  ['MG-DKIM-004', 'DkimTestingFlag', 'low', 'dkim',
    'A DKIM key is flagged as testing (t=y), so receivers may ignore failures.', RFC(6376, '3.6.1')],
  ['MG-DKIM-005', 'DkimRevokedKey', 'info', 'dkim',
    'A DKIM selector publishes an empty key, which marks it as revoked.', RFC(6376, '3.6.1')],
  ['MG-DKIM-006', 'DkimMalformedKey', 'medium', 'dkim',
    'A DKIM key record could not be parsed.', RFC(6376, '3.6.1')],

  // MTA-STS (RFC 8461)
  ['MG-STS-001', 'MtaStsMissing', 'low', 'mta-sts',
    'No MTA-STS policy is published, so inbound SMTP TLS can be downgraded by an active attacker.', RFC(8461, '3')],
  ['MG-STS-002', 'MtaStsPolicyUnavailable', 'medium', 'mta-sts',
    'The MTA-STS DNS record exists but the HTTPS policy file is missing or invalid.', RFC(8461, '3.2')],
  ['MG-STS-003', 'MtaStsNotEnforced', 'low', 'mta-sts',
    'The MTA-STS policy mode is not enforce.', RFC(8461, '5')],
  ['MG-STS-004', 'MtaStsMxMismatch', 'high', 'mta-sts',
    'An MX host is not covered by the MTA-STS policy.', RFC(8461, '4.1')],
  ['MG-STS-005', 'MtaStsShortMaxAge', 'low', 'mta-sts',
    'The MTA-STS max_age is short enough to weaken downgrade protection.', RFC(8461, '3.2')],
  ['MG-STS-006', 'MtaStsMalformedRecord', 'medium', 'mta-sts',
    'The _mta-sts TXT record is malformed or published more than once.', RFC(8461, '3.1')],

  // SMTP TLS reporting (RFC 8460)
  ['MG-TLSRPT-001', 'TlsRptMissing', 'low', 'tls-rpt',
    'No SMTP TLS reporting record is published.', RFC(8460, '3')],
  ['MG-TLSRPT-002', 'TlsRptMalformed', 'low', 'tls-rpt',
    'The SMTP TLS reporting record is malformed.', RFC(8460, '3')],

  // MX hygiene
  ['MG-MX-001', 'MxUnresolvable', 'high', 'mx',
    'An MX target has no address records.', RFC(5321, '5.1')],
  ['MG-MX-002', 'MxPointsToCname', 'low', 'mx',
    'An MX target is an alias, which the DNS specification forbids.', RFC(2181, '10.3')],
  ['MG-MX-003', 'MxIpLiteral', 'medium', 'mx',
    'An MX record contains an IP address instead of a host name.', RFC(5321, '5.1')],
  ['MG-MX-004', 'MxNullMixed', 'medium', 'mx',
    'A null MX record is published together with other MX records.', RFC(7505, '3')],
  ['MG-MX-005', 'MxNonPublicAddress', 'medium', 'mx',
    'An MX target resolves to a private, loopback or otherwise non-routable address.', RFC(5321, '5.1')],
  ['MG-MX-006', 'MxAbsent', 'info', 'mx',
    'The domain publishes no MX record.', RFC(5321, '5.1')],
];

export const RULES = Object.freeze(
  defs.map(([id, name, severity, category, description, helpUri]) =>
    Object.freeze({ id, name, severity, category, description, helpUri })),
);

const BY_ID = new Map(RULES.map((rule) => [rule.id, rule]));

export function getRule(id) {
  const rule = BY_ID.get(id);
  if (!rule) throw new Error(`Unknown rule id: ${id}`);
  return rule;
}

/**
 * Build a finding. Severity defaults to the rule's catalogue severity and can
 * be overridden when context changes the risk.
 */
export function finding(ruleId, fields = {}) {
  const rule = getRule(ruleId);
  return {
    ruleId,
    severity: fields.severity ?? rule.severity,
    category: rule.category,
    title: fields.title ?? rule.description,
    detail: fields.detail ?? '',
    remediation: fields.remediation ?? '',
    evidence: fields.evidence ?? null,
    location: fields.location ?? null,
    reference: rule.helpUri,
  };
}
