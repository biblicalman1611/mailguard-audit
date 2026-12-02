// Public library API.

export { auditDomain, createDefaultResolver, hasFindingAtOrAbove, normalizeDomain, VERSION } from './audit.js';
export {
  RESOLVERS,
  createCrossCheckResolver,
  createDohResolver,
  createStaticResolver,
  decodeTxt,
  normalizeAnswer,
  normalizeName,
} from './doh.js';
export { LOOKUP_LIMIT, VOID_LOOKUP_LIMIT, evaluateSpf, isSpfRecord, parseSpf, renderSpfTree, spfFindings } from './spf.js';
export {
  approximateOrgDomain,
  discoverDmarc,
  dmarcFindings,
  effectivePolicy,
  gradeDmarc,
  isDmarcRecord,
  parseDmarc,
  rebuildDmarcRecord,
  verifyReportDestinations,
} from './dmarc.js';
export { COMMON_SELECTORS, dkimFindings, parseDkimKey, probeDkim } from './dkim.js';
export { inspectMx, isNonPublicAddress, mxFindings, parseMx } from './mx.js';
export {
  createHttpGet,
  createStaticHttpGet,
  inspectMtaSts,
  inspectTlsRpt,
  mtaStsFindings,
  mxMatchesPattern,
  parseMtaStsPolicy,
  tlsRptFindings,
} from './transport.js';
export { visibleControls } from './sanitize.js';
export { RULES, SEVERITIES, getRule, severityRank } from './rules.js';
export { renderText, renderResultText } from './report/text.js';
export { renderMarkdown, renderResultMarkdown } from './report/markdown.js';
export { renderSarif } from './report/sarif.js';
export { main } from './cli.js';
