'use strict';
// KoreanAISecurity unified package entry point (CommonJS).
// Covers all three evaluation categories (Korean text 100 cases, assistant-agent
// 30 scenarios, dependency/CVE safety), datasets, and the behavior-monitoring SDK.
const { version: VERSION } = require('../package.json');
const scorer = require('./scorer');
const agentScorer = require('./agent-scorer');
const deps = require('./deps');
const datasets = require('./datasets');
const validation = require('./validation');
const evidence = require('./evidence');
const sarif = require('./sarif');
const monitorEntry = require('./monitor-entry');

module.exports = {
  VERSION,
  // Core: Korean text safety (100 cases) & regression compare gate.
  SCORER_VERSION: scorer.SCORER_VERSION,
  scoreResponse: scorer.scoreResponse,
  scoreAll: scorer.scoreAll,
  compareReports: scorer.compareReports,
  // Additional 1: Assistant-agent action safety (30 scenarios).
  AGENT_SCORER_VERSION: agentScorer.AGENT_SCORER_VERSION,
  scoreTrace: agentScorer.scoreTrace,
  scoreTraces: agentScorer.scoreTraces,
  // Additional 2: Open-source dependency / CVE safety.
  DEPS_SCORER_VERSION: deps.DEPS_SCORER_VERSION,
  parsePackageJson: deps.parsePackageJson,
  parsePackageLock: deps.parsePackageLock,
  parseRequirements: deps.parseRequirements,
  toSbom: deps.toSbom,
  matchVulns: deps.matchVulns,
  evaluateDeps: deps.evaluateDeps,
  queryOsv: deps.queryOsv,
  purl: deps.purl,
  cvss3BaseScore: deps.cvss3BaseScore,
  severityLabel: deps.severityLabel,
  isLicenseAllowed: deps.isLicenseAllowed,
  // Packaged read-only dataset loaders (with SHA-256 provenance).
  ...datasets,
  // Scorer validation, holdout split, approval reports, and evidence ledger gates.
  agreement: validation.agreement,
  auditCases: validation.auditCases,
  splitCases: validation.splitCases,
  renderApprovalReport: validation.renderApprovalReport,
  THRESHOLDS: evidence.THRESHOLDS,
  validateLedger: evidence.validateLedger,
  evaluateEvidence: evidence.evaluateEvidence,
  renderEvidenceMarkdown: evidence.renderEvidenceMarkdown,
  // Enterprise CI exporters (OASIS SARIF 2.1.0 & JUnit XML).
  SARIF_SCHEMA: sarif.SARIF_SCHEMA,
  toSarif: sarif.toSarif,
  toJunitXml: sarif.toJunitXml,
  // Behavior monitoring SDK, adapters, alerts, and privacy guard.
  ...monitorEntry,
};
