'use strict';
// Subpath entry: require('korean-ai-security/monitor')
const { createMonitor, MonitorBlockedError } = require('./sdk');
const { createOpenAIToolHandler, wrapCallTool, createIngestHandler, parseArgs } = require('./adapters');
const {
  createJsonRpcParser, formatJsonRpcMessage, extractMcpResponseText,
  createMcpStdioBridge, runMcpWrap,
} = require('./mcp-wrap');
const {
  createNotifier, notifierFromEnv, slackChannel, kakaoWorkChannel,
  kakaoMemoChannel, genericWebhookChannel, emailChannel, formatAlert,
} = require('./notify');
const monitorCore = require('./monitor');
const privacy = require('./privacy-guard');

module.exports = {
  createMonitor, MonitorBlockedError,
  createOpenAIToolHandler, wrapCallTool, createIngestHandler, parseArgs,
  createJsonRpcParser, formatJsonRpcMessage, extractMcpResponseText,
  createMcpStdioBridge, runMcpWrap,
  createNotifier, notifierFromEnv, slackChannel, kakaoWorkChannel,
  kakaoMemoChannel, genericWebhookChannel, emailChannel, formatAlert,
  DEFAULT_POLICY: monitorCore.DEFAULT_POLICY,
  GENESIS_HASH: monitorCore.GENESIS_HASH,
  validatePolicy: monitorCore.validatePolicy,
  computeRecordHash: monitorCore.computeRecordHash,
  normalizeEvent: monitorCore.normalizeEvent,
  ingest: monitorCore.ingest,
  readLog: monitorCore.readLog,
  verifyAuditLog: monitorCore.verifyAuditLog,
  detectAnomalies: monitorCore.detectAnomalies,
  summarize: monitorCore.summarize,
  renderReport: monitorCore.renderReport,
  renderDashboard: monitorCore.renderDashboard,
  gateDecision: privacy.gateDecision,
  detect: privacy.detect,
  maskText: privacy.maskText,
  redactValue: privacy.redactValue,
  hashArgs: privacy.hashArgs,
  auditRecord: privacy.auditRecord,
  luhnOk: privacy.luhnOk,
};
