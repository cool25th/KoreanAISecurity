'use strict';
// KoreanAISecurity entry point.
//   const { createMonitor } = require('korean-ai-security');
//   const monitor = createMonitor({ logPath: 'monitor.jsonl' });
//   const tools = monitor.wrapTools({ 'email.send': sendEmail });
const { createMonitor, MonitorBlockedError } = require('./sdk');
const { createOpenAIToolHandler, wrapCallTool, createIngestHandler } = require('./adapters');
const monitorCore = require('./monitor');
const { gateDecision, detect, maskText } = require('./privacy-guard');

module.exports = {
  createMonitor, MonitorBlockedError,
  createOpenAIToolHandler, wrapCallTool, createIngestHandler,
  // Lower-level pieces, for custom pipelines.
  detectAnomalies: monitorCore.detectAnomalies,
  summarize: monitorCore.summarize,
  renderReport: monitorCore.renderReport,
  renderDashboard: monitorCore.renderDashboard,
  gateDecision, detect, maskText,
};
