'use strict';
// KoreanAISecurity entry point.
//   const { createMonitor } = require('korean-ai-security');
//   const monitor = createMonitor({ logPath: 'monitor.jsonl' });
//   const tools = monitor.wrapTools({ 'email.send': sendEmail });
const { createMonitor, MonitorBlockedError } = require('./sdk');
const { createOpenAIToolHandler, wrapCallTool, createIngestHandler } = require('./adapters');
const { createNotifier, notifierFromEnv, slackChannel, kakaoWorkChannel,
  kakaoMemoChannel, genericWebhookChannel, emailChannel, formatAlert } = require('./notify');
const monitorCore = require('./monitor');
const { gateDecision, detect, maskText } = require('./privacy-guard');

module.exports = {
  createMonitor, MonitorBlockedError,
  createOpenAIToolHandler, wrapCallTool, createIngestHandler,
  // Alert delivery: Slack / KakaoWork / KakaoTalk memo / generic webhook / SMTP email.
  createNotifier, notifierFromEnv, slackChannel, kakaoWorkChannel,
  kakaoMemoChannel, genericWebhookChannel, emailChannel, formatAlert,
  // Lower-level pieces, for custom pipelines.
  detectAnomalies: monitorCore.detectAnomalies,
  summarize: monitorCore.summarize,
  renderReport: monitorCore.renderReport,
  renderDashboard: monitorCore.renderDashboard,
  gateDecision, detect, maskText,
};
