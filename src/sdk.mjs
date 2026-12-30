// ESM entry: import { createMonitor } from 'korean-ai-security';
import pkg from './index.js';

export const {
  createMonitor, MonitorBlockedError,
  createOpenAIToolHandler, wrapCallTool, createIngestHandler,
  createNotifier, notifierFromEnv, slackChannel, kakaoWorkChannel,
  kakaoMemoChannel, genericWebhookChannel, emailChannel, formatAlert,
  detectAnomalies, summarize, renderReport, renderDashboard,
  gateDecision, detect, maskText,
} = pkg;
export default pkg;
