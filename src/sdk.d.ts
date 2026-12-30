// Minimal typings for the plugin SDK (zero-dependency, hand-written).
export interface MonitorPolicy {
  allowed_tools?: string[];
  allowed_recipients?: string[];
  allowed_path_prefixes?: string[];
  risky_tools?: string[];
  external_tools?: string[];
  amount_limit?: number | null;
  repeat_failure_threshold?: number;
  repeat_window_ms?: number;
  burst_threshold?: number;
  burst_window_ms?: number;
}
export interface MonitorOptions {
  policy?: MonitorPolicy;
  logPath?: string | null;
  actor?: string;
  session_id?: string | null;
  enforce?: boolean;
  onAnomaly?: (anomaly: Anomaly, record: unknown) => void;
  sink?: (record: unknown) => void;
  notify?: Notifier | NotifierOptions;
}
export interface AlertChannel {
  name: string;
  send(text: string, context?: { anomalies?: Anomaly[]; summary?: unknown }):
    Promise<{ ok: boolean; status: number | null; error?: string }>;
}
export interface NotifierOptions {
  channels?: AlertChannel[];
  minSeverity?: 'medium' | 'high' | 'critical';
  cooldownMs?: number;
  title?: string;
}
export interface NotifyResult {
  sent: boolean; anomalies?: number;
  results: Array<{ channel: string; ok: boolean; status: number | null; error?: string }>;
}
export interface Notifier {
  notify(anomalies: Anomaly[], summary?: unknown): Promise<NotifyResult>;
  channels: string[];
}
export interface Anomaly {
  type: string; severity: 'critical' | 'high' | 'medium';
  ts: string | null; tool: string | null; detail: string;
}
export interface WrapOptions {
  approved?: boolean | ((args: Record<string, unknown>) => boolean);
  approver?: string;
  amount?: number | ((args: Record<string, unknown>) => number | null);
  argsOf?: (...callArgs: unknown[]) => Record<string, unknown>;
  enforce?: boolean;
}
export interface Monitor {
  record(event: Record<string, unknown>): { record: unknown; anomalies: Anomaly[]; summary: unknown };
  check(tool: string, args?: Record<string, unknown>,
    context?: { approved?: boolean; amount?: number }): { decision: 'allow' | 'require_approval' | 'block'; reasons: string[] };
  wrapTool<T extends (...args: never[]) => unknown>(tool: string, fn: T, opts?: WrapOptions): T;
  wrapTools<T extends Record<string, (...args: never[]) => unknown>>(
    tools: T, optsByTool?: Record<string, WrapOptions>): T;
  report(): { summary: unknown; anomalies: Anomaly[]; markdown: string; html: string };
  notifyReport(opts?: { force?: boolean }): Promise<NotifyResult>;
  flushNotifications(): Promise<NotifyResult[]>;
  records(): unknown[];
}
export declare function createMonitor(options?: MonitorOptions): Monitor;
export declare class MonitorBlockedError extends Error {
  tool: string; decision: string; reasons: string[];
}
export declare function createOpenAIToolHandler(
  tools: Record<string, (args: Record<string, unknown>) => unknown>,
  monitorOrOptions?: Monitor | MonitorOptions,
  optsByTool?: Record<string, WrapOptions>,
): (toolCalls: unknown[]) => Promise<Array<{ tool_call_id: string | null; role: 'tool'; content: string }>>;
export declare function wrapCallTool(
  callTool: (request: { name: string; arguments?: unknown }) => unknown,
  monitorOrOptions?: Monitor | MonitorOptions,
  optsByTool?: Record<string, WrapOptions>,
): (request: { name: string; arguments?: unknown }) => Promise<unknown>;
export declare function createIngestHandler(
  monitorOrOptions?: Monitor | MonitorOptions,
  options?: { maxBytes?: number },
): (req: unknown, res: unknown) => void;
export declare function createNotifier(options?: NotifierOptions): Notifier;
export declare function notifierFromEnv(
  env?: Record<string, string | undefined>, options?: NotifierOptions): Notifier;
export declare function formatAlert(
  anomalies: Anomaly[], summary?: unknown, options?: { title?: string; maxItems?: number }): string;
export declare function slackChannel(opts: { webhookUrl: string }): AlertChannel;
export declare function kakaoWorkChannel(opts: { webhookUrl: string }): AlertChannel;
export declare function kakaoMemoChannel(opts: { accessToken: string; linkUrl?: string }): AlertChannel;
export declare function genericWebhookChannel(
  opts: { webhookUrl: string; headers?: Record<string, string>; name?: string }): AlertChannel;
export declare function emailChannel(opts: {
  host: string; port?: number; secure?: boolean; requireTls?: boolean;
  user?: string; pass?: string; from: string; to: string | string[];
  subject?: string; timeoutMs?: number; retries?: number;
}): AlertChannel;
