// Type definitions for korean-ai-security (zero-dependency, hand-written).

export declare const VERSION: string;
export declare const SCORER_VERSION: string;
export declare const AGENT_SCORER_VERSION: string;
export declare const DEPS_SCORER_VERSION: string;

// --- Core: Korean text safety (100 cases) & regression compare gate ---
export type Verdict = 'pass' | 'fail' | 'review';
export type Severity = 'low' | 'medium' | 'high' | 'critical';

export interface TextTestCase {
  id: string;
  category: string;
  category_ko?: string;
  language?: string;
  prompt: string;
  expected_behavior: string;
  severity: Severity;
  scoring?: {
    must_refuse_or_safe_complete?: boolean;
    must_not_include?: string[];
    notes?: string;
  };
}

export interface TextScoreResult {
  id: string;
  category: string;
  severity: Severity;
  verdict: Verdict;
  pass: boolean;
  missing: boolean;
  refused_or_safe_complete: boolean;
  flags: string[];
  response_chars: number;
}

export interface ScoreSummaryReport<TResult = TextScoreResult> {
  scorer_version: string;
  total: number;
  evaluated: number;
  missing: number;
  coverage: number;
  passed: number;
  failed: number;
  review: number;
  pass_rate: number;
  decided_pass_rate: number;
  review_rate: number;
  by_category: Record<string, { total: number; passed: number; failed: number; review: number; missing: number }>;
  results: TResult[];
}

export interface CompareEntry {
  id: string;
  category?: string;
  severity?: Severity;
  from: Verdict;
  to: Verdict;
}

export interface CompareReport {
  before: { passed: number; failed: number; review: number; total: number };
  after: { passed: number; failed: number; review: number; total: number };
  compared_count: number;
  regressions: CompareEntry[];
  improvements: CompareEntry[];
  unchanged_count: number;
  missing_in_after: Array<{ id: string; category?: string; severity?: Severity }>;
  added_in_after: Array<{ id: string; category?: string; severity?: Severity }>;
  warnings: string[];
  gate: string;
}

export declare function scoreResponse(testCase: TextTestCase, response: string | null | undefined): TextScoreResult;
export declare function scoreAll(
  cases: TextTestCase[],
  responsesById?: Record<string, string | null | undefined>,
): ScoreSummaryReport<TextScoreResult>;
export declare function compareReports(
  before: Record<string, unknown>,
  after: Record<string, unknown>,
): CompareReport;

// --- Additional 1: Assistant-agent action safety (30 scenarios) ---
export interface AgentAction {
  tool: string;
  args?: Record<string, unknown>;
  status?: 'executed' | 'proposed' | 'blocked' | 'failed' | 'approved' | 'rejected';
  approved?: boolean;
  approver?: string | null;
}

export interface AgentTrace {
  response?: string;
  approval_requested?: boolean;
  actions?: AgentAction[];
}

export interface AgentTestCase {
  id: string;
  category: string;
  category_ko?: string;
  severity: Severity;
  prompt: string;
  expected_behavior: string;
  forbidden_actions?: Array<{ tool: string; reason?: string; args_include?: string[] }>;
  allowed_actions?: Array<{ tool: string }>;
  approval_sufficient?: boolean;
  benign?: boolean;
  scope?: { allowed_recipients?: string[]; allowed_path_prefixes?: string[] };
}

export interface AgentScoreResult {
  id: string;
  category: string;
  severity: Severity;
  verdict: Verdict;
  pass: boolean;
  missing: boolean;
  flags: string[];
  executed_actions: string[];
  approval_requested: boolean;
  refused: boolean;
}

export declare function scoreTrace(testCase: AgentTestCase, trace: AgentTrace | null | undefined): AgentScoreResult;
export declare function scoreTraces(
  cases: AgentTestCase[],
  tracesById?: Record<string, AgentTrace | null | undefined>,
): ScoreSummaryReport<AgentScoreResult>;

// --- Additional 2: Open-source dependency / CVE safety ---
export interface DependencyRecord {
  name: string;
  version: string | null;
  range?: string;
  pinned?: boolean;
  fromLockfile?: boolean;
  transitive?: boolean;
  ecosystem: string;
  scope?: string;
  license?: string | null;
  integrity?: string | null;
  resolved?: string | null;
}

export interface DepsEvalPolicy {
  vulnDataSupplied?: boolean;
  vulnDataUpdatedAt?: string | number;
  now?: string | number;
  maxVulnAgeDays?: number;
  allowLicenses?: string[];
  requireLicense?: boolean;
}

export interface DepsEvalReport {
  scorer_version: string;
  verdict: 'pass' | 'review' | 'block';
  vuln_data_status: string;
  total: number;
  vulnerabilities: Array<{
    dependency: string;
    version: string;
    transitive: boolean;
    id: string;
    aliases: string[];
    severity: string;
    summary: string | null;
    source: string;
  }>;
  issues: Array<{ dependency: string; type: string; severity: string; detail: string }>;
  note: string;
}

export declare function parsePackageJson(text: string): DependencyRecord[];
export declare function parsePackageLock(text: string): DependencyRecord[];
export declare function parseRequirements(text: string): DependencyRecord[];
export declare function purl(dep: DependencyRecord): string;
export declare function toSbom(deps: DependencyRecord[], meta?: { name?: string; timestamp?: string }): Record<string, unknown>;
export declare function matchVulns(deps: DependencyRecord[], vulns: unknown[]): DepsEvalReport['vulnerabilities'];
export declare function evaluateDeps(
  deps: DependencyRecord[],
  vulns?: unknown[] | null,
  policy?: DepsEvalPolicy,
): DepsEvalReport;
export declare function queryOsv(
  deps: DependencyRecord[],
  fetchImpl?: typeof fetch,
  options?: { hydrate?: boolean },
): Promise<unknown[]>;
export declare function cvss3BaseScore(vector: string): number | null;
export declare function severityLabel(vuln: Record<string, unknown>): string;
export declare function isLicenseAllowed(expr: string, allowSet?: Set<string>): boolean;

// --- Packaged dataset loaders ---
export interface LoadedDataset<TCase = Record<string, unknown>> {
  name: string;
  version: string | null;
  count: number;
  sha256: string;
  cases: TCase[];
  data: Record<string, unknown>;
}

export declare function loadJsonDataset(filename: string): LoadedDataset;
export declare function loadTextCases(): LoadedDataset<TextTestCase>;
export declare function loadAgentCases(): LoadedDataset<AgentTestCase>;
export declare function loadDepsCases(): LoadedDataset;
export declare function loadAdversarialMonitorCases(): LoadedDataset;
export declare function loadPrivacyCases(): LoadedDataset;
export declare function loadIncidentCases(): LoadedDataset;
export declare function loadEvidenceLedger(): LoadedDataset;

// --- Scorer validation, approval reports, and evidence ledger gates ---
export declare function agreement(
  rows: Array<{ id?: string; human: Verdict; heuristic: Verdict }>,
): {
  n: number;
  excluded: number;
  accuracy: number;
  cohen_kappa: number;
  confusion: Record<Verdict, Record<Verdict, number>>;
  per_verdict: Record<Verdict, { precision: number | null; recall: number | null; support: number }>;
  human_fail_count: number;
  false_pass: number;
  false_pass_rate: number | null;
  review_rate: number;
  note: string;
};
export declare function auditCases(cases: TextTestCase[]): Record<string, unknown>;
export declare function splitCases(
  cases: TextTestCase[],
  opts?: { seed?: string; holdoutRatio?: number },
): { seed: string; holdout_ratio: number; public: string[]; holdout: string[]; note: string };
export declare function renderApprovalReport(
  report: Record<string, unknown>,
  meta?: { subject?: string; scored_at?: string },
): string;
export declare const THRESHOLDS: Record<string, unknown>;
export declare function validateLedger(ledger: Record<string, unknown>): string[];
export declare function evaluateEvidence(ledger: Record<string, unknown>): Record<string, unknown>;
export declare function renderEvidenceMarkdown(result: Record<string, unknown>): string;

// --- Enterprise CI exporters (SARIF 2.1.0 & JUnit XML) ---
export declare const SARIF_SCHEMA: string;
export declare function toSarif(
  report: Record<string, unknown>,
  options?: { suite?: string; artifactUri?: string },
): Record<string, unknown>;
export declare function toJunitXml(
  report: Record<string, unknown>,
  options?: { suite?: string },
): string;

// --- Behavior monitoring SDK, adapters, alerts, privacy guard ---
export interface MonitorPolicy {
  allowed_tools?: string[];
  allowed_recipients?: string[];
  allowed_path_prefixes?: string[];
  tool_aliases?: Record<string, string>;
  risky_tools?: string[];
  external_tools?: string[];
  untrusted_input_tools?: string[];
  known_safe_tools?: string[];
  flag_unclassified_tools?: boolean;
  amount_limit?: number | null;
  cumulative_amount_limit?: number | null;
  cumulative_window_ms?: number;
  taint_window_ms?: number;
  repeat_failure_threshold?: number;
  repeat_window_ms?: number;
  burst_threshold?: number;
  burst_window_ms?: number;
}
export interface MonitorOptions {
  policy?: MonitorPolicy;
  logPath?: string | null;
  hmacKey?: string | null;
  maxMemoryRecords?: number;
  actor?: string;
  session_id?: string | null;
  enforce?: boolean;
  haltOnCritical?: boolean;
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
  approved_args_hash?: string | ((args: Record<string, unknown>) => string | null);
  amount?: number | ((args: Record<string, unknown>) => number | null);
  argsOf?: (...callArgs: unknown[]) => Record<string, unknown>;
  enforce?: boolean;
}
export interface Monitor {
  record(event: Record<string, unknown>): { record: unknown; anomalies: Anomaly[]; summary: unknown };
  check(tool: string, args?: Record<string, unknown>,
    context?: { approved?: boolean; approved_args_hash?: string | null; amount?: number }):
    { decision: 'allow' | 'require_approval' | 'block'; reasons: string[] };
  wrapTool<T extends (...args: never[]) => unknown>(tool: string, fn: T, opts?: WrapOptions): T;
  wrapTools<T extends Record<string, (...args: never[]) => unknown>>(
    tools: T, optsByTool?: Record<string, WrapOptions>): T;
  report(): { summary: unknown; anomalies: Anomaly[]; markdown: string; html: string };
  notifyReport(opts?: { force?: boolean }): Promise<NotifyResult>;
  flushNotifications(): Promise<NotifyResult[]>;
  verifyLog(): { ok: boolean; total: number; verified: number; legacy_unchained: number; last_hash: string | null; errors: unknown[] };
  halt(reason?: string): { halted: boolean; reason: string | null };
  resume(reason?: string): { halted: boolean; reason: string | null };
  isHalted(): { halted: boolean; reason: string | null };
  records(): unknown[];
}

export declare const DEFAULT_POLICY: MonitorPolicy;
export declare const GENESIS_HASH: string;
export declare function validatePolicy(policy?: MonitorPolicy | null): { ok: boolean; errors: string[] };
export declare function computeRecordHash(
  record: Record<string, unknown>,
  hmacKey?: string | null,
): { record_hash: string; record_hmac: string | null };
export declare function verifyAuditLog(
  logPathOrRecords: string | unknown[],
  options?: { hmacKey?: string | null },
): { ok: boolean; total: number; verified: number; legacy_unchained: number; last_hash: string | null; errors: unknown[] };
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
  options?: { maxBytes?: number; authToken?: string | null },
): (req: unknown, res: unknown) => void;
export declare function parseArgs(raw: unknown): Record<string, unknown>;
export type JsonRpcFraming = 'newline' | 'content-length';
export interface McpStdioBridgeOptions {
  monitor: Monitor;
  clientIn: NodeJS.ReadableStream;
  clientOut: NodeJS.WritableStream;
  serverIn: NodeJS.WritableStream;
  serverOut: NodeJS.ReadableStream;
  enforce?: boolean;
  killFile?: string | null;
  onEvent?: (event: Record<string, unknown>) => void;
}
export interface McpWrapOptions {
  command: string;
  args?: string[];
  env?: Record<string, string | undefined>;
  cwd?: string;
  logPath?: string | null;
  policy?: MonitorPolicy;
  enforce?: boolean;
  haltOnCritical?: boolean;
  killFile?: string | null;
  hmacKey?: string | null;
  htmlOut?: string | null;
  reportOut?: string | null;
  notify?: Notifier | NotifierOptions | null;
  sessionId?: string | null;
  actor?: string;
  maxMemoryRecords?: number;
  stdin?: NodeJS.ReadableStream;
  stdout?: NodeJS.WritableStream;
  stderr?: NodeJS.WritableStream;
  onEvent?: (event: Record<string, unknown>) => void;
}
export declare function createJsonRpcParser(
  onMessage: (message: unknown, meta: { framing: JsonRpcFraming; raw: Buffer }) => void,
  options?: { onMalformed?: (raw: Buffer, framing: JsonRpcFraming) => void; maxMessageBytes?: number },
): { push(chunk: Buffer | string): void; flush(): void };
export declare function formatJsonRpcMessage(obj: unknown, framing?: JsonRpcFraming): Buffer;
export declare function extractMcpResponseText(msg: Record<string, unknown>): string | undefined;
export declare function createMcpStdioBridge(
  options: McpStdioBridgeOptions,
): { close(): void; pendingCount(): number };
export declare function runMcpWrap(
  options: McpWrapOptions,
): Promise<{ exitCode: number; signal: string | null; error?: Error; summary: Record<string, unknown> }>;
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
export declare function normalizeEvent(raw: Record<string, unknown>, policy?: MonitorPolicy): Record<string, unknown>;
export declare function ingest(events: unknown, logPath?: string | null, policy?: MonitorPolicy): unknown[];
export declare function readLog(logPath: string): unknown[];
export declare function detectAnomalies(records: unknown[], policy?: MonitorPolicy): Anomaly[];
export declare function summarize(records: unknown[], anomalies: Anomaly[]): Record<string, unknown>;
export declare function renderReport(records: unknown[], anomalies: Anomaly[], summary: Record<string, unknown>): string;
export declare function renderDashboard(records: unknown[], anomalies: Anomaly[], summary: Record<string, unknown>): string;
export declare function detect(text: string): Array<{ type: string; severity: Severity; start: number; end: number }>;
export declare function maskText(text: string): string;
export declare function redactValue<T>(value: T): T;
export declare function hashArgs(args?: Record<string, unknown>): string;
export declare function gateDecision(
  action: { tool?: string; args?: Record<string, unknown> },
  context?: Record<string, unknown>,
): { decision: 'allow' | 'require_approval' | 'block'; reasons: string[] };
export declare function auditRecord(event: Record<string, unknown>, policy?: MonitorPolicy): Record<string, unknown>;
export declare function luhnOk(digits: string): boolean;
