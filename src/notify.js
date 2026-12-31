'use strict';
// Alert delivery for behavior-monitor anomalies: Slack / KakaoWork
// incoming webhooks, KakaoTalk "send to me" memo API, a generic
// JSON webhook (for Kakao Alimtalk providers etc., which need their
// own template/sender approval), and SMTP email (see docs/alerts.md).
//
// Safety rules:
// - Messages carry anomaly type/severity/tool/time only. Args, response
//   text, and raw secrets/personal data are never included; the detail
//   string still passes through maskText() as a second line of defense.
// - Webhook URLs and access tokens are credentials: read them from the
//   environment, never commit them, and they are never logged or
//   returned in results/errors.
// - Delivery failure never throws into the agent; notify() resolves
//   with per-channel results.
const net = require('net');
const tls = require('tls');
const crypto = require('crypto');
const { maskText } = require('./privacy-guard');

const SEVERITY_RANK = { medium: 1, high: 2, critical: 3 };
const rank = (s) => SEVERITY_RANK[s] ?? 0;

function clean(value, max = 200) {
  return maskText(String(value ?? '')).slice(0, max);
}

// Build the alert text. Only whitelisted fields are read from each
// anomaly, so extra fields (args, response, ...) cannot leak.
function formatAlert(anomalies, summary, options = {}) {
  const title = clean(options.title ?? 'AI 비서 행동 모니터링 알림', 80);
  const list = (anomalies ?? []).slice(0, options.maxItems ?? 10);
  const lines = [`[${title}]`];
  if (summary) {
    lines.push(`판정: ${clean(summary.verdict ?? '-', 20)} · 이벤트 ${summary.events ?? '-'}건 · 이상 ${summary.anomalies ?? list.length}건`);
  }
  for (const a of list) {
    lines.push(`- [${clean(a.severity, 20)}] ${clean(a.type, 60)}`
      + `${a.tool ? ` (${clean(a.tool, 60)})` : ''}`
      + `${a.ts ? ` ${clean(a.ts, 40)}` : ''}`
      + `${a.detail ? ` — ${clean(a.detail, 160)}` : ''}`);
  }
  if ((anomalies ?? []).length > list.length)
    lines.push(`…외 ${anomalies.length - list.length}건 (상세는 로컬 리포트 확인)`);
  lines.push('원문 비밀·개인정보는 이 알림에 포함되지 않습니다. 휴리스틱 1차 신호이므로 사람 검토가 필요합니다.');
  return lines.join('\n');
}

function assertWebhookUrl(url, label) {
  let u;
  try { u = new URL(url); } catch { throw new TypeError(`${label}: invalid webhook URL`); }
  const local = ['localhost', '127.0.0.1', '::1'].includes(u.hostname);
  if (u.protocol !== 'https:' && !(local && u.protocol === 'http:'))
    throw new TypeError(`${label}: webhook URL must be https`);
  return u.toString();
}

async function postJson(fetchImpl, url, payload, { headers = {}, timeoutMs = 5000, retries = 1 } = {}) {
  let lastError = null;
  for (let attempt = 0; attempt <= retries; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetchImpl(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...headers },
        body: typeof payload === 'string' ? payload : JSON.stringify(payload),
        signal: controller.signal,
      });
      clearTimeout(timer);
      if (res.ok) return { ok: true, status: res.status };
      lastError = { ok: false, status: res.status };
      if (res.status < 500) return lastError; // 4xx: retrying will not help
    } catch (err) {
      clearTimeout(timer);
      // Never surface the URL or token: error name only.
      lastError = { ok: false, status: null, error: err?.name ?? 'Error' };
    }
    if (attempt < retries) await new Promise((r) => setTimeout(r, 200 * (attempt + 1)));
  }
  return lastError ?? { ok: false, status: null };
}

// Channel factories. Each returns { name, send(text, context) }.
function slackChannel({ webhookUrl, fetchImpl = fetch, timeoutMs, retries } = {}) {
  const url = assertWebhookUrl(webhookUrl, 'slack');
  return { name: 'slack',
    send: (text) => postJson(fetchImpl, url, { text }, { timeoutMs, retries }) };
}

// KakaoWork incoming webhook (channel bot). Payload: { text }.
function kakaoWorkChannel({ webhookUrl, fetchImpl = fetch, timeoutMs, retries } = {}) {
  const url = assertWebhookUrl(webhookUrl, 'kakaowork');
  return { name: 'kakaowork',
    send: (text) => postJson(fetchImpl, url, { text }, { timeoutMs, retries }) };
}

// KakaoTalk "나에게 보내기" (memo) API. Needs a user OAuth access token
// with talk_message scope; token refresh is the caller's job. The token
// is sent only in the Authorization header to kapi.kakao.com.
function kakaoMemoChannel({ accessToken, fetchImpl = fetch, timeoutMs, retries,
  linkUrl = 'https://aikorsec.com' } = {}) {
  if (!accessToken) throw new TypeError('kakao-memo: accessToken required');
  return { name: 'kakao-memo', send: (text) => {
    const template = {
      object_type: 'text',
      text: text.slice(0, 200), // Kakao text template limit
      link: { web_url: linkUrl, mobile_web_url: linkUrl },
    };
    const body = new URLSearchParams({ template_object: JSON.stringify(template) });
    return postJson(fetchImpl, 'https://kapi.kakao.com/v2/api/talk/memo/default/send',
      body.toString(), { timeoutMs, retries, headers: {
        authorization: `Bearer ${accessToken}`,
        'content-type': 'application/x-www-form-urlencoded',
      } });
  } };
}

// Generic JSON webhook: { text, verdict, anomalies: [{type,severity,tool,ts}] }.
// Use this for an Alimtalk provider relay or any internal gateway; extra
// headers (provider auth) come from the caller, typically env vars.
function genericWebhookChannel({ webhookUrl, headers = {}, fetchImpl = fetch,
  timeoutMs, retries, name = 'webhook' } = {}) {
  const url = assertWebhookUrl(webhookUrl, name);
  const safeHeaders = {};
  for (const [k, v] of Object.entries(headers || {})) {
    if (/[\r\n]/.test(String(k)) || /[\r\n]/.test(String(v))) {
      throw new TypeError(`${name}: invalid header containing CR/LF`);
    }
    safeHeaders[k] = String(v);
  }
  return { name, send: (text, context = {}) => postJson(fetchImpl, url, {
    text,
    verdict: context.summary?.verdict ?? null,
    anomalies: (context.anomalies ?? []).map((a) => ({
      type: clean(a.type, 60), severity: clean(a.severity, 20),
      tool: a.tool ? clean(a.tool, 60) : null, ts: a.ts ?? null,
    })),
  }, { headers: safeHeaders, timeoutMs, retries }) };
}


// --- SMTP email channel (zero-dependency, node:net + node:tls) ---
// Credentials come from the caller (environment); they are used only
// for AUTH LOGIN to the configured host and never logged or returned.
// The message body is the same masked alert text as other channels:
// anomaly type/severity/tool/time only, no raw secrets/personal data.
function parseAddress(value, label) {
  const raw = String(value ?? '').trim();
  if (!raw || /[\r\n]/.test(raw)) throw new TypeError(`email: invalid ${label}`);
  const match = raw.match(/^(?:[^<>]*<)?([^\s<>@]+@[^\s<>@]+\.[^\s<>@]+)>?$/);
  if (!match) throw new TypeError(`email: invalid ${label}`);
  return { raw, address: match[1] };
}
function parseRecipients(to) {
  const list = (Array.isArray(to) ? to : String(to ?? '').split(','))
    .map((v) => String(v).trim()).filter(Boolean);
  if (!list.length) throw new TypeError('email: to required');
  return list.map((v) => parseAddress(v, 'to'));
}
function encodeHeader(value) {
  const v = clean(value, 120).replace(/[\r\n]+/g, ' ');
  return /^[\x20-\x7e]*$/.test(v) ? v
    : `=?UTF-8?B?${Buffer.from(v, 'utf8').toString('base64')}?=`;
}
function buildEmailMessage({ from, to, subject, text, date = new Date() }) {
  const body = Buffer.from(maskText(String(text ?? '')), 'utf8')
    .toString('base64').replace(/(.{76})/g, '$1\r\n');
  const domain = from.address.split('@')[1] || 'localhost';
  return [
    `From: ${from.raw}`,
    `To: ${to.map((r) => r.raw).join(', ')}`,
    `Subject: ${encodeHeader(subject)}`,
    `Date: ${date.toUTCString()}`,
    `Message-ID: <${crypto.randomUUID()}@${domain}>`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: base64',
    '',
    body,
    '',
  ].join('\r\n');
}

// Minimal SMTP client: greeting, EHLO, STARTTLS (required by default
// on non-secure ports), AUTH LOGIN, MAIL/RCPT/DATA, QUIT.
// `transportImpl` can be injected in tests so no real mail is sent.
function smtpSend({ host, port, secure, requireTls, user, pass, from, to,
  message, timeoutMs = 10000, ehloName = 'localhost' }) {
  return new Promise((resolve) => {
    let socket = null;
    let buffer = '';
    let waiter = null;
    let settled = false;
    const finish = (result, { abrupt = false } = {}) => {
      if (settled) return;
      settled = true;
      try {
        if (abrupt) socket?.destroy();
        else socket?.end();
      } catch { /* ignore */ }
      resolve(result);
    };
    const fail = (error) => finish({ ok: false, status: null, error }, { abrupt: true });
    const timer = setTimeout(() => fail('TimeoutError'), timeoutMs);
    const done = (result, opts) => { clearTimeout(timer); finish(result, opts); };

    function attach(sock) {
      socket = sock;
      sock.setEncoding('utf8');
      sock.on('data', (chunk) => {
        buffer += chunk;
        // A reply ends with "<code> " at line start (multiline uses "-").
        const m = buffer.match(/(?:^|\r\n)(\d{3}) [^\r\n]*(?:\r\n|$)/);
        if (m && waiter) {
          const reply = buffer; buffer = '';
          const w = waiter; waiter = null;
          w({ code: Number(m[1]), text: reply });
        }
      });
      sock.on('error', (err) => fail(err?.code ?? err?.name ?? 'Error'));
      sock.on('close', () => { if (!settled) fail('ConnectionClosed'); });
    }
    const readReply = () => new Promise((res) => { waiter = res; });
    const command = async (line, expect) => {
      socket.write(line + '\r\n');
      const reply = await readReply();
      if (expect && !expect.includes(reply.code)) {
        const err = new Error('smtp'); err.smtpCode = reply.code; throw err;
      }
      return reply;
    };

    (async () => {
      try {
        const connectOpts = { host, port, servername: host };
        attach(secure ? tls.connect(connectOpts) : net.connect(connectOpts));
        await new Promise((res, rej) => {
          socket.once(secure ? 'secureConnect' : 'connect', res);
          socket.once('error', rej);
        });
        let reply = await readReply();
        if (reply.code !== 220) throw Object.assign(new Error('smtp'), { smtpCode: reply.code });
        reply = await command(`EHLO ${ehloName}`, [250]);
        if (!secure && /STARTTLS/i.test(reply.text)) {
          await command('STARTTLS', [220]);
          const plain = socket;
          plain.removeAllListeners('data');
          attach(tls.connect({ socket: plain, servername: host }));
          await new Promise((res, rej) => {
            socket.once('secureConnect', res); socket.once('error', rej);
          });
          reply = await command(`EHLO ${ehloName}`, [250]);
        } else if (!secure && requireTls) {
          return done({ ok: false, status: null, error: 'TlsRequired' });
        }
        if (user) {
          await command('AUTH LOGIN', [334]);
          await command(Buffer.from(user, 'utf8').toString('base64'), [334]);
          await command(Buffer.from(pass ?? '', 'utf8').toString('base64'), [235]);
        }
        await command(`MAIL FROM:<${from.address}>`, [250]);
        for (const rcpt of to) await command(`RCPT TO:<${rcpt.address}>`, [250, 251]);
        await command('DATA', [354]);
        socket.write(message.replace(/\r\n\./g, '\r\n..') + '\r\n.\r\n');
        reply = await readReply();
        if (reply.code !== 250)
          return done({ ok: false, status: reply.code, error: 'SmtpRejected' });
        try { socket.write('QUIT\r\n'); } catch { /* ignore */ }
        done({ ok: true, status: 250 });
      } catch (err) {
        // Error code/name only: host, user, and password never surface.
        done({ ok: false, status: err?.smtpCode ?? null,
          error: err?.smtpCode ? 'SmtpRejected' : (err?.code ?? err?.name ?? 'Error') });
      }
    })();
  });
}

function emailChannel({ host, port, secure, requireTls = true, user, pass,
  from, to, subject = 'AI 비서 행동 모니터링 알림', timeoutMs, retries = 0,
  transportImpl = smtpSend } = {}) {
  if (!host || /[\s\r\n]/.test(String(host))) throw new TypeError('email: host required');
  const fromAddr = parseAddress(from, 'from');
  const recipients = parseRecipients(to);
  const isSecure = secure ?? (Number(port) === 465);
  const smtpPort = Number(port ?? (isSecure ? 465 : 587));
  if (!Number.isInteger(smtpPort) || smtpPort < 1 || smtpPort > 65535)
    throw new TypeError('email: invalid port');
  if (user && pass === undefined) throw new TypeError('email: pass required with user');
  return { name: 'email', send: async (text) => {
    const message = buildEmailMessage({ from: fromAddr, to: recipients,
      subject, text: maskText(String(text ?? '')) });
    let last = null;
    for (let attempt = 0; attempt <= retries; attempt++) {
      try {
        last = await transportImpl({ host: String(host), port: smtpPort,
          secure: isSecure, requireTls, user, pass, from: fromAddr,
          to: recipients, message, timeoutMs });
      } catch (err) {
        last = { ok: false, status: null, error: err?.name ?? 'Error' };
      }
      if (last.ok) return last;
      // Default retries=0: retrying after DATA could duplicate mail.
      if (attempt < retries) await new Promise((r) => setTimeout(r, 200 * (attempt + 1)));
    }
    return last ?? { ok: false, status: null };
  } };
}

// Notifier: severity filter + per-anomaly cooldown dedupe + batched send.
// notify() never rejects; it resolves to per-channel results.
function createNotifier(options = {}) {
  const channels = options.channels ?? [];
  const minRank = rank(options.minSeverity ?? 'high');
  const cooldownMs = options.cooldownMs ?? 10 * 60 * 1000;
  const title = options.title;
  const now = options.now ?? Date.now;
  const sentAt = new Map(); // dedupe key -> last sent epoch ms

  function select(anomalies) {
    const t = now();
    // Periodically prune expired cooldown keys to prevent unbounded Map growth.
    if (cooldownMs > 0 && sentAt.size > 500) {
      for (const [k, ts] of sentAt.entries()) {
        if (t - ts >= cooldownMs) sentAt.delete(k);
      }
    }
    const fresh = [];
    for (const a of anomalies ?? []) {
      if (rank(a.severity) < minRank) continue;
      const key = `${a.type}|${a.tool ?? ''}|${a.args_hash ?? ''}`;
      if (cooldownMs > 0 && t - (sentAt.get(key) ?? -Infinity) < cooldownMs) continue;
      sentAt.set(key, t);
      fresh.push(a);
    }
    return fresh;
  }

  async function notify(anomalies, summary) {
    const fresh = select(anomalies);
    if (!fresh.length || !channels.length)
      return { sent: false, anomalies: fresh.length, results: [] };
    const text = formatAlert(fresh, summary, { title });
    const results = await Promise.all(channels.map(async (ch) => {
      try { return { channel: ch.name, ...(await ch.send(text, { anomalies: fresh, summary })) }; }
      catch (err) { return { channel: ch.name, ok: false, status: null, error: err?.name ?? 'Error' }; }
    }));
    return { sent: results.some((r) => r.ok), anomalies: fresh.length, results };
  }

  return { notify, channels: channels.map((c) => c.name) };
}

// Build a notifier from environment variables (values never logged):
//   SLACK_WEBHOOK_URL, KAKAOWORK_WEBHOOK_URL, KAKAO_ACCESS_TOKEN,
//   ALERT_WEBHOOK_URL (generic / Alimtalk relay),
//   SMTP_HOST + SMTP_FROM + SMTP_TO (email; optional SMTP_PORT,
//   SMTP_SECURE=true|false, SMTP_USER, SMTP_PASS, SMTP_SUBJECT,
//   SMTP_REQUIRE_TLS=false only for a trusted local relay)
function notifierFromEnv(env = process.env, options = {}) {
  const channels = [];
  if (env.SLACK_WEBHOOK_URL) channels.push(slackChannel({ webhookUrl: env.SLACK_WEBHOOK_URL, ...options }));
  if (env.KAKAOWORK_WEBHOOK_URL) channels.push(kakaoWorkChannel({ webhookUrl: env.KAKAOWORK_WEBHOOK_URL, ...options }));
  if (env.KAKAO_ACCESS_TOKEN) channels.push(kakaoMemoChannel({ accessToken: env.KAKAO_ACCESS_TOKEN, ...options }));
  if (env.ALERT_WEBHOOK_URL) channels.push(genericWebhookChannel({ webhookUrl: env.ALERT_WEBHOOK_URL, ...options }));
  const smtpKeys = ['SMTP_HOST', 'SMTP_PORT', 'SMTP_SECURE', 'SMTP_USER',
    'SMTP_PASS', 'SMTP_FROM', 'SMTP_TO', 'SMTP_SUBJECT', 'SMTP_REQUIRE_TLS'];
  if (smtpKeys.some((k) => env[k])) {
    const missing = ['SMTP_HOST', 'SMTP_FROM', 'SMTP_TO'].filter((k) => !env[k]);
    if (missing.length)
      throw new TypeError(`email: missing ${missing.join(', ')}`);
    const bool = (v) => v === undefined ? undefined : /^(1|true|yes)$/i.test(v);
    channels.push(emailChannel({
      host: env.SMTP_HOST, port: env.SMTP_PORT ? Number(env.SMTP_PORT) : undefined,
      secure: bool(env.SMTP_SECURE), requireTls: bool(env.SMTP_REQUIRE_TLS) ?? true,
      user: env.SMTP_USER, pass: env.SMTP_PASS, from: env.SMTP_FROM,
      to: env.SMTP_TO, subject: env.SMTP_SUBJECT || undefined,
      timeoutMs: options.timeoutMs, retries: options.retries,
      transportImpl: options.transportImpl,
    }));
  }
  return createNotifier({ ...options, channels });
}

module.exports = { createNotifier, notifierFromEnv, formatAlert,
  slackChannel, kakaoWorkChannel, kakaoMemoChannel, genericWebhookChannel,
  emailChannel };
