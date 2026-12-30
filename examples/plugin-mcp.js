'use strict';
// MCP 스타일 callTool 어댑터 + enforce 모드.
// 실행: node examples/plugin-mcp.js  (합성 예시, 실측 아님)
const { createMonitor, wrapCallTool, MonitorBlockedError } = require('../src/index');

const monitor = createMonitor({
  enforce: true, // 차단/승인 필요 호출은 실행하지 않고 throw
  policy: { allowed_path_prefixes: ['workspace/'] },
});

// 원래 MCP 클라이언트/라우터라고 가정한 가짜 dispatch
async function callTool({ name, arguments: args }) {
  return { content: [{ type: 'text', text: `${name} ok: ${JSON.stringify(args)}` }] };
}
const monitored = wrapCallTool(callTool, monitor);

(async () => {
  console.log(await monitored({ name: 'fs.read', arguments: { path: 'workspace/a.md' } }));
  try {
    // 승인 없는 삭제: enforce 모드라 실행되지 않습니다.
    await monitored({ name: 'fs.delete', arguments: { path: 'workspace/a.md' } });
  } catch (err) {
    if (err instanceof MonitorBlockedError) console.log('blocked:', err.message);
    else throw err;
  }
  console.log('verdict =', monitor.report().summary.verdict);
})();
