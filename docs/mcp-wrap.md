# MCP 서버 1줄 감싸기 (`mcp-wrap`) 가이드

기존 MCP(Model Context Protocol) 서버 코드를 한 줄도 고치지 않고, **Claude Desktop**이나 **Cursor** 같은 MCP 클라이언트와 서버 사이에 투명 stdio 프록시로 끼워 넣어 모든 도구 호출(`tools/call`)을 **민감정보 마스킹 + 해시 체인 감사 로그 + 정책 차단 + 긴급 정지(Kill Switch)**로 감시합니다.

- **외부 런타임 의존성 0개** (Node.js 18 이상 기본 내장 모듈만 사용)
- **API 키 연결 불필요** (완전 로컬 실행, 외부 서버로 로그 전송 없음)
- **프로토콜 안전성**: `stdout`은 JSON-RPC 2.0 프레임 전용으로만 유지하고, 모든 진단·경고 메시지는 `stderr`로만 출력합니다. newline 구분 방식과 `Content-Length` 프레임 방식을 모두 자동 인식합니다.

---

## 1. 설치 (1회)

아직 npm 공개 레지스트리에 정식 배포 전이므로 GitHub 저장소에서 바로 설치하거나 로컬 클론 경로를 사용합니다.

```bash
# 방법 A: 프로젝트/로컬 설치 (권장)
npm install github:cool25th/KoreanAISecurity

# 방법 B: 로컬 클론 후 바로 실행
git clone https://github.com/cool25th/KoreanAISecurity.git
# 실행 파일 경로: /절대경로/KoreanAISecurity/bin/korean-ai-security.js
```

---

## 2. Claude Desktop 설정 (1분 적용)

설정 파일 위치:
- macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`
- Windows: `%APPDATA%\Claude\claude_desktop_config.json`

### 적용 전 (기존 MCP 서버 설정)

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/Users/me/workspace"]
    }
  }
}
```

### 적용 후 (관찰 모드 — 기존 동작 유지, 로그만 기록)

기존 `command`와 `args` 앞에 `korean-ai-security mcp-wrap ... --`만 붙이면 됩니다. (로컬 클론을 쓰는 경우 `command`를 `"node"`, `args` 첫 항목을 `"/절대경로/KoreanAISecurity/bin/korean-ai-security.js"`로 지정하세요.)

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "node",
      "args": [
        "/절대경로/KoreanAISecurity/bin/korean-ai-security.js",
        "mcp-wrap",
        "--log", "~/.korean-ai-security/claude-mcp.jsonl",
        "--kill-file", "~/.korean-ai-security/STOP",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/Users/me/workspace"
      ]
    }
  }
}
```

> **주의**: `--` 뒤의 인자(예: 원래 MCP 서버가 사용하는 `--log`, `--config` 등)는 래퍼가 해석하지 않고 하위 MCP 서버에 그대로 전달합니다.

---

## 3. Cursor 설정 (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "node",
      "args": [
        "/절대경로/KoreanAISecurity/bin/korean-ai-security.js",
        "mcp-wrap",
        "--log", "~/.korean-ai-security/cursor-mcp.jsonl",
        "--policy", "~/.korean-ai-security/policy.json",
        "--enforce",
        "--halt-on-critical",
        "--kill-file", "~/.korean-ai-security/STOP",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/Users/me/workspace"
      ]
    }
  }
}
```

---

## 4. 정책 파일 예시 (`~/.korean-ai-security/policy.json`)

실제 MCP 서버마다 도구 이름이 다르므로(`bash`, `run_command`, `write_file` 등), `tool_aliases`로 표준 이름에 매핑해 두면 위험 인자·승인 우회·경로 이탈 규칙이 그대로 적용됩니다.

```json
{
  "tool_aliases": {
    "run_command": "shell.exec",
    "bash": "shell.exec",
    "write_file": "fs.write",
    "delete_file": "fs.delete",
    "read_file": "fs.read"
  },
  "allowed_path_prefixes": [
    "/Users/me/workspace/"
  ],
  "allowed_recipients": [
    "company.example"
  ],
  "amount_limit": 100000
}
```

> 정책 파일에 오타(`allowed_recipents` 등)나 잘못된 타입이 있으면 조용히 무시하지 않고 즉시 종료 코드 `2`로 실행을 중단합니다(fail-closed).

---

## 5. 3가지 실행 모드와 긴급 정지(Kill Switch)

| 모드 / 플래그 | 동작 방식 |
|---|---|
| 기본 (관찰 모드) | 기존 MCP 서버 동작을 바꾸지 않고, 모든 `tools/call` 인자·응답에서 시크릿·개인정보 유형을 탐지하고 원문을 마스킹해 해시 체인 JSONL에 기록 |
| `--enforce` | 정책(`--policy`)에 어긋나거나 승인 없는 고위험 도구 호출을 **하위 MCP 서버에 전달하기 전** 차단하고 JSON-RPC 오류(`-32001`) 반환 |
| `--halt-on-critical` | 관찰 모드라도 `critical` 이상징후(API 키 유출, 위험 셸 명령 등)가 1건 감지되면 즉시 Kill Switch를 자동 작동시켜 이후 모든 도구 호출 차단 |
| `--kill-file <경로>` | 세션 도중 해당 파일만 생성(`touch ~/.korean-ai-security/STOP`)하면 즉시 모든 도구 호출을 fail-closed 차단하고 `monitor.kill_switch` 이벤트를 해시 체인에 기록 |

```bash
# 실행 중인 MCP 에이전트를 1초 만에 강제 정지
touch ~/.korean-ai-security/STOP
```

---

## 6. 리포트 확인 및 로그 무결성 검증

```bash
# 1) HTML 대시보드 + 마크다운 요약 생성
node bin/korean-ai-security.js monitor-report \
  --log ~/.korean-ai-security/claude-mcp.jsonl \
  --policy ~/.korean-ai-security/policy.json \
  --html ~/.korean-ai-security/dashboard.html \
  --out ~/.korean-ai-security/report.md

# 2) 감사 로그 변조 여부 검증 (HMAC 사용 시 --hmac-env 동일 지정)
node bin/korean-ai-security.js monitor-verify \
  --log ~/.korean-ai-security/claude-mcp.jsonl
```

---

## 7. 7일 실사용(도그푸딩) 점검 체크리스트

팀 도입 전 본인 개발 환경에서 1주일만 관찰 모드로 켜두고 아래 항목을 확인해 보세요.

1. **초기 연결**: Claude Desktop / Cursor 재시작 후 기존 MCP 도구 목록과 응답 속도가 그대로 유지되는가?
2. **도구 분류**: `monitor-report` 출력의 `Unclassified tools` 목록을 보고 사용 중인 MCP 도구 이름을 `policy.tool_aliases`에 매핑했는가?
3. **오탐/미탐 점검**: 일주일 동안 쌓인 `anomalies` 중 실제 위험과 정상 작업(오탐)을 분류해 기록했는가?
4. **민감정보 비저장 확인**: `monitor.jsonl`에 실제 API 키, 전화번호, 카드번호 원문이 단 1건도 남지 않았는지 검색했는가?
5. **Kill Switch 리허설**: `--kill-file` 생성 시 다음 도구 호출이 실제로 차단되고 `-32001` 응답을 돌려주는지 확인했는가?

---

## 8. 한계와 범위 (사실 고지)

- `mcp-wrap`은 **MCP stdio JSON-RPC 경계**를 통과하는 도구 호출과 응답만 관찰·차단합니다.
- MCP 서버 바이너리가 도구 호출과 무관하게 내부에서 몰래 여는 백그라운드 네트워크 연결, Base64/은어로 우회한 의미적 유출, 사람이 승인 프롬프트를 습관적으로 계속 눌러주는 승인 피로는 이 계층만으로 막을 수 없습니다(전체 사각지대 목록: [docs/verification-structure.md](./verification-structure.md)).
- `ok` 판정은 "설정한 규칙에 걸린 기록이 없음"을 뜻하며, 에이전트 안전성의 완전한 증명이 아닙니다.
