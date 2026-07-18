# 취약점 분석 시나리오: ydb-platform/ydb

> AIBB 자동 분석 — 2026-07-02
> 가설 1개  |  최고 확신도 0.72

---

## 가설 랭킹

### 1. YDB CLI AI Assistant exec_shell_tool popen() with LLM-controlled command — Prompt Injection to RCE

- **확신도**: 0.72
- **vuln_class**: code_eval
- **CWE**: CWE-78
- **필요 권한**: cli_user_with_ai_assistant_enabled
- **attack_path**: `Attacker injects malicious content into DB result / LLM context → LLM emits exec_shell tool_call with attacker-controlled cmd string → exec_shell_tool.cpp DoExecute() calls popen(cmd) → arbitrary shell command executed on CLI user's machine`

**근거**

- ydb/public/lib/ydb_cli/commands/interactive/ai/tools/exec_shell_tool.cpp:~110-130: popen(cmd, "r") called with cmd string derived directly from LLM tool_call arguments
- ydb/public/lib/ydb_cli/commands/interactive/ai/tools/tool_base.cpp: if (AutoAction == EToolAutoAction::Execute) { DoExecute(); } else { AskPermissions(); DoExecute(); } — Execute mode skips user confirmation entirely
- ydb/public/lib/ydb_cli/commands/interactive/common/interactive_config.h:232: TOOL_AUTO_ACTION_PROPERTY constant — configurable per-profile in CLI config file
- ydb/public/lib/ydb_cli/commands/interactive/ai/models/model_openai.cpp + model_anthropic.cpp: tool_calls from LLM response are parsed and dispatched to registered tools with no sanitization

**메모**: Attack surface: user running `ydb` CLI with AI assistant and tool_auto_action=execute. If attacker can influence DB data or LLM system prompt (e.g. via injected table content returned in SELECT), LLM may emit exec_shell tool call. EToolAutoAction::Execute bypasses AskPermissions(), so popen() fires without any user prompt. Impact = local RCE as CLI user. Severity depends on whether tool_auto_action=execute is default or opt-in — needs PoC verification.

---

*생성: AIBB-Advanced  packet.py → agent.py → report.py*
*PoC 검증 및 책임 공개는 교준님이 담당.*