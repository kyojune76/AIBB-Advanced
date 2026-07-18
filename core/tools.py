#!/usr/bin/env python3
"""
core/tools.py — agent.py 가 호출하는 툴 구현체.

Claude tool_use 스키마와 실제 실행 함수를 함께 정의한다.
졸프 tools.py 대응: read_file / grep / submit_hypothesis
"""
import json
import os
import re
import subprocess

# ─── 툴 스키마 (Claude API tool_use 포맷) ────────────────
TOOL_SCHEMAS = [
    {
        "name": "read_file",
        "description": (
            "레포 내 파일을 읽는다. offset/limit 으로 범위 지정 가능. "
            "큰 파일은 잘라서 읽을 것."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "path":   {"type": "string", "description": "레포 루트 기준 상대 경로"},
                "offset": {"type": "integer", "description": "시작 라인 (1-indexed, 기본 1)"},
                "limit":  {"type": "integer", "description": "읽을 라인 수 (기본 120)"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "grep",
        "description": (
            "레포 내 파일들을 정규식으로 검색한다. "
            "결과는 file:line:content 형식으로 반환."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "pattern":   {"type": "string", "description": "grep 정규식"},
                "path":      {"type": "string", "description": "검색 경로 (기본: 전체 레포)"},
                "glob":      {"type": "string", "description": "파일 필터 (예: '*.java', '*.go')"},
                "context":   {"type": "integer", "description": "전후 컨텍스트 라인 수 (기본 3)"},
                "max_results": {"type": "integer", "description": "최대 결과 수 (기본 30)"},
            },
            "required": ["pattern"],
        },
    },
    {
        "name": "submit_hypothesis",
        "description": (
            "취약점 가설을 제출한다. "
            "근거가 충분히 쌓였을 때 호출. 확신도는 0.0~1.0."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "title":       {"type": "string", "description": "한 줄 요약 (영어)"},
                "vuln_class":  {"type": "string", "description": "CWE 카테고리 키 (예: code_eval, sql_injection)"},
                "cwe":         {"type": "string", "description": "CWE 번호 (예: CWE-94)"},
                "confidence":  {"type": "number", "description": "확신도 0.0~1.0"},
                "attack_path": {"type": "string", "description": "source → sink 데이터 흐름"},
                "evidence":    {"type": "array",  "items": {"type": "string"},
                               "description": "근거 (파일:라인 형식 포함)"},
                "auth_required": {"type": "string", "description": "필요 권한 (예: any_user, admin)"},
                "notes":       {"type": "string", "description": "추가 메모"},
            },
            "required": ["title", "vuln_class", "confidence", "attack_path", "evidence"],
        },
    },
]


# ─── 툴 실행 함수 ─────────────────────────────────────────
def run_read_file(repo_root: str, path: str, offset: int = 1, limit: int = 120) -> str:
    abs_path = os.path.join(repo_root, path.lstrip("/"))
    if not os.path.isfile(abs_path):
        return f"[error] 파일 없음: {path}"
    try:
        with open(abs_path, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
        start = max(0, offset - 1)
        chunk = lines[start: start + limit]
        result = "".join(f"{start + i + 1:4d} | {l}" for i, l in enumerate(chunk))
        total = len(lines)
        result += f"\n[총 {total}줄, {offset}~{min(offset+limit-1, total)} 표시]"
        return result
    except Exception as e:
        return f"[error] {e}"


DEFAULT_SOURCE_GLOBS = [
    "*.cpp", "*.c", "*.h", "*.java", "*.go",
    "*.py", "*.ts", "*.js", "*.rs", "*.rb", "*.php", "*.scala",
]


def run_grep(
    repo_root: str,
    pattern: str,
    path: str = ".",
    glob: str | None = None,
    context: int = 3,
    max_results: int = 30,
) -> str:
    search_path = os.path.join(repo_root, path.lstrip("/")) if path != "." else repo_root

    if glob:
        cmd = ["grep", "-rn", f"--include={glob}", "-E", pattern, search_path]
    else:
        # glob 없으면 소스파일만 스캔 (142k 파일 전체 스캔 타임아웃 방지)
        cmd = ["grep", "-rn"] + [f"--include={g}" for g in DEFAULT_SOURCE_GLOBS] + ["-E", pattern, search_path]

    if context > 0:
        cmd += [f"-C{context}"]

    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=20,
            encoding="utf-8", errors="replace",
        )
        lines = result.stdout.splitlines()
        # 절대 경로 → 레포 루트 기준 상대 경로로 변환
        out = []
        for l in lines[:max_results * (context * 2 + 2)]:
            out.append(l.replace(repo_root + os.sep, "").replace(repo_root + "/", ""))
        if not out:
            return "[grep] 결과 없음"
        if len(lines) > max_results * (context * 2 + 2):
            out.append(f"[... 결과 많음, 상위 {max_results}개만 표시]")
        return "\n".join(out)
    except subprocess.TimeoutExpired:
        return "[error] grep timeout"
    except Exception as e:
        return f"[error] {e}"


def run_submit_hypothesis(
    out_path: str,
    title: str,
    vuln_class: str,
    confidence: float,
    attack_path: str,
    evidence: list[str],
    cwe: str = "",
    auth_required: str = "unknown",
    notes: str = "",
) -> str:
    record = {
        "title": title,
        "vuln_class": vuln_class,
        "cwe": cwe,
        "confidence": round(confidence, 3),
        "attack_path": attack_path,
        "evidence": evidence,
        "auth_required": auth_required,
        "notes": notes,
    }
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
    return f"[submit_hypothesis] 저장 완료 → {out_path}  (confidence={confidence:.2f})"


def dispatch(tool_name: str, tool_input: dict, repo_root: str, hyp_path: str) -> str:
    """agent.py 가 tool_use 블록 받았을 때 라우팅."""
    if tool_name == "read_file":
        return run_read_file(
            repo_root,
            tool_input["path"],
            tool_input.get("offset", 1),
            tool_input.get("limit", 120),
        )
    elif tool_name == "grep":
        return run_grep(
            repo_root,
            tool_input["pattern"],
            tool_input.get("path", "."),
            tool_input.get("glob"),
            tool_input.get("context", 3),
            tool_input.get("max_results", 30),
        )
    elif tool_name == "submit_hypothesis":
        return run_submit_hypothesis(
            hyp_path,
            tool_input["title"],
            tool_input["vuln_class"],
            tool_input["confidence"],
            tool_input["attack_path"],
            tool_input["evidence"],
            tool_input.get("cwe", ""),
            tool_input.get("auth_required", "unknown"),
            tool_input.get("notes", ""),
        )
    else:
        return f"[error] 알 수 없는 툴: {tool_name}"
