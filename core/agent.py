#!/usr/bin/env python3
"""
core/agent.py — ReAct 루프.

패킷을 받아 Claude API tool_use 루프로 취약점 가설을 생성한다.
졸프 tool_use_attack_bot 대응.

흐름:
  콜드스타트 패킷 (트리 + sink맵 + few-shot 패턴)
      ↓
  Claude: 분석 계획 수립
      ↓
  [read_file / grep] × N회
      ↓
  submit_hypothesis (확신도 붙은 가설)
      ↓
  results/scenarios/<slug>/hypotheses.jsonl
"""
import json
import os
import textwrap

import anthropic

from core.tools import TOOL_SCHEMAS, dispatch

MODEL = "claude-sonnet-4-6"
MAX_TOKENS = 8192
MAX_TURNS = 30   # tool_use 최대 라운드 (무한루프 방지)


def _fmt_similar(patterns: list[dict]) -> str:
    if not patterns:
        return "(없음)"
    parts = []
    for p in patterns[:3]:
        parts.append(
            f"- [{p.get('id')}] {p.get('title')}\n"
            f"  trigger: {', '.join(p.get('trigger_signals', [])[:5])}\n"
            f"  attack_path: {p.get('attack_path','')}\n"
            f"  confirmed: {p.get('confirmed','')}  advisory: {p.get('advisory','')}"
        )
    return "\n".join(parts)


def _fmt_sinks(sink_map: dict) -> str:
    if not sink_map:
        return "(없음)"
    parts = []
    for cls, hits in sink_map.items():
        sample = hits[:5]
        parts.append(f"[{cls}]\n" + "\n".join(f"  {h}" for h in sample))
        if len(hits) > 5:
            parts.append(f"  ... ({len(hits)-5} more)")
    return "\n".join(parts)


def build_system_prompt(packet: dict) -> str:
    similar_str = _fmt_similar(packet.get("similar_patterns", []))
    sink_str = _fmt_sinks(packet.get("sink_map", {}))

    return textwrap.dedent(f"""\
    당신은 오픈소스 화이트박스 취약점 분석 에이전트(AIBB)입니다.
    목표: 코드베이스를 분석해 **CVE로 이어질 수 있는, 근거 붙은 취약점 가설**을 생성한다.

    ## 분석 대상
    - 레포: {packet['full_name']}
    - 언어: {packet.get('language') or '미확인'}

    ## 분석 철학
    1. **화이트박스 블라인드**: CVE/CWE 라벨 없이 코드 자체에서 추론.
    2. **탑다운**: sink 맵 → source 추적 → 도달 가능성 판단.
    3. **근거 필수**: 파일명:라인 없이 submit_hypothesis 금지.
    4. **확신도 솔직**: 모르면 낮게. 코드로 확인된 것만 높게.

    ## 과거 확인된 유사 취약점 패턴 (few-shot)
    {similar_str}

    ## 정적 sink 신호 (grep 사전 스캔)
    {sink_str}

    ## 작업 지시
    1. sink 맵의 가장 위험한 신호부터 시작해 read_file/grep으로 데이터 흐름 추적.
    2. 외부입력(source)이 sink에 도달하는 경로가 보이면 **즉시** submit_hypothesis. 더 파지 말고 먼저 제출.
    3. 확신도 0.55 이상이면 제출한다. 완벽한 증거를 기다리지 말 것.
    4. 최소 1개, 최대 5개 가설 제출 후 분석 종료.
    5. 15턴 안에 최소 1개 제출. 못 찾으면 "가능성 있음" 수준(0.55)으로라도 제출.
    6. 작업 중간에 생각을 한국어로 짧게 서술해도 좋음.
    7. grep 사용 시 반드시 glob(예: "*.cpp") 또는 path를 지정해 타임아웃을 방지.
    """)


def _user_packet_msg(packet: dict) -> str:
    tree_snippet = "\n".join(packet.get("tree", "").splitlines()[:60])
    dep_keys = list(packet.get("deps", {}).keys())
    entries = packet.get("entry_points", [])

    # 의존성 내용은 첫 번째 파일 20줄만
    deps_preview = ""
    for fname, content in list(packet.get("deps", {}).items())[:1]:
        deps_preview = f"{fname}:\n" + "\n".join(content.splitlines()[:20])

    return textwrap.dedent(f"""\
    ## 디렉토리 트리 (depth 2, 상위 60줄)
    ```
    {tree_snippet}
    ```

    ## 의존성 파일 목록
    {', '.join(dep_keys) if dep_keys else '없음'}

    {deps_preview}

    ## 진입점 후보
    {chr(10).join(entries[:8]) if entries else '없음'}

    분석을 시작하십시오. read_file/grep 으로 직접 코드를 탐색하십시오.
    """)


def run(packet: dict, out_dir: str, verbose: bool = True) -> list[dict]:
    """
    ReAct 루프 실행.
    반환값: submit된 가설 목록.
    """
    client = anthropic.Anthropic()

    repo_root = packet["repo_root"]
    slug = packet["full_name"].replace("/", "-")
    hyp_path = os.path.join(out_dir, slug, "hypotheses.jsonl")
    os.makedirs(os.path.dirname(hyp_path), exist_ok=True)

    system = build_system_prompt(packet)
    messages = [{"role": "user", "content": _user_packet_msg(packet)}]

    submitted: list[dict] = []
    turn = 0

    if verbose:
        print(f"\n[agent] 시작: {packet['full_name']}  →  {hyp_path}")
        print(f"[agent] 모델: {MODEL}  max_turns={MAX_TURNS}\n")

    while turn < MAX_TURNS:
        turn += 1
        if verbose:
            print(f"[agent] turn {turn}/{MAX_TURNS} ...", end=" ", flush=True)

        # 턴 소진 경고: 남은 턴이 8개인데 제출이 없으면 강제 독촉
        if turn == MAX_TURNS - 8 and not submitted:
            messages.append({
                "role": "user",
                "content": (
                    "[시스템] 경고: 턴이 8개 남았습니다. "
                    "지금까지 발견한 근거로 submit_hypothesis를 지금 호출하십시오. "
                    "confidence 0.5 이상이면 즉시 제출 가능합니다. "
                    "추가 조사보다 제출이 먼저입니다."
                ),
            })
            if verbose:
                print(f"\n[agent] ⚠️  턴 소진 경고 주입 (제출 {len(submitted)}개)\n", end="")

        response = client.messages.create(
            model=MODEL,
            max_tokens=MAX_TOKENS,
            system=system,
            tools=TOOL_SCHEMAS,
            messages=messages,
        )

        if verbose:
            print(f"stop={response.stop_reason}")

        # 응답 메시지를 히스토리에 추가
        messages.append({"role": "assistant", "content": response.content})

        # 텍스트 블록 출력
        for block in response.content:
            if block.type == "text" and verbose:
                print(f"[agent] 💬 {block.text[:300]}")

        # 종료 조건
        if response.stop_reason == "end_turn":
            if verbose:
                print("[agent] 에이전트 종료 (end_turn)")
            break

        # tool_use 처리
        if response.stop_reason == "tool_use":
            tool_results = []
            for block in response.content:
                if block.type != "tool_use":
                    continue

                tool_name = block.name
                tool_input = block.input

                if verbose:
                    args_preview = json.dumps(tool_input, ensure_ascii=False)[:120]
                    print(f"[agent] 🔧 {tool_name}({args_preview})")

                result_str = dispatch(tool_name, tool_input, repo_root, hyp_path)

                if verbose:
                    print(f"[agent]    → {result_str[:200]}")

                # submit_hypothesis 추적
                if tool_name == "submit_hypothesis":
                    submitted.append({**tool_input, "_turn": turn})

                tool_results.append({
                    "type": "tool_result",
                    "tool_use_id": block.id,
                    "content": result_str,
                })

            messages.append({"role": "user", "content": tool_results})
        else:
            break

    if verbose:
        print(f"\n[agent] 완료 — 가설 {len(submitted)}개 제출  →  {hyp_path}")

    return submitted
