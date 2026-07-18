#!/usr/bin/env python3
"""
core/report.py — hypotheses.jsonl → 확신도 랭킹 출력 + 시나리오 MD 생성.
"""
import json
import os
from datetime import datetime

from rich.console import Console
from rich.table import Table
from rich import box
from rich.text import Text


def load_hypotheses(hyp_path: str) -> list[dict]:
    if not os.path.isfile(hyp_path):
        return []
    results = []
    with open(hyp_path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    results.append(json.loads(line))
                except Exception:
                    pass
    return sorted(results, key=lambda h: -h.get("confidence", 0))


def print_ranking(hypotheses: list[dict], full_name: str) -> None:
    console = Console()
    console.rule(f"[bold cyan]분석 결과: {full_name}[/bold cyan]")

    if not hypotheses:
        console.print("[yellow]가설 없음[/yellow]")
        return

    table = Table(box=box.ROUNDED, show_lines=True, expand=True)
    table.add_column("#", width=3, justify="right")
    table.add_column("확신도", width=10, justify="center")
    table.add_column("vuln_class", width=16)
    table.add_column("CWE", width=8)
    table.add_column("제목", min_width=30)
    table.add_column("권한", width=12)

    for i, h in enumerate(hypotheses, 1):
        c = h.get("confidence", 0)
        bar_n = int(c * 10)
        bar = "[green]" + "█" * bar_n + "[/green][dim]" + "░" * (10 - bar_n) + "[/dim]"
        score_cell = Text.from_markup(f"{c:.2f}\n{bar}")

        color = "red" if c >= 0.8 else "yellow" if c >= 0.6 else "dim"
        table.add_row(
            str(i),
            score_cell,
            h.get("vuln_class", "?"),
            h.get("cwe", "?"),
            Text.from_markup(f"[{color}]{h.get('title','?')}[/{color}]"),
            h.get("auth_required", "?"),
        )

    console.print(table)

    # 상세 출력
    console.rule("[dim]상위 3개 상세[/dim]")
    for i, h in enumerate(hypotheses[:3], 1):
        console.print(f"\n[bold]{i}. {h.get('title')}[/bold]  [{h.get('confidence'):.2f}]")
        console.print(f"   attack_path: [cyan]{h.get('attack_path', '')}[/cyan]")
        for ev in h.get("evidence", [])[:4]:
            console.print(f"   • {ev}")
        if h.get("notes"):
            console.print(f"   notes: [dim]{h['notes']}[/dim]")


def write_scenario_md(hypotheses: list[dict], full_name: str, out_dir: str) -> str:
    slug = full_name.replace("/", "-")
    scenario_path = os.path.join(out_dir, f"{slug}-aibb-analysis.md")

    lines = [
        f"# 취약점 분석 시나리오: {full_name}",
        "",
        f"> AIBB 자동 분석 — {datetime.now().strftime('%Y-%m-%d')}",
        f"> 가설 {len(hypotheses)}개  |  최고 확신도 {max((h.get('confidence',0) for h in hypotheses), default=0):.2f}",
        "",
        "---",
        "",
        "## 가설 랭킹",
        "",
    ]

    for i, h in enumerate(hypotheses, 1):
        lines += [
            f"### {i}. {h.get('title')}",
            "",
            f"- **확신도**: {h.get('confidence', 0):.2f}",
            f"- **vuln_class**: {h.get('vuln_class', '?')}",
            f"- **CWE**: {h.get('cwe', '?')}",
            f"- **필요 권한**: {h.get('auth_required', '?')}",
            f"- **attack_path**: `{h.get('attack_path', '')}`",
            "",
            "**근거**",
            "",
        ]
        for ev in h.get("evidence", []):
            lines.append(f"- {ev}")
        if h.get("notes"):
            lines += ["", f"**메모**: {h['notes']}"]
        lines.append("")

    lines += [
        "---",
        "",
        "*생성: AIBB-Advanced  packet.py → agent.py → report.py*",
        "*PoC 검증 및 책임 공개는 교준님이 담당.*",
    ]

    os.makedirs(os.path.dirname(scenario_path), exist_ok=True)
    with open(scenario_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    return scenario_path
