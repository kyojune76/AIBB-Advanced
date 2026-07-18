#!/usr/bin/env python3
"""
hunt.py — AIBB-Advanced 진입점

  python3 hunt.py                         TUI 발굴 모드 (저장 없음, 즉시 표시)
  python3 hunt.py list                    candidates.jsonl 목록 출력
  python3 hunt.py discover ...            새 후보 발굴 및 저장
  python3 hunt.py analyze <full_name>     클론된 레포 취약점 분석 (packet→agent→report)
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone

# ─── 패턴 / 스코어링 ──────────────────────────────────────
JUNK = re.compile(
    r"awesome|cheat[- ]?sheet|tutorial|roadmap|curated|list of|collection|"
    r"\bindex\b|mirror|dotfiles|\bbook\b|\bnotes\b|wallpaper|\bicons?\b|theme|"
    r"\bfonts?\b|boilerplate|\bsamples?\b|\bexamples?\b|study|interview|\bdocs?\b|"
    r"\blinter\b|\bformatter\b|static.analys|code.analys|code.check|code.qualit|"
    r"\btracer\b|profiler|debugger|benchmark|\bmonitor\b|observ|"
    r"analyz(?:er|ing)|defect.track|fuzz(?:er|ing|test)|pentest|\bsiem\b|"
    r"vulnerability.scan|security.scan|threat.detect|malware",
    re.I,
)
NON_LATIN = re.compile(r"[぀-ヿ㐀-鿿가-힣Ѐ-ӿ֐-׿؀-ۿ]")

# 카테고리별 공격 면 패턴 — 각 카테고리 hit = +1점 (db는 +2)
ATK_CATS = {
    "network":  re.compile(r"\bserver\b|\bhttp\b|proxy|gateway|router|\bapi\b|webhook|rpc|grpc|rest", re.I),
    "auth":     re.compile(r"\bauth\b|login|oauth|session|credential|jwt|token|password|saml|sso", re.I),
    "data_in":  re.compile(r"upload|multipart|form.data|\bingest\b|file.receiv|\bimport\b|stream", re.I),
    "parse":    re.compile(r"pars(?:e|er|ing)|deserializ|\bxml\b|\byaml\b|json.pars|template|render|codec|lex(?:er|ing)", re.I),
    "db":       re.compile(r"\bsql\b|database|\bdbms\b|query.engine|nosql|storage.engine|"
                           r"timeseries|olap|oltp|graph.db|relational|index.engine|"
                           r"\brdbms\b|\bmongodb\b|\bpostgres\b|recordstore|datastore", re.I),
    "admin":    re.compile(r"admin|dashboard|\bcms\b|backend|management.system|control.panel|"
                           r"orchestrat|registry|operator", re.I),
    "rce_adj":  re.compile(r"graphql|scripting|eval|sandbox|plugin|extension|\bhook\b|"
                           r"workflow|rule.engine|expression|cron|scheduler", re.I),
}

CAT_LABEL = {
    "network":  "HTTP/API/게이트웨이",
    "auth":     "인증/세션/토큰",
    "data_in":  "파일 업로드/수신",
    "parse":    "파서/역직렬화",
    "db":       "DB/쿼리 엔진",
    "admin":    "관리 인터페이스",
    "rce_adj":  "스크립팅/플러그인",
}

LANG_BONUS = {
    "Java": 2, "Kotlin": 2, "C": 2, "C++": 2, "Scala": 1,
    "Go": 1, "Python": 1, "TypeScript": 1, "JavaScript": 1,
    "Rust": 1, "PHP": 1, "Ruby": 1, "Erlang": 1,
}

GOOD = re.compile(
    r"\bserver\b|\bapi\b|\bcms\b|upload|auth|login|parser|proxy|gateway|admin|"
    r"dashboard|framework|backend|router|graphql|render|template|\bsql\b|database|"
    r"\bhttp\b|webhook|oauth|session|deserial|\bxml\b|\byaml\b",
    re.I,
)
CANDIDATES = "results/candidates.jsonl"

DOCKER_FILES = ["Dockerfile", "docker-compose.yml", "docker-compose.yaml"]


def check_has_docker(full_name: str, headers: dict) -> bool:
    """GitHub Contents API로 Dockerfile / docker-compose.yml 존재 여부 확인."""
    import requests
    for fname in DOCKER_FILES:
        try:
            url = f"https://api.github.com/repos/{full_name}/contents/{fname}"
            r = requests.get(url, headers=headers, timeout=8)
            if r.status_code == 200:
                return True
        except Exception:
            pass
    # topics에 docker 있으면 통과
    return False


# ─── 스코어링 함수 ─────────────────────────────────────────
def score_repo(repo):
    """10점 만점 스코어 반환. junk이면 (None, [], {})."""
    text = f"{repo.get('full_name', '')} {repo.get('description') or ''}"
    if JUNK.search(text) or NON_LATIN.search(text):
        return None, [], {}

    cat_hits = {}
    for cat, pat in ATK_CATS.items():
        ms = pat.findall(text)
        if ms:
            cat_hits[cat] = sorted({m.lower() for m in ms})

    atk = sum(2 if c == "db" else 1 for c in cat_hits)
    lang = LANG_BONUS.get(repo.get("language") or "", 0)

    pushed = repo.get("pushed_at", "")
    recency = 0
    if pushed:
        try:
            dt = datetime.fromisoformat(pushed.replace("Z", "+00:00"))
            recency = 1 if (datetime.now(timezone.utc) - dt).days < 90 else 0
        except Exception:
            pass

    # Docker 토픽/설명 힌트 (+1) — 실제 확인은 check_has_docker()
    topics = repo.get("topics") or []
    docker_hint = 1 if ("docker" in topics or re.search(r"\bdocker\b", text, re.I)) else 0

    score = min(atk + lang + recency + docker_hint, 10)
    return score, list(cat_hits.keys()), cat_hits


def components_str(cat_hits):
    return " + ".join(CAT_LABEL[c] for c in cat_hits if c in CAT_LABEL)


def matched_signals(repo):
    text = f"{repo.get('full_name', '')} {repo.get('description') or ''}"
    return sorted({m.lower() for m in GOOD.findall(text)})


# ─── GitHub 검색 ──────────────────────────────────────────
def github_search(min_stars, max_stars, pool, progress_cb=None):
    import requests

    token = os.environ.get("GITHUB_TOKEN")
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    else:
        print("[!] GITHUB_TOKEN 없음 — rate limit 10/min (.env 권장)", file=sys.stderr)

    API = "https://api.github.com/search/repositories"
    q = f"stars:{min_stars}..{max_stars} pushed:>2025-10-01"
    raw, page = [], 1

    while len(raw) < pool and page <= 10:
        try:
            r = requests.get(
                API, headers=headers,
                params={"q": q, "sort": "updated", "order": "desc",
                        "per_page": 100, "page": page},
                timeout=20,
            )
        except Exception as e:
            print(f"[!] 요청 실패: {e}", file=sys.stderr)
            break

        if r.status_code == 403:
            retry_after = int(r.headers.get("Retry-After", 60))
            print(f"[!] rate limit — {retry_after}s 대기", file=sys.stderr)
            time.sleep(retry_after + 1)
            continue
        if r.status_code != 200:
            msg = r.json().get("message", r.text[:80]) if "json" in r.headers.get("content-type", "") else r.text[:80]
            print(f"[!] GitHub API {r.status_code}: {msg}", file=sys.stderr)
            break

        items = r.json().get("items", [])
        if not items:
            break
        raw.extend(items)
        if progress_cb:
            progress_cb(min(len(raw), pool), pool)
        page += 1
        time.sleep(1)

    return raw[:pool]


# ─── TUI 발굴 모드 ────────────────────────────────────────
def cmd_tui(args):
    from rich.console import Console
    from rich.table import Table
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, MofNCompleteColumn
    from rich.text import Text
    from rich import box

    console = Console()
    min_s, max_s, pool, top = args.min_stars, args.max_stars, args.pool, args.top

    console.rule(f"[bold cyan]AIBB-Advanced  헌트 시작[/bold cyan]")
    console.print(f"[dim]★{min_s}~{max_s}  pool={pool}  top={top}  저장 없음[/dim]\n")

    raw = []
    with Progress(
        SpinnerColumn(),
        TextColumn("[bold blue]{task.description}"),
        BarColumn(bar_width=30),
        MofNCompleteColumn(),
        console=console,
        transient=True,
    ) as prog:
        task = prog.add_task(f"GitHub 검색 ★{min_s}~{max_s}", total=pool)

        def cb(done, total):
            prog.update(task, completed=done)

        raw = github_search(min_s, max_s, pool, progress_cb=cb)
        prog.update(task, completed=pool)

    console.print(f"[green]검색 완료[/green] raw={len(raw)}개 → 스코어링 중...\n")

    # 스코어링
    token = os.environ.get("GITHUB_TOKEN")
    gh_headers = {"Accept": "application/vnd.github+json"}
    if token:
        gh_headers["Authorization"] = f"Bearer {token}"

    scored = []
    for repo in raw:
        score, hits, cat_hits = score_repo(repo)
        if score is None or score == 0:
            continue
        scored.append({
            "full_name":   repo["full_name"],
            "stars":       repo["stargazers_count"],
            "language":    repo.get("language") or "?",
            "description": (repo.get("description") or "")[:120],
            "clone_url":   repo["clone_url"],
            "pushed_at":   repo.get("pushed_at", ""),
            "score":       score,
            "hits":        hits,
            "cat_hits":    cat_hits,
        })

    scored.sort(key=lambda c: (-c["score"], -c["stars"]))

    # Docker 필터: 상위 후보만 API 체크 (API 호출 최소화)
    CHECK_N = min(len(scored), top * 4)
    console.print(f"[dim]Docker 이미지 체크 중 (상위 {CHECK_N}개)...[/dim]")
    cands = []
    with Progress(
        SpinnerColumn(),
        TextColumn("[bold blue]{task.description}"),
        BarColumn(bar_width=20),
        MofNCompleteColumn(),
        console=console,
        transient=True,
    ) as prog:
        dtask = prog.add_task("Dockerfile 확인", total=CHECK_N)
        for c in scored[:CHECK_N]:
            has_docker = check_has_docker(c["full_name"], gh_headers)
            c["has_docker"] = has_docker
            if has_docker:
                cands.append(c)
            prog.advance(dtask)
            time.sleep(0.3)  # secondary rate limit 방지

    console.print(f"[green]Docker 확인 완료[/green] — Docker 있는 레포 {len(cands)}개\n")
    cands = cands[:top]

    # 테이블
    table = Table(
        title=Text.from_markup(
            f"[bold]Docker 가능 취약점 후보 TOP {len(cands)}[/bold]"
            f"  (raw={len(raw)}  docker_ok={len(cands)})"
        ),
        box=box.ROUNDED, show_lines=True, expand=True,
    )
    table.add_column("#", style="dim", width=3, justify="right")
    table.add_column("점수\n/10", style="bold yellow", width=10, justify="center")
    table.add_column("★", width=6, justify="right")
    table.add_column("언어", width=11)
    table.add_column("레포", style="bold cyan", min_width=30)
    table.add_column("설명 + 핵심 부품", min_width=40)

    for i, c in enumerate(cands, 1):
        s = c["score"]
        bar = "[green]" + "█" * s + "[/green][dim]" + "░" * (10 - s) + "[/dim]"
        score_cell = Text.from_markup(f"{s}/10\n{bar}")

        comp = components_str(c["cat_hits"])
        docker_badge = "[cyan]🐳 Docker[/cyan]  " if c.get("has_docker") else ""
        desc_lines = f"{c['description'][:80]}\n{docker_badge}[blue]{comp}[/blue]"

        # DBMS 타겟이면 강조
        name_cell = c["full_name"]
        if "db" in c["hits"]:
            name_cell = f"[bold]{c['full_name']}[/bold] [yellow]◀ DB[/yellow]"

        table.add_row(
            str(i),
            score_cell,
            f"{c['stars']:,}",
            c["language"],
            Text.from_markup(name_cell),
            Text.from_markup(desc_lines),
        )

    console.print(table)
    console.print()

    # 상세 이유 출력 (TOP 5)
    console.rule("[dim]상위 5개 점수 근거[/dim]")
    for i, c in enumerate(cands[:5], 1):
        lines = []
        for cat, kws in c["cat_hits"].items():
            lines.append(f"  [cyan]{CAT_LABEL[cat]}[/cyan]: {', '.join(kws[:4])}")
        lang_b = LANG_BONUS.get(c["language"], 0)
        if lang_b:
            lines.append(f"  [magenta]언어 보너스[/magenta]: {c['language']} (+{lang_b})")
        console.print(f"\n[bold]{i}. {c['full_name']}[/bold]  [{c['score']}/10]")
        for l in lines:
            console.print(l)

    console.print()
    console.print(
        f"[dim]저장하려면: [bold]python3 hunt.py discover "
        f"--min-stars {min_s} --max-stars {max_s} "
        f"--pool {pool} --top {top}[/bold][/dim]"
    )


# ─── list 서브커맨드 ──────────────────────────────────────
def cmd_list(args):
    from rich.console import Console
    from rich.table import Table
    from rich.text import Text
    from rich import box

    path = args.file
    if not os.path.exists(path):
        print(f"[!] {path} 없음 — 먼저 `python3 hunt.py discover` 실행", file=sys.stderr)
        sys.exit(1)

    with open(path, encoding="utf-8") as f:
        rows = [json.loads(l) for l in f if l.strip()]

    if not rows:
        print("[i] 후보 없음")
        return

    console = Console()
    table = Table(title=f"[bold]저장된 후보[/bold]  ({path})", box=box.ROUNDED, show_lines=True)
    table.add_column("#", style="dim", width=3, justify="right")
    table.add_column("score", width=6, justify="center")
    table.add_column("★", width=6, justify="right")
    table.add_column("언어", width=11)
    table.add_column("레포", style="bold cyan")
    table.add_column("signals", style="dim")

    for i, r in enumerate(rows, 1):
        sigs = ", ".join(matched_signals(r))
        sc = r.get("surface_score", "?")
        table.add_row(
            str(i), str(sc), str(r.get("stars", "?")),
            (r.get("language") or "?")[:10],
            r.get("full_name", "?"),
            Text.from_markup(
                f"{(r.get('description') or '')[:60]}\n[blue]{sigs}[/blue]"
            ),
        )

    console.print(table)


# ─── analyze 서브커맨드 ──────────────────────────────────
def cmd_analyze(args):
    import sys
    sys.path.insert(0, os.path.dirname(__file__))
    from core import packet as pkt_mod
    from core import agent as agent_mod
    from core import report as report_mod

    full_name = args.repo  # e.g. "ydb-platform/ydb"
    slug = full_name.replace("/", "-")

    # 레포 루트 결정
    if args.path:
        repo_root = args.path
    else:
        repo_root = os.path.join("workdir", slug)
        # 없으면 shallow clone
        if not os.path.isdir(repo_root):
            from rich.console import Console
            Console().print(f"[yellow]workdir/{slug} 없음 — shallow clone 시작[/yellow]")
            clone_url = f"https://github.com/{full_name}.git"
            subprocess.run(
                ["git", "clone", "--depth", "1", "--filter=blob:none", clone_url, repo_root],
                check=True,
            )

    # 1. 콜드스타트 패킷
    packet = pkt_mod.build(repo_root, full_name)

    # 2. ReAct 루프
    hypotheses = agent_mod.run(packet, out_dir="results/scenarios", verbose=True)

    # 3. 결과 출력 + MD 저장
    hyp_path = os.path.join("results/scenarios", slug, "hypotheses.jsonl")
    loaded = report_mod.load_hypotheses(hyp_path)
    report_mod.print_ranking(loaded, full_name)
    md_path = report_mod.write_scenario_md(loaded, full_name, "results/scenarios")
    from rich.console import Console
    Console().print(f"\n[green]시나리오 저장[/green] → {md_path}")


# ─── discover 서브커맨드 ──────────────────────────────────
def cmd_discover(args):
    cmd = [
        sys.executable, "core/discover.py",
        "--min-stars", str(args.min_stars),
        "--max-stars", str(args.max_stars),
        "--pool",      str(args.pool),
        "--top",       str(args.top),
        "--out",       args.out,
    ]
    subprocess.run(cmd, check=True)


# ─── 메인 ────────────────────────────────────────────────
def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    try:
        from dotenv import load_dotenv
        load_dotenv()
    except Exception:
        pass

    ap = argparse.ArgumentParser(
        prog="hunt.py",
        description="AIBB-Advanced 진입점  —  인자 없이 실행하면 TUI 발굴 모드",
    )
    ap.add_argument("--min-stars", type=int, default=700)
    ap.add_argument("--max-stars", type=int, default=1500)
    ap.add_argument("--pool",      type=int, default=300,  help="GitHub에서 긁어올 raw 레포 수")
    ap.add_argument("--top",       type=int, default=20,   help="최종 표시할 후보 수")

    sub = ap.add_subparsers(dest="cmd")

    p_list = sub.add_parser("list", help="candidates.jsonl 목록 출력")
    p_list.add_argument("--file", default=CANDIDATES)
    p_list.set_defaults(func=cmd_list)

    p_anal = sub.add_parser("analyze", help="레포 취약점 분석 (packet→agent→report)")
    p_anal.add_argument("repo", help="full_name (예: ydb-platform/ydb)")
    p_anal.add_argument("--path", default=None, help="로컬 레포 경로 (없으면 workdir/<slug> 자동 사용)")
    p_anal.set_defaults(func=cmd_analyze)

    p_disc = sub.add_parser("discover", help="새 후보 발굴 및 저장")
    p_disc.add_argument("--min-stars", type=int, default=500)
    p_disc.add_argument("--max-stars", type=int, default=2000)
    p_disc.add_argument("--pool",      type=int, default=300)
    p_disc.add_argument("--top",       type=int, default=10)
    p_disc.add_argument("--out",       default=CANDIDATES)
    p_disc.set_defaults(func=cmd_discover)

    args = ap.parse_args()

    if args.cmd is None:
        # 서브커맨드 없음 → TUI 발굴 모드
        args.func = cmd_tui
        args.func(args)
    else:
        args.func(args)


if __name__ == "__main__":
    main()
