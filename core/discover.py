#!/usr/bin/env python3
"""
core/discover.py — GitHub에서 취약점 헌팅 후보 레포를 발굴한다.

- GitHub Search API: star 범위 + 최근 push 필터로 '살아있는 중소 레포'를 긁는다
  (★500~1000 = 충분히 쓰이지만 전담 보안팀은 없는 스윗스팟)
- 룰 필터: attack surface 없는 정크(awesome/list/mirror/docs/프론트전용)를 제외하고,
           외부입력 받는 서버/앱/파서 시그널에 점수를 매긴다
- 출력: 후보 리스트(results/candidates.jsonl). LLM 트리아지(packet+agent)의 1차 재료.

AIBB-Solo 대응: 졸프 scanner.py(블라인드 입력 수집) 자리.
안전: read-only 검색. 남의 서버를 건드리지 않는다. 토큰은 .env(GITHUB_TOKEN).
"""
import os
import re
import sys
import json
import time
import argparse

import requests

try:
    from dotenv import load_dotenv
    load_dotenv()
except Exception:
    pass

API = "https://api.github.com/search/repositories"

# 음성 시그널 — attack surface 없는 레포 (제외)
JUNK = re.compile(
    r"awesome|cheat[- ]?sheet|tutorial|roadmap|curated|list of|collection|"
    r"\bindex\b|mirror|dotfiles|\bbook\b|\bnotes\b|wallpaper|\bicons?\b|theme|"
    r"\bfonts?\b|boilerplate|\bsamples?\b|\bexamples?\b|study|interview|\bdocs?\b",
    re.I,
)
# 양성 시그널 — 외부입력 받는 서버/앱/파서 (점수)
GOOD = re.compile(
    r"\bserver\b|\bapi\b|\bcms\b|upload|auth|login|parser|proxy|gateway|admin|"
    r"dashboard|framework|backend|router|graphql|render|template|\bsql\b|database|"
    r"\bhttp\b|webhook|oauth|session|deserial|\bxml\b|\byaml\b",
    re.I,
)
# 영어만 — 비-라틴 문자(한자·가나·한글·키릴·아랍·히브리 등)가 보이면 제외.
# full_name+description 가 사실상 영어/라틴일 때만 통과시킨다.
NON_LATIN = re.compile(
    r"[぀-ヿ㐀-鿿가-힣Ѐ-ӿ֐-׿؀-ۿ]"
)


def search(min_stars, max_stars, pushed_after, want, token):
    """GitHub Search API를 페이지네이션하며 raw 레포 목록을 모은다."""
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    q = f"stars:{min_stars}..{max_stars} pushed:>{pushed_after}"
    out, page = [], 1
    while len(out) < want and page <= 10:
        r = requests.get(
            API, headers=headers,
            params={"q": q, "sort": "updated", "order": "desc",
                    "per_page": 100, "page": page},
            timeout=20,
        )
        if r.status_code != 200:
            msg = r.json().get("message", "?") if r.headers.get("content-type", "").startswith("application/json") else r.text[:120]
            print(f"[!] GitHub API {r.status_code}: {msg}", file=sys.stderr)
            break
        items = r.json().get("items", [])
        if not items:
            break
        out.extend(items)
        page += 1
        time.sleep(1)  # rate limit 예의
    return out


def surface_score(repo):
    """정크/비영어면 None, 아니면 양성 시그널 종류 수(중복 제거)."""
    text = f"{repo['full_name']} {repo.get('description') or ''}"
    if JUNK.search(text) or NON_LATIN.search(text):
        return None
    return len({m.lower() for m in GOOD.findall(text)})


def main():
    # 윈도우 콘솔(cp949)에서 이모지·비ASCII 출력 시 크래시 방지
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    ap = argparse.ArgumentParser(description="GitHub 취약점 헌팅 후보 레포 발굴")
    ap.add_argument("--min-stars", type=int, default=500)
    ap.add_argument("--max-stars", type=int, default=1000)
    ap.add_argument("--pushed-after", default="2026-01-01")
    ap.add_argument("--pool", type=int, default=100, help="긁어올 raw 레포 풀 크기")
    ap.add_argument("--top", type=int, default=5, help="가지치기 후 남길 상위 후보 수")
    ap.add_argument("--out", default="results/candidates.jsonl")
    args = ap.parse_args()

    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        print("[i] GITHUB_TOKEN 없음 — rate limit 10/min로 동작 (.env 권장)", file=sys.stderr)

    raw = search(args.min_stars, args.max_stars, args.pushed_after, args.pool, token)

    cands = []
    for repo in raw:
        s = surface_score(repo)
        if s is None:
            continue
        cands.append({
            "full_name": repo["full_name"],
            "stars": repo["stargazers_count"],
            "language": repo.get("language"),
            "description": (repo.get("description") or "")[:200],
            "clone_url": repo["clone_url"],
            "pushed_at": repo.get("pushed_at"),
            "surface_score": s,
        })
    # surface_score 우선, 동점이면 stars 높은 순으로 줄세워 상위 N 가지치기
    cands.sort(key=lambda c: (-c["surface_score"], -c["stars"]))
    cands = cands[:args.top]

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        for c in cands:
            f.write(json.dumps(c, ensure_ascii=False) + "\n")

    print(f"raw={len(raw)}  top={len(cands)}  -> {args.out}")
    print("-" * 64)
    for c in cands:
        print(f"[surface:{c['surface_score']}] {c['stars']}* {c['full_name']} ({c['language']})")
        print(f"     {c['description'][:74]}")


if __name__ == "__main__":
    main()
