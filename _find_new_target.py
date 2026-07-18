"""Full paid+open scan → source-code scope → GitHub metadata → rank by low-competition signal.

Low-competition signal = (1) scope asset added recently (created_at) → other hunters
haven't seen it yet, (2) low star count → low visibility, (3) repo still active
(recent push, not archived) → real, alive code worth reading.

Excludes: already-explored handles/repos this project has burned time on, known
DBMS dead-end category, and hyper-mature flagship targets (duplicate-saturated).
Crypto/blockchain re-opened this run (교준님 지시, 2026-07-17) — flagged, not filtered.

Also emits a second bucket: URL/WILDCARD/API-only scope (no visible source) ranked
by scope created_at recency, since there's no GitHub star/push signal for these —
freshness-to-scope is the only low-competition proxy available. NOTE: these are
blackbox candidates for methodology purposes only; this script does not contact
any live target. Actually testing one requires a different (non-source-review)
approach and the project's live-verification safety rules.
"""
import os
import re
import sys
import time
from datetime import datetime, timezone

import requests
from core import hackerone as h

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

auth = h._auth()
GH_TOKEN = os.environ.get("GITHUB_TOKEN")
GH_HEADERS = {"Accept": "application/vnd.github+json"}
if GH_TOKEN:
    GH_HEADERS["Authorization"] = f"Bearer {GH_TOKEN}"

# 이미 시간 태운 program handle (완전 제외) — 크립토는 이번 런에서 재개방, 목록에서 뺌
EXCLUDE_HANDLES = {
    "matomo", "discourse", "mainwp", "mainwp-child", "wordpoints",
    "wordpress", "gitlab", "cloudflare", "nodejs", "shopify", "github",
    "mongodb", "elastic", "databricks", "mariadb", "redis-vdp",
    "privy-bbp",
}
# 이미 딥다이브 끝난 특정 repo (프로그램은 살아있으니 다른 asset은 봐도 됨)
EXCLUDE_REPOS = {
    "kiwicom/request-session", "kiwicom/js-iam-middleware",
    "automattic/jetpack",
}
# 필터링은 안 하고 표시만 (크립토/블록체인 — 다른 스킬셋이라 언어 컬럼 보고 직접 판단)
CRYPTO_KEYWORDS = re.compile(
    r"\b(crypto|blockchain|token sale|defi|web3|nft|smart contract|wallet)\b", re.I
)
DBMS_KEYWORDS = re.compile(
    r"\b(database engine|dbms|sql server|query engine)\b", re.I
)

GH_RE = re.compile(r"github\.com/([\w.\-]+)/([\w.\-]+)", re.I)
SIMPLE_RE = re.compile(r"^([\w.\-]+)/([\w.\-]+)$")


def extract_repo(identifier):
    if not identifier:
        return None
    m = GH_RE.search(identifier)
    if m:
        return f"{m.group(1)}/{m.group(2).removesuffix('.git')}"
    m = SIMPLE_RE.match(identifier.strip())
    if m:
        return f"{m.group(1)}/{m.group(2)}"
    return None


def gh_repo_meta(full_name, _retries=2):
    r = requests.get(f"https://api.github.com/repos/{full_name}", headers=GH_HEADERS, timeout=20)
    if r.status_code == 403 and _retries > 0:
        reset = int(r.headers.get("X-RateLimit-Reset", time.time() + 30))
        wait = max(1, reset - int(time.time())) + 1
        print(f"[!] GitHub rate limit — {wait}s 대기", file=sys.stderr)
        time.sleep(min(wait, 60))
        return gh_repo_meta(full_name, _retries - 1)
    if r.status_code != 200:
        return None
    return r.json()


def days_ago(iso):
    if not iso:
        return None
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
        return (datetime.now(timezone.utc) - dt).days
    except Exception:
        return None


print("[1/3] 프로그램 순회 (paid + open, DBMS/기제외만 필터, 크립토는 태그만)...")
progs = []
crypto_flag = {}
n_seen = 0
for p in h.iter_programs(auth=auth):
    n_seen += 1
    a = p.get("attributes", {})
    handle = a.get("handle")
    if not a.get("offers_bounties") or a.get("submission_state") != "open":
        continue
    if handle in EXCLUDE_HANDLES:
        continue
    name = a.get("name") or ""
    policy = a.get("policy") or ""
    if DBMS_KEYWORDS.search(name) or DBMS_KEYWORDS.search(policy):
        continue
    crypto_flag[handle] = bool(CRYPTO_KEYWORDS.search(name) or CRYPTO_KEYWORDS.search(policy))
    progs.append(handle)
print(f"      전체 {n_seen}개 프로그램 → paid+open+미제외 {len(progs)}개 "
      f"(크립토태그 {sum(crypto_flag.values())}개 포함)")

print("[2/3] 각 프로그램 스코프 조회 (source + web-only 둘 다 수집)...")
candidates = []       # source-code 자산
web_candidates = []   # URL/WILDCARD/API 자산 (소스 없음)
for handle in progs:
    try:
        assets = h.scope_assets(handle, auth=auth, only_submittable=False)
    except Exception as e:
        print(f"      [skip] {handle}: {e}", file=sys.stderr)
        continue
    for asset in assets:
        if not asset.get("eligible_for_bounty"):
            continue
        kind = h.classify_asset(asset["asset_type"])
        if kind == "source":
            repo = extract_repo(asset["asset_identifier"])
            if not repo or repo in EXCLUDE_REPOS:
                continue
            candidates.append({"handle": handle, "repo": repo, "max_severity": asset.get("max_severity"),
                                "crypto": crypto_flag.get(handle, False)})
        elif kind == "web":
            web_candidates.append({
                "handle": handle, "identifier": asset["asset_identifier"],
                "asset_type": asset["asset_type"], "max_severity": asset.get("max_severity"),
                "created_at": asset.get("created_at"), "crypto": crypto_flag.get(handle, False),
            })
print(f"      source+eligible_for_bounty 자산 {len(candidates)}개 (repo 추출 성공분)")
print(f"      web-only(URL/WILDCARD/API)+eligible_for_bounty 자산 {len(web_candidates)}개")

print("[3/3] GitHub 메타데이터 조회 (stars/최근커밋/archived)...")
rows = []
seen_repos = set()
for c in candidates:
    if c["repo"] in seen_repos:
        continue
    seen_repos.add(c["repo"])
    meta = gh_repo_meta(c["repo"])
    if not meta:
        continue
    if meta.get("archived") or meta.get("fork"):
        continue
    stars = meta.get("stargazers_count", 0)
    pushed = meta.get("pushed_at")
    push_age = days_ago(pushed)
    if push_age is None or push_age > 365:  # 1년 넘게 방치 → 스킵
        continue
    rows.append({
        "handle": c["handle"], "repo": c["repo"], "stars": stars,
        "push_age_days": push_age, "max_severity": c["max_severity"],
        "lang": meta.get("language"), "crypto": c["crypto"],
    })
    time.sleep(0.05)

rows.sort(key=lambda r: r["stars"])

print(f"\n=== [소스코드] 후보 {len(rows)}개 (별 적음 순) ===\n")
for r in rows:
    tag = "CRYPTO" if r["crypto"] else ""
    print(f"  ★{r['stars']:<6} push<{r['push_age_days']:>3}d  sev={str(r['max_severity']):<8} "
          f"{r['lang'] or '?':<12} {tag:<7}{r['handle']:<20} {r['repo']}")

# web-only(URL/WILDCARD/API, 소스 없음) — GitHub 신호가 없으니 스코프 등록 최신순으로 정렬
for w in web_candidates:
    w["created_days_ago"] = days_ago(w.get("created_at"))
web_candidates = [w for w in web_candidates if w["created_days_ago"] is not None]
web_candidates.sort(key=lambda w: w["created_days_ago"])

print(f"\n=== [소스 없음 / URL·API 스코프] 후보 {len(web_candidates)}개 (스코프 등록 최신순 — 상위 40) ===\n")
for w in web_candidates[:40]:
    tag = "CRYPTO" if w["crypto"] else ""
    print(f"  scope+{w['created_days_ago']:>4}d  {w['asset_type']:<9} sev={str(w['max_severity']):<8} "
          f"{tag:<7}{w['handle']:<20} {w['identifier']}")
