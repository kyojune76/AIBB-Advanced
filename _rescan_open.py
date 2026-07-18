from datetime import datetime, timezone
from core import hackerone as h

auth = h._auth()

def since_dt(s):
    if not s:
        return datetime(1970, 1, 1, tzinfo=timezone.utc)
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except Exception:
        return datetime(1970, 1, 1, tzinfo=timezone.utc)

progs = []
for p in h.iter_programs(auth=auth):
    a = p.get("attributes", {})
    if a.get("offers_bounties"):
        progs.append({
            "handle": a.get("handle"),
            "submit": a.get("submission_state"),
            "since": a.get("started_accepting_at"),
        })

open_progs = [p for p in progs if p["submit"] == "open"]
print(f"[전체 offers_bounties=True] {len(progs)}  [그 중 submission_state=open] {len(open_progs)}")
open_progs.sort(key=lambda p: since_dt(p["since"]), reverse=True)

print("\n[i] open 상태인 것만 소스코드 스코프 확인 (진짜 오래 걸림, 참고)...\n")
rows = []
for p in open_progs:
    try:
        assets = h.scope_assets(p["handle"], auth=auth, only_submittable=False)
    except Exception:
        continue
    src = [a for a in assets
           if h.classify_asset(a["asset_type"]) == "source" and a.get("eligible_for_bounty")]
    if src:
        rows.append((p["handle"], str(p["since"])[:10], len(src), [a["asset_identifier"] for a in src[:3]]))

print(f"[paid + OPEN + source] {len(rows)}개\n")
for handle, since, n, ids in rows:
    print(f"  {since}  {handle:22} src={n}")
    for i in ids:
        print(f"        - {i}")
