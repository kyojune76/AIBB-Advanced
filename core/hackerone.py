#!/usr/bin/env python3
"""
core/hackerone.py — HackerOne Hacker API 클라이언트.

discover 단계의 1차 재료: "내가 참여 가능한 HackerOne 프로그램과 그 in-scope 자산(소프트웨어/시스템)"을
공식 API로 가져온다. 스크래핑 대신 공식 Hacker API 사용 → ToS 안전 + 구조화된 스코프 데이터.

인증: HTTP Basic (API 토큰 아이디:토큰값). 토큰은 .env 에:
    HACKERONE_API_USERNAME=<토큰 식별자>
    HACKERONE_API_TOKEN=<토큰 값>
발급: HackerOne → Settings → API Token (https://hackerone.com/settings/api_token)

Rate limit(공식): 읽기 분당 600. 예의상 요청 간 짧게 sleep 하고 429 시 backoff.
안전: read-only 조회만. 여기서 어떤 라이브 타겟도 공격하지 않는다.
"""
import os
import sys
import time

import requests

try:
    from dotenv import load_dotenv
    load_dotenv()
except Exception:
    pass

BASE = "https://api.hackerone.com/v1/hackers"

# AIBB 화이트박스 소스리뷰가 성립하는 자산 = 진짜 소스코드만
SOURCE_ASSET_TYPES = {"SOURCE_CODE"}
# 실행파일(바이너리) — 리버싱 대상. 소스리뷰와 다른 스킬셋이라 분리한다.
BINARY_ASSET_TYPES = {"DOWNLOADABLE_EXECUTABLES"}
# 웹 공격면 자산 타입
WEB_ASSET_TYPES = {"URL", "WILDCARD", "API"}


class HackerOneError(RuntimeError):
    pass


def _auth():
    user = os.environ.get("HACKERONE_API_USERNAME")
    token = os.environ.get("HACKERONE_API_TOKEN")
    if not (user and token):
        raise HackerOneError(
            "HackerOne API 자격 없음 — .env 에 HACKERONE_API_USERNAME / HACKERONE_API_TOKEN 설정.\n"
            "발급: HackerOne → Settings → API Token."
        )
    return (user, token)


def _get(path, params=None, auth=None, _retries=3):
    """단일 GET. 429면 Retry-After 만큼 대기 후 재시도."""
    auth = auth or _auth()
    url = path if path.startswith("http") else f"{BASE}{path}"
    r = requests.get(
        url, auth=auth, params=params or {},
        headers={"Accept": "application/json"}, timeout=30,
    )
    if r.status_code == 429 and _retries > 0:
        wait = int(r.headers.get("Retry-After", 30))
        print(f"[!] HackerOne rate limit — {wait}s 대기", file=sys.stderr)
        time.sleep(wait + 1)
        return _get(path, params, auth, _retries - 1)
    if r.status_code == 401:
        raise HackerOneError("401 Unauthorized — API 토큰/아이디 확인.")
    if r.status_code != 200:
        raise HackerOneError(f"HackerOne API {r.status_code}: {r.text[:200]}")
    return r.json()


def iter_programs(auth=None):
    """참여 가능한 프로그램을 페이지네이션하며 순회. (GET /programs)"""
    auth = auth or _auth()
    url = f"{BASE}/programs"
    while url:
        data = _get(url, params={"page[size]": 100}, auth=auth)
        for item in data.get("data", []):
            yield item
        url = (data.get("links") or {}).get("next")
        if url:
            time.sleep(0.2)  # rate limit 예의


def get_structured_scopes(handle, auth=None):
    """한 프로그램의 in-scope 자산 목록. (GET /programs/{handle}/structured_scopes)"""
    auth = auth or _auth()
    scopes, url = [], f"{BASE}/programs/{handle}/structured_scopes"
    while url:
        data = _get(url, params={"page[size]": 100}, auth=auth)
        scopes.extend(data.get("data", []))
        url = (data.get("links") or {}).get("next")
        if url:
            time.sleep(0.2)
    return scopes


def scope_assets(handle, auth=None, only_submittable=True):
    """structured_scopes 를 평평한 dict 리스트로 정규화한다.

    반환 항목: {asset_type, asset_identifier, eligible_for_bounty,
                eligible_for_submission, max_severity, instruction}
    only_submittable=True 면 제출 대상(eligible_for_submission)만 남긴다.
    """
    out = []
    for s in get_structured_scopes(handle, auth=auth):
        a = s.get("attributes", {})
        if only_submittable and not a.get("eligible_for_submission", False):
            continue
        out.append({
            "asset_type":              a.get("asset_type"),
            "asset_identifier":        a.get("asset_identifier"),
            "eligible_for_bounty":     a.get("eligible_for_bounty"),
            "eligible_for_submission": a.get("eligible_for_submission"),
            "max_severity":            a.get("max_severity"),
            "instruction":             (a.get("instruction") or "")[:300],
            "created_at":              a.get("created_at"),
        })
    return out


def classify_asset(asset_type):
    """자산 타입 → AIBB 처리 경로 힌트."""
    if asset_type in SOURCE_ASSET_TYPES:
        return "source"   # 진짜 소스코드 → 화이트박스 엔진 직접 적용
    if asset_type in BINARY_ASSET_TYPES:
        return "binary"   # 실행파일 → 리버싱 (별도 스킬)
    if asset_type in WEB_ASSET_TYPES:
        return "web"      # URL 매핑 후 소스공개 여부 별도 확인 필요
    return "other"        # mobile / hardware / etc.


if __name__ == "__main__":
    # 스모크 테스트: 프로그램 몇 개와 스코프 자산 타입 분포를 찍어본다.
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    try:
        auth = _auth()
    except HackerOneError as e:
        print(e, file=sys.stderr)
        sys.exit(1)

    n = 0
    for prog in iter_programs(auth=auth):
        attr = prog.get("attributes", {})
        handle = attr.get("handle")
        print(f"- {handle}  offers_bounties={attr.get('offers_bounties')}  "
              f"state={attr.get('state')}")
        n += 1
        if n >= 5:
            break
    print(f"[i] 상위 {n}개 프로그램 표시 (전체 순회는 iter_programs).")
