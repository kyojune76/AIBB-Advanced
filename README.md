# AIBB-Bugbounty

인가된 **버그바운티 스코프**를 대상으로 한 **화이트박스 자율 취약점 추정 시스템**.
연구판 [AIBB-Advanced](../AIBB-Advanced)의 실전(수익화) 갈래 — 같은 추정 엔진을 "CVE 발굴"이 아니라
"**스코프 안의 인가된 타겟에서 검증 가능한, 근거 붙은 취약점 후보**"를 뽑는 데 재조준한다.

## 왜 AIBB-Advanced를 본떴나 (핵심 다리)
많은 버그바운티 프로그램(HackerOne / Bugcrowd / Intigriti / YesWeHack)은 **오픈소스거나 소스가 공개**돼 있다
(GitLab, Mattermost, Nextcloud, Discourse, Grafana, Rocket.Chat …).
이런 타겟이면 두 세계의 장점을 동시에 갖는다:
- **화이트박스 소스 분석** — AIBB의 강점. 코드를 읽고 "이 구조라서 취약하다" 가설을 싸게 만든다.
- **스코프 안의 인가된 라이브 타겟** — 랜덤 OSS CVE 헌팅에는 없는 것. 가설을 실제로 **PoC 검증**하고
  플랫폼을 통해 신고하면 **포상(bounty)** 으로 이어진다.

## 무엇이 바뀌었나 (AIBB-Advanced → AIBB-Bugbounty)
| | AIBB-Advanced (연구) | AIBB-Bugbounty (실전) |
|---|---|---|
| 타겟 선정 | GitHub star 범위 검색 (아무 살아있는 OSS) | **인가된 바운티 스코프에 묶인 레포만** |
| 인가 근거 | 메인테이너 대상 책임공개 규범 | **프로그램 스코프 = 나에게 부여된 접근권한** |
| 검증 위치 | 내가 띄운 로컬 인스턴스에서만 | 로컬 인스턴스 **또는 스코프 안 라이브 타겟**(프로그램 RoE 한도 내, 최소 재현) |
| 산출물 | CVE (PoC는 사람) | **포상(bounty)** (+경우에 따라 CVE) |
| 법적 프레임 | 공개 규범 | 플랫폼 safe-harbor + (한국 거주자) 정보통신망법. 스코프 규율은 메모리 `bugbounty-scope-policy` 계승 |

## 역할 분담 (계승)
- **AIBB가 한다**: 인가된 스코프 중 소스공개 타겟 발굴 → "이 구조라서 취약하다" 가설·근거 생성 → 확신도 랭킹
- **사람(연구자)이 한다**: 타겟 최종 선정 · **스코프 재확인** · PoC 작성/검증 · 플랫폼 신고

AIBB는 신고를 대신하지 않는다. **"스코프 안에서 PoC로 검증할 가치가 있는, 근거 붙은 후보를 확신도 순으로 정렬"** 한다.

## 파이프라인
```
scope → discover → packet → agent(ReAct) → hypothesis → report
 └ 인가 프로그램   └ 소스공개 타겟   └ clone+sink맵   └ read_file/grep   └ 가설+확신도   └ 랭킹
   +스코프 등록      선별                                    (+스코프 태그)
```
1. **scope** *(신규)* — 참여 중인 프로그램을 등록: 플랫폼·핸들·in-scope 자산(도메인/와일드카드)·
   소스공개 여부+레포 URL·자동스캔 허용 여부·bounty/VDP. 모든 후보는 반드시 한 프로그램에 묶인다.
2. **discover** *(재조준)* — star 무작위 검색 대신, 등록된 스코프 중 **소스공개 타겟**을 선별
   (AIBB-Advanced의 룰 필터·surface 스코어링은 정크 컷 용도로 재사용).
3. **packet** — clone 후 트리·의존성·sink 맵(위험 패턴 grep)으로 '콜드스타트 패킷' 생성 *(계승)*
4. **agent** — ReAct 루프. 패킷을 보고 read_file/grep으로 의심 지점을 줌인 *(계승)*
5. **hypothesis** — `submit_hypothesis(file, line, vuln_class, why, reachability, confidence)` **+ program/scope 태그**
6. **report** — 확신도 랭킹 출력 (+ 어느 스코프·어느 자산에서 검증할지)

## 안전·합법 (스코프 규율이 최우선)
> 세부 규정은 메모리 `bugbounty-scope-policy` / `bugbounty_current_status` 참조. 요약:
- **스코프 밖 = 위법.** 인가된 프로그램의 스코프가 곧 접근권한. 타겟이 프로그램 스코프에 묶이지 않으면 라이브 테스트 금지.
- **소스 검색·clone·정적분석은 read-only.** 남이 운영 중인 서비스를 임의로 공격하지 않는다.
- **라이브 검증은 최소 재현.** 프로그램 RoE 준수(자동스캔 허용 여부·레이트리밋). DoS·대량요청 금지(정보통신망법 §48③).
- 가능하면 **본인이 띄운 로컬 인스턴스에서 먼저 검증**, 라이브 타겟은 최종 확인만.
- 실제 PII/타인 데이터에 닿으면 **즉시 중단**, 저장·다운로드 금지, 신고 시 사실 고지.
- **책임 있는 공개**: 패치·허가 전 미공개. 신고는 **플랫폼 공식 채널로만**.
- API 키·토큰은 `.env` (하드코딩 금지).

## 사용
```bash
cp .env.example .env   # ANTHROPIC_API_KEY, GITHUB_TOKEN 채우기
pip install -r requirements.txt

# (예정) 스코프 등록 후 소스공개 타겟 발굴
python3 hunt.py analyze <full_name>   # 등록된 스코프의 레포 분석 (packet→agent→report)
```
> ⚠️ 현재 `discover.py`는 아직 AIBB-Advanced의 GitHub star 검색 그대로다.
> **다음 작업**: 스코프 등록(scope) + 소스공개 타겟 선별로 재조준 (CLAUDE.md "현재 진행 현황" 참조).

## HackerOne 타겟 서칭 — 실전 플레이북
matomo·discourse·mainwp·wordpoints를 실제로 뚫어보며 축적한 "타겟을 어떻게 고르고, 무엇을
먼저 확인해야 시간을 안 날리는지"는 **CLAUDE.md의 "HackerOne 타겟 서칭 방법론"** 절에 정리돼
있다. 요약하면: submission_state는 매번 fresh 재확인, scope instruction 말고 전체 policy 원문
을 읽을 것, DBMS 카테고리는 이미 막다른 길로 확인 완료, 초성숙 플래그십 타겟은 회피, 패치-diff
(최근 SECURITY 커밋에서 자매버그 사냥)는 효과는 있지만 dupe 위험이 있으니 FEATURE 커밋 쪽도
같이 볼 것.
