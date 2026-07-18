# AIBB-Bugbounty 프로젝트 컨텍스트

## Overview
인가된 **버그바운티 스코프** 대상 **화이트박스 자율 취약점 추정 시스템**.
연구판 [AIBB-Advanced](../AIBB-Advanced)의 실전(수익화) 갈래. 같은 추정 엔진을 재사용하되,
목표를 "CVE 발굴"에서 "**스코프 안 인가된 타겟에서 검증 가능한 근거 붙은 취약점 후보**"로 재조준.
소유자는 이교준(kyojune76) — **"교준님"으로 호칭, "영주님" 절대 금지**. 단독 산출물이자 본인 지적재산.

## 핵심 다리 (왜 이 방향인가)
버그바운티 프로그램 상당수(GitLab·Mattermost·Nextcloud·Discourse·Grafana 등)는 **오픈소스/소스공개**.
→ AIBB의 화이트박스 소스 분석을 그대로 쓰면서, 랜덤 OSS와 달리 **스코프 안의 인가된 라이브 타겟**에서
PoC를 실제 검증하고 **포상**까지 받는다. 소스공개 바운티 타겟 = AIBB 엔진의 최적 적용처.

## 안전 범위 (CRITICAL — 스코프 규율이 최우선)
- **스코프 밖 = 위법.** 인가된 프로그램의 스코프가 곧 접근권한. 타겟이 등록된 프로그램 스코프에
  묶이지 않으면 라이브 테스트 금지. (한국 거주자 → 정보통신망법 §48 적용, 판례상 권한초과 자체가 침입)
- **소스 검색·clone·정적분석은 read-only.** 남이 운영 중인 서비스를 임의로 공격하지 않는다.
- **라이브 검증은 최소 재현.** 프로그램 RoE 준수(자동스캔 허용 여부·레이트리밋 확인). DoS·대량요청 금지(§48③).
  가능하면 **본인 로컬 인스턴스에서 먼저 검증**, 라이브 타겟은 최종 확인만.
- 실제 PII/타인 데이터에 닿으면 **즉시 중단**, 저장·다운로드 금지, 신고 시 사실 고지.
- **책임 있는 공개**: 패치·허가 전 미공개. 신고는 **플랫폼 공식 채널로만**.
- API 키·토큰은 절대 하드코딩 X, `.env` 사용 (ANTHROPIC_API_KEY, GITHUB_TOKEN).
- 모든 코드 변경 전 git commit 으로 백업.
> 규정 전문은 프로젝트 메모리 `bugbounty-scope-policy`, 현황은 `bugbounty_current_status` 참조.

## 아키텍처 철학 (계승)
- **화이트박스 블라인드**: 코드는 주되 **취약점 위치·CVE·CWE 라벨은 가린다**.
- **추정 엔진(해상도별 하나의 능력)**: "코드/시그널 보고 여기 뭔가 있다를 싸게 추정하기".
  레포해상도=발굴 / 경로해상도=분석 / 후보해상도=트리아지.
- **탑다운**: 가장 어려운 핵심(크로스파일 도달 가능성)을 먼저 마주치되,
  첫 구현은 콜그래프 없이 read_file/grep 만으로 가고 막히는 지점에서 콜그래프를 추가한다.
- **웹 중심 sink**: 실전 바운티는 웹/API 취약점(XSS·업로드·SSRF·SQLi·SSTI·인증)이 주류.
  sinks.py 를 이 방향으로 강화한다.

## 역할 분담
- **AIBB**: 인가된 스코프 중 소스공개 타겟 발굴 → "이 구조라서 취약하다" 가설·근거 → 확신도 랭킹.
  신고를 대신하지 않고 **"스코프 안에서 PoC로 검증할 가치가 있는 후보를 확신도 순 정렬"** 한다.
- **사람(교준님)**: 타겟 최종 선정 · **스코프 재확인** · PoC 작성/검증 · 플랫폼 신고.
- 사람 PoC 가 후보 하나를 스코프 안에서 참으로 증명하면 → 그게 포상(+경우에 따라 CVE).

## 구조 (AIBB-Advanced 엔진 계승 + 재조준)
```
hunt.py          진입점: 발굴→추정 파이프라인
core/
  scope.py       (신규) 인가 프로그램·in-scope 자산·소스공개 여부 등록/조회   [TODO]
  discover.py    현재: GitHub star 검색 그대로 → 재조준 대상 (스코프 기반 선별) [재조준]
  sinks.py       언어 무관 위험패턴 카탈로그 → 웹 sink 강화                   [강화중]
  packet.py      clone → 트리+의존성+sink맵 = 콜드스타트 패킷                 [계승]
  agent.py       ReAct 루프 (read_file/grep 으로 줌인)                        [계승]
  tools.py       read_file/grep + submit_hypothesis (+program/scope 태그)     [계승/소폭]
  report.py      확신도 랭킹 출력 (+어느 스코프·자산에서 검증)                 [계승/소폭]
results/         추정 결과 jsonl 누적
workdir/         clone된 레포 임시 (gitignore)
```

## HackerOne 타겟 서칭 방법론 (2026-07-10~12 실전으로 축적, 매 세션 갱신할 것)

### 발견 파이프라인 (core/hackerone.py, 검증됨)
```
iter_programs(auth) → offers_bounties=True 필터 → submission_state=open 필터
  → scope_assets(handle) → classify_asset() 로 source/binary/web/other 분류
  → source 우선 (화이트박스 강점 발휘 지점)
```

### ⚠️ 타겟 좁히기 전에 반드시 할 것 (전부 실전에서 시간 날려서 얻은 교훈)
1. **`submission_state`를 매번 fresh하게 재확인한다.** 예전 스캔 스냅샷을 믿지 말 것 —
   프로그램은 시간이 지나며 `open`↔`paused`를 오간다. mainwp/wordpoints 둘 다 7/10 스캔 땐
   후보였는데 7/12엔 `paused`라 헛수고했음. **코드 분석 들어가기 전에 이 필드부터 확인.**
2. **구조화된 scope의 `instruction` 필드만 보지 말고, 프로그램의 전체 `policy` 텍스트를
   반드시 읽는다** (`GET /programs/{handle}` 의 `attributes.policy`, `iter_programs`로도 나옴).
   scope instruction엔 없는 제외 조항이 policy 본문에 숨어있을 수 있다.
   예: MainWP는 "HTTP sniffing/tampering 익스플로잇은 안 받음, 전부 HTTPS로 가정"이라는
   조항이 있어서 — 우리가 코드로 찾은 서명 검증 취약점(재전송 공격류) 자체가 애초에
   정책상 무효였음. 이 확인을 code-dive보다 먼저 해야 시간 낭비를 막는다.
3. **`offers_bounties=True` 플래그만 믿지 말고 실제 지급 평판도 의심한다.** (syfe_bbp 사례 —
   API상 paid인데 교준님이 직접 확인해보니 실제 지급 평판이 안 좋았음. 가능하면 프로그램의
   `number_of_valid_reports_for_user`/외부 평판도 참고.)

### 타겟 카테고리 전략
- **회피**: 초대형·초성숙 플래그십 (wordpress, gitlab, cloudflare, nodejs, shopify, github) —
  전 세계 최정예 헌터가 상시 파고 있어 duplicate 확률이 매우 높다.
- **회피**: crypto/blockchain 전문 타겟 (circle, chia, lightspark, toolsforhumanity, tron_dao,
  cosmos, chainlink, coinbase 등) — 다른 스킬셋 요구.
- **회피/확인됨**: DBMS(데이터베이스 엔진) 카테고리 — **paid + source-code 조합의 프로그램이
  아예 존재하지 않음을 핸들 추측(40개) + 전체 593개 프로그램 키워드 스캔 두 방식으로 확인함.**
  mongodb/elastic/databricks는 paid지만 source 스코프 없음(웹만); mariadb/redis-vdp는 source
  있지만 no-pay(VDP). **재탐색 불필요, 막다른 길로 확정.**
- **회피/신중**: 시스템보안(메모리커럽션·바이너리 익스플로잇) 전면 피벗 — 우리 파이프라인
  (clone→grep→로컬재현)은 웹 요청/응답 검증에 최적화돼 있고, 메모리버그는 fuzzing/ASAN/
  디버거 등 완전히 다른 툴체인과 훨씬 긴 타임라인이 필요함. 급전 필요 상황에선 비추천.
  절충안: kubernetes(Go, 메모리세이프, RBAC/권한 로직 버그는 grep 기반 추적 그대로 먹힘)처럼
  "시스템/인프라"이지만 로직 버그 위주인 타겟은 고려 가능.
- **선호**: 소형·비암호화폐, self-hostable 웹앱, 상대적으로 덜 유명한 회사/제품.

### 화이트박스 헌팅 기법 — 효과 검증 순서대로
1. **단일 프리미티브 그레핑(1차)**: sinks.py 패턴으로 sink map 생성 후 소스→싱크 수동 추적.
   성숙한 코드베이스(discourse, matomo)에서는 **거의 다 이미 방어돼 있다** — 기대치를 낮출 것.
2. **멀티체인(2차, 교준님 제안)**: "서버 안전 + 클라 안전"의 조합이 취약할 수 있다는 관점.
   discourse video/audio placeholder XSS 체인에서 근접한 후보를 만들어냈으나 결국 4중 방어로
   막힘. 관점은 유효하나 초성숙 타겟에선 체인마저 방어돼 있을 수 있음.
3. **패치-diff / 자매버그 사냥(3차, 실제로 진짜 취약점 찾아낸 기법)**:
   ```bash
   git fetch --depth=600 origin main   # 최근 ~1개월 히스토리 확보 (shallow clone 보강)
   git log --oneline -600 --name-only -- 'app/controllers/**' 'lib/guardian.rb'  # 등 민감 경로
   ```
   최근 "SECURITY:" 태그 커밋에서 근본원인 패턴(예: "정렬 파라미터로 임의 필드 선택 → 공개
   여부 체크 누락")을 뽑아내고, 현재 코드베이스에서 **같은 패턴의 아직 안 고쳐진 자매 코드**를
   grep. discourse groups_controller 사례에서 실제로 진짜 취약점을 찾아냄 — **단, 이미 2026-03
   에 다른 사람이 같은 걸 신고해서 duplicate 처리됨.**
   **교훈**: "최근 SECURITY 커밋 패치-diff"는 이제 꽤 알려진 테크닉이라 다른 헌터도 똑같이
   시도한다 → 계속 그 리스트만 파면 dupe가 반복될 위험이 높다.
4. **개선안(아직 미검증, 다음에 시도할 것)**: SECURITY 태그 대신 **"FEATURE:"/"DEV:" 태그의
   최근 커밋** — 특히 새 인증 플로우(OTP 로그인 등), 새 권한/ACL 시스템, 새 API 키 발급
   플로우처럼 **아직 아무도 "보안 이슈"로 표시하지 않은 완전 새 코드**를 노린다. SECURITY
   태그 리스트보다 훨씬 덜 파헤쳐졌을 가능성이 높음.

### 로컬 검증 인프라 (재사용 가능한 노하우)
- **Discourse**: 공식 `discourse/discourse_dev:release` Docker 이미지 + 소스는 `-v` bind mount로
  우리 clone을 그대로 사용. `bin/dev --only rails`로 Ember(프론트) 컴파일을 생략하고 JSON API만
  검증하면 훨씬 빠름. `bin/rails runner <script.rb>`로 관리자 계정·테스트 유저·커스텀 필드 등을
  **비대화형**으로 세팅 가능 (대화형 rake task는 피할 것).
- **Windows/WSL 환경 메모**: PowerShell + `wsl -- bash -c "..."` 조합이 가장 안정적. 순수 Bash
  도구는 가끔 WSL 파일시스템 경로를 못 찾는 경우가 있었음 (원인 불명, 재현 안 되면 PowerShell
  경유로 우회). Docker Desktop은 WSL 배포판과 통합 안 해도 `\\wsl.localhost\...` UNC 경로를
  `-v` 마운트로 직접 인식함 (통합 설정 건드릴 필요 없음).
- 포트 충돌 시 `docker ps`로 다른 프로젝트 컨테이너가 그 포트를 이미 쓰고 있는지 확인 —
  무관한 컨테이너는 `stop`(rm 아님, 복구 쉬움)으로 처리하고 소유자 확인 후 진행.

### 리포트 작성 원칙 (메모리 `bugbounty_report_writing` 참조)
- **다른(특히 같은 코드베이스의) 취약점과 비교하는 프레이밍 금지.** "며칠 전 고친 거랑 같은
  패턴"이라고 쓰면 트리아저가 "이미 아는 패턴, 싸게 처리하면 됨"으로 읽어 severity를 낮게
  매길 위험이 있음. 이 취약점 자체의 독립적 심각성(권한 불필요·파급력·자동화 가능성)으로만
  논증할 것. 발견 방법론(패치-diff 등)은 내부 메모/대화에만 남기고 제출 본문엔 넣지 않는다.
- CVSS 판단 시 **"공격자에게 필요한 권한"(Privileges Required, 항상 None으로 시작 가능한지
  검토)**과 **"타겟 사이트가 미리 설정해놔야 하는 전제조건"(관리자가 특정 기능을 켜놨어야 함)
  을 구분한다** — 후자가 있다고 전자(PR)를 깎을 필요는 없다.

## 프로그램 현황 스냅샷 (재확인 없이 신뢰 금지, 매번 fresh check)
| 프로그램 | source scope | 상태(2026-07-12 기준) | 결과 |
|---|---|---|---|
| matomo | ✅ | open | 분석 완료, 0건 확정 (다층 방어) |
| discourse | ✅ (critical) | open | 1건 확정했으나 **duplicate**(2026-03 선점). groups_controller 외 컨트롤러·FEATURE 커밋 재탐색 여지 있음 |
| mainwp / mainwp-child | ✅ (critical) | **paused** | 코드상 서명검증 취약점 후보 발견했으나 (a) 프로그램 일시중단 (b) policy가 HTTP tampering 자체를 제외해서 애초에 무효 |
| wordpoints | ✅ (critical) | **paused** | 미착수 |
| DBMS 카테고리 전체 | - | - | **확인 완료, paid+source 조합 없음. 재탐색 불필요.** |
| kiwicom / automattic(Jetpack) / deriv / kubernetes | ✅ | open (2026-07-12 리스캔 기준) | 미착수, 다음 후보. **착수 전 policy 전문 재확인할 것.** |

> 세션 상세 히스토리·타임라인은 메모리 `bugbounty_current_status` 참조. 이 표는 "지금 뭘 다시
> 확인해야 하는지"를 위한 요약이지, 진실의 원천이 아님 — 항상 API로 fresh하게 재검증할 것.

> 방향 전환 배경: KFSI 벤더트랙(지니언스 120GB VM / CrossEditor 체험판 게이트)의 마찰로
> 해외 셀프서비스 플랫폼(HackerOne 등)으로 전환. 상세는 메모리 `bugbounty_current_status`.
