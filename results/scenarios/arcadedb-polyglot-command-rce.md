# 취약점 시나리오: ArcadeDB `/command` Polyglot 스크립트 실행 → 호스트 탈출(RCE/임의 파일 접근)

> AIBB 산출물 — **PoC로 검증할 가치가 있는, 근거 붙은 후보**. CVE 아님. 검증은 교준님이 로컬 인스턴스에서.

- **대상**: ArcadeData/arcadedb `26.7.1-SNAPSHOT` (clone HEAD 기준)
- **vuln_class**: server-side scripting → sandbox escape (code_eval / RCE)
- **확신도**: 중상 (High-ish) — 데이터 흐름·기본 설정·인증경계는 코드로 확인됨. 단 *실제 탈출 가능 여부*는 PoC 필요.
- **영향 가정**: 인증된 일반 DB 사용자 → 서버 호스트에서 임의 파일 read/write, 정황상 임의 코드 실행(RCE)

---

## 1. 데이터 흐름 (source → sink)

```
HTTP POST /command/{database}
  body: {"language":"js", "command":"<공격자 JS>", ...}        ← 외부입력(source)
   │
   ▼  server/http/HttpServer.java:221   .post("/command/{database}", new PostCommandHandler(this))
PostCommandHandler.execute()                                    server/.../handler/PostCommandHandler.java:78,82
   language = requestMap.get("language"); command = requestMap.get("command");
   │  (PostCommandHandler 에는 checkRootUser 없음 → root 아닌 일반 인증 사용자도 호출 가능)
   ▼  PostCommandHandler.java:277
database.command(language, command, config, params)
   │
   ▼  QueryEngineManager.java:120-126  (POLYGLOT_ENGINE_ENABLED=true 기본 → "js" 엔진 등록)
PolyglotQueryEngine → GraalPolyglotEngine                       engine/.../polyglot/GraalPolyglotEngine.java:65-75
   Context.newBuilder()
     .allowHostAccess(HostAccess.ALL)      ← (sink) 호스트 Java 객체 전체 접근
     .allowIO(IOAccess.ALL)                ← 파일 IO 전체
     .allowPolyglotAccess(PolyglotAccess.ALL)
     .allowHostClassLookup(s -> allowedPackages 매칭)   ← 쿼리엔진 경로는 allowedPackages=비어있음
   bindings.putMember("database", database)   ← 호스트 객체가 스크립트에 직접 노출
```

## 2. 핵심 근거 (코드)

1. **기본 활성**: `GlobalConfiguration.java:421-426` — `POLYGLOT_ENGINE_ENABLED` 기본 `true`("When true (default)..."). `false`는 `low-ram` 프로파일에서만(`:128`).
2. **언어 자동 등록**: `QueryEngineManager.java:120-126` — 활성 시 classpath의 GraalVM 언어(js 등) 전부 query engine으로 등록.
3. **인증은 필요하나 root 불요**: `AbstractServerHttpHandler.java:175` 인증 요구(`/command`는 `isRequireAuthentication` override 안 함 → 인증 필수). 그러나 `PostCommandHandler`에는 `checkRootUser` 호출이 **없음** (대조: `PutUserHandler`, `PostServerCommandHandler.java:117` 등은 `checkRootUser`). → **일반 DB 사용자도 language=js 요청 가능**.
4. **느슨한 샌드박스**: `GraalPolyglotEngine.java:67-73` — `HostAccess.ALL` + `IOAccess.ALL` + `PolyglotAccess.ALL`. 완화책은 `allowCreateProcess(false)`, `allowNativeAccess(false)`, `allowCreateThread(false)` 뿐.
5. **호스트 객체 직접 노출**: `GraalPolyglotEngine.java:92,95` — `database` 객체를 스크립트 바인딩에 주입.
6. **대조 근거(트리거는 더 엄격)**: `ScriptTriggerExecutor.java:56` 은 `allowedPackages=[java.lang.*, java.util.*, java.time.*, java.math.*]` 로 명시 — 즉 개발자도 폴리글랏을 위험하게 보고 트리거엔 화이트리스트를 둠. 반면 `/command` 쿼리엔진 경로(`PolyglotQueryEngineFactory.allowedPackages=null`, `:61`)는 화이트리스트가 비어 `Java.type()` 직접 룩업은 막히지만, **`HostAccess.ALL` + 노출된 `database` 객체그래프 reflection 으로 우회 가능**한지가 관건.

## 3. 가정 / 전제조건 (검증 대상)

- [ ] 배포본 classpath 에 GraalVM **js 언어 jar**가 포함되어 있어야 함 (없으면 language=js 미등록 → 실패). 어떤 공식 배포본이 포함하는지 확인.
- [ ] **일반(non-root) DB 사용자**가 실제로 `/command` 에서 language=js 를 통과하는지 (database.command 내부/security 레이어에 스크립팅 권한 별도 체크가 없는지).
- [ ] `allowedPackages` 비어있는 상태에서 `HostAccess.ALL` + `database` 바인딩만으로 **실제 호스트 탈출**이 되는지 (GraalJS 하드닝 우회 여부). 이게 확신도를 상/하로 가르는 핵심.

## 4. 로컬 검증 PoC 스케치 (교준님 — 본인 인스턴스에서만)

> ⚠️ 반드시 **본인이 띄운 로컬 ArcadeDB** 대상. 외부 서비스 금지.

1. 로컬 서버 기동(기본 설정), 일반 권한 테스트 DB + 일반 사용자 1명 생성.
2. **단계 A (영향 최소·확인용) — 파일 read 시도** (`IOAccess.ALL` 검증):
   ```
   POST /api/v1/command/<db>
   Authorization: Basic <일반사용자>
   {"language":"js","command":"<폴리글랏 FS로 로컬 파일 읽기>"}
   ```
   → 임의 파일 내용이 응답에 실리면 **임의 파일 읽기 확정**(이미 충분히 심각).
3. **단계 B (escalation) — 호스트 객체그래프 reflection**:
   `database` 바인딩에서 `.getClass()`로 호스트 `Class` 획득 → `forName`/리플렉션으로 `java.lang.Runtime`/`ProcessBuilder` 도달 시도 → 성공 시 **RCE**.
   - 막히면(하드닝됨) 시나리오는 "임의 파일 read/write"로 강등, 그래도 보고 가치 있음.
4. 결과를 `results/` 에 기록(성공/실패 모두가 데이터).

## 5. 책임 있는 공개 (CLAUDE.md 안전범위)

- PoC·미패치 취약점을 **공개 저장소/발표/외부에 올리지 않음**.
- 단계 B(RCE)가 참이면: 먼저 **이미 알려진 이슈/CVE/문서화된 동작인지 조사**(ArcadeDB 보안 문서에 "스크립팅은 신뢰된 사용자만"류 명시가 있으면 by-design일 수 있음) → 신규/오설정이면 **메인테이너 통보 → 패치/유예(보통 90일) → 공개**.
- "기본 활성 + non-root 도달"이 이 시나리오를 단순 admin 기능이 아닌 **권한상승**으로 만드는 핵심 논점.

## 6. 미해결 질문 (다음 손/도구가 풀 것)

- `database.command` → security 레이어에 언어/스크립팅 권한 체크가 정말 없는가? (FileAccessSecurity 류)
- 공식 도커/배포본의 js jar 포함 여부 매트릭스.
- 26.7.x 의 GraalJS 버전과 알려진 HostAccess.ALL 탈출 기법 적용 가능성.

---
*생성: AIBB 수동 분석 패스 (packet.py/agent.py 프로토타입). sinks.py 갭(Undertow source 미탐지, eval 오탐)도 본 분석에서 함께 도출됨.*
