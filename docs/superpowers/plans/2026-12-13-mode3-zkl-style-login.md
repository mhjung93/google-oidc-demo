# zkLogin 방식 비교 로그인 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 서비스 로그인 선택 창의 둘째 버튼이, zkIdP 가 aud(서비스)를 아는 토큰과 PPID = Poseidon(H(iss), aud, sub, salt) 로 실제 쿠키 세션을 여는 "zkLogin 방식" 변형을 돌리고 비교 카드를 보인다.

**Architecture:** zkIdP 에 등록부를 건드리지 않는 새 발급 경로 하나, 지갑에 새 승인 창 요청 하나(세션을 남기지 않는다), 서비스에 새 쿠키 로그인 수단 하나(보관 계정), 서비스 화면에 버튼·비교 카드. 식은 `lib/mode3_zkl.js` 한 곳. 무거운 zkLogin 증명은 설정 뒤로 숨긴다.

**Tech Stack:** Node(express, jose, ethers), circomlibjs Poseidon, 브라우저 번들(esbuild), Playwright(Chrome), hardhat.

**Spec:** `docs/superpowers/specs/2026-12-13-mode3-zkl-style-login-design.md` (조사 노트 `.superpowers/sdd/zklogin-style-variant-research.md` — 파일:줄)

## Global Constraints

- zkIdP 방식(`WALLET_MODE=zkwrapper`)만. 다른 방식의 동작은 바꾸지 않는다.
- 새 회로·키·`build/` 없음. `CLAUDE.md`·Mode 1 파일·`scripts/zkd_tls_setup.sh` 는 건드리지 않는다. 새 의존성 없음.
- 실제 auid 는 서비스에 가지 않는다 — 토큰의 `sub` 는 `zklSub(auid)`(스펙 D1).
- 변형의 PPID 는 어디에서도 `computeAddress`·`zkid` 칸에 들어가지 않는다(스펙 D2).
- 조건 서비스(`REQUIRE_DISCLOSURE`)는 세션을 만들지 않는다(스펙 D3).
- zkIdP 의 새 경로는 등록부·C_u·사본·봉투·세션 기록을 읽거나 바꾸지 않는다(스펙 D8). 지갑은 `sessions`·`registration`·사본·증명 캐시를 쓰지 않는다(스펙 D13).
- 이름: 화면 "zkLogin 방식", 코드 `zkl`. 경로 `POST /cia/wrapper/zkl_token`, `POST /api/rp/zkl/login`, 승인 창 종류 `mode3-zkl`, 쿠키 수단 `zkl`, 클레임 `zkl_style: true`, 서명 글 `zkwrapper|zkl|<zkIdP 공개 주소>|<auid>|<arid>|<nonce>`, 연결 열쇠 서명 `{ op: 'zkl', auid, key }`.
- 새 사유: `zkl_no_account`, `zkl_unknown_service`(기존에 맞는 사유가 없을 때만), `zkl_ppid_mismatch`, 그리고 토큰 거절 사유(기존 `id_token_*` 류가 참이면 그것). 사유마다 ko·en 의 title·cause·action, 래퍼 변형에서도 참. 새 서버 파일은 `tests/test_mode3_demo_strings.js` 의 사유 리터럴 검사 목록에 넣는다.
- 걸음 최소: 동의 버튼·계정 고르기 없음. Google `login_hint`. 패스키 한 번.
- D11(스펙 2026-12-11): 세션이 끝났다·끝난다는 띠·안내 없음. 실패는 누른 동작의 결과 칸에만.
- 용어: zkIdP 가 내는 토큰 = "세션 토큰", RP 대신 "서비스", "승인 창", "서비스가 보관하는 계정". 래퍼 화면 금지어(`zk 로그인`·낱말 `RP`·`zkWrapper`) 금지.
- 긴 줄 중간에 `//` 주석 금지. 문구를 바꾸면 테스트의 인용을 grep 해 같이 고친다.
- 새 테스트 파일은 `scripts/run_tests.sh` 의 알맞은 그룹에 넣는다.
- 커밋은 정확한 경로로만, 메시지 끝에 정해진 두 줄.

## Review Focus

1. 토큰 재사용·가로채기: 다른 탭·다른 서비스가 얻은 `zkl_style` 토큰, 쓴 챌린지, 만료된 토큰으로 세션이 열리지 않는다(nonce = 소비된 r_s).
2. 토큰 혼동: `zkl_style` 토큰이 zk 로그인(`/api/mode3/login`)·일반 OIDC 검증에 통과하지 않고, zk 세션 토큰·일반 OIDC 토큰이 `/api/rp/zkl/login` 에 통과하지 않는다.
3. 조건 서비스 우회: zkTWO 에 해당하는 스택에서 어떤 요청 순서로도 `zkl` 쿠키 세션이 생기지 않는다.
4. 돈이 갇히지 않는다: `zkl` 계정의 구매는 보관 주소로 가고 보관 출금으로 나온다 — PPID 스마트 계정 주소로 가지 않는다.
5. 공존: 변형 로그인이 지갑의 zk 세션·등록·사본, zkIdP 의 등록부 root·자격증명을 바꾸지 않는다. 같은 브라우저에서 zkIdP 로그인 ↔ 변형 로그인을 오가도 각 세션이 제 계정을 본다(잔액이 섞이지 않는다).

---

### Task 1: 식과 zkIdP 의 발급 경로

**Files:**
- Create: `lib/mode3_zkl.js`
- Modify: `cia.js`(래퍼 경로 옆 — `issueWrapper`·`wrapperAuth`·`linkProofOk`·`/cia/accounts` 근처), `lib/mode3_wrapper_auth.js`(서명 글), `lib/mode3_link_key.js`(필요하면 op), `mode3/cia_admin.html`(계정 표 열), `mode3/common/strings.js`(사유·열 이름)
- Test: `tests/test_mode3_zkl_lib.mjs`(unit), `tests/test_cia_wrapper.mjs`(사례 추가)

**Interfaces:**
- Produces:
  - `lib/mode3_zkl.js`: `async zklSub(auid: bigint|string): bigint`, `async zklSalt(s_u: bigint): bigint`, `async zklPpid({ iss: string, aud: bigint|string, sub: bigint|string, salt: bigint }): bigint`, `ZKL_CLAIM = 'zkl_style'`. 브라우저·Node 공용(지갑 번들이 import 한다).
  - `lib/mode3_wrapper_auth.js`: `zklTokenMessage({ aud, auid, arid, nonce }): string` = `zkwrapper|zkl|<aud>|<auid>|<arid>|<nonce>`.
  - `POST /cia/wrapper/zkl_token` 요청 `{ id_token, pk_e, sig, auid, link_sig, arid, nonce }` → `200 { ok: true, id_token, sub }`; 토큰 클레임 `iss, sub, aud(=arid 10진), nonce, iat, exp(iat+600), zkl_style: true`.
  - `/cia/accounts` 의 계정마다 `lastZkl: { arid, name, at } | null`.

- [ ] **Step 1: 식의 실패하는 테스트** — `tests/test_mode3_zkl_lib.mjs`: `zklPpid` 가 circomlibjs 로 직접 계산한 `Poseidon(hashAsciiStrToField(iss, 62), aud, sub, salt)` 와 같다; aud 가 다르면 값이 다르다; `zklSub`·`zklSalt` 가 서로 다른 태그를 쓰고 같은 입력에 결정적이다; `zklSalt(s_u) !== s_u`; ASCII 가 아닌 iss·62바이트 넘는 iss 는 던진다. `scripts/run_tests.sh` unit 그룹에 넣는다.
- [ ] **Step 2: 돌려 실패를 본다** — `node tests/test_mode3_zkl_lib.mjs` → 모듈 없음.
- [ ] **Step 3: `lib/mode3_zkl.js` 구현** — 태그는 `lib/mode3_credential.js` 의 규칙으로 새 상수 둘.
- [ ] **Step 4: 통과 확인.**
- [ ] **Step 5: zkIdP 의 실패하는 테스트** — `tests/test_cia_wrapper.mjs` 에: ① 등록된 계정이 `zkl_token` 을 받는다 — 클레임(위 그대로), `sub === zklSub(auid)`, 서명이 JWKS 로 검증된다 ② 그 뒤 `/cia/accounts` 의 `lastZkl.name` 이 서비스 이름이다 ③ 등록부 root·epoch·그 계정의 자격증명·사본이 호출 전과 같다 ④ Google 토큰을 다시 쓰면 `wrapper_token_used` ⑤ 요청 키 서명이 다른 arid·nonce 의 것이면 거절 ⑥ 연결 열쇠 서명 없음·틀림 거절 ⑦ 계정 없는 Google 계정 → `409 zkl_no_account` ⑧ 폐기 계정 거절 ⑨ 승인되지 않은 arid 거절 ⑩ 래퍼가 아닌 스택에서는 404/403.
- [ ] **Step 6: 실패를 본다.**
- [ ] **Step 7: `cia.js` 구현** — 본인 확인은 `wrapperAuth`·`linkProofOk` 를 그대로 쓴다. 기록은 메모리(`persist` 형식 불변).
- [ ] **Step 8: 관리자 화면 열** — "zkLogin 방식에서 본 서비스"(이름 · 시각), TRACE_ONLY 에서도 보인다. 인라인 스크립트 `vm.Script` 문법 확인.
- [ ] **Step 9: 확인** — `node tests/test_mode3_zkl_lib.mjs`, `node tests/test_cia_wrapper.mjs`, `bash scripts/run_tests.sh unit`, `node tests/test_mode3_demo_strings.js`.
- [ ] **Step 10: 커밋.**

### Task 2: 서비스의 `zkl` 로그인

**Files:**
- Create: `lib/mode3_rp_zkl.js`
- Modify: `mode3_rp.js`(mount, `rp_info.zkl`, `seenOf`, 보관 주소 조건, `verifyIdToken` 의 `zkl_style` 거절), `lib/mode3_rp_accounts.js`(`METHODS`·색인·빈 계정), `lib/mode3_rp_zklogin.js`(`MODE3_RP_ZKLOGIN_PROOF` — 꺼짐 이유 `not_shown`), `mode3/common/strings.js`(사유, `rp_via_zkl`), `tests/test_mode3_demo_strings.js`(검사 파일 목록)
- Test: `tests/test_mode3_rp_zkl.mjs`(chain 그룹)

**Interfaces:**
- Consumes: Task 1 의 토큰·`ZKL_CLAIM`.
- Produces:
  - `rp_info.zkl = { enabled: boolean, session: boolean }`; `rp_info.zklogin.enabled` 는 `MODE3_RP_ZKLOGIN_PROOF=1` 일 때만 참(아니면 `reason: 'not_shown'`).
  - `POST /api/rp/zkl/login { id_token, ppid, r_s }` → `200 { ok: true, session: true|false, seen }` / `400·401 { ok: false, reason }` / `409 { reason: 'zkl_ppid_mismatch' }`.
  - `seen = { protocol: 'zkl', issuer: 'zkidp', iss, sub, aud, ppid, jwt }` — `/api/rp/me` 에도.
  - 쿠키 세션 `via: 'zkl'`; 계정 `zkl: { sub, ppid }`.

- [ ] **Step 1: 실패하는 테스트** — `tests/test_mode3_rp_zkl.mjs`(격리 스택: hardhat :8545 + 격리 zkIdP + 서비스; 토큰은 Task 1 의 경로로 실제 발급): ① 정상 → `session: true`, `/api/rp/me` 의 `via === 'zkl'`·`seen.protocol === 'zkl'`·`seen.aud` 가 자기 arid ② nonce ≠ r_s 거절 ③ 같은 r_s 재사용 거절 ④ 다른 서비스의 arid 로 받은 토큰 거절 ⑤ zk 세션 토큰(`zkl_style` 없음) 거절 ⑥ `zkl_style` 토큰을 `/api/mode3/login` 의 `id_token` 으로 넣으면 거절 ⑦ 같은 sub 가 다른 ppid → `409 zkl_ppid_mismatch`, 세션 없음 ⑧ 조건 서비스 스택(`REQUIRE_DISCLOSURE=1`)은 `session: false` 이고 `/api/rp/me` 가 401 ⑨ 쿠키 장부: 입금 → 구매(ETH 가 보관 주소에 실제로 들어간다; 팩토리 `computeAddress(ppid)` 의 잔액은 0 그대로) → 보관 출금 ⑩ `MODE3_RP_ZKLOGIN_PROOF` 없이 `rp_info.zklogin.enabled === false`·`reason === 'not_shown'`, 있으면 종전대로 ⑪ 래퍼가 아닌 서비스는 `rp_info.zkl.enabled === false` 이고 경로가 거절한다. `scripts/run_tests.sh` chain 그룹에 넣는다.
- [ ] **Step 2: 실패를 본다.**
- [ ] **Step 3: 구현** — 검증은 기존 JWKS·issuer 를 쓴다. 조건 서비스 판정은 로그인 경로가 쓰는 같은 값.
- [ ] **Step 4: 확인** — 새 파일, `node tests/test_mode3_rp.mjs`, `node tests/test_mode3_session_end.mjs`, `bash scripts/run_tests.sh unit`, `node tests/test_mode3_demo_strings.js`. 무거운 zkLogin 의 서비스 테스트(`tests/test_mode3_zklogin_verify.mjs` 등)가 켜는 설정을 쓰도록 그 테스트의 환경을 고친다(실행은 Task 4 끝에서 한 번).
- [ ] **Step 5: 커밋.**

### Task 3: 지갑의 `mode3-zkl`

**Files:**
- Modify: `mode3/user/core/user_core.js`(`zklLogin` — 래퍼 분기), `mode3/user/popup.js`(`TYPES`·분기·요약 한 줄), `mode3/common/strings.js`(승인 창 문장·사유), 번들 빌드가 `lib/mode3_zkl.js`·`lib/mode3_zklogin.js` 의 해시를 넣는지 확인(`scripts/build_user_app.mjs`)
- Test: `tests/test_mode3_user_core_wrapper.mjs`(사례 추가)

**Interfaces:**
- Consumes: Task 1 의 경로·식.
- Produces:
  - `core.zklLogin({ arid, origin, cert_s, r_s }) → R(200, { id_token, ppid, sub, timings }) | R(409, { reason: 'zkl_no_account' }) | 기존 사유`.
  - 승인 창: 요청 `{ type: 'mode3-zkl', arid, origin, cert_s, serviceName, r_s }` → 답 `mode3-zkl-result` `{ ok: true, id_token, ppid, sub, timings } | { ok: false, reason }`.

- [ ] **Step 1: 실패하는 테스트** — 지갑 코어: ① 등록된 지갑의 `zklLogin` → `ppid` 가 `zklPpid({ iss: 토큰의 iss, aud: arid, sub: 토큰의 sub, salt: zklSalt(s_u) })` 의 독립 계산과 같다 ② 다른 서비스로 하면 ppid 가 다르고 sub 는 같다 ③ 등록 없는 지갑 → `zkl_no_account`(zkIdP 를 부르지 않는다) ④ 호출 전후로 지갑의 `sessions`·`registration`·사본 기록·증명 캐시와 zkIdP 의 등록부 root 가 같다 ⑤ 같은 서비스에 zk 세션이 있는 채로 불러도 그 세션이 남고 그 세션의 출금이 성공한다 ⑥ 서비스 인증서가 틀리면 기존 사유로 거절 ⑦ 토큰의 aud·nonce 가 요청과 다르면(가로챈 답) 거절.
- [ ] **Step 2: 실패를 본다.**
- [ ] **Step 3: 구현** — 승인 창은 로그인과 같은 걸음(`wrapperBegin` → Google → 귀로 → 패스키 한 번)을 쓰고 `wrapperLogin` 자리에서 `zklLogin` 을 부른다. 요약에 스펙 §6 의 한 줄. 동의 버튼 없음.
- [ ] **Step 4: 확인** — `node --check`, `node scripts/build_user_app.mjs`, `node tests/test_mode3_user_core_wrapper.mjs`, `node tests/test_mode3_user_core.mjs`(다른 방식 불변), `bash scripts/run_tests.sh unit`, `node tests/test_mode3_demo_strings.js`.
- [ ] **Step 5: 커밋.**

### Task 4: 서비스 화면·시작 스크립트·화면 테스트·문서

**Files:**
- Modify: `mode3/rp.html`, `mode3/common/rp.css`, `mode3/common/strings.js`, `scripts/demo_split_start.sh`, `tests/test_mode3_user_wrapper_browser.mjs`, `tests/test_mode3_zklogin_browser.mjs`(셋째 버튼·설정), `tests/test_demo_split_zkwrapper.mjs`, `tests/test_mode3_demo_strings.js`, `docs/superpowers/specs/2026-12-10-mode3-zklogin-comparison-login-design.md`(한 줄), `docs/MODE3_DEMO_SCRIPT.md`, `docs/MODE3_DEMO.md`
- Test: 위 브라우저 테스트

**Interfaces:**
- Consumes: `rp_info.zkl`, `rp_info.zklogin`, `POST /api/rp/zkl/login`, 승인 창 `mode3-zkl`, `/api/rp/me` 의 `seen`.

- [ ] **Step 1: 실패하는 화면 테스트(먼저 둘)** — ① 선택 창에 보이는 버튼이 정확히 "zkIdP 로 로그인"·"zkLogin 방식으로 로그인" 둘이고 무거운 증명 버튼이 없다 ② 조건 없는 서비스에서 둘째 버튼 → 승인 창(패스키 1회) → 로그인된 화면: 배지 "zkLogin 방식", "서비스가 보관하는 계정", 비교 카드의 다섯 줄(스펙 §8 의 표 — aud 줄에 서비스 이름, sub 값, PPID 값이 지갑의 계산과 같다, "검증하지 못했습니다").
- [ ] **Step 2: 실패를 본다.**
- [ ] **Step 3: 화면 구현** — 스펙 §8. 무거운 증명 버튼·Google 귀환 특례는 `rp_info.zklogin.enabled` 일 때만. 카드는 로그인 답의 `seen` 과 `/api/rp/me` 의 `seen` 한 그리기 함수로.
- [ ] **Step 4: 나머지 화면 테스트** — ③ 입금 → 구매 → 보관 출금(잔액 줄이 맞게 바뀐다) ④ zkIdP 관리자 화면의 "zkLogin 방식에서 본 서비스" 에 그 서비스 이름 ⑤ 조건 서비스: 카드와 "세션을 만들지 않습니다" 문장, 로그아웃된 화면 그대로 ⑥ zkIdP 계정 없는 브라우저: 결과 칸에 `zkl_no_account` 의 문장, 로그아웃 화면 ⑦ 로그아웃 → "zkIdP 로 로그인" → 카드의 왼쪽 열 PPID 가 채워지고 오른쪽과 다르다; `/user` 의 "연결된 서비스" 에는 zkIdP 세션 하나뿐 ⑧ 패스키 취소 → 취소 문장, 로그아웃 화면 ⑨ 새로 고침해도 로그인·카드가 남는다 ⑩ 좁은 화면(390px) 캡처로 넘침 없음. 캡처는 `shot()`·`MODE3_SHOT_DIR`.
- [ ] **Step 5: 시작 스크립트** — `ZKLOGIN_PROOF=1` 일 때만 증명 서버·`MODE3_RP_ZKLOGIN_PROOF=1`. `tests/test_demo_split_zkwrapper.mjs` 를 새 규칙으로(기본 꺼짐·켜면 종전 줄).
- [ ] **Step 6: 무거운 zkLogin 화면 테스트** — 설정을 켠 스택에서 버튼이 셋(둘 + 증명)인 것으로 고친다.
- [ ] **Step 7: 문서** — 스펙 §9.
- [ ] **Step 8: 확인** — `node --check`·`vm.Script`, `node scripts/build_user_app.mjs`, `bash scripts/run_tests.sh unit`, `node tests/test_mode3_demo_strings.js`, `node tests/test_demo_split_zkwrapper.mjs`, `node tests/test_mode3_user_wrapper_browser.mjs`(전체), `node tests/test_mode3_trace_browser.mjs`, 메모리 10GB 이상일 때 `bash scripts/run_tests.sh zklogin` 한 번.
- [ ] **Step 9: 커밋(화면·문구 / 테스트 / 스크립트·문서).**
