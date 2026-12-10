# Mode 3 — 끝난·만료된 세션은 거래의 거절로 안다 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 끝냈거나 수명이 지난 세션을 화면·지갑이 미리 알리거나 거르지 않고, 그 세션의 거래가 체인에서 거절되는 것(`SessionBounded`·`Expired`)으로 알게 한다.

**Architecture:** 지갑은 끝낸·만료된 세션과 그 키를 남겨 두고 거래를 그대로 서명한다. 서비스의 중계는 그 두 사유의 되돌림이면 서명을 확인한 뒤 그대로 보내 실패한 거래를 체인에 남긴다. 화면은 거절된 결과를 보인 뒤에야 세션이 끝났다고 말한다.

**Tech Stack:** Node(ESM) + ethers v6, express, esbuild 번들, Playwright(브라우저 테스트). 회로·컨트랙트는 바꾸지 않는다.

**Spec:** `docs/superpowers/specs/2026-12-07-mode3-no-rcl-session-counter-design.md` §15 (§3·§7·§8·§14 는 배경)

## Global Constraints

- **작업 자리는 이 worktree 뿐이다**: `/home/node1phi/Desktop/google-oidc-demo/wt-no-rcl`(브랜치 `feat/mode3-tx-reject`). 그 **부모 폴더**(`/home/node1phi/Desktop/google-oidc-demo`)는 라이브 데모다 — 그 안의 파일을 고치거나 그 안에서 빌드·테스트하지 않는다. `scripts/demo_split_start.sh` 는 실행하지 않는다.
- 회로·컨트랙트(`circuits/**`·`contracts/**`)와 `build/` 산출물은 건드리지 않는다. 계정 컨트랙트의 검사 순서는 nonce → `sessionBound`(`SessionBounded`) → 세션 키 서명 → `_checkStatement`(등록부 root·`Expired` 등) → 증명이다.
- 읽지도 출력하지도 않는 파일: `.env*`, `*_keys.json`, `cia_state.json*`, `mode3_wallet_state.json`, `mode3_rp_registration*.json`, `idp_state.json`, `role.env`, `.local/` 아래 전부, `mode3_rp*_custody_seed*.json`. hardhat 노드 로그는 출력하지 않는다.
- 건드리지 않는 포트: 5100·3100·3101·8547·8548·5300·4000·4001(라이브). 테스트용 hardhat 은 :8545 가 비어 있을 때만 띄우고 자기 PID 만 내린다. 체인 테스트는 하나씩 돌린다.
- 범위: zkIdP(래퍼) 방식. `mode3_wallet_agent.js`·`mode3/wallet.html`·`snap-mode3/`·`scripts/bench_*`·`scripts/exp_*`·Mode 2 파일은 고치지 않는다.
- 공개 입력 색인은 `lib/mode3_onchain.js` 의 `PUB_INDEX` 로만 쓴다.
- 화면 문구: 짧고 쉬운 말, 기존 문체. 화면 이름은 "zkIdP", 사용자 화면에서는 "서비스"(RP 아님). 실패하면 무엇이 그대로인지 말한다. `ko`·`en` 과 래퍼 변형(`ko_wr`·`en_wr`)이 있는 키는 함께. 이 작업이 쓰는 영어 문구에는 아포스트로피를 쓰지 않는다.
- 새 의존성 없음. 비밀값 하드코딩 없음. 긴 줄 중간에 `//` 주석을 넣지 않는다. HTML 인라인 스크립트는 `vm.Script`, JS 는 `node --check`. `mode3/user` 나 번들에 드는 lib 를 고치면 `node scripts/build_user_app.mjs`.
- 주석·문서·커밋 메시지는 한국어, 기존 문체. 커밋은 이 브랜치에만(푸시·머지 없음), 정확한 경로로만 스테이징. 커밋 꼬리말:
  `Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>` / `Claude-Session: https://claude.ai/code/session_015t2VxAFacUmcsbmpaVzWen`
- 이미 되는 동작을 확인하는 테스트는, 쓴 뒤에 그 코드를 잠깐 바꿔 실패하는 것을 보고 되돌린다(보고서에 출력).

## Review Focus

1. **증명만 베낀 쪽의 중계 남용** — 끝난 세션의 공개된 증명 + 아무 payload(서명 틀림) → `relay_bad_sig`, 거래·한도 소모 없음(한도는 서명 확인 뒤에 쓰는가).
2. **거절 사유를 잘못 가려 세션을 지우는 일** — 다른 이유로 되돌려진 거래(잔액 부족으로 안쪽 호출 실패는 되돌림이 아니다; nonce 불일치·증명 불일치는 중계가 보내지 않는다)에 세션이 지워지지 않는다. 체인을 못 읽으면 지우지 않는다.
3. **끝낸 세션의 쿠키로 자산을 움직이기** — 읽기(`/api/rp/me`)만 되고 장부·연결·떼기는 계속 거절된다.
4. **만료된 세션의 로그인·재검증** — 여전히 닫힌다(거래만 체인으로 간다).
5. **화면이 먼저 말하지 않는다** — 끝내기·만료 뒤 서비스 화면에 2초·10초 주기 확인으로 띠·알림·로그아웃 상태가 뜨지 않는다. 거절 뒤에는 뜬다.

---

### Task 1: 지갑 코어와 서비스 — 미리 거르지 않고 체인으로 보낸다

**Files:**
- Modify: `mode3/user/core/user_core.js`, `mode3_rp.js`, `lib/mode3_rp_social.js`, `lib/mode3_onchain.js`(서명 복원 도우미가 필요하면), `tests/helpers/mode3_flow.mjs`(필요하면)
- Test: `tests/test_mode3_user_core_wrapper.mjs`, `tests/test_mode3_session_end.mjs`, `tests/test_mode3_rp_relay.mjs`, `tests/test_mode3_rp.mjs`, `tests/test_mode3_user_core.mjs`, `tests/test_mode3_trace_flow.mjs`

**Interfaces — Produces (Task 2 가 쓴다):**
- 세션 레코드·`status()` 의 세션 항목에 `ended: { atNonce, txHash, at } | undefined`.
- `core.endSession({ r_s })` → 성공 응답 모양은 그대로(`{ ended: true, txHash, atNonce, already, rpNotified }`)이고 **세션이 남는다**. 이미 `ended` 인 세션이면 서비스에 가지 않고 `already: true`(패스키도 묻지 않는다).
- `core.prepareTx(...)` 는 끝낸·만료된 세션을 미리 거절하지 않는다(`session_expired`·거래 경로의 `revoked_session` 없음).
- `core.recordTx({ r_s, txHash })` → 되돌려진 거래면 `{ …, status: 0, ok: false, rejected: 'SessionBounded' | 'Expired' | null, atNonce?, maxHeight?, sessionRemoved: boolean }`. 보낸 거래 기록 항목에 `rejected`.
- 서비스 `POST /api/mode3/relay` → 그 두 사유면 `200 { ok: true, txHash, rejected, deployed, deployTxHash }`; 서명이 틀리면 `400 { ok: false, reason: 'relay_bad_sig' }`. `GET /api/mode3/txs`(관리자)의 항목에 `rejected`.
- 서비스 `POST /api/mode3/session/end` 성공 뒤에도 r_s 세션이 `/api/mode3/sessions` 에 남는다.
- `GET /api/rp/me` 는 끝난·만료된 zkIdP 쿠키 세션에도 200(스펙 §15.4 의 조건). `mountRpSocial` 의 `sessionAlive(req, { read })` — 읽기 경로만 `{ read: true }` 로 부른다.

- [ ] **Step 1:** 실패하는 테스트를 먼저 쓴다.
  `tests/test_mode3_session_end.mjs`: (a) 끝내기 뒤에도 서비스의 세션 목록에 그 r_s 가 있다 (b) 끝낸 세션의 거래를 중계에 내면 200 `rejected: 'SessionBounded'`, 그 거래의 영수증 status 0, 관리자 목록에 `rejected` (c) 같은 증명에 서명이 틀린 payload → 400 `relay_bad_sig`, 중계 계정 nonce 그대로, 그 계정의 한도도 그대로 (d) 블록을 `max_height` 너머로 캐고 낸 거래 → 200 `rejected: 'Expired'`, 영수증 status 0 (e) 끝낸 세션의 쿠키로 `/api/rp/me` 200, 장부(`/api/mode3/ledger`·쿠키 장부) 는 거절 (f) 끝낸 세션 키의 로그인·재검증은 여전히 `revoked_session`, 만료된 세션의 재검증은 `expired`.
  `tests/test_mode3_user_core_wrapper.mjs`: (g) `endSession` 뒤 세션·세션 키가 남고 `ended.atNonce` 가 체인의 값과 같다; 다시 부르면 서비스 요청 없이 `already: true` (h) 끝낸 세션으로 `prepareTx` → 중계 → `recordTx` 가 `rejected: 'SessionBounded'`·`sessionRemoved: true`, 그 뒤 세션·키·증명 캐시가 없다 (i) 만료: 블록을 넘긴 뒤 세션이 남아 있고, `prepareTx` → 중계 → `recordTx` 가 `rejected: 'Expired'` 로 지운다 (j) 안쪽 호출만 실패한 거래(잔액 부족)는 `rejected` 없음·세션 남음 (k) 되돌려진 거래인데 체인을 못 읽으면 세션을 지우지 않는다.
  지금의 "성공하면 지움"·"끝난 세션의 옛 증명은 relay_gas"·"만료 정리" 를 단언하던 사례는 새 동작으로 고쳐 쓴다(지운 단언은 보고서에 이름을).
- [ ] **Step 2:** 돌려서 실패를 확인.
- [ ] **Step 3:** 구현(스펙 §15.2~§15.4 그대로). 중계의 서명 확인은 속도 제한 칸을 쓰기 **전에** 둘 수 있으면 그렇게 한다(가스 추정이 칸을 쓴 뒤에 일어나는 구조면, 이 경로의 서명 확인을 앞으로 옮기지 말고 서명이 틀렸을 때 그 칸을 돌려놓는다 — 어느 쪽이든 "틀린 서명은 남의 한도를 깎지 않는다" 가 테스트로 보여야 한다).
- [ ] **Step 4:** `node --check`, 번들 빌드, Test 목록을 하나씩 → 전부 통과.
- [ ] **Step 5:** 커밋 — `feat(mode3): 끝난·만료된 세션을 미리 거르지 않는다 — 거래는 체인으로 가고 계정이 거절한다`.

### Task 2: 화면·문구·문서

**Files:**
- Modify: `mode3/rp.html`, `mode3/rp_admin.html`(거래 목록의 거절 표시), `mode3/user/ui.js`, `mode3/user/popup.js`, `mode3/common/strings.js`, `docs/MODE3_DEMO_SCRIPT.md`
- Test: `tests/test_mode3_user_wrapper_browser.mjs`, `tests/test_mode3_trace_browser.mjs`, `tests/test_mode3_demo_strings.js`

**Interfaces — Consumes:** Task 1 의 `ended`·`recordTx` 의 `rejected`·중계 응답의 `rejected`·`/api/rp/me` 읽기.

- [ ] **Step 1:** 브라우저 테스트를 새 흐름으로 고쳐 쓴다(먼저).
  (a) `/user` 에서 세션을 끝낸다 → 그 세션 카드가 남아 "끝냄 — 체인에 기록됨" 이고 끝내기 버튼이 없다 → **서비스 화면은 3초 넘게 지나도 그대로**(띠·"로그아웃됨"·닫힌 로그인 안내 없음, 내 자산이 보인다) → 온체인 출금 → 결과 칸에 "거래가 거절됐습니다" + `SessionBounded` 사유 문장 + 탐색기 링크(그 거래의 영수증 status 0) → 그때 "세션 복구" 띠 → `/user` 목록에서 그 세션이 사라졌다.
  (b) 만료: 블록을 유효 블록 너머로 캔다 → 서비스 화면 그대로, `/user` 카드에 "만료" 라는 말이 없다 → 출금 → `Expired` 사유 문장 → 띠.
  (c) 끝낸 세션으로 체인에 가지 않는 동작(장부)을 누르면 지금처럼 거절 사유와 띠.
  (d) `/user` 의 "트랜잭션 보내기" 로 끝낸 세션의 거래 → 같은 문장, "보낸 트랜잭션" 에 사유.
  지금 "끝내면 서비스 화면이 세션이 끝났습니다로 바뀐다" 를 단언하던 사례는 (a) 로 바꾼다.
- [ ] **Step 2:** 구현(스펙 §15.5). 문구 키는 `tests/test_mode3_demo_strings.js` 의 목록에도 넣는다.
- [ ] **Step 3:** `node tests/test_mode3_demo_strings.js`, 번들 빌드, 인라인 스크립트 문법, `tests/test_mode3_trace_browser.mjs`, 큰 브라우저 테스트 전체(약 10분, 백그라운드 + 멈춤 감시) → 통과.
- [ ] **Step 4:** `docs/MODE3_DEMO_SCRIPT.md` 의 세션 끝내기·만료 장면을 새 흐름으로(화면이 실제로 보이는 문장을 인용).
- [ ] **Step 5:** 커밋 — `feat(mode3): 화면 — 끝난·만료된 세션은 거절된 거래로 안다(서비스 화면이 먼저 알리지 않는다)`.
