# Mode 3 — "내 속성" 저장이 옛 자격증명을 등록부에서 내린다 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** zkIdP 방식에서 `/user` "내 속성" 을 바꿔 저장하면 그 자리에서 지금의 자격증명이 등록부에서 내려가고, 그 자격증명으로 만든 세션의 거래가(이 브라우저·다른 기기 모두) 체인에서 `StaleRegistryRoot` 로 거절된 거래로 남으며, 화면이 그 거래를 보인 뒤 다시 로그인하게 한다.

**Architecture:** zkIdP 서버의 사본 경로에 `retire` 동작(임시 사본 저장 + 은퇴 + 즉시 게시)을 더한다. 지갑은 저장 때 그것을 부르고 거울 반영을 기다리며, 거래 준비에서 "내 리프가 등록부(캐노니컬·거울 둘 다)에 없다" 를 보면 캐시된 옛 증명을 `expectReject` 표시와 함께 낸다. 서비스 중계는 그 표시가 있을 때만 `StaleRegistryRoot` 거래를 기존 거절 거래 길(세 문턱·고정 가스)로 보내고, 읽기는 root 변경에도 답한다. 정직한 경합(남의 가입으로 root 만 바뀜)은 지금처럼 다시 증명한다.

**Tech Stack:** express(cia.js·mode3_rp.js) · ethers v6 · hardhat(:8545 임시 노드) · snarkjs(pi_cred — 회로·키는 그대로) · Playwright(channel chrome).

**Spec:** `docs/superpowers/specs/2026-12-11-mode3-attr-save-retires-credential-design.md` (조사 노트 — 파일:줄 근거: `.superpowers/sdd/attr-apply-on-save-research.md`; 원칙: `docs/superpowers/specs/2026-12-07-mode3-no-rcl-session-counter-design.md` §15)

## Global Constraints

- 래퍼 방식(`WALLET_MODE=zkwrapper`, 화면 이름 zkIdP)만 바꾼다. 다른 방식의 동작과 `NOT_MAINTAINED` 테스트는 건드리지 않는다.
- 회로·증명 키·컨트랙트는 바꾸지 않는다(`circuits/`·`contracts/`·`build/` 불변). 새 의존성 금지.
- **정직한 경합 길은 그대로**: 내 리프가 등록부에 그대로면 지갑은 새 root 로 다시 증명하고, 세션은 남으며, 체인에 실패 거래를 남기지 않는다. 이 변경의 어떤 부분도 그 길의 결과를 바꾸면 안 된다(각 작업의 테스트가 이것을 고정한다).
- 옛 증명은 **거울에서도 내 리프가 없을 때만** 보낸다(거울이 뒤처진 동안 보내면 실행된다).
- 세션은 지갑이 **체인에서 거절을 확인한 뒤에만** 지운다(no-rcl §15.2).
- 작업은 worktree `/home/node1phi/Desktop/google-oidc-demo/wt-no-rcl`(브랜치 `feat/mode3-attr-save-retire`) 안에서만. 메인 폴더(`/home/node1phi/Desktop/google-oidc-demo` — 라이브)와 라이브 포트(5100·3100·3101·8547·8548·5300·5400·4000·4001)를 건드리지 않는다. `scripts/demo_split_start.sh` 를 실행하지 않는다.
- 임시 hardhat 은 :8545 가 비었을 때만 `setsid npx hardhat node > <log> 2>&1 < /dev/null &` 로 띄우고, 듣는 소켓에서 PID 를 찾아 그것만 내린 뒤 :8545 가 비었는지 확인한다. `pgrep -f` 무늬는 자기 셸과 맞지 않게(글자 하나를 대괄호로) 쓰고 cwd 를 확인한 뒤 죽인다.
- 읽지도 찍지도 커밋하지도 않는다: `.env*`, `*_keys.json`, `cia_state.json*`, `mode3_wallet_state.json`, `mode3_rp_registration*.json`, `idp_state.json`, `role.env`, `.local/` 아래 전부, `mode3_rp*_custody_seed*.json`.
- 화면 문구는 한글(영어 짝 포함), 기존 용어(서비스·zkIdP·승인 창·세션 키·등록부·자격증명)와 문체. `mode3/common/strings.js` 의 모드 변형(`ko_wr`)까지 확인한다. 문구를 바꾸면 그 문장을 인용하는 테스트를 전부 grep 해 같이 고친다.
- 사유(reason) 이름: 새로 더하는 것은 스펙의 이름 그대로 — `cred_changed`·`publish_failed`(서버), `stale_credential`(승인 창이 서비스 화면에 돌려주는 것), `registry_unpublished`(이미 있음). 모든 4xx·5xx 에 `reason`.
- 긴 줄 중간에 `//` 주석을 넣지 않는다. JS 는 `node --check`, HTML 인라인 스크립트는 `vm.Script` 로 문법을 확인한다.
- 새 테스트 파일을 만들면 `scripts/run_tests.sh` 의 해당 그룹에 넣는다(대부분은 기존 파일에 사례를 더한다).
- 커밋은 정확한 경로만 스테이징하고 메시지 끝에 두 줄: `Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>` / `Claude-Session: https://claude.ai/code/session_015t2VxAFacUmcsbmpaVzWen`. 푸시·머지·브랜치 변경 금지.

## Review Focus

1. **정직한 경합이 세션을 잃는다**: 남의 가입·남의 속성 저장과 내 거래가 겹칠 때(준비와 전송 사이, 거울이 뒤처진 사이, 내 로그인 직후) — 지갑이 "내 리프 없음" 으로 잘못 판정하거나 `recordTx` 가 정직한 실패를 거절로 분류하면 정직한 사용자가 세션을 잃는다. 기대: 다시 증명해 통과하거나 "다시 해 보세요" 로 끝나고 세션은 남는다.
2. **거울 지연 창에서 옛 증명이 실행된다**: 저장 직후(캐노니컬은 새 root, 거울은 옛 root) 보낸 옛 세션의 거래가 통과한다. 기대: 저장이 거울 반영을 기다리고, 지갑이 거울도 확인하며, 그사이에는 `registry_unpublished` 로 기다린다.
3. **두 기기가 동시에 저장·로그인**: 기기 A 가 저장(은퇴)하는 사이 기기 B 가 로그인(교체)하거나 둘 다 저장 — `prev` 불일치, 게시 잠금, 임시 사본의 시각 규칙. 기대: 한쪽은 `cred_changed` 를 받아 다시 읽고, 등록부·임시 사본이 어긋난 채 남지 않는다.
4. **게시가 실패하거나 서버가 죽는다**: 은퇴는 적혔는데 게시가 안 됨(또는 그 반대), 저장 도중 탭을 닫음, 거울 대기 시간 초과. 기대: "저장했는데 등록부는 그대로" 또는 "등록부는 내려갔는데 저장한 값이 없다" 가 남지 않거나, 남으면 다음 저장·로그인이 바로잡고 화면이 사실대로 말한다.
5. **표시(`expectReject`)의 악용과 한 번 규칙**: 로그인한 키로 표시를 붙여 정상 거래를 보냄(되돌려지지 않음), 표시를 붙여 다른 사유로 되돌려지는 거래, 같은 (계정, 세션 키)로 반복, 서비스 재시작 뒤 반복. 기대: 표시는 `StaleRegistryRoot` 되돌림에만 효과가 있고 가스 지출은 지금의 상한 그대로.

---

### Task 1: zkIdP 서버 — 사본 경로의 `retire`

**Files:**
- Modify: `cia.js`(`vaultWrapper` 와 은퇴·게시 도우미), `lib/mode3_link_key.js`(서명문), `tests/test_cia_wrapper.mjs`
- 읽기만: `lib/mode3_cia_state.js`, `lib/mode3_profile_vault.js`, `lib/mode3_registry.js`

**Interfaces — Produces:**
- `lib/mode3_link_key.js`: `vaultRetireMessage({ aud, auid, ctHash, prev, ts }): string` = `` `zkwrapper|vault-retire|${aud}|${auid}|${ctHash}|${prev}|${ts}` ``(`ctHash` 는 지금의 put 과 같은 sha256 표기, `prev` 는 Cf_u 10진 글자열) — 지금의 사본 서명 도우미와 같은 서명·검증 틀을 쓴다.
- `POST /cia/wrapper/vault` 몸 `{ op: 'retire', auid, ct, prev, ts, sig }`:
  - `200 { ok: true, at, retired: true, epoch, regRoot }` — 임시 사본 저장, 살아 있는 자격증명 은퇴, 슬롯 비움, **게시가 블록에 실린 뒤** 답한다(거울 중계는 지금의 게시 뒤 중계가 건다). `epoch`·`regRoot` 는 게시된 값(10진 글자열).
  - `200 { ok: true, at, retired: false }` — 살아 있는 자격증명이 없다(임시 사본만 저장). 사본(vault)이 없는 계정은 지금의 put 처럼 `409 vault_empty`.
  - `409 { reason: 'cred_changed' }` — `prev` 가 지금 살아 있는 자격증명의 Cf_u 와 다르다(임시 사본을 저장하지 않는다).
  - `503 { reason: 'publish_failed' }` — 게시 실패: 은퇴·슬롯·임시 사본·`draftTs` 를 요청 전으로 되돌린다.
  - 그 밖의 거절(서명자·폐기·`ts`·크기)은 지금의 put 과 같은 상태·사유.
- 은퇴·게시는 발급의 교체가 쓰는 잠금·게시 경로를 그대로 쓴다(따로 만들지 않는다). 지금의 `put`·`get`·`clear`·발급은 동작이 바뀌지 않는다.

- [ ] **Step 1: 실패하는 테스트**(`tests/test_cia_wrapper.mjs` 의 사본 경로 사례들 옆에, 그 파일의 도우미로): ① 로그인한 계정의 맞는 `retire` → 200 `retired:true`, 등록부의 그 슬롯이 비고(관리자 등록부 보기 또는 체인의 게시 이벤트로) epoch 가 1 오르며 root 가 바뀐다, 임시 사본이 `get` 으로 읽힌다 ② 같은 요청 재전송(`ts` 같음) → 지금 put 의 재생 거절 사유 ③ `prev` 가 다른 값 → `409 cred_changed`, 등록부·임시 사본 그대로 ④ 이미 내려간 계정의 `retire` → `retired:false`, epoch 그대로 ⑤ 다른 계정의 연결 열쇠·폐기된 계정·`ts` 범위 밖·큰 `ct` → 지금 put 과 같은 거절 ⑥ `retire` 뒤의 발급(로그인)이 새 자격증명을 새로 올리고(슬롯 채움·게시) 임시 사본이 비워진다 ⑦ 게시가 실패하게 만든 서버(그 파일이 이미 쓰는 방법 — 없으면 체인을 잠깐 끊는 방법을 보고서에 적고 가장 가까운 단위 수준으로)에서 `503 publish_failed` 뒤 상태가 요청 전과 같다 ⑧ `put`·`clear` 의 지금 사례가 그대로 통과.
- [ ] **Step 2: 실패 확인.**
- [ ] **Step 3: 구현.**
- [ ] **Step 4: 통과 확인** — `node tests/test_cia_wrapper.mjs`(임시 hardhat), `bash scripts/run_tests.sh unit`.
- [ ] **Step 5: 커밋.**

### Task 2: 지갑 코어 — 저장이 내리고, 옛 세션의 거래는 옛 증명으로 나간다

**Files:**
- Modify: `mode3/user/core/user_core.js`, `mode3/user/core/chain.js`(거울·캐노니컬 읽기에 필요한 만큼), `tests/test_mode3_user_core_wrapper.mjs`
- 읽기만: `mode3/user/core/idp.js`, `lib/mode3_onchain.js`

**Interfaces:**
- Consumes: Task 1 의 `retire`·`vaultRetireMessage`.
- Produces:
  - `core.wrapperAttrRecord({ profile })` 응답의 `copy` 에 `'retired'`; 거울 대기가 30초를 넘으면 `mirrorLag: true` 를 함께. 이 브라우저의 `reg`·`userCred`·세션·세션 키·증명 캐시는 바뀌지 않는다. `409 cred_changed` 를 받으면 사본을 다시 읽어 한 번 더 판단한다(다시 `retire` 또는 올릴 것 없음).
  - `core.prepareTx(...)`: 캐노니컬·거울 둘 다에서 내 슬롯이 이 세션의 리프가 아니고 증명 캐시가 있으면 `200` 에 옛 증명의 calldata + `expectReject: 'StaleRegistryRoot'`(새 증명 0회, 세션 유지); 캐노니컬에만 없으면 `503 { reason: 'registry_unpublished' }`; 캐시가 없으면 지금의 `revoked`. 재검증·로그인 길은 지금 그대로.
  - `core.recordTx(...)`: 되돌려진 영수증의 사유가 `StaleRegistryRoot`(영수증 블록 바로 앞 상태에 같은 호출을 걸어 읽는다)이고 캐노니컬의 내 슬롯이 이 세션의 리프가 아니면 `rejected: 'StaleRegistryRoot'` + 세션 삭제(지금 두 사유와 같은 응답 틀); 리프가 그대로면 `rejected: null`, 세션 유지.

- [ ] **Step 1: 실패하는 테스트**(`tests/test_mode3_user_core_wrapper.mjs` — 그 파일의 `browser()`·`wlogin`·`txs`·`relayTx` 도우미로; 팩토리는 `rpEnv: { MODE3_ROOT_WINDOW: '0' }` 로 띄운 스택이 필요하면 그 사례만 따로 띄우거나 파일의 스택 옵션을 바꾸고 다른 사례가 영향받지 않는지 본다 — 어느 쪽인지 보고서에 적는다): ① 로그인한 브라우저의 속성 저장 → `copy: 'retired'`, 저장소 덤프에서 세션·세션 키·증명 캐시·`userCred` 가 그대로, 캐노니컬과 거울의 root 가 로그인 때와 다르고 내 슬롯이 비었다 ② 그 세션의 `prepareTx` → 200, `expectReject`, 증명 호출 0회, calldata 의 `REG_ROOT` 가 옛 root ③ 그 거래를 체인에 보내면 `StaleRegistryRoot` 로 되돌려지고(테스트가 직접 보낸다), 실패 영수증의 `recordTx` 가 `rejected: 'StaleRegistryRoot'` 와 함께 세션을 지운다 ④ **다른 기기**(같은 패스키의 다른 `browser()` — 저장 전에 로그인해 둔 세션): 기기 A 의 저장 뒤 기기 B 의 `prepareTx` 도 ②와 같다 ⑤ 거울이 뒤처진 동안(자동 중계를 끈 스택 또는 그 파일의 `relayIfBehind` 를 미루는 방법) `prepareTx` → `503 registry_unpublished`, 중계 뒤 ② ⑥ **정직한 경합**: 다른 사용자의 가입(또는 다른 사용자의 저장)으로 root 만 바뀐 세션 → 새 증명 1회·`expectReject` 없음·체인이 실행(지금 있는 사례가 그대로 통과하고, 다른 사용자의 저장으로도 같다) ⑦ 정직한 경합에서 실패 영수증이 생긴 경우(준비해 둔 거래를 root 가 바뀐 뒤 테스트가 직접 보냄) → `recordTx` 가 `rejected: null`, 세션 유지 ⑧ 관리자가 계정을 폐기한 뒤의 세션 → ②·③과 같은 길 ⑨ 서버에 자격증명이 없는 계정(한 번도 로그인하지 않은 브라우저)의 저장 → 지금의 `unknown`/`stored` 그대로, `retire` 요청 없음 ⑩ 같은 값의 저장 → 요청 없음 ⑪ 저장 뒤 로그인 → 새 속성의 자격증명(임시 사본 반영), 로그인이 옛 세션을 지운다(지금 그대로) ⑫ `cred_changed`: 다른 기기가 사이에 로그인해 자격증명을 바꾼 뒤의 저장 → 다시 읽어 새 `prev` 로 내린다. 지금의 "wrapperAttrRecord … 등록·세션을 바꾸지 않는다" 사례는 "이 브라우저의 등록·세션을 바꾸지 않고 등록부의 자격증명은 내린다" 로 고친다.
- [ ] **Step 2: 실패 확인.**
- [ ] **Step 3: 구현.** 판정 "내 슬롯이 이 세션의 리프가 아니다" 는 한 함수로(캐노니컬용·거울용 같은 식) — `proveSession` 과 `recordTx` 가 같이 쓴다.
- [ ] **Step 4: 통과 확인** — `node tests/test_mode3_user_core_wrapper.mjs`(임시 hardhat), `bash scripts/run_tests.sh unit`.
- [ ] **Step 5: 커밋.**

### Task 3: 서비스 서버 — 표시가 있는 `StaleRegistryRoot` 거래를 보내고, 읽기는 root 변경에도 답한다

**Files:**
- Modify: `mode3_rp.js`, `lib/mode3_rp_social.js`(읽기 검사), `tests/test_mode3_session_end.mjs`, `tests/test_mode3_rp_relay.mjs`(필요하면)

**Interfaces:**
- Consumes: Task 2 의 calldata·`expectReject`.
- Produces:
  - `POST /api/mode3/relay` 몸 `{ to, data, expectReject?: 'StaleRegistryRoot' }`. 표시가 있고 미리 돌린 결과가 `StaleRegistryRoot` 면 지금의 거절 거래 길 — 로그인한 적 있는 (PPID, 세션 키)만(아니면 지금처럼 `400 relay_gas`), 세션 키 서명 확인(`400 relay_bad_sig`), (계정, 세션 키)마다 한 번(다시 오면 `{ ok: true, txHash: 처음 것, rejected: 'StaleRegistryRoot', repeat: true }`), 고정 가스. 답 `{ ok: true, txHash, rejected: 'StaleRegistryRoot' }`. 한 번 규칙의 자리는 사유와 무관하게 (계정, 세션 키) 하나다(이미 다른 사유로 보냈으면 그 거래를 `repeat` 으로).
  - 표시가 없으면 지금 그대로 `400 { reason: 'relay_gas', detail: 'StaleRegistryRoot' }`. 표시가 있어도 다른 이름으로 되돌려지거나 되돌려지지 않으면 표시를 무시하고 지금 규칙대로.
  - 읽기: 쿠키 세션의 읽기(`GET /api/rp/me`, 장부의 잔액 읽기)에서 "등록부 root 가 로그인 때와 같다" 조건을 뺀다(끝난·만료된 세션에 답하는 지금의 느슨한 읽기와 같은 수준). 움직이는 동작(`sessionGate`)의 `revalidate_required` 는 그대로.

- [ ] **Step 1: 실패하는 테스트**(`tests/test_mode3_session_end.mjs` 의 거절 거래 사례들 옆에): ① 로그인 → 다른 방법으로 그 사용자의 자격증명을 내림(Task 1 의 `retire` 를 테스트가 직접 부르거나 그 파일의 지갑 도우미로 저장) → 옛 증명의 거래 + 표시 → 실패한 거래가 블록에 실리고(영수증 status 0) 답이 `rejected: 'StaleRegistryRoot'` ② 같은 거래 다시 → `repeat: true`·같은 해시·새 거래 없음(중계 계정의 nonce 로 확인) ③ 표시 없이 같은 거래 → `400 relay_gas`(detail `StaleRegistryRoot`), 거래 없음 ④ 표시가 있지만 그 서비스에 로그인한 적 없는 키 → `relay_gas` ⑤ 표시가 있지만 세션 키 서명이 틀림 → 지금 사유 ⑥ 표시를 붙인 **정상** 거래(되돌려지지 않음) → 지금처럼 실행 ⑦ 표시가 있지만 `NonceMismatch` 로 되돌려지는 거래 → `relay_gas` ⑧ 동시에 두 번(지금의 동시 요청 사례와 같은 방법) → 거래 하나 ⑨ 읽기: root 가 바뀐 뒤에도 `/api/rp/me`·잔액 읽기가 200(지금의 "쿠키 세션의 읽기는 등록부 root 가 바뀌면 닫힌다" 사례를 고친다), 움직이는 장부 요청은 `401 revalidate_required` 그대로.
- [ ] **Step 2~5: 실패 확인 → 구현 → 통과(`node tests/test_mode3_session_end.mjs`, `node tests/test_mode3_rp_relay.mjs`, `node tests/test_mode3_rp.mjs`, `bash scripts/run_tests.sh unit`) → 커밋.**

### Task 4: 화면 — 승인 창·서비스 화면·`/user`, 화면 테스트, 문서

**Files:**
- Modify: `mode3/user/popup.js`, `mode3/rp.html`, `mode3/user/ui.js`, `mode3/common/strings.js`, `tests/test_mode3_user_wrapper_browser.mjs`, `tests/test_mode3_demo_strings.js`, 문서 넷(스펙 §9 의 목록 — `docs/superpowers/specs/2026-11-26-mode3-profile-vault-design.md`, `2026-11-25-mode3-user-attr-card-design.md`, `2026-12-07-mode3-no-rcl-session-counter-design.md`, `docs/MODE3_DEMO_SCRIPT.md`)

**Interfaces:**
- Consumes: Task 2·3 의 응답(`copy: 'retired'`·`mirrorLag`·`expectReject`·`registry_unpublished`·`rejected: 'StaleRegistryRoot'`).
- Produces: 승인 창이 서비스 화면에 돌려주는 답 `{ ok: false, reason: 'stale_credential', rejected: 'StaleRegistryRoot', txHash, wallet, blockNumber, repeat? }`.

**동작**(스펙 §7 그대로):
1. 승인 창(거래): `expectReject` 를 중계 몸에 싣는다. `registry_unpublished` 는 2초 간격 최대 15번 다시 준비(진행 줄 "등록부 반영을 기다리는 중…"). 표시 없는 `relay_gas` + detail `StaleRegistryRoot` 는 **한 번** 자동으로 다시 준비해 보낸다(두 번째도 같으면 지금의 실패). `rejected === 'StaleRegistryRoot'` 는 지금 두 사유와 같은 틀로 답한다.
2. 서비스 화면: 거절된 거래 표시에 셋째 사유 — 제목 "계정이 거래를 받지 않았습니다", 원인 "이 세션을 만든 자격증명이 등록부에 없습니다 — 그 뒤 속성을 바꿔 저장했거나 계정이 폐기됐습니다.", 할 일 "다시 로그인하면 지금의 속성으로 새 세션을 만듭니다." + 거래 링크.
   **세션 띠를 없앤다(스펙 D11 — 사용자 추가 지시 "세션에 띠 띄우는거나 만료된다 안내는 다 없애줘")**: `#sessionBar` 와 그 버튼·상태(`sessionEndedReason`·`sessionStale` 로 띠를 켜던 것·`renderSessionBar`·`noteSessionReason` 의 띠 부분)·띠 문구(`rp_session_bar_*`·`rp_session_stale` 등 쓰이지 않게 되는 것)를 걷어 낸다. 세션이 끝난 것을 화면이 아는 때는 거절된 거래·거절된 요청의 답을 받았을 때뿐이고, 그때 결과 칸(문장·거래 링크)을 남긴 채 로그아웃된 화면으로 돌아간다. 저장된 세션이 서비스에 없으면 띠 없이 로그아웃된 화면으로 연다. 10초마다 세션을 묻던 것은 화면을 바꾸지 않는다.
3. `/user`: "내 속성" 저장 중 "저장하는 중… 등록부에 반영하는 중…", 결과는 "저장했습니다" 한 마디(`mirrorLag` 면 "응용 체인 반영이 늦습니다 — 잠시 뒤부터 적용됩니다." 를 덧붙임), 상태 줄 "저장됨 — 다음 로그인부터 새 속성으로". 세션에 대한 안내 줄·확인 창 없음. 세션 상자의 유효 블록 줄("블록 h까지 · n블록 남음")을 없앤다("끝냄 — 체인에 기록됨" 은 남긴다). 승인 창·서비스 화면·`/user` 의 문구를 훑어 **세션이 끝났다·끝난다·만료된다고 미리 말하는 띠·안내 줄**을 모두 없앤다 — 남기는 것은 스펙 D11 의 목록(거절된 거래·요청의 결과 칸, 사용자가 스스로 끝낸 세션의 "끝냄" 표시, 관리자 화면, 전체 플로우의 프로토콜 설명)뿐이다. 없앤 것과 남긴 것의 목록을 보고서에 적는다.
4. 문서: 스펙 §9 의 네 문서를 그 목록대로 고친다(지금과 다른 문장은 그 자리에서, 날짜와 이 스펙의 이름을 달아). 시연 문서에 새 장면 "속성을 바꾸면 열린 세션의 거래가 거절된다"(누르는 순서·보이는 것·말할 것 — 정직한 경합과의 차이 한 줄).

- [ ] **Step 1: 실패하는 테스트**(`tests/test_mode3_user_wrapper_browser.mjs` — 그 파일의 도우미로): ① 로그인한 서비스 화면을 열어 둔 채 `/user` 에서 속성을 바꿔 저장 → 진행 문장·"저장했습니다"·상태 줄(세션 이야기 없음) ② 서비스 화면에 12초 동안 아무 띠도 뜨지 않는다(`#sessionBar` 가 문서에 없다) ③ "출금하기" → 승인 창이 닫히고 서비스 화면에 셋째 사유의 거절 문장과 거래 링크(그 해시의 영수증이 실패), 화면은 로그아웃 상태("로그인" 버튼이 보이고 세션 띠 없음), `/api/rp/me` 가 세션 없음 ④ "로그인" 으로 다시 로그인 → 새 속성이 반영된다(조건 서비스에서 조건을 벗어나게 바꿨으면 지금의 조건 거절 화면, 아니면 로그인 성공과 출금 성공) ⑤ 다른 기기(다른 브라우저 컨텍스트, 같은 패스키 — 그 파일이 "다른 기기" 를 만드는 방법대로)의 열린 세션도 ③과 같다 ⑥ 다른 사용자의 저장과 겹친 출금(준비와 전송 사이에 다른 사용자가 저장하게 — 중계 요청을 잠깐 붙잡는 방법으로) → 자동으로 한 번 다시 해 성공, 세션 유지, 실패 문장 없음 ⑦ 등록 없는 브라우저의 저장 → 지금의 문장 그대로 ⑧ 지금의 사례 "한 기기에서 속성을 바꾸면 다른 기기가 다음 로그인에 맞춘다"·"저장만 한 값" 을 새 동작에 맞춘다(무엇을 어떻게 바꿨는지 보고서에) ⑨ **D11**: 끝낸 세션(SessionBounded)·만료된 세션(Expired)·이 브라우저에서 사라진 세션(no_session)·움직이는 요청의 `revalidate_required` 의 지금 사례들을 "띠가 없다 — 결과 칸의 문장과 로그아웃된 화면, 다시 하려면 '로그인'" 으로 고친다; `/user` 세션 상자에 유효 블록 줄이 없고 "끝냄 — 체인에 기록됨" 은 있다; 데모 초기화 뒤처럼 저장된 세션이 서비스에 없을 때 띠 없이 로그아웃된 화면으로 열린다. 문구 테스트: 새 문장의 정확한 글자(ko·en·래퍼 변형).
- [ ] **Step 2: 실패 확인.**
- [ ] **Step 3: 구현.**
- [ ] **Step 4: 통과 확인** — `node tests/test_mode3_user_wrapper_browser.mjs`(약 15분 — 백그라운드 + 멈춤 감시), `node tests/test_mode3_trace_browser.mjs`, `bash scripts/run_tests.sh unit`, 인라인 스크립트 문법 확인. 화면 캡처(`MODE3_SHOT_DIR=/home/node1phi/.claude/jobs/7f67d1db/tmp/shots_attr`): `/user` 의 저장 결과와 세션 상자, 서비스 화면의 거절 문장 뒤 로그아웃된 화면(세 사유 각각) — 보통 폭과 약 390px.
- [ ] **Step 5: 문서 → 커밋.**
