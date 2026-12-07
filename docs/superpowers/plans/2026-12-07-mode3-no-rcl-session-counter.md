# Mode 3 — RCL 제거 + 세션 키별 counter Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 폐기 목록(RCL)과 그 root 를 회로·컨트랙트·zkIdP·서비스·지갑에서 걷어내고, 세션의 유효성을 PPID 스마트 계정의 세션 키별 counter(`sessionBound[pk_i]`)와 거래의 nonce 비교로 바꾼다.

**Architecture:** 세션 끝내기는 계정 컨트랙트의 `endSession(pk_i, sig)`(그 세션 키의 서명, 서비스가 중계) 한 길이다. 증명(π_cred)은 등록부 멤버십만 말하고 공개 입력이 27개가 된다 — 거래마다 새로 만들지 않는다. 등록부(ACL)·그 로그·거울·하트비트는 남는다.

**Tech Stack:** circom + snarkjs(Groth16), Solidity 0.8.24 + hardhat, Node(ESM) + ethers v6, express, esbuild 번들, Playwright(브라우저 테스트).

**Spec:** `docs/superpowers/specs/2026-12-07-mode3-no-rcl-session-counter-design.md`

## Global Constraints

- **작업 자리는 이 worktree 뿐이다**: `/home/node1phi/Desktop/google-oidc-demo/.claude/worktrees/no-rcl`(브랜치 `feat/mode3-no-rcl`). 원래 저장소 폴더(`/home/node1phi/Desktop/google-oidc-demo`)는 **라이브 데모**다 — 그 폴더로 `cd` 하지 않고, 그 안의 파일을 고치거나 그 안에서 빌드·테스트하지 않는다.
- 회로 재빌드는 이 worktree 의 `build/mode3/` 에서만 한다(`bash scripts/build_mode3_circuit.sh pi_cred`). `pi_idp`·`pi_trace` 는 다시 빌드하지 않는다. `pot21_final.ptau`·`pot14_final.ptau`·`node_modules` 는 원래 폴더로 가는 심볼릭 링크다 — 지우거나 덮어쓰지 않는다.
- 읽지도 출력하지도 않는 파일: `.env*`, `*_keys.json`, `cia_state.json*`, `mode3_wallet_state.json`, `mode3_rp_registration*.json`, `idp_state.json`, `role.env`, `.local/` 아래 전부, `mode3_rp*_custody_seed*.json`. hardhat 노드 로그는 출력하지 않는다.
- 건드리지 않는 포트: 5100·3100·3101·8547·8548·5300·4000·4001(라이브). 테스트용 hardhat 은 :8545 가 비어 있을 때만 `setsid npx hardhat node > <log> 2>&1 < /dev/null &` 로 띄우고, 끝나면 내려서 :8545 가 비었는지 확인한다. `pkill -f` 로 이름 매칭 종료를 하지 않는다(자기가 띄운 PID 만).
- 범위: zkIdP(래퍼) 방식만 맞춘다. `mode3_wallet_agent.js`·`mode3/wallet.html`·`snap-mode3/`·`scripts/bench_*`·`scripts/exp_*`·Mode 2 파일은 **고치지 않는다**(깨진 채 둔다). 공유 코드의 문구는 `ko`·`en`·`ko_wr`(래퍼 변형)까지 본다.
- 공개 입력 색인은 `lib/mode3_onchain.js` 의 `PUB_INDEX` 로만 쓴다(숫자를 흩어 적지 않는다 — Solidity 는 예외).
- 새 의존성 없음. 비밀값 하드코딩 없음. 긴 줄 중간에 `//` 주석을 넣지 않는다. HTML 인라인 스크립트는 `vm.Script`, JS 는 `node --check` 로 문법을 본다. 문구는 영어에 아포스트로피를 쓰지 않는다.
- 주석·문서·커밋 메시지는 한국어, 기존 문체. 커밋은 이 브랜치에만(푸시·머지 없음). 커밋 꼬리말:
  `Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>` / `Claude-Session: https://claude.ai/code/session_015t2VxAFacUmcsbmpaVzWen`
- 스테이징은 정확한 경로로만(`git add -A` 금지).
- 새 테스트는 `scripts/run_tests.sh` 의 그룹에 넣는다.

## Review Focus

1. **남의 계정·남의 체인의 끝내기 서명을 다시 내기, pk_i = 0** — `endSession` 은 `BadSignature` 로 거절해야 한다(Task 1 컨트랙트 테스트).
2. **모르는 키로 서비스의 `/api/mode3/session/end` 를 두드리기** — 배포되지 않은 계정이면 배포도 거래도 하지 않는다. 같은 요청을 두 번 보내면 두 번째는 거래 없이 성공이다(Task 4).
3. **끝내기 거래는 나갔는데 응답을 잃은 지갑** — 다시 누르면 성공으로 끝나고 세션이 지워진다. 서비스가 닿지 않으면 세션이 남는다(Task 5).
4. **끝난 세션이 쥔 옛 증명** — 로그인·재검증·중계가 모두 거절하고(`revoked_session`·`relay_gas`), 지갑은 그 세션을 지운다(Task 4·5).
5. **등록부 root 가 세션 도중 바뀜** — 캐시의 증명을 그대로 내지 않고 새 root 로 다시 만든다(Task 5).

---

### Task 0: 작업 폴더 기준선 (구현자 없음 — 진행자가 직접)

이미 한 것(2026-12-07): `node_modules`·ptau 링크, `build/mode3` 복사, 라이브 산출물 백업(`build/mode3_live_backup/`), `npx hardhat compile`, `test/Mode3Wallet.test.mjs` 51 통과(`.env` 없이).

- [ ] **Step 1:** `node scripts/build_user_app.mjs` — 번들이 만들어지는지.
- [ ] **Step 2:** 기준선 — :8545 hardhat 을 띄우고 `tests/test_cia_wrapper.mjs`·`tests/test_mode3_rp_relay.mjs`·`tests/test_mode3_user_core_wrapper.mjs` 가 바꾸기 전 코드로 통과하는지. 실패하면 `.env` 없는 환경 탓인지 먼저 가린다(그 경우 사용자에게 알린다).
- [ ] **Step 3:** 스펙·계획 커밋(`docs/superpowers/specs/2026-12-07-…`, `docs/superpowers/plans/2026-12-07-…`).

### Task 1: 회로·계정 컨트랙트·증명 라이브러리

**Files:**
- Modify: `circuits/pi_cred.circom`, `scripts/build_mode3_circuit.sh`(검증기의 `uint[N]` 확인 줄이 있으면 27 로), `contracts/Mode3Wallet.sol`, `contracts/PiCredVerifier.sol`(빌드가 재생성), `lib/mode3_onchain.js`, `lib/mode3_wallet.js`(`buildCredentialProof`·주석), `tests/helpers/mode3_fixture.mjs`, `tests/helpers/mode3_flow.mjs`(`proveV11`)
- Test: `test/Mode3Wallet.test.mjs`, `tests/test_pi_cred_witness.mjs`, `tests/test_mode3_artifacts.mjs`, `tests/test_mode3_zk_assets.mjs`, `tests/test_mode3_wallet_lib.js`, `test/AttrGate.test.mjs`, `test/Mode3ReferenceCode.test.mjs`, `test/TraceRegistry.test.mjs`

**Interfaces — Produces:**
- 회로 `component main {public [PPID, arid, pk_i, max_height, chainid, allowAgent, regRoot, pk_CIA_x, pk_CIA_y, disc_mask, disc_lo, disc_hi, set_sel, set_root, auid_s, arid_s, r_s]}`. 입력 `revRoot`·`counter`·`s_lowValue`·`s_lowNextIndex`·`s_lowNextValue`·`s_pathElements`·`s_pathIndices` 와 ⑥ "세션 구간 비멤버십" 블록, `imt_range_nonmembership_v2` include, 쓰이지 않게 되는 템플릿 인자(`depth`)를 없앤다.
- `PUB_INDEX = { PPID: 0, ARID: 1, PK_I: 2, MAX_HEIGHT: 3, CHAINID: 4, ALLOW_AGENT: 5, REG_ROOT: 6, PK_CIA_X: 7, PK_CIA_Y: 8, DISC_MASK: 9, DISC_LO: 10, DISC_HI: 16, SET_SEL: 22, SET_ROOT: 23, AUID_S: 24, ARID_S: 25, R_S: 26, COUNT: 27 }` — `REV_ROOT`·`COUNTER`·`LOGIN_COUNTER` 는 없다.
- `buildCredentialProof({ uid, arid, s_u, auid, blind_u, r_rp, r_s, pk_i, attrs, credential, pk_CIA, registry, slot, disclosure, wasmPath, zkeyPath, fullProve })` → `{ proof, publicSignals, regRoot }`(`tree`·`counter`·`pk_trace`·`tagR` 인자 없음, `revRoot` 반환 없음).
- `lib/mode3_onchain.js`: `SESSION_END_DOMAIN`(= keccak256 utf8 `"MODE3_SESSION_END_V1"`), `sessionEndDigest({ chainId, wallet, pk_i }) → bytes32`(= `keccak256(abi.encode(bytes32 domain, uint256 chainId, address wallet, uint256 pk_i))`), `signSessionEnd(sessionWallet, fields) → 65바이트 서명`(`signPayload` 와 같은 방식 — EIP-191 머리말 없이 다이제스트에 직접).
- `WALLET_ABI`: `execute(..., uint256[27] pub)`, `endSession(uint256 pk_i, bytes sig)`, `sessionBound(uint256) view`, `event SessionEnded(uint256 indexed pk_i, uint256 atNonce)`, `error SessionBounded(uint256,uint256)`, `error SessionAlreadyEnded(uint256)`. 없앤다: `effectiveSessionBound`·`setSessionBound`·`event SessionBound`·`StaleRevocationRoot`·`CounterMismatch`·`BoundNotLowered`·`OnlySelf`.
- 컨트랙트: 스펙 §3.1 의 `endSession` 그대로, §3.2 의 `execute` 검사 순서. `_checkStatement` 는 `log.isAcceptableRegRoot`·`lastPublishedBlock` 만 부른다(`IMode3Roots` 는 Task 2 가 줄인다 — 이 태스크는 인터페이스 파일을 건드리지 않는다).

- [ ] **Step 1:** `test/Mode3Wallet.test.mjs` 에 실패하는 사례를 먼저 쓴다 — `endSession`: (a) 맞는 서명 → `sessionBound(pk_i) == nonce + 1`, `SessionEnded(pk_i, nonce)` (b) 다른 키의 서명·다른 계정 주소로 만든 서명·다른 chainId 로 만든 서명·pk_i 0 → `BadSignature` (c) 두 번 → `SessionAlreadyEnded` (d) 끝낸 뒤 그 세션 키의 `execute` → `SessionBounded` (e) 끝내기 전에 실행된 거래는 성공으로 남아 있고 nonce 가 그만큼 (f) 같은 계정의 다른 세션 키는 계속 실행된다 (g) 거래한 적 없는 세션 키도 끝낼 수 있다. `setSessionBound`·거울 상한·`CounterMismatch`·`StaleRevocationRoot` 사례는 지운다.
- [ ] **Step 2:** `npx hardhat test test/Mode3Wallet.test.mjs` — 새 사례가 실패하는 것을 확인.
- [ ] **Step 3:** 회로를 고치고 `bash scripts/build_mode3_circuit.sh pi_cred`(worktree 에서. 몇 분 걸린다 — 백그라운드로 돌리고 로그를 본다). 끝나면 제약 수를 적고, `sha256sum build/mode3/pi_idp_final.zkey build/mode3/pi_trace_final.zkey` 가 빌드 전과 같은지 확인.
- [ ] **Step 4:** `Mode3Wallet.sol`·`lib/mode3_onchain.js`·`lib/mode3_wallet.js`·테스트 도우미를 고친다. `payloadDigest`·꼬리 15워드·`decodeExecuteCalldata`·`statementDigestFields` 가 새 색인을 쓰는지.
- [ ] **Step 5:** `npx hardhat compile && npx hardhat test test/Mode3Wallet.test.mjs test/AttrGate.test.mjs test/Mode3ReferenceCode.test.mjs test/TraceRegistry.test.mjs` → 전부 통과. (`Mode3ReferenceCode` 가 바이트코드 기준 파일을 쓰면 그 기준을 새로 만든다 — 테스트가 알려 주는 명령으로.)
- [ ] **Step 6:** `node tests/test_pi_cred_witness.mjs && node tests/test_mode3_artifacts.mjs && node tests/test_mode3_zk_assets.mjs && node tests/test_mode3_wallet_lib.js` → 통과(공개 입력 27, 등록부 root 가 다른 증인은 실패, 폐기 트리 사례는 지운다).
- [ ] **Step 7:** 커밋 — `feat(mode3): 증명에서 폐기 목록을 뺀다 — 공개 입력 27개, 계정의 세션 키별 counter(endSession)`.

### Task 2: 등록부 로그·거울·동기화 라이브러리

**Files:**
- Modify: `contracts/IMode3Roots.sol`, `contracts/Mode3RootHistory.sol`, `contracts/Mode3Log.sol`, `contracts/Mode3Mirror.sol`, `lib/mode3_log.js`, `lib/mode3_onchain.js`(`deployLog`), `lib/mode3_registry_sync.js`(읽는 이벤트 확인), `scripts/deploy_mode3_log.cjs`, `lib/blockscout_verify.mjs`(생성자 인자), `tests/helpers/mode3_chain.mjs`
- 이 태스크는 `lib/mode3_wallet.js` 의 `syncRevocationTree` 와 `lib/mode3_revocation.js` 를 **지우지 않는다**(지갑 코어가 아직 가져다 쓴다 — Task 5 가 지운다). ABI 에서 `Revoked` 가 빠져 그 함수는 동작하지 않게 되지만 import 는 깨지지 않아야 한다.
- Test: `test/Mode3Log.test.mjs`, `test/Mode3Mirror.test.mjs`, `tests/test_mode3_registry.js`, `tests/test_blockscout_verify.mjs`

**Interfaces — Produces:**
- `IMode3Roots`: `regRoot()`, `epoch()`, `lastPublishedBlock()`, `isAcceptableRegRoot(bytes32, uint64)`.
- `Mode3Log(address cia, bytes32 emptyRegRoot)`; `publish(bytes32 newReg, uint64 newEpoch, uint32[] slotIdx, bytes32[] slotLeaves, bytes sig)`; `digestFor(newReg, newEpoch, slotIdx, slotLeaves)` = `keccak256(abi.encode(DOMAIN, block.chainid, address(this), newReg, newEpoch, keccak256(packed slotIdx), keccak256(packed slotLeaves)))`, `DOMAIN = keccak256("MODE3_LOG_V5")`; 이벤트 `Published(uint64 indexed epoch, bytes32 regRoot)` + 슬롯마다 `SlotUpdated`. 접수증 대기열은 그대로.
- `Mode3Mirror(address cia, uint256 canonicalChainId, address canonicalLog, bytes32 emptyRegRoot)`; `publish(bytes32 newReg, uint64 newEpoch, bytes32 hIdx, bytes32 hSlots, bytes sig)`; 이벤트 `Mirrored(uint64 indexed epoch, bytes32 regRoot)`.
- `lib/mode3_log.js`(이름은 그대로 둔다): `DOMAIN_LOG_V3` = keccak256 `"MODE3_LOG_V5"`, `entryHashes({ slotIdx, slotLeaves }) → { hIdx, hSlots }`, `publicationDigestV3({ canonicalChainId, canonicalLogAddress, regRoot, epoch, slotIdx, slotLeaves })`, `publicationDigestV3Hashed({ …, hIdx, hSlots })`, `signPublicationV3(wallet, params)`, ABI 셋(`MODE3_ROOTS_ABI`·`MODE3_LOG_ABI`·`MODE3_MIRROR_ABI`)에서 rev·bound 항목 제거.
- `deployLog(signer, { ciaAddress, emptyRegRoot })`. 도우미 `publishV3(log, ciaWallet, { regRoot, epoch, slotIdx, slotLeaves })`·`relayToMirror` 도 같은 모양.

- [ ] **Step 1:** `test/Mode3Log.test.mjs`·`test/Mode3Mirror.test.mjs` 를 새 서명·새 다이제스트로 고쳐 쓴다(폐기 리프·상한 사례 삭제, "옛 도메인 V4 로 서명한 게시는 `BadSignature`" 사례 추가). 실행해 실패 확인.
- [ ] **Step 2:** 컨트랙트 넷과 `lib/mode3_log.js`·도우미·배포 스크립트를 고친다.
- [ ] **Step 3:** `npx hardhat compile && npx hardhat test test/Mode3Log.test.mjs test/Mode3Mirror.test.mjs test/Mode3Wallet.test.mjs test/TraceRegistry.test.mjs` → 통과. `node tests/test_mode3_registry.js && node tests/test_blockscout_verify.mjs` → 통과.
- [ ] **Step 4:** `grep -rn "revRoot\|isAcceptableRevRoot\|sessionBoundOf\|Revoked(" contracts/Mode3Log.sol contracts/Mode3Mirror.sol contracts/Mode3RootHistory.sol contracts/IMode3Roots.sol lib/mode3_log.js lib/mode3_registry_sync.js` → 결과 없음.
- [ ] **Step 5:** 커밋 — `feat(mode3): 등록부 로그·거울에서 폐기 root 와 세션 상한을 뺀다(도메인 V5)`.

### Task 3: zkIdP(`cia.js`)와 상태

**Files:**
- Modify: `cia.js`, `lib/mode3_cia_state.js`(버전 15), `lib/mode3_credential.js`(`revokeSessionCtx` 가 다른 곳에서 안 쓰이면 제거), `lib/mode3_wrapper_auth.js`(`revokeDigest` 의 `session` 가지 제거), `mode3/cia_admin.html`(세션 목록·폐기된 세션 목록·세션 폐기 버튼 제거), `tests/helpers/isolated_cia.mjs`, `tests/helpers/mode3_flow.mjs`(`revokeSessionBody` 제거)
- Test: `tests/test_mode3_cia_state.js`, `tests/test_mode3_wrapper_auth.mjs`, `tests/test_cia_wrapper.mjs`, `tests/test_cia_wrapper_race.mjs`, `tests/test_mode3_zkwrapper_server.mjs`, `tests/test_cia_registry.mjs`, `tests/test_cia_mirror_relay.mjs`, `tests/test_cia_startup.mjs`, `tests/test_cia_cors.mjs`

**Interfaces — Consumes:** Task 2 의 `signPublicationV3`·`entryHashes`·`deployLog`. **Produces:**
- `POST /cia/revoke` 는 `scope: 'account' | 'credential'` 만 받는다(관리자). `scope: 'session'` 은 `400 { error: "scope must be 'account' or 'credential'" }`.
- 없어지는 라우트: `GET /cia/admin/sessions`, `GET /cia/admin/revoked_sessions`.
- 상태 15: `revoked`·`pending`·`pendingBounds` 칸과 `accounts[uid].sessions` 가 없다. `lastPublication = { regRoot, epoch, hIdx, hSlots, sig, txHash }`. 14 이하는 기동 거부(오류 문장에 "RCL 제거(2026-12-07)" 를 적는다).
- `GET /cia/state`·`/cia/public_keys`·건강 확인 응답에서 `revRoot`·폐기 트리 크기 칸을 뺀다(화면이 읽는 칸은 Task 6 과 이름을 맞춘다 — `regRoot`, `epoch`).

- [ ] **Step 1:** `tests/test_mode3_cia_state.js`(15 기본 모양·14 거부)와 `tests/test_cia_wrapper.mjs`(세션 폐기 사례 → "scope=session 은 400", 발급 뒤 상태에 세션 기록이 없다)를 먼저 고쳐 실패 확인.
- [ ] **Step 2:** `cia.js` 에서 폐기 트리·`pending`·`pendingBounds`·`queueBound`·세션 기록(발급 때 push, 하트비트의 정리, 속성 변경의 세션 처리)·세션 폐기 가지를 걷어낸다. 게시(`publish`)·거울 중계·`readChain`·불일치 검사를 `regRoot` 하나로. 계정·자격증명 폐기, 접수증, 하트비트, 래퍼 발급·금고·봉투·연결 열쇠는 동작이 그대로여야 한다.
- [ ] **Step 3:** :8545 hardhat 을 띄우고 위 Test 의 체인 테스트를 하나씩 돌려 통과시킨다(폐기 목록을 전제한 사례는 지우거나 등록부 사례로 바꾼다 — 지운 사례는 보고서에 이름을 적는다).
- [ ] **Step 4:** `node --check cia.js`, `grep -n "revRoot\|pendingBounds\|queueBound\|createRevocationTree\|sessionLeaf" cia.js lib/mode3_cia_state.js` → 결과 없음. `mode3/cia_admin.html` 인라인 스크립트 `vm.Script` 확인.
- [ ] **Step 5:** 커밋 — `feat(mode3): zkIdP 에서 폐기 트리와 세션 폐기를 없앤다 — 상태 15, 세션 기록 없음`.

### Task 4: 서비스(`mode3_rp.js`)

**Files:**
- Modify: `mode3_rp.js`, `lib/mode3_rp.js`
- Test: `tests/test_mode3_rp.mjs`, `tests/test_mode3_rp_relay.mjs`, `tests/test_mode3_trace_flow.mjs`, Create: `tests/test_mode3_session_end.mjs`(체인 그룹에 추가)

**Interfaces — Consumes:** Task 1 의 `PUB_INDEX`·`sessionEndDigest`·`WALLET_ABI`. **Produces:**
- 검증 결과 `{ ok, PPID, pk_i, max_height, allowAgent, regRoot, disclosure, auid_s, arid_s, publicSignals, proof }` — `root` 칸 없음, 사유 `stale_root` 없음.
- 로그인·재검증·`/api/mode3/request` 응답과 세션·로그 기록의 `root` 칸 → `regRoot`.
- `sessionEnded(PPID, pk_i) → true | false | null`(계정에 코드가 없으면 false, 체인을 못 읽으면 null). 로그인·재검증·`/api/mode3/request` 가 부른다: true → `{ ok: false, reason: 'revoked_session' }` + 그 세션을 잊는다, null → `503 chain_unavailable`.
- `POST /api/mode3/session/end`(`relayCors`, `OPTIONS` 포함) 몸 `{ PPID, pk_i, sig }`(10진 문자열 둘, `0x` 65바이트):
  `400 malformed` · `400 session_end_bad_sig` · `409 session_end_unknown`(계정 미배포이고 이 서비스가 그 (PPID, pk_i) 세션을 모른다) · `429 relay_rate_limited`(중계와 같은 계정별 창) · `503 relay_inactive` · `502 session_end_failed`(거래가 되돌려짐 — `detail` 에 되돌림 이름) · `200 { ok: true, txHash, atNonce, already: false }` · 이미 끝나 있으면 `200 { ok: true, txHash: null, atNonce, already: true }`.
  성공하면 그 pk_i 의 서비스 세션을 `forgetSession` 한다. 영수증은 기다린다(최대 30초 — 넘으면 `504 session_end_timeout`, 거래 해시를 `detail` 에).

- [ ] **Step 1:** `tests/test_mode3_session_end.mjs` 를 먼저 쓴다(:8545 + 격리 zkIdP + 서비스 하나): 로그인 → 끝내기 200·`sessionBound != 0`·서비스 세션 사라짐 → 같은 요청 다시 `already: true` → 그 세션의 재검증 `revoked_session`·옛 증명의 중계 `relay_gas`(detail `SessionBounded`) → 틀린 서명 `session_end_bad_sig` → 모르는 PPID·키(미배포 계정) `session_end_unknown` 이고 배포 거래가 없다 → 다른 세션 키로 새로 로그인하면 정상. 실패 확인.
- [ ] **Step 2:** `lib/mode3_rp.js` 검증에서 폐기 root 를 빼고, `mode3_rp.js` 에 `sessionEnded` 와 새 경로를 넣는다. `root` 칸을 쓰는 곳(세션·로그인 로그·`/api/mode3/sessions`·관리자 목록)을 `regRoot` 로.
- [ ] **Step 3:** `node tests/test_mode3_session_end.mjs && node tests/test_mode3_rp.mjs && node tests/test_mode3_rp_relay.mjs && node tests/test_mode3_trace_flow.mjs` → 통과.
- [ ] **Step 4:** `scripts/run_tests.sh` 의 `CHAIN` 에 새 테스트를 넣고 커밋 — `feat(mode3): 서비스가 세션 끝내기를 중계한다 — 계정의 counter 로 끝난 세션을 거절`.

### Task 5: 지갑 코어(`mode3/user/core`)

**Files:**
- Modify: `mode3/user/core/chain.js`, `mode3/user/core/user_core.js`, `lib/mode3_wallet.js`(`syncRevocationTree` 제거)
- Delete: `tests/test_mode3_revocation_tree.js`, 그리고 `lib/mode3_revocation.js` — 단 저장소에 그 파일을 import 하는 곳이 하나도 남지 않을 때만(범위 밖 파일이 아직 가져다 쓰면 그대로 둔다)
- Test: `tests/test_mode3_user_core_wrapper.mjs`

**Interfaces — Consumes:** Task 1 의 `buildCredentialProof`·`signSessionEnd`, Task 4 의 `/api/mode3/session/end`. **Produces:**
- `chain.syncAll()` → `{ regRoot, epoch, head, registry, chainId, mirror: { lastPublishedBlock }, canonical: { regRoot, epoch, registry } }`(`root`·`tree` 없음). `chain.replayAt(epoch, regRoot) → { registry }`. `chain.sessionBound(account, pk_i) → bigint | null`(코드 없으면 0n, 실패면 null).
- `proveSession(rsKey, synced, timings, disclosure, src)` — `counter` 인자 없음. 증명 캐시 키 `(chainId, regRoot, 술어)`. 증명 전에 `sessionBound` 가 0 이 아니면 `revoked_session`(세션을 지운다). 반환·응답의 `root` 칸은 없애고 `regRoot` 만.
- **`core.endSession({ r_s })`** → `R(200, { ended: true, txHash, atNonce, already, rpNotified: true })`. 순서: 세션 찾기(`404 no_session`) → 세션 키 꺼내기(금고가 잠겨 있으면 지금의 잠금 응답) → 계정 주소(`s.account` 또는 `chain.accountAddressOf`; 못 구하면 `503 chain_unavailable`) → `signSessionEnd` → `fetch(s.origin + '/api/mode3/session/end')` → 200 이면 `deleteSession`. 닿지 않으면 `R(502, { reason: 'rp_unreachable' })` 이고 **세션을 지우지 않는다**. 서비스가 4xx·5xx 를 주면 그 상태·사유 그대로이고 지우지 않는다.
- 없앤다: `revokeSession`, `wrapperRevokeSession`, zkIdP 로 가는 세션 폐기 호출. `wrapperRevokeAccount` 는 그대로(세션을 지우고 서비스에 로그아웃을 알리는 부분 포함).
- `prepareTx`(거래 준비)는 거래용 증명을 따로 만들지 않고 `proveSession` 의 증명을 쓴다. 시연용 "마지막 증명 그대로 다시 내기" 분기는 `regRoot` 만으로.

- [ ] **Step 1:** `tests/test_mode3_user_core_wrapper.mjs` 에 실패하는 사례를 먼저 쓴다: (a) `endSession` 성공 → 세션·세션 키·증명 캐시가 지워지고 계정의 `sessionBound != 0` (b) 서비스가 닿지 않으면 `rp_unreachable` 이고 세션이 남는다 (c) 응답을 잃은 뒤 다시 → `already: true` 로 끝나고 지워진다 (d) 밖에서 끝난 세션(직접 `endSession` 거래)의 `revalidate` → `revoked_session` 이고 지워진다 (e) 로그인 뒤 거래 준비가 증명을 새로 만들지 않는다(증명 호출 횟수) (f) 다른 사용자가 등록해 `regRoot` 가 바뀌면 다음 거래 준비가 새 증명을 만든다. 옛 세션 폐기 사례(`wrapperRevokeSession`)는 지운다.
- [ ] **Step 2:** `chain.js`·`user_core.js` 를 고친다.
- [ ] **Step 3:** `node --check` 둘, `node tests/test_mode3_user_core_wrapper.mjs` → 통과. `node scripts/build_user_app.mjs` → 번들 성공.
- [ ] **Step 4:** `grep -n "revRoot\|syncRevocationTree\|LOGIN_COUNTER\|sessionLeafRange\|scope: 'session'" mode3/user/core/*.js` → 결과 없음.
- [ ] **Step 5:** 커밋 — `feat(mode3): 지갑이 폐기 목록을 읽지 않는다 — 세션 끝내기는 세션 키 서명으로 서비스에`.

### Task 6: 화면·문구·체인 콘솔

**Files:**
- Modify: `mode3/user/ui.js`, `mode3/user/popup.js`, `mode3/common/strings.js`, `mode3/rp.html`, `mode3/rp_admin.html`, `mode3/cia_admin.html`(이름·root 표기), `mode3/common/flow_page.js`·`mode3/common/flow.html`(공개 입력 표·폐기 목록 그림), `lib/mode3_console.mjs`, `mode3/user/console.js`, `mode3/common/console.html`, `scripts/mode3_console.mjs`
- Test: `tests/test_mode3_demo_strings.js`, `tests/test_mode3_console_lang.mjs`, `tests/test_mode3_user_wrapper_browser.mjs`, `tests/test_mode3_trace_browser.mjs`

**Interfaces — Consumes:** Task 5 의 `core.endSession`. **Produces(문구 키 — ko·en, 래퍼 변형이 있는 키는 ko_wr 도):**
- 세션 카드: 버튼 `wallet_session_end_btn`(지금 키를 그대로 쓴다면 그 키), 확인 창 "{svc} 세션을 끝냅니다. 되돌릴 수 없습니다 — 다시 쓰려면 새로 로그인합니다.", 진행 "패스키를 확인하는 중…" → "체인에 기록하는 중…", 결과 제목 "{svc} 세션을 끝냈습니다" + 요약 "계정이 이 세션 키의 거래를 더 받지 않습니다." + 거래 해시(탐색기 링크). 사유: `session_end_bad_sig`·`session_end_unknown`·`session_end_failed`·`session_end_timeout`, 그리고 `rp_unreachable` 일 때 "서비스에 닿지 않아 끝내지 못했습니다 — 세션은 그대로입니다. 다시 시도하거나, 급하면 계정을 폐기합니다."
- 잠금 카드의 안내("패스키로 열 수 없나요?")에서 "세션 끝내기" 를 Google 로 한다는 말을 뺀다 — 남는 것은 계정 폐기와 패스키 연결 끊기.
- 용어: "폐기 체인" → "등록부 체인", "폐기 목록(의 root)" 을 말하는 문장은 등록부 기준으로 다시 쓴다. 공개 입력 표는 27칸(`PUB_INDEX` 순서).
- 콘솔: `roots()` → `{ regRoot, epoch, … }`, `verify(y)` 설명·비교 표에서 폐기 root 줄 제거, 준비 단계 2 "다른 사용자가 가입하거나 속성을 저장해 등록부의 root 를 바꿉니다.", 새 도우미 `session(x)` → `{ account, pk_i, nonce, bound, ended, endedAtNonce }`(카드로 그린다)와 안내 한 줄.

- [ ] **Step 1:** `tests/test_mode3_user_wrapper_browser.mjs` 의 세션 끝내기 사례를 새 흐름으로 고쳐 쓴다(확인 창 → 패스키(가상 인증기) → 결과 문구·탐색기 링크, 서비스 화면이 "세션이 끝났습니다" 로 바뀜, Google 창이 뜨지 않음). 콘솔 사례에 `session(x)` 를 넣는다.
- [ ] **Step 2:** `ui.js`(세션 끝내기를 `withUnlock(() => core.endSession({ r_s }))` 로, `TRIPS.end`·`googleTrip` 의 end 제거), `popup.js`(세션 끝내기 귀로 제거), 문구, 화면, 콘솔을 고친다. 문구는 `reasonText` 로 세 변형을 뽑아 읽어 본다.
- [ ] **Step 3:** `node tests/test_mode3_demo_strings.js && node tests/test_mode3_console_lang.mjs`, 번들 빌드, HTML 인라인 스크립트 문법 확인.
- [ ] **Step 4:** :8545 를 띄우고 `tests/test_mode3_trace_browser.mjs`(약 1분) → 통과. `tests/test_mode3_user_wrapper_browser.mjs` 는 약 14분이다 — 백그라운드 + 멈춤 감시로 돌려 통과시킨다.
- [ ] **Step 5:** `grep -n "폐기 목록\|폐기 체인\|revRoot" mode3/common/strings.js mode3/user/ui.js mode3/user/popup.js mode3/rp.html mode3/rp_admin.html mode3/cia_admin.html mode3/common/flow_page.js lib/mode3_console.mjs mode3/user/console.js` → 남은 줄마다 까닭을 보고서에 적는다(범위 밖 방식의 문구만 남아야 한다).
- [ ] **Step 6:** 커밋 — `feat(mode3): 화면 — 세션 끝내기는 패스키로, 폐기 목록 표기 정리, 콘솔 session(x)`.

### Task 7: 시작 스크립트·테스트 그룹·문서

**Files:**
- Modify: `scripts/demo_split_start.sh`(배포 인자·안내 문구·"폐기 체인" 표기, 쓰이지 않는 폐기 관련 환경 변수), `scripts/run_tests.sh`, `tests/test_demo_split_zkwrapper.mjs`, `docs/MODE3_DEMO_SCRIPT.md`, 스펙(§4 에 실제 제약 수, 상태 줄)
- Test: `tests/test_demo_split_zkwrapper.mjs`, `bash scripts/run_tests.sh unit`

- [ ] **Step 1:** `scripts/run_tests.sh`: 이 브랜치에서 돌리지 않는 테스트를 그룹 배열에서 빼 `NOT_MAINTAINED=( … )` 배열(주석: 스펙 §11)로 옮긴다 — 에이전트·스냅·passkey-web 화면·옛 폐기 테스트(`test_mode3_session_revoke`·`test_mode3_rcl_sync`·`test_cia_revoke_bound`·`test_cia_revoke_publish_after`·`test_mode3_e2e`·`test_mode3_wallet*`·`test_mode3_demo_stack`·`test_mode3_demo_full`·`test_mode3_browser`·`test_mode3_user_web*`·`test_mode3_passkey_browser`·`test_mode3_user_passkey_web*` 등). 옮기기 전에 하나씩 돌려 보고, 그대로 통과하는 것은 그룹에 남긴다.
- [ ] **Step 2:** `bash scripts/run_tests.sh unit` → 통과. `npx hardhat test` 전체 → Mode 3 것은 통과(Mode 2 것은 바꾸지 않았으니 그대로).
- [ ] **Step 3:** `docs/MODE3_DEMO_SCRIPT.md`: 세션 끝내기 장면, 콘솔 절(등록부 root·`session(x)`), "등록부 체인" 표기.
- [ ] **Step 4:** 커밋 — `chore(mode3): 시작 스크립트·테스트 그룹·시연 문서를 RCL 없는 구조에 맞춘다`.

### 마무리 (진행자)

- [ ] 범위 안 테스트 전체: `npx hardhat test`(Mode 3), `bash scripts/run_tests.sh unit`, `circuit` 의 Mode 3 것, 체인 그룹(래퍼), 브라우저 둘. :8545 정리 확인.
- [ ] 라이브 산출물이 그대로인지: 원래 폴더의 `build/mode3/*`·`contracts/PiCredVerifier.sol` 해시를 Task 0 때 적어 둔 값과 대조(읽기만).
- [ ] 전체 브랜치 검토(Opus) → 수정 한 차례 → 결과 보고. 합치기·푸시·라이브 재기동은 사용자 승인 뒤 따로.
