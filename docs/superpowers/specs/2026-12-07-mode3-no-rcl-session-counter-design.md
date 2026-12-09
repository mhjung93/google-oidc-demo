# Mode 3 — 폐기 목록(RCL) 제거 + 세션은 계정의 세션 키별 counter 로 (설계, 구현 — 합치기 전)

작성 2026-12-07. 상태: **구현(브랜치 `feat/mode3-no-rcl`) — 합치기 전.** 설계 승인(2026-12-07 사용자 "진행"), 구현 계획 `docs/superpowers/plans/2026-12-07-mode3-no-rcl-session-counter.md`. 구현하며 정한 것은 §14.
사용자 지시(2026-12-07): "RCL 을 없애고 PPID counter 를 이용해서 rclRoot 를 안 읽더라도 각 트랜잭션의 nonce 와 PPID smart account 의 counter 로 유효성 확인하는 변경을 시도해보자."
같은 날 정한 것 네 가지: **counter 는 세션 키마다** · **세션 끝내기의 권한은 그 세션 키의 서명** · **회로까지 한 번에 제거** · **별도 브랜치 + worktree 에서 zkIdP(래퍼) 방식만 맞춘다**.

선행 문서: `2026-11-04-mode3-no-rcl-self-bound-design.md`(RCL 제거 초안 — 세션 끝내기를 "다른 세션의 증명으로 자기 호출" 로 했다. 이 문서는 그 자리를 세션 키 서명으로 바꾼다),
`2026-10-22-mode3-revocation-counter-bound-design.md`(폐기 상한 c), `2026-10-25-mode3-root-window-session-counter-design.md`(root 유효 창·거울 상한),
2026-10-30 미팅 덱(`documents/261030_meeting_MHJ.pptx` — PPID counter 를 PPID 스마트 계정에 두는 안).

## 1. 한 줄 요약

- **세션은 체인의 계정이 끝낸다.** PPID 스마트 계정이 세션 키마다 counter 하나(`sessionBound[pk_i]`)를 둔다. 세션을 끝내면 그 값에 `nonce + 1`(= c + 1, c 는 끝낸 순간의 계정 nonce — 0 은 "끝난 적 없음" 이라 1 을 더한다)이 적히고,
  계정은 그 세션 키의 거래마다 `거래의 nonce < c` 인지만 본다. 폐기 목록도 그 root 도 읽지 않는다.
- **계정·자격증명은 zkIdP 가 등록부에서 끝낸다**(지금과 같다). 등록부(ACL)와 그 root(`regRoot`)는 남는다 — zkIdP 가 계정을 모른 채 모든 서비스에 효력을 내는 수단은 이것뿐이다.
- 없어지는 것: zkIdP 의 폐기 트리(RCL)와 그 root(`revRoot`), 증명 안의 폐기 검사(구간 비멤버십)와 공개 입력 둘(`revRoot`·`counter`), 거울의 세션 상한, zkIdP 의 세션 폐기 경로.

## 2. 지금과 달라지는 것

| | 지금 | 이 설계 |
|---|---|---|
| 세션을 끝내는 곳 | zkIdP 가 폐기 트리에 리프를 넣고 root 게시 | 계정 컨트랙트의 `endSession`(체인 거래 1건) |
| 권한 | Google 확인(래퍼) — 패스키 없이 | **그 세션 키의 서명** — 세션 키를 꺼내야 하므로 패스키 필요 |
| 거래의 유효성 | 증명이 "폐기 트리에 내 세션 구간이 없다" + 거울 상한 + 계정 상한 | 계정이 끝난 세션 키면 `nonce < sessionBound[pk_i] − 1`(= c) 만 본다 |
| 증명의 공개 입력 | 29개(`revRoot`·`counter` 포함) | **27개** |
| 증명을 새로 만드는 때 | 거래마다(counter = nonce) | **등록부 root 나 술어(공개 조건)가 바뀔 때만** — 같은 세션의 로그인·재검증·거래가 같은 증명을 쓴다. 캐시는 세션마다 술어별 칸이라 술어 없는 재검증과 술어가 있는 거래가 서로의 증명을 덮지 않는다(2026-12-08 — 그전에는 한 칸이라 덮었다, §14-7) |
| 지갑이 체인에서 읽는 것 | 폐기 목록 + 등록부 | 등록부만 |
| zkIdP 가 아는 것 | 어느 세션(Cf_s)이 언제 끝났는지 | 세션 끝내기를 모른다 |
| zkIdP 관리자 | 세션 하나를 폐기할 수 있다 | 없다 — 계정·자격증명 폐기만 |
| 기기를 잃었을 때 | 세션 하나를 Google 로 끝낼 수 있다 | 세션 하나는 못 끝낸다 — "내 계정 폐기"(Google 만)로 전부 막는다 |

바뀌지 않는 것: 등록부 트리·슬롯·접수증, `regRoot` 유효 창과 하트비트(`RootTooOld`), 세션 토큰(zkIdP 서명), PPID·속성·술어, 계정 nonce 와 세션 키 서명, 팩토리(CREATE2), 추적 기록(`TraceRegistry`·π_trace), 중계.
**폐기 거래보다 먼저 채굴된 거래를 못 막는 것(레이스 2)도 그대로다** — 어떤 counter 로도 없어지지 않는다.

## 3. 계정 컨트랙트(`Mode3Wallet`)

### 3.1 counter

```solidity
/// 세션 키별 counter. 0 = 끝난 적 없음. 0 이 아니면 저장값 = c + 1, c = 끝낸 순간의 계정 nonce — nonce < c 인 거래까지만 그 세션의 것이다.
mapping(uint256 => uint256) public sessionBound;
event SessionEnded(uint256 indexed pk_i, uint256 atNonce);
error SessionBounded(uint256 pk_i, uint256 bound);
error SessionAlreadyEnded(uint256 pk_i);

bytes32 public constant SESSION_END_DOMAIN = keccak256("MODE3_SESSION_END_V1");

function endSession(uint256 pk_i, bytes calldata sig) external {
    bytes32 digest = keccak256(abi.encode(SESSION_END_DOMAIN, block.chainid, address(this), pk_i));
    address signer = _recover(digest, sig);
    if (signer == address(0) || signer != address(uint160(pk_i))) revert BadSignature();
    if (sessionBound[pk_i] != 0) revert SessionAlreadyEnded(pk_i);
    sessionBound[pk_i] = nonce + 1;
    emit SessionEnded(pk_i, nonce);
}
```

- **c 는 체인이 정한다**(그 거래가 실행되는 순간의 `nonce`). 덱의 "폐기 트랜잭션이 왔을 때 counter = nonce" 와 같다 — 폐기 거래보다 앞서 채굴된 거래는 모두 유효하고, 뒤의 거래는 모두 막힌다.
  지갑이 c 를 골라 보내지 않으므로 "읽은 nonce 가 낡아서 한 건이 더 통과" 하는 틈이 없다. 진행 중인 거래 한 건을 살려 두는 선택(+1)은 두지 않는다(래퍼는 지금도 세션 전체만 끝낸다).
- nonce 는 늘기만 하므로 한 번 적힌 세션 키는 다시 살아나지 않는다. 되돌리는 함수는 없다. 새로 로그인하면 새 세션 키다.
- 누구나 이 함수를 부를 수 있다(가스는 부른 쪽이 낸다) — 권한은 서명이다. 서명은 체인·계정 주소·세션 키에 묶여 다른 계정이나 다른 체인에서 다시 쓸 수 없다. 같은 서명을 다시 내면 `SessionAlreadyEnded`.
- 증명은 요구하지 않는다. 그 세션 키로 이 계정에서 거래한 적이 없어도(로그인만 한 세션) 끝낼 수 있다. 관계없는 키로 부르면 그 키의 칸만 적힌다 — 다른 세션에는 영향이 없다.
- 지금 있는 `setSessionBound`(다른 세션의 증명으로 자기 호출)와 `effectiveSessionBound`(거울 값과 비교)는 **없앤다** — 길을 하나만 둔다(사용자 결정).

### 3.2 `execute`

검사 순서: `payload.nonce == nonce`(`NonceMismatch`) → **`sessionBound[pk_i]` 가 0 이 아니고 `payload.nonce >= sessionBound[pk_i] − 1` 이면 `SessionBounded`** → 세션 키 서명 → `_checkStatement` → 증명 → `nonce += 1`.

- 빠지는 것: `pub[28] == payload.nonce`(`CounterMismatch`), 거울의 `sessionBoundOf` 조회, `_checkStatement` 의 `isAcceptableRevRoot`(`StaleRevocationRoot`).
- 공개 입력 27개. `revRoot`(옛 [6])가 빠져 그 뒤가 하나씩 당겨지고 끝의 `counter`(옛 [28])가 없다:
  `[0] PPID [1] arid [2] pk_i [3] max_height [4] chainid [5] allowAgent [6] regRoot [7,8] pk_CIA [9] disc_mask [10..15] disc_lo [16..21] disc_hi [22] set_sel [23] set_root [24] auid_s [25] arid_s [26] r_s`.
- 세션 키 서명이 덮는 값(payload·공개 술어·max_height·allowAgent)과 꼬리 15워드는 그대로다(색인만 바뀐다). 대상 컨트랙트(`AttrGate`)는 꼬리만 읽으므로 바뀌지 않는다.
- 바이트코드가 바뀌므로 계정 주소가 모두 바뀐다 — 스택을 다시 배포한다(분리 데모는 재기동마다 그렇게 한다).

## 4. 회로 `pi_cred`

- 뺀다: 폐기 트리 구간 비멤버십(`IMTRangeNonMembershipV2(32)`)과 그 입력(`s_low*`·`s_path*`), 공개 입력 `revRoot`·`counter`, 리프 식 `H′(Cf_s)·2^32 + c`.
- 남는다: 세션 토큰 서명, C_s·C_u 결속, PPID, 등록부 멤버십(`regRoot`, 깊이 20), 술어·집합.
- **재빌드가 필요하다**(`bash scripts/build_mode3_circuit.sh pi_cred` — zkey·vkey·wasm·`contracts/PiCredVerifier.sol` 재생성). 작업 폴더(worktree)의 `build/mode3/` 에서 한다 — 라이브가 쓰는 산출물은 합칠 때까지 건드리지 않는다.
  `pi_idp`·`pi_trace` 의 산출물은 바뀌지 않는다(빌드 전후 해시로 확인한다).
- **실제 값(2026-12-07 빌드)**: 비선형 제약 변경 전 30,866 → **20,529**(깊이 32 비멤버십이 빠진 만큼), 공개 입력 **27**. 가스(`test/Mode3Wallet.test.mjs` 의 측정, hardhat 인프로세스 체인): `execute` 약 **481,114**, `endSession` 약 **53,007**.
  가스·증명 시간을 쓰는 다른 문서(벤치·논문 비교표)는 §12 대로 이번에 다시 재지 않았다.
- **증명에 counter 를 넣지 않는다.** 덱은 "증명의 공개 입력에 PPID counter 를 넣고 검증자가 계정의 값을 읽어 대조" 였다. 세션 키별로 두면 계정이 자기 저장값과 거래의 nonce 를 직접 비교하므로 증명이 실어 나를 것이 없다.
  nonce 는 세션 키 서명이 이미 덮는다. 증명에 다시 묶으면 거래마다 증명을 새로 만들어야 한다.
  **잃는 것이 하나 있다**(2026-12-08 최종 검토): 증명이 nonce 를 묶던 때에는 세션 키만 훔친 사람이 다음 거래의 증명을 만들 수 없었다 — 이제는 공개된 증명을 베껴 쓸 수 있다(§10 "세션 키만 훔친 사람").

## 5. 등록부 로그와 거울(`Mode3RootHistory`·`Mode3Log`·`Mode3Mirror`)

- 뺀다: `revRoot`·그 이력(`revSupersededAt`)·`isAcceptableRevRoot`, `sessionBoundOf`·`_applyBounds`·`SessionBoundPublished`, `publish` 의 폐기 리프 배열과 상한 배열, 이벤트 `Revoked`.
- `Mode3Log.publish(newReg, newEpoch, slotIdx, slotLeaves, sig)`, 다이제스트 도메인 `MODE3_LOG_V5` = `(DOMAIN, chainid, log, newReg, newEpoch, hIdx, hSlots)`. 게시마다 이벤트 `Published(epoch, regRoot)` 와 슬롯마다 `SlotUpdated`(지금과 같다).
- `Mode3Mirror.publish(newReg, newEpoch, hIdx, hSlots, sig)`, 이벤트 `Mirrored(epoch, regRoot)`.
- 슬롯 폐기 접수증(`requestRevocation`·`MODE3_REVOKE_RECEIPT_V1`)은 등록부의 것이라 그대로 둔다.
- **두 번째 체인(:8548)은 남는다** — 등록부 로그의 정본 체인이다. 화면·문서의 이름을 "폐기 체인" 에서 "등록부 체인" 으로 바꾼다. 스크립트·파일 이름(`blockscout_rcl.sh` 등)은 그대로 둔다.

## 6. zkIdP(`cia.js`)

- 뺀다: 폐기 트리와 그 상태(`revoked`·`pending`·`pendingBounds`), `/cia/revoke` 의 `scope=session`(관리자·사용자 모두), 세션 상한 게시(`queueBound`), 게시 페이로드의 폐기 리프·상한.
- **세션 기록(`accounts[uid].sessions`)을 남기지 않는다.** 그 기록은 세션 폐기의 재료였다 — 쓸 곳이 없어진다. 관리자 화면의 "세션" 목록·"폐기된 세션" 목록과 그 라우트(`/cia/admin/sessions`·`/cia/admin/revoked_sessions`)도 없앤다.
  (대안: 읽기 전용 발급 기록으로 남길 수 있다 — 남기면 zkIdP 가 Cf_s 를 계속 쥔다. 없애는 쪽을 권한다.)
- 남는다: 발급(`/cia/issue`), 등록·슬롯, 계정·자격증명 폐기(`scope=account|credential`·`/cia/account/self_revoke`), 속성 변경의 C_u 교체, 하트비트, 거울 중계, 추적 기록 개봉.
- 상태 파일 버전을 15 로 올린다. 옛 상태(14)는 기동을 거부한다(지금까지의 관례 — 컨트랙트가 새로 배포되므로 옛 상태는 어차피 맞지 않는다). 분리 데모의 시작 스크립트는 지금처럼 상태를 백업하고 새로 시작한다.

## 7. 서비스(`mode3_rp.js`·`lib/mode3_rp.js`)

- 검증: `stale_root`(폐기 root 대조)를 뺀다. `stale_registry_root` 는 남는다. 응답·세션·로그의 `root` 칸은 `regRoot` 하나로 정리한다.
- **로그인·재검증·거래 요청 때 계정의 `sessionBound(pk_i)` 를 읽는다**(계정에 코드가 있을 때). 0 이 아니면 `revoked_session` 으로 거절하고 그 세션을 잊는다. 서비스는 PPID 와 pk_i 를 이미 안다 — 새로 아는 것이 없다. 체인을 못 읽으면 `chain_unavailable`.
- **새 경로 `POST /api/mode3/session/end`**(지갑 오리진 CORS — 중계·로그아웃과 같은 설정). 몸 `{ PPID, pk_i, sig }`:
  1. 서명을 먼저 본다(계정 주소 = 자기 팩토리가 PPID 로 계산한 값, 복원한 주소 = pk_i). 틀리면 `session_end_bad_sig`.
  2. 이 서비스에 로그인한 적 있는 (PPID, pk_i) 만 받는다 — 메모리의 세션 또는 로그인 로그의 색인(재기동·같은 서비스의 새 로그인으로 세션이 대체돼도 남는다). 모르면 `session_end_unknown` 이고, 한도·배포·거래 없음(계정의 배포 여부와 무관).
     까닭: PPID 는 체인에 공개돼 있어(거래의 공개 입력) 아무 키로나 남의 계정의 중계 한도와 중계 계정의 가스를 쓰게 할 수 있다. 아는 키이고 계정에 코드가 없으면 팩토리로 배포하고 이어 간다. (2026-12-07 검토 반영)
  3. 이미 끝나 있으면(`sessionBound != 0`) 거래 없이 성공으로 답한다(다시 보낸 요청).
  4. 중계 계정이 `endSession` 을 보내고 영수증을 기다린다. 계정별 분당 횟수 제한은 중계와 같은 규칙.
  5. 그 pk_i 의 서비스 세션을 잊는다(로그아웃과 같다). 답 `{ ok, txHash, atNonce }`.
- 중계(`/api/mode3/relay`)는 공개 입력 수(27)와 색인만 바뀐다. 끝난 세션의 거래는 가스 추정에서 `SessionBounded` 로 걸러진다(`relay_gas`).

## 8. 지갑(`mode3/user/core`·`ui.js`·`popup.js`)

- 체인 동기화: 등록부만 읽는다(`chain.js` 의 폐기 트리 재생 제거). 증명 캐시의 키는 `(체인, regRoot, 술어)` — 거래용 증명을 따로 만들지 않는다.
  칸은 술어별이다(세션 레코드의 `proofCaches[술어 키]`, 세션마다 최대 4칸 — 넘으면 가장 먼저 만든 칸을 버린다). 등록부 root 가 바뀌어 새로 증명하면 그 세션의 다른 root 칸은 모두 버린다.
  옛 한 칸(`proofCache`) 레코드는 그 칸의 술어 칸으로 읽는다. 시연의 "마지막 증명 그대로 다시 내기" 는 가장 최근에 만든 칸을 낸다(2026-12-08, §14-7).
- 증명 전 확인: 내 세션 키의 `sessionBound` 를 읽어 0 이 아니면 `revoked_session` 으로 그 세션을 지운다(폐기 트리를 훑던 자리). 캐시를 보기 전에 한다.
  읽지 못하면(3초 안에 답이 없어도) `chain_unavailable` 이고 세션은 남는다.
- **세션 끝내기 `core.endSession({ r_s })`** — `revokeSession`(π_IdP 로 zkIdP 에)과 `wrapperRevokeSession`(Google 을 다녀와 zkIdP 에) 둘을 대신한다:
  1. 금고에서 그 세션의 키를 꺼낸다(패스키 확인 한 번 — 세션 키는 패스키에서 나온 금고 열쇠로 잠겨 있다).
  2. `SESSION_END_DOMAIN` 다이제스트에 서명한다(`lib/mode3_onchain.js` 에 `sessionEndDigest`·`signSessionEnd`).
  3. 그 서비스의 `/api/mode3/session/end` 로 보낸다.
  4. 성공하면 지갑의 세션·세션 키·증명 캐시를 지운다. 실패하면 **지우지 않는다** — 사유를 보이고 다시 할 수 있게 둔다(`rp_unreachable`·`chain_unavailable`·서비스가 준 사유).
- 화면(`/user` 의 서비스 세션 카드): "이 세션 끝내기" 가 Google 왕복 대신 **확인 창 → 패스키 → 진행 표시 → 결과**. 결과 문구에 거래 해시(탐색기 링크)를 붙인다.
  규칙 1("끊는 일은 Google 만")이 바뀐다 — **계정 폐기는 Google 만, 세션 끝내기는 패스키**. 잠긴 화면(패스키로 열 수 없는 브라우저)에서는 세션을 끝낼 수 없고 계정 폐기만 된다.
  `popup.js` 의 세션 끝내기 귀로(`mode3-...end` 왕복)와 `ui.js` 의 `TRIPS.end` 를 없앤다.
- "같은 서비스에 새로 로그인하면 옛 세션·키를 지갑에서 지운다"(2026-12-03)는 그대로다 — 체인 거래를 내지 않는다(키를 버리면 그 키로는 더 서명할 수 없다).
- zkIdP 로 가던 세션 폐기 요청과 그 서명(`revokeDigest({ scope: 'session' })`)은 지갑에서도 없앤다. 계정 폐기의 것은 남는다.

## 9. 화면·콘솔·문서

- 문구(`strings.js` — ko·en 과 래퍼 변형 ko_wr 까지): "폐기 목록"·"폐기 목록의 root"·"폐기 체인" 을 쓰는 문장을 새 구조에 맞게 고친다. 세션 끝내기의 안내·확인 창·결과·사유(`session_end_*`).
- 전체 플로우 화면·서비스 화면의 공개 입력 표(29칸 → 27칸), 관리자 화면(세션 목록 제거, 등록부 체인 이름).
- 체인 콘솔: `roots()` 는 등록부 root 만. "옛 증명 보이기" 의 준비 단계 "다른 서비스의 세션을 끝내 폐기 목록의 root 를 바꿉니다" 를 "다른 사용자가 가입하거나 속성을 저장해 등록부의 root 를 바꿉니다" 로.
  새 도우미 `session(x)` — 그 거래의 계정 nonce 와 그 세션 키의 counter(`sessionBound`)를 나란히 보인다. 세션을 끝낸 뒤 다시 부르면 값이 적혀 있다.
- 문서: `docs/MODE3_DEMO_SCRIPT.md`(세션 끝내기 장면·콘솔 절), 이 스펙. 벤치·가스 수치를 쓰는 문서는 이번에 고치지 않는다(§12).

## 10. 보안·프라이버시

- **효력 시점**: `endSession` 이 채굴된 순간부터, 영구히. 세션에는 "옛 root 가 통하는 창" 이 없다(root 유효 창은 등록부에만 남는다).
- **zkIdP**: 세션 끝내기를 모른다 — 요청도 서명도 가지 않는다. 지금은 Cf_s 와 끝낸 시각을 안다.
- **서비스**: 세션 끝내기를 중계하므로 안다. 그 서비스의 세션이고 PPID·pk_i 를 이미 안다.
- **체인**: 계정에 `SessionEnded(pk_i, atNonce)` 가 남는다. 거래한 세션의 pk_i 는 이미 거래 calldata 에 보인다. 거래한 적 없는 세션은 끝낼 때 pk_i 가 처음 체인에 보인다 — 계정마다·서비스마다 다른 1회용 키라 서비스 사이를 잇지 못한다.
- **위조**: 끝내려면 그 세션 키의 개인키가 있어야 한다. 키를 훔친 쪽이 끝낼 수도 있다 — 훔친 세션을 스스로 닫는 것이라 피해가 아니다.
- **증명 재사용**: 같은 세션에서 술어가 같은 요청(로그인·재검증·거래)이 같은 증명을 싣는다(캐시는 술어별 칸 — §8). 증명은 "이 세션 키가 이 계정의 것" 까지만 말하고, 거래의 인가는 세션 키 서명(nonce 포함)이다 — 세션 키가 **없는** 쪽은 증명을 베껴도 서명을 못 만든다(지금도 증명은 calldata 에 공개된다). 키를 쥔 쪽은 아래 항목.
- **세션 키만 훔친 사람**: 증명이 nonce 를 묶지 않으므로, 세션 키의 개인키만 쥔 사람이 그 세션의 증명을 거래 calldata 에서 베껴 새 payload 에 서명하면 그 계정으로 거래를 낼 수 있다 —
  `max_height`(만료)까지, 그리고 등록부 root 가 그 증명의 것인 동안(유효 창 포함. 분리 데모는 창 0 이라 등록부가 한 번 바뀌면 — 다른 사용자의 가입, 또는 속성을 바꾼 사용자의 다음 로그인 — 옛 증명이 막힌다).
  **이 브랜치 전에는 증명이 counter = nonce 를 묶어, 키만으로는 다음 거래의 증명을 만들 수 없었다.** 대응: 사용자가 그 세션을 끝낸다(사용자도 키를 아직 쥐고 있다) 또는 계정을 폐기한다.
  세션 키는 패스키에서 나온 금고 열쇠로 잠겨 저장된다. 이것은 §13-1(증명에 counter 를 넣지 않는다)의 귀결이다 — 되돌리려면 증명에 nonce 를 다시 묶어야 하고, 그러면 거래마다 증명을 새로 만든다.
- **거래한 적 없는 세션을 끝낼 때(계정이 아직 배포되지 않은 구성 — `TRACE=0`)**: 서비스의 중계 계정이 `factory.deploy(PPID)` 를 먼저 보내므로 pk_i 뿐 아니라 **PPID 와 계정(배포 사실·시각)** 이 그때 처음 체인에 보인다.
  추적 기록 등록부(`TraceRegistry`)가 켜진 구성은 첫 로그인의 기록 등록 때 계정이 이미 배포된다.
- **속성 변경**: 전에는 zkIdP 가 속성 변경 때 그 사용자의 살아 있는 세션을 폐기 목록에 넣어 곧바로 끊었다. 이제는 옛 C_u 의 슬롯만 비운다 — 옛 C_u 로 만든 증명은 등록부 root 유효 창 동안
  (분리 데모 0블록, 코드 기본 20블록) 체인에서 통한다. 창이 지나면 그 세션들은 증명을 새로 만들 수 없다.
- **줄어드는 것**: (1) 세션 키를 잃으면(기기 분실·브라우저 저장소 삭제) 그 세션 하나만 끝낼 수 없다 — 계정 폐기로 전부 막는다. (2) zkIdP 관리자가 세션 하나를 끝낼 수 없다.
  후속 후보: "모든 서비스의 세션 끝내기" = 사용자 자격증명 C_u 교체(등록부 슬롯 갈아 끼우기). 이번 범위가 아니다.

## 11. 범위와 작업 자리

- 브랜치 `feat/mode3-no-rcl`(지금의 `feat/mode3-v11` 에서), 따로 체크아웃한 작업 폴더(worktree) `google-oidc-demo/wt-no-rcl`. 라이브 데모는 지금 폴더·지금 브랜치 그대로 돈다.
  (처음 자리 `.claude/worktrees/no-rcl` 에서 옮겼다 — 경로에 점 폴더가 있으면 express 의 `sendFile` 이 숨김 파일로 보고 HTML 을 내주지 않는다.)
- **맞추는 것**: 회로·컨트랙트·`lib/`·`cia.js`·`mode3_rp.js`·브라우저 지갑 코어(`mode3/user/core`)·래퍼 화면·체인 콘솔·분리 데모 시작 스크립트, 그리고 아래 테스트.
- **맞추지 않는 것(이 브랜치에서 동작하지 않는다)**: 에이전트(`mode3_wallet_agent.js`), 스냅 화면(`mode3/wallet.html`·`snap-mode3`), passkey-web 의 화면 흐름, `scripts/bench_*`·`exp_*`.
  그 테스트는 지우지 않고 `scripts/run_tests.sh` 의 그룹에서 빼 "이 브랜치에서 돌리지 않는 테스트" 목록으로 옮긴다.
- 합치기 전 확인: 작업 폴더에서 테스트 통과 → Opus 최종 검토 → 사용자 확인 → `feat/mode3-v11` 에 합친다. 합친 뒤 라이브 폴더에서 다음 셋을 한다(사용자 승인 뒤에):
  ① `build/mode3/pi_cred*`(zkey·vkey·wasm 폴더 `pi_cred_js/`·r1cs)를 작업 폴더의 것으로 바꾼다 — git 이 무시하는 산출물이라 합치기로는 오지 않는다.
  ② 컨트랙트 컴파일·번들 빌드와 VM 으로 보내기는 시작 스크립트가 한다(컴파일이 VM 동기화보다 먼저 — §14-6).
  ③ 분리 데모를 `SYNC=1` 로 재기동한다. 합치기·푸시·재기동은 그때 따로 승인받는다.

## 12. 테스트

- 컨트랙트: `test/Mode3Wallet.test.mjs`(endSession — 맞는 서명·틀린 서명·다른 계정의 서명·두 번 끝내기·끝낸 뒤 execute 는 `SessionBounded`·끝내기 전에 채굴된 거래는 유효·다른 세션 키는 영향 없음), `Mode3Log`·`Mode3Mirror`(새 다이제스트), `TraceRegistry`(그대로 통과).
- 회로: `test_pi_cred_witness`(공개 입력 27, 등록부 root 가 다르면 실패), `test_mode3_artifacts`, `pi_idp`·`pi_trace` 산출물 해시 불변.
- 단위: 지갑 라이브러리·zkIdP 상태(버전 15)·문구 사전·시작 스크립트·콘솔 해석기·zk 자산.
- 체인(래퍼): `test_cia_wrapper`·`test_mode3_user_core_wrapper`·`test_mode3_zkwrapper_server`·`test_cia_wrapper_race`·`test_cia_registry`·`test_cia_mirror_relay`·`test_mode3_rp`·`test_mode3_rp_relay`·`test_mode3_trace_flow`,
  새 사례: 세션 끝내기(서비스 경로 — 서명 검사·모르는 키 거절·다시 보내면 거래 없이 성공·끝낸 세션의 로그인/재검증/중계 거절), 지갑 코어의 `endSession`(성공하면 지움·서비스가 안 닿으면 남김).
- 브라우저(래퍼): `test_mode3_user_wrapper_browser`(세션 끝내기 사례를 새 흐름으로)·`test_mode3_trace_browser`.
- 돌리지 않는 것: §11 의 다른 방식 테스트, 벤치. 가스·증명 시간 수치를 쓰는 문서(논문 비교표 포함)는 이 변경 뒤의 값으로 다시 재야 한다 — 이번에는 재지 않는다.

## 13. 검토에서 정해 주실 것

1. **증명에 counter 를 넣지 않는다**(§4) — 덱과 다른 점이다. 계정이 직접 비교하고, 그 덕에 거래마다 증명을 새로 만들지 않는다.
   치르는 값(2026-12-08 최종 검토에서 드러남 — 승인 때는 적지 않았다): 세션 키만 훔친 사람이 공개된 증명을 베껴 만료·등록부 root 변경 전까지 거래할 수 있다(§10). 되돌리려면 증명에 nonce 를 다시 묶는다(회로 변경, 거래마다 증명).
2. **c 는 체인이 정한다**(§3.1) — 지갑이 값을 골라 보내지 않는다. 진행 중 한 건 살리기(+1)는 없다.
3. **zkIdP 가 세션 기록을 남기지 않는다**(§6) — 관리자 화면의 세션 목록이 없어진다.
4. **두 번째 체인은 "등록부 체인" 으로 남긴다**(§5).
5. **끝내기가 실패하면 지갑이 세션을 지우지 않는다**(§8).

## 14. 구현하며 정한 것(2026-12-07)

구현과 검토에서 이 문서와 다르게, 또는 이 문서에 없던 것을 정했다. 각각 무엇을 · 왜 · 이 문서의 어느 줄과 달라졌나.

1. **zkIdP 의 기동 거부(§6)**
   - 무엇을: 상태 파일이 비어 있는데(게시한 적 없음 — 로컬 epoch 0, 등록부 next 0) 로그에 게시 기록이 있으면(온체인 epoch > 0) `cia.js` 가 기동하지 않는다. 게시 경로에는 넣지 않았다.
   - 왜: 상태 파일을 잃고 새 상태로 띄우는 것을 막던 보호는 전에는 폐기 트리 대조의 부수 효과였다 — RCL 과 함께 사라졌다. 등록부 시대의 명시 규칙으로 되살렸다. 쓰던 로그에 일부러 새 상태로 띄우려면 로그를 다시 배포한다(지금의 초기화 절차와 같다).
   - 달라진 줄: §6 은 상태 버전(15)과 옛 상태 거부만 말했다 — 이 규칙은 없었다.
2. **세션 끝내기 중계는 그 서비스에 로그인한 적 있는 (PPID, pk_i) 만(§7-2, 본문에 반영함)**
   - 무엇을: 메모리의 세션 또는 로그인 로그에서 만든 색인으로 안다. 모르면 `session_end_unknown`(한도·배포·거래 없음).
   - 왜: PPID 는 체인에 공개돼 있어 아무 키의 서명으로나 남의 계정의 중계 한도와 중계 계정의 가스를 쓰게 할 수 있었다. 로그인 로그의 색인을 쓰므로 그 파일이 지워지면 그 전의 키는 서비스로 끝낼 수 없다(계정 폐기는 된다).
   - 달라진 줄: 처음 §7-2 는 미배포 계정만 막았다(배포된 계정은 아무 키나 받았다).
3. **지갑은 체인에서 확인한 뒤에 세션을 지운다(§8)**
   - 무엇을: 서비스가 200 을 줘도 계정의 `sessionBound(pk_i)` 를 직접 읽어 0 이면 지우지 않는다(`session_end_failed`, detail `unconfirmed`). 못 읽으면 `chain_unavailable` 이고 역시 남긴다.
   - 왜: 지갑은 서비스가 아니라 체인을 믿는다 — §8 의 "실패하면 지우지 않는다" 의 연장이다.
   - 달라진 줄: §8-4 는 "성공하면 지운다" 의 성공을 서비스의 답으로 읽을 수 있었다.
4. **화면에 따라온 것(§8·§9)**
   - 서비스 주소가 없는 세션은 패스키를 묻기 전에 `session_no_origin` 으로 멈춘다(전에는 패스키부터 물었다).
   - 한 증명이 같은 세션의 여러 거래에 실리므로 증명 기록 하나에 거래 해시가 여럿이다(`txHashes`, 전에는 첫 거래에만 붙었다).
   - `/mode3/health` 의 `pendingLeaves` → `pendingSlots`. `root` 칸은 이름 그대로 두고 뜻만 등록부 root 다.
   - 세션 끝내기가 진행 중이면 세션 목록이 다시 그려져도 그 버튼이 잠겨 있다(2초마다 다시 그리면서 연타 방지가 풀렸다).
   - 서비스 화면의 늦은 `/api/rp/me` 응답이 로그아웃 뒤 화면을 로그인 상태로 되돌리던 경합을 막았다.
   - 달라진 줄: §8·§9 에 없던 것이다 — 세션 끝내기 흐름을 화면에 붙이며 드러났다.
5. **쿠키 세션도 끝난 세션을 거절한다(§7)**
   - 무엇을: 서비스의 쿠키 세션 확인(`zkidCookieAlive`)이 계정의 `sessionBound` 를 본다.
   - 왜: 그러지 않으면 끝난 세션의 쿠키로 보관 계정 출금(`/api/mode3/ledger`)을 할 수 있었다.
   - 달라진 줄: §7 은 로그인·재검증·거래 요청만 적었다.
6. **최종 검토 반영(2026-12-08)**
   - 시작 스크립트: `npx hardhat compile` 을 1단계 VM 동기화보다 먼저 돌린다(실패하면 `BLOCKED:`, 출력은 `$LOGS/hardhat_compile.log`). `artifacts/` 는 git 이 무시해서, 전에는 새 커밋 직후의 SYNC 재기동이
     옛 artifacts(공개 입력 29, `endSession` 없음)를 VM 에 보냈다 — 첫 컴파일이 5단계 배포 때였다. §11 의 합치기 절차를 실제 순서로 고쳐 썼다.
   - 테스트: `test_mode3_session_end` 에 쿠키 세션 사례 둘 — 체인에서 끝낸 세션의 쿠키로 낸 장부 요청(`/api/mode3/ledger`)은 `revoked_session`, `/api/rp/me` 는 로그인 안 됨(§14-5).
     쿠키 확인(`zkidCookieAlive`)과 게이트(`sessionGate`)의 끝남 확인을 하나씩 잠깐 꺼서 각 사례가 실패하는 것을 봤다.
   - 화면·문서: 서비스 주소가 없는 세션은 확인 창을 띄우기 전에 `session_no_origin` 을 보인다(§14-4 는 패스키 전까지였다) — 그래서 확인 창에는 늘 서비스 이름이 있다.
     콘솔의 끝난 세션 안내는 "nonce {c} 부터 받지 않는다", `relay_inactive` 에 래퍼 문구(서비스 — `/user` 의 세션 끝내기 결과에도 뜬다), 전체 플로우의 zkLogin 비교 표에서
     세션 끝내기(PPID 계정)와 계정·자격증명 폐기(등록부)를 나눴고, 시연 문서의 counter 문장을 `endedAtNonce`·`bound` 두 값에 맞췄다.
   - 달라진 줄: §1·§2(저장값 c + 1, 증명을 다시 만드는 때), §4(제약 수 한 줄), §10(항목 셋 추가·"증명 재사용" 고침), §11(합치기 절차).
7. **남긴 지적 반영(2026-12-08, 사용자 지시 '전체 피드백')**
   검토에서 "사소함" 으로 남겨 둔 지적을 두 묶음(A: 서버·라이브러리·컨트랙트·테스트, B: 지갑 코어·화면·문구·문서)으로 반영했다. 동작의 뜻은 각 줄이 말하는 것만 바뀌었다.
   - 라이브러리: 없어진 인자(폐기 트리·`counter`·`pk_trace`·`revRoot`·`boundKeys` 등)를 넘기면 조용히 버리지 않고 던진다(`buildCredentialProof`·게시 다이제스트·테스트 도우미).
   - 컨트랙트·컨트랙트 테스트: 공개 입력 색인을 `PUB_INDEX` 로만 쓰고, 계정 컨트랙트 머리말을 지금 사실(pkTrace 는 값만 남는다)로 고쳤다(주석만).
   - zkIdP: 거부된 기동(상태 파일 유실)이 새 상태 파일을 쓰지 않는다 — 판정을 첫 저장 앞으로 옮겼다. 게시 도중 들어온 슬롯 변경이 다음 게시로 나가는 사례를 테스트로 고정했다.
   - 서비스: 끝내기 거래를 보낸 뒤 체인 재조회가 실패하면 `503 chain_unavailable`(전에는 `502 session_end_failed`), 끝내기 거래를 관리자 거래 목록에(`session_end`),
     로그인 로그는 한 번 읽어 색인을 만들고 색인을 먼저 쓴다, 체인을 못 읽을 때 로그인·요청이 `503` 인 사례를 RPC 중계로 테스트했다.
   - 지갑 코어: `sessionBound` 읽기에 3초 제한(넘으면 못 읽은 것과 같이 닫는다), 증명 캐시를 술어별 칸으로(§8), 끝내기 결과의 거래 해시는 영수증에서
     이 계정·이 세션 키의 `SessionEnded` 를 확인한 것만 보인다(아니면 null — 끝난 것은 `sessionBound` 로 이미 확인했으므로 성공은 그대로).
   - 화면: 끝내기의 `chain_unavailable` 결과는 "끝났는지 모른다 — 다시 누르면 확인하거나 끝낸다" 를 말한다, 끝내는 중 표시를 `try` 안으로, 공개 입력 29칸의 옛 증명 기록은
     칸 이름 없이 번호와 값만(안내 한 줄), 결과 칸의 링크는 `http:`·`https:` 주소만, 이 빌드에 귀로가 없는 Google 왕복(옛 `mode3-end-session` 등)은 서비스 로그인으로 잇지 않고 `/user` 로,
     스냅 경로 로그의 `regRoot`, 전체 플로우 비교 표의 세션 끝내기 칸.
   - 문구·문서: 이 브랜치가 쓰거나 고친 영어 문구의 아포스트로피를 없앴다(테스트로 고정 — 그전부터 있던 영어 문구에는 아직 남아 있다), counter 주석은 "저장값 c + 1",
     런북의 지금 구조 문장과 절 제목은 "등록부 체인"(날짜 붙은 지난 기록은 그대로).
   - 테스트: 낡은 테스트 둘을 지금 동작으로(웹 코어 테스트는 chain 그룹으로 돌아갔다), 코어의 끝내기·세션 확인 실패 사례, 브라우저 테스트의 빈칸(패스키 취소의 까닭·실패 문장 셋·게시 버튼·
     보관 사본·내 속성의 전제·진행 중 재클릭 가드).
   - 검토 뒤 보탬(2026-12-09): 계정 주소도 팩토리 주소도 없는 세션은 `session_no_account`(패스키를 묻기 전 — "다시 누르면 된다" 문장은 체인 읽기 실패에만 보인다),
     끝내기 실패 응답의 거래 해시도 성공과 같이 영수증으로 확인한 것만 넘긴다, 증명 캐시의 칸 상한(4)·root 변경 때 다른 칸 버림을 테스트로 고정.
   - **반영하지 않은 것 둘**:
     (1) 기동 거부의 일반화(상태 파일이 체인과 어긋나면 늘 거부) — 옛 백업을 복원하면 거부하지 않고 게시 직전 대조가 전 칸을 다시 싣는다는 2026-10-01 결정을 바꾸는 일이라
     이번 범위가 아니다(§14-1 의 규칙은 "상태 파일이 빈 경우" 하나뿐이다).
     (2) 서비스가 `session_end_unknown` 으로 거절한 세션을 지갑에서 지우기 — 세션 키를 버리는 판단이 필요하다(버리면 그 키로는 더 끝낼 수 없다). 그 세션은 만료로 사라진다.
