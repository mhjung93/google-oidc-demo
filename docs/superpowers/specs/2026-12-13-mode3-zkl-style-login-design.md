# zkLogin 방식 비교 로그인 — 우리 프로토콜에서 aud 를 못 숨기고 PPID = H(iss, aud, sub, salt) 인 변형

2026-12-13. 사용자 지시: "zklogin으로 로그인하는거 실제로 한다기 보다는, 우리 프로토콜인데 aud 못 숨기고 ppid = H(iss, aud, sub, salt)로 되는거 해서 비교할 수 있게 해줘". 설계를 보이고 승인받았다("ㅇㅋ").
대상은 zkIdP 방식(`WALLET_MODE=zkwrapper`)뿐이다. 조사 노트: `.superpowers/sdd/zklogin-style-variant-research.md`(파일:줄).

## 1. 무엇을 바꾸나

서비스 로그인 선택 창의 둘째 버튼은 지금 zkLogin 을 다시 만든 것(Google 토큰을 약 101만 제약 회로 안에서 검증, 브라우저 증명 약 34초·5GB — 스펙 2026-12-10 zklogin-comparison-login)을 돌린다. 그 자리에 **가벼운 변형**을 둔다: 흐름은 우리 프로토콜 그대로(승인 창 → Google 확인 → 패스키 → zkIdP 의 토큰 → 서비스)인데 두 가지만 zkLogin 처럼 둔다.

1. 토큰의 `aud` 가 가려지지 않는다 — zkIdP 가 어느 서비스의 로그인인지 안다.
2. PPID = Poseidon(H(iss), aud, sub, salt) — `sub` 는 발급자가 정한 고정 식별자, `salt` 는 사용자만 쥔다.

화면 이름은 **"zkLogin 방식"**, 코드 이름은 `zkl` 이다. zkLogin 이 아니다 — 카드가 그렇게 말한다.

## 2. 사용자 결정(2026-12-13)

- U1. 둘째 버튼은 이 변형을 돌린다. 무거운 zkLogin 증명은 화면에서 끄고 코드·테스트는 남긴다.
- U2. 새 회로 없음 — PPID 는 해시로 계산해 보일 뿐 증명하지 않는다.
- U3. 이 변형으로도 실제 서비스 세션이 생긴다.
- U4. salt 는 사용자(패스키)가 쥔다 — zkIdP 는 PPID 를 계산하지 못한다.

## 3. 설계 결정(조정자 — 사용자에게 보이고 승인받은 것 D1~D7, 문서를 쓰며 정한 것 D8~D13)

- **D1. `sub` 는 실제 auid 가 아니다.** `sub = Poseidon(T_ZKL_SUB, auid)`(10진 글자열) — 계정마다 고정이고 모든 서비스에서 같다. 증명이 없어 서비스가 토큰을 직접 보므로, 실제 auid 를 넣으면 이 버튼이 본래 약속("zkIdP 의 auid 는 서비스에 오지 않는다")을 깬다. 비교의 요점("모든 서비스에서 같은 값")은 그대로다.
- **D2. ETH 는 서비스가 보관하는 계정으로.** 증명이 없으면 PPID 스마트 계정을 움직일 수 없다(그 주소로 보낸 ETH 는 갇힌다). 이 세션은 쿠키 전용 로그인의 기존 보관 계정 길(`/api/rp/ledger` — 입금·구매·보관 출금)을 쓴다. 변형의 PPID 는 **어디에서도** `computeAddress` 에 들어가지 않는다.
- **D3. 조건을 건 서비스(`REQUIRE_DISCLOSURE`)에서는 세션을 만들지 않는다.** 토큰은 확인하고 비교 카드는 보이되, 증명 없이는 나이·국가 조건을 확인할 수 없으므로 로그인시키지 않는다.
  > **2026-12-21 뒤집힘**(사용자 결정 — "zkone과 zktwo가 서로 다르게 동작하는 것처럼 보이는데, selective disclosure proof 빼고는 전부 똑같이 동작하도록 해줘"): 조건 서비스도 zkLogin 방식으로 세션(쿠키 + 보관 계정)을 만든다. 이 로그인에는 증명이 없어 서비스는 조건을 확인하지 않는다 — 그 서비스의 Google 로그인과 같은 취급이다. 버튼·설명·승인 창·카드·응답이 두 서비스에서 같고, 세션 없는 갈래(`rp_info.zkl.session`·응답의 `session`·요청의 표시용 `session: false`·그 문구들)는 없앴다.
- **D4. 서비스는 PPID 를 검증하지 못한다 — 지갑이 계산해 보낸 값이다.** 카드에 그대로 적는다. 서비스는 `sub` ↔ PPID 의 짝을 처음 본 값으로 고정한다(같은 `sub` 가 다른 PPID 를 대면 거절).
- **D5. zkIdP 계정이 없는 브라우저는 안내만.** 계정 만들기(패스키·등록)는 "zkIdP 로 로그인" 길에만 있다 — 없으면 "먼저 zkIdP 로 한 번 로그인하세요".
- **D6. 버튼 이름 "zkLogin 방식으로 로그인".** 카드 첫 줄: zkLogin 이 아니라 그 두 성질만 흉내 낸 변형이고 증명은 만들지 않았다.
- **D7. 무거운 zkLogin 증명은 설정으로만.** 서비스 `MODE3_RP_ZKLOGIN_PROOF=1`(시작 스크립트 `ZKLOGIN_PROOF=1`)일 때만 그 버튼이 보이고 증명 서버(:5400)가 뜬다. 기본은 꺼짐 — 버튼은 **숨긴다**(잠긴 채 남기지 않는다).
- **D8. zkIdP 의 새 경로는 등록부·자격증명을 건드리지 않는다.** `/cia/issue` 를 재사용하지 않는다(C_u 교체·은퇴·게시·사본이 따라온다).
- **D9. 토큰의 결속.** 서비스의 1회용 챌린지 `r_s`(기존 `/api/mode3/challenge`)를 토큰의 `nonce` 로 싣고, 서비스가 챌린지를 소비하며 대조한다. 세션 키는 없다(쿠키 세션).
- **D10. 토큰의 구분.** 새 토큰은 클레임 `zkl_style: true` 를 싣는다. zk 로그인의 `verifyIdToken` 은 이 표시가 있으면 거절하고, 새 검증은 표시가 없거나 `zkid_plain` 이 있으면 거절한다.
- **D11. salt 는 s_u 를 그대로 쓰지 않는다.** `salt = Poseidon(T_ZKL_SALT, s_u)` — 본래 식(PPID = Poseidon(s_u, arid, chainid))과 입력을 가른다.
- **D12. zkIdP 는 이 발급을 기록한다(메모리, 재시작하면 사라짐).** 계정마다 가장 최근 하나 `{ arid, name, at }`. 관리자 화면에 "zkLogin 방식에서 본 서비스" 열로 보인다 — 추적 기록 전용(TRACE_ONLY)이어도 보인다. 이 경로만 "발급의 서비스 흔적을 남기지 않는다" 는 규칙에서 물러난다(그것이 비교의 요점이다; 선례 `lastOidc`).
- **D13. 지갑에는 이 로그인의 세션이 없다.** `/user` 의 "연결된 서비스" 에 나오지 않고, zkIdP 로 로그인한 세션·등록·사본을 건드리지 않는다. 서비스에서는 다른 계정이다(같은 사람이라도 zkIdP 로그인의 계정과 잔액이 따로다).

## 4. 식(한 곳: `lib/mode3_zkl.js`)

- `zklSub(auid) = Poseidon(T_ZKL_SUB, auid)`
- `zklSalt(s_u) = Poseidon(T_ZKL_SALT, s_u)`
- `zklPpid({ iss, aud, sub, salt }) = Poseidon(hashAsciiStrToField(iss, 62), aud, sub, salt)` — `hashAsciiStrToField` 는 `lib/mode3_zklogin.js` 의 것(Sui 와 같은 식), `aud` = arid(필드 값), `sub`·`salt` 는 필드 값.
- 태그 `T_ZKL_SUB`·`T_ZKL_SALT` 는 `lib/mode3_credential.js` 의 태그 규칙을 따르는 새 상수(기존 태그와 겹치지 않게).

## 5. zkIdP 서버(`cia.js`, 래퍼 방식만)

`POST /cia/wrapper/zkl_token`
- 요청: `{ id_token(Google), pk_e, sig, auid, link_sig, arid, nonce }`.
  - 본인 확인은 발급과 같은 부품: `wrapperAuth`(Google 토큰 + 1회용 요청 키 서명 — 서명 글 `zkwrapper|zkl|<zkIdP 공개 주소>|<auid>|<arid>|<nonce>`, Google 토큰은 한 번만) + 연결 열쇠 서명 `link_sig`(`{ op: 'zkl', auid, key }`).
  - 계정이 있어야 한다(없으면 `409 zkl_no_account`), 폐기 계정은 기존 사유로 거절, auid 는 계정에 고정된 값과 같아야 한다(`auid_pinned`).
  - `arid` 는 승인되어 활성인 서비스여야 한다(아니면 `400` — 기존에 맞는 사유가 있으면 그것, 없으면 `zkl_unknown_service`).
  - `nonce` 는 10진 글자열(≤ 80자).
- 답: `{ ok: true, id_token, sub }`. 토큰: ES256(기존 키), `iss = PUBLIC_URL`, `sub = zklSub(auid)`, `aud = arid`(10진), `nonce`, `iat`, `exp = iat + 600`, `zkl_style: true`.
- 기록(D12): `lastZkl = { arid, name, at }`(메모리). `/cia/accounts` 가 `lastZkl` 을 낸다.
- 2026-12-15(미뤄 둔 Minor 정리): 형식 오류(Google 토큰·요청 키가 없거나 auid·arid·nonce 가 10진 ≤ 80자가 아님)는 `400 zkl_bad_request`(지갑이 Google 가기 전에 내는 것과 같은 사유 — 문장은 두 자리 모두에 참이게 넓혔다. 그전에는 발급·폐기 요청의 문장인 `wrapper_bad_request`), 토큰을 쓰지 않는다. 기록은 서명·소비 뒤의 await 를 지나 쓰므로, 그 사이 관리자가 계정을 지웠으면(같은 uid 로 새로 만든 경우 포함) 남기지 않는다.
- 등록부·C_u·사본·봉투·세션 기록을 읽거나 바꾸지 않는다.

관리자 화면(`mode3/cia_admin.html`): 계정 표에 "zkLogin 방식에서 본 서비스"(이름 · 시각) 열 — TRACE_ONLY 에서도.

## 6. 지갑(`mode3/user/core/user_core.js`, `mode3/user/popup.js`)

- 승인 창의 새 요청 종류 `mode3-zkl`: 요청 `{ arid, origin, cert_s, serviceName, r_s }`. 흐름은 로그인과 같은 걸음(서비스 확인 → Google(`login_hint`, 계정 고르기 없음) → 패스키 한 번). 동의 버튼 없음. 창의 요약에 한 줄: "zkLogin 방식 — zkIdP 가 이 서비스를 알게 되고, 서비스는 모든 서비스에서 같은 식별자를 받습니다."
- `core.zklLogin({ arid, origin, cert_s, r_s })`(래퍼만): 등록이 없으면 `409 zkl_no_account` → 서비스 확인(`checkService`) → 패스키(salt·연결 열쇠) → `POST /cia/wrapper/zkl_token` → 받은 토큰의 `aud`·`nonce`·`sub` 를 대조 → `ppid = zklPpid(…)` → `{ id_token, ppid, sub, timings }`.
- 지갑의 `sessions`·`registration`·사본·증명 캐시를 쓰지 않는다(D13).
- 2026-12-13(구현·검토 반영): 요청과 `core.zklLogin`·`core.zklPrecheck`(Google 가기 전의 같은 검사) 의 본문에 `pk_trace` 도 싣는다 — 서비스 인증서 `cert_s` 가 (arid, origin, pk_trace) 위의 서명이라 없으면 `checkService` 를 할 수 없다. 검사 순서는 형식(400 `zkl_bad_request`) → 요청 오리진 = 인증서 오리진·`checkService`(403 `bad_rp_cert`) → 계정(409 `zkl_no_account`) → 이 브라우저가 아는 폐기(403 `account_disabled`) → 패스키 연결(409 `passkey_setup_required`) — 인증서가 먼저라 계정 유무는 인증서를 가진 서비스에만 알린다. 받은 토큰이 요청과 다르면 502 `zkl_token_mismatch`. 토큰의 서명·만료는 서비스가 본다(지갑은 iss·aud·sub·nonce·zkl_style 을 아는 값과 대조할 뿐이다).
- 2026-12-13(셀프 피드백 S3): 요청에 표시용 칸 하나 `session`(선택). 서비스가 세션을 만들지 않으면(`rp_info.zkl.session === false`) 서비스 화면이 `session: false` 를 싣고, 승인 창은 그때 이 요청을 "로그인" 이라 부르지 않는다 — 제목 "{서비스} — zkLogin 방식 비교", 요약 "방식: zkLogin 방식 비교 — 이 서비스는 조건 증명이 필요해 로그인하지 않고, 서비스 화면에 비교 카드만 보입니다. …", Google 로 가는 줄·패스키 취소 줄도 같은 뜻으로. 지갑은 이 칸을 문구에만 쓰고 검사·코어 요청에는 쓰지 않는다(없으면 예전 문구). — 2026-12-21 없앰(D3 뒤집힘): 요청에 이 칸이 없다.

## 7. 서비스(`mode3_rp.js`, 새 `lib/mode3_rp_zkl.js`, `lib/mode3_rp_accounts.js`)

- `rp_info.zkl = { enabled: <래퍼 방식>, session: !REQUIRE_DISCLOSURE }`. — 2026-12-21: `{ enabled: <래퍼 방식> }`(세션 표시 없음 — D3 뒤집힘).
- `POST /api/rp/zkl/login { id_token, ppid, r_s }`:
  1. 형식 → 챌린지 `r_s` 소비(1회).
  2. 토큰: ES256 서명(기존 JWKS)·`iss`(discovery)·`aud` = 자기 arid·`exp`·`zkl_style === true`·`zkid_plain` 없음·`nonce === r_s`·`sub`·`ppid` 가 필드 안의 10진.
  3. 조건 서비스면 세션 없이 `{ ok: true, session: false, seen }`(D3). — 2026-12-21 뒤집힘: 이 단계는 없다. 응답은 늘 `{ ok: true, seen }` 이고 세션을 만든다.
  4. 계정: 수단 `zkl`(키 `sub`), 계정에 `zkl: { sub, ppid }`. 같은 `sub` 의 저장된 `ppid` 와 다르면 `409 zkl_ppid_mismatch`(세션 없음, D4).
  5. 쿠키 세션 `setRpSession(req, id, 'zkl')`, 로그인 기록 `{ at, via: 'zkl', rpAccount }`.
  6. 답 `{ ok: true, session: true, seen }`. — 2026-12-21: `{ ok: true, seen }`.
- `seen`(로그인 답과 `/api/rp/me`): `{ protocol: 'zkl', issuer: 'zkidp', iss, sub, aud, ppid, jwt }`.
- 보관 주소를 보이는 조건에 `zkl` 수단을 더한다. `verifyIdToken`(zk 로그인)은 `zkl_style` 토큰을 거절한다(D10).
- 무거운 zkLogin: `rp_info.zklogin.enabled` 는 `MODE3_RP_ZKLOGIN_PROOF=1` 일 때만 참(D7). 꺼짐 이유 `not_shown`.
- 이 세션에는 `revalidate_required`·만료·끝내기가 없다(쿠키 전용 — 로그아웃·서비스 재시작으로 끝난다). zk 세션의 검사는 바꾸지 않는다.

## 8. 서비스 화면(`mode3/rp.html`)

- 선택 창: "zkIdP 로 로그인" · "zkLogin 방식으로 로그인"(설명 한 줄: zkIdP 가 서비스를 알고, 서비스는 고정 식별자를 받는다 — 비교용). 무거운 증명 버튼은 `rp_info.zklogin.enabled` 일 때만 셋째로 보인다. 래퍼 화면의 Google 귀환 특례(대기 표시 없는 귀환 → zkLogin 실패 카드)는 그 버튼이 켜져 있을 때만.
- 누르면: 챌린지 → 승인 창 `mode3-zkl` → `POST /api/rp/zkl/login` → 세션이면 로그인된 화면(보관 계정 보기, 배지 "zkLogin 방식") + 비교 카드, 조건 서비스면 비교 카드와 "이 서비스는 조건 증명이 필요해 zkLogin 방식으로는 세션을 만들지 않습니다" 만.
- 비교 카드(제목 "zkLogin 방식 비교"): 첫 줄(D6) + 표 —

  | | zkIdP 로 로그인 | zkLogin 방식 |
  |---|---|---|
  | zkIdP 가 아는 서비스 | 모른다 — aud 는 가려진 값 | 안다 — aud = 이 서비스(이름·식별자) |
  | 서비스가 받는 sub | 로그인마다 다른 값 | 모든 서비스에서 같은 값(실제 값 표시) |
  | PPID | Poseidon(s_u, arid, chainid) = 값(이 탭에서 zkIdP 로 로그인했으면) | Poseidon(H(iss), aud, sub, salt) = 값 |
  | 증명 | π_RP(이 탭의 실측, 없으면 약 1.2초) | 없음 — 서비스는 이 PPID 를 검증하지 못했다 |
  | ETH 계정 | PPID 스마트 계정 | 서비스가 보관하는 계정 |

  + 사실 문장: 실제 zkLogin 은 이 계산을 회로로 증명한다(논문 §5.1 약 110만 제약; 이 데모의 재구현은 브라우저에서 약 34초·약 5GB — 스펙 2026-12-10 §11 의 측정). 이 변형에서는 증명이 없어 서비스가 토큰을 직접 받아 sub 를 본다 — Sui 의 문서에 따르면 실제 zkLogin 에서 체인에 드러나는 것은 iss·aud·kid 이고 sub 는 증명의 비공개 입력이다. zkIdP 가 본 것은 zkIdP 관리자 화면의 "zkLogin 방식에서 본 서비스" 에 있다.
  2026-12-13(최종 검토 I-2): 둘째 사실 문장은 "이 변형에서는 증명이 없어 서비스 서버가 세션 토큰을 그대로 받아 sub 를 봅니다. Sui 의 문서에 따르면 실제 zkLogin 에서 체인에 드러나는 값은 iss·aud·kid 이고 sub 는 증명의 비공개 입력입니다 — JWT 는 앱 화면과 salt·증명 서비스가 받습니다." 로 쓴다(두 방식의 노출을 견주지 않는다).
- 로그인된 동안 카드는 `/api/rp/me` 의 `seen` 으로 다시 그린다.
- D11(스펙 2026-12-11): 띠·만료 안내 없음. 실패는 결과 칸(사유 문장)만.
- 2026-12-13(셀프 피드백 M2·M3·S1·S2·S3·S6·S8·S9 — 조정자의 Sui 문서 원문 대조 뒤):
  - 첫 줄: 바꾼 것은 둘(aud 를 가리지 않음, PPID 를 zkLogin 주소와 같은 네 재료 iss·aud·sub·salt 로 계산 — 식은 줄였다)이고, "그래서 sub 는 로그인마다 바뀌지 않고 모든 서비스에서 같은 값"(PPID 가 sub 에 기댄다)이라고 밝힌다. 그전 "두 가지만 … PPID 를 Poseidon(H(iss), aud, sub, salt) 로" 는 sub 의 변화를 빠뜨렸다.
  - 첫 사실 문장: 위의 "실제 zkLogin 은 이 계산을 회로로 증명한다" 는 거짓이었다 — 이 변형의 식은 실제 식이 아니다. 이제 "이 변형의 PPID 식 Poseidon(H(iss), aud, sub, salt) 는 실제 zkLogin 의 주소 식이 아니라 같은 네 재료에 기대는 줄인 식" 이고, 실제 식은 Sui 문서 그대로 addr_seed = Poseidon_BN254(kc_name_F, kc_value_F, aud_F, Poseidon_BN254(user_salt)), zk_login_address = Blake2b_256(zk_login_flag, iss_L, iss, addr_seed)(kc 는 키 클레임 sub) — 전체 플로우 그림의 "주소 = H(iss, H(sub, aud, H(salt)))" 가 그 줄인 그림이다. 회로 크기(논문 §5.1 약 110만)·재구현 측정(약 34초·5GB)은 그대로.
  - 표의 aud 줄 왼쪽: "세션 토큰으로는 모릅니다 — aud 는 가려진 값(arid_s)입니다"(이 줄은 토큰의 aud 를 말한다). 데모 전체의 "zkIdP 는 어느 서비스인지 모른다" 문장은 사용자 결정으로 남긴다.
  - 세션을 만들지 않는 서비스: ETH 줄 오른쪽 "없음 — 이 서비스는 zkLogin 방식으로는 세션을 만들지 않습니다"(검토 N-3 로 고침), 선택 창의 설명 줄 "비교용 — 이 서비스는 조건 증명이 필요해 로그인하지 않고 비교 카드만 보입니다. …", 승인 창은 §6 의 `session: false`. — 2026-12-21 없앰(D3 뒤집힘): 두 서비스가 같은 줄·같은 설명이다.
  - aud 의 arid 는 sub·PPID 와 같은 규칙(Demo.short)과 복사 버튼. 줄인 값은 한 줄(가운데에서 꺾이지 않는다) — 560px 이하에서는 줄 이름을 그 줄 위로 올리고 두 값 칸이 반씩 쓴다.
  - 오른쪽 열이 지금 로그인된 zkLogin 방식 세션의 값이 아니면(로그아웃 뒤·zkIdP 로그인 뒤·세션을 만들지 않는 서비스) 열 머리 아래 "이 탭에서 마지막으로 zkLogin 방식으로 받은 값" 과 카드 아래 "닫기"(카드를 숨기고 이 탭의 표시 값 rp.zklSeen·rp.zkidLast 만 지운다). 로그인된 동안에는 둘 다 없다(그 카드는 지금 세션의 설명이다).
  - 2026-12-13(셀프 피드백 검토 N-7, 조정자 판정): 세션을 만들지 않는 서비스에서는 선택 창의 둘째 버튼 이름을 "zkLogin 방식 비교 보기"(en "Show the zkLogin-style comparison")로 한다 — "로그인" 이라 이름 붙인 버튼 바로 아래 설명이 "로그인하지 않고" 라 말하는 모순을 없앤다. 조건 없는 서비스는 "zkLogin 방식으로 로그인" 그대로.
  - 같은 날(검토 N-10·N-11): 좁은 화면에서 표를 grid 로 바꿔도 화면 읽기 프로그램에 표로 남도록 표·행·머리·칸에 ARIA role 을 명시하고, "닫기" 뒤에는 포커스를 머리의 "로그인"(로그인된 화면이면 "로그아웃")으로 옮긴다.

## 9. 시작 스크립트·문서

- `scripts/demo_split_start.sh`: `ZKLOGIN_PROOF=1` 일 때만 증명 서버를 띄우고 서비스에 `MODE3_RP_ZKLOGIN_PROOF=1` 을 준다. 기본 꺼짐. 떠 있던 증명 서버를 내리는 줄은 그대로.
- 문서: 스펙 2026-12-10 zklogin-comparison-login 에 날짜를 적은 한 줄(버튼은 기본으로 숨고 이 스펙의 변형이 그 자리에 있다), `docs/MODE3_DEMO_SCRIPT.md` 의 선택 창 줄과 "zkLogin 과 나란히" 장면을 새 장면으로(무거운 증명은 `ZKLOGIN_PROOF=1` 부록으로), `docs/MODE3_DEMO.md`.
- 전체 플로우 화면의 zkLogin 고정 그림은 그대로 둔다.

## 10. 하지 않는 것

새 회로·키·`build/` · PPID' 의 온체인 계정 · 조건 서비스의 세션 · zkIdP 계정 만들기 · 지갑의 세션 기록 · 다른 방식의 화면 · zkLogin 재구현 코드 삭제 · `CLAUDE.md`.

## 11. 한계(카드·문서가 말해야 하는 것)

- 이것은 zkLogin 이 아니다. 발급자는 Google 이 아니라 zkIdP 이고, 증명이 없다. 보이는 것은 "aud 를 못 가릴 때 발급자가 무엇을 아는가" 와 "PPID 식이 무엇에 기대는가" 둘이다.
- 증명이 없어 서비스(서버)가 sub 를 본다(카드가 말한다). 2026-12-13(최종 검토 I-2): 처음에는 "실제 zkLogin 보다 서비스 쪽 노출이 크다" 고 적었으나 뺐다 — 출처(Sui 문서)는 체인에 드러나는 값만 말하고, 실제 zkLogin 에서도 JWT 는 앱 화면과 salt·증명 서비스가 받는다(전체 플로우의 zkLogin 그림 ③·④). 카드는 그 두 사실만 말한다.
- 서비스는 PPID 를 검증하지 못한다(D4).
- 2026-12-13(셀프 피드백 S5): sub 가 누구에게서 오는가가 다르다. 이 변형의 sub 는 zkIdP 계정에 고정된 가명에서 나오고(sub = Poseidon(T_ZKL_SUB, auid)), 그 가명은 패스키의 비밀에서 나온다(auid = Poseidon(T_AUID2, s_u)) — salt(= Poseidon(T_ZKL_SALT, s_u))와 같은 비밀에 매여, 정직한 지갑에서는 sub 하나에 salt 가 하나뿐이다(D4 의 거절은 지갑을 거치지 않은 PPID 에만 닿는다). 실제 zkLogin 은 Sui 문서에 따르면 주소가 `sub`(user identifier)·`iss`(provider)·`aud`(application)·`user_salt` 에서 나온다 — sub 는 토큰을 낸 곳의 사용자 식별자이고 salt 와 다른 재료다. §1 의 "sub 는 발급자가 정한 고정 식별자" 는 이 뜻(zkIdP 가 계정마다 정한 값)이다.
- 2026-12-13(셀프 피드백 M1, 검토 N-1·N-5 로 문장 고침): 이 방식의 세션은 서비스가 쿠키만으로 이어 가는 세션이라("zkIdP 로 로그인" 한 세션도 쿠키 세션이지만 서비스가 그때마다 체인을 다시 본다 — `zkidCookieAlive`) 계정 폐기·만료가 닿지 않는다 — 로그아웃하거나, 그 서비스에 다른 방식으로 로그인하거나(쿠키 세션이 새로 바뀐다), 서비스가 다시 시작할 때 끝난다. 그래서 "계정을 폐기하면 모든 서비스의 로그인이 끝난다" 류의 문장(사용자 페이지의 확인 창·결과 문장·잠금 카드, 시연 문서)을 "zkIdP 로 로그인" 한 세션으로 좁히고 이 절을 붙였다. 동작은 바꾸지 않았다.
- 조건 서비스에서는 세션이 없다(D3). — 2026-12-21 뒤집힘: 조건 서비스도 세션이 있다(위 D3).
- zkIdP 의 기록은 재시작하면 사라진다(D12).
- 2026-12-15(Task 2 검토 M-4): 서비스가 sub 마다 고정한 PPID 는 풀 길이가 없다 — zkl 계정은 수단이 하나뿐이라 잇기(`zkl_no_link`)·떼기(`last_method`)가 없고 관리자 초기화도 없다. 지갑의 PPID 식이나 salt 유도가 바뀌면 그 sub 는 그 서비스에서 계속 `409 zkl_ppid_mismatch` 다(데모 초기화가 서비스의 계정 파일을 함께 치울 때만 풀린다). 정직한 지갑에서는 sub 와 salt 가 같은 비밀에서 나와 이 거절이 나지 않는다(위 S5).
- 2026-12-15(셀프 피드백 검토 N-8): 승인 창 요청의 `session`(§6)은 서비스 화면이 보낸 표시용 값이라 거짓일 수 있다 — 지갑은 문구에만 쓰고 검사·코어 요청·토큰에는 쓰지 않는다. 세션을 만드는 서비스가 `session: false` 를 보내도 드러나는 것(zkIdP 가 서비스를 안다·모든 서비스에서 같은 식별자)의 문장은 그대로이고 동의 버튼이 없어 사용자의 선택이 바뀌지 않는다. 요청은 인증서 오리진의 페이지만 보낼 수 있다. — 2026-12-21: 그 칸은 없앴다(D3 뒤집힘).
- 2026-12-15(미뤄 둔 Minor B1): 세션을 만들지 않는 서비스에서 "zkLogin 방식 비교 보기" 가 실패하면 서비스 화면의 결과 칸 머리말은 "zkLogin 방식 비교를 보이지 못했습니다"(로그인 실패가 아니다) — 아래 사유 문장은 그대로.

## 12. 테스트

- zkIdP: 본인 확인 없이는 거절, 계정 없음·폐기·모르는 서비스 거절, 토큰 클레임, Google 토큰 재사용 거절, `/cia/accounts` 의 `lastZkl`, 등록부 root·자격증명·사본이 그대로.
- 서비스: 정상 로그인(쿠키 세션·`via zkl`·`seen`), nonce 불일치, 챌린지 재사용, 다른 서비스의 aud, `zkl_style` 없는 토큰(zk 세션 토큰) 거절, `zkl_style` 토큰이 `/api/mode3/login` 에서 거절, 같은 sub 의 다른 PPID 거절, 조건 서비스는 세션 없음, 보관 계정으로 입금·구매·출금, PPID' 가 `computeAddress` 에 가지 않음.
- 지갑: 식의 값(독립 계산과 대조), 서비스가 다르면 PPID 가 다르고 sub 는 같다, 계정 없음, 지갑의 세션·등록·사본·등록부 root 가 그대로, 같은 서비스의 zk 세션이 남는다.
- 화면: 선택 창의 두 버튼, zkONE 에 해당하는 스택에서 로그인 → 보관 계정 화면 + 카드, 입금 → 구매 → 보관 출금, 관리자 화면의 서비스 이름, 조건 서비스는 카드만, 계정 없는 브라우저의 안내, 이어서 zkIdP 로 로그인하면 두 PPID 가 다르다, 좁은 화면 캡처.
- 무거운 zkLogin 의 테스트 그룹은 `MODE3_RP_ZKLOGIN_PROOF=1` 로 계속 돈다.

## 13. 서비스의 "Google 로 로그인"(일반 OIDC, 비교용)과 세 방식 비교(2026-12-21, 5차)

사용자 결정(2026-12-21, 물음의 답 그대로):
1. "구글로 로그인 버튼을 추가해서, unlinkability 관련한 부분 비교도 추가" → **넣는다**. "그리고 aud를 시드로 블록체인 계정을 만들어서 실제 동작 가능하게."
2. 계정 키의 유도: **iss·aud·sub 만으로(비밀 없음)** — zkLogin 의 주소 식에서 salt 를 뺀 꼴. 그 셋을 아는 누구나 같은 키를 계산한다는 것을 알고 고른 시연용 식이다(자동 보안 점검이 "공개값으로 만든 개인 키" 로 짚었으나 사용자 결정이라 서비스 시드를 섞지 않는다 — 대신 카드·내 자산의 안내·서비스 기동 기록·코드 머리가 그 사실과 "실제 자산 금지" 를 말한다).
3. zkLogin 방식의 계정: **Google 로그인만 바꾼다** — zkLogin 방식·다른 쿠키 로그인의 보관 계정과 zkIdP(PPID) 계정은 그대로.
4. 계정의 종류: **일반 계정(EOA)** — 잔액을 넘는 출금은 지금의 보관 출금처럼 노드가 받지 않는다(`insufficient_custody`).

키의 식(고정, `lib/mode3_oidc_account.js`): `privateKey = keccak256(utf8("zkd-oidc-account-v1|" + iss + "|" + aud + "|" + sub))`, 주소는 그 키의 주소. 0 이거나 곡선 차수 이상이면 오류. iss 는 서비스가 설정한 Google 발급자(`MODE3_RP_GOOGLE_ISSUER`, 기본 `https://accounts.google.com` — 토큰이 `accounts.google.com` 꼴로 와도 같은 값으로 적는다), aud 는 서비스의 클라이언트 ID(= 토큰의 aud).

- 서비스(`mode3_rp.js`, 래퍼 방식만): Google 로그인 계정의 칸 `google = { sub, iss, aud, address }` — 키는 두지 않고 쓸 때마다 계산한다(`chainAccountOf`). 재료 없이 만든 옛 칸은 다음 Google 로그인이 채운다(있는 재료는 바꾸지 않는다 — 같은 계정은 같은 주소). 잔액·구매(그 주소로 ETH)·출금(그 키로 서명)이 그 계정이다. `/api/rp/me` 의 seen 에 `oidcAccount`(재료·주소). Google 로그인이 켜져 있으면 기동 기록에 경고 한 줄(값 없음).
- 서비스 화면(`mode3/rp.html`): 선택 창 맨 아래(무거운 zkLogin 버튼이 켜져 있으면 그 아래) "Google 로 로그인 (일반 OIDC)" 과 비교용 설명. 네이버·zkIdP 일반 OIDC·GIS·"내 계정" 은 그대로 숨긴다. 꺼진 서비스는 버튼이 보이고 누르면 선택 창에 까닭.
- 비교 카드(§8): 제목 "로그인 방식 비교", 열 Google(일반 OIDC) · zkLogin 방식 · zkIdP, 줄 여섯(aud·sub·PPID·증명·ETH 계정(무엇으로 정해지나)·주소를 계산해 잇는 사람). 카드는 비교용 로그인(Google·zkLogin 방식)의 값이 이 탭에 있을 때 보이고, 열마다 이 탭에서 그 방식으로 받은 값만(없으면 식만), 지난 값이면 그 열 머리에 출처, "닫기" 는 비교용 로그인 중이 아닐 때 — 세 열에 같은 규칙. zkIdP 로그인만으로는 카드가 생기지 않는다(그전 규칙 그대로 — 주 흐름의 화면을 바꾸지 않으려고). 공유 클라이언트 ID(`MODE3_RP_ZKLOGIN_SHARED_ID=1`)면 "aud 가 서비스마다 다르다" 고 말하지 않고 두 서비스의 주소가 같다고 말한다.
- 하지 않은 것: 네이버·zkIdP 일반 OIDC 버튼, 전체 플로우·사용자 페이지의 OIDC 표시, 계정을 컨트랙트 계정으로 바꾸기, 잔액 초과 출금을 체인에서 거절되게 하기.
- 시험: `tests/test_mode3_oidc_account.mjs`(식), `tests/test_mode3_rp_accounts.mjs`(칸), `tests/test_mode3_rp_google.mjs`(chain — 주소·입금·구매·출금·두 서비스·식의 범위·기동 경고), `tests/test_mode3_user_wrapper_browser.mjs`("G1 …", "G1·G2·G3 …"). 실제 Google 로는 확인하지 않았다.
