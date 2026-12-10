# Mode 3 — 서비스 화면의 "zkLogin 으로 로그인"(비교 시연) 설계

작성 2026-12-10. 상태: **설계 승인(2026-12-10 "진행해줘") — 구현 계획 `docs/superpowers/plans/2026-12-10-mode3-zklogin-comparison-login.md`.**
사용자 지시(2026-12-10): "각 RP 들에 'zkIdP 로 로그인' 버튼을 '로그인' 버튼으로 만들고, 그 버튼 누르면 'zkIdP 로 로그인', 'zkLogin 으로 로그인' 버튼 2개 뜨도록 만들고,
zkLogin 이 만드는 것처럼 proof 랑 zk_addr 만들어줘. 그걸 통해서 unobservability(IdP 가 어떤 RP 가 요청하는지 앎)을 만족 못하고 증명 생성 속도도 느리다는 걸 보여주고 싶어."

같은 날 질문으로 정한 것: 회로는 **zkLogin 과 같은 내용을 증명하는 새 회로**(재구현) · 크기는 **약 100만 제약으로 줄인다**(토큰 최대 길이 제한) · 증명은 **브라우저 기본 + 증명 서버 대비** ·
범위는 **보여 주기까지**(온체인 계정·출금 없음) · 서비스마다 Google 클라이언트 ID 는 **사용자가 따로 만든다** · 회로 빌드 동안 **라이브를 내린다**.
근거 자료(저장소 밖, git 이 무시하는 경로): 조사 초안 `.superpowers/sdd/zklogin-design-draft.md`, 실험 결과 `.superpowers/sdd/zklogin-spike-results.md`.

## 1. 보이려는 것과 정직의 기준

| 보이려는 것 | 화면이 보이는 근거 | 함께 적는 조건 |
|---|---|---|
| zkLogin 은 **IdP 가 어느 서비스인지 안다** | Google 이 서명한 토큰의 `aud` 가 **이 서비스의 클라이언트 ID** 다(토큰을 해독해 그 값을 보인다). zkIdP 로 로그인할 때 Google 이 보는 것은 zkIdP 의 클라이언트 ID 하나뿐이다 | 구조에서 나오는 사실이다(서비스가 자기 ID 로 Google 에 직접 요청한다). |
| zkLogin 은 **증명 생성이 느리다** | 같은 브라우저·같은 증명기(snarkjs)로 잰 두 증명의 시간을 나란히 | ① 이 회로는 zkLogin 을 **같은 내용으로 다시 만든 것**이다(Sui 의 회로가 아니다) ② 제약 수(약 100만 대 2만)를 함께 보인다 ③ 실제 zkLogin 은 증명을 **증명 서버**(전용 증명기)에 맡겨 몇 초에 끝낸다고 알려져 있다 — 그 대신 토큰과 salt 를 그 서버에 보낸다 |

과장하지 않는다: "느리다" 는 "같은 조건에서 회로가 이만큼 커서 이만큼 걸린다" 로만 말한다. 원문을 다시 확인하지 못한 수치·식에는 그렇게 적는다(조사 초안 §1 의 표).

## 2. zkLogin 이 하는 일 — 이 데모가 따라 하는 것

1. 브라우저가 **임시 키 쌍**(Ed25519)·난수(16바이트)·만료 epoch 을 정하고 `nonce = base64url(Poseidon(임시 공개키를 2^128 로 나눈 몫, 나머지, 만료 epoch, 난수) 를 빅엔디언 20바이트로)` — 27자.
   임시 공개키는 "방식 표시 1바이트 ‖ 공개키" 를 빅엔디언 정수로 읽은 값이다.
2. **이 서비스의 클라이언트 ID** 로 Google 에 로그인한다(nonce 를 실어) → Google ID 토큰(JWT).
3. `addr_seed = Poseidon(H("sub", 32), H(sub 값, 115), H(aud 값, 145), Poseidon(salt))` — `H(글자열, 최대 길이)` 는 글자열 뒤를 0 으로 채워 최대 길이로 만들고, 끝에서부터 31바이트씩 묶어
   (맨 앞 묶음이 짧다) 각 묶음을 빅엔디언 정수로 읽어 Poseidon 한 값이다(묶음이 16개를 넘으면 16개씩 Poseidon 한 뒤 다시 Poseidon).
   `zk_addr = Blake2b-256(0x05 ‖ iss 길이(1바이트) ‖ iss ‖ addr_seed(빅엔디언 32바이트))`.
4. 증명: "이 JWT 는 발급자의 RSA 서명이 맞고, 그 nonce 가 이 임시 키를 가리키며, addr_seed 가 이 JWT 의 sub·aud 와 salt 에서 나온다". sub 와 salt 는 비공개다.
5. 검증하는 쪽은 증명과 공개 값(addr_seed·iss·임시 공개키·만료·발급자 공개키)을 본다.

확인한 곳(2026-12-10): 식의 뼈대와 `0x05`·"방식 표시 ‖ 공개키" 는 docs.sui.io 의 zkLogin 문서, 묶는 방식·최대 길이(32·115·145)·바이트 순서·nonce·주소의 바이트 배치는
Sui TypeScript SDK 소스(`MystenLabs/ts-sdks` 의 `packages/sui/src/zklogin/` — `address-seed.ts`·`address.ts`·`nonce.ts`·`poseidon.ts`)에서 코드 그대로 읽었다.
**시험 벡터 대조(2026-12-10)**: SDK 의 단위 테스트(`packages/sui/test/unit/zklogin/address.test.ts`·`poseidon.test.ts`)의 벡터를 이 저장소에 이미 있는 `circomlibjs`·`@noble/hashes` 로 다시 계산해
전부 같은 값을 얻었다 — Poseidon 3개, 씨앗→주소 2개, 그리고 토큰·salt→주소 한 개(`jwtToAddress`, sub·aud·iss·salt 에서 `0x22cebcf6…37d6`). 이 벡터들을 라이브러리 테스트에 박는다(§9).
그래서 화면은 "Sui SDK 와 같은 식 — SDK 의 시험 벡터와 같은 값을 낸다" 고 말할 수 있다. nonce 는 SDK 에 기대값이 있는 벡터가 없어 "SDK 소스와 같은 식" 까지다.
이 데모의 **epoch** 은 UTC 날짜 번호(`floor(유닉스 초 / 86400)`)다 — Sui 의 epoch 이 약 하루인 것을 따른 것이고 Sui 체인의 값이 아니다. 만료 epoch 은 "오늘 + 2".
참고: SDK 는 서명 대상을 **1920바이트(30블록)** 까지 받는다(`MAX_PADDED_UNSIGNED_JWT_LEN = 64 * 30`) — 이 재구현은 §3 대로 더 짧게 잡는다.

## 3. 회로 `circuits/zklogin_like.circom`(새 파일 — Mode 1 파일은 고치지 않는다)

지금 있는 Mode 1 회로(`bind_key_to_idtoken`)는 토큰의 해시를 회로 밖에서 받는다(`jwt_verify_main.circom:78` 의 `hashed`) — "Google 이 서명한 토큰" 을 증명하지 못해 그대로 쓸 수 없다.

- **증명하는 것**: ① 서명 대상(`header.payload`, base64url 글자열)의 SHA-256 을 회로 안에서 계산 ② 그 해시에 대한 RSA-2048(PKCS#1 v1.5) 서명 검증 — 공개키(modulus)는 **공개 입력**
  ③ payload 를 base64url 에서 해독해 `sub`·`aud`·`iss`·`nonce` 값을 꺼냄 ④ `nonce` 가 Poseidon(임시 공개키, 만료, 난수)와 같음 ⑤ `addr_seed` 가 §2-3 의 식대로 나옴(`sub` 115자·`aud` 145자까지 — SDK 의 최대 길이 그대로).
- **공개 값 7개**(이 순서): `addr_seed` · `iss_F = H(iss, 62)` · `aud_F = H(aud, 145)`(addr_seed 에 들어가는 그 값) · 임시 공개키의 몫 `eph_hi` · 나머지 `eph_lo` · 만료 epoch `max_epoch` ·
  `modulus_F = Poseidon(Poseidon(modulus 의 64비트 조각 0..15), Poseidon(조각 16..31))`. **비공개**: 토큰 본문·서명, sub, salt, 난수.
  (zkLogin 은 공개 값을 해시 하나로 묶는다 — 그 식을 확인하지 못해 여기서는 묶지 않는다. `iss_F` 의 최대 길이 62 와 `modulus_F` 의 식은 이 재구현이 정한 것이다. 차이로 적는다.)
- 본문의 JSON 은 Google 이 내는 모양(빈칸 없는 한 줄, 값에 이스케이프 없음)만 받는다. 키는 앞 글자가 `{` 나 `,` 인 `"sub":"` 같은 무늬로 찾는다 — 값 안에 끼워 넣은 글자열은 JSON 이 따옴표를 `\"` 로 바꾸므로 이 무늬가 되지 못한다.
  이것은 시연용 수준의 해석이다(zkLogin 의 회로처럼 다듬어 검증된 것이 아니다) — 차이로 적는다.
- **재사용**: RSA 검증 `circuits/lib/circom-rsa-verify`(저장소 밖의 중첩 저장소 — 라이브 폴더에만 있다, GPL-3.0), circomlib 의 SHA-256·Poseidon. 클레임 꺼내기는 `claim_parse_packed.circom` 의 방식을 따른다.
- **크기**(부품은 실험에서 직접 컴파일해 쟀다): RSA 536,212 + SHA-256 블록당 약 31,100 + base64url 글자당 32 + 클레임 꺼내기·Poseidon.
  **서명 대상의 최대 길이를 13블록(832바이트)으로 잡아 약 100만 제약을 목표로 한다** — 2^20(1,048,576) 안에 들어가야 한다(증명 시간·메모리가 그 경계에서 갈린다).
  구현에서 실제 제약 수를 재서, 2^20 에 2% 넘게 여유가 남는 가장 큰 블록 수(12~14 중)를 고른다.
- **토큰 길이**: 서비스의 Google 로그인은 `scope=openid` 만 요청한다 — 그 토큰의 서명 대상은 약 600바이트로 추정된다(헤더 약 92자 + 본문 약 500자). 실제 Google 토큰으로 재 보지는 못했다.
  최대 길이를 넘는 토큰은 증명을 만들지 않고 "토큰이 이 회로가 받는 길이({n}바이트)보다 깁니다" 로 끝낸다. 결과 카드에 토큰 길이를 보인다 — 실제 Google 로 처음 돌릴 때 확인한다.
- **zkLogin 의 회로와 다른 점(화면의 "자세히" 에 적는다)**: 구성이 다르다 — zkLogin 은 약 110만 제약 중 SHA-2 가 3분의 2, RSA 가 7분의 1 이라고 알려져 있다(더 긴 토큰을 받고 RSA 가 작다).
  이 재구현은 RSA 부품이 약 3.5배 크고 토큰 최대 길이가 짧다(zkLogin 30블록, 여기 약 13블록). 전체 크기는 비슷하다.
- **빌드**: 새 스크립트 `scripts/build_zklogin_circuit.sh` — 산출물은 `build/zklogin/`(git 이 무시). `pot21_final.ptau` 를 쓴다. `pi_cred`·`pi_idp`·`pi_trace` 의 산출물은 건드리지 않는다.
  빌드(컴파일 + 키 생성)는 메모리 약 10GB 로 예측된다 — **빌드하는 동안 분리 데모를 내린다**(사용자 결정). 증명 키는 약 700MB 로 예측된다.

## 4. 증명을 만드는 곳

- **기본은 브라우저**(서비스 화면의 오리진에서, 워커로). 실험: 56만 제약 회로가 이 PC 의 Chrome 에서 19~23초, 워커를 4개로 줄이면 메모리 약 4GB 였다(16개면 7GB — 시간은 거의 같다).
  100만 제약은 재지 않았다 — 같은 2^20 구간이라 그 근처로 예측한다. **워커를 4개로 묶는다.**
- **대비: 증명 서버**. 결과 카드의 "증명 서버로 만들기" — 브라우저가 토큰·salt·임시 공개키·난수를 서버에 보내고 서버가 증명을 돌려준다(실제 zkLogin 의 방식). 화면에 "토큰과 salt 를 증명 서버에 보냈습니다" 를 보인다.
  메모리가 모자라 브라우저 증명이 실패하면 그 버튼을 권한다.
- **증명 자료와 증명 서버가 있는 곳**: 증명 키(수백 MB)는 서비스 VM 에 보내지 않는다. 이 PC 의 지갑 서버(:5100)가 증명 키·wasm 을 다른 오리진에도 내주고(읽기 전용, CORS),
  증명 서버는 따로 도는 프로세스(`mode3_zklogin_prover.js`, 127.0.0.1 에만 듣는다)이며 :5100 이 `/zklogin/prove` 를 그리로 넘긴다(체인 RPC 프록시와 같은 방식 — 증명 계산이 지갑 서버를 멈추지 않게).
  화면에는 "증명 자료·증명 서버(이 데모에서는 zkIdP 서버와 같은 기계)" 라고 적는다. 서비스 VM 에는 검증 키(작다)만 간다.

## 5. 서비스 화면(`mode3/rp.html`)

- 지금의 "zkIdP 로 로그인" 버튼(맨 위·로그인 카드) → **"로그인"**. 누르면 그 자리에 두 버튼: **"zkIdP 로 로그인"**(지금의 동작 그대로), **"zkLogin 으로 로그인"**. 각 버튼 아래 한 줄 설명.
  (2026-11-30 의 "서비스 로그인에 선택 창 없음" 은 이 지시가 바꾼다 — 선택은 이 둘뿐이고 다른 걸음은 늘리지 않는다.)
- **zkLogin 경로**: ① 임시 키·난수·nonce 를 만든다 ② 이 서비스의 클라이언트 ID 로 Google 에 다녀온다 ③ 돌아온 토큰으로 입력을 만들고 증명 ④ zk_addr 계산 ⑤ 서비스에 증명을 보내 검증 ⑥ 결과 카드.
  - Google 에 다녀오는 길은 서비스 화면에 이미 있는 리디렉션식 로그인(`startGoogleRedirect`·`finishGoogleRedirect`, 지갑 서버의 `/google-relay` 를 거친다)과 같은 방식이다. 다른 점 셋:
    nonce 는 서버가 낸 것이 아니라 ①의 값 · `prompt=select_account` 를 붙이지 않는다 · 돌아온 토큰을 **서버에 내지 않고** 브라우저가 쥔다(증명 서버 버튼을 누를 때만 나간다).
    대기 표시는 따로 둔다(`rp.zkloginPending` — 임시 키·난수·만료·state 를 sessionStorage 에, 10분).
  - 래퍼 방식의 서비스도 이미 돌아올 주소를 받는다(시작 스크립트가 zkwrapper 를 안에서 passkey-web 으로 바꿔 다루므로 — 2026-12-10 구현 중 확인, 처음 설계 때는 받지 않는다고 잘못 읽었다). 서비스 화면의 Google 버튼은 래퍼 방식에서 CSS 로 숨겨져 있고 그대로 둔다.
  진행 표시: "Google 에서 돌아왔습니다 → 증명 자료를 받는 중({mb}MB) → 증명을 만드는 중({s}초 경과) → 서비스가 확인하는 중".
- **salt**: 브라우저(이 서비스 오리진의 저장소)에 무작위로 만들어 둔다 — 같은 브라우저·같은 Google 계정이면 같은 zk_addr. (zkLogin 의 salt 서비스는 흉내 내지 않는다 — 카드에 한 줄로 적는다.)
- **결과 카드 "zkLogin 으로 로그인됨"**:
  - `zk_addr`(복사 버튼), "서비스가 증명을 확인했습니다".
  - **Google 이 본 것**: "Google 은 이 로그인이 **{서비스 이름}**(클라이언트 ID {앞 8자}…)에서 왔다는 것을 압니다 — 토큰의 `aud` 가 그 값입니다." 와 대조 한 줄 "zkIdP 로 로그인하면 Google 은 zkIdP 만 봅니다."
  - **걸린 시간**: 증명 자료 받기 / 입력 준비 / 증명 생성 / 서비스 확인, 그리고 "이 브라우저의 마지막 zkIdP 로그인 증명: {s}초"(없으면 "아직 zkIdP 로 로그인한 적이 없습니다"). 제약 수 둘.
  - **조건 문장**(접힌 "자세히"): 재구현이라는 것, 같은 증명기로 잰 값이라는 것, 실제 zkLogin 은 증명 서버를 쓴다는 것, 회로 구성의 차이, 토큰 길이 {n}/{최대}바이트.
  - "증명 서버로 만들기"(다시 재 본다), "닫기".
- 이 로그인은 **서비스의 계정·세션을 만들지 않는다**(보여 주기까지). 내 자산·출금 칸은 나타나지 않는다. 화면을 다시 열면 사라진다.
- 래퍼(zkIdP) 방식의 서비스 화면에만 넣는다.

## 6. 서비스 서버(`mode3_rp.js`)

- `POST /api/rp/zklogin/verify` `{ proof, publicSignals }` → 검증 키로 Groth16 확인 + 공개 값 대조:
  `modulus_F` 가 Google 의 지금 공개키 목록(지금 서비스가 Google 토큰을 확인할 때 쓰는 JWKS) 중 하나의 것과 같다 · `aud` 의 해시가 이 서비스의 클라이언트 ID 의 것 · `iss` 의 해시가 Google 의 것 · 만료 epoch 이 지나지 않았다.
  응답 `{ ok, zk_addr, verifyMs }` 또는 `{ ok: false, reason }`(`zklogin_bad_proof`·`zklogin_wrong_key`·`zklogin_wrong_aud`·`zklogin_expired`·`zklogin_disabled`).
  계정·세션·기록을 만들지 않는다(관리자 화면의 로그인 기록에도 남기지 않는다).
- 임시 키의 서명(zkLogin 에서 거래에 붙는 것)은 이 시연에 거래가 없으므로 검증에 쓰지 않는다 — 임시 공개키는 nonce 로 토큰에 묶여 있다는 것만 증명이 말한다. 차이로 적는다.
- Google 클라이언트 ID 가 없는 서비스는 `zklogin_disabled` 이고 버튼이 그렇게 말한다.

## 7. 지갑 서버(:5100)와 증명 서버

- 증명 키·wasm: 지금의 `GET /zk/:name`(이름 목록에 있는 것만 내준다)에 두 이름을 더하고, **그 둘에만** 서비스 오리진의 CORS 읽기를 연다. 다른 자료의 규칙은 그대로.
  서비스 오리진 목록은 그 서버가 이미 아는 것(`config().rpOrigins`)이다 — 래퍼 방식의 :5100 은 zkIdP 서버(`cia.js`)라 **승인된 서비스**의 오리진이고, 정적 지갑 서버면 `MODE3_RP_ORIGIN` 목록이다. 이 두 자료는 `no-cache`(ETag 재확인)로 낸다 — 키를 같은 이름으로 다시 만들어도 옛 것이 남지 않게.
- `POST /zklogin/prove` → 증명 서버로 넘김. 몸 `{ jwt, salt, ephPk, maxEpoch, randomness }` → `{ proof, publicSignals, timings }`. 서비스 오리진만(CORS). 한 번에 하나만 돌린다(동시 요청은 `429`).
  받은 토큰·salt 는 저장하지 않고 로그에도 남기지 않는다.
- `mode3_zklogin_prover.js`: 127.0.0.1 에만 듣는다. 시작 스크립트가 감사자 프로세스처럼 띄우고 내린다(zkIdP 방식일 때, 산출물이 있을 때만 — 없으면 건너뛰고 화면의 "증명 서버로 만들기" 가 쓸 수 없다고 말한다).

## 8. 시작 스크립트·배포

- `scripts/demo_split_start.sh`: 증명 서버 기동·정지 · 서비스에 검증 키 경로 · 서비스 VM 에 보내는 목록(`FILES`)에 검증 키(`build/zklogin/zklogin_like_vkey.json`)만 추가(증명 키는 보내지 않는다) ·
  서비스에 가는 돌아올 주소(`MODE3_RP_GOOGLE_REDIRECT_URI` = `https://127.0.0.1:5100/google-relay`)는 래퍼 방식에서도 이미 간다(바꿀 것 없음 — 테스트 `tests/test_demo_split_zkwrapper.mjs` 가 고정한다).
  서비스별 클라이언트 ID(`RP1_GOOGLE_CLIENT_ID`·`RP2_GOOGLE_CLIENT_ID`)는 지금 변수 그대로 — 사용자가 Google 콘솔에서 만든다(승인된 리디렉션 URI 는 위의 주소).
  zkIdP 서버는 이미 서비스의 ID 로 나온 토큰을 받지 않는다(`MODE3_RP_GOOGLE_CLIENT_ID_DENY`) — 그대로 둔다. 두 서비스가 같은 ID 를 쓰면 결과 카드가 "이 데모에서는 두 서비스가 ID 하나를 함께 씁니다" 를 덧붙인다.
- 번들: 서비스 화면이 쓰는 zkLogin 코드(입력 준비·증명·주소 계산)는 새 번들 `mode3/common/dist/zklogin.js` 로 만든다(새 스크립트 `scripts/build_zklogin_app.mjs` — 지갑 번들과 같은 esbuild, 시작 스크립트가 부른다).
  `mode3/` 폴더는 통째로 서비스 VM 에 가므로 목록을 바꿀 것이 없다. 서비스 화면의 CSP 는 `frame-ancestors` 뿐이라 wasm·워커를 막지 않는다. 새 의존성 없음 —
  Blake2b·Ed25519 는 이미 들어 있는 `@noble/hashes`·`@noble/curves`, Poseidon 은 `circomlibjs`, 증명은 `snarkjs`.

## 9. 테스트

- 회로(`tests/test_zklogin_like_witness.mjs`): 대역 발급자(RSA 키)로 서명한 토큰 — 맞는 입력은 통과; 서명·본문 한 글자·nonce·aud·salt 를 바꾸면 실패; 최대 길이 경계(딱 맞는 길이·한 블록 넘는 길이).
- 라이브러리(`tests/test_mode3_zklogin_lib.mjs`): Sui SDK 의 시험 벡터(§2), nonce·addr_seed·zk_addr 계산(회로의 공개 값과 일치), 입력 만들기, 긴 토큰 거절.
- 서비스(`tests/test_mode3_zklogin_verify.mjs`): 맞는 증명 → `ok`·zk_addr; 다른 발급자 키·다른 aud·만료·바꾼 증명 → 각 사유; 계정·세션이 생기지 않는다.
- 증명 서버: 같은 입력에 브라우저와 같은 공개 값, 동시 요청 `429`, 받은 값이 로그에 없다.
- 브라우저(`tests/test_mode3_zklogin_browser.mjs` — 증명 한 번이 수십 초라 따로 둔다): "로그인" → 두 버튼 → zkLogin(대역 Google) → 결과 카드의 zk_addr·`aud`·시간 줄·조건 문장; zkIdP 버튼은 지금과 같은 흐름; 증명 서버 버튼.
- 큰 브라우저 테스트의 로그인 시작(`startLogin`)은 "로그인" → "zkIdP 로 로그인" 두 번 누르기로 바뀐다.

## 10. 하지 않는 것

zk_addr 의 온체인 계정·출금, 임시 키로 서명하는 거래, salt 서비스, Sui 와 바이트까지 같은 주소의 보증, 다른 방식(에이전트·스냅·passkey-web)의 화면, 가스·증명 시간의 논문용 재측정.
