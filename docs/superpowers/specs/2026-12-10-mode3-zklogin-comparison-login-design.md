# Mode 3 — 서비스 화면의 "zkLogin 으로 로그인"(비교 시연) 설계

작성 2026-12-10. 상태: **구현·라이브(df0f4d8, 2026-12-10) — 2026-12-11 셀프 피드백(처음 보는 눈의 검토)으로 고침. 구현하며 정한 것과 고친 것은 §11.** 설계 승인 2026-12-10 "진행해줘", 구현 계획 `docs/superpowers/plans/2026-12-10-mode3-zklogin-comparison-login.md`.
본문은 지금 구현에 맞게 그 자리에서 고쳤다(2026-12-11) — 처음 설계와 달라진 곳은 §11 의 표에 있다.
사용자 지시(2026-12-10): "각 RP 들에 'zkIdP 로 로그인' 버튼을 '로그인' 버튼으로 만들고, 그 버튼 누르면 'zkIdP 로 로그인', 'zkLogin 으로 로그인' 버튼 2개 뜨도록 만들고,
zkLogin 이 만드는 것처럼 proof 랑 zk_addr 만들어줘. 그걸 통해서 unobservability(IdP 가 어떤 RP 가 요청하는지 앎)을 만족 못하고 증명 생성 속도도 느리다는 걸 보여주고 싶어."

같은 날 질문으로 정한 것: 회로는 **zkLogin 과 같은 내용을 증명하는 새 회로**(재구현) · 크기는 **약 100만 제약으로 줄인다**(토큰 최대 길이 제한) · 증명은 **브라우저 기본 + 증명 서버 대비** ·
범위는 **보여 주기까지**(온체인 계정·출금 없음) · 서비스마다 Google 클라이언트 ID 는 **사용자가 따로 만든다** · 회로 빌드 동안 **라이브를 내린다**.
근거 자료(저장소 밖, git 이 무시하는 경로): 조사 초안 `.superpowers/sdd/zklogin-design-draft.md`, 실험 결과 `.superpowers/sdd/zklogin-spike-results.md`.

## 1. 보이려는 것과 정직의 기준

| 보이려는 것 | 화면이 보이는 근거 | 함께 적는 조건 |
|---|---|---|
| zkLogin 은 **IdP 가 어느 서비스인지 안다** | Google 이 서명한 토큰의 `aud` 가 **이 서비스의 클라이언트 ID** 다(토큰을 해독해 그 값을 보인다). zkIdP 로 로그인할 때 Google 이 보는 것은 zkIdP 의 클라이언트 ID 하나뿐이다 | 구조에서 나오는 사실이다(서비스가 자기 ID 로 Google 에 직접 요청한다). |
| zkLogin 의 증명은 **브라우저에서 만들기엔 무겁다** — 그래서 증명 서버를 쓰고 그 서버가 토큰과 salt 를 본다 | 같은 브라우저·같은 증명기(snarkjs)로 잰 두 증명의 시간을 같은 표에 나란히(§11 의 같은 틀 측정: 같은 스레드 4개로 약 30초 대 약 1.2초) | ① 이 회로는 zkLogin 을 **같은 내용으로 다시 만든 것**이다(Sui 의 회로가 아니다) ② 제약 수(1,011,709 대 20,529 — "제약 수로 약 49배")와 **왜 zkIdP 의 증명이 작은가**(Google 토큰의 검증을 zkIdP 서버가 증명 밖에서 한다)를 함께 보인다 ③ 실제 zkLogin 은 증명을 **증명 서버**에 맡긴다 — zkLogin 논문(arXiv:2401.11735v2 §5.2)에 따르면 rapidsnark·16 vCPU·64GB 로 끝에서 끝 약 2.8초, 그 대신 그 서버가 JWT 와 salt 를 알게 된다(§4.3.2) |

과장하지 않는다: "zkLogin 이 느리다" 고 말하지 않는다 — "브라우저에서 만들면 수십 초, 그래서 zkLogin 은 증명 서버를 쓰고 그 서버가 토큰과 salt 를 본다" 로만 말한다. 두 시간의 조건(스레드·잰 곳·시간에 든 것)은 카드에 적는다.
zkLogin 의 수치는 논문 원문으로 확인한 것만 쓰고 절을 단다(§11.3 — "알려져 있다" 로 쓰지 않는다). 원문에 없는 수치는 쓰지 않는다.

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

- **증명하는 것**: ① 서명 대상(`header.payload`, base64url 글자열)의 SHA-256 을 회로 안에서 계산 ② 그 해시에 대한 RSA-2048(PKCS#1 v1.5) 서명 검증 — 공개키(modulus)는 **비공개 입력**(64비트 조각 32개)이고, 공개 값은 그것을 줄인 `modulus_F`(아래)다
  ③ payload 를 base64url 에서 해독해 `sub`·`aud`·`iss`·`nonce` 값을 꺼냄 ④ `nonce` 가 Poseidon(임시 공개키, 만료, 난수)와 같음 ⑤ `addr_seed` 가 §2-3 의 식대로 나옴(`sub` 115자·`aud` 145자까지 — SDK 의 최대 길이 그대로).
- **공개 값 7개**(이 순서): `addr_seed` · `iss_F = H(iss, 62)` · `aud_F = H(aud, 145)`(addr_seed 에 들어가는 그 값) · 임시 공개키의 몫 `eph_hi` · 나머지 `eph_lo` · 만료 epoch `max_epoch` ·
  `modulus_F = Poseidon(Poseidon(modulus 의 64비트 조각 0..15), Poseidon(조각 16..31))`. **비공개**: 토큰 본문·서명, sub, salt, 난수.
  (zkLogin 은 공개 값을 해시 하나로 묶는다 — 그 식을 확인하지 못해 여기서는 묶지 않는다. `iss_F` 의 최대 길이 62 와 `modulus_F` 의 식은 이 재구현이 정한 것이다. 차이로 적는다.)
- 본문의 JSON 은 Google 이 내는 모양(빈칸 없는 한 줄, 값에 이스케이프 없음)만 받는다. 키는 앞 글자가 `{` 나 `,` 인 `"sub":"` 같은 무늬로 찾는다 — 값 안에 끼워 넣은 글자열은 JSON 이 따옴표를 `\"` 로 바꾸므로 이 무늬가 되지 못한다.
  이것은 시연용 수준의 해석이다(zkLogin 의 회로처럼 다듬어 검증된 것이 아니다) — 차이로 적는다.
- **재사용**: RSA 검증 `circuits/lib/circom-rsa-verify`(저장소 밖의 중첩 저장소 — 라이브 폴더에만 있다, GPL-3.0), circomlib 의 SHA-256·Poseidon. 클레임 꺼내기는 `claim_parse_packed.circom` 의 방식을 따른다.
- **크기**(부품은 실험에서 직접 컴파일해 쟀다): RSA 536,212 + SHA-256 블록당 약 31,100 + base64url 글자당 32 + 클레임 꺼내기·Poseidon.
  약 100만 제약을 목표로 서명 대상의 최대 길이를 정한다 — 2^20(1,048,576) 안에 들어가야 한다(증명 시간·메모리가 그 경계에서 갈린다).
  구현에서 실제 제약 수를 재서, 2^20 에 2% 넘게 여유가 남는 가장 큰 블록 수(12~14 중)를 골랐다 — **14블록(887바이트), 1,011,709 제약**(`lib/mode3_zklogin.js` `ZKLOGIN_CIRCUIT`, `build/zklogin/zklogin_like_info.json`).
- **토큰 길이**: 서비스의 Google 로그인은 `scope=openid` 만 요청한다 — 그 토큰의 서명 대상은 약 600바이트로 추정된다(헤더 약 92자 + 본문 약 500자). 실제 Google 토큰으로 재 보지는 못했다.
  최대 길이를 넘는 토큰은 증명을 만들지 않고 "토큰이 이 회로가 받는 길이({n}바이트)보다 깁니다" 로 끝낸다. 결과 카드에 토큰 길이를 보인다 — 실제 Google 로 처음 돌릴 때 확인한다.
- **zkLogin 의 회로와 다른 점(화면의 "자세히" 에 적는다)**: 구성이 다르다 — zkLogin 논문(arXiv:2401.11735v2 §5.1)에 따르면 zkLogin 회로는 약 110만 제약(2^20 조금 넘음)이고 SHA-2 약 75만(66%)·RSA 약 15.5만(14%)·JWT 해석 약 23.5만(20%)이다(더 긴 토큰을 받고 RSA 가 작다).
  이 재구현은 RSA 부품이 536,212 제약으로 약 3.5배 크고(SHA-2 는 14블록 약 43.5만 — 블록당 약 3.1만으로 어림), 토큰 최대 길이가 짧다(SDK 1,920바이트·30블록, 여기 14블록·887바이트). 전체 크기는 비슷하다.
- **빌드**: 새 스크립트 `scripts/build_zklogin_circuit.sh` — 산출물은 `build/zklogin/`(git 이 무시). `pot21_final.ptau` 를 쓴다. `pi_cred`·`pi_idp`·`pi_trace` 의 산출물은 건드리지 않는다.
  빌드(컴파일 + 키 생성)는 메모리 약 10GB 로 예측된다 — **빌드하는 동안 분리 데모를 내린다**(사용자 결정). 증명 키는 약 700MB 로 예측했고 실제로는 606.5MB(wasm 과 합친 증명 자료 617MB)다.

## 4. 증명을 만드는 곳

- **기본은 브라우저**(서비스 화면의 오리진에서, 워커로). 실험: 56만 제약 회로가 이 PC 의 Chrome 에서 19~23초, 워커를 4개로 줄이면 메모리 약 4GB 였다(16개면 7GB — 시간은 거의 같다).
  100만 제약은 재지 않았다 — 같은 2^20 구간이라 그 근처로 예측한다. **워커를 4개로 묶는다.**
- **대비: 증명 서버**. 결과 카드의 "증명 서버로 만들기" — 브라우저가 토큰·salt·임시 공개키·난수를 서버에 보내고 서버가 증명을 돌려준다(실제 zkLogin 의 방식). 화면에 "토큰과 salt 를 증명 서버에 보냈습니다" 를 보인다.
  메모리가 모자라 브라우저 증명이 실패하면 그 버튼을 권한다. 브라우저 증명(받기 포함)과 증명 서버의 증명 프로세스에는 5분 상한이 있다(`zklogin_page.js` `BROWSER_PROVE_TIMEOUT_MS`, `mode3_zklogin_prover.js` `PROVE_TIMEOUT_MS`).
- **처음부터 증명 서버로**(2026-12-11 셀프 피드백 H4): 선택 창의 "브라우저 대신 증명 서버로 만들기(메모리 약 5GB 가 없는 기기)" 를 켜면 대기 표시에 `prover: 'server'` 를 싣고, Google 에서 돌아온 뒤 입력 준비만 하고 브라우저 증명을 건너뛰어 같은 증명 서버 길로 간다(카드의 조건 문장은 "고른 대로 증명 서버가 만들었습니다"). 고른 것은 그 브라우저의 서비스 저장소(`rp.zkloginProver`)에 남는다. 기본은 브라우저다.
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
  ①보다 먼저 **떠나기 전 확인**: 이 화면에서 증명 키에 닿는지(HEAD, 5초) 보고, 닿지 않으면 Google 로 떠나지 않는다(`zklogin_assets_unavailable`).
  브라우저 증명 중에는 **증명 중 표시**(`rp.zkloginRunning`)를 두어, 탭이 죽으면 새로 고친 화면이 한 줄과 "증명 서버로 다시 하기" 버튼을 보인다.
  진행 표시: "Google 에서 돌아왔습니다 → 증명 자료를 받는 중({mb}MB) → 증명 자료를 받았습니다({mb}MB) → 증명을 만드는 중({s}초 경과) → 증명을 만들었습니다({s}초) → 서비스가 확인하는 중".
- **salt**: 브라우저(이 서비스 오리진의 저장소)에 무작위로 만들어 둔다 — 같은 브라우저·같은 Google 계정이면 같은 zk_addr. (zkLogin 의 salt 서비스는 흉내 내지 않는다 — 카드에 한 줄로 적는다.)
- **결과 카드 "zkLogin 증명 확인됨(비교 시연)"**(2026-12-11 — 그전 "zkLogin 으로 로그인됨" 은 계정·세션이 없는데 로그인됐다고 읽혔다):
  - `zk_addr`(복사 버튼), "서비스가 증명을 확인했습니다".
  - **Google 이 본 것**: "Google 은 누가(sub) 이 로그인을 **{서비스 이름}**(클라이언트 ID {앞 8자}…)에서 하는지 압니다 — 토큰의 `aud` 가 그 ID 입니다." 와 대조 한 줄 "zkIdP 로 로그인하면 Google 은 누가 zkIdP 에 로그인하는지 알 뿐, 어느 서비스인지는 모릅니다.", 그리고 논문 §4.4 한 줄.
    두 서비스가 ID 를 함께 쓰면 첫 문장이 "Google 은 누가(sub) 이 로그인을 클라이언트 ID {앞 8자}… 로 하는지 압니다 — 이 데모에서는 두 서비스가 그 ID 를 함께 써서 aud 만으로는 둘이 같아 보입니다(실제 배포에서는 서비스마다 ID 가 다릅니다)." 로 바뀐다.
  - **걸린 시간**(한 표): 증명 자료 받기 / 입력 준비 / 증명 생성 / **zkIdP 로그인 증명(이 서비스·이 브라우저)**(서비스 오리진마다 남은 마지막 값 — 없으면 "— 여기서 zkIdP 로 로그인하면 나옵니다") / 서비스 확인. 0.1초 미만은 "0.1초 미만". 제약 수 둘("제약 수로 약 49배").
  - **접히지 않은 비교 문단**(크기 줄 바로 아래): 왜 zkIdP 의 증명이 작은가 · 두 증명 시간의 조건(스레드 수와 같은 틀 측정) · 실제 zkLogin 은 증명 서버(논문 §5.2·§1.1·§4.3.2).
  - **조건 문장**(접힌 "자세히"): 재구현이라는 것, (zkIdP 시간이 있으면) 그 값이 담는 것, 회로 구성의 차이(논문 §5.1), 공개 값·식·해석 수준의 차이, 토큰 길이 {n}바이트(이 회로의 최대 {max}바이트), 주소의 식, 서명 없음·salt, 자료가 있는 곳, zkIdP 서버가 zkLogin 시도를 본다는 것, 이 데모의 `state`·중계 화면.
  - "증명 서버로 만들기"(다시 재 본다), "닫기". 끝나지 않은 지난 증명의 안내에는 "증명 서버로 다시 하기".
- 이 로그인은 **서비스의 계정·세션을 만들지 않는다**(시연용). 내 자산·출금 칸은 나타나지 않는다. 화면을 다시 열면 사라진다.
- 래퍼(zkIdP) 방식의 서비스 화면에만 넣는다.

## 6. 서비스 서버(`mode3_rp.js`)

- `POST /api/rp/zklogin/verify` `{ proof, publicSignals }` → 검증 키로 Groth16 확인 + 공개 값 대조:
  `modulus_F` 가 Google 의 지금 공개키 목록(지금 서비스가 Google 토큰을 확인할 때 쓰는 JWKS) 중 하나의 것과 같다 · `aud` 의 해시가 이 서비스의 클라이언트 ID 의 것 · `iss` 의 해시가 Google 의 것 · 만료 epoch 이 지나지 않았다.
  응답 `{ ok, zk_addr, verifyMs }` 또는 `{ ok: false, reason }`(`zklogin_bad_proof`·`zklogin_wrong_key`·`zklogin_wrong_aud`·`zklogin_expired`·`zklogin_disabled`, 구현하며 더한 `zklogin_bad_request`·`zklogin_wrong_iss`·`zklogin_keys_unavailable`·`zklogin_internal`).
  만료 epoch 은 **오늘부터 +30일까지**만 받는다(`ZKLOGIN_EPOCH_WINDOW`). 브라우저는 modulus 를 `GET /api/rp/zklogin/keys`(서비스가 Google JWKS 를 옮겨 준다)에서 얻는다.
  계정·세션·기록을 만들지 않는다(관리자 화면의 로그인 기록에도 남기지 않는다).
- 임시 키의 서명(zkLogin 에서 거래에 붙는 것)은 이 시연에 거래가 없으므로 검증에 쓰지 않는다 — 임시 공개키는 nonce 로 토큰에 묶여 있다는 것만 증명이 말한다. 차이로 적는다.
- Google 클라이언트 ID 가 없는 서비스는 `zklogin_disabled` 이고 버튼이 그렇게 말한다.

## 7. 지갑 서버(:5100)와 증명 서버

- 증명 키·wasm: 지금의 `GET /zk/:name`(이름 목록에 있는 것만 내준다)에 두 이름을 더하고, **그 둘에만** 서비스 오리진의 CORS 읽기를 연다. 다른 자료의 규칙은 그대로.
  서비스 오리진 목록은 그 서버가 이미 아는 것(`config().rpOrigins`)이다 — 래퍼 방식의 :5100 은 zkIdP 서버(`cia.js`)라 **승인된 서비스**의 오리진이고, 정적 지갑 서버면 `MODE3_RP_ORIGIN` 목록이다. 이 두 자료는 `no-cache` 로 낸다 — 키를 같은 이름으로 다시 만들어도 옛 것이 남지 않게.
  (처음에 "ETag 재확인" 이라 적었지만, 실제로는 **시도마다 617MB 를 다시 받는다** — 브라우저가 그 크기의 응답을 캐시하지 않았다. 고치지 않는다: 브라우저의 큰 응답 캐시에 기대지 않는다. 받는 시간은 카드에 따로 보인다.)
- `POST /zklogin/prove` → 증명 서버로 넘김. 몸 `{ jwt, salt, ephHi, ephLo, maxEpoch, randomness }`(모두 10진 글자열) → `{ proof, publicSignals, timings }`. 서비스 오리진만(CORS). 한 번에 하나만 돌린다(동시 요청은 `429`).
  증명 앞에서 확인한다: 토큰 서명(`zklogin_bad_signature`), exp(`zklogin_token_expired`), aud 허용 목록(`MODE3_ZKLOGIN_AUD_ALLOW`, `zklogin_token_wrong_aud`), 같은 토큰 3번까지(서명된 부분의 SHA-256, exp 에 지움, `429 zklogin_token_reuse_limit`). 몸 256kb, 증명마다 자식 프로세스(힙 12GB, 5분 상한).
  받은 토큰·salt 는 저장하지 않고 로그에도 남기지 않는다.
- `mode3_zklogin_prover.js`: 127.0.0.1 에만 듣는다. 시작 스크립트가 감사자 프로세스처럼 띄우고 내린다(zkIdP 방식일 때, 증명 키·wasm·검증 키 셋이 모두 있을 때만 — 하나라도 없으면 빠진 이름을 대고 건너뛰고, 화면의 "증명 서버로 만들기" 가 쓸 수 없다고 말한다).

## 8. 시작 스크립트·배포

- `scripts/demo_split_start.sh`: 증명 서버 기동·정지 · 서비스에 검증 키 경로 · 서비스 VM 에 보내는 목록(`FILES`)에 검증 키(`build/zklogin/zklogin_like_vkey.json`)만 추가(증명 키는 보내지 않는다) ·
  서비스에 가는 돌아올 주소(`MODE3_RP_GOOGLE_REDIRECT_URI` = `https://127.0.0.1:5100/google-relay`)는 래퍼 방식에서도 이미 간다(바꿀 것 없음 — 테스트 `tests/test_demo_split_zkwrapper.mjs` 가 고정한다).
  서비스별 클라이언트 ID(`RP1_GOOGLE_CLIENT_ID`·`RP2_GOOGLE_CLIENT_ID`)는 지금 변수 그대로 — 사용자가 Google 콘솔에서 만든다(승인된 리디렉션 URI 는 위의 주소).
  zkIdP 서버는 이미 서비스의 ID 로 나온 토큰을 받지 않는다(`MODE3_RP_GOOGLE_CLIENT_ID_DENY`) — 그대로 둔다. 두 서비스가 같은 ID 를 쓰면 시작 스크립트가 경고하고(값은 찍지 않는다), 결과 카드의 "Google 이 본 것" 첫 문장이 공유 ID 문장(§5)으로 바뀐다.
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

## 11. 구현하며 정한 것 (2026-12-11 셀프 피드백 — 근거 `.superpowers/sdd/2026-12-10-mode3-zklogin-comparison-login/self-feedback-review.md`·`self-feedback-rulings.md`)

### 11.1 처음 설계와 지금 구현(df0f4d8 + 2026-12-11 고침)

| 처음 설계 | 지금 구현 |
|---|---|
| §1·§3 "약 100만", "13블록(832바이트)", "여기 약 13블록" | 1,011,709 제약, **14블록·887바이트**(`ZKLOGIN_CIRCUIT`, `zklogin_like_info.json`) — 본문을 고쳤다 |
| §3 "공개키(modulus)는 공개 입력" | modulus 는 비공개 조각 32개, 공개 값은 `modulus_F`(회로 머리말) — 본문을 고쳤다 |
| §3 "RSA 부품이 약 3.5배" → 구현 중 카드는 "7분의 1 로 치면 약 3.4배"(어림) | 논문 §5.1 의 약 15.5만으로 **약 3.5배**(11.3) |
| §3 증명 키 약 700MB 예측 | 606.5MB, 자료 합 617MB |
| §4 상한 없음 | 브라우저 증명 5분 상한(받기 포함, `zklogin_page.js` `BROWSER_PROVE_TIMEOUT_MS`), 증명 서버 자식 5분(`PROVE_TIMEOUT_MS`) |
| §4 "실패하면 증명 서버 버튼을 권한다" 뿐 | 더해 **처음부터 증명 서버로** 고르기(선택 창, `rp.zkloginProver`, 대기 표시의 `prover: 'server'`)와 끝나지 않은 지난 증명의 "증명 서버로 다시 하기"(2026-12-11 H4) |
| §5 ①~⑥ 단계 | ① 앞에 **떠나기 전 확인**(증명 키 HEAD, 5초, 실패면 떠나지 않음) |
| §5 대기 표시 하나(`rp.zkloginPending`) | 더해 **증명 중 표시** `rp.zkloginRunning`(브라우저 증명에만 — 탭이 죽었을 때 한 줄과 버튼) |
| §5 "이 브라우저의 마지막 zkIdP 로그인 증명"(표 밖의 문장) | 서비스 오리진마다, **같은 표의 줄** "zkIdP 로그인 증명(이 서비스·이 브라우저)"(2026-12-11 M4) |
| §5 조건 문장 다섯(모두 접힘) | 접히지 않은 비교 문단 셋 + 접힌 "자세히" 아홉~열(§5) |
| §5 카드 제목 "zkLogin 으로 로그인됨" | "zkLogin 증명 확인됨(비교 시연)"(2026-12-11 M3) |
| §5 진행 "({mb}MB)" | 같은 꼴(한글 문구는 숫자에 단위를 붙인다 — 2026-12-11 L1), 끝난 단계는 "받았습니다·만들었습니다" |
| §6 사유 다섯 | 더해 `zklogin_bad_request`·`zklogin_wrong_iss`·`zklogin_keys_unavailable`·`zklogin_internal`, 만료 창 오늘~+30일(`ZKLOGIN_EPOCH_WINDOW`) |
| §6 브라우저가 modulus 를 어디서 얻는지 없음 | `GET /api/rp/zklogin/keys`(서비스가 Google JWKS 를 옮김) |
| §7 몸 `{ jwt, salt, ephPk, maxEpoch, randomness }` | `{ jwt, salt, ephHi, ephLo, maxEpoch, randomness }`(모두 10진 글자열) |
| §7 증명 서버 확인 없음 | 증명 앞에서 서명·exp·aud 허용 목록·같은 토큰 3번까지, 몸 256kb, 증명마다 자식 프로세스(힙 12GB) |
| §7 "no-cache(ETag 재확인)" — 다시 받지 않는 것처럼 읽혔다 | 시도마다 617MB 를 **다시 받는다**(고치지 않는다 — §7) |
| §7 시작 스크립트는 "산출물이 있을 때만" | 증명 키·wasm·검증 키 셋이 모두 있을 때만, 빠진 이름을 말한다 |
| §8 공유 ID 면 "두 서비스가 ID 하나를 함께 씁니다"(덧붙이는 문장, "가르지 못합니다") | 그 문장은 지웠다 — 이 데모의 Google 은 `state` 로 서비스를 가른다(11.2 H1). 첫 문장이 공유 ID 문장으로 바뀌고 시작 스크립트가 경고 한 줄을 더 낸다 |
| 머리 상태 줄 "설계 승인 — 구현 계획" | 구현·라이브(df0f4d8) |

### 11.2 셀프 피드백(2026-12-11)의 판정과 반영

- **H1 공유 ID 문장**: "가르지 못합니다" 는 이 데모에서 사실이 아니었다 — zkLogin 갈래가 Google 로 보내는 `state` 가 `b64url(서비스 오리진).난수` 라 이 데모의 Google 은 `aud` 말고 `state` 로도 서비스를 본다(`zklogin_page.js` begin, `google_relay.js`). `rp_zklogin_shared` 를 지우고 공유 ID 일 때의 첫 문장을 바꿨다. "자세히" 에 `state`·중계 화면의 한 줄(M6 과 묶음), "Google 이 본 것" 에 논문 §4.4 한 줄.
- **H2 가장 큰 차이**: 크기 줄 바로 아래 접히지 않은 곳에 "zkIdP 의 증명이 작은 까닭" — 낱말은 2026-11-26 비교 문서 2부에 맞췄다(11.5).
- **H3 근거보다 센 말**: 선택 창 둘째 줄 "…이 브라우저에서 증명을 만드는 데 수십 초가 걸립니다.", 스레드 문장을 접히지 않은 문단으로 올리고 같은 틀의 측정(11.4)을 넣었다, 실제 zkLogin 의 약 2.8초(논문 §5.2)를 같은 문단에. 시연 문서의 "같은 조건에서" 를 고쳤다.
- **H4 메모리가 모자란 기계**: 선택 창의 증명 서버 고르기, 끝나지 않은 지난 증명의 "증명 서버로 다시 하기", 시연 문서의 노트북 메모리 점검(여유 6GB 미만이면 고르기를 켠다)과 "무대에서 실패하면".
- **M1** 수치는 논문 원문(11.3)의 값과 절로. **M2** 증명 서버 결과에 "이 데모의 증명 서버는 같은 snarkjs(Node) — 논문의 증명 서버는 rapidsnark 로 약 2.8초", 조건 문단에 §5.2 의 "일부 사용자 기기에서는 이미 실용적일 수 있다". **M3** 카드 제목. **M4** zkIdP 시간은 같은 표의 줄. **M5** "제약 수로 약 49배".
- **M6** "자세히" 의 `state`·중계 화면 한 줄 + 시연 문서의 발표자 메모. **M7** "자세히" 에 공개 값·식·해석 수준의 한 줄. **M8** 전체 플로우(`/common/flow.html`)의 zkLogin 그림 문장, 2026-11-26 비교 문서 맨 위 한 줄. **M9** 시연 문서 "무대에서 실패하면", `zklogin_browser_prove_failed` 원인에 "증명 자료를 받는 데 오래 걸렸을 수도". **M10** 시연 문서의 Google 콘솔 준비(확인 필요). **M11** 이 절.
- Low 는 글자·형식만 고쳤다(단위 붙여 쓰기, "0.1초 미만", "받지 않았습니다"(증명 서버를 고른 카드), "시연용이라", "{n}바이트(이 회로의 최대 {max}바이트)"·자리 구분, SDK 의 30블록은 SDK 소스로, "누가(sub)", 기능 이름 "zkLogin 비교 로그인", zkIdP 시간의 두 번째 증명, 시연 문서의 617·607 한 번·"요지"·"새 세션으로"). 동작이 바뀌거나 판단이 갈리는 것(카드 맨 위 순서, 전체 플로우의 "증명 서비스" 이름, 결과 뒤 스크롤)은 그대로 두었다.

### 11.3 zkLogin 논문 원문 확인(2026-12-11, arXiv:2401.11735v2 — CCS '24 전문판 HTML)

| 항목 | 원문(절) | 값 |
|---|---|---|
| 회로 크기 | §5.1 "around 1.1 million (slightly above 2^20) constraints"; §1.3 "around a million" | 약 110만 |
| SHA-2 | §5.1.1 "around 750k (66%)" | 약 75만(66%) |
| RSA | §5.1.1 "around 155k (14%)" | 약 15.5만(14%) |
| JWT 해석 | §5.1.2 "approximately 235k constraints (20%)" | 약 23.5만(20%) |
| base64 | §5.1.2 "Decoding a single Base64 character takes 73 constraints" | 글자당 73(이 재구현은 32) |
| 증명기·기계 | §5.2 rapidsnark, Google Cloud n2d-standard-16(16 vCPU, 64GB) | — |
| 증명 시간 | §5.2 witness 550 ms, 증명 2.1 ± 0.15 s, 끝에서 끝 2.78 ± 0.25 s(300회) | 약 2.8초 |
| 브라우저 증명 | §1.1 "around 1M constraints in Groth16 … can lead to crashes or long delays on a browser"; "we have not tested on mobile or desktop environments" | — |
| 사용자 기기 | §5.2 "it may already be practical to instantiate the ZK service locally on certain user devices" | — |
| 증명 서버가 보는 것 | §4.3.2 "the ZK service can break unlinkability as it learns both the user's JWT and salt" | — |
| OP 가 아는 것 | §4.4 "the OP knows the set of all users using a given app." | — |
| 체인에 보이는 것 | §4.4 "the only JWT claim visible in a transaction is the OP identifier (iss)" | — |
| 최대 길이 | §5.1.2 "we set L max to 1500"(해독한 본문), n = 1600 | SDK 의 30블록(1,920바이트)은 SDK 소스에서 따로 확인 |

### 11.4 같은 틀에서 잰 값(2026-12-11, 조정자)

한 페이지가 같은 snarkjs(브라우저 빌드)로 증명 — 이 PC(16 논리 코어, 라이브 데모가 떠 있어 사용 가능 메모리 약 12GB), headless Chrome 158, 대역 발급자의 토큰(서명 대상 593바이트·10블록). 스레드 수는 `navigator.hardwareConcurrency` 를 덮어 정했다. 각 3회(8스레드는 2회), 증명은 검증 키로 확인했다.

| 회로 | 스레드 | witness | 증명(groth16.prove) | 렌더러 최대 메모리 |
|---|---|---|---|---|
| zkIdP `pi_cred`(20,529 제약) | 4 | 0.11~0.16초 | 1.06~1.18초 | 약 0.5GB |
| zkIdP `pi_cred` | 16(기본) | 0.13~0.16초 | 0.73~0.91초 | 0.8~1.4GB |
| zkLogin 재구현(1,011,709 제약) | 4 | 4.8~6.5초 | 28.3~33.4초 | 4.6~4.9GB |
| zkLogin 재구현 | 8 | 4.9초 | 26.2~26.6초 | 7.2~7.4GB |
| zkLogin 재구현 | 16(기본) | — | 끝내지 못함(10GB 넘게 쓰다 남은 메모리가 2GB 아래로 떨어져 측정을 멈췄다) | 10GB 초과 |

같은 스레드 수(4개)로 zkIdP 증명은 약 1.2초(witness 포함 약 1.3초), 이 재구현은 약 30초(witness 포함 약 35초). 카드의 zkIdP 시간(승인 창이 잰 값, 약 1.3초)은 입력 만들기·워커 왕복이 들어 있어 이 표의 16스레드 값보다 크다 — zkIdP 에 불리한 쪽이라 그대로 둔다.

### 11.5 옛 비교 문서(2026-11-26 2부)와 맞춘 낱말

"zkIdP 의 증명이 작은 까닭" 문단은 판정의 문장을 바탕으로 쓰되 옛 문서의 낱말을 따랐다 — 판정과 어긋난 곳 셋:
① 판정 "Google 토큰의 서명을 증명 밖에서 확인" → 옛 문서 "Google 토큰 검증은 zkWrapper 가 회로 밖에서 한다" 를 따라 "검증". ② 판정 "zkLogin 은 Google 의 RSA 서명을 증명 안에서" → 옛 문서는 크기 차이가 "JWT 검증(SHA-2 해시가 3분의 2, RSA·파싱이 나머지)" 에서 온다고 적어 "Google 토큰의 검증(RSA 서명과 SHA-2 해시)" — RSA 만 말하면 회로가 큰 까닭의 3분의 2(SHA-2)가 빠진다.
③ 판정 "가운데 발급자" → 옛 문서 "중간 발급자". 판정 "zkIdP 가 발급한 자격(회로에 맞는 서명)" → 옛 문서 "발급자(zkWrapper)가 서명한 자격증명" 을 따라 "zkIdP 가 서명한 자격증명".
