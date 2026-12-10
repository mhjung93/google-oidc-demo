# Mode 3 — 서비스 화면의 "zkLogin 으로 로그인"(비교 시연) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 서비스 화면의 "로그인" 이 "zkIdP 로 로그인"·"zkLogin 으로 로그인" 둘을 내고, zkLogin 쪽은 zkLogin 과 같은 내용을 증명하는 새 회로로 브라우저에서 증명·`zk_addr` 를 만들어 서비스가 확인한 뒤, "Google 이 이 서비스를 안다" 와 증명 시간을 zkIdP 와 나란히 보인다.

**Architecture:** 새 회로 `circuits/zklogin_like.circom`(RSA-2048 + 회로 안 SHA-256 + base64url 해독 + 클레임 꺼내기 + Poseidon)과 그 식을 회로 밖에서 계산하는 `lib/mode3_zklogin.js` 가 한 쌍이다. 서비스 화면은 새 번들 `mode3/common/dist/zklogin.js` 로 Google 에 다녀와 증명하고(워커, 스레드 4개), 서비스 서버의 `POST /api/rp/zklogin/verify` 가 확인한다. 증명 키·wasm 은 지갑 서버(:5100)가 서비스 오리진에 내주고, 대비용 증명 서버(`mode3_zklogin_prover.js`)는 따로 도는 프로세스다. 계정·세션·체인은 건드리지 않는다.

**Tech Stack:** circom 2 · snarkjs(Groth16, BN254) · circomlib(Sha256compression·Poseidon) · `circuits/lib/circom-rsa-verify` · circomlibjs · @noble/hashes(blake2b) · @noble/curves(ed25519) · esbuild · express · Playwright(channel chrome).

**Spec:** `docs/superpowers/specs/2026-12-10-mode3-zklogin-comparison-login-design.md` (근거 자료: `.superpowers/sdd/zklogin-design-draft.md`, `.superpowers/sdd/zklogin-spike-results.md`, 실험 폴더 `/tmp/zkd-zklogin-spike/` — `gen_input.mjs`(RSA 입력 만들기)·`q5/`(SHA·RSA·base64 조각 회로)·`drive.mjs`·`server.mjs`(브라우저 증명))

## Global Constraints

- 래퍼 방식(`WALLET_MODE=zkwrapper`, 화면 이름 zkIdP)의 서비스 화면에만 넣는다. 다른 방식의 화면·테스트(`NOT_MAINTAINED`)는 건드리지 않는다.
- 새 의존성 금지(`package.json` 불변). Mode 1 파일(`circuits/bind_key_to_idtoken.circom`·`jwt_verify_main.circom`·`claim_parse*.circom`·`make_proof.js`·`derive_bip32.js`·`run_all.sh`)은 고치지 않는다(읽기만).
- 산출물은 `build/zklogin/` 에만 쓴다. `build/mode3/` 와 다른 회로의 zkey·vkey·wasm 은 다시 만들지 않는다. **`groth16 setup`(증명 키 생성)은 구현자가 돌리지 않는다 — 조정자가 라이브를 내리고 돌린다.** 구현자는 `compile` 까지만.
- 무거운 단계(회로 컴파일, 증명) 앞에서 `free -g` 를 보고 available 6GB 미만이면 시작하지 않는다. 한 번에 하나만 돌린다. 자기가 띄운 프로세스만 내린다.
- 라이브 포트(5100·3100·3101·8547·8548·5300·4000·4001)와 메인 폴더(`/home/node1phi/Desktop/google-oidc-demo` — 라이브가 그 작업 트리를 내보낸다)를 건드리지 않는다. 작업은 worktree `/home/node1phi/Desktop/google-oidc-demo/wt-no-rcl` 안에서만.
- 임시 hardhat 은 :8545 가 비었을 때만 `setsid npx hardhat node > <log> 2>&1 < /dev/null &` 로 띄우고, 자기 PID 만 내린 뒤 :8545 가 비었는지 확인한다.
- 읽지도 찍지도 커밋하지도 않는다: `.env*`, `*_keys.json`, `cia_state.json*`, `mode3_wallet_state.json`, `mode3_rp_registration*.json`, `idp_state.json`, `role.env`, `.local/` 아래 전부, `mode3_rp*_custody_seed*.json`, `build/input.json`·`build/proof*.json`·`build/public*.json`·`build/receiver.json`. Google 클라이언트 ID·토큰·salt 는 로그·테스트 출력에 찍지 않는다.
- 화면 문구는 한글, 기존 용어(서비스·zkIdP·승인 창·세션 키 — zkLogin 카드 안에서만 "임시 키")와 문체. 문구는 `mode3/common/strings.js` 에 두고 모드 변형(`ko_wr`)까지 확인한다. 과장하지 않는다 — 스펙 §1 의 조건 문장 셋(재구현 · 같은 증명기로 잰 값 · 실제 zkLogin 은 증명 서버)은 결과 카드에 반드시 있다.
- 긴 줄 중간에 `//` 주석을 넣지 않는다. JS 는 `node --check`, HTML 인라인 스크립트는 `vm.Script` 로 문법을 확인한다.
- 새 테스트는 `scripts/run_tests.sh` 에 넣는다: 외부 의존 없는 것은 `UNIT`, `build/zklogin/` 산출물이 필요한 것은 새 그룹 `ZKLOGIN`(`bash scripts/run_tests.sh zklogin`).
- 커밋은 정확한 경로만 스테이징하고 메시지 끝에 두 줄: `Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>` / `Claude-Session: https://claude.ai/code/session_015t2VxAFacUmcsbmpaVzWen`. 푸시·머지·브랜치 변경 금지.
- 사유(reason) 이름은 `zklogin_` 로 시작하고 모든 4xx·5xx 응답에 `reason` 을 싣는다.

## Review Focus

1. **실제 Google 토큰의 모양이 대역과 다르다**(클레임 순서, `hd` 같은 추가 클레임, `iss` 가 `accounts.google.com`, 길이 초과, 이스케이프가 든 값): 증명을 시작하기 전에 "토큰이 이 회로가 받는 모양/길이가 아닙니다(n/최대 바이트)" 로 끝나야 한다 — 멈춘 진행 표시나 뜻 모를 witness 오류가 아니다. (Task 2 입력 만들기 테스트, Task 5 화면 테스트)
2. **브라우저 메모리 부족·탭 강제 종료·워커 오류**: 화면이 실패를 말하고 "증명 서버로 만들기" 를 권한다. 새로 고친 뒤 같은 토큰으로 저절로 다시 돌지 않는다. (Task 5)
3. **Google 에서 오류로 돌아옴(`access_denied`)·10분 뒤 돌아옴·다른 탭에서 돌아옴·zkIdP 흐름의 귀환과 섞임**: 각자 제 흐름으로만 가고 한 줄 안내로 끝난다. (Task 5)
4. **증명 자료가 없다/지갑 서버가 꺼졌다/증명 서버가 안 떴다/서비스에 Google ID 가 없다**: 버튼이 이유를 말하고 눌러도 기다리게 하지 않는다. (Task 3·4·5)
5. **Google 키 교체·만료 epoch 경계·두 번 누르기·증명 중 zkIdP 로그인**: `zklogin_wrong_key` 는 "다시 로그인" 을 권하고, 진행 중에는 버튼이 잠기며, zkLogin 은 어떤 경우에도 서비스 세션을 만들지 않는다. (Task 3·5)

---

### Task 1: 회로 밖 계산 `lib/mode3_zklogin.js`(식·시험 벡터)

**Files:**
- Create: `lib/mode3_zklogin.js`, `tests/test_mode3_zklogin_lib.mjs`
- Modify: `scripts/run_tests.sh`(`UNIT` 에 추가)

**Interfaces — Produces**(브라우저 번들과 Node 가 같이 쓴다 — `fs`·`Buffer` 금지, `Uint8Array`·`BigInt` 만):
- `ZK_MAX = { name: 32, sub: 115, aud: 145, iss: 62 }`, `NONCE_LENGTH = 27`, `ZKLOGIN_FLAG = 0x05`, `ED25519_FLAG = 0x00`
- `ZK_PUB_INDEX = { ADDR_SEED: 0, ISS_F: 1, AUD_F: 2, EPH_HI: 3, EPH_LO: 4, MAX_EPOCH: 5, MODULUS_F: 6, COUNT: 7 }`
- `async poseidonHash(inputs: (bigint|number|string)[]): Promise<bigint>` — 1~16개는 한 번, 17~64개는 16개씩 묶어 다시(Sui SDK `poseidon.ts` 와 같다). 0개·65개 이상·필드 밖 값은 던진다.
- `async hashAsciiStrToField(str: string, maxSize: number): Promise<bigint>` — 뒤를 `\0` 으로 채워 maxSize, 끝에서부터 31바이트 묶음(맨 앞이 짧다), 묶음마다 빅엔디언 정수, `poseidonHash`. 길면 던진다.
- `async genAddressSeed(salt: bigint|string, name: string, value: string, aud: string): Promise<bigint>` — `poseidonHash([H(name,32), H(value,115), H(aud,145), poseidonHash([salt])])`. 값에 코드 0x20 미만·`"`·`\` 가 있으면 던진다.
- `normalizeIssuer(iss: string): string` — `'accounts.google.com'` → `'https://accounts.google.com'`, 그 밖은 그대로.
- `zkAddressFromSeed(seed: bigint, iss: string, { legacy = false } = {}): string` — `0x` + Blake2b-256(`0x05 ‖ len(iss) ‖ iss ‖ seed`) 64 hex. seed 는 빅엔디언 32바이트(legacy 면 앞의 0 을 뗀 최소 바이트, 0 이면 1바이트). iss 는 `normalizeIssuer` 를 거친다.
- `ephPublicKeyParts(pubRaw: Uint8Array /* 32 */): { hi: bigint, lo: bigint }` — `0x00 ‖ pubRaw` 33바이트를 빅엔디언 정수로 읽어 `/ 2^128`, `% 2^128`.
- `generateRandomness(): bigint` — 무작위 16바이트(빅엔디언). `generateSalt(): bigint` — 같은 식(16바이트).
- `async computeNonce({ ephHi, ephLo, maxEpoch, randomness }): Promise<string>` — `poseidonHash([ephHi, ephLo, maxEpoch, randomness])` 의 아래 160비트를 빅엔디언 20바이트로, base64url(패딩 없음) 27자.
- `currentEpoch(nowMs = Date.now()): number` — `Math.floor(nowMs / 86_400_000)`.
- `modulusToLimbs(n: bigint): bigint[]` — 64비트 조각 32개, **작은 쪽 먼저**(`circom-rsa-verify` 의 입력 순서 — `/tmp/zkd-zklogin-spike/gen_input.mjs` 와 대조). `async modulusField(limbs: bigint[]): Promise<bigint>` — `poseidonHash([poseidonHash(limbs[0..16]), poseidonHash(limbs[16..32])])`.

- [ ] **Step 1: 실패하는 테스트** — `tests/test_mode3_zklogin_lib.mjs`(프로젝트의 다른 단위 테스트와 같은 틀)에 아래 단언:
  - `poseidonHash([1n])` = `18586133768512220936620570745912940619677854269274689475585506675881198879027n`; `[1n,2n]` = `7853200120776062878684798364095072458815029376092732009249414926327459813530n`; `[0n]` = `19014214495641488759237505126948346942972912379615652741039992445865937985820n`; `1n..15n` = `4203130618016961831408770638653325366880478848856764494148034853759773445968n`; 길이 17·32·33·64 는 16개씩 묶은 것과 같다; 길이 0·65·음수·필드 크기 이상은 던진다.
  - `zkAddressFromSeed(13322897930163218532266430409510394316985274769125667290600321564259466511711n, 'https://accounts.google.com', { legacy: true })` = `'0xf7badc2b245c7f74d7509a4aa357ecf80a29e7713fb4c44b0e7541ec43885ee1'`; seed `380704556853533152350240698167704405529973457670972223618755249929828551006n` 같은 iss legacy → `'0xbd8b8ed42d90aebc71518385d8a899af14cef8b5a171c380434dd6f5bbfe7bf3'`; 그 seed 의 legacy 와 비-legacy 는 다르다.
  - 끝에서 끝: `genAddressSeed('248191903847969014646285995941615069143', 'sub', '8c2d7d66-87af-41fa-b6fc-63e8bb71fab4', 'test')` 를 `zkAddressFromSeed(seed, 'https://oauth.sui.io')` 에 넣으면 `'0x22cebcf68a9d75d508d50d553dd6bae378ef51177a3a6325b749e57e3ba237d6'`(Sui SDK `address.test.ts` 의 `jwtToAddress` 벡터).
  - `zkAddressFromSeed(s, 'accounts.google.com')` = `zkAddressFromSeed(s, 'https://accounts.google.com')`.
  - `genAddressSeed` 는 값에 `'abc\\'`·`'a"b'`·`'a\x01b'` 가 있으면 던진다. `hashAsciiStrToField('x'.repeat(116), 115)` 는 던진다.
  - `computeNonce`: 길이 27, base64url 글자만, 같은 입력이면 같은 값, `maxEpoch` 를 1 올리면 달라진다. `ephPublicKeyParts(new Uint8Array(32).fill(0xff))` → `hi = 2^128 − 1`(위 바이트가 0x00 표시), `lo = 2^128 − 1`.
  - `modulusToLimbs(n)` 을 다시 합치면 n; 길이 32. `currentEpoch(86_400_000 * 20000 + 5)` = 20000.
- [ ] **Step 2: 실행해 실패 확인** — `node tests/test_mode3_zklogin_lib.mjs` → 모듈 없음.
- [ ] **Step 3: 구현** — Poseidon 은 저장소가 이미 쓰는 방식(`circomlibjs` 의 `buildPoseidon`, 한 번 만들어 재사용)을 따른다. Blake2b 는 `@noble/hashes`.
- [ ] **Step 4: 통과 확인** — `node tests/test_mode3_zklogin_lib.mjs`, `bash scripts/run_tests.sh unit`.
- [ ] **Step 5: 커밋.**

### Task 2: 회로 `zklogin_like` + 입력 만들기 + witness 테스트 + 컴파일 스크립트

**Files:**
- Create: `circuits/zklogin_like.circom`, `scripts/build_zklogin_circuit.sh`, `tests/test_zklogin_like_witness.mjs`, `tests/helpers/zklogin_token.mjs`
- Modify: `lib/mode3_zklogin.js`(입력 만들기), `tests/test_mode3_zklogin_lib.mjs`, `scripts/run_tests.sh`(새 그룹 `ZKLOGIN` — `zklogin)` 분기와 사용법 주석), `.gitignore`(필요하면 `build/zklogin/`)

**Interfaces:**
- Consumes: Task 1 의 전부.
- Produces:
  - 회로 `ZkLoginLike(MAXB)` — 공개 값은 `ZK_PUB_INDEX` 순서 그대로 7개(출력 `addr_seed`·`iss_F`·`aud_F`, 공개 입력 `eph_hi`·`eph_lo`·`max_epoch`·`modulus_F`). 순서가 다르면 Task 1 의 색인이 아니라 **회로를 맞춘다**.
  - `ZKLOGIN_CIRCUIT = { maxBlocks, maxBytes /* = maxBlocks*64 − 9 */ }`(lib 의 상수 — 회로의 `component main` 과 같은 값, 테스트가 대조)
  - `async buildZkLoginInput({ jwt, modulus /* bigint */, salt, ephHi, ephLo, maxEpoch, randomness }): Promise<{ input, meta: { msgBytes, nBlocks, iss, aud, sub, kid } }>` — 서명 대상이 `maxBytes` 를 넘으면 `Error` 에 `reason = 'zklogin_token_too_long'`·`msgBytes`·`maxBytes`; 모양이 다르면(JSON 에 빈칸, 키 없음, 값에 이스케이프, `sub`>115·`aud`>145·`iss`>62, nonce 가 27자가 아님, RS256 아님) `reason = 'zklogin_token_shape'` 와 어느 것인지 `detail`. nonce 가 주어진 값들로 계산한 것과 다르면 `reason = 'zklogin_nonce_mismatch'`.
  - `bash scripts/build_zklogin_circuit.sh compile` → `build/zklogin/zklogin_like.r1cs`·`.sym`·`zklogin_like_js/zklogin_like.wasm`·`zklogin_like_info.json`(`{ constraints, maxBlocks, maxBytes, piCredConstraints }` — 뒤의 것은 `build/mode3/pi_cred.r1cs` 가 있으면 `snarkjs r1cs info` 로, 없으면 `null`). `setup` → `zklogin_like_final.zkey`·`zklogin_like_vkey.json`(`build_mode3_circuit.sh` 와 같은 절차·`pot21_final.ptau`; available 10GB 미만이면 `BLOCKED:` 로 멈춘다, `FORCE=1` 로 넘긴다). `all` = 둘 다. 다른 회로의 산출물은 건드리지 않는다.
  - `tests/helpers/zklogin_token.mjs`: `makeIssuer()` → RSA-2048(e=65537) 키와 `{ n /* bigint */, kid, sign(header, payload) → jwt, jwk }`; `googleLikePayload({ sub, aud, nonce, iss })` → Google 과 같은 키 순서(`iss, azp, aud, sub, nonce, nbf, iat, exp, jti`)의 한 줄 JSON.

**회로가 확인하는 것**(스펙 §3 — 모두 제약으로):
1. 비공개 `padded[MAXB*64]`(바이트)·`msg_len`·`n_blocks`: 바이트 범위, `padded[msg_len] = 0x80`, 그 뒤부터 블록 `n_blocks` 의 끝 8바이트 앞까지 0, 끝 8바이트 = `msg_len*8`(빅엔디언), `n_blocks ≤ MAXB`, `n_blocks` 뒤의 바이트는 0.
2. SHA-256: circomlib `Sha256compression` 을 `MAXB` 번 잇고 `n_blocks` 번째 상태를 고른다(`/tmp/zkd-zklogin-spike/q5/` 의 가변 길이 조각 참고).
3. RSA: `RsaVerifyPkcs1v15(64, 32, 17, 4)`(`circuits/lib/circom-rsa-verify`) — 해시는 2의 출력, `modulus[32]`·`signature[32]` 는 비공개, `modulus_F` 가 `modulusField` 식과 같음.
4. `payload_start`: `padded[payload_start − 1] = '.'`, 본문 base64url 길이 `payload_b64_len`(= `msg_len − payload_start`). 본문을 왼쪽으로 밀어 base64url 해독(글자 범위 밖은 유효 글자여야 한다 — 길이 안의 글자는 모두 base64url 알파벳).
5. 클레임 넷(`sub`·`aud`·`iss`·`nonce`): 해독한 본문에서 주어진 자리의 앞 글자가 `{` 또는 `,` 이고 이어서 `"<키>":"`, 값은 닫는 `"` 까지, 값 안에 `"`·`\` 없음. 길이 상한 115·145·62·(nonce 는 정확히 27).
6. `aud_F = H(aud,145)`, `iss_F = H(iss,62)`, `addr_seed = Poseidon(H("sub",32), H(sub,115), aud_F, Poseidon(salt))`.
7. nonce 27자를 6비트씩 해독한 162비트의 위 160비트 = `Poseidon(eph_hi, eph_lo, max_epoch, randomness)` 의 아래 160비트(빅엔디언 20바이트와 같은 순서), 남는 2비트 = 0.

- [ ] **Step 1: 실패하는 테스트** — `tests/test_zklogin_like_witness.mjs`: `build/zklogin/zklogin_like_js/zklogin_like.wasm` 이 없으면 `BLOCKED: bash scripts/build_zklogin_circuit.sh compile` 로 실패. 사례:
  - 맞는 토큰(대역 발급자, Google 모양 본문, 클라이언트 ID 72자) → witness 생성 성공, `snarkjs wtns check` 통과, 공개 값 7개가 lib 계산(`genAddressSeed`·`hashAsciiStrToField`·`ephPublicKeyParts`·`modulusField`)과 같다.
  - Sui 벡터의 클레임(sub `8c2d7d66-87af-41fa-b6fc-63e8bb71fab4`, aud `test`, iss `https://oauth.sui.io`, salt `248191903847969014646285995941615069143`)을 대역 발급자로 서명 → 공개 값 `addr_seed` 로 만든 주소가 `0x22cebcf6…37d6`.
  - 실패해야 하는 것(각각 witness 생성이 던진다): 서명 한 비트 바꿈 · 본문 한 글자 바꿈(서명 그대로) · 다른 발급자의 modulus · `randomness`+1 · `max_epoch`+1 · `eph_lo`+1 · `msg_len` 을 1 줄임 · `payload_start` 를 헤더 안으로 · `sub` 자리를 `nonce` 값 안의 가짜 무늬로(본문의 nonce 에 `","sub":"x` 를 넣은 토큰 — JSON 이 `\"` 로 바꾼다) · 패딩 뒤 쓰레기 바이트.
  - 경계: 서명 대상이 정확히 `maxBytes` 인 토큰은 통과, `maxBytes + 1` 은 `buildZkLoginInput` 이 `zklogin_token_too_long`.
  - 색인 대조: `.sym`/공개 값 순서가 `ZK_PUB_INDEX` 와 같고 `zklogin_like_info.json` 의 `maxBlocks` 가 `ZKLOGIN_CIRCUIT.maxBlocks` 와 같다.
  - lib 테스트에 추가: `buildZkLoginInput` 의 모양 거절 사례 각각(빈칸 든 JSON, `sub` 없음, 116자 `sub`, `"` 이스케이프가 든 `aud`, nonce 26자, `alg` ES256).
- [ ] **Step 2: 실패 확인.**
- [ ] **Step 3: 회로·입력 만들기·스크립트 구현.** `MAXB` 는 12·13·14 를 컴파일해 제약 수를 재고, **1,027,000 이하(2^20 에서 2% 여유)인 가장 큰 값**을 고른다. 셋의 제약 수를 보고서에 적는다. 컴파일 시간·최대 메모리(`/usr/bin/time -v`)도 적는다.
- [ ] **Step 4: 통과 확인** — `bash scripts/build_zklogin_circuit.sh compile`, `node tests/test_zklogin_like_witness.mjs`, `node tests/test_mode3_zklogin_lib.mjs`, `bash scripts/run_tests.sh unit`.
- [ ] **Step 5: 커밋**(산출물은 커밋하지 않는다).

### (조정자) 증명 키 생성 — Task 2 검토가 끝난 뒤

라이브의 래퍼 클라이언트 ID 를 0600 임시 파일에 읽어 둔다 → 메인 폴더에서 `bash scripts/demo_split_start.sh stop` → worktree 에서 `bash scripts/build_zklogin_circuit.sh setup`(시간·최대 메모리 기록) → 메인 폴더에서 분리 데모 재기동(SYNC=1 AUTO_APPROVE=1) → 응답·VM 확인 → 임시 파일 삭제. 그 뒤 Node 로 증명 한 번(시간·메모리)과 검증.

### Task 3: 서비스 서버 — 확인 경로와 공개 설정

**Files:**
- Create: `lib/mode3_rp_zklogin.js`, `tests/test_mode3_zklogin_verify.mjs`
- Modify: `mode3_rp.js`, `lib/mode3_rp_social.js`(필요하면 — Google 설정 읽기만), `mode3/common/strings.js`(사유 문구), `scripts/run_tests.sh`(`ZKLOGIN`)

**Interfaces:**
- Consumes: Task 1·2 의 lib, `build/zklogin/zklogin_like_vkey.json`·`zklogin_like_info.json`.
- Produces:
  - `createZkLoginVerifier({ vkey, info, google: { issuer, jwksUrl, clientId }, fetchImpl = fetch, now = Date.now })` → `{ enabled, async keys(): [{ kid, n /* 10진 글자열 */ }], async verify({ proof, publicSignals }) }`. `verify` 는 `{ ok: true, zk_addr, verifyMs }` 또는 `{ ok: false, reason, status }`.
  - 확인 순서: 모양(`zklogin_bad_request` 400 — 공개 값 7개·10진 글자열·필드 안) → `aud_F` = `H(clientId,145)`(`zklogin_wrong_aud` 400) → `iss_F` ∈ {`H(issuer,62)`, Google 이면 두 표기 모두}(`zklogin_wrong_iss` 400) → `currentEpoch ≤ max_epoch ≤ currentEpoch + 30`(`zklogin_expired` 400) → `modulus_F` ∈ JWKS 의 RSA 키들(`zklogin_wrong_key` 400; JWKS 를 못 읽으면 `zklogin_keys_unavailable` 502; JWKS 는 10분 보관, 모르는 키면 한 번 다시 읽는다) → Groth16(`zklogin_bad_proof` 400). `zk_addr = zkAddressFromSeed(addr_seed, issuer)`.
  - 경로: `POST /api/rp/zklogin/verify`(몸 64kb) · `GET /api/rp/zklogin/keys` → `{ ok, keys }`. 꺼져 있으면 둘 다 `503 { ok: false, reason: 'zklogin_disabled' }`. **세션·계정·로그인 기록·쿠키를 만들지 않는다.**
  - `GET /api/mode3/rp_info` 에 `zklogin: { enabled, reason? /* 'no_google_id' | 'no_redirect' | 'no_vkey' */, clientId, authorizeUrl, redirectUri, issuer, assetsOrigin /* 지갑 서버 오리진 — 지금 rp_info 가 지갑 오리진을 내는 그 값 */, constraints, piCredConstraints, maxBlocks, maxBytes, sharedClientId /* env MODE3_RP_ZKLOGIN_SHARED_ID=1 */ }`. 켜짐 = Google ID 있음 + 돌아올 주소 있음 + 검증 키 파일 있음(`MODE3_RP_ZKLOGIN_DIR`, 기본 `build/zklogin`).
  - 사유 문구(strings.js): 위 사유 전부 + `zklogin_token_too_long`·`zklogin_token_shape`·`zklogin_nonce_mismatch`.

- [ ] **Step 1: 실패하는 테스트** — `tests/test_mode3_zklogin_verify.mjs`(zkey 가 없으면 `BLOCKED:`): 대역 발급자 + JWKS 를 내는 작은 HTTP 서버(`tests/helpers/oidc_issuer_stub.mjs` 를 쓸 수 있으면 그것). 증명은 한 번만 만들어 돌려 쓴다(Node, `free -g` 확인). 단언: 맞는 증명 → `ok`·`zk_addr` 가 lib 계산과 같다 · 공개 값 하나씩 바꾸면 각 사유(`aud_F`→`zklogin_wrong_aud`, `iss_F`→`zklogin_wrong_iss`, `max_epoch` 과거→`zklogin_expired`, `max_epoch` +31→`zklogin_expired`, `modulus_F`→`zklogin_wrong_key`, `addr_seed`→`zklogin_bad_proof`) · 증명의 한 좌표 바꿈 → `zklogin_bad_proof` · 다른 클라이언트 ID 로 만든 verifier → `zklogin_wrong_aud` · JWKS 서버를 내린 새 verifier → `zklogin_keys_unavailable` · JWKS 키가 바뀐 뒤 옛 증명 → `zklogin_wrong_key` · 모양 틀린 몸 넷 → `zklogin_bad_request` · `keys()` 가 대역의 n 을 낸다.
  - 경로 연결: `mode3_rp.js` 의 두 경로가 verifier 를 부르고 `Set-Cookie` 를 내지 않으며 로그인 기록이 늘지 않는다 — 서비스 서버를 띄우는 기존 테스트 도우미로 확인할 수 있으면 여기서, 아니면 Task 5 의 화면 테스트가 맡는다(보고서에 어느 쪽인지 적는다).
- [ ] **Step 2~5: 실패 확인 → 구현 → 통과(`node tests/test_mode3_zklogin_verify.mjs`, `bash scripts/run_tests.sh unit`) → 커밋.**

### Task 4: 지갑 서버의 증명 자료·증명 서버·시작 스크립트

**Files:**
- Create: `mode3_zklogin_prover.js`, `tests/test_mode3_zklogin_prover.mjs`
- Modify: `lib/mode3_user_app_routes.js`, `mode3_user_static.js`, `scripts/demo_split_start.sh`, `scripts/run_tests.sh`(`ZKLOGIN`), `tests/helpers/isolated_mode3_stack.mjs`(Task 5 의 화면 테스트가 쓸 수 있게 — 필요한 만큼만)

**Interfaces:**
- Consumes: Task 2 의 `buildZkLoginInput`, `build/zklogin/` 산출물.
- Produces:
  - 지갑 서버 `GET /zk/zklogin_like.wasm`·`GET /zk/zklogin_like_final.zkey`: 지금의 `/zk/:name` 이름 목록에 둘을 더한다. **이 둘에만** `Access-Control-Allow-Origin`(요청 `Origin` 이 서비스 오리진 목록 — 지갑 서버가 이미 아는 `MODE3_RP_ORIGIN` 값들 — 에 있을 때 그 값, `Vary: Origin`)과 `Content-Length`. 파일이 없으면 지금처럼 `404 zk_assets_unavailable`. 다른 이름의 응답 헤더는 바뀌지 않는다(테스트로 고정).
  - 지갑 서버 `POST /zklogin/prove`(+ `OPTIONS`): 같은 오리진 규칙의 CORS, 몸 256kb, `MODE3_ZKLOGIN_PROVER_URL` 로 그대로 넘기고 응답을 그대로 돌려준다. 설정이 없거나 연결이 안 되면 `503 { reason: 'zklogin_prover_unavailable' }`. 지갑 서버는 몸을 로그에 남기지 않는다.
  - `mode3_zklogin_prover.js`: `127.0.0.1` 의 `MODE3_ZKLOGIN_PROVER_PORT`(기본 5400)에만 듣는다. `GET /health` → `{ ok, ready /* 산출물 있음 */, busy }`. `POST /prove` 몸 `{ jwt, salt, ephHi, ephLo, maxEpoch, randomness }`(수는 10진 글자열) → JWKS(`MODE3_ZKLOGIN_JWKS_URL`, 기본 Google 의 것)에서 토큰 헤더의 `kid` 로 modulus 를 찾고(`zklogin_wrong_key` 400) → `buildZkLoginInput`(그 사유 그대로 400) → `snarkjs.groth16.fullProve` → `{ ok: true, proof, publicSignals, timings: { witnessMs, proveMs, totalMs } }`. 한 번에 하나(`429 zklogin_prover_busy`). 받은 값을 저장하지 않고 **어떤 로그에도 토큰·salt·난수를 찍지 않는다**(사유와 걸린 시간만).
  - `scripts/demo_split_start.sh`(래퍼 방식일 때): ① 서비스에 `MODE3_RP_GOOGLE_REDIRECT_URI=https://127.0.0.1:$USER_PORT/google-relay` 를 준다(지금은 passkey-web 만) ② `build/zklogin/zklogin_like_final.zkey` 가 있으면 증명 서버를 띄우고(감사자 프로세스와 같은 방식 — pid 파일, `stop` 이 내린다) 지갑 서버에 `MODE3_ZKLOGIN_PROVER_URL` 을 준다; 없으면 "zkLogin 증명 자료 없음 — 건너뜀" 한 줄 ③ `FILES` 에 `build/zklogin/zklogin_like_vkey.json`·`zklogin_like_info.json`(있을 때만) ④ 두 서비스의 Google ID 가 같으면 두 서비스에 `MODE3_RP_ZKLOGIN_SHARED_ID=1` ⑤ `node scripts/build_zklogin_app.mjs` 가 있으면 번들 빌드 뒤에 부른다(Task 5 가 그 파일을 만든다 — 없으면 건너뛴다). Google ID 값은 출력하지 않는다. 머리말 주석의 사용법에 한 줄.

- [ ] **Step 1: 실패하는 테스트** — `tests/test_mode3_zklogin_prover.mjs`(zkey 없으면 `BLOCKED:`): 증명 서버를 빈 포트에 띄우고(대역 JWKS) → `/health` · 맞는 요청 → 증명이 검증 키로 검증되고 공개 값이 lib 계산과 같다 · 그 요청이 도는 동안 두 번째 요청 → `429` · 긴 토큰 → `400 zklogin_token_too_long` · 모르는 `kid` → `400 zklogin_wrong_key` · 증명 서버의 표준 출력·오류에 토큰의 서명 조각·salt 글자열이 없다. 지갑 서버 경로(같은 테스트 또는 기존 지갑 서버 단위 테스트): 두 자료 이름에 허용 오리진이면 CORS 헤더, 아닌 오리진이면 없음, `pi_cred` 자료의 헤더는 그대로, `/zklogin/prove` 는 설정 없을 때 `503 zklogin_prover_unavailable`·설정 있으면 증명 서버의 응답 그대로·`OPTIONS` 204.
- [ ] **Step 2~4: 실패 확인 → 구현 → 통과.** 시작 스크립트는 `bash -n` 과, 바꾼 줄을 감싼 작은 확인(래퍼 방식 환경에서 서비스의 role.env 로 가는 줄에 돌아올 주소가 들어가는지 — 스크립트를 실제로 돌리지 않고 함수만 뽑아 확인하거나, 기존에 그런 테스트가 있으면 거기에 더한다).
- [ ] **Step 5: 커밋.**

### Task 5: 서비스 화면 — "로그인" 두 갈래, zkLogin 흐름, 결과 카드, 화면 테스트, 시연 문서

**Files:**
- Create: `mode3/common/zklogin_page.js`(번들 소스), `mode3/common/zklogin_worker.js`(증명 워커), `scripts/build_zklogin_app.mjs`, `tests/test_mode3_zklogin_browser.mjs`
- Modify: `mode3/rp.html`, `mode3/common/strings.js`, `mode3/common/rp.css`(카드), `.gitignore`(`mode3/common/dist/`), `scripts/run_tests.sh`(`ZKLOGIN`), 로그인을 누르는 기존 화면 테스트와 도우미(`tests/test_mode3_user_wrapper_browser.mjs`·`tests/helpers/mode3_flow.mjs` 등 — `#loginBtn` 을 누르는 곳), `docs/MODE3_DEMO_SCRIPT.md`

**Interfaces:**
- Consumes: Task 1·2 lib, Task 3 의 `rp_info.zklogin`·`/api/rp/zklogin/keys`·`/verify`, Task 4 의 자료·`/zklogin/prove`.
- Produces: `window.ZkLogin = { begin(info), resume(frag, info), proveInBrowser(ctx, onProgress), proveOnServer(ctx), … }` 는 구현자가 정한다 — 화면 밖에서 쓰는 곳이 없다.

**동작**(스펙 §5 — 그대로):
1. 맨 위·로그인 카드의 버튼 글자는 "로그인". 래퍼 방식에서 누르면 **이미 있는 로그인 선택 창**이 열리고 두 버튼만 보인다: "zkIdP 로 로그인"(지금 동작 그대로)·"zkLogin 으로 로그인", 각 아래 한 줄 설명("Google 은 zkIdP 만 봅니다. 서비스는 누구인지 모릅니다." / "비교용 — Google 이 이 서비스를 봅니다. 증명이 오래 걸립니다."). zkLogin 이 꺼져 있으면 그 버튼은 잠기고 이유 한 줄(`rp_info.zklogin.reason` 별).
2. zkLogin 시작: 임시 키 쌍(Ed25519, `@noble/curves`)·난수·`maxEpoch = currentEpoch()+2`·nonce → `sessionStorage['rp.zkloginPending'] = { state, ephPub, randomness, maxEpoch, at }`(10분) → Google 로(`client_id`·`response_type=id_token`·`scope=openid`·`redirect_uri`·`nonce`·`state` — **`prompt` 없음**). state 는 기존 리디렉션 로그인과 같은 틀(`<이 오리진 base64url>.<난수>`)이라 중계 화면이 그대로 돌려보낸다.
3. 귀환(`#google_back=1…`): 조각을 지우고, state 가 `rp.zkloginPending` 의 것이면 zkLogin 흐름으로, 아니면 기존 흐름으로. 토큰은 **서버에 내지 않는다**. 오류로 돌아오면 한 줄 안내. 대기 표시는 한 번 쓰고 지운다(새로 고쳐도 다시 돌지 않는다).
4. 증명(브라우저): `/api/rp/zklogin/keys` 에서 토큰 `kid` 의 n → `buildZkLoginInput`(실패 사유는 증명 전에 화면에) → 워커가 지갑 서버에서 wasm·zkey 를 받아(진행: 받은 MB) `fullProve`. **워커 수는 4**: 워커 안에서 snarkjs 를 들이기 전에 `navigator.hardwareConcurrency` 를 `Math.min(4, 원래 값)` 으로 덮는다(실험 `drive.mjs` 가 쓴 방식 — 워커에서 되는지 확인하고, 안 되면 되는 방법을 찾아 보고서에 적는다). 진행 줄: "Google 에서 돌아왔습니다 → 증명 자료를 받는 중(n MB) → 증명을 만드는 중(n초 경과) → 서비스가 확인하는 중".
5. 서비스 확인(`/api/rp/zklogin/verify`) → 결과 카드 "zkLogin 으로 로그인됨"(스펙 §5 의 다섯 묶음 — `zk_addr`+복사 · "Google 이 본 것"(서비스 이름·클라이언트 ID 앞 8자…·대조 한 줄·`sharedClientId` 면 덧붙임) · 걸린 시간 넷 + "이 브라우저의 마지막 zkIdP 로그인 증명: n초"(zkIdP 로그인이 성공할 때 `localStorage['rp.lastZkidpProveMs']` 에 남긴다; 없으면 그 문장) + 제약 수 둘 · 접힌 "자세히"의 조건 문장(재구현 · 같은 증명기(snarkjs)·같은 브라우저로 잰 값 · 실제 zkLogin 은 증명 서버(전용 증명기)로 몇 초 — 대신 토큰과 salt 를 보낸다 · 회로 구성 차이 · 토큰 길이 n/최대 · 주소는 Sui SDK 의 시험 벡터와 같은 값을 내는 식 · 임시 키로 서명하지 않음·salt 서비스 없음) · "증명 서버로 만들기"·"닫기").
6. "증명 서버로 만들기": 확인 없이 바로 `POST <assetsOrigin>/zklogin/prove` — 카드에 "토큰과 salt 를 증명 서버에 보냈습니다" 와 그 시간(서버가 잰 증명 시간, 오간 시간). 같은 토큰을 다시 쓴다(메모리에만 — 새로 고치면 사라진다).
7. 브라우저 증명이 실패하면(메모리·워커 오류·자료 없음) 사유 한 줄과 "증명 서버로 만들기" 권유. salt 는 `localStorage['rp.zkloginSalt']`(없으면 `generateSalt()`).
8. zkLogin 은 서비스 세션을 만들지 않는다: 내 자산·출금 칸은 그대로 숨겨져 있고, 카드는 새로 고치면 사라진다. 진행 중에는 두 로그인 버튼이 잠긴다.

- [ ] **Step 1: 실패하는 테스트** — `tests/test_mode3_zklogin_browser.mjs`(Chrome·zkey 없으면 `BLOCKED:`; 기존 래퍼 화면 테스트의 격리 스택 도우미 + 대역 Google 을 서비스의 Google 로): ① "로그인" → 두 버튼과 설명 ② zkLogin → 대역 Google → 귀환 → 진행 줄 → 카드: `zk_addr` 가 lib 계산과 같다(테스트가 같은 salt·sub·aud 로 계산), "Google 이 본 것" 에 서비스 이름과 ID 앞 8자, 시간 줄 넷, "아직 zkIdP 로 로그인한 적이 없습니다", 조건 문장 셋 ③ 새로 고침 → 카드 없음·다시 돌지 않음·세션 없음(`/api/rp/me`) ④ 같은 브라우저 두 번째 zkLogin → 같은 `zk_addr` ⑤ "증명 서버로 만들기" → "보냈습니다" 문장과 시간 ⑥ zkIdP 로 로그인(기존 흐름) 뒤 zkLogin 카드의 "마지막 zkIdP 로그인 증명" 에 숫자 ⑦ Google 이 `error=access_denied` 로 돌려보냄 → 한 줄 안내 ⑧ 긴 토큰(대역이 긴 클레임을 넣게) → 증명 전에 길이 안내 ⑨ zkLogin 꺼진 서비스(Google ID 없음) → 잠긴 버튼과 이유 ⑩ 증명 자료 경로가 404 → 실패 안내와 증명 서버 권유. 화면 캡처는 기존 `shot()` 으로(`MODE3_SHOT_DIR`).
- [ ] **Step 2: 실패 확인.**
- [ ] **Step 3: 구현.** 기존 화면 테스트의 로그인 시작은 "로그인" → "zkIdP 로 로그인" 두 번 누르기로 바꾼다(도우미 한 곳에서).
- [ ] **Step 4: 통과 확인** — 새 화면 테스트, `tests/test_mode3_user_wrapper_browser.mjs` 전체(약 14분 — 백그라운드 + 멈춤 감시), `bash scripts/run_tests.sh unit`, 인라인 스크립트 문법 확인.
- [ ] **Step 5: 시연 문서** — `docs/MODE3_DEMO_SCRIPT.md` 에 "zkLogin 과 나란히" 장면(누르는 순서, 말할 것 둘, 조건 문장, 서비스별 Google ID·증명 자료가 필요하다는 준비물). **커밋.**
