// zklogin_like 회로(스펙 2026-12-10 zklogin-comparison-login §3·§9)의 witness — 양성·음성·길이 경계·공개 값 순서. (zklogin 그룹)
//   bash scripts/build_zklogin_circuit.sh compile   # 먼저(build/zklogin/ 의 r1cs·sym·wasm·info)
//   node tests/test_zklogin_like_witness.mjs
// 증명 키는 만들지 않는다 — witness 를 wasm 으로 계산하고(=== 제약은 계산 중에 확인된다) 양성은 r1cs 로 다시 확인한다(snarkjs wtns check).
// 음성은 wasm 이 던지거나, 던지지 않으면 r1cs 확인이 실패해야 통과로 본다.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import * as snarkjs from 'snarkjs';
import {
  ZK_PUB_INDEX, ZKLOGIN_CIRCUIT, ZK_MAX, buildZkLoginInput, genAddressSeed, hashAsciiStrToField, ephPublicKeyParts, modulusField, modulusToLimbs,
  computeNonce, currentEpoch, generateRandomness, generateSalt, zkAddressFromSeed,
} from '../lib/mode3_zklogin.js';
import { makeIssuer, googleLikePayload, fakeGoogleClientId } from './helpers/zklogin_token.mjs';

const ROOT_DIR = fileURLToPath(new URL('..', import.meta.url));
const OUT_DIR = path.join(ROOT_DIR, 'build', 'zklogin');
const NAME = 'zklogin_like';
const WASM = path.join(OUT_DIR, `${NAME}_js`, `${NAME}.wasm`);
const R1CS = path.join(OUT_DIR, `${NAME}.r1cs`);
const SYM = path.join(OUT_DIR, `${NAME}.sym`);
const INFO = path.join(OUT_DIR, `${NAME}_info.json`);
for (const f of [WASM, R1CS, SYM, INFO]) {
  if (!fs.existsSync(f)) { console.error(`BLOCKED: ${path.relative(ROOT_DIR, f)} 가 없다 — bash scripts/build_zklogin_circuit.sh compile`); process.exit(1); }
}

let calc = null;
async function calculator() {
  if (!calc) {
    const jsDir = path.join(OUT_DIR, `${NAME}_js`), cjs = path.join(jsDir, 'witness_calculator.cjs');
    if (!fs.existsSync(cjs)) fs.copyFileSync(path.join(jsDir, 'witness_calculator.js'), cjs);
    calc = await (await import(cjs)).default(fs.readFileSync(WASM));
  }
  return calc;
}
const quiet = { info() {}, warn() {}, error() {}, debug() {} };
const WTNS = path.join(OUT_DIR, 'witness_test.wtns');
async function r1csHolds(input) {
  const c = await calculator();
  fs.writeFileSync(WTNS, await c.calculateWTNSBin(input, false));
  try { return await snarkjs.wtns.check(R1CS, WTNS, quiet); } finally { fs.rmSync(WTNS, { force: true }); }
}
async function witness(input) { return (await calculator()).calculateWitness(input, true); }
async function mustReject(input) {
  let w = null;
  try { w = await witness(input); } catch { return; }
  assert.ok(w);
  assert.equal(await r1csHolds(input), false, 'wasm 이 던지지 않았고 r1cs 도 만족한다');
}

let failed = 0;
async function t(name, fn) { try { await fn(); console.log(`ok   ${name}`); } catch (e) { failed++; console.error(`FAIL ${name}\n     ${e.stack ?? e.message}`); } }
const clone = (o) => JSON.parse(JSON.stringify(o));

// 맞는 토큰 하나 — 대역 발급자, Google 모양 본문, 클라이언트 ID 72자
const issuer = makeIssuer();
const eph = ephPublicKeyParts(new Uint8Array(randomBytes(32)));
const maxEpoch = currentEpoch() + 2;
const randomness = generateRandomness();
const nonce = await computeNonce({ ephHi: eph.hi, ephLo: eph.lo, maxEpoch, randomness });
const aud = fakeGoogleClientId();
const sub = '1' + Array.from(randomBytes(20), (b) => String(b % 10)).join('');
const salt = generateSalt();
const ctx = { modulus: issuer.n, salt, ephHi: eph.hi, ephLo: eph.lo, maxEpoch, randomness };
const jwt = issuer.sign(undefined, googleLikePayload({ sub, aud, nonce }));
const good = await buildZkLoginInput({ jwt, ...ctx });

async function expectedPublic({ sub: s, aud: a, iss, salt: sl, modulus }) {
  const out = [];
  out[ZK_PUB_INDEX.ADDR_SEED] = await genAddressSeed(sl, 'sub', s, a);
  out[ZK_PUB_INDEX.ISS_F] = await hashAsciiStrToField(iss, ZK_MAX.iss);
  out[ZK_PUB_INDEX.AUD_F] = await hashAsciiStrToField(a, ZK_MAX.aud);
  out[ZK_PUB_INDEX.EPH_HI] = eph.hi;
  out[ZK_PUB_INDEX.EPH_LO] = eph.lo;
  out[ZK_PUB_INDEX.MAX_EPOCH] = BigInt(maxEpoch);
  out[ZK_PUB_INDEX.MODULUS_F] = await modulusField(modulusToLimbs(modulus));
  return out;
}
const pubOf = (w) => Array.from(w.slice(1, 1 + ZK_PUB_INDEX.COUNT));

await t('산출물: info 의 maxBlocks·maxBytes 가 lib 의 ZKLOGIN_CIRCUIT 와 같고, 제약 수가 1,027,000 이하', async () => {
  const info = JSON.parse(fs.readFileSync(INFO, 'utf8'));
  assert.equal(info.maxBlocks, ZKLOGIN_CIRCUIT.maxBlocks); assert.equal(info.maxBytes, ZKLOGIN_CIRCUIT.maxBytes);
  assert.equal(info.maxBytes, info.maxBlocks * 64 - 9);
  assert.ok(Number.isInteger(info.constraints) && info.constraints > 900_000 && info.constraints <= 1_027_000, `${info.constraints}`);
  console.log(`     제약 ${info.constraints.toLocaleString()}개 · MAXB ${info.maxBlocks} · 서명 대상 최대 ${info.maxBytes}바이트 · pi_cred ${info.piCredConstraints ?? '없음'}`);
});

await t('공개 값 순서: .sym 의 신호 1..7 이 ZK_PUB_INDEX 순서(addr_seed·iss_F·aud_F·eph_hi·eph_lo·max_epoch·modulus_F)', async () => {
  const want = { ADDR_SEED: 'addr_seed', ISS_F: 'iss_F', AUD_F: 'aud_F', EPH_HI: 'eph_hi', EPH_LO: 'eph_lo', MAX_EPOCH: 'max_epoch', MODULUS_F: 'modulus_F' };
  const byWire = new Map();
  for (const line of fs.readFileSync(SYM, 'utf8').split('\n')) {
    const [, wire, , name] = line.split(',');
    if (name && /^main\.[A-Za-z_]+$/.test(name) && Number(wire) >= 1 && Number(wire) <= ZK_PUB_INDEX.COUNT) byWire.set(Number(wire), name.slice(5));
  }
  for (const [k, n] of Object.entries(want)) assert.equal(byWire.get(ZK_PUB_INDEX[k] + 1), n, k);
});

await t(`양성: Google 모양 토큰(서명 대상 ${good.meta.msgBytes}바이트·${good.meta.nBlocks}블록, aud ${aud.length}자) — witness·r1cs 확인, 공개 값 7개가 lib 계산과 같다`, async () => {
  assert.equal(aud.length, 72);
  const w = await witness(good.input);
  assert.deepEqual(pubOf(w), await expectedPublic({ sub, aud, iss: 'https://accounts.google.com', salt, modulus: issuer.n }));
  assert.equal(await r1csHolds(good.input), true);
});

await t('양성: Sui SDK 벡터의 클레임(sub·aud test·iss oauth.sui.io·salt)을 대역 발급자로 서명 → addr_seed 로 만든 주소 = 0x22cebcf6…37d6', async () => {
  const payload = JSON.stringify({ sub: '8c2d7d66-87af-41fa-b6fc-63e8bb71fab4', aud: 'test', nbf: 1697465445, iss: 'https://oauth.sui.io', exp: 1697551845, nonce });
  const sui = await buildZkLoginInput({ jwt: issuer.sign({ kid: 'sui-key-id', typ: 'JWT', alg: 'RS256' }, payload), ...ctx, salt: '248191903847969014646285995941615069143' });
  const w = await witness(sui.input);
  assert.equal(zkAddressFromSeed(w[1 + ZK_PUB_INDEX.ADDR_SEED], 'https://oauth.sui.io'), '0x22cebcf68a9d75d508d50d553dd6bae378ef51177a3a6325b749e57e3ba237d6');
  assert.equal(w[1 + ZK_PUB_INDEX.ISS_F], await hashAsciiStrToField('https://oauth.sui.io', ZK_MAX.iss));
});

const other = makeIssuer();
const cases = [
  ['서명 한 비트 바꿈', (i) => { i.signature[0] = (BigInt(i.signature[0]) ^ 1n).toString(); }],
  ['본문 한 글자 바꿈(서명 그대로)', (i) => { const p = i.payload_start + 10; i.padded[p] = i.padded[p] === 65 ? 66 : 65; }],
  ['다른 발급자의 modulus(modulus_F 도 그 키의 것)', async (i) => { const l = modulusToLimbs(other.n); i.modulus = l.map(String); i.modulus_F = (await modulusField(l)).toString(); }],
  ['modulus 조각은 그대로, modulus_F 만 다른 발급자의 것', async (i) => { i.modulus_F = (await modulusField(modulusToLimbs(other.n))).toString(); }],
  ['randomness + 1', (i) => { i.randomness = (BigInt(i.randomness) + 1n).toString(); }],
  ['max_epoch + 1', (i) => { i.max_epoch = (BigInt(i.max_epoch) + 1n).toString(); }],
  ['eph_lo + 1', (i) => { i.eph_lo = (BigInt(i.eph_lo) + 1n).toString(); }],
  ['eph_hi + 1', (i) => { i.eph_hi = (BigInt(i.eph_hi) + 1n).toString(); }],
  ['msg_len 을 1 줄임', (i) => { i.msg_len -= 1; }],
  ['msg_len 을 1 늘림', (i) => { i.msg_len += 1; }],
  ['n_blocks 를 1 늘림', (i) => { i.n_blocks += 1; }],
  ['payload_start 를 헤더 안으로', (i) => { i.payload_start = 10; }],
  ['payload_start 를 본문 안으로(4글자 뒤)', (i) => { i.payload_start += 4; }],
  ['패딩 뒤 쓰레기 바이트(마지막 블록 뒤)', (i) => { i.padded[i.padded.length - 1] = 1; }],
  ['패딩 뒤 쓰레기 바이트(0x80 과 길이 사이)', (i) => { i.padded[i.msg_len + 1] = 1; }],
  ['0x80 을 0x81 로', (i) => { i.padded[i.msg_len] = 0x81; }],
  ['sub 자리를 aud 의 자리로', (i) => { i.sub_off = i.aud_off; }],
  ['nonce 자리를 1 옮김', (i) => { i.nonce_off += 1; }],
];
for (const [name, mutate] of cases) {
  await t(`음성: ${name}`, async () => { const i = clone(good.input); await mutate(i); await mustReject(i); });
}

await t('음성: salt·sub 를 바꾸면 addr_seed 가 달라진다(공개 값으로 드러난다)', async () => {
  const w0 = await witness(good.input);
  const w1 = await witness({ ...good.input, salt: (BigInt(good.input.salt) + 1n).toString() });
  assert.notEqual(w1[1 + ZK_PUB_INDEX.ADDR_SEED], w0[1 + ZK_PUB_INDEX.ADDR_SEED]);
  assert.equal(w1[1 + ZK_PUB_INDEX.AUD_F], w0[1 + ZK_PUB_INDEX.AUD_F]);
});

await t('음성: sub 자리를 다른 값 안의 가짜 무늬로 — 값 안의 따옴표는 JSON 이 \\" 로 바꿔 무늬가 되지 못한다', async () => {
  // 가짜 무늬는 검사하지 않는 클레임(name)에 넣는다 — nonce 에 넣으면 nonce 식에서 먼저 걸려 이 검사를 보지 못한다
  const payload = googleLikePayload({ sub, aud, nonce, extra: { name: 'x","sub":"attacker' } });
  const tok = await buildZkLoginInput({ jwt: issuer.sign(undefined, payload), ...ctx });
  const fakeAt = payload.indexOf(',\\"sub\\":\\"attacker');
  assert.equal(payload[fakeAt], ',', '가짜 무늬를 찾지 못했다');
  const w = await witness(tok.input);
  assert.deepEqual(pubOf(w).slice(0, 3), (await expectedPublic({ sub, aud, iss: 'https://accounts.google.com', salt, modulus: issuer.n })).slice(0, 3), '진짜 sub 로는 통과해야 한다');
  for (const off of [fakeAt, fakeAt + 1, fakeAt - 1]) await mustReject({ ...tok.input, sub_off: off });
});

await t('양성: sub 앞에 한글 name 클레임(UTF-8 여러 바이트)이 있어도 클레임 자리가 바이트 기준이라 witness·r1cs 가 성립한다(리뷰 M1)', async () => {
  const payload = JSON.stringify({ iss: 'https://accounts.google.com', name: '홍길동', azp: aud, aud, sub, nonce, iat: 1765350000, exp: 1765353600 });
  const tok = await buildZkLoginInput({ jwt: issuer.sign(undefined, payload), ...ctx });
  const w = await witness(tok.input);
  assert.deepEqual(pubOf(w), await expectedPublic({ sub, aud, iss: 'https://accounts.google.com', salt, modulus: issuer.n }));
  assert.equal(await r1csHolds(tok.input), true);
});

// 서명 대상이 정확히 target 바이트인 토큰: kid 길이와 jti 길이를 골라 맞춘다
function tokenOfLength(target) {
  const b64len = (n) => Math.ceil((n * 4) / 3);
  for (let kidLen = 30; kidLen <= 45; kidLen++) {
    const header = { alg: 'RS256', kid: 'k'.repeat(kidLen), typ: 'JWT' };
    const hLen = b64len(JSON.stringify(header).length);
    for (let jtiLen = 0; jtiLen <= 800; jtiLen++) {
      const payload = googleLikePayload({ sub, aud, nonce, jti: 'j'.repeat(jtiLen) });
      const total = hLen + 1 + b64len(payload.length);
      if (total === target) return issuer.sign(header, payload);
      if (total > target) break;
    }
  }
  throw new Error(`길이 ${target} 의 토큰을 만들지 못했다`);
}
await t(`경계: 서명 대상이 정확히 maxBytes(${ZKLOGIN_CIRCUIT.maxBytes})인 토큰은 통과`, async () => {
  const tok = await buildZkLoginInput({ jwt: tokenOfLength(ZKLOGIN_CIRCUIT.maxBytes), ...ctx });
  assert.equal(tok.meta.msgBytes, ZKLOGIN_CIRCUIT.maxBytes); assert.equal(tok.meta.nBlocks, ZKLOGIN_CIRCUIT.maxBlocks);
  const w = await witness(tok.input);
  assert.deepEqual(pubOf(w), await expectedPublic({ sub, aud, iss: 'https://accounts.google.com', salt, modulus: issuer.n }));
  assert.equal(await r1csHolds(tok.input), true);
});
await t('경계: maxBytes + 1 은 buildZkLoginInput 이 zklogin_token_too_long', async () => {
  await assert.rejects(() => buildZkLoginInput({ jwt: tokenOfLength(ZKLOGIN_CIRCUIT.maxBytes + 1), ...ctx }),
    (e) => e.reason === 'zklogin_token_too_long' && e.msgBytes === ZKLOGIN_CIRCUIT.maxBytes + 1 && e.maxBytes === ZKLOGIN_CIRCUIT.maxBytes);
});
await t('경계: 0x80 이 블록의 55번째 자리(길이 칸 바로 앞)에 오는 길이와 그 하나 뒤(블록이 하나 는다)', async () => {
  for (const target of [64 * 9 - 9, 64 * 9 - 8]) {
    const tok = await buildZkLoginInput({ jwt: tokenOfLength(target), ...ctx });
    assert.equal(tok.meta.nBlocks, target === 64 * 9 - 9 ? 9 : 10);
    await witness(tok.input);
  }
});

if (failed) console.error(`\n${failed} FAIL`);
else console.log('\n모두 통과');
// snarkjs 의 곡선 워커(wtns check)가 남아 프로세스가 끝나지 않는다 — 다른 witness 테스트처럼 명시적으로 끝낸다
process.exit(failed ? 1 : 0);
