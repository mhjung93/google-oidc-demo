// lib/mode3_zklogin.js — zkLogin 비교 로그인의 회로 밖 계산(스펙 2026-12-10 zklogin-comparison-login §2·§9). 체인·회로 없이 돈다. (unit)
//   node tests/test_mode3_zklogin_lib.mjs
// 기대값은 Sui TypeScript SDK 의 단위 테스트(packages/sui/test/unit/zklogin/address.test.ts·poseidon.test.ts)의 벡터다.
import assert from 'node:assert/strict';
import {
  ZK_MAX, NONCE_LENGTH, ZKLOGIN_FLAG, ED25519_FLAG, ZK_PUB_INDEX,
  poseidonHash, hashAsciiStrToField, genAddressSeed, normalizeIssuer, zkAddressFromSeed, ephPublicKeyParts,
  generateRandomness, generateSalt, computeNonce, currentEpoch, modulusToLimbs, modulusField,
  ZKLOGIN_CIRCUIT, buildZkLoginInput,
} from '../lib/mode3_zklogin.js';
import fs from 'node:fs';
import { randomBytes } from 'node:crypto';
import { makeIssuer, googleLikePayload, fakeGoogleClientId } from './helpers/zklogin_token.mjs';

let fails = 0; async function t(n, f) { try { await f(); console.log('ok   -', n); } catch (e) { fails++; console.log('FAIL -', n, '\n      ', e.stack ?? e.message); } }
const FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const range = (n, from = 1) => Array.from({ length: n }, (_, i) => BigInt(i + from));

await t('상수: 최대 길이·nonce 길이·방식 표시·공개 값 색인', async () => {
  assert.deepEqual(ZK_MAX, { name: 32, sub: 115, aud: 145, iss: 62 });
  assert.equal(NONCE_LENGTH, 27); assert.equal(ZKLOGIN_FLAG, 0x05); assert.equal(ED25519_FLAG, 0x00);
  assert.deepEqual(ZK_PUB_INDEX, { ADDR_SEED: 0, ISS_F: 1, AUD_F: 2, EPH_HI: 3, EPH_LO: 4, MAX_EPOCH: 5, MODULUS_F: 6, COUNT: 7 });
});

await t('poseidonHash: Sui SDK 벡터([1]·[1,2]·[0]·1..15)', async () => {
  assert.equal(await poseidonHash([1n]), 18586133768512220936620570745912940619677854269274689475585506675881198879027n);
  assert.equal(await poseidonHash([1n, 2n]), 7853200120776062878684798364095072458815029376092732009249414926327459813530n);
  assert.equal(await poseidonHash([0n]), 19014214495641488759237505126948346942972912379615652741039992445865937985820n);
  assert.equal(await poseidonHash(range(15)), 4203130618016961831408770638653325366880478848856764494148034853759773445968n);
  // 숫자·10진 글자열로 줘도 같다
  assert.equal(await poseidonHash([1, '2']), 7853200120776062878684798364095072458815029376092732009249414926327459813530n);
});

await t('poseidonHash: 17~64개는 16개씩 묶어 Poseidon 한 뒤 다시 Poseidon', async () => {
  for (const n of [17, 32, 33, 64]) {
    const xs = range(n, 7);
    const chunks = [];
    for (let i = 0; i < n; i += 16) chunks.push(await poseidonHash(xs.slice(i, i + 16)));
    assert.equal(await poseidonHash(xs), await poseidonHash(chunks), `길이 ${n}`);
  }
});

await t('poseidonHash: 0개·65개·음수·필드 크기 이상은 던진다', async () => {
  await assert.rejects(() => poseidonHash([]));
  await assert.rejects(() => poseidonHash(range(65)));
  await assert.rejects(() => poseidonHash([-1n]));
  await assert.rejects(() => poseidonHash([FIELD]));
  await assert.rejects(() => poseidonHash([FIELD + 5n]));
  assert.equal(typeof await poseidonHash([FIELD - 1n]), 'bigint');
});

await t('zkAddressFromSeed: Sui SDK 벡터(legacy 두 개 — 둘째는 씨앗의 앞 바이트가 0)', async () => {
  assert.equal(zkAddressFromSeed(13322897930163218532266430409510394316985274769125667290600321564259466511711n, 'https://accounts.google.com', { legacy: true }),
    '0xf7badc2b245c7f74d7509a4aa357ecf80a29e7713fb4c44b0e7541ec43885ee1');
  const s2 = 380704556853533152350240698167704405529973457670972223618755249929828551006n;
  assert.equal(zkAddressFromSeed(s2, 'https://accounts.google.com', { legacy: true }), '0xbd8b8ed42d90aebc71518385d8a899af14cef8b5a171c380434dd6f5bbfe7bf3');
  assert.notEqual(zkAddressFromSeed(s2, 'https://accounts.google.com'), zkAddressFromSeed(s2, 'https://accounts.google.com', { legacy: true }));
  assert.match(zkAddressFromSeed(0n, 'https://accounts.google.com', { legacy: true }), /^0x[0-9a-f]{64}$/);
});

await t('끝에서 끝: genAddressSeed → zkAddressFromSeed = Sui SDK jwtToAddress 벡터', async () => {
  const seed = await genAddressSeed('248191903847969014646285995941615069143', 'sub', '8c2d7d66-87af-41fa-b6fc-63e8bb71fab4', 'test');
  assert.equal(zkAddressFromSeed(seed, 'https://oauth.sui.io'), '0x22cebcf68a9d75d508d50d553dd6bae378ef51177a3a6325b749e57e3ba237d6');
  assert.equal(await genAddressSeed(248191903847969014646285995941615069143n, 'sub', '8c2d7d66-87af-41fa-b6fc-63e8bb71fab4', 'test'), seed);
});

await t('normalizeIssuer: accounts.google.com 은 https 를 붙인 것과 같은 주소', async () => {
  assert.equal(normalizeIssuer('accounts.google.com'), 'https://accounts.google.com');
  assert.equal(normalizeIssuer('https://accounts.google.com'), 'https://accounts.google.com');
  assert.equal(normalizeIssuer('https://oauth.sui.io'), 'https://oauth.sui.io');
  const s = 12345678901234567890n;
  assert.equal(zkAddressFromSeed(s, 'accounts.google.com'), zkAddressFromSeed(s, 'https://accounts.google.com'));
});

await t('genAddressSeed·hashAsciiStrToField: 이스케이프·제어 글자·너무 긴 값은 던진다', async () => {
  for (const v of ['abc\\', 'a"b', 'a\x01b']) await assert.rejects(() => genAddressSeed(1n, 'sub', v, 'aud'), `값 ${JSON.stringify(v)}`);
  await assert.rejects(() => genAddressSeed(1n, 'sub', 'x', 'a"ud'));
  await assert.rejects(() => hashAsciiStrToField('x'.repeat(116), 115));
  assert.equal(typeof await hashAsciiStrToField('x'.repeat(115), 115), 'bigint');
  // 뒤를 \0 으로 채운다 — 같은 글자열은 최대 길이가 다르면 다른 값
  assert.notEqual(await hashAsciiStrToField('sub', 32), await hashAsciiStrToField('sub', 33));
});

await t('hashAsciiStrToField: 끝에서부터 31바이트 묶음(맨 앞이 짧다)을 빅엔디언으로 읽어 Poseidon', async () => {
  // 'ab' 를 32 로 채우면 묶음 2개: [ 'a' ], [ 'b' + \0 × 30 ]
  const want = await poseidonHash([0x61n, 0x62n << (8n * 30n)]);
  assert.equal(await hashAsciiStrToField('ab', 32), want);
});

await t('computeNonce: 27자 base64url, 같은 입력이면 같고 maxEpoch 를 올리면 다르다', async () => {
  const eph = ephPublicKeyParts(new Uint8Array(32).fill(7));
  const base = { ephHi: eph.hi, ephLo: eph.lo, maxEpoch: 20430, randomness: 123456789n };
  const n1 = await computeNonce(base);
  assert.equal(n1.length, 27); assert.match(n1, /^[A-Za-z0-9_-]{27}$/);
  assert.equal(await computeNonce(base), n1);
  assert.notEqual(await computeNonce({ ...base, maxEpoch: 20431 }), n1);
  assert.notEqual(await computeNonce({ ...base, randomness: 123456790n }), n1);
  // 아래 160비트를 빅엔디언 20바이트로 — 해독하면 Poseidon 값의 아래 160비트
  const h = await poseidonHash([base.ephHi, base.ephLo, BigInt(base.maxEpoch), base.randomness]);
  const back = BigInt('0x' + Buffer.from(n1, 'base64url').toString('hex'));
  assert.equal(back, h & ((1n << 160n) - 1n));
});

await t('ephPublicKeyParts: 0x00 ‖ 공개키 33바이트를 2^128 로 나눈 몫·나머지', async () => {
  const { hi, lo } = ephPublicKeyParts(new Uint8Array(32).fill(0xff));
  assert.equal(hi, (1n << 128n) - 1n); assert.equal(lo, (1n << 128n) - 1n);
  const p = new Uint8Array(32); p[0] = 1;
  assert.deepEqual(ephPublicKeyParts(p), { hi: 1n << 120n, lo: 0n });
  assert.throws(() => ephPublicKeyParts(new Uint8Array(31)));
});

await t('generateRandomness·generateSalt: 16바이트 안의 값, 매번 다르다', async () => {
  for (const g of [generateRandomness, generateSalt]) {
    const a = g(), b = g();
    assert.equal(typeof a, 'bigint'); assert.ok(a >= 0n && a < (1n << 128n)); assert.notEqual(a, b);
  }
});

await t('modulusToLimbs·modulusField: 64비트 조각 32개(작은 쪽 먼저), 다시 합치면 n', async () => {
  const n = (1n << 2047n) + 0x1234567890abcdefn * 3n + 1n;
  const limbs = modulusToLimbs(n);
  assert.equal(limbs.length, 32);
  assert.equal(limbs[0], (0x1234567890abcdefn * 3n + 1n) & ((1n << 64n) - 1n));
  assert.equal(limbs[31], 1n << 63n);
  assert.equal(limbs.reduceRight((acc, l) => (acc << 64n) + l, 0n), n);
  assert.ok(limbs.every((l) => l >= 0n && l < (1n << 64n)));
  const want = await poseidonHash([await poseidonHash(limbs.slice(0, 16)), await poseidonHash(limbs.slice(16))]);
  assert.equal(await modulusField(limbs), want);
  assert.throws(() => modulusToLimbs(1n << 2048n));
});

await t('currentEpoch: UTC 날짜 번호', async () => {
  assert.equal(currentEpoch(86_400_000 * 20000 + 5), 20000);
  assert.equal(currentEpoch(86_400_000 * 20000 - 1), 19999);
  assert.equal(typeof currentEpoch(), 'number');
});

// ─── 회로 입력 만들기(Task 2) — 회로 산출물 없이 도는 부분 ───
const issuer = makeIssuer();
const eph = ephPublicKeyParts(new Uint8Array(randomBytes(32)));
const ctx = { modulus: issuer.n, salt: generateSalt(), ephHi: eph.hi, ephLo: eph.lo, maxEpoch: currentEpoch() + 2, randomness: generateRandomness() };
const nonce = await computeNonce(ctx);
const aud = fakeGoogleClientId(), sub = '109876543210987654321';
const shapeOf = async (jwt) => { try { await buildZkLoginInput({ jwt, ...ctx }); return 'ok'; } catch (e) { return `${e.reason}:${e.detail ?? ''}`; } };

await t('ZKLOGIN_CIRCUIT: 회로 파일의 component main 과 같은 MAXB, maxBytes = MAXB·64 − 9', async () => {
  const src = fs.readFileSync(new URL('../circuits/zklogin_like.circom', import.meta.url), 'utf8');
  assert.equal(Number(/component main[^=]*=\s*ZkLoginLike\((\d+)\)/.exec(src)?.[1]), ZKLOGIN_CIRCUIT.maxBlocks);
  assert.equal(ZKLOGIN_CIRCUIT.maxBytes, ZKLOGIN_CIRCUIT.maxBlocks * 64 - 9);
  assert.ok([12, 13, 14].includes(ZKLOGIN_CIRCUIT.maxBlocks));
});

await t('buildZkLoginInput: 맞는 토큰 → 패딩·길이·자리·조각·meta', async () => {
  const payload = googleLikePayload({ sub, aud, nonce });
  const jwt = issuer.sign(undefined, payload);
  const { input, meta } = await buildZkLoginInput({ jwt, ...ctx });
  const signing = jwt.split('.').slice(0, 2).join('.');
  assert.equal(meta.msgBytes, signing.length); assert.equal(meta.nBlocks, Math.ceil((signing.length + 9) / 64));
  assert.deepEqual([meta.iss, meta.aud, meta.sub, meta.kid], ['https://accounts.google.com', aud, sub, issuer.kid]);
  assert.equal(input.padded.length, ZKLOGIN_CIRCUIT.maxBlocks * 64);
  assert.equal(String.fromCharCode(...input.padded.slice(0, input.msg_len)), signing);
  assert.equal(input.padded[input.msg_len], 0x80);
  const end = input.n_blocks * 64;
  assert.equal(input.padded[end - 2] * 256 + input.padded[end - 1], signing.length * 8);
  assert.ok(input.padded.slice(end).every((b) => b === 0));
  assert.equal(signing[input.payload_start - 1], '.');
  for (const k of ['sub', 'aud', 'iss', 'nonce']) assert.equal(payload.slice(input[`${k}_off`] + 1, input[`${k}_off`] + 5 + k.length), `"${k}":"`);
  assert.equal(input.modulus_F, (await modulusField(modulusToLimbs(issuer.n))).toString());
  assert.equal(input.signature.length, 32); assert.equal(input.modulus.length, 32);
});

await t('buildZkLoginInput: 모양 거절 — 빈칸 든 JSON, sub 없음, 116자 sub, 이스케이프 든 aud, nonce 26자, ES256', async () => {
  const base = { sub, aud, nonce };
  assert.equal(await shapeOf(issuer.sign(undefined, JSON.stringify(JSON.parse(googleLikePayload(base)), null, 1))), 'zklogin_token_shape:json_spacing');
  const noSub = JSON.parse(googleLikePayload(base)); delete noSub.sub;
  assert.equal(await shapeOf(issuer.sign(undefined, JSON.stringify(noSub))), 'zklogin_token_shape:sub_missing');
  assert.equal(await shapeOf(issuer.sign(undefined, googleLikePayload({ ...base, sub: '1'.repeat(116) }))), 'zklogin_token_shape:sub_too_long');
  assert.equal(await shapeOf(issuer.sign(undefined, googleLikePayload({ ...base, aud: 'a"b' }))), 'zklogin_token_shape:aud_escape');
  assert.equal(await shapeOf(issuer.sign(undefined, googleLikePayload({ ...base, nonce: nonce.slice(1) }))), 'zklogin_token_shape:nonce_length');
  assert.equal(await shapeOf(issuer.sign({ alg: 'ES256', kid: 'x', typ: 'JWT' }, googleLikePayload(base))), 'zklogin_token_shape:alg');
  assert.equal(await shapeOf(issuer.sign(undefined, googleLikePayload({ ...base, aud: ['a', 'b'] }))), 'zklogin_token_shape:aud_not_string');
  assert.equal(await shapeOf(issuer.sign(undefined, googleLikePayload({ ...base, iss: 'https://' + 'x'.repeat(60) }))), 'zklogin_token_shape:iss_too_long');
  assert.equal(await shapeOf('abc.def'), 'zklogin_token_shape:jwt_parts');
  assert.equal(await shapeOf(issuer.sign(undefined, googleLikePayload(base))), 'ok');
});

await t('buildZkLoginInput: 긴 토큰은 zklogin_token_too_long(msgBytes·maxBytes), nonce 가 다르면 zklogin_nonce_mismatch', async () => {
  const jwt = issuer.sign(undefined, googleLikePayload({ sub, aud, nonce, jti: 'j'.repeat(ZKLOGIN_CIRCUIT.maxBytes) }));
  await assert.rejects(() => buildZkLoginInput({ jwt, ...ctx }), (e) => e.reason === 'zklogin_token_too_long' && e.maxBytes === ZKLOGIN_CIRCUIT.maxBytes && e.msgBytes > e.maxBytes);
  const ok = issuer.sign(undefined, googleLikePayload({ sub, aud, nonce }));
  await assert.rejects(() => buildZkLoginInput({ jwt: ok, ...ctx, randomness: ctx.randomness + 1n }), (e) => e.reason === 'zklogin_nonce_mismatch');
  await assert.rejects(() => buildZkLoginInput({ jwt: ok, ...ctx, maxEpoch: ctx.maxEpoch + 1 }), (e) => e.reason === 'zklogin_nonce_mismatch');
});

await t('buildZkLoginInput: 클레임 자리는 해독한 바이트의 자리 — sub 앞에 한글 name 이 있어도 자리의 바이트가 ,"sub":" 이다(리뷰 M1)', async () => {
  const payload = JSON.stringify({ iss: 'https://accounts.google.com', name: '홍길동 Ünïcode', aud, sub, nonce });
  const { input } = await buildZkLoginInput({ jwt: issuer.sign(undefined, payload), ...ctx });
  const bytes = new TextEncoder().encode(payload);
  const at = (off, k) => String.fromCharCode(...bytes.slice(off, off + 5 + k.length));
  for (const k of ['sub', 'aud', 'iss', 'nonce']) assert.equal(at(input[`${k}_off`], k), `${payload[payload.indexOf(`"${k}":"`) - 1]}"${k}":"`, k);
  assert.ok(input.sub_off > payload.indexOf('"sub":"') - 1, 'UTF-16 자리가 아니라 바이트 자리');
});

await t('buildZkLoginInput: 숫자 입력이 정수가 아니거나 필드 밖이면 zklogin_bad_request(detail = 칸 이름), 서명이 전부 0 이면 zklogin_token_shape:signature_zero(리뷰 M3)', async () => {
  const jwt = issuer.sign(undefined, googleLikePayload({ sub, aud, nonce }));
  const F = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
  for (const [field, key, bad] of [['eph_hi', 'ephHi', 'abc'], ['eph_lo', 'ephLo', -1n], ['max_epoch', 'maxEpoch', 1.5], ['randomness', 'randomness', F], ['salt', 'salt', undefined], ['salt', 'salt', '12x']]) {
    await assert.rejects(() => buildZkLoginInput({ jwt, ...ctx, [key]: bad }), (e) => e.reason === 'zklogin_bad_request' && e.detail === field, `${key}=${String(bad)}`);
  }
  const [h, p] = jwt.split('.');
  const zeroSig = `${h}.${p}.${Buffer.alloc(256).toString('base64url')}`;
  assert.equal(await shapeOf(zeroSig), 'zklogin_token_shape:signature_zero');
});

if (fails) { console.log(`\n${fails} FAIL`); process.exit(1); }
console.log('\n모두 통과');
