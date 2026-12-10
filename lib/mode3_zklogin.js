// zkLogin 비교 로그인의 회로 밖 계산 — 스펙 2026-12-10 zklogin-comparison-login §2.
// Sui TypeScript SDK(MystenLabs/ts-sdks packages/sui/src/zklogin/ — poseidon.ts·address-seed.ts·address.ts·nonce.ts)의 식을 그대로 옮겼다.
// SDK 단위 테스트의 시험 벡터(Poseidon·씨앗→주소·jwtToAddress)는 tests/test_mode3_zklogin_lib.mjs 가 대조한다. nonce 는 기대값 벡터가 없어 "같은 식" 까지다.
// 브라우저 번들과 Node 가 같이 쓴다 — fs·Buffer·node:crypto 를 쓰지 않는다(Uint8Array·BigInt·globalThis.crypto 만).
import { buildPoseidon } from 'circomlibjs';
import { blake2b } from '@noble/hashes/blake2b';

/** 클레임 이름·값의 최대 길이(SDK 의 MAX_KEY_CLAIM_NAME_LENGTH·VALUE_LENGTH·MAX_AUD_VALUE_LENGTH). iss 62 는 이 재구현이 정했다. */
export const ZK_MAX = Object.freeze({ name: 32, sub: 115, aud: 145, iss: 62 });
export const NONCE_LENGTH = 27;
/** 주소 해시 앞의 방식 표시(zkLogin)와 임시 공개키 앞의 방식 표시(Ed25519). */
export const ZKLOGIN_FLAG = 0x05;
export const ED25519_FLAG = 0x00;
/** 회로 zklogin_like 의 공개 값 순서(출력 3 → 공개 입력 4). 회로가 이 순서를 따른다. */
export const ZK_PUB_INDEX = Object.freeze({ ADDR_SEED: 0, ISS_F: 1, AUD_F: 2, EPH_HI: 3, EPH_LO: 4, MAX_EPOCH: 5, MODULUS_F: 6, COUNT: 7 });

const FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const POSEIDON_MAX = 16;
const BYTES_PER_FIELD = 31;

let psP = null;
const getPs = () => (psP ??= buildPoseidon());

function toField(v) {
  let x;
  if (typeof v === 'bigint') x = v;
  else if (typeof v === 'number' && Number.isSafeInteger(v)) x = BigInt(v);
  else if (typeof v === 'string' && /^[0-9]+$/.test(v)) x = BigInt(v);
  else throw new Error(`Poseidon 입력이 정수가 아니다: ${typeof v}`);
  if (x < 0n || x >= FIELD) throw new Error('Poseidon 입력이 필드 밖이다');
  return x;
}

/** SDK poseidon.ts 의 poseidonHash: 1~16개는 한 번, 17~64개는 16개씩 묶어 Poseidon 한 값들을 다시 Poseidon. 0개·65개 이상·필드 밖 값은 던진다. */
export async function poseidonHash(inputs) {
  if (!Array.isArray(inputs) || inputs.length === 0 || inputs.length > POSEIDON_MAX * 4) throw new Error(`Poseidon 입력 수가 1~64 가 아니다: ${inputs?.length}`);
  const xs = inputs.map(toField);
  const P = await getPs();
  const once = (arr) => P.F.toObject(P(arr));
  if (xs.length <= POSEIDON_MAX) return once(xs);
  const chunks = [];
  for (let i = 0; i < xs.length; i += POSEIDON_MAX) chunks.push(once(xs.slice(i, i + POSEIDON_MAX)));
  return once(chunks);
}

/** 회로가 받는 글자: 0x20~0x7e, 단 '"'·'\' 제외 — JSON 값에서 이스케이프 없이 나오는 ASCII. */
function checkClaimChars(str, what) {
  if (typeof str !== 'string') throw new Error(`${what} 가 글자열이 아니다`);
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c < 0x20 || c > 0x7e || c === 0x22 || c === 0x5c) throw new Error(`${what} 에 회로가 받지 않는 글자가 있다(코드 ${c})`);
  }
}

/** SDK hashASCIIStrToField: 뒤를 \0 으로 채워 maxSize, 끝에서부터 31바이트 묶음(맨 앞이 짧다)을 빅엔디언 정수로 읽어 poseidonHash. ASCII 만 받는다. */
export async function hashAsciiStrToField(str, maxSize) {
  if (typeof str !== 'string') throw new Error('글자열이 아니다');
  if (str.length > maxSize) throw new Error(`글자열이 최대 길이(${maxSize})보다 길다: ${str.length}`);
  const bytes = new Uint8Array(maxSize);
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c > 0x7f) throw new Error('ASCII 가 아닌 글자가 있다');
    bytes[i] = c;
  }
  const chunks = [];
  let end = maxSize;
  while (end > 0) {
    const start = Math.max(0, end - BYTES_PER_FIELD);
    let v = 0n;
    for (let i = start; i < end; i++) v = (v << 8n) | BigInt(bytes[i]);
    chunks.unshift(v);
    end = start;
  }
  return poseidonHash(chunks);
}

/** SDK genAddressSeed: Poseidon(H(name,32), H(value,115), H(aud,145), Poseidon(salt)). */
export async function genAddressSeed(salt, name, value, aud) {
  checkClaimChars(name, '클레임 이름'); checkClaimChars(value, '클레임 값'); checkClaimChars(aud, 'aud');
  return poseidonHash([
    await hashAsciiStrToField(name, ZK_MAX.name),
    await hashAsciiStrToField(value, ZK_MAX.sub),
    await hashAsciiStrToField(aud, ZK_MAX.aud),
    await poseidonHash([toField(typeof salt === 'string' ? salt.trim() : salt)]),
  ]);
}

/** SDK normalizeZkLoginIssuer: Google 이 https 없이 내는 iss 를 붙인 것으로. */
export function normalizeIssuer(iss) {
  return iss === 'accounts.google.com' ? 'https://accounts.google.com' : iss;
}

function bigToBytes(x, len) {
  const out = new Uint8Array(len);
  for (let i = len - 1; i >= 0; i--) { out[i] = Number(x & 0xffn); x >>= 8n; }
  if (x !== 0n) throw new Error(`값이 ${len}바이트를 넘는다`);
  return out;
}
const toHex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');

/** SDK computeZkLoginAddressFromSeed: 0x + Blake2b-256(0x05 ‖ len(iss) ‖ iss ‖ seed). legacy 면 seed 의 앞 0 바이트를 뗀다(0 이면 1바이트). */
export function zkAddressFromSeed(seed, iss, { legacy = false } = {}) {
  const s = toField(seed);
  let seedBytes = bigToBytes(s, 32);
  if (legacy) {
    let i = 0;
    while (i < seedBytes.length - 1 && seedBytes[i] === 0) i++;
    seedBytes = seedBytes.subarray(i);
  }
  const issBytes = new TextEncoder().encode(normalizeIssuer(iss));
  if (issBytes.length > 255) throw new Error('iss 가 255바이트를 넘는다');
  const msg = new Uint8Array(2 + issBytes.length + seedBytes.length);
  msg[0] = ZKLOGIN_FLAG; msg[1] = issBytes.length;
  msg.set(issBytes, 2); msg.set(seedBytes, 2 + issBytes.length);
  return '0x' + toHex(blake2b(msg, { dkLen: 32 }));
}

const TWO128 = 1n << 128n;
/** SDK getExtendedEphemeralPublicKey 를 정수로: 0x00 ‖ 공개키(32) 를 빅엔디언으로 읽어 2^128 로 나눈 몫·나머지. */
export function ephPublicKeyParts(pubRaw) {
  if (!(pubRaw instanceof Uint8Array) || pubRaw.length !== 32) throw new Error('임시 공개키는 32바이트 Uint8Array');
  let v = BigInt(ED25519_FLAG);
  for (const b of pubRaw) v = (v << 8n) | BigInt(b);
  return { hi: v / TWO128, lo: v % TWO128 };
}

function random16() {
  const b = new Uint8Array(16);
  globalThis.crypto.getRandomValues(b);
  let v = 0n;
  for (const x of b) v = (v << 8n) | BigInt(x);
  return v;
}
/** SDK generateRandomness: 무작위 16바이트(빅엔디언). */
export function generateRandomness() { return random16(); }
/** salt: 같은 식(16바이트). zkLogin 의 salt 서비스는 흉내 내지 않는다. */
export function generateSalt() { return random16(); }

const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
function base64urlEncode(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | ((bytes[i + 1] ?? 0) << 8) | (bytes[i + 2] ?? 0);
    const chars = i + 2 < bytes.length ? 4 : i + 1 < bytes.length ? 3 : 2;
    for (let k = 0; k < chars; k++) out += B64URL[(n >> (18 - 6 * k)) & 63];
  }
  return out;
}

/** SDK generateNonce: Poseidon(eph_hi, eph_lo, max_epoch, randomness) 의 아래 160비트를 빅엔디언 20바이트로, base64url(패딩 없음) 27자. */
export async function computeNonce({ ephHi, ephLo, maxEpoch, randomness }) {
  const h = await poseidonHash([ephHi, ephLo, maxEpoch, randomness]);
  const nonce = base64urlEncode(bigToBytes(h & ((1n << 160n) - 1n), 20));
  if (nonce.length !== NONCE_LENGTH) throw new Error('nonce 길이가 27이 아니다');
  return nonce;
}

/** 이 데모의 epoch: UTC 날짜 번호(Sui 체인의 값이 아니다). */
export function currentEpoch(nowMs = Date.now()) {
  return Math.floor(nowMs / 86_400_000);
}

const LIMB_BITS = 64n, LIMBS = 32;
/** RSA-2048 modulus → 64비트 조각 32개, 작은 쪽 먼저(circom-rsa-verify 의 입력 순서). */
export function modulusToLimbs(n) {
  if (typeof n !== 'bigint' || n <= 0n || n >= (1n << 2048n)) throw new Error('modulus 는 (0, 2^2048) bigint');
  const out = [];
  const mask = (1n << LIMB_BITS) - 1n;
  for (let i = 0; i < LIMBS; i++) { out.push(n & mask); n >>= LIMB_BITS; }
  return out;
}

/** modulus_F = Poseidon(Poseidon(조각 0..15), Poseidon(조각 16..31)) — 이 재구현이 정한 식. */
export async function modulusField(limbs) {
  if (!Array.isArray(limbs) || limbs.length !== LIMBS) throw new Error('modulus 조각은 32개');
  return poseidonHash([await poseidonHash(limbs.slice(0, 16)), await poseidonHash(limbs.slice(16, 32))]);
}

// ─── 회로 입력 만들기(Task 2) ─────────────────────────────────────────────────────────────────────────────

/** 회로 circuits/zklogin_like.circom 의 크기 — component main = ZkLoginLike(maxBlocks) 와 같은 값(테스트가 zklogin_like_info.json 과 대조). */
export const ZKLOGIN_CIRCUIT = Object.freeze({ maxBlocks: 14, maxBytes: 14 * 64 - 9 });
/** 헤더(base64url)의 최대 길이 — 회로가 payload_start - 1 을 8비트로 본다(payload_start ≤ 256). */
const MAX_HEADER_CHARS = 255;
const RSA_BYTES = 256;
const CLAIMS = [['sub', ZK_MAX.sub], ['aud', ZK_MAX.aud], ['iss', ZK_MAX.iss], ['nonce', NONCE_LENGTH]];

function zkErr(reason, detail, extra = {}) {
  const e = new Error(detail ? `${reason}: ${detail}` : reason);
  e.reason = reason;
  if (detail) e.detail = detail;
  Object.assign(e, extra);
  return e;
}
const shapeErr = (detail) => zkErr('zklogin_token_shape', detail);

function base64urlDecode(s) {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) return null;
  const out = new Uint8Array(Math.floor((s.length * 6) / 8));
  let acc = 0, bits = 0, k = 0;
  for (const ch of s) {
    acc = (acc << 6) | B64URL.indexOf(ch);
    bits += 6;
    if (bits >= 8) { bits -= 8; out[k++] = (acc >> bits) & 0xff; }
  }
  return out;
}
const bytesToBig = (u8) => u8.reduce((acc, b) => (acc << 8n) | BigInt(b), 0n);

/** "{" 나 "," 바로 뒤의 "key":" 자리(앞 글자의 위치). 정확히 하나여야 한다. payload 는 바이트 하나 = 글자 하나인 글자열(회로의 자리는 해독한 바이트의 자리다). */
function claimOffset(payload, key) {
  const pat = `"${key}":"`;
  const found = [];
  for (let i = payload.indexOf(pat); i >= 0; i = payload.indexOf(pat, i + 1)) {
    if (i > 0 && (payload[i - 1] === '{' || payload[i - 1] === ',')) found.push(i - 1);
  }
  if (found.length !== 1) throw shapeErr(found.length ? `${key}_duplicate` : `${key}_missing`);
  return found[0];
}

/**
 * Google ID 토큰(RS256) + 발급자 modulus + salt·임시 공개키·만료·난수 → 회로 입력.
 * 서명은 확인하지 않는다(회로가 확인한다). 모양이 회로가 받는 것과 다르면 reason 이 든 Error 를 던진다:
 * zklogin_token_too_long(msgBytes·maxBytes) · zklogin_token_shape(detail) · zklogin_nonce_mismatch · zklogin_bad_request(detail = 숫자 칸 이름 — 정수가 아니거나 필드 밖).
 */
export async function buildZkLoginInput({ jwt, modulus, salt, ephHi, ephLo, maxEpoch, randomness }) {
  // 숫자 입력(리뷰 M3): 정수가 아니거나 필드 밖이면 어느 칸인지 말한다 — 그대로 두면 Poseidon 이 이유 없이 던진다
  const num = {};
  for (const [field, v] of [['eph_hi', ephHi], ['eph_lo', ephLo], ['max_epoch', maxEpoch], ['randomness', randomness], ['salt', typeof salt === 'string' ? salt.trim() : salt]]) {
    try { num[field] = toField(v); } catch { throw zkErr('zklogin_bad_request', field); }
  }
  const parts = typeof jwt === 'string' ? jwt.split('.') : [];
  if (parts.length !== 3 || parts.some((p) => !/^[A-Za-z0-9_-]+$/.test(p))) throw shapeErr('jwt_parts');
  const [h64, p64, s64] = parts;
  let header;
  try { header = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(base64urlDecode(h64) ?? new Uint8Array([0xff]))); } catch { throw shapeErr('header_json'); }
  if (header?.alg !== 'RS256') throw shapeErr('alg');

  const msgBytes = h64.length + 1 + p64.length;
  const { maxBlocks, maxBytes } = ZKLOGIN_CIRCUIT;
  if (msgBytes > maxBytes) throw zkErr('zklogin_token_too_long', `${msgBytes} > ${maxBytes}`, { msgBytes, maxBytes });
  if (h64.length > MAX_HEADER_CHARS) throw shapeErr('header_too_long');

  const pBytes = base64urlDecode(p64);
  let payload, claims;
  try { payload = new TextDecoder('utf-8', { fatal: true }).decode(pBytes ?? new Uint8Array([0xff])); claims = JSON.parse(payload); } catch { throw shapeErr('payload_json'); }
  if (claims === null || typeof claims !== 'object' || Array.isArray(claims)) throw shapeErr('payload_json');
  // 회로는 빈칸 없는 한 줄 JSON 만 본다 — 다시 직렬화한 것과 바이트까지 같아야 한다(빈칸·불필요한 이스케이프가 있으면 다르다)
  if (JSON.stringify(claims) !== payload) throw shapeErr('json_spacing');
  const values = {};
  for (const [key, max] of CLAIMS) {
    const v = claims[key];
    if (v === undefined) throw shapeErr(`${key}_missing`);
    if (typeof v !== 'string') throw shapeErr(`${key}_not_string`);
    for (let i = 0; i < v.length; i++) {
      const c = v.charCodeAt(i);
      if (c < 0x20 || c > 0x7e || c === 0x22 || c === 0x5c) throw shapeErr(`${key}_escape`);
    }
    if (key === 'nonce' ? v.length !== NONCE_LENGTH : v.length > max) throw shapeErr(key === 'nonce' ? 'nonce_length' : `${key}_too_long`);
    values[key] = v;
  }
  const offsets = {};
  // 자리는 바이트로 센다(리뷰 M1): UTF-16 글자열에서 찾으면 앞에 있는 한글 같은 여러 바이트 글자만큼 자리가 어긋나 witness 가 이유 없이 실패한다
  const payloadBytes = String.fromCharCode(...pBytes);
  for (const [key] of CLAIMS) offsets[key] = claimOffset(payloadBytes, key);

  const sig = base64urlDecode(s64);
  if (!sig || sig.length !== RSA_BYTES) throw shapeErr('signature_length');
  if (sig.every((b) => b === 0)) throw shapeErr('signature_zero');
  if (typeof modulus !== 'bigint' || modulus < (1n << 2047n) || modulus >= (1n << 2048n)) throw shapeErr('modulus');

  const expected = await computeNonce({ ephHi: num.eph_hi, ephLo: num.eph_lo, maxEpoch: num.max_epoch, randomness: num.randomness });
  if (expected !== values.nonce) throw zkErr('zklogin_nonce_mismatch');

  // SHA-256 패딩: 메시지 ‖ 0x80 ‖ 0… ‖ 길이(비트, 빅엔디언 8바이트) — 가장 작은 블록 수, 그 뒤는 0
  const nBlocks = Math.ceil((msgBytes + 9) / 64);
  const padded = new Array(maxBlocks * 64).fill(0);
  const signing = h64 + '.' + p64;
  for (let i = 0; i < msgBytes; i++) padded[i] = signing.charCodeAt(i);
  padded[msgBytes] = 0x80;
  let bitLen = BigInt(msgBytes * 8);
  for (let i = nBlocks * 64 - 1; i >= nBlocks * 64 - 8; i--) { padded[i] = Number(bitLen & 0xffn); bitLen >>= 8n; }

  const modLimbs = modulusToLimbs(modulus);
  const str = (x) => BigInt(x).toString();
  const input = {
    padded,
    msg_len: msgBytes,
    n_blocks: nBlocks,
    payload_start: h64.length + 1,
    signature: modulusToLimbs(bytesToBig(sig)).map(str),
    modulus: modLimbs.map(str),
    sub_off: offsets.sub, aud_off: offsets.aud, iss_off: offsets.iss, nonce_off: offsets.nonce,
    salt: str(num.salt),
    randomness: str(num.randomness),
    eph_hi: str(num.eph_hi), eph_lo: str(num.eph_lo), max_epoch: str(num.max_epoch),
    modulus_F: str(await modulusField(modLimbs)),
  };
  return { input, meta: { msgBytes, nBlocks, iss: values.iss, aud: values.aud, sub: values.sub, kid: header.kid ?? null } };
}
