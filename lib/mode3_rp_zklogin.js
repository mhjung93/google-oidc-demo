// lib/mode3_rp_zklogin.js — 서비스 서버의 zkLogin 비교 로그인 확인(스펙 2026-12-10 zklogin-comparison-login §6). mode3_rp.js 가 loadZkLogin·mountZkLogin 으로 붙인다.
// 회로(circuits/zklogin_like.circom)는 modulus_F·iss_F·aud_F 를 서로에도, 증명 밖의 무엇에도 묶지 않는다 — "이 키가 Google 의 지금 키 중 하나", "aud 가 이 서비스의
// 클라이언트 ID", "iss 가 Google", "만료 epoch 이 지금 창 안" 은 여기서만 확인한다. Groth16 은 가장 비싸서 마지막에 본다.
// 이 확인은 서비스의 계정·세션·로그인 기록·쿠키를 만들지 않는다(보여 주기까지). 임시 키의 서명은 확인하지 않는다(거래가 없다 — 스펙 §6).
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import * as snarkjs from 'snarkjs';
import { canonicalProof } from './mode3_rp.js';
import { ZK_PUB_INDEX, ZK_MAX, ZKLOGIN_CIRCUIT, hashAsciiStrToField, currentEpoch, modulusToLimbs, modulusField, zkAddressFromSeed } from './mode3_zklogin.js';

/** 만료 epoch 이 받아들여지는 창: currentEpoch ≤ max_epoch ≤ currentEpoch + 30(일). */
export const ZKLOGIN_EPOCH_WINDOW = 30;
const JWKS_TTL_MS = 10 * 60_000;
/** 모르는 키를 만나 JWKS 를 다시 읽는 간격의 하한 — 아무 modulus_F 나 실은 요청이 서비스가 Google 을 계속 부르게 하지 못하게. */
const JWKS_REFETCH_COOLDOWN_MS = 30_000;
const JWKS_TIMEOUT_MS = 5_000;
const BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const isCanonDec = (v) => typeof v === 'string' && v.length <= 78 && /^(0|[1-9][0-9]*)$/.test(v) && BigInt(v) < BN254_R;
const fail = (reason, status) => ({ ok: false, reason, status });
const tagged = (reason, status) => Object.assign(new Error(reason), { reason, status });

/** base64url → bigint(JWK 의 n). 형식이 아니면 null. */
function b64uToBig(s) {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]+$/.test(s)) return null;
  const hex = Buffer.from(s, 'base64url').toString('hex');
  return hex ? BigInt('0x' + hex) : null;
}

/**
 * vkey: build/zklogin/zklogin_like_vkey.json(없으면 꺼짐) · google: { issuer, jwksUrl, clientId }(clientId 가 없으면 꺼짐).
 * verify({ proof, publicSignals }) → { ok: true, zk_addr, verifyMs } | { ok: false, reason, status } — 요청 내용 때문에는 던지지 않는다. verifyMs 는 Groth16 확인에 걸린 시간.
 * keys() → [{ kid, n(10진 글자열) }] — 브라우저가 토큰의 kid 로 modulus 를 고른다. JWKS 를 못 읽으면 reason zklogin_keys_unavailable·status 502 인 Error 를 던진다.
 */
export function createZkLoginVerifier({ vkey, info = null, google = {}, fetchImpl = fetch, now = Date.now }) {
  const { issuer, jwksUrl, clientId } = google ?? {};
  const enabled = Boolean(vkey && vkey.nPublic === ZK_PUB_INDEX.COUNT && typeof clientId === 'string' && clientId && typeof issuer === 'string' && issuer && typeof jwksUrl === 'string' && jwksUrl);
  // Google 은 iss 를 https 를 붙여서도, 떼고도 낸다 — 둘 다 받는다(zk_addr 는 normalizeIssuer 로 같은 주소가 된다)
  const issuers = /^(https:\/\/)?accounts\.google\.com$/.test(issuer ?? '') ? ['https://accounts.google.com', 'accounts.google.com'] : [issuer];
  let expectP = null;
  const expected = () => (expectP ??= (async () => ({
    aud: (await hashAsciiStrToField(clientId, ZK_MAX.aud)).toString(),
    iss: new Set((await Promise.all(issuers.map((s) => hashAsciiStrToField(s, ZK_MAX.iss)))).map(String)),
  }))());

  // JWKS 보관: { at, byModF: Map(modulus_F → { kid, n }), list: [{ kid, n }] }. 동시에 들어온 요청은 같은 받기를 기다린다.
  // lastTryAt·lastFailed(2026-12-10 리뷰 m3): 30초 하한을 성공한 받기가 아니라 받으려 한 때부터 잰다 — JWKS 호스트가 죽어 있는 동안 요청마다 다시 받으러 가지 않게.
  let cache = null, inflight = null, lastTryAt = null, lastFailed = false;
  async function fetchKeys() {
    let j;
    try {
      const r = await fetchImpl(jwksUrl, { signal: AbortSignal.timeout(JWKS_TIMEOUT_MS) });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      j = await r.json();
    } catch { throw tagged('zklogin_keys_unavailable', 502); }
    if (!j || !Array.isArray(j.keys)) throw tagged('zklogin_keys_unavailable', 502);
    const byModF = new Map(), list = [];
    for (const k of j.keys) {
      if (k?.kty !== 'RSA' || (k.alg !== undefined && k.alg !== 'RS256') || (k.use !== undefined && k.use !== 'sig')) continue;
      const n = b64uToBig(k.n);
      // 회로는 RSA-2048 만 받는다(buildZkLoginInput 이 2^2047 ≤ n < 2^2048 을 요구한다)
      if (n === null || n < (1n << 2047n) || n >= (1n << 2048n)) continue;
      const entry = { kid: typeof k.kid === 'string' ? k.kid : null, n: n.toString() };
      byModF.set((await modulusField(modulusToLimbs(n))).toString(), entry);
      list.push(entry);
    }
    return { at: now(), byModF, list };
  }
  function refresh() {
    if (inflight) return inflight;
    if (lastFailed && now() - lastTryAt < JWKS_REFETCH_COOLDOWN_MS) return Promise.reject(tagged('zklogin_keys_unavailable', 502));
    lastTryAt = now();
    inflight = fetchKeys().then((c) => { cache = c; lastFailed = false; return c; }, (e) => { lastFailed = true; throw e; }).finally(() => { inflight = null; });
    return inflight;
  }
  const fresh = () => (cache && now() - cache.at < JWKS_TTL_MS ? cache : refresh());

  /** modulus_F 의 키. 모르는 키면 한 번 다시 읽는다(마지막으로 읽으려 한 지 30초가 지났을 때만 — 실패한 시도도 센다). */
  async function keyFor(modF) {
    let c = await fresh();
    if (c.byModF.has(modF)) return c.byModF.get(modF);
    if (now() - Math.max(c.at, lastTryAt ?? -Infinity) < JWKS_REFETCH_COOLDOWN_MS) return null;
    c = await refresh();
    return c.byModF.get(modF) ?? null;
  }

  async function verify(body) {
    if (!enabled) return fail('zklogin_disabled', 503);
    // 1. 모양: 공개 값 7개(정규 10진 글자열, 필드 안) · Groth16 증명 모양
    const ps = body?.publicSignals;
    if (!Array.isArray(ps) || ps.length !== ZK_PUB_INDEX.COUNT || !ps.every(isCanonDec)) return fail('zklogin_bad_request', 400);
    const proof = canonicalProof(body.proof);
    if (!proof) return fail('zklogin_bad_request', 400);
    const want = await expected();
    // 2. aud = 이 서비스의 클라이언트 ID · 3. iss = Google
    if (ps[ZK_PUB_INDEX.AUD_F] !== want.aud) return fail('zklogin_wrong_aud', 400);
    if (!want.iss.has(ps[ZK_PUB_INDEX.ISS_F])) return fail('zklogin_wrong_iss', 400);
    // 4. 만료 epoch 이 지금 창 안
    const cur = BigInt(currentEpoch(now())), maxEpoch = BigInt(ps[ZK_PUB_INDEX.MAX_EPOCH]);
    if (maxEpoch < cur || maxEpoch > cur + BigInt(ZKLOGIN_EPOCH_WINDOW)) return fail('zklogin_expired', 400);
    // 5. 서명 키가 Google 의 지금 공개키 중 하나
    let key;
    try { key = await keyFor(ps[ZK_PUB_INDEX.MODULUS_F]); } catch (e) { return fail(e?.reason ?? 'zklogin_keys_unavailable', e?.status ?? 502); }
    if (!key) return fail('zklogin_wrong_key', 400);
    // 6. Groth16
    const t0 = performance.now();
    let ok;
    try { ok = await snarkjs.groth16.verify(vkey, ps, proof); } catch { ok = false; }
    const verifyMs = Math.round(performance.now() - t0);
    if (!ok) return fail('zklogin_bad_proof', 400);
    return { ok: true, zk_addr: zkAddressFromSeed(ps[ZK_PUB_INDEX.ADDR_SEED], issuer), verifyMs };
  }

  async function keys() {
    if (!enabled) throw tagged('zklogin_disabled', 503);
    return (await fresh()).list.map((k) => ({ ...k }));
  }

  return { enabled, info, verify, keys };
}

/**
 * 서비스의 공개 설정(rp_info.zklogin)과 verifier. 켜짐 = Google 클라이언트 ID + 돌아올 주소 + 검증 키(dir/zklogin_like_vkey.json, 공개 값 7개).
 * 꺼지면 verifier 는 null 이고 public.reason 이 그 까닭(not_shown → no_google_id → no_redirect → no_vkey 순서로 먼저 걸린 것).
 * info(zklogin_like_info.json)는 없어도 된다(검증 키만 보낸 서비스 VM) — 크기는 lib 의 회로 상수, 제약 수는 null.
 * google: socialConfigFromEnv 의 google 칸 · assetsOrigin: 증명 자료를 내는 지갑 서버의 오리진(rp_info.walletAgentOrigin 과 같은 값).
 * proof(2026-12-13 스펙 zkl-style-login D7): 무거운 증명을 화면에 보일지(서비스 MODE3_RP_ZKLOGIN_PROOF=1). 아니면 다른 조건과 무관하게 꺼짐 이유 not_shown·verifier 없음.
 */
export function loadZkLogin({ google, dir, assetsOrigin, sharedClientId = false, proof = false, fetchImpl, now }) {
  const readJson = (f) => { try { return JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8')); } catch { return null; } };
  const vkey = readJson('zklogin_like_vkey.json');
  const info = readJson('zklogin_like_info.json');
  const clientId = google?.clientId || null, redirectUri = google?.redirectUri || null;
  const reason = !proof ? 'not_shown' : !clientId ? 'no_google_id' : !redirectUri ? 'no_redirect' : !(vkey && vkey.nPublic === ZK_PUB_INDEX.COUNT) ? 'no_vkey' : null;
  const num = (v) => (Number.isInteger(v) ? v : null);
  const pub = {
    enabled: reason === null, ...(reason ? { reason } : {}),
    clientId, authorizeUrl: google?.authorizeUrl ?? null, redirectUri, issuer: google?.issuer ?? null, assetsOrigin,
    constraints: num(info?.constraints), piCredConstraints: num(info?.piCredConstraints),
    maxBlocks: num(info?.maxBlocks) ?? ZKLOGIN_CIRCUIT.maxBlocks, maxBytes: num(info?.maxBytes) ?? ZKLOGIN_CIRCUIT.maxBytes,
    sharedClientId: Boolean(sharedClientId),
  };
  const verifier = reason ? null : createZkLoginVerifier({ vkey, info, google: { issuer: google.issuer, jwksUrl: google.jwksUrl, clientId }, ...(fetchImpl ? { fetchImpl } : {}), ...(now ? { now } : {}) });
  return { public: pub, verifier };
}

/**
 * POST /api/rp/zklogin/verify(몸 64kb) · GET /api/rp/zklogin/keys. verifier 가 없거나 꺼져 있으면 둘 다 503 zklogin_disabled.
 * 경로는 verifier 의 { ok, reason, status } 를 그대로 상태·몸으로 옮기기만 한다 — 세션·계정·로그인 기록·쿠키를 만들지 않는다.
 * mode3_rp.js 는 이 함수를 쿠키 세션과 전역 JSON 파서(256kb)보다 먼저 붙인다 — 그래야 64kb 상한이 이 경로에 걸리고, 쿠키 미들웨어가 이 요청을 지나지 않는다.
 */
export function mountZkLogin(app, { verifier }) {
  const on = Boolean(verifier?.enabled);
  const off = (req, res) => res.status(503).json({ ok: false, reason: 'zklogin_disabled' });
  const parse = express.json({ limit: '64kb' });
  // 몸 파서의 오류(64kb 초과 413·JSON 이 아님 400)도 reason 을 싣는다
  const json = (req, res, next) => parse(req, res, (e) => (e ? res.status(e.status === 413 ? 413 : 400).json({ ok: false, reason: 'zklogin_bad_request' }) : next()));
  app.post('/api/rp/zklogin/verify', on ? json : off, async (req, res) => {
    if (!req.is('application/json')) return res.status(400).json({ ok: false, reason: 'zklogin_bad_request' });
    try {
      const r = await verifier.verify(req.body);
      if (r.ok) return res.json(r);
      return res.status(r.status).json({ ok: false, reason: r.reason });
    } catch { return res.status(500).json({ ok: false, reason: 'zklogin_internal' }); }
  });
  app.get('/api/rp/zklogin/keys', on ? (req, res, next) => next() : off, async (req, res) => {
    try { return res.json({ ok: true, keys: await verifier.keys() }); }
    catch (e) { return res.status(e?.status ?? 500).json({ ok: false, reason: e?.reason ?? 'zklogin_internal' }); }
  });
}
