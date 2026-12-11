// mode3/common/zklogin_page.js — 서비스 화면(mode3/rp.html)의 zkLogin 비교 로그인 계산·증명·서버 호출(스펙 2026-12-10 zklogin-comparison-login §2·§5).
// scripts/build_zklogin_app.mjs 가 mode3/common/dist/zklogin.js(IIFE, window.ZkLogin)로 묶는다. 화면 그리기는 rp.html 이 한다.
// 토큰은 서비스 서버로 보내지 않는다 — 서비스에는 증명과 공개 값만 간다(verifyAtService). 토큰·salt 가 나가는 곳은 proveOnServer 하나뿐이다 — 화면의 "증명 서버로 만들기"·선택 창의 증명 서버 고르기·"증명 서버로 다시 하기" 가 모두 이 함수로 간다.
// 실패는 reason 이 든 Error 로 던진다(사유 문구는 mode3/common/strings.js).
import { ed25519 } from '@noble/curves/ed25519';
import { computeNonce, currentEpoch, ephPublicKeyParts, generateRandomness, generateSalt, buildZkLoginInput, ZKLOGIN_CIRCUIT } from '../../lib/mode3_zklogin.js';

export const PENDING_KEY = 'rp.zkloginPending';
export const SALT_KEY = 'rp.zkloginSalt';
export const CIRCUIT = ZKLOGIN_CIRCUIT;
const ASSETS = { wasm: '/zk/zklogin_like.wasm', zkey: '/zk/zklogin_like_final.zkey' };
const WORKER_URL = '/common/dist/zklogin_worker.js';
/** 브라우저 증명(받기 포함)의 상한 — 증명 서버(mode3_zklogin_prover.js 의 PROVE_TIMEOUT_MS 기본값)와 같은 5분. snarkjs 의 하위 워커가 메모리 실패로 조용히 멈추면 끝나지 않으므로(검토 m3) 넘으면 워커를 내린다. */
export const BROWSER_PROVE_TIMEOUT_MS = 5 * 60_000;
/** 떠나기 전 확인(checkAssets)의 상한 — 닿지 않는 서버를 오래 기다리지 않는다. 브라우저가 로컬 네트워크 권한을 묻는 동안 넘으면 실패로 끝나고, 허용한 뒤 다시 누르면 된다. */
export const ASSETS_CHECK_TIMEOUT_MS = 5_000;
const fail = (reason, extra = {}) => Object.assign(new Error(reason), { reason, ...extra });
const b64url = (str) => btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const randHex = (n) => Array.from(crypto.getRandomValues(new Uint8Array(n)), (b) => b.toString(16).padStart(2, '0')).join('');
const now = () => performance.now();

/** 이 브라우저(이 서비스 오리진의 저장소)의 salt — 없으면 무작위로 만들어 둔다. 같은 브라우저·같은 Google 계정이면 같은 zk_addr(salt 서비스는 흉내 내지 않는다). */
export function salt() {
  let s = null;
  try { s = localStorage.getItem(SALT_KEY); } catch { s = null; }
  if (!/^[0-9]+$/.test(s ?? '')) { s = generateSalt().toString(); try { localStorage.setItem(SALT_KEY, s); } catch { /* 사생활 모드 — 이번 한 번만 쓴다 */ } }
  return s;
}

/**
 * 시작(스펙 §2-1·§5): 임시 키 쌍(Ed25519)·난수·만료 epoch(오늘+2)·nonce → 대기 표시(sessionStorage, rp.html 이 10분 안에만 받는다) → Google 인가 주소.
 * 임시 개인키는 버린다 — 이 시연에는 거래가 없어 임시 키로 서명하지 않는다(nonce 가 공개키를 토큰에 묶는다는 것까지만 증명한다).
 * state 는 기존 리디렉션 로그인과 같은 틀(<이 오리진 base64url>.<난수>)이라 지갑 서버의 /google-relay 가 그대로 이 화면으로 돌려보낸다. prompt 는 붙이지 않는다.
 */
export async function begin(z) {
  const pub = ed25519.getPublicKey(crypto.getRandomValues(new Uint8Array(32)));
  const { hi, lo } = ephPublicKeyParts(pub);
  const randomness = generateRandomness(), maxEpoch = BigInt(currentEpoch() + 2);
  const nonce = await computeNonce({ ephHi: hi, ephLo: lo, maxEpoch, randomness });
  const state = `${b64url(location.origin)}.${randHex(16)}`;
  sessionStorage.setItem(PENDING_KEY, JSON.stringify({ state, ephPub: { hi: hi.toString(), lo: lo.toString() }, randomness: randomness.toString(), maxEpoch: maxEpoch.toString(), at: Date.now() }));
  const u = new URL(z.authorizeUrl);
  for (const [k, v] of Object.entries({ client_id: z.clientId, response_type: 'id_token', scope: 'openid', redirect_uri: z.redirectUri, nonce, state })) u.searchParams.set(k, v);
  return u.toString();
}

/**
 * 떠나기 전 확인(최종 검토 I-1·m-1): 이 화면에서 지갑 서버(assetsOrigin)의 증명 키에 닿는가 — HEAD 하나(CORS, 상한 ASSETS_CHECK_TIMEOUT_MS).
 * 서버가 꺼졌거나 자료가 없거나(404) 이 서비스가 CORS 목록에 없거나 브라우저가 로컬 네트워크 요청을 막았거나 시간이 넘으면 zklogin_assets_unavailable 로 던진다 —
 * 그러면 화면은 Google 로 떠나지 않는다(다녀온 뒤에야 받기가 실패하는 일을 막는다). 받기 자체(워커)의 실패는 그대로 따로 잡힌다.
 */
export async function checkAssets(assetsOrigin, timeoutMs = ASSETS_CHECK_TIMEOUT_MS) {
  let r;
  try { r = await fetch(assetsOrigin + ASSETS.zkey, { method: 'HEAD', mode: 'cors', cache: 'no-store', credentials: 'omit', signal: AbortSignal.timeout(timeoutMs) }); }
  catch (e) { throw fail('zklogin_assets_unavailable', { detail: `check: ${e?.name ?? 'Error'}` }); }
  if (!r.ok) throw fail('zklogin_assets_unavailable', { detail: `check: HTTP ${r.status}` });
}

/** 토큰 머리의 kid(서명 확인 없이 — 어느 공개키로 증명할지 고르는 데만 쓴다). */
function kidOf(jwt) {
  try {
    const h = jwt.split('.')[0].replace(/-/g, '+').replace(/_/g, '/');
    return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(h + '='.repeat((4 - (h.length % 4)) % 4)), (c) => c.charCodeAt(0)))).kid ?? null;
  } catch { throw fail('zklogin_token_shape', { detail: 'header_json' }); }
}

/**
 * 입력 준비: 서비스의 공개키 목록(/api/rp/zklogin/keys — 서비스가 Google 의 JWKS 를 옮겨 준다)에서 토큰 kid 의 modulus → buildZkLoginInput.
 * → { input, meta(msgBytes·aud·iss·…), inputMs }. 길이·모양·nonce 가 맞지 않으면 증명 전에 그 사유로 던진다(zklogin_token_too_long 은 msgBytes·maxBytes 를 싣는다).
 * 토큰 머리에 kid 가 없으면 zklogin_token_shape(detail 'kid'), kid 가 목록에 없으면 zklogin_token_wrong_key.
 */
export async function prepare({ jwt, pending, saltValue }) {
  const t0 = now();
  const kid = kidOf(jwt);
  if (typeof kid !== 'string') throw fail('zklogin_token_shape', { detail: 'kid' });
  let r;
  try { r = await fetch('/api/rp/zklogin/keys'); } catch { throw fail('zklogin_rp_unreachable'); }
  const body = await r.json().catch(() => ({}));
  if (!r.ok || !Array.isArray(body?.keys)) throw fail(body?.reason ?? 'zklogin_keys_unavailable');
  const key = body.keys.find((k) => k.kid === kid);
  if (!key) throw fail('zklogin_token_wrong_key');   // 증명 전 — 서비스 확인의 zklogin_wrong_key(증명이 가리키는 키)와 다른 사유(2026-12-11 셋째 차례 H2)
  const { input, meta } = await buildZkLoginInput({ jwt, modulus: BigInt(key.n), salt: saltValue, ephHi: pending.ephPub.hi, ephLo: pending.ephPub.lo, maxEpoch: pending.maxEpoch, randomness: pending.randomness });
  return { input, meta: { msgBytes: meta.msgBytes, aud: meta.aud, iss: meta.iss }, inputMs: Math.round(now() - t0) };
}

/**
 * 브라우저 증명: 워커(mode3/common/dist/zklogin_worker.js)가 지갑 서버(assetsOrigin)에서 wasm·증명 키를 받아 witness·Groth16 증명을 만든다(스레드 4개까지 — 워커가 정한다).
 * onProgress({ phase: 'download', loaded, total } | { phase: 'witness' } | { phase: 'prove' }).
 * → { proof, publicSignals, timings: { downloadMs, witnessMs, proveMs }, bytes, threads: { hardwareConcurrency, limit, used } }. 워커는 끝나면 내린다(수 GB 를 바로 돌려준다).
 * timeoutMs: 상한(기본 BROWSER_PROVE_TIMEOUT_MS) — 화면(rp.html)은 넘기지 않는다. 넘으면 워커를 내리고 zklogin_browser_prove_failed(detail 'timeout')로 끝낸다.
 */
export function proveInBrowser({ input, assetsOrigin, onProgress = () => {}, timeoutMs = BROWSER_PROVE_TIMEOUT_MS }) {
  return new Promise((resolve, reject) => {
    let w, timer = null, settled = false;
    try { w = new Worker(WORKER_URL, { type: 'module' }); } catch (e) { reject(fail('zklogin_browser_prove_failed', { detail: e?.message })); return; }
    const done = (fn, v) => { if (settled) return; settled = true; clearTimeout(timer); try { w.terminate(); } catch { /* 이미 끝났다 */ } fn(v); };
    timer = setTimeout(() => done(reject, fail('zklogin_browser_prove_failed', { detail: 'timeout' })), timeoutMs);
    w.onmessage = ({ data }) => {
      if (settled) return;
      if (data?.kind === 'progress') { onProgress(data); return; }
      if (data?.error) done(reject, fail(data.reason ?? 'zklogin_browser_prove_failed', { detail: data.error }));
      else done(resolve, data);
    };
    // 워커 스크립트가 뜨지 못했거나(번들 없음) 잡지 못한 오류로 죽었다
    w.onerror = (e) => { e.preventDefault?.(); done(reject, fail('zklogin_browser_prove_failed', { detail: e?.message ?? 'worker error' })); };
    w.postMessage({ input, wasmUrl: assetsOrigin + ASSETS.wasm, zkeyUrl: assetsOrigin + ASSETS.zkey });
  });
}

/** 서비스 확인: 증명과 공개 값만 보낸다. → { ok, zk_addr, verifyMs(서비스가 잰 Groth16), roundTripMs } | 사유로 던진다. */
export async function verifyAtService({ proof, publicSignals }) {
  const t0 = now();
  let r;
  try { r = await fetch('/api/rp/zklogin/verify', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ proof, publicSignals }) }); } catch { throw fail('zklogin_rp_unreachable'); }
  const body = await r.json().catch(() => ({}));
  if (!r.ok || body?.ok !== true) throw fail(body?.reason ?? 'zklogin_internal');
  return { zk_addr: body.zk_addr, verifyMs: body.verifyMs, roundTripMs: Math.round(now() - t0) };
}

/**
 * "증명 서버로 만들기"(실제 zkLogin 의 방식): 토큰·salt·임시 공개키·만료·난수를 지갑 서버의 /zklogin/prove 로 보낸다(그 서버가 증명 서버로 넘긴다).
 * → { proof, publicSignals, timings(서버가 잰 witnessMs·proveMs·totalMs), roundTripMs }.
 */
export async function proveOnServer({ assetsOrigin, jwt, saltValue, pending }) {
  const t0 = now();
  let r;
  try {
    r = await fetch(`${assetsOrigin}/zklogin/prove`, { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jwt, salt: saltValue, ephHi: pending.ephPub.hi, ephLo: pending.ephPub.lo, maxEpoch: pending.maxEpoch, randomness: pending.randomness }) });
  } catch { throw fail('zklogin_prover_unreachable'); }
  const body = await r.json().catch(() => ({}));
  if (!r.ok || !body?.proof) throw fail(body?.reason ?? 'zklogin_prove_failed', { msgBytes: body?.msgBytes, maxBytes: body?.maxBytes, detail: body?.detail, status: r.status });
  return { proof: body.proof, publicSignals: body.publicSignals, timings: body.timings ?? {}, roundTripMs: Math.round(now() - t0) };
}
