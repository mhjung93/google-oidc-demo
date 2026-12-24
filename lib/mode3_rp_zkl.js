// lib/mode3_rp_zkl.js — 서비스의 "zkLogin 방식" 로그인(스펙 2026-12-13 zkl-style-login §7). mode3_rp.js 가 mountRpZkl(app, …) 로 붙인다.
// 증명이 없다: 서비스가 확인하는 것은 zkIdP 의 세션 토큰뿐이다(ES256 서명·발급자·aud = 이 서비스의 arid·만료·zkl_style·nonce = 이 서비스가 낸 1회용 챌린지).
// 요청의 ppid 는 지갑이 Poseidon(H(iss), aud, sub, salt) 로 계산해 보낸 값이고 서비스는 검증하지 못한다(D4) — sub 마다 처음 본 값으로 고정한다.
// 이 로그인은 쿠키 전용이다(D2): 계정의 칸 zkl = { sub, ppid }, ETH 는 서비스가 보관하는 계정(보관 주소)에. ppid 는 zkid 칸·computeAddress 로 가지 않는다.
// 조건 서비스(REQUIRE_DISCLOSURE)도 같다(2026-12-21 사용자 결정 — 스펙 D3 뒤집힘: "selective disclosure proof 빼고는 전부 똑같이"). 이 로그인에는 증명이 없어 조건을 확인하지 않는다
// — 그 서비스의 Google 로그인과 같은 취급이다. 그전에는 조건 서비스면 토큰만 확인하고 세션·계정을 만들지 않았다(session:false).
import { jwtVerify } from 'jose';
import { ZKL_CLAIM } from './mode3_zkl.js';
import { AccountError } from './mode3_rp_accounts.js';
import { setRpSession, jwtPublicView } from './mode3_rp_social.js';

const BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
/** 필드 안의 정규 10진(앞자리 0 없음) 글자열인가. */
export const isFieldDec = (v) => typeof v === 'string' && /^(0|[1-9][0-9]{0,77})$/.test(v) && BigInt(v) < BN254_R;

/**
 * zkIdP 가 내는 토큰의 종류(D10) — 'zkl'(zkLogin 방식: zkl_style === true) · 'plain'(일반 OIDC 비교용: zkid_plain === true) · 'zk'(zk 로그인의 세션 토큰: 둘 다 없음) ·
 * 'mixed'(둘 다 있거나 값이 true 가 아님 — 어느 검증기도 받지 않는다). 서명을 확인한 본문에만 쓴다. 세 검증기(zk 로그인·일반 OIDC·zkLogin 방식)가 같은 함수로 가른다.
 */
export function tokenKind(payload) {
  const zkl = payload?.[ZKL_CLAIM] !== undefined, plain = payload?.zkid_plain !== undefined;
  if (zkl && plain) return 'mixed';
  if (zkl) return payload[ZKL_CLAIM] === true ? 'zkl' : 'mixed';
  if (plain) return payload.zkid_plain === true ? 'plain' : 'mixed';
  return 'zk';
}

/**
 * jwks: jose 의 키 함수(서비스는 미리 받아 둔 키 목록을 쓴다 — 검증 중에 받지 않는다, 2026-12-25) · issuer() → 발급자(zkIdP discovery 의 issuer) · arid() → 이 서비스의 arid(승인 전이면 null).
 * verify(token, { nonce }) → { ok: true, payload } | { ok: false, reason, status, detail } — 토큰 탓이면 401 zkl_bad_token, 발급자 정보·키를 받지 못하면 503 zkl_keys_unavailable. 그 밖의 예상하지 못한 오류는 500 internal(2026-12-15).
 */
export function createZklTokenVerifier({ jwks, issuer, arid }) {
  const bad = (detail) => ({ ok: false, reason: 'zkl_bad_token', status: 401, detail });
  const unavailable = (detail) => ({ ok: false, reason: 'zkl_keys_unavailable', status: 503, detail });
  return async function verify(token, { nonce }) {
    const aud = arid();
    if (!aud) return bad('no arid');
    let iss;
    try { iss = await issuer(); } catch (e) { return unavailable(`issuer: ${e?.message ?? 'unknown'}`); }
    const audDec = BigInt(aud).toString();
    let payload;
    try { ({ payload } = await jwtVerify(token, jwks, { issuer: iss, audience: audDec, algorithms: ['ES256'], requiredClaims: ['exp', 'iat', 'sub', 'nonce'] })); }
    catch (e) {
      // jose 의 오류는 code 가 ERR_ 로 시작한다 — 키 목록을 받지 못한 것(시간 초과·200 이 아닌 답·망가진 키 목록)은 토큰 탓이 아니다.
      // 코드 없는 오류는 네트워크(fetch 실패·시간 초과·중단)만 키 목록을 받지 못한 것이고, 그 밖은 이 서버의 예상하지 못한 오류다(2026-12-15 미뤄 둔 Minor — Task 2 검토 M-1)
      const code = typeof e?.code === 'string' && e.code.startsWith('ERR_') ? e.code : null;
      // 2026-12-15 검토 I-1: jose 의 node 빌드는 키 목록을 node:http 로 받아 연결 실패를 { code: 'ECONNREFUSED' } 그대로 던진다 — ERR_ 가 아닌 글자열 code 는 시스템·TLS 오류라 토큰 탓일 수 없다
      if (typeof e?.code === 'string' && !e.code.startsWith('ERR_')) return unavailable(e.code);
      if (code === 'ERR_JWKS_TIMEOUT' || code === 'ERR_JOSE_GENERIC' || code === 'ERR_JWKS_INVALID') return unavailable(code);
      if (code) return bad(code);
      const network = (e?.name === 'TypeError' && /fetch/i.test(String(e?.message))) || e?.name === 'TimeoutError' || e?.name === 'AbortError';
      if (network) return unavailable(e.name);
      return { ok: false, reason: 'internal', status: 500, detail: String(e?.message ?? e) };
    }
    const kind = tokenKind(payload);
    if (kind !== 'zkl') return bad(`kind ${kind}`);
    if (payload.aud !== audDec) return bad('aud');   // jose 는 배열 aud 에 이 값이 들어 있기만 해도 받는다 — zkIdP 는 글자열 하나만 낸다
    if (payload.nonce !== nonce) return bad('nonce');
    if (!isFieldDec(payload.sub)) return bad('sub');
    return { ok: true, payload };
  };
}

/**
 * POST /api/rp/zkl/login { id_token, ppid, r_s } → 200 { ok: true } · 실패 { ok: false, reason }. 받은 토큰의 sub·aud·본문은 /api/rp/me 의 seen 으로 본다.
 * 검사 순서: 래퍼 방식(아니면 404 not_found) → JSON(415) → 활성(503) → 형식(400 malformed, 챌린지를 쓰기 전) → 챌린지 소비(401 bad_challenge — 검증보다 먼저:
 * 실패한 시도가 같은 챌린지로 다시 오지 못한다) → 토큰(401 zkl_bad_token·503 zkl_keys_unavailable) → 계정(같은 sub 의 다른 ppid 는 409
 * zkl_ppid_mismatch, 세션 없음) → 쿠키 세션(via zkl — 있던 쿠키 세션은 새 세션으로 바뀐다, zk 세션 맵은 건드리지 않는다) → 로그인 기록.
 * enabled: 래퍼 방식 서비스인가 · inactive() → 활성이 아니면 그 사유(문자열), 활성이면 null ·
 * consumeChallenge(r_s 정규 10진) → 모르거나 만료면 null · verify: createZklTokenVerifier 의 것 · store: 계정 저장소 · onLogin({ account, via, created }).
 */
export function mountRpZkl(app, { enabled, inactive, consumeChallenge, verify, store, onLogin = () => {} }) {
  app.post('/api/rp/zkl/login', async (req, res) => {
    try {
      if (!enabled) return res.status(404).json({ ok: false, reason: 'not_found' });
      if (!req.is('application/json')) return res.status(415).json({ ok: false, reason: 'json_only' });
      const off = inactive();
      if (off) return res.status(503).json({ ok: false, reason: off });
      const { id_token, ppid, r_s } = req.body ?? {};
      if (typeof id_token !== 'string' || !id_token || id_token.length > 4096 || !isFieldDec(ppid) || typeof r_s !== 'string' || !/^[0-9]{1,80}$/.test(r_s)) return res.status(400).json({ ok: false, reason: 'malformed' });
      const rs = BigInt(r_s).toString();
      if (consumeChallenge(rs) === null) return res.status(401).json({ ok: false, reason: 'bad_challenge' });
      const v = await verify(id_token, { nonce: rs });
      if (!v.ok) return res.status(v.status).json({ ok: false, reason: v.reason, detail: v.detail });
      const { sub, aud } = v.payload;
      // seen: 이 로그인에서 zkIdP 가 이 서비스에 알려 준 것 — 화면(/api/rp/me 의 seen)이 쓰는 만큼만: 받은 토큰의 sub·aud 와 머리·본문(서명은 뺀다 — 다른 쿠키 로그인과 같다. iss 는 본문에 있다).
      // 2026-12-23(스펙 attacks-counter-multinode §2.1): 비교 카드를 걷어 답에는 싣지 않고, 지갑이 보낸 ppid 는 계정의 칸(zkl)에만 둔다
      const seen = { protocol: 'zkl', issuer: 'zkidp', sub, aud, jwt: jwtPublicView(id_token) };
      const { id, created } = store.loginOrCreate('zkl', { sub, ppid });
      await setRpSession(req, id, 'zkl', { zklReceived: seen });
      onLogin({ account: id, via: 'zkl', created });
      res.json({ ok: true });
    } catch (e) {
      if (e instanceof AccountError) return res.status(e.status).json({ ok: false, reason: e.reason });
      res.status(500).json({ ok: false, reason: 'internal', detail: e?.message });
    }
  });
}
