// tests/test_mode3_rp_zkl.mjs — 서비스의 "zkLogin 방식" 로그인(스펙 2026-12-13 zkl-style-login §3 D2~D4·D7·D9·D10, §7, §12): POST /api/rp/zkl/login 이 zkIdP 의
// 세션 토큰(zkl_style, aud = 이 서비스의 arid, nonce = 서비스의 1회용 챌린지)을 검증하고 쿠키 세션을 연다 — ETH 는 서비스가 보관하는 계정에(PPID 는 지갑이 계산해 보낸 값이고
// 어디에서도 computeAddress 에 가지 않는다). 조건 서비스도 같다(2026-12-21 T6 — 그전에는 세션을 만들지 않았다). 무거운 zkLogin 증명은 MODE3_RP_ZKLOGIN_PROOF=1 일 때만 켜진다.
// 앞부분은 스택 없이(로컬 ES256 키로 만든 토큰), 뒷부분은 격리 스택(zkIdP 래퍼 방식 + 서비스 셋: 보통·조건·래퍼 아닌 것). :8545·build/mode3 필요. (chain)
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import express from 'express';
import { ethers } from 'ethers';
import { SignJWT, generateKeyPair, exportJWK, createLocalJWKSet } from 'jose';
import { startIsolatedMode3Stack } from './helpers/isolated_mode3_stack.mjs';
import { getProvider } from './helpers/mode3_chain.mjs';
import { proveV11, TESTUSER_ATTRS } from './helpers/mode3_flow.mjs';
import { linkKeyOf, zklTokenCall } from './helpers/mode3_zkl_flow.mjs';
import { createRegistration, createSessionKey, buildWrapperIssueBody, signChallenge } from '../lib/mode3_wallet.js';
import { WRAPPER_PREFIX, generateRequestKey, wrapperNonce, signIssue } from '../lib/mode3_wrapper_auth.js';
import { signLinkProof } from '../lib/mode3_link_key.js';
import { uidOf } from '../lib/mode3_oidc_nonce.js';
import { randomScalar } from '../lib/mode3_credential.js';
import { factoryAt } from '../lib/mode3_onchain.js';
import { zklSub, zklSalt, zklPpid } from '../lib/mode3_zkl.js';
import { tokenKind, createZklTokenVerifier } from '../lib/mode3_rp_zkl.js';
import { loadZkLogin, mountZkLogin } from '../lib/mode3_rp_zklogin.js';
import { ZK_PUB_INDEX } from '../lib/mode3_zklogin.js';

const j = (o) => JSON.stringify(o, (k, v) => (typeof v === 'bigint' ? v.toString() : v));
let fails = 0; async function t(n, f) { try { await f(); console.log('ok   -', n); } catch (e) { fails++; console.log('FAIL -', n, '\n      ', e.stack ?? e.message); } }

// ---- 1. 스택 없이: 토큰 종류와 검증기(로컬 키) ----
await t('tokenKind: zkl_style:true 만 zkl, zkid_plain:true 만 plain, 둘 다 없으면 zk — 둘 다 있거나 true 가 아니면 mixed(어느 검증기도 받지 않는다)', () => {
  assert.equal(tokenKind({ sub: '1', zkl_style: true }), 'zkl');
  assert.equal(tokenKind({ sub: '1', zkid_plain: true }), 'plain');
  assert.equal(tokenKind({ sub: '1' }), 'zk');
  for (const p of [{ zkl_style: true, zkid_plain: true }, { zkl_style: 'true' }, { zkl_style: false }, { zkid_plain: 1 }]) assert.equal(tokenKind(p), 'mixed', j(p));
});
{
  const { privateKey, publicKey } = await generateKeyPair('ES256');
  const jwk = { ...(await exportJWK(publicKey)), kid: 'k1', alg: 'ES256', use: 'sig' };
  const ISS = 'http://localhost:5999', ARID = '123456789';
  const verify = createZklTokenVerifier({ jwks: createLocalJWKSet({ keys: [jwk] }), issuer: async () => ISS, arid: () => ARID });
  const now = Math.floor(Date.now() / 1000);
  const mint = (claims = {}, { drop = [], iat = now, exp = now + 600, key = privateKey, alg = 'ES256' } = {}) => {
    const body = { sub: '42', aud: ARID, nonce: '777', zkl_style: true, ...claims };
    for (const k of drop) delete body[k];
    return new SignJWT(body).setProtectedHeader({ alg, kid: 'k1', typ: 'JWT' }).setIssuer(claims.iss ?? ISS).setIssuedAt(iat).setExpirationTime(exp).sign(key);
  };
  const refuse = async (tok, detail) => { const r = await verify(tok, { nonce: '777' }); assert.equal(r.ok, false, j(r)); assert.equal(r.reason, 'zkl_bad_token', j(r)); if (detail) assert.match(String(r.detail), detail); };
  await t('검증기: 맞는 토큰은 payload 를 준다 — iss·aud(10진 arid)·nonce·zkl_style', async () => {
    const r = await verify(await mint(), { nonce: '777' });
    assert.equal(r.ok, true, j(r)); assert.equal(r.payload.sub, '42'); assert.equal(r.payload.aud, ARID); assert.equal(r.payload.iss, ISS);
  });
  await t('검증기(검토 초점 2): 종류가 zkl 이 아니면 거절 — zk 세션 토큰(표시 없음)·일반 OIDC(zkid_plain)·둘 다·zkl_style 이 true 가 아님. aud·nonce 가 맞아도', async () => {
    await refuse(await mint({}, { drop: ['zkl_style'] }), /kind zk/);
    await refuse(await mint({ zkid_plain: true }, { drop: ['zkl_style'] }), /kind plain/);
    await refuse(await mint({ zkid_plain: true }), /kind mixed/);
    await refuse(await mint({ zkl_style: 'yes' }), /kind mixed/);
  });
  await t('검증기: nonce·aud·iss·만료·sub 모양·알고리즘·서명 키가 틀리면 zkl_bad_token', async () => {
    await refuse(await mint({ nonce: '778' }), /nonce/);
    await refuse(await mint({}, { drop: ['nonce'] }));
    await refuse(await mint({ aud: '999' }));
    await refuse(await mint({ aud: [ARID, '999'] }));
    await refuse(await mint({ iss: 'http://evil' }));
    await refuse(await mint({}, { iat: now - 1200, exp: now - 600 }));
    await refuse(await mint({ sub: 'abc' }), /sub/);
    await refuse(await mint({ sub: '21888242871839275222246405745257275088548364400416034343698204186575808495617' }), /sub/);
    await refuse(await mint({ sub: '007' }), /sub/);
    const other = (await generateKeyPair('ES256')).privateKey;
    await refuse(await mint({}, { key: other }));
    const hs = new TextEncoder().encode('0'.repeat(32));
    await refuse(await mint({}, { key: hs, alg: 'HS256' }));
    await refuse('not.a.token');
  });
  await t('검증기: 발급자 정보·키를 받지 못하면 503 zkl_keys_unavailable(토큰 탓이 아니다)', async () => {
    const down = createZklTokenVerifier({ jwks: createLocalJWKSet({ keys: [jwk] }), issuer: async () => { throw new Error('discovery down'); }, arid: () => ARID });
    const r = await down(await mint(), { nonce: '777' });
    assert.deepEqual([r.ok, r.reason, r.status], [false, 'zkl_keys_unavailable', 503]);
    const noKeys = createZklTokenVerifier({ jwks: async () => { throw new TypeError('fetch failed'); }, issuer: async () => ISS, arid: () => ARID });
    const r2 = await noKeys(await mint(), { nonce: '777' });
    assert.deepEqual([r2.ok, r2.reason, r2.status], [false, 'zkl_keys_unavailable', 503]);
  });
  // 2026-12-15(미뤄 둔 Minor — Task 2 검토 M-1): 오류 분류를 좁힌다 — zkIdP 가 망가진 키 목록을 낸 것(ERR_JWKS_INVALID)·시간 초과는 키를 받지 못한 것(503),
  // 코드 없는 오류 가운데 네트워크(fetch 실패·시간 초과)만 503 이고 그 밖(코드 결함)은 500 internal — "zkIdP 가 꺼져 있다" 나 "이 로그인의 토큰이 아니다" 로 말하지 않는다
  await t('검증기: 키 목록을 받는 쪽의 오류 분류 — 망가진 키 목록·네트워크·시간 초과는 503 zkl_keys_unavailable, 코드 없는 그 밖의 오류는 500 internal, 토큰 탓(jose 의 다른 ERR_)은 401', async () => {
    const withJwks = (fn) => createZklTokenVerifier({ jwks: fn, issuer: async () => ISS, arid: () => ARID });
    const tok = await mint();
    const cases = [
      [() => { throw Object.assign(new Error('JSON Web Key Set malformed'), { code: 'ERR_JWKS_INVALID' }); }, 'zkl_keys_unavailable', 503],
      [() => { throw Object.assign(new Error('timed out'), { code: 'ERR_JWKS_TIMEOUT' }); }, 'zkl_keys_unavailable', 503],
      [() => { throw Object.assign(new Error('connect ECONNREFUSED 127.0.0.1:1'), { code: 'ECONNREFUSED' }); }, 'zkl_keys_unavailable', 503],
      [() => { throw new DOMException('The operation was aborted due to timeout', 'TimeoutError'); }, 'zkl_keys_unavailable', 503],
      [() => { throw Object.assign(new TypeError('fetch failed'), { cause: Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' }) }); }, 'zkl_keys_unavailable', 503],
      [() => { throw new TypeError("Cannot read properties of undefined (reading 'x')"); }, 'internal', 500],
      [() => { throw new Error('bug'); }, 'internal', 500],
      [() => { throw Object.assign(new Error('no applicable key found in the JSON Web Key Set'), { code: 'ERR_JWKS_NO_MATCHING_KEY' }); }, 'zkl_bad_token', 401],
    ];
    for (const [fn, reason, status] of cases) { const r = await withJwks(async () => fn())(tok, { nonce: '777' }); assert.deepEqual([r.ok, r.reason, r.status], [false, reason, status], `${j(r)}`); }
  });
}
await t('⑩ loadZkLogin: proof 가 없으면 { enabled:false, reason:"not_shown" }·verifier 없음(다른 조건이 다 맞아도), proof:true 면 종전대로(검증 키가 있으면 켜짐·없으면 no_vkey)', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'zkl-zklogin-'));
  try {
    fs.writeFileSync(path.join(dir, 'zklogin_like_vkey.json'), JSON.stringify({ protocol: 'groth16', curve: 'bn128', nPublic: ZK_PUB_INDEX.COUNT }));
    const google = { enabled: true, clientId: 'cid-1', issuer: 'https://accounts.google.com', jwksUrl: 'http://127.0.0.1:9/jwks', authorizeUrl: 'https://accounts.google.com/o/oauth2/v2/auth', redirectUri: 'https://127.0.0.1:5100/google-relay' };
    const base = { google, dir, assetsOrigin: 'https://zkwrapper.zkd.test:5100' };
    const off = loadZkLogin(base);
    assert.deepEqual([off.public.enabled, off.public.reason, off.verifier], [false, 'not_shown', null]);
    assert.deepEqual([loadZkLogin({ ...base, proof: false }).public.reason], ['not_shown']);
    const on = loadZkLogin({ ...base, proof: true });
    assert.equal(on.public.enabled, true); assert.equal('reason' in on.public, false); assert.equal(on.verifier.enabled, true);
    assert.equal(loadZkLogin({ ...base, proof: true, google: { ...google, clientId: null } }).public.reason, 'no_google_id');
    fs.rmSync(path.join(dir, 'zklogin_like_vkey.json'));
    assert.equal(loadZkLogin({ ...base, proof: true }).public.reason, 'no_vkey');
    // 꺼진 서비스의 경로는 지금처럼 503 zklogin_disabled
    const app = express(); mountZkLogin(app, { verifier: off.verifier });
    const srv = await new Promise((r) => { const s = app.listen(0, '127.0.0.1', () => r(s)); });
    try {
      const b = `http://127.0.0.1:${srv.address().port}`;
      const v = await fetch(`${b}/api/rp/zklogin/verify`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
      assert.deepEqual([v.status, (await v.json()).reason], [503, 'zklogin_disabled']);
      const k = await fetch(`${b}/api/rp/zklogin/keys`);
      assert.deepEqual([k.status, (await k.json()).reason], [503, 'zklogin_disabled']);
    } finally { await new Promise((r) => srv.close(r)); }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

// ---- 2. 격리 스택 ----
// 첫 서비스(A) = zkONE 에 해당(래퍼 방식, 조건 없음) · C2 = zkTWO 에 해당(조건 서비스) · NW = 래퍼가 아닌 서비스(passkey-web)
const stack = await startIsolatedMode3Stack({ userMode: 'zkwrapper', walletHost: 'localhost', wrapper: true, rpEnv: { MODE3_WALLET_KIND: 'zkwrapper' },
  extraRps: [{ name: 'C2', env: { MODE3_WALLET_KIND: 'zkwrapper', MODE3_ALLOWED_COUNTRIES: 'KR,JP', MODE3_REQUIRE_DISCLOSURE: '1' } }, { name: 'NW', env: { MODE3_WALLET_KIND: 'passkey-web' } }] });
const { cia, rp } = stack;
const [, C2, NW] = stack.rps;
const stub = stack.oidc;
const provider = getProvider();
const AUD = (await cia.get('/.well-known/openid-configuration')).body.issuer;   // zkIdP 의 공개 주소(서명 글의 셋째 칸 = 토큰의 iss)
/** 쿠키 그릇 하나 = 브라우저 하나. 서비스마다 쿠키 이름이 다르다. */
function jar() {
  const m = new Map();
  const cookie = () => [...m].map(([k, v]) => `${k}=${v}`).join('; ');
  const take = (r) => { for (const sc of r.headers.getSetCookie()) { const first = sc.split(';')[0], i = first.indexOf('='); m.set(first.slice(0, i), first.slice(i + 1)); } };
  const call = async (c, p, init = {}) => {
    const r = await fetch(`${c.base}${p}`, { ...init, headers: { ...(init.headers ?? {}), ...(m.size ? { Cookie: cookie() } : {}) } });
    take(r);
    return { status: r.status, body: await r.json().catch(() => null), setCookie: r.headers.getSetCookie() };
  };
  return { m, get: (c, p) => call(c, p), post: (c, p, body) => call(c, p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body ?? {}) }) };
}
const infoOf = async (c) => (await c.get('/api/mode3/rp_info')).body;
const challenge = async (c = rp) => { const r = await c.post('/api/mode3/challenge'); assert.equal(r.status, 200, j(r.body)); return r.body; };
/** 한 사람 = Google 계정(sub) + 패스키(s_u). */
async function person(sub) {
  const uid = BigInt(uidOf(stub.provider, sub));
  const reg = await createRegistration(uid);
  return { sub, uid, s_u: reg.s_u, auid: reg.auid, attrs: [...TESTUSER_ATTRS], blind_u: randomScalar(), slot: null };
}
/** 래퍼 발급(/cia/issue) — 계정을 만들고 zk 세션 토큰을 받는다(r_s·r_rp 를 주면 그 서비스 로그인의 것). */
async function wrapIssue(who, arid, { r_s = randomScalar(), r_rp = randomScalar(), session = createSessionKey() } = {}) {
  const k = await generateRequestKey();
  const id_token = await stub.mint({ sub: who.sub, nonce: await wrapperNonce(k.pkE), extra: { email: `${who.sub}@example.com`, email_verified: true } });
  const max_height = BigInt(await provider.getBlockNumber()) + 300n;
  const built = await buildWrapperIssueBody({ uid: who.uid, s_u: who.s_u, linkKey: (await linkKeyOf(who.s_u)).address, blind_u: who.blind_u, attrs: who.attrs, arid: BigInt(arid), r_rp, r_s, session, chainid: 31337n, allowAgent: 0n, max_height });
  const sig = await signIssue(k.privateKey, built.body, AUD);
  const link_sig = await signLinkProof(linkKeyOf(who.s_u), { op: 'issue', auid: built.body.auid, key: (await wrapperNonce(k.pkE)).slice(WRAPPER_PREFIX.length) }, AUD);
  const r = await cia.post('/cia/issue', { id_token, pk_e: k.pkE, sig, link_sig, ...built.body });
  assert.equal(r.status, 200, j(r.body));
  if (who.slot === null) who.slot = r.body.slot;
  return { r, cred: r.body, req: built, session, r_s: BigInt(r_s), r_rp: BigInt(r_rp), blind_u: who.blind_u, user: who };
}
/** zkIdP 의 zkLogin 방식 세션 토큰(지갑이 하는 일) → { token, payload }. */
async function zklToken(who, arid, nonce) {
  const x = await zklTokenCall({ post: (p, b) => cia.post(p, b), mint: (n) => stub.mint({ sub: who.sub, nonce: n, extra: {} }), aud: AUD, auid: who.auid.toString(), arid: String(arid), nonce: String(nonce), link: linkKeyOf(who.s_u) });
  assert.equal(x.r.status, 200, j(x.r.body));
  return { token: x.r.body.id_token, payload: JSON.parse(Buffer.from(x.r.body.id_token.split('.')[1], 'base64url').toString('utf8')) };
}
/** 지갑이 계산하는 PPID' = Poseidon(H(iss), aud, sub, salt) — 서비스는 검증하지 못한다(D4). */
const ppidOf = async (who, payload) => (await zklPpid({ iss: payload.iss, aud: payload.aud, sub: payload.sub, salt: await zklSalt(who.s_u) })).toString();
const zklLogin = (b, c, body) => b.post(c, '/api/rp/zkl/login', body);
const accountsFile = (tag) => JSON.parse(fs.readFileSync(path.join(stack.dir, `mode3_${tag}_accounts.json`), 'utf8'));
const zkSessions = async (c = rp) => (await c.get('/api/mode3/sessions')).body.sessions.length;
try {
  const A = await infoOf(rp);
  const pk_CIA = await (async () => { const k = (await cia.get('/cia/public_keys')).body.pk_CIA; return { x: BigInt(k.x), y: BigInt(k.y) }; })();
  const zoe = await person('g-zoe');
  await wrapIssue(zoe, A.arid);   // 계정을 만든다(zkIdP 로 한 번 로그인한 사람)
  const zoeSub = (await zklSub(zoe.auid)).toString();
  const B1 = jar();
  let firstRs, firstPpid, firstAccount;

  // 2026-12-21(사용자 결정 T6 — "selective disclosure proof 빼고는 전부 똑같이"): 조건 서비스도 zkLogin 방식으로 세션을 만든다(스펙 D3 뒤집힘) — rp_info 에 세션 표시가 없다
  await t('⑪ rp_info.zkl — 래퍼 서비스는 조건 서비스든 아니든 { enabled:true }(세션 표시 없음), 래퍼가 아닌 서비스는 { enabled:false } 이고 경로가 404 not_found', async () => {
    assert.deepEqual(A.zkl, { enabled: true });
    assert.deepEqual((await infoOf(C2)).zkl, { enabled: true });
    assert.deepEqual((await infoOf(NW)).zkl, { enabled: false });
    const ch = await challenge(NW);
    const r = await zklLogin(jar(), NW, { id_token: 'x.y.z', ppid: '1', r_s: ch.r_s });
    assert.deepEqual([r.status, r.body?.reason], [404, 'not_found'], j(r.body));
  });
  await t('⑩ rp_info.zklogin: MODE3_RP_ZKLOGIN_PROOF 가 없으면 { enabled:false, reason:"not_shown" }', async () => {
    assert.equal(A.zklogin.enabled, false); assert.equal(A.zklogin.reason, 'not_shown');
  });
  // 2026-12-23(스펙 attacks-counter-multinode §2.1): 서비스 화면의 비교 카드를 걷었다 — 로그인 답은 { ok } 뿐이고, /api/rp/me 의 seen 은 화면이 쓰는 것(받은 토큰의 sub·aud·본문)만
  await t('① 정상: 쿠키 세션(via zkl), 답은 { ok:true } — /api/rp/me 의 seen = { protocol:zkl, issuer:zkidp, sub, aud(이 서비스의 arid), jwt }, zk 세션 맵은 그대로', async () => {
    const before = await zkSessions();
    const ch = await challenge();
    const { token, payload } = await zklToken(zoe, A.arid, ch.r_s);
    const ppid = await ppidOf(zoe, payload);
    const r = await zklLogin(B1, rp, { id_token: token, ppid, r_s: ch.r_s });
    assert.equal(r.status, 200, j(r.body));
    assert.deepEqual(r.body, { ok: true });   // 2026-12-21(T6): 세션 표시 없음 — 늘 세션이다
    assert.ok(r.setCookie.length > 0, '쿠키가 없다');
    const me = await B1.get(rp, '/api/rp/me');
    assert.equal(me.status, 200, j(me.body)); assert.equal(me.body.via, 'zkl');
    const s = me.body.seen;
    assert.deepEqual(Object.keys(s).sort(), ['aud', 'issuer', 'jwt', 'protocol', 'sub']);
    assert.deepEqual([s.protocol, s.issuer, s.sub, s.aud, s.jwt.payload.iss], ['zkl', 'zkidp', zoeSub, BigInt(A.arid).toString(), AUD]);
    assert.equal(s.jwt.payload.zkl_style, true); assert.equal(s.jwt.payload.nonce, ch.r_s); assert.equal('signature' in s.jwt, false);
    assert.ok(me.body.methods.zkl?.linkedAt); assert.equal(me.body.methods.zkid, null);
    assert.equal(await zkSessions(), before, 'zk 세션 맵이 바뀌었다');
    firstRs = ch.r_s; firstPpid = ppid; firstAccount = me.body.account;
    // 같은 사람이 다시 들어오면 같은 계정
    const ch2 = await challenge(); const t2 = await zklToken(zoe, A.arid, ch2.r_s);
    const B2 = jar(); assert.equal((await zklLogin(B2, rp, { id_token: t2.token, ppid, r_s: ch2.r_s })).status, 200);
    assert.equal((await B2.get(rp, '/api/rp/me')).body.account, firstAccount);
  });
  await t('① 계정 파일: 칸 zkl = { sub, ppid } 이고 zkid 칸은 비어 있다(PPID\' 는 zkid 칸에 가지 않는다); 관리자 로그인 기록은 via zkl·PPID 빈 값·계정 주소 없음', async () => {
    const st = accountsFile('rp'), a = st.accounts[firstAccount];
    assert.equal(a.zkid, null); assert.equal(a.zkl.sub, zoeSub); assert.equal(a.zkl.ppid, firstPpid); assert.equal(st.byZkl[zoeSub], firstAccount);
    assert.equal(Object.keys(st.byPPID).includes(firstPpid), false);
    const logins = (await rp.get('/api/mode3/logins', rp.adminHeaders)).body.logins.filter((l) => l.via === 'zkl');
    assert.ok(logins.length >= 2); for (const l of logins) { assert.equal(l.PPID, ''); assert.equal(l.account, null); assert.equal(l.rpAccount, firstAccount); }
    // 2026-12-24 셀프 피드백 고치기 G9(스펙 §2.4 — 서비스 관리자 화면의 식별자 값에 ⧉): 관리자 목록의 zkLogin 방식 줄에 그 계정의 sub — 관리자 인증 경로에만 싣는다
    for (const l of logins) assert.equal(l.zklSub, zoeSub, `zkLogin 방식 줄의 sub: ${j(l)}`);
    for (const l of (await rp.get('/api/mode3/logins', rp.adminHeaders)).body.logins.filter((x) => x.via !== 'zkl')) assert.equal('zklSub' in l, false, j(l));
    assert.equal((await rp.get('/api/mode3/logins')).status, 401, '관리자 인증 없이 로그인 목록이 열린다');
  });
  await t('③ 같은 r_s 를 다시 쓰면 401 bad_challenge — 새 토큰이어도; 모르는 r_s 도 같다', async () => {
    const { token, payload } = await zklToken(zoe, A.arid, firstRs);
    const r = await zklLogin(jar(), rp, { id_token: token, ppid: await ppidOf(zoe, payload), r_s: firstRs });
    assert.deepEqual([r.status, r.body.reason], [401, 'bad_challenge'], j(r.body));
    const r2 = await zklLogin(jar(), rp, { id_token: token, ppid: firstPpid, r_s: '12345' });
    assert.deepEqual([r2.status, r2.body.reason], [401, 'bad_challenge']);
  });
  await t('② nonce ≠ r_s 면 401 zkl_bad_token — 챌린지는 검증 전에 소비돼 맞는 토큰으로도 다시 못 쓴다', async () => {
    const ch = await challenge(), other = await challenge();
    const wrong = await zklToken(zoe, A.arid, other.r_s);
    const B = jar();
    const r = await zklLogin(B, rp, { id_token: wrong.token, ppid: firstPpid, r_s: ch.r_s });
    assert.deepEqual([r.status, r.body.reason], [401, 'zkl_bad_token'], j(r.body));
    assert.equal((await B.get(rp, '/api/rp/me')).status, 401);
    const right = await zklToken(zoe, A.arid, ch.r_s);
    const r2 = await zklLogin(B, rp, { id_token: right.token, ppid: firstPpid, r_s: ch.r_s });
    assert.deepEqual([r2.status, r2.body.reason], [401, 'bad_challenge'], j(r2.body));
  });
  await t('④ 다른 서비스(C2)의 arid 로 받은 토큰은 401 zkl_bad_token(aud) — 세션 없음', async () => {
    const ch = await challenge();
    const x = await zklToken(zoe, (await infoOf(C2)).arid, ch.r_s);
    const B = jar();
    const r = await zklLogin(B, rp, { id_token: x.token, ppid: await ppidOf(zoe, x.payload), r_s: ch.r_s });
    assert.deepEqual([r.status, r.body.reason], [401, 'zkl_bad_token'], j(r.body));
    assert.equal((await B.get(rp, '/api/rp/me')).status, 401);
  });
  await t('⑤ zk 세션 토큰(zkl_style 없음, /cia/issue 의 것)은 401 zkl_bad_token; 형식 오류는 챌린지를 쓰기 전에 400 malformed', async () => {
    const iss = await wrapIssue(zoe, A.arid);
    const ch = await challenge();
    const B = jar();
    const r = await zklLogin(B, rp, { id_token: iss.cred.id_token, ppid: firstPpid, r_s: ch.r_s });
    assert.deepEqual([r.status, r.body.reason], [401, 'zkl_bad_token'], j(r.body));
    assert.equal((await B.get(rp, '/api/rp/me')).status, 401);
    const ch2 = await challenge();
    const good = await zklToken(zoe, A.arid, ch2.r_s);
    for (const bad of [{ id_token: good.token, ppid: 'abc', r_s: ch2.r_s }, { id_token: good.token, ppid: '21888242871839275222246405745257275088548364400416034343698204186575808495617', r_s: ch2.r_s }, { id_token: good.token, ppid: firstPpid, r_s: 'x' }, { id_token: 5, ppid: firstPpid, r_s: ch2.r_s }, { ppid: firstPpid, r_s: ch2.r_s }, { id_token: 'a'.repeat(4097), ppid: firstPpid, r_s: ch2.r_s }]) {
      const x = await zklLogin(jar(), rp, bad); assert.deepEqual([x.status, x.body?.reason], [400, 'malformed'], j(bad).slice(0, 80));
    }
    const f = await fetch(`${rp.base}/api/rp/zkl/login`, { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: 'x' });
    assert.deepEqual([f.status, (await f.json()).reason], [415, 'json_only']);
    assert.equal((await zklLogin(jar(), rp, { id_token: good.token, ppid: firstPpid, r_s: ch2.r_s })).status, 200, '형식 오류가 챌린지를 썼다');
  });
  await t('⑦ 같은 sub 가 다른 ppid 를 대면 409 zkl_ppid_mismatch — 세션 없음·계정 그대로', async () => {
    const ch = await challenge();
    const x = await zklToken(zoe, A.arid, ch.r_s);
    const B = jar();
    const other = (BigInt(firstPpid) + 1n).toString();
    const r = await zklLogin(B, rp, { id_token: x.token, ppid: other, r_s: ch.r_s });
    assert.deepEqual([r.status, r.body.reason], [409, 'zkl_ppid_mismatch'], j(r.body));
    assert.equal((await B.get(rp, '/api/rp/me')).status, 401);
    assert.equal(r.setCookie.length, 0, '쿠키를 준다');
    assert.equal(accountsFile('rp').accounts[firstAccount].zkl.ppid, firstPpid);
  });
  await t('⑥ zkl_style 토큰을 zk 로그인(/api/mode3/login)의 id_token 으로 내면 bad_id_token — zk 세션이 생기지 않는다(맞는 세션 토큰이면 같은 흐름이 통과한다)', async () => {
    const before = await zkSessions();
    const ch = await challenge();
    const iss = await wrapIssue(zoe, A.arid, { r_s: BigInt(ch.r_s), r_rp: BigInt(ch.r_rp) });
    await stack.relayIfBehind();
    const { proof, publicSignals } = await proveV11(iss, { arid: A.arid, pk_CIA, provider, logAddress: cia.logAddress });
    const sig = await signChallenge(iss.session.wallet, ch.r_s);
    const z = await zklToken(zoe, A.arid, ch.r_s);
    const B = jar();
    const r = await B.post(rp, '/api/mode3/login', { proof, publicSignals, sig, r_s: ch.r_s, id_token: z.token });
    assert.equal(r.body.ok, false, j(r.body)); assert.equal(r.body.reason, 'bad_id_token', j(r.body));
    assert.equal(await zkSessions(), before); assert.equal((await B.get(rp, '/api/rp/me')).status, 401);
    // 대조: 같은 꼴에 그 발급의 세션 토큰이면 로그인된다
    const ch2 = await challenge();
    const iss2 = await wrapIssue(zoe, A.arid, { r_s: BigInt(ch2.r_s), r_rp: BigInt(ch2.r_rp) });
    await stack.relayIfBehind();
    const p2 = await proveV11(iss2, { arid: A.arid, pk_CIA, provider, logAddress: cia.logAddress });
    const ok = await B.post(rp, '/api/mode3/login', { proof: p2.proof, publicSignals: p2.publicSignals, sig: await signChallenge(iss2.session.wallet, ch2.r_s), r_s: ch2.r_s, id_token: iss2.cred.id_token });
    assert.equal(ok.body.ok, true, j(ok.body));
    // zk 로 로그인된 브라우저가 zkLogin 방식으로 들어오면: 쿠키 세션이 바뀌고(다른 계정 — 잇지 않는다) zk 세션 맵의 그 세션은 남는다
    const zkAccount = ok.body.account; assert.notEqual(zkAccount, firstAccount);
    const ch3 = await challenge(); const t3 = await zklToken(zoe, A.arid, ch3.r_s);
    const r3 = await zklLogin(B, rp, { id_token: t3.token, ppid: firstPpid, r_s: ch3.r_s });
    assert.equal(r3.status, 200, j(r3.body));
    const me = (await B.get(rp, '/api/rp/me')).body;
    assert.equal(me.via, 'zkl'); assert.equal(me.account, firstAccount);
    assert.equal(accountsFile('rp').accounts[firstAccount].zkid, null, 'zk 계정과 이어졌다');
    const alive = (await rp.post('/api/mode3/sessions/check', { r_s: [ch2.r_s] }, { Origin: stack.wallet.origin })).body.alive;
    assert.equal(alive[ch2.r_s], true, 'zk 세션을 지웠다');
    // zkLogin 방식 세션에서 zk 로그인의 "잇기(link)" 는 409 zkl_no_link — 계정을 잇지 않는다
    const ch4 = await challenge();
    const iss4 = await wrapIssue(zoe, A.arid, { r_s: BigInt(ch4.r_s), r_rp: BigInt(ch4.r_rp) });
    await stack.relayIfBehind();
    const p4 = await proveV11(iss4, { arid: A.arid, pk_CIA, provider, logAddress: cia.logAddress });
    const ln = await B.post(rp, '/api/mode3/login', { proof: p4.proof, publicSignals: p4.publicSignals, sig: await signChallenge(iss4.session.wallet, ch4.r_s), r_s: ch4.r_s, id_token: iss4.cred.id_token, link: true });
    assert.deepEqual([ln.status, ln.body.reason], [409, 'zkl_no_link'], j(ln.body));
    assert.equal(accountsFile('rp').accounts[firstAccount].zkid, null);
  });
  await t('⑨ 쿠키 장부: 입금 → 구매(ETH 가 보관 주소에 실제로 들어가고 computeAddress(ppid) 의 잔액은 0) → 잔액보다 큰 보관 출금은 서비스가 내고 노드가 받지 않음(400 insufficient_custody·잔액·로그인 그대로, 2026-12-18) → 보관 출금; /api/mode3/ledger(zk 세션 전용)는 401 no_session', async () => {
    const B = jar();
    const ch = await challenge(); const x = await zklToken(zoe, A.arid, ch.r_s);
    assert.equal((await zklLogin(B, rp, { id_token: x.token, ppid: firstPpid, r_s: ch.r_s })).status, 200);
    const zkLedger = await B.post(rp, '/api/mode3/ledger', { body: 'balance' });
    assert.deepEqual([zkLedger.status, zkLedger.body.reason], [401, 'no_session'], j(zkLedger.body));
    const bal0 = (await B.post(rp, '/api/rp/ledger', { body: 'balance' })).body;
    assert.equal(bal0.ok, true, j(bal0));
    const custody = bal0.balance.custodyAddress;
    assert.ok(/^0x[0-9a-fA-F]{40}$/.test(custody ?? ''), `보관 주소를 보이지 않는다: ${j(bal0.balance)}`);
    assert.equal(bal0.balance.account, null, 'PPID 계정 주소를 계산했다'); assert.equal(bal0.balance.ledger.ETH, '-');
    const held0 = await provider.getBalance(custody);
    const dep = (await B.post(rp, '/api/rp/ledger', { body: `deposit:${Date.now()}` })).body;
    assert.equal(dep.ok, true, j(dep));
    const buy = (await B.post(rp, '/api/rp/ledger', { body: `buy:0.01:${Date.now()}` })).body;
    assert.equal(buy.ok, true, j(buy));
    assert.equal(await provider.getBalance(custody) - held0, ethers.parseEther('0.01'));
    const shadow = await factoryAt(A.factoryAddress, provider).computeAddress(BigInt(firstPpid));
    assert.equal(await provider.getBalance(shadow), 0n, 'PPID\' 의 계정 주소에 ETH 가 갔다');
    const to = ethers.Wallet.createRandom().address;
    // 2026-12-18(사용자 지시 "출금을 초과해서 하면 rp에서 거절하는게 아니라 실제로 내고 거절당하는 걸로"): 잔액보다 큰 금액(1 ETH)·잔액과 같은 금액(수수료가 모자람)은 서비스가 미리 막지 않고
    // 그대로 낸다 — 노드가 받지 않아 400 insufficient_custody, 블록에 실린 거래는 없고 잔액·로그인 그대로. 다시 눌러도(새 시각) 같은 답
    const held1 = await provider.getBalance(custody), block1 = await provider.getBlockNumber();
    for (const amount of [ethers.parseEther('1'), held1, ethers.parseEther('1')]) {
      const over = await B.post(rp, '/api/rp/ledger', { body: `withdraw:${to}:${amount}:${Date.now()}` });
      assert.deepEqual([over.status, over.body.reason], [400, 'insufficient_custody'], j(over.body));
      assert.equal(over.body.balance?.ledger?.ETH_CUSTODY, '0.01', j(over.body.balance));
      await new Promise((r) => setTimeout(r, 5));   // 본문의 시각이 달라야 "쓴 본문" 에 걸리지 않는다
    }
    assert.equal(await provider.getBalance(custody), held1, '노드가 받지 않은 출금인데 잔액이 바뀌었다'); assert.equal(await provider.getBlockNumber(), block1, '노드가 받지 않은 출금인데 블록이 생겼다');
    assert.equal((await B.get(rp, '/api/rp/me')).status, 200, '받지 않은 출금 뒤 로그인이 풀렸다');
    const wei = ethers.parseEther('0.001');
    const wd = (await B.post(rp, '/api/rp/ledger', { body: `withdraw:${to}:${wei}:${Date.now()}` })).body;
    assert.equal(wd.ok, true, j(wd));
    assert.equal(await provider.getBalance(to), wei);
  });
  // 2026-12-21(사용자 결정 T6): 조건 서비스(C2 — 데모의 zkTWO)의 zkLogin 방식도 조건 없는 서비스와 같다 — 이 로그인에는 증명이 없어 조건을 확인하지 않는다(그 서비스의 Google 로그인과 같은 취급).
  // 그전(스펙 D3)에는 토큰만 확인하고 세션·계정을 만들지 않았다(session:false)
  await t('⑧ 조건 서비스(C2)도 같다: { ok:true } + 쿠키 세션(via zkl)·계정(칸 zkl)·로그인 기록, 같은 sub 가 다른 ppid 면 409 zkl_ppid_mismatch, 쿠키 장부(입금) — 틀린 토큰은 거절', async () => {
    const C2i = await infoOf(C2);
    const loginsBefore = (await C2.get('/api/mode3/logins', C2.adminHeaders)).body.logins.length;
    const B = jar();
    const ch = await challenge(C2);
    const x = await zklToken(zoe, C2i.arid, ch.r_s);
    const ppid = await ppidOf(zoe, x.payload);
    const r = await zklLogin(B, C2, { id_token: x.token, ppid, r_s: ch.r_s });
    assert.equal(r.status, 200, j(r.body));
    assert.deepEqual(r.body, { ok: true });
    assert.ok(r.setCookie.length > 0, '쿠키가 없다');
    const me = await B.get(C2, '/api/rp/me'); assert.equal(me.status, 200, j(me.body)); assert.equal(me.body.via, 'zkl');
    assert.deepEqual([me.body.seen.protocol, me.body.seen.aud, me.body.seen.sub], ['zkl', BigInt(C2i.arid).toString(), zoeSub]);
    assert.equal((await C2.get('/api/mode3/logins', C2.adminHeaders)).body.logins.length, loginsBefore + 1, '로그인 기록이 없다');
    // 2026-12-15(미뤄 둔 Minor — Task 2 검토 M-6): 파일이 없을 때의 빈 대체값으로 헛돌지 않게 — C2 의 계정 파일은 기동 때(보관 키) 생긴다
    assert.ok(fs.existsSync(path.join(stack.dir, 'mode3_rp2_accounts.json')), '시험 전제: C2 의 계정 파일(mode3_rp2_accounts.json)이 없다 — 다른 파일을 보고 있다');
    const st = accountsFile('rp2'); assert.equal(st.byZkl?.[zoeSub], me.body.account); assert.equal(st.accounts[me.body.account].zkl.ppid, ppid);
    // 같은 사람의 다른 ppid 는 조건 없는 서비스처럼 409 — 고정된다
    const ch2 = await challenge(C2); const x2 = await zklToken(zoe, C2i.arid, ch2.r_s);
    const r2 = await zklLogin(jar(), C2, { id_token: x2.token, ppid: (BigInt(ppid) + 1n).toString(), r_s: ch2.r_s });
    assert.deepEqual([r2.status, r2.body.reason], [409, 'zkl_ppid_mismatch'], j(r2.body));
    // 쿠키 장부: 조건을 확인하지 않는다(증명이 없는 로그인 — Google 로그인과 같다)
    const dep = (await B.post(C2, '/api/rp/ledger', { body: `deposit:${Date.now()}` })).body; assert.equal(dep.ok, true, j(dep));
    const ch3 = await challenge(C2);
    const wrong = await zklToken(zoe, A.arid, ch3.r_s);
    const r3 = await zklLogin(jar(), C2, { id_token: wrong.token, ppid, r_s: ch3.r_s });
    assert.deepEqual([r3.status, r3.body.reason], [401, 'zkl_bad_token']);
  });
  // ---- 공격 ②(스펙 2026-12-23 attacks-counter-multinode §2.3): 서비스가 가진 식별자 전부를 내보내고, 두 서비스의 내보내기를 맞추는 식(mode3/common/attack_link.js)에 넣는다 ----
  const exportOf = async (c) => { const r = await c.get('/api/mode3/admin/attack/export', c.adminHeaders); assert.equal(r.status, 200, j(r.body)); return r.body; };
  await t('⑫ 내보내기: 관리자 인증이 없거나 틀리면 401 — 답은 { service:{ name, arid, origin }, exportedAt, records:[{ via, at, ids }] }', async () => {
    assert.equal((await rp.get('/api/mode3/admin/attack/export')).status, 401);
    assert.equal((await rp.get('/api/mode3/admin/attack/export', { 'X-RP-Admin-Secret': 'wrong' })).status, 401);
    const e = await exportOf(rp);
    assert.deepEqual(Object.keys(e).sort(), ['exportedAt', 'records', 'service']);
    assert.deepEqual([e.service.name, e.service.arid, e.service.origin], [A.name, String(A.arid), A.origin]);
    assert.ok(Math.abs(Date.parse(e.exportedAt) - Date.now()) < 60_000, e.exportedAt);
    for (const x of e.records) { assert.deepEqual(Object.keys(x).sort(), ['at', 'ids', 'via'], j(x)); assert.ok(['zkl', 'zkid'].includes(x.via), j(x)); }
  });
  await t('⑫ 내보내기의 줄: zkLogin 방식 = sub·ppid·보관 계정 주소(줄이지 않은 값), zkIdP 로 로그인 = ppid·계정 주소·pk_i·auid_s·arid_s·r_s(줄이지 않은 값)', async () => {
    const e = await exportOf(rp), zl = e.records.filter((x) => x.via === 'zkl'), zk = e.records.filter((x) => x.via === 'zkid');
    assert.ok(zl.length >= 3 && zk.length >= 1, j(e.records.map((x) => x.via)));
    for (const x of zl) {
      assert.deepEqual(Object.keys(x.ids).sort(), ['custodyAddress', 'ppid', 'sub'], j(x));
      assert.deepEqual([x.ids.sub, x.ids.ppid], [zoeSub, firstPpid]); assert.ok(/^0x[0-9a-fA-F]{40}$/.test(x.ids.custodyAddress), j(x));
    }
    assert.equal(new Set(zl.map((x) => x.ids.custodyAddress)).size, 1, '같은 계정의 보관 주소가 줄마다 다르다');
    for (const x of zk) {
      // r_rp(2026-12-24 사용자 결정 D1): 그 로그인에서 서비스가 정한 값 — 공격 ③ 에서 auid_s 와 함께 zkIdP 에 건네면 zkIdP 가 다시 계산해 사용자를 찾는다
      assert.deepEqual(Object.keys(x.ids).sort(), ['account', 'arid_s', 'auid_s', 'pk_i', 'ppid', 'r_rp', 'r_s'], j(x));
      for (const k of ['ppid', 'pk_i', 'auid_s', 'arid_s', 'r_s', 'r_rp']) assert.ok(/^[0-9]{10,}$/.test(x.ids[k]), `${k}: ${x.ids[k]}`);   // r_s 를 줄이지 않는다(로그인 목록은 앞 8자…)
      assert.equal(x.ids.account, await factoryAt(A.factoryAddress, provider).computeAddress(BigInt(x.ids.ppid)));
    }
  });
  await t('⑫ 두 서비스의 내보내기를 맞추면 zkLogin 방식 줄만 이어진다 — 모든 쌍이 같은 sub 로(PPID·보관 주소는 서비스마다 다르다), zkIdP 줄은 0쌍; 같은 서비스끼리는 same_service', async () => {
    await import('../mode3/common/attack_link.js');
    const L = globalThis.AttackLink;
    const mine = await exportOf(rp), theirs = await exportOf(C2);
    const r = L.link(mine, JSON.stringify(theirs));
    assert.equal(r.error, null, j(r));
    const nz = (e) => e.records.filter((x) => x.via === 'zkl').length;
    assert.ok(nz(theirs) >= 1, '시험 전제: C2 에 zkLogin 방식 줄이 있다');
    assert.deepEqual(r.summary.zkl, { mine: nz(mine), theirs: nz(theirs), linked: nz(mine) * nz(theirs) });
    assert.equal(r.summary.zkid.linked, 0); assert.ok(r.summary.zkid.mine >= 1, j(r.summary));
    assert.equal(r.pairs.length, nz(mine) * nz(theirs));
    for (const p of r.pairs) assert.deepEqual(p.same, [{ nameMine: 'sub', nameTheirs: 'sub', value: zoeSub }], j(p.same));
    assert.equal(L.link(mine, mine).error, 'same_service');
  });
  await t('⑩ MODE3_RP_ZKLOGIN_PROOF=1 로 다시 띄우면 종전대로 — 이 서비스는 Google 클라이언트 ID 가 없어 no_google_id', async () => {
    await stack.restartRp({ MODE3_RP_ZKLOGIN_PROOF: '1' });
    const z = (await infoOf(rp)).zklogin;
    assert.deepEqual([z.enabled, z.reason], [false, 'no_google_id']);
    const v = await rp.post('/api/rp/zklogin/verify', {});
    assert.deepEqual([v.status, v.body.reason], [503, 'zklogin_disabled']);
  });
  // 2026-12-25 셀프 피드백(논문 G4 — AA 는 그 성명이 어느 서비스의 것인지 모른다): 서비스가 zkIdP 의 발급자 정보·공개키를 **로그인 검증 중에** 받으면, 받는 것을 전부 적는 zkIdP 가
  // 발급 몇 초 뒤에 온 그 요청의 원 주소로 "방금 발급한 로그인의 서비스" 를 안다(잰 값: 재기동 뒤 첫 로그인에서 발급 3.4초 뒤 openid-configuration·jwks.json — 10분 캐시가 지난 뒤의 로그인도 같다).
  // 받는 때는 로그인과 무관해야 한다: 기동 때와 고정 주기(MODE3_IDP_KEYS_REFRESH_MS)에만. 서비스 ↔ zkIdP 사이에 기록하는 프록시를 두고 본다(이 파일의 마지막 사례 — 재기동의 설정은 쌓인다)
  await t('⑬ 서비스는 zkIdP 의 발급자 정보·공개키를 기동 때와 고정 주기에만 받는다 — 세션 토큰을 실은 zk 로그인은 재기동 직후에도 그 요청을 일으키지 않고, 주기의 요청은 로그인 없이 온다', async () => {
    const seen = [], target = new URL(cia.base), sleep = (ms) => new Promise((r) => setTimeout(r, ms));
    const srv = http.createServer((req, res) => {
      seen.push({ at: Date.now(), path: req.url.split('?')[0] });
      const p = http.request({ host: target.hostname, port: target.port, method: req.method, path: req.url, headers: { ...req.headers, host: target.host } }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); });
      p.on('error', () => { res.statusCode = 502; res.end(); }); req.pipe(p);
    });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const via = `http://127.0.0.1:${srv.address().port}`;
    const keyReqs = (from = 0) => seen.filter((x) => x.at >= from && x.path.startsWith('/.well-known/')).map((x) => x.path);
    const both = (list) => list.includes('/.well-known/openid-configuration') && list.includes('/.well-known/jwks.json');
    const waitFor = async (f, ms) => { const t0 = Date.now(); while (!f() && Date.now() - t0 < ms) await sleep(100); return f(); };
    try {
      // ① 주기를 길게(10분) 띄운다 — 기동 때 로그인 없이 받고, 그 뒤 로그인은 아무것도 받지 않는다
      await stack.restartRp({ MODE3_CIA_URL: via, MODE3_IDP_KEYS_REFRESH_MS: '600000' });
      assert.ok(await waitFor(() => both(keyReqs()), 5000), `기동 때 받지 않았다(로그인 전): ${j(keyReqs())}`);
      const t1 = Date.now() + 1;
      const ch = await challenge();
      const iss = await wrapIssue(zoe, A.arid, { r_s: BigInt(ch.r_s), r_rp: BigInt(ch.r_rp) });
      await stack.relayIfBehind();
      const p = await proveV11(iss, { arid: A.arid, pk_CIA, provider, logAddress: cia.logAddress });
      const ok = await jar().post(rp, '/api/mode3/login', { proof: p.proof, publicSignals: p.publicSignals, sig: await signChallenge(iss.session.wallet, ch.r_s), r_s: ch.r_s, id_token: iss.cred.id_token });
      assert.equal(ok.body.ok, true, j(ok.body));
      assert.deepEqual(keyReqs(t1), [], '로그인이 zkIdP 에 발급자 정보·공개키 요청을 일으켰다');
      // ② 주기를 짧게(1.5초) 띄운다 — 로그인 없이 주기마다 온다
      const t2a = Date.now();
      await stack.restartRp({ MODE3_IDP_KEYS_REFRESH_MS: '1500' });
      assert.ok(await waitFor(() => both(keyReqs(t2a)), 5000), `둘째 기동 때 받지 않았다: ${j(keyReqs(t2a))}`);   // 이 기동 뒤의 요청만 센다(검토 — 그전에는 첫 기동의 요청까지 세어 늘 참이었다)
      const t2 = Date.now() + 1;
      assert.ok(await waitFor(() => keyReqs(t2).filter((x) => x.endsWith('/jwks.json')).length >= 2, 6000), `주기의 요청이 오지 않았다(로그인 없이 6초): ${j(keyReqs(t2))}`);
      // 틀린 주기는 기동을 거부한다(다른 설정 값과 같게). 이 뒤로는 서비스가 떠 있지 않다 — 이 파일의 마지막 단언이어야 한다
      await assert.rejects(() => stack.restartRp({ MODE3_IDP_KEYS_REFRESH_MS: '10' }), /기동 실패[\s\S]*MODE3_IDP_KEYS_REFRESH_MS/, '틀린 주기로도 떴다');
    } finally { await new Promise((r) => { srv.close(r); srv.closeAllConnections?.(); }); }   // 살아 있는 연결을 끊어야 close 가 끝난다
  });
} finally {
  await stack.stop();
  provider.destroy?.();   // 2026-12-13(최종 회귀): 체인 공급자가 열려 있어 "모두 통과" 뒤에도 프로세스가 끝나지 않았다 — chain 그룹이 멈췄다
}
if (fails) { console.log(`\n${fails}건 실패`); process.exit(1); }
console.log('\n모두 통과');
process.exit(0);
