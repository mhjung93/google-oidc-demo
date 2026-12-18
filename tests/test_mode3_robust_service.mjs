// tests/test_mode3_robust_service.mjs — 서비스 서버의 이상행동(2026-12-19 점검 A — "어떤 이상행동을 해도 동작 후 실패"): 순서 밖의 직접 요청·다른 탭의 세션·체인이 끊긴 때가
// 사유 있는 실패로 끝나는지. 격리 zkIdP(래퍼) + 서비스 하나(zkwrapper). 서비스의 체인 RPC 는 이 시험의 대리 서버를 거친다 — 체인 호출 일부를 일부러 실패시킨다.
// :8545·build/mode3 필요. (chain)
import assert from 'node:assert/strict';
import http from 'node:http';
import { ethers } from 'ethers';
import { startIsolatedMode3Stack } from './helpers/isolated_mode3_stack.mjs';
import { getProvider } from './helpers/mode3_chain.mjs';
import { proveV11, TESTUSER_ATTRS } from './helpers/mode3_flow.mjs';
import { linkKeyOf, zklTokenCall } from './helpers/mode3_zkl_flow.mjs';
import { createRegistration, createSessionKey, buildWrapperIssueBody, signChallenge } from '../lib/mode3_wallet.js';
import { WRAPPER_PREFIX, generateRequestKey, wrapperNonce, signIssue } from '../lib/mode3_wrapper_auth.js';
import { signLinkProof } from '../lib/mode3_link_key.js';
import { uidOf } from '../lib/mode3_oidc_nonce.js';
import { randomScalar } from '../lib/mode3_credential.js';
import { zklSalt, zklPpid } from '../lib/mode3_zkl.js';

const j = (o) => JSON.stringify(o, (k, v) => (typeof v === 'bigint' ? v.toString() : v));
let fails = 0; async function t(n, f) { try { await f(); console.log('ok   -', n); } catch (e) { fails++; console.log('FAIL -', n, '\n      ', e.stack ?? e.message); } }

// 체인 대리 서버 — fail(msg) 가 참인 JSON-RPC 호출은 503 으로 끊는다(서비스가 보기에 체인 RPC 가 응답하지 않는다). 나머지는 :8545 로 넘긴다.
const CHAIN = process.env.CIA_RPC_URL || 'http://127.0.0.1:8545';
const proxy = { fail: null };
const proxySrv = http.createServer(async (req, res) => {
  let body = ''; for await (const c of req) body += c;
  let msg = null; try { msg = JSON.parse(body); } catch { msg = null; }
  const list = Array.isArray(msg) ? msg : [msg];
  if (proxy.fail && list.some((m) => m && proxy.fail(m))) { res.writeHead(503, { 'Content-Type': 'text/plain' }); res.end('chain down (test)'); return; }
  try {
    const r = await fetch(CHAIN, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body });
    res.writeHead(r.status, { 'Content-Type': 'application/json' }); res.end(await r.text());
  } catch { res.writeHead(502); res.end(); }
});
await new Promise((r) => proxySrv.listen(0, '127.0.0.1', r));
const PROXY_URL = `http://127.0.0.1:${proxySrv.address().port}`;
const COMPUTE_ADDRESS = ethers.id('computeAddress(uint256)').slice(0, 10);
const isComputeAddress = (m) => m.method === 'eth_call' && String(m.params?.[0]?.data ?? m.params?.[0]?.input ?? '').startsWith(COMPUTE_ADDRESS);

const stack = await startIsolatedMode3Stack({ userMode: 'zkwrapper', walletHost: 'localhost', wrapper: true, rpEnv: { MODE3_WALLET_KIND: 'zkwrapper', CIA_RPC_URL: PROXY_URL } });
const { cia, rp } = stack;
const stub = stack.oidc;
const provider = getProvider();
const AUD = (await cia.get('/.well-known/openid-configuration')).body.issuer;
/** 쿠키 그릇 하나 = 브라우저 하나. */
function jar() {
  const m = new Map();
  const cookie = () => [...m].map(([k, v]) => `${k}=${v}`).join('; ');
  const take = (r) => { for (const sc of r.headers.getSetCookie()) { const first = sc.split(';')[0], i = first.indexOf('='); m.set(first.slice(0, i), first.slice(i + 1)); } };
  const call = async (c, p, init = {}) => {
    const r = await fetch(`${c.base}${p}`, { ...init, headers: { ...(init.headers ?? {}), ...(m.size ? { Cookie: cookie() } : {}) } });
    take(r);
    return { status: r.status, body: await r.json().catch(() => null) };
  };
  return { m, get: (c, p) => call(c, p), post: (c, p, body) => call(c, p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body ?? {}) }) };
}
const challenge = async (c = rp) => { const r = await c.post('/api/mode3/challenge'); assert.equal(r.status, 200, j(r.body)); return r.body; };
async function person(sub) {
  const uid = BigInt(uidOf(stub.provider, sub));
  const reg = await createRegistration(uid);
  return { sub, uid, s_u: reg.s_u, auid: reg.auid, attrs: [...TESTUSER_ATTRS], blind_u: randomScalar(), slot: null };
}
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
let pk_CIA = null;
/** zkIdP 로그인 한 번(브라우저 B 의 쿠키 세션) → 그 r_s. */
async function zkLogin(B, who, arid) {
  const ch = await challenge();
  const iss = await wrapIssue(who, arid, { r_s: BigInt(ch.r_s), r_rp: BigInt(ch.r_rp) });
  await stack.relayIfBehind();
  const p = await proveV11(iss, { arid, pk_CIA, provider, logAddress: cia.logAddress });
  const r = await B.post(rp, '/api/mode3/login', { proof: p.proof, publicSignals: p.publicSignals, sig: await signChallenge(iss.session.wallet, ch.r_s), r_s: ch.r_s, id_token: iss.cred.id_token });
  assert.equal(r.body?.ok, true, j(r.body));
  return { r_s: String(r.body.r_s), PPID: r.body.PPID, account: r.body.account };
}
/** zkLogin 방식 로그인(보관 계정의 쿠키 세션). */
async function zklLogin(B, who, arid) {
  const ch = await challenge();
  const x = await zklTokenCall({ post: (p, b) => cia.post(p, b), mint: (n) => stub.mint({ sub: who.sub, nonce: n, extra: {} }), aud: AUD, auid: who.auid.toString(), arid: String(arid), nonce: String(ch.r_s), link: linkKeyOf(who.s_u) });
  assert.equal(x.r.status, 200, j(x.r.body));
  const token = x.r.body.id_token, payload = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'));
  const ppid = (await zklPpid({ iss: payload.iss, aud: payload.aud, sub: payload.sub, salt: await zklSalt(who.s_u) })).toString();
  const r = await B.post(rp, '/api/rp/zkl/login', { id_token: token, ppid, r_s: ch.r_s });
  assert.equal(r.status, 200, j(r.body));
}
try {
  const A = (await rp.get('/api/mode3/rp_info')).body;
  pk_CIA = await (async () => { const k = (await cia.get('/cia/public_keys')).body.pk_CIA; return { x: BigInt(k.x), y: BigInt(k.y) }; })();
  const ann = await person('g-ann'), bob = await person('g-bob');
  await wrapIssue(ann, A.arid); await wrapIssue(bob, A.arid);   // 두 사람의 계정(zkIdP 로 한 번씩 로그인한 사람)

  // A#2(판정 P3): 한 브라우저의 탭 둘 — 탭 1 이 아는 세션은 ann 의 것인데, 탭 2 가 로그아웃하고 bob 으로 다시 로그인해 쿠키가 bob 의 세션이 됐다.
  // 탭 1 의 입금·구매·잔액은 그 탭이 아는 r_s 를 싣고 — 서버는 쿠키의 세션과 다르면 401 session_switched(bob 의 장부를 움직이지 않는다)
  await t('A#2 탭 1 이 아는 세션(r_s)과 쿠키의 세션이 다르면 /api/mode3/ledger 는 401 session_switched — 장부가 움직이지 않는다; 같으면 지금처럼, r_s 가 없으면(직접 요청) 지금처럼', async () => {
    const B = jar();
    const a = await zkLogin(B, ann, A.arid);
    await B.post(rp, '/api/mode3/logout', { r_s: a.r_s }); await B.post(rp, '/api/rp/logout', {});
    const b = await zkLogin(B, bob, A.arid);
    const krw0 = (await B.post(rp, '/api/mode3/ledger', { body: 'balance', r_s: b.r_s })).body.balance.ledger.KRW;
    for (const body of [`deposit:${Date.now()}`, `buy:0.001:${Date.now()}`, 'balance']) {
      const r = await B.post(rp, '/api/mode3/ledger', { body, r_s: a.r_s });
      assert.deepEqual([r.status, r.body?.reason], [401, 'session_switched'], `${body}: ${j(r.body)}`);
      assert.equal(r.body.balance, undefined, '다른 세션의 잔액을 돌려줬다');
    }
    assert.equal((await B.post(rp, '/api/mode3/ledger', { body: 'balance', r_s: b.r_s })).body.balance.ledger.KRW, krw0, 'bob 의 장부가 움직였다');
    const ok = await B.post(rp, '/api/mode3/ledger', { body: `deposit:${Date.now()}`, r_s: b.r_s });
    assert.equal(ok.status, 200, j(ok.body));
    const bare = await B.post(rp, '/api/mode3/ledger', { body: 'balance' });
    assert.equal(bare.status, 200, j(bare.body));
    for (const bad of ['abc', 5, '']) { const r = await B.post(rp, '/api/mode3/ledger', { body: 'balance', r_s: bad }); assert.deepEqual([r.status, r.body?.reason], [400, 'malformed'], j(bad)); }
  });

  // A#4(판정 P4): zkIdP 로그인으로 만든 쿠키 세션은 서비스 보관 키로 서명하는 쿠키 장부(/api/rp/ledger)의 움직이는 요청을 쓰지 못한다 — 409 use_zk_session.
  // 읽기(balance)는 그대로. /api/rp/me 는 그 쿠키의 세션 값(r_s)을 함께 줘 화면이 되살린다
  await t('A#4 zkIdP 쿠키 세션의 /api/rp/ledger 입금·구매·출금은 409 use_zk_session(보관 주소로 가지 않는다) — 읽기는 200; /api/rp/me 는 r_s 를 준다(zkLogin 방식 쿠키에는 없다)', async () => {
    const B = jar();
    const a = await zkLogin(B, ann, A.arid);
    const custody = (await B.post(rp, '/api/rp/ledger', { body: 'balance' })).body;
    assert.equal(custody.ok, true, j(custody));
    const to = ethers.Wallet.createRandom().address;
    for (const body of [`deposit:${Date.now()}`, `buy:0.001:${Date.now()}`, `withdraw:${to}:1000:${Date.now()}`]) {
      const r = await B.post(rp, '/api/rp/ledger', { body });
      assert.deepEqual([r.status, r.body?.reason], [409, 'use_zk_session'], `${body}: ${j(r.body)}`);
    }
    const me = await B.get(rp, '/api/rp/me');
    assert.equal(me.status, 200, j(me.body)); assert.equal(me.body.via, 'zkid'); assert.equal(me.body.r_s, a.r_s);
    const Z = jar(); await zklLogin(Z, ann, A.arid);
    const zme = await Z.get(rp, '/api/rp/me'); assert.equal(zme.body.via, 'zkl'); assert.equal('r_s' in zme.body, false, j(Object.keys(zme.body)));
  });
} finally {
  await stack.stop();
  provider.destroy?.();
  await new Promise((r) => proxySrv.close(r));
}
if (fails) { console.log(`\n${fails}건 실패`); process.exit(1); }
console.log('\n모두 통과');
process.exit(0);
