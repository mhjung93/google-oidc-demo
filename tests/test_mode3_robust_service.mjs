// tests/test_mode3_robust_service.mjs — 서비스 서버의 이상행동(2026-12-19 점검 A — "어떤 이상행동을 해도 동작 후 실패"): 순서 밖의 직접 요청·다른 탭의 세션·체인이 끊긴 때가
// 사유 있는 실패로 끝나는지. 격리 zkIdP(래퍼) + 서비스 하나(zkwrapper). 서비스의 체인 RPC 는 이 시험의 대리 서버를 거친다 — 체인 호출 일부를 일부러 실패시킨다.
// :8545·build/mode3 필요. (chain)
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import vm from 'node:vm';
import { ethers } from 'ethers';
import { createShare } from '../lib/mode3_trace.js';
import { PUB_INDEX, TX_PUB_INDEX, walletInterface } from '../lib/mode3_onchain.js';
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
  return { r_s: String(r.body.r_s), PPID: r.body.PPID, account: r.body.account, pk_i: String(p.publicSignals[PUB_INDEX.PK_I]) };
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

  // A#9: 기기 시계가 서버와 5분 넘게 다르면 — 같은 본문을 다시 보낸 것(request_replayed)과 다른 사유(request_clock_skew)로 거절한다. 다시 눌러도 같은 거절이므로 할 일이 다르다
  await t('A#9 입금·구매 본문의 시각이 5분 넘게 어긋나면 409 request_clock_skew(처리 안 함) — 같은 본문을 다시 보내면 409 request_replayed', async () => {
    const B = jar();
    const a = await zkLogin(B, ann, A.arid);
    assert.equal((await B.post(rp, '/api/mode3/ledger', { body: `deposit:${Date.now()}`, r_s: a.r_s })).status, 200);   // 구매는 원화 검사가 먼저다 — 원화를 넣어 둔다
    const krw0 = (await B.post(rp, '/api/mode3/ledger', { body: 'balance', r_s: a.r_s })).body.balance.ledger.KRW;
    for (const body of [`deposit:${Date.now() - 10 * 60_000}`, `deposit:${Date.now() + 10 * 60_000}`, `buy:0.001:${Date.now() - 10 * 60_000}`]) {
      const r = await B.post(rp, '/api/mode3/ledger', { body, r_s: a.r_s });
      assert.deepEqual([r.status, r.body?.reason], [409, 'request_clock_skew'], `${body}: ${j(r.body)}`);
    }
    assert.equal((await B.post(rp, '/api/mode3/ledger', { body: 'balance', r_s: a.r_s })).body.balance.ledger.KRW, krw0);
    const body = `deposit:${Date.now()}`;
    assert.equal((await B.post(rp, '/api/mode3/ledger', { body, r_s: a.r_s })).status, 200);
    const again = await B.post(rp, '/api/mode3/ledger', { body, r_s: a.r_s });
    assert.deepEqual([again.status, again.body?.reason], [409, 'request_replayed'], j(again.body));
  });

  // A#16·A#17(판정 P6): 보관 출금의 금액 — 0 은 bad_amount, uint256 안의 큰 수는 미리 막지 않고 낸다(노드가 받지 않으면 insufficient_custody), uint256 밖은 bad_amount
  // 2026-12-22(사용자 결정 D1): 0 ETH 출금은 미리 막지 않는다 — 보관 계정의 단순 송금으로 그대로 낸다(가스는 그 계정의 잔고). 그전에는 400 bad_amount 였다
  await t('A#17·D1 보관 출금: 0 은 실제로 낸다(200 + 거래 해시, 영수증 status 1·value 0), 31자리 wei 는 실제로 내고 노드가 받지 않아 400 insufficient_custody, 2^256 이상·79자리는 400 bad_amount', async () => {
    const Z = jar(); await zklLogin(Z, bob, A.arid);
    const to = ethers.Wallet.createRandom().address;
    assert.equal((await Z.post(rp, '/api/rp/ledger', { body: `deposit:${Date.now()}` })).status, 200);
    { const b = await Z.post(rp, '/api/rp/ledger', { body: `buy:0.001:${Date.now()}` }); assert.equal(b.status, 200, `시험 전제(가스를 낼 보관 잔고): ${j(b.body)}`); }
    const zero = await Z.post(rp, '/api/rp/ledger', { body: `withdraw:${to}:0:${Date.now()}` });
    assert.equal(zero.status, 200, `0 ETH 출금을 내지 않았다: ${j(zero.body)}`); assert.equal(zero.body.ok, true, j(zero.body)); assert.match(String(zero.body.txHash ?? ''), /^0x[0-9a-fA-F]{64}$/, j(zero.body));
    { const rc = await provider.getTransactionReceipt(zero.body.txHash), tx = await provider.getTransaction(zero.body.txHash);
      assert.equal(rc?.status, 1, j(rc)); assert.equal(tx.value, 0n); assert.equal(String(tx.to).toLowerCase(), to.toLowerCase()); }
    const big = await Z.post(rp, '/api/rp/ledger', { body: `withdraw:${to}:${'1'.repeat(31)}:${Date.now()}` });
    assert.deepEqual([big.status, big.body?.reason], [400, 'insufficient_custody'], j(big.body));
    for (const w of [(2n ** 256n).toString(), '9'.repeat(79)]) {
      const r = await Z.post(rp, '/api/rp/ledger', { body: `withdraw:${to}:${w}:${Date.now()}` });
      assert.deepEqual([r.status, r.body?.reason], [400, 'bad_amount'], `${w.length}자리: ${j(r.body)}`);
    }
  });

  // A#20: 직접 요청의 봉투 — 큰 본문은 413 payload_too_large, /api 아래의 없는 경로·틀린 메서드는 JSON 404 not_found(HTML 이 아니다)
  await t('A#20 300kb 본문은 413 payload_too_large, GET /api/mode3/login·없는 /api 경로는 404 JSON not_found', async () => {
    const big = await fetch(`${rp.base}/api/mode3/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ x: 'a'.repeat(300 * 1024) }) });
    assert.deepEqual([big.status, (await big.json().catch(() => null))?.reason], [413, 'payload_too_large']);
    for (const [m, path] of [['GET', '/api/mode3/login'], ['GET', '/api/nope'], ['POST', '/api/mode3/nope']]) {
      const r = await fetch(`${rp.base}${path}`, { method: m, ...(m === 'POST' ? { headers: { 'Content-Type': 'application/json' }, body: '{}' } : {}) });
      assert.equal(r.status, 404, `${m} ${path}`); assert.match(r.headers.get('content-type') ?? '', /json/, `${m} ${path}`);
      assert.equal((await r.json()).reason, 'not_found', `${m} ${path}`);
    }
  });

  // A#23: 장부에 반영한 뒤 잔액을 다시 읽다가 체인 호출(계정 주소 계산)이 실패해도 반영된 요청은 ok 로 답한다 — 500 이면 다시 눌러 두 번 처리된다
  await t('A#23 입금을 반영한 뒤 계정 주소 계산(체인)이 실패해도 200 ok·depositedKrw — 잔액의 계정 주소만 null', async () => {
    const B = jar();
    const a = await zkLogin(B, ann, A.arid);
    proxy.fail = isComputeAddress;
    try {
      const r = await B.post(rp, '/api/mode3/ledger', { body: `deposit:${Date.now()}`, r_s: a.r_s });
      assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.ok, true); assert.equal(r.body.depositedKrw, '1000000');
      assert.equal(r.body.balance?.account ?? null, null, j(r.body.balance));
    } finally { proxy.fail = null; }
  });

  // L11(남긴 것 5부 — A#23 과 같은 꼴): 구매 직전 계정 주소 계산(체인)이 실패하면 — 원화를 빼기 전이다 — 사유 없는 500 이 아니라 사유 있는 실패, 원화는 그대로
  await t('L11 구매 직전 계정 주소 계산(체인)이 실패하면 503 chain_unavailable — 원화가 빠지지 않고, 체인이 돌아오면 다시 누른 구매가 된다', async () => {
    const B = jar();
    const a = await zkLogin(B, ann, A.arid);
    assert.equal((await B.post(rp, '/api/mode3/ledger', { body: `deposit:${Date.now()}`, r_s: a.r_s })).status, 200);
    const krw = async () => (await B.post(rp, '/api/mode3/ledger', { body: 'balance', r_s: a.r_s })).body.balance.ledger.KRW;
    const krw0 = await krw();
    proxy.fail = isComputeAddress;
    let r;
    try { r = await B.post(rp, '/api/mode3/ledger', { body: `buy:0.001:${Date.now()}`, r_s: a.r_s }); } finally { proxy.fail = null; }
    assert.deepEqual([r.status, r.body?.reason], [503, 'chain_unavailable'], j(r.body));
    assert.equal(await krw(), krw0, '원화가 빠졌다');
    const ok = await B.post(rp, '/api/mode3/ledger', { body: `buy:0.001:${Date.now()}`, r_s: a.r_s });
    assert.equal(ok.status, 200, j(ok.body)); assert.equal(ok.body.ok, true);
  });

  // ---- 요구 반영 점검 3차(2026-12-20) 판정 S9·S11·S12 ----
  /** 이 세션(PPID·pk_i)의 execute 본문 — nonce 가 틀렸다(계정이 맨 먼저 NonceMismatch 로 거절할 거래 — 증명·서명도 틀렸다). */
  const accountAt = (PPID) => new ethers.Contract(A.factoryAddress, ['function computeAddress(uint256) view returns (address)'], provider).computeAddress(BigInt(PPID));
  const junkExecute = (PPID, pk_i) => {
    const pub = Array.from({ length: TX_PUB_INDEX.COUNT }, () => 1n); pub[TX_PUB_INDEX.PPID] = BigInt(PPID); pub[TX_PUB_INDEX.PK_I] = BigInt(pk_i);   // 거래 증명의 아홉 칸(2026-12-25)
    return walletInterface.encodeFunctionData('execute', [{ to: ethers.Wallet.createRandom().address, value: 0n, data: '0x', nonce: 5n }, `0x${'11'.repeat(65)}`, [1n, 2n], [[1n, 2n], [3n, 4n]], [1n, 2n], pub]);
  };
  await t('S9 체인 RPC 가 끊기면 중계는 500 internal 이 아니라 503 chain_unavailable', async () => {
    const lg = await zkLogin(jar(), await person('g-s9-relay'), A.arid);
    proxy.fail = () => true;
    let r;
    const to = await accountAt(lg.PPID);
    try { r = await rp.post('/api/mode3/relay', { to, data: junkExecute(lg.PPID, lg.pk_i) }); } finally { proxy.fail = null; }
    assert.deepEqual([r.status, r.body?.reason], [503, 'chain_unavailable'], j(r.body));
  });
  await t('S9 체인 RPC 가 끊기면 세션 끝내기는 500 internal 이 아니라 503 chain_unavailable', async () => {
    const lg = await zkLogin(jar(), await person('g-s9-end'), A.arid);
    proxy.fail = () => true;
    let r;
    try { r = await rp.post('/api/mode3/session/end', { PPID: String(lg.PPID), pk_i: lg.pk_i, c: '0', sig: `0x${'11'.repeat(65)}` }); } finally { proxy.fail = null; }
    assert.deepEqual([r.status, r.body?.reason], [503, 'chain_unavailable'], j(r.body));
  });
  await t('S11 계정 배포가 블록에 실리지 않으면(채굴 멈춤) 중계는 상한(60초) 뒤 배포 거래 해시를 실은 503 chain_unavailable 로 끝나고, 같은 본문의 다음 요청은 새로 처리된다', async () => {
    const lg = await zkLogin(jar(), await person('g-s11'), A.arid);
    const data = junkExecute(lg.PPID, lg.pk_i);
    const to = await accountAt(lg.PPID);
    assert.equal(await provider.getCode(to), '0x', `시험 전제: 배포되지 않은 계정 ${to}`);
    await provider.send('evm_setAutomine', [false]);
    let r;
    try {
      const t0 = Date.now();
      r = await Promise.race([rp.post('/api/mode3/relay', { to, data }), new Promise((ok) => setTimeout(() => ok({ status: 'timeout', body: null }), 100_000))]);
      assert.deepEqual([r.status, r.body?.reason], [503, 'chain_unavailable'], `${Date.now() - t0}ms ${j(r.body)}`);
      assert.match(String(r.body.deployTxHash ?? ''), /^0x[0-9a-f]{64}$/, j(r.body));
    } finally { await provider.send('evm_setAutomine', [true]); await provider.send('evm_mine', []); }
    const again = await rp.post('/api/mode3/relay', { to, data });
    assert.equal(again.status, 200, `자리가 풀리지 않았거나 다른 답: ${j(again.body)}`); assert.ok(again.body.txHash, j(again.body));
  });
  // 2026-12-24 고치기 F3(검토 m1): 경합 시연(race: true)의 중계가 거래를 보낸 뒤 영수증 읽기만 실패하면 — 끝내기 길처럼 503 chain_unavailable 에 낸 해시·길을 싣고,
  // 영수증이 읽히면 관리자 목록의 그 줄이 "대기" 에서 채워진다
  await t('F3 race 중계: 보낸 뒤 eth_getTransactionReceipt 만 실패하면 503 chain_unavailable + txHash·lane — 대리 서버를 되살리면 관리자 목록의 그 줄이 채워진다', async () => {
    const lg = await zkLogin(jar(), await person('g-f3-race'), A.arid);
    const data = junkExecute(lg.PPID, lg.pk_i);
    const to = await accountAt(lg.PPID);
    const first = await rp.post('/api/mode3/relay', { to, data });   // 계정 배포(배포 대기도 영수증을 읽는다 — 그 앞에서 끊지 않게)
    assert.equal(first.status, 200, j(first.body));
    assert.notEqual(await provider.getCode(to), '0x', '시험 전제: 배포된 계정');
    proxy.fail = (m) => m.method === 'eth_getTransactionReceipt';
    let r;
    try { r = await rp.post('/api/mode3/relay', { to, data, race: true }); } finally { proxy.fail = null; }
    assert.deepEqual([r.status, r.body?.reason], [503, 'chain_unavailable'], j(r.body));
    assert.match(String(r.body.txHash ?? ''), /^0x[0-9a-fA-F]{64}$/, `낸 해시가 없다: ${j(r.body)}`);
    assert.equal(r.body.lane, 'main', j(r.body));
    assert.ok(await provider.getTransactionReceipt(r.body.txHash), '그 거래가 체인에 없다');
    let row = null; const deadline = Date.now() + 15_000;
    while (Date.now() < deadline) { row = (await rp.get('/api/mode3/txs', rp.adminHeaders)).body.txs.find((x) => x.txHash === r.body.txHash); if (row && row.status !== 'pending') break; await new Promise((ok) => setTimeout(ok, 300)); }
    assert.equal(row?.status, 'failed', `영수증이 읽히는데 관리자 목록의 줄이 채워지지 않았다: ${j(row)}`);
    assert.equal(row.rejected, 'NonceMismatch', j(row));
  });
  await t('S12 보관 출금: 받는 쪽이 돈을 받지 않는 컨트랙트여도 미리 자르지 않고 실제로 내서 블록에서 되돌려진다 — 502 withdraw_reverted + 거래 해시(영수증 status 0)', async () => {
    const who = await person('g-s12'); await wrapIssue(who, A.arid);   // zkLogin 방식은 zkIdP 계정이 있어야 한다
    const Z = jar(); await zklLogin(Z, who, A.arid);
    assert.equal((await Z.post(rp, '/api/rp/ledger', { body: `deposit:${Date.now()}` })).status, 200);
    const b = await Z.post(rp, '/api/rp/ledger', { body: `buy:0.01:${Date.now()}` }); assert.equal(b.status, 200, j(b.body));
    const r = await Z.post(rp, '/api/rp/ledger', { body: `withdraw:${A.factoryAddress}:1000:${Date.now()}` });
    assert.deepEqual([r.status, r.body?.reason], [502, 'withdraw_reverted'], j(r.body));
    assert.match(String(r.body.txHash ?? ''), /^0x[0-9a-fA-F]{64}$/, j(r.body));
    const rc = await provider.getTransactionReceipt(r.body.txHash);
    assert.equal(rc?.status, 0, `영수증 ${j(rc)}`);
    // 셀프 피드백 4차 O5: 되돌림 이름(추정 때 읽은 것 — 팩토리는 글자 없이 되돌려 'unknown')을 응답과 관리자 목록에 싣는다
    assert.equal(typeof r.body.rejected, 'string', `응답에 되돌림 이름이 없다: ${j(r.body)}`);
    const row = (await rp.get('/api/mode3/txs', rp.adminHeaders)).body.txs.find((x) => x.txHash === r.body.txHash);
    assert.equal(row?.kind, 'custody_withdraw', j(row)); assert.equal(row.status, 'failed'); assert.equal(row.rejected, r.body.rejected, j(row));
  });
  // 셀프 피드백 4차 O7: 확인 시간(60초) 안에 영수증이 오지 않은 구매는 관리자 목록의 "대기" 가 영수증이 오면 바뀐다(중계·끝내기와 같은 뒤따라 읽기)
  await t('O7 채굴을 멈춘 동안의 구매: 60초 뒤 502 buy_unconfirmed(해시) — 관리자 목록은 대기, 채굴을 켜면 성공으로 바뀐다', async () => {
    const who = await person('g-o7'); await wrapIssue(who, A.arid);
    const Z = jar(); await zklLogin(Z, who, A.arid);
    assert.equal((await Z.post(rp, '/api/rp/ledger', { body: `deposit:${Date.now()}` })).status, 200);
    await provider.send('evm_setAutomine', [false]);
    let r;
    try {
      r = await Z.post(rp, '/api/rp/ledger', { body: `buy:0.001:${Date.now()}` });
      assert.deepEqual([r.status, r.body?.reason], [502, 'buy_unconfirmed'], j(r.body)); assert.match(String(r.body.txHash ?? ''), /^0x[0-9a-f]{64}$/);
      const row = (await rp.get('/api/mode3/txs', rp.adminHeaders)).body.txs.find((x) => x.txHash === r.body.txHash);
      assert.equal(row?.status, 'pending', j(row));
    } finally { await provider.send('evm_setAutomine', [true]); await provider.send('evm_mine', []); }
    let row = null; const deadline = Date.now() + 15_000;
    while (Date.now() < deadline) { row = (await rp.get('/api/mode3/txs', rp.adminHeaders)).body.txs.find((x) => x.txHash === r.body.txHash); if (row?.status !== 'pending') break; await new Promise((ok) => setTimeout(ok, 300)); }
    assert.equal(row?.status, 'success', `영수증이 왔는데 "대기" 가 바뀌지 않았다: ${j(row)}`);
  });
  // 셀프 피드백 4차 O10: 체인에 실리지 않은 거절은 서비스 관리자가 나중에 볼 수 있다 — 메모리 목록(GET /api/mode3/refusals, 비밀번호 필요)에 시각·동작·방식·계정(아는 만큼)·사유 이름.
  // 서비스가 원래 아는 공개값만 싣는다 — 토큰·증명·서명은 없다
  await t('O10 체인에 실리지 않은 거절의 목록: zkLogin 방식 로그인(틀린 토큰)·Google 로그인·구매(KRW 모자람)·보관 출금(노드가 받지 않음)·중계(사전 거름)·끝내기(틀린 본문)·개봉 요청 — 동작·방식·사유, 계정은 쿠키 세션이면 있다, 토큰·증명 글자가 없다', async () => {
    assert.equal((await rp.get('/api/mode3/refusals')).status, 401, '비밀번호 없이 읽혔다');
    const before = (await rp.get('/api/mode3/refusals', rp.adminHeaders)).body.refusals.length;
    const JUNK = 'eyJhbGciOiJub25lIn0.' + 'Q'.repeat(40) + '.junk-token-text';
    const B = jar();
    const zl = await B.post(rp, '/api/rp/zkl/login', { id_token: JUNK, ppid: '1', r_s: String((await challenge()).r_s) }); assert.ok(zl.status >= 400, j(zl.body));
    const gl = await B.post(rp, '/api/rp/google', { id_token: JUNK, purpose: 'login' }); assert.ok(gl.status >= 400, j(gl.body));
    const who = await person('g-o10'); await wrapIssue(who, A.arid);
    const Z = jar(); await zklLogin(Z, who, A.arid);
    const buy = await Z.post(rp, '/api/rp/ledger', { body: `buy:5:${Date.now()}` }); assert.equal(buy.body?.reason, 'insufficient_krw', j(buy.body));
    const wd = await Z.post(rp, '/api/rp/ledger', { body: `withdraw:${'0x' + '00'.repeat(19) + 'a1'}:${10n ** 30n}:${Date.now()}` }); assert.equal(wd.body?.reason, 'insufficient_custody', j(wd.body));
    const rl = await rp.post('/api/mode3/relay', { to: ethers.Wallet.createRandom().address, data: junkExecute('1', '2') }); assert.equal(rl.body?.reason, 'relay_bad_target', j(rl.body));
    const se = await rp.post('/api/mode3/session/end', {}); assert.ok(se.status >= 400, j(se.body));
    const tr = await rp.post('/api/mode3/trace/open', { PPID: '1', reason: '시험' }, rp.adminHeaders); assert.ok(tr.status >= 400, j(tr.body));
    const rows = (await rp.get('/api/mode3/refusals', rp.adminHeaders)).body.refusals.slice(before);
    const pick = (action, via, reason) => rows.find((x) => x.action === action && x.via === via && (reason ? x.reason === reason : true));
    assert.ok(pick('login', 'zkl', zl.body.reason), `zkLogin 방식 로그인 거절이 없다: ${j(rows)}`);
    assert.ok(pick('login', 'google', gl.body.reason), `Google 로그인 거절이 없다: ${j(rows)}`);
    { const x = pick('buy', 'zkl', 'insufficient_krw'); assert.ok(x, j(rows)); assert.match(String(x.account ?? ''), /^[0-9a-zA-Z_:-]{1,80}$/, `쿠키 세션의 계정이 없다: ${j(x)}`); }
    assert.ok(pick('withdraw', 'zkl', 'insufficient_custody'), j(rows));
    assert.ok(pick('relay', 'zkid', 'relay_bad_target'), j(rows));
    assert.ok(pick('session_end', 'zkid', se.body.reason), j(rows));
    assert.ok(pick('trace_open', 'admin', tr.body.reason), j(rows));
    for (const x of rows) { assert.match(x.at, /^\d{4}-\d\d-\d\dT/); assert.equal(typeof x.status, 'number'); assert.deepEqual(Object.keys(x).sort(), ['account', 'action', 'at', 'reason', 'status', 'via'], j(x)); }
    assert.ok(!j(rows).includes('junk-token-text'), '토큰 글자가 목록에 있다');
  });

  // A#10: 서비스 재시작 뒤(계정 주소 캐시가 비었다) 체인이 끊긴 동안 관리자 로그인 기록 — 목록 전체가 500 이 아니라 주소만 비운 목록
  await t('A#10 재시작 뒤 체인(계정 주소 계산)이 끊겨도 GET /api/mode3/logins 는 200 — 줄마다 account null, 목록은 그대로', async () => {
    const n = (await rp.get('/api/mode3/logins', rp.adminHeaders)).body.logins.length; assert.ok(n > 0, '시험 전제: 로그인 기록이 있다');
    await stack.restartRp();
    proxy.fail = isComputeAddress;
    try {
      const r = await rp.get('/api/mode3/logins', rp.adminHeaders);
      assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.logins.length, n);
      assert.ok(r.body.logins.filter((l) => l.PPID).every((l) => l.account === null), j(r.body.logins.map((l) => l.account)));
    } finally { proxy.fail = null; }
  });

  // L23(2026-12-19): 래퍼 방식에서 닿는 경로의 직접 요청 — 틀린 본문·빠진 칸·틀린 형식의 거절(4xx·5xx)에 모두 사유가 있고, 그 이름이 문구 사전에 있다.
  // 서비스 서버(mode3_rp.js) 경로와, 서비스 서버가 부르는 zkIdP 의 발급 기록 개봉 경로(추적 기록이 꺼진 래퍼 — TRACE=0)
  globalThis.window ??= {}; vm.runInThisContext(fs.readFileSync(new URL('../mode3/common/strings.js', import.meta.url), 'utf8'));
  const REASONS = globalThis.window.DemoStrings.reasons;
  const reasonless = (rows) => rows.filter(([, r]) => r.status >= 400).flatMap(([label, r]) => (typeof r.body?.reason !== 'string' ? [`${label}: ${r.status} 사유 없음 ${j(r.body).slice(0, 120)}`]
    : REASONS[r.body.reason] ? [] : [`${label}: ${r.status} 사전에 없는 사유 ${r.body.reason}`]));
  await t('L23 서비스 서버(mode3_rp.js) 직접 요청: 로그인·재검증·장부·중계·세션 끝내기·zkLogin 방식·관리자 경로의 거절에 모두 사전에 있는 사유', async () => {
    const rows = [], B = jar();
    for (const p of ['/api/mode3/login', '/api/mode3/revalidate', '/api/mode3/request', '/api/mode3/ledger', '/api/rp/ledger', '/api/mode3/relay', '/api/mode3/session/end', '/api/mode3/logout',
      '/api/mode3/sessions/check', '/api/rp/zkl/login', '/api/rp/oidc/nonce', '/api/rp/google', '/api/rp/unlink', '/api/rp/zklogin/verify']) {
      rows.push([`${p} 빈 본문`, await B.post(rp, p, {})]);
      rows.push([`${p} 틀린 형식`, await B.post(rp, p, { r_s: 'x', proof: 1, publicSignals: 'a', sig: 7, body: 3, to: 'z', value: '-1', id_token: 5, ppid: 'q' })]);
    }
    rows.push(['중계 조회 틀린 해시', await B.get(rp, '/api/mode3/relay/zz')]);
    rows.push(['관리자 비밀번호 없는 로그인 기록', await rp.get('/api/mode3/logins')]);
    for (const [p, body] of [['/api/mode3/open', {}], ['/api/mode3/open', { PPID: 'x' }], ['/api/mode3/trace/open', {}], ['/api/mode3/trace/open', { PPID: 'x', reason: 5 }]]) rows.push([`관리자 ${p} ${j(body)}`, await rp.post(p, body, rp.adminHeaders)]);
    rows.push(['관리자 개봉 결과 틀린 번호', await rp.get('/api/mode3/open/zz', rp.adminHeaders)]);
    const bad = reasonless(rows);
    assert.deepEqual(bad, [], `사유 없는 거절:\n  ${bad.join('\n  ')}`);
    assert.ok(rows.filter(([, r]) => r.status >= 400).length >= 25, `거절이 너무 적다(시험 전제): ${rows.filter(([, r]) => r.status < 400).map(([l, r]) => `${l} ${r.status}`).join(', ')}`);
  });
  await t('L23 zkIdP 의 발급 기록 개봉(추적 기록이 꺼진 래퍼): 개봉 요청·결과 조회의 틀린 본문·없는 서비스·승인 전 서비스·낡은 시각·틀린 서명·없는 번호의 거절에 모두 사전에 있는 사유', async () => {
    const rows = [], PS = Array.from({ length: PUB_INDEX.COUNT }, () => '1'), now = () => String(Math.floor(Date.now() / 1000));
    const body = (o) => ({ arid: A.arid, publicSignals: PS, proof: { pi_a: [] }, ts: now(), sig: '0x00', ...o });
    rows.push(['개봉 요청 빈 본문', await cia.post('/cia/open/request', {})]);
    rows.push(['개봉 요청 틀린 계정 주소', await cia.post('/cia/open/request', body({ account: 'zz' }))]);
    rows.push(['개봉 요청 없는 서비스', await cia.post('/cia/open/request', body({ arid: '123' }))]);
    const share = await createShare(), w = ethers.Wallet.createRandom();
    const pend = await cia.post('/cia/register_rp', { name: 'zkL23', origin: 'http://127.0.0.1:3205', pk_service: w.address, X_svc: { x: share.X.x.toString(), y: share.X.y.toString() } }); assert.equal(pend.status, 202, j(pend.body));
    rows.push(['개봉 요청 승인 전 서비스', await cia.post('/cia/open/request', body({ arid: pend.body.arid }))]);
    rows.push(['개봉 요청 낡은 시각', await cia.post('/cia/open/request', body({ ts: '1000' }))]);
    rows.push(['개봉 요청 틀린 서명', await cia.post('/cia/open/request', body({}))]);
    rows.push(['개봉 요청 다른 키의 서명', await cia.post('/cia/open/request', body({ sig: await w.signMessage('l23') }))]);
    rows.push(['개봉 결과 없는 번호', await cia.get('/cia/open/abc')]);
    // 있는 개봉 요청(이 서비스의 로그인 하나 → 서비스 관리자의 개봉 요청)의 결과 조회: 서명·시각이 없거나 틀리면, 관리자가 거절했으면
    const lg = await zkLogin(jar(), await person('g-l23-open'), A.arid);
    const op = await rp.post('/api/mode3/open', { PPID: lg.PPID }, rp.adminHeaders); assert.equal(op.status, 202, j(op.body));
    rows.push(['개봉 결과 서명 없음', await cia.get(`/cia/open/${op.body.id}`)]);
    rows.push(['개봉 결과 낡은 시각', await cia.get(`/cia/open/${op.body.id}?ts=1000&sig=0x00`)]);
    rows.push(['개봉 결과 다른 키의 서명', await cia.get(`/cia/open/${op.body.id}?ts=${now()}&sig=${encodeURIComponent(await w.signMessage('l23'))}`)]);
    assert.equal((await cia.adminPost(`/cia/openings/${op.body.id}/deny`)).status, 200);
    rows.push(['개봉 결과 거절됨(서비스 관리자 경로)', await rp.get(`/api/mode3/open/${op.body.id}`, rp.adminHeaders)]);
    const bad = reasonless(rows);
    assert.deepEqual(bad, [], `사유 없는 거절:\n  ${bad.join('\n  ')}`);
    assert.equal(rows.filter(([, r]) => r.status >= 400).length, rows.length, `거절되지 않은 요청(시험 전제): ${rows.filter(([, r]) => r.status < 400).map(([l, r]) => `${l} ${r.status}`).join(', ')}`);
  });
} finally {
  await stack.stop();
  provider.destroy?.();
  await new Promise((r) => proxySrv.close(r));
}
if (fails) { console.log(`\n${fails}건 실패`); process.exit(1); }
console.log('\n모두 통과');
process.exit(0);
