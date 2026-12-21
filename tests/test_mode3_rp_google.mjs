// tests/test_mode3_rp_google.mjs — 서비스의 "Google 로 로그인"(일반 OIDC, 비교용 — 2026-12-21 사용자 결정, 5차 G2): zkIdP 방식(래퍼)의 서비스에서 Google 로그인의 체인 계정은
// 토큰의 iss·aud·sub 만으로 만든 키의 일반 계정이다(서비스의 보관 시드를 쓰지 않는다 — 비밀 없음). 그 계정으로 입금·구매·잔액·출금이 실제로 되고, 잔액을 넘는 출금은 노드가 받지 않는다.
// 같은 Google 계정이 zkONE·zkTWO 에서 서로 다른 주소(aud 가 다르다), 같은 서비스에 다시 로그인하면 같은 주소. 래퍼가 아닌 서비스는 지금처럼 보관 시드의 주소.
// 격리 스택(zkIdP 래퍼 방식 + 서비스 셋: 보통·조건(둘 다 래퍼)·래퍼 아닌 것) + 대역 Google 하나(클라이언트 ID 셋을 받는다). :8545·build/mode3 필요. (chain)
// 클라이언트 ID·토큰·키는 찍지 않는다.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { ethers } from 'ethers';
import { startIsolatedMode3Stack } from './helpers/isolated_mode3_stack.mjs';
import { startOidcIssuerStub } from './helpers/oidc_issuer_stub.mjs';
import { getProvider } from './helpers/mode3_chain.mjs';
import { TESTUSER_ATTRS } from './helpers/mode3_flow.mjs';
import { linkKeyOf, zklTokenCall } from './helpers/mode3_zkl_flow.mjs';
import { createRegistration, createSessionKey, buildWrapperIssueBody } from '../lib/mode3_wallet.js';
import { WRAPPER_PREFIX, generateRequestKey, wrapperNonce, signIssue } from '../lib/mode3_wrapper_auth.js';
import { signLinkProof } from '../lib/mode3_link_key.js';
import { uidOf } from '../lib/mode3_oidc_nonce.js';
import { randomScalar } from '../lib/mode3_credential.js';
import { zklSalt, zklPpid } from '../lib/mode3_zkl.js';

const j = (o) => JSON.stringify(o, (k, v) => (typeof v === 'bigint' ? v.toString() : v));
let fails = 0; async function t(n, f) { try { await f(); console.log('ok   -', n); } catch (e) { fails++; console.log('FAIL -', n, '\n      ', e.stack ?? e.message); } }

const ID1 = 'svc-one-client.apps.googleusercontent.com', ID2 = 'svc-two-client.apps.googleusercontent.com', ID3 = 'svc-plain-client.apps.googleusercontent.com';
const g = await startOidcIssuerStub({ clientId: ID1, provider: 'google', clientIds: [ID1, ID2, ID3] });
const gEnv = (id) => ({ MODE3_RP_GOOGLE_CLIENT_ID: id, MODE3_RP_GOOGLE_ISSUER: g.issuer, MODE3_RP_GOOGLE_JWKS_URL: g.jwksUrl, MODE3_RP_GOOGLE_AUTHORIZE_URL: g.authorizeUrl, MODE3_RP_GOOGLE_REDIRECT_URI: '{walletOrigin}/google-relay' });
const stack = await startIsolatedMode3Stack({ userMode: 'zkwrapper', walletHost: 'localhost', wrapper: true, rpEnv: { MODE3_WALLET_KIND: 'zkwrapper', ...gEnv(ID1) },
  extraRps: [{ name: 'zkTWO', env: { MODE3_WALLET_KIND: 'zkwrapper', MODE3_ALLOWED_COUNTRIES: 'KR,JP', MODE3_REQUIRE_DISCLOSURE: '1', ...gEnv(ID2) } }, { name: 'NW', env: { MODE3_WALLET_KIND: 'passkey-web', ...gEnv(ID3) } }] });
const { rp } = stack;
const [, rp2, NW] = stack.rps;
const provider = getProvider();
/** 쿠키 그릇 하나 = 브라우저 하나. */
function jar() {
  const m = new Map();
  const call = async (c, p, init = {}) => {
    const r = await fetch(`${c.base}${p}`, { ...init, headers: { ...(init.headers ?? {}), ...(m.size ? { Cookie: [...m].map(([k, v]) => `${k}=${v}`).join('; ') } : {}) } });
    for (const sc of r.headers.getSetCookie()) { const first = sc.split(';')[0], i = first.indexOf('='); m.set(first.slice(0, i), first.slice(i + 1)); }
    return { status: r.status, body: await r.json().catch(() => null) };
  };
  return { get: (c, p) => call(c, p), post: (c, p, body) => call(c, p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body ?? {}) }) };
}
/** 서비스에서 1회용 nonce → 대역 Google 의 토큰(aud = 그 서비스의 클라이언트 ID) → /api/rp/google. */
async function googleLogin(b, c, aud, sub) {
  const n = await b.post(c, '/api/rp/oidc/nonce', { purpose: 'login' }); assert.equal(n.status, 200, j(n.body));
  return b.post(c, '/api/rp/google', { id_token: await g.mint({ sub, nonce: n.body.nonce, aud }), purpose: 'login' });
}
/** 기대 주소 — 지침의 식 그대로 따로 계산한다(iss 는 서비스가 설정한 발급자, aud 는 그 서비스의 클라이언트 ID). */
const expectAddr = (aud, sub) => new ethers.Wallet(ethers.id(`zkd-oidc-account-v1|${g.issuer}|${aud}|${sub}`)).address;
const keyOf = (aud, sub) => ethers.id(`zkd-oidc-account-v1|${g.issuer}|${aud}|${sub}`);
const accountsFile = (tag) => fs.readFileSync(path.join(stack.dir, `mode3_${tag}_accounts.json`), 'utf8');
const SUB = 'g-gail-1001';
// zkLogin 방식 로그인(⑤ — 이 식이 Google 로그인 계정에만 쓰이는지): test_mode3_rp_zkl.mjs 의 도우미와 같다(zkIdP 래퍼 발급으로 계정을 만들고 zkLogin 방식 세션 토큰을 받는다)
const { cia } = stack, zstub = stack.oidc;
const AUD = (await cia.get('/.well-known/openid-configuration')).body.issuer;
async function zkPerson(sub) { const uid = BigInt(uidOf(zstub.provider, sub)); const reg = await createRegistration(uid); return { sub, uid, s_u: reg.s_u, auid: reg.auid, attrs: [...TESTUSER_ATTRS], blind_u: randomScalar() }; }
async function wrapIssue(who, arid) {
  const k = await generateRequestKey(), session = createSessionKey();
  const id_token = await zstub.mint({ sub: who.sub, nonce: await wrapperNonce(k.pkE), extra: { email: `${who.sub}@example.com`, email_verified: true } });
  const max_height = BigInt(await provider.getBlockNumber()) + 300n;
  const built = await buildWrapperIssueBody({ uid: who.uid, s_u: who.s_u, linkKey: (await linkKeyOf(who.s_u)).address, blind_u: who.blind_u, attrs: who.attrs, arid: BigInt(arid), r_rp: randomScalar(), r_s: randomScalar(), session, chainid: 31337n, allowAgent: 0n, max_height });
  const sig = await signIssue(k.privateKey, built.body, AUD);
  const link_sig = await signLinkProof(linkKeyOf(who.s_u), { op: 'issue', auid: built.body.auid, key: (await wrapperNonce(k.pkE)).slice(WRAPPER_PREFIX.length) }, AUD);
  const r = await cia.post('/cia/issue', { id_token, pk_e: k.pkE, sig, link_sig, ...built.body });
  assert.equal(r.status, 200, j(r.body));
}
try {
  let acct1 = null;
  await t('G2 ① zkONE 의 Google 첫 로그인: 쿠키 세션(via google)·계정 칸 google = { sub, iss, aud, address } — 키는 파일에 없다; 잔액의 계정 주소 = keccak256("zkd-oidc-account-v1|iss|aud|sub") 의 주소', async () => {
    const B = jar();
    const r = await googleLogin(B, rp, ID1, SUB);
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.via, 'google'); assert.equal(r.body.created, true); acct1 = r.body.account;
    const bal = await B.post(rp, '/api/rp/ledger', { body: 'balance' });
    assert.equal(bal.status, 200, j(bal.body));
    assert.equal(bal.body.balance.custodyAddress, expectAddr(ID1, SUB), '계정 주소가 iss·aud·sub 의 키 주소가 아니다');
    const file = JSON.parse(accountsFile('rp'));
    assert.deepEqual(file.accounts[acct1].google, { sub: SUB, iss: g.issuer, aud: ID1, address: expectAddr(ID1, SUB), linkedAt: file.accounts[acct1].google.linkedAt });
    const key = keyOf(ID1, SUB).slice(2);
    assert.equal(accountsFile('rp').toLowerCase().includes(key), false, '계정 파일에 개인 키가 있다');
    assert.equal(rp.log().toLowerCase().includes(key), false, '서비스 로그에 개인 키가 있다');
    // /api/rp/me 의 seen(비교 카드가 쓴다): 토큰의 sub·aud 와 계정의 재료·주소
    const me = await B.get(rp, '/api/rp/me');
    assert.equal(me.status, 200, j(me.body)); assert.equal(me.body.seen.issuer, 'google'); assert.equal(me.body.seen.uid, SUB); assert.equal(me.body.seen.rid, ID1);
    assert.deepEqual(me.body.seen.oidcAccount, { iss: g.issuer, aud: ID1, sub: SUB, address: expectAddr(ID1, SUB) });
  });
  await t('G2 ② 같은 서비스에 다시 로그인하면 같은 계정·같은 주소; 같은 Google 계정의 zkTWO 로그인은 다른 주소(aud 가 다르다) — sub 는 같다', async () => {
    const B = jar();
    const r = await googleLogin(B, rp, ID1, SUB);
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.created, false); assert.equal(r.body.account, acct1);
    assert.equal((await B.post(rp, '/api/rp/ledger', { body: 'balance' })).body.balance.custodyAddress, expectAddr(ID1, SUB));
    const C = jar();
    const r2 = await googleLogin(C, rp2, ID2, SUB);
    assert.equal(r2.status, 200, j(r2.body));
    const a2 = (await C.post(rp2, '/api/rp/ledger', { body: 'balance' })).body.balance.custodyAddress;
    assert.equal(a2, expectAddr(ID2, SUB)); assert.notEqual(a2, expectAddr(ID1, SUB), '두 서비스가 같은 주소를 준다');
    const me2 = (await C.get(rp2, '/api/rp/me')).body;
    assert.equal(me2.seen.uid, SUB, 'sub 가 서비스마다 다르다'); assert.equal(me2.seen.rid, ID2);
  });
  await t('G2 ③ 그 계정으로 실제 동작: 입금 → 구매(ETH 가 그 주소로) → 잔액보다 큰 출금은 노드가 받지 않음(400 insufficient_custody·블록 없음·로그인 그대로) → 출금(그 키로 서명 — tx.from = 그 주소)', async () => {
    const B = jar();
    assert.equal((await googleLogin(B, rp, ID1, SUB)).status, 200);
    const addr = expectAddr(ID1, SUB), held0 = await provider.getBalance(addr);
    const dep = (await B.post(rp, '/api/rp/ledger', { body: `deposit:${Date.now()}` })).body; assert.equal(dep.ok, true, j(dep));
    const buy = (await B.post(rp, '/api/rp/ledger', { body: `buy:0.01:${Date.now()}` })).body; assert.equal(buy.ok, true, j(buy));
    assert.equal(await provider.getBalance(addr) - held0, ethers.parseEther('0.01'), '산 ETH 가 그 주소에 없다');
    assert.equal(buy.balance.custodyAddress, addr);
    const to = ethers.Wallet.createRandom().address;
    const held1 = await provider.getBalance(addr), b1 = await provider.getBlockNumber();
    const over = await B.post(rp, '/api/rp/ledger', { body: `withdraw:${to}:${ethers.parseEther('1')}:${Date.now()}` });
    assert.deepEqual([over.status, over.body.reason], [400, 'insufficient_custody'], j(over.body));
    assert.equal(await provider.getBalance(addr), held1); assert.equal(await provider.getBlockNumber(), b1, '노드가 받지 않은 출금인데 블록이 생겼다');
    assert.equal((await B.get(rp, '/api/rp/me')).status, 200, '받지 않은 출금 뒤 로그인이 풀렸다');
    const wei = ethers.parseEther('0.001');
    const wd = (await B.post(rp, '/api/rp/ledger', { body: `withdraw:${to}:${wei}:${Date.now()}` })).body;
    assert.equal(wd.ok, true, j(wd));
    const tx = await provider.getTransaction(wd.txHash);
    assert.equal(tx.from, addr, '출금 거래를 그 주소가 서명하지 않았다'); assert.equal(await provider.getBalance(to), wei);
  });
  await t('G2 ④ 래퍼가 아닌 서비스(NW)의 Google 로그인은 지금처럼 보관 시드의 주소 — 칸에 재료가 없고 주소는 iss·aud·sub 의 키 주소가 아니다', async () => {
    const B = jar();
    const r = await googleLogin(B, NW, ID3, SUB); assert.equal(r.status, 200, j(r.body));
    const a = (await B.post(NW, '/api/rp/ledger', { body: 'balance' })).body.balance.custodyAddress;
    assert.match(a ?? '', /^0x[0-9a-fA-F]{40}$/); assert.notEqual(a, expectAddr(ID3, SUB));
    const file = JSON.parse(accountsFile('rp3'));
    assert.deepEqual(Object.keys(file.accounts[r.body.account].google).sort(), ['linkedAt', 'sub']);
    assert.equal((await B.get(NW, '/api/rp/me')).body.seen.oidcAccount, undefined);
  });
  // 사용자 결정(2026-12-21)은 Google 로그인만 바꾼다 — zkLogin 방식(다른 쿠키 로그인)의 계정은 지금처럼 보관 시드의 주소: Google 이 켜진 서비스에서도 그 계정의 주소는
  // 이 식의 어느 꼴(세션 토큰의 iss·aud·sub, 이 서비스의 Google 재료 + 그 sub)과도 같지 않고, 칸에 google 이 없다
  await t('G2 ⑤ 이 식은 Google 로그인 계정에만 — 같은 서비스(Google 켜짐)의 zkLogin 방식 계정은 보관 시드의 주소(이 식의 어느 꼴과도 다르다)', async () => {
    const info = (await rp.get('/api/mode3/rp_info')).body;
    const zoe = await zkPerson('g-zoe-g2'); await wrapIssue(zoe, info.arid);
    const ch = (await rp.post('/api/mode3/challenge')).body;
    const x = await zklTokenCall({ post: (pp, b) => cia.post(pp, b), mint: (n) => zstub.mint({ sub: zoe.sub, nonce: n, extra: {} }), aud: AUD, auid: zoe.auid.toString(), arid: String(info.arid), nonce: String(ch.r_s), link: linkKeyOf(zoe.s_u) });
    assert.equal(x.r.status, 200, j(x.r.body));
    const payload = JSON.parse(Buffer.from(x.r.body.id_token.split('.')[1], 'base64url').toString('utf8'));
    const ppid = (await zklPpid({ iss: payload.iss, aud: payload.aud, sub: payload.sub, salt: await zklSalt(zoe.s_u) })).toString();
    const B = jar();
    const lg = await B.post(rp, '/api/rp/zkl/login', { id_token: x.r.body.id_token, ppid, r_s: ch.r_s }); assert.equal(lg.status, 200, j(lg.body));
    const me = (await B.get(rp, '/api/rp/me')).body; assert.equal(me.via, 'zkl');
    const a = (await B.post(rp, '/api/rp/ledger', { body: 'balance' })).body.balance.custodyAddress;
    assert.match(a ?? '', /^0x[0-9a-fA-F]{40}$/);
    const forms = [[payload.iss, String(payload.aud), payload.sub], [g.issuer, ID1, payload.sub], [g.issuer, String(payload.aud), payload.sub]];
    for (const [iss, aud, sub] of forms) assert.notEqual(a, new ethers.Wallet(ethers.id(`zkd-oidc-account-v1|${iss}|${aud}|${sub}`)).address, 'zkLogin 방식 계정이 iss·aud·sub 키를 쓴다');
    assert.equal(JSON.parse(accountsFile('rp')).accounts[me.account].google, null);
    assert.equal(me.seen.oidcAccount, undefined);
  });
  // 자동 보안 점검의 지적(공개값으로 만든 개인 키)을 숨기지 않는다 — 래퍼 서비스가 Google 로그인을 켜면 기동 기록에 경고 한 줄(값은 찍지 않는다). 래퍼가 아닌 서비스에는 없다
  await t('G2 ⑥ 기동 기록의 경고: 래퍼 서비스(Google 켜짐)는 "공개값으로만 … 시연용 … 실제 자산을 넣지 마세요" 한 줄 — 클라이언트 ID·키는 기록에 없다; 래퍼 아닌 서비스에는 없다', async () => {
    for (const [c, id] of [[rp, ID1], [rp2, ID2]]) {
      const log = c.log();
      assert.ok(/공개값\(iss·aud·sub\)으로만 .*시연용.*실제 자산을 넣지 마세요/.test(log), `경고가 없다(${c.base})`);
      assert.equal(log.includes(id), false, '기록에 클라이언트 ID 가 있다');
    }
    assert.equal(/공개값\(iss·aud·sub\)으로만/.test(NW.log()), false, '래퍼가 아닌 서비스에 경고가 있다');
  });
} finally {
  await stack.stop();
  await g.stop();
  provider.destroy?.();
}
if (fails) { console.log(`\n${fails}건 실패`); process.exit(1); }
console.log('\n모두 통과');
process.exit(0);
