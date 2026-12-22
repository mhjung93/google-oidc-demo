// tests/test_mode3_rp_google.mjs — zkIdP 방식(래퍼) 서비스의 Google 로그인 계정은 서비스가 보관하는 계정이다(2026-12-22 사용자 결정 "그냥 Google로 로그인은 역시 빼자").
// 2026-12-21(5차)에 넣었던 iss·aud·sub 만으로 만든 키의 계정을 뺐다 — 화면의 버튼은 5차 전처럼 숨고, 서버의 Google 로그인 경로는 5차 전에도 있던 그대로 보관 계정을 쓴다.
// 격리 스택(zkIdP 래퍼 방식 + 래퍼 서비스 하나) + 대역 Google 하나. :8545·build/mode3 필요. (chain)
// 클라이언트 ID·토큰·키는 찍지 않는다.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { ethers } from 'ethers';
import { startIsolatedMode3Stack } from './helpers/isolated_mode3_stack.mjs';
import { startOidcIssuerStub } from './helpers/oidc_issuer_stub.mjs';
import { getProvider } from './helpers/mode3_chain.mjs';

const j = (o) => JSON.stringify(o, (k, v) => (typeof v === 'bigint' ? v.toString() : v));
let fails = 0; async function t(n, f) { try { await f(); console.log('ok   -', n); } catch (e) { fails++; console.log('FAIL -', n, '\n      ', e.stack ?? e.message); } }

const ID1 = 'svc-one-client.apps.googleusercontent.com';
const g = await startOidcIssuerStub({ clientId: ID1, provider: 'google' });
const gEnv = { MODE3_RP_GOOGLE_CLIENT_ID: ID1, MODE3_RP_GOOGLE_ISSUER: g.issuer, MODE3_RP_GOOGLE_JWKS_URL: g.jwksUrl, MODE3_RP_GOOGLE_AUTHORIZE_URL: g.authorizeUrl, MODE3_RP_GOOGLE_REDIRECT_URI: '{walletOrigin}/google-relay' };
const stack = await startIsolatedMode3Stack({ userMode: 'zkwrapper', walletHost: 'localhost', wrapper: true, rpEnv: { MODE3_WALLET_KIND: 'zkwrapper', ...gEnv } });
const { rp } = stack;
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
/** 서비스에서 1회용 nonce → 대역 Google 의 토큰 → /api/rp/google. */
async function googleLogin(b, c, sub) {
  const n = await b.post(c, '/api/rp/oidc/nonce', { purpose: 'login' }); assert.equal(n.status, 200, j(n.body));
  return b.post(c, '/api/rp/google', { id_token: await g.mint({ sub, nonce: n.body.nonce }), purpose: 'login' });
}
const accountsFile = () => fs.readFileSync(path.join(stack.dir, 'mode3_rp_accounts.json'), 'utf8');
const SUB = 'g-gail-1001';
// 5차의 식(공개값 iss·aud·sub 만으로 만든 키)의 주소 — 이 계정이 그 주소가 아님을 보이려고만 계산한다
const publicKeyAddr = new ethers.Wallet(ethers.id(`zkd-oidc-account-v1|${g.issuer}|${ID1}|${SUB}`)).address;
try {
  await t('래퍼 서비스의 Google 로그인 계정은 서비스가 보관하는 계정: 칸 google = { sub, linkedAt } 만·/api/rp/me 의 seen 에 계정 재료가 없고, 주소는 iss·aud·sub 키의 주소가 아니다; 구매는 그 주소로·출금은 그 주소가 서명', async () => {
    const B = jar();
    const r = await googleLogin(B, rp, SUB);
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.via, 'google');
    const file = JSON.parse(accountsFile());
    assert.deepEqual(Object.keys(file.accounts[r.body.account].google).sort(), ['linkedAt', 'sub'], '칸에 5차의 키 재료가 있다');
    const me = (await B.get(rp, '/api/rp/me')).body;
    assert.equal(me.seen.issuer, 'google'); assert.equal(me.seen.uid, SUB); assert.equal(me.seen.oidcAccount, undefined, j(me.seen));
    const addr = (await B.post(rp, '/api/rp/ledger', { body: 'balance' })).body.balance.custodyAddress;
    assert.match(addr ?? '', /^0x[0-9a-fA-F]{40}$/); assert.notEqual(addr, publicKeyAddr, '계정 주소가 공개값(iss·aud·sub) 키의 주소다');
    const dep = (await B.post(rp, '/api/rp/ledger', { body: `deposit:${Date.now()}` })).body; assert.equal(dep.ok, true, j(dep));
    const held0 = await provider.getBalance(addr);
    const buy = (await B.post(rp, '/api/rp/ledger', { body: `buy:0.01:${Date.now()}` })).body; assert.equal(buy.ok, true, j(buy));
    assert.equal(await provider.getBalance(addr) - held0, ethers.parseEther('0.01'), '산 ETH 가 보관 주소에 없다');
    const to = ethers.Wallet.createRandom().address, wei = ethers.parseEther('0.001');
    const wd = (await B.post(rp, '/api/rp/ledger', { body: `withdraw:${to}:${wei}:${Date.now()}` })).body;
    assert.equal(wd.ok, true, j(wd));
    assert.equal((await provider.getTransaction(wd.txHash)).from, addr, '출금 거래를 보관 주소가 서명하지 않았다');
  });
  await t('기동 기록에 5차의 "공개값(iss·aud·sub)으로만 만든 키" 경고가 없다 — 그 계정이 없다', async () => {
    assert.equal(/공개값\(iss·aud·sub\)/.test(rp.log()), false);
  });
} finally {
  await stack.stop();
  await g.stop();
  provider.destroy?.();
}
if (fails) { console.log(`\n${fails}건 실패`); process.exit(1); }
console.log('\n모두 통과');
process.exit(0);
