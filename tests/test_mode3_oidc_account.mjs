// tests/test_mode3_oidc_account.mjs — "Google 로 로그인"(일반 OIDC, 비교용)의 체인 계정 키(lib/mode3_oidc_account.js, 2026-12-21 5차 G2). 외부 의존 없음. (unit)
// 식(사용자 결정 — 비밀 없음): privateKey = keccak256(utf8("zkd-oidc-account-v1|" + iss + "|" + aud + "|" + sub)). 기대값은 ethers.id(같은 글자)로 따로 계산하고, 한 값은 고정해 둔다(식이 바뀌면 알린다).
import assert from 'node:assert/strict';
import { ethers } from 'ethers';
import { oidcAccountKey, oidcAccountAddress, oidcAccountSigner, OidcAccountError, OIDC_ACCOUNT_DOMAIN } from '../lib/mode3_oidc_account.js';

let failed = 0;
async function t(name, fn) { try { await fn(); console.log(`ok   ${name}`); } catch (e) { failed++; console.error(`FAIL ${name}\n     ${e.stack ?? e.message}`); } }
const REF = { iss: 'https://accounts.google.com', aud: 'client-one.apps.googleusercontent.com', sub: '110000000000000000001' };
const byHand = (r) => new ethers.Wallet(ethers.id(`zkd-oidc-account-v1|${r.iss}|${r.aud}|${r.sub}`));

await t('식: 키 = keccak256(utf8("zkd-oidc-account-v1|iss|aud|sub")) — 따로 계산한 값과 같고, 주소는 그 키의 주소; 고정값(KAT)', () => {
  assert.equal(OIDC_ACCOUNT_DOMAIN, 'zkd-oidc-account-v1');
  assert.equal(oidcAccountKey(REF), byHand(REF).privateKey);
  assert.equal(oidcAccountAddress(REF), byHand(REF).address);
  assert.equal(oidcAccountSigner(REF).address, byHand(REF).address);
  assert.equal(oidcAccountAddress(REF), '0x27F9FDbD272B176F12b5A17a16Be0107076ADFD8');
});
await t('같은 셋이면 언제나 같은 주소(저장 없음), aud 만 달라도(다른 서비스의 클라이언트 ID) 다른 주소 — sub·iss 가 달라도 그렇다', () => {
  assert.equal(oidcAccountAddress({ ...REF }), oidcAccountAddress(REF));
  const other = { ...REF, aud: 'client-two.apps.googleusercontent.com' };
  assert.notEqual(oidcAccountAddress(other), oidcAccountAddress(REF));
  assert.notEqual(oidcAccountAddress({ ...REF, sub: '110000000000000000002' }), oidcAccountAddress(REF));
  assert.notEqual(oidcAccountAddress({ ...REF, iss: 'accounts.google.com' }), oidcAccountAddress(REF));
});
await t('서명자: provider 를 붙여 돌려주고, 서명한 글의 주소가 계정 주소다', async () => {
  const p = new ethers.JsonRpcProvider('http://127.0.0.1:9', undefined, { staticNetwork: true });
  const s = oidcAccountSigner(REF, p);
  assert.equal(s.provider, p);
  assert.equal(ethers.verifyMessage('x', await s.signMessage('x')), oidcAccountAddress(REF));
  p.destroy();
});
await t('재료가 없거나(빈 값·문자열 아님) 너무 길면 OidcAccountError — 키 글자는 오류 문구에 없다', () => {
  for (const bad of [{ ...REF, iss: '' }, { ...REF, aud: undefined }, { ...REF, sub: 5 }, { ...REF, sub: 'x'.repeat(513) }, {}]) assert.throws(() => oidcAccountKey(bad), OidcAccountError, JSON.stringify(bad).slice(0, 60));
});
await t('경계: 계산한 값이 0 이거나 곡선 차수 n 이상이면 오류로 끝낸다(사실상 일어나지 않는다 — 해시를 바꿔 끼워 본다), n-1 은 받는다', () => {
  const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  const hex = (v) => `0x${v.toString(16).padStart(64, '0')}`;
  for (const v of [0n, N, N + 1n, 2n ** 256n - 1n]) assert.throws(() => oidcAccountKey(REF, { digestOf: () => hex(v) }), (e) => e instanceof OidcAccountError && /범위/.test(e.message), hex(v));
  assert.equal(oidcAccountKey(REF, { digestOf: () => hex(N - 1n) }), hex(N - 1n));
});

if (failed) { console.error(`\n${failed} 실패`); process.exit(1); }
console.log('\nall ok');
