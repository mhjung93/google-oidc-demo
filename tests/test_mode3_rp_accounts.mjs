// tests/test_mode3_rp_accounts.mjs — RP 계정 저장소(lib/mode3_rp_accounts.js, 스펙 2026-11-10 §2) 단위. 외부 의존 없음. (unit)
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { openAccountStore, migrateAccounts, AccountError, METHODS } from '../lib/mode3_rp_accounts.js';

let failed = 0;
async function t(name, fn) { try { await fn(); console.log(`ok   ${name}`); } catch (e) { failed++; console.error(`FAIL ${name}\n     ${e.stack ?? e.message}`); } }
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rp-accounts-'));
let n = 0;
const fresh = () => { const file = path.join(dir, `a${++n}.json`); let i = 0; return { file, store: openAccountStore({ file, now: () => '2026-11-10T00:00:00.000Z', newId: () => `acct_${n}_${++i}` }) }; };
const rejectsWith = (fn, status, reason) => assert.throws(fn, (e) => e instanceof AccountError && e.status === status && e.reason === reason);

await t('METHODS 는 zkid·google·naver·zkoidc(2026-11-19 — zkIdP 일반 OIDC, 비교용)·zkl(2026-12-13 — zkLogin 방식)', () => assert.deepEqual([...METHODS], ['zkid', 'google', 'naver', 'zkoidc', 'zkl']));
// 2026-11-19(스펙 oidc-comparison C7): 네 번째 칸 zkoidc — 색인 키는 토큰의 sub(= uid). 다른 수단과 색인이 따로이고, 칸·색인이 없는 옛 파일도 그대로 열린다.
await t('zkoidc: sub 로 로그인·계정 생성, 다른 수단과 색인이 따로, view 는 sub 없이 linkedAt 만, 풀면 색인도 지워진다', () => {
  const { store } = fresh();
  const a = store.loginOrCreate('zkoidc', { sub: '100001' });
  assert.equal(a.created, true); assert.deepEqual(store.loginOrCreate('zkoidc', { sub: '100001' }), { id: a.id, created: false });
  assert.equal(store.get(a.id).zkoidc.sub, '100001'); assert.equal(store.findBy('google', { sub: '100001' }), null);
  const v = store.view(a.id);
  assert.deepEqual(v.methods.zkoidc, { linkedAt: '2026-11-10T00:00:00.000Z' }); assert.equal(JSON.stringify(v).includes('100001'), false);
  assert.deepEqual(Object.keys(v.methods), ['zkid', 'google', 'naver', 'zkoidc', 'zkl']);
  store.link(a.id, 'zkid', { PPID: '777' }); store.unlink(a.id, 'zkoidc');
  assert.equal(store.findBy('zkoidc', { sub: '100001' }), null); assert.equal(store.get(a.id).zkoidc, null);
});
await t('zkoidc: 칸·색인(byZkOidc)이 없는 옛 version 2 파일도 열리고 그 계정에 zkoidc 를 붙일 수 있다', () => {
  const file = path.join(dir, `old${++n}.json`);
  fs.writeFileSync(file, JSON.stringify({ version: 2, accounts: { acct_old: { id: 'acct_old', createdAt: '2026-11-10T00:00:00.000Z', zkid: { PPID: '5', linkedAt: '2026-11-10T00:00:00.000Z' }, google: null, naver: null } }, byPPID: { 5: 'acct_old' }, byGoogle: {}, byNaver: {}, krw: {}, custodyEth: {} }));
  const store = openAccountStore({ file, now: () => '2026-11-19T00:00:00.000Z' });
  assert.equal(store.view('acct_old').methods.zkoidc, null);
  store.link('acct_old', 'zkoidc', { sub: '42' });
  assert.equal(store.findBy('zkoidc', { sub: '42' }), 'acct_old'); assert.equal(store.loginOrCreate('zkid', { PPID: '5' }).id, 'acct_old');
});
// 2026-12-13(스펙 zkl-style-login §7·D2·D4·D13): 다섯 번째 칸 zkl — 색인 키는 세션 토큰의 sub, 칸에 지갑이 보낸 ppid 도 둔다. 같은 sub 의 다른 ppid 는 받지 않고,
// 다른 수단과 잇지 않는다. ppid 는 zkid 칸(PPID 스마트 계정)으로 가지 않는다.
await t('zkl: sub 로 계정·칸 { sub, ppid }, 같은 sub·같은 ppid 는 같은 계정, 다른 ppid 는 409 zkl_ppid_mismatch(아무것도 바뀌지 않는다), zkid 칸·byPPID 에 ppid 가 없다', () => {
  const { file, store } = fresh();
  const a = store.loginOrCreate('zkl', { sub: '900', ppid: '1234' });
  assert.equal(a.created, true); assert.deepEqual(store.loginOrCreate('zkl', { sub: '900', ppid: '1234' }), { id: a.id, created: false });
  const acc = store.get(a.id);
  assert.equal(acc.zkl.sub, '900'); assert.equal(acc.zkl.ppid, '1234'); assert.equal(acc.zkid, null);
  assert.equal(store.findBy('zkl', { sub: '900' }), a.id); assert.equal(store.findBy('zkid', { PPID: '1234' }), null);
  const before = fs.readFileSync(file, 'utf8');
  rejectsWith(() => store.loginOrCreate('zkl', { sub: '900', ppid: '1235' }), 409, 'zkl_ppid_mismatch');
  assert.equal(fs.readFileSync(file, 'utf8'), before);
  rejectsWith(() => store.loginOrCreate('zkl', { sub: '901' }), 400, 'bad_ppid');
  rejectsWith(() => store.loginOrCreate('zkl', { sub: '901', ppid: '0x12' }), 400, 'bad_ppid');
  assert.equal(store.findBy('zkl', { sub: '901' }), null, '틀린 요청이 계정을 만들었다');
  const v = store.view(a.id);
  assert.deepEqual(v.methods.zkl, { linkedAt: '2026-11-10T00:00:00.000Z' }); assert.equal(JSON.stringify(v).includes('1234'), false);
  assert.deepEqual(openAccountStore({ file }).get(a.id).zkl, acc.zkl, '다시 열어도 남는다');
});
await t('zkl: 잇지 않는다 — zkl 칸을 붙이거나 zkl 계정에 다른 수단을 붙이면 409 zkl_no_link; 마지막 수단이라 풀 수도 없다', () => {
  const { store } = fresh();
  const Z = store.loginOrCreate('zkl', { sub: '910', ppid: '5' }).id, G = store.loginOrCreate('google', { sub: 'g910' }).id;
  rejectsWith(() => store.link(Z, 'zkid', { PPID: '77' }), 409, 'zkl_no_link');
  rejectsWith(() => store.link(Z, 'google', { sub: 'g911' }), 409, 'zkl_no_link');
  rejectsWith(() => store.link(G, 'zkl', { sub: '911', ppid: '6' }), 409, 'zkl_no_link');
  assert.equal(store.get(Z).zkid, null); assert.equal(store.get(G).zkl, null);
  rejectsWith(() => store.unlink(Z, 'zkl'), 409, 'last_method');
});
await t('zkl: 칸·색인(byZkl)이 없는 옛 version 2 파일도 열리고 zkl 로 새 계정을 만들 수 있다', () => {
  const file = path.join(dir, `old${++n}.json`);
  fs.writeFileSync(file, JSON.stringify({ version: 2, accounts: { acct_old: { id: 'acct_old', createdAt: 't', zkid: null, google: { sub: 'g1', linkedAt: 't' }, naver: null, zkoidc: null } }, byPPID: {}, byGoogle: { g1: 'acct_old' }, byNaver: {}, byZkOidc: {}, krw: {}, custodyKey: null }));
  const store = openAccountStore({ file, now: () => 't2', newId: () => 'acct_new' });
  assert.equal(store.view('acct_old').methods.zkl, null);
  assert.equal(store.loginOrCreate('google', { sub: 'g1' }).id, 'acct_old');
  assert.equal(store.loginOrCreate('zkl', { sub: '1', ppid: '2' }).id, 'acct_new');
  assert.equal(openAccountStore({ file }).findBy('zkl', { sub: '1' }), 'acct_new');
});
await t('loginOrCreate: 처음 보는 수단이면 그 칸만 채운 새 계정, 두 번째는 같은 계정', () => {
  const { store } = fresh();
  const a = store.loginOrCreate('google', { sub: 'g1' });
  assert.equal(a.created, true);
  assert.deepEqual(store.loginOrCreate('google', { sub: 'g1' }), { id: a.id, created: false });
  const acc = store.get(a.id);
  assert.equal(acc.google.sub, 'g1'); assert.equal(acc.zkid, null); assert.equal(acc.naver, null);
  assert.equal(store.findBy('google', { sub: 'g1' }), a.id); assert.equal(store.findBy('naver', { sub: 'g1' }), null, '수단마다 색인이 따로');
});
await t('link: 빈 칸에 붙인다; 다른 계정의 값이면 409 method_linked_elsewhere; 칸이 차 있으면 409 method_already_linked; 같은 값은 그대로', () => {
  const { store } = fresh();
  const A = store.loginOrCreate('zkid', { PPID: '111' }).id, B = store.loginOrCreate('google', { sub: 'g2' }).id;
  store.link(A, 'naver', { sub: 'n1' });
  assert.equal(store.findBy('naver', { sub: 'n1' }), A);
  rejectsWith(() => store.link(B, 'naver', { sub: 'n1' }), 409, 'method_linked_elsewhere');
  rejectsWith(() => store.link(B, 'zkid', { PPID: '111' }), 409, 'method_linked_elsewhere');
  rejectsWith(() => store.link(A, 'naver', { sub: 'n9' }), 409, 'method_already_linked');
  assert.equal(store.link(A, 'naver', { sub: 'n1' }).naver.sub, 'n1', '같은 값 재연결은 오류가 아니다');
  rejectsWith(() => store.link('acct_none', 'google', { sub: 'x' }), 404, 'no_account');
  rejectsWith(() => store.link(A, 'email', { sub: 'x' }), 400, 'bad_method');
  rejectsWith(() => store.link(A, 'google', { sub: '' }), 400, 'bad_sub');
});
await t('unlink: 마지막 수단은 409 last_method, 없는 칸은 409 not_linked; 풀면 색인도 지워져 다른 계정이 쓸 수 있다', () => {
  const { store } = fresh();
  const A = store.loginOrCreate('google', { sub: 'g3' }).id;
  rejectsWith(() => store.unlink(A, 'google'), 409, 'last_method');
  rejectsWith(() => store.unlink(A, 'naver'), 409, 'not_linked');
  store.link(A, 'naver', { sub: 'n3' });
  store.unlink(A, 'google');
  assert.equal(store.findBy('google', { sub: 'g3' }), null);
  const B = store.loginOrCreate('google', { sub: 'g3' });
  assert.equal(B.created, true, '풀린 Google 로 로그인하면 새 계정');
});
await t('view 는 sub 을 싣지 않는다', () => {
  const { store } = fresh();
  const A = store.loginOrCreate('google', { sub: 'secret-sub' }).id;
  store.link(A, 'zkid', { PPID: '222' });
  const v = store.view(A);
  assert.equal(v.account, A); assert.equal(v.methods.zkid.PPID, '222'); assert.ok(v.methods.google.linkedAt);
  assert.equal(JSON.stringify(v).includes('secret-sub'), false);
});
// 2026-11-11(사용자 결정): RP 는 사용자 속성 커밋먼트(C_attr)를 받지도 고정하지도 않는다 — RP 마다 같은 값이라 두 RP 가 맞대면 같은 사람임을 안다.
await t('속성 커밋먼트: 고정 API 가 없고, 새 계정·view 에 attr 필드가 없다', () => {
  const { store } = fresh();
  const A = store.loginOrCreate('zkid', { PPID: '333' }).id;
  assert.equal(store.pinAttrCommit, undefined);
  for (const k of ['attrCommit', 'attrSince', 'attrUpdatedAt', 'attrHistory']) { assert.equal(k in store.get(A), false, k); assert.equal(k in store.view(A), false, k); }
});
await t('옛 파일에 남은 속성 커밋먼트(version 2 의 attr 필드)는 열 때 지우고 다시 쓴다', () => {
  const file = path.join(dir, 'v2attr.json');
  fs.writeFileSync(file, JSON.stringify({ version: 2, accounts: { acct_x: { id: 'acct_x', createdAt: 't', zkid: { PPID: '555', linkedAt: 't' }, google: null, naver: null, attrCommit: '9', attrSince: 't', attrUpdatedAt: 't', attrHistory: [{ attrCommit: '8', until: 't' }] } }, byPPID: { 555: 'acct_x' }, byGoogle: {}, byNaver: {}, krw: {}, custodyEth: {} }));
  const store = openAccountStore({ file });
  assert.equal(store.findBy('zkid', { PPID: '555' }), 'acct_x');
  assert.equal('attrCommit' in store.get('acct_x'), false);
  assert.equal(fs.readFileSync(file, 'utf8').includes('attrCommit'), false, '파일에서도 지워졌다');
});
await t('장부: addKrw 는 bigint, 음수가 되면 400 이고 바뀌지 않는다 — 보관 ETH 장부는 없다(2026-11-25, 체인 잔고)', () => {
  const { store } = fresh();
  const A = store.loginOrCreate('google', { sub: 'g4' }).id;
  assert.equal(store.addKrw(A, 1_000_000n), 1_000_000n);
  rejectsWith(() => store.addKrw(A, -2_000_000n), 400, 'insufficient_krw');
  assert.equal(store.krw(A), 1_000_000n);
  assert.equal(store.addCustody, undefined); assert.equal(store.custody, undefined);
});
await t('보관 시드의 지문: 한 번 적으면 남고 다른 값으로 바꾸지 못한다 — 옛 custodyEth 칸은 열 때 지운다', () => {
  const { file, store } = fresh();
  assert.equal(store.custodyKey(), null); store.setCustodyKey('0xabc'); store.setCustodyKey('0xabc');
  rejectsWith(() => store.setCustodyKey('0xdef'), 409, 'custody_key_set');
  assert.equal(openAccountStore({ file }).custodyKey(), '0xabc');
  const old = path.join(dir, 'oldcustody.json');
  fs.writeFileSync(old, JSON.stringify({ version: 2, accounts: { acct_o: { id: 'acct_o', createdAt: 't', zkid: null, google: { sub: 'g9', linkedAt: 't' }, naver: null } }, byPPID: {}, byGoogle: { g9: 'acct_o' }, byNaver: {}, krw: { acct_o: '5' }, custodyEth: { acct_o: '9' } }));
  const o = openAccountStore({ file: old }); assert.equal(o.krw('acct_o'), 5n); assert.equal(o.custodyKey(), null); assert.equal(fs.readFileSync(old, 'utf8').includes('custodyEth'), false, '파일에서도 지워졌다');
});
await t('파일: 다시 열어도 계정·색인·장부가 남는다(version 2, 권한 600)', () => {
  const { file, store } = fresh();
  const A = store.loginOrCreate('naver', { sub: 'n5' }).id;
  store.addKrw(A, 7n);
  const again = openAccountStore({ file });
  assert.equal(again.findBy('naver', { sub: 'n5' }), A); assert.equal(again.krw(A), 7n);
  assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).version, 2);
  assert.equal(fs.statSync(file).mode & 0o777, 0o600);
});
await t('version 1(byPPID → 속성 커밋먼트)은 PPID 계정만 옮기고(커밋먼트는 버린다) 파일을 version 2 로 다시 쓴다', () => {
  const file = path.join(dir, 'v1.json');
  fs.writeFileSync(file, JSON.stringify({ version: 1, byPPID: { '444': { attrCommit: '9', since: '2026-11-09T01:00:00.000Z', updatedAt: '2026-11-09T02:00:00.000Z', history: [] } } }));
  const store = openAccountStore({ file, newId: () => 'acct_v1' });
  assert.equal(store.findBy('zkid', { PPID: '444' }), 'acct_v1');
  assert.equal('attrCommit' in store.get('acct_v1'), false, '옛 커밋먼트는 옮기지 않는다(2026-11-11)');
  assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).version, 2);
});
// 2026-12-21(5차 G2): 래퍼 방식의 Google 로그인은 칸에 iss·aud·sub 와 그 셋으로 만든 키의 주소를 둔다(키는 두지 않는다 — 쓸 때마다 다시 계산한다).
// 재료 없이 만든 옛 칸은 다음 로그인이 채운다. 이미 있는 재료는 바꾸지 않는다(같은 계정은 같은 주소). view 에는 sub·재료가 없다.
await t('google 칸의 iss·aud·address: 로그인이 칸에 두고, 재료 없는 옛 칸은 다음 로그인이 채우며, 있는 재료는 바꾸지 않는다 — 모양이 틀리면 400, view 에는 없다', () => {
  const { file, store } = fresh();
  const ref = { sub: 'g50', iss: 'https://accounts.google.com', aud: 'cid-1', address: '0x' + '11'.repeat(20) };
  const a = store.loginOrCreate('google', ref);
  assert.equal(a.created, true);
  assert.deepEqual(store.get(a.id).google, { sub: 'g50', iss: ref.iss, aud: 'cid-1', address: ref.address, linkedAt: '2026-11-10T00:00:00.000Z' });
  assert.deepEqual(store.loginOrCreate('google', { ...ref, aud: 'cid-2', address: '0x' + '22'.repeat(20) }), { id: a.id, created: false });
  assert.equal(store.get(a.id).google.aud, 'cid-1', '있는 재료가 바뀌었다'); assert.equal(store.get(a.id).google.address, ref.address);
  const old = store.loginOrCreate('google', { sub: 'g51' });
  assert.deepEqual(Object.keys(store.get(old.id).google).sort(), ['linkedAt', 'sub'], '재료 없이 부르면 칸에 재료가 없다(다른 방식)');
  store.loginOrCreate('google', { sub: 'g51', iss: ref.iss, aud: 'cid-1', address: '0x' + '33'.repeat(20) });
  assert.deepEqual([store.get(old.id).google.iss, store.get(old.id).google.aud, store.get(old.id).google.address], [ref.iss, 'cid-1', '0x' + '33'.repeat(20)], '옛 칸을 채우지 않았다');
  assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).accounts[old.id].google.address, '0x' + '33'.repeat(20), '채운 칸을 파일에 쓰지 않았다');
  for (const bad of [{ ...ref, sub: 'g52', iss: '' }, { ...ref, sub: 'g52', aud: 5 }, { ...ref, sub: 'g52', address: '0x12' }, { ...ref, sub: 'g52', aud: 'x'.repeat(513) }]) rejectsWith(() => store.loginOrCreate('google', bad), 400, 'bad_oidc_account');
  assert.equal(store.findBy('google', { sub: 'g52' }), null, '틀린 요청이 계정을 만들었다');
  const v = JSON.stringify(store.view(a.id)); assert.equal(v.includes('g50') || v.includes('cid-1') || v.includes('11'.repeat(20)), false, v);
});
await t('모르는 모양의 파일이면 연다고 덮어쓰지 않고 오류', () => {
  assert.throws(() => migrateAccounts({ version: 7 }, { now: 'x', newId: () => 'y' }), /모양을 모른다/);
});

fs.rmSync(dir, { recursive: true, force: true });
if (failed) { console.error(`${failed} failed`); process.exit(1); }
console.log('all passed');
