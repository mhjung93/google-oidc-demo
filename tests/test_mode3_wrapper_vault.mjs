// 래퍼 방식의 금고와 사본 열쇠(스펙 2026-12-03 zkwrapper-session-key-vault 안 1a·§9) — 외부 의존 없음.
//   node tests/test_mode3_wrapper_vault.mjs
// · 사본 열쇠: 패스키의 둘째 PRF 출력에서 온다 — salt 만으로는 사본(v2)이 열리지 않는다. 옛 사본(v1: salt 에서 유도한 키)은 읽기만 된다.
// · 금고(mode3/user/core/vault.js createPrfVault): 저장소에는 레코드별 암호문만, 푸는 키는 저장하지 않는다. 지우는 것은 키 없이. 옛 자동 금고 옮기기.
// · 복구 봉투: 사본 열쇠의 재료를 함께 싣는다(옛 봉투는 salt 만).
import assert from 'node:assert/strict';
import { sealVault, openVault, sealDraft, openDraft, copyKeyFromMat, newCopyMat, isCopyMat, keysFromPrf2, isVaultCt } from '../lib/mode3_profile_vault.js';
import { envKeyFromPrf, sealSalt, openSalt, splitSalt, isEnvelope } from '../lib/mode3_salt_envelope.js';
import { createPrfVault, createVault } from '../mode3/user/core/vault.js';
import { linkWalletFromMat, signLinkProof, linkProofOk, linkProofSigner, vaultRetireMessage } from '../lib/mode3_link_key.js';
import { ethers } from 'ethers';
import { createMemKv } from '../mode3/user/core/kv_mem.js';
import { encryptJson } from '../lib/browser/secret_box.js';

let fails = 0;
async function t(name, fn) { try { await fn(); console.log('ok   -', name); } catch (e) { fails++; console.log('FAIL -', name, '\n      ', e.stack ?? e.message); } }
const prf = (n) => new Uint8Array(32).fill(n);
const AUID = '1234567890123456789', SALT = 987654321098765432109876543210n;
const DATA = { v: 1, uid: '42', profile: { birthYear: '1990', country: 'KR' }, attrs: ['1990', '410', '0', '0', '0', '0'], blind_u: '777', t: 1700000000000 };
const DRAFT = { v: 1, profile: { birthYear: '1991', country: 'JP' }, attrs: ['1991', '392', '0', '0', '0', '0'], t: 1700000001000 };
const b64url = (buf) => Buffer.from(buf).toString('base64url');
/** 옛 방식(v1)의 암호문을 이 시험 안에서 만든다 — 라이브러리는 더 이상 v1 로 쓰지 않는다. */
async function sealV1(domain, s_u, auid, data) {
  const enc = (x) => new TextEncoder().encode(x);
  const key = await crypto.subtle.importKey('raw', await crypto.subtle.digest('SHA-256', enc(domain + s_u.toString())), 'AES-GCM', false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc(domain + auid) }, key, enc(JSON.stringify(data))));
  return b64url(Buffer.concat([iv, ct]));
}

await t('keysFromPrf2: 같은 출력이면 같은 재료·서로 열리는 키, 다른 출력이면 다르다 — 키는 추출 불가 AES-GCM', async () => {
  const a = await keysFromPrf2(prf(1)), a2 = await keysFromPrf2(prf(1)), b = await keysFromPrf2(prf(2));
  assert.ok(isCopyMat(a.copyMat)); assert.equal(a.copyMat, a2.copyMat); assert.notEqual(a.copyMat, b.copyMat);
  for (const k of [a.vaultKey, a.copyKey]) { assert.equal(k.extractable, false); assert.equal(k.algorithm.name, 'AES-GCM'); }
  const ct = await sealVault({ key: a.copyKey, auid: AUID, data: DATA });
  assert.deepEqual(await openVault({ key: a2.copyKey, auid: AUID, ct }), DATA);
  assert.deepEqual(await openVault({ key: await copyKeyFromMat(a.copyMat), auid: AUID, ct }), DATA, '재료로 만든 열쇠가 같은 열쇠가 아니다');
  assert.equal(await openVault({ key: b.copyKey, auid: AUID, ct }), null);
  await assert.rejects(keysFromPrf2(new Uint8Array(31)));
});
await t('사본(v2): salt 만으로는 열리지 않는다 — 다른 열쇠·다른 auid·임시 사본 자리도 열리지 않는다', async () => {
  const k = await copyKeyFromMat(newCopyMat());
  const ct = await sealVault({ key: k, auid: AUID, data: DATA });
  assert.ok(isVaultCt(ct));
  assert.deepEqual(await openVault({ key: k, auid: AUID, ct }), DATA);
  assert.equal(await openVault({ s_u: SALT, auid: AUID, ct }), null, 'salt 만으로 열렸다');
  assert.equal(await openVault({ key: null, s_u: SALT, auid: AUID, ct }), null);
  assert.equal(await openVault({ key: await copyKeyFromMat(newCopyMat()), s_u: SALT, auid: AUID, ct }), null);
  assert.equal(await openVault({ key: k, auid: '999', ct }), null);
  assert.equal(await openDraft({ key: k, auid: AUID, ct }), null, '사본이 임시 사본 자리에서 열렸다');
  const dct = await sealDraft({ key: k, auid: AUID, data: DRAFT });
  assert.deepEqual(await openDraft({ key: k, auid: AUID, ct: dct }), DRAFT);
  assert.equal(await openVault({ key: k, auid: AUID, ct: dct }), null, '임시 사본이 사본 자리에서 열렸다');
  assert.equal(await openDraft({ s_u: SALT, auid: AUID, ct: dct }), null, 'salt 만으로 열렸다');
  await assert.rejects(sealVault({ key: null, auid: AUID, data: DATA }));
  await assert.rejects(sealVault({ s_u: SALT, auid: AUID, data: DATA }), '옛 인자(s_u)로 잠겼다 — 쓰는 것은 사본 열쇠뿐이다');
  await assert.rejects(sealDraft({ s_u: SALT, auid: AUID, data: DRAFT }));
});
await t('옛 보관 사본(v1): s_u 를 함께 줄 때만 읽힌다 — 새 열쇠만으로는 읽히지 않고, 틀린 salt 로도 안 된다. 옛 임시 사본(v1)은 읽지 않는다(salt 를 가진 사람이 꾸며 올릴 수 있다)', async () => {
  const k = await copyKeyFromMat(newCopyMat());
  const v1 = await sealV1('zkwrapper-vault-v1|', SALT, AUID, DATA), d1 = await sealV1('zkwrapper-vault-draft-v1|', SALT, AUID, DRAFT);
  assert.deepEqual(await openVault({ key: k, s_u: SALT, auid: AUID, ct: v1 }), DATA);
  assert.equal(await openDraft({ key: k, s_u: SALT, auid: AUID, ct: d1 }), null, '옛 임시 사본이 열렸다');
  assert.equal(await openVault({ key: k, auid: AUID, ct: v1 }), null);
  assert.equal(await openVault({ key: k, s_u: SALT + 1n, auid: AUID, ct: v1 }), null);
  assert.equal(await openVault({ key: k, s_u: SALT, auid: AUID, ct: d1 }), null); assert.equal(await openDraft({ key: k, s_u: SALT, auid: AUID, ct: v1 }), null);
});
await t('복구 봉투: 사본 열쇠의 재료를 함께 싣는다 — 옛 봉투(salt 만)는 재료가 null, 길이는 서버의 봉투 검사 안', async () => {
  const key = await envKeyFromPrf(prf(3)), mat = newCopyMat();
  const base = { uid: '1234567890123456789', id: '00112233445566778899aabbccddeeff', kind: 'passkey', credentialId: 'CQgH' };
  const big = ((1n << 250n) - 1n).toString();
  const ct = await sealSalt({ key, s_u: big, copyMat: mat, ...base });
  assert.deepEqual(splitSalt(await openSalt({ key, ct, ...base })), { s_u: big, copyMat: mat });
  assert.ok(isEnvelope({ ...base, ct }), `가장 긴 salt 의 봉투(${ct.length}자)가 서버 검사를 넘지 못한다`);
  const old = await sealSalt({ key, s_u: big, ...base });
  assert.equal(await openSalt({ key, ct: old, ...base }), big, '재료 없는 봉투의 평문이 바뀌었다');
  assert.deepEqual(splitSalt(big), { s_u: big, copyMat: null });
  for (const bad of ['zz', mat.slice(1), `${mat}|x`, '']) assert.throws(() => splitSalt(`${big}|${bad}`), (e) => e.reason === 'envelope_open_failed', `꼬리가 틀린 봉투(${bad})를 옛 봉투로 읽었다`);
  await assert.rejects(sealSalt({ key, s_u: big, copyMat: 'nope', ...base }), (e) => e.reason === 'envelope_bad');
});
await t('금고: 저장소에는 암호문만 — 그 패스키의 키로만 열리고, 다른 키·다른 세션 자리로 옮긴 암호문은 null', async () => {
  const kv = createMemKv(), pv = createPrfVault(kv);
  const a = (await keysFromPrf2(prf(4))).vaultKey, b = (await keysFromPrf2(prf(5))).vaultKey;
  const PRIV = '0x' + 'ab'.repeat(32);
  await pv.putSessionKey(a, '111', PRIV); await pv.putSessionKey(a, '222', '0x' + 'cd'.repeat(32)); await pv.putBlind(a, '424242');
  assert.equal(await pv.sessionKey(a, '111'), PRIV); assert.equal(await pv.blind(a), '424242');
  assert.equal(await pv.sessionKey(b, '111'), null, '다른 패스키의 키로 열렸다'); assert.equal(await pv.blind(b), null);
  assert.equal(await pv.sessionKey(a, '333'), null);
  await kv.set('sk:333', await kv.get('sk:111'));
  assert.equal(await pv.sessionKey(a, '333'), null, '다른 세션 자리로 옮긴 암호문이 열렸다');
  await kv.set('blind', await kv.get('sk:111')); assert.equal(await pv.blind(a), null);
  const dump = JSON.stringify(await Promise.all((await kv.keys()).map(async (k) => [k, Array.from((await kv.get(k)).ct ?? [])])));
  assert.ok(!dump.includes('ab'.repeat(8)));
  assert.deepEqual((await kv.keys()).filter((k) => k === 'unlock' || k === 'secrets' || k === 'meta'), [], '키나 옛 금고 레코드가 생겼다');
  await assert.rejects(pv.sessionKey(null, '111'), (e) => e.reason === 'locked'); await assert.rejects(pv.putBlind(undefined, '1'), (e) => e.reason === 'locked');
});
await t('금고: 지우는 것은 키가 필요 없다 — 하나 지우기, 남길 것만 남기고 모두 지우기(고아 암호문까지), blind 지우기', async () => {
  const kv = createMemKv(), pv = createPrfVault(kv), a = (await keysFromPrf2(prf(6))).vaultKey;
  for (const k of ['1', '2', '3']) await pv.putSessionKey(a, k, `0x${k.repeat(64)}`);
  await pv.putBlind(a, '9'); await kv.set('sessions', { 1: {} });
  await pv.delSessionKey('2'); assert.equal(await pv.sessionKey(a, '2'), null); assert.equal(await pv.sessionKey(a, '1'), `0x${'1'.repeat(64)}`);
  await pv.clearSessionKeys(['3']);
  assert.deepEqual((await kv.keys()).sort(), ['blind', 'sessions', 'sk:3']);
  await pv.clearSessionKeys(); await pv.putBlind(a, null);
  assert.deepEqual(await kv.keys(), ['sessions']);
  await pv.putBlind(a, '9'); await pv.delBlind(); assert.equal(await pv.blind(a), null);
});
await t('옛 자동 금고 옮기기: 살아 있는 세션의 키와 blind_u 를 새 키로 잠그고, 옛 키(unlock)·덩어리(secrets)를 지운다 — 두 번 불러도 같다', async () => {
  const kv = createMemKv(), old = createVault(kv);
  await old.setup(null);
  await old.writeSecrets({ s_u: null, seed: null, blind_u: '31337', sessionKeys: { 10: '0xaa', 20: '0xbb', 30: '0xcc' } });
  assert.ok((await kv.get('unlock'))?.key, '옛 금고에 키가 없다(시험 전제)');
  const pv = createPrfVault(kv), a = (await keysFromPrf2(prf(7))).vaultKey;
  assert.equal(await pv.migrate(a, ['10', '30', '99']), true);
  assert.equal(await pv.sessionKey(a, '10'), '0xaa'); assert.equal(await pv.sessionKey(a, '30'), '0xcc'); assert.equal(await pv.blind(a), '31337');
  assert.equal(await pv.sessionKey(a, '20'), null, '레코드 없는 세션의 키를 옮겼다');
  assert.equal(await kv.get('unlock'), undefined); assert.equal(await kv.get('secrets'), undefined); assert.equal(await kv.get('meta'), undefined);
  assert.equal(await pv.migrate(a, ['10']), false);
});
await t('옛 자동 금고 옮기기: 풀 수 없으면(키가 없다·덩어리가 깨졌다) 세션만 잃고 옛 레코드는 지운다 — 이미 있는 새 레코드는 덮지 않는다', async () => {
  const a = (await keysFromPrf2(prf(8))).vaultKey;
  { const kv = createMemKv(), pv = createPrfVault(kv);
    const k = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    await kv.set('secrets', await encryptJson(k, { blind_u: '1', sessionKeys: { 5: '0xee' } }));   // unlock 이 없다
    assert.equal(await pv.migrate(a, ['5']), true); assert.equal(await pv.sessionKey(a, '5'), null); assert.equal(await kv.get('secrets'), undefined); }
  { const kv = createMemKv(), pv = createPrfVault(kv), old = createVault(kv);
    await old.setup(null); await old.writeSecrets({ blind_u: '1', sessionKeys: { 5: '0xee' } });
    await pv.putSessionKey(a, '5', '0xnew'); await pv.putBlind(a, '2');
    assert.equal(await pv.migrate(a, ['5']), true); assert.equal(await pv.sessionKey(a, '5'), '0xnew'); assert.equal(await pv.blind(a), '2'); }
});

// 연결 열쇠(2026-12-04 스펙 §11 안 A): salt 가 아니라 사본 열쇠와 같은 재료(copyMat)에서 나온다 — 서버에 "패스키를 갖고 있다" 고 말하는 서명 열쇠.
await t('연결 열쇠: 재료에서 HKDF(info zkd-link-key-v2)로 — 같은 재료면 같은 주소(고정값), 다른 재료면 다른 주소, 옛 식(salt)의 주소와 다르다', async () => {
  const mat = '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff';
  const w = await linkWalletFromMat(mat), w2 = await linkWalletFromMat(mat), o = await linkWalletFromMat(newCopyMat());
  assert.equal(w.address, w2.address); assert.notEqual(w.address, o.address);
  // 고정값: 식(재료의 바이트 · 빈 salt · info)이 바뀌면 이미 등록한 계정이 모두 막힌다 — 여기서 잡는다. Node 의 HKDF 로 따로 계산한 값과 견준다
  const { hkdfSync } = await import('node:crypto');
  const want = new ethers.Wallet('0x' + Buffer.from(hkdfSync('sha256', Buffer.from(mat, 'hex'), Buffer.alloc(0), Buffer.from('zkd-link-key-v2'), 32)).toString('hex')).address;
  assert.equal(w.address, want);
  const v1 = new ethers.Wallet(ethers.sha256(ethers.toUtf8Bytes('zkwrapper-link-key-v1|' + SALT.toString()))).address;
  assert.notEqual(w.address, v1);
  // PRF 둘째 출력 → 재료 → 열쇠: 원래 패스키의 기기와 봉투에서 재료를 얻은 기기가 같은 열쇠를 만든다
  const k = await keysFromPrf2(prf(9));
  assert.equal((await linkWalletFromMat(k.copyMat)).address, (await linkWalletFromMat(splitSalt(`${SALT}|${k.copyMat}`).copyMat)).address);
  for (const bad of [null, 'zz', mat.slice(1), mat.toUpperCase(), SALT]) await assert.rejects(linkWalletFromMat(bad), (e) => e.reason === 'malformed', String(bad));
});
await t('연결 열쇠의 서명: 고정한 주소로 확인되고, 다른 재료·salt 에서 만든 옛 열쇠의 서명은 맞지 않는다 — 약속을 넘겨도 서명한다', async () => {
  const AUD = 'https://idp.example', req = { op: 'vault-get', auid: AUID, ts: '1700000000000' };
  const w = await linkWalletFromMat(newCopyMat());
  const sig = await signLinkProof(w, req, AUD);
  assert.equal(linkProofOk(w.address, req, AUD, sig), true); assert.equal(linkProofSigner(req, AUD, sig), w.address.toLowerCase());
  assert.equal(linkProofOk(w.address, req, AUD, await signLinkProof(linkWalletFromMat(newCopyMat()), req, AUD)), false);
  const v1 = new ethers.Wallet(ethers.sha256(ethers.toUtf8Bytes('zkwrapper-link-key-v1|' + SALT.toString())));
  assert.equal(linkProofOk(w.address, req, AUD, await v1.signMessage(`zkwrapper|link-proof|${AUD}|vault-get|${AUID}|1700000000000`)), false, 'salt 에서 만든 옛 열쇠의 서명이 통했다');
  await assert.rejects(signLinkProof(SALT, req, AUD), (e) => e.reason === 'malformed', 'salt 를 그대로 받았다');
  await assert.rejects(signLinkProof(null, req, AUD), (e) => e.reason === 'malformed');
});
await t('속성 저장의 은퇴 서명(2026-12-11): 글은 zkwrapper|vault-retire|aud|auid|해시|prev|ts — 같은 도우미로 서명·확인되고, prev·해시·ts 가 다르거나 put 의 서명이면 맞지 않는다; 형식이 틀리면 던진다', async () => {
  const AUD = 'https://idp.example', H = 'ab'.repeat(32), PREV = '12345678901234567890', TS = '1700000000000';
  assert.equal(vaultRetireMessage({ aud: AUD, auid: AUID, ctHash: H, prev: PREV, ts: TS }), `zkwrapper|vault-retire|${AUD}|${AUID}|${H}|${PREV}|${TS}`);
  const req = { op: 'vault-retire', auid: AUID, hash: H, prev: PREV, ts: TS };
  const w = await linkWalletFromMat(newCopyMat()), sig = await signLinkProof(w, req, AUD);
  assert.equal(await w.signMessage(vaultRetireMessage({ aud: AUD, auid: AUID, ctHash: H, prev: PREV, ts: TS })), sig);
  assert.equal(linkProofOk(w.address, req, AUD, sig), true); assert.equal(linkProofSigner(req, AUD, sig), w.address.toLowerCase());
  for (const other of [{ ...req, prev: '12345678901234567891' }, { ...req, hash: 'cd'.repeat(32) }, { ...req, ts: '1700000000001' }]) assert.equal(linkProofOk(w.address, other, AUD, sig), false, JSON.stringify(other));
  assert.equal(linkProofOk(w.address, req, AUD, await signLinkProof(w, { op: 'vault-put', auid: AUID, hash: H, ts: TS }, AUD)), false, 'put 의 서명이 은퇴에 통했다');
  for (const bad of [{ prev: '' }, { prev: '0x1' }, { ctHash: 'AB'.repeat(32) }, { ts: '170000000000' }, { auid: 'x' }, { aud: 'a|b' }]) assert.throws(() => vaultRetireMessage({ aud: AUD, auid: AUID, ctHash: H, prev: PREV, ts: TS, ...bad }), (e) => e.reason === 'malformed', JSON.stringify(bad));
  assert.equal(linkProofSigner({ ...req, prev: undefined }, AUD, sig), null);
});

if (fails) { console.log(`\n${fails} failed`); process.exit(1); }
console.log('\nall passed');
