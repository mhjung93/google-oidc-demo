// 패스키 모드 salt 유도식(스펙 2026-11-17-mode3-passkey-mode §1 P2). 전역 스크립트라 vm 으로 window 를 흉내 내 읽는다.
//   node tests/test_mode3_passkey_salt.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { createHash } from 'node:crypto';

globalThis.window = {};
vm.runInThisContext(fs.readFileSync(new URL('../mode3/common/passkey_store.js', import.meta.url), 'utf8'));
const P = globalThis.window.Mode3Passkey;

let fails = 0;
async function t(name, fn) { try { await fn(); console.log('ok   -', name); } catch (e) { fails++; console.log('FAIL -', name, '\n      ', e.message); } }

const utf8 = (s) => new TextEncoder().encode(s);
const expected = (prf) => (BigInt('0x' + createHash('sha256').update(Buffer.concat([Buffer.from('zkd-passkey-s_u-v1', 'utf8'), Buffer.from(prf)])).digest('hex')) >> 6n).toString();

await t('전역 Mode3Passkey 가 있다', () => { assert.equal(typeof P?.saltFromPrf, 'function'); });
await t('PRF 입력은 utf8("zkd-s_u-v1"), 도메인은 zkd-passkey-s_u-v1', () => {
  assert.deepEqual([...P.PRF_INPUT], [...utf8('zkd-s_u-v1')]);
  assert.equal(P.SALT_DOMAIN, 'zkd-passkey-s_u-v1');
});
await t('0 바이트 32개 → SHA-256(도메인 ‖ prf) >> 6', async () => {
  const prf = new Uint8Array(32);
  assert.equal(await P.saltFromPrf(prf), expected(prf));
});
await t('ArrayBuffer 도 받는다, 결과는 [1, 2^250)', async () => {
  const prf = new Uint8Array(32).map((_, i) => i * 7 + 1);
  const s = await P.saltFromPrf(prf.buffer);
  assert.equal(s, expected(prf));
  assert.ok(BigInt(s) >= 1n && BigInt(s) < (1n << 250n));
});
await t('같은 입력은 같은 값, 첫 바이트가 다르면 다른 값', async () => {
  const a = new Uint8Array(32).fill(9); const b = new Uint8Array(32).fill(9); b[0] = 10;
  assert.equal(await P.saltFromPrf(a), await P.saltFromPrf(new Uint8Array(a)));
  assert.notEqual(await P.saltFromPrf(a), await P.saltFromPrf(b));
});
await t('32바이트가 아니면 passkey_prf_unsupported', async () => {
  await assert.rejects(P.saltFromPrf(new Uint8Array(31)), (e) => e.reason === 'passkey_prf_unsupported');
  await assert.rejects(P.saltFromPrf(null), (e) => e.reason === 'passkey_prf_unsupported');
});


// ---- 휴대폰 패스키(스펙 2026-11-19 login-flow-and-phone-passkey P1·P2): 힌트·transports 가 WebAuthn 옵션에 실리고, 인증기의 공개 정보를 돌려준다 ----
{
  const RP = 'wallet.zkd.test';
  globalThis.location = { hostname: RP };
  globalThis.window.PublicKeyCredential = function () {};
  globalThis.window.isSecureContext = true;
  const calls = [];
  const prfOut = new Uint8Array(32).fill(5).buffer;
  const authData = (flags) => { const b = new Uint8Array(37); b[32] = flags; return b.buffer; };
  const fake = {
    create: async ({ publicKey }) => { calls.push(['create', publicKey]); return { rawId: new Uint8Array([1, 2, 3]).buffer, authenticatorAttachment: 'cross-platform',
      response: { getTransports: () => ['hybrid', 'internal'], getAuthenticatorData: () => authData(0x01 | 0x04 | 0x08 | 0x10) }, getClientExtensionResults: () => ({ prf: { enabled: true } }) }; },
    get: async ({ publicKey }) => { calls.push(['get', publicKey]); return { rawId: new Uint8Array([1, 2, 3]).buffer, authenticatorAttachment: 'cross-platform',
      response: { authenticatorData: authData(0x01 | 0x04 | 0x08) }, getClientExtensionResults: () => ({ prf: { results: { first: prfOut } } }) }; },
  };
  Object.defineProperty(globalThis, 'navigator', { value: { credentials: fake }, configurable: true });

  await t('derivePrf: hints·transports 를 주면 옵션에 실린다', async () => {
    calls.length = 0;
    const d = await P.derivePrf({ credentialId: 'AQID', rpId: RP, hints: ['hybrid'], transports: ['hybrid', 'internal'] });
    const [, pk] = calls[0];
    assert.deepEqual(pk.hints, ['hybrid']);
    assert.deepEqual(pk.allowCredentials[0].transports, ['hybrid', 'internal']);
    assert.equal(d.credentialId, 'AQID');
    assert.deepEqual(d.info, { attachment: 'cross-platform', transports: null, backupEligible: true, backedUp: false });
  });
  await t('derivePrf: 안 주면 옵션에 hints·transports 키가 없다(지금까지와 같다)', async () => {
    calls.length = 0;
    await P.derivePrf({ credentialId: 'AQID', rpId: RP });
    const [, pk] = calls[0];
    assert.equal('hints' in pk, false);
    assert.equal('transports' in pk.allowCredentials[0], false);
  });
  await t('createPasskey: hints 가 만들기와 뒤따르는 확인 계산 둘 다에 실리고, 공개 정보(붙는 방식·transports·동기화 표시)를 돌려준다', async () => {
    calls.length = 0;
    const c = await P.createPasskey({ rpId: RP, rpName: 'zk 지갑', hints: ['hybrid'] });
    assert.deepEqual(calls.map((x) => x[0]), ['create', 'get']);
    assert.deepEqual(calls[0][1].hints, ['hybrid']);
    assert.deepEqual(calls[1][1].hints, ['hybrid']);
    assert.deepEqual(calls[1][1].allowCredentials[0].transports, ['hybrid', 'internal']);
    assert.deepEqual(c.info, { attachment: 'cross-platform', transports: ['hybrid', 'internal'], backupEligible: true, backedUp: true });
    assert.equal(typeof c.s_u, 'string');
  });
  await t('모르는 힌트·transports 는 거른다', async () => {
    calls.length = 0;
    await P.derivePrf({ credentialId: 'AQID', rpId: RP, hints: ['hybrid', 'evil', 7], transports: ['usb', '<x>', 'hybrid'] });
    assert.deepEqual(calls[0][1].hints, ['hybrid']);
    assert.deepEqual(calls[0][1].allowCredentials[0].transports, ['usb', 'hybrid']);
  });
}

// ---- 패스키 봉투 열쇠(envKey)·excludeCredentials (2026-11-24 salt 봉투 Task 3) ----
{
  const { envKeyFromPrf, sealSalt, openSalt } = await import('../lib/mode3_salt_envelope.js');
  const RP = 'wallet.zkd.test';
  globalThis.location = { hostname: RP };
  const prfOut = new Uint8Array(32).map((_, i) => i * 3 + 2);
  const calls = [];
  let createError = null, createExt = { prf: { enabled: true } }, getExt = null;
  const fake = {
    create: async ({ publicKey }) => { calls.push(['create', publicKey]); if (createError) throw createError; return { rawId: new Uint8Array([9, 8, 7]).buffer, authenticatorAttachment: 'platform', response: {}, getClientExtensionResults: () => createExt }; },
    get: async ({ publicKey }) => { calls.push(['get', publicKey]); return { rawId: new Uint8Array([9, 8, 7]).buffer, authenticatorAttachment: 'platform', response: {}, getClientExtensionResults: () => getExt ?? ({ prf: { results: { first: prfOut.buffer.slice(0) } } }) }; },
  };
  Object.defineProperty(globalThis, 'navigator', { value: { credentials: fake }, configurable: true });
  const sealArgs = { s_u: '12345', uid: 'u1', id: 'e1', kind: 'passkey', credentialId: 'CQgH' };

  await t('derivePrf 의 envKey 는 추출 불가 AES-GCM 키고, Task 1 envKeyFromPrf 로 같은 PRF 에서 만든 열쇠로 봉투가 열린다', async () => {
    const d = await P.derivePrf({ credentialId: 'CQgH', rpId: RP });
    assert.equal(d.envKey.extractable, false);
    assert.equal(d.envKey.algorithm.name, 'AES-GCM');
    const ct = await sealSalt({ key: d.envKey, ...sealArgs });
    assert.equal(await openSalt({ key: await envKeyFromPrf(new Uint8Array(prfOut)), ct, ...sealArgs }), '12345');
  });
  // 알려진 답(KAT, 2026-11-24 최종 검토): tests/test_mode3_salt_envelope.mjs 의 KAT 와 같은 PRF(위 prfOut)·암호문 — passkey_store 의 envKey 도 같은 형식이어야 한다.
  // 이 파일의 envKey 식은 lib 를 복제한 것이라(전역 스크립트), info 바이트가 한쪽만 바뀌면 여기서 실패한다.
  await t('KAT: derivePrf 의 envKey 로 고정 기기 봉투가 고정 s_u 로 열린다', async () => {
    const d = await P.derivePrf({ credentialId: 'CQgH', rpId: RP });
    const KAT_CT = 'yt4b5flNt-IIH6n95hA017RsKK3utD68f6BznasF3ec5IZQXOsnrY0YadKjr35x0bcnxmK5Ksm0-C9pmAHY_NWWQYA';
    assert.equal(await openSalt({ key: d.envKey, ct: KAT_CT, uid: '1234567890123456789', id: '00112233445566778899aabbccddeeff', kind: 'device', credentialId: d.credentialId }), '987654321098765432109876543210987654321');
  });
  // 2026-12-01(실기 — Windows 11 25H2 + 안드로이드 휴대폰 QR): 만들 때 PRF 확장 결과가 오지 않는 경로가 있다 — "꺼짐" 이 명시될 때만 바로 멈추고,
  // 표시가 없으면 방금 만든 패스키로 한 번 더 확인해 값이 실제로 나오는지 본다(verify:false 여도). 그 확인에서도 값이 없으면 passkey_prf_unsupported.
  await t('createPasskey: 만들 때 PRF 표시가 없으면 다시 확인으로 가고(값이 나오면 성공), "꺼짐" 이 명시되면 바로 멈춘다', async () => {
    try {
      for (const v of [true, false]) {
        createExt = {}; getExt = null; calls.length = 0; let told = 0;
        const c = await P.createPasskey({ rpId: RP, verify: v, beforeVerify: () => { told++; } });
        assert.ok(/^[0-9]+$/.test(c.s_u), c.s_u); assert.deepEqual(calls.map((x) => x[0]), ['create', 'get'], `verify=${v}`); assert.equal(told, v ? 0 : 1, '두 번째 확인의 까닭을 말하지 않았다');
      }
      createExt = {}; getExt = {}; calls.length = 0;
      await assert.rejects(P.createPasskey({ rpId: RP, verify: false }), (e) => e.reason === 'passkey_prf_unsupported');
      assert.deepEqual(calls.map((x) => x[0]), ['create', 'get']);
      createExt = { prf: { enabled: false } }; getExt = null; calls.length = 0;
      await assert.rejects(P.createPasskey({ rpId: RP, verify: false }), (e) => e.reason === 'passkey_prf_unsupported');
      assert.deepEqual(calls.map((x) => x[0]), ['create'], '"꺼짐" 인데 다시 물었다');
    } finally { createExt = { prf: { enabled: true } }; getExt = null; }
  });
  // 2026-12-03(스펙 zkwrapper-session-key-vault 안 1a·§9): 둘째 PRF 입력 — 금고 키와 사본 열쇠의 뿌리. 래퍼 방식만 요청한다(vault:true).
  const prf2 = new Uint8Array(32).map((_, i) => i * 5 + 1);
  const both = () => ({ prf: { results: { first: prfOut.buffer.slice(0), second: prf2.buffer.slice(0) } } });
  await t('둘째 PRF 입력(utf8 "zkd-vault-v1")은 vault:true 일 때만 요청한다 — 그 밖의 요청·결과는 예전 그대로', async () => {
    try {
      calls.length = 0;
      const plain = await P.derivePrf({ credentialId: 'CQgH', rpId: RP });
      assert.deepEqual(Object.keys(calls[0][1].extensions.prf.eval), ['first']); assert.deepEqual(Object.keys(plain).sort(), ['credentialId', 'envKey', 'info', 's_u', 'timing']);
      await P.createPasskey({ rpId: RP });
      assert.ok(calls.every((c) => !('second' in c[1].extensions.prf.eval)), 'vault 없이 둘째 입력을 보냈다');
      getExt = both(); calls.length = 0;
      const d = await P.derivePrf({ credentialId: 'CQgH', rpId: RP, vault: true });
      assert.deepEqual([...calls[0][1].extensions.prf.eval.second], [...utf8('zkd-vault-v1')]); assert.deepEqual([...calls[0][1].extensions.prf.eval.first], [...utf8('zkd-s_u-v1')]);
      assert.deepEqual([...P.PRF_INPUT2], [...utf8('zkd-vault-v1')]);
      assert.equal(d.s_u, plain.s_u, 'salt 가 달라졌다');
    } finally { getExt = null; }
  });
  await t('둘째 출력에서 온 열쇠들: lib 의 기준 구현(keysFromPrf2)과 같은 재료·서로 열리는 금고 키 — 첫 출력(salt 의 뿌리)과는 다른 값에서 온다', async () => {
    const { keysFromPrf2, sealVault, openVault } = await import('../lib/mode3_profile_vault.js');
    try {
      getExt = both();
      const d = await P.derivePrf({ credentialId: 'CQgH', rpId: RP, vault: true }), ref = await keysFromPrf2(prf2);
      assert.equal(d.copyMat, ref.copyMat); assert.notEqual(d.copyMat, (await keysFromPrf2(prfOut)).copyMat, '첫 출력에서 유도했다');
      for (const k of [d.vaultKey, d.copyKey]) { assert.equal(k.extractable, false); assert.equal(k.algorithm.name, 'AES-GCM'); }
      const ct = await sealVault({ key: d.copyKey, auid: '7', data: { v: 1, uid: '1', profile: null, attrs: ['0', '0', '0', '0', '0', '0'], blind_u: '5' } });
      assert.equal((await openVault({ key: ref.copyKey, auid: '7', ct }))?.blind_u, '5');
      const iv = new Uint8Array(12), box = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, d.vaultKey, utf8('세션 키'));
      assert.equal(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, ref.vaultKey, box)), '세션 키');
    } finally { getExt = null; }
  });
  await t('인증기가 둘째 값을 주지 않으면 passkey_vault_unsupported — 첫 값에서 유도하지 않는다', async () => {
    getExt = null;
    await assert.rejects(P.derivePrf({ credentialId: 'CQgH', rpId: RP, vault: true }), (e) => e.reason === 'passkey_vault_unsupported');
    await assert.rejects(P.keysFromPrf2(new Uint8Array(31)), (e) => e.reason === 'passkey_vault_unsupported');
  });
  await t('createPasskey(vault, verify:false): 만들 때 두 값이 오면 한 번에 끝나고, 첫 값만 오면 한 번 더 확인해 두 값을 받는다', async () => {
    try {
      createExt = { prf: { enabled: true, results: both().prf.results } }; getExt = both(); calls.length = 0;
      const one = await P.createPasskey({ rpId: RP, verify: false, vault: true });
      assert.deepEqual(calls.map((x) => x[0]), ['create']); assert.equal(one.prompts, 1); assert.ok(one.vaultKey && one.copyKey && /^[0-9a-f]{64}$/.test(one.copyMat));
      assert.deepEqual([...calls[0][1].extensions.prf.eval.second], [...utf8('zkd-vault-v1')]);
      createExt = { prf: { enabled: true, results: { first: prfOut.buffer.slice(0) } } }; calls.length = 0; let told = 0;
      const two = await P.createPasskey({ rpId: RP, verify: false, vault: true, beforeVerify: () => { told++; } });
      assert.deepEqual(calls.map((x) => x[0]), ['create', 'get']); assert.equal(told, 1); assert.equal(two.copyMat, one.copyMat); assert.equal(two.s_u, one.s_u);
      getExt = null; calls.length = 0;
      await assert.rejects(P.createPasskey({ rpId: RP, verify: false, vault: true }), (e) => e.reason === 'passkey_vault_unsupported');
    } finally { createExt = { prf: { enabled: true } }; getExt = null; }
  });
  await t('salt 유도는 그대로(s_u 기대값)', async () => {
    const d = await P.derivePrf({ credentialId: 'CQgH', rpId: RP });
    assert.equal(d.s_u, expected(prfOut));
  });
  await t('createPasskey 도 envKey 를 돌려주고 새 credential 의 PRF 에서 나온다', async () => {
    const c = await P.createPasskey({ rpId: RP });
    const ct = await sealSalt({ key: await envKeyFromPrf(new Uint8Array(prfOut)), ...sealArgs });
    assert.equal(await openSalt({ key: c.envKey, ct, ...sealArgs }), '12345');
  });
  await t('excludeCredentialIds 는 excludeCredentials 로 가고, 안 주면 키가 없다', async () => {
    calls.length = 0;
    await P.createPasskey({ rpId: RP, excludeCredentialIds: ['AQID', 'CQgH'] });
    assert.deepEqual(calls[0][1].excludeCredentials.map((x) => [x.type, [...x.id]]), [['public-key', [1, 2, 3]], ['public-key', [9, 8, 7]]]);
    calls.length = 0;
    await P.createPasskey({ rpId: RP });
    assert.equal('excludeCredentials' in calls[0][1], false);
  });
  await t('인증기가 InvalidStateError 로 거절하면 passkey_already_registered', async () => {
    createError = Object.assign(new Error('dup'), { name: 'InvalidStateError' });
    try { await assert.rejects(P.createPasskey({ rpId: RP, excludeCredentialIds: ['CQgH'] }), (e) => e.reason === 'passkey_already_registered'); }
    finally { createError = null; }
  });
}

// ---- 가짜 인증기(webauthn_stub.js): secret 하나면 예전 스텁과 같고, extraSecrets 가 있을 때만 allowCredentials 불일치를 거절한다 ----
{
  const { buildWebAuthnStub } = await import('./helpers/webauthn_stub.js');
  const SA = 'aa'.repeat(32), SB = 'bb'.repeat(32);
  const load = (opts) => {
    const nav = { credentials: {} };
    const win = {};
    new Function('navigator', 'window', 'crypto', 'TextEncoder', 'DOMException', buildWebAuthnStub(opts))(nav, win, globalThis.crypto, TextEncoder, DOMException);
    return { c: nav.credentials, win };
  };
  const hex = (b) => Buffer.from(b).toString('hex');
  const pk = (allow) => ({ extensions: { prf: { eval: { first: new Uint8Array(10) } } }, ...(allow ? { allowCredentials: allow.map((id) => ({ type: 'public-key', id })) } : {}) });
  const idOfA = hex(createHash('sha256').update(Buffer.from(SA, 'hex')).digest().subarray(0, 16));

  await t('secret 하나: allowCredentials 가 다른 credential 을 가리켜도 자기 credential·PRF 를 준다(예전과 같다)', async () => {
    const { c } = load({ secretHex: SB });
    const g = await c.get({ publicKey: pk([Buffer.from(idOfA, 'hex')]) });
    const g0 = await c.get({ publicKey: pk(null) });
    assert.equal(hex(g.rawId), hex(g0.rawId));
    assert.notEqual(hex(g.rawId), idOfA);
    assert.equal(hex(g.getClientExtensionResults().prf.results.first), hex(g0.getClientExtensionResults().prf.results.first));
  });
  await t('secret 하나: excludeCredentials 에 자기 id 가 있어도 create 는 예전처럼 성공', async () => {
    const { c } = load({ secretHex: SA });
    const cr = await c.create({ publicKey: { ...pk(null), excludeCredentials: [{ type: 'public-key', id: Buffer.from(idOfA, 'hex') }] } });
    assert.equal(hex(cr.rawId), idOfA);
  });
  await t('extraSecrets: 맞는 allowCredentials 는 그 credential, 맞는 것이 없으면 NotAllowedError, 범위 밖 create 인덱스는 분명한 오류', async () => {
    const { c, win } = load({ secretHex: SA, extraSecrets: [SB] });
    win.__webauthnCreateIndex = 1;
    const b = await c.create({ publicKey: pk(null) });
    const g = await c.get({ publicKey: pk([new Uint8Array(b.rawId)]) });
    assert.equal(hex(g.rawId), hex(b.rawId));
    await assert.rejects(c.get({ publicKey: pk([new Uint8Array(16)]) }), (e) => e.name === 'NotAllowedError');
    await assert.rejects(c.create({ publicKey: { ...pk(null), excludeCredentials: [{ type: 'public-key', id: new Uint8Array(b.rawId) }] } }), (e) => e.name === 'InvalidStateError');
    win.__webauthnCreateIndex = 5;
    await assert.rejects(c.create({ publicKey: pk(null) }), (e) => /__webauthnCreateIndex 5/.test(e.message));
  });
}

if (fails) { console.log(`\n${fails} failed`); process.exit(1); }
console.log('\nall passed');
