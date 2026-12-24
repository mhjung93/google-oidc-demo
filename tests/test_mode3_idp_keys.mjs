// tests/test_mode3_idp_keys.mjs — 서비스가 zkIdP 의 발급자 정보·공개키를 받아 두는 자리(lib/mode3_idp_keys.js).
// 2026-12-25 셀프 피드백(논문 G4 — AA 는 그 성명이 어느 서비스의 것인지 모른다): 받는 때는 로그인과 무관해야 한다 — 기동 때와 고정 주기에만 받고, 검증은 받아 둔 것만 쓴다.
// 검증 중에 받으면 받는 것을 전부 적는 zkIdP 가 발급 직후에 온 그 요청의 원 주소로 서비스를 안다(잰 값: 재기동 뒤 첫 로그인에서 발급 3.4초 뒤).
// 가짜 fetch 로 본다 — 체인·서버 없이 돈다. node tests/test_mode3_idp_keys.mjs
import assert from 'node:assert/strict';
import { SignJWT, generateKeyPair, exportJWK, jwtVerify } from 'jose';
import { createIdpKeyCache } from '../lib/mode3_idp_keys.js';

let fails = 0; async function t(n, f) { try { await f(); console.log('ok   -', n); } catch (e) { fails++; console.log('FAIL -', n, '\n      ', e.stack ?? e.message); } }
const j = (o) => JSON.stringify(o);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ISS = 'http://idp.test';
const k1 = await generateKeyPair('ES256'), k2 = await generateKeyPair('ES256');
const jwkOf = async (k, kid) => ({ ...(await exportJWK(k.publicKey)), kid, alg: 'ES256', use: 'sig' });
const tokenOf = (k, kid) => new SignJWT({}).setProtectedHeader({ alg: 'ES256', kid }).setIssuer(ISS).setAudience('a').setSubject('s').setIssuedAt().setExpirationTime('5m').sign(k.privateKey);
/** 가짜 zkIdP — 요청을 세고(paths), 동시에 진행 중인 요청의 최댓값(maxLive)을 적는다. state.fail 이면 던지고, state.delay(ms) 만큼 늦게 답한다. */
function fakeIdp(state) {
  const seen = { paths: [], live: 0, maxLive: 0 };
  const fetch = async (url) => {
    const p = new URL(url).pathname; seen.paths.push(p); seen.live++; seen.maxLive = Math.max(seen.maxLive, seen.live);
    try {
      if (state.delay) await sleep(state.delay);
      if (state.fail) throw new TypeError('fetch failed');
      const body = p === '/.well-known/openid-configuration' ? { issuer: ISS } : { keys: state.keys };
      return { ok: true, status: 200, json: async () => body };
    } finally { seen.live--; }
  };
  return { fetch, seen };
}
const pairs = (seen) => seen.paths.filter((p) => p === '/.well-known/jwks.json').length;

await t('기동 때 한 번 받는다(발급자 정보·키 목록 한 쌍) — 그 뒤의 검증(issuer·jwks)은 몇 번을 해도 zkIdP 에 요청을 내지 않는다', async () => {
  const state = { keys: [await jwkOf(k1, 'k1')] }, { fetch, seen } = fakeIdp(state), logs = [];
  const C = createIdpKeyCache({ baseUrl: ISS, refreshMs: 600_000, fetch, log: (m) => logs.push(m) });
  C.start();
  assert.equal(await C.issuer(), ISS);
  assert.deepEqual(seen.paths.slice().sort(), ['/.well-known/jwks.json', '/.well-known/openid-configuration']);
  const tok = await tokenOf(k1, 'k1');
  for (let i = 0; i < 10; i++) { const { payload } = await jwtVerify(tok, C.jwks, { issuer: await C.issuer(), audience: 'a', algorithms: ['ES256'] }); assert.equal(payload.sub, 's'); }
  assert.equal(seen.paths.length, 2, `검증이 요청을 일으켰다: ${j(seen.paths)}`);
  assert.deepEqual(logs, []);
  C.stop();
});
await t('받아 둔 키에 없는 kid 의 토큰은 다시 받지 않고 거절한다(ERR_JWKS_NO_MATCHING_KEY) — 다음 주기에 받은 뒤에는 통과한다', async () => {
  const state = { keys: [await jwkOf(k1, 'k1')] }, { fetch, seen } = fakeIdp(state);
  const C = createIdpKeyCache({ baseUrl: ISS, refreshMs: 600_000, fetch, log: () => {} });
  C.start(); await C.issuer();
  const tok2 = await tokenOf(k2, 'k2');
  await assert.rejects(() => jwtVerify(tok2, C.jwks, { issuer: ISS, audience: 'a', algorithms: ['ES256'] }), (e) => e.code === 'ERR_JWKS_NO_MATCHING_KEY');
  assert.equal(seen.paths.length, 2, '모르는 kid 가 요청을 일으켰다');
  state.keys = [await jwkOf(k2, 'k2')]; await C.refresh();   // 주기의 받기
  assert.equal((await jwtVerify(tok2, C.jwks, { issuer: ISS, audience: 'a', algorithms: ['ES256'] })).payload.sub, 's');
  C.stop();
});
await t('아직 받지 못했으면 검증은 요청 없이 던진다(code IDP_KEYS_MISSING) — 기동 때의 첫 받기가 진행 중이면 그것을 기다린다(새 요청을 내지 않는다)', async () => {
  const dead = fakeIdp({ fail: true }), C0 = createIdpKeyCache({ baseUrl: ISS, refreshMs: 600_000, retryMs: 600_000, fetch: dead.fetch, log: () => {} });
  await assert.rejects(() => C0.issuer(), (e) => e.code === 'IDP_KEYS_MISSING'); assert.equal(dead.seen.paths.length, 0, '시작 전의 검증이 요청을 냈다');
  C0.start(); await assert.rejects(() => C0.issuer(), (e) => e.code === 'IDP_KEYS_MISSING');
  await assert.rejects(() => C0.jwks({ alg: 'ES256', kid: 'k1' }, {}), (e) => e.code === 'IDP_KEYS_MISSING');
  assert.equal(dead.seen.paths.length, 2, `받지 못한 뒤의 검증이 요청을 냈다: ${j(dead.seen.paths)}`); assert.equal(C0.ready(), false);
  C0.stop();
  const slow = fakeIdp({ keys: [await jwkOf(k1, 'k1')], delay: 120 }), C1 = createIdpKeyCache({ baseUrl: ISS, refreshMs: 600_000, retryMs: 600_000, fetch: slow.fetch, log: () => {} });
  C1.start(); const t0 = Date.now();
  assert.equal(await C1.issuer(), ISS); assert.ok(Date.now() - t0 >= 100, '첫 받기를 기다리지 않았다'); assert.equal(slow.seen.paths.length, 2);
  C1.stop();
});
await t('고정 주기: 검증이 한 번도 없어도 주기마다 받는다 — 받는 중에는 겹쳐 받지 않는다(느린 zkIdP 에도 동시에 한 쌍)', async () => {
  const state = { keys: [await jwkOf(k1, 'k1')], delay: 90 }, { fetch, seen } = fakeIdp(state);
  const C = createIdpKeyCache({ baseUrl: ISS, refreshMs: 30, retryMs: 20, fetch, log: () => {} });
  C.start(); await sleep(480); C.stop();
  assert.ok(pairs(seen) >= 3, `주기의 받기가 오지 않았다: ${pairs(seen)}쌍`);
  assert.ok(seen.maxLive <= 2, `받기가 겹쳤다 — 동시에 ${seen.maxLive}건(한 쌍은 2건)`);
  const n = seen.paths.length; await sleep(150); assert.equal(seen.paths.length, n, 'stop 뒤에도 받는다');
});
await t('받지 못하는 동안: 받아 둔 것을 계속 쓰고, 까닭은 끊길 때 한 번·다시 받았을 때 한 번만 적는다', async () => {
  const state = { keys: [await jwkOf(k1, 'k1')] }, { fetch } = fakeIdp(state), logs = [];
  const C = createIdpKeyCache({ baseUrl: ISS, refreshMs: 600_000, fetch, log: (m) => logs.push(m) });
  C.start(); await C.issuer();
  state.fail = true; for (let i = 0; i < 4; i++) await C.refresh();
  assert.equal(logs.length, 1, j(logs)); assert.ok(logs[0].includes('받지 못했다') && logs[0].includes('받아 둔 것을 계속 쓴다'), logs[0]);
  assert.equal(await C.issuer(), ISS); assert.equal((await jwtVerify(await tokenOf(k1, 'k1'), C.jwks, { issuer: ISS, audience: 'a', algorithms: ['ES256'] })).payload.sub, 's');
  state.fail = false; await C.refresh(); await C.refresh();
  assert.equal(logs.length, 2, j(logs)); assert.ok(logs[1].includes('다시 받았다'), logs[1]);
  C.stop();
});
await t('처음부터 받지 못하면: 까닭을 한 번 적고("받을 때까지 … 거절된다") 재시도 주기(retryMs)로 다시 해 보다가 받으면 멈춘다', async () => {
  const state = { keys: [await jwkOf(k1, 'k1')], fail: true }, { fetch, seen } = fakeIdp(state), logs = [];
  const C = createIdpKeyCache({ baseUrl: ISS, refreshMs: 600_000, retryMs: 25, fetch, log: (m) => logs.push(m) });
  C.start(); await sleep(140);
  assert.ok(pairs(seen) >= 3, `다시 해 보지 않았다: ${pairs(seen)}쌍`); assert.equal(logs.length, 1, j(logs)); assert.ok(logs[0].includes('거절된다'), logs[0]);
  state.fail = false; await sleep(80); assert.equal(C.ready(), true);
  const n = seen.paths.length; await sleep(120); assert.equal(seen.paths.length, n, '받은 뒤에도 재시도 주기로 받는다');
  C.stop();
});
await t('발급자 정보에 issuer 가 없거나 키 목록이 망가졌으면 받아 둔 것을 바꾸지 않는다', async () => {
  const state = { keys: [await jwkOf(k1, 'k1')] }, { fetch } = fakeIdp(state);
  const C = createIdpKeyCache({ baseUrl: ISS, refreshMs: 600_000, fetch, log: () => {} });
  C.start(); await C.issuer();
  state.keys = 'nope'; await C.refresh();
  assert.equal((await jwtVerify(await tokenOf(k1, 'k1'), C.jwks, { issuer: ISS, audience: 'a', algorithms: ['ES256'] })).payload.sub, 's');
  C.stop();
});

console.log(fails ? `\n${fails} FAIL` : '\nall ok');
process.exit(fails ? 1 : 0);
