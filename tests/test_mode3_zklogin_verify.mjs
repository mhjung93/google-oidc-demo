// 서비스 서버의 zkLogin 확인(스펙 2026-12-10 zklogin-comparison-login §6·§9) — lib/mode3_rp_zklogin.js 의 verifier·공개 설정·경로. (zklogin 그룹)
//   node tests/test_mode3_zklogin_verify.mjs
// build/zklogin/ 의 증명 키·wasm·검증 키가 필요하다(없으면 BLOCKED). 증명은 한 번만 만들어(Node, 30~45초·메모리 약 8.4GB) 모든 사례에 돌려 쓴다.
// 시작 전에 사용 가능 메모리를 본다(기본 10GB 미만이면 BLOCKED — MODE3_ZKLOGIN_MIN_GB 로 바꾼다). 힙 상한이 없으면 --max-old-space-size=12288 로 자기를 다시 띄운다.
// 경로는 맨 express 앱에 mountZkLogin 을 붙여 본다 — mode3_rp.js 는 같은 함수를 쿠키 세션·전역 JSON 파서보다 먼저 붙인다(전체 서버 연결은 Task 5 의 화면 테스트).
// 클라이언트 ID·토큰·salt 는 찍지 않는다.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const ROOT_DIR = fileURLToPath(new URL('..', import.meta.url));
const OUT_DIR = path.join(ROOT_DIR, 'build', 'zklogin');
const NAME = 'zklogin_like';
const WASM = path.join(OUT_DIR, `${NAME}_js`, `${NAME}.wasm`);
const ZKEY = path.join(OUT_DIR, `${NAME}_final.zkey`);
const VKEY = path.join(OUT_DIR, `${NAME}_vkey.json`);
const INFO = path.join(OUT_DIR, `${NAME}_info.json`);
for (const f of [WASM, ZKEY, VKEY, INFO]) {
  if (!fs.existsSync(f)) { console.error(`BLOCKED: ${path.relative(ROOT_DIR, f)} 가 없다 — bash scripts/build_zklogin_circuit.sh compile·setup`); process.exit(1); }
}
if (!process.execArgv.some((a) => a.startsWith('--max-old-space-size'))) {
  const r = spawnSync(process.execPath, ['--max-old-space-size=12288', fileURLToPath(import.meta.url)], { stdio: 'inherit' });
  process.exit(r.status ?? 1);
}
const availGb = Number(/MemAvailable:\s+(\d+) kB/.exec(fs.readFileSync('/proc/meminfo', 'utf8'))?.[1] ?? 0) / 1024 / 1024;
const minGb = Number(process.env.MODE3_ZKLOGIN_MIN_GB) || 10;
if (!(availGb >= minGb)) { console.error(`BLOCKED: 사용 가능 메모리 ${availGb.toFixed(1)}GB < ${minGb}GB — 증명 한 번에 약 8.4GB 가 든다`); process.exit(1); }

const snarkjs = await import('snarkjs');
const express = (await import('express')).default;
const {
  ZK_PUB_INDEX, ZK_MAX, buildZkLoginInput, genAddressSeed, hashAsciiStrToField, ephPublicKeyParts, modulusField, modulusToLimbs,
  computeNonce, currentEpoch, generateRandomness, generateSalt, zkAddressFromSeed, ZKLOGIN_CIRCUIT,
} = await import('../lib/mode3_zklogin.js');
const { createZkLoginVerifier, loadZkLogin, mountZkLogin, ZKLOGIN_EPOCH_WINDOW } = await import('../lib/mode3_rp_zklogin.js');
const { makeIssuer, googleLikePayload, fakeGoogleClientId } = await import('./helpers/zklogin_token.mjs');

let failed = 0;
async function t(name, fn) { try { await fn(); console.log(`ok   ${name}`); } catch (e) { failed++; console.error(`FAIL ${name}\n     ${e.stack ?? e.message}`); } }
const clone = (o) => JSON.parse(JSON.stringify(o));

// ─── 대역 Google: RSA 키 + JWKS 를 내는 작은 HTTP 서버(키 목록은 바꿀 수 있다, 받아 간 횟수를 센다) ───
const issuer = makeIssuer(), other = makeIssuer();
const jwks = { keys: [issuer.jwk], hits: 0 };
const jwksServer = http.createServer((req, res) => {
  if (req.url !== '/certs') { res.writeHead(404); return res.end(); }
  jwks.hits++;
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ keys: jwks.keys }));
});
await new Promise((r) => jwksServer.listen(0, '127.0.0.1', r));
const JWKS_URL = `http://127.0.0.1:${jwksServer.address().port}/certs`;
const GOOGLE_ISS = 'https://accounts.google.com';

// ─── 증명 한 번 ───
const eph = ephPublicKeyParts(new Uint8Array(randomBytes(32)));
const maxEpoch = currentEpoch() + 2;
const randomness = generateRandomness();
const nonce = await computeNonce({ ephHi: eph.hi, ephLo: eph.lo, maxEpoch, randomness });
const aud = fakeGoogleClientId();
const sub = '1' + Array.from(randomBytes(20), (b) => String(b % 10)).join('');
const salt = generateSalt();
const jwt = issuer.sign(undefined, googleLikePayload({ sub, aud, nonce }));
const { input } = await buildZkLoginInput({ jwt, modulus: issuer.n, salt, ephHi: eph.hi, ephLo: eph.lo, maxEpoch, randomness });
console.log(`     증명 만드는 중(약 100만 제약, 사용 가능 메모리 ${availGb.toFixed(1)}GB)…`);
const t0 = Date.now();
const { proof, publicSignals } = await snarkjs.groth16.fullProve(input, WASM, ZKEY);
console.log(`     증명 ${((Date.now() - t0) / 1000).toFixed(1)}초`);
const good = { proof, publicSignals };
const vkey = JSON.parse(fs.readFileSync(VKEY, 'utf8'));
const info = JSON.parse(fs.readFileSync(INFO, 'utf8'));
const google = { issuer: GOOGLE_ISS, jwksUrl: JWKS_URL, clientId: aud };
let clock = Date.now();
const V = createZkLoginVerifier({ vkey, info, google, now: () => clock });
const withSignal = (k, v) => { const b = clone(good); b.publicSignals[ZK_PUB_INDEX[k]] = String(v); return b; };
const expectFail = async (ver, body, reason, status) => {
  const r = await ver.verify(body);
  assert.equal(r.ok, false, `ok 가 아니어야 한다(기대 ${reason})`);
  assert.equal(r.reason, reason);
  assert.equal(r.status, status);
};

await t('맞는 증명 → ok, zk_addr 가 lib 계산(addr_seed → 주소)과 같다, verifyMs 는 수', async () => {
  const r = await V.verify(clone(good));
  assert.equal(r.ok, true, JSON.stringify({ reason: r.reason }));
  const seed = await genAddressSeed(salt, 'sub', sub, aud);
  assert.equal(publicSignals[ZK_PUB_INDEX.ADDR_SEED], seed.toString());
  assert.equal(r.zk_addr, zkAddressFromSeed(seed, GOOGLE_ISS));
  assert.ok(Number.isFinite(r.verifyMs) && r.verifyMs >= 0);
  assert.equal(V.enabled, true);
});

await t('공개 값을 하나씩 바꾸면 각 사유: aud_F·iss_F·max_epoch(과거·+31)·modulus_F 는 400 의 그 사유, addr_seed 는 zklogin_bad_proof', async () => {
  await expectFail(V, withSignal('AUD_F', await hashAsciiStrToField(fakeGoogleClientId(), ZK_MAX.aud)), 'zklogin_wrong_aud', 400);
  await expectFail(V, withSignal('ISS_F', await hashAsciiStrToField('https://evil.example', ZK_MAX.iss)), 'zklogin_wrong_iss', 400);
  await expectFail(V, withSignal('MAX_EPOCH', currentEpoch(clock) - 1), 'zklogin_expired', 400);
  await expectFail(V, withSignal('MAX_EPOCH', currentEpoch(clock) + ZKLOGIN_EPOCH_WINDOW + 1), 'zklogin_expired', 400);
  await expectFail(V, withSignal('MODULUS_F', await modulusField(modulusToLimbs(other.n))), 'zklogin_wrong_key', 400);
  await expectFail(V, withSignal('ADDR_SEED', BigInt(publicSignals[ZK_PUB_INDEX.ADDR_SEED]) + 1n), 'zklogin_bad_proof', 400);
  assert.equal(ZKLOGIN_EPOCH_WINDOW, 30);
});

await t('epoch 창의 경계: max_epoch = 오늘·오늘+30 은 epoch 검사를 지난다(증명이 그 값이 아니라 bad_proof 까지 간다)', async () => {
  await expectFail(V, withSignal('MAX_EPOCH', currentEpoch(clock)), 'zklogin_bad_proof', 400);
  await expectFail(V, withSignal('MAX_EPOCH', currentEpoch(clock) + 30), 'zklogin_bad_proof', 400);
});

await t('iss: Google 이면 https 없는 표기(accounts.google.com)의 해시도 iss 검사를 지난다(증명이 그 값이 아니라 bad_proof)', async () => {
  await expectFail(V, withSignal('ISS_F', await hashAsciiStrToField('accounts.google.com', ZK_MAX.iss)), 'zklogin_bad_proof', 400);
});

await t('증명의 한 좌표를 바꾸면 zklogin_bad_proof', async () => {
  const b = clone(good);
  b.proof.pi_a[0] = (BigInt(b.proof.pi_a[0]) + 1n).toString();
  await expectFail(V, b, 'zklogin_bad_proof', 400);
  const c = clone(good);
  [c.proof.pi_a, c.proof.pi_c] = [c.proof.pi_c, c.proof.pi_a];
  await expectFail(V, c, 'zklogin_bad_proof', 400);
});

await t('다른 클라이언트 ID 로 만든 verifier → zklogin_wrong_aud', async () => {
  const W = createZkLoginVerifier({ vkey, info, google: { ...google, clientId: fakeGoogleClientId() } });
  await expectFail(W, clone(good), 'zklogin_wrong_aud', 400);
});

await t('JWKS 를 못 읽으면 zklogin_keys_unavailable(502) — verify·keys() 둘 다', async () => {
  const dead = http.createServer();
  await new Promise((r) => dead.listen(0, '127.0.0.1', r));
  const port = dead.address().port;
  await new Promise((r) => dead.close(r));
  const W = createZkLoginVerifier({ vkey, info, google: { ...google, jwksUrl: `http://127.0.0.1:${port}/certs` } });
  await expectFail(W, clone(good), 'zklogin_keys_unavailable', 502);
  await assert.rejects(() => W.keys(), (e) => e.reason === 'zklogin_keys_unavailable' && e.status === 502);
  // 200 이지만 키 목록이 아닌 응답도 같다
  const W2 = createZkLoginVerifier({ vkey, info, google, fetchImpl: async () => new Response('not json', { status: 200 }) });
  await expectFail(W2, clone(good), 'zklogin_keys_unavailable', 502);
  const W3 = createZkLoginVerifier({ vkey, info, google, fetchImpl: async () => new Response('{}', { status: 500 }) });
  await expectFail(W3, clone(good), 'zklogin_keys_unavailable', 502);
});

await t('keys(): 대역의 kid·n(10진) — RSA 2048 키만', async () => {
  const ks = await V.keys();
  assert.deepEqual(ks, [{ kid: issuer.kid, n: issuer.n.toString() }]);
  const W = createZkLoginVerifier({ vkey, info, google, fetchImpl: async () => new Response(JSON.stringify({ keys: [{ kty: 'EC', kid: 'ec', crv: 'P-256', x: 'AA', y: 'AA' }, { kty: 'RSA', kid: 'small', n: Buffer.from([0xc0, 1, 2, 3]).toString('base64url'), e: 'AQAB' }, issuer.jwk] }), { status: 200 }) });
  assert.deepEqual(await W.keys(), [{ kid: issuer.kid, n: issuer.n.toString() }]);
});

await t('JWKS 보관 10분: 키가 바뀌어도 10분 안에는 보관한 목록으로 확인하고, 10분이 지나면 새 목록이라 옛 증명은 zklogin_wrong_key', async () => {
  jwks.keys = [other.jwk];
  const before = jwks.hits;
  assert.equal((await V.verify(clone(good))).ok, true, '10분 안에는 보관한 목록');
  assert.equal(jwks.hits, before, '10분 안에는 다시 받지 않는다');
  clock += 10 * 60_000 + 1;
  await expectFail(V, clone(good), 'zklogin_wrong_key', 400);
  assert.equal(jwks.hits, before + 1, '10분이 지나 한 번 받았다');
  jwks.keys = [issuer.jwk];
});

await t('모르는 키면 한 번 다시 읽는다(30초에 한 번까지): 목록에 없던 키가 새로 공개되면 통과, 곧바로 다른 모르는 키는 다시 읽지 않고 zklogin_wrong_key', async () => {
  let wclock = Date.now();
  const W = createZkLoginVerifier({ vkey, info, google, now: () => wclock });
  jwks.keys = [other.jwk];
  assert.deepEqual((await W.keys()).map((k) => k.kid), [other.kid]);
  jwks.keys = [other.jwk, issuer.jwk];
  wclock += 31_000;
  const h = jwks.hits;
  assert.equal((await W.verify(clone(good))).ok, true);
  assert.equal(jwks.hits, h + 1, '모르는 키라 한 번 다시 받았다');
  const third = makeIssuer();
  await expectFail(W, withSignal('MODULUS_F', await modulusField(modulusToLimbs(third.n))), 'zklogin_wrong_key', 400);
  assert.equal(jwks.hits, h + 1, '30초 안에는 다시 받지 않는다');
  jwks.keys = [issuer.jwk];
});

await t('JWKS 를 못 읽는 동안에도 다시 받으러 가는 것은 30초에 한 번 — 하한을 받으려 한 때부터 잰다(리뷰 m3)', async () => {
  let wclock = Date.now(), calls = 0;
  const W = createZkLoginVerifier({ vkey, info, google, now: () => wclock, fetchImpl: async () => { calls++; throw new Error('down'); } });
  await expectFail(W, clone(good), 'zklogin_keys_unavailable', 502);
  await expectFail(W, clone(good), 'zklogin_keys_unavailable', 502);
  await assert.rejects(() => W.keys(), (e) => e.reason === 'zklogin_keys_unavailable' && e.status === 502);
  assert.equal(calls, 1, '30초 안에 다시 받으러 갔다');
  wclock += 31_000;
  await expectFail(W, clone(good), 'zklogin_keys_unavailable', 502);
  assert.equal(calls, 2, '30초가 지나면 한 번 다시 받는다');
});

await t('모양이 틀린 몸 → zklogin_bad_request(400): 빈 몸·공개 값 6개·10진이 아닌 값·필드 밖 값·앞자리 0·증명 모양', async () => {
  const R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
  const bodies = [
    {}, null, 'x',
    { proof: good.proof, publicSignals: good.publicSignals.slice(0, 6) },
    { proof: good.proof, publicSignals: [...good.publicSignals.slice(0, 6), 'abc'] },
    { proof: good.proof, publicSignals: [...good.publicSignals.slice(0, 6), R.toString()] },
    { proof: good.proof, publicSignals: ['0' + good.publicSignals[0], ...good.publicSignals.slice(1)] },
    { proof: good.proof, publicSignals: good.publicSignals.map(Number) },
    { proof: { pi_a: 'x' }, publicSignals: good.publicSignals },
    { publicSignals: good.publicSignals },
  ];
  for (const b of bodies) await expectFail(V, b, 'zklogin_bad_request', 400);
});

await t('꺼진 verifier(클라이언트 ID·검증 키 없음): enabled false, verify 는 zklogin_disabled(503)', async () => {
  for (const W of [createZkLoginVerifier({ vkey, info, google: { ...google, clientId: null } }), createZkLoginVerifier({ vkey: null, info, google })]) {
    assert.equal(W.enabled, false);
    await expectFail(W, clone(good), 'zklogin_disabled', 503);
  }
});

await t('loadZkLogin: 켜짐 = Google ID + 돌아올 주소 + 검증 키 — 사유 no_google_id·no_redirect·no_vkey, 공개 설정의 칸', async () => {
  const g = { enabled: true, clientId: aud, issuer: GOOGLE_ISS, jwksUrl: JWKS_URL, authorizeUrl: 'https://accounts.google.com/o/oauth2/v2/auth', redirectUri: 'https://127.0.0.1:5100/google-relay' };
  // proof(2026-12-13 스펙 zkl-style-login D7): 무거운 증명은 서비스 MODE3_RP_ZKLOGIN_PROOF=1 일 때만 — 없으면 다른 조건이 다 맞아도 not_shown
  const base = { google: g, dir: OUT_DIR, assetsOrigin: 'https://zkwrapper.zkd.test:5100', sharedClientId: false, proof: true };
  assert.deepEqual([loadZkLogin({ ...base, proof: false }).public.reason, loadZkLogin({ ...base, proof: false }).verifier], ['not_shown', null]);
  const on = loadZkLogin(base);
  assert.equal(on.public.enabled, true); assert.equal('reason' in on.public, false);
  assert.equal(on.verifier.enabled, true);
  assert.deepEqual(Object.keys(on.public).sort(), ['assetsOrigin', 'authorizeUrl', 'clientId', 'constraints', 'enabled', 'issuer', 'maxBlocks', 'maxBytes', 'piCredConstraints', 'redirectUri', 'sharedClientId'].sort());
  assert.equal(on.public.clientId, aud); assert.equal(on.public.issuer, GOOGLE_ISS); assert.equal(on.public.redirectUri, g.redirectUri); assert.equal(on.public.authorizeUrl, g.authorizeUrl);
  assert.equal(on.public.assetsOrigin, 'https://zkwrapper.zkd.test:5100');
  assert.deepEqual([on.public.constraints, on.public.piCredConstraints, on.public.maxBlocks, on.public.maxBytes], [info.constraints, info.piCredConstraints, info.maxBlocks, info.maxBytes]);
  assert.equal(on.public.sharedClientId, false);
  assert.equal(loadZkLogin({ ...base, sharedClientId: true }).public.sharedClientId, true);
  const noId = loadZkLogin({ ...base, google: { ...g, enabled: false, clientId: null } });
  assert.deepEqual([noId.public.enabled, noId.public.reason, noId.verifier], [false, 'no_google_id', null]);
  const noRedirect = loadZkLogin({ ...base, google: { ...g, redirectUri: null } });
  assert.deepEqual([noRedirect.public.enabled, noRedirect.public.reason, noRedirect.verifier], [false, 'no_redirect', null]);
  const empty = fs.mkdtempSync(path.join(os.tmpdir(), 'zklogin-novkey-'));
  try {
    const noVkey = loadZkLogin({ ...base, dir: empty });
    assert.deepEqual([noVkey.public.enabled, noVkey.public.reason, noVkey.verifier], [false, 'no_vkey', null]);
    // 공개 값 수가 7 이 아닌 검증 키(다른 회로의 것)도 없는 것과 같다
    fs.writeFileSync(path.join(empty, `${NAME}_vkey.json`), JSON.stringify({ ...vkey, nPublic: 27 }));
    assert.equal(loadZkLogin({ ...base, dir: empty }).public.reason, 'no_vkey');
    // info 가 없으면(검증 키만 보낸 서비스 VM) 크기는 lib 의 회로 상수, 제약 수는 null
    fs.writeFileSync(path.join(empty, `${NAME}_vkey.json`), JSON.stringify(vkey));
    const vkOnly = loadZkLogin({ ...base, dir: empty });
    assert.equal(vkOnly.public.enabled, true);
    assert.deepEqual([vkOnly.public.constraints, vkOnly.public.piCredConstraints, vkOnly.public.maxBlocks, vkOnly.public.maxBytes], [null, null, ZKLOGIN_CIRCUIT.maxBlocks, ZKLOGIN_CIRCUIT.maxBytes]);
  } finally { fs.rmSync(empty, { recursive: true, force: true }); }
});

await t('경로: POST /api/rp/zklogin/verify·GET /api/rp/zklogin/keys — verifier 결과를 그대로 상태·몸으로, Set-Cookie 없음, 64kb 상한·JSON 아닌 몸도 reason, 꺼지면 둘 다 503', async () => {
  const serve = async (verifier) => {
    const app = express();
    mountZkLogin(app, { verifier });
    const srv = await new Promise((r) => { const s = app.listen(0, '127.0.0.1', () => r(s)); });
    return { base: `http://127.0.0.1:${srv.address().port}`, close: () => new Promise((r) => srv.close(r)) };
  };
  const post = (base, body, type = 'application/json') => fetch(`${base}/api/rp/zklogin/verify`, { method: 'POST', headers: { 'Content-Type': type }, body: typeof body === 'string' ? body : JSON.stringify(body) });
  // 새 verifier — V 의 보관 목록은 위 사례에서 바뀐 키(other)를 들고 있다
  const on = await serve(createZkLoginVerifier({ vkey, info, google }));
  try {
    let r = await post(on.base, good);
    let j = await r.json();
    assert.equal(r.status, 200); assert.equal(j.ok, true); assert.equal(j.zk_addr, zkAddressFromSeed(publicSignals[ZK_PUB_INDEX.ADDR_SEED], GOOGLE_ISS));
    assert.equal(r.headers.get('set-cookie'), null);
    r = await post(on.base, withSignal('AUD_F', 1));
    assert.deepEqual([r.status, (await r.json()).reason], [400, 'zklogin_wrong_aud']);
    r = await post(on.base, { ...good, pad: 'x'.repeat(70 * 1024) });
    assert.deepEqual([r.status, (await r.json()).reason], [413, 'zklogin_bad_request']);
    r = await post(on.base, '{not json');
    assert.deepEqual([r.status, (await r.json()).reason], [400, 'zklogin_bad_request']);
    r = await post(on.base, 'proof=1', 'application/x-www-form-urlencoded');
    assert.deepEqual([r.status, (await r.json()).reason], [400, 'zklogin_bad_request']);
    r = await fetch(`${on.base}/api/rp/zklogin/keys`);
    j = await r.json();
    assert.equal(r.status, 200); assert.deepEqual(j, { ok: true, keys: [{ kid: issuer.kid, n: issuer.n.toString() }] });
    assert.equal(r.headers.get('set-cookie'), null);
  } finally { await on.close(); }
  const W = createZkLoginVerifier({ vkey, info, google, fetchImpl: async () => { throw new Error('down'); } });
  const down = await serve(W);
  try {
    const r = await fetch(`${down.base}/api/rp/zklogin/keys`);
    assert.deepEqual([r.status, (await r.json()).reason], [502, 'zklogin_keys_unavailable']);
  } finally { await down.close(); }
  // 예기치 않은 오류(리뷰 m1): 500 의 사유도 zklogin_ 이름이다
  const boom = await serve({ enabled: true, verify: async () => { throw new Error('boom'); }, keys: async () => { throw new Error('boom'); } });
  try {
    let r = await post(boom.base, good);
    assert.deepEqual([r.status, (await r.json()).reason], [500, 'zklogin_internal']);
    r = await fetch(`${boom.base}/api/rp/zklogin/keys`);
    assert.deepEqual([r.status, (await r.json()).reason], [500, 'zklogin_internal']);
  } finally { await boom.close(); }
  const off = await serve(null);
  try {
    let r = await post(off.base, good);
    assert.deepEqual([r.status, await r.json()], [503, { ok: false, reason: 'zklogin_disabled' }]);
    r = await fetch(`${off.base}/api/rp/zklogin/keys`);
    assert.deepEqual([r.status, await r.json()], [503, { ok: false, reason: 'zklogin_disabled' }]);
  } finally { await off.close(); }
});

await t('mode3_rp.js: zkLogin 경로를 쿠키 세션·전역 JSON 파서보다 먼저 붙이고, rp_info 에 zklogin 공개 설정을 싣는다', async () => {
  const src = fs.readFileSync(path.join(ROOT_DIR, 'mode3_rp.js'), 'utf8');
  const mountAt = src.indexOf('mountZkLogin(app');
  assert.ok(mountAt > 0, 'mountZkLogin 을 부르지 않는다');
  assert.ok(mountAt < src.indexOf('app.use(express.json('), '전역 JSON 파서보다 먼저');
  assert.ok(mountAt < src.indexOf('app.use(session('), '쿠키 세션보다 먼저');
  assert.match(src, /zklogin: ZKLOGIN\.public/);
});

await new Promise((r) => jwksServer.close(r));
if (failed) console.error(`\n${failed} FAIL`);
else console.log('\n모두 통과');
// snarkjs 의 곡선 워커가 남아 프로세스가 끝나지 않는다 — 명시적으로 끝낸다
process.exit(failed ? 1 : 0);
