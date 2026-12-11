// zkLogin 비교 로그인의 증명 서버와 지갑 서버의 증명 자료·중계(스펙 2026-12-10 zklogin-comparison-login §4·§7·§9). (zklogin 그룹)
//   node tests/test_mode3_zklogin_prover.mjs
// build/zklogin/ 의 증명 키·wasm·검증 키가 필요하다(없으면 BLOCKED). 성공하는 증명은 한 번만 만든다(30~45초·메모리 약 8.4GB) — "그 증명이 도는 동안 두 번째 요청 → 429" 도
// 그 증명에 얹는다. 증명 자식을 일부러 죽이는 사례(메모리 부족으로 OOM killer 가 죽인 것과 같은 모양)는 증명을 시작한 지 몇 초 안에 끊는다.
// 같은 토큰의 재증명 제한(3번, 최종 검토 m-3)도 같은 방법으로 센다 — 증명 자식이 뜨자마자 죽여 실제 증명을 더 만들지 않는다(증명 서버에 시험용 손잡이는 없다).
// 시작 전에 사용 가능 메모리를 본다(기본 10GB 미만이면 BLOCKED — MODE3_ZKLOGIN_MIN_GB 로 바꾼다). tests/test_mode3_zklogin_verify.mjs(역시 증명한다)와 겹쳐 돌리지 않는다.
// 지갑 서버는 실제 mode3_user_static.js(web 방식, 체인 없이 뜬다 — 체인 주소는 닫힌 포트)를 빈 포트에 띄운다. zkIdP 서버(cia.js)는 같은 mountUserApp 을 붙인다.
// 클라이언트 ID·토큰·salt 는 찍지 않는다.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { randomBytes } from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT_DIR = fileURLToPath(new URL('..', import.meta.url));
const OUT_DIR = path.join(ROOT_DIR, 'build', 'zklogin');
const NAME = 'zklogin_like';
const WASM = path.join(OUT_DIR, `${NAME}_js`, `${NAME}.wasm`);
const ZKEY = path.join(OUT_DIR, `${NAME}_final.zkey`);
const VKEY = path.join(OUT_DIR, `${NAME}_vkey.json`);
for (const f of [WASM, ZKEY, VKEY]) {
  if (!fs.existsSync(f)) { console.error(`BLOCKED: ${path.relative(ROOT_DIR, f)} 가 없다 — bash scripts/build_zklogin_circuit.sh compile·setup`); process.exit(1); }
}
const availGb = Number(/MemAvailable:\s+(\d+) kB/.exec(fs.readFileSync('/proc/meminfo', 'utf8'))?.[1] ?? 0) / 1024 / 1024;
const minGb = Number(process.env.MODE3_ZKLOGIN_MIN_GB) || 10;
if (!(availGb >= minGb)) { console.error(`BLOCKED: 사용 가능 메모리 ${availGb.toFixed(1)}GB < ${minGb}GB — 증명 한 번에 약 8.4GB 가 든다`); process.exit(1); }

const snarkjs = await import('snarkjs');
const {
  ZK_PUB_INDEX, ZK_MAX, ZKLOGIN_CIRCUIT, genAddressSeed, hashAsciiStrToField, ephPublicKeyParts, modulusField, modulusToLimbs,
  computeNonce, currentEpoch, generateRandomness, generateSalt,
} = await import('../lib/mode3_zklogin.js');
const { makeIssuer, googleLikePayload, fakeGoogleClientId } = await import('./helpers/zklogin_token.mjs');
const { spawnServer, stopChild, PINNED_ENV } = await import('./helpers/isolated_mode3_stack.mjs');
const { freePort } = await import('./helpers/isolated_cia.mjs');

let failed = 0;
async function t(name, fn) { try { await fn(); console.log(`ok   ${name}`); } catch (e) { failed++; console.error(`FAIL ${name}\n     ${e.stack ?? e.message}`); } }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'zk-prover-'));
const children = [];
const servers = [];
// 실패 경로의 마지막 그물(검토 M-5): 처리되지 않은 오류로 finally 를 건너뛰고 끝나도 띄운 자식은 내린다(exit 에서는 동기 kill 만 된다)
process.on('exit', () => { for (const c of children) if (c.exitCode === null && c.signalCode === null) { try { c.kill('SIGKILL'); } catch { /* */ } } });

// ─── 대역 Google: RSA 키 + JWKS ───
const issuer = makeIssuer(), stranger = makeIssuer();
const jwksServer = http.createServer((req, res) => {
  if (req.url !== '/certs') { res.writeHead(404); return res.end(); }
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ keys: [issuer.jwk] }));
});
await new Promise((r) => jwksServer.listen(0, '127.0.0.1', r));
servers.push(jwksServer);
const JWKS_URL = `http://127.0.0.1:${jwksServer.address().port}/certs`;

// ─── 요청 하나(맞는 것) ───
const eph = ephPublicKeyParts(new Uint8Array(randomBytes(32)));
const maxEpoch = currentEpoch() + 2;
const randomness = generateRandomness();
const nonce = await computeNonce({ ephHi: eph.hi, ephLo: eph.lo, maxEpoch, randomness });
const aud = fakeGoogleClientId(), otherAud = fakeGoogleClientId(), strangerAud = fakeGoogleClientId();
const sub = '1' + Array.from(randomBytes(20), (b) => String(b % 10)).join('');
const salt = generateSalt();
// 증명 서버는 만료된 토큰을 받지 않는다(검토 M-1) — 도우미의 기본 now 는 지난 시각이라 지금 시각을 준다
const nowSec = () => Math.floor(Date.now() / 1000);
const jwt = issuer.sign(undefined, googleLikePayload({ sub, aud, nonce, now: nowSec() }));
const body = (over = {}) => ({ jwt, salt: salt.toString(), ephHi: eph.hi.toString(), ephLo: eph.lo.toString(), maxEpoch: String(maxEpoch), randomness: randomness.toString(), ...over });

const ALLOWED = 'https://zkone.example:3100', OTHER = 'https://evil.example';
const emptyEnv = path.join(tmp, 'empty.env');
fs.writeFileSync(emptyEnv, '');
const proverPort = await freePort();
const P = `http://127.0.0.1:${proverPort}`;
/** 지갑 정적 서버(web 방식) — .env 를 읽지 않고(DOTENV_CONFIG_PATH), 체인은 닫힌 포트(체인 없이 뜬다). */
async function startWallet(tag, env = {}) {
  const port = await freePort();
  const child = await spawnServer('mode3_user_static.js', {
    env: { DOTENV_CONFIG_PATH: emptyEnv, MODE3_WALLET_PORT: String(port), CIA_RPC_URL: 'http://127.0.0.1:9', MODE3_RP_ORIGIN: ALLOWED, MODE3_ZKLOGIN_PROVER_URL: '', ...env },
    readyUrl: `http://127.0.0.1:${port}/wallet/config`, logFile: path.join(tmp, `${tag}.log`),
  });
  children.push(child);
  return { base: `http://127.0.0.1:${port}`, child, log: () => fs.readFileSync(path.join(tmp, `${tag}.log`), 'utf8') };
}
const viaWallet = (w, b, origin = ALLOWED) => fetch(`${w.base}/zklogin/prove`, { method: 'POST', headers: { 'Content-Type': 'application/json', ...(origin ? { Origin: origin } : {}) }, body: JSON.stringify(b) });
const direct = (b) => fetch(`${P}/prove`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) });
const jsonOf = async (r) => ({ status: r.status, body: await r.json().catch(() => null), headers: r.headers });

try {
  // 자식은 모두 이 try 안에서 띄운다 — 띄우다 실패해도 finally 가 앞서 띄운 것을 내린다(검토 M-5)
  const W0 = await startWallet('wallet0');
  const W1 = await startWallet('wallet1', { MODE3_ZKLOGIN_PROVER_URL: P });
  // ─── 지갑 서버: 증명 자료 두 이름에만 서비스 오리진 CORS ───
  await t('지갑 /zk/zklogin_like_final.zkey·zklogin_like.wasm — 허용 오리진이면 ACAO 와 Vary: Origin, Content-Length = 파일 크기', async () => {
    for (const [n, f] of [['zklogin_like_final.zkey', ZKEY], ['zklogin_like.wasm', WASM]]) {
      const r = await fetch(`${W0.base}/zk/${n}`, { method: 'HEAD', headers: { Origin: ALLOWED } });
      assert.equal(r.status, 200, n);
      assert.equal(r.headers.get('access-control-allow-origin'), ALLOWED, n);
      assert.match(r.headers.get('vary') ?? '', /\bOrigin\b/i, n);
      assert.equal(Number(r.headers.get('content-length')), fs.statSync(f).size, n);
    }
    const g = await fetch(`${W0.base}/zk/zklogin_like.wasm`, { headers: { Origin: ALLOWED } });
    assert.equal((await g.arrayBuffer()).byteLength, fs.statSync(WASM).size, 'GET 몸 길이');
  });
  await t('지갑 /zk/zklogin_* — 허용되지 않은 오리진·오리진 없음이면 ACAO 없음(Vary: Origin 은 있다)', async () => {
    for (const h of [{ Origin: OTHER }, {}]) {
      const r = await fetch(`${W0.base}/zk/zklogin_like_final.zkey`, { method: 'HEAD', headers: h });
      assert.equal(r.status, 200); assert.equal(r.headers.get('access-control-allow-origin'), null, JSON.stringify(h)); assert.match(r.headers.get('vary') ?? '', /\bOrigin\b/i);
    }
  });
  await t('지갑 /zk/pi_cred_* — 다른 이름의 응답 헤더는 그대로(허용 오리진이어도 CORS 없음, immutable 캐시, 헤더 이름 목록 고정)', async () => {
    // 연결 헤더(connection·keep-alive)는 연결 상태에 따라 붙었다 빠졌다 한다 — 빼고 본다
    const PINNED = ['accept-ranges', 'cache-control', 'content-length', 'content-type', 'date', 'etag', 'last-modified', 'x-powered-by'];
    for (const n of ['pi_cred_vkey.json', 'pi_cred.wasm', 'pi_cred_final.zkey']) {
      const r = await fetch(`${W0.base}/zk/${n}`, { method: 'HEAD', headers: { Origin: ALLOWED } });
      assert.equal(r.status, 200, n);
      assert.deepEqual([...r.headers.keys()].filter((k) => k !== 'connection' && k !== 'keep-alive').sort(), PINNED, n);
      assert.equal(r.headers.get('cache-control'), 'public, max-age=31536000, immutable', n);
    }
    assert.equal((await fetch(`${W0.base}/zk/zklogin_like.r1cs`)).status, 404, '목록에 없는 이름');
  });

  // ─── 지갑 서버: /zklogin/prove 중계 ───
  await t('지갑 /zklogin/prove — 증명 서버 설정이 없으면 503 zklogin_prover_unavailable(허용 오리진엔 ACAO)', async () => {
    const r = await jsonOf(await viaWallet(W0, body()));
    assert.equal(r.status, 503); assert.equal(r.body?.reason, 'zklogin_prover_unavailable'); assert.equal(r.headers.get('access-control-allow-origin'), ALLOWED);
  });
  await t('지갑 /zklogin/prove — 설정은 있는데 증명 서버에 닿지 않으면 503 zklogin_prover_unavailable', async () => {
    const r = await jsonOf(await viaWallet(W1, body()));
    assert.equal(r.status, 503); assert.equal(r.body?.reason, 'zklogin_prover_unavailable');
  });
  await t('지갑 OPTIONS /zklogin/prove — 204, 허용 오리진이면 ACAO·POST·Content-Type, 아니면 ACAO 없음', async () => {
    const ok = await fetch(`${W1.base}/zklogin/prove`, { method: 'OPTIONS', headers: { Origin: ALLOWED, 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'content-type' } });
    assert.equal(ok.status, 204); assert.equal(ok.headers.get('access-control-allow-origin'), ALLOWED);
    assert.match(ok.headers.get('access-control-allow-methods') ?? '', /POST/); assert.match(ok.headers.get('access-control-allow-headers') ?? '', /content-type/i);
    const no = await fetch(`${W1.base}/zklogin/prove`, { method: 'OPTIONS', headers: { Origin: OTHER, 'Access-Control-Request-Method': 'POST' } });
    assert.equal(no.status, 204); assert.equal(no.headers.get('access-control-allow-origin'), null);
  });
  await t('지갑 /zklogin/prove — 몸 파서 오류도 zklogin_ 사유와 허용 오리진의 ACAO(깨진 JSON 400 zklogin_bad_request, 256kb 넘음 413 zklogin_payload_too_large)', async () => {
    const post = (raw, origin = ALLOWED) => fetch(`${W1.base}/zklogin/prove`, { method: 'POST', headers: { 'Content-Type': 'application/json', ...(origin ? { Origin: origin } : {}) }, body: raw }).then(jsonOf);
    let r = await post('{"jwt":');
    assert.equal(r.status, 400); assert.equal(r.body?.reason, 'zklogin_bad_request'); assert.equal(r.headers.get('access-control-allow-origin'), ALLOWED);
    r = await post(JSON.stringify({ jwt: 'x'.repeat(300 * 1024) }));
    assert.equal(r.status, 413); assert.equal(r.body?.reason, 'zklogin_payload_too_large'); assert.equal(r.headers.get('access-control-allow-origin'), ALLOWED);
    r = await post('{"jwt":', OTHER);
    assert.equal(r.status, 400); assert.equal(r.body?.reason, 'zklogin_bad_request'); assert.equal(r.headers.get('access-control-allow-origin'), null, '허용되지 않은 오리진엔 ACAO 없음');
  });
  await t('지갑 /zklogin/prove — 허용되지 않은 오리진·오리진 없음은 증명 서버로 넘기지 않는다(403 zklogin_origin_not_allowed)', async () => {
    for (const o of [OTHER, null]) {
      const r = await jsonOf(await viaWallet(W1, body(), o));
      assert.equal(r.status, 403, String(o)); assert.equal(r.body?.reason, 'zklogin_origin_not_allowed'); assert.equal(r.headers.get('access-control-allow-origin'), null);
    }
  });

  // ─── 증명 서버 ───
  const proverLog = path.join(tmp, 'prover.log');
  // aud 허용 목록(검토 M-1): 시작 스크립트가 두 서비스의 Google 클라이언트 ID 를 준다 — 여기서는 둘(맞는 요청의 aud 가 그 하나)
  const prover = await spawnServer('mode3_zklogin_prover.js', { env: { MODE3_ZKLOGIN_PROVER_PORT: String(proverPort), MODE3_ZKLOGIN_JWKS_URL: JWKS_URL, MODE3_ZKLOGIN_AUD_ALLOW: `${otherAud}, ${aud}` }, readyUrl: `${P}/health`, logFile: proverLog });
  children.push(prover);
  const health = async () => (await fetch(`${P}/health`)).json();
  const descendants = (pid) => { try { return fs.readFileSync(`/proc/${pid}/task/${pid}/children`, 'utf8').trim().split(/\s+/).filter(Boolean).map(Number); } catch { return []; } };

  await t('증명 서버 /health — { ok, ready: true, busy: false }', async () => {
    assert.deepEqual(await health(), { ok: true, ready: true, busy: false });
  });
  await t('증명 서버는 127.0.0.1 에만 듣는다', async () => {
    const ss = fs.readFileSync('/proc/net/tcp', 'utf8').split('\n').slice(1).map((l) => l.trim().split(/\s+/)).filter((c) => c[3] === '0A');
    const mine = ss.filter((c) => parseInt(c[1].split(':')[1], 16) === proverPort);
    assert.ok(mine.length >= 1, '듣는 소켓을 찾지 못했다');
    for (const c of mine) assert.equal(c[1].split(':')[0], '0100007F', `듣는 주소 ${c[1]}`);
  });
  await t('긴 토큰 → 400 zklogin_token_too_long(msgBytes·maxBytes) — 지갑을 거쳐도 같은 응답(16kb 넘는 몸도 지갑이 받는다)', async () => {
    const long = issuer.sign(undefined, googleLikePayload({ sub, aud, nonce, now: nowSec(), extra: { pad: 'x'.repeat(40_000) } }));
    const d = await jsonOf(await direct(body({ jwt: long })));
    assert.equal(d.status, 400); assert.equal(d.body?.reason, 'zklogin_token_too_long'); assert.equal(d.body?.maxBytes, ZKLOGIN_CIRCUIT.maxBytes); assert.ok(d.body?.msgBytes > ZKLOGIN_CIRCUIT.maxBytes);
    const w = await jsonOf(await viaWallet(W1, body({ jwt: long })));
    assert.equal(w.status, 400); assert.deepEqual(w.body, d.body); assert.equal(w.headers.get('access-control-allow-origin'), ALLOWED);
  });
  // 2026-12-11 셋째 차례 H2: 증명 앞에서 kid 가 목록에 없으면 zklogin_token_wrong_key — 서비스 확인의 zklogin_wrong_key(증명이 가리키는 키)는 증명 서버가 내지 않는다
  await t('모르는 kid → 400 zklogin_token_wrong_key(증명 앞 — 서비스의 zklogin_wrong_key 가 아니다)', async () => {
    const r = await jsonOf(await direct(body({ jwt: stranger.sign(undefined, googleLikePayload({ sub, aud, nonce, now: nowSec() })) })));
    assert.equal(r.status, 400); assert.equal(r.body?.reason, 'zklogin_token_wrong_key');
  });
  // H2·L3: 토큰 머리에 kid 가 없으면 모양 문제(detail 'kid'), buildZkLoginInput 의 모양 사유도 어긋난 곳(detail)을 싣는다 — 화면의 요약 줄이 그 값을 쓴다
  await t('머리에 kid 가 없다 → 400 zklogin_token_shape(detail kid) · 빈칸 있는 본문 → 400 zklogin_token_shape(detail json_spacing) · 조각이 셋이 아니다 → detail jwt_parts', async () => {
    const noKid = issuer.sign({ alg: 'RS256', typ: 'JWT' }, googleLikePayload({ sub, aud, nonce, now: nowSec() }));
    const a = await jsonOf(await direct(body({ jwt: noKid })));
    assert.equal(a.status, 400); assert.deepEqual(a.body, { reason: 'zklogin_token_shape', detail: 'kid' });
    const spaced = issuer.sign(undefined, JSON.stringify(JSON.parse(googleLikePayload({ sub, aud, nonce, now: nowSec() })), null, 1));
    const b = await jsonOf(await direct(body({ jwt: spaced })));
    assert.equal(b.status, 400); assert.deepEqual(b.body, { reason: 'zklogin_token_shape', detail: 'json_spacing' });
    const c = await jsonOf(await direct(body({ jwt: 'abc.def' })));
    assert.equal(c.status, 400); assert.deepEqual(c.body, { reason: 'zklogin_token_shape', detail: 'jwt_parts' });
  });
  await t('아는 kid 인데 그 키의 서명이 아니다 → 400 zklogin_bad_signature(증명을 시작하지 않는다)', async () => {
    const forged = stranger.sign({ alg: 'RS256', kid: issuer.kid, typ: 'JWT' }, googleLikePayload({ sub, aud, nonce, now: nowSec() }));
    const r = await jsonOf(await direct(body({ jwt: forged })));
    assert.equal(r.status, 400); assert.equal(r.body?.reason, 'zklogin_bad_signature');
  });
  await t('nonce 가 임시 키를 가리키지 않는다 → 400 zklogin_nonce_mismatch(buildZkLoginInput 의 사유 그대로)', async () => {
    const r = await jsonOf(await direct(body({ maxEpoch: String(maxEpoch + 1) })));
    assert.equal(r.status, 400); assert.equal(r.body?.reason, 'zklogin_nonce_mismatch');
  });
  // 토큰 하나로 수 GB 증명을 다시 돌리지 못하게(검토 M-1): 서명이 맞아도 만료된 토큰·exp 가 수가 아닌 토큰·허용 목록 밖의 aud 는 증명을 시작하지 않는다
  await t('만료된 토큰·exp 가 수가 아닌 토큰 → 400 zklogin_token_expired, 허용 목록 밖의 aud → 400 zklogin_token_wrong_aud(서비스의 zklogin_wrong_aud 와 다른 사유) — 증명 자식을 띄우지 않는다', async () => {
    const cases = [
      ['zklogin_token_expired', googleLikePayload({ sub, aud, nonce, now: nowSec() - 3601 })],
      ['zklogin_token_expired', googleLikePayload({ sub, aud, nonce, now: nowSec(), extra: { exp: String(nowSec() + 3600) } })],
      ['zklogin_token_wrong_aud', googleLikePayload({ sub, aud: strangerAud, nonce, now: nowSec() })],
    ];
    for (const [reason, payload] of cases) {
      const t0 = Date.now();
      const r = await jsonOf(await direct(body({ jwt: issuer.sign(undefined, payload) })));
      assert.equal(r.status, 400, reason); assert.equal(r.body?.reason, reason);
      assert.ok(Date.now() - t0 < 5000, `${reason} 가 ${Date.now() - t0}ms 걸렸다`);
      assert.deepEqual(descendants(prover.pid), [], '증명 자식이 떴다');
      assert.equal((await health()).busy, false);
    }
    assert.doesNotMatch(fs.readFileSync(proverLog, 'utf8'), /증명 완료|증명 실패/);
  });
  await t('모양이 틀린 몸 → 400 zklogin_bad_request(빠진 칸·10진 아닌 수·JSON 아님)', async () => {
    for (const b of [{ jwt }, body({ salt: '0x12' }), body({ randomness: 7 })]) {
      const r = await jsonOf(await direct(b));
      assert.equal(r.status, 400, JSON.stringify(Object.keys(b))); assert.equal(r.body?.reason, 'zklogin_bad_request');
    }
    const raw = await jsonOf(await fetch(`${P}/prove`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"jwt":' }));
    assert.equal(raw.status, 400); assert.equal(raw.body?.reason, 'zklogin_bad_request');
  });
  await t('거절된 요청 뒤에는 busy 가 아니다', async () => { assert.equal((await health()).busy, false); });

  // 증명 자식을 죽인다 — 메모리 부족으로 커널이 죽인 것과 같다. 서버는 500 zklogin_prove_failed 를 내고 busy 를 푼다(같은 서버가 계속 답한다).
  await t('증명 중 자식이 죽으면(SIGKILL — OOM 과 같은 모양) 500 zklogin_prove_failed, busy 가 풀리고 서버는 살아 있다', async () => {
    const pending = direct(body());
    pending.catch(() => {});   // 아래 단언이 먼저 던져도 이 요청의 거절이 처리되지 않은 rejection 이 되지 않게(검토 M-5)
    let kid = null;
    for (let i = 0; i < 100 && !kid; i++) { await sleep(100); kid = descendants(prover.pid)[0] ?? null; }
    assert.ok(kid, '증명 자식을 찾지 못했다');
    assert.equal((await health()).busy, true);
    await sleep(1500);
    process.kill(kid, 'SIGKILL');
    const r = await jsonOf(await pending);
    assert.equal(r.status, 500); assert.equal(r.body?.reason, 'zklogin_prove_failed');
    assert.deepEqual(await health(), { ok: true, ready: true, busy: false });
  });

  // 같은 토큰의 재증명은 3번까지(최종 검토 m-3). 실제 증명을 더 만들지 않으려고 위 사례처럼 증명 자식이 뜨자마자 죽인다 — 증명을 시작한 것이라 한 번으로 센다
  // (증명 서버 코드에는 시험용 손잡이가 없다). 맞는 요청의 토큰(jwt)은 위 사례와 아래 성공 증명이 두 번 쓰므로 여기서는 새 토큰을 쓴다.
  await t('같은 토큰으로 증명을 3번 시작하면 4번째는 증명 앞에서 429 { ok:false, zklogin_token_reuse_limit }(자식 없음) — busy 429 는 세지 않고, 다른 토큰은 그대로 받는다', async () => {
    const tokenR = issuer.sign(undefined, googleLikePayload({ sub, aud, nonce, now: nowSec(), extra: { reuse_case: 1 } }));
    const startAndKill = async (tok, { busyProbe = false } = {}) => {
      const pending = direct(body({ jwt: tok })).then(jsonOf);
      pending.catch(() => {});
      let kid = null;
      for (let i = 0; i < 100 && !kid; i++) { await sleep(100); kid = descendants(prover.pid)[0] ?? null; }
      assert.ok(kid, '증명 자식을 찾지 못했다');
      let probe = null;
      if (busyProbe) probe = await jsonOf(await direct(body({ jwt: tok })));
      process.kill(kid, 'SIGKILL');
      const r = await pending;
      assert.equal(r.status, 500); assert.equal(r.body?.reason, 'zklogin_prove_failed');
      return probe;
    };
    const probe = await startAndKill(tokenR, { busyProbe: true });   // 1번째 시작 — 그동안의 같은 토큰 요청은 busy 429(세지 않는다)
    assert.equal(probe.status, 429); assert.equal(probe.body?.reason, 'zklogin_prover_busy');
    await startAndKill(tokenR); await startAndKill(tokenR);          // 2·3번째 — busy 를 셌다면 3번째가 여기서 거절됐다
    const t0 = Date.now();
    const fourth = await jsonOf(await direct(body({ jwt: tokenR })));
    assert.equal(fourth.status, 429); assert.deepEqual(fourth.body, { ok: false, reason: 'zklogin_token_reuse_limit' });
    assert.ok(Date.now() - t0 < 2000, `4번째가 ${Date.now() - t0}ms 걸렸다`);
    assert.deepEqual(descendants(prover.pid), [], '4번째에 증명 자식이 떴다');
    // 재검토 R-1: 서명 끝 글자의 남는 비트만 바꾼 같은 토큰(해독하면 같은 서명)도 같은 토큰으로 센다
    const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const lastIdx = B64.indexOf(tokenR.at(-1)), variant = tokenR.slice(0, -1) + B64[lastIdx ^ 1];
    assert.notEqual(variant, tokenR); assert.deepEqual(Buffer.from(variant.split('.')[2], 'base64url'), Buffer.from(tokenR.split('.')[2], 'base64url'), '변형의 서명 바이트가 다르다 — 사례가 성립하지 않는다');
    const fifth = await jsonOf(await direct(body({ jwt: variant })));
    assert.equal(fifth.status, 429); assert.deepEqual(fifth.body, { ok: false, reason: 'zklogin_token_reuse_limit' });
    assert.deepEqual(descendants(prover.pid), [], '변형 토큰에 증명 자식이 떴다');
    assert.equal((await health()).busy, false);
    // 지갑을 거쳐도 같은 응답(상태·몸 그대로)과 허용 오리진의 ACAO
    const w = await jsonOf(await viaWallet(W1, body({ jwt: tokenR })));
    assert.equal(w.status, 429); assert.deepEqual(w.body, { ok: false, reason: 'zklogin_token_reuse_limit' }); assert.equal(w.headers.get('access-control-allow-origin'), ALLOWED);
    // 다른 토큰은 제한과 무관하다 — 증명을 시작한다(시작하면 바로 죽인다)
    await startAndKill(issuer.sign(undefined, googleLikePayload({ sub, aud, nonce, now: nowSec(), extra: { reuse_case: 2 } })));
    assert.equal(fs.readFileSync(proverLog, 'utf8').includes(tokenR.split('.')[2].slice(10, 40)), false, '토큰 조각이 로그에 있다');
  });

  // ─── 성공하는 증명 한 번(지갑을 거쳐) + 그동안 두 번째 요청 → 429 + 서버가 계속 답하는가 ───
  await t('맞는 요청(지갑 → 증명 서버) → 증명이 검증 키로 맞고 공개 값이 lib 계산과 같다 · 도는 동안 두 번째 요청은 바로 429 · /health 가 계속 답한다', async () => {
    const t0 = Date.now();
    const pending = viaWallet(W1, body());
    let peakKb = 0, busySeen = false, worstHealthMs = 0, second = null;
    const sampleMem = () => { for (const c of descendants(prover.pid)) { try { peakKb = Math.max(peakKb, Number(/VmRSS:\s+(\d+)/.exec(fs.readFileSync(`/proc/${c}/status`, 'utf8'))?.[1] ?? 0)); } catch { /* 끝났다 */ } } };
    let done = false;
    pending.then(() => { done = true; }, () => { done = true; });   // finally 는 거절을 그대로 넘겨 처리되지 않은 rejection 이 된다(검토 M-5)
    while (!done) {
      sampleMem();
      const h0 = Date.now();
      const h = await health();
      worstHealthMs = Math.max(worstHealthMs, Date.now() - h0);
      if (h.busy) busySeen = true;
      if (busySeen && !second && Date.now() - t0 > 5000) {
        const s0 = Date.now();
        const r = await jsonOf(await viaWallet(W1, body()));
        second = { ...r, ms: Date.now() - s0 };
      }
      await sleep(500);
    }
    const r = await jsonOf(await pending);
    const elapsed = Date.now() - t0;
    console.log(`     증명 서버 전체 ${(elapsed / 1000).toFixed(1)}초 · 자식 최대 RSS ${(peakKb / 1024 / 1024).toFixed(2)}GB · /health 최악 ${worstHealthMs}ms · timings ${JSON.stringify(r.body?.timings)}`);
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.ok, true); assert.equal(r.headers.get('access-control-allow-origin'), ALLOWED);
    assert.ok(busySeen, 'busy 를 보지 못했다');
    assert.ok(second, '두 번째 요청을 보내지 못했다(증명이 5초 안에 끝났다)');
    assert.equal(second.status, 429); assert.equal(second.body?.reason, 'zklogin_prover_busy'); assert.ok(second.ms < 2000, `429 가 ${second.ms}ms 걸렸다`);
    assert.ok(worstHealthMs < 2000, `/health 가 ${worstHealthMs}ms 걸렸다`);
    const vkey = JSON.parse(fs.readFileSync(VKEY, 'utf8'));
    assert.equal(await snarkjs.groth16.verify(vkey, r.body.publicSignals, r.body.proof), true, '검증 키로 맞지 않는다');
    const expect = new Array(ZK_PUB_INDEX.COUNT);
    expect[ZK_PUB_INDEX.ADDR_SEED] = await genAddressSeed(salt, 'sub', sub, aud);
    expect[ZK_PUB_INDEX.ISS_F] = await hashAsciiStrToField('https://accounts.google.com', ZK_MAX.iss);
    expect[ZK_PUB_INDEX.AUD_F] = await hashAsciiStrToField(aud, ZK_MAX.aud);
    expect[ZK_PUB_INDEX.EPH_HI] = eph.hi; expect[ZK_PUB_INDEX.EPH_LO] = eph.lo; expect[ZK_PUB_INDEX.MAX_EPOCH] = BigInt(maxEpoch);
    expect[ZK_PUB_INDEX.MODULUS_F] = await modulusField(modulusToLimbs(issuer.n));
    assert.deepEqual(r.body.publicSignals, expect.map(String));
    const tm = r.body.timings;
    for (const k of ['witnessMs', 'proveMs', 'totalMs']) assert.ok(Number.isInteger(tm?.[k]) && tm[k] > 0, k);
    assert.ok(tm.totalMs >= tm.witnessMs + tm.proveMs, 'totalMs 는 witness·증명을 포함한다');
    assert.deepEqual(Object.keys(r.body).sort(), ['ok', 'proof', 'publicSignals', 'timings']);
  });
  await t('증명이 끝난 뒤 busy 가 아니다', async () => { assert.equal((await health()).busy, false); });

  // ─── 산출물이 없거나 깨졌을 때 ───
  await t('산출물이 없으면 ready:false·POST 503 zklogin_prover_unavailable, 깨진 산출물이면 500 zklogin_prove_failed 뒤 busy 가 풀린다', async () => {
    const dir = path.join(tmp, 'nozk');
    fs.mkdirSync(dir);
    const port = await freePort();
    const base = `http://127.0.0.1:${port}`;
    const c = await spawnServer('mode3_zklogin_prover.js', { env: { MODE3_ZKLOGIN_PROVER_PORT: String(port), MODE3_ZKLOGIN_JWKS_URL: JWKS_URL, MODE3_ZKLOGIN_DIR: dir, MODE3_ZKLOGIN_AUD_ALLOW: '' }, readyUrl: `${base}/health`, logFile: path.join(tmp, 'prover_nozk.log') });
    children.push(c);
    assert.deepEqual(await (await fetch(`${base}/health`)).json(), { ok: true, ready: false, busy: false });
    const post = () => fetch(`${base}/prove`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body()) }).then(jsonOf);
    let r = await post();
    assert.equal(r.status, 503); assert.equal(r.body?.reason, 'zklogin_prover_unavailable');
    fs.mkdirSync(path.join(dir, `${NAME}_js`));
    fs.writeFileSync(path.join(dir, `${NAME}_js`, `${NAME}.wasm`), 'not wasm');
    fs.writeFileSync(path.join(dir, `${NAME}_final.zkey`), 'not a zkey');
    assert.equal((await (await fetch(`${base}/health`)).json()).ready, true);
    r = await post();
    assert.equal(r.status, 500); assert.equal(r.body?.reason, 'zklogin_prove_failed');
    assert.deepEqual(await (await fetch(`${base}/health`)).json(), { ok: true, ready: true, busy: false });
    await stopChild(c);
  });

  // 포트가 이미 차 있으면(검토 M-2): 거짓 "듣는다" 줄을 찍고 조용히 0 으로 끝나지 않는다 — 한 줄을 남기고 0 이 아닌 코드로 끝난다
  await t('증명 서버: 포트가 이미 차 있으면 "at http://" 줄 없이 0 이 아닌 코드로 끝난다', async () => {
    const port = await freePort();
    const dummy = http.createServer((req, res) => res.end('dummy'));
    await new Promise((r) => dummy.listen(port, '127.0.0.1', r));
    servers.push(dummy);
    const logFile = path.join(tmp, 'prover_busyport.log');
    const out = fs.openSync(logFile, 'a');
    const c = spawn('node', ['mode3_zklogin_prover.js'], { cwd: ROOT_DIR, env: { ...process.env, ...PINNED_ENV, MODE3_ZKLOGIN_PROVER_PORT: String(port), MODE3_ZKLOGIN_JWKS_URL: JWKS_URL }, stdio: ['ignore', out, out] });
    children.push(c);
    const code = await new Promise((resolve) => { const k = setTimeout(() => resolve('timeout'), 20_000); c.once('exit', (cd) => { clearTimeout(k); resolve(cd); }); });
    const log = fs.readFileSync(logFile, 'utf8');
    assert.notEqual(code, 'timeout', `끝나지 않았다: ${log}`); assert.notEqual(code, 0, log);
    assert.doesNotMatch(log, /증명 서버 at http:/); assert.match(log, /EADDRINUSE/);
    assert.equal(await (await fetch(`http://127.0.0.1:${port}/`)).text(), 'dummy', '원래 리스너가 그대로다');
  });

  await t('증명 서버·지갑 서버의 출력에 토큰의 서명 조각·salt·난수·sub·aud 가 없다(사유와 시간만) · aud 허용 목록은 개수만, 없으면 제한 없음 한 줄', async () => {
    const sig = jwt.split('.')[2];
    const logs = [fs.readFileSync(proverLog, 'utf8'), fs.readFileSync(path.join(tmp, 'prover_nozk.log'), 'utf8'), W0.log(), W1.log()].join('\n');
    for (const [k, v] of [['서명 조각', sig.slice(20, 60)], ['salt', salt.toString()], ['난수', randomness.toString()], ['sub', sub], ['payload 조각', jwt.split('.')[1].slice(10, 50)], ['aud', aud], ['다른 aud', otherAud], ['남의 aud', strangerAud]]) assert.equal(logs.includes(v), false, `${k} 가 로그에 있다`);
    assert.match(fs.readFileSync(proverLog, 'utf8'), /증명 완료/);
    assert.match(fs.readFileSync(proverLog, 'utf8'), /aud 허용 2개/);
    assert.match(fs.readFileSync(path.join(tmp, 'prover_nozk.log'), 'utf8'), /aud 를 제한하지 않는다/);
  });
} finally {
  for (const c of children.reverse()) await stopChild(c);
  for (const s of servers) s.close();
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(failed ? `${failed}개 실패` : '전부 통과');
process.exit(failed ? 1 : 0);
