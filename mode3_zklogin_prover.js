// mode3_zklogin_prover.js — zkLogin 비교 로그인의 증명 서버(스펙 2026-12-10 zklogin-comparison-login §4·§7). 실제 zkLogin 이 증명을 맡기는 "증명 서버" 의 대역이다.
// 서비스 화면이 지갑 서버(:5100)의 /zklogin/prove 를 부르면("증명 서버로 만들기"·선택 창의 증명 서버 고르기·"증명 서버로 다시 하기") 그 서버가 몸을 그대로 여기로 넘긴다. 127.0.0.1 에만 듣는다.
//   GET  /health → { ok, ready(증명 자료 있음), busy }
//   POST /prove  { jwt, salt, ephHi, ephLo, maxEpoch, randomness }(수는 10진 글자열) → { ok: true, proof, publicSignals, timings: { witnessMs, proveMs, totalMs } }
//        JWKS(MODE3_ZKLOGIN_JWKS_URL, 기본 Google)에서 토큰 머리의 kid 로 modulus 를 찾고 → 그 키로 서명을 확인하고 → buildZkLoginInput → witness·Groth16 증명.
//        totalMs 는 요청을 받은 때부터 증명이 나올 때까지(키 찾기·입력 만들기·자식 띄우기 포함).
// 한 번에 하나만 증명한다(그동안의 요청은 429 zklogin_prover_busy). 증명은 요청마다 새 자식 프로세스(이 파일을 --prove-child 로)가 한다 — 약 100만 제약이라
// 30~45초·메모리 약 8.4GB 를 쓰고, snarkjs 가 주 스레드에서 오래 계산하는 구간이 있어 같은 프로세스에서 돌리면 /health 와 429 가 그동안 답하지 못한다.
// 자식이 메모리 부족 등으로 죽으면 500 zklogin_prove_failed 를 내고 busy 를 푼다(서버는 계속 뜬다). 브라우저가 떠나면 자식을 내린다.
// 받은 값은 저장하지 않고 어떤 로그에도 토큰·salt·난수를 찍지 않는다(사유와 걸린 시간만). 자식의 오류 출력도 그대로 옮기지 않는다(입력 값이 섞일 수 있다).
//   MODE3_ZKLOGIN_PROVER_PORT(기본 5400) · MODE3_ZKLOGIN_JWKS_URL · MODE3_ZKLOGIN_DIR(기본 build/zklogin) · MODE3_ZKLOGIN_PROVE_TIMEOUT_MS(기본 5분) · MODE3_ZKLOGIN_HEAP_MB(자식 힙, 기본 12288)
//   MODE3_ZKLOGIN_AUD_ALLOW(쉼표 목록 — 증명해 줄 토큰의 aud, 시작 스크립트가 두 서비스의 Google 클라이언트 ID 를 준다. 없으면 aud 를 제한하지 않는다: 테스트·단독 실행)
// 다시 돌리기 막기(Task 4 검토 M-1): 지갑 서버의 Origin 검사는 브라우저의 남 오리진만 막는다 — 브라우저 밖에서는 Origin 을 마음대로 적는다. 그래서 서명을 확인한 뒤
// 증명 앞에서 만료된 토큰(exp 가 없거나 수가 아니어도)과 허용 목록 밖의 aud 를 거절한다. 토큰 하나로 수 GB 증명을 다시 돌릴 수 있는 시간이 토큰 수명(약 1시간)으로 준다.
// 같은 토큰의 재증명은 REUSE_LIMIT(3)번까지(최종 검토 m-3): 증명을 실제로 시작할 때(자식을 띄울 때) 센다 — busy 429·증명 앞의 거절은 세지 않는다. 4번째부터는 증명 앞에서
// 429 zklogin_token_reuse_limit. 세는 열쇠는 토큰의 SHA-256(메모리에만, 토큰 자체는 두지 않는다)이고 토큰의 exp 가 지나면 지운다.
// .env 를 읽지 않는다(필요한 값이 없다).
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fork } from 'node:child_process';
import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const SELF = fileURLToPath(import.meta.url);

if (process.argv[2] === '--prove-child') {
  // ── 증명 자식: 입력 하나를 받아 witness·증명을 만들고 결과를 보낸 뒤 끝난다. 부모가 사라지면(IPC 끊김) 바로 끝난다. ──
  process.on('disconnect', () => process.exit(1));
  process.once('message', async ({ input, wasm, zkey }) => {
    try {
      const snarkjs = await import('snarkjs');
      const t0 = performance.now();
      const wtns = { type: 'mem' };
      await snarkjs.wtns.calculate(input, wasm, wtns);
      const t1 = performance.now();
      const { proof, publicSignals } = await snarkjs.groth16.prove(zkey, wtns);
      const t2 = performance.now();
      process.send({ ok: true, proof, publicSignals, witnessMs: Math.round(t1 - t0), proveMs: Math.round(t2 - t1) }, () => process.exit(0));
    } catch {
      process.send({ ok: false }, () => process.exit(1));   // 오류 내용은 보내지 않는다
    }
  });
} else {
  await startServer();
}

async function startServer() {
  const express = (await import('express')).default;
  const { buildZkLoginInput } = await import('./lib/mode3_zklogin.js');
  const { GOOGLE_DEFAULTS } = await import('./lib/mode3_oidc.js');

  const PORT = Number(process.env.MODE3_ZKLOGIN_PROVER_PORT) || 5400;
  const DIR = process.env.MODE3_ZKLOGIN_DIR || path.join(path.dirname(SELF), 'build', 'zklogin');
  const WASM = path.join(DIR, 'zklogin_like_js', 'zklogin_like.wasm'), ZKEY = path.join(DIR, 'zklogin_like_final.zkey');
  const JWKS_URL = process.env.MODE3_ZKLOGIN_JWKS_URL || GOOGLE_DEFAULTS.jwksUrl;
  const PROVE_TIMEOUT_MS = Number(process.env.MODE3_ZKLOGIN_PROVE_TIMEOUT_MS) || 5 * 60_000;
  const HEAP_MB = Number(process.env.MODE3_ZKLOGIN_HEAP_MB) || 12288;
  const AUD_ALLOW = (process.env.MODE3_ZKLOGIN_AUD_ALLOW || '').split(',').map((x) => x.trim()).filter(Boolean);   // 값은 찍지 않는다(개수만)
  const JWKS_TTL_MS = 10 * 60_000, JWKS_REFETCH_COOLDOWN_MS = 30_000, JWKS_TIMEOUT_MS = 5_000;
  const ready = () => fs.existsSync(WASM) && fs.existsSync(ZKEY);
  const log = (line) => console.log(`[zklogin-prover] ${line}`);
  const tagged = (reason, status, extra = {}) => Object.assign(new Error(reason), { reason, status, extra });

  // JWKS: kid → { jwk, n }. 모르는 kid 를 만나면 다시 읽되 30초에 한 번까지(아무 kid 나 실은 요청이 Google 을 계속 부르게 하지 못하게).
  let keys = null, keysAt = 0, lastFetchAt = 0;
  async function fetchKeys() {
    lastFetchAt = Date.now();
    let j;
    try {
      const r = await fetch(JWKS_URL, { signal: AbortSignal.timeout(JWKS_TIMEOUT_MS) });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      j = await r.json();
    } catch { throw tagged('zklogin_keys_unavailable', 502); }
    if (!j || !Array.isArray(j.keys)) throw tagged('zklogin_keys_unavailable', 502);
    const m = new Map();
    for (const k of j.keys) {
      if (k?.kty !== 'RSA' || typeof k.kid !== 'string' || typeof k.n !== 'string' || !/^[A-Za-z0-9_-]+$/.test(k.n) || (k.alg !== undefined && k.alg !== 'RS256') || (k.use !== undefined && k.use !== 'sig')) continue;
      m.set(k.kid, { jwk: k, n: BigInt('0x' + Buffer.from(k.n, 'base64url').toString('hex')) });
    }
    keys = m; keysAt = Date.now();
  }
  async function keyFor(kid) {
    const fresh = keys && Date.now() - keysAt < JWKS_TTL_MS;
    if (fresh && keys.has(kid)) return keys.get(kid);
    if (!fresh || Date.now() - lastFetchAt >= JWKS_REFETCH_COOLDOWN_MS) {
      try { await fetchKeys(); } catch (e) { if (!keys) throw e; }   // 못 읽어도 가진 목록이 있으면 그것으로 본다
    }
    return keys?.get(kid) ?? null;
  }

  /** 증명 자식 하나를 띄워 입력을 넘기고 끝날 때까지 기다린다. onSpawn(child) 로 자식을 알려 준다(브라우저가 떠나면 부른 쪽이 죽인다). */
  function proveInChild(input, onSpawn) {
    return new Promise((resolve) => {
      const child = fork(SELF, ['--prove-child'], { execArgv: [`--max-old-space-size=${HEAP_MB}`], stdio: ['ignore', 'ignore', 'pipe', 'ipc'] });
      onSpawn(child);
      let msg = null, errTail = '', timedOut = false;
      child.stderr.on('data', (d) => { errTail = (errTail + d).slice(-4096); });
      const timer = setTimeout(() => { timedOut = true; child.kill('SIGKILL'); }, PROVE_TIMEOUT_MS);
      child.on('message', (m) => { msg = m; });
      child.on('error', () => { /* 아래 close 에서 msg 없음으로 끝난다 */ });
      child.on('close', (code, signal) => {
        clearTimeout(timer);
        // 메모리 부족: V8 힙 상한이면 "heap out of memory" 를 찍고 끝나고(code 134), 커널 OOM killer 면 SIGKILL 이다 — 어느 쪽인지 짐작만 남긴다
        resolve({ msg, code, signal, timedOut, oom: /heap out of memory|allocation failed/i.test(errTail) || (signal === 'SIGKILL' && !timedOut) });
      });
      child.send({ input, wasm: WASM, zkey: ZKEY });
    });
  }

  const DEC = /^(0|[1-9][0-9]{0,77})$/;
  let busy = false, current = null;
  // 토큰별 증명 시작 횟수: sha256(jwt) → { count, expMs }. 만료된 것은 요청마다 지운다(만료된 토큰은 어차피 증명 앞에서 거절된다)
  const REUSE_LIMIT = 3;
  const proved = new Map();
  // 열쇠는 서명된 부분(header.payload)만으로 만든다 — 서명 끝 글자의 남는 비트만 바꾼 같은 토큰이 따로 세어지지 않게(재검토 R-1)
  const tokenKey = (jwt) => createHash('sha256').update(String(jwt).split('.', 2).join('.')).digest('hex');
  const dropExpired = () => { const now = Date.now(); for (const [k, v] of proved) if (v.expMs <= now) proved.delete(k); };

  const app = express();
  app.disable('x-powered-by');
  app.get('/health', (req, res) => res.json({ ok: true, ready: ready(), busy }));
  app.post('/prove', express.json({ limit: '256kb' }), async (req, res) => {
    const t0 = performance.now();
    const fail = (status, reason, extra = {}) => { log(`거절 ${status} ${reason}`); return res.status(status).json({ reason, ...extra }); };
    if (busy) return fail(429, 'zklogin_prover_busy');
    if (!ready()) return fail(503, 'zklogin_prover_unavailable');
    const b = req.body;
    if (!b || typeof b !== 'object' || Array.isArray(b) || typeof b.jwt !== 'string' || !['salt', 'ephHi', 'ephLo', 'maxEpoch', 'randomness'].every((k) => typeof b[k] === 'string' && DEC.test(b[k]))) return fail(400, 'zklogin_bad_request');
    dropExpired();
    const tk = tokenKey(b.jwt);
    if ((proved.get(tk)?.count ?? 0) >= REUSE_LIMIT) return fail(429, 'zklogin_token_reuse_limit', { ok: false });
    busy = true;
    let gone = false;
    res.on('close', () => { if (!res.writableFinished) { gone = true; current?.kill('SIGKILL'); } });
    try {
      // 토큰 머리의 kid → 발급자 키(modulus). 모양이 틀리면 buildZkLoginInput 과 같은 사유와 어긋난 곳(detail — 화면의 요약 줄)
      const parts = b.jwt.split('.');
      let header = null;
      try { header = JSON.parse(Buffer.from(parts[0] ?? '', 'base64url').toString('utf8')); } catch { header = null; }
      if (parts.length !== 3) return fail(400, 'zklogin_token_shape', { detail: 'jwt_parts' });
      if (header === null || typeof header !== 'object') return fail(400, 'zklogin_token_shape', { detail: 'header_json' });
      if (typeof header.kid !== 'string') return fail(400, 'zklogin_token_shape', { detail: 'kid' });
      let key;
      try { key = await keyFor(header.kid); } catch (e) { return fail(e.status ?? 502, e.reason ?? 'zklogin_keys_unavailable'); }
      if (!key) return fail(400, 'zklogin_token_wrong_key');   // 증명 전 — 서비스 확인의 zklogin_wrong_key(증명이 가리키는 키)와 다른 사유(2026-12-11 셋째 차례 H2)
      let built;
      try { built = await buildZkLoginInput({ jwt: b.jwt, modulus: key.n, salt: b.salt, ephHi: b.ephHi, ephLo: b.ephLo, maxEpoch: b.maxEpoch, randomness: b.randomness }); }
      catch (e) {
        if (typeof e?.reason !== 'string') return fail(500, 'zklogin_prove_failed');
        return fail(400, e.reason, e.reason === 'zklogin_token_too_long' ? { msgBytes: e.msgBytes, maxBytes: e.maxBytes } : e.reason === 'zklogin_token_shape' ? { detail: e.detail } : {});
      }
      // 서명은 회로가 확인한다 — 틀린 서명이면 증명이 수십 초 뒤에 실패하므로 여기서 먼저 본다
      let sigOk = false;
      try { sigOk = cryptoVerify('RSA-SHA256', Buffer.from(`${parts[0]}.${parts[1]}`), createPublicKey({ key: key.jwk, format: 'jwk' }), Buffer.from(parts[2], 'base64url')); } catch { sigOk = false; }
      if (!sigOk) return fail(400, 'zklogin_bad_signature');
      // 만료·aud(검토 M-1) — 서명이 맞는 토큰만 여기 온다. 본문은 buildZkLoginInput 이 이미 JSON 으로 읽었다
      let claims = null;
      try { claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')); } catch { claims = null; }
      if (typeof claims?.exp !== 'number' || !Number.isFinite(claims.exp) || claims.exp * 1000 <= Date.now()) return fail(400, 'zklogin_token_expired');
      if (AUD_ALLOW.length && !AUD_ALLOW.includes(built.meta.aud)) return fail(400, 'zklogin_token_wrong_aud');
      // 여기서부터 증명을 시작한다 — 한 번으로 센다(자식이 실패하거나 브라우저가 떠나도)
      proved.set(tk, { count: (proved.get(tk)?.count ?? 0) + 1, expMs: claims.exp * 1000 });
      const r = await proveInChild(built.input, (c) => { current = c; if (gone) c.kill('SIGKILL'); });
      if (gone) { log('브라우저가 떠나 증명을 그만뒀다'); return; }
      if (!r.msg?.ok) {
        log(`증명 실패 — 자식 종료(code ${r.code ?? '-'}, signal ${r.signal ?? '-'}${r.timedOut ? ', 시간 초과' : r.oom ? ', 메모리 부족으로 보임' : ''})`);
        return res.status(500).json({ reason: 'zklogin_prove_failed' });
      }
      const totalMs = Math.round(performance.now() - t0);
      log(`증명 완료 — witness ${r.msg.witnessMs}ms · 증명 ${r.msg.proveMs}ms · 전체 ${totalMs}ms`);
      res.json({ ok: true, proof: r.msg.proof, publicSignals: r.msg.publicSignals, timings: { witnessMs: r.msg.witnessMs, proveMs: r.msg.proveMs, totalMs } });
    } finally { busy = false; current = null; }
  });
  app.use((req, res) => res.status(404).json({ reason: 'zklogin_not_found' }));
  // 오류 처리: 파서 오류의 메시지에는 몸의 조각이 들어 있을 수 있어 찍지 않는다(사유만)
  app.use((err, req, res, next) => {
    if (res.headersSent) return next(err);
    if (err?.type === 'entity.parse.failed') return res.status(400).json({ reason: 'zklogin_bad_request' });
    if (err?.type === 'entity.too.large') return res.status(413).json({ reason: 'zklogin_payload_too_large' });
    log(`처리되지 않은 오류 ${req.method} ${req.path}: ${err?.name ?? 'Error'}`);
    res.status(500).json({ reason: 'zklogin_prove_failed' });
  });
  process.on('unhandledRejection', (e) => log(`unhandledRejection: ${e?.name ?? 'Error'}`));
  const stop = () => { try { current?.kill('SIGKILL'); } catch { /* */ } process.exit(0); };
  process.on('SIGTERM', stop); process.on('SIGINT', stop);
  if (!AUD_ALLOW.length) log('aud 를 제한하지 않는다 — MODE3_ZKLOGIN_AUD_ALLOW 가 없다(테스트·단독 실행). 서명이 맞고 만료되지 않은 토큰이면 어느 클라이언트 ID 의 것이든 증명한다');
  // 듣지 못하면(포트가 차 있음 등 — 검토 M-2) 한 줄을 남기고 0 이 아닌 코드로 끝난다. "듣는다" 줄은 실제로 들을 때만 찍는다
  const server = http.createServer(app);
  server.on('error', (e) => { log(`듣지 못했다 — 127.0.0.1:${PORT} ${e?.code ?? e?.name ?? 'Error'}`); process.exit(1); });
  server.on('listening', () => log(`Mode 3 zkLogin 증명 서버 at http://127.0.0.1:${PORT} (ready=${ready()}, 자식 힙 ${HEAP_MB}MB, ${AUD_ALLOW.length ? `aud 허용 ${AUD_ALLOW.length}개` : 'aud 제한 없음'})`));
  server.listen(PORT, '127.0.0.1');
}
