// zkIdP 서버(mode3_zkwrapper.js → cia.js)에 붙은 zkLogin 증명 자료의 CORS 와 /zklogin/prove 중계(스펙 2026-12-10 zklogin-comparison-login §4·§7, Task 4 검토 M-6). (zklogin 그룹)
//   node tests/test_mode3_zklogin_wrapper_routes.mjs
// 라이브 :5100 은 이 서버다 — 서비스 목록이 **승인된** 서비스이고 전역 몸 파서·공통 오류 처리기가 정적 서버(test_mode3_zklogin_prover.mjs 가 보는 쪽)와 다르다.
// 증명은 만들지 않는다(증명 서버를 띄우지 않는다). hardhat :8545(격리 발급 서버가 로그·거울을 배포한다)와 build/zklogin/zklogin_like_final.zkey·사용자 앱 번들이 필요하다.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { ethers } from 'ethers';

const ROOT_DIR = fileURLToPath(new URL('..', import.meta.url));
const ZKEY = path.join(ROOT_DIR, 'build', 'zklogin', 'zklogin_like_final.zkey');
if (!fs.existsSync(ZKEY)) { console.error('BLOCKED: build/zklogin/zklogin_like_final.zkey 가 없다 — bash scripts/build_zklogin_circuit.sh compile·setup'); process.exit(1); }
const CHAIN = 'http://127.0.0.1:8545';
try { await fetch(CHAIN, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' }); }
catch { console.error(`BLOCKED: ${CHAIN} 에 체인이 없다 — npx hardhat node`); process.exit(1); }
if (!fs.existsSync(path.join(ROOT_DIR, 'mode3', 'user', 'dist', 'user.js'))) execFileSync('node', ['scripts/build_user_app.mjs'], { cwd: ROOT_DIR, stdio: 'inherit' });   // 번들이 없으면 서버가 기동을 거부한다

const { startIsolatedCia } = await import('./helpers/isolated_cia.mjs');
const { createShare } = await import('../lib/mode3_trace.js');

let failed = 0;
async function t(name, fn) { try { await fn(); console.log(`ok   ${name}`); } catch (e) { failed++; console.error(`FAIL ${name}\n     ${e.stack ?? e.message}`); } }
const jsonOf = async (r) => ({ status: r.status, body: await r.json().catch(() => null), headers: r.headers });

const APPROVED = 'http://127.0.0.1:3561', PENDING = 'http://127.0.0.1:3562', OTHER = 'https://evil.example';
// 증명 서버 주소는 비운다 — 셸에 남은 데모 값이 새지 않게(이 테스트는 "증명 서버 없음" 을 본다)
const ENV = { CIA_PORT: '', MODE3_ZKWRAPPER_PORT: '{port}', CIA_PUBLIC_URL: 'http://localhost:{port}', MODE3_CHAIN_RPC_BROWSER: CHAIN, MODE3_ZKLOGIN_PROVER_URL: '' };
let cia = null;
try {
  cia = await startIsolatedCia({ wrapper: true, entry: 'mode3_zkwrapper.js', env: ENV });
  const raw = (p, init) => fetch(`${cia.base}${p}`, init);
  await cia.registerRp(APPROVED, 'zkONE');
  // 승인을 기다리는 서비스(등록만 하고 승인하지 않는다) — 목록에 없어야 한다
  const share = await createShare();
  const pend = await cia.post('/cia/register_rp', { name: 'zkTWO', origin: PENDING, pk_service: ethers.Wallet.createRandom().address, X_svc: { x: share.X.x.toString(), y: share.X.y.toString() } });
  assert.equal(pend.status, 202, `승인 대기 등록: ${JSON.stringify(pend.body)}`);
  const origins = (await cia.get('/user/config')).body.rpOrigins;
  assert.ok(origins.includes(APPROVED) && !origins.includes(PENDING), `rpOrigins ${JSON.stringify(origins)}`);

  await t('zkIdP 서버 HEAD /zk/zklogin_like_final.zkey — 승인된 서비스 오리진이면 ACAO·Vary: Origin·no-cache, 승인 대기·남의 오리진·오리진 없음이면 ACAO 없음', async () => {
    const ok = await raw('/zk/zklogin_like_final.zkey', { method: 'HEAD', headers: { Origin: APPROVED } });
    assert.equal(ok.status, 200); assert.equal(ok.headers.get('access-control-allow-origin'), APPROVED);
    assert.match(ok.headers.get('vary') ?? '', /\bOrigin\b/i); assert.equal(ok.headers.get('cache-control'), 'no-cache');
    assert.equal(Number(ok.headers.get('content-length')), fs.statSync(ZKEY).size);
    for (const h of [{ Origin: PENDING }, { Origin: OTHER }, {}]) {
      const r = await raw('/zk/zklogin_like_final.zkey', { method: 'HEAD', headers: h });
      assert.equal(r.status, 200); assert.equal(r.headers.get('access-control-allow-origin'), null, JSON.stringify(h));
    }
  });
  await t('zkIdP 서버 /zk/pi_cred_* — 승인된 서비스 오리진이어도 CORS 없음(immutable 그대로)', async () => {
    for (const n of ['pi_cred_vkey.json', 'pi_cred.wasm', 'pi_cred_final.zkey']) {
      const r = await raw(`/zk/${n}`, { method: 'HEAD', headers: { Origin: APPROVED } });
      assert.equal(r.status, 200, n); assert.equal(r.headers.get('access-control-allow-origin'), null, n);
      assert.equal(r.headers.get('cache-control'), 'public, max-age=31536000, immutable', n);
    }
  });
  const post = (raw0, origin = APPROVED) => raw('/zklogin/prove', { method: 'POST', headers: { 'Content-Type': 'application/json', ...(origin ? { Origin: origin } : {}) }, body: raw0 }).then(jsonOf);
  await t('zkIdP 서버 /zklogin/prove — 증명 서버 설정이 없으면 503 zklogin_prover_unavailable(승인된 오리진엔 ACAO), 승인 대기·오리진 없음은 403 zklogin_origin_not_allowed', async () => {
    const r = await post(JSON.stringify({ jwt: 'a.b.c' }));
    assert.equal(r.status, 503); assert.equal(r.body?.reason, 'zklogin_prover_unavailable'); assert.equal(r.headers.get('access-control-allow-origin'), APPROVED);
    for (const o of [PENDING, null]) {
      const x = await post(JSON.stringify({ jwt: 'a.b.c' }), o);
      assert.equal(x.status, 403, String(o)); assert.equal(x.body?.reason, 'zklogin_origin_not_allowed'); assert.equal(x.headers.get('access-control-allow-origin'), null);
    }
  });
  await t('zkIdP 서버 /zklogin/prove — 몸 파서 오류도 zklogin_ 사유와 승인된 오리진의 ACAO(깨진 JSON 400 zklogin_bad_request, 256kb 넘음 413 zklogin_payload_too_large — 500 internal 이 아니다)', async () => {
    let r = await post('{"jwt":');
    assert.equal(r.status, 400); assert.equal(r.body?.reason, 'zklogin_bad_request'); assert.equal(r.headers.get('access-control-allow-origin'), APPROVED);
    r = await post(JSON.stringify({ jwt: 'x'.repeat(300 * 1024) }));
    assert.equal(r.status, 413); assert.equal(r.body?.reason, 'zklogin_payload_too_large'); assert.equal(r.headers.get('access-control-allow-origin'), APPROVED);
    r = await post('{"jwt":', OTHER);
    assert.equal(r.status, 400); assert.equal(r.body?.reason, 'zklogin_bad_request'); assert.equal(r.headers.get('access-control-allow-origin'), null);
    // 다른 경로의 몸 파서 오류는 지금처럼 서버 공통 처리기다(이 처리기는 /zklogin/prove 에만 붙는다)
    const other = await raw('/cia/register_rp', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"x":' }).then(jsonOf);
    assert.equal(other.status, 400); assert.equal(other.body?.error, 'malformed');
  });
} finally {
  if (cia) await cia.stop();
}
console.log(failed ? `${failed}개 실패` : '전부 통과');
process.exit(failed ? 1 : 0);
