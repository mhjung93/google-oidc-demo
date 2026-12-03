// tests/test_mode3_zkwrapper_server.mjs — zkWrapper 서버 진입점(mode3_zkwrapper.js, 스펙 2026-11-20 zkwrapper §4·§5, 계획 Task 5): 한 포트에서 사용자 앱(홈·번들·회로·설정)과
// 발급 API(래퍼 방식)가 함께 난다. 체인 읽기 경로(/rpc/*)·지갑 설정·존재 신호 경로는 없다 — 브라우저가 체인 노드를 직접 부른다. :8545·build/mode3 필요. (chain)
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { startIsolatedCia } from './helpers/isolated_cia.mjs';

execFileSync('node', ['scripts/build_user_app.mjs'], { stdio: 'inherit' });   // 번들이 없으면 서버가 기동을 거부한다
const j = (o) => JSON.stringify(o);
let fails = 0; async function t(n, f) { try { await f(); console.log('ok   -', n); } catch (e) { fails++; console.log('FAIL -', n, '\n      ', e.stack ?? e.message); } }
const CHAIN = 'http://127.0.0.1:8545';
const ENV = { CIA_PORT: '', MODE3_ZKWRAPPER_PORT: '{port}', CIA_PUBLIC_URL: 'http://localhost:{port}', MODE3_CHAIN_RPC_BROWSER: CHAIN };
const cia = await startIsolatedCia({ wrapper: true, entry: 'mode3_zkwrapper.js', env: ENV });
const raw = (p, init) => fetch(`${cia.base}${p}`, init);
const PUBLIC = `http://localhost:${cia.port}`;
try {
  await t('한 포트에서 홈(/)·번들·회로·설정과 발급 API 가 함께 난다', async () => {
    const home = await raw('/'); assert.equal(home.status, 200); const html = await home.text(); assert.ok(html.includes('id="mainView"'), '홈이 사용자 앱이 아니다');
    assert.equal((await raw('/dist/user.js')).status, 200); assert.equal((await raw('/common/strings.js')).status, 200); assert.equal((await raw('/attr.html')).status, 200); assert.equal((await raw('/google-relay')).status, 200);
    const vk = await raw('/zk/pi_cred_vkey.json'); assert.equal(vk.status, 200); assert.equal((await vk.json()).protocol, 'groth16');
    const k = (await cia.get('/cia/public_keys')).body; assert.equal(k.wrapper, true); assert.equal(k.wrapperAud, PUBLIC);
    const iss = await cia.post('/cia/issue', {}); assert.equal(iss.status, 400, j(iss.body));
    assert.equal((await cia.get('/cia/rps')).status === 404, false, '서비스 등록 경로가 없다');
  });
  await t('/user/config: 래퍼 방식·패스키, 지갑 오리진 = 발급 서버 = 이 서버, 체인 주소는 서버를 거치지 않는 노드 주소', async () => {
    const c = (await cia.get('/user/config')).body;
    assert.equal(c.wrapper, true); assert.equal(c.secrets, 'passkey-web'); assert.equal(c.walletOrigin, PUBLIC); assert.equal(c.ciaUrl, PUBLIC);
    assert.equal(c.rpcUrl, CHAIN); assert.equal(c.chainRpcUrl, CHAIN); assert.equal(c.revRpcUrl, CHAIN); assert.ok(!String(c.rpcUrl).startsWith('/'), '상대 경로(프록시)면 안 된다');
    assert.equal(c.logAddress, cia.logAddress); assert.equal(c.mirrorAddress, cia.mirrorAddress); assert.equal(c.chainId, '31337');
    assert.equal(c.wrapperClientId, cia.oidc.clientId); assert.deepEqual(c.pkCia, (await cia.get('/cia/public_keys')).body.pk_CIA);
    assert.ok(Array.isArray(c.rpOrigins)); assert.equal(c.popupConsent, false);
  });
  await t('체인 프록시·지갑 설정·존재 신호 경로가 없다(/rpc/app·/rpc/rev·/wallet/config·/wallet/presence 는 404)', async () => {
    for (const [m, p] of [['POST', '/rpc/app'], ['POST', '/rpc/rev'], ['GET', '/wallet/config'], ['POST', '/wallet/presence']]) {
      const r = await raw(p, { method: m, headers: { 'Content-Type': 'application/json' }, ...(m === 'POST' ? { body: '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' } : {}) });
      assert.equal(r.status, 404, `${m} ${p} → ${r.status}`);
    }
  });
  // 2026-11-24(사용자 요청): /user 는 예전 zkIdP 계정 화면이 아니라 사용자 앱의 "내 세션 관리"(패스키로 연다)다 — 홈(/)은 쓰는 법만
  await t('계정·로그인 화면은 닫혀 있고(/user/info·/login·/account 403 wrapper_mode), /user 는 사용자 앱(내 세션 관리), 운영자·관리자 화면은 열려 있다', async () => {
    for (const p of ['/user/info', '/login', '/account']) { const r = await cia.get(p); assert.equal(r.status, 403, p); assert.equal(r.body.reason, 'wrapper_mode', p); }
    const u = await raw('/user'); assert.equal(u.status, 200); const html = await u.text();
    assert.ok(html.includes('id="userLockCard"'), '/user 가 사용자 앱이 아니다'); assert.ok((u.headers.get('content-security-policy') ?? '').includes("script-src 'self'"), '/user 에 CSP 가 없다');
    assert.equal((await raw('/admin')).status, 200); assert.equal((await raw('/rp')).status, 200);
  });
  await t('사용자 앱의 CSP — 연결 대상은 자기 오리진·체인 노드·승인된 서비스뿐, 번들(워커)에도 붙는다', async () => {
    const csp = (await raw('/')).headers.get('content-security-policy') ?? '';
    assert.ok(csp.includes("script-src 'self' 'wasm-unsafe-eval'"), csp); assert.ok(csp.includes(CHAIN), csp);
    assert.ok(((await raw('/dist/user.js')).headers.get('content-security-policy') ?? '').includes("script-src 'self'"), '번들(워커)에도 CSP');
  });
  await t('관리자·운영자 화면도 엄격한 CSP — 그 화면의 인라인 스크립트 해시만 허용하고 unsafe-inline 은 없다(지갑과 같은 오리진이다, 최종 검토 I-3)', async () => {
    const { createHash } = await import('node:crypto');
    // 재검토(2026-11-21): Express 는 대소문자·끝 슬래시를 가리지 않고 같은 화면을 내보낸다 — 그런 주소에도 같은 정책이 붙어야 한다(우회 링크).
    for (const [p, file] of [['/admin', 'mode3/cia_admin.html'], ['/rp', 'mode3/cia_rp.html'], ['/Admin', 'mode3/cia_admin.html'], ['/admin/', 'mode3/cia_admin.html'], ['/RP', 'mode3/cia_rp.html'], ['/rp/', 'mode3/cia_rp.html']]) {
      const r = await raw(p); assert.equal(r.status, 200, p);
      const csp = r.headers.get('content-security-policy') ?? '';
      const script = (csp.split(';').map((x) => x.trim()).find((x) => x.startsWith('script-src')) ?? '');
      assert.ok(script.startsWith("script-src 'self'"), `${p}: ${csp}`); assert.ok(!script.includes('unsafe-inline'), `${p}: ${script}`);
      assert.ok(csp.includes("frame-ancestors 'none'") && csp.includes("object-src 'none'"), `${p}: ${csp}`);
      const html = (await import('node:fs')).readFileSync(file, 'utf8');
      for (const m of html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)) {
        const h = `'sha256-${createHash('sha256').update(m[1], 'utf8').digest('base64')}'`;
        assert.ok(script.includes(h), `${p}: 인라인 스크립트의 해시가 없다`);
      }
      // 최소 권한(재검토 Minor): 이 화면들은 wasm·워커·체인 노드를 쓰지 않는다
      assert.ok(!script.includes('wasm-unsafe-eval'), `${p}: ${script}`); assert.ok(!csp.includes('blob:'), `${p}: ${csp}`);
      assert.ok(!csp.includes(CHAIN), `${p}: 체인 노드로의 연결은 필요 없다 — ${csp}`);
    }
  });
  await t('운영자·관리자 화면은 서로를 모른다 — 상단 메뉴가 없고 상대 화면·내 계정 링크도 없다; 인라인 스크립트는 파일 그대로(2026-11-26)', async () => {
    const fs = await import('node:fs'); const scripts = (h) => [...h.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
    for (const [p, file] of [['/admin', 'mode3/cia_admin.html'], ['/rp', 'mode3/cia_rp.html'], ['/Admin/', 'mode3/cia_admin.html'], ['/RP/', 'mode3/cia_rp.html']]) {
      const r = await raw(p), html = await r.text(), src = fs.readFileSync(file, 'utf8'); assert.equal(r.status, 200, p); assert.match(r.headers.get('content-type') ?? '', /text\/html/);
      assert.ok(!/nav-menu|idp_nav_(rp|admin|user)/.test(html), `${p}: 메뉴가 남았다`); assert.deepEqual([...html.matchAll(/href="(\/(?:rp|admin|user)[^"]*)"/g)].map((m) => m[1]), [], p);
      assert.ok(html.includes('data-i18n="idp_brand"') && html.includes('</nav>'), `${p}: 이름 줄까지 빠졌다`); assert.deepEqual(scripts(html), scripts(src), p);
      assert.ok(/<div class="nav-menu">/.test(src), `${file}: 다른 방식의 메뉴는 그대로여야 한다`);
    }
    assert.ok((await (await raw('/admin')).text()).includes('class="section-menu"'), '관리자 화면 안의 절 메뉴는 남는다');
  });
  await t('승인된 서비스가 설정과 CSP 에 들어온다 — 서비스 등록은 지금까지와 같다(대기 → 승인)', async () => {
    const before = (await cia.get('/user/config')).body.rpOrigins; assert.ok(!before.includes('http://127.0.0.1:3555'));
    const s = await cia.registerRp('http://127.0.0.1:3555', 'zkONE'); assert.ok(s.arid);
    assert.ok((await cia.get('/user/config')).body.rpOrigins.includes('http://127.0.0.1:3555'));
    assert.ok(((await raw('/')).headers.get('content-security-policy') ?? '').includes('http://127.0.0.1:3555'));
  });
} finally { await cia.stop(); }
await t('기동 검사: 공개 주소가 IP 면 뜨지 않는다(패스키는 이름 오리진에서만 된다)', async () => {
  let started = null;
  try { started = await startIsolatedCia({ wrapper: true, entry: 'mode3_zkwrapper.js', readyTimeoutMs: 8000, env: { ...ENV, CIA_PUBLIC_URL: 'http://127.0.0.1:{port}' } }); }
  catch (e) { assert.match(e.message, /IP 가 아닌 호스트/); return; }
  await started.stop(); assert.fail('IP 오리진인데 떴다');
});
// 2026-12-03(IdP 허용 목록 R2·R4): provider·issuer·JWKS 주소는 한 IdP 의 한 줄이다 — 이름만 google 이고 issuer·JWKS 가 다른 곳이면 뜨지 않는다(google 의 sub 이름공간에 다른 IdP 의 sub 가 들어간다)
await t('기동 검사: provider 가 google 인데 issuer·JWKS 주소가 Google 의 것이 아니면 뜨지 않는다', async () => {
  let started = null;
  try { started = await startIsolatedCia({ wrapper: true, entry: 'mode3_zkwrapper.js', readyTimeoutMs: 8000, env: { ...ENV, MODE3_OIDC_PROVIDER: 'google' } }); }
  catch (e) { assert.match(e.message, /한 IdP 의 것이 아니다/); return; }
  await started.stop(); assert.fail('어긋난 IdP 설정인데 떴다');
});
console.log(fails ? `\n${fails} 실패` : '\n모두 통과');
process.exit(fails ? 1 : 0);
