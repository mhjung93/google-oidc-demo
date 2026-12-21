// tests/test_mode3_robust_wallet_browser.mjs — 지갑(/user)·승인 창의 이상행동(2026-12-19 점검 B — "어떤 이상행동을 해도 동작 후 실패"): 순서 밖의 누름·창 닫기·끊긴 서버·망가진 저장값에서
// 결과 칸·승인 창에 사유 문장이 나오는지, 멈추거나 조용히 끝나지 않는지. tests/test_mode3_robust_service_browser.mjs 와 같은 배치(래퍼 방식 zkIdP + 서비스 하나,
// 대역 Google·결정적 WebAuthn 스텁). hardhat :8545, build/mode3, Chrome 필요(browser 그룹).
//   node tests/test_mode3_robust_wallet_browser.mjs   (MODE3_CASES=정규식 — 그 사례만, MODE3_BROWSER_DEBUG=1 — 콘솔)
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { chromium } from '@playwright/test';
import { ethers } from 'ethers';
import { startIsolatedMode3Stack } from './helpers/isolated_mode3_stack.mjs';
import { buildWebAuthnStub } from './helpers/webauthn_stub.js';
import { walletInterface } from '../lib/mode3_onchain.js';
import { uidOf } from '../lib/mode3_oidc_nonce.js';
import { newRecoveryCode } from '../lib/mode3_salt_envelope.js';

const DEBUG = process.env.MODE3_BROWSER_DEBUG === '1';
const j = (o) => JSON.stringify(o, (k, v) => (typeof v === 'bigint' ? v.toString() : v));
let failed = 0;
const ONLY = process.env.MODE3_CASES ? new RegExp(process.env.MODE3_CASES) : null;
async function t(name, fn) { if (ONLY && !ONLY.test(name)) return; try { await fn(); console.log(`ok   ${name}`); } catch (e) { failed++; console.error(`FAIL ${name}\n     ${e.stack ?? e.message}`); } }
async function launchBrowser() {
  const tried = [];
  for (const opts of [{ channel: 'chrome' }, {}]) { try { return await chromium.launch(opts); } catch (e) { tried.push(`${j(opts)}: ${e.message.split('\n')[0]}`); } }
  throw new Error(`BLOCKED: 브라우저를 띄우지 못했다.\n  ${tried.join('\n  ')}`);
}
execFileSync('node', ['scripts/build_user_app.mjs'], { stdio: 'inherit' });
const browser = await launchBrowser();
const EXPLORER = 'http://explorer.test';
const stack = await startIsolatedMode3Stack({ userMode: 'zkwrapper', walletHost: 'localhost', wrapper: true, autoRelay: true,
  walletEnv: { MODE3_WALLET_SECRETS: 'passkey-web', MODE3_WRAPPER: '1', MODE3_WRAPPER_CLIENT_ID: 'mode3-test-client', MODE3_EXPLORER_URL: EXPLORER }, rpEnv: { MODE3_WALLET_KIND: 'zkwrapper', MODE3_EXPLORER_URL: EXPLORER, MODE3_ROOT_WINDOW: '0' },
  ciaEnv: { MODE3_WALLET_KIND: 'passkey-web', MODE3_OIDC_REDIRECT_URI: '{walletOrigin}/google-relay', MODE3_EXPLORER_URL: EXPLORER } });
const { wallet, rp } = stack;
const google = stack.oidc;
const chainRead = new ethers.JsonRpcProvider('http://127.0.0.1:8545', undefined, { cacheTimeout: -1 });
const text = (page, sel) => page.$eval(sel, (el) => el.textContent ?? '');
const flat = async (page, sel) => (await text(page, sel)).replace(/\s+/g, ' ');
async function waitText(page, sel, needle, timeout = 30_000) {
  try { await page.waitForFunction(([s, n]) => (document.querySelector(s)?.textContent ?? '').includes(n), [sel, needle], { timeout }); }
  catch { throw new Error(`${sel} 에 "${needle}" 가 나오지 않았다 (${timeout}ms). 지금: ${j(await text(page, sel).catch(() => '?'))}`); }
}
/** 결과 칸이 처리 중(…)이 아닌 판정으로 끝날 때까지 기다려 그 글자를 돌려준다. */
async function settled(page, sel, timeout = 60_000) {
  try { await page.waitForFunction((s) => { const e = document.querySelector(s); return e && (e.classList.contains('ok') || e.classList.contains('bad')); }, sel, { timeout }); }
  catch { throw new Error(`${sel} 가 판정으로 끝나지 않았다 (${timeout}ms). 지금: ${j(await text(page, sel).catch(() => '?'))}`); }
  return flat(page, sel);
}
/** 브라우저 하나(컨텍스트) — sub: 그 브라우저가 Google 에서 쓰는 계정(브라우저마다 달라야 한다 — 같은 계정이면 다른 패스키에 묶여 auid_pinned). */
async function newBrowserWith(secretHex, sub = `google-user-${secretHex.slice(0, 4)}`) {
  const hits = { create: 0, get: 0 };
  const ctx = await browser.newContext();
  await ctx.route('**/attr/dist/reset.json', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: '{"epoch":"test-epoch","walletKind":"zkwrapper"}' }));
  await ctx.exposeFunction('__webauthnHit', (k) => { hits[k] = (hits[k] ?? 0) + 1; });
  await ctx.addInitScript({ content: buildWebAuthnStub({ secretHex }) });
  ctx.on('dialog', (d) => d.accept());
  const reqs = [];
  ctx.on('request', (r) => { try { reqs.push({ url: r.url(), method: r.method(), body: r.postData() ?? '' }); } catch { /* 닫힌 창 */ } });
  ctx.on('page', (p) => { if (DEBUG) { p.on('console', (m) => console.log(`    [${new URL(p.url()).port}] ${m.type()}: ${m.text()}`)); p.on('pageerror', (e) => console.log(`    [page error] ${e.message}`)); } });
  return { ctx, hits, reqs, sub };
}
const loggedIn = (page) => page.evaluate(() => document.getElementById('logoutBtn')?.offsetParent !== null);
/** 서비스 화면을 열고 복원이 끝날 때까지 본다(로그인된 화면이든 아니든). */
async function openPage(ctx, url = `${rp.base}/`) {
  const page = await ctx.newPage(); await page.goto(url);
  await page.waitForFunction(() => { const a = document.getElementById('loginBtn'), b = document.getElementById('logoutBtn'); let saved = null; try { saved = localStorage.getItem('mode3.rp.session'); } catch { saved = null; } return (a && !a.hidden && !saved) || (b && b.offsetParent !== null); }, null, { timeout: 15_000 });
  return page;
}
const asUser = (B) => { google.setNextSub(B.sub); google.setNextClaims({ email: `${B.sub}@example.com`, email_verified: true }); };
/** 로그아웃된 서비스 화면 하나. */
async function loggedOutPage(B) {
  const page = await openPage(B.ctx);
  if (await loggedIn(page)) { await page.click('#logoutBtn'); await page.waitForSelector('#loginBtn:not([hidden])'); }
  return page;
}
/** 서비스 화면의 "로그인" → "zkIdP 로 로그인" — 승인 창을 돌려준다. */
async function clickLogin(B, page) {
  asUser(B);
  await page.click('#loginBtn'); await page.waitForSelector('#loginModal:not([hidden])', { timeout: 15_000 });
  const [popup] = await Promise.all([B.ctx.waitForEvent('page'), page.click('#idpLoginBtn')]);
  return popup;
}
/** 로그아웃된 화면에서 zkIdP 로그인을 끝까지(처음이면 승인 창이 누를 것 없이 패스키를 만든다 — 2026-12-19). */
async function loginOn(B, page) {
  const popup = await clickLogin(B, page);
  await waitText(page, '#verdict', '로그인 성공', 120_000);
  return popup;
}
/** 로그아웃한 뒤 새로 로그인한 서비스 화면. */
async function freshLogin(B) { const page = await loggedOutPage(B); await loginOn(B, page); return page; }
/** 이 브라우저가 처음이면 한 번 로그인해 패스키·등록을 만든다(사례 하나만 돌릴 때). */
async function ensureAccount(B) { if (B.hits.create === 0) { const p = await freshLogin(B); await p.close(); } }
/** 요청 하나를 붙잡아 두는 장치 — 푸는 함수와 "그 요청이 왔다" 를 기다리는 promise. */
async function holdRoute(B, match) {
  let release = null, arrived = null; const gate = new Promise((r) => { release = r; }); const came = new Promise((r) => { arrived = r; });
  const handler = async (route) => { arrived(); await gate; await route.continue().catch(() => {}); };
  await B.ctx.route(match, handler);
  return { came, release: async () => { release(); await B.ctx.unroute(match, handler); } };
}
const popupText = (popup) => popup.evaluate(() => document.body?.innerText ?? '');
const popupSays = (popup, needle, timeout = 60_000) => popup.waitForFunction((n) => (document.body?.innerText ?? '').includes(n), needle, { timeout });
const posts = (B, n0, suffix) => B.reqs.slice(n0).filter((r) => r.method === 'POST' && new URL(r.url).pathname.endsWith(suffix)).length;
let CHAIN_URL = null;
/** 이 브라우저의 체인 읽기(승인 창·/user 가 부르는 chainRpcUrl)에서 영수증 조회만 바꾼다 — 'null': 아직 없음, 'error': JSON-RPC 오류. 푸는 함수를 돌려준다. */
async function receiptTrap(B, mode) {
  const match = (u) => u.href.startsWith(CHAIN_URL);
  const handler = async (route) => {
    const req = route.request();
    if (req.method() !== 'POST') return route.continue();
    let body; try { body = JSON.parse(req.postData() ?? 'null'); } catch { return route.continue(); }
    const list = Array.isArray(body) ? body : [body];
    if (!list.some((m) => m?.method === 'eth_getTransactionReceipt')) return route.continue();
    try {
      const resp = await route.fetch(); const out = await resp.json();
      const fix = (o) => (list.find((x) => x?.id === o?.id)?.method !== 'eth_getTransactionReceipt' ? o : mode === 'error' ? { jsonrpc: '2.0', id: o.id, error: { code: -32000, message: 'receipt read failed (test)' } } : { ...o, result: null });
      await route.fulfill({ response: resp, body: JSON.stringify(Array.isArray(out) ? out.map(fix) : fix(out)) });
    } catch { /* 창이 닫혔다 */ }
  };
  await B.ctx.route(match, handler);
  return async () => { await B.ctx.unroute(match, handler); };
}
const TO = '0x00000000000000000000000000000000000000a1';
/** 서비스 화면에서 출금을 누르고 승인 창을 돌려준다. */
async function clickTx(B, page, value, to = TO) {
  await page.fill('#txTo', to); await page.fill('#txValue', value);
  const [popup] = await Promise.all([B.ctx.waitForEvent('page'), page.click('#txBtn')]);
  return popup;
}
/** /user 를 열어 둔다(처음이면 잠금 카드 → 패스키로 열기). */
async function openUser(ctx) {
  const page = await ctx.newPage();
  await page.goto(`${wallet.base}/user`); await page.waitForSelector('#mainView:not([hidden])');
  await page.waitForFunction(() => ['locked', 'open'].includes(document.body.dataset.wrapView), null, { timeout: 15_000 });
  await page.waitForFunction(() => ['userLockCard', 'sessionsCard'].some((id) => document.getElementById(id)?.checkVisibility() === true), null, { timeout: 15_000 });
  if (await page.evaluate(() => document.getElementById('userLockCard')?.checkVisibility() === true)) await page.click('#userUnlockBtn');
  await page.waitForSelector('#sessionsCard', { state: 'visible', timeout: 15_000 });
  return page;
}
/** /user "트랜잭션 보내기" 를 채워 누른다(세션은 목록의 첫 것). */
async function userSend(up, value = '0.000001', to = TO) {
  await up.waitForFunction(() => (document.getElementById('txSession')?.value ?? '') !== '', null, { timeout: 15_000 });
  await up.fill('#txTo', to); await up.fill('#txValue', value);
  await up.click('#txBtn');
}
/** 쪽이 이동하는 동안(Google 을 다녀온다)에도 조건이 참이 될 때까지 본다 — 이동 중의 평가 실패는 다시 본다. */
async function until(page, fn, ms = 30_000, what = '조건') {
  const t0 = Date.now();
  for (;;) { try { if (await page.evaluate(fn)) return; } catch { /* 이동 중 */ } if (Date.now() - t0 > ms) throw new Error(`${what} 을 기다리다 시간이 지났다(${ms}ms) — ${page.url()}`); await new Promise((r) => setTimeout(r, 200)); }
}
/** /user 잠금 카드의 패스키 연결(2026-12-21 사용자 결정 ① — 만들지 고를지 묻지 않는다): 버튼 하나 → Google(이 브라우저의 계정) → zkIdP 에 계정이 있으면 고르기 창, 없으면 만드는 창이
 *  곧바로 뜬다(T1 보완 — 승인 창과 같은 걸음, 더 누를 것이 없다). 열린 화면까지 기다린다. */
async function lockConnect(B, up) {
  asUser(B);
  await up.waitForSelector('#userNoPk', { state: 'visible', timeout: 15_000 });
  await up.click('#lockPkBtn');
  await until(up, () => document.getElementById('sessionsCard')?.checkVisibility() === true, 60_000, '열림(누를 것 없이)');
}
const NOT_SENT_WORDS = /예상치 못한|요청을 끝내지 못했습니다|전송 실패|보내지 못했|HTTP 202|아무것도 보내지/;
try {
  CHAIN_URL = (await wallet.get('/user/config')).body.chainRpcUrl; assert.ok(CHAIN_URL, '시험 전제: 지갑 설정에 chainRpcUrl 이 없다');
  const A = await newBrowserWith('c5'.repeat(32));

  // ---- 판정 P8: 서비스 창이 사라진 승인 창 ----
  await t('B#1 승인 창이 Google 에 가 있는 동안 서비스 탭을 닫으면 돌아온 창은 패스키를 묻지 않고 "서비스 창이 닫혀 로그인을 마치지 않았습니다" — 발급 요청 없음', async () => {
    await ensureAccount(A);
    const page = await loggedOutPage(A);
    const g = await holdRoute(A, (u) => u.href.startsWith(google.authorizeUrl));
    try {
      const popup = await clickLogin(A, page);
      await g.came;
      const n0 = A.reqs.length, h0 = A.hits.get + A.hits.create;
      await page.close();
      await g.release();
      await popupSays(popup, '서비스 창이 닫혀 로그인을 마치지 않았습니다', 30_000);
      await popup.waitForTimeout(1000);
      assert.equal(A.hits.get + A.hits.create, h0, `패스키를 물었다: ${j(A.hits)}`);
      assert.equal(posts(A, n0, '/cia/issue'), 0, '발급 요청을 보냈다');
      assert.ok(!(await popupText(popup)).includes('로그인하는 중'), await popupText(popup));
      await popup.close();
    } finally { await g.release(); }
  });
  await t('B#1 발급 중에 서비스 탭이 닫혀도 승인 창은 "로그인하는 중" 에 멈추지 않고 "로그인은 끝났지만 서비스 창이 닫혀" 를 보인다', async () => {
    await ensureAccount(A);
    const page = await loggedOutPage(A);
    const iss = await holdRoute(A, (u) => u.pathname === '/cia/issue');
    try {
      const popup = await clickLogin(A, page);
      await iss.came;
      await page.close();
      await iss.release();
      await popupSays(popup, '로그인은 끝났지만 서비스 창이 닫혀', 90_000);
      assert.ok(!(await popupText(popup)).includes('로그인하는 중'), await popupText(popup));
      await popup.close();
    } finally { await iss.release(); }
  });

  await t('L6 승인 창이 Google 에 가 있는 동안 서비스 탭이 다른 주소로 옮겨 가면(창은 열려 있다) 돌아온 창은 패스키를 묻지 않고 "서비스 페이지가 답하지 않아 로그인을 마치지 않았습니다" — 발급 요청 없음', async () => {
    await ensureAccount(A);
    const page = await loggedOutPage(A);
    const g = await holdRoute(A, (u) => u.href.startsWith(google.authorizeUrl));
    try {
      const popup = await clickLogin(A, page);
      await g.came;
      const n0 = A.reqs.length, h0 = A.hits.get + A.hits.create;
      await page.goto(`${rp.base}/api/mode3/rp_info`);   // 같은 오리진의 다른 주소 — 창은 살아 있지만 서비스 화면은 아니다
      await g.release();
      await popupSays(popup, '서비스 페이지가 답하지 않아 로그인을 마치지 않았습니다', 30_000);
      await popup.waitForTimeout(1000);
      assert.equal(A.hits.get + A.hits.create, h0, `패스키를 물었다: ${j(A.hits)}`);
      assert.equal(posts(A, n0, '/cia/issue'), 0, '발급 요청을 보냈다');
      await popup.close();
    } finally { await g.release(); }
    await page.close();
  });

  await t('B#7 이어받을 수 없는 Google 귀환(state 가 다르다): 승인 창은 "이어서 할 수 없습니다" 안내를 보인 뒤 15초 안팎에 닫히고 서비스 화면이 판정으로 끝난다(상한까지 기다리지 않는다)', async () => {
    await ensureAccount(A);
    const page = await loggedOutPage(A);
    const bounce = (u) => u.href.startsWith(google.authorizeUrl);
    await A.ctx.route(bounce, (r) => r.fulfill({ status: 302, headers: { location: `${wallet.base}/?authorize=1#google_back=1&state=bogus.state&error=access_denied` } }));
    try {
      const t0 = Date.now();
      const popup = await clickLogin(A, page);
      await popupSays(popup, 'Google 확인 결과를 이어받지 못했습니다', 30_000);
      await popup.waitForEvent('close', { timeout: 30_000 });
      const v = await settled(page, '#verdict', 30_000); assert.ok(!v.includes('로그인 성공'), v);
      assert.ok(Date.now() - t0 < 60_000, `${Date.now() - t0}ms`);
    } finally { await A.ctx.unroute(bounce); }
    await page.close();
  });

  await t('B#9 인증기에서 지운 패스키(확인이 늘 NotAllowedError): 두 번째 취소부터 "패스키로 열 수 없나요?" 안내·사용자 페이지 링크와 "그만두기" — 누르면 서비스 화면이 판정으로 끝난다', async () => {
    const Y = await newBrowserWith('d8'.repeat(32));
    try {
      await (await freshLogin(Y)).close();   // 패스키를 만들고 등록한다(만든 패스키로 바로 로그인 — 확인 없음)
      await Y.ctx.addInitScript((origin) => {
        if (location.origin !== origin) return;
        let deny = false; try { deny = localStorage.getItem('test.denyGet') === '1'; } catch { deny = false; }
        if (deny) Object.defineProperty(navigator.credentials, 'get', { configurable: true, value: () => Promise.reject(new DOMException('The credential is gone (test)', 'NotAllowedError')) });
      }, new URL(wallet.base).origin);
      const w = await Y.ctx.newPage(); await w.goto(`${wallet.base}/user`); await w.evaluate(() => localStorage.setItem('test.denyGet', '1')); await w.close();
      const page = await loggedOutPage(Y);
      const popup = await clickLogin(Y, page);
      await popup.waitForSelector('#authWrapRetryBtn', { timeout: 60_000 });
      assert.equal(await popup.$('#authWrapStopBtn'), null, '첫 취소에 그만두기가 벌써 있다');
      await popup.click('#authWrapRetryBtn');
      await popup.waitForSelector('#authWrapStopBtn', { timeout: 30_000 });
      const txt = await popupText(popup); assert.ok(txt.includes('패스키로 열 수 없나요?'), txt);
      assert.ok(await popup.$('#authStatus a[href$="/user"]'), '사용자 페이지 링크가 없다');
      await popup.click('#authWrapStopBtn');
      const v = await settled(page, '#verdict', 30_000); assert.ok(!v.includes('로그인 성공'), v);
      await page.close();
    } finally { await Y.ctx.close(); }
  });

  // 2026-12-19(7부 K3): 취소 뒤에는 같은 길을 다시 하는 버튼 하나뿐이다 — 그전의 "이미 있는 패스키로 로그인" 은 없다. 남은 패스키로 이어서 로그인되는 것을 그 버튼으로 본다
  await t('B#8 만들 때 값을 주지 않는 인증기에서 둘째 확인을 취소하면 "방금 만든 패스키는 인증기에 남아 있습니다" 안내 — 버튼 하나("방금 만든 패스키로 확인하고 로그인")로 그 패스키로 로그인된다(L2 로 문장을 고쳤다)', async () => {
    const Z = await newBrowserWith('da'.repeat(32));
    try {
      await Z.ctx.addInitScript(() => {
        const c = navigator.credentials, oc = c.create.bind(c), og = c.get.bind(c); let denied = false;
        c.create = async (o) => { const r = await oc(o); return { ...r, getClientExtensionResults: () => ({ prf: { enabled: true } }) }; };   // 만들 때 PRF 값을 주지 않는 인증기
        c.get = async (o) => { if (!denied) { denied = true; throw new DOMException('cancelled (test)', 'NotAllowedError'); } return og(o); };   // 이 창의 첫 확인만 취소
      });
      const page = await loggedOutPage(Z);
      const popup = await clickLogin(Z, page);
      await popupSays(popup, '인증기에 남아 있습니다', 30_000);
      assert.deepEqual(await popup.$$eval('#authStatus button', (bs) => bs.map((b) => b.id)), ['authWrapPasskeyBtn'], '취소 뒤 버튼이 하나가 아니다');
      await popup.click('#authWrapPasskeyBtn');
      await waitText(page, '#verdict', '로그인 성공', 120_000);
      assert.equal(Z.hits.create, 1, `패스키를 하나 더 만들었다: ${j(Z.hits)}`);
      await page.close();
    } finally { await Z.ctx.close(); }
  });

  await t('L4 승인 창 복구 화면(auid_pinned + 복구 코드 백업): 코드 칸이 빈 채 "복구"·엔터는 그 자리에 "복구 코드를 넣으세요", 코드를 넣고 엔터는 "복구" 와 같다 — 로그인 성공', async () => {
    const P = await newBrowserWith('e1'.repeat(32), 'google-user-l4'), Q = await newBrowserWith('e2'.repeat(32), 'google-user-l4');
    try {
      await (await freshLogin(P)).close();
      // P 의 /user 에서 복구 코드 백업을 만든다(백업 카드는 화면에 없다 — 숨은 버튼을 코드로 누른다, 래퍼 브라우저 시험과 같다)
      const u = await openUser(P.ctx);
      asUser(P);
      await u.$eval('#backupCodeBtn', (b) => b.click());
      await u.waitForSelector('#authBackupCode', { timeout: 60_000 });
      const code = (await text(u, '#authBackupCode')).trim();
      await u.click('#authBackupCodeWrittenBtn'); await u.waitForSelector('#authBackupCodeInput', { timeout: 10_000 });
      await u.fill('#authBackupCodeInput', code); await u.click('#authBackupCodeSaveBtn');
      await waitText(u, '#backupVerdict', '백업을 더했습니다', 60_000);
      await u.close();
      // Q: 같은 Google 계정, 다른 패스키 — 계정이 있어 승인 창이 곧바로 고르기 창을 열고(2026-12-19), 이 인증기의 패스키는 그 계정의 것이 아니어서 복구 화면
      const page = await loggedOutPage(Q);
      const popup = await clickLogin(Q, page);
      await popup.waitForSelector('#authRecoverList button[data-kind="code"]', { timeout: 120_000 });
      await popup.click('#authRecoverList button[data-kind="code"]');
      await popup.waitForSelector('#authRecoverCode', { state: 'visible', timeout: 10_000 });
      const n0 = Q.reqs.length;
      await popup.click('#authRecoverCodeBtn');
      await popupSays(popup, '복구 코드를 넣으세요', 5_000);
      await popup.evaluate(() => { const e = document.getElementById('authRecoverCodeNote'); if (e) e.textContent = ''; });
      await popup.focus('#authRecoverCode'); await popup.keyboard.press('Enter');
      await popupSays(popup, '복구 코드를 넣으세요', 5_000);
      assert.equal(posts(Q, n0, '/cia/issue'), 0, '빈 코드로 발급을 보냈다');
      await popup.fill('#authRecoverCode', code); await popup.focus('#authRecoverCode'); await popup.keyboard.press('Enter');
      await waitText(page, '#verdict', '로그인 성공', 120_000);
      await page.close();
    } finally { await P.ctx.close(); await Q.ctx.close(); }
  });

  /** 만들 때 PRF 값을 주지 않는 인증기 + 이 창의 첫 확인만 취소(B#8·L2 의 인증기). */
  const noPrfAtCreateFirstGetDenied = () => {
    const c = navigator.credentials, oc = c.create.bind(c), og = c.get.bind(c); let denied = false;
    c.create = async (o) => { const r = await oc(o); return { ...r, rawId: r.rawId, response: r.response, getClientExtensionResults: () => ({ prf: { enabled: true } }) }; };
    c.get = async (o) => { if (!denied) { denied = true; throw new DOMException('cancelled (test)', 'NotAllowedError'); } return og(o); };
  };
  await t('L2 승인 창: 만든 직후의 둘째 확인을 취소한 뒤 같은 화면에서 다시 누르면 새로 만들지 않고 그 패스키로 확인만 한다 — 로그인 성공, 만들기 1번', async () => {
    const Z = await newBrowserWith('e3'.repeat(32));
    try {
      await Z.ctx.addInitScript(noPrfAtCreateFirstGetDenied);
      const page = await loggedOutPage(Z);
      const popup = await clickLogin(Z, page);
      await popupSays(popup, '새로 만들지 않고', 30_000);
      assert.ok((await popup.$eval('#authWrapPasskeyBtn', (b) => b.textContent)).includes('방금 만든 패스키'), await popup.$eval('#authWrapPasskeyBtn', (b) => b.textContent));
      await popup.click('#authWrapPasskeyBtn');
      await waitText(page, '#verdict', '로그인 성공', 120_000);
      assert.equal(Z.hits.create, 1, `패스키를 하나 더 만들었다: ${j(Z.hits)}`);
      await page.close();
    } finally { await Z.ctx.close(); }
  });
  await t('L2 /user 잠금 카드: "패스키 만들기" 의 둘째 확인을 취소한 뒤 다시 누르면 새로 만들지 않고 그 패스키로 확인만 한다 — 열린다, 만들기 1번', async () => {
    const X = await newBrowserWith('e4'.repeat(32));
    try {
      await X.ctx.addInitScript(noPrfAtCreateFirstGetDenied);
      const up = await X.ctx.newPage();
      await up.goto(`${wallet.base}/user`); await up.waitForSelector('#userNoPk', { state: 'visible', timeout: 15_000 });
      // 2026-12-21(결정 ①·T1 보완): 잠금 카드는 Google 로 계정을 확인한 뒤(이 계정은 처음이다) 곧바로 만든다 — 둘째 확인이 취소된다
      asUser(X); await up.click('#lockPkBtn');
      await until(up, () => location.pathname === '/user' && document.getElementById('userLockVerdict')?.classList.contains('bad'), 60_000, '둘째 확인의 취소');
      const v = await settled(up, '#userLockVerdict', 30_000); assert.ok(v.includes('새로 만들지 않고'), v);
      assert.ok((await up.$eval('#lockPkBtn', (b) => b.textContent)).includes('방금 만든 패스키'), await up.$eval('#lockPkBtn', (b) => b.textContent));
      await up.click('#lockPkBtn');
      await up.waitForSelector('#sessionsCard', { state: 'visible', timeout: 30_000 });
      assert.equal(X.hits.create, 1, `패스키를 하나 더 만들었다: ${j(X.hits)}`);
      await up.close();
    } finally { await X.ctx.close(); }
  });

  // ---- 2026-12-19 7부(사용자 지시 "패스키가 있다 없다 구분도 없으면 좋겠는데" — 판정 K1~K3): 연결된 패스키가 없는 승인 창은 고르게 하지 않는다 ----
  /** 승인 창에 패스키 버튼(#authWrapPasskeyBtn — 지금은 취소 뒤의 다시 하기·auid_pinned 뒤의 다시 고르기에만 있다)이나 옛 "이미 있는 패스키" 버튼이 한 번이라도 보였는가. */
  const watchChoice = async (B) => {
    const seen = { buttons: 0 };
    await B.ctx.exposeFunction('__sawPasskeyButton', () => { seen.buttons++; });
    await B.ctx.addInitScript(() => {
      let told = false;
      const look = () => { if (!told && (document.getElementById('authWrapPasskeyBtn') || document.getElementById('authWrapExistingBtn'))) { told = true; try { window.__sawPasskeyButton(); } catch { /* 하네스 없음 */ } } };
      new MutationObserver(look).observe(document, { childList: true, subtree: true });
    });
    return seen;
  };
  /** 이 브라우저 저장소(지갑 오리진)의 다음 WebAuthn 호출 하나(create·get)를 취소로 만든다 — 값은 localStorage 의 '__cancelNext' 에 둔다. */
  const cancelNextOn = async (B) => B.ctx.addInitScript(() => {
    const c = navigator.credentials, oc = c.create.bind(c), og = c.get.bind(c);
    const once = (kind) => { let v = null; try { v = localStorage.getItem('__cancelNext'); if (v === kind) localStorage.removeItem('__cancelNext'); } catch { v = null; } return v === kind; };
    c.create = (o) => (once('create') ? Promise.reject(new DOMException('cancelled (test)', 'NotAllowedError')) : oc(o));
    c.get = (o) => (once('get') ? Promise.reject(new DOMException('cancelled (test)', 'NotAllowedError')) : og(o));
  });
  const setCancelNext = async (B, kind) => { const w = await B.ctx.newPage(); await w.goto(`${wallet.base}/user`); await w.evaluate((k) => localStorage.setItem('__cancelNext', k), kind); await w.close(); };
  const ppidAt = (page) => page.evaluate(() => fetch('/api/rp/me').then((r) => r.json())).then((me) => String(me.seen.PPID));
  /** 준비용 첫 로그인 — 옛 판(버튼 둘)에서도 준비가 되게 버튼이 보이면 누른다(RED 를 이 판정의 단언에서 보려고). */
  async function setupLogin(B) {
    const page = await loggedOutPage(B), popup = await clickLogin(B, page);
    await Promise.race([waitText(page, '#verdict', '로그인 성공', 120_000), popup.waitForSelector('#authWrapPasskeyBtn', { timeout: 120_000 }).then(() => popup.click('#authWrapPasskeyBtn')).catch(() => {})]);
    await waitText(page, '#verdict', '로그인 성공', 120_000);
    return page;
  }
  await t('K1 (가) 처음 쓰는 Google 계정 + 저장소 빈 브라우저: 버튼 없이 곧바로 패스키가 만들어지고 로그인 성공 — zkIdP 에 계정이 있는지 한 번 묻는다', async () => {
    const N = await newBrowserWith('f1'.repeat(32), 'google-user-k1new');
    try {
      const seen = await watchChoice(N);
      const page = await loggedOutPage(N); const n0 = N.reqs.length;
      await clickLogin(N, page);
      await waitText(page, '#verdict', '로그인 성공', 60_000);
      assert.equal(seen.buttons, 0, '승인 창에 패스키 버튼이 보였다(사용자에게 고르게 했다)');
      assert.deepEqual(N.hits, { create: 1, get: 0 }, j(N.hits));
      assert.equal(posts(N, n0, '/cia/wrapper/has_account'), 1, '계정이 있는지 묻지 않았다');
      await page.close();
    } finally { await N.ctx.close(); }
  });
  await t('K1 (나) 가입된 Google 계정 + 저장소 빈 둘째 브라우저(같은 인증기): 버튼 없이 곧바로 고르기 창(만들기 없음)으로 로그인 성공 — 같은 PPID', async () => {
    const S = 'f2'.repeat(32), sub = 'google-user-k1two';
    const P1 = await newBrowserWith(S, sub), P2 = await newBrowserWith(S, sub);
    try {
      const p1 = await setupLogin(P1); const ppid1 = await ppidAt(p1); await p1.close();
      const seen = await watchChoice(P2);
      const page = await loggedOutPage(P2); const n0 = P2.reqs.length;
      await clickLogin(P2, page);
      await waitText(page, '#verdict', '로그인 성공', 60_000);
      assert.equal(seen.buttons, 0, '승인 창에 패스키 버튼이 보였다(사용자에게 고르게 했다)');
      assert.equal(P2.hits.create, 0, `패스키를 만들었다: ${j(P2.hits)}`); assert.ok(P2.hits.get >= 1, j(P2.hits));
      assert.equal(posts(P2, n0, '/cia/wrapper/has_account'), 1);
      assert.equal(await ppidAt(page), ppid1, '둘째 브라우저의 PPID 가 다르다');
      await page.close();
    } finally { await P1.ctx.close(); await P2.ctx.close(); }
  });
  await t('K3 (라) 취소 뒤: 만들기 길은 "패스키 만들고 로그인", 고르기 길은 "패스키 다시 확인" — 버튼 하나와 "다른 계정으로" 링크만 남고, 누르면 이어서 로그인 성공', async () => {
    const S = 'f3'.repeat(32), sub = 'google-user-k3';
    const C1 = await newBrowserWith(S, sub), C2 = await newBrowserWith(S, sub);
    try {
      for (const [B, kind, label] of [[C1, 'create', '패스키 만들고 로그인'], [C2, 'get', '패스키 다시 확인']]) {
        await cancelNextOn(B); await setCancelNext(B, kind);
        const page = await loggedOutPage(B), popup = await clickLogin(B, page);
        await popup.waitForSelector('#authWrapPasskeyBtn', { timeout: 60_000 });
        const shown = await popup.evaluate(() => ({ buttons: [...document.querySelectorAll('#authStatus button')].map((b) => b.textContent), other: Boolean(document.getElementById('authWrapOtherGoogleBtn')), old: Boolean(document.getElementById('authWrapExistingBtn')), text: document.getElementById('authStatus')?.innerText ?? '' }));
        assert.deepEqual(shown.buttons, [label], `${kind}: ${j(shown)}`); assert.equal(shown.other, true, `${kind}: ${j(shown)}`); assert.equal(shown.old, false, `${kind}: ${j(shown)}`);
        assert.ok(shown.text.includes('패스키 창이 닫혔습니다'), `${kind}: ${j(shown)}`);
        assert.ok(!/처음이면|이미 쓰던 계정이면/.test(shown.text), `${kind}: 구분을 사용자에게 맡기는 문장 — ${j(shown)}`);
        await popup.click('#authWrapPasskeyBtn');
        await waitText(page, '#verdict', '로그인 성공', 120_000);
        await page.close();
      }
      // 취소된 호출은 스텁에 닿지 않는다(cancelNextOn 이 앞에서 거절한다) — 만들기 길은 만들기 1번, 고르기 길은 0번
      assert.equal(C1.hits.create, 1, `만들기 길: ${j(C1.hits)}`); assert.equal(C2.hits.create, 0, `고르기 길에서 만들었다: ${j(C2.hits)}`);
    } finally { await C1.ctx.close(); await C2.ctx.close(); }
  });
  await t('K3 경합: 계정이 없다고 들은 뒤 다른 기기가 먼저 가입하면 만든 패스키는 auid_pinned — 연결을 끊고 같은 창에서 버튼 하나("이미 있는 패스키로 로그인")로 그 계정의 패스키를 골라 같은 PPID', async () => {
    const S = 'f5'.repeat(32), sub = 'google-user-k3race';
    const R1 = await newBrowserWith(S, sub), R2 = await newBrowserWith(S, sub);
    // R2: 같은 인증기(0번 = R1 의 패스키)에 다른 패스키(1번)가 하나 더 — 만들기는 1번으로 한다(뒤에 넣은 스텁이 앞의 것을 덮는다 — 래퍼 브라우저 시험의 백업 사례와 같다)
    await R2.ctx.addInitScript({ content: buildWebAuthnStub({ secretHex: S, extraSecrets: ['f6'.repeat(32)] }) });
    await R2.ctx.addInitScript(() => { window.__webauthnCreateIndex = 1; });
    // R2 의 계정 묻기 답(없다)을 붙잡아 둔 사이에 R1 이 가입한다
    let release = null, came = null; const gate = new Promise((r) => { release = r; }), seen = new Promise((r) => { came = r; });
    const hold = async (route) => { const resp = await route.fetch(); const body = await resp.text(); came(body); await gate; await route.fulfill({ response: resp, body }).catch(() => {}); };
    await R2.ctx.route('**/cia/wrapper/has_account', hold);
    try {
      const page2 = await loggedOutPage(R2); const popup2 = await clickLogin(R2, page2);
      const asked = await Promise.race([seen, new Promise((_, x) => setTimeout(() => x(new Error('시험 전제: 승인 창이 계정이 있는지 묻지 않았다(30초)')), 30_000))]);
      assert.deepEqual(JSON.parse(asked), { exists: false, backup: false }, '시험 전제: 아직 계정이 없다');
      const p1 = await setupLogin(R1); const ppid1 = await ppidAt(p1); await p1.close();
      release();
      await popupSays(popup2, '다른 패스키와 쓰고 있습니다', 60_000);
      assert.deepEqual(await popup2.$$eval('#authStatus button', (bs) => bs.map((b) => b.textContent)), ['이미 있는 패스키로 로그인']);
      await popup2.click('#authWrapPasskeyBtn');
      await waitText(page2, '#verdict', '로그인 성공', 120_000);
      assert.equal(await ppidAt(page2), ppid1, '같은 계정의 패스키로 돌아왔는데 PPID 가 다르다');
      assert.equal(R2.hits.create, 1, j(R2.hits));
      await page2.close();
    } finally { release(); await R1.ctx.close(); await R2.ctx.close(); }
  });
  // ---- 2026-12-19 저녁 7부 2차(판정 K8·K9) ----
  /** 이 브라우저(P)의 /user 에서 복구 코드 백업을 만든다(백업 카드는 화면에 없다 — 숨은 버튼을 코드로 누른다, L4 와 같다). 코드를 돌려준다. */
  async function addCodeBackup(P) {
    const u = await openUser(P.ctx);
    asUser(P);
    await u.$eval('#backupCodeBtn', (b) => b.click());
    await u.waitForSelector('#authBackupCode', { timeout: 60_000 });
    const code = (await text(u, '#authBackupCode')).trim();
    await u.click('#authBackupCodeWrittenBtn'); await u.waitForSelector('#authBackupCodeInput', { timeout: 10_000 });
    await u.fill('#authBackupCodeInput', code); await u.click('#authBackupCodeSaveBtn');
    await waitText(u, '#backupVerdict', '백업을 더했습니다', 60_000);
    await u.close();
    return code;
  }
  const statusShown = (popup) => popup.evaluate(() => ({ buttons: [...document.querySelectorAll('#authStatus button')].map((b) => b.id), lost: Boolean(document.getElementById('authWrapLostPasskeyBtn')), text: document.getElementById('authStatus')?.innerText ?? '' }));
  await t('K8 (가) 백업(복구 코드)이 있는 계정 + 패스키 없는 브라우저: 고르기 창을 닫으면 "패스키를 잃었나요" 링크 → 새 패스키 → 복구 화면 → 복구 코드로 로그인 성공·같은 PPID', async () => {
    const sub = 'google-user-k8yes', P = await newBrowserWith('a1'.repeat(32), sub), Q = await newBrowserWith('a2'.repeat(32), sub);
    try {
      const p1 = await setupLogin(P); const ppid1 = await ppidAt(p1); await p1.close();
      const code = await addCodeBackup(P);
      await cancelNextOn(Q); await setCancelNext(Q, 'get');
      const page = await loggedOutPage(Q), popup = await clickLogin(Q, page);
      await popup.waitForSelector('#authWrapPasskeyBtn', { timeout: 60_000 });
      const s = await statusShown(popup);
      assert.deepEqual(s.buttons, ['authWrapPasskeyBtn'], j(s)); assert.equal(s.lost, true, `링크가 없다: ${j(s)}`);
      assert.equal(Q.hits.create, 0, j(Q.hits));
      await popup.click('#authWrapLostPasskeyBtn');
      await popup.waitForSelector('#authRecoverList button[data-kind="code"]', { timeout: 120_000 });
      assert.equal(Q.hits.create, 1, `새 패스키를 만들지 않았다: ${j(Q.hits)}`);
      await popup.click('#authRecoverList button[data-kind="code"]');
      await popup.waitForSelector('#authRecoverCode', { state: 'visible', timeout: 10_000 });
      await popup.fill('#authRecoverCode', code); await popup.click('#authRecoverCodeBtn');
      await waitText(page, '#verdict', '로그인 성공', 120_000);
      assert.equal(await ppidAt(page), ppid1, '복구했는데 PPID 가 다르다');
      await page.close();
    } finally { await P.ctx.close(); await Q.ctx.close(); }
  });
  await t('K8 (나) 백업 없는 계정 + 패스키 없는 브라우저: 첫 취소는 링크 없이 "패스키 다시 확인", 둘째 취소부터 안내·"그만두기" — 그만두면 서비스 화면에 사유, 로그인 버튼을 다시 쓸 수 있다', async () => {
    const sub = 'google-user-k8no', P = await newBrowserWith('a3'.repeat(32), sub), Q = await newBrowserWith('a3'.repeat(32), sub);
    try {
      await (await setupLogin(P)).close();
      await cancelNextOn(Q); await setCancelNext(Q, 'get');
      const page = await loggedOutPage(Q), popup = await clickLogin(Q, page);
      await popup.waitForSelector('#authWrapPasskeyBtn', { timeout: 60_000 });
      let s = await statusShown(popup);
      assert.deepEqual(s.buttons, ['authWrapPasskeyBtn'], j(s)); assert.equal(s.lost, false, `백업이 없는데 링크가 있다: ${j(s)}`);
      await setCancelNext(Q, 'get');
      await popup.click('#authWrapPasskeyBtn');
      await popup.waitForSelector('#authWrapStopBtn', { timeout: 30_000 });
      s = await statusShown(popup);
      assert.deepEqual(s.buttons, ['authWrapPasskeyBtn', 'authWrapStopBtn'], j(s)); assert.equal(s.lost, false, j(s));
      assert.ok(s.text.includes('또 닫혔습니다') && s.text.includes('백업이 없어'), j(s));
      await popup.click('#authWrapStopBtn');
      const v = await settled(page, '#verdict', 30_000); assert.ok(!v.includes('로그인 성공'), v); assert.ok(!/예상치 못한|요청을 끝내지 못했습니다/.test(v), v);
      assert.equal(await page.$eval('#loginBtn', (b) => b.hidden || b.disabled), false, '로그인 버튼을 다시 쓸 수 없다');
      assert.equal(Q.hits.create, 0, j(Q.hits));
      await page.close();
    } finally { await P.ctx.close(); await Q.ctx.close(); }
  });
  await t('K9 곧바로 연 패스키 창이 떠 있는 동안 진행 문장 아래 "Google 이 확인한 계정: <이메일>" 이 글로만 보인다(링크 없음)', async () => {
    const N = await newBrowserWith('a4'.repeat(32), 'google-user-k9');
    try {
      await N.ctx.addInitScript(() => { const c = navigator.credentials, oc = c.create.bind(c); c.create = (o) => new Promise((res, rej) => { const tick = () => (window.__releaseCreate ? oc(o).then(res, rej) : setTimeout(tick, 100)); tick(); }); });
      const page = await loggedOutPage(N), popup = await clickLogin(N, page);
      await popup.waitForFunction(() => (document.getElementById('authWrapGoogleWhoNow')?.textContent ?? '').length > 0, null, { timeout: 60_000 });
      const s = await popup.evaluate(() => ({ who: document.getElementById('authWrapGoogleWhoNow').textContent, links: document.querySelectorAll('#authStatus a').length, buttons: document.querySelectorAll('#authStatus button').length, text: document.getElementById('authStatus').innerText }));
      assert.ok(s.who.includes('Google 이 확인한 계정') && s.who.includes('google-user-k9@example.com'), j(s));
      assert.equal(s.links, 0, `링크가 있다: ${j(s)}`); assert.equal(s.buttons, 0, j(s)); assert.ok(s.text.includes('패스키를 만드는 중'), j(s));
      await popup.evaluate(() => { window.__releaseCreate = true; });
      await waitText(page, '#verdict', '로그인 성공', 120_000);
      await page.close();
    } finally { await N.ctx.close(); }
  });
  await t('K2 (마) zkIdP 가 계정 묻기에 답하지 않으면 상한(20초) 뒤 서비스 화면은 "zkIdP 서버에 닿지 못했습니다" — 패스키를 묻지 않고 발급하지 않는다', async () => {
    const H = await newBrowserWith('f4'.repeat(32), 'google-user-k2hang');
    const hold = await holdRoute(H, (u) => u.pathname === '/cia/wrapper/has_account');
    try {
      const page = await loggedOutPage(H); const n0 = H.reqs.length, t0 = Date.now();
      await clickLogin(H, page);
      await Promise.race([hold.came, new Promise((_, x) => setTimeout(() => x(new Error('시험 전제: 승인 창이 계정이 있는지 묻지 않았다(30초)')), 30_000))]);
      const v = await settled(page, '#verdict', 60_000);
      assert.ok(v.includes('zkIdP 서버에 닿지 못했습니다'), v); assert.ok(!/예상치 못한|요청을 끝내지 못했습니다/.test(v), v);
      assert.ok(Date.now() - t0 < 50_000, `${Date.now() - t0}ms`);
      assert.deepEqual(H.hits, { create: 0, get: 0 }, `패스키를 물었다: ${j(H.hits)}`);
      assert.equal(posts(H, n0, '/cia/issue'), 0, '발급 요청을 보냈다');
      await page.close();
    } finally { await hold.release(); await H.ctx.close(); }
  });

  // ---- 판정 P1(지갑 쪽): 이미 나간 거래 ----
  await t('B#2 출금 승인 창이 보낸 뒤 영수증을 읽지 못하면(체인 오류) 서비스 화면은 "거래를 보냈습니다 — 결과는 아직 확인하지 못했습니다" + 링크 — "예상치 못한 오류" 가 아니다', async () => {
    const page = await freshLogin(A);
    const untrap = await receiptTrap(A, 'error');
    try {
      const n0 = A.reqs.length;
      const popup = await clickTx(A, page, '0.0001');
      await waitText(page, '#txVerdict', '거래를 보냈습니다', 90_000);
      const v = await flat(page, '#txVerdict'); assert.ok(!NOT_SENT_WORDS.test(v), v);
      assert.match(await page.$eval('#txVerdict a', (a) => a.title), /^0x[0-9a-f]{64}$/);
      assert.equal(posts(A, n0, '/api/mode3/relay'), 1);
      await popup.close().catch(() => {});
    } finally { await untrap(); }
    await page.close();
  });
  await t('B#2 /user "트랜잭션 보내기": 보낸 뒤 영수증이 제한 시간 안에 없거나(202) 읽지 못하면 "거래를 보냈습니다 — 결과는 아직 확인하지 못했습니다" + 거래 링크 — "HTTP 202"·"예상치 못한 오류" 가 아니다', async () => {
    await (await freshLogin(A)).close();
    const up = await openUser(A.ctx);
    for (const mode of ['null', 'error']) {
      const untrap = await receiptTrap(A, mode);
      try {
        await userSend(up);
        await waitText(up, '#txVerdict', '거래를 보냈습니다', 90_000);
        const v = await flat(up, '#txVerdict'); assert.ok(!NOT_SENT_WORDS.test(v), `${mode}: ${v}`);
        assert.match(await up.$eval('#txVerdict a', (a) => a.title), /^0x[0-9a-f]{64}$/, mode);
        await up.waitForFunction(() => document.getElementById('txBtn').dataset.busy !== '1', null, { timeout: 10_000 });
      } finally { await untrap(); }
    }
    await up.close();
  });

  /** /user "보낸 트랜잭션" 표에서 그 해시의 줄 — { result(결과 칸 글자), link(탐색기 링크가 있는가) } 또는 null. */
  const txRow = (up, hash) => up.evaluate(([h, ex]) => {
    for (const tr of document.querySelectorAll('#txsList tbody tr')) {
      if (![...tr.querySelectorAll('code')].some((c) => c.title === h)) continue;
      return { result: tr.cells[tr.cells.length - 1].textContent ?? '', link: Boolean(tr.querySelector(`a[href="${ex}/tx/${h}"]`)) };
    }
    return null;
  }, [hash, EXPLORER]);
  const waitTxRow = async (up, hash, pred, what, timeout = 30_000) => {
    const t0 = Date.now(); let last = null;
    for (;;) { last = await txRow(up, hash); if (last && pred(last)) return last; if (Date.now() - t0 > timeout) throw new Error(`보낸 트랜잭션에 ${what} 줄이 없다 (${timeout}ms): ${j(last)}`); await up.waitForTimeout(500); }
  };
  // ---- 9부 검토 판정 N10·N11(2026-12-20): /user "트랜잭션 보내기" 의 체인 거절 — 할 일은 이름마다, 이름을 읽지 못한 거절은 목록에 "이름 모름" ----
  const Q_FIELD = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
  /** /user 가 서비스로 보내는 중계 본문의 execute 인자를 mutate(d) 로 바꾼다. 되돌리는 함수를 돌려준다. */
  const relayMutate = async (page, mutate) => {
    const handler = async (route) => {
      const req = route.request();
      if (req.method() !== 'POST') return route.continue();
      const b = JSON.parse(req.postData() ?? '{}');
      await route.continue({ postData: JSON.stringify({ ...b, data: walletInterface.encodeFunctionData('execute', mutate(walletInterface.decodeFunctionData('execute', b.data))) }) });
    };
    await page.route('**/api/mode3/relay', handler);
    return () => page.unroute('**/api/mode3/relay', handler);
  };
  /** 지갑 코어가 되돌린 거래를 그 블록 상태에 다시 거는 호출(eth_call — 블록 번호·execute 선택자)에만 이름 없는 되돌림(0x)으로 답한다 — 이름을 읽지 못한 거절('unknown')을 만든다. */
  const nameReadTrap = async (page) => {
    const EXEC = walletInterface.getFunction('execute').selector;
    const isNameRead = (m) => m?.method === 'eth_call' && /^0x[0-9a-f]+$/i.test(String(m.params?.[1] ?? '')) && String(m.params?.[0]?.data ?? '').startsWith(EXEC);
    const match = (u) => u.href.startsWith(CHAIN_URL);
    const handler = async (route) => {
      const req = route.request();
      let body; try { body = JSON.parse(req.postData() ?? 'null'); } catch { return route.continue(); }
      const list = Array.isArray(body) ? body : [body];
      if (req.method() !== 'POST' || !list.some(isNameRead)) return route.continue();
      try {
        const resp = await route.fetch(); const out = await resp.json();
        const fix = (o) => (isNameRead(list.find((x) => x?.id === o?.id)) ? { jsonrpc: '2.0', id: o.id, error: { code: 3, message: 'execution reverted', data: '0x' } } : o);
        await route.fulfill({ response: resp, body: JSON.stringify(Array.isArray(out) ? out.map(fix) : fix(out)) });
      } catch { /* 창이 닫혔다 */ }
    };
    await page.route(match, handler);
    return () => page.unroute(match, handler);
  };
  await t('N10 /user "트랜잭션 보내기": 중계 본문의 zkIdP 키(pub[7])를 바꾸면 체인이 UntrustedKeys 로 거절하고 할 일은 "다시 로그인해도 같습니다"(로그아웃 뒤 다시 로그인이 아니다); 목록은 "거절됨(UntrustedKeys)"', async () => {
    await (await freshLogin(A)).close();
    const up = await openUser(A.ctx);
    const undo = await relayMutate(up, (d) => { const pub = [...d[5]]; pub[7] = BigInt(pub[7]) + 1n; return [d[0], d[1], d[2], d[3], d[4], pub]; });
    try {
      await userSend(up);
      await waitText(up, '#txVerdict', '체인(계정 컨트랙트)이 거절했습니다', 120_000);
    } finally { await undo(); }
    const v = await flat(up, '#txVerdict');
    assert.ok(v.includes('증명의 발급자 키가 이 계정이 믿는 zkIdP 키가 아닙니다.') && v.includes('다시 로그인해도 같습니다'), v);
    assert.ok(!v.includes('누른 뒤 다시 로그인하세요'), `고치지 못하는 할 일(로그아웃 뒤 다시 로그인)을 시켰다: ${v}`);
    const h = await up.$eval('#txVerdict a', (a) => a.title);
    await waitTxRow(up, h, (r) => r.result.includes('거절됨(UntrustedKeys)'), '거절됨(UntrustedKeys)');
    await up.waitForFunction(() => document.getElementById('txBtn').dataset.busy !== '1', null, { timeout: 10_000 });
    await up.close();
  });
  await t('N11 /user "트랜잭션 보내기": 되돌림 이름을 읽지 못한 거절은 결과 칸이 "되돌림 사유를 읽지 못했습니다" 이고 "보낸 트랜잭션" 목록은 "거절됨(이름 모름)" — 날 것의 unknown 이 아니다', async () => {
    await (await freshLogin(A)).close();
    const up = await openUser(A.ctx);
    const undo = await relayMutate(up, (d) => [d[0], d[1], [d[2][0], Q_FIELD - d[2][1]], d[3], d[4], d[5]]);
    // 이름 읽기를 막는 동안만 'unknown' 이다 — 그 뒤의 상태 새로고침이 다시 읽으면 더 나은 이름(InvalidProof)으로 바꾼다(코어의 recordTx 규칙). 그래서 목록을 본 뒤에 푼다
    const untrap = await nameReadTrap(up);
    try {
      try {
        await userSend(up);
        await waitText(up, '#txVerdict', '체인(계정 컨트랙트)이 거절했습니다', 120_000);
      } finally { await undo(); }
      const v = await flat(up, '#txVerdict');
      assert.ok(v.includes('되돌림 사유를 읽지 못했습니다'), v);
      const h = await up.$eval('#txVerdict a', (a) => a.title);
      const row = await waitTxRow(up, h, (r) => r.result.includes('거절됨('), '거절됨(…)');
      assert.ok(row.result.includes('거절됨(이름 모름)') && !row.result.includes('unknown'), j(row));
    } finally { await untrap(); }
    await up.waitForFunction(() => document.getElementById('txBtn').dataset.busy !== '1', null, { timeout: 10_000 });
    await up.close();
  });
  // ---- 셀프 피드백 4차(2026-12-21) O2·O3·O4: 블록에 실렸지만 계정 안 호출만 실패한 거래 · "보낸 트랜잭션" 표의 링크·까닭 ----
  const INNER_NOTE = 'Executed 이벤트의 success 가 false';
  const clearV = (up) => up.evaluate(() => { const e = document.getElementById('txVerdict'); e.textContent = ''; e.className = ''; });
  await t('O2·O3 /user "트랜잭션 보내기": 계정 안 호출 실패 — AttrGate 에 공개 없이 claim 은 "출생연도 조건이 빠졌습니다"(need slot0), 잔액보다 큰 금액은 "계정 안 송금이 실패했습니다" — 결과 칸에 거래 링크와 탐색기 안내 한 줄, 표는 "계정 안 호출 실패" + 같은 문장 + 링크; 성공한 줄·거절된 줄에도 링크, 거절된 줄은 이름과 까닭 문장', async () => {
    // 따로 브라우저(계정)를 쓴다 — 이 사례의 거래 넷이 A 계정의 분당 중계 한도(10)를 먹어 뒤 사례(L7)의 중계가 relay_rate_limited 로 끝났다
    const OA = await newBrowserWith('e2'.repeat(32));
    await (await freshLogin(OA)).close();
    const gate = (await rp.get('/api/mode3/rp_info')).body.attrGateAddress; assert.ok(gate, '시험 전제: AttrGate');
    const up = await openUser(OA.ctx);
    const cases = [['AttrGate need slot0', async () => { await up.fill('#txData', '0x4e71d92d'); await userSend(up, '0', gate); }, '출생연도 조건이 빠졌습니다', 'need slot0'],
      ['잔액보다 큰 금액', async () => { await up.fill('#txData', ''); await userSend(up, '5', TO); }, '계정 안 송금이 실패했습니다', '보내려는 금액이 내 계정의 ETH 잔액보다 클 때']];
    const hashes = [];
    for (const [what, go, title, cause] of cases) {
      await clearV(up); await go();
      const v = await settled(up, '#txVerdict', 120_000);
      assert.ok(v.includes(title) && v.includes(cause), `${what}: ${v}`);
      assert.ok(v.includes(INNER_NOTE) && v.includes('성공'), `${what}: 탐색기 안내가 없다 — ${v}`);
      assert.ok(!v.includes('트랜잭션은 보냈지만 계정 안의 호출이 실패했습니다. 해시'), `${what}: 옛 문장 — ${v}`);
      const h = await up.$eval('#txVerdict a', (a) => a.title).catch(() => null); assert.match(h ?? '', /^0x[0-9a-f]{64}$/, `${what}: 결과 칸에 거래 링크가 없다 — ${v}`);
      assert.equal(await up.$eval('#txVerdict a', (a) => a.href), `${EXPLORER}/tx/${h}`);
      const row = await waitTxRow(up, h, (r) => r.result.includes('계정 안 호출 실패'), '"계정 안 호출 실패"');
      assert.ok(row.link, `${what}: 표의 줄에 링크가 없다 — ${j(row)}`); assert.ok(row.result.includes(title), `${what}: 표의 줄이 같은 말이 아니다 — ${j(row)}`);
      assert.ok(!row.result.includes('되돌려짐'), `${what}: 되돌려지지 않은 거래에 "되돌려짐" — ${j(row)}`);
      hashes.push(h);
      await up.waitForFunction(() => document.getElementById('txBtn').dataset.busy !== '1', null, { timeout: 10_000 });
    }
    // 성공한 줄에도 링크(O3)
    { const acct = await up.evaluate(() => [...document.querySelectorAll('#txsList tbody tr')].map((tr) => tr.cells[2].title).find(Boolean));
      await chainRead.send('hardhat_setBalance', [acct, '0xde0b6b3a7640000']);
      await up.fill('#txData', ''); await clearV(up); await userSend(up, '0.000001', TO);
      await waitText(up, '#txVerdict', '보냈', 120_000);
      const h = await up.$eval('#txVerdict a', (a) => a.title).catch(() => null); assert.match(h ?? '', /^0x[0-9a-f]{64}$/, `성공 결과 칸에 거래 링크가 없다(O6) — ${await flat(up, '#txVerdict')}`);
      const row = await waitTxRow(up, h, (r) => r.result.includes('성공'), '"성공"'); assert.ok(row.link, `성공한 줄에 링크가 없다: ${j(row)}`);
      await up.waitForFunction(() => document.getElementById('txBtn').dataset.busy !== '1', null, { timeout: 10_000 }); }
    // 거절된 줄(UntrustedKeys)에도 링크와 이름의 까닭 문장(O3)
    { const undo = await relayMutate(up, (d) => { const pub = [...d[5]]; pub[7] = BigInt(pub[7]) + 1n; return [d[0], d[1], d[2], d[3], d[4], pub]; });
      try { await clearV(up); await userSend(up); await waitText(up, '#txVerdict', '체인(계정 컨트랙트)이 거절했습니다', 120_000); } finally { await undo(); }
      const h = await up.$eval('#txVerdict a', (a) => a.title);
      const row = await waitTxRow(up, h, (r) => r.result.includes('거절됨(UntrustedKeys)'), '거절됨(UntrustedKeys)');
      assert.ok(row.link, `거절된 줄에 링크가 없다: ${j(row)}`); assert.ok(row.result.includes('증명의 발급자 키가 이 계정이 믿는 zkIdP 키가 아닙니다'), `거절된 줄에 까닭 문장이 없다: ${j(row)}`);
      await up.waitForFunction(() => document.getElementById('txBtn').dataset.busy !== '1', null, { timeout: 10_000 }); }
    await up.close(); await OA.ctx.close();
  });
  // 셀프 피드백 4차 O16: 보내는 중에 누른 "조건 증명 보내기"·엔터는 칸을 바꾸지 않고 "진행 중" 한 줄
  await t('O16 /user 보내는 중에 "조건 증명 보내기"·받는 주소 칸의 엔터 — 칸(받는 주소·데이터)을 바꾸지 않고 결과 칸 아래에 "진행 중입니다 — 이번 누름은 보내지 않았습니다"', async () => {
    const OB = await newBrowserWith('e3'.repeat(32));   // 따로 계정(A 계정의 분당 중계 한도를 쓰지 않게 — 위 O2·O3 와 같은 까닭)
    await (await freshLogin(OB)).close();
    const up = await openUser(OB.ctx);
    const hold = await holdRoute(OB, (u) => u.pathname.endsWith('/api/mode3/relay'));
    try {
      await up.fill('#txData', ''); await userSend(up, '0', TO);
      await hold.came;
      const before = await up.evaluate(() => [document.getElementById('txTo').value, document.getElementById('txData').value]);
      await up.click('#claimBtn');
      await waitText(up, '.busy-note', '이번 누름은 보내지 않았습니다', 10_000);
      assert.deepEqual(await up.evaluate(() => [document.getElementById('txTo').value, document.getElementById('txData').value]), before, '진행 중에 칸을 바꿨다');
      await up.evaluate(() => document.querySelector('.busy-note')?.remove());
      await up.focus('#txTo'); await up.keyboard.press('Enter');
      await waitText(up, '.busy-note', '이번 누름은 보내지 않았습니다', 10_000);
    } finally { await hold.release(); }
    await up.waitForFunction(() => document.getElementById('txBtn').dataset.busy !== '1', null, { timeout: 60_000 });
    await up.close(); await OB.ctx.close();
  });
  // 셀프 피드백 4차 O19: 저장소가 막혀 Google 왕복의 대기분을 쓰지 못하면 internal 이 아니라 저장소 사유
  await t('O19 /user 잠금 카드 "Google 로 확인하고 패스키 연결": sessionStorage 쓰기가 막히면 "예상치 못한"·internal 이 아니라 storage_unavailable 문장 — Google 로 떠나지 않는다', async () => {
    const X = await newBrowserWith('d9'.repeat(32));
    try {
      const up = await X.ctx.newPage(); await up.goto(`${wallet.base}/user`);
      await up.waitForSelector('#userNoPk', { state: 'visible', timeout: 15_000 });
      const want = await up.evaluate(() => Demo.reason('storage_unavailable')?.title);
      await up.evaluate(() => { Storage.prototype.setItem = function () { throw new DOMException('blocked', 'QuotaExceededError'); }; });
      asUser(X); await up.click('#lockPkBtn');
      await waitText(up, '#userLockVerdict', want, 20_000);
      assert.ok(up.url().startsWith(wallet.base), `Google 로 떠났다: ${up.url()}`);
      await up.close();
    } finally { await X.ctx.close(); }
  });
  await t('L7 기록 못 한 거래: 출금 승인 창이 해시를 받자마자 닫혀도(영수증 전) /user "보낸 트랜잭션" 에 링크와 "확인 전" 으로 남고, 그 세션이 사라져도 남으며, 영수증이 나오면 결과로 바뀐다 — /user 보내기도 같다', async () => {
    const page = await freshLogin(A);
    // 결과가 "성공" 이 되게 화면의 계정 주소에 ETH 를 넣는다(같은 서비스·같은 Google 계정이라 /user 보내기도 같은 계정이다)
    await page.waitForFunction(() => /^0x[0-9a-fA-F]{40}$/.test(document.getElementById('accountPPID')?.title ?? ''), null, { timeout: 15_000 });
    await chainRead.send('hardhat_setBalance', [await page.$eval('#accountPPID', (e) => e.title), '0xde0b6b3a7640000']);
    let untrap = await receiptTrap(A, 'null');
    let up = null;
    try {
      const relayed = A.ctx.waitForEvent('response', { predicate: (r) => r.url().endsWith('/api/mode3/relay') && r.request().method() === 'POST', timeout: 90_000 });
      const popup = await clickTx(A, page, '0.000001');
      const hash = (await (await relayed).json()).txHash; assert.match(hash ?? '', /^0x[0-9a-fA-F]{64}$/);
      await popup.waitForTimeout(1000); await popup.close();
      up = await openUser(A.ctx);
      const r1 = await waitTxRow(up, hash, (x) => x.result.includes('확인 전'), '"확인 전"');
      assert.ok(r1.link, `탐색기 링크가 없다: ${j(r1)}`);
      // 서비스에서 로그아웃 → 지갑이 그 세션을 지운다(세션 목록 정리) — 거래 항목은 남는다
      await page.bringToFront(); await page.click('#logoutBtn'); await page.waitForSelector('#loginBtn:not([hidden])');
      await up.bringToFront();
      await up.waitForFunction(() => !document.querySelector('#sessionsCard .session-box, #sessionsCard [data-rs]'), null, { timeout: 15_000 }).catch(() => {});
      await up.waitForTimeout(3000);
      assert.ok((await txRow(up, hash))?.result.includes('확인 전'), `세션이 사라진 뒤 항목이 없다: ${j(await txRow(up, hash))}`);
      await untrap(); untrap = null;
      const r2 = await waitTxRow(up, hash, (x) => !x.result.includes('확인 전'), '결과로 바뀐');
      assert.ok(r2.result.includes('성공'), j(r2));
      // /user 보내기: 영수증이 제한 시간 안에 없으면 판정은 "거래를 보냈습니다" 이고 목록에는 "확인 전" — 영수증이 나오면 결과로
      await up.close(); up = null;
      await (await freshLogin(A)).close();
      up = await openUser(A.ctx);
      untrap = await receiptTrap(A, 'null');
      const relayed2 = A.ctx.waitForEvent('response', { predicate: (r) => r.url().endsWith('/api/mode3/relay') && r.request().method() === 'POST', timeout: 90_000 });
      await userSend(up);
      const hash2 = (await (await relayed2).json()).txHash;
      const r3 = await waitTxRow(up, hash2, (x) => x.result.includes('확인 전'), '"확인 전"(/user)');
      assert.ok(r3.link, j(r3));
      await waitText(up, '#txVerdict', '거래를 보냈습니다', 90_000);
      await untrap(); untrap = null;
      const r4 = await waitTxRow(up, hash2, (x) => !x.result.includes('확인 전'), '결과로 바뀐(/user)');
      assert.ok(r4.result.includes('성공'), j(r4));
    } finally { if (untrap) await untrap(); if (up) await up.close(); }
    await page.close();
  });

  // ---- 판정 P9: 응답 없는 상대 ----
  await t('B#5 중계에 닿지 못하거나(연결 끊김) 답이 JSON 이 아니면(HTML 502) /user·서비스 출금 모두 "서비스 서버에 닿지 못했습니다" — 사유 없는 "전송 실패"·"예상치 못한 오류" 가 아니다', async () => {
    const page = await freshLogin(A);
    const up = await openUser(A.ctx);
    const RELAY = '**/api/mode3/relay';
    for (const mode of ['abort', 'html']) {
      await A.ctx.route(RELAY, (r) => (mode === 'abort' ? r.abort() : r.fulfill({ status: 502, contentType: 'text/html', body: '<html><body>502 Bad Gateway</body></html>' })));
      try {
        await up.evaluate(() => { const e = document.getElementById('txVerdict'); e.textContent = ''; e.className = ''; });
        await userSend(up);
        const v = await settled(up, '#txVerdict', 90_000); assert.ok(v.includes('서비스 서버에 닿지 못했습니다') && !/예상치 못한|요청을 끝내지 못했습니다/.test(v), `/user ${mode}: ${v}`);
        await up.waitForFunction(() => document.getElementById('txBtn').dataset.busy !== '1', null, { timeout: 10_000 });
        await page.bringToFront();
        const popup = await clickTx(A, page, '0.0001');
        const s = await settled(page, '#txVerdict', 90_000); assert.ok(s.includes('서비스 서버에 닿지 못했습니다') && !/예상치 못한|요청을 끝내지 못했습니다/.test(s), `서비스 ${mode}: ${s}`);
        if (!popup.isClosed()) await popup.waitForEvent('close', { timeout: 15_000 }).catch(() => {});
      } finally { await A.ctx.unroute(RELAY); }
    }
    await up.close(); await page.close();
  });

  await t('B#12 /user 가 설정(/user/config)을 못 읽으면 래퍼 카드에 "zkIdP 서버에 닿지 못했습니다"(다른 방식의 카드·"예상치 못한 오류" 아님); 체인 콘솔은 "설정(/user/config)을 서버에서 읽지 못했습니다"', async () => {
    const page = await A.ctx.newPage();
    await page.route('**/user/config', (r) => r.abort());
    await page.goto(`${wallet.base}/user`);
    await page.waitForSelector('#fatalCard', { state: 'visible', timeout: 15_000 });
    const v = await flat(page, '#fatalCard'); assert.ok(v.includes('zkIdP 서버에 닿지 못했습니다') && !/예상치 못한|요청을 끝내지 못했습니다/.test(v), v);
    await page.close();
    const c = await A.ctx.newPage();
    await c.route('**/user/config', (r) => r.abort());
    await c.goto(`${wallet.base}/common/console.html`);
    await waitText(c, '#statusText', '설정(/user/config)을 서버에서 읽지 못했습니다', 15_000);
    await c.close();
  });

  await t('L5 승인 창(/?authorize=1)이 설정(/user/config)을 못 읽으면 서비스 화면은 "zkIdP 서버에 닿지 못했습니다"(예상치 못한 오류가 아니다)', async () => {
    await ensureAccount(A);
    const page = await loggedOutPage(A);
    const WO = new URL(wallet.base).origin;
    const CFG = (u) => u.origin === WO && u.pathname === '/user/config';
    await A.ctx.route(CFG, (r) => r.abort());
    try {
      const popup = await clickLogin(A, page);
      const v = await settled(page, '#verdict', 60_000);
      assert.ok(v.includes('zkIdP 서버에 닿지 못했습니다') && !/예상치 못한|요청을 끝내지 못했습니다/.test(v), v);
      if (!popup.isClosed()) await popup.waitForEvent('close', { timeout: 15_000 }).catch(() => {});
    } finally { await A.ctx.unroute(CFG); }
    await page.close();
  });

  await t('B#4 새로 고침으로 "열림" 이 된 /user 는 서버의 저장값과 맞춰 보지 않았다 — 같은 패스키의 다른 기기가 더 새 값을 저장한 뒤 새로 고치면 "내 속성" 상태 줄이 "아직 맞춰 보지 않았습니다" 라고 말한다(반영됨·다음 로그인 이 아니다)', async () => {
    const SEC = 'db'.repeat(32), P1 = await newBrowserWith(SEC, 'google-user-p4'), P2 = await newBrowserWith(SEC, 'google-user-p4');
    try {
      await (await freshLogin(P1)).close();
      const u1 = await openUser(P1.ctx);
      await u1.waitForSelector('#wa_country');
      await u1.fill('#wa_birthYear', '1990'); await u1.selectOption('#wa_country', 'KR'); await u1.click('#attrSaveBtn');
      await waitText(u1, '#attrCardVerdict', '저장했습니다', 120_000);
      // 기기 2(같은 패스키, 빈 저장소): 연결하고 열어 더 새 값(JP)을 저장한다
      const u2 = await P2.ctx.newPage(); await u2.goto(`${wallet.base}/user`); await lockConnect(P2, u2);   // 같은 Google 계정 — 고르기 창이 곧바로(결정 ①)
      await u2.waitForFunction(() => document.getElementById('wa_country')?.value === 'KR', null, { timeout: 15_000 });
      await u2.fill('#wa_birthYear', '1985'); await u2.selectOption('#wa_country', 'JP'); await u2.click('#attrSaveBtn');
      await waitText(u2, '#attrCardVerdict', '저장했습니다', 120_000);
      await u2.close();
      await u1.reload();
      await u1.waitForFunction(() => document.body.dataset.wrapView === 'open', null, { timeout: 15_000 });
      await waitText(u1, '#attrState', '아직 맞춰 보지 않았습니다', 10_000);
      // 잠그고 패스키로 다시 열면 서버의 값(JP)을 맞춘다
      await u1.click('#userLockBtn'); await u1.click('#userUnlockBtn');
      await u1.waitForFunction(() => document.getElementById('wa_country')?.value === 'JP', null, { timeout: 30_000 });
      assert.ok(!(await text(u1, '#attrState')).includes('아직 맞춰 보지 않았습니다'), await text(u1, '#attrState'));
      await u1.close();
    } finally { await P1.ctx.close(); await P2.ctx.close(); }
  });

  await t('L8 새로 고친 /user 의 첫 "속성 저장": 패스키 뒤 서버 사본을 먼저 읽어, 다른 기기가 더 새 값을 저장했으면 저장하지 않고 그 값을 칸에 불러와 "다른 곳에서 저장한 더 새 값" — 다시 누르면 저장되고, 같으면 바로 저장된다', async () => {
    const SEC = 'dc'.repeat(32), P1 = await newBrowserWith(SEC, 'google-user-l8'), P2 = await newBrowserWith(SEC, 'google-user-l8');
    try {
      await (await freshLogin(P1)).close();
      const u1 = await openUser(P1.ctx);
      await u1.waitForSelector('#wa_country');
      await u1.fill('#wa_birthYear', '1990'); await u1.selectOption('#wa_country', 'KR'); await u1.click('#attrSaveBtn');
      await waitText(u1, '#attrCardVerdict', '저장했습니다', 120_000);
      const u2 = await P2.ctx.newPage(); await u2.goto(`${wallet.base}/user`); await lockConnect(P2, u2);   // 같은 Google 계정 — 고르기 창이 곧바로(결정 ①)
      await u2.waitForFunction(() => document.getElementById('wa_country')?.value === 'KR', null, { timeout: 15_000 });
      await u2.fill('#wa_birthYear', '1985'); await u2.selectOption('#wa_country', 'JP'); await u2.click('#attrSaveBtn');
      await waitText(u2, '#attrCardVerdict', '저장했습니다', 120_000);
      await u2.close();
      // 새로 고친 기기 1: 옛 값(KR)을 보고 고쳐 저장한다 → 저장하지 않고 더 새 값(JP)을 불러온다
      await u1.reload();
      await u1.waitForFunction(() => document.body.dataset.wrapView === 'open', null, { timeout: 15_000 });
      await waitText(u1, '#attrState', '아직 맞춰 보지 않았습니다', 10_000);
      await u1.waitForFunction(() => document.getElementById('wa_country')?.value === 'KR', null, { timeout: 15_000 });
      const g0 = P1.hits.get;
      await u1.fill('#wa_birthYear', '2001'); await u1.click('#attrSaveBtn');
      await waitText(u1, '#attrCardVerdict', '다른 곳에서 저장한 더 새 값이 있어 저장하지 않았습니다', 60_000);
      assert.equal(await u1.$eval('#wa_country', (e) => e.value), 'JP'); assert.equal(await u1.$eval('#wa_birthYear', (e) => e.value), '1985');
      assert.ok(!(await text(u1, '#attrState')).includes('아직 맞춰 보지 않았습니다'), await text(u1, '#attrState'));
      await u1.waitForFunction(() => document.getElementById('attrSaveBtn').dataset.busy !== '1', null, { timeout: 10_000 });
      await u1.click('#attrSaveBtn');
      await waitText(u1, '#attrCardVerdict', '저장했습니다', 120_000);
      assert.equal(P1.hits.get - g0, 1, `패스키는 첫 저장에서 한 번: ${j(P1.hits)}`);
      // 다시 새로 고침 — 사본을 읽지 못하면(zkIdP 에 닿지 못함) 저장하지 않고 닿지 못했다는 사유
      await u1.reload();
      await u1.waitForFunction(() => document.body.dataset.wrapView === 'open', null, { timeout: 15_000 });
      await u1.waitForFunction(() => document.getElementById('wa_country')?.value === 'JP', null, { timeout: 15_000 });
      const VAULT = (u) => u.pathname === '/cia/wrapper/vault';
      await P1.ctx.route(VAULT, (r) => r.abort());
      const n0 = P1.reqs.length;
      try {
        await u1.fill('#wa_birthYear', '1986'); await u1.click('#attrSaveBtn');
        const v = await settled(u1, '#attrCardVerdict', 60_000);
        assert.ok(v.includes('저장하지 못했습니다') && v.includes('닿지 못했습니다'), v);
        assert.equal(P1.reqs.slice(n0).filter((x) => VAULT(new URL(x.url)) && /"op":"(put|retire)"/.test(x.body)).length, 0, '사본을 못 읽었는데 저장을 보냈다');
      } finally { await P1.ctx.unroute(VAULT); }
      // 이번에는 서버 사본이 이 화면의 기록과 같다: 바로 저장된다
      await u1.click('#attrSaveBtn');
      await waitText(u1, '#attrCardVerdict', '저장했습니다', 120_000);
      await u1.close();
    } finally { await P1.ctx.close(); await P2.ctx.close(); }
  });

  // ---- 무반응 자리(B#6) ----
  await t('B#6 세션 없는 /user: "조건 증명 보내기"·받는 주소 칸의 엔터는 "보낼 세션이 없습니다", "출생연도를 내 값으로" 는 까닭 한 줄(체크 안 함·값 없음)', async () => {
    const X = await newBrowserWith('d6'.repeat(32));
    try {
      const up = await X.ctx.newPage();
      await up.goto(`${wallet.base}/user`); await lockConnect(X, up);
      const reset = () => up.evaluate(() => { const e = document.getElementById('txVerdict'); e.textContent = ''; e.className = ''; });
      await up.evaluate(() => document.getElementById('claimBtn').click());
      await waitText(up, '#txVerdict', '보낼 세션이 없습니다', 10_000);
      await reset();
      await up.fill('#txTo', TO); await up.focus('#txTo'); await up.keyboard.press('Enter');
      await waitText(up, '#txVerdict', '보낼 세션이 없습니다', 10_000);
      await up.evaluate(() => { document.getElementById('dk0').checked = false; document.getElementById('discExactBtn').click(); });
      await waitText(up, '#discNote0', '체크하세요', 5_000);
      await up.evaluate(() => { document.getElementById('dk0').checked = true; document.getElementById('discExactBtn').click(); });
      await waitText(up, '#discNote0', '넣어 둔 출생연도가 없습니다', 5_000);
      await up.close();
    } finally { await X.ctx.close(); }
  });
  await t('B#6 체인 콘솔에서 빈 줄로 "실행" 하면 "실행할 명령이 없습니다" 한 줄', async () => {
    const c = await A.ctx.newPage();
    await c.goto(`${wallet.base}/common/console.html`);
    await c.waitForFunction(() => window.__zkdConsole?.ready === true, null, { timeout: 30_000 });
    await c.fill('#cmd', '   '); await c.click('#runBtn');
    await waitText(c, '#log', '실행할 명령이 없습니다', 5_000);
    await c.close();
  });
  await t('B#6 잠근 /user 를 "패스키로 열기" 하면 서버 사본을 읽는 동안 "여는 중" 이 보이고, 열린 뒤에는 지워진다', async () => {
    await ensureAccount(A);
    const up = await openUser(A.ctx);
    await up.click('#userLockBtn'); await up.waitForSelector('#userLockCard', { state: 'visible', timeout: 10_000 });
    const h = await holdRoute(A, (u) => u.pathname === '/cia/wrapper/vault');
    try {
      await up.click('#userUnlockBtn');
      await waitText(up, '#userLockVerdict', '여는 중', 10_000);
      await h.release();
      await up.waitForSelector('#sessionsCard', { state: 'visible', timeout: 15_000 });
    } finally { await h.release(); }
    await up.close();
  });

  // ---- 요구 반영 점검 3차(2026-12-20) 판정 S1·S4·S2·S7: /user 의 조건 공개·폐기 뒤의 보내기 카드·"내 계정 폐기" ----
  const UNSAT = '내 속성으로 증명할 수 없습니다';   // disclosure_unsatisfiable 의 까닭(래퍼) — 빈 속성·조건 불만족을 가르지 않는 한 문장
  const relayPosts = (B, n0) => posts(B, n0, '/api/mode3/relay');
  /** /user 의 결과 칸을 비운다(다음 동작의 결과만 보려고). */
  const clearTxVerdict = (up) => up.evaluate(() => { const e = document.getElementById('txVerdict'); e.textContent = ''; e.className = ''; });
  await t('S1 /user "조건 증명 보내기": 속성이 하나도 없으면 조건을 빼고 보내지 않고 "속성 증명을 만들지 못했습니다" 한 사유 — 줄 옆에 "제외했습니다" 가 없고 거래 0건', async () => {
    const E = await newBrowserWith('d1'.repeat(32));
    try {
      await (await freshLogin(E)).close();
      const up = await openUser(E.ctx);
      await up.waitForFunction(() => (document.getElementById('txSession')?.value ?? '') !== '', null, { timeout: 15_000 });
      const n0 = E.reqs.length;
      await up.click('#claimBtn');
      const v = await settled(up, '#txVerdict', 60_000);
      assert.ok(v.includes(UNSAT), v);
      const notes = await up.evaluate(() => [document.getElementById('discNote0').textContent, document.getElementById('discNote1').textContent].join('|'));
      assert.ok(!/제외/.test(notes), `빈 속성과 조건 불만족을 나눠 말했다: ${notes}`);
      assert.equal(relayPosts(E, n0), 0, '거래를 냈다');
      await up.close();
    } finally { await E.ctx.close(); }
  });
  await t('S1 /user "트랜잭션 보내기": 범위 밖 출생연도·다른 국가를 체크하면 조건을 빼고 보내지 않고(전에는 조건 없이 성공) "속성 증명을 만들지 못했습니다" — 거래 0건; S4 허용 국가를 짐작으로 채우면 결과 칸에 한 줄', async () => {
    const F = await newBrowserWith('d2'.repeat(32));
    try {
      await (await freshLogin(F)).close();
      { const u = await openUser(F.ctx); await u.fill('#wa_birthYear', '1990'); await u.selectOption('#wa_country', 'KR'); await u.click('#attrSaveBtn'); await waitText(u, '#attrCardVerdict', '저장했습니다', 150_000); await u.close(); }
      await (await freshLogin(F)).close();   // 저장이 자격증명을 내렸다 — 새 값의 세션
      const up = await openUser(F.ctx);
      await up.waitForFunction(() => (document.getElementById('txSession')?.value ?? '') !== '', null, { timeout: 15_000 });
      // 조건 칸은 접힌 절 안에 있다 — 값은 스크립트로 넣는다(사용자가 펼쳐 넣은 것과 같은 상태)
      for (const [what, set] of [['범위 밖 출생연도', () => up.evaluate(() => { document.getElementById('dk0').checked = true; document.getElementById('discLo0').value = '2000'; document.getElementById('discHi0').value = '2005'; })],
        // 국가는 집합 조건(허용 국가)으로 건다 — "조건 증명 보내기" 가 쓰는 길. 국가 줄(dk1)의 정확한 값 조건은 스키마가 범위 조건으로 받지 않는다(predicate_type — 이 판정 밖, 보고서 걱정)
        ['허용 국가 밖', () => up.evaluate(() => { document.getElementById('setSlot').value = '1'; document.getElementById('setMembers').value = 'JP,US'; })]]) {
        await up.evaluate(() => { for (const id of ['dk0', 'dk1']) document.getElementById(id).checked = false; document.getElementById('setSlot').value = ''; });
        await set(); await clearTxVerdict(up);
        const n0 = F.reqs.length;
        await userSend(up);
        const v = await settled(up, '#txVerdict', 60_000);
        assert.ok(v.includes(UNSAT), `${what}: ${v}`);
        assert.equal(relayPosts(F, n0), 0, `${what}: 거래를 냈다`);
        const notes = await up.evaluate(() => [document.getElementById('discNote0').textContent, document.getElementById('discNote1').textContent].join('|'));
        assert.ok(!/제외/.test(notes), `${what}: ${notes}`);
        await up.waitForFunction(() => document.getElementById('txBtn').dataset.busy !== '1', null, { timeout: 10_000 });
      }
      // S4: 서비스의 허용 국가를 모르고 허용 원소 칸이 비어 있으면 내 국가로 채우고 보내지 않는다 — 그 사실과 할 일을 결과 칸에 한 줄.
      // 이 서비스는 로그인 때 허용 국가를 준다 — 저장된 세션 기록의 정책만 지워 "모르는" 세션을 만든다(옛 기록·정책 없는 서비스와 같다)
      await up.evaluate(() => new Promise((ok, no) => { const o = indexedDB.open('mode3-user', 1); o.onerror = () => no(o.error); o.onsuccess = () => { const st = o.result.transaction('kv', 'readwrite').objectStore('kv'); const g = st.get('sessions'); g.onsuccess = () => { const v = g.result ?? {}; for (const x of Object.values(v)) x.policy = null; st.put(v, 'sessions').onsuccess = () => ok(); }; g.onerror = () => no(g.error); }; }));
      await up.waitForTimeout(3000);   // 2초 주기 새로고침이 세션 목록을 다시 읽는다
      await up.evaluate(() => { for (const id of ['dk0', 'dk1']) document.getElementById(id).checked = false; document.getElementById('setMembers').value = ''; });
      await clearTxVerdict(up);
      const n1 = F.reqs.length;
      await up.click('#claimBtn');
      await waitText(up, '#txVerdict', '허용 국가', 10_000);
      const g = await flat(up, '#txVerdict'), filled = await up.$eval('#setMembers', (e) => e.value);
      assert.ok(filled && g.includes(filled) && /허용 국가/.test(g), `${filled}: ${g}`);
      await up.waitForTimeout(1000);
      assert.equal(relayPosts(F, n1), 0, '짐작으로 채운 조건을 보냈다');
      await up.close();
    } finally { await F.ctx.close(); }
  });
  await t('S7 /user "내 계정 폐기" 는 등록이 없는 브라우저에서도 보이고, 누르면 Google 로 떠나지 않고 "폐기할 계정의 등록이 없습니다" 한 사유', async () => {
    const X = await newBrowserWith('d3'.repeat(32));
    try {
      const up = await X.ctx.newPage();
      await up.goto(`${wallet.base}/user`); await lockConnect(X, up);
      await up.waitForFunction(() => document.getElementById('wrapRevokeAccountBtn')?.checkVisibility() === true, null, { timeout: 15_000 });
      const u0 = up.url(), n0 = X.reqs.length;
      await up.click('#wrapRevokeAccountBtn');
      await waitText(up, '#storageVerdict', '폐기할 계정의 등록이 없습니다', 10_000);
      await up.waitForTimeout(500);
      assert.equal(up.url(), u0, 'Google 로 떠났다');
      assert.equal(X.reqs.slice(n0).filter((r) => r.method === 'POST' && /\/cia\//.test(r.url)).length, 0, 'zkIdP 에 요청을 보냈다');
      await up.close();
    } finally { await X.ctx.close(); }
  });
  await t('S2·S7 관리자가 폐기한 계정: 다음 로그인이 "폐기된 계정" 으로 거절된 뒤에도 /user 의 "트랜잭션 보내기" 카드가 보이고, 남은 세션으로 보내면 사유 문장이나 체인의 거절로 끝난다; "내 계정 폐기" 도 보이고 누르면 "이미 폐기된 계정입니다"', async () => {
    const V = await newBrowserWith('d4'.repeat(32), 'google-user-s2');
    try {
      await (await freshLogin(V)).close();
      const rv = await stack.cia.adminPost('/cia/revoke', { scope: 'account', uid: uidOf(google.provider, V.sub) });
      assert.equal(rv.status, 200, `시험 전제: 관리자 폐기 ${j(rv.body)}`);
      // 다음 로그인 — 서비스에서 로그아웃하지 않는다(로그아웃하면 서비스가 그 세션을 지우고 지갑도 따라 지운다): 이 브라우저의 서비스 저장값·쿠키만 지워 로그인 버튼이 보이게 한다
      { const page = await openPage(V.ctx);
        await page.evaluate(() => localStorage.removeItem('mode3.rp.session'));
        for (const c of await V.ctx.cookies(rp.base)) if (c.name.endsWith('.sid') && !c.name.startsWith('cia')) await V.ctx.clearCookies({ name: c.name });
        await page.reload(); await page.waitForSelector('#loginBtn:not([hidden])', { timeout: 15_000 });
        await clickLogin(V, page); const v = await settled(page, '#verdict', 120_000); assert.ok(v.includes('폐기된 계정'), `시험 전제: ${v}`); await page.close(); }
      const up = await openUser(V.ctx);
      await up.waitForFunction(() => document.getElementById('accountRevokedCard')?.checkVisibility() === true, null, { timeout: 15_000 });
      assert.equal(await up.$eval('#txCard', (e) => e.checkVisibility()), true, '폐기된 계정이라 보내기 카드를 숨겼다');
      await clearTxVerdict(up);
      await userSend(up);
      const v = await settled(up, '#txVerdict', 180_000);
      assert.ok(!(await up.$eval('#txVerdict', (e) => e.classList.contains('ok'))), `폐기된 계정의 세션 거래가 성공으로 보인다: ${v}`);
      assert.ok(!/예상치 못한|요청을 끝내지 못했습니다/.test(v), v);
      await up.waitForFunction(() => document.getElementById('txBtn').dataset.busy !== '1', null, { timeout: 10_000 });
      assert.equal(await up.$eval('#wrapRevokeAccountBtn', (e) => e.checkVisibility()), true, '폐기된 계정이라 "내 계정 폐기" 를 숨겼다');
      const u0 = up.url();
      await up.click('#wrapRevokeAccountBtn');
      await waitText(up, '#storageVerdict', '이미 폐기된 계정입니다', 10_000);
      await up.waitForTimeout(500);
      assert.equal(up.url(), u0, 'Google 로 떠났다');
      await up.close();
    } finally { await V.ctx.close(); }
  });
  // ---- 판정 S5: 같은 버튼만 되풀이되는 승인 창 화면 — 두 번째 취소부터 "그만두기" ----
  /** 이 브라우저의 패스키 창(kind 'create' 또는 'get')이 늘 취소된다. */
  const alwaysCancel = (B, kind) => B.ctx.addInitScript((k) => {
    const c = navigator.credentials;
    c[k] = () => Promise.reject(new DOMException('cancelled (test)', 'NotAllowedError'));
  }, kind);
  /** 승인 창에서 "다시" 버튼을 한 번 누르고 둘째 취소 뒤 "그만두기" 가 나오는지 본 뒤 누른다 — 서비스 화면이 판정으로 끝나는지. */
  async function stopAfterSecondCancel(popup, page, retrySel) {
    await popup.waitForSelector(retrySel, { timeout: 60_000 });
    assert.equal(await popup.$('#authWrapStopBtn'), null, '첫 취소에 그만두기가 벌써 있다');
    await popup.click(retrySel);
    await popup.waitForSelector('#authWrapStopBtn', { timeout: 30_000 });
    await popup.click('#authWrapStopBtn');
    const v = await settled(page, '#verdict', 30_000); assert.ok(!v.includes('로그인 성공'), v);
  }
  await t('S5 계정을 만드는 길: 패스키 만들기가 거듭 취소되면 두 번째 취소부터 "그만두기" — 누르면 서비스 화면이 판정으로 끝난다', async () => {
    const N = await newBrowserWith('d5'.repeat(32));
    try {
      await alwaysCancel(N, 'create');
      const page = await loggedOutPage(N);
      const popup = await clickLogin(N, page);
      await stopAfterSecondCancel(popup, page, '#authWrapPasskeyBtn');
      await page.close();
    } finally { await N.ctx.close(); }
  });
  await t('S5 zkLogin 방식: 패스키 확인이 거듭 취소되면 두 번째 취소부터 "그만두기" — 누르면 서비스 화면이 판정으로 끝난다', async () => {
    const Z = await newBrowserWith('d9'.repeat(32));
    try {
      await (await freshLogin(Z)).close();
      await Z.ctx.addInitScript((origin) => {
        if (location.origin !== origin) return;
        let deny = false; try { deny = localStorage.getItem('test.denyGet') === '1'; } catch { deny = false; }
        if (deny) Object.defineProperty(navigator.credentials, 'get', { configurable: true, value: () => Promise.reject(new DOMException('cancelled (test)', 'NotAllowedError')) });
      }, new URL(wallet.base).origin);
      const w = await Z.ctx.newPage(); await w.goto(`${wallet.base}/user`); await w.evaluate(() => localStorage.setItem('test.denyGet', '1')); await w.close();
      const page = await loggedOutPage(Z);
      asUser(Z);
      await page.click('#loginBtn'); await page.waitForSelector('#loginModal:not([hidden])', { timeout: 15_000 });
      const [popup] = await Promise.all([Z.ctx.waitForEvent('page'), page.click('#zklBtn')]);
      await stopAfterSecondCancel(popup, page, '#authWrapRetryBtn');
      await page.close();
    } finally { await Z.ctx.close(); }
  });
  await t('S5 복구 화면: 복구가 거듭 실패하면(틀린 복구 코드) 두 번째부터 "그만두기" — 누르면 서비스 화면이 판정으로 끝난다', async () => {
    const P = await newBrowserWith('e4'.repeat(32), 'google-user-s5r'), Q = await newBrowserWith('e5'.repeat(32), 'google-user-s5r');
    try {
      await (await freshLogin(P)).close();
      const u = await openUser(P.ctx);
      asUser(P);
      await u.$eval('#backupCodeBtn', (b) => b.click());
      await u.waitForSelector('#authBackupCode', { timeout: 60_000 });
      const code = (await text(u, '#authBackupCode')).trim();
      await u.click('#authBackupCodeWrittenBtn'); await u.waitForSelector('#authBackupCodeInput', { timeout: 10_000 });
      await u.fill('#authBackupCodeInput', code); await u.click('#authBackupCodeSaveBtn');
      await waitText(u, '#backupVerdict', '백업을 더했습니다', 60_000);
      await u.close();
      const wrong = newRecoveryCode();   // 형식·검사 글자는 맞지만 이 계정의 봉투를 열지 못하는 코드(envelope_open_failed — 다시 할 수 있는 실패)
      const page = await loggedOutPage(Q);
      const popup = await clickLogin(Q, page);
      await popup.waitForSelector('#authRecoverList button[data-kind="code"]', { timeout: 120_000 });
      await popup.click('#authRecoverList button[data-kind="code"]');
      await popup.waitForSelector('#authRecoverCode', { state: 'visible', timeout: 10_000 });
      await popup.fill('#authRecoverCode', wrong); await popup.click('#authRecoverCodeBtn');
      await popupSays(popup, '맞지 않습니다', 60_000);
      assert.equal(await popup.$('#authWrapStopBtn'), null, '첫 실패에 그만두기가 벌써 있다');
      await popup.fill('#authRecoverCode', wrong); await popup.click('#authRecoverCodeBtn');
      await popup.waitForSelector('#authWrapStopBtn', { timeout: 60_000 });
      await popup.click('#authWrapStopBtn');
      const v = await settled(page, '#verdict', 30_000); assert.ok(!v.includes('로그인 성공'), v);
      await page.close();
    } finally { await P.ctx.close(); await Q.ctx.close(); }
  });

  // ---- 판정 S23(먼저 확인 — 확인 결과는 보고서): 폐기된 계정의 Google 계정으로 그 패스키가 없는 브라우저에서 로그인 — 걸음 순서는 그대로(고르기 창이 먼저), 닫히면 계정 폐기 문장 ----
  await t('S23 폐기된 계정 + 그 패스키가 없는 브라우저: 고르기 창이 닫히면 "패스키 다시 확인" 을 되풀이하지 않고 서비스 화면이 "폐기된 계정입니다" 로 끝난다', async () => {
    const P = await newBrowserWith('e6'.repeat(32), 'google-user-s23'), Q = await newBrowserWith('e7'.repeat(32), 'google-user-s23');
    try {
      await (await freshLogin(P)).close();
      const rv = await stack.cia.adminPost('/cia/revoke', { scope: 'account', uid: uidOf(google.provider, P.sub) });
      assert.equal(rv.status, 200, `시험 전제: 관리자 폐기 ${j(rv.body)}`);
      await alwaysCancel(Q, 'get');
      const page = await loggedOutPage(Q);
      await clickLogin(Q, page);
      const v = await settled(page, '#verdict', 60_000);
      assert.ok(v.includes('폐기된 계정'), v);
      assert.equal(Q.hits.create, 0, `패스키를 만들었다: ${j(Q.hits)}`);
      await page.close();
    } finally { await P.ctx.close(); await Q.ctx.close(); }
  });

  // ---- L10(2026-12-19 남긴 것 5부): /user "트랜잭션 보내기" 의 중계가 답하지 않으면 상한(60초) 뒤 "보냈을 수 있습니다" — 시계는 Playwright 의 가짜 시계로 당긴다(이 사례만의 브라우저) ----
  await t('L10 /user "트랜잭션 보내기": 연결은 받고 답하지 않는 중계는 상한(60초) 뒤 "거래를 보냈을 수 있습니다 — 결과를 확인하지 못했습니다" + 닿지 못했다는 사유 — "전송 실패" 가 아니고 버튼이 풀린다', async () => {
    const C = await newBrowserWith('c8'.repeat(32));
    await C.ctx.clock.install();
    const page = await freshLogin(C);
    const up = await openUser(C.ctx);
    let seen = null; const came = new Promise((r) => { seen = r; }); const held = [];
    const RELAY = '**/api/mode3/relay', handler = (r) => { if (r.request().method() !== 'POST') return r.continue(); held.push(r); seen(); };
    await C.ctx.route(RELAY, handler);
    try {
      await userSend(up); await came;
      await up.clock.fastForward(65_000);
      await waitText(up, '#txVerdict', '거래를 보냈을 수 있습니다', 10_000);
      const v = await flat(up, '#txVerdict'); assert.ok(v.includes('서비스 서버에 닿지 못했습니다') && !NOT_SENT_WORDS.test(v), v);
      await up.waitForFunction(() => document.getElementById('txBtn').dataset.busy !== '1', null, { timeout: 10_000 });
    } finally { await C.ctx.unroute(RELAY, handler); for (const r of held) await r.abort().catch(() => {}); }
    await up.close(); await page.close(); await C.ctx.close();
  });

  // ---- L14·L15(2026-12-19 남긴 것 6부): 5부가 남긴 "멈춤" 자리 — /user 의 코어 요청(zkIdP)과 승인 창의 중계 요청. 시계는 L10 처럼 가짜 시계(이 사례만의 브라우저) ----
  /** 그 경로의 POST 를 붙잡아 둔다(연결은 받고 답하지 않는 서버). came: 처음 붙잡은 때, drop: 끊고 가로채기를 푼다. */
  async function holdPost(B, pattern) {
    let seen = null; const came = new Promise((r) => { seen = r; }); const held = [];
    const handler = (r) => { if (r.request().method() !== 'POST') return r.continue(); held.push(r); seen(); };
    await B.ctx.route(pattern, handler);
    return { came, drop: async () => { await B.ctx.unroute(pattern, handler); for (const r of held) await r.abort().catch(() => {}); } };
  }
  await t('L14 /user "내 계정 폐기": 연결은 받고 답하지 않는 zkIdP 는 상한(90초) 뒤 "처리됐는지 확인하지 못했습니다" + zkIdP 서버가 제한 시간 안에 답하지 않았다는 사유 — "폐기하지 못했습니다"·"세션을 만들지 않았습니다" 가 아니다', async () => {
    const E = await newBrowserWith('c9'.repeat(32));
    await E.ctx.clock.install();
    await (await freshLogin(E)).close();
    const up = await openUser(E.ctx);
    const h = await holdPost(E, '**/cia/account/self_revoke');
    try {
      asUser(E);
      await up.click('#wrapRevokeAccountBtn'); await h.came;
      await up.clock.fastForward(95_000);
      await up.waitForURL((u) => u.pathname === '/user' && !u.search.includes('authorize'), { timeout: 30_000 });
      await waitText(up, '#storageVerdict', '처리됐는지 확인하지 못했습니다', 30_000);
      const v = await flat(up, '#storageVerdict');
      assert.ok(v.includes('제한 시간 안에 답하지 않았습니다') && !/폐기하지 못했습니다|세션을 만들지 않았습니다|예상치 못한|요청을 끝내지 못했습니다/.test(v), v);
    } finally { await h.drop(); }
    await up.close(); await E.ctx.close();
  });
  await t('L15 서비스 출금: 승인 창의 중계 요청에 답이 없으면 상한(60초) 뒤 서비스 화면은 "거래를 보냈을 수 있습니다 — 결과를 확인하지 못했습니다" + 서비스 서버에 닿지 못했다는 사유 — "전송 실패" 가 아니고 잔액을 다시 읽는다', async () => {
    const F = await newBrowserWith('ca'.repeat(32));
    await F.ctx.clock.install();
    const page = await freshLogin(F);
    const h = await holdPost(F, '**/api/mode3/relay');
    try {
      await clickTx(F, page, '0.0001'); await h.came;
      const n0 = F.reqs.length;
      await page.clock.fastForward(65_000);
      await waitText(page, '#txVerdict', '거래를 보냈을 수 있습니다', 20_000);
      const v = await flat(page, '#txVerdict'); assert.ok(v.includes('서비스 서버에 닿지 못했습니다') && !NOT_SENT_WORDS.test(v), v);
      for (let i = 0; i < 40 && posts(F, n0, '/api/mode3/ledger') === 0; i++) await page.waitForTimeout(250);
      assert.ok(posts(F, n0, '/api/mode3/ledger') > 0, '잔액을 다시 읽지 않았다');
      assert.equal(await page.$eval('#txBtn', (b) => b.dataset.tourBusy ?? null), null, '출금 버튼이 풀리지 않았다');
    } finally { await h.drop(); }
    await page.close(); await F.ctx.close();
  });

  // ---- L19(2026-12-19 — 6부가 "같은 wrapperPost(moving)·showWrapResult 를 지난다" 로 갈음한 자리): /user 의 로그인 계정 더하기(begin·finish)·떼기 ----
  // (백업 봉투 카드는 지금 화면에 보이지 않는다 — 2026-11-25 결정. 화면에서 누를 수 없어 보지 않는다)
  await t('L19 /user 로그인 계정 더하기(begin·finish)·떼기: 연결은 받고 답하지 않는 zkIdP 는 상한(20초) 뒤 "처리됐는지 확인하지 못했습니다" + zkIdP 서버가 제한 시간 안에 답하지 않았다는 사유 — "더하지 못했습니다"·"떼지 못했습니다" 가 아니고 버튼을 다시 쓸 수 있다', async () => {
    const G = await newBrowserWith('cb'.repeat(32));
    await G.ctx.clock.install();
    await (await freshLogin(G)).close();
    const up = await openUser(G.ctx);
    const toUser = () => up.waitForURL((u) => u.origin === new URL(wallet.base).origin && u.pathname === '/user' && !u.search.includes('authorize'), { timeout: 60_000 });
    const second = `${G.sub}-2`, pick = () => google.setNextPick({ sub: second, claims: { email: `${second}@example.com`, email_verified: true } });
    /** /cia/wrapper/link 가운데 그 op 의 POST 만 붙잡는다. */
    const holdLink = async (op) => {
      let seen = null; const came = new Promise((r) => { seen = r; }); const held = [];
      const handler = (r) => { const q = r.request(); if (q.method() !== 'POST' || !(q.postData() ?? '').includes(`"op":"${op}"`)) return r.continue(); held.push(r); seen(); };
      await G.ctx.route('**/cia/wrapper/link', handler);
      return { came, drop: async () => { await G.ctx.unroute('**/cia/wrapper/link', handler); for (const r of held) await r.abort().catch(() => {}); } };
    };
    const bad = [];
    const spot = async (name, op, press) => {
      const h = await holdLink(op);
      try {
        await press(); await h.came;
        await up.clock.fastForward(25_000);
        await toUser();
        await waitText(up, '#loginsVerdict', '처리됐는지 확인하지 못했습니다', 30_000).catch((e) => bad.push(`${name}: ${e.message}`));
        const v = await flat(up, '#loginsVerdict');
        if (!v.includes('제한 시간 안에 답하지 않았습니다') || /더하지 못했습니다|떼지 못했습니다|예상치 못한|요청을 끝내지 못했습니다/.test(v)) bad.push(`${name}: ${v.slice(0, 200)}`);
        if ((await up.$eval('#loginsAddBtn', (b) => b.dataset.busy ?? null)) !== null) bad.push(`${name}: 더하기 버튼이 풀리지 않았다`);
      } finally { await h.drop(); }
    };
    await up.waitForFunction(() => !document.getElementById('loginsCard').hidden, null, { timeout: 15_000 });
    await spot('더하기 begin', 'begin', async () => { asUser(G); pick(); await up.click('#loginsAddBtn'); });
    await spot('더하기 finish', 'finish', async () => { asUser(G); pick(); await up.click('#loginsAddBtn'); });
    // 떼기를 보려면 더한 계정이 있어야 한다 — 막지 않고 한 번 더한다
    asUser(G); pick(); await up.click('#loginsAddBtn'); await toUser();
    await waitText(up, '#loginsVerdict', 'Google 계정을 더했습니다', 30_000);
    await up.waitForFunction(() => document.querySelectorAll('#loginsList li button').length === 1, null, { timeout: 15_000 });
    await spot('떼기', 'remove', async () => { asUser(G); await up.$eval('#loginsList li:nth-child(2) button', (b) => b.click()); });
    assert.deepEqual(bad, []);
    await up.close(); await G.ctx.close();
  });

  // ---- L20(2026-12-19 — 4부 L1 은 메모리 kv 로만 봤다): 실제 IndexedDB 의 두 탭 경쟁. 같은 브라우저 컨텍스트(같은 오리진)의 두 페이지가 실제 kv_idb.js 의 update 를
  // 동시에 여러 번 불러 같은 칸에 서로 다른 항목을 더한다 — 모든 변경이 남아야 한다. 시험 전용 DB 이름을 써서 이 브라우저의 지갑 저장소(mode3-user)는 건드리지 않는다 ----
  await t('L20 실제 IndexedDB 의 두 탭 경쟁: 두 페이지가 kv_idb 의 update 를 동시에 60번씩 불러도 120개 항목이 모두 남는다', async () => {
    const fs = await import('node:fs');
    const src = fs.readFileSync(new URL('../mode3/user/core/kv_idb.js', import.meta.url), 'utf8').replace(/^export /gm, '');
    const ctx = await browser.newContext();
    try {
      const pages = [await ctx.newPage(), await ctx.newPage()];
      for (const p of pages) { await p.goto(`${wallet.base}/user/config`); await p.evaluate(`(() => { ${src}\n window.__openIdbKv = openIdbKv; })()`); }
      const DB = 'mode3-l20-test', N = 60;
      await pages[0].evaluate(async (db) => { const kv = await window.__openIdbKv(db); await kv.set('n', {}); }, DB);
      const run = (p, tab) => p.evaluate(async ([db, tab2, n]) => {
        const kv = await window.__openIdbKv(db);
        await Promise.all(Array.from({ length: n }, (_, i) => kv.update('n', (cur) => ({ ...(cur ?? {}), [`${tab2}-${i}`]: true }))));
        return Object.keys(await kv.get('n')).length;
      }, [DB, tab, N]);
      await Promise.all([run(pages[0], 'a'), run(pages[1], 'b')]);
      const keys = await pages[1].evaluate(async (db) => Object.keys(await (await window.__openIdbKv(db)).get('n')).sort(), DB);
      const want = ['a', 'b'].flatMap((tab) => Array.from({ length: N }, (_, i) => `${tab}-${i}`)).sort();
      assert.deepEqual(keys, want, `사라진 변경 ${want.length - keys.length}개: ${want.filter((k) => !keys.includes(k)).slice(0, 10).join(',')}`);
      // 같은 장치로 get → set(트랜잭션 둘)을 하면 경쟁이 실제로 생기는지 — 위 결과가 우연이 아님을 보이는 대조(단언하지 않는다, 로그만)
      await pages[0].evaluate(async (db) => { await (await window.__openIdbKv(db)).set('m', {}); }, DB);
      const naive = (p, tab) => p.evaluate(async ([db, tab2, n]) => { const kv = await window.__openIdbKv(db); await Promise.all(Array.from({ length: n }, async (_, i) => { const cur = await kv.get('m'); await kv.set('m', { ...(cur ?? {}), [`${tab2}-${i}`]: true }); })); }, [DB, tab, N]);
      await Promise.all([naive(pages[0], 'a'), naive(pages[1], 'b')]);
      const kept = await pages[1].evaluate(async (db) => Object.keys(await (await window.__openIdbKv(db)).get('m')).length, DB);
      console.log(`    (대조: get → set 으로 같은 일을 하면 ${2 * N}개 가운데 ${kept}개만 남았다)`);
    } finally { await ctx.close(); }
  });

  // ---- 2026-12-21 사용자 결정 ①(T1): /user 잠금 카드는 패스키를 만들지 고를지 묻지 않는다 — 버튼 하나, Google 로 계정을 확인하고 zkIdP 에 계정이 있는지 물어 정한다 ----
  const googleTrips = (B, n0 = 0) => B.reqs.slice(n0).filter((r) => r.url.startsWith(google.authorizeUrl)).length;
  /** 이 탭(지갑 오리진의 sessionStorage)에서 패스키 고르기(get)의 처음 n 번을 취소로 만든다 — 페이지가 바뀌어도(Google 왕복) 센다. */
  const denyGets = (n) => `(() => { const c = navigator.credentials; if (!c || c.__deny) return; const og = c.get.bind(c); c.__deny = true; c.get = async (o) => { let left = ${n}; try { left = Number(sessionStorage.getItem('__denyGets') ?? '${n}'); } catch { /* */ } if (left > 0) { try { sessionStorage.setItem('__denyGets', String(left - 1)); } catch { /* */ } throw new DOMException('cancelled (test)', 'NotAllowedError'); } return og(o); }; })()`;
  const lockButtons = (up) => up.evaluate(() => [...document.querySelectorAll('#userLockCard button')].filter((b) => b.checkVisibility()).map((b) => b.id));
  const denyCreates = (n) => `(() => { const c = navigator.credentials; if (!c || c.__denyC) return; const oc = c.create.bind(c); c.__denyC = true; c.create = async (o) => { let left = ${n}; try { left = Number(sessionStorage.getItem('__denyCreates') ?? '${n}'); } catch { /* */ } if (left > 0) { try { sessionStorage.setItem('__denyCreates', String(left - 1)); } catch { /* */ } throw new DOMException('cancelled (test)', 'NotAllowedError'); } return oc(o); }; })()`;
  const whoRow = (up) => up.evaluate(() => { const r = document.getElementById('lockPkWhoRow'); return r && r.checkVisibility() ? { who: document.getElementById('lockPkWho').textContent.trim(), other: document.getElementById('lockPkOtherGoogle')?.textContent.trim() ?? null, otherTag: document.getElementById('lockPkOtherGoogle')?.tagName ?? null } : null; });
  // 2026-12-21(T1 보완 — 조정자 지시: 걸음 최소 + 승인 창과 같게): 계정이 없는 Google 계정도 돌아오자마자 곧바로 만든다(버튼을 한 번 더 누르지 않는다)
  await t('T1 계정이 없는 Google 계정: 잠금 카드의 버튼은 하나 → Google → 곧바로 패스키를 만들어 열린다(더 누를 것 없음, 만들기 한 번); 다시 잠그고 "패스키로 열기" 는 Google 에 가지 않는다', async () => {
    const B = await newBrowserWith('e7'.repeat(32), 'google-user-t1a');
    try {
      const up = await B.ctx.newPage(); await up.goto(`${wallet.base}/user`); await up.waitForSelector('#userNoPk', { state: 'visible', timeout: 15_000 });
      assert.deepEqual(await lockButtons(up), ['lockPkBtn'], '잠금 카드에 만들기·고르기 버튼 쌍이 있다');
      assert.equal((await text(up, '#lockPkBtn')).trim(), 'Google 로 확인하고 패스키 연결');
      assert.equal(await up.$('#lockPkNewBtn'), null); assert.equal(await up.$('#lockPkExistingBtn'), null);
      assert.equal(await whoRow(up), null, '확인하기 전인데 Google 계정 줄이 있다');
      const card = await flat(up, '#userLockCard'); assert.ok(!/이미 있는 패스키 쓰기|다른 패스키를 고르거나 새로 만드세요|"패스키 만들기" 를 눌러/.test(card), card);
      asUser(B); await up.click('#lockPkBtn');
      await until(up, () => document.getElementById('sessionsCard')?.checkVisibility() === true, 60_000, '열림(누를 것 없이)');
      assert.deepEqual(B.hits, { create: 1, get: 0 }, j(B.hits)); assert.equal(googleTrips(B), 1);
      assert.equal(await up.evaluate(() => sessionStorage.getItem('mode3_user_pk_account')), null, '연결한 뒤에도 계정 유무의 답이 남았다');
      await up.click('#userLockBtn'); await up.waitForSelector('#userUnlockBtn', { state: 'visible', timeout: 5_000 });
      await up.click('#userUnlockBtn'); await up.waitForSelector('#sessionsCard', { state: 'visible', timeout: 15_000 });
      assert.equal(googleTrips(B), 1, '패스키 연결이 있는 브라우저가 Google 에 갔다');
      await up.close();
    } finally { await B.ctx.close(); }
  });
  await t('T1 보완: 곧바로 연 만드는 창을 닫으면 잠금 카드에 사유·"패스키 만들기"·확인된 Google 계정과 "다른 계정으로"(링크) — 다시 누르면 Google 없이 만든다', async () => {
    const B = await newBrowserWith('eb'.repeat(32), 'google-user-t1c');
    try {
      await B.ctx.addInitScript({ content: denyCreates(1) });
      const up = await B.ctx.newPage(); await up.goto(`${wallet.base}/user`); await up.waitForSelector('#userNoPk', { state: 'visible', timeout: 15_000 });
      asUser(B); await up.click('#lockPkBtn');
      await until(up, () => location.pathname === '/user' && document.getElementById('userLockVerdict')?.classList.contains('bad'), 60_000, '만들기 취소의 사유');
      await up.waitForSelector('#userNoPk', { state: 'visible', timeout: 15_000 });
      const v = await flat(up, '#userLockVerdict'); assert.ok(v.includes('패스키 확인을 취소했습니다'), v);
      assert.equal((await text(up, '#lockPkBtn')).trim(), '패스키 만들기'); assert.deepEqual(await lockButtons(up), ['lockPkBtn']);
      assert.deepEqual(await whoRow(up), { who: `Google 이 확인한 계정: ${B.sub}@example.com ·`, other: '다른 계정으로', otherTag: 'A' });
      assert.equal(JSON.stringify(await up.evaluate(() => sessionStorage.getItem('mode3_user_pk_account'))).includes('eyJ'), false, '토큰을 남겼다');
      assert.deepEqual(B.hits, { create: 0, get: 0 }); assert.equal(googleTrips(B), 1);
      await up.click('#lockPkBtn'); await up.waitForSelector('#sessionsCard', { state: 'visible', timeout: 30_000 });
      assert.equal(googleTrips(B), 1, '다시 누른 만들기가 Google 을 또 다녀왔다'); assert.deepEqual(B.hits, { create: 1, get: 0 }, j(B.hits));
      await up.close();
    } finally { await B.ctx.close(); }
  });
  await t('T1 계정이 있는 Google 계정: 버튼 → Google → 고르기 창이 곧바로(누를 것 없이) → 열린다(만들기 0); 창을 닫으면 사유가 잠금 카드에, 버튼은 "이 계정의 패스키 고르기" — 다시 누르면 Google 을 또 다녀오지 않고 고른다', async () => {
    await ensureAccount(A);
    const B = await newBrowserWith('c5'.repeat(32), A.sub);
    try {
      const up = await B.ctx.newPage(); await up.goto(`${wallet.base}/user`); await up.waitForSelector('#userNoPk', { state: 'visible', timeout: 15_000 });
      asUser(B); await up.click('#lockPkBtn');
      await up.waitForSelector('#sessionsCard', { state: 'visible', timeout: 60_000 }).catch(() => {});
      await until(up, () => document.getElementById('sessionsCard')?.checkVisibility() === true, 30_000, '열림');
      assert.deepEqual(B.hits, { create: 0, get: 1 }, j(B.hits)); assert.equal(googleTrips(B), 1);
      await up.close();
    } finally { await B.ctx.close(); }
    const C = await newBrowserWith('c5'.repeat(32), A.sub);
    try {
      await C.ctx.addInitScript({ content: denyGets(1) });
      const up = await C.ctx.newPage(); await up.goto(`${wallet.base}/user`); await up.waitForSelector('#userNoPk', { state: 'visible', timeout: 15_000 });
      asUser(C); await up.click('#lockPkBtn');
      await until(up, () => location.pathname === '/user' && document.getElementById('userLockVerdict')?.classList.contains('bad'), 60_000, '취소 사유');
      const v = await flat(up, '#userLockVerdict'); assert.ok(v.includes('패스키 확인을 취소했습니다'), v);
      await up.waitForSelector('#userNoPk', { state: 'visible', timeout: 15_000 });
      assert.equal((await text(up, '#lockPkBtn')).trim(), '이 계정의 패스키 고르기'); assert.deepEqual(await lockButtons(up), ['lockPkBtn']);
      assert.equal(googleTrips(C), 1);
      await up.click('#lockPkBtn'); await up.waitForSelector('#sessionsCard', { state: 'visible', timeout: 30_000 });
      assert.equal(googleTrips(C), 1, '다시 누른 고르기가 Google 을 또 다녀왔다'); assert.equal(C.hits.create, 0, j(C.hits));
      await up.close();
    } finally { await C.ctx.close(); }
  });
  await t('T1 보완: 고르기 창을 닫은 뒤 "다른 계정으로" → 남은 답을 지우고 Google 의 계정 고르기 화면(select_account) → 그 계정(계정 없음)으로 곧바로 만들어 열린다', async () => {
    await ensureAccount(A);
    const C = await newBrowserWith('c5'.repeat(32), A.sub);
    try {
      await C.ctx.addInitScript({ content: denyGets(1) });
      const auth = []; C.ctx.on('request', (r) => { try { if (r.url().startsWith(google.authorizeUrl)) auth.push(new URL(r.url()).searchParams.get('prompt')); } catch { /* */ } });
      const up = await C.ctx.newPage(); await up.goto(`${wallet.base}/user`); await up.waitForSelector('#userNoPk', { state: 'visible', timeout: 15_000 });
      asUser(C); await up.click('#lockPkBtn');
      await until(up, () => location.pathname === '/user' && document.getElementById('userLockVerdict')?.classList.contains('bad'), 60_000, '고르기 취소의 사유');
      await up.waitForSelector('#lockPkWhoRow', { state: 'visible', timeout: 15_000 });
      assert.deepEqual(await whoRow(up), { who: `Google 이 확인한 계정: ${A.sub}@example.com ·`, other: '다른 계정으로', otherTag: 'A' });
      google.setNextPick({ sub: 'google-user-t1o', claims: { email: 'google-user-t1o@example.com', email_verified: true } });
      await up.click('#lockPkOtherGoogle');
      await until(up, () => document.getElementById('sessionsCard')?.checkVisibility() === true, 60_000, '다른 계정으로 열림');
      assert.deepEqual(auth, [null, 'select_account'], `Google 인가 요청의 prompt: ${j(auth)}`);
      assert.deepEqual(C.hits, { create: 1, get: 0 }, `다른 계정(계정 없음)이라 만들었어야 한다: ${j(C.hits)}`);
      await up.close();
    } finally { await C.ctx.close(); }
  });
  await t('T1 폐기된 계정: 고르기 창이 먼저 뜨고 닫히면 "폐기된 계정입니다" — 승인 창의 S23 과 같은 규칙', async () => {
    const V = await newBrowserWith('e8'.repeat(32), 'google-user-t1d');
    try {
      await (await freshLogin(V)).close();
      const rv = await stack.cia.adminPost('/cia/revoke', { scope: 'account', uid: uidOf(google.provider, V.sub) }); assert.equal(rv.status, 200, j(rv.body));
      const W = await newBrowserWith('e8'.repeat(32), 'google-user-t1d');
      try {
        await W.ctx.addInitScript({ content: denyGets(1) });
        const up = await W.ctx.newPage(); await up.goto(`${wallet.base}/user`); await up.waitForSelector('#userNoPk', { state: 'visible', timeout: 15_000 });
        asUser(W); await up.click('#lockPkBtn');
        await until(up, () => location.pathname === '/user' && document.getElementById('userLockVerdict')?.classList.contains('bad'), 60_000, '폐기 사유');
        const v = await flat(up, '#userLockVerdict'); assert.ok(v.includes('폐기된 계정입니다'), v); assert.ok(!v.includes('패스키 확인을 취소했습니다'), v);
        await up.close();
      } finally { await W.ctx.close(); }
    } finally { await V.ctx.close(); }
  });
  await t('T1 Google 을 마치지 않음·계정 묻기 실패: 잠금 카드의 결과 칸에 사유, 버튼은 그대로 다시 쓸 수 있다(무반응·끝없는 기다림 없음)', async () => {
    const B = await newBrowserWith('e9'.repeat(32), 'google-user-t1e');
    try {
      const up = await B.ctx.newPage(); await up.goto(`${wallet.base}/user`); await up.waitForSelector('#userNoPk', { state: 'visible', timeout: 15_000 });
      const deny = async (route) => { const u = new URL(route.request().url()); await route.fulfill({ status: 302, headers: { location: `${u.searchParams.get('redirect_uri')}#error=access_denied&state=${encodeURIComponent(u.searchParams.get('state'))}` } }); };
      await B.ctx.route(`${google.authorizeUrl}**`, deny);
      asUser(B); await up.click('#lockPkBtn');
      await until(up, () => location.pathname === '/user' && document.getElementById('userLockVerdict')?.classList.contains('bad'), 60_000, 'Google 사유');
      assert.ok((await flat(up, '#userLockVerdict')).includes('Google 로그인을 마치지 않았습니다'), await flat(up, '#userLockVerdict'));
      await B.ctx.unroute(`${google.authorizeUrl}**`, deny);
      const fail = (route) => route.fulfill({ status: 502, contentType: 'application/json', body: '{"reason":"cia_unavailable"}' });
      await B.ctx.route('**/cia/wrapper/has_account', fail);
      await up.click('#lockPkBtn');
      await until(up, () => location.pathname === '/user' && document.getElementById('userLockVerdict')?.classList.contains('bad') && (document.getElementById('userLockVerdict')?.textContent ?? '').includes('zkIdP'), 60_000, '계정 묻기 사유');
      assert.ok((await flat(up, '#userLockVerdict')).includes('zkIdP 서버에 닿지 못했습니다'), await flat(up, '#userLockVerdict'));
      assert.equal((await text(up, '#lockPkBtn')).trim(), 'Google 로 확인하고 패스키 연결');
      await B.ctx.unroute('**/cia/wrapper/has_account', fail);
      await up.click('#lockPkBtn');
      await until(up, () => document.getElementById('sessionsCard')?.checkVisibility() === true, 60_000, '열림(곧바로 만든다)');
      assert.deepEqual(B.hits, { create: 1, get: 0 });
      await up.close();
    } finally { await B.ctx.close(); }
  });

  // ---- 2026-12-21 사용자 결정 ④(T4): /user 조건 칸에 늘 실패하던 범위 줄(국가·예비)이 없다 — 국가는 집합 소속 조건("조건 증명 보내기")으로 건다 ----
  await t('T4 /user 조건 칸: 국가·예비 1·2 의 범위 줄이 보이지 않고, 숨은 체크가 남아도 조건에 실리지 않는다(전송 성공) — "조건 증명 보내기" 는 맞는 국가에서 성공한다', async () => {
    const F = await newBrowserWith('ea'.repeat(32), 'google-user-t4');
    try {
      await (await freshLogin(F)).close();
      { const u = await openUser(F.ctx); await u.fill('#wa_birthYear', '1990'); await u.selectOption('#wa_country', 'KR'); await u.click('#attrSaveBtn'); await waitText(u, '#attrCardVerdict', '저장했습니다', 150_000); await u.close(); }
      await (await freshLogin(F)).close();
      const up = await openUser(F.ctx);
      await up.waitForFunction(() => (document.getElementById('txSession')?.value ?? '') !== '', null, { timeout: 15_000 });
      const rows = await up.evaluate(() => { for (const d of document.querySelectorAll('#txCard details')) d.open = true; return [0, 1, 2, 3].map((k) => document.getElementById(`dk${k}`).closest('div').checkVisibility()); });   // 조건 칸은 접힌 절 안이다 — 펼쳐 본다
      assert.deepEqual(rows, [true, false, false, false], `조건 칸의 줄(출생연도·국가·예비 1·예비 2): ${j(rows)}`);
      const desc = await flat(up, '#discloseBox'); assert.ok(!/국가는 선택|예비는 공개 여부|자동으로 빠집니다/.test(desc), desc);
      // 숨은 국가 줄의 체크가 남아 있어도(스크립트로) 조건에 싣지 않는다 — 그전에는 predicate_type 으로 끝났다
      await up.evaluate(() => { document.getElementById('dk0').checked = false; document.getElementById('dk1').checked = true; document.getElementById('setSlot').value = ''; });
      await userSend(up, '0');   // 0 ETH — 계정에 잔액이 없어도 안쪽 호출이 실패하지 않는다
      const v = await settled(up, '#txVerdict', 120_000); assert.ok(v.includes('전송 성공'), v);
      await up.waitForFunction(() => document.getElementById('txBtn').dataset.busy !== '1', null, { timeout: 10_000 });
      await up.evaluate(() => { const e = document.getElementById('txVerdict'); e.textContent = ''; e.className = ''; document.getElementById('dk1').checked = false; document.getElementById('setMembers').value = ''; });
      await up.click('#claimBtn');
      const c = await settled(up, '#txVerdict', 120_000); assert.ok(c.includes('전송 성공'), `조건 증명(허용 국가) — ${c}`);
      assert.equal(await up.$eval('#setSlot', (e) => e.value), '1', '국가 조건이 집합 소속 칸으로 걸리지 않았다');
      await up.close();
    } finally { await F.ctx.close(); }
  });
} finally {
  await browser.close().catch(() => {});
  await stack.stop();
  chainRead.destroy?.();
}
if (failed) { console.error(`\n${failed}건 실패`); process.exit(1); }
console.log('\n모두 통과');
process.exit(0);
