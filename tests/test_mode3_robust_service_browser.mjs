// tests/test_mode3_robust_service_browser.mjs — 서비스 화면의 이상행동(2026-12-19 점검 A — "어떤 이상행동을 해도 동작 후 실패"): 순서 밖의 누름·주소·탭·저장소·끊긴 서버에서
// 결과 칸에 사유 문장이 나오거나 실제 거래가 체인에서 거절되는지, 스스로 로그아웃하지 않는지. tests/test_mode3_user_wrapper_browser.mjs 와 같은 배치(래퍼 방식 zkIdP + 서비스 하나,
// 대역 Google·결정적 WebAuthn 스텁). hardhat :8545, build/mode3, Chrome 필요(browser 그룹).
//   node tests/test_mode3_robust_service_browser.mjs   (MODE3_CASES=정규식 — 그 사례만, MODE3_BROWSER_DEBUG=1 — 콘솔)
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { chromium } from '@playwright/test';
import { ethers } from 'ethers';
import { startIsolatedMode3Stack, RP_ADMIN_SECRET } from './helpers/isolated_mode3_stack.mjs';
import { buildWebAuthnStub } from './helpers/webauthn_stub.js';
import { walletInterface } from '../lib/mode3_onchain.js';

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
// 분당 한도 50(2026-12-20 9부 2차): 거절될 거래와 세션 끝내기도 같은 계정별 분당 창의 한 칸을 쓴다 — 한 계정에 몰린 9부·2차 사례들이 한 분 안에 기본값 10 을 넘어
// 끝내기가 429 relay_rate_limited 로 끝났다(묶음 실행에서 Q19 둘이 그렇게 실패). 한도 자체는 test_mode3_rp_relay·test_mode3_session_end 가 본다(tests/test_mode3_session_end.mjs 와 같은 까닭)
const stack = await startIsolatedMode3Stack({ userMode: 'zkwrapper', walletHost: 'localhost', wrapper: true, autoRelay: true,
  walletEnv: { MODE3_WALLET_SECRETS: 'passkey-web', MODE3_WRAPPER: '1', MODE3_WRAPPER_CLIENT_ID: 'mode3-test-client' }, rpEnv: { MODE3_WALLET_KIND: 'zkwrapper', MODE3_EXPLORER_URL: EXPLORER, MODE3_ROOT_WINDOW: '0', MODE3_RELAY_RATE: '50' },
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
async function newBrowserWith(secretHex) {
  const hits = { create: 0, get: 0 };
  const ctx = await browser.newContext();
  await ctx.route('**/attr/dist/reset.json', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: '{"epoch":"test-epoch","walletKind":"zkwrapper"}' }));
  await ctx.exposeFunction('__webauthnHit', (k) => { hits[k] = (hits[k] ?? 0) + 1; });
  await ctx.addInitScript({ content: buildWebAuthnStub({ secretHex }) });
  ctx.on('dialog', (d) => d.accept());
  const reqs = [];
  ctx.on('request', (r) => { try { reqs.push({ url: r.url(), method: r.method(), body: r.postData() ?? '' }); } catch { /* 닫힌 창 */ } });
  ctx.on('page', (p) => { if (DEBUG) { p.on('console', (m) => console.log(`    [${new URL(p.url()).port}] ${m.type()}: ${m.text()}`)); p.on('pageerror', (e) => console.log(`    [page error] ${e.message}`)); } });
  return { ctx, hits, reqs };
}
const SESSION_KEY = 'mode3.rp.session';
const loggedIn = (page) => page.evaluate(() => document.getElementById('logoutBtn')?.offsetParent !== null);
/** 서비스 화면을 열고 복원이 끝날 때까지 본다(로그인된 화면이든 아니든). */
async function openPage(ctx, url = `${rp.base}/`) {
  const page = await ctx.newPage(); await page.goto(url);
  await page.waitForFunction(() => { const a = document.getElementById('loginBtn'), b = document.getElementById('logoutBtn'); let saved = null; try { saved = localStorage.getItem('mode3.rp.session'); } catch { saved = null; } return (a && !a.hidden && !saved) || (b && b.offsetParent !== null); }, null, { timeout: 15_000 });
  return page;
}
/** 로그아웃된 화면에서 zkIdP 로그인을 끝까지(처음이면 승인 창이 누를 것 없이 패스키를 만든다 — 2026-12-19) — 승인 창을 돌려준다(이미 닫혔을 수 있다). */
async function loginOn(B, page, sub = 'google-user-R') {   // sub: 그 브라우저(패스키)의 Google 계정 — 다른 패스키의 브라우저는 다른 계정이어야 한다(같으면 이미 고정된 계정이라 승인 창이 다른 길로 간다)
  google.setNextSub(sub); google.setNextClaims({ email: sub === 'google-user-R' ? 'robust@example.com' : `${sub}@example.com`, email_verified: true });
  await page.click('#loginBtn'); await page.waitForSelector('#loginModal:not([hidden])', { timeout: 15_000 });
  const [popup] = await Promise.all([B.ctx.waitForEvent('page'), page.click('#idpLoginBtn')]);
  await waitText(page, '#verdict', '로그인 성공', 120_000);
  return popup;
}
/** 로그인된 서비스 화면 하나 — 이미 로그인돼 있으면 그대로. */
async function loggedInPage(B) {
  const page = await openPage(B.ctx);
  if (!(await loggedIn(page))) await loginOn(B, page);
  return page;
}
const savedRs = (page) => page.evaluate((k) => { try { return JSON.parse(localStorage.getItem(k) ?? 'null')?.r_s ?? null; } catch { return null; } }, SESSION_KEY);
const serverHas = async (rs) => (await rp.get('/api/mode3/sessions')).body.sessions.some((x) => x.r_s === `${String(rs).slice(0, 8)}…`);
/** 로그아웃한 뒤 새로 로그인한 서비스 화면 — 앞 사례가 세션을 끝냈어도 새 세션으로 시작한다. */
async function freshLogin(B) {
  const page = await openPage(B.ctx);
  if (await loggedIn(page)) { await page.click('#logoutBtn'); await page.waitForSelector('#loginBtn:not([hidden])'); }
  await loginOn(B, page);
  return page;
}
const relayPosts = (B, n0) => B.reqs.slice(n0).filter((r) => r.method === 'POST' && r.url.endsWith('/api/mode3/relay')).length;
const TO = '0x00000000000000000000000000000000000000a1';
let CHAIN_URL = null;
/** 이 브라우저의 체인 읽기(승인 창·/user 가 부르는 chainRpcUrl)에 장치를 건다. mode 'receipt' — 영수증 조회만 "아직 없음"(null) 으로, 'hold' — 모든 호출을 붙잡아 둔다(풀 때까지). 푸는 함수를 돌려준다. */
async function chainTrap(B, mode) {
  let release = null; const gate = new Promise((r) => { release = r; });
  const match = (u) => u.href.startsWith(CHAIN_URL);
  const handler = async (route) => {
    const req = route.request();
    if (req.method() !== 'POST') return route.continue();
    if (mode === 'hold') { await gate; return route.continue().catch(() => {}); }
    let body; try { body = JSON.parse(req.postData() ?? 'null'); } catch { return route.continue(); }
    const list = Array.isArray(body) ? body : [body];
    if (!list.some((m) => m?.method === 'eth_getTransactionReceipt')) return route.continue();
    try {
      const resp = await route.fetch(); const out = await resp.json();
      const fix = (o) => (list.find((x) => x?.id === o?.id)?.method === 'eth_getTransactionReceipt' ? { ...o, result: null } : o);
      await route.fulfill({ response: resp, body: JSON.stringify(Array.isArray(out) ? out.map(fix) : fix(out)) });
    } catch { /* 창이 닫혔다 */ }
  };
  await B.ctx.route(match, handler);
  return async () => { release(); await B.ctx.unroute(match, handler); };
}
/** 이 브라우저의 체인 읽기 가운데 호출 데이터가 selectors 의 하나로 시작하는 eth_call 만 JSON-RPC 오류로 답한다(2026-12-20 판정 Q9·Q19 — 그 읽기만 못 하는 체인). 푸는 함수를 돌려준다. */
async function chainFailCalls(B, selectors) {
  const match = (u) => u.href.startsWith(CHAIN_URL);
  const hit = (m) => m?.method === 'eth_call' && selectors.some((s) => String(m.params?.[0]?.data ?? m.params?.[0]?.input ?? '').toLowerCase().startsWith(s));
  let failed = 0;
  const handler = async (route) => {
    const req = route.request();
    if (req.method() !== 'POST') return route.continue();
    let body; try { body = JSON.parse(req.postData() ?? 'null'); } catch { return route.continue(); }
    const list = Array.isArray(body) ? body : [body];
    if (!list.some(hit)) return route.continue();
    try {
      const resp = await route.fetch(); const out = await resp.json();
      const fix = (o) => (hit(list.find((x) => x?.id === o?.id)) ? (failed++, { jsonrpc: '2.0', id: o.id, error: { code: -32000, message: 'test: this read is blocked' } }) : o);
      await route.fulfill({ response: resp, body: JSON.stringify(Array.isArray(out) ? out.map(fix) : fix(out)) });
    } catch { /* 창이 닫혔다 */ }
  };
  await B.ctx.route(match, handler);
  return { failed: () => failed, release: () => B.ctx.unroute(match, handler) };
}
/** 출금을 누르고 승인 창을 돌려준다. */
async function clickTx(B, page, value, to = TO) {
  await page.fill('#txTo', to); await page.fill('#txValue', value);
  const [popup] = await Promise.all([B.ctx.waitForEvent('page'), page.click('#txBtn')]);
  return popup;
}
const popupSays = (popup, needle, timeout = 60_000) => popup.waitForFunction((n) => (document.body?.innerText ?? '').includes(n), needle, { timeout });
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
try {
  const A = await newBrowserWith('b3'.repeat(32));
  CHAIN_URL = (await wallet.get('/user/config')).body.chainRpcUrl; assert.ok(CHAIN_URL, '시험 전제: 지갑 설정에 chainRpcUrl 이 없다');

  await t('A#1 래퍼 서비스 주소에 ?social=ok(·via=zkoidc)·?linked=naver·?social_error= 를 붙여 열어도 로그인이 끝나지 않고 성공·실패 문장도 없다 — 쿼리는 지운다', async () => {
    const page = await loggedInPage(A);
    const rs = await savedRs(page); assert.ok(rs);
    for (const q of ['?social=ok', '?social=ok&via=zkoidc', '?linked=naver', '?social_error=naver_denied']) {
      await page.goto(`${rp.base}/${q}`);
      await page.waitForFunction(() => document.getElementById('logoutBtn')?.offsetParent !== null, null, { timeout: 15_000 }).catch(() => {});
      await page.waitForTimeout(1500);
      assert.equal(await loggedIn(page), true, `${q}: 로그아웃됐다`);
      assert.equal(await savedRs(page), rs, `${q}: 저장한 세션이 바뀌었다`);
      assert.equal(await serverHas(rs), true, `${q}: 서비스가 세션을 잊었다`);
      const v = await flat(page, '#verdict'); assert.ok(!/로그인 성공|연결했습니다|로그인 실패/.test(v), `${q}: ${v}`);
      assert.equal(new URL(page.url()).search, '', `${q}: 쿼리가 남았다`);
    }
    await page.close();
  });

  await t('A#2 탭 둘: 탭 2 가 로그아웃 → 다시 로그인한 뒤 탭 1 의 입금·잔액은 session_switched 문장 — 장부가 움직이지 않고 탭 1 은 로그인 그대로, 공유 저장값은 탭 2 의 세션 그대로', async () => {
    const p1 = await loggedInPage(A);
    const rs1 = await savedRs(p1);
    const p2 = await openPage(A.ctx);
    assert.equal(await loggedIn(p2), true);
    await p2.click('#logoutBtn'); await p2.waitForSelector('#loginBtn:not([hidden])');
    await loginOn(A, p2);
    const rs2 = await savedRs(p2); assert.ok(rs2 && rs2 !== rs1, '새 세션이 아니다');
    const krw = async () => (await p2.evaluate(async (rs) => (await (await fetch('/api/mode3/ledger', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ body: 'balance', r_s: rs }) })).json()), rs2)).balance?.ledger?.KRW;
    const k0 = await krw();
    await p1.click('#depositBtn');
    const v = await settled(p1, '#ledgerVerdict');
    assert.ok(v.includes('다른 탭') && !v.includes('입금했습니다'), v);
    assert.equal(await krw(), k0, '탭 1 의 입금이 탭 2 의 계정에 들어갔다');
    await p1.click('#balanceBtn'); const v2 = await settled(p1, '#ledgerVerdict'); assert.ok(v2.includes('다른 탭'), v2);
    assert.equal(await loggedIn(p1), true, '탭 1 이 로그아웃됐다');
    assert.equal(await savedRs(p1), rs2, '탭 1 이 공유 저장값을 바꿨다');
    // 새로 고치면 지금 로그인(탭 2 의 세션)으로 보이고 입금이 된다
    await p1.reload(); await p1.waitForFunction(() => document.getElementById('logoutBtn')?.offsetParent !== null, null, { timeout: 15_000 });
    await p1.click('#depositBtn'); const v3 = await settled(p1, '#ledgerVerdict'); assert.ok(v3.includes('입금'), v3);
    await p1.close(); await p2.close();
  });

  await t('A#4 저장값(mode3.rp.session)만 지우고 새로 고치면 쿠키의 세션으로 되살아난다 — 입금은 /api/mode3/ledger, 같은 r_s; 서버에 닿지 못한 로그아웃은 그렇게 말하고, 새로 고치면 로그인된 화면 → 다시 로그아웃', async () => {
    const page = await loggedInPage(A);
    const rs = await savedRs(page);
    await page.evaluate((k) => localStorage.removeItem(k), SESSION_KEY);
    await page.reload();
    await page.waitForFunction((k) => { try { return Boolean(JSON.parse(localStorage.getItem(k) ?? 'null')?.r_s); } catch { return false; } }, SESSION_KEY, { timeout: 15_000 }).catch(() => {});
    assert.equal(await savedRs(page), rs, '쿠키의 세션으로 되살리지 않았다');
    assert.equal(await loggedIn(page), true);
    const n0 = A.reqs.length;
    await page.click('#depositBtn'); const v = await settled(page, '#ledgerVerdict'); assert.ok(v.includes('입금'), v);
    const used = A.reqs.slice(n0).filter((r) => r.method === 'POST' && /\/api\/(mode3|rp)\/ledger$/.test(r.url)).map((r) => new URL(r.url).pathname);
    assert.deepEqual([...new Set(used)], ['/api/mode3/ledger'], j(used));
    // 서비스에 닿지 못한 로그아웃
    await A.ctx.route(/\/api\/(mode3|rp)\/logout$/, (r) => r.abort());
    await page.click('#logoutBtn');
    await waitText(page, '#verdict', '닿지 못했습니다', 10_000);
    await A.ctx.unroute(/\/api\/(mode3|rp)\/logout$/);
    await page.reload(); await page.waitForFunction(() => document.getElementById('logoutBtn')?.offsetParent !== null, null, { timeout: 15_000 });
    assert.equal(await savedRs(page), rs);
    await page.click('#logoutBtn'); await page.waitForSelector('#loginBtn:not([hidden])');
    await page.reload(); await page.waitForTimeout(1500);
    assert.equal(await loggedIn(page), false, '로그아웃했는데 되살아났다');
    await page.close();
  });

  // ---- 판정 P1·P2: 이미 나간 거래 · 같은 거래 요청은 한 번만 ----
  await t('A#3 출금 승인 창을 "블록에 실리기를 기다리는 중" 에 닫으면 "보냈을 수 있습니다" + 거래 링크(실제로 체인에 있다) — "아무것도 바뀌지 않았습니다" 가 아니다; 보내기 전에 닫으면 "보내지 않았습니다"(중계 0)', async () => {
    const page = await freshLogin(A);
    const untrap = await chainTrap(A, 'receipt');
    try {
      const n0 = A.reqs.length;
      const popup = await clickTx(A, page, '0.0001');
      await popupSays(popup, '블록에 실리기를');
      await popup.close();
      await waitText(page, '#txVerdict', '보냈을 수 있습니다', 15_000);
      const v = await flat(page, '#txVerdict'); assert.ok(!v.includes('아무것도 바뀌지') && !v.includes('아무것도 보내지 않았'), v);
      const hash = await page.$eval('#txVerdict a', (a) => a.title); assert.match(hash, /^0x[0-9a-f]{64}$/);
      assert.ok(await chainRead.getTransactionReceipt(hash), '링크의 거래가 체인에 없다');
      assert.equal(relayPosts(A, n0), 1);
      assert.equal(await page.evaluate(() => document.getElementById('txBtn').dataset.tourBusy ?? null), null, '버튼이 풀리지 않았다');
    } finally { await untrap(); }
    const n1 = A.reqs.length;
    const popup2 = await clickTx(A, page, '0.0001');
    await popup2.close();
    await waitText(page, '#txVerdict', '아무것도 보내지 않았', 15_000);
    assert.equal(relayPosts(A, n1), 0);
    await page.close();
  });

  await t('A#5 출금 승인 창을 새로 고치면 같은 요청을 다시 건네지 않는다 — 보낸 뒤면 "보냈을 수 있습니다"(중계 1번), 보내기 전이면 "새로 고쳐 멈췄습니다"(중계 0)', async () => {
    const page = await freshLogin(A);
    let untrap = await chainTrap(A, 'receipt');
    try {
      const n0 = A.reqs.length;
      const popup = await clickTx(A, page, '0.0001');
      await popupSays(popup, '블록에 실리기를');
      await popup.reload().catch(() => {});
      await waitText(page, '#txVerdict', '보냈을 수 있습니다', 15_000);
      await page.waitForTimeout(1500);
      assert.equal(relayPosts(A, n0), 1, '새로 고친 창이 같은 출금을 한 번 더 보냈다');
      assert.equal(popup.isClosed(), true, '새로 고친 창이 열려 있다');
    } finally { await untrap(); }
    untrap = await chainTrap(A, 'hold');   // 증명 준비가 체인 읽기에서 멈춘다 — 중계에 보내기 전
    try {
      const n1 = A.reqs.length;
      const popup = await clickTx(A, page, '0.0001');
      await popupSays(popup, 'ETH', 30_000);
      await page.waitForTimeout(1000);
      await popup.reload().catch(() => {});
      await waitText(page, '#txVerdict', '새로 고쳐', 15_000);
      const v = await flat(page, '#txVerdict'); assert.ok(v.includes('보내지 않았'), v);
      assert.equal(relayPosts(A, n1), 0);
    } finally { await untrap(); }
    await page.close();
  });

  await t('A#8 출금 창이 열린 채(보내기 전) "로그아웃" — 창이 닫히고 로그인 카드에 "보내지 않았습니다", 중계 0', async () => {
    const page = await freshLogin(A);
    const untrap = await chainTrap(A, 'hold');
    try {
      const n0 = A.reqs.length;
      const popup = await clickTx(A, page, '0.0001');
      await popupSays(popup, 'ETH', 30_000);
      await page.click('#logoutBtn');
      await waitText(page, '#verdict', '보내지 않았습니다', 15_000);
      assert.equal(popup.isClosed(), true, '출금 창이 열려 있다');
      assert.equal(relayPosts(A, n0), 0);
      assert.equal(await loggedIn(page), false);
    } finally { await untrap(); }
    await page.close();
  });

  await t('A#14 영수증을 제한 시간 안에 못 받은 출금: 제목 "거래를 보냈습니다 — 결과는 아직 확인하지 못했습니다" + 거래 링크 — "전송 실패" 가 아니다', async () => {
    const page = await freshLogin(A);
    const untrap = await chainTrap(A, 'receipt');
    try {
      await clickTx(A, page, '0.0001');
      await waitText(page, '#txVerdict', '결과는 아직 확인하지 못했습니다', 90_000);
      const v = await flat(page, '#txVerdict'); assert.ok(!v.includes('전송 실패'), v);
      assert.match(await page.$eval('#txVerdict a', (a) => a.title), /^0x[0-9a-f]{64}$/);
    } finally { await untrap(); }
    await page.close();
  });

  await t('A#13 출금 결과 문장의 금액은 누른 때의 값이다 — 승인 창이 열린 동안 칸을 5 로 바꿔도 "0.0001 ETH 를 보냈습니다"', async () => {
    const page = await freshLogin(A);
    await page.click('#depositBtn'); await waitText(page, '#ledgerVerdict', '입금', 30_000);
    await page.fill('#buyAmount', '0.001'); await page.click('#buyBtn'); await waitText(page, '#ledgerVerdict', '구매', 90_000);
    const popup = await clickTx(A, page, '0.0001');
    await page.fill('#txValue', '5');
    await waitText(page, '#txVerdict', '보냈습니다', 120_000);
    const v = await flat(page, '#txVerdict'); assert.ok(v.includes('0.0001 ETH') && !v.includes('5 ETH'), v);
    await popup.close().catch(() => {}); await page.close();
  });

  // 2026-12-20(9부 M3): 그전(A#15)에는 둘째 누름이 "이번 누름은 체인에 다시 보내지 않았습니다" 와 첫 거래의 링크였다 — "한 번만" 을 없애 누를 때마다 새 거래가 나간다
  await t('A#15·M3 끝낸 세션으로 두 번 출금 — 둘 다 체인에서 SessionBounded 로 거절된 서로 다른 거래(링크가 다르다), 로그인 그대로', async () => {
    const page = await freshLogin(A);
    const up = await openUser(A.ctx);
    await up.waitForFunction(() => [...document.querySelectorAll('#sessionActions button')].some((b) => /세션 끝내기/.test(b.textContent)), null, { timeout: 15_000 });
    await up.evaluate(() => [...document.querySelectorAll('#sessionActions button')].find((b) => /세션 끝내기/.test(b.textContent)).click());
    await waitText(up, '#sessionVerdict', '세션을 끝냈습니다', 90_000);
    await up.close();
    const p1 = await clickTx(A, page, '0.0001');
    await waitText(page, '#txVerdict', '거절', 120_000);
    if (!p1.isClosed()) await p1.waitForEvent('close', { timeout: 15_000 });   // 실패한 창은 3초 뒤 스스로 닫힌다 — 같은 이름의 창이라 그 전에 누르면 그 창을 다시 쓴다
    const h1 = await page.$eval('#txVerdict a', (a) => a.title);
    const p2 = await clickTx(A, page, '0.0002', '0x00000000000000000000000000000000000000b2');
    await page.waitForFunction((h) => { const a = document.querySelector('#txVerdict a'); return a && a.title !== h && /^0x[0-9a-f]{64}$/.test(a.title); }, h1, { timeout: 120_000 });
    const v = await flat(page, '#txVerdict');
    assert.ok(v.includes('이 세션 키의 끝내기가 계정에 적혀 있습니다(c = ') && !v.includes('다시 보내지 않았') && !v.includes('처음 거절된 거래'), v);
    const h2 = await page.$eval('#txVerdict a', (a) => a.title);
    for (const h of [h1, h2]) assert.equal((await chainRead.getTransactionReceipt(h))?.status, 0, `${h} 가 체인에서 거절된 거래가 아니다`);
    assert.equal(await loggedIn(page), true, '거절 뒤 로그아웃됐다');
    if (!p2.isClosed()) await p2.waitForEvent('close', { timeout: 15_000 }).catch(() => {});
    await page.close();
  });
  // ---- 9부(2026-12-20) M1·M7: 중계가 자르지 않는다 — 승인 창이 서비스로 보내는 중계 본문의 증명을 바꿔치기(곡선 위의 다른 점)하면 계정이 InvalidProof 로 거절한다 ----
  const Q_FIELD = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
  /** 체인이 그 거래를 되돌린 이름(2026-12-20 판정 N17) — 영수증의 블록 상태에 같은 호출을 같은 가스 한도로 다시 건다(되돌려지지 않으면 null, 이름 없는 되돌림은 'unknown'). */
  const chainRevertName = async (h) => {
    const [tx, rc] = await Promise.all([chainRead.getTransaction(h), chainRead.getTransactionReceipt(h)]);
    try { await chainRead.call({ from: tx.from, to: tx.to, data: tx.data, gasLimit: tx.gasLimit, blockTag: rc.blockNumber }); return null; }
    catch (e) { try { return walletInterface.parseError(e.data)?.name ?? 'unknown'; } catch { return 'unknown'; } }
  };
  /** 서비스 화면의 출금 한 번 — 승인 창이 서비스로 보내는 중계 본문의 execute 인자를 mutate(d) 로 바꿔 보내고 결과 칸이 "체인(계정 컨트랙트)이 거절했습니다" 가 될 때까지. { page, popup, v(결과 칸 글자), h(거래 링크의 해시) } */
  const txMutated = async (mutate) => {
    const page = await freshLogin(A);
    let swapped = 0;
    const handler = async (route) => {
      const req = route.request();
      if (req.method() !== 'POST') return route.continue();
      const b = JSON.parse(req.postData() ?? '{}');
      const data = walletInterface.encodeFunctionData('execute', mutate(walletInterface.decodeFunctionData('execute', b.data)));
      swapped++;
      await route.continue({ postData: JSON.stringify({ ...b, data }) });
    };
    await A.ctx.route('**/api/mode3/relay', handler);
    let popup;
    try {
      popup = await clickTx(A, page, '0.0001');
      await waitText(page, '#txVerdict', '체인(계정 컨트랙트)이 거절했습니다', 120_000);
    } finally { await A.ctx.unroute('**/api/mode3/relay', handler); }
    assert.equal(swapped, 1, '중계 본문을 바꾸지 못했다');
    const v = await flat(page, '#txVerdict');
    const h = await page.$eval('#txVerdict a', (a) => a.title); assert.match(h, /^0x[0-9a-f]{64}$/);
    return { page, popup, v, h };
  };
  await t('9부 M7 출금 요청의 중계 본문에서 증명을 바꿈 — 결과 칸에 "체인(계정 컨트랙트)이 거절했습니다 — 거래에 실린 영지식 증명이 검증되지 않았습니다." + 거래 링크(영수증 status 0), 세션이 끝났다고 말하지 않고 로그인 그대로, 버튼 다시 쓸 수 있음', async () => {
    const page = await freshLogin(A);
    let swapped = 0;
    const handler = async (route) => {
      const req = route.request();
      if (req.method() !== 'POST') return route.continue();
      const b = JSON.parse(req.postData() ?? '{}');
      const d = walletInterface.decodeFunctionData('execute', b.data);
      const data = walletInterface.encodeFunctionData('execute', [d[0], d[1], [d[2][0], Q_FIELD - d[2][1]], d[3], d[4], d[5]]);
      swapped++;
      await route.continue({ postData: JSON.stringify({ ...b, data }) });
    };
    await A.ctx.route('**/api/mode3/relay', handler);
    let p1;
    try {
      p1 = await clickTx(A, page, '0.0001');
      await waitText(page, '#txVerdict', '체인(계정 컨트랙트)이 거절했습니다', 120_000);
    } finally { await A.ctx.unroute('**/api/mode3/relay', handler); }
    assert.equal(swapped, 1, '중계 본문을 바꾸지 못했다');
    const v = await flat(page, '#txVerdict');
    assert.ok(v.includes('거래에 실린 영지식 증명이 검증되지 않았습니다.') && v.includes('잔액은 그대로입니다'), v);
    assert.ok(!v.includes('세션은 끝났') && !v.includes('이 세션은 nonce') && !v.includes('끝내기가 계정에 적혀') && !v.includes('유효 블록'), `틀린 증명을 끝난 세션으로 가렸다: ${v}`);
    const h = await page.$eval('#txVerdict a', (a) => a.title); assert.match(h, /^0x[0-9a-f]{64}$/);
    assert.equal((await chainRead.getTransactionReceipt(h))?.status, 0, '체인에서 거절된 거래가 아니다');
    assert.equal(await chainRevertName(h), 'InvalidProof', '체인의 되돌림 이름이 InvalidProof 가 아니다(판정 N17)');
    // 할 일은 일반 문장(tx_rejected_chain_action)만의 꼬리로 본다(판정 Q19 — "같은 버튼으로 다시 보낼 수 있습니다" 는 UntrustedKeys 의 할 일에도 있다)
    assert.ok(v.includes('되풀이되면 서비스 화면 맨 위의 "로그아웃"'), `할 일 문장(일반)이 없다(판정 N17·Q19): ${v}`);
    assert.equal(await loggedIn(page), true, '거절 뒤 로그아웃됐다');
    assert.equal(await page.evaluate(() => { const b = document.getElementById('txBtn'); return b.disabled || b.dataset.tourBusy === '1'; }), false, '출금 버튼이 풀리지 않았다');
    if (!p1.isClosed()) await p1.waitForEvent('close', { timeout: 15_000 }).catch(() => {});
    await page.close();
  });
  await t('9부 M6 /user 에서 이미 끝낸 세션을 다시 끝내기 — 끝낸 상자에도 버튼이 있고(2026-12-24 부터 빨간 버튼·확인 창 한 번 — 더 낮은 c 로 열린 자리를 닫을 수 있다) 결과 칸에 "세션 끝내기가 체인에서 거절됐습니다" · "이 세션 키는 이미 끝나 계정에 적혀 있습니다(c = …)" + 거래 링크(영수증 status 0)', async () => {
    const page = await freshLogin(A);
    const up = await openUser(A.ctx);
    const endBtn = () => up.evaluate(() => { const b = [...document.querySelectorAll('#sessionActions button')].find((x) => /세션 끝내기/.test(x.textContent)); if (!b) return false; b.click(); return true; });
    await up.waitForFunction(() => [...document.querySelectorAll('#sessionActions button')].some((b) => /세션 끝내기/.test(b.textContent)), null, { timeout: 15_000 });
    const endBtnClass = () => up.evaluate(() => [...document.querySelectorAll('#sessionActions button')].find((x) => /세션 끝내기/.test(x.textContent))?.className ?? null);
    assert.equal(await endBtnClass(), 'danger', '살아 있는 세션의 끝내기는 빨간 버튼(확인 창)이다');
    await endBtn();
    await waitText(up, '#sessionVerdict', '세션을 끝냈습니다', 90_000);
    await up.waitForFunction(() => /끝냄 — 체인에 기록됨/.test(document.getElementById('sessionActions')?.textContent ?? '') && [...document.querySelectorAll('#sessionActions button')].some((b) => /세션 끝내기/.test(b.textContent)), null, { timeout: 15_000 });
    assert.equal(await endBtnClass(), 'danger', '끝낸 상자의 끝내기도 빨간 버튼이다 — 확인 창이 뜨는 동작(2026-12-24 — 그전 판정 N9 의 테두리 모양은 아무것도 바꾸지 않던 때의 것)');
    let dialogs = 0, dialogText = ''; up.on('dialog', (d) => { dialogs++; dialogText = d.message(); });
    assert.notEqual(await endBtn(), false, '끝낸 세션의 상자에 끝내기 버튼이 없다');
    await waitText(up, '#sessionVerdict', '체인에서 거절됐습니다', 90_000);
    const v = await flat(up, '#sessionVerdict');
    assert.ok(/이 세션 키는 이미 끝나 계정에 적혀 있습니다\(c = [0-9]+\) — 이 세션 키의 거래는 nonce [0-9]+ 부터 받지 않습니다\./.test(v) && v.includes('아무것도 바꾸지 않았습니다'), v);
    const h = await up.$eval('#sessionVerdict a', (a) => a.title); assert.match(h, /^0x[0-9a-f]{64}$/);
    assert.equal((await chainRead.getTransactionReceipt(h))?.status, 0, '체인에서 거절된 거래가 아니다');
    assert.equal(await chainRevertName(h), 'SessionAlreadyEnded', '체인의 되돌림 이름이 SessionAlreadyEnded 가 아니다(판정 N17)');
    assert.ok(!v.includes('세션은 끝나지 않았습니다'), `이미 끝난 세션에 "끝나지 않았습니다" 를 붙였다(판정 N12): ${v}`);
    assert.equal(dialogs, 1, `끝낸 세션의 끝내기 확인 창은 한 번이다: ${dialogs}`); assert.ok(dialogText.includes('세션은 이미 끝나 있습니다') && dialogText.includes('낮은 c 일 때만 적히고'), dialogText);
    assert.equal(await loggedIn(page), true, '서비스 화면이 로그아웃됐다');
    await up.close(); await page.close();
  });
  // ---- 9부 검토 판정 N10·N12·N6·N11(2026-12-20) ----
  await t('N10 출금의 중계 본문에서 증명의 zkIdP 키(pub[7])를 바꿈 — 체인이 UntrustedKeys 로 거절하고, 할 일은 "다시 로그인해도 같습니다"(로그인은 서비스가 믿는 키를, 계정은 배포 때 새긴 키를 본다 — 둘이 다르면 다시 로그인해도 다음 거래가 같은 이름으로 거절된다. "로그아웃 뒤 다시 로그인" 이 아니다)', async () => {
    const { page, popup, v, h } = await txMutated((d) => { const pub = [...d[5]]; pub[7] = BigInt(pub[7]) + 1n; return [d[0], d[1], d[2], d[3], d[4], pub]; });
    assert.equal(await chainRevertName(h), 'UntrustedKeys');
    assert.ok(v.includes('증명의 발급자 키가 이 계정이 믿는 zkIdP 키가 아닙니다.') && v.includes('다시 로그인해도 같습니다'), v);
    assert.ok(!v.includes('누른 뒤 다시 로그인하세요'), `고치지 못하는 할 일(로그아웃 뒤 다시 로그인)을 시켰다: ${v}`);
    assert.equal(await loggedIn(page), true, '거절 뒤 로그아웃됐다');
    if (!popup.isClosed()) await popup.waitForEvent('close', { timeout: 15_000 }).catch(() => {});
    await page.close();
  });
  /** /user 의 이 서비스 세션 상자에서 끝내기를 누른다(살아 있는 세션 — 확인 창은 컨텍스트가 받아들인다). 결과 칸의 글자를 돌려준다. */
  const endLiveVia = async (up, route) => {
    await up.route('**/api/mode3/session/end', route);
    try {
      await up.waitForFunction(() => [...document.querySelectorAll('#sessionActions button')].some((b) => /세션 끝내기/.test(b.textContent)), null, { timeout: 15_000 });
      // 확인 창은 이 파일의 컨텍스트가 받아들인다(newBrowserWith 의 ctx.on('dialog'))
      await up.evaluate(() => [...document.querySelectorAll('#sessionActions button')].find((x) => /세션 끝내기/.test(x.textContent)).click());
      await up.waitForFunction(() => { const el = document.getElementById('sessionVerdict'); return el && !el.hidden && /거절|확인하지 못했습니다/.test(el.textContent) && !el.querySelector('.spinner, [aria-busy="true"]'); }, null, { timeout: 90_000 });
      await up.waitForTimeout(300);
      return flat(up, '#sessionVerdict');
    } finally { await up.unroute('**/api/mode3/session/end', route); }
  };
  await t('N12 살아 있는 세션의 끝내기 서명을 바꿈 — 체인이 BadSignature 로 거절하고 결과 칸에 "세션은 끝나지 않았습니다 — 같은 버튼으로 다시 할 수 있습니다" + 거래 링크, 상자는 살아 있다(빨간 버튼)', async () => {
    const page = await freshLogin(A);
    const up = await openUser(A.ctx);
    const v = await endLiveVia(up, async (route) => {
      const b = JSON.parse(route.request().postData() ?? '{}');
      const sig = b.sig.slice(0, 10) + (b.sig[10] === 'a' ? 'b' : 'a') + b.sig.slice(11);   // r 의 한 글자 — 다른 서명자(또는 0)로 복원된다
      await route.continue({ postData: JSON.stringify({ ...b, sig }) });
    });
    assert.ok(v.includes('체인에서 거절됐습니다') && v.includes('거래의 세션 키 서명이 거래 내용이나 이 세션 키와 맞지 않습니다.') && v.includes('세션은 끝나지 않았습니다 — 같은 버튼으로 다시 할 수 있습니다.'), v);
    const h = await up.$eval('#sessionVerdict a', (a) => a.title); assert.equal(await chainRevertName(h), 'BadSignature');
    assert.equal(await up.evaluate(() => /끝냄 — 체인에 기록됨/.test(document.getElementById('sessionActions')?.textContent ?? '')), false, '살아 있는 세션을 끝냄으로 그렸다');
    // 셀프 피드백 4차 O14: 새로 고친 뒤에도 세션 상자에 그 거절(이름·거래 링크)이 남는다 — 그전에는 결과 칸에만 있었다
    await up.reload(); await up.waitForFunction(() => ['userLockCard', 'sessionsCard'].some((id) => document.getElementById(id)?.checkVisibility() === true), null, { timeout: 15_000 });
    if (await up.evaluate(() => document.getElementById('userLockCard')?.checkVisibility() === true)) await up.click('#userUnlockBtn');
    await up.waitForSelector('.session-end-try', { timeout: 20_000 }).catch(async () => { throw new Error(`새로 고친 뒤 세션 상자에 끝내기 시도가 없다: ${await flat(up, 'body')}`.slice(0, 600)); });
    { const tl = await flat(up, '.session-end-try'), href = await up.$eval('.session-end-try a', (a) => a.getAttribute('href')).catch(() => null);
      assert.ok(tl.includes('거절됨(BadSignature)') && tl.includes('거래의 세션 키 서명이'), tl); assert.equal(href, `${EXPLORER}/tx/${h}`, `링크: ${href}`); }
    await up.close(); await page.close();
  });
  await t('N6 서비스가 끝내기가 거절됐다고 답하지만 그 해시가 이 세션 키의 끝내기가 아니면(체인에 없다) — 결과 칸은 "체인에서 확인하지 못했습니다"(체인이 거절했다고 단정하지 않는다)·링크 없음·"세션은 끝나지 않았습니다"', async () => {
    const page = await freshLogin(A);
    const up = await openUser(A.ctx);
    const v = await endLiveVia(up, (route) => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: true, txHash: '0x' + 'ab'.repeat(32), rejected: 'BadSignature' }) }));
    assert.ok(v.includes('세션 끝내기를 체인에서 확인하지 못했습니다') && v.includes('이 브라우저는 체인에서 그 거래를 확인하지 못했습니다') && v.includes('세션은 끝나지 않았습니다'), v);
    assert.ok(!v.includes('체인(계정 컨트랙트)이 거절했습니다') && !v.includes('체인에서 거절됐습니다'), `서비스의 말만으로 체인이 거절했다고 단정했다: ${v}`);
    assert.equal(await up.$('#sessionVerdict a'), null, '확인하지 못한 거래의 링크를 보였다');
    await up.close(); await page.close();
  });
  await t('N11 서비스 관리자 화면의 거래 목록: 이름을 읽지 못한 거절(rejected unknown)은 "거절됨(이름 모름)" — 날 것의 unknown 이 아니다', async () => {
    const p = await A.ctx.newPage(); await p.goto(`${rp.base}/admin`);
    await p.fill('#adminGate .gate-pwd', RP_ADMIN_SECRET); await p.click('#adminGate .gate-form button[type=submit]');
    await p.waitForSelector('#adminGate', { state: 'hidden', timeout: 20_000 });
    const fake = { at: new Date().toISOString(), txHash: '0x' + 'cd'.repeat(32), account: '0x' + '11'.repeat(20), PPID: '1', kind: 'transfer', target: TO, value: '0', deployTxHash: null, status: 'failed', blockNumber: 1, rejected: 'unknown' };
    await p.route('**/api/mode3/txs', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ txs: [fake] }) }));
    await p.click('#refreshTxs');
    await p.waitForFunction((h) => [...document.querySelectorAll('#txs code')].some((c) => c.title === h), fake.txHash, { timeout: 15_000 });
    const row = await p.evaluate((h) => [...document.querySelectorAll('#txs tbody tr')].find((tr) => [...tr.querySelectorAll('code')].some((c) => c.title === h))?.textContent ?? '', fake.txHash);
    assert.ok(row.includes('거절됨(이름 모름)') && !row.includes('unknown'), row);
    await p.unroute('**/api/mode3/txs'); await p.close();
  });

  // ---- 셀프 피드백 4차(2026-12-21) O2·O9·O10: 서비스 관리자 화면에서 거절을 관찰한다 ----
  await t('O2·O9·O10 서비스 관리자 화면: 거래 해시는 탐색기 링크, 계정 안 호출 실패는 사용자 화면과 같은 사유 제목, 보관 출금·추적 기록 등록·개봉 요청의 내용 문장, 남의 계정으로 보낸 거래의 실제 계정, 목록 설명의 "다시 띄우면 비워집니다"; "거절한 요청(체인에 실리지 않음)" 표에 시각·동작·방식·계정·사유', async () => {
    const p = await A.ctx.newPage(); await p.goto(`${rp.base}/admin`);
    await p.fill('#adminGate .gate-pwd', RP_ADMIN_SECRET); await p.click('#adminGate .gate-form button[type=submit]');
    await p.waitForSelector('#adminGate', { state: 'hidden', timeout: 20_000 });
    const at = new Date().toISOString(), acct = '0x' + '11'.repeat(20), h = (b) => '0x' + b.repeat(32);
    // 2026-12-25: 중계 기록의 kind 는 늘 transfer(claim 없음), AttrGate 전용 사유(inner_need_slot0 …)는 없어졌다 — 받는 쪽이 글자로 되돌리면 inner_reverted + 그 글자(innerText)
    const txs = [
      { at, txHash: h('a1'), account: acct, PPID: '1', kind: 'transfer', target: TO, value: '0', deployTxHash: null, status: 'failed', blockNumber: 1, rejected: null, inner: 'inner_reverted', innerText: 'test: always reverts' },
      { at, txHash: h('a2'), account: acct, PPID: null, kind: 'custody_withdraw', target: TO, value: '1000000000000000', deployTxHash: null, status: 'success', blockNumber: 2 },
      { at, txHash: h('a3'), account: acct, PPID: '1', kind: 'trace_register', target: TO, value: '0', deployTxHash: null, status: 'success', blockNumber: 3 },
      { at, txHash: h('a4'), account: acct, PPID: '1', kind: 'trace_request', target: TO, value: '0', deployTxHash: null, status: 'success', blockNumber: 4 },
      { at, txHash: h('a5'), account: acct, PPID: '1', kind: 'transfer', target: TO, value: '0', deployTxHash: null, status: 'failed', blockNumber: 5, rejected: 'WrongWallet', sentTo: '0x' + '22'.repeat(20) },
    ];
    const refusals = [{ at, action: 'buy', via: 'zkl', account: acct, reason: 'insufficient_krw', status: 400 }, { at, action: 'login', via: 'zkid', account: null, reason: 'bad_proof', status: 401 }];
    await p.route('**/api/mode3/txs', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ txs }) }));
    await p.route('**/api/mode3/refusals', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ refusals }) }));
    try {
      await p.click('#refreshTxs');
      await p.waitForFunction((x) => [...document.querySelectorAll('#txs code')].some((c) => c.title === x), h('a5'), { timeout: 15_000 });
      const rowOf = (x) => p.evaluate((y) => { const tr = [...document.querySelectorAll('#txs tbody tr')].find((r) => [...r.querySelectorAll('code')].some((c) => c.title === y)); return tr ? { text: tr.textContent.replace(/\s+/g, ' '), href: tr.querySelector('a')?.getAttribute('href') ?? null } : null; }, x);
      for (const x of txs) { const r = await rowOf(x.txHash); assert.equal(r?.href, `${EXPLORER}/tx/${x.txHash}`, `해시가 탐색기 링크가 아니다: ${j(r)}`); }
      { const r = await rowOf(h('a1')), title = await p.evaluate(() => Demo.reason('inner_reverted')?.title ?? null);
        assert.ok(title && r.text.includes(title) && r.text.includes('test: always reverts'), `계정 안 호출 실패의 사유 제목(${title})·되돌림 글자가 없다: ${r.text}`); }
      { const r = await rowOf(h('a2')); assert.ok(r.text.includes('보관 계정의 출금') && !r.text.includes('Google') && r.text.includes('RP 가 서명'), r.text); }
      { const r = await rowOf(h('a3')); assert.ok(r.text.includes('추적 기록 등록'), r.text); }
      { const r = await rowOf(h('a4')); assert.ok(r.text.includes('추적 기록 개봉 요청'), r.text); }
      { const r = await rowOf(h('a5')); assert.ok(r.text.includes('실제로 보낸 계정') && r.text.includes('거절됨(WrongWallet)'), r.text); }
      { const d = await flat(p, '#txsCard .desc'); assert.ok(d.includes('다시 띄우면 비워집니다') && d.includes('탐색기'), d); }
      await p.waitForSelector('#refusalsCard', { state: 'visible', timeout: 10_000 });
      await p.click('#refreshRefusals');
      // 비밀번호를 넣은 순간 읽은 진짜 목록(앞 사례들의 거절)이 먼저 그려졌을 수 있다 — 가짜 목록의 두 줄(사유 이름)이 그려질 때까지 본다
      await p.waitForFunction(() => { const rs = [...document.querySelectorAll('#refusals tbody tr')]; return rs.length === 2 && rs.some((r) => r.textContent.includes('insufficient_krw')) && rs.some((r) => r.textContent.includes('bad_proof')); }, null, { timeout: 15_000 });
      const t1 = await flat(p, '#refusalsCard');
      assert.ok(t1.includes('체인에 실리지 않음'), t1);
      assert.ok(t1.includes('원화(KRW) 잔액이 모자랍니다') || t1.includes(String(await p.evaluate(() => Demo.reason('insufficient_krw')?.title))), `사유 문장이 없다: ${t1}`);
      assert.ok(t1.includes('insufficient_krw') && t1.includes('bad_proof'), `사유 이름이 없다: ${t1}`);
      assert.ok(t1.includes('구매') && t1.includes('로그인'), `동작이 없다: ${t1}`);
    } finally { await p.unroute('**/api/mode3/txs'); await p.unroute('**/api/mode3/refusals'); await p.close(); }
  });

  // ---- 9부 셀프 피드백 2차 판정 Q9·Q10·Q12·Q19(2026-12-20) ----
  await t('Q12 서비스 관리자 화면의 거래 목록: 영수증 전(pending)의 줄은 추정 때의 이름이 있어도 "대기" — "거절됨(…)" 은 영수증 뒤에만', async () => {
    const p = await A.ctx.newPage(); await p.goto(`${rp.base}/admin`);
    await p.fill('#adminGate .gate-pwd', RP_ADMIN_SECRET); await p.click('#adminGate .gate-form button[type=submit]');
    await p.waitForSelector('#adminGate', { state: 'hidden', timeout: 20_000 });
    const fake = { at: new Date().toISOString(), txHash: '0x' + 'ce'.repeat(32), account: '0x' + '11'.repeat(20), PPID: '1', kind: 'transfer', target: TO, value: '0', deployTxHash: null, status: 'pending', blockNumber: null, rejected: 'NonceMismatch' };
    await p.route('**/api/mode3/txs', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ txs: [fake] }) }));
    try {
      await p.click('#refreshTxs');
      await p.waitForFunction((h) => [...document.querySelectorAll('#txs code')].some((c) => c.title === h), fake.txHash, { timeout: 15_000 });
      const row = await p.evaluate((h) => [...document.querySelectorAll('#txs tbody tr')].find((tr) => [...tr.querySelectorAll('code')].some((c) => c.title === h))?.textContent ?? '', fake.txHash);
      assert.ok(row.includes('대기') && !row.includes('거절됨'), `영수증 전의 줄에 추정의 이름을 거절로 보였다: ${row}`);
    } finally { await p.unroute('**/api/mode3/txs'); await p.close(); }
  });
  /** 서비스로 가는 끝내기의 서명을 깨뜨려 보내고(계정은 BadSignature 로 거절하는 진짜 거래) 답의 rejected 를 name 으로 바꿔 넘기는 route 처리기. */
  const lieEnd = (name) => async (route) => {
    const b = JSON.parse(route.request().postData() ?? '{}');
    const sig = b.sig.slice(0, 10) + (b.sig[10] === 'a' ? 'b' : 'a') + b.sig.slice(11);
    const resp = await route.fetch({ postData: JSON.stringify({ ...b, sig }) }); const out = await resp.json();
    await route.fulfill({ response: resp, body: JSON.stringify({ ...out, ...(typeof out.rejected === 'string' ? { rejected: name } : {}) }) });
  };
  await t('Q9 살아 있는 세션: 서비스가 서명을 깨뜨린 끝내기를 보내고 "SessionAlreadyEnded" 라고 답하며 브라우저가 그 블록의 이름을 다시 읽지 못하면 — "이 세션은 이미 … 끝났습니다" 라고 단정하지 않고 "되돌림 이름: SessionAlreadyEnded." + "세션은 끝나지 않았습니다", 거래 링크', async () => {
    const page = await freshLogin(A);
    const up = await openUser(A.ctx);
    const trap = await chainFailCalls(A, [walletInterface.getFunction('endSession').selector]);
    let v;
    try { v = await endLiveVia(up, lieEnd('SessionAlreadyEnded')); } finally { await trap.release(); }
    assert.ok(!v.includes('이 세션은 이미') && !v.includes('이 세션 키는 이미') && v.includes('되돌림 이름: SessionAlreadyEnded.') && v.includes('세션은 끝나지 않았습니다'), `살아 있는 세션을 서비스의 이름만으로 "이미 끝났다" 고 했다: ${v}`);
    assert.ok(trap.failed() > 0, `시험 전제: 브라우저의 이름 다시 읽기(endSession eth_call)를 막지 못했다 — 결과 칸: ${v}`);
    const h = await up.$eval('#sessionVerdict a', (a) => a.title); assert.equal(await chainRevertName(h), 'BadSignature', '시험 전제: 체인은 BadSignature 로 거절했다');
    assert.equal(await up.evaluate(() => /끝냄 — 체인에 기록됨/.test(document.getElementById('sessionActions')?.textContent ?? '')), false, '살아 있는 세션을 끝냄으로 그렸다');
    await up.close(); await page.close();
  });
  await t('Q19 거절된 끝내기 뒤 세션 상태를 다시 읽지 못하면(sessionBound 읽기 실패 — ended null) — "체인을 읽지 못해 세션이 끝났는지 확인하지 못했습니다" + 체인의 이름(BadSignature)·거래 링크, "끝나지 않았습니다" 라고 단정하지 않는다', async () => {
    const page = await freshLogin(A);
    const up = await openUser(A.ctx);
    const trap = await chainFailCalls(A, [walletInterface.getFunction('sessionBound').selector]);
    let v;
    try { v = await endLiveVia(up, lieEnd('BadSignature')); } finally { await trap.release(); }
    assert.ok(trap.failed() > 0, `시험 전제: 세션 상태 읽기(sessionBound eth_call)를 막지 못했다 — 결과 칸: ${v}`);
    assert.ok(v.includes('거래의 세션 키 서명이 거래 내용이나 이 세션 키와 맞지 않습니다.') && v.includes('체인을 읽지 못해 세션이 끝났는지 확인하지 못했습니다') && !v.includes('세션은 끝나지 않았습니다'), v);
    const h = await up.$eval('#sessionVerdict a', (a) => a.title); assert.equal(await chainRevertName(h), 'BadSignature');
    await up.close(); await page.close();
  });
  await t('Q19·Q10 해시 없는 거절 답: 이미 끝낸 세션이면(ended true) 상태 줄이 "이 세션 키는 이미 끝나 계정에 적혀 있습니다(c = …)"; 이름이 없는 답(unknown)은 "(되돌림 이름은 모름)" — 날 것의 unknown 이 없다', async () => {
    const page = await freshLogin(A);
    const up = await openUser(A.ctx);
    // 살아 있는 세션에 이름 없는 거절 답(해시 없음) — 확인하지 못했다는 문장의 이름 자리
    let v = await endLiveVia(up, (route) => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: true, txHash: '0x' + 'ab'.repeat(32), rejected: 'unknown' }) }));
    assert.ok(v.includes('세션 끝내기를 체인에서 확인하지 못했습니다') && v.includes('(되돌림 이름은 모름)') && !v.includes('unknown') && v.includes('세션은 끝나지 않았습니다'), `이름 없는 답(판정 Q10): ${v}`);
    // 진짜로 끝낸 뒤 해시 없는 거절 답 — 다시 읽은 상태(끝남)를 nonce 와 함께
    await up.waitForFunction(() => { const bs = [...document.querySelectorAll('#sessionActions button')]; return bs.some((b) => /세션 끝내기/.test(b.textContent)) && !bs.some((b) => b.disabled); }, null, { timeout: 15_000 });
    await up.evaluate(() => [...document.querySelectorAll('#sessionActions button')].find((x) => /세션 끝내기/.test(x.textContent)).click());
    await waitText(up, '#sessionVerdict', '세션을 끝냈습니다', 90_000);
    await up.waitForFunction(() => /끝냄 — 체인에 기록됨/.test(document.getElementById('sessionActions')?.textContent ?? '') && [...document.querySelectorAll('#sessionActions button')].some((b) => /세션 끝내기/.test(b.textContent) && !b.disabled), null, { timeout: 15_000 });
    v = await endLiveVia(up, (route) => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: true, txHash: '0x' + 'ab'.repeat(32), rejected: 'BadSignature' }) }));
    assert.ok(v.includes('세션 끝내기를 체인에서 확인하지 못했습니다') && /이 세션 키는 이미 끝나 계정에 적혀 있습니다\(c = [0-9]+\)/.test(v) && !v.includes('세션은 끝나지 않았습니다'), `해시 없음 + 끝남: ${v}`);
    assert.equal(await up.$('#sessionVerdict a'), null, '확인하지 못한 거래의 링크를 보였다');
    await up.close(); await page.close();
  });

  // ---- 판정 P9: 응답 없는 상대 ----
  const NOT_RAW = (v) => assert.ok(!/Failed to fetch|wallet\/config|NetworkError/.test(v), `영문 원문·틀린 문장: ${v}`);
  await t('A#18 로그인 제출·입금이 서비스에 닿지 못하면 "서비스 서버에 닿지 못했습니다"(영문 원문 아님) — 버튼은 다시 쓸 수 있다', async () => {
    if (A.hits.create === 0) { const p0 = await openPage(A.ctx); await loginOn(A, p0); await p0.close(); }   // 이 사례만 돌릴 때 — 패스키부터 만든다
    const page = await openPage(A.ctx);
    if (await loggedIn(page)) { await page.click('#logoutBtn'); await page.waitForSelector('#loginBtn:not([hidden])'); }
    await page.route('**/api/mode3/login', (r) => r.abort());
    google.setNextSub('google-user-R'); google.setNextClaims({ email: 'robust@example.com', email_verified: true });
    await page.click('#loginBtn'); await page.waitForSelector('#loginModal:not([hidden])');
    await page.click('#idpLoginBtn');
    const v = await settled(page, '#verdict', 120_000); assert.ok(v.includes('서비스 서버에 닿지 못했습니다'), v); NOT_RAW(v);
    await page.unroute('**/api/mode3/login');
    await loginOn(A, page);
    await page.route('**/api/mode3/ledger', (r) => r.abort());
    await page.click('#depositBtn');
    const d = await settled(page, '#ledgerVerdict'); assert.ok(d.includes('서비스 서버에 닿지 못했습니다'), d); NOT_RAW(d);
    assert.equal(await page.evaluate(() => document.getElementById('depositBtn').dataset.tourBusy ?? null), null);
    await page.unroute('**/api/mode3/ledger');
    await page.close();
  });

  await t('A#21 조용한 잔액 읽기가 실패하면 잔액 칸은 "-" — 처음 값 0 을 실제 잔액처럼 보이지 않는다', async () => {
    await (await loggedInPage(A)).close();   // 앞 사례에 기대지 않는다 — 로그인된 상태에서 시작
    const page = await A.ctx.newPage();
    await page.route('**/api/mode3/ledger', (r) => r.fulfill({ status: 503, contentType: 'application/json', body: '{"ok":false,"reason":"chain_unavailable"}' }));
    await page.goto(`${rp.base}/`);
    await page.waitForFunction(() => document.getElementById('logoutBtn')?.offsetParent !== null, null, { timeout: 15_000 });
    await page.waitForTimeout(2000);
    const shown = await page.$$eval('.balance-list li[data-asset]:not([hidden]) .bal-amt', (l) => l.map((e) => e.textContent.trim()));
    assert.ok(shown.length > 0 && shown.every((x) => x === '-'), j(shown));
    await page.close();
  });

  await t('A#7 서비스 정보(rp_info)를 못 읽은 화면: 로그인 카드가 그 사유를 말하고, "zkIdP 로 로그인" 은 "로그인을 시작하지 못했습니다"(/wallet/config 문장 아님) — 다시 읽히면 그 사유가 지워진다', async () => {
    const p0 = await openPage(A.ctx); if (await loggedIn(p0)) { await p0.click('#logoutBtn'); await p0.waitForSelector('#loginBtn:not([hidden])'); } await p0.close();
    const page = await A.ctx.newPage();
    await page.route('**/api/mode3/rp_info', (r) => r.abort());
    await page.goto(`${rp.base}/`);
    await waitText(page, '#verdict', '로그인 상태를 읽지 못했습니다', 15_000);
    for (const btn of ['#idpLoginBtn']) {   // "zkLogin 방식" 은 래퍼 표시(rp_info 의 walletKind)를 받은 뒤에만 보인다 — 정보를 못 읽은 화면에는 없다
      await page.click('#loginBtn'); await page.waitForSelector('#loginModal:not([hidden])', { timeout: 15_000 });
      await page.click(btn);
      await waitText(page, '#verdict', '로그인을 시작하지 못했습니다', 15_000);
      NOT_RAW(await flat(page, '#verdict'));
    }
    await page.unroute('**/api/mode3/rp_info');
    await page.close();
    // 다시 읽기: 서버가 돌아오면(가림을 풀면) 5초 안팎에 그 사유가 지워지고 화면이 서비스 정보를 받는다
    const p2 = await A.ctx.newPage();
    await p2.route('**/api/mode3/rp_info', (r) => r.abort());
    await p2.goto(`${rp.base}/`);
    await waitText(p2, '#verdict', '로그인 상태를 읽지 못했습니다', 15_000);
    await p2.unroute('**/api/mode3/rp_info');
    await p2.waitForFunction(() => !(document.getElementById('verdict')?.textContent ?? '').includes('로그인 상태를 읽지 못했습니다') && document.documentElement.dataset.rpWrapper === '1', null, { timeout: 15_000 });
    await p2.close();
  });

  await t('A#22 zkIdP 화면(승인 창의 오리진)이 열리지 않으면 30초 안에 창을 닫고 "30초 안에 열리지 않아" — 300초를 기다리지 않는다', async () => {
    const page = await freshLogin(A);
    const block = (u) => u.origin === new URL(wallet.base).origin;
    await A.ctx.route(block, (r) => r.abort());
    try {
      const t0 = Date.now();
      const popup = await clickTx(A, page, '0.0001');
      await waitText(page, '#txVerdict', '30초 안에 열리지 않아', 45_000);
      assert.ok(Date.now() - t0 < 45_000);
      await page.waitForTimeout(500);
      assert.equal(popup.isClosed(), true, '창이 열려 있다');
      const v = await flat(page, '#txVerdict'); assert.ok(v.includes('zkIdP'), v);
    } finally { await A.ctx.unroute(block); }
    await page.close();
  });

  await t('A#6 zkLogin 방식(쿠키) 세션에서 서비스에 닿지 못하면 입금·잔액·출금이 "서비스 서버에 닿지 못했습니다" 로 끝난다(처리 중에 멈추지 않는다)', async () => {
    if (A.hits.create === 0) { const p0 = await openPage(A.ctx); await loginOn(A, p0); await p0.close(); }   // zkLogin 방식은 zkIdP 계정이 있어야 한다 — 이 사례만 돌릴 때
    const page = await openPage(A.ctx);
    if (await loggedIn(page)) { await page.click('#logoutBtn'); await page.waitForSelector('#loginBtn:not([hidden])'); }
    google.setNextSub('google-user-R'); google.setNextClaims({ email: 'robust@example.com', email_verified: true });
    await page.click('#loginBtn'); await page.waitForSelector('#loginModal:not([hidden])');
    await Promise.all([A.ctx.waitForEvent('page'), page.click('#zklBtn')]);
    await waitText(page, '#verdict', '로그인 성공', 120_000);
    // A#16(판정 P6): 보관 출금도 빈 칸은 요청을 만들지 않고 bad_amount. 0 은 2026-12-22(사용자 결정 D1)부터 미리 막지 않는다 — 요청을 보내 서비스가 답한다
    { const n0 = A.reqs.length;
      await page.fill('#txTo', TO); await page.fill('#txValue', ''); await page.click('#txBtn'); await waitText(page, '#txVerdict', '금액 형식이 틀렸습니다', 10_000);
      assert.equal(A.reqs.slice(n0).filter((r) => r.url.endsWith('/api/rp/ledger') && r.body.includes('withdraw')).length, 0, '빈 칸의 보관 출금 요청이 나갔다');
      await page.fill('#txValue', '0'); await page.click('#txBtn');
      const v0 = await settled(page, '#txVerdict'); assert.equal(v0.includes('금액 형식이 틀렸습니다'), false, `0 ETH 보관 출금을 미리 막았다: ${v0}`);
      assert.equal(A.reqs.slice(n0).filter((r) => r.url.endsWith('/api/rp/ledger') && /withdraw:0x[0-9a-fA-F]{40}:0:/.test(r.body)).length, 1, '0 ETH 보관 출금 요청이 나가지 않았다'); }
    await page.route('**/api/rp/ledger', (r) => r.abort());
    for (const btn of ['#depositBtn', '#balanceBtn']) {
      await page.click(btn);
      const v = await settled(page, '#ledgerVerdict'); assert.ok(v.includes('서비스 서버에 닿지 못했습니다'), `${btn}: ${v}`);
    }
    await page.fill('#txTo', TO); await page.fill('#txValue', '0.001'); await page.click('#txBtn');
    const v = await settled(page, '#txVerdict'); assert.ok(v.includes('서비스 서버에 닿지 못했습니다'), v);
    await page.unroute('**/api/rp/ledger');
    await page.click('#logoutBtn'); await page.waitForSelector('#loginBtn:not([hidden])');
    await page.close();
  });

  // 2026-12-22(사용자 결정 D1): 0 ETH 출금은 미리 막지 않는다 — 승인 창 → 중계로 가 다른 출금과 같은 결과(계정은 0 ETH 출금을 받는다). 빈 칸·uint256 밖은 그대로 bad_amount
  await t('A#16·D1 출금 금액: 빈 칸·uint256 밖은 승인 창을 열지 않고 "금액 형식이 틀렸습니다" — 빈 칸이 0 ETH 거래로 나가지 않는다; 0 ETH 는 승인 창을 지나 "0 ETH 를 보냈습니다"', async () => {
    const page = await freshLogin(A);
    let opened = 0; const onPage = () => { opened++; }; A.ctx.on('page', onPage);
    try {
      for (const v of ['', `1${'0'.repeat(78)}`]) {
        await page.fill('#txTo', TO); await page.fill('#txValue', v); await page.click('#txBtn');
        await waitText(page, '#txVerdict', '금액 형식이 틀렸습니다', 10_000);
        await page.evaluate(() => { const e = document.getElementById('txVerdict'); e.textContent = ''; e.className = ''; });
      }
      await page.waitForTimeout(500);
      assert.equal(opened, 0, '금액이 틀렸는데 승인 창이 열렸다');
    } finally { A.ctx.off('page', onPage); }
    const n0 = A.reqs.length;
    await page.fill('#txTo', TO); await page.fill('#txValue', '0'); await page.click('#txBtn');
    const v = await settled(page, '#txVerdict', 120_000);
    assert.ok(v.startsWith('✓') && v.includes('0 ETH 를 보냈습니다'), `0 ETH 출금: ${v}`);
    assert.equal(relayPosts(A, n0), 1, '0 ETH 출금이 중계로 가지 않았다');
    await page.close();
  });

  // 2026-12-25: 체인 위 속성 공개를 뺐다(거래용 회로 pi_tx) — 서비스 화면이 출금 요청(mode3-tx)에 속성 조건(disclose)을 실어 보내면 지갑이 받지 않는다(사유 tx_disclosure_removed).
  // 이 서비스 화면의 출금 버튼은 조건을 싣지 않는다(화면의 요청 만들기는 모듈 안이라 바꿀 수 없다) — 승인 창이 받는 mode3-tx 메시지에 조건을 덧붙인다(옛 화면·남의 화면이 보낼 수 있는 요청과 같다).
  // 이 장치가 이 파일의 다른 사례에 닿지 않게 따로 브라우저(계정)를 쓴다
  await t('D-tx 서비스 화면이 출금 요청에 속성 조건(disclose)을 실어 보내면 승인 창에 "거래에는 속성 조건을 실을 수 없습니다"(tx_disclosure_removed) 가 보이고 서비스 화면의 출금 칸도 같은 사유 — 중계 0번, 그 계정으로 간 거래 없음, 로그인 그대로', async () => {
    const D = await newBrowserWith('d3'.repeat(32));
    const seen = { tx: 0 };
    await D.ctx.exposeFunction('__sawTxRequest', () => { seen.tx++; });
    await D.ctx.addInitScript((origin) => {
      if (location.origin !== origin) return;
      const add = window.addEventListener.bind(window), remove = window.removeEventListener.bind(window), wrapped = new WeakMap();
      window.addEventListener = (type, fn, opts) => {
        if (type !== 'message' || typeof fn !== 'function') return add(type, fn, opts);
        const w = function (ev) {
          if (ev.data?.type !== 'mode3-tx') return fn.call(this, ev);
          try { window.__sawTxRequest(); } catch { /* 하네스 없음 */ }
          const data = { ...ev.data, disclose: [{ lo: '0', hi: '2005' }, null, null, null, null, null] };
          return fn.call(this, new MessageEvent('message', { data, origin: ev.origin, source: ev.source, lastEventId: ev.lastEventId, ports: [...ev.ports] }));
        };
        wrapped.set(fn, w); return add(type, w, opts);
      };
      window.removeEventListener = (type, fn, opts) => remove(type, (type === 'message' && wrapped.get(fn)) || fn, opts);
    }, new URL(wallet.base).origin);
    const page = await openPage(D.ctx); await loginOn(D, page, 'google-user-dtx');
    const title = await page.evaluate(() => Demo.reason('tx_disclosure_removed')?.title ?? null);
    assert.equal(title, '거래에는 속성 조건을 실을 수 없습니다', `사유 tx_disclosure_removed 의 제목: ${title}`);
    await page.waitForFunction(() => /^0x[0-9a-fA-F]{40}$/.test(document.getElementById('accountPPID')?.title ?? ''), null, { timeout: 15_000 });
    const acct = await page.$eval('#accountPPID', (e) => e.title);   // 화면의 내 계정 주소(PPID 스마트 계정)
    const n0 = D.reqs.length, b0 = await chainRead.getBlockNumber();
    const popup = await clickTx(D, page, '0.0001');
    await popupSays(popup, title, 60_000);
    assert.equal(seen.tx, 1, '시험 전제: 승인 창이 받은 mode3-tx 에 조건을 덧붙이지 못했다');
    const v = await settled(page, '#txVerdict', 60_000);
    assert.ok(v.includes(title) && !v.includes('보냈습니다'), `서비스 화면의 출금 칸: ${v}`);
    assert.ok(!/예상치 못한|요청을 끝내지 못했습니다/.test(v), v);
    assert.equal(relayPosts(D, n0), 0, '조건을 실은 출금이 중계로 갔다');
    { const toAcct = [];
      for (let b = b0 + 1; b <= (await chainRead.getBlockNumber()); b++) { const blk = await chainRead.getBlock(b, true); for (const x of blk?.prefetchedTransactions ?? []) if (String(x.to ?? '').toLowerCase() === acct.toLowerCase()) toAcct.push(x.hash); }
      assert.deepEqual(toAcct, [], `그 계정(${acct})으로 거래가 나갔다`); }
    assert.equal(await loggedIn(page), true, '로그아웃됐다');
    await popup.close().catch(() => {});
    await D.ctx.close();
  });

  // 2026-12-22(사용자 결정 D2): 승인 창이 열려 있어도 입금·구매·잔액은 보낸다(창이 필요 없는 동작) — 결과는 자기 칸에, 출금 칸의 진행 표시는 그대로다.
  // 그전(점검 A#12)에는 보내지 않고 창이 끝난 뒤 "보내지 않았습니다" 를 남겼다
  await t('A#12·D2 출금 창이 열린 동안 누른 입금·잔액은 보내 자기 칸에 결과를 보인다 — 출금 칸의 진행 표시를 덮지 않고, 창을 닫은 뒤에도 입금 결과가 남는다', async () => {
    const page = await freshLogin(A);
    const untrap = await chainTrap(A, 'hold');
    try {
      const n0 = A.reqs.length;
      const popup = await clickTx(A, page, '0.0001');
      await popupSays(popup, 'ETH', 30_000);
      const tv0 = await flat(page, '#txVerdict');
      await page.bringToFront(); await page.click('#depositBtn');
      { const lv = await settled(page, '#ledgerVerdict', 20_000); assert.ok(lv.startsWith('✓입금 완료'), `출금 창이 열린 동안 누른 입금: ${lv}`); }
      await page.click('#balanceBtn');
      await page.waitForFunction(() => !document.getElementById('ledgerVerdict').textContent.includes('입금'), null, { timeout: 20_000 });
      { const lv = await settled(page, '#ledgerVerdict', 20_000); assert.ok(lv.startsWith('✓'), `출금 창이 열린 동안 누른 잔액 새로고침: ${lv}`); }
      assert.equal(popup.isClosed(), false, '시험 전제: 출금 창이 아직 열려 있다');
      assert.equal(await flat(page, '#txVerdict'), tv0, '입금·잔액이 출금 칸의 진행 표시를 바꿨다');
      assert.equal(A.reqs.slice(n0).filter((r) => r.url.endsWith('/api/mode3/ledger') && r.body.includes('deposit')).length, 1, '입금 요청이 한 번 나가지 않았다');
      await page.click('#depositBtn'); await page.waitForFunction(() => document.getElementById('ledgerVerdict').textContent.includes('입금'), null, { timeout: 20_000 });
      const lvDone = await settled(page, '#ledgerVerdict', 20_000); assert.ok(lvDone.startsWith('✓입금 완료'), lvDone);
      await popup.close();
      await waitText(page, '#txVerdict', '아무것도 보내지 않았', 15_000);
      await page.waitForTimeout(800);
      assert.equal(await flat(page, '#ledgerVerdict'), lvDone, '출금 창이 끝나며 입금 결과를 지우거나 덮었다');
    } finally { await untrap(); }
    await page.close();
  });

  await t('A#10 관리자 화면: 로그인 기록을 다시 읽지 못하면(500·닿지 못함) 보이던 목록을 지우지 않고 그 사유를 한 줄로 — "로그인 기록이 없습니다" 가 아니다', async () => {
    const p = await A.ctx.newPage(); await p.goto(`${rp.base}/admin`);
    await p.fill('#adminGate .gate-pwd', RP_ADMIN_SECRET); await p.click('#adminGate .gate-form button[type=submit]');
    await p.waitForSelector('#logins table', { timeout: 20_000 });
    const rows0 = await p.$$eval('#logins tbody tr', (l) => l.length); assert.ok(rows0 > 0);
    await p.route('**/api/mode3/logins', (r) => r.fulfill({ status: 500, contentType: 'application/json', body: '{"ok":false,"reason":"internal"}' }));
    await p.click('#refreshLogins');
    await p.waitForSelector('#loginsNote:not([hidden])', { timeout: 10_000 });
    assert.equal(await p.$$eval('#logins tbody tr', (l) => l.length), rows0, '목록이 지워졌다');
    await p.unroute('**/api/mode3/logins'); await p.route('**/api/mode3/logins', (r) => r.abort());
    await p.click('#refreshLogins'); await p.waitForTimeout(800);
    assert.ok((await flat(p, '#loginsNote')).includes('닿지 못했습니다'), await flat(p, '#loginsNote'));
    assert.equal(await p.$$eval('#logins tbody tr', (l) => l.length), rows0);
    await p.unroute('**/api/mode3/logins'); await p.close();
  });

  // ---- L10(2026-12-19 남긴 것 5부): 연결은 받고 답하지 않는 서비스 서버 — 버튼이 기다리는 요청의 상한. 시계는 Playwright 의 가짜 시계로 당긴다(AbortSignal.timeout 도 따른다).
  // 시계를 건 브라우저는 따로 둔다(앞 사례의 브라우저 A 에 걸면 그 뒤 사례의 시각이 어긋난다)
  /** 그 요청을 붙잡아 둔다. came: 처음 붙잡은 때, drop: 붙잡은 것을 끊고 가로채기를 푼다. */
  async function hold(target, pattern, pick = () => true) {
    const held = []; let seen = null; const came = new Promise((r) => { seen = r; });
    const handler = (route) => { if (!pick(route.request())) return route.continue(); held.push(route); seen(); };
    await target.route(pattern, handler);
    return { came, drop: async () => { await target.unroute(pattern, handler); for (const r of held) await r.abort().catch(() => {}); } };
  }
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  await t('L10 서비스 화면: 답하지 않는 서비스 서버에 낸 입금은 상한(120초) 뒤 "처리됐는지 확인하지 못했습니다" + 닿지 못했다는 사유 — "실패했습니다" 가 아니고, 버튼이 풀리고 잔액을 다시 읽는다(로그인 그대로)', async () => {
    const C = await newBrowserWith('c7'.repeat(32)); await C.ctx.clock.install();
    const page = await openPage(C.ctx); await loginOn(C, page, 'google-user-L10');   // 브라우저 A 와 다른 Google 계정(다른 패스키)
    const h = await hold(page, '**/api/mode3/ledger', (q) => (q.postData() ?? '').includes('deposit'));
    try {
      await page.click('#depositBtn'); await h.came;
      const n0 = C.reqs.length;
      await page.clock.fastForward(125_000);
      await waitText(page, '#ledgerVerdict', '처리됐는지 확인하지 못했습니다', 10_000);
      const v = await flat(page, '#ledgerVerdict'); assert.ok(v.includes('서비스 서버에 닿지 못했습니다') && !v.includes('실패했습니다'), v);
      assert.equal(await page.evaluate(() => document.getElementById('depositBtn').dataset.tourBusy ?? null), null, '버튼이 풀리지 않았다');
      const reread = () => C.reqs.slice(n0).some((r) => r.url.endsWith('/api/mode3/ledger') && r.body.includes('"balance"'));
      for (let i = 0; i < 20 && !reread(); i++) await sleep(250);
      assert.ok(reread(), '잔액을 다시 읽지 않았다');
      assert.equal(await loggedIn(page), true, '로그아웃됐다');
    } finally { await h.drop(); }
    await C.ctx.close();
  });
  await t('L10 서비스 관리자 화면: 답하지 않는 RP 서버에 낸 개봉 요청은 상한(120초) 뒤 "처리됐는지 확인하지 못했습니다" + "RP 서버에 닿지 못했습니다" — "개봉 요청 실패"·영문 원문이 아니다', async () => {
    const ctx = await browser.newContext(); await ctx.clock.install();
    const p = await ctx.newPage(); await p.goto(`${rp.base}/admin`);
    await p.fill('#adminGate .gate-pwd', RP_ADMIN_SECRET); await p.click('#adminGate .gate-form button[type=submit]');
    await p.waitForSelector('#adminGate', { state: 'hidden', timeout: 20_000 });
    const h = await hold(p, '**/api/mode3/open');
    try {
      await p.fill('#openPpid', '12345'); await p.click('#openBtn'); await h.came;
      await p.clock.fastForward(125_000);
      await waitText(p, '#openVerdict', '처리됐는지 확인하지 못했습니다', 10_000);
      const v = await flat(p, '#openVerdict'); assert.ok(v.includes('RP 서버에 닿지 못했습니다') && !v.includes('개봉 요청 실패') && !/signal|timed out|Failed to fetch/i.test(v), v);
    } finally { await h.drop(); }
    await ctx.close();
  });

  // ---- L19(2026-12-19 — 5·6부가 "같은 도우미를 지난다" 로 갈음한 자리를 화면에서 하나씩): 답하지 않는 서비스 서버 — 상한 뒤 참인 문장, 버튼을 다시 쓸 수 있음, 다시 읽기 ----
  const busyOf = (page, sel) => page.$eval(sel, (b) => b.dataset.tourBusy ?? b.dataset.busy ?? null);
  const readsAfter = (B, n0, path, method = null) => B.reqs.slice(n0).filter((r) => new URL(r.url).pathname === path && (!method || r.method === method)).length;
  const UNCONF = '처리됐는지 확인하지 못했습니다', UNREACHED = '서비스 서버에 닿지 못했습니다';
  await t('L19 서비스 화면: 답하지 않는 서버에 낸 구매·로그아웃·zkIdP 로그인 제출·zkLogin 방식 제출·보관 출금 — 상한 뒤 참인 문장, 버튼을 다시 쓸 수 있고 상태를 다시 읽는다', async () => {
    const C = await newBrowserWith('d1'.repeat(32)); await C.ctx.clock.install();
    const page = await openPage(C.ctx); await loginOn(C, page, 'google-user-L19');
    const bad = [];
    const check = (ok, msg) => { if (!ok) bad.push(msg); };
    // 구매(입금·구매 장부 — 120초)
    { const h = await hold(page, '**/api/mode3/ledger', (q) => (q.postData() ?? '').includes('buy:'));
      try {
        await page.fill('#buyAmount', '0.001'); await page.click('#buyBtn'); await h.came;
        const n0 = C.reqs.length;
        await page.clock.fastForward(125_000);
        await waitText(page, '#ledgerVerdict', UNCONF, 10_000);
        const v = await flat(page, '#ledgerVerdict'); check(v.includes(UNREACHED) && !v.includes('실패했습니다'), `구매: ${v}`);
        check((await busyOf(page, '#buyBtn')) === null, '구매: 버튼이 풀리지 않았다');
        for (let i = 0; i < 20 && !C.reqs.slice(n0).some((r) => r.url.endsWith('/api/mode3/ledger') && r.body.includes('"balance"')); i++) await sleep(250);
        check(C.reqs.slice(n0).some((r) => r.url.endsWith('/api/mode3/ledger') && r.body.includes('"balance"')), '구매: 잔액을 다시 읽지 않았다');
        check(await loggedIn(page), '구매: 로그아웃됐다');
      } finally { await h.drop(); } }
    // 로그아웃(15초) — 이 화면만 로그아웃했다고 말한다(서비스에는 닿지 않았다)
    { const h = await hold(page, '**/api/mode3/logout');
      try {
        await page.click('#logoutBtn'); await h.came;
        await page.clock.fastForward(20_000);
        await waitText(page, '#verdict', '서비스에 로그아웃을 알리지 못했습니다', 10_000);
        const v = await flat(page, '#verdict'); check(v.includes(UNREACHED) && v.includes('이 화면만 로그아웃했습니다'), `로그아웃: ${v}`);
        check(await page.$eval('#loginBtn', (b) => !b.hidden && b.offsetParent !== null), '로그아웃: 로그인 버튼이 보이지 않는다(다시 쓸 수 없다)');
      } finally { await h.drop(); } }
    // zkIdP 로그인 제출(120초) — 승인 창이 증명을 건넨 뒤 서비스가 답하지 않는다
    { const h = await hold(page, '**/api/mode3/login', (q) => q.method() === 'POST');
      try {
        google.setNextSub('google-user-L19'); google.setNextClaims({ email: 'google-user-L19@example.com', email_verified: true });
        await page.click('#loginBtn'); await page.waitForSelector('#loginModal:not([hidden])', { timeout: 15_000 });
        await Promise.all([C.ctx.waitForEvent('page'), page.click('#idpLoginBtn')]); await h.came;
        const n0 = C.reqs.length;
        await page.clock.fastForward(125_000);
        await waitText(page, '#verdict', UNCONF, 15_000);
        const v = await flat(page, '#verdict'); check(v.includes(UNREACHED) && !v.includes('로그인 실패'), `zkIdP 로그인 제출: ${v}`);
        check((await busyOf(page, '#loginBtn')) === null, 'zkIdP 로그인 제출: 로그인 버튼이 풀리지 않았다');
        for (let i = 0; i < 20 && readsAfter(C, n0, '/api/rp/me') === 0; i++) await sleep(250);
        check(readsAfter(C, n0, '/api/rp/me') > 0, 'zkIdP 로그인 제출: 로그인 상태를 다시 읽지 않았다');
      } finally { await h.drop(); } }
    // zkLogin 방식 제출(120초)
    { const h = await hold(page, '**/api/rp/zkl/login');
      try {
        google.setNextSub('google-user-L19'); google.setNextClaims({ email: 'google-user-L19@example.com', email_verified: true });
        await page.click('#loginBtn'); await page.waitForSelector('#loginModal:not([hidden])', { timeout: 15_000 });
        await Promise.all([C.ctx.waitForEvent('page'), page.click('#zklBtn')]); await h.came;
        const n0 = C.reqs.length;
        await page.clock.fastForward(125_000);
        await waitText(page, '#verdict', UNCONF, 15_000);
        const v = await flat(page, '#verdict'); check(v.includes(UNREACHED) && !v.includes('로그인 실패'), `zkLogin 방식 제출: ${v}`);
        for (let i = 0; i < 20 && readsAfter(C, n0, '/api/rp/me') === 0; i++) await sleep(250);
        check(readsAfter(C, n0, '/api/rp/me') > 0, 'zkLogin 방식 제출: 로그인 상태를 다시 읽지 않았다');
      } finally { await h.drop(); } }
    // 보관 출금(120초) — zkLogin 방식으로 로그인한 쿠키 세션
    { google.setNextSub('google-user-L19'); google.setNextClaims({ email: 'google-user-L19@example.com', email_verified: true });
      await page.click('#loginBtn'); await page.waitForSelector('#loginModal:not([hidden])', { timeout: 15_000 });
      await Promise.all([C.ctx.waitForEvent('page'), page.click('#zklBtn')]);
      await waitText(page, '#verdict', '로그인 성공', 120_000);
      const h = await hold(page, '**/api/rp/ledger', (q) => (q.postData() ?? '').includes('withdraw'));
      try {
        await page.fill('#txTo', TO); await page.fill('#txValue', '0.001'); await page.click('#txBtn'); await h.came;
        const n0 = C.reqs.length;
        await page.clock.fastForward(125_000);
        await waitText(page, '#txVerdict', '거래를 보냈을 수 있습니다', 10_000);
        const v = await flat(page, '#txVerdict'); check(v.includes(UNREACHED) && !v.includes('전송 실패'), `보관 출금: ${v}`);
        check((await busyOf(page, '#txBtn')) === null, '보관 출금: 버튼이 풀리지 않았다');
        for (let i = 0; i < 20 && !C.reqs.slice(n0).some((r) => r.url.endsWith('/api/rp/ledger') && r.body.includes('balance')); i++) await sleep(250);
        check(C.reqs.slice(n0).some((r) => r.url.endsWith('/api/rp/ledger') && r.body.includes('balance')), '보관 출금: 잔액을 다시 읽지 않았다');
      } finally { await h.drop(); } }
    assert.deepEqual(bad, []);
    await C.ctx.close();
  });
  await t('L19 서비스 관리자 화면: 답하지 않는 서버에 낸 추적 기록 개봉 요청 — 상한(120초) 뒤 "처리됐는지 확인하지 못했습니다" + "RP 서버에 닿지 못했습니다", 버튼이 풀린다', async () => {
    const ctx = await browser.newContext(); await ctx.clock.install();
    ctx.on('dialog', (d) => d.accept('L19 시험 사유'));
    // 이 격리 서비스는 추적 기록 등록부가 꺼져 있다 — 화면을 추적 기록 방식으로 그리게 서비스 정보에 등록부 주소만 더한다(요청은 붙잡아 서버로 보내지 않는다)
    await ctx.route('**/api/mode3/rp_info', async (r) => { const resp = await r.fetch(); const b = await resp.json(); await r.fulfill({ response: resp, body: JSON.stringify({ ...b, trace: { ...(b.trace ?? {}), registry: '0x00000000000000000000000000000000000000c1' } }) }); });
    const p = await ctx.newPage(); await p.goto(`${rp.base}/admin`);
    await p.fill('#adminGate .gate-pwd', RP_ADMIN_SECRET); await p.click('#adminGate .gate-form button[type=submit]');
    await p.waitForSelector('#traceOpenBtn:not([hidden])', { timeout: 20_000 });
    const h = await hold(p, '**/api/mode3/trace/open');
    try {
      await p.fill('#openPpid', '12345'); await p.click('#traceOpenBtn'); await h.came;
      await p.clock.fastForward(125_000);
      await waitText(p, '#openVerdict', UNCONF, 10_000);
      const v = await flat(p, '#openVerdict'); assert.ok(v.includes('RP 서버에 닿지 못했습니다') && !v.includes('개봉 요청 실패') && !/signal|timed out|Failed to fetch/i.test(v), v);
      assert.equal(await p.$eval('#traceOpenBtn', (b) => b.dataset.busy ?? null), null, '버튼이 풀리지 않았다');
    } finally { await h.drop(); }
    await ctx.close();
  });

  // ---- L21(2026-12-19 — 점검 A#7 재현 확인): 서비스 정보(rp_info)를 처음에 못 읽은 화면이 서버가 돌아온 뒤 새로 고침 없이 방식에 맞춰지는가 ----
  await t('L21 서비스 정보를 못 읽은 화면: 못 읽는 동안 선택 창에 "zkLogin 방식" 이 없고, 서버가 돌아오면 다시 읽기(5초)를 기다리지 않고 누른 "로그인" 의 선택 창에 "zkLogin 방식으로 로그인" 과 그 설명이 보인다', async () => {
    const p0 = await openPage(A.ctx); if (await loggedIn(p0)) { await p0.click('#logoutBtn'); await p0.waitForSelector('#loginBtn:not([hidden])'); } await p0.close();
    const page = await A.ctx.newPage();
    await page.route('**/api/mode3/rp_info', (r) => r.abort());
    await page.goto(`${rp.base}/`);
    await waitText(page, '#verdict', '로그인 상태를 읽지 못했습니다', 15_000);
    const shown = (id) => page.evaluate((x) => document.getElementById(x)?.checkVisibility() === true, id);
    await page.click('#loginBtn'); await page.waitForSelector('#loginModal:not([hidden])', { timeout: 15_000 });
    assert.equal(await shown('zklBtn'), false, '방식을 모르는데 "zkLogin 방식" 버튼이 보인다');
    await page.keyboard.press('Escape'); await page.waitForSelector('#loginModal', { state: 'hidden', timeout: 5_000 });
    await page.unroute('**/api/mode3/rp_info');
    await page.click('#loginBtn'); await page.waitForSelector('#loginModal:not([hidden])', { timeout: 15_000 });
    await page.waitForFunction(() => document.getElementById('zklBtn')?.checkVisibility() === true, null, { timeout: 5_000 }).catch(() => {});
    assert.deepEqual({ btn: await shown('zklBtn'), desc: await shown('zklDesc'), idp: await shown('idpLoginBtn'), wrapper: await page.evaluate(() => document.documentElement.dataset.rpWrapper) }, { btn: true, desc: true, idp: true, wrapper: '1' });
    await page.keyboard.press('Escape');
    await page.close();
  });

  // ---- 요구 반영 점검 3차(2026-12-20) 판정 S14·S10 — S10 은 서비스를 다시 띄우므로 맨 끝에 둔다 ----
  await t('S14 다시 확인 승인 창이 열린 채 "로그아웃" — 그 창도 닫힌다(그전에는 출금 창만 닫았다)', async () => {
    const page = await freshLogin(A);
    // 다른 사람의 로그인(발급)이 등록부를 바꾼다 — 이 세션의 입금은 다시 확인(revalidate_required)을 부른다
    const O = await newBrowserWith('b5'.repeat(32));
    try { const op = await openPage(O.ctx); await loginOn(O, op, 'google-user-S14'); await op.close(); } finally { await O.ctx.close(); }
    await stack.relayIfBehind?.();
    const untrap = await chainTrap(A, 'hold');   // 승인 창이 패스키·증명까지 가지 않고 열린 채 머문다
    try {
      const [popup] = await Promise.all([A.ctx.waitForEvent('page', { timeout: 60_000 }), page.click('#depositBtn')]);
      await waitText(page, '#ledgerVerdict', '다시 확인', 30_000);
      await page.click('#logoutBtn'); await page.waitForSelector('#loginBtn:not([hidden])', { timeout: 15_000 });
      await popup.waitForEvent('close', { timeout: 15_000 }).catch(() => {});
      assert.equal(popup.isClosed(), true, '로그아웃 뒤에도 다시 확인 창이 열려 있다');
    } finally { await untrap(); }
    await page.close();
  });
  await t('S10 서비스가 다시 시작돼 이 로그인을 모르는 채 새로 고치면 로그인된 화면으로 열고 입금은 "서비스가 이 로그인을 모릅니다" — 로그아웃 버튼을 눌러야 로그아웃; 서비스 정보·목록을 못 읽어도 로그인된 화면; 로그인 쿠키는 30일 수명', async () => {
    const page = await freshLogin(A);
    const ck = (await A.ctx.cookies(rp.base)).find((c) => c.name.endsWith('.sid'));
    assert.ok(ck && ck.expires > Date.now() / 1000 + 29 * 86400, `세션 쿠키(브라우저를 닫으면 사라진다): ${j(ck)}`);
    const rs = await savedRs(page);
    await stack.restartRp();
    assert.equal(await serverHas(rs), false, '시험 전제: 다시 띄운 서비스가 그 세션을 안다');
    await page.reload();
    await page.waitForFunction(() => document.getElementById('logoutBtn')?.offsetParent !== null, null, { timeout: 15_000 }).catch(() => {});
    assert.equal(await loggedIn(page), true, '로그아웃 버튼을 누르지 않았는데 로그아웃된 화면이다');
    assert.equal(await savedRs(page), rs, '저장된 로그인을 지웠다');
    await page.click('#depositBtn');
    const v = await settled(page, '#ledgerVerdict');
    assert.ok(v.includes('서비스가 이 로그인을 모릅니다') && v.includes('로그아웃'), v);
    assert.equal(await loggedIn(page), true);
    // 서비스 서버를 읽지 못한 새로 고침도 로그인된 화면
    await page.route('**/api/mode3/sessions', (r) => r.abort());
    await page.reload();
    await page.waitForFunction(() => document.getElementById('logoutBtn')?.offsetParent !== null, null, { timeout: 15_000 }).catch(() => {});
    assert.equal(await loggedIn(page), true, '목록을 읽지 못한 새로 고침이 로그아웃된 화면이다');
    await page.unroute('**/api/mode3/sessions');
    await page.click('#logoutBtn'); await page.waitForSelector('#loginBtn:not([hidden])', { timeout: 15_000 });
    await page.reload(); await page.waitForTimeout(1500);
    assert.equal(await loggedIn(page), false, '로그아웃했는데 되살아났다');
    await page.close();
  });
} finally {
  await browser.close().catch(() => {});
  await stack.stop();
  chainRead.destroy?.();
}
if (failed) { console.error(`\n${failed}건 실패`); process.exit(1); }
console.log('\n모두 통과');
process.exit(0);
