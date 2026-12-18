// tests/test_mode3_robust_service_browser.mjs — 서비스 화면의 이상행동(2026-12-19 점검 A — "어떤 이상행동을 해도 동작 후 실패"): 순서 밖의 누름·주소·탭·저장소·끊긴 서버에서
// 결과 칸에 사유 문장이 나오거나 실제 거래가 체인에서 거절되는지, 스스로 로그아웃하지 않는지. tests/test_mode3_user_wrapper_browser.mjs 와 같은 배치(래퍼 방식 zkIdP + 서비스 하나,
// 대역 Google·결정적 WebAuthn 스텁). hardhat :8545, build/mode3, Chrome 필요(browser 그룹).
//   node tests/test_mode3_robust_service_browser.mjs   (MODE3_CASES=정규식 — 그 사례만, MODE3_BROWSER_DEBUG=1 — 콘솔)
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { chromium } from '@playwright/test';
import { ethers } from 'ethers';
import { startIsolatedMode3Stack } from './helpers/isolated_mode3_stack.mjs';
import { buildWebAuthnStub } from './helpers/webauthn_stub.js';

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
  walletEnv: { MODE3_WALLET_SECRETS: 'passkey-web', MODE3_WRAPPER: '1', MODE3_WRAPPER_CLIENT_ID: 'mode3-test-client' }, rpEnv: { MODE3_WALLET_KIND: 'zkwrapper', MODE3_EXPLORER_URL: EXPLORER, MODE3_ROOT_WINDOW: '0' },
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
/** 로그아웃된 화면에서 zkIdP 로그인을 끝까지(처음이면 패스키 만들기) — 승인 창을 돌려준다(이미 닫혔을 수 있다). */
async function loginOn(B, page) {
  google.setNextSub('google-user-R'); google.setNextClaims({ email: 'robust@example.com', email_verified: true });
  await page.click('#loginBtn'); await page.waitForSelector('#loginModal:not([hidden])', { timeout: 15_000 });
  const [popup] = await Promise.all([B.ctx.waitForEvent('page'), page.click('#idpLoginBtn')]);
  if (B.hits.create === 0) { await popup.waitForSelector('#authWrapPasskeyBtn', { timeout: 30_000 }); await popup.click('#authWrapPasskeyBtn'); }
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
try {
  const A = await newBrowserWith('b3'.repeat(32));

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
} finally {
  await browser.close().catch(() => {});
  await stack.stop();
  chainRead.destroy?.();
}
if (failed) { console.error(`\n${failed}건 실패`); process.exit(1); }
console.log('\n모두 통과');
process.exit(0);
