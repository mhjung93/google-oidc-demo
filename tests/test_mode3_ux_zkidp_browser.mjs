// tests/test_mode3_ux_zkidp_browser.mjs — zkIdP 방식 화면의 사용성(2026-12-28, 사용성·UI 셀프 피드백의 권고를 사용자가 받음):
// 키보드 초점(2초 주기 다시 그리기·창)·좁은 화면·낭독 속성·되돌릴 수 없는 동작의 안전장치(대상이 든 확인 창, 끝낸 세션 표시, 승인 창 닫기)·관리자 화면의 전체 플로우 그림이
// 실제 브라우저에서 그런지 본다. 격리 스택(zkIdP 래퍼 + 서비스 둘) + Chrome. 감사자 화면은 격리 스택에 감사자 프로세스가 없어 목록 응답을 가로채 그린다.
// :8545·build/mode3 · Chrome 필요. (browser)
//   node tests/test_mode3_ux_zkidp_browser.mjs
import assert from 'node:assert/strict';
import { chromium } from '@playwright/test';
import { startIsolatedMode3Stack } from './helpers/isolated_mode3_stack.mjs';
import { buildWebAuthnStub } from './helpers/webauthn_stub.js';

const ONLY = process.env.MODE3_CASES ? new RegExp(process.env.MODE3_CASES) : null;
let fails = 0; async function t(n, f) { if (ONLY && !ONLY.test(n)) return; try { await f(); console.log('ok  ', n); } catch (e) { fails++; console.log('FAIL', n, '\n    ', e.stack ?? e.message); } }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const SHOTS = process.env.MODE3_SHOT_DIR || null;
const shot = (page, name, full = true) => (SHOTS ? page.screenshot({ path: `${SHOTS}/${name}.png`, fullPage: full }).catch(() => {}) : Promise.resolve());
const waitText = (page, sel, needle, timeout = 120_000) => page.waitForFunction(([s, n]) => (document.querySelector(s)?.textContent ?? '').includes(n), [sel, needle], { timeout });
const inside = (page, hostSel) => page.evaluate((s) => Boolean(document.querySelector(s)?.contains(document.activeElement)) && document.activeElement !== document.body, hostSel);
/** 쪽 전체의 가로 넘침(문서 폭 − 창 폭). */
const overflowX = (page) => page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
/** 보이는 입력 칸 가운데 이름(label·aria-label·aria-labelledby·title)이 없는 것. */
const unlabeled = (page) => page.evaluate(() => [...document.querySelectorAll('input, select, textarea')].filter((e) => e.checkVisibility?.() && e.type !== 'hidden')
  .filter((e) => !(e.labels?.length) && !e.getAttribute('aria-label') && !e.getAttribute('aria-labelledby') && !e.title).map((e) => `${e.tagName.toLowerCase()}#${e.id || '?'}`));
const gateIn = async (p, secret) => { await p.waitForSelector('#adminGate .gate-pwd', { state: 'visible', timeout: 15_000 }); await p.fill('#adminGate .gate-pwd', secret); await p.click('#adminGate .gate-form button[type=submit]'); await p.waitForFunction(() => !document.body.classList.contains('admin-locked'), null, { timeout: 15_000 }); };

let browser = null, stack = null;
try {
  for (const opts of [{ channel: 'chrome' }, {}]) { try { browser = await chromium.launch(opts); break; } catch { browser = null; } }
  if (!browser) throw new Error('BLOCKED: 브라우저(Chrome·Chromium)를 띄우지 못했다');
  const EXPLORER = 'http://explorer.test', KIND = 'zkwrapper';
  stack = await startIsolatedMode3Stack({ userMode: 'zkwrapper', walletHost: 'localhost', wrapper: true, autoRelay: true,
    walletEnv: { MODE3_WALLET_SECRETS: 'passkey-web', MODE3_WRAPPER: '1', MODE3_WRAPPER_CLIENT_ID: 'mode3-test-client' }, rpEnv: { MODE3_WALLET_KIND: KIND, MODE3_EXPLORER_URL: EXPLORER, MODE3_ROOT_WINDOW: '0' },
    ciaEnv: { MODE3_WALLET_KIND: 'passkey-web', MODE3_OIDC_REDIRECT_URI: '{walletOrigin}/google-relay', MODE3_EXPLORER_URL: EXPLORER },
    extraRps: [{ name: 'zkTWO', env: { MODE3_WALLET_KIND: KIND, MODE3_EXPLORER_URL: EXPLORER, MODE3_ALLOWED_COUNTRIES: 'KR,JP', MODE3_REQUIRE_DISCLOSURE: '1', MODE3_ROOT_WINDOW: '0' } }] });
  const { cia, wallet, rp } = stack, rp2 = stack.rps[1], google = stack.oidc;

  const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  await ctx.route('**/attr/dist/reset.json', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: '{"epoch":"test-epoch","walletKind":"zkwrapper"}' }));
  await ctx.exposeFunction('__webauthnHit', () => {});
  await ctx.addInitScript({ content: buildWebAuthnStub({ secretHex: 'a7'.repeat(32), extraSecrets: [] }) });
  const dialogs = [], box = { dismissNext: 0 };
  ctx.on('dialog', (d) => { dialogs.push(d.message()); if (box.dismissNext > 0) { box.dismissNext--; d.dismiss().catch(() => {}); } else d.accept().catch(() => {}); });
  const asUserA = () => { google.setNextSub('google-user-A'); google.setNextClaims({ email: 'jihoo@example.com', email_verified: true }); };

  // ---------- 서비스 화면 ----------
  const rpPage = await ctx.newPage(); await rpPage.goto(`${rp.base}/`); await rpPage.waitForSelector('#loginBtn:not([hidden])', { timeout: 20_000 });
  await t('서비스: 로그인 창을 열면 초점이 창 안에 있고, Tab 이 창 안에서 돌고, Esc 로 닫히면 초점이 연 단추로 돌아온다', async () => {
    await rpPage.focus('#loginBtn'); await rpPage.keyboard.press('Enter'); await rpPage.waitForSelector('#loginModal:not([hidden])', { timeout: 15_000 });
    await rpPage.waitForFunction(() => document.getElementById('loginModal').contains(document.activeElement), null, { timeout: 3_000 }).catch(() => {});
    assert.equal(await inside(rpPage, '#loginModal'), true, '창을 연 뒤 초점이 창 밖에 있다');
    for (let i = 0; i < 12; i++) { await rpPage.keyboard.press('Tab'); assert.equal(await inside(rpPage, '#loginModal'), true, `Tab ${i + 1}번째에 초점이 창 밖으로 나갔다`); }
    for (let i = 0; i < 3; i++) { await rpPage.keyboard.press('Shift+Tab'); assert.equal(await inside(rpPage, '#loginModal'), true, `Shift+Tab ${i + 1}번째에 초점이 창 밖으로 나갔다`); }
    await rpPage.keyboard.press('Escape');
    await rpPage.waitForFunction(() => document.getElementById('loginModal').hidden, null, { timeout: 3_000 });
    assert.equal(await rpPage.evaluate(() => document.activeElement?.id), 'loginBtn', '닫은 뒤 초점이 연 단추로 돌아오지 않았다');
  });
  if (!(await rpPage.$eval('#loginModal', (m) => m.hidden))) await rpPage.click('#loginModalClose');
  await t('서비스: 로그인 실패 결과 상자가 아래 제목에 붙지 않는다(간격 12px 이상)', async () => {
    await rpPage.click('#loginBtn'); await rpPage.waitForSelector('#loginModal:not([hidden])');
    const [pop] = await Promise.all([ctx.waitForEvent('page'), rpPage.click('#idpLoginBtn')]);
    await pop.close();
    await rpPage.waitForFunction(() => document.getElementById('verdict').classList.contains('bad'), null, { timeout: 60_000 });
    if (!(await rpPage.$eval('#loginModal', (m) => m.hidden))) await rpPage.click('#loginModalClose');
    const gap = await rpPage.evaluate(() => { const v = document.getElementById('verdict').getBoundingClientRect();
      const below = [...document.querySelectorAll('h2, h3')].filter((h) => h.checkVisibility?.()).map((h) => h.getBoundingClientRect()).filter((r) => r.top >= v.top && Math.abs(r.left - v.left) < 80).sort((a, b) => a.top - b.top)[0];
      return below ? Math.round(below.top - v.bottom) : null; });
    await shot(rpPage, 'ux_rp_login_failed', false);
    assert.ok(gap !== null && gap >= 12, `결과 상자와 아래 제목 사이가 ${gap}px 이다`);
  });
  await t('서비스: 결과 칸이 낭독된다(role=status)', async () => {
    const roles = await rpPage.evaluate(() => ['verdict', 'txVerdict'].map((id) => document.getElementById(id)?.getAttribute('role')));
    assert.deepEqual(roles, ['status', 'status']);
  });
  // 로그인(처음 — 패스키를 만든다)
  asUserA();
  await rpPage.click('#loginBtn'); await rpPage.waitForSelector('#loginModal:not([hidden])');
  await Promise.all([ctx.waitForEvent('page'), rpPage.click('#idpLoginBtn')]);
  await waitText(rpPage, '#verdict', '로그인 성공');
  await t('서비스: 로그인한 뒤 좁은 화면(390px)에서 머리띠의 메뉴가 제 줄에 한 줄로 놓이고 쪽이 옆으로 밀리지 않는다', async () => {
    await rpPage.setViewportSize({ width: 390, height: 800 }); await sleep(300);
    const m = await rpPage.evaluate(() => { const menu = document.querySelector('.nav-menu'), links = [...menu.querySelectorAll('a')].filter((a) => a.checkVisibility?.()).map((a) => Math.round(a.getBoundingClientRect().top));
      return { width: Math.round(menu.getBoundingClientRect().width), tops: [...new Set(links)], vw: window.innerWidth }; });
    await shot(rpPage, 'ux_rp_narrow_logged_in', false);
    await rpPage.setViewportSize({ width: 1280, height: 800 });
    assert.ok(m.width >= m.vw - 40, `메뉴 폭이 ${m.width}px 이다(창 ${m.vw}px) — 제 줄을 차지하지 못했다`);
    assert.equal(m.tops.length, 1, `메뉴 링크가 여러 줄에 놓였다: ${m.tops.join(', ')}`);
    await rpPage.setViewportSize({ width: 390, height: 800 }); const ov = await overflowX(rpPage); await rpPage.setViewportSize({ width: 1280, height: 800 });
    assert.ok(ov <= 0, `쪽이 ${ov}px 옆으로 넘친다`);
  });

  // ---------- 낱말·이름(2026-12-28 권고 4): 조건은 실제로 검사하는 것을 말하고 승인 창과 같은 숫자·코드를 쓴다 ----------
  const YEAR = new Date().getUTCFullYear() - 19;   // 서비스가 보내는 출생연도의 위 끝(올해 − 최소 나이, UTC)
  await t('조건의 이름: 조건 서비스의 로그인 카드가 "출생연도 Y년 이하(연 나이 19세 이상)" 와 나라 이름(코드)를 말한다 — "만 19세" 라고 하지 않는다', async () => {
    const p2 = await ctx.newPage(); await p2.goto(`${rp2.base}/`); await p2.waitForSelector('#loginBtn:not([hidden])', { timeout: 20_000 });
    await p2.waitForFunction(() => /출생연도/.test(document.getElementById('loginPolicy').textContent), null, { timeout: 10_000 });   // 방식(zkIdP)이 정해진 뒤의 글 — 다른 방식의 문장에도 "거주자" 는 있다
    const pol = await p2.$eval('#loginPolicy', (e) => e.textContent); await p2.close();
    assert.ok(pol.includes(`출생연도 ${YEAR}년 이하(연 나이 19세 이상)`), pol);
    assert.ok(pol.includes('한국(KR)·일본(JP)'), pol);
    assert.equal(/만 ?19세/.test(pol), false, pol);
  });
  await t('서비스: /common/demo.js 가 뜨지 않아도(대역 Demo) 로그인 창이 오류 없이 열리고 Esc 로 닫힌다', async () => {
    const p2 = await ctx.newPage(); const errs = []; p2.on('pageerror', (e) => errs.push(e.message));
    await p2.route('**/common/demo.js', (r) => r.abort());
    try {
      await p2.goto(`${rp2.base}/`); await p2.waitForSelector('#loginBtn:not([hidden])', { timeout: 20_000 });
      assert.equal(await p2.evaluate(() => typeof window.Demo), 'undefined', '전제: demo.js 가 실렸다');
      await p2.click('#loginBtn'); await p2.waitForSelector('#loginModal:not([hidden])', { timeout: 15_000 });
      await p2.keyboard.press('Escape');
      const closed = await p2.waitForFunction(() => document.getElementById('loginModal').hidden, null, { timeout: 3_000 }).then(() => true, () => false);
      assert.deepEqual({ closed, errs }, { closed: true, errs: [] });
    } finally { await p2.close(); }
  });
  // ---------- 승인 창: 실패한 뒤 읽는 동안 닫히지 않고, 닫기 단추가 있다 ----------
  await t('승인 창: 실패한 뒤 창 안에서 굴리거나 누르면(읽는 중) 스스로 닫히지 않고, "닫기" 단추로 닫는다', async () => {
    const p2 = await ctx.newPage(); await p2.goto(`${rp2.base}/`); await p2.waitForSelector('#loginBtn:not([hidden])', { timeout: 20_000 });
    asUserA();
    await p2.click('#loginBtn'); await p2.waitForSelector('#loginModal:not([hidden])');
    const [pop] = await Promise.all([ctx.waitForEvent('page'), p2.click('#idpLoginBtn')]);
    await p2.waitForFunction(() => document.getElementById('verdict').classList.contains('bad'), null, { timeout: 120_000 });   // 속성을 저장하지 않은 계정 — 조건 증명이 실패한다
    assert.equal(pop.isClosed(), false, '실패하자마자 창이 닫혔다');
    const asked = await pop.$eval('#authSummary', (e) => e.textContent);   // 승인 창의 "요청한 조건" — 서비스 카드와 같은 해·같은 나라 코드
    assert.ok(asked.includes(`–${YEAR}`) && asked.includes('KR') && asked.includes('JP'), `승인 창의 조건 줄: ${asked}`);
    await pop.mouse.move(120, 160); await pop.mouse.wheel(0, 40);
    await pop.waitForSelector('#authCloseBtn:not([hidden])', { timeout: 3_000 });
    await sleep(4_000);
    assert.equal(pop.isClosed(), false, '읽는 중인데(창 안에서 굴렸다) 3초 뒤 스스로 닫혔다');
    await shot(pop, 'ux_popup_failed', false);
    await Promise.all([pop.waitForEvent('close', { timeout: 5_000 }), pop.click('#authCloseBtn')]);
    await p2.close();
  });

  // ---------- /user ----------
  const up = await ctx.newPage(); await up.goto(`${wallet.base}/user`);
  await up.waitForFunction(() => ['locked', 'open'].includes(document.body.dataset.wrapView), null, { timeout: 20_000 });
  if (await up.evaluate(() => document.body.dataset.wrapView) === 'locked') { await up.click('#userUnlockBtn'); await up.waitForFunction(() => document.body.dataset.wrapView === 'open', null, { timeout: 30_000 }); }
  await up.waitForSelector('#sessionActions .session-box', { timeout: 20_000 });
  await t('/user: "이 세션 끝내기" 에 둔 초점이 2초 주기 다시 읽기에도 그 단추에 남는다', async () => {
    assert.equal(await up.evaluate(() => { const b = document.querySelector('#sessionActions .session-box button.danger'); b.focus(); window.__endBtn = b; return document.activeElement === b; }), true);
    for (const ms of [2_600, 2_100]) { await sleep(ms); const st = await up.evaluate(() => ({ same: document.activeElement === window.__endBtn, connected: window.__endBtn.isConnected, on: document.activeElement?.tagName }));
      assert.deepEqual(st, { same: true, connected: true, on: 'BUTTON' }, '초점이 단추에서 떨어졌다'); }
  });
  await t('/user: 증명 "보기" 창을 열면 초점이 창 안에 있고, Esc 로 닫히면 초점이 누른 단추로 돌아온다', async () => {
    await up.evaluate(() => { const f = document.getElementById('proofsFold'); if (f) f.open = true; });
    await up.waitForSelector('#proofsList button.proof-view', { timeout: 20_000 });
    await up.evaluate(() => { const b = document.querySelector('#proofsList button.proof-view'); b.focus(); window.__viewBtn = b; });
    await up.keyboard.press('Enter'); await up.waitForSelector('#proofModal:not([hidden])', { timeout: 15_000 });
    await up.waitForFunction(() => document.getElementById('proofModal').contains(document.activeElement), null, { timeout: 3_000 }).catch(() => {});
    assert.equal(await inside(up, '#proofModal'), true, '창을 연 뒤 초점이 창 밖에 있다');
    for (let i = 0; i < 10; i++) { await up.keyboard.press('Tab'); assert.equal(await inside(up, '#proofModal'), true, `Tab ${i + 1}번째에 초점이 창 밖으로 나갔다`); }
    await shot(up, 'ux_user_proof_modal', false);
    await up.keyboard.press('Escape');
    await up.waitForFunction(() => document.getElementById('proofModal').hidden, null, { timeout: 3_000 });
    assert.equal(await up.evaluate(() => document.activeElement === window.__viewBtn), true, '닫은 뒤 초점이 누른 "보기" 단추로 돌아오지 않았다');
  });
  if (!(await up.$eval('#proofModal', (m) => m.hidden))) await up.click('#proofCloseBtn');   // 위가 실패해 창이 남았으면 닫는다 — 뒤의 사례를 가리지 않게
  await t('이름 하나: 서비스 "내 자산" 과 /user 세션 상자가 그 0x 주소를 같은 이름("계정 주소(PPID 계정)")으로 부른다', async () => {
    const svc = (await rpPage.$eval('#ppidAddrLabel', (e) => e.textContent)).trim();
    const rows = await up.evaluate(() => [...document.querySelectorAll('#sessionActions .session-box:first-child .kv dt')].map((d) => d.textContent.trim()));
    assert.equal(svc, '계정 주소(PPID 계정)');
    assert.ok(rows.includes('계정 주소(PPID 계정)') && rows.includes('PPID'), rows.join(' | '));
    assert.equal(rows.includes('PPID 스마트 계정 주소'), false, rows.join(' | '));
  });
  const TERMS = ['PPID', '계정 주소(PPID 계정)', '자격증명', '등록부', '세션 키', 'nonce · c', 'π_RP · π_tx', 'salt'];
  const glossary = (page) => page.evaluate(() => { const g = document.getElementById('glossary'); if (!g || !g.checkVisibility?.()) return null; g.open = true;
    return { title: g.querySelector('summary')?.textContent.trim(), terms: [...g.querySelectorAll('dt')].map((d) => d.textContent.trim()), empty: [...g.querySelectorAll('dd')].filter((d) => d.textContent.trim().length < 20).length, text: g.textContent }; });
  await t('낱말 풀이: 서비스 화면과 /user 바닥에 같은 여덟 낱말의 풀이가 있고(접힌 목록), 영어 화면에서는 영어다', async () => {
    for (const [name, page] of [['서비스', rpPage], ['/user', up]]) { const g = await glossary(page); assert.ok(g, `${name}: 낱말 풀이가 보이지 않는다`); assert.equal(g.title, '낱말 풀이', name); assert.deepEqual(g.terms, TERMS, name); assert.equal(g.empty, 0, `${name}: 빈 풀이`);
      assert.ok(g.text.includes('세션 키가 여럿이어도') && !g.text.includes('한 세션 키가 보낸'), `${name}: nonce 는 세션 키별이 아니라 계정 하나의 번호다 — ${g.text.slice(g.text.indexOf('nonce'), g.text.indexOf('nonce') + 160)}`);
      // 바닥에 있다 — 그 아래에 보이는 카드가 없다
      assert.equal(await page.evaluate(() => { const g = document.getElementById('glossary').getBoundingClientRect(); return [...document.querySelectorAll('main section.card')].filter((c) => c.checkVisibility?.()).every((c) => c.getBoundingClientRect().bottom <= g.top + 1); }), true, `${name}: 낱말 풀이 아래에 카드가 있다`); }
    await shot(up, 'ux_user_glossary');
    const ep = await ctx.newPage();
    try { await ep.goto(`${rp.base}/?lang=en`); await ep.waitForSelector('#glossary', { state: 'visible', timeout: 20_000 }); const g = await glossary(ep);
      assert.equal(g.title, 'Glossary'); assert.equal(g.terms.length, TERMS.length); assert.equal(/[가-힣]/.test(g.text), false, `영어 화면의 낱말 풀이에 한글: ${g.text.slice(0, 200)}`); assert.equal(/one session key has sent/.test(g.text), false, 'nonce 풀이(영어)'); }
    finally { await ep.goto(`${rp.base}/?lang=ko`).catch(() => {}); await ep.close(); }
  });
  await t('/user: 보이는 입력 칸에 모두 이름이 있고, 결과 칸이 낭독된다(role=status)', async () => {
    assert.deepEqual(await unlabeled(up), [], '이름 없는 입력 칸');
    const bare = await up.evaluate(() => [...document.querySelectorAll('[id$="Verdict"], .verdict')].filter((e) => e.getAttribute('role') !== 'status').map((e) => e.id || e.className));
    assert.deepEqual(bare, [], 'role=status 가 없는 결과 칸');
  });
  await t('/user: "내 계정 폐기" 와 "모두 지우기" 가 떨어져 있고 저마다 무엇을 하는지 한 줄이 붙어 있다', async () => {
    const r = await up.evaluate(() => { const a = document.getElementById('wrapRevokeAccountBtn'), b = document.getElementById('wipeBtn'), ra = a.getBoundingClientRect(), rb = b.getBoundingClientRect();
      const note = (id) => { const e = document.getElementById(id); return e && e.checkVisibility?.() ? e.textContent.trim() : ''; };
      return { shown: a.checkVisibility?.() && b.checkVisibility?.(), sameRow: Math.abs(ra.top - rb.top) < 8, apart: Math.round(Math.abs(ra.top - rb.top)), wipeNote: note('wipeNote'), revokeNote: note('revokeAccountNote') }; });
    await shot(up, 'ux_user_open');
    assert.equal(r.shown, true, '두 단추가 보이지 않는다');
    assert.equal(r.sameRow, false, '두 빨간 단추가 한 줄에 나란히 있다');
    assert.ok(r.apart >= 40, `두 단추 사이가 ${r.apart}px 뿐이다`);
    assert.ok(r.wipeNote.includes('이 브라우저'), `"모두 지우기" 의 설명: "${r.wipeNote}"`);
    assert.ok(r.revokeNote.includes('자산') && r.revokeNote.includes('되돌릴 수 없') && r.revokeNote.includes('관리자가 계정을 되살리지 않는 한'), `"내 계정 폐기" 의 설명: "${r.revokeNote}"`);
  });
  await t('/user: "내 계정 폐기" 확인 창은 자산을 다시 움직일 수 없다는 말을 맨 앞 항목에 둔다', async () => {
    box.dismissNext = 1; const n0 = dialogs.length;
    await up.click('#wrapRevokeAccountBtn'); await sleep(500);
    assert.equal(dialogs.length, n0 + 1, '확인 창이 뜨지 않았다');
    const msg = dialogs.at(-1), first = msg.indexOf('①'), second = msg.indexOf('②'), asset = msg.indexOf('자산');
    assert.ok(first >= 0 && second > first && asset > first && asset < second, `자산 문장이 ① 에 있지 않다: ${msg}`);
    assert.ok(msg.slice(first, second).includes('관리자가 계정을 되살리지 않는 한'), `① 이 관리자의 되살리기를 말하지 않는다: ${msg.slice(first, second)}`);
  });
  await t('/user: 끝낸 세션의 상자는 끝난 것으로 보인다(머리의 "끝냄" 표시 · 흐린 상자 — 아래 줄 "끝냄 — 체인에 기록됨" 과 같은 낱말) — 단추는 그대로 있다', async () => {
    assert.equal(await up.evaluate(() => document.querySelectorAll('#sessionActions .session-box.ended').length), 0, '끝내기 전인데 끝난 상자가 있다');
    await up.click('#sessionActions .session-box button.danger');
    await up.waitForSelector('#sessionActions .session-box.ended', { timeout: 120_000 });
    const r = await up.evaluate(() => { const b = document.querySelector('#sessionActions .session-box.ended'), badge = b.querySelector('.session-head .badge');
      return { badge: badge?.textContent.trim() ?? null, endBtn: Boolean(b.querySelector('button.danger') && !b.querySelector('button.danger').disabled), live: document.querySelectorAll('#sessionActions .session-box:not(.ended) .session-head .badge').length }; });
    await shot(up, 'ux_user_session_ended');
    assert.equal(r.badge, '끝냄', `머리의 표시: ${r.badge}`);
    assert.equal(r.endBtn, true, '끝낸 세션의 단추가 없어졌거나 꺼졌다(단추는 늘 활성)');
    assert.equal(r.live, 0, '끝나지 않은 세션에도 "끝냄" 표시가 붙었다');
  });
  await t('/user: 잠긴 화면의 "패스키로 열 수 없나요?" 안내가 남은 자산을 말한다', async () => {
    await up.click('#userLockBtn'); await up.waitForFunction(() => document.body.dataset.wrapView === 'locked', null, { timeout: 15_000 });
    await up.waitForSelector('#userLockLost:not([hidden])', { timeout: 15_000 });
    await up.evaluate(() => { document.getElementById('userLockLost').open = true; });
    const note = await up.$eval('#userLockLostNote', (e) => e.textContent);
    await shot(up, 'ux_user_locked');
    assert.ok(note.includes('자산') && note.includes('관리자가 계정을 되살리지 않는 한'), `안내: ${note}`);
    assert.equal(await up.evaluate(() => document.getElementById('glossary')?.checkVisibility?.() ?? false), false, '잠긴 화면에 낱말 풀이가 보인다(잠김 = 잠금 카드만)');
  });
  await t('홈: "사용자 페이지" 가 채워진 단추로 보이고 "관리자 화면" 은 테두리 단추로 남는다', async () => {
    const hp = await ctx.newPage(); await hp.goto(`${wallet.base}/`); await hp.waitForSelector('#homeGuide:not([hidden])', { timeout: 20_000 });
    const r = await hp.evaluate(() => { const bg = (id) => getComputedStyle(document.getElementById(id)).backgroundColor; return { user: bg('homeUserLink'), admin: bg('homeAdminLink'), gloss: document.getElementById('glossary')?.checkVisibility?.() ?? false }; });
    await shot(hp, 'ux_home');
    await hp.close();
    const clear = (c) => c === 'transparent' || /rgba\(.*,\s*0\)$/.test(c);
    assert.equal(clear(r.user), false, `"사용자 페이지" 의 바탕: ${r.user}`);
    assert.equal(clear(r.admin), true, `"관리자 화면" 의 바탕: ${r.admin}`);
    assert.equal(r.gloss, false, '홈에 낱말 풀이가 보인다(홈은 쓰는 법만)');
  });

  // ---------- 전체 플로우 화면 ----------
  await t('전체 플로우: 390px 에서 쪽이 옆으로 넘치지 않고, 세 칸 판이 한 칸씩 쌓이고, 순서도는 읽을 만한 폭으로 옆으로 밀어 본다', async () => {
    const fp = await ctx.newPage(); await fp.setViewportSize({ width: 390, height: 800 }); await fp.goto(`${wallet.base}/common/flow.html`); await fp.waitForSelector('#seqZk', { timeout: 20_000 }); await sleep(800);
    const r = await fp.evaluate(() => { const know = [...document.querySelectorAll('.know')].filter((k) => k.checkVisibility?.()).at(-1), cells = [...know.children].map((c) => c.getBoundingClientRect());
      const svg = document.getElementById('seqZk'), sr = svg.getBoundingClientRect(); let scroller = null; for (let p = svg.parentElement; p && p !== document.body; p = p.parentElement) { if (['auto', 'scroll'].includes(getComputedStyle(p).overflowX)) { scroller = p; break; } }
      return { over: document.documentElement.scrollWidth - window.innerWidth, cellW: cells.map((c) => Math.round(c.width)), stacked: cells.every((c, i) => i === 0 || c.top >= cells[i - 1].bottom - 1), svgW: Math.round(sr.width), scroller: Boolean(scroller) }; });
    await shot(fp, 'ux_flow_narrow');
    await fp.close();
    assert.ok(r.over <= 0, `쪽이 ${r.over}px 옆으로 넘친다`);
    assert.equal(r.stacked, true, `"알게 되는 것" 세 칸이 나란히 눌려 있다(폭 ${r.cellW.join(', ')})`);
    assert.ok(r.svgW >= 700 && r.scroller, `순서도 폭 ${r.svgW}px, 밀리는 상자 ${r.scroller}`);
  });

  // ---------- zkIdP 관리자 화면 ----------
  const ap = await ctx.newPage(); await ap.goto(`${wallet.base}/admin`); await gateIn(ap, cia.adminSecret);
  await t('관리자: 결과는 누른 카드 안에 뜨고 화면에 보인다', async () => {
    await ap.evaluate(() => document.getElementById('stateBtn').scrollIntoView({ block: 'center' }));
    await ap.click('#stateBtn');
    await ap.waitForFunction(() => document.getElementById('adminVerdict').classList.contains('ok'), null, { timeout: 15_000 });
    const r = await ap.evaluate(() => { const v = document.getElementById('adminVerdict'), b = v.getBoundingClientRect(); return { card: v.closest('section')?.id ?? null, visible: b.top >= 0 && b.bottom <= window.innerHeight, role: v.getAttribute('role') }; });
    await shot(ap, 'ux_admin_verdict_in_card', false);
    assert.deepEqual(r, { card: 'secRcl', visible: true, role: 'status' });
  });
  await t('관리자: 폐기·삭제·열기 확인 창이 대상(uid·요청 번호)을 말하고, uid 칸이 uid 를 다 보일 만큼 넓다', async () => {
    const UID = 'uid-ux-0123456789abcdef';
    await ap.fill('#uid', UID);
    for (const id of ['revokeBtn', 'deleteBtn']) { box.dismissNext = 1; const n0 = dialogs.length; await ap.click(`#${id}`); await sleep(300); assert.equal(dialogs.length, n0 + 1, `${id}: 확인 창이 뜨지 않았다`); assert.ok(dialogs.at(-1).includes(UID), `${id} 확인 창에 uid 가 없다: ${dialogs.at(-1)}`); }
    // 추적 기록 "열기": 격리 스택에는 추적 등록부가 없어 그 칸이 보이지 않는다 — 화면의 같은 함수를 불러 확인 창의 문장만 본다(취소한다)
    box.dismissNext = 1; const n1 = dialogs.length; await ap.evaluate(() => { openTrace(7, document.getElementById('traceOpenIdBtn')); }); await sleep(300);
    assert.equal(dialogs.length, n1 + 1, '열기: 확인 창이 뜨지 않았다'); assert.ok(dialogs.at(-1).includes('#7'), `열기 확인 창에 요청 번호가 없다: ${dialogs.at(-1)}`);
    assert.ok(await ap.$eval('#uid', (e) => e.size) >= 24, 'uid 칸이 좁다');
    await ap.fill('#uid', '');
  });
  await t('관리자: "전체 플로우" 카드에 그림이 보인다(같은 오리진의 프레임 — 머리띠 없이, 안쪽 스크롤 없이) · 새 탭으로 여는 링크', async () => {
    await ap.waitForSelector('#secFlow', { state: 'visible', timeout: 10_000 });
    await ap.evaluate(() => document.getElementById('secFlow').scrollIntoView({ block: 'start' }));
    const frame = await (await ap.waitForSelector('#flowFrame', { timeout: 10_000 })).contentFrame();
    await frame.waitForSelector('#seqZk', { state: 'visible', timeout: 20_000 }); await sleep(1_000);
    const inner = await frame.evaluate(() => ({ svgW: Math.round(document.getElementById('seqZk').getBoundingClientRect().width), header: document.querySelector('header')?.checkVisibility?.() ?? false, docH: document.documentElement.scrollHeight, title: document.querySelector('#seqZk')?.getAttribute('aria-label') }));
    const outer = await ap.evaluate(() => { const f = document.getElementById('flowFrame'), l = document.getElementById('flowOpenLink'); return { h: f.clientHeight, link: l?.getAttribute('href'), target: l?.target, menu: Boolean(document.querySelector('.section-menu a[href="#secFlow"]')),
      desc: document.querySelector('#secFlow .desc').textContent, recent: null,
      menuOrder: [...document.querySelectorAll('.section-menu a[href^="#sec"]')].map((a) => a.getAttribute('href').slice(1)).filter((id) => ['secFlow', 'secAccounts'].includes(id)), cardOrder: [...document.querySelectorAll('main > section.card')].map((c) => c.id).filter((id) => ['secFlow', 'secAccounts'].includes(id)) }; });
    outer.recent = await frame.$eval('#recent', (e) => e.textContent);
    await shot(ap, 'ux_admin_flow', false);
    assert.ok(inner.svgW >= 600, `그림 폭 ${inner.svgW}px`);
    assert.equal(inner.header, false, '프레임 안에 전체 플로우 화면의 머리띠가 보인다');
    assert.ok(outer.h >= inner.docH - 2, `프레임 높이 ${outer.h}px 가 내용 ${inner.docH}px 보다 낮다(안쪽 스크롤)`);
    assert.deepEqual({ link: outer.link, target: outer.target, menu: outer.menu }, { link: '/common/flow.html', target: '_blank', menu: true });
    // 그림은 이 브라우저의 로그인 기록(서비스 이름·PPID)을 보인다 — zkIdP 화면에서 "zkIdP 가 서비스를 안다" 로 읽히지 않게, 카드가 값의 출처를 말한다
    assert.ok(outer.recent.includes('가장 최근 로그인'), `전제: 그림에 이 브라우저의 로그인 기록이 채워졌다 — ${outer.recent}`);
    assert.ok(outer.desc.includes('이 화면을 연 브라우저') && outer.desc.includes('zkIdP 서버가 보낸 값이 아닙니다'), `카드 설명이 값의 출처를 말하지 않는다: ${outer.desc}`);
    assert.deepEqual(outer.menuOrder, outer.cardOrder, '절 메뉴의 순서가 카드의 순서와 다르다');
    // 단계 설명을 펴면(내용이 길어지면) 프레임도 따라 늘어난다 — 안쪽 스크롤이 생기지 않는다
    await frame.$eval('#seqZk .st[data-step="4"]', (e) => e.dispatchEvent(new MouseEvent('click', { bubbles: true }))); await frame.waitForFunction((h0) => document.documentElement.scrollHeight > h0 + 20, inner.docH, { timeout: 5_000 }); await sleep(600);
    const grown = { docH: await frame.evaluate(() => document.documentElement.scrollHeight), h: await ap.evaluate(() => document.getElementById('flowFrame').clientHeight) };
    assert.ok(grown.h >= grown.docH - 2, `단계를 편 뒤 프레임 높이 ${grown.h}px 가 내용 ${grown.docH}px 보다 낮다(안쪽 스크롤)`);
  });
  await t('프레임 허용은 전체 플로우 한 장뿐이고 같은 오리진까지만이다(다른 화면은 여전히 프레임 금지)', async () => {
    const fa = async (path) => { const r = await fetch(`${cia.base}${path}`); await r.arrayBuffer(); assert.equal(r.status, 200, path); return /frame-ancestors ([^;]+)/.exec(r.headers.get('content-security-policy') ?? '')?.[1] ?? null; };
    assert.equal(await fa('/common/flow.html'), "'self'");
    assert.equal(await fa('/common/flow.html?embed=1'), "'self'");
    for (const p of ['/admin', '/rp', '/user', '/', '/auditor', '/common/console.html', '/common/flow_page.js']) assert.equal(await fa(p), "'none'", p);
  });
  await t('폐기한 계정을 관리자가 되살리면 같은 계정 주소로 다시 로그인된다 — 그래서 확인 창이 "되살리지 않는 한" 이라고 말한다', async () => {
    const fullAddr = () => rpPage.$eval('#accountPPID', (e) => (e.title || '').trim());   // 칸의 글은 줄인 꼴 — 전체 주소는 title 에 있다
    const addr0 = await fullAddr();
    assert.match(addr0, /^0x[0-9a-fA-F]{40}$/, `전제: 서비스 화면의 계정 주소 — ${addr0}`);
    if (await up.evaluate(() => document.body.dataset.wrapView) === 'locked') { await up.click('#userUnlockBtn'); await up.waitForFunction(() => document.body.dataset.wrapView === 'open', null, { timeout: 30_000 }); }
    asUserA();
    await up.click('#wrapRevokeAccountBtn');
    await up.waitForURL((u) => u.origin === new URL(wallet.base).origin && u.pathname === '/user' && !u.search.includes('authorize'), { timeout: 60_000 });
    await up.waitForFunction(() => /ok|bad/.test(document.getElementById('storageVerdict')?.className ?? ''), null, { timeout: 60_000 });
    assert.ok((await up.$eval('#storageVerdict', (e) => e.className)).includes('ok'), `폐기: ${await up.$eval('#storageVerdict', (e) => e.textContent)}`);
    const off = (await ap.evaluate(async () => (await call('GET', '/cia/accounts')).body.accounts.filter((a) => a.disabled).map((a) => a.uid)));
    assert.equal(off.length, 1, `폐기된 계정이 하나가 아니다: ${off.length}`);
    await ap.fill('#uid', off[0]); await ap.evaluate(() => document.getElementById('recoverBtn').scrollIntoView({ block: 'center' })); await ap.click('#recoverBtn');
    await ap.waitForFunction(() => /복구/.test(document.getElementById('adminVerdict').textContent) && /ok|bad/.test(document.getElementById('adminVerdict').className), null, { timeout: 15_000 });
    assert.ok((await ap.$eval('#adminVerdict', (e) => e.className)).includes('ok'), `복구: ${await ap.$eval('#adminVerdict', (e) => e.textContent)}`);
    await ap.fill('#uid', '');
    await rpPage.click('#logoutBtn'); await rpPage.waitForSelector('#loginBtn:not([hidden])', { timeout: 20_000 });
    asUserA();
    await rpPage.click('#loginBtn'); await rpPage.waitForSelector('#loginModal:not([hidden])');
    await Promise.all([ctx.waitForEvent('page'), rpPage.click('#idpLoginBtn')]);
    await rpPage.waitForFunction(() => /ok|bad/.test(document.getElementById('verdict').className) && !document.getElementById('verdict').classList.contains('pending'), null, { timeout: 120_000 });
    const v = await rpPage.$eval('#verdict', (e) => e.textContent);
    assert.ok(v.includes('로그인 성공'), `되살린 뒤의 로그인: ${v}`);
    await rpPage.waitForFunction(() => /^0x[0-9a-fA-F]{40}$/.test((document.getElementById('accountPPID').title || '').trim()), null, { timeout: 20_000 });
    assert.equal((await fullAddr()).toLowerCase(), addr0.toLowerCase(), '되살린 뒤의 계정 주소가 달라졌다');
  });
  await ap.close();

  // ---------- 감사자 화면(목록 응답을 가로챈다 — 격리 스택에는 감사자 프로세스가 없다) ----------
  await t('감사자: 요청 시각 열이 있고, 스스로 다시 읽기가 멈추면 그 사실을 알리고 "새로고침" 으로 다시 돈다', async () => {
    const au = await ctx.newPage(); await au.clock.install();
    const AT = 1_766_000_000;
    await au.route('**/cia/auditor/requests', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ enabled: true, auto: false, active: [1, 2, 3], total: 1, explorer: null,
      requests: [{ id: 1, account: '0x' + 'ab'.repeat(20), requester: '0x' + 'cd'.repeat(20), block: 12, at: AT, shares: [], responded: [], rejected: [] }] }) }));
    await au.goto(`${wallet.base}/auditor`); await gateIn(au, 'any-password');
    await au.waitForSelector('#reqs table tbody tr', { timeout: 10_000 });
    const want = await au.evaluate((s) => new Date(s * 1000).toLocaleString(document.documentElement.lang || 'ko'), AT);
    const r = await au.evaluate(() => ({ heads: [...document.querySelectorAll('#reqs thead th')].map((x) => x.textContent.trim()), cells: [...document.querySelectorAll('#reqs tbody tr:first-child td')].map((x) => x.textContent.trim()), paused: document.getElementById('pollPaused')?.hidden ?? null }));
    assert.ok(r.heads.includes('요청 시각'), `열 이름: ${r.heads.join(' | ')}`);
    assert.ok(r.cells.includes(want), `요청 시각 칸에 ${want} 이 없다: ${r.cells.join(' | ')}`);
    assert.equal(r.paused, true, '막 읽었는데 멈춤 안내가 보인다');
    await au.clock.fastForward('10:10');
    await au.waitForFunction(() => document.getElementById('pollPaused').hidden === false, null, { timeout: 5_000 });
    assert.ok((await au.$eval('#pollPaused', (e) => e.textContent)).includes('새로고침'), '멈춤 안내가 다시 읽는 법을 말하지 않는다');
    await shot(au, 'ux_auditor_paused', false);
    await au.click('#reloadBtn');
    await au.waitForFunction(() => document.getElementById('pollPaused').hidden === true, null, { timeout: 5_000 });
    await au.close();
  });
  await ctx.close();
} finally {
  await browser?.close().catch(() => {});
  await stack?.stop().catch(() => {});
}
console.log(fails ? `\n${fails} FAIL` : '\nall ok');
process.exit(fails ? 1 : 0);
