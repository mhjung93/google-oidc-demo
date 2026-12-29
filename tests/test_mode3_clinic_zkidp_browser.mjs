// tests/test_mode3_clinic_zkidp_browser.mjs — zkTWO 는 특수 암 검진 센터다(2026-12-29 사용자 지시 — "zkTWO 를 특수 암 검진 관련 의료 서비스로 … 접근한 기록 자체가 그 사람의 약점이 될 수 있도록").
// zkIdP 방식의 실제 브라우저에서: zkONE 화면은 거래소 그대로, zkTWO 화면은 검진 센터의 옷과 말(왼쪽 표 = 검진 프로그램, 입금·충전·결제), 두 서비스의 단추·칸은 같고,
// 공격 화면의 기록(zkIdP 관리자의 발급 기록 표 · 서비스 관리자의 기록 합치기)에는 서비스 이름 옆에 업종이 찍힌다.
// 격리 스택(zkIdP 래퍼 + 서비스 둘) + Chrome. :8545·build/mode3 · Chrome 필요. (browser)
//   node tests/test_mode3_clinic_zkidp_browser.mjs
import assert from 'node:assert/strict';
import { chromium } from '@playwright/test';
import { startIsolatedMode3Stack, RP_ADMIN_SECRET } from './helpers/isolated_mode3_stack.mjs';
import { buildWebAuthnStub } from './helpers/webauthn_stub.js';

const ONLY = process.env.MODE3_CASES ? new RegExp(process.env.MODE3_CASES) : null;
let fails = 0; async function t(n, f) { if (ONLY && !ONLY.test(n)) return; try { await f(); console.log('ok  ', n); } catch (e) { fails++; console.log('FAIL', n, '\n    ', e.stack ?? e.message); } }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const SHOTS = process.env.MODE3_SHOT_DIR || null;
const shot = (page, name, full = true) => (SHOTS ? page.screenshot({ path: `${SHOTS}/${name}.png`, fullPage: full }).catch(() => {}) : Promise.resolve());
const waitText = (page, sel, needle, timeout = 120_000) => page.waitForFunction(([s, n]) => (document.querySelector(s)?.textContent ?? '').includes(n), [sel, needle], { timeout });
const flat = (s) => String(s ?? '').replace(/\s+/g, ' ').trim();
const gateIn = async (p, secret) => { await p.waitForSelector('#adminGate .gate-pwd', { state: 'visible', timeout: 15_000 }); await p.fill('#adminGate .gate-pwd', secret); await p.click('#adminGate .gate-form button[type=submit]'); await p.waitForFunction(() => !document.body.classList.contains('admin-locked'), null, { timeout: 15_000 }); };
/** 서비스 화면의 겉: 이름표·업종·메뉴·왼쪽 표·제목·로그인 카드 설명. */
const face = (page) => page.evaluate(() => ({
  theme: document.documentElement.dataset.serviceTheme ?? null, brand: document.querySelector('.brand')?.textContent.trim(),
  kind: (() => { const k = document.querySelector('.brand-kind'); return k && k.checkVisibility?.() ? k.textContent.trim() : null; })(),
  nav: [...document.querySelectorAll('.nav-menu a')].filter((a) => a.checkVisibility?.()).map((a) => a.textContent.trim()),
  marketTitle: document.querySelector('#market h2')?.textContent.trim(), marketNote: document.querySelector('#market .market-note')?.textContent.trim(),
  heads: [...document.querySelectorAll('#market thead th')].map((th) => th.textContent.trim()),
  rows: [...document.querySelectorAll('#marketRows tr')].map((tr) => [...tr.cells].map((c) => c.textContent.replace(/\s+/g, ' ').trim())),
  title: document.title, loginDesc: document.querySelector('#assetsLoggedOut .desc')?.textContent.trim(), all: document.body.innerText,
}));
/** 보이는 단추·입력 칸의 id — 두 서비스가 같은 것을 가졌는지 견준다. */
const controls = (page) => page.evaluate(() => [...document.querySelectorAll('button[id], input[id], select[id], textarea[id]')].filter((e) => e.checkVisibility?.()).map((e) => e.id).sort());
const EXCHANGE_KO = /거래소|출금|구매|마켓|코인|내 자산/, EXCHANGE_EN = /\b(?:withdraw\w*|purchas\w*|buy|bought)\b|\bexchange\b|My assets|KRW market/i;

let browser = null, stack = null;
try {
  for (const opts of [{ channel: 'chrome' }, {}]) { try { browser = await chromium.launch(opts); break; } catch { browser = null; } }
  if (!browser) throw new Error('BLOCKED: 브라우저(Chrome·Chromium)를 띄우지 못했다');
  const EXPLORER = 'http://explorer.test', KIND = 'zkwrapper';
  stack = await startIsolatedMode3Stack({ userMode: 'zkwrapper', walletHost: 'localhost', wrapper: true, autoRelay: true,
    walletEnv: { MODE3_WALLET_SECRETS: 'passkey-web', MODE3_WRAPPER: '1', MODE3_WRAPPER_CLIENT_ID: 'mode3-test-client' }, rpEnv: { MODE3_RP_NAME: 'zkONE', MODE3_WALLET_KIND: KIND, MODE3_EXPLORER_URL: EXPLORER, MODE3_ROOT_WINDOW: '0' },
    ciaEnv: { MODE3_WALLET_KIND: 'passkey-web', MODE3_OIDC_REDIRECT_URI: '{walletOrigin}/google-relay', MODE3_EXPLORER_URL: EXPLORER },
    extraRps: [{ name: 'zkTWO', env: { MODE3_WALLET_KIND: KIND, MODE3_EXPLORER_URL: EXPLORER, MODE3_ALLOWED_COUNTRIES: 'KR,JP', MODE3_REQUIRE_DISCLOSURE: '1', MODE3_ROOT_WINDOW: '0' } }] });
  const { cia, wallet, rp } = stack, rp2 = stack.rps[1], google = stack.oidc;
  assert.equal((await rp.get('/api/mode3/rp_info')).body.name, 'zkONE'); assert.equal((await rp2.get('/api/mode3/rp_info')).body.name, 'zkTWO');

  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  await ctx.route('**/attr/dist/reset.json', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: '{"epoch":"test-epoch","walletKind":"zkwrapper"}' }));
  await ctx.exposeFunction('__webauthnHit', () => {});
  await ctx.addInitScript({ content: buildWebAuthnStub({ secretHex: 'c3'.repeat(32), extraSecrets: [] }) });
  ctx.on('dialog', (d) => d.accept().catch(() => {}));
  const asUser = () => { google.setNextSub('google-user-C'); google.setNextClaims({ email: 'sora@example.com', email_verified: true }); };
  const open = async (svc, q = '') => { const p = await ctx.newPage(); await p.goto(`${svc.base}/${q}`); await p.waitForSelector('#loginBtn:not([hidden]), #accountPill:not([hidden])', { timeout: 20_000 }); await p.waitForFunction(() => document.documentElement.dataset.rpWrapper === '1' && document.documentElement.dataset.wrapper === '1', null, { timeout: 15_000 }); return p; };

  // ---------- 겉: zkONE 은 그대로, zkTWO 는 검진 센터 ----------
  const one = await open(rp), two = await open(rp2);
  await t('zkONE 은 그대로 거래소다 — 메뉴 "거래소"·"내 자산", 왼쪽 표 "KRW 마켓"(코인 여덟), 이름표 옆 업종 없음, 탭 제목 "zkONE — 로그인"', async () => {
    await sleep(600); const f = await face(one); await shot(one, 'clinic_zkone', false);
    assert.equal(f.theme, null); assert.equal(f.brand, 'zkONE'); assert.equal(f.kind, null, `업종 줄: ${f.kind}`);
    assert.deepEqual(f.nav, ['거래소', '내 자산']); assert.equal(f.marketTitle, 'KRW 마켓'); assert.deepEqual(f.heads, ['코인', '현재가', '전일 대비', '거래대금']);
    assert.equal(f.rows.length, 8); assert.ok(f.rows[0][0].includes('비트코인'), f.rows[0].join(' | '));
    assert.equal(f.title, 'zkONE — 로그인'); assert.ok(f.loginDesc.includes('이 거래소는 회원이 누구인지 모르고'), f.loginDesc);
    assert.equal(/검진|결제|충전/.test(f.all), false, 'zkONE 화면에 검진 센터의 말이 있다');
  });
  await t('zkTWO 는 특수 암 검진 센터다 — 이름표 옆 업종, 메뉴 "검진 안내"·"내 검진 계정", 왼쪽 표 "검진 프로그램", 탭 제목, 로그인 카드 설명; 보이는 글에 거래소 낱말이 없고 시세 흔들림이 표를 되돌리지 않는다', async () => {
    await two.waitForFunction(() => document.documentElement.dataset.serviceTheme === 'clinic', null, { timeout: 10_000 }).catch(() => {});
    const f = await face(two); await shot(two, 'clinic_zktwo', false);
    assert.equal(f.theme, 'clinic', '옷 표시(data-service-theme)가 없다'); assert.equal(f.brand, 'zkTWO'); assert.equal(f.kind, '특수 암 검진 센터');
    assert.deepEqual(f.nav, ['검진 안내', '내 검진 계정']); assert.equal(f.marketTitle, '검진 프로그램'); assert.deepEqual(f.heads, ['검진 프로그램', '검진비', '대상', '소요 시간']);
    assert.ok(f.marketNote.includes('실제 의료 기관·검사 안내가 아닙니다'), f.marketNote);
    assert.ok(f.rows.length >= 5, `검진 프로그램이 ${f.rows.length}줄`);
    for (const name of ['유전성 암 유전자 검사', '암 재발·전이 추적 검진', '췌장·담도암 정밀 검진']) assert.ok(f.rows.some((r) => r[0].includes(name)), `"${name}" 줄이 없다: ${f.rows.map((r) => r[0]).join(' / ')}`);
    for (const r of f.rows) { assert.equal(r.length, 4, r.join(' | ')); assert.match(r[1], /^[0-9,]+원$/, r.join(' | ')); assert.ok(r[2].length > 0 && r[3].length > 0, r.join(' | ')); }
    assert.equal(f.title, 'zkTWO 특수 암 검진 센터 — 로그인'); assert.ok(f.loginDesc.includes('이 검진 센터는 이용자가 누구인지 모르고, zkIdP 는 이용자가 어디에 로그인하는지 모릅니다'), f.loginDesc);
    assert.equal(EXCHANGE_KO.test(f.all), false, `거래소 낱말이 남았다: ${(f.all.match(new RegExp(`.{0,20}(?:${EXCHANGE_KO.source}).{0,20}`)) ?? [''])[0]}`);
    // 조건 문장은 그대로다(로그인 조건을 바꾸지 않았다)
    assert.ok((await two.$eval('#loginPolicy', (e) => e.textContent)).includes(`출생연도 ${new Date().getUTCFullYear() - 19}년 이하(연 나이 19세 이상)`));
    // 시세표의 4초 흔들림이 검진 프로그램 표를 코인으로 되돌리지 않는다
    await sleep(4600); const again = await face(two);
    assert.deepEqual(again.rows, f.rows); assert.equal(again.rows.some((r) => /비트코인|이더리움/.test(r[0])), false);
  });
  await t('두 서비스의 단추·칸은 같다(글과 왼쪽 표만 다르다) — 로그아웃 화면', async () => {
    const [a, b] = [await controls(one), await controls(two)];
    assert.deepEqual(b, a); for (const id of ['loginBtn', 'cardLoginBtn', 'depositBtn', 'buyBtn', 'balanceBtn', 'txBtn', 'txTo', 'txValue', 'buyAmount']) assert.ok(a.includes(id), `${id} 가 보이지 않는다`);
    assert.equal(await two.$eval('#txTo', (e) => e.value), await one.$eval('#txTo', (e) => e.value), '받는 주소 기본값이 다르다');
  });
  await t('영어 화면의 zkTWO: 업종·메뉴·표가 영어이고 exchange·withdraw·buy 가 없다', async () => {
    const p = await open(rp2, '?lang=en');
    try {
      await p.waitForFunction(() => document.documentElement.dataset.serviceTheme === 'clinic', null, { timeout: 10_000 }).catch(() => {});
      const f = await face(p);
      assert.equal(f.kind, 'specialized cancer screening clinic'); assert.deepEqual(f.nav, ['Screenings', 'My screening account']); assert.equal(f.marketTitle, 'Screening programs');
      assert.ok(f.rows.some((r) => /hereditary cancer/i.test(r[0])), f.rows.map((r) => r[0]).join(' / '));
      assert.equal(EXCHANGE_EN.test(f.all), false, `exchange words left: ${(f.all.match(new RegExp(`.{0,24}(?:${EXCHANGE_EN.source}).{0,24}`, 'i')) ?? [''])[0]}`);
      assert.equal(/[가-힣]/.test(f.rows.flat().join(' ')), false, `표에 한글이 남았다: ${f.rows.flat().join(' | ')}`);
    } finally { await p.goto(`${rp2.base}/?lang=ko`).catch(() => {}); await p.close(); }
  });

  // ---------- 로그인 뒤: 같은 동작, 검진 센터의 말 ----------
  // zkONE 에 먼저 로그인해 계정·패스키를 만들고, /user 에 속성을 저장한 뒤 zkTWO(조건 서비스)에 로그인한다
  const login = async (page) => { asUser(); await page.click('#loginBtn'); await page.waitForSelector('#loginModal:not([hidden])'); await Promise.all([ctx.waitForEvent('page'), page.click('#idpLoginBtn')]); await waitText(page, '#verdict', '로그인 성공'); };
  await login(one);
  { const up = await ctx.newPage(); await up.goto(`${wallet.base}/user`); await up.waitForSelector('#mainView:not([hidden])');
    await up.waitForFunction(() => ['locked', 'open'].includes(document.body.dataset.wrapView), null, { timeout: 15_000 });
    await up.waitForFunction(() => ['userLockCard', 'sessionsCard'].some((id) => document.getElementById(id)?.checkVisibility() === true), null, { timeout: 15_000 });
    if (await up.evaluate(() => document.getElementById('userLockCard')?.checkVisibility() === true)) await up.click('#userUnlockBtn');
    await up.waitForSelector('#wa_country', { state: 'visible', timeout: 15_000 });
    await up.fill('#wa_birthYear', '1990'); await up.selectOption('#wa_country', 'KR'); await up.click('#attrSaveBtn');
    await up.waitForFunction(() => JSON.parse(localStorage.getItem('mode3_attr_tool_v1') ?? 'null')?.profile?.birthYear === '1990', null, { timeout: 30_000 });
    await sleep(1500); await up.close(); }
  // 속성을 저장하면 zkONE 의 열린 세션의 거래는 거절된다(등록부가 바뀐다) — 견줄 거래를 위해 zkONE 에 다시 로그인한다
  await one.click('#logoutBtn'); await one.waitForSelector('#loginBtn:not([hidden])', { timeout: 20_000 }); await login(one);
  await login(two);
  /** 입금 → ETH 구매(충전) → 거래. 승인 창이 떠 있는 동안의 제목을 모은다. */
  const useService = async (page) => {
    const verdict = async (id) => { await page.waitForFunction((i) => { const v = document.getElementById(i); return v.classList.contains('ok') || v.classList.contains('bad'); }, id, { timeout: 60_000 }); return flat(await page.$eval(`#${id}`, (e) => e.textContent)); };
    const clear = (id) => page.$eval(`#${id}`, (e) => { e.className = ''; e.textContent = ''; });
    await clear('ledgerVerdict'); await page.click('#depositBtn'); const deposit = await verdict('ledgerVerdict');
    await clear('ledgerVerdict'); await page.fill('#buyAmount', '0.05'); await page.click('#buyBtn'); const buy = await verdict('ledgerVerdict');
    await page.fill('#txValue', '0.01');
    const titles = []; let done = false;
    const [pop] = await Promise.all([ctx.waitForEvent('page'), page.click('#txBtn')]);
    const grab = (async () => { while (!done && !pop.isClosed()) { try { const x = (await pop.$eval('#authTitle', (e) => e.textContent)).trim(); if (x && !titles.includes(x)) titles.push(x); } catch { /* 창이 닫히는 중 */ } await sleep(40); } })();
    await waitText(page, '#txVerdict', '보냈습니다', 120_000); done = true; await grab;
    return { deposit, buy, titles, tx: flat(await page.$eval('#txVerdict', (e) => e.textContent)) };
  };
  const panel = (page) => page.evaluate(() => ({ title: document.title, h2: document.querySelector('#assetsLoggedIn h2')?.textContent.trim(), h3: [...document.querySelectorAll('#assetsLoggedIn h3')].filter((h) => h.checkVisibility?.()).map((h) => h.textContent.trim()),
    btns: Object.fromEntries(['depositBtn', 'buyBtn', 'balanceBtn', 'txBtn'].map((id) => [id, document.getElementById(id).textContent.trim()])), labels: [...document.querySelectorAll('#assetsLoggedIn label > span')].filter((s) => s.checkVisibility?.()).map((s) => s.textContent.trim()),
    desc: [...document.querySelectorAll('#assetsLoggedIn .withdraw-box .desc')].filter((s) => s.checkVisibility?.()).map((s) => s.textContent.trim()), all: document.body.innerText }));
  await t('zkONE 로그인 뒤는 그대로다 — "내 자산"·"입금·구매(시연)"·"ETH 출금"·"출금하기", 구매 결과 "구매 완료", 승인 창 제목 "zkONE — 출금(받는 주소·금액)"', async () => {
    const p = await panel(one);
    assert.equal(p.title, 'zkONE — 내 자산'); assert.equal(p.h2, '내 자산'); assert.deepEqual(p.h3, ['입금·구매(시연)', 'ETH 출금']);
    assert.deepEqual(p.btns, { depositBtn: '1,000,000원 입금(시연)', buyBtn: 'ETH 구매', balanceBtn: '잔액 새로고침', txBtn: '출금하기' });
    const r = await useService(one);
    assert.ok(r.deposit.includes('입금 완료'), r.deposit); assert.ok(r.buy.includes('구매 완료') && r.buy.includes('샀습니다'), r.buy);
    assert.ok(r.titles.includes('zkONE — 출금(받는 주소·금액)'), `승인 창 제목: ${r.titles.join(' / ')}`);
    assert.equal(/검진|결제|충전/.test((await panel(one)).all), false, 'zkONE 화면에 검진 센터의 말이 있다');
  });
  await t('zkTWO 로그인 뒤: "내 검진 계정"·"검진비 충전(시연)"·"검진비 결제"·"결제하기" — 입금 → ETH 충전 → 결제의 결과가 검진 센터의 말이고, 승인 창 제목은 "zkTWO — 결제(받는 주소·금액)"; 받는 주소 줄과 단추의 수는 zkONE 과 같다', async () => {
    const p = await panel(two), q = await panel(one); await shot(two, 'clinic_zktwo_logged_in', false);
    assert.equal(p.title, 'zkTWO 특수 암 검진 센터 — 내 검진 계정'); assert.equal(p.h2, '내 검진 계정'); assert.deepEqual(p.h3, ['검진비 충전(시연)', '검진비 결제']);
    assert.deepEqual(p.btns, { depositBtn: '1,000,000원 입금(시연)', buyBtn: 'ETH 충전', balanceBtn: '잔액 새로고침', txBtn: '결제하기' });
    assert.ok(p.labels.includes('충전 수량(ETH)') && p.labels.includes('받는 주소(기본값: 테스트용 소각 주소)') && p.labels.includes('금액(ETH)'), p.labels.join(' / '));
    assert.equal(p.labels.length, q.labels.length, '칸의 수가 zkONE 과 다르다');
    assert.ok(p.desc.some((d) => d.includes('검진비는 내 계정의 ETH 로 냅니다')) && p.desc.some((d) => d.includes('검진 센터가 대신 보냅니다(수수료는 검진 센터 부담)')), p.desc.join(' / '));
    // 결제 칸의 설명은 사실만 말한다 — 받는 주소의 기본값은 그대로 테스트용 소각 주소다(검진비를 냈다고 단정하지 않는다)
    assert.ok(p.desc.some((d) => d.startsWith('검진비 결제를 본뜬 거래입니다') && d.includes('기본 받는 주소는 테스트용 소각 주소')), p.desc.join(' / '));
    // 좁은 화면(390px): 이름표에 업종이 붙어도 쪽이 옆으로 밀리지 않는다
    await two.setViewportSize({ width: 390, height: 800 }); await sleep(300); const ov = await two.evaluate(() => document.documentElement.scrollWidth - window.innerWidth); await shot(two, 'clinic_zktwo_narrow', false); await two.setViewportSize({ width: 1280, height: 900 });
    assert.ok(ov <= 0, `좁은 화면(390px)에서 쪽이 ${ov}px 옆으로 넘친다`);
    const r = await useService(two);
    assert.ok(r.deposit.includes('입금 완료'), r.deposit); assert.ok(r.buy.includes('충전 완료') && r.buy.includes('충전했습니다'), r.buy);
    assert.ok(r.titles.includes('zkTWO — 결제(받는 주소·금액)'), `승인 창 제목: ${r.titles.join(' / ')}`); assert.equal(r.titles.some((x) => x.includes('출금')), false, r.titles.join(' / '));
    const after = await panel(two); await shot(two, 'clinic_zktwo_paid', false);
    assert.deepEqual(await controls(two), await controls(one), '거래를 한 번씩 한 뒤의 단추·칸이 두 서비스에서 다르다');
    assert.equal(EXCHANGE_KO.test(after.all), false, `거래소 낱말이 남았다: ${(after.all.match(new RegExp(`.{0,20}(?:${EXCHANGE_KO.source}).{0,20}`)) ?? [''])[0]}`);
  });
  await t('방식 표시를 아직 모르는 브라우저(처음 방문)에서 방식의 답이 서비스 정보보다 늦게 와도, zkTWO 의 글과 탭 제목이 검진 센터의 말로 맞춰진다', async () => {
    const isHealth = (u) => u.href.startsWith(rp2.base) && u.pathname === '/mode3/health', slow = async (route) => { await sleep(1500); await route.continue().catch(() => {}); };
    await two.route(isHealth, slow);
    try {
      await two.evaluate(() => localStorage.removeItem('mode3.walletKind'));
      await two.reload(); await two.waitForSelector('#accountPill:not([hidden])', { timeout: 20_000 });
      await two.waitForFunction(() => document.documentElement.dataset.serviceTheme === 'clinic' && document.documentElement.dataset.wrapper === '1', null, { timeout: 15_000 }); await sleep(300);
      const p = await panel(two), f = await face(two);
      assert.equal(p.title, 'zkTWO 특수 암 검진 센터 — 내 검진 계정'); assert.equal(p.h2, '내 검진 계정'); assert.deepEqual(p.h3, ['검진비 충전(시연)', '검진비 결제']);
      assert.equal(p.btns.txBtn, '결제하기'); assert.equal(p.btns.buyBtn, 'ETH 충전'); assert.deepEqual(f.nav, ['검진 안내', '내 검진 계정']); assert.equal(f.marketTitle, '검진 프로그램');
      assert.equal(EXCHANGE_KO.test(p.all), false, `거래소 낱말이 남았다: ${(p.all.match(new RegExp(`.{0,20}(?:${EXCHANGE_KO.source}).{0,20}`)) ?? [''])[0]}`);
    } finally { await two.unroute(isHealth, slow).catch(() => {}); }
  });
  await t('열려 있는 zkTWO 화면에서 언어를 바꾸면 업종·메뉴·표·단추·탭 제목이 그 언어의 검진 센터 말로 바뀌고, 되돌리면 한국어로 돌아온다', async () => {
    try {
      await two.evaluate(() => window.Demo.setLang('en'));
      const f = await face(two), p = await panel(two);
      assert.equal(f.kind, 'specialized cancer screening clinic'); assert.deepEqual(f.nav, ['Screenings', 'My screening account']); assert.equal(f.marketTitle, 'Screening programs');
      assert.equal(/[가-힣]/.test(f.rows.flat().join(' ')), false, `표에 한글이 남았다: ${f.rows.flat().join(' | ')}`);
      assert.equal(p.title, 'zkTWO specialized cancer screening clinic — My screening account'); assert.equal(p.btns.txBtn, 'Pay'); assert.deepEqual(p.h3, ['Screening fee top-up (demo)', 'Screening fee payment']);
    } finally { await two.evaluate(() => window.Demo.setLang('ko')); }
    const f = await face(two), p = await panel(two);
    assert.equal(f.kind, '특수 암 검진 센터'); assert.deepEqual(f.nav, ['검진 안내', '내 검진 계정']); assert.ok(f.rows.some((r) => r[0].includes('유전성 암 유전자 검사')), f.rows.map((r) => r[0]).join(' / '));
    assert.equal(p.title, 'zkTWO 특수 암 검진 센터 — 내 검진 계정'); assert.equal(p.btns.txBtn, '결제하기');
  });
  await t('zkTWO 를 로그아웃해 누른 "결제하기" 의 사유 문장도 검진 센터의 말이다("입금·충전·잔액 새로고침·결제는 …")', async () => {
    const p = await open(rp2); await p.waitForFunction(() => document.documentElement.dataset.serviceTheme === 'clinic', null, { timeout: 10_000 }).catch(() => {});
    try {
      await p.click('#logoutBtn'); await p.waitForSelector('#loginBtn:not([hidden])', { timeout: 20_000 });
      await p.click('#txBtn'); await p.waitForFunction(() => document.getElementById('txVerdict').classList.contains('bad'), null, { timeout: 20_000 });
      const v = flat(await p.$eval('#txVerdict', (e) => e.textContent));
      assert.ok(v.includes('입금·충전·잔액 새로고침·결제는 이 서비스에 로그인한 계정으로만 합니다'), v); assert.equal(EXCHANGE_KO.test(v), false, v);
    } finally { await p.close(); }
  });

  // ---------- 서비스 관리자 화면 ----------
  const adminOf = async (svc) => { const ap = await ctx.newPage(); await ap.setViewportSize({ width: 1400, height: 900 }); await ap.goto(`${svc.base}/admin`); await gateIn(ap, RP_ADMIN_SECRET); await ap.waitForSelector('#attackCard', { state: 'visible', timeout: 15_000 }); return ap; };
  const adminOne = await adminOf(rp), adminTwo = await adminOf(rp2);
  await t('서비스 관리자 화면: zkTWO 는 "검진 센터 운영자용 화면", 거래 목록의 충전 줄이 "충전 — 검진 센터가 …" · zkONE 은 "거래소 운영자용 화면"·"구매 — 거래소가 …" 그대로', async () => {
    const read = async (ap) => { await ap.waitForFunction(() => document.querySelectorAll('#txs tbody tr').length > 0, null, { timeout: 20_000 }); return ap.evaluate(() => ({ theme: document.documentElement.dataset.serviceTheme ?? null, title: document.title, head: document.querySelector('h2')?.textContent.replace(/\s+/g, ' ').trim(),
      desc: document.querySelector('[data-i18n^="rp_admin_desc"]')?.textContent.trim(), txs: [...document.querySelectorAll('#txs tbody tr')].map((tr) => tr.textContent.replace(/\s+/g, ' ').trim()), all: document.body.innerText })); };
    await adminTwo.waitForFunction(() => document.documentElement.dataset.serviceTheme === 'clinic', null, { timeout: 10_000 }).catch(() => {});
    const b = await read(adminTwo), a = await read(adminOne); await shot(adminTwo, 'clinic_zktwo_admin', false);
    assert.equal(a.theme, null); assert.ok(a.desc.startsWith('거래소 운영자용 화면입니다'), a.desc); assert.ok(a.txs.some((x) => x.includes('구매 — 거래소가')), a.txs.join(' / ')); assert.equal(/검진|결제|충전/.test(a.all), false, 'zkONE 관리자 화면에 검진 센터의 말');
    assert.equal(b.theme, 'clinic'); assert.ok(b.desc.startsWith('검진 센터 운영자용 화면입니다'), b.desc); assert.ok(b.txs.some((x) => x.includes('충전 — 검진 센터가')), b.txs.join(' / '));
    assert.ok(b.head.includes('zkTWO') && b.head.includes('특수 암 검진 센터'), b.head); assert.equal(b.title, 'zkTWO 특수 암 검진 센터 — 관리자');
    assert.equal(/거래소|출금|구매/.test(b.all), false, `zkTWO 관리자 화면에 거래소 낱말: ${(b.all.match(/.{0,20}(?:거래소|출금|구매).{0,20}/) ?? [''])[0]}`);
  });

  await t('서비스 관리자 화면: 비밀번호를 넣은 직후 목록을 아직 읽는 동안 zkTWO 의 거래·거절 칸은 zkONE 과 같다 — 읽지 않은 목록에 "기록하지 않습니다"·"읽지 못했습니다" 를 지어 넣지 않는다', async () => {
    // 문의 비밀번호 확인도 거래 목록 주소로 한다 — 그 첫 요청은 그대로 보내고, 문이 열린 뒤의 목록 요청만 4초 붙든다
    const during = async (svc, themed) => { const ap = await ctx.newPage(); let txsSeen = 0, firstAt = 0;
      await ap.route((u) => u.href.startsWith(svc.base) && ['/api/mode3/txs', '/api/mode3/refusals'].includes(u.pathname), async (route) => {
        const verify = new URL(route.request().url()).pathname === '/api/mode3/txs' && txsSeen++ === 0;
        if (!verify) { firstAt ||= Date.now(); await sleep(4000); } await route.continue().catch(() => {}); });
      try {
        await ap.goto(`${svc.base}/admin`); if (themed) await ap.waitForFunction(() => document.documentElement.dataset.serviceTheme === 'clinic', null, { timeout: 10_000 });
        await gateIn(ap, RP_ADMIN_SECRET); await ap.waitForSelector('#attackCard', { state: 'visible', timeout: 15_000 }); for (let i = 0; i < 40 && !firstAt; i++) await sleep(50);
        const r = await ap.evaluate(() => ({ txs: document.getElementById('txs').textContent.trim(), refusals: document.getElementById('refusals').textContent.trim(), never: [window.Demo.t('rp_txs_unavailable'), window.Demo.t('rp_refusals_unavailable')] }));
        return { ...r, waited: firstAt ? Date.now() - firstAt : -1 };
      } finally { await ap.close(); } };
    const a = await during(rp, false), b = await during(rp2, true);
    for (const [n, x] of [['zkONE', a], ['zkTWO', b]]) assert.ok(x.waited >= 0 && x.waited < 3500, `${n}: 목록을 읽는 동안에 보지 못했다(${x.waited}ms)`);
    assert.equal(b.txs, a.txs, `거래 칸이 다르다 — zkONE "${a.txs}" · zkTWO "${b.txs}"`); assert.equal(b.refusals, a.refusals, `거절 칸이 다르다 — zkONE "${a.refusals}" · zkTWO "${b.refusals}"`);
    for (const x of [a, b]) for (const sent of x.never) assert.equal(`${x.txs} ${x.refusals}`.includes(sent), false, sent);
  });

  // ---------- 공격 화면의 기록: 이름 옆에 업종 ----------
  // 같은 사람이 두 서비스에 "zkLogin 방식으로 로그인" 한다(zkIdP 가 서비스를 아는 길) — 먼저 로그아웃
  const zklLogin = async (page) => { await page.bringToFront(); if (await page.isVisible('#logoutBtn')) await page.click('#logoutBtn'); await page.waitForSelector('#loginBtn:not([hidden])', { timeout: 20_000 });
    asUser(); await page.click('#loginBtn'); await page.waitForSelector('#loginModal:not([hidden])'); await Promise.all([ctx.waitForEvent('page'), page.click('#zklBtn')]); await waitText(page, '#verdict', 'zkLogin 방식으로 로그인했습니다'); };
  await zklLogin(one); await zklLogin(two);
  await t('공격 ① zkIdP 관리자 "발급 기록으로 본 사용자의 RP 이용": zkLogin 방식 줄의 서비스 칸이 "zkONE(가상자산 거래소)"·"zkTWO(특수 암 검진 센터)" 다(영어 화면은 영어 업종) — zkIdP 로 로그인 줄은 그대로 "알 수 없음"', async () => {
    const p = await ctx.newPage(); await p.setViewportSize({ width: 1400, height: 900 }); await p.goto(`${wallet.base}/admin`); await gateIn(p, cia.adminSecret);
    try {
      await p.waitForSelector('#secAttackVisits', { state: 'visible', timeout: 15_000 });
      await p.waitForFunction(() => [...document.querySelectorAll('#visits tbody tr')].filter((tr) => tr.dataset.kind === 'zkl').length >= 2, null, { timeout: 20_000 });
      const rows = () => p.$$eval('#visits tbody tr', (trs) => trs.map((tr) => ({ kind: tr.dataset.kind, cells: [...tr.cells].map((c) => c.textContent.replace(/\s+/g, ' ').trim()), tip: tr.cells[3]?.querySelector('code')?.title ?? null })));
      const ko = await rows(); await p.evaluate(() => document.getElementById('secAttackVisits').scrollIntoView()); await shot(p, 'clinic_attack1_visits', false);
      const zl = ko.filter((r) => r.kind === 'zkl'), zk = ko.filter((r) => r.kind === 'zkid');
      assert.deepEqual([...new Set(zl.map((r) => r.cells[3]))].sort(), ['zkONE(가상자산 거래소)', 'zkTWO(특수 암 검진 센터)'], JSON.stringify(zl));
      for (const r of zl) assert.match(r.tip ?? '', /^arid [0-9]+$/, JSON.stringify(r));
      assert.ok(zk.length >= 2 && zk.every((r) => r.cells[3].startsWith('발급 요청만으로는 알 수 없음') && !/검진|거래소/.test(r.cells[3])), JSON.stringify(zk));
      assert.ok(zl.every((r) => r.cells[1].includes('sora@example.com')), JSON.stringify(zl));
      await p.evaluate(() => window.Demo.setLang('en')); await sleep(300);
      const en = (await rows()).filter((r) => r.kind === 'zkl');
      assert.deepEqual([...new Set(en.map((r) => r.cells[3]))].sort(), ['zkONE(crypto exchange)', 'zkTWO(specialized cancer screening clinic)'], JSON.stringify(en));
    } finally { await p.evaluate(() => window.Demo.setLang('ko')).catch(() => {}); await p.close(); }
  });
  await t('공격 ② 서비스 관리자 "다른 RP 와 기록 합치기": zkTWO 가 내보낸 기록을 zkONE 에 붙여 맞추면 상대 줄이 "zkTWO(특수 암 검진 센터)" 이고 zkLogin 방식 기록이 이어진다 — 거꾸로 하면 "zkONE(가상자산 거래소)"', async () => {
    const exportOf = async (ap) => { await ap.$eval('#attackExport', (e) => { e.textContent = ''; }); await ap.click('#attackExportBtn'); await ap.waitForFunction(() => document.getElementById('attackExport').textContent.trim().startsWith('{'), null, { timeout: 15_000 }); return ap.$eval('#attackExport', (e) => e.textContent); };
    const link = async (ap, pasted) => { await ap.fill('#attackPaste', pasted); await ap.$eval('#attackResult', (e) => { e.textContent = ''; }); await ap.click('#attackLinkBtn');
      await ap.waitForFunction(() => document.getElementById('attackLinkBtn').dataset.busy !== '1' && document.querySelectorAll('#attackResult [data-sum]').length > 0, null, { timeout: 15_000 }); return flat(await ap.$eval('#attackResult', (e) => e.textContent)); };
    const fromTwo = await exportOf(adminTwo), fromOne = await exportOf(adminOne);
    assert.equal(JSON.parse(fromTwo).service.name, 'zkTWO', '내보낸 글의 서비스 이름은 등록 이름 그대로다');
    const atOne = await link(adminOne, fromTwo); await adminOne.evaluate(() => document.getElementById('attackCard').scrollIntoView()); await shot(adminOne, 'clinic_attack2_linked', false);
    assert.ok(atOne.includes('상대: zkTWO(특수 암 검진 센터) (arid '), atOne); assert.match(atOne, /zkLogin 방식 기록 [0-9]+ × [0-9]+ 쌍 가운데 [1-9][0-9]*쌍이 이어짐/); assert.match(atOne, /zkIdP 로 로그인 기록 [0-9]+ × [0-9]+ 쌍 가운데 0쌍/);
    const atTwo = await link(adminTwo, fromOne);
    assert.ok(atTwo.includes('상대: zkONE(가상자산 거래소) (arid '), atTwo);
  });
} catch (e) { fails++; console.log('FAIL (스택·준비)', e.stack ?? e.message); }
finally {
  await browser?.close().catch(() => {});
  await stack?.stop().catch(() => {});
}
console.log(fails ? `\n${fails} FAIL` : '\nall ok');
process.exit(fails ? 1 : 0);
