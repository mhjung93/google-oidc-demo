// tests/test_mode3_robust_zkidp_browser.mjs — zkIdP 관리자·운영자 화면의 이상행동(2026-12-19 점검 C — "어떤 이상행동을 해도 동작 후 실패"):
// 연타·zkIdP 에 닿지 못함·목록 조회 실패·감사자 응답이 모자란 "열기"·키를 잃은 RP 슬롯이 사유 문장(또는 그대로 남는 성공 카드)으로 끝나는지.
// 격리 zkIdP(래퍼) 하나 + Chrome. 실패는 라우트 가로채기로 만든다(서버의 사유는 tests/test_mode3_robust_zkidp.mjs 가 본다).
// :8545·build/mode3 · Chrome 필요. (browser)
//   node tests/test_mode3_robust_zkidp_browser.mjs
import assert from 'node:assert/strict';
import { chromium } from '@playwright/test';
import { ethers } from 'ethers';
import { startIsolatedCia } from './helpers/isolated_cia.mjs';
import { createShare } from '../lib/mode3_trace.js';
import { execFileSync } from 'node:child_process';

const ONLY = process.env.MODE3_CASES ? new RegExp(process.env.MODE3_CASES) : null;
let fails = 0; async function t(n, f) { if (ONLY && !ONLY.test(n)) return; try { await f(); console.log('ok  ', n); } catch (e) { fails++; console.log('FAIL', n, '\n    ', e.stack ?? e.message); } }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let browser = null, cia = null;
try {
  for (const opts of [{ channel: 'chrome' }, {}]) { try { browser = await chromium.launch(opts); break; } catch { browser = null; } }
  if (!browser) throw new Error('BLOCKED: 브라우저를 띄우지 못했다');
  cia = await startIsolatedCia({ wrapper: true });
  const text = (page, sel) => page.$eval(sel, (el) => el.textContent ?? '').catch(() => '');
  const waitText = async (page, sel, re, timeout = 20_000) => page.waitForFunction(([s, src]) => new RegExp(src).test(document.querySelector(s)?.textContent ?? ''), [sel, re.source], { timeout }).catch(async () => { throw new Error(`${sel} 에 /${re.source}/ 없음: ${(await text(page, sel)).slice(0, 300)}`); });
  /** 서비스 등록 요청 하나(승인 대기로 남긴다). */
  const pendingRp = async (origin, name) => {
    const share = await createShare(), w = ethers.Wallet.createRandom();
    const r = await cia.post('/cia/register_rp', { name, origin, pk_service: w.address, X_svc: { x: share.X.x.toString(), y: share.X.y.toString() } });
    assert.equal(r.status, 202, JSON.stringify(r.body)); return r.body.arid;
  };
  async function openAdmin(ctx) {
    const p = await ctx.newPage(); p.on('dialog', (d) => d.accept());
    await p.goto(`${cia.base}/admin`);
    await p.fill('#adminGate .gate-pwd', cia.adminSecret); await p.click('#adminGate .gate-form button[type=submit]');
    await p.waitForSelector('#rps table', { timeout: 20_000 });
    return p;
  }
  /** 운영자 가입 화면으로 — 화면이 초점을 아이디 칸에 옮긴 뒤에 돌아온다(2026-12-26, 이 파일의 간헐 실패의 원인).
   *  화면은 "운영자 계정 만들기" 를 누르면 타이머로 미뤄 아이디 칸에 초점을 준다(cia_rp.html showView — 재 보니 누른 뒤 13ms 쯤). fill 은 "칸에 초점 → 글자 넣기" 두 걸음이라
   *  누르자마자 채우면 그 사이에 초점이 옮겨가 비밀번호가 아이디 칸에 들어가고, 가입은 "비밀번호 확인이 일치하지 않습니다" 로 끝난다(되풀이 390번에 8번 · 초점을 기다리면 350번에 0번). */
  const toOpSignup = async (p) => { await p.click('#showOpSignupBtn'); await p.waitForFunction(() => document.activeElement?.id === 'opSignupId', null, { timeout: 10_000 }); };
  async function openOperator(ctx, id, pwd) {
    const p = await ctx.newPage(); p.on('dialog', (d) => d.accept());
    await p.goto(`${cia.base}/rp`); await p.waitForSelector('#opLoginView:not([hidden])');
    // 가입 뒤의 자동 로그인은 화면이 래퍼 방식임을 안 뒤에만 한다(<html data-wrapper> — 새 문맥에서는 /mode3/health 응답이 와야 붙는다). 그 응답이 가입 응답보다 늦으면 화면은 로그인 화면으로 돌아간다
    await p.waitForFunction(() => document.documentElement.dataset.wrapper === '1', null, { timeout: 15_000 });
    await toOpSignup(p); await p.fill('#opSignupId', id); await p.fill('#opSignupPwd', pwd); await p.fill('#opSignupPwd2', pwd); await p.click('#opSignupBtn');
    await p.waitForSelector('#rpCreateCard:not([hidden])', { timeout: 20_000 }).catch(async (e) => { throw new Error(`운영자 가입 뒤 "새 RP 만들기" 가 뜨지 않았다(${e.message.split('\n')[0]}) — 가입 화면: "${(await text(p, '#opSignupVerdict')).slice(0, 120)}" · 로그인 화면: "${(await text(p, '#opVerdict')).slice(0, 120)}"`); });
    return p;
  }

  await t('C#7: 관리자 "승인" 을 처리 중에 다시 눌러도 요청은 한 번 — 성공 카드가 그대로 남는다', async () => {
    const arid = await pendingRp('http://127.0.0.1:3291', 'zkBUSY');
    const ctx = await browser.newContext(); const p = await openAdmin(ctx);
    let posts = 0;
    await p.route('**/cia/rps/*/approve', async (r) => { posts++; await sleep(800); await r.continue(); });
    const btn = p.locator(`#rps tr:has-text("zkBUSY") button`).first();
    await btn.click(); await sleep(100); await btn.click({ force: true }).catch(() => {}); await sleep(100); await btn.click({ force: true }).catch(() => {});
    await waitText(p, '#adminVerdict', /RP 승인/);
    await sleep(1500);
    assert.equal(posts, 1, `승인 요청이 ${posts}번 나갔다`);
    assert.match(await text(p, '#adminVerdict'), /RP 승인/, '두 번째 요청의 실패 카드가 성공을 덮었다');
    assert.equal((await cia.adminGet('/cia/rps')).body.rps.find((e) => e.arid === arid)?.status, 'approved');
    await ctx.close();
  });

  await t('C#7(게시): "게시" 를 확인 창을 지나 두 번 눌러도 요청은 한 번이고 성공 카드가 남는다', async () => {
    const ctx = await browser.newContext(); const p = await openAdmin(ctx);
    let posts = 0;
    await p.route('**/cia/publish', async (r) => { posts++; await sleep(800); await r.continue(); });
    await p.click('#publishBtn'); await sleep(100); await p.click('#publishBtn'); await sleep(100); await p.click('#publishBtn');
    await waitText(p, '#publishVerdict', /게시/);
    await sleep(1500);
    assert.equal(posts, 1, `게시 요청이 ${posts}번 나갔다`);
    assert.equal(await p.$eval('#publishVerdict', (el) => el.classList.contains('ok')), true, `게시 결과가 실패로 덮였다: ${await text(p, '#publishVerdict')}`);
    await ctx.close();
  });

  await t('C#4: 개봉 요청 목록 조회가 실패해도(502 trace_unavailable) 상자를 숨기지 않고 사유 한 줄을 보인다 — 등록부가 꺼진 구성(enabled:false)만 숨긴다', async () => {
    const ctx = await browser.newContext();
    await ctx.route('**/cia/admin/trace/requests', (r) => r.fulfill({ status: 502, contentType: 'application/json', body: JSON.stringify({ error: 'x', reason: 'trace_unavailable' }) }));
    const p = await openAdmin(ctx);
    await p.waitForSelector('#traceBox:not([hidden])', { timeout: 15_000 }).catch(() => { throw new Error('목록 조회 실패에 상자가 숨었다'); });
    await waitText(p, '#traceNote', /개봉 요청 목록을 읽지 못했습니다/);
    assert.match(await text(p, '#traceNote'), /추적 기록 등록부를 읽지 못했습니다/);
    await ctx.close();
    const ctx2 = await browser.newContext(); const p2 = await openAdmin(ctx2);   // 등록부 없는 격리 zkIdP — 서버는 enabled:false
    await sleep(1500);
    assert.equal(await p2.$eval('#traceBox', (el) => el.hidden), true, '등록부가 꺼진 구성에서 상자가 보인다');
    await ctx2.close();
  });

  await t('C#5: 감사자 하나만 응답한 요청에도 "열기" 가 있다(기다리는 중이라는 글은 옆에) — 누르면 서버의 409 사유(trace_shares_short)를 보인다', async () => {
    const ctx = await browser.newContext();
    const req = { id: 0, account: '0x00000000000000000000000000000000000000aa', requester: '0x00000000000000000000000000000000000000bb', reasonHash: '0x00', requestedAt: 1, shares: [1], ready: [1], ppid: '1', arid: '2', service: 'zkONE', opened: null };
    await ctx.route('**/cia/admin/trace/requests', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ enabled: true, registry: req.account, chainId: '31337', delivery: true, requests: [req] }) }));
    let opens = 0;
    await ctx.route('**/cia/admin/trace/0/open', (r) => { opens++; return r.fulfill({ status: 409, contentType: 'application/json', body: JSON.stringify({ error: 'trace_shares_short', reason: 'trace_shares_short' }) }); });
    const p = await openAdmin(ctx);
    await p.waitForSelector('#traceReqs li[data-id="0"]', { timeout: 15_000 });
    const btn = p.locator('#traceReqs li[data-id="0"] button');
    assert.equal(await btn.count(), 1, '열리지 않은 요청에 "열기" 버튼이 없다');
    assert.match(await text(p, '#traceReqs li[data-id="0"]'), /기다리는 중/);
    await btn.click();
    await waitText(p, '#adminVerdict', /감사자의 승인이 모자랍니다/);   // 2026-12-21(T7): 승인만 가리키던 "응답" 을 "승인" 으로
    assert.equal(opens, 1);
    await ctx.close();
  });

  await t('C#9: 운영자 "만들기" 를 처리 중에 다시 눌러도 요청은 한 번 — "만들어짐" 이 그대로 남는다', async () => {
    const ctx = await browser.newContext(); const p = await openOperator(ctx, 'op-busy', 'operator-busy-1');
    let posts = 0;
    await p.route('**/cia/rp/create', async (r) => { posts++; await sleep(800); await r.continue(); });
    await p.fill('#rpName', 'zkTWICE'); await p.fill('#rpOrigin', 'http://127.0.0.1:3292');
    await p.click('#rpCreateBtn'); await sleep(100); await p.click('#rpCreateBtn'); await sleep(100); await p.click('#rpCreateBtn');
    await waitText(p, '#rpVerdict', /만들어짐/);
    await sleep(1500);
    assert.equal(posts, 1, `만들기 요청이 ${posts}번 나갔다`);
    assert.match(await text(p, '#rpVerdict'), /만들어짐/, '두 번째 요청의 실패 카드가 성공을 덮었다');
    await ctx.close();
  });

  await t('C#1(화면): 키를 복사하기 전에 새로 고쳐도 같은 이름·같은 주소로 "만들기" 를 다시 누르면 새 키와 "키를 새로 냈습니다" 를 보인다', async () => {
    const ctx = await browser.newContext(); const p = await openOperator(ctx, 'op-lost-b', 'operator-lostb-1');
    await p.fill('#rpName', 'zkLOSTB'); await p.fill('#rpOrigin', 'http://127.0.0.1:3293'); await p.click('#rpCreateBtn');
    await waitText(p, '#rpVerdict', /만들어짐/);
    const key1 = await text(p, '#rpList code');
    await p.reload(); await p.waitForSelector('#rpCreateCard:not([hidden])');
    assert.match(await text(p, '#rpList'), /다시 볼 수 없음/);
    await p.fill('#rpName', 'zkLOSTB'); await p.fill('#rpOrigin', 'http://127.0.0.1:3293'); await p.click('#rpCreateBtn');
    await waitText(p, '#rpVerdict', /키를 새로 냈습니다/);
    const key2 = await text(p, '#rpList code');
    assert.ok(/^[0-9a-f]{64}$/.test(key2), `새 키가 표에 없다: ${key2}`); assert.notEqual(key2, key1);
    await ctx.close();
  });

  await t('C#8: zkIdP 에 닿지 못하면 운영자 화면의 만들기·로그아웃·로그인·가입이 사유 문장으로 끝난다 — 로그인 상태는 그대로(스스로 로그아웃하지 않는다)', async () => {
    const ctx = await browser.newContext(); const p = await openOperator(ctx, 'op-off', 'operator-off-1');
    await p.route('**/cia/rp/**', (r) => r.abort());
    const unreachable = /zkIdP (서버)?에 (닿지|연결하지) 못했습니다/;
    await p.fill('#rpName', 'zkOFF'); await p.fill('#rpOrigin', 'http://127.0.0.1:3294'); await p.click('#rpCreateBtn');
    await waitText(p, '#rpVerdict', unreachable);
    assert.match(await text(p, '#rpVerdict'), /만들기 실패/);
    await sleep(5500);   // 5초 갱신이 닿지 못해도 로그아웃된 화면으로 가지 않는다
    assert.equal(await p.$eval('#rpCreateCard', (el) => el.hidden), false, '닿지 못한 갱신이 로그아웃시켰다');
    await p.click('#opLogoutBtn');
    await waitText(p, '#rpVerdict', /로그아웃하지 못했습니다/);
    assert.match(await text(p, '#rpVerdict'), unreachable);
    assert.equal(await p.$eval('#opMeCard', (el) => el.hidden), false);
    await p.unroute('**/cia/rp/**');
    const fresh = await browser.newContext(); const f = await fresh.newPage(); await f.goto(`${cia.base}/rp`); await f.waitForSelector('#opLoginView:not([hidden])');
    await f.route('**/cia/rp/**', (r) => r.abort());
    await f.fill('#opId', 'op-off'); await f.fill('#opPwd', 'operator-off-1'); await f.click('#opLoginBtn');
    await waitText(f, '#opVerdict', unreachable);
    await toOpSignup(f); await f.fill('#opSignupId', 'op-off2'); await f.fill('#opSignupPwd', 'operator-off-2'); await f.fill('#opSignupPwd2', 'operator-off-2'); await f.click('#opSignupBtn');
    await waitText(f, '#opSignupVerdict', unreachable);
    await fresh.close(); await ctx.close();
  });

  // ---- L10(2026-12-19 남긴 것 5부): 답하지 않는 zkIdP — 버튼이 기다리는 요청의 상한. 시계는 Playwright 의 가짜 시계로 당긴다(AbortSignal.timeout 도 따른다) ----
  /** 그 경로의 요청을 붙잡아 둔다(답하지 않는 서버). came: 처음 붙잡은 때, drop: 붙잡은 것을 끊고 가로채기를 푼다. */
  async function hold(p, pattern) {
    const held = []; let seen = null; const came = new Promise((r) => { seen = r; });
    const handler = (r) => { held.push(r); seen(); };
    await p.route(pattern, handler);
    return { came, drop: async () => { await p.unroute(pattern, handler); for (const r of held) await r.abort().catch(() => {}); } };
  }
  /** 그 경로의 요청 수(지금부터). */
  const counter = (p, path) => { const c = { n: 0 }; p.on('request', (q) => { if (new URL(q.url()).pathname === path) c.n++; }); return c; };
  const UNCONFIRMED = /처리됐는지 확인하지 못했습니다/;
  await t('L10 관리자 화면: 답하지 않는 zkIdP 에 낸 "게시" 는 상한(90초) 뒤 버튼 아래·맨 위 결과 칸에 "처리됐는지 확인하지 못했습니다" + zkIdP 에 닿지 못했다는 사유 — 버튼이 풀리고 상태를 다시 읽는다', async () => {
    await pendingRp('http://127.0.0.1:3296', 'zkHOLD');   // 관리자 화면 도우미는 RP 표가 그려질 때까지 기다린다 — 이 사례만 돌릴 때도 표가 있게
    const ctx = await browser.newContext(); await ctx.clock.install();
    const p = await openAdmin(ctx);
    const h = await hold(p, '**/cia/publish'), st = counter(p, '/cia/state');
    try {
      await p.click('#publishBtn'); await h.came;
      const s0 = st.n;
      await p.clock.fastForward(95_000);
      await waitText(p, '#publishVerdict', UNCONFIRMED, 10_000);
      assert.match(await text(p, '#adminVerdict'), UNCONFIRMED);
      assert.match(await text(p, '#adminVerdict'), /zkIdP (서버)?에 (닿지|연결하지) 못했습니다/);
      assert.doesNotMatch(await text(p, '#publishVerdict'), /게시 실패/, '반영됐을 수 있는 게시를 "실패" 라 한다');
      assert.equal(await p.$eval('#publishBtn', (b) => b.dataset.busy ?? null), null, '버튼이 풀리지 않았다');
      for (let i = 0; i < 20 && st.n <= s0; i++) await sleep(250);
      assert.ok(st.n > s0, '상태를 다시 읽지 않았다');
    } finally { await h.drop(); }
    await ctx.close();
  });
  await t('L10 운영자 화면: 답하지 않는 zkIdP 에 낸 "만들기" 는 상한(20초) 뒤 "처리됐는지 확인하지 못했습니다" + zkIdP 에 닿지 못했다는 사유 — 버튼이 풀린다(로그인 그대로)', async () => {
    const ctx = await browser.newContext(); await ctx.clock.install();
    const p = await openOperator(ctx, 'op-slow', 'operator-slow-1');
    const h = await hold(p, '**/cia/rp/create');
    try {
      await p.fill('#rpName', 'zkSLOW'); await p.fill('#rpOrigin', 'http://127.0.0.1:3295'); await p.click('#rpCreateBtn'); await h.came;
      await p.clock.fastForward(25_000);
      await waitText(p, '#rpVerdict', UNCONFIRMED, 10_000);
      assert.match(await text(p, '#rpVerdict'), /zkIdP (서버)?에 (닿지|연결하지) 못했습니다/);
      assert.equal(await p.$eval('#rpCreateBtn', (b) => b.dataset.busy ?? null), null, '버튼이 풀리지 않았다');
      assert.equal(await p.$eval('#rpCreateCard', (el) => el.hidden), false, '로그아웃됐다');
    } finally { await h.drop(); }
    await ctx.close();
  });

  // ---- L19(2026-12-19 — 5부가 "같은 call·run 을 지난다" 로 갈음한 자리를 화면에서 하나씩): 답하지 않는 zkIdP ----
  await t('L19 관리자 화면: 답하지 않는 zkIdP 에 낸 RP 승인·거절, 계정 폐기, 개봉 승인 — 상한(90초) 뒤 "처리됐는지 확인하지 못했습니다" + 닿지 못했다는 사유, 버튼이 풀리고 상태를 다시 읽는다', async () => {
    await pendingRp('http://127.0.0.1:3281', 'zkL19A'); await pendingRp('http://127.0.0.1:3282', 'zkL19D');
    const ctx = await browser.newContext(); await ctx.clock.install();
    // 개봉 요청 목록(발급 기록 방식): 대기 중인 요청 하나를 목록 응답에만 끼운다 — 승인 요청은 붙잡아 서버로 보내지 않는다
    const fakeOpening = { id: 'ab'.repeat(32), arid: '1', PPID: '5', account: null, auid_s: '7', status: 'pending', requestedAt: new Date().toISOString(), decidedAt: null, uid: null, resolved: null };
    await ctx.route('**/cia/openings', async (r) => { const resp = await r.fetch(); const b = await resp.json(); await r.fulfill({ response: resp, body: JSON.stringify(b.disabled ? b : { ...b, openings: [...(b.openings ?? []), fakeOpening] }) }); });
    const p = await openAdmin(ctx);
    await p.waitForSelector('#secAccounts:not([hidden])', { timeout: 15_000 });
    const bad = [];
    const st = counter(p, '/cia/rps');
    const spot = async (name, pattern, press, btnOf) => {
      await p.evaluate(() => { const e = document.getElementById('adminVerdict'); e.textContent = ''; e.className = ''; });
      const h = await hold(p, pattern);
      try {
        await press(); await h.came;
        const s0 = st.n;
        await p.clock.fastForward(95_000);
        await waitText(p, '#adminVerdict', UNCONFIRMED, 10_000).catch((e) => bad.push(`${name}: ${e.message}`));
        const v = await text(p, '#adminVerdict');
        if (!/zkIdP (서버)?에 (닿지|연결하지) 못했습니다/.test(v) || /실패/.test(v)) bad.push(`${name}: ${v.slice(0, 200)}`);
        const b = await btnOf();
        if (b && (await b.evaluate((x) => x.dataset.busy ?? null)) !== null) bad.push(`${name}: 버튼이 풀리지 않았다`);
        for (let i = 0; i < 20 && st.n <= s0; i++) await sleep(250);
        if (st.n <= s0) bad.push(`${name}: 목록을 다시 읽지 않았다`);
      } finally { await h.drop(); }
    };
    const rowBtn = (name, label) => p.locator(`#rps tr:has-text("${name}") button:has-text("${label}")`).first();
    await spot('RP 승인', '**/cia/rps/*/approve', () => rowBtn('zkL19A', '승인').click(), async () => (await rowBtn('zkL19A', '승인').count()) ? rowBtn('zkL19A', '승인').elementHandle() : null);
    await spot('RP 거절', '**/cia/rps/*/deny', () => rowBtn('zkL19D', '거절').click(), async () => (await rowBtn('zkL19D', '거절').count()) ? rowBtn('zkL19D', '거절').elementHandle() : null);
    await spot('계정 폐기', '**/cia/revoke', async () => { await p.fill('#uid', '1'); await p.click('#revokeBtn'); }, () => p.$('#revokeBtn'));
    await p.click('#openingsBtn'); await p.waitForSelector('#openings table', { timeout: 15_000 });
    const openBtn = () => p.locator('#openings tr button:has-text("승인")').first();
    await spot('개봉 승인', '**/cia/openings/*/approve', () => openBtn().click(), async () => (await openBtn().count()) ? openBtn().elementHandle() : null);
    assert.deepEqual(bad, []);
    await ctx.close();
  });
  await t('L19 운영자 화면: 답하지 않는 zkIdP 에 낸 가입·인증서 발급 요청·로그아웃 — 상한(20초) 뒤 "처리됐는지 확인하지 못했습니다" + 닿지 못했다는 사유, 버튼을 다시 쓸 수 있다', async () => {
    const ctx = await browser.newContext(); await ctx.clock.install();
    const bad = [];
    const reached = (v) => /zkIdP (서버)?에 (닿지|연결하지) 못했습니다/.test(v);
    // 가입
    { const p = await ctx.newPage(); p.on('dialog', (d) => d.accept());
      await p.goto(`${cia.base}/rp`); await p.waitForSelector('#opLoginView:not([hidden])');
      await toOpSignup(p); await p.fill('#opSignupId', 'op-l19-hold'); await p.fill('#opSignupPwd', 'operator-l19-1'); await p.fill('#opSignupPwd2', 'operator-l19-1');
      const h = await hold(p, '**/cia/rp/signup');
      try {
        await p.click('#opSignupBtn'); await h.came;
        await p.clock.fastForward(25_000);
        await waitText(p, '#opSignupVerdict', UNCONFIRMED, 10_000).catch((e) => bad.push(`가입: ${e.message}`));
        const v = await text(p, '#opSignupVerdict'); if (!reached(v) || /가입 실패/.test(v)) bad.push(`가입: ${v.slice(0, 200)}`);
        if (await p.$eval('#opSignupBtn', (b) => b.disabled || b.offsetParent === null)) bad.push('가입: 버튼을 다시 쓸 수 없다');
      } finally { await h.drop(); }
      await p.close(); }
    // 인증서 발급 요청 — 운영자가 만든 RP 에 서비스 서버가 그 키로 등록 요청을 보낸 뒤(표에 "인증서 발급 요청" 이 생긴다)
    const p = await openOperator(ctx, 'op-l19', 'operator-l19-2');
    const made = await p.evaluate(async () => (await fetch('/cia/rp/create', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: 'zkL19OP', origin: 'http://127.0.0.1:3283' }) })).json());   // 이 화면의 운영자 세션으로
    const share = await createShare(), w = ethers.Wallet.createRandom();
    const reg = await cia.post('/cia/register_rp', { name: 'zkL19OP', origin: 'http://127.0.0.1:3283', pk_service: w.address, X_svc: { x: share.X.x.toString(), y: share.X.y.toString() }, rp_key: made.key });
    if (reg.status !== 202) bad.push(`시험 전제: 등록 요청 ${reg.status} ${JSON.stringify(reg.body)}`);
    const reqBtn = () => p.locator('button:has-text("인증서 발급 요청")').first();
    await p.waitForFunction(() => [...document.querySelectorAll('button')].some((b) => b.textContent.includes('인증서 발급 요청')), null, { timeout: 20_000 }).catch(() => {});
    if (await reqBtn().count()) {
      const h = await hold(p, '**/cia/rp/request_cert');
      try {
        await reqBtn().click(); await h.came;
        await p.clock.fastForward(25_000);
        await waitText(p, '#rpVerdict', UNCONFIRMED, 10_000).catch((e) => bad.push(`인증서 발급 요청: ${e.message}`));
        const v = await text(p, '#rpVerdict'); if (!reached(v) || /실패/.test(v)) bad.push(`인증서 발급 요청: ${v.slice(0, 200)}`);
        if ((await reqBtn().count()) && (await reqBtn().evaluate((b) => b.dataset.busy ?? null)) !== null) bad.push('인증서 발급 요청: 버튼이 풀리지 않았다');
      } finally { await h.drop(); }
    } else bad.push('시험 전제: "인증서 발급 요청" 버튼이 표에 없다');
    // 로그아웃 — 로그아웃됐는지 모른다고 말하고, 다시 읽은 세션이 화면을 정한다(로그인 그대로)
    { const h = await hold(p, '**/cia/rp/logout');
      try {
        await p.click('#opLogoutBtn'); await h.came;
        await p.clock.fastForward(25_000);
        await waitText(p, '#rpVerdict', UNCONFIRMED, 10_000).catch((e) => bad.push(`로그아웃: ${e.message}`));
        const v = await text(p, '#rpVerdict'); if (!reached(v)) bad.push(`로그아웃: ${v.slice(0, 200)}`);
        await sleep(1500);
        if (await p.$eval('#rpCreateCard', (el) => el.hidden)) bad.push('로그아웃: 서버의 세션이 남았는데 로그아웃된 화면이다');
      } finally { await h.drop(); } }
    assert.deepEqual(bad, []);
    await ctx.close();
  });

  // ---- L13: 관리자 화면의 uid 칸에서 엔터는 그 칸의 버튼("계정 폐기")과 같다 — 서비스 관리자 화면의 칸(rp_admin.html)과 같은 모양 ----
  await t('L13 관리자 화면 uid 칸의 엔터 = "계정 폐기": 빈 칸이면 "uid 를 먼저 고르세요", 없는 uid 면 확인 창 뒤 폐기 요청 한 번과 그 계정이 없다는 사유', async () => {
    await pendingRp('http://127.0.0.1:3297', 'zkENTER');
    const ctx = await browser.newContext(); const p = await openAdmin(ctx);
    await p.waitForSelector('#secAccounts:not([hidden])', { timeout: 15_000 });
    const rv = counter(p, '/cia/revoke');
    await p.fill('#uid', ''); await p.press('#uid', 'Enter');
    await waitText(p, '#adminVerdict', /uid 를 먼저 고르세요/, 10_000);
    assert.equal(rv.n, 0);
    await p.fill('#uid', '1'); await p.press('#uid', 'Enter');
    await waitText(p, '#adminVerdict', /폐기 실패.*그 uid 의 계정이 없습니다/, 10_000);   // 관리자 화면의 사유 admin_unknown_uid(L16 — 그전에는 unknown_account 의 사용자 화면 문장)
    assert.equal(rv.n, 1, `폐기 요청이 ${rv.n}번`);
    await ctx.close();
  });

  // ---- L16(2026-12-19 남긴 것 6부): 관리자는 uid 를 적었다 — 없는 uid 의 폐기·복구·삭제에 "이 Google 계정의 …" 이 아니라 그 uid 의 계정이 없다는 문장 ----
  await t('L16 관리자 화면: 없는 uid 로 폐기·복구·삭제하면 "그 uid 의 계정이 없습니다" — Google 계정을 말하지 않는다', async () => {
    await pendingRp('http://127.0.0.1:3298', 'zkNOUID');
    const ctx = await browser.newContext(); const p = await openAdmin(ctx);
    await p.waitForSelector('#secAccounts:not([hidden])', { timeout: 15_000 });
    const bad = [];
    for (const [btn, title] of [['#revokeBtn', /폐기 실패/], ['#recoverBtn', /복구 실패/], ['#deleteBtn', /삭제 실패/]]) {
      await p.evaluate(() => { const e = document.getElementById('adminVerdict'); e.textContent = ''; e.className = ''; });
      await p.fill('#uid', '1'); await p.click(btn);
      await waitText(p, '#adminVerdict', title, 10_000);
      const v = await text(p, '#adminVerdict');
      if (!/그 uid 의 계정이 없습니다/.test(v) || /Google/.test(v)) bad.push(`${btn}: ${v.slice(0, 200)}`);
    }
    assert.deepEqual(bad, []);
    await ctx.close();
  });

  // ---- 요구 반영 점검 3차(2026-12-20) 판정 S16·S20·S17·S18·S21 ----
  const unlocked = (p) => p.evaluate(() => !document.body.classList.contains('admin-locked'));
  await pendingRp('http://127.0.0.1:3299', 'zkS16');   // 관리자 화면의 RP 표가 그려지게(openAdmin 이 그 표를 기다린다 — 이 묶음만 돌 때)
  // 감사자 화면(/auditor)은 사용자 앱이 붙은 zkIdP 에서만 나온다 — 그 화면의 두 사례만 쓰는 zkIdP 하나를 더 띄운다
  let ciaApp = null;
  const auditorBase = async () => { if (!ciaApp) { execFileSync('node', ['scripts/build_user_app.mjs'], { stdio: 'ignore' }); ciaApp = await startIsolatedCia({ wrapper: true, env: { CIA_USER_APP: '1', CIA_PUBLIC_URL: 'http://localhost:{port}' } }); } return ciaApp.base.replace('127.0.0.1', 'localhost'); };   // 사용자 앱은 패스키 규칙상 IP 가 아닌 주소로만 뜬다
  await t('S16 관리자 화면: 새로 고칠 때 zkIdP 에 닿지 못하면 저장한 비밀번호를 지우지 않고 게이트에 그 사유 — 닿게 되면 다시 넣지 않아도 열린다', async () => {
    const ctx = await browser.newContext(); const p = await openAdmin(ctx);
    await p.route('**/cia/rps', (r) => r.abort());
    await p.reload();
    await waitText(p, '#adminGate .gate-verdict', /서버에 연결하지 못했습니다/, 30_000);
    assert.equal(await p.evaluate((s) => Object.values(sessionStorage).includes(s), cia.adminSecret), true, '저장한 비밀번호를 지웠다');
    assert.equal(await unlocked(p), false);
    await p.unroute('**/cia/rps');
    await p.waitForSelector('#rps table', { timeout: 30_000 });
    assert.equal(await unlocked(p), true);
    await ctx.close();
  });
  await t('S16 감사자 화면: 새로 고칠 때 닿지 못하면 비밀번호를 지우지 않고 사유 — 닿게 되면 다시 넣지 않아도 열린다', async () => {
    const ctx = await browser.newContext(); const p = await ctx.newPage(); p.on('dialog', (d) => d.accept());
    let mode = 'ok';
    await p.route('**/cia/auditor/requests', (r) => (mode === 'down' ? r.abort() : r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ requests: [], auto: false, active: [1, 2] }) })));
    await p.goto(`${await auditorBase()}/auditor`);
    await p.fill('#adminGate .gate-pwd', 'auditor-pwd-s16'); await p.click('#adminGate .gate-form button[type=submit]');
    await p.waitForFunction(() => !document.body.classList.contains('admin-locked'), null, { timeout: 15_000 });
    mode = 'down';
    await p.reload();
    await waitText(p, '#adminGate .gate-verdict', /서버에 연결하지 못했습니다/, 30_000);
    assert.equal(await p.evaluate(() => Object.values(sessionStorage).includes('auditor-pwd-s16')), true, '저장한 비밀번호를 지웠다');
    mode = 'ok';
    await p.waitForFunction(() => !document.body.classList.contains('admin-locked'), null, { timeout: 30_000 });
    await ctx.close();
  });
  await t('S20 감사자 화면: 답하지 않는 서버에 낸 비밀번호 확인은 상한(30초) 뒤 "서버에 연결하지 못했습니다" — "처리 중" 에 머물지 않는다', async () => {
    const ctx = await browser.newContext(); const p = await ctx.newPage();
    await p.route('**/cia/auditor/requests', () => { /* 답하지 않는다 */ });
    await p.goto(`${await auditorBase()}/auditor`);
    await p.fill('#adminGate .gate-pwd', 'auditor-pwd-s20'); await p.click('#adminGate .gate-form button[type=submit]');
    await waitText(p, '#adminGate .gate-verdict', /서버에 연결하지 못했습니다/, 50_000);
    await ctx.close();
  });
  await t('S17 운영자 화면: 로그인돼 있던 운영자가 401 을 받아 로그인 화면으로 돌아가면 그 결과 칸에 까닭과 할 일(다시 로그인)', async () => {
    const ctx = await browser.newContext(); const p = await openOperator(ctx, 'op-s17', 'operator-s17-1');
    await p.route('**/cia/rp/me', (r) => r.fulfill({ status: 401, contentType: 'application/json', body: JSON.stringify({ error: 'login required', reason: 'login_required' }) }));
    await p.waitForSelector('#opLoginView:not([hidden])', { timeout: 20_000 });
    await waitText(p, '#opVerdict', /다시 로그인/, 10_000);
    await ctx.close();
  });
  await t('S18 관리자 "바꿔치기"·"되돌리기": 게시가 되지 않았으면(published:false) "게시했습니다" 라고 하지 않는다', async () => {
    const ctx = await browser.newContext();
    const acct = { uid: '424242', id: null, disabled: false, slot: 7, tampered: false, registryLeaf: '5', logins: [] };
    await ctx.route('**/cia/accounts', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ accounts: [acct] }) }));
    for (const op of ['tamper', 'restore']) await ctx.route(`**/cia/admin/registry/${op}`, (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ slot: 7, leaf: '9', regRoot: '1', published: false }) }));
    const p = await openAdmin(ctx);
    await p.waitForSelector('#accounts table', { timeout: 20_000 });
    const bad = [];
    for (const [label, title] of [['슬롯 바꿔치기', /바꿔치기/], ['되돌리기', /되돌렸/]]) {
      await p.evaluate(() => { const e = document.getElementById('adminVerdict'); e.textContent = ''; e.className = ''; });
      await p.locator(`#accounts button:has-text("${label}")`).first().click();
      await waitText(p, '#adminVerdict', title, 15_000);
      const v = await text(p, '#adminVerdict');
      if (/게시했습니다/.test(v) || !/게시하지 못했습니다/.test(v)) bad.push(`${label}: ${v.slice(0, 200)}`);
    }
    assert.deepEqual(bad, []);
    await ctx.close();
  });
  await t('S21 관리자 "거울 다시 맞추기": 상태(/mode3/health)를 못 읽었으면 버튼을 숨기지 않는다', async () => {
    const ctx = await browser.newContext();
    await ctx.route('**/mode3/health', (r) => r.abort());
    const p = await openAdmin(ctx);
    await p.click('#stateBtn');
    await sleep(2000);
    assert.equal(await p.$eval('#relayBtn', (b) => b.hidden), false, '상태를 못 읽었는데 거울 버튼이 숨었다');
    await ctx.close();
  });
  await ciaApp?.stop().catch(() => {});
} finally {
  await browser?.close().catch(() => {});
  await cia?.stop().catch(() => {});
}
console.log(fails ? `\n${fails} FAIL` : '\nall ok');
process.exit(fails ? 1 : 0);
