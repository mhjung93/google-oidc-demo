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

let fails = 0; async function t(n, f) { try { await f(); console.log('ok  ', n); } catch (e) { fails++; console.log('FAIL', n, '\n    ', e.stack ?? e.message); } }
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
  async function openOperator(ctx, id, pwd) {
    const p = await ctx.newPage(); p.on('dialog', (d) => d.accept());
    await p.goto(`${cia.base}/rp`); await p.waitForSelector('#opLoginView:not([hidden])');
    await p.click('#showOpSignupBtn'); await p.fill('#opSignupId', id); await p.fill('#opSignupPwd', pwd); await p.fill('#opSignupPwd2', pwd); await p.click('#opSignupBtn');
    await p.waitForSelector('#rpCreateCard:not([hidden])', { timeout: 20_000 });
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
    await waitText(p, '#adminVerdict', /감사자의 응답이 모자랍니다/);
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
    await f.click('#showOpSignupBtn'); await f.fill('#opSignupId', 'op-off2'); await f.fill('#opSignupPwd', 'operator-off-2'); await f.fill('#opSignupPwd2', 'operator-off-2'); await f.click('#opSignupBtn');
    await waitText(f, '#opSignupVerdict', unreachable);
    await fresh.close(); await ctx.close();
  });
} finally {
  await browser?.close().catch(() => {});
  await cia?.stop().catch(() => {});
}
console.log(fails ? `\n${fails} FAIL` : '\nall ok');
process.exit(fails ? 1 : 0);
