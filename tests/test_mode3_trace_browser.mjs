// 추적 기록의 화면 흐름(스펙 2026-11-26 ppid-account-trace) — zkWrapper 방식. 첫 로그인이 기록을 남기고(실제 π_trace 가 로그인 요청에 실려 가고, 서비스가 로그인을 확인한 뒤 올린다), 서비스 관리자의 개봉 요청(체인의 거래)이
// /user 의 "개봉 알림" 에 뜨고, 감사자 둘의 응답 뒤 zkWrapper 관리자가 열면 그 Google 계정이 나온다. 기록이 없으면 서비스가 로그인을 받지 않는다.
// :8545 · build/mode3(pi_cred·pi_trace) · Chrome 필요. (browser)
//   node tests/test_mode3_trace_browser.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { spawnTied } from './helpers/spawn_tied.mjs';
import { chromium } from '@playwright/test';
import { ethers } from 'ethers';
import { startIsolatedMode3Stack } from './helpers/isolated_mode3_stack.mjs';
import { buildWebAuthnStub } from './helpers/webauthn_stub.js';
import { uidOf } from '../lib/mode3_oidc_nonce.js';
import { traceRegistryAt, registryPk } from '../lib/mode3_trace_chain.js';
import { FACTORY_ABI } from '../lib/mode3_onchain.js';
import { signTraceResult } from '../lib/mode3_opening.js';
import { createShare } from '../lib/mode3_trace.js';

const j = (o) => JSON.stringify(o);
// MODE3_CASES(정규식): 이름이 맞는 사례만 돈다(다른 화면 시험과 같다, 2026-12-25). 앞 사례의 상태(브라우저 A 의 로그인·요청 번호)에 기대는 사례는 혼자 돌지 않는다
const ONLY = process.env.MODE3_CASES ? new RegExp(process.env.MODE3_CASES) : null;
let fails = 0; async function t(n, f) { if (ONLY && !ONLY.test(n)) return; try { await f(); console.log('ok  ', n); } catch (e) { fails++; console.log('FAIL', n, '\n    ', e.stack ?? e.message); } }
if (!fs.existsSync('build/mode3/pi_trace_final.zkey')) { console.log('BLOCKED: build/mode3/pi_trace_* 가 없다 — bash scripts/build_mode3_circuit.sh pi_trace'); process.exit(1); }
execFileSync('node', ['scripts/build_user_app.mjs'], { stdio: 'inherit' });
const RPC = 'http://127.0.0.1:8545', AUD_PORT = '5393';
const AUD_TOKEN = 'test-auditor-token-fedcba9876543210fedcba9876543210';   // 테스트 고정값
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'zkd-aud-b-'));
const setup = execFileSync('node', ['scripts/mode3_trace_setup.mjs'], { env: { ...process.env, RPC, MODE3_AUDITOR_DIR: dir }, encoding: 'utf8' });
const REG = /MODE3_TRACE_REGISTRY=(0x[0-9a-fA-F]{40})/.exec(setup)[1];
// 시험 프로세스에 묶는다(2026-12-15 후속 G4) — 시험이 끝에 닿지 못하고 죽어도(SIGKILL 등) 감사자가 남지 않게
// 2026-12-17(결과 전달): 감사자는 수동(MODE3_AUDITOR_AUTO=0) — 시험이 respond() 로 응답시킨다. 그래야 "요청됨(응답 0/3)" 상태를 화면·서버에서 볼 수 있다.
const auditors = spawnTied('mode3_auditors.js', { cwd: process.cwd(), env: { ...process.env, MODE3_AUDITOR_DIR: dir, MODE3_AUDITOR_RPC: RPC, MODE3_TRACE_REGISTRY: REG, MODE3_AUDITOR_PORT: AUD_PORT, MODE3_AUDITOR_POLL_MS: '500', MODE3_AUDITOR_TOKEN: AUD_TOKEN, MODE3_AUDITOR_AUTO: '0' }, out: 'ignore' });
const respond = async (id) => { const r = await fetch(`http://127.0.0.1:${AUD_PORT}/respond/${id}`, { method: 'POST', headers: { 'X-Auditor-Token': AUD_TOKEN } }); const b = await r.json(); assert.deepEqual(b.ready?.sort(), [1, 2], `감사자 응답 #${id}: ${JSON.stringify(b)}`); };
const TRACE_ENV = { MODE3_TRACE_REGISTRY: REG, MODE3_AUDITOR_URL: `http://127.0.0.1:${AUD_PORT}`, MODE3_AUDITOR_TOKEN: AUD_TOKEN };
const EXP = 'http://explorer.test', EXP_REG = 'http://registry-explorer.test';   // 셀프 피드백 4차 O15·O20: 응용 체인·등록부 체인 탐색기(시험용 — 열지 않는다)
const AUD_PAGE = 'test-auditor-page-secret';   // 감사자 페이지 비밀번호(2026-12-18) — 시험 고정값, zkIdP 서버에만 준다
let browser = null, stack = null;
try {
  for (const opts of [{ channel: 'chrome' }, {}]) { try { browser = await chromium.launch(opts); break; } catch { browser = null; } }
  if (!browser) throw new Error('BLOCKED: 브라우저를 띄우지 못했다');
  stack = await startIsolatedMode3Stack({ userMode: 'zkwrapper', walletHost: 'localhost', wrapper: true, autoRelay: true,
    walletEnv: { MODE3_WALLET_SECRETS: 'passkey-web', MODE3_WRAPPER: '1', MODE3_WRAPPER_CLIENT_ID: 'mode3-test-client', ...TRACE_ENV }, rpEnv: { MODE3_WALLET_KIND: 'zkwrapper', ...TRACE_ENV },
    ciaEnv: { MODE3_WALLET_KIND: 'passkey-web', MODE3_OIDC_REDIRECT_URI: '{walletOrigin}/google-relay', MODE3_AUDITOR_PAGE_SECRET: AUD_PAGE, MODE3_EXPLORER_URL: EXP, MODE3_REGISTRY_EXPLORER_URL: EXP_REG, ...TRACE_ENV },   // 탐색기 주소(O15·O20)
    extraRps: [{ name: 'zkTWO', env: { MODE3_WALLET_KIND: 'zkwrapper', ...TRACE_ENV } }] });
  const { cia, wallet, rp } = stack, google = stack.oidc;
  const registry = traceRegistryAt(REG, new ethers.JsonRpcProvider(RPC));
  const text = (page, sel) => page.$eval(sel, (el) => el.textContent ?? '');
  const waitText = async (page, sel, needle, timeout = 30_000) => page.waitForFunction(([s, n]) => (document.querySelector(s)?.textContent ?? '').includes(n), [sel, needle], { timeout }).catch(async () => { throw new Error(`${sel} 에 "${needle}" 없음: ${(await text(page, sel).catch(() => '?')).slice(0, 300)}`); });
  let promptText = '';   // 사유 입력 창(window.prompt)에 넣을 글자
  let lastConfirm = '';   // 마지막 확인 창(window.confirm)의 문장
  let confirmAnswer = true;   // 확인 창에 답할 것(2026-12-18 — 취소를 보는 시험만 false)
  const shot = async (page, name) => { if (process.env.MODE3_SHOT_DIR) await page.screenshot({ path: `${process.env.MODE3_SHOT_DIR}/${name}.png`, fullPage: true }); };   // 눈으로 볼 때만
  async function newBrowser(secretHex) {
    const ctx = await browser.newContext(), reqs = [];
    await ctx.route('**/attr/dist/reset.json', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: '{"epoch":"test-epoch","walletKind":"zkwrapper"}' }));
    await ctx.exposeFunction('__webauthnHit', () => {});
    await ctx.addInitScript({ content: buildWebAuthnStub({ secretHex }) });
    ctx.on('dialog', (d) => { if (d.type() === 'confirm') { lastConfirm = d.message(); return confirmAnswer ? d.accept() : d.dismiss(); } return d.type() === 'prompt' ? d.accept(promptText) : d.accept(); });
    ctx.on('request', (r) => reqs.push({ url: r.url(), method: r.method(), body: r.method() === 'POST' && r.url().endsWith('/api/mode3/login') ? r.postData() : null }));
    return { ctx, reqs };
  }
  /** 서비스에서 zk 로그인 — 결과 칸의 글자를 돌려준다(성공·실패 모두). first: 이 브라우저에 패스키가 없어 만드는 로그인. */
  async function login(B, sub, email, { first = false } = {}) {
    google.setNextSub(sub); google.setNextClaims({ email, email_verified: true });
    const page = await B.ctx.newPage(); await page.goto(`${rp.base}/`);
    await page.waitForFunction(() => { const a = document.getElementById('loginBtn'), b = document.getElementById('logoutBtn'); return (a && !a.hidden) || (b && b.offsetParent !== null); }, null, { timeout: 20_000 });
    if (await page.$eval('#loginBtn', (b) => b.hidden)) { await page.click('#logoutBtn'); await page.waitForSelector('#loginBtn:not([hidden])'); }
    // "로그인" → 선택 창의 "zkIdP 로 로그인"(2026-12-10 스펙 zklogin-comparison-login §5 — 그전에는 선택 창 없이 바로였다)
    await page.click('#loginBtn'); await page.waitForSelector('#loginModal:not([hidden])', { timeout: 15_000 });
    // first(2026-12-19): 승인 창이 만들기·고르기를 묻지 않는다 — 처음 로그인도 누를 것이 없다(이름만 남긴다)
    void first; const [popup] = await Promise.all([B.ctx.waitForEvent('page'), page.click('#idpLoginBtn')]);
    // 2026-12-20(9부 끝 실행 지침): 8부에서 "둘째 로그인 120초 초과" 가 간헐로 났다 — 넘기면 서비스 결과 칸과 승인 창의 화면 글자를 오류에 싣는다(원인을 남기려고)
    try { await page.waitForFunction(() => /로그인 성공|로그인 실패|없습니다|못했습니다|않습니다/.test(document.getElementById('verdict')?.textContent ?? ''), null, { timeout: 120_000 }); }
    catch (e) {
      const sv = await text(page, '#verdict').catch(() => '?'), pv = await popup.evaluate(() => document.body?.innerText ?? '').catch(() => '(승인 창이 닫혔다)');
      throw new Error(`${e.message} — 서비스 결과 칸: ${String(sv).replace(/\s+/g, ' ').slice(0, 300)} | 승인 창: ${String(pv).replace(/\s+/g, ' ').slice(0, 800)}`);
    }
    const verdict = await text(page, '#verdict');
    const me = await page.evaluate(() => fetch('/api/rp/me').then((r) => (r.ok ? r.json() : null)).catch(() => null));
    await page.close();
    return { verdict, PPID: me?.seen?.PPID ? String(me.seen.PPID) : null };
  }
  const openUser = async (B) => {
    const page = await B.ctx.newPage(); await page.goto(`${wallet.base}/user`); await page.waitForSelector('#mainView:not([hidden])');
    await page.waitForFunction(() => ['locked', 'open'].includes(document.body.dataset.wrapView), null, { timeout: 15_000 });   // 잠김·열림이 정해진 뒤에 본다(그 전에는 카드가 기본값으로 보인다)
    await page.waitForFunction(() => ['userLockCard', 'sessionsCard'].some((id) => document.getElementById(id)?.checkVisibility() === true), null, { timeout: 15_000 });
    if (await page.evaluate(() => document.getElementById('userLockCard')?.checkVisibility() === true)) await page.click('#userUnlockBtn');
    await page.waitForSelector('#sessionsCard', { state: 'visible', timeout: 15_000 });
    return page;
  };
  const A = await newBrowser('a1'.repeat(32));
  let ppidA = null, acctA = null;
  // 2026-12-04(등록부 = 계정 주소 기준): 기록은 그 서비스의 팩토리가 PPID 로 계산한 계정 주소에 붙는다
  const accountOf = async (svc, ppid) => new ethers.Contract((await svc.get('/api/mode3/rp_info')).body.factoryAddress, FACTORY_ABI, registry.runner).computeAddress(BigInt(ppid));

  await t('설정: 지갑 설정과 서비스 정보가 같은 등록부 주소를 알리고, 지갑 설정에는 감사자 키가 고정돼 있다(zkWrapper 서버가 자기 노드에서 읽은 값 — 검토 I-2)', async () => {
    const cfg = await (async () => { for (let i = 0; i < 20; i++) { const c = (await wallet.get('/user/config')).body.trace; if (c?.pk) return c; await new Promise((r) => setTimeout(r, 500)); } return (await wallet.get('/user/config')).body.trace; })();
    assert.equal(cfg?.registry, REG); assert.equal((await rp.get('/api/mode3/rp_info')).body.trace?.registry, REG);
    const pk = await registryPk(registry); assert.deepEqual(cfg.pk, { x: pk.x.toString(), y: pk.y.toString() });
  });
  await t('첫 로그인이 추적 기록을 남긴다 — 기록이 로그인 요청에 실려 가고(따로 열린 등록 길은 없다), 체인에 그 PPID 의 기록이 생긴다; 다음 로그인은 싣지 않는다', async () => {
    const logins = () => A.reqs.filter((x) => x.body !== null && x.url === `${rp.base}/api/mode3/login`).map((x) => JSON.parse(x.body));
    const r1 = await login(A, 'google-user-T', 'tee@example.com', { first: true });
    assert.ok(r1.verdict.includes('로그인 성공'), r1.verdict); ppidA = r1.PPID; assert.ok(ppidA, 'PPID');
    acctA = await accountOf(rp, ppidA);
    assert.equal(await registry.has(acctA), true, '체인에 그 계정 주소의 기록이 없다');
    assert.notEqual(await registry.runner.getCode(acctA), '0x', '기록을 남길 때 계정이 배포되지 않았다(첫 로그인에 배포된다)');
    assert.equal(logins().length, 1); assert.equal(logins()[0].trace?.ppid, ppidA, '첫 로그인에 기록이 실리지 않았다'); assert.equal(String(logins()[0].trace?.account).toLowerCase(), acctA.toLowerCase(), '기록이 묶인 계정 주소');
    assert.equal((await rp.post('/api/mode3/trace/register', {})).status, 404, '따로 열린 등록 길이 남아 있다');
    // "로그인 전체 플로우" 에 추적 기록 단계가 시간과 함께 보인다(처음 로그인) — 브라우저에서 잰 π_trace 시간을 참고로 찍는다
    { const up = await openUser(A); await up.evaluate(() => { const d = document.getElementById('flowDetails'); if (d) d.open = true; });
      const el = await up.waitForSelector('#flowFigure [data-seq-time="trace"]', { state: 'attached', timeout: 20_000 });
      console.log(`     (참고) 브라우저의 추적 기록 단계(π_trace) ${await el.textContent()}`);
      assert.ok((await text(up, '#flowFigure')).includes('추적 기록 만들기'), '플로우에 추적 기록 단계가 없다'); await shot(up, 'trace-1-flow'); await up.close(); }
    assert.ok(!A.reqs.some((x) => x.url.includes('/trace/register')));
    const r2 = await login(A, 'google-user-T', 'tee@example.com');
    assert.ok(r2.verdict.includes('로그인 성공'), r2.verdict); assert.equal(r2.PPID, ppidA);
    const r3 = await login(A, 'google-user-T', 'tee@example.com');
    assert.ok(r3.verdict.includes('로그인 성공'), r3.verdict);
    assert.equal(logins().length, 3); assert.equal(logins()[2].trace, undefined, '체인에서 기록을 확인한 뒤에도 다시 실었다');
    const rec = await registry.recordOf(acctA); assert.equal(rec.arid.toString(), String((await rp.get('/api/mode3/rp_info')).body.arid)); assert.equal(rec.ppid.toString(), ppidA, '기록 안의 PPID');
  });
  let userPage = null, rpAdminPage = null, adminPage = null;
  await t('/user "개봉 알림": 요청이 없을 때는 없다고만 말한다 — 지켜보는 계정 수 문장은 없다(2026-12-18)', async () => {
    userPage = await openUser(A);
    await userPage.waitForSelector('#traceCard:not([hidden])', { timeout: 20_000 });
    assert.equal(await userPage.$eval('#traceEmpty', (e) => e.hidden), false);
    assert.equal(await userPage.$eval('#traceState', (e) => e.hidden), true); assert.equal((await text(userPage, '#traceCard')).includes('지켜보는'), false, await text(userPage, '#traceCard'));
    // 2026-12-21(사용자 결정): 카드 설명에 "감사자 셋 중 둘" 문장이 없다
    assert.equal(/셋 중 둘|two of the three/i.test(await text(userPage, '#traceCard')), false, await text(userPage, '#traceCard'));
    // 잠긴 화면(새 탭은 잠겨 있다): 요청이 없으면 수의 줄이 없다
    const lk = await A.ctx.newPage(); await lk.goto(`${wallet.base}/user`); await lk.waitForSelector('#userLockCard', { state: 'visible', timeout: 15_000 }); await lk.waitForTimeout(4000);
    assert.equal(await lk.$eval('#userLockTrace', (e) => e.hidden), true, '요청이 없는데 잠금 카드에 개봉 요청 줄이 있다'); await lk.close();
  });
  await t('서비스 관리자의 개봉 요청은 체인의 거래다 — 관리자 비밀번호가 없으면 401, 기록 없는 PPID 는 404, 맞으면 요청 번호가 나온다', async () => {
    assert.equal((await rp.post('/api/mode3/trace/open', { PPID: ppidA, reason: '테스트' })).status, 401);
    assert.equal((await rp.post('/api/mode3/trace/open', { PPID: '12345', reason: '테스트' }, rp.adminHeaders)).body.reason, 'trace_not_registered');
    for (const reason of [undefined, '', '   ', 'x'.repeat(201)]) assert.equal((await rp.post('/api/mode3/trace/open', { PPID: ppidA, reason }, rp.adminHeaders)).body.reason, 'trace_bad_request', `사유 ${JSON.stringify(reason)?.slice(0, 12)}`);
    assert.equal(Number(await registry.requestCount()), 0, '사유 없는 요청이 체인에 나갔다');
    // 실제 요청은 관리자 화면의 버튼으로 — 계정 주소(0x)를 넣으면 로그인 기록에서 그 PPID 를 찾아 보낸다. 사유를 비우면 보내지 않는다.
    const acct = (await rp.get('/api/mode3/logins', rp.adminHeaders)).body.logins.find((l) => l.PPID === ppidA)?.account; assert.match(acct ?? '', /^0x[0-9a-fA-F]{40}$/);
    const p = await A.ctx.newPage(); await p.goto(`${rp.base}/admin`);
    await p.fill('#adminGate .gate-pwd', rp.adminHeaders['X-RP-Admin-Secret']); await p.click('#adminGate .gate-form button[type=submit]');
    await p.waitForSelector('#traceOpenBtn:not([hidden])', { timeout: 20_000 }); await p.fill('#openPpid', acct);
    // 발급 기록 방식의 버튼·해시 칸은 보이지 않는다(추적 기록 전용)
    assert.deepEqual(await p.evaluate(() => ['openBtn', 'openPollBtn', 'openTxBtn'].map((id) => document.getElementById(id).checkVisibility())), [false, false, false]);
    assert.ok((await text(p, '#openCompliance .desc')).includes('체인의 요청 거래'), await text(p, '#openCompliance .desc'));
    promptText = '   '; await p.click('#traceOpenBtn'); await p.waitForTimeout(800);
    assert.equal(Number(await registry.requestCount()), 0, '사유 없이 요청이 나갔다');
    // 로그인 기록 줄의 "개봉 요청" 버튼도 체인의 요청으로 간다. 2026-12-19(점검 A#11): 결과를 기다리는 사이 다시 눌러도 요청은 하나다(처리 중 재클릭 무시)
    // 줄의 마지막 칸("작업")의 버튼 — 2026-12-23 부터 계정 주소 칸에도 값 복사 버튼(⧉)이 있다
    promptText = '테스트 사유'; await p.fill('#openPpid', ''); await p.click('#logins tbody tr:first-child td:last-child button'); await p.click('#logins tbody tr:first-child td:last-child button');
    await waitText(p, '#openVerdict', '요청 #0'); await shot(p, 'trace-2-rp-admin');
    const q0 = await registry.requestOf(0); assert.equal(q0.account, acctA, '요청은 계정 주소로 나간다'); assert.equal(q0.reasonHash, ethers.id('테스트 사유'));
    await p.waitForTimeout(1500); assert.equal(Number(await registry.requestCount()), 1, '두 번 누른 개봉 요청이 체인에 둘 나갔다(A#11)');
    // 2026-12-19(이상행동 점검 A#24): 주소 칸에서 엔터는 보이는 개봉 버튼과 같다 — 사유를 비우면 그 까닭을 말하고 요청하지 않는다
    promptText = '   '; await p.fill('#openPpid', acct); await p.focus('#openPpid'); await p.keyboard.press('Enter');
    await waitText(p, '#openVerdict', '사유를 적어야', 10_000);
    assert.equal(Number(await registry.requestCount()), 1);
    // 2026-12-17(결과 전달): 요청한 직후 화면의 "개봉 요청 목록" 에 그 요청이 요청됨(감사자 응답 0/3)으로 보인다 — 이 창은 다음 시험까지 열어 둔다(목록이 바뀌는 것을 본다)
    await p.waitForFunction(() => (document.querySelector('#traceReqs tr[data-id="0"]')?.textContent ?? '').includes('0/3'), null, { timeout: 20_000 })
      .catch(async () => { throw new Error(`개봉 요청 목록에 #0(0/3)이 없다: ${(await text(p, '#traceReqBox').catch(() => '?')).slice(0, 300)}`); });
    const row0 = await text(p, '#traceReqs tr[data-id="0"]'); assert.ok(row0.includes('요청됨') && row0.includes(acctA.slice(0, 6)), row0);
    rpAdminPage = p;
  });
  // 2026-12-17(결과 전달, 스펙 ppid-account-trace §12): 서비스는 자기 계정에 대한 요청의 상태·결과만 zkIdP 에서 받는다 — 서비스 지갑의 서명(체인·등록부·번호·ts 에 묶인 메시지)으로 묻는다.
  // 이 시험은 zkIdP 에 등록·승인된 셋째 서비스의 키를 쥔다(남의 서비스의 서명을 흉내 낸다).
  const other = ethers.Wallet.createRandom(), chainId = (await registry.runner.getNetwork()).chainId;
  const ask = async (w, id, { ts = Math.floor(Date.now() / 1000).toString(), msg } = {}) => {
    const sig = msg ? await w.signMessage(msg) : await signTraceResult(w, { chainId, registry: REG, id, ts });
    const r = await fetch(`${cia.base}/cia/trace/result/${id}?ts=${ts}&sig=${encodeURIComponent(sig)}`); return { status: r.status, body: await r.json().catch(() => null) };
  };
  await t('zkIdP 의 결과 조회는 그 계정의 서비스에게만 답한다 — 서명 없음 400, 틀린·등록 안 된 서명 401, 옛 결과 조회의 서명 401, 오래된 ts 401, 남의 서비스의 서명 403(상태도 싣지 않는다), 없는 요청 404', async () => {
    const share = await createShare(), X = { x: share.X.x.toString(), y: share.X.y.toString() };
    const reg = await cia.post('/cia/register_rp', { name: 'zkTEST', origin: 'http://127.0.0.1:9', pk_service: other.address, X_svc: X }); assert.equal(reg.status, 202, j(reg.body));
    assert.equal((await cia.adminPost(`/cia/rps/${reg.body.arid}/approve`)).status, 200);
    const now = Math.floor(Date.now() / 1000);
    assert.equal((await fetch(`${cia.base}/cia/trace/result/0`).then((r) => r.json())).reason, 'trace_bad_request');
    assert.equal((await fetch(`${cia.base}/cia/trace/result/x?ts=${now}&sig=0x00`).then((r) => r.json())).reason, 'trace_bad_request');
    for (const [name, got] of [['깨진 서명', await fetch(`${cia.base}/cia/trace/result/0?ts=${now}&sig=0x00`).then(async (r) => ({ status: r.status, body: await r.json() }))],
      ['등록 안 된 키', await ask(ethers.Wallet.createRandom(), 0)],
      ['옛 결과 조회 메시지', await ask(other, 0, { ts: String(now), msg: `mode3-open-result:0:${now}` })],
      ['다른 등록부 주소', await ask(other, 0, { ts: String(now), msg: `mode3-trace-result:${chainId}:${'0x' + '1'.repeat(40)}:0:${now}` })]]) {
      assert.deepEqual([got.status, got.body?.reason], [401, 'trace_bad_signature'], `${name}: ${j(got.body)}`);
    }
    assert.deepEqual(Object.values(await ask(other, 0, { ts: String(now - 600) })).map((v) => v?.reason ?? v), [401, 'trace_stale']);
    const not = await ask(other, 0); assert.equal(not.status, 403, j(not.body)); assert.equal(not.body.reason, 'trace_result_not_mine');
    assert.deepEqual(Object.keys(not.body).sort(), ['error', 'reason'], `남의 서비스에게 상태가 나갔다: ${j(not.body)}`);
    assert.deepEqual([(await ask(other, 99)).status, (await ask(other, 99)).body.reason], [404, 'trace_unknown_request']);
  });
  await t('서비스의 개봉 요청 목록(관리자): 비밀번호 없이 401, 감사자 응답 전에는 요청됨 — 상태만 있고 결과는 없다; 다른 서비스의 목록에는 이 요청이 없다', async () => {
    assert.equal((await rp.get('/api/mode3/trace/requests')).status, 401);
    const l = await rp.get('/api/mode3/trace/requests', rp.adminHeaders); assert.equal(l.status, 200, j(l.body));
    assert.equal(l.body.requests.length, 1); const q = l.body.requests[0];
    assert.equal(q.id, 0); assert.equal(q.account, acctA); assert.equal(q.PPID, ppidA); assert.equal(q.status, 'requested'); assert.deepEqual(q.shares, []); assert.ok(Number.isInteger(q.block) && q.block > 0, j(q));
    assert.equal('result' in q, false, `열리기 전에 결과가 있다: ${j(q)}`); assert.equal(l.body.reason, undefined, j(l.body));
    const o = await stack.rps[1].get('/api/mode3/trace/requests', stack.rps[1].adminHeaders); assert.equal(o.status, 200, j(o.body)); assert.deepEqual(o.body.requests, [], '남의 서비스 목록에 요청이 있다');
  });
  await t('사용자 화면에 알림이 뜬다 — 서비스 이름·요청 번호(감사자 응답 수는 보이지 않는다, 2026-12-18)', async () => {
    await userPage.waitForFunction(() => document.querySelectorAll('#traceList li').length === 1, null, { timeout: 30_000 });
    const li = await text(userPage, '#traceList li'); assert.ok(li.includes('zkONE') && li.includes('#0'), li); assert.equal(li.includes('/3'), false, li);
    // 셀프 피드백 4차 O15: 체인에서 확인할 링크 — 그 요청 거래
    { const href = await userPage.$eval('#traceList li a', (a) => a.getAttribute('href')).catch(() => null); assert.ok(href && href.startsWith(`${EXP}/tx/0x`), `개봉 알림 줄에 요청 거래 링크가 없다: ${href}`); }
    // 2026-12-21(사용자 결정 "잠긴 화면에 n건 한 줄"): 잠긴 /user 의 잠금 카드에 수만(서비스·요청자·번호는 없다). 체인을 읽지 못하면 줄을 보이지 않는다(거짓 "0건" 없음)
    { const lk = await A.ctx.newPage(); await lk.goto(`${wallet.base}/user`); await lk.waitForSelector('#userLockTrace:not([hidden])', { timeout: 30_000 });
      const line = await text(lk, '#userLockTrace'), card = await text(lk, '#userLockCard');
      assert.equal(line, '내 계정 주소에 온 개봉 요청이 1건 있습니다 — 패스키로 열면 내용이 보입니다.'); assert.equal(await lk.evaluate(() => document.body.dataset.wrapView), 'locked');
      assert.ok(!/zkONE|#0|요청자/.test(card), `잠긴 화면에 요청 내용이 보인다: ${card}`); await lk.close(); }
    { const rpc = (await wallet.get('/user/config')).body.chainRpcUrl; assert.ok(rpc, '시험 전제: chainRpcUrl');
      const lk = await A.ctx.newPage();
      await lk.route((u) => u.href.startsWith(rpc), async (route) => { const b = route.request().postData() ?? ''; if (b.includes('eth_getLogs')) return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ jsonrpc: '2.0', id: (() => { try { return JSON.parse(b).id ?? 1; } catch { return 1; } })(), error: { code: -32000, message: 'down (test)' } }) }); return route.continue(); });
      await lk.goto(`${wallet.base}/user`); await lk.waitForSelector('#userLockCard', { state: 'visible', timeout: 15_000 }); await lk.waitForTimeout(5000);
      assert.equal(await lk.$eval('#userLockTrace', (e) => e.hidden), true, '체인을 읽지 못했는데 잠금 카드에 개봉 요청 줄이 있다'); await lk.close(); }
    await respond(0);
    await userPage.waitForTimeout(12_000);   // 알림을 다시 읽는 주기(10초)를 넘긴 뒤에도 줄에 응답 수가 붙지 않는다
    assert.equal((await text(userPage, '#traceList li')).includes('/3'), false, await text(userPage, '#traceList li'));
    assert.equal(await userPage.$eval('#traceEmpty', (e) => e.hidden), true);
    await userPage.$eval('#traceCard', (e) => e.scrollIntoView()); await shot(userPage, 'trace-3-user-alert');
  });
  await t('감사자 둘이 응답하면 서비스의 목록이 스스로 "감사자 응답 2/3" 으로 바뀌고(열 수 있음), 서버의 답도 ready 다 — 결과는 아직 없다', async () => {
    assert.ok(rpAdminPage, '서비스 관리자 창이 없다(앞 시험 실패)');
    await rpAdminPage.waitForFunction(() => (document.querySelector('#traceReqs tr[data-id="0"]')?.textContent ?? '').includes('2/3'), null, { timeout: 30_000 })
      .catch(async () => { throw new Error(`목록이 2/3 으로 바뀌지 않았다: ${(await text(rpAdminPage, '#traceReqBox').catch(() => '?')).slice(0, 300)}`); });
    assert.ok(!(await text(rpAdminPage, '#traceReqs tr[data-id="0"]')).includes('요청됨'), await text(rpAdminPage, '#traceReqs tr[data-id="0"]'));
    await rpAdminPage.$eval('#traceReqBox', (e) => e.scrollIntoView()); await shot(rpAdminPage, 'trace-3b-rp-admin-ready');
    const q = (await rp.get('/api/mode3/trace/requests', rp.adminHeaders)).body.requests[0];
    assert.equal(q.status, 'ready'); assert.deepEqual(q.shares, [1, 2]); assert.equal('result' in q, false, j(q));
    await rpAdminPage.close(); rpAdminPage = null;   // 열린 뒤 "아직 받아 가지 않음" 을 보려고 닫는다(열려 있으면 스스로 다시 읽어 바로 받아 간다)
  });
  await t('zkWrapper 관리자가 연다: 감사자 둘의 부분 복호를 합쳐 그 Google 계정이 나온다 — 화면의 목록에도 열림으로 보인다', async () => {
    const list = await cia.adminGet('/cia/admin/trace/requests'); assert.equal(list.status, 200, j(list.body));
    assert.equal(list.body.enabled, true); assert.equal(list.body.requests.length, 1); assert.deepEqual(list.body.requests[0].shares, [1, 2]);
    const svcName = list.body.requests[0].service; assert.ok(typeof svcName === 'string' && svcName.length > 0, '서비스 이름(발급 서버에 등록된 이름)이 없다');
    assert.equal((await cia.post('/cia/admin/trace/0/open', {})).status, 401, '관리자 인증 없이 열렸다');
    assert.equal((await fetch(`http://127.0.0.1:${AUD_PORT}/shares/0`)).status, 401, '감사자가 토큰 없이 조각을 내줬다');
    const o = await cia.adminPost('/cia/admin/trace/0/open'); assert.equal(o.status, 200, j(o.body));
    assert.equal(o.body.resolved, true); assert.equal(o.body.uid, uidOf(google.provider, 'google-user-T')); assert.equal(o.body.logins[0].email, 'tee@example.com'); assert.deepEqual(o.body.used.sort(), [1, 2]);
    assert.equal((await cia.adminPost('/cia/admin/trace/7/open')).body.reason, 'trace_unknown_request');
    // 2026-12-17(결과 전달): 남의 서비스가 열린 요청을 물어도 403 이고 결과가 없다 — 받아 간 시각도 남지 않는다
    const not = await ask(other, 0); assert.equal(not.status, 403); assert.equal(JSON.stringify(not.body).includes('tee@example.com'), false, j(not.body));
    assert.equal((await cia.adminGet('/cia/admin/trace/requests')).body.requests[0].opened.deliveredAt ?? null, null, '서비스가 묻기 전에(남의 서비스가 물은 뒤에) 받아 간 시각이 있다');
    const p = await A.ctx.newPage(); await p.goto(`${wallet.base}/admin`);
    await p.fill('#adminGate .gate-pwd', cia.adminSecret); await p.click('#adminGate .gate-form button[type=submit]');
    await p.click('#openingsBtn');
    await p.waitForFunction(() => (document.querySelector('#traceReqs li')?.textContent ?? '').includes('tee@example.com'), null, { timeout: 20_000 });
    assert.ok((await text(p, '#traceReqs li')).includes(svcName), await text(p, '#traceReqs li')); await p.$eval('#traceBox', (e) => e.scrollIntoView()); await shot(p, 'trace-4-admin-open');
    assert.ok((await text(p, '#traceReqs li')).includes('아직 결과를 받아 가지 않았습니다'), await text(p, '#traceReqs li'));
    adminPage = p;
  });
  await t('열린 뒤 서비스의 목록에 zkIdP 가 알아낸 사용자(이메일·uid)가 실리고, 처음 받아 간 시각이 zkIdP 관리자 목록·화면에 남는다(다시 물어도 그 시각 그대로)', async () => {
    const uid = uidOf(google.provider, 'google-user-T');
    const l = await rp.get('/api/mode3/trace/requests', rp.adminHeaders); assert.equal(l.status, 200, j(l.body));
    const q = l.body.requests[0]; assert.equal(q.status, 'opened', j(q)); assert.equal(q.result?.resolved, true, j(q));
    assert.deepEqual(q.result.logins.map((x) => [x.email, x.uid]), [['tee@example.com', uid]]); assert.match(q.result.openedAt ?? '', /^\d{4}-\d\d-\d\dT/);
    const at = (await cia.adminGet('/cia/admin/trace/requests')).body.requests[0].opened.deliveredAt; assert.match(at ?? '', /^\d{4}-\d\d-\d\dT/, '받아 간 시각이 없다');
    await rp.get('/api/mode3/trace/requests', rp.adminHeaders);
    assert.equal((await cia.adminGet('/cia/admin/trace/requests')).body.requests[0].opened.deliveredAt, at, '처음 받아 간 시각이 바뀌었다');
    assert.ok(adminPage, 'zkIdP 관리자 창이 없다(앞 시험 실패)');
    await adminPage.waitForFunction(() => (document.querySelector('#traceReqs li')?.textContent ?? '').includes('이 계정의 서비스에 결과를 보냈습니다'), null, { timeout: 20_000 })
      .catch(async () => { throw new Error(`받아 간 표시가 없다: ${(await text(adminPage, '#traceReqs li')).slice(0, 300)}`); });
    await shot(adminPage, 'trace-4b-admin-delivered'); await adminPage.close(); adminPage = null;
    // 검토 M-2(2026-12-18): 관리자 API 로 같은 번호를 다시 열어도 결과가 같으면 보낸 시각은 그대로다
    const again = await cia.adminPost('/cia/admin/trace/0/open'); assert.equal(again.status, 200, j(again.body)); assert.equal(again.body.deliveredAt, at, j(again.body));
    assert.equal((await cia.adminGet('/cia/admin/trace/requests')).body.requests[0].opened.deliveredAt, at, '다시 열었더니 보낸 시각이 지워졌다');
    const p = await A.ctx.newPage(); await p.goto(`${rp.base}/admin`);
    await p.fill('#adminGate .gate-pwd', rp.adminHeaders['X-RP-Admin-Secret']); await p.click('#adminGate .gate-form button[type=submit]');
    await p.waitForFunction(() => (document.querySelector('#traceReqs tr[data-id="0"]')?.textContent ?? '').includes('tee@example.com'), null, { timeout: 20_000 })
      .catch(async () => { throw new Error(`서비스 목록에 사용자가 없다: ${(await text(p, '#traceReqBox').catch(() => '?')).slice(0, 300)}`); });
    const row = await text(p, '#traceReqs tr[data-id="0"]'); assert.ok(row.includes('열림') && row.includes('zkIdP 가 알아낸 사용자') && row.includes(uid.slice(0, 6)), row);
    await p.$eval('#traceReqBox', (e) => e.scrollIntoView()); await shot(p, 'trace-4c-rp-admin-opened'); await p.close();
  });
  await t('기록 없이는 로그인되지 않는다 — 로그인 요청에서 기록을 떼면 trace_required, 기록을 바꾸면 컨트랙트가 거절(trace_bad_proof), 그대로 보내면 로그인된다', async () => {
    const B = await newBrowser('b2'.repeat(32));
    try {
      const tamper = (fn) => B.ctx.route('**/api/mode3/login', (route) => { const b = JSON.parse(route.request().postData()); fn(b); return route.continue({ postData: JSON.stringify(b) }); });
      await tamper((b) => { delete b.trace; });
      const r1 = await login(B, 'google-user-U', 'you@example.com', { first: true });
      assert.ok(!r1.verdict.includes('로그인 성공') && r1.verdict.includes('추적 기록이 없습니다'), r1.verdict);
      await B.ctx.unroute('**/api/mode3/login');
      await tamper((b) => { b.trace.c2 = (BigInt(b.trace.c2) + 1n).toString(); });
      const r2 = await login(B, 'google-user-U', 'you@example.com');
      assert.ok(!r2.verdict.includes('로그인 성공') && r2.verdict.includes('증명이 맞지 않습니다'), r2.verdict);
      await B.ctx.unroute('**/api/mode3/login');
      const r3 = await login(B, 'google-user-U', 'you@example.com');
      assert.ok(r3.verdict.includes('로그인 성공'), r3.verdict); assert.equal(await registry.has(await accountOf(rp, r3.PPID)), true);
    } finally { await B.ctx.close(); }
  });
  await t('추적 기록 전용: 발급 기록으로 찾는 개봉은 닫혀 있고(서비스·zkWrapper 모두 opening_disabled), zkWrapper 는 로그인의 가명(auid_s·arid_s)을 계정에 남기지 않는다 — 화면도 그렇게 말한다', async () => {
    assert.equal((await rp.post('/api/mode3/open', { PPID: ppidA }, rp.adminHeaders)).body.reason, 'opening_disabled');
    assert.equal((await rp.get('/api/mode3/open/x', rp.adminHeaders)).body.reason, 'opening_disabled');
    assert.equal((await cia.post('/cia/open/request', {})).body.reason, 'opening_disabled');
    assert.equal((await cia.adminPost('/cia/openings/x/approve')).body.reason, 'opening_disabled');
    const ops = await cia.adminGet('/cia/openings'); assert.deepEqual(ops.body, { openings: [], disabled: true });
    const accts = (await cia.adminGet('/cia/accounts')).body.accounts.filter((a) => (a.logins ?? []).length > 0 || a.auid);
    assert.ok(accts.length >= 2, `로그인한 계정 수 ${accts.length}`);
    for (const a of accts) assert.deepEqual([a.lastAuidS, a.lastAridS, a.lastIssue], [null, null, null], `계정 ${String(a.uid).slice(0, 8)} 에 가명이 남았다`);
    const p = await A.ctx.newPage(); await p.goto(`${wallet.base}/admin`);
    await p.fill('#adminGate .gate-pwd', cia.adminSecret); await p.click('#adminGate .gate-form button[type=submit]');
    await p.click('#openingsBtn');
    await waitText(p, '#secOpenings .desc', '꺼져 있습니다'); await p.waitForSelector('#traceBox:not([hidden])');
    assert.equal(await p.$eval('#openings', (e) => e.children.length), 0); await p.close();
  });
  // 2026-12-04: 서비스는 자기 팩토리로 계정 주소를 계산해 요청한다 — 남의 서비스의 PPID 를 넣어도 자기 팩토리의 (기록 없는) 주소가 나올 뿐이다
  await t('남의 서비스의 계정은 요청하지 못한다 — 서비스는 자기 팩토리가 계산한 계정 주소로만 요청하므로 남의 PPID 는 기록 없는 주소가 된다(trace_not_registered)', async () => {
    const other = stack.rps[1];
    const n0 = Number(await registry.requestCount());
    assert.notEqual((await accountOf(other, ppidA)).toLowerCase(), acctA.toLowerCase());
    assert.equal((await other.post('/api/mode3/trace/open', { PPID: ppidA, reason: '테스트' }, other.adminHeaders)).body.reason, 'trace_not_registered');
    assert.equal(Number(await registry.requestCount()), n0, '남의 계정의 요청이 체인에 나갔다');
  });
  // 2026-12-25(논문 정의 4 — 추적 가능성): 등록부를 쓰는 설정에서 서비스의 팩토리는 그 등록부에 묶인다 — 새 계정은 등록부의 register 안에서만(첫 로그인의 기록과 한 거래로) 생기고,
  // 등록부를 거치지 않은 deploy 는 OnlyTraceRegistry 로 되돌려진다. 그전에는 아무나 deploy 를 불러 기록 없는 계정을 만들 수 있었다. 자기 브라우저·사용자로 혼자 돈다
  await t('묶인 팩토리: 서비스 팩토리의 traceRegistry() 가 등록부와 같고, 로그인한 사용자의 계정은 코드와 등록부 기록이 함께 있으며, 등록부를 거치지 않은 deploy(새 PPID) 는 OnlyTraceRegistry 로 되돌려지고 그 주소에는 코드가 없다', async () => {
    const F = await newBrowser('f6'.repeat(32));
    try {
      const r = await login(F, 'google-user-F', 'eff@example.com', { first: true });
      assert.ok(r.verdict.includes('로그인 성공'), r.verdict); assert.ok(r.PPID, 'PPID');
      const factory = new ethers.Contract((await rp.get('/api/mode3/rp_info')).body.factoryAddress, FACTORY_ABI, registry.runner);
      assert.equal((await factory.traceRegistry()).toLowerCase(), REG.toLowerCase(), '서비스의 팩토리가 이 등록부에 묶여 있지 않다');
      const acct = await factory.computeAddress(BigInt(r.PPID));
      assert.notEqual(await registry.runner.getCode(acct), '0x', '로그인한 사용자의 계정에 코드가 없다');
      assert.equal(await registry.has(acct), true, '로그인한 사용자의 계정에 등록부 기록이 없다');
      // 새 PPID(2^250 미만의 임의 수) — 등록부가 아닌 서명자가 팩토리를 곧바로 부른다(읽기 호출로 되돌림만 본다)
      const fresh = BigInt(ethers.hexlify(ethers.randomBytes(32))) >> 6n;
      const outsider = await registry.runner.getSigner(17);
      let err = null;
      try { await factory.connect(outsider).deploy.staticCall(fresh); } catch (e) { err = e; }
      assert.ok(err, '등록부를 거치지 않은 deploy 가 되돌려지지 않았다');
      const data = String(err.data ?? err.info?.error?.data ?? '');
      const name = err.revert?.name ?? (() => { try { return factory.interface.parseError(data)?.name ?? null; } catch { return null; } })();
      assert.ok(name === 'OnlyTraceRegistry' || data.startsWith('0x7b2503fe'), `되돌림 사유가 OnlyTraceRegistry 가 아니다: ${j({ name, data: data.slice(0, 74), msg: String(err.shortMessage ?? err.message).slice(0, 160) })}`);
      const freshAcct = await factory.computeAddress(fresh);
      assert.equal(await registry.runner.getCode(freshAcct), '0x', '등록부를 거치지 않은 PPID 의 계정 주소에 코드가 있다');
      assert.equal(await registry.has(freshAcct), false);
    } finally { await F.ctx.close(); }
  });
  // 2026-12-17(결과 전달): zkIdP 관리자 화면의 "열기" — 확인 창과 연 뒤의 문장이 결과가 그 계정의 서비스에 전달된다고 말한다(2026-12-18 검토 I-1: "요청한 서비스" 가 아니다)
  await t('zkIdP 관리자 화면에서 "열기": 확인 창이 결과(연결된 Google 계정들)가 이 계정의 서비스가 물으면 전달된다고 말하고, 연 뒤의 결과 문장도 그렇다', async () => {
    const r = await rp.post('/api/mode3/trace/open', { PPID: ppidA, reason: '두 번째 요청' }, rp.adminHeaders); assert.equal(r.status, 200, j(r.body));
    const id = r.body.id; await respond(id);
    const p = await A.ctx.newPage(); await p.goto(`${wallet.base}/admin`);
    await p.fill('#adminGate .gate-pwd', cia.adminSecret); await p.click('#adminGate .gate-form button[type=submit]');
    await p.click('#openingsBtn');
    const btn = await p.waitForSelector(`#traceReqs li[data-id="${id}"] button.danger`, { timeout: 30_000 });
    lastConfirm = ''; await btn.click();
    await waitText(p, '#adminVerdict', '이 계정의 서비스가 물으면');
    assert.ok(lastConfirm.includes('되돌릴 수 없습니다') && lastConfirm.includes('이 계정의 서비스가 물으면 그 서비스에 전달됩니다') && !lastConfirm.includes('요청한 서비스'), `확인 창: ${lastConfirm}`);
    console.log(`     (참고) 확인 창: ${lastConfirm.replace(/\n/g, ' / ')}`);
    await shot(p, 'trace-5-admin-open-confirmed'); await p.close();
    const q = (await rp.get('/api/mode3/trace/requests', rp.adminHeaders)).body.requests.find((x) => x.id === id);
    assert.equal(q?.status, 'opened', j(q)); assert.equal(q.result.logins[0].email, 'tee@example.com');
  });
  // 2026-12-18(검토 I-1·M-8): 서비스가 아닌 주체(체인 콘솔 등)가 그 서비스의 계정에 낸 요청 — 서비스 목록에는 없고(자기 릴레이어가 낸 것만 묻는다),
  // 열어도 zkIdP 관리자 줄은 "아직 받아 가지 않았습니다 — 서비스 화면은 그 서비스가 낸 요청만 묻습니다" 로 참을 말한다
  await t('서비스가 아닌 주체가 낸 요청: 서비스 목록에 없고, 열린 뒤 zkIdP 관리자 줄은 아직 받아 가지 않았다(서비스 화면은 그 서비스가 낸 요청만 묻는다)고 말하며 요청자 주소를 보인다', async () => {
    const con = await registry.runner.getSigner(19);
    const rc = await (await registry.connect(con).requestOpen(acctA, ethers.id('콘솔 요청'))).wait();
    const id = Number(registry.interface.parseLog(rc.logs.find((l) => { try { return registry.interface.parseLog(l)?.name === 'OpenRequested'; } catch { return false; } })).args.id);
    await respond(id);
    assert.equal((await cia.adminPost(`/cia/admin/trace/${id}/open`)).status, 200);
    const l = await rp.get('/api/mode3/trace/requests', rp.adminHeaders); assert.equal(l.status, 200, j(l.body));
    assert.equal(l.body.requests.some((x) => x.id === id), false, `서비스 목록에 콘솔의 요청이 있다: ${j(l.body)}`);
    assert.equal((await cia.adminGet('/cia/admin/trace/requests')).body.requests.find((x) => x.id === id).opened.deliveredAt ?? null, null);
    const p = await A.ctx.newPage(); await p.goto(`${wallet.base}/admin`);
    await p.fill('#adminGate .gate-pwd', cia.adminSecret); await p.click('#adminGate .gate-form button[type=submit]');
    await p.click('#openingsBtn');
    const li = await p.waitForSelector(`#traceReqs li[data-id="${id}"]`, { timeout: 20_000 });
    const line = await li.textContent(), title = await li.getAttribute('title');
    assert.ok(line.includes('아직 결과를 받아 가지 않았습니다') && line.includes('그 서비스가 체인에 낸 요청'), line);
    assert.ok(title.toLowerCase().includes((await con.getAddress()).toLowerCase()), `요청자 주소가 없다: ${title}`);
    await p.close();
  });
  // 2026-12-18(검토 M-8): zkIdP 에 닿지 못하면 서비스 목록은 체인에서 읽은 것만 내고 trace_cia_unreachable 을 싣는다(목록 전체가 실패하지 않는다)
  await t('zkIdP 가 내려가 있으면 서비스 목록은 체인의 줄(번호·계정·감사자 응답)만 내고 trace_cia_unreachable — 다시 뜨면 상태가 돌아온다', async () => {
    await cia.halt();
    try {
      const l = await rp.get('/api/mode3/trace/requests', rp.adminHeaders); assert.equal(l.status, 200, j(l.body));
      assert.equal(l.body.reason, 'trace_cia_unreachable', j(l.body)); assert.ok(l.body.requests.length >= 2, j(l.body));
      for (const q of l.body.requests) { assert.equal(q.reason, 'trace_cia_unreachable', j(q)); assert.equal('status' in q || 'result' in q, false, j(q)); assert.deepEqual(q.shares, [1, 2]); assert.match(q.account, /^0x/); }
    } finally { await cia.restart(); }
    const back = await rp.get('/api/mode3/trace/requests', rp.adminHeaders);
    assert.equal(back.body.reason, undefined, j(back.body)); assert.ok(back.body.requests.every((q) => q.status === 'opened'), j(back.body));
  });
  // 2026-12-13(zkl-style-login 셀프 피드백 S7): 라이브와 같은 추적 기록 전용 구성에서 zkIdP 관리자 화면 — 서비스 이름·시각이 잘리지 않고, 표가 카드 밖으로 넘치지 않는다(1280px).
  // 2026-12-23(스펙 attacks-counter-multinode §2.2): 계정 표의 "zkLogin 방식에서 본 서비스" 열은 걷었다 — 그 자리를 "발급 기록으로 본 사용자의 RP 이용" 카드(공격 ①, 2026-12-24 전 제목은 "… 서비스 이용")가 대신한다.
  // 이 구성에서도 zkLogin 방식 줄은 서비스 이름이고, "zkIdP 로 로그인" 줄은 가려진 값을 견준 결과뿐이며, 사용자 찾기는 auid_s 와 견주지 않는다(남기지 않으므로)
  await t('추적 기록 전용 구성의 zkIdP 관리자 화면: zkLogin 방식 로그인 뒤 "발급 기록으로 본 사용자의 RP 이용" 카드에 서비스 이름·시각이 잘리지 않고 보인다(1280px) — 계정 표에 그 열이 없다', async () => {
    const info = (await rp.get('/api/mode3/rp_info')).body;
    assert.deepEqual(info.zkl, { enabled: true }, j(info.zkl));   // 2026-12-21(T6): 세션 표시 없음
    google.setNextSub('google-user-T'); google.setNextClaims({ email: 'tee@example.com', email_verified: true });
    const page = await A.ctx.newPage(); await page.goto(`${rp.base}/`);
    await page.waitForFunction(() => { const a = document.getElementById('loginBtn'), b = document.getElementById('logoutBtn'); return (a && !a.hidden) || (b && b.offsetParent !== null); }, null, { timeout: 20_000 });
    if (await page.$eval('#loginBtn', (b) => b.hidden)) { await page.click('#logoutBtn'); await page.waitForSelector('#loginBtn:not([hidden])'); }
    await page.click('#loginBtn'); await page.waitForSelector('#loginModal:not([hidden])', { timeout: 15_000 });
    await Promise.all([A.ctx.waitForEvent('page'), page.click('#zklBtn')]);
    await page.waitForFunction(() => document.getElementById('viaBadge')?.textContent.trim() === 'zkLogin 방식', null, { timeout: 120_000 })
      .catch(async () => { throw new Error(`zkLogin 방식으로 로그인되지 않았다: ${(await text(page, '#verdict')).replace(/\s+/g, ' ').slice(0, 200)}`); });
    await page.close();
    const uid = uidOf(google.provider, 'google-user-T');
    const p = await A.ctx.newPage(); await p.setViewportSize({ width: 1280, height: 900 }); await p.goto(`${wallet.base}/admin`);
    await p.fill('#adminGate .gate-pwd', cia.adminSecret); await p.click('#adminGate .gate-form button[type=submit]');
    await p.waitForSelector('#secAttackVisits', { state: 'visible', timeout: 20_000 });
    await p.waitForFunction((u) => [...document.querySelectorAll('#visitsAccount option')].some((o) => o.value === u), uid, { timeout: 20_000 });
    await p.selectOption('#visitsAccount', uid);
    // 관리자 화면은 표를 먼저 그리고, 개봉 목록의 답(disabled)을 받은 뒤에야 추적 기록 전용 배치로 다시 그린다(cia_admin.html 의 traceOnly) — 그 배치가 된 뒤에 잰다
    await p.waitForFunction(() => { const h = [...document.querySelectorAll('#auidMap th')].map((x) => x.textContent.trim()); return h.length > 0 && !h.includes('최신 auid_s'); }, null, { timeout: 20_000 });
    const st = await p.evaluate(() => {
      const tr = [...document.querySelectorAll('#visits tbody tr')].find((r) => r.dataset.kind === 'zkl'), box = (e) => ({ sw: e.scrollWidth, cw: e.clientWidth });
      const cells = tr ? [...tr.cells] : [];
      const clipped = cells.flatMap((c) => [c, ...c.children]).filter((e) => e.scrollWidth > e.clientWidth + 1 || e.getClientRects().length === 0).map((e) => e.tagName);
      return { head: [...document.querySelectorAll('#auidMap th')].map((h) => h.textContent.trim()), row: cells.map((c) => c.innerText.replace(/\s+/g, ' ').trim()), clipped, map: box(document.getElementById('visits')), card: box(document.getElementById('secAttackVisits')), doc: box(document.documentElement) };
    });
    assert.equal(st.head.some((h) => /zkLogin|auid_s|OIDC/.test(h)), false, `계정 표에 걷은 열이나 추적 기록 전용 구성이 아닌 열이 있다: ${j(st.head)}`);
    assert.ok(st.row.length === 4 && st.row[3] === info.name && /\d{1,2}:\d{2}/.test(st.row[0]) && st.row[1].includes('tee@example.com'), `줄에 시각·계정·서비스 이름이 없다: ${j(st)}`);
    assert.deepEqual(st.clipped, [], `칸이 잘린다: ${j(st)}`);
    assert.ok(st.map.sw <= st.map.cw + 1 && st.card.sw <= st.card.cw + 1 && st.doc.sw <= st.doc.cw, `표가 카드 밖으로 넘치거나 옆으로 밀린다: ${j(st)}`);
    console.log(`     (참고) 그 줄: ${st.row.join(' | ')} · 표 ${st.map.sw}/${st.map.cw}px`);
    // 추적 기록 전용: 사용자 찾기는 발급 기록의 auid_s 와 견주지 않는다(남기지 않는다) — 견준 것 셋
    const w = await cia.adminPost('/cia/admin/attack/whois', { value: `9${'0'.repeat(40)}7` });   // 어느 계정의 값도 아닌 수(데모 계정의 uid 는 짧은 수다 — 12345 는 testuser)
    assert.deepEqual([w.status, w.body.found, w.body.compared], [200, false, ['zkl_sub', 'auid', 'uid']], j(w.body));
    // 이 화면은 전체 캡처가 카드 중간에서 끊겨 보여(위에 붙는 절 메뉴) 그 카드만 찍는다
    if (process.env.MODE3_SHOT_DIR) await p.locator('#secAttackVisits').screenshot({ path: `${process.env.MODE3_SHOT_DIR}/attack1_visits_trace_only.png` });
    await p.close();
  });
  // ---- 감사자 페이지(2026-12-18, 사용자 승인 "감사자별로 해줘"): zkIdP 서버 아래 /auditor — 감사자 비밀번호로 열고, 감사자 1·2·3 을 따로 누른다 ----
  const audHdr = { 'X-CIA-Auditor-Secret': AUD_PAGE };
  const resJson = async (r) => ({ status: r.status, body: await r.json().catch(() => null) });
  const audGet = (h = audHdr) => fetch(`${cia.base}/cia/auditor/requests`, { headers: h }).then(resJson);
  const audPost = (id, i, h = audHdr) => fetch(`${cia.base}/cia/auditor/respond/${id}/${i}`, { method: 'POST', headers: { 'Content-Type': 'application/json', ...h }, body: '{}' }).then(resJson);
  const audReject = (id, i, h = audHdr) => fetch(`${cia.base}/cia/auditor/reject/${id}/${i}`, { method: 'POST', headers: { 'Content-Type': 'application/json', ...h }, body: '{}' }).then(resJson);   // 2026-12-21(T7)
  const newRequest = async (reason) => { const r = await rp.post('/api/mode3/trace/open', { PPID: ppidA, reason }, rp.adminHeaders); assert.equal(r.status, 200, j(r.body)); return r.body.id; };
  await t('감사자 API: 감사자 비밀번호로만 열리고(없음·틀림·관리자 비밀번호 401, 감사자 비밀번호로 관리자 API 401), 목록에는 번호·계정·요청자·블록·응답 여부만 — 신원·결과가 없다', async () => {
    const id = await newRequest('감사자 API 시험');
    for (const h of [{}, { 'X-CIA-Auditor-Secret': 'wrong' }, { 'X-CIA-Auditor-Secret': cia.adminSecret }, { 'X-CIA-Admin-Secret': AUD_PAGE }]) {
      for (const r of [await audGet(h), await audPost(id, 1, h), await audReject(id, 1, h)]) assert.deepEqual([r.status, r.body?.reason], [401, 'auditor_unauthorized'], `${j(h)}: ${j(r.body)}`);
    }
    assert.equal((await fetch(`${cia.base}/cia/admin/trace/requests`, { headers: { 'X-CIA-Admin-Secret': AUD_PAGE } })).status, 401, '감사자 비밀번호로 관리자 목록이 열렸다');
    assert.equal(Number((await registry.requestOf(id)).shareBits), 0, '인증 없는 응답이 체인에 표시를 남겼다');
    const l = await audGet(); assert.equal(l.status, 200, j(l.body));
    assert.deepEqual(Object.keys(l.body).sort(), ['active', 'auto', 'enabled', 'explorer', 'requests', 'total']);   // explorer·total: 셀프 피드백 4차 O20·O23(공개값 — 탐색기 주소·체인의 요청 수)
    assert.equal(l.body.explorer, EXP); assert.equal(l.body.total, Number(await registry.requestCount())); assert.deepEqual([l.body.enabled, l.body.auto, l.body.active], [true, false, [1, 2]]);
    const q = l.body.requests.find((x) => x.id === id); assert.ok(q, j(l.body));
    assert.deepEqual(Object.keys(q).sort(), ['account', 'at', 'block', 'id', 'rejected', 'requester', 'responded', 'shares'], j(q));   // rejected: 2026-12-21(T7) · at: 2026-12-28(요청이 실린 블록의 시각 — 감사자 표의 "요청 시각")
    assert.equal(q.at, Number((await registry.runner.provider.getBlock(q.block)).timestamp), `요청 시각이 그 블록의 시각이 아니다: ${j(q)}`);
    assert.deepEqual([q.account, q.responded, q.shares, q.rejected], [acctA, [], [], []]); assert.ok(Number.isInteger(q.block) && q.block > 0, j(q));
    const all = j(l.body), uid = uidOf(google.provider, 'google-user-T');
    for (const secret of ['tee@example.com', uid, ppidA, AUD_TOKEN, 'zkONE']) assert.equal(all.includes(secret), false, `목록에 ${secret.slice(0, 12)}…`);
  });
  await t('감사자 API: 감사자 1 만 응답 → 응답 여부 [1]·체인 비트 1(다시 눌러도 거래 없음) → 그때 열면 trace_shares_short; 감사자 2 까지 → zkIdP 관리자의 열기가 성공; 잘못된 번호 400·꺼진 감사자 409·없는 요청 404; 응답에 감사자 토큰이 없다', async () => {
    const id = await newRequest('감사자 한 명씩');
    for (const [i, st, reason] of [[0, 400, 'trace_bad_auditor'], [4, 400, 'trace_bad_auditor'], ['x', 400, 'trace_bad_auditor'], [3, 409, 'trace_auditor_inactive']]) {
      const r = await audPost(id, i); assert.deepEqual([r.status, r.body?.reason], [st, reason], `감사자 ${i}: ${j(r.body)}`);
    }
    for (const [qid, st, reason] of [[999, 404, 'trace_unknown_request'], ['x', 400, 'trace_bad_request']]) { const r = await audPost(qid, 1); assert.deepEqual([r.status, r.body?.reason], [st, reason], `요청 ${qid}: ${j(r.body)}`); }
    const seen = [];
    const one = await audPost(id, 1); seen.push(one); assert.equal(one.status, 200, j(one.body)); assert.deepEqual(one.body.responded, [1], j(one.body));
    assert.equal(Number((await registry.requestOf(id)).shareBits), 1);
    assert.deepEqual((await audGet()).body.requests.find((x) => x.id === id).responded, [1]);
    const h0 = await registry.runner.getBlockNumber();
    const again = await audPost(id, 1); seen.push(again); assert.equal(again.status, 200); assert.deepEqual(again.body.responded, [1]);
    assert.equal(await registry.runner.getBlockNumber(), h0, '같은 감사자를 다시 눌렀더니 거래가 나갔다'); assert.equal(Number((await registry.requestOf(id)).shareBits), 1);
    const early = await cia.adminPost(`/cia/admin/trace/${id}/open`); assert.deepEqual([early.status, early.body?.reason], [409, 'trace_shares_short'], j(early.body));
    const two = await audPost(id, 2); seen.push(two); assert.deepEqual(two.body.responded?.sort(), [1, 2], j(two.body));
    const o = await cia.adminPost(`/cia/admin/trace/${id}/open`); assert.equal(o.status, 200, j(o.body)); assert.equal(o.body.logins[0].email, 'tee@example.com');
    for (const r of seen) assert.equal(j(r.body).includes(AUD_TOKEN), false, '응답에 감사자 토큰');
    assert.equal(j((await audGet()).body).includes('tee@example.com'), false, '연 뒤 감사자 목록에 결과가 실렸다');
  });
  // 2026-12-21(사용자 결정 T7): 거절 — zkIdP 가 감사자 프로세스로 이어 준다(POST /cia/auditor/reject/:id/:i). 결정은 감사자마다 요청 하나에 한 번, 거절은 체인에 표시가 없다.
  // 거절이 둘이면 남은 감사자가 하나라 승인 둘을 채울 수 없다 — zkIdP 관리자의 열기는 "아직 응답하지 않았다" 가 아니라 trace_auditors_rejected, 관리자 목록에 그 거절이 실린다
  await t('감사자 API(거절): 거절 → 목록의 rejected·체인 표시 없음; 거절한 감사자의 승인 409 trace_already_rejected·승인한 감사자의 거절 409 trace_already_approved; 잘못된 번호 400·꺼진 감사자 409·없는 요청 404; 거절 둘이면 열기는 409 trace_auditors_rejected·관리자 목록에 rejected', async () => {
    const id = await newRequest('감사자 거절');
    for (const [i, st, reason] of [[0, 400, 'trace_bad_auditor'], [3, 409, 'trace_auditor_inactive']]) { const r = await audReject(id, i); assert.deepEqual([r.status, r.body?.reason], [st, reason], `감사자 ${i}: ${j(r.body)}`); }
    { const r = await audReject(999, 1); assert.deepEqual([r.status, r.body?.reason], [404, 'trace_unknown_request'], j(r.body)); }
    const h0 = await registry.runner.getBlockNumber();
    const r1 = await audReject(id, 1); assert.equal(r1.status, 200, j(r1.body)); assert.deepEqual([r1.body.rejected, r1.body.responded], [[1], []], j(r1.body));
    assert.equal(await registry.runner.getBlockNumber(), h0, '거절이 체인에 거래를 냈다'); assert.equal(Number((await registry.requestOf(id)).shareBits), 0);
    assert.deepEqual((await audGet()).body.requests.find((x) => x.id === id).rejected, [1]);
    { const r = await audPost(id, 1); assert.deepEqual([r.status, r.body?.reason], [409, 'trace_already_rejected'], j(r.body)); }
    const early = await cia.adminPost(`/cia/admin/trace/${id}/open`); assert.deepEqual([early.status, early.body?.reason], [409, 'trace_shares_short'], `거절 하나 — 아직 열 수 있다: ${j(early.body)}`);
    const r2 = await audReject(id, 2); assert.equal(r2.status, 200, j(r2.body)); assert.deepEqual(r2.body.rejected, [1, 2]);
    const no = await cia.adminPost(`/cia/admin/trace/${id}/open`); assert.deepEqual([no.status, no.body?.reason], [409, 'trace_auditors_rejected'], j(no.body));
    const adm = (await cia.adminGet('/cia/admin/trace/requests')).body.requests.find((x) => x.id === id); assert.deepEqual(adm?.rejected, [1, 2], j(adm));
    // 승인한 뒤의 거절
    const id2 = await newRequest('승인 뒤 거절');
    assert.equal((await audPost(id2, 1)).status, 200);
    { const r = await audReject(id2, 1); assert.deepEqual([r.status, r.body?.reason], [409, 'trace_already_approved'], j(r.body)); }
    assert.equal(j(r1.body).includes(AUD_TOKEN), false, '응답에 감사자 토큰');
  });
  // 셀프 피드백 4차(2026-12-21) O20·O21·O23: zkIdP 쪽 체인 거래를 화면 밖(탐색기)에서 확인할 링크, 마지막 게시, 개봉 요청 "총 n건" 과 번호 칸
  await t('O20·O21·O23 zkIdP 관리자·감사자 화면: 상태 보기의 마지막 게시 거래가 등록부 체인 탐색기 링크, 개봉 요청 "총 n건 가운데 최근 n건" 줄, 번호 칸 — 틀린 형식·없는 번호는 사유 문장; 감사자의 승인 결과에 표시 거래(응용 체인) 링크, 번호 칸', async () => {
    const st = (await cia.get('/cia/state')).body;
    assert.deepEqual(st.explorers, { app: EXP, registry: EXP_REG }, j(st.explorers)); assert.match(String(st.lastPublishTx ?? ''), /^0x[0-9a-f]{64}$/, j(st));
    const ad = await A.ctx.newPage(); await ad.goto(`${wallet.base}/admin`);
    await ad.fill('#adminGate .gate-pwd', cia.adminSecret); await ad.click('#adminGate .gate-form button[type=submit]');
    await ad.click('#stateBtn');
    await ad.waitForFunction(() => [...document.querySelectorAll('#stateKv dt')].some((d) => d.textContent.includes('마지막 게시 거래')), null, { timeout: 20_000 });
    { const href = await ad.evaluate(() => { const dt = [...document.querySelectorAll('#stateKv dt')].find((d) => d.textContent.includes('마지막 게시 거래')); return dt?.nextElementSibling?.querySelector('a')?.getAttribute('href') ?? null; });
      assert.ok(href && href.startsWith(`${EXP_REG}/tx/0x`), `마지막 게시 거래가 등록부 체인 탐색기 링크가 아니다: ${href}`); }
    await ad.click('#openingsBtn');
    await ad.waitForSelector('#traceTotal:not([hidden])', { timeout: 20_000 });
    { const tl = await text(ad, '#traceTotal'), n = Number(await registry.requestCount()); assert.ok(tl.includes(`총 ${n}건`) && tl.includes('최근'), tl); }
    await ad.fill('#traceOpenId', 'abc'); lastConfirm = ''; await ad.click('#traceOpenIdBtn');
    await ad.waitForFunction(() => document.getElementById('adminVerdict').classList.contains('bad'), null, { timeout: 10_000 }); assert.equal(lastConfirm, '', '형식이 틀린 번호인데 확인 창을 띄웠다');
    await ad.fill('#traceOpenId', '99999'); await ad.click('#traceOpenIdBtn');
    await waitText(ad, '#adminVerdict', String((await (async () => { const S = await ad.evaluate(() => Demo.reason('trace_unknown_request')?.title); return S; })())));
    await ad.close();
    const id = await newRequest('O20 감사자 표시 링크');
    const p = await A.ctx.newPage(); await p.goto(`${wallet.base}/auditor`);
    await p.waitForSelector('#adminGate:not([hidden])'); await p.fill('#adminGate .gate-pwd', AUD_PAGE); await p.press('#adminGate .gate-pwd', 'Enter');
    const row = `#reqs tr[data-id="${id}"]`;
    await p.waitForSelector(`${row} button[data-auditor="1"][data-act="approve"]`, { timeout: 20_000 });
    { const tl = await text(p, '#reqTotal'); assert.ok(tl.includes('총') && tl.includes('최근'), tl); }
    await p.fill('#byId', '99999'); await p.click('#byIdApprove');
    await waitText(p, '#auditorVerdict', String(await p.evaluate(() => Demo.reason('trace_unknown_request')?.title)));
    await p.click(`${row} button[data-auditor="1"][data-act="approve"]`);
    await p.waitForSelector('#auditorVerdict.ok a', { timeout: 30_000 });
    { const href = await p.$eval('#auditorVerdict a', (a) => a.getAttribute('href')); assert.ok(href.startsWith(`${EXP}/tx/0x`), `승인 표시 거래가 응용 체인 탐색기 링크가 아니다: ${href}`);
      const rc = await registry.runner.provider.getTransactionReceipt(href.slice(`${EXP}/tx/`.length)); assert.equal(rc?.status, 1, '링크의 거래가 체인에 없다'); }
    await p.close();
  });
  await t('감사자 화면(/auditor): 관리자 비밀번호로는 열리지 않고 감사자 비밀번호로 열린다 — 감사자 1·2 를 누르면(확인 창, 취소하면 아무 일 없음) "응답함" 과 "zkIdP 관리자가 열 수 있습니다" → 서비스 관리자 목록 2/3 → zkIdP 관리자가 열어 결과가 서비스에 간다', async () => {
    const id = await newRequest('감사자 화면 시험');
    const rpPage = await A.ctx.newPage(); await rpPage.goto(`${rp.base}/admin`);
    await rpPage.fill('#adminGate .gate-pwd', rp.adminHeaders['X-RP-Admin-Secret']); await rpPage.click('#adminGate .gate-form button[type=submit]');
    await rpPage.waitForFunction((n) => (document.querySelector(`#traceReqs tr[data-id="${n}"]`)?.textContent ?? '').includes('0/3'), id, { timeout: 20_000 });
    const p = await A.ctx.newPage(), cspErrors = [];
    p.on('console', (m) => { if (/Content Security Policy|Refused to/i.test(m.text())) cspErrors.push(m.text()); });
    const resp = await p.goto(`${wallet.base}/auditor`); assert.equal(resp.status(), 200);
    assert.match(resp.headers()['content-security-policy'] ?? '', /script-src 'self' 'sha256-[^']+'/, '감사자 화면에 엄격한 CSP 가 없다');
    await p.waitForSelector('#adminGate:not([hidden])');
    await p.fill('#adminGate .gate-pwd', cia.adminSecret); await p.press('#adminGate .gate-pwd', 'Enter');
    await waitText(p, '#adminGate .gate-verdict', '비밀번호가 맞지 않습니다');
    assert.equal(await p.evaluate(() => document.body.classList.contains('admin-locked')), true, '관리자 비밀번호로 감사자 화면이 열렸다');
    await p.fill('#adminGate .gate-pwd', AUD_PAGE); await p.press('#adminGate .gate-pwd', 'Enter');
    const row = `#reqs tr[data-id="${id}"]`;
    await p.waitForSelector(`${row} button[data-auditor="1"][data-act="approve"]`, { timeout: 20_000 });
    assert.ok((await text(p, '#auditorMode')).includes('버튼을 눌러야'), await text(p, '#auditorMode'));
    assert.ok((await text(p, '#auditorDemoNote')).includes('서로 다른 기관'), await text(p, '#auditorDemoNote'));
    // 2026-12-21(사용자 결정 T7 — "감사자 3 꺼져있음 말고 그냥 감사자 3으로 두고, 승인 거절 둘 다 할 수 있게"): 칸마다 이름 "감사자 i" 와 "승인"·"거절" 두 버튼 — 3번도 같다("꺼져 있음" 글자 없음)
    { const cells = await p.$$eval(`${row} td[data-auditor]`, (cs) => cs.map((c) => ({ i: c.dataset.auditor, name: c.querySelector('.auditor-name')?.textContent.trim() ?? null, btns: [...c.querySelectorAll('button')].map((b) => [b.dataset.act, b.textContent.trim()]) })));
      assert.deepEqual(cells, [1, 2, 3].map((i) => ({ i: String(i), name: `감사자 ${i}`, btns: [['approve', '승인'], ['reject', '거절']] })), j(cells));
      assert.equal((await text(p, row)).includes('꺼져 있음'), false, `"꺼져 있음" 이 남았다: ${await text(p, row)}`); }
    // 2026-12-18(사용자 지시 "다른 버튼들도 항상 활성화하되 동작할 수 없을 땐 오류 메시지 출력"): 켜지지 않은 감사자(이 시험 구성의 3번)도 버튼이다 — 누르면 확인 창 없이 서버의 409 trace_auditor_inactive 문장, 체인에 표시 없음
    { const b3 = await p.$(`${row} button[data-auditor="3"][data-act="approve"]`); assert.ok(b3, '감사자 3 에 승인 버튼이 없다');
      lastConfirm = ''; await b3.click(); await waitText(p, '#auditorVerdict', '켜져 있지 않은 감사자입니다');
      assert.equal(lastConfirm, '', '응답이 일어나지 않는 버튼인데 확인 창을 띄웠다'); assert.equal(Number((await registry.requestOf(id)).shareBits), 0, '꺼진 감사자가 응답했다'); }
    assert.equal((await text(p, row)).includes('tee@example.com'), false);
    confirmAnswer = false; lastConfirm = ''; await p.click(`${row} button[data-auditor="1"][data-act="approve"]`); await p.waitForTimeout(800); confirmAnswer = true;
    assert.ok(lastConfirm.includes('감사자 1') && lastConfirm.includes('승인') && lastConfirm.includes('체인') && lastConfirm.includes('되돌릴 수 없습니다'), `확인 창: ${lastConfirm}`);
    console.log(`     (참고) 감사자 확인 창: ${lastConfirm.replace(/\n/g, ' / ')}`);
    assert.equal(Number((await registry.requestOf(id)).shareBits), 0, '확인 창을 취소했는데 응답했다');
    // 처리 중 다시 눌러도 요청은 한 번(2026-12-18 — 버튼은 잠기지 않고 data-busy 표시)
    { const posts = []; const onReq = (r) => { if (r.method() === 'POST' && /\/cia\/auditor\/respond\/\d+\/1$/.test(r.url())) posts.push(r.url()); }; p.on('request', onReq);
      await p.evaluate((s) => { const b = document.querySelector(`${s} button[data-auditor="1"][data-act="approve"]`); b.click(); b.click(); b.click(); }, row);
      await p.waitForFunction((s) => (document.querySelector(`${s} td[data-auditor="1"]`)?.textContent ?? '').includes('감사자 1 · 승인함'), row, { timeout: 30_000 });
      p.off('request', onReq); assert.equal(posts.length, 1, `감사자 1 의 응답 요청이 ${posts.length}번 갔다`); }
    assert.equal(await p.$(`${row} button[data-auditor="1"]`), null, '승인한 감사자를 다시 누를 수 있다');
    assert.equal(await text(p, `${row} td.state`), '승인 1 · 거절 0 — 감사자 둘이 승인해야 열립니다', '하나만 승인했는데 열 수 있다고 한다');
    await p.click(`${row} button[data-auditor="2"][data-act="approve"]`);
    await waitText(p, `${row} td.state`, 'zkIdP 관리자가 열 수 있습니다'); assert.equal(await text(p, `${row} td.state`), '승인 2 · 거절 0 — zkIdP 관리자가 열 수 있습니다');
    assert.equal(Number((await registry.requestOf(id)).shareBits), 3);
    await shot(p, 'trace-6-auditor-page');
    await rpPage.waitForFunction((n) => (document.querySelector(`#traceReqs tr[data-id="${n}"]`)?.textContent ?? '').includes('2/3'), id, { timeout: 30_000 })
      .catch(async () => { throw new Error(`서비스 목록이 2/3 으로 바뀌지 않았다: ${(await text(rpPage, '#traceReqBox')).slice(0, 300)}`); });
    // zkIdP 관리자 화면의 개봉 요청 카드에 감사자 화면 링크가 있고, 그 화면에서 연다
    const ad = await A.ctx.newPage(); await ad.goto(`${wallet.base}/admin`);
    await ad.fill('#adminGate .gate-pwd', cia.adminSecret); await ad.click('#adminGate .gate-form button[type=submit]');
    await ad.click('#openingsBtn');
    const link = await ad.waitForSelector('#traceBox #auditorLink', { state: 'visible', timeout: 20_000 }); assert.equal(await link.getAttribute('href'), '/auditor'); assert.equal(await link.getAttribute('target'), '_blank');
    const btn = await ad.waitForSelector(`#traceReqs li[data-id="${id}"] button.danger`, { timeout: 30_000 }); await btn.click();
    await waitText(ad, '#adminVerdict', '이 계정의 서비스가 물으면'); await ad.close();
    await rpPage.waitForFunction((n) => (document.querySelector(`#traceReqs tr[data-id="${n}"]`)?.textContent ?? '').includes('tee@example.com'), id, { timeout: 30_000 })
      .catch(async () => { throw new Error(`서비스 목록에 결과가 없다: ${(await text(rpPage, '#traceReqBox')).slice(0, 300)}`); });
    await rpPage.close();
    assert.equal((await text(p, '#reqs')).includes('tee@example.com'), false, '감사자 화면에 결과가 보인다');
    // 넓은 화면·좁은 화면 모두 가로로 넘치지 않는다
    for (const width of [1280, 390]) { await p.setViewportSize({ width, height: 900 }); const o = await p.evaluate(() => ({ sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth })); assert.ok(o.sw <= o.cw, `${width}px 에서 가로로 넘친다: ${j(o)}`); }
    // 잠그면 목록을 지운다
    await p.click('#gateLogoutBtn'); await p.waitForSelector('#adminGate:not([hidden])');
    assert.equal(await p.$eval('#reqs', (e) => e.textContent.trim()), '', '잠근 뒤 목록이 남았다');
    assert.deepEqual(cspErrors, [], `CSP 위반: ${cspErrors.join(' | ')}`);
    await p.close();
  });
  // 2026-12-21(사용자 결정 T7): 거절 버튼 — 확인 창(되돌릴 수 없다), 취소하면 아무 일 없음, 누르면 "거절함" 배지·상태 칸의 세 갈래, zkIdP 관리자 화면의 그 요청 줄이 거절을 말한다
  await t('감사자 화면의 거절: 확인 창을 취소하면 아무 일 없고, 거절하면 "감사자 1 · 거절함"·"승인 0 · 거절 1 — 감사자 둘이 승인해야 열립니다" → 2 승인 → "승인 1 · 거절 1 — …"; 거절 둘인 요청은 "열 수 없습니다" — zkIdP 관리자 목록도 그렇게 말한다', async () => {
    const id = await newRequest('화면 거절 1'), id2 = await newRequest('화면 거절 2');
    const p = await A.ctx.newPage(); await p.goto(`${wallet.base}/auditor`);
    await p.fill('#adminGate .gate-pwd', AUD_PAGE); await p.press('#adminGate .gate-pwd', 'Enter');
    const row = `#reqs tr[data-id="${id}"]`, row2 = `#reqs tr[data-id="${id2}"]`;
    await p.waitForSelector(`${row} button[data-auditor="1"][data-act="reject"]`, { timeout: 20_000 });
    assert.ok((await text(p, '#auditorDesc')).includes('체인에는 표시가 남지 않'), await text(p, '#auditorDesc'));
    confirmAnswer = false; lastConfirm = ''; await p.click(`${row} button[data-auditor="1"][data-act="reject"]`); await p.waitForTimeout(800); confirmAnswer = true;
    assert.ok(lastConfirm.includes('감사자 1') && lastConfirm.includes('거절') && lastConfirm.includes('되돌릴 수 없습니다'), `확인 창: ${lastConfirm}`);
    assert.deepEqual((await audGet()).body.requests.find((x) => x.id === id).rejected, [], '확인 창을 취소했는데 거절했다');
    await p.click(`${row} button[data-auditor="1"][data-act="reject"]`);
    await waitText(p, `${row} td[data-auditor="1"]`, '감사자 1 · 거절함');
    assert.equal(await text(p, `${row} td.state`), '승인 0 · 거절 1 — 감사자 둘이 승인해야 열립니다');
    assert.ok((await text(p, '#auditorVerdict')).includes('거절했습니다'), await text(p, '#auditorVerdict'));
    await p.click(`${row} button[data-auditor="2"][data-act="approve"]`);
    await waitText(p, `${row} td[data-auditor="2"]`, '감사자 2 · 승인함');
    assert.equal(await text(p, `${row} td.state`), '승인 1 · 거절 1 — 감사자 둘이 승인해야 열립니다');
    for (const i of [1, 2]) { await p.click(`${row2} button[data-auditor="${i}"][data-act="reject"]`); await waitText(p, `${row2} td[data-auditor="${i}"]`, `감사자 ${i} · 거절함`); }
    assert.equal(await text(p, `${row2} td.state`), '승인 0 · 거절 2 — 열 수 없습니다(남은 감사자가 하나라 승인 둘을 채울 수 없습니다)');
    await shot(p, 'trace-8-auditor-reject'); await p.close();
    const ad = await A.ctx.newPage(); await ad.goto(`${wallet.base}/admin`);
    await ad.fill('#adminGate .gate-pwd', cia.adminSecret); await ad.click('#adminGate .gate-form button[type=submit]');
    await ad.click('#openingsBtn');
    await ad.waitForSelector(`#traceReqs li[data-id="${id2}"]`, { timeout: 30_000 });
    const li = await text(ad, `#traceReqs li[data-id="${id2}"]`);
    assert.ok(li.includes('거절해 열 수 없습니다'), li); assert.equal(li.includes('기다리는 중'), false, `거절로 못 여는 요청에 "기다리는 중": ${li}`);
    await ad.close();
  });
  // 2026-12-18(버튼은 늘 활성): 자동 방식에서도 응답 전인 칸은 버튼이다("아직" — 누르면 그 감사자가 바로 응답한다). 응답한 칸은 "응답함" 표시 그대로
  await t('감사자 화면: 감사자 프로세스가 자동 방식이면 "자동으로 승인하도록 띄워져 있습니다" 를 보이고, 정하지 않은 칸도 두 버튼이다(서버 답을 바꿔 본다)', async () => {
    const p = await A.ctx.newPage();
    await p.route('**/cia/auditor/requests', async (route) => { const r = await route.fetch(); const b = await r.json(); return route.fulfill({ response: r, body: JSON.stringify({ ...b, auto: true }) }); });
    await p.goto(`${wallet.base}/auditor`);
    await p.fill('#adminGate .gate-pwd', AUD_PAGE); await p.press('#adminGate .gate-pwd', 'Enter');
    await waitText(p, '#auditorMode', '자동으로 승인하도록 띄워져 있습니다');
    await p.waitForSelector('#reqs tr[data-id]', { timeout: 20_000 });
    assert.equal((await text(p, '#auditorMode')).includes('누를 것은 없습니다'), false, await text(p, '#auditorMode'));
    { const cells = await p.$$eval('#reqs td[data-auditor]', (cs) => cs.map((c) => ({ decided: /승인함|거절함/.test(c.textContent), acts: [...c.querySelectorAll('button')].map((b) => b.dataset.act) })));
      assert.ok(cells.length > 0, '칸이 없다'); for (const c of cells) assert.deepEqual(c.acts, c.decided ? [] : ['approve', 'reject'], `결정 전인 칸만 두 버튼이어야 한다: ${JSON.stringify(cells)}`); }
    await shot(p, 'trace-7-auditor-page-auto'); await p.close();
  });
  await t('감사자 API 의 구성: 비밀번호가 없으면 503, 관리자 비밀번호와 같으면 503(역할 분리 — 관리자 API 는 그대로), 감사자 프로세스에 닿지 못하면 502 trace_auditors_unavailable', async () => {
    try {
      await cia.restart({ MODE3_AUDITOR_PAGE_SECRET: '' });
      assert.deepEqual(Object.values(await audGet()).map((v) => v?.reason ?? v), [503, 'auditor_page_disabled']);
      await cia.restart({ MODE3_AUDITOR_PAGE_SECRET: cia.adminSecret });
      for (const h of [audHdr, { 'X-CIA-Auditor-Secret': cia.adminSecret }]) assert.deepEqual(Object.values(await audGet(h)).map((v) => v?.reason ?? v), [503, 'auditor_page_disabled']);
      assert.equal((await cia.adminGet('/cia/admin/trace/requests')).status, 200, '관리자 API 가 닫혔다');
      await cia.restart({ MODE3_AUDITOR_PAGE_SECRET: AUD_PAGE, MODE3_AUDITOR_URL: 'http://127.0.0.1:9' });
      for (const r of [await audGet(), await audPost(0, 1)]) { assert.deepEqual([r.status, r.body?.reason], [502, 'trace_auditors_unavailable'], j(r.body)); assert.equal(j(r.body).includes(AUD_TOKEN), false); }
    } finally { await cia.restart({ MODE3_AUDITOR_PAGE_SECRET: AUD_PAGE, MODE3_AUDITOR_URL: `http://127.0.0.1:${AUD_PORT}` }); }
    assert.equal((await audGet()).status, 200);
  });
  await t('개봉 알림은 세션이 지워진 뒤에도 온다 — 한 번만 로그인한 브라우저도 그 계정 주소를 적어 둔다(2026-12-18: 체인이 거래를 거절해 세션이 지워지면 알림이 오지 않았다)', async () => {
    const C = await newBrowser('c3'.repeat(32));
    try {
      const r = await login(C, 'google-user-C', 'cee@example.com', { first: true });
      assert.ok(r.verdict.includes('로그인 성공'), r.verdict); assert.ok(r.PPID, 'PPID');
      // 세션을 지운다 — 체인이 거래를 거절한 뒤(지난 유효 블록 등) 지갑이 하는 일과 같은 결과. 앱이 돌지 않는 같은 오리진의 쪽에서 저장소만 고친다
      const p0 = await C.ctx.newPage(); await p0.goto(`${wallet.base}/user/config`);
      await p0.evaluate(() => new Promise((ok, no) => { const o = indexedDB.open('mode3-user', 1); o.onerror = () => no(o.error); o.onsuccess = () => { const tx = o.result.transaction('kv', 'readwrite'); tx.objectStore('kv').put({}, 'sessions'); tx.oncomplete = () => { o.result.close(); ok(); }; tx.onerror = () => no(tx.error); }; }));
      await p0.close();
      const q = await rp.post('/api/mode3/trace/open', { PPID: r.PPID, reason: '세션이 지워진 뒤의 요청' }, rp.adminHeaders); assert.equal(q.status, 200, j(q.body));
      const up = await openUser(C);
      await up.waitForFunction((n) => [...document.querySelectorAll('#traceList li')].some((li) => li.dataset.id === String(n)), q.body.id, { timeout: 40_000 });
      await up.close();
    } finally { await C.ctx.close(); }
  });
  if (userPage) await userPage.close();
  await A.ctx.close();
} catch (e) { fails++; console.log('FAIL (준비)', e.stack ?? e.message); } finally {
  if (stack) await stack.stop().catch(() => {});
  if (browser) await browser.close().catch(() => {});
  auditors.kill(); fs.rmSync(dir, { recursive: true, force: true });
}
console.log(fails ? `\n${fails} 실패` : '\n모두 통과');
process.exit(fails ? 1 : 0);
