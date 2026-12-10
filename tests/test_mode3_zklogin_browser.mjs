// zkLogin 비교 로그인의 서비스 화면(스펙 2026-12-10 zklogin-comparison-login §5·§9, 계획 Task 5) — 래퍼 방식(zkIdP) 서비스의 "로그인" → 두 갈래.
//   ① "로그인" → 선택 창에 두 버튼("zkIdP 로 로그인"·"zkLogin 으로 로그인")과 한 줄 설명
//   ② zkLogin → 대역 Google(서비스의 클라이언트 ID) → 중계 화면 → 진행 줄 → 결과 카드(zk_addr = lib 계산, Google 이 본 것, 걸린 시간 넷, 조건 문장 셋)
//      토큰은 서비스 서버로 가지 않는다(/api/rp/google 을 부르지 않고, /api/rp/zklogin/verify 의 몸은 { proof, publicSignals } 뿐) · 쿠키·로그인 기록·세션 없음
//   ⑤ "증명 서버로 만들기"(브라우저 증명이 끝난 뒤) ③ 새로 고침 → 카드 없음·다시 돌지 않음 ⑥ zkIdP 로그인(두 번 누르기) ④ 두 번째 zkLogin → 같은 zk_addr·마지막 zkIdP 증명 시간
//   ⑦ Google 이 access_denied ⑧ 긴 토큰 → 증명 전에 길이 안내 ⑩a 떠나기 전 확인(HEAD)이 404 → Google 로 가지 않고 실패 안내·잠금 풀림
//   ⑩b 확인은 통과하고 돌아온 뒤 받기가 404 → 실패 안내·증명 서버 권유 → 증명 서버로 채운 카드의 조건 문장
//   ⑫ 브라우저 증명의 상한(테스트만 작게) → 실패 안내·잠금 풀림·증명 서버 권유·다시 돌지 않음 ⑬ 끝나지 않은 지난 증명의 표시(탭이 죽은 뒤) ⑨ zkLogin 꺼진 서비스 → 잠긴 버튼과 이유
// 필요: hardhat :8545, build/mode3(π_RP), build/zklogin(wasm·증명 키·검증 키), Chrome. 증명이 무겁다(브라우저 둘·증명 서버 하나, 한 번에 하나) — 사용 가능 메모리를 보고 모자라면 BLOCKED.
//   node tests/test_mode3_zklogin_browser.mjs   (MODE3_SHOT_DIR=… 이면 화면 캡처, MODE3_BROWSER_DEBUG=1 이면 콘솔 출력) — zklogin 그룹
// Google 클라이언트 ID·토큰·salt 는 찍지 않는다.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { chromium } from '@playwright/test';
import { startIsolatedMode3Stack, spawnServer, stopChild } from './helpers/isolated_mode3_stack.mjs';
import { freePort } from './helpers/isolated_cia.mjs';
import { startOidcIssuerStub } from './helpers/oidc_issuer_stub.mjs';
import { fakeGoogleClientId } from './helpers/zklogin_token.mjs';
import { buildWebAuthnStub } from './helpers/webauthn_stub.js';
import { genAddressSeed, zkAddressFromSeed, ZKLOGIN_CIRCUIT } from '../lib/mode3_zklogin.js';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const ZK_DIR = path.join(ROOT, 'build', 'zklogin');
for (const f of ['zklogin_like_js/zklogin_like.wasm', 'zklogin_like_final.zkey', 'zklogin_like_vkey.json']) {
  if (!fs.existsSync(path.join(ZK_DIR, f))) { console.error(`BLOCKED: build/zklogin/${f} 가 없다 — bash scripts/build_zklogin_circuit.sh`); process.exit(1); }
}
const DEBUG = process.env.MODE3_BROWSER_DEBUG === '1';
const SHOT_DIR = process.env.MODE3_SHOT_DIR || null;
const j = (o) => JSON.stringify(o, (k, v) => (typeof v === 'bigint' ? v.toString() : v));
let failed = 0;
async function t(name, fn) { try { await fn(); console.log(`ok   ${name}`); } catch (e) { failed++; console.error(`FAIL ${name}\n     ${e.stack ?? e.message}`); } }
const NOTES = [];
const NOTE = (s) => { NOTES.push(s); console.log(`     · ${s}`); };

// ─── 메모리: 증명은 한 번에 하나, 시작 전에 사용 가능 메모리를 본다 ───
const availGb = () => Number(/MemAvailable:\s+(\d+) kB/.exec(fs.readFileSync('/proc/meminfo', 'utf8'))?.[1] ?? 0) / 1024 / 1024;
async function needMemory(gb, what) {
  const until = Date.now() + 60_000;
  while (availGb() < gb && Date.now() < until) await new Promise((r) => setTimeout(r, 2000));
  if (availGb() < gb) throw new Error(`BLOCKED: 사용 가능 메모리 ${availGb().toFixed(1)}GB < ${gb}GB — ${what}`);
}
// 이 테스트가 띄운 Chrome 의 프로세스(이 node 의 자손)만 잰다 — 렌더러 하나의 최대 RSS 와 전체 합
function chromeRss() {
  const rows = execFileSync('ps', ['-eo', 'pid=,ppid=,rss=,args='], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 }).trim().split('\n').map((l) => { const m = l.trim().match(/^(\d+)\s+(\d+)\s+(\d+)\s+(.*)$/); return m ? { pid: +m[1], ppid: +m[2], rss: +m[3], args: m[4] } : null; }).filter(Boolean);
  const kids = new Map(); for (const r of rows) { if (!kids.has(r.ppid)) kids.set(r.ppid, []); kids.get(r.ppid).push(r); }
  const mine = []; const stack = [process.pid];
  while (stack.length) { for (const c of kids.get(stack.pop()) ?? []) { mine.push(c); stack.push(c.pid); } }
  const chrome = mine.filter((r) => /chrome/i.test(r.args));
  return { renderer: Math.max(0, ...chrome.filter((r) => r.args.includes('--type=renderer')).map((r) => r.rss)), sum: chrome.reduce((a, r) => a + r.rss, 0) };
}
function rssSampler() {
  const peak = { renderer: 0, sum: 0 };
  const tick = () => { try { const s = chromeRss(); peak.renderer = Math.max(peak.renderer, s.renderer); peak.sum = Math.max(peak.sum, s.sum); } catch { /* ps 실패 — 다음 틱 */ } };
  tick(); const h = setInterval(tick, 500);
  return { stop: () => { clearInterval(h); tick(); return { rendererMB: Math.round(peak.renderer / 1024), sumMB: Math.round(peak.sum / 1024) }; } };
}

execFileSync('node', ['scripts/build_user_app.mjs'], { stdio: 'inherit', cwd: ROOT });
execFileSync('node', ['scripts/build_zklogin_app.mjs'], { stdio: 'inherit', cwd: ROOT });

async function launchBrowser() {
  const tried = [];
  for (const opts of [{ channel: 'chrome' }, {}]) { try { return await chromium.launch(opts); } catch (e) { tried.push(`${j(opts)}: ${e.message.split('\n')[0]}`); } }
  throw new Error(`BLOCKED: 브라우저를 띄우지 못했다.\n  ${tried.join('\n  ')}`);
}

// 서비스의 Google(대역): 서비스 자신의 클라이언트 ID(Google 모양 72자) — zkIdP 의 Google(stack.oidc, 'mode3-test-client')과 다른 발급자·다른 ID
const SVC_ID = fakeGoogleClientId();
const svcGoogle = await startOidcIssuerStub({ clientId: SVC_ID });
const logDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zklogin-browser-'));
const children = [];
let stack = null, browser = null;
const cleanup = async () => {
  await browser?.close().catch(() => {});
  for (const c of children.reverse()) await stopChild(c).catch(() => {});
  await stack?.stop().catch(() => {});
  await svcGoogle.stop().catch(() => {});
  fs.rmSync(logDir, { recursive: true, force: true });
};
process.on('SIGINT', () => { cleanup().finally(() => process.exit(130)); });
process.on('SIGTERM', () => { cleanup().finally(() => process.exit(143)); });

try {
  const proverPort = await freePort();
  const prover = await spawnServer('mode3_zklogin_prover.js', { env: { MODE3_ZKLOGIN_PROVER_PORT: String(proverPort), MODE3_ZKLOGIN_JWKS_URL: svcGoogle.jwksUrl }, readyUrl: `http://127.0.0.1:${proverPort}/health`, logFile: path.join(logDir, 'prover.log') });
  children.push(prover);
  stack = await startIsolatedMode3Stack({ userMode: 'zkwrapper', walletHost: 'localhost', wrapper: true, autoRelay: true,
    walletEnv: { MODE3_WALLET_SECRETS: 'passkey-web', MODE3_WRAPPER: '1', MODE3_WRAPPER_CLIENT_ID: 'mode3-test-client' },
    ciaEnv: { MODE3_WALLET_KIND: 'passkey-web', MODE3_OIDC_REDIRECT_URI: '{walletOrigin}/google-relay', MODE3_ZKLOGIN_PROVER_URL: `http://127.0.0.1:${proverPort}` },
    rpEnv: { MODE3_WALLET_KIND: 'zkwrapper', MODE3_RP_GOOGLE_CLIENT_ID: SVC_ID, MODE3_RP_GOOGLE_ISSUER: svcGoogle.issuer, MODE3_RP_GOOGLE_JWKS_URL: svcGoogle.jwksUrl,
      MODE3_RP_GOOGLE_AUTHORIZE_URL: svcGoogle.authorizeUrl, MODE3_RP_GOOGLE_REDIRECT_URI: '{walletOrigin}/google-relay' } });
  const { cia, wallet, rp } = stack;
  const zkGoogle = stack.oidc;   // zkIdP(래퍼)의 Google 대역
  browser = await launchBrowser();
  const ctx = await browser.newContext();
  await ctx.route('**/attr/dist/reset.json', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: '{"epoch":"test-epoch","walletKind":"zkwrapper"}' }));
  await ctx.addInitScript({ content: buildWebAuthnStub({ secretHex: 'b5'.repeat(32) }) });
  // 이 브라우저에서 나간 모든 요청과 서비스가 준 응답 헤더 — "토큰이 어디로 가는가" 를 본다
  const reqs = [];
  ctx.on('request', (r) => { try { reqs.push({ url: r.url(), method: r.method(), body: r.postData() ?? '', nav: r.isNavigationRequest() }); } catch { /* 닫힌 창 */ } });
  const resps = [];
  ctx.on('response', async (r) => { try { if (r.url().startsWith(rp.base)) resps.push({ url: r.url(), status: r.status(), setCookie: (await r.allHeaders())['set-cookie'] ?? null }); } catch { /* 닫힌 창 */ } });
  ctx.on('page', (p) => { if (DEBUG) { p.on('console', (m) => console.log(`    [${new URL(p.url()).port}] ${m.type()}: ${m.text()}`)); p.on('pageerror', (e) => console.log(`    [page error] ${e.message}`)); } });
  const page = await ctx.newPage();
  const text = (sel) => page.$eval(sel, (el) => el.textContent ?? '');
  const flat = async (sel) => (await text(sel)).replace(/\s+/g, ' ').trim();
  const shot = async (name, { narrow = false } = {}) => {
    if (!SHOT_DIR) return;
    fs.mkdirSync(SHOT_DIR, { recursive: true });
    if (narrow) await page.setViewportSize({ width: 390, height: 844 });
    await page.screenshot({ path: path.join(SHOT_DIR, `${name}.png`), fullPage: true });
    if (narrow) await page.setViewportSize({ width: 1280, height: 720 });
  };
  const openRp = async () => {
    await page.goto(`${rp.base}/`);
    await page.waitForFunction(() => document.documentElement.dataset.rpWrapper === '1' && !document.getElementById('loginBtn').hidden, null, { timeout: 20_000 });
  };
  const openChooser = async () => { await page.click('#loginBtn'); await page.waitForSelector('#loginModal:not([hidden])'); };
  const cardState = () => page.$eval('#zkloginCard', (c) => (c.hidden ? 'hidden' : c.dataset.state ?? ''));
  /** 선택 창에서 "zkLogin 으로 로그인" → Google(대역) → 중계 → 서비스로 돌아올 때까지. 돌아온 뒤의 카드 상태가 working·done·failed 가 되면 끝. */
  async function zkLoginTrip({ until = ['done', 'failed'], timeout = 360_000, onWorking = null } = {}) {
    await openChooser();
    const n0 = reqs.length;
    await page.click('#zkloginBtn');
    const deadline = Date.now() + 30_000;
    while (!reqs.slice(n0).some((r) => r.nav && r.url.startsWith(`${wallet.base}/google-relay`))) { if (Date.now() > deadline) throw new Error(`중계 화면으로 가지 않았다: ${j(reqs.slice(n0).map((r) => r.url.slice(0, 80)))}`); await page.waitForTimeout(100); }
    await page.waitForURL((u) => u.origin === new URL(rp.base).origin, { timeout: 30_000 });
    await page.waitForSelector('#zkloginCard:not([hidden])', { timeout: 30_000 });
    if (onWorking) await onWorking();
    await page.waitForFunction((states) => states.includes(document.getElementById('zkloginCard').dataset.state), until, { timeout });
    return reqs.slice(n0);
  }
  const lastResult = () => page.$eval('#zkloginCard', (c) => JSON.parse(c.dataset.result ?? 'null'));
  const expectedAddr = async (sub) => {
    const salt = await page.evaluate(() => localStorage.getItem('rp.zkloginSalt'));
    assert.match(salt ?? '', /^[0-9]+$/, '이 서비스 오리진에 salt 가 없다');
    return zkAddressFromSeed(await genAddressSeed(salt, 'sub', sub, SVC_ID), svcGoogle.issuer);
  };
  const me = () => page.evaluate(async () => { const r = await fetch('/api/rp/me'); return { status: r.status, body: await r.json().catch(() => null) }; });
  const logins = async () => (await rp.get('/api/mode3/logins', rp.adminHeaders)).body?.logins ?? [];
  let addr1 = null;
  const measured = {};

  await t('① "로그인" → 선택 창에 두 버튼("zkIdP 로 로그인"·"zkLogin 으로 로그인")과 각 한 줄 설명 — 맨 위·로그인 카드의 버튼 글자는 "로그인"', async () => {
    await openRp();
    for (const id of ['#loginBtn', '#cardLoginBtn']) assert.equal((await text(id)).trim(), '로그인', id);
    await openChooser();
    const vis = await page.$$eval('#loginModal button.social-btn', (bs) => bs.filter((b) => b.checkVisibility()).map((b) => ({ id: b.id, text: b.textContent.trim(), disabled: b.disabled })));
    assert.deepEqual(vis.map((b) => b.id), ['idpLoginBtn', 'zkloginBtn'], j(vis));
    assert.deepEqual(vis.map((b) => b.text), ['zkIdP 로 로그인', 'zkLogin 으로 로그인']);
    assert.ok(vis.every((b) => !b.disabled), j(vis));
    const descs = await page.$$eval('#loginModal .social-desc', (ps) => ps.filter((p) => p.checkVisibility()).map((p) => p.textContent.trim()));
    assert.deepEqual(descs, ['Google 은 zkIdP 만 봅니다. 서비스는 누구인지 모릅니다.', '비교용 — Google 이 이 서비스를 봅니다. 증명이 오래 걸립니다.']);
    const z = (await rp.get('/api/mode3/rp_info')).body.zklogin;
    assert.equal(z.enabled, true, j(z)); assert.equal(z.assetsOrigin, wallet.base);
    await shot('zk_chooser'); await shot('zk_chooser_narrow', { narrow: true });
    await page.keyboard.press('Escape');
  });

  await t('② zkLogin → 대역 Google(서비스의 ID, prompt 없음) → 진행 줄 → 결과 카드: zk_addr 가 lib 계산과 같고, Google 이 본 것·시간 넷·조건 문장 셋; 토큰은 서비스로 가지 않는다', async () => {
    await needMemory(8, '브라우저 증명(렌더러 약 4GB 이상)');
    svcGoogle.setNextSub('zk-user-1'); svcGoogle.setNextClaims({});
    const sampler = rssSampler();
    let sawProgress = '';
    const trip = await zkLoginTrip({ onWorking: async () => {
      await page.waitForFunction(() => /증명을 만드는 중\(\d+초 경과\)/.test(document.getElementById('zkloginVerdict').textContent), null, { timeout: 240_000 });
      sawProgress = await flat('#zkloginVerdict'); await shot('zk_progress');
      // 증명 중 표시(최종 검토 m-7): 탭이 죽으면 새로 고친 화면이 이것을 보고 한 줄을 남긴다
      assert.match(await page.evaluate(() => sessionStorage.getItem('rp.zkloginRunning')) ?? '', /^\d+$/, '증명 중인데 표시가 없다');
      // 증명 중에는 선택 창의 두 버튼이 잠기고 그 까닭을 말한다(두 번 누르기·증명 중 zkIdP 로그인 — Review Focus 5)
      await openChooser();
      const lock = await page.evaluate(() => ({ idp: document.getElementById('idpLoginBtn').disabled, zk: document.getElementById('zkloginBtn').disabled, bar: document.getElementById('sessionBarBtn').disabled, note: document.getElementById('loginModalNote').checkVisibility() ? document.getElementById('loginModalNote').textContent : '' }));
      assert.deepEqual([lock.idp, lock.zk, lock.bar], [true, true, true], j(lock)); assert.ok(lock.note.includes('zkLogin 증명을 만드는 중'), j(lock));
      await page.keyboard.press('Escape');
    } });
    measured.browser1 = { ...(await lastResult()), rss: sampler.stop() };
    assert.equal(await cardState(), 'done', await flat('#zkloginCard'));
    assert.equal(await page.evaluate(() => sessionStorage.getItem('rp.zkloginRunning')), null, '끝났는데 증명 중 표시가 남았다');
    assert.ok(sawProgress.includes('Google 에서 돌아왔습니다') && sawProgress.includes('증명 자료'), sawProgress);
    // Google 로 간 요청: 서비스의 ID·id_token·openid·돌아올 주소·27자 nonce·state(이 오리진) — prompt 없음
    const auth = new URL(trip.find((r) => r.url.startsWith(svcGoogle.authorizeUrl)).url);
    const q = Object.fromEntries(auth.searchParams);
    assert.equal(q.client_id, SVC_ID); assert.equal(q.response_type, 'id_token'); assert.equal(q.scope, 'openid'); assert.equal(q.redirect_uri, `${wallet.base}/google-relay`);
    assert.equal(q.prompt, undefined); assert.equal(q.nonce.length, 27); assert.ok(q.state.startsWith(Buffer.from(new URL(rp.base).origin).toString('base64url') + '.'), '돌아올 서비스가 state 에 없다');
    // 카드
    addr1 = await expectedAddr('zk-user-1');
    assert.equal((await text('#zkAddr')).trim(), addr1);
    const card = await flat('#zkloginCard');
    assert.ok(card.includes('zkLogin 으로 로그인됨') && card.includes('서비스가 증명을 확인했습니다'), card);
    assert.ok(card.includes(`zkONE(클라이언트 ID ${SVC_ID.slice(0, 8)}…)`), 'Google 이 본 것: 서비스 이름과 ID 앞 8자');
    assert.ok(!card.includes(SVC_ID), '클라이언트 ID 전체가 보인다');
    assert.ok(card.includes('zkIdP 로 로그인하면 Google 은 zkIdP 만 봅니다.'), card);
    assert.ok(!card.includes('Sui 주소'), '"Sui 주소" 라고 부르면 안 된다');
    const rows = await page.$$eval('#zkTimes dt', (ds) => ds.map((d) => d.textContent.trim()));
    assert.deepEqual(rows, ['증명 자료 받기', '입력 준비', '증명 생성', '서비스 확인']);
    const vals = await page.$$eval('#zkTimes dd', (ds) => ds.map((d) => d.textContent.trim()));
    assert.ok(vals.every((v) => /\d+(\.\d)?초/.test(v)), j(vals));
    assert.ok(card.includes('이 서비스에서 아직 zkIdP 로 로그인한 적이 없습니다 — 여기서 "zkIdP 로 로그인" 하면'), card);
    assert.ok(!card.includes('승인 창이 증명 단계에서 잰 값'), 'zkIdP 시간이 없는데 그 시간의 조건 문장이 있다');
    assert.ok(card.includes('1,011,709') && card.includes('20,529'), `제약 수 둘: ${card}`);
    for (const s of ['zkLogin 이 증명하는 내용을 같은 식으로 다시 만든 것입니다', '같은 증명기(snarkjs)·같은 브라우저로 잰 값입니다', '증명 서버(전용 증명기)에 맡겨 몇 초에 끝낸다고 알려져 있습니다', '토큰과 salt 를 그 서버에 보냅니다',
      `/${ZKLOGIN_CIRCUIT.maxBytes}바이트`, 'Sui TypeScript SDK 의 시험 벡터와 같은 값을 냅니다', '임시 키로 서명하지 않습니다',
      '그래서 이 데모에서는 zkIdP 서버가 어느 서비스의 화면에서 zkLogin 을 시도했는지 봅니다 — Google 로 떠나기 전의 확인, 증명 자료 받기, 증명 서버 요청이 그 서버로 갑니다(Google 에서 그만둔 시도도 보입니다).']) assert.ok(card.includes(s), `조건 문장 "${s}" 가 없다`);
    // 조정자 결정: zkIdP 서버가 보는 것의 문장은 "증명 자료·증명 서버는 zkIdP 서버와 같은 기계" 문장 바로 뒤
    const lis = await page.$$eval('#zkDetails li', (ls) => ls.map((l) => l.textContent));
    const wi = lis.findIndex((x) => x.startsWith('증명 자료(wasm·증명 키)와 증명 서버는 이 데모에서 zkIdP 서버와 같은 기계에 있습니다'));
    assert.ok(wi >= 0 && lis[wi + 1]?.startsWith('그래서 이 데모에서는 zkIdP 서버가'), JSON.stringify(lis));
    assert.equal(await page.$eval('#zkDetails', (d) => d.open), false, '"자세히" 는 접혀 있다');
    // 스레드: 워커 안에서 snarkjs 가 띄운 워커 수 = 4(이 기계의 기본 수보다 적을 때)
    const r = measured.browser1;
    assert.equal(r.threads.used, Math.min(4, r.threads.hardwareConcurrency || 4), j(r.threads));
    // 스레드 문장(검토 m7): 기본 수보다 적게 썼을 때만 "메모리를 줄이려고"
    if (r.threads.hardwareConcurrency > r.threads.used) assert.ok(card.includes(`메모리를 줄이려고 스레드 ${r.threads.used}개로`), card);
    else assert.ok(!card.includes('메모리를 줄이려고') && card.includes(`기본 스레드 수(${r.threads.used}개)`), card);
    // 토큰은 서비스 서버로 가지 않는다: Google 로그인 경로를 부르지 않고, verify 의 몸은 증명과 공개 값뿐
    const toRp = trip.filter((x) => x.url.startsWith(rp.base));
    assert.ok(!toRp.some((x) => x.url.includes('/api/rp/google')), '서비스의 Google 로그인 경로를 불렀다');
    assert.ok(!toRp.some((x) => /eyJ[A-Za-z0-9_-]{10,}\./.test(x.url + x.body)), '토큰 모양이 서비스로 갔다');
    const ver = toRp.filter((x) => x.url === `${rp.base}/api/rp/zklogin/verify`);
    assert.equal(ver.length, 1); assert.deepEqual(Object.keys(JSON.parse(ver[0].body)).sort(), ['proof', 'publicSignals']);
    // 지갑 서버(zkIdP 서버)에는 떠나기 전 증명 키 HEAD 하나(최종 검토 I-1·m-1)·증명 자료 GET·중계 화면만 — POST 는 없다(증명 서버 버튼을 누르기 전)
    const toWallet = trip.filter((x) => x.url.startsWith(wallet.base));
    assert.ok(!toWallet.some((x) => x.method !== 'GET' && !(x.method === 'HEAD' && x.url === `${wallet.base}/zk/zklogin_like_final.zkey`)), j(toWallet.map((x) => `${x.method} ${x.url.slice(0, 60)}`)));
    assert.ok(toWallet.some((x) => x.method === 'GET' && x.url.startsWith(`${wallet.base}/zk/zklogin_like_final.zkey`)));
    const headAt = trip.findIndex((x) => x.method === 'HEAD' && x.url === `${wallet.base}/zk/zklogin_like_final.zkey`), googleAt = trip.findIndex((x) => x.url.startsWith(svcGoogle.authorizeUrl));
    assert.equal(trip.filter((x) => x.method === 'HEAD').length, 1, 'HEAD 확인이 하나가 아니다');
    assert.ok(headAt >= 0 && headAt < googleAt, `증명 키 HEAD(${headAt})가 Google 로 떠나기(${googleAt}) 전에 없다`);
    // 쿠키·로그인 기록·세션 없음
    assert.ok(!resps.some((x) => x.url.includes('/api/rp/zklogin/') && x.setCookie), 'zkLogin 확인이 쿠키를 심었다');
    assert.equal((await logins()).length, 0, '로그인 기록이 생겼다');
    assert.equal((await me()).status, 401);
    assert.equal(await page.$eval('#assetsLoggedIn', (e) => e.hidden), true, '내 자산이 보인다');
    await shot('zk_card'); await shot('zk_card_narrow', { narrow: true });
    await page.click('#zkDetails summary'); await shot('zk_card_details'); await shot('zk_card_details_narrow', { narrow: true });
    const overflow = await page.evaluate(async () => { const w = window.innerWidth; return document.documentElement.scrollWidth - w; });
    assert.ok(overflow <= 0, `가로로 넘친다: ${overflow}px`);
    NOTE(`브라우저 증명 1: ${j({ timings: r.timings, threads: r.threads, msgBytes: r.msgBytes, rss: r.rss })}`);
  });

  await t('⑤ "증명 서버로 만들기"(브라우저 증명이 끝난 뒤): 확인 창 없이 보내고 "토큰과 salt 를 증명 서버에 보냈습니다" 와 서버가 잰 시간·오간 시간, 서비스가 그 증명도 확인한다(같은 zk_addr)', async () => {
    await needMemory(10, '증명 서버(자식 약 8GB)');
    const n0 = reqs.length;
    assert.equal(await page.$eval('#zkloginServerBtn', (b) => b.disabled), false);
    await page.click('#zkloginServerBtn');
    await page.waitForFunction(() => /보냈습니다/.test(document.getElementById('zkloginServerVerdict').textContent) && !document.getElementById('zkloginServerVerdict').classList.contains('pending'), null, { timeout: 360_000 });
    const v = await flat('#zkloginServerVerdict');
    assert.ok(v.includes('토큰과 salt 를 증명 서버에 보냈습니다'), v);
    assert.match(v, /서버가 잰 증명 \d+(\.\d)?초/); assert.match(v, /오간 시간 \d+(\.\d)?초/);
    assert.ok(v.includes('같은 zk_addr'), v);   // 브라우저 결과가 있는 길 — 반드시 "같은 zk_addr 입니다"(rp_zklogin_server_sent)
    const sent = reqs.slice(n0).filter((x) => x.url === `${wallet.base}/zklogin/prove` && x.method === 'POST');
    assert.equal(sent.length, 1); assert.deepEqual(Object.keys(JSON.parse(sent[0].body)).sort(), ['ephHi', 'ephLo', 'jwt', 'maxEpoch', 'randomness', 'salt']);
    measured.server = await page.$eval('#zkloginServerVerdict', (e) => JSON.parse(e.dataset.result ?? 'null'));
    NOTE(`증명 서버: ${j(measured.server)}`);
    await shot('zk_server'); await shot('zk_server_narrow', { narrow: true });
  });

  await t('③ 새로 고침 → 카드 없음·다시 돌지 않음(확인 요청 없음)·세션 없음', async () => {
    const n0 = reqs.length;
    await page.reload(); await page.waitForFunction(() => document.documentElement.dataset.rpWrapper === '1');
    await page.waitForTimeout(1500);
    assert.equal(await cardState(), 'hidden');
    assert.ok(!reqs.slice(n0).some((x) => x.url.includes('/zklogin/')), j(reqs.slice(n0).map((x) => x.url.slice(0, 80))));
    assert.equal(await page.evaluate(() => sessionStorage.getItem('rp.zkloginPending')), null);
    assert.equal((await me()).status, 401); assert.equal(await page.$eval('#loginBtn', (b) => b.hidden), false);
  });

  await t('⑥ zkIdP 로 로그인(기존 흐름 — "로그인" → "zkIdP 로 로그인") → 로그인 성공, 그 증명 시간을 이 브라우저에 남긴다', async () => {
    zkGoogle.setNextSub('zk-user-1'); zkGoogle.setNextClaims({ email: 'zk1@example.com', email_verified: true });
    await openChooser();
    const [popup] = await Promise.all([ctx.waitForEvent('page'), page.click('#idpLoginBtn')]);
    await popup.waitForSelector('#authWrapPasskeyBtn', { timeout: 60_000 }); await popup.click('#authWrapPasskeyBtn');
    await page.waitForFunction(() => (document.getElementById('verdict').textContent ?? '').includes('로그인 성공'), null, { timeout: 180_000 });
    const ms = await page.evaluate(() => localStorage.getItem('rp.lastZkidpProveMs'));
    assert.match(ms ?? '', /^[0-9]+$/, `zkIdP 증명 시간이 남지 않았다: ${ms}`);
    measured.zkidpProveMs = Number(ms);
    NOTE(`zkIdP 로그인 증명(승인 창이 잰 값): ${ms} ms`);
    await page.click('#logoutBtn'); await page.waitForSelector('#loginBtn:not([hidden])');
  });

  await t('④ 같은 브라우저의 두 번째 zkLogin → 같은 zk_addr, "이 브라우저에서 zkONE 의 마지막 zkIdP 로그인 증명: n초"', async () => {
    await needMemory(8, '브라우저 증명');
    svcGoogle.setNextSub('zk-user-1');
    const sampler = rssSampler();
    await zkLoginTrip();
    measured.browser2 = { ...(await lastResult()), rss: sampler.stop() };
    assert.equal(await cardState(), 'done', await flat('#zkloginCard'));
    assert.equal((await text('#zkAddr')).trim(), addr1, '같은 브라우저·같은 Google 계정인데 zk_addr 가 다르다');
    const card = await flat('#zkloginCard');
    assert.match(card, /이 브라우저에서 zkONE 의 마지막 zkIdP 로그인 증명: \d+(\.\d)?초/);
    assert.ok(card.includes('승인 창이 증명 단계에서 잰 값'), `zkIdP 시간의 조건 문장이 없다: ${card}`);
    NOTE(`브라우저 증명 2: ${j({ timings: measured.browser2.timings, threads: measured.browser2.threads, rss: measured.browser2.rss })}`);
    await page.click('#zkloginCloseBtn'); assert.equal(await cardState(), 'hidden');
  });

  await t('⑦ Google 이 error=access_denied 로 돌려보냄 → 한 줄 안내(증명 없음)', async () => {
    svcGoogle.setSignedIn(false);
    try {
      await openChooser(); await page.click('#zkloginBtn');
      await page.waitForSelector('#stubCancel', { timeout: 30_000 }); await page.click('#stubCancel');
      await page.waitForURL((u) => u.origin === new URL(rp.base).origin, { timeout: 30_000 });
      await page.waitForFunction(() => document.getElementById('zkloginCard').dataset.state === 'failed', null, { timeout: 30_000 });
      const v = await flat('#zkloginVerdict');
      assert.ok(v.includes('Google 에서 토큰을 받지 못했습니다'), v);
      assert.equal(await page.$$eval('#zkloginVerdict p', (ps) => ps.length), 1, `한 줄이 아니다: ${v}`);
      assert.equal(await page.$eval('#zkloginServerBtn', (b) => b.checkVisibility()), false, '토큰이 없는데 증명 서버 버튼이 보인다');
    } finally { svcGoogle.setSignedIn(true); }
  });

  await t('⑪ 10분이 지난 대기 표시로 돌아옴 → 한 줄 안내, 다른 로그인의 귀환(다른 state)은 zkLogin 으로 가지 않고 대기 표시도 건드리지 않는다', async () => {
    const pend = (state, ageMs) => page.evaluate(([st, age]) => sessionStorage.setItem('rp.zkloginPending', JSON.stringify({ state: st, ephPub: { hi: '1', lo: '2' }, randomness: '3', maxEpoch: '4', at: Date.now() - age })), [state, ageMs]);
    const back = async (frag) => { await page.goto('about:blank'); await page.goto(`${rp.base}/#google_back=1&${frag}`); await page.waitForFunction(() => document.documentElement.dataset.rpWrapper === '1', null, { timeout: 20_000 }); };
    await openRp(); await pend('old.state', 11 * 60_000);
    const n0 = reqs.length;
    await back('state=old.state&id_token=x.y.z');
    await page.waitForFunction(() => document.getElementById('zkloginCard').dataset.state === 'failed', null, { timeout: 20_000 });
    const v = await flat('#zkloginVerdict');
    assert.ok(v.includes('zkLogin 로그인을 이어받지 못했습니다'), v); assert.equal(await page.$$eval('#zkloginVerdict p', (ps) => ps.length), 1, v);
    assert.equal(await page.evaluate(() => sessionStorage.getItem('rp.zkloginPending')), null, '대기 표시가 남았다');
    assert.ok(!reqs.slice(n0).some((x) => x.url.includes('/zklogin/') || x.url.includes('/api/rp/google')), '만료된 귀환이 무언가를 보냈다');
    await pend('mine.state', 0);
    await back('state=other.state&error=access_denied');
    await page.waitForTimeout(1500);
    assert.equal(await cardState(), 'hidden', '다른 로그인의 귀환이 zkLogin 카드를 열었다');
    assert.match(await page.evaluate(() => sessionStorage.getItem('rp.zkloginPending')) ?? '', /mine\.state/, '다른 귀환이 zkLogin 대기 표시를 지웠다');
    await page.evaluate(() => sessionStorage.removeItem('rp.zkloginPending'));
  });

  await t('⑧ 긴 토큰(대역이 긴 클레임을 넣음) → 증명을 만들지 않고 길이 안내(n/최대 바이트)', async () => {
    svcGoogle.setNextClaims({ pad: 'x'.repeat(700) });
    try {
      const trip = await zkLoginTrip({ timeout: 60_000 });
      assert.equal(await cardState(), 'failed');
      const v = await flat('#zkloginVerdict');
      assert.ok(v.includes('Google 토큰이 이 회로가 받는 길이보다 깁니다'), v);
      assert.match(v, new RegExp(`\\d+/${ZKLOGIN_CIRCUIT.maxBytes}바이트`));
      // 떠나기 전 확인(HEAD 하나, 최종 검토 I-1·m-1)은 받기가 아니다 — 받기(GET)가 없어야 한다
      assert.ok(!trip.some((x) => x.method !== 'HEAD' && x.url.includes('/zk/zklogin_like')), '증명 자료를 받았다(증명을 시작했다)');
      await shot('zk_too_long');
    } finally { svcGoogle.setNextClaims({}); }
  });

  // 최종 검토 I-1·m-1: Google 로 떠나기 전에 이 화면에서 증명 키에 닿는지 본다(HEAD, CORS, 약 5초). 404·꺼짐·CORS·브라우저의 로컬 네트워크 차단·시간 초과면 떠나지 않는다
  const zkey404 = (r) => r.fulfill({ status: 404, headers: { 'Access-Control-Allow-Origin': new URL(rp.base).origin, 'Content-Type': 'application/json' }, body: '{"reason":"zk_assets_unavailable"}' });
  await t('⑩a 떠나기 전 확인: 증명 키 경로가 404 → 대역 Google·중계 화면으로 가지 않고 "증명 자료를 받지 못했습니다"(원인 셋·할 일), 버튼 잠금이 풀린다, 증명 서버 버튼은 없다(토큰이 없다)', async () => {
    await openRp();
    await page.route('**/zk/zklogin_like_final.zkey', zkey404);
    try {
      await openChooser();
      const n0 = reqs.length;
      await page.click('#zkloginBtn');
      await page.waitForFunction(() => document.getElementById('zkloginCard').dataset.state === 'failed', null, { timeout: 30_000 });
      await page.waitForTimeout(1000);
      const after = reqs.slice(n0);
      assert.ok(after.some((x) => x.method === 'HEAD' && x.url === `${wallet.base}/zk/zklogin_like_final.zkey`), j(after.map((x) => `${x.method} ${x.url.slice(0, 80)}`)));
      assert.ok(!after.some((x) => x.url.startsWith(svcGoogle.authorizeUrl) || x.url.startsWith(`${wallet.base}/google-relay`)), `Google 로 떠났다: ${j(after.map((x) => x.url.slice(0, 80)))}`);
      assert.equal(new URL(page.url()).origin, new URL(rp.base).origin);
      assert.equal(await page.evaluate(() => sessionStorage.getItem('rp.zkloginPending')), null, '떠나지 않았는데 대기 표시를 남겼다');
      const v = await flat('#zkloginVerdict');
      assert.ok(v.includes('증명 자료를 받지 못했습니다'), v);
      for (const s of ['zkIdP 서버가 꺼져 있을 수 있습니다.', '그 서버에 증명 자료가 없을 수 있습니다.', '브라우저가 이 서비스 화면에서 그 서버로 가는 요청을 막았을 수 있습니다', '로컬 네트워크']) assert.ok(v.includes(s), `"${s}" 가 없다: ${v}`);
      const st = await page.evaluate(() => ({ zk: document.getElementById('zkloginBtn').disabled, idp: document.getElementById('idpLoginBtn').disabled, bar: document.getElementById('sessionBarBtn').disabled,
        close: document.getElementById('zkloginCloseBtn').checkVisibility() && !document.getElementById('zkloginCloseBtn').disabled, server: document.getElementById('zkloginServerBtn').checkVisibility() }));
      assert.deepEqual(st, { zk: false, idp: false, bar: false, close: true, server: false }, '잠금이 풀리지 않았다');
      await shot('zk_assets_preflight');
      await page.click('#zkloginCloseBtn'); assert.equal(await cardState(), 'hidden');
    } finally { await page.unroute('**/zk/zklogin_like_final.zkey'); }
  });

  await t('⑩b 떠나기 전 확인은 통과하고 돌아온 뒤 받기(GET)가 404 → "증명 자료를 받지 못했습니다" 와 "증명 서버로 만들기" 권유(버튼이 보인다) → 누르면 증명 서버의 증명으로 카드를 채우고, 조건 문장은 "같은 브라우저" 가 아니라 증명 서버가 만들었다고 말한다', async () => {
    // HEAD 는 그대로 통과시키고 받기(GET)만 깨뜨린다 — 확인한 뒤 서버가 꺼지거나 받기가 막힌 장면
    await page.route('**/zk/zklogin_like_final.zkey', (r) => (r.request().method() === 'HEAD' ? r.fallback() : zkey404(r)));
    try {
      await zkLoginTrip({ timeout: 120_000 });
      assert.equal(await cardState(), 'failed');
      const v = await flat('#zkloginVerdict');
      assert.ok(v.includes('증명 자료를 받지 못했습니다') && v.includes('증명 서버로 만들기'), v);
      assert.equal(await page.$eval('#zkloginServerBtn', (b) => b.checkVisibility() && !b.disabled), true);
      await shot('zk_assets_404');
      // 검토 I1: 증명 서버로 채운 카드 — 브라우저의 zkLogin 증명 시간이 없으므로 "같은 브라우저로 잰 값" 이라고 하지 않는다
      await needMemory(10, '증명 서버(자식 약 8GB)');
      await page.click('#zkloginServerBtn');
      await page.waitForFunction(() => document.getElementById('zkloginCard').dataset.state === 'done' && !document.getElementById('zkloginServerVerdict').classList.contains('pending')
        && /보냈습니다/.test(document.getElementById('zkloginServerVerdict').textContent), null, { timeout: 360_000 });
      const sv = await flat('#zkloginServerVerdict');
      assert.ok(sv.includes('토큰과 salt 를 증명 서버에 보냈습니다') && sv.includes((await text('#zkAddr')).trim()), sv);
      const vals = await page.$$eval('#zkTimes dd', (ds) => ds.map((d) => d.textContent.trim()));
      assert.equal(vals[2], '— (브라우저에서 만들지 못했습니다)', j(vals));
      await page.click('#zkDetails summary');
      const details = (await text('#zkDetails')).replace(/\s+/g, ' ');
      assert.ok(details.includes('이 zkLogin 증명은 브라우저에서 만들지 못해 증명 서버(같은 snarkjs, zkIdP 서버와 같은 기계의 Node)가 만들었습니다 — 브라우저에서 잰 zkIdP 증명 시간과 같은 조건이 아닙니다.'), details);
      assert.ok(!details.includes('같은 브라우저로 잰 값'), `증명 서버로 채운 카드가 "같은 브라우저로 잰 값" 이라고 한다: ${details}`);
      await shot('zk_card_server_details'); await shot('zk_card_server_details_narrow', { narrow: true });
    } finally { await page.unroute('**/zk/zklogin_like_final.zkey'); }
  });

  // 검토 m3·m5: 브라우저 증명의 상한. 화면은 상한을 넘기지 않는다 — 테스트만 번들 끝에 한 줄을 붙여 proveInBrowser 에 작은 timeoutMs 를 준다(사용자 손잡이가 아니다)
  await t('⑫ 브라우저 증명이 상한을 넘김(테스트만 6초) → 워커를 내리고 "브라우저에서 증명을 만들지 못했습니다"·"증명 서버로 만들기" 권유, 잠금이 풀리고 열린 선택 창의 안내도 내려간다, 다시 돌지 않는다', async () => {
    await needMemory(6, '브라우저 증명의 받기·witness(상한에서 멈춘다)');
    const HOOK = '\n;(() => { const Z = window.ZkLogin; window.ZkLogin = Object.assign({}, Z, { proveInBrowser: (a) => Z.proveInBrowser({ ...a, timeoutMs: 6000 }) }); })();\n';
    await page.route('**/common/dist/zklogin.js', async (r) => { const res = await r.fetch(); await r.fulfill({ status: res.status(), contentType: 'application/javascript; charset=utf-8', body: (await res.text()) + HOOK }); });
    try {
      svcGoogle.setNextSub('zk-user-1');
      let during = null;
      await zkLoginTrip({ until: ['failed', 'done'], timeout: 120_000, onWorking: async () => {
        await page.waitForFunction(() => /증명 자료/.test(document.getElementById('zkloginVerdict').textContent), null, { timeout: 30_000 });
        await openChooser();   // 선택 창을 연 채로 상한을 맞는다 — 끝나면 안내가 내려가야 한다(m5)
        during = await page.evaluate(() => ({ idp: document.getElementById('idpLoginBtn').disabled, zk: document.getElementById('zkloginBtn').disabled, bar: document.getElementById('sessionBarBtn').disabled,
          note: document.getElementById('loginModalNote').checkVisibility(), close: document.getElementById('zkloginCloseBtn').disabled }));
      } });
      assert.deepEqual(during, { idp: true, zk: true, bar: true, note: true, close: true }, '증명 중의 잠금');
      assert.equal(await cardState(), 'failed', await flat('#zkloginCard'));
      assert.equal(await page.evaluate(() => sessionStorage.getItem('rp.zkloginRunning')), null, '상한으로 끝났는데 증명 중 표시가 남았다');
      const v = await flat('#zkloginVerdict');
      assert.ok(v.includes('브라우저에서 증명을 만들지 못했습니다') && v.includes('5분') && v.includes('증명 서버로 만들기'), v);
      const after = await page.evaluate(() => ({ modal: !document.getElementById('loginModal').hidden, idp: document.getElementById('idpLoginBtn').disabled, zk: document.getElementById('zkloginBtn').disabled,
        bar: document.getElementById('sessionBarBtn').disabled, note: document.getElementById('loginModalNote').checkVisibility(), close: document.getElementById('zkloginCloseBtn').disabled,
        server: document.getElementById('zkloginServerBtn').checkVisibility() && !document.getElementById('zkloginServerBtn').disabled }));
      assert.deepEqual(after, { modal: true, idp: false, zk: false, bar: false, note: false, close: false, server: true }, '상한 뒤 잠금이 풀리지 않았다');
      await shot('zk_timeout');
      await page.keyboard.press('Escape');
      // 다시 돌지 않는다: 증명 자료·증명 서버·서비스 확인 요청이 더 없고 카드는 실패 그대로
      const n1 = reqs.length;
      await page.waitForTimeout(4000);
      assert.ok(!reqs.slice(n1).some((x) => x.url.includes('/zk/zklogin_like') || x.url.includes('/zklogin/')), j(reqs.slice(n1).map((x) => x.url.slice(0, 80))));
      assert.equal(await cardState(), 'failed');
      assert.equal(await page.evaluate(() => /증명을 만드는 중/.test(document.getElementById('zkloginVerdict').textContent)), false, '진행 줄이 다시 센다');
    } finally { await page.unroute('**/common/dist/zklogin.js'); }
  });

  // 최종 검토 m-7: 탭이 죽으면(렌더러 메모리 부족 등) 새로 고친 화면이 아무 말도 하지 않았다 — 증명 중 표시가 남아 있으면 한 줄을 보이고 지운다. 다시 돌지 않는다
  await t('⑬ 증명 중 표시(rp.zkloginRunning)가 남은 채로 열면 "지난 zkLogin 증명이 끝나지 않았습니다…" 한 줄이 한 번 나오고, 다시 새로 고치면 없다(아무것도 다시 돌지 않는다)', async () => {
    await openRp();
    await page.evaluate(() => sessionStorage.setItem('rp.zkloginRunning', String(Date.now() - 60_000)));
    const n0 = reqs.length;
    await page.reload(); await page.waitForFunction(() => document.documentElement.dataset.rpWrapper === '1', null, { timeout: 20_000 });
    const LINE = '지난 zkLogin 증명이 끝나지 않았습니다 — 탭이 닫혔거나 메모리가 모자랐을 수 있습니다(약 5GB 필요). 다시 하려면 "로그인" → "zkLogin 으로 로그인" 을 누르세요.';
    await page.waitForFunction((line) => (document.getElementById('zkloginVerdict').textContent ?? '').includes(line), LINE, { timeout: 10_000 });
    assert.equal(await cardState(), 'failed');
    assert.equal(await page.$$eval('#zkloginVerdict p', (ps) => ps.length), 1, '한 줄이 아니다');
    assert.equal((await page.evaluate(() => document.body.innerText)).split(LINE).length - 1, 1, '그 줄이 한 번이 아니다');
    assert.equal(await page.evaluate(() => sessionStorage.getItem('rp.zkloginRunning')), null, '표시를 지우지 않았다');
    await shot('zk_interrupted');
    await page.reload(); await page.waitForFunction(() => document.documentElement.dataset.rpWrapper === '1', null, { timeout: 20_000 });
    await page.waitForTimeout(1500);
    assert.equal(await cardState(), 'hidden', '다시 새로 고쳤는데 카드가 있다');
    assert.equal((await page.evaluate(() => document.body.innerText)).includes('지난 zkLogin 증명이 끝나지 않았습니다'), false);
    assert.ok(!reqs.slice(n0).some((x) => x.url.includes('/zk/zklogin_like') || x.url.includes('/zklogin/') || x.url.startsWith(svcGoogle.authorizeUrl)), '무언가 다시 돌았다');
  });

  await t('⑨ zkLogin 이 꺼진 서비스(Google 클라이언트 ID 없음) → 선택 창의 zkLogin 버튼이 잠기고 이유 한 줄, zkIdP 버튼은 그대로', async () => {
    await stack.restartRp({ MODE3_RP_GOOGLE_CLIENT_ID: '' });
    await openRp(); await openChooser();
    const st = await page.evaluate(() => ({ zk: document.getElementById('zkloginBtn').disabled, idp: document.getElementById('idpLoginBtn').disabled, off: document.getElementById('zkloginOff').checkVisibility() ? document.getElementById('zkloginOff').textContent.trim() : '' }));
    assert.equal(st.zk, true); assert.equal(st.idp, false);
    assert.ok(st.off.includes('Google 클라이언트 ID'), j(st));
    await shot('zk_disabled'); await shot('zk_disabled_narrow', { narrow: true });
  });
  await ctx.close();
  // 잰 값 — run_tests.sh 는 통과한 파일의 출력을 보이지 않으므로 캡처를 남길 때는 같은 폴더에 적어 둔다(토큰·ID·salt 는 들어 있지 않다)
  if (SHOT_DIR) fs.writeFileSync(path.join(SHOT_DIR, 'measured.json'), JSON.stringify({ measured, notes: NOTES }, null, 2));
} finally {
  await cleanup();
}
if (NOTES.length) console.log(`\n측정·관찰:\n  ${NOTES.join('\n  ')}`);
console.log(failed ? `\n${failed} 실패` : '\n모두 통과');
process.exit(failed ? 1 : 0);
