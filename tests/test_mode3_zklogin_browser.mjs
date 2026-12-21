// zkLogin 비교 로그인의 서비스 화면(스펙 2026-12-10 zklogin-comparison-login §5·§9, 계획 Task 5) — 래퍼 방식(zkIdP) 서비스의 "로그인" → 두 갈래.
//   ① "로그인" → 선택 창에 두 버튼("zkIdP 로 로그인"·"zkLogin 으로 로그인")과 한 줄 설명
//   ② zkLogin → 대역 Google(서비스의 클라이언트 ID) → 중계 화면 → 진행 줄 → 결과 카드(zk_addr = lib 계산, Google 이 본 것, 걸린 시간 넷, 조건 문장 셋)
//      토큰은 서비스 서버로 가지 않는다(/api/rp/google 을 부르지 않고, /api/rp/zklogin/verify 의 몸은 { proof, publicSignals } 뿐) · 쿠키·로그인 기록·세션 없음
//   ⑤ "증명 서버로 만들기"(브라우저 증명이 끝난 뒤) ③ 새로 고침 → 카드 없음·다시 돌지 않음 ⑥ zkIdP 로그인(두 번 누르기) ④ 두 번째 zkLogin → 같은 zk_addr·마지막 zkIdP 증명 시간
//   ⑦ Google 이 access_denied ⑧ 긴 토큰 → 증명 전에 길이 안내 ⑩a 떠나기 전 확인(HEAD)이 404 → Google 로 가지 않고 실패 안내·잠금 풀림
//   ⑩b 확인은 통과하고 돌아온 뒤 받기가 404 → 실패 안내·증명 서버 권유 → 증명 서버로 채운 카드의 조건 문장
//   ⑫ 브라우저 증명의 상한(테스트만 작게) → 실패 안내·잠금 풀림·증명 서버 권유·다시 돌지 않음 ⑬ 끝나지 않은 지난 증명의 표시(탭이 죽은 뒤)
//   ⑭ 그 안내의 "증명 서버로 다시 하기" → 고르기를 켜고 다시 시작 ⑮ 선택 창에서 증명 서버를 고른 zkLogin → 브라우저 증명 없이 증명 서버의 증명으로 카드
//   ⑯ 두 서비스가 Google ID 를 함께 쓰는 서비스 → "Google 이 본 것" 의 첫 문장이 공유 ID 문장 ⑨ zkLogin 꺼진 서비스 → 잠긴 버튼과 이유   (⑭~⑯: 2026-12-11 셀프 피드백 H1·H4)
//   ⑭b "증명 서버로 다시 하기" 의 길에서 증명 서버가 없음 → 그 길의 할 일, 그 뒤 새 화면의 고르기는 꺼져 있고 보통 zkLogin 은 브라우저 증명 ⑮ 앞부분: 선택 창에서 고른 길 + 증명 서버 없음
//   ⑨ 뒷부분: 버튼이 없는 끝나지 않은 증명 안내   (2026-12-11 둘째 차례 I-1·m-4·m-5·m-6·m-8·m-11)
//   ⑰ 서비스가 거절(가짜 증명의 서명 키 칸을 바꿔 zklogin_wrong_key) → 버튼은 "닫기" 뿐 ⑰b 고른 길에서 증명 서버가 증명 앞에서 거절(만료 토큰) → "닫기" 뿐
//   ⑱ 서비스 확인에 닿지 못함 → "서비스 확인 다시"(증명 서버 버튼 없음) → 같은 증명을 다시 보내 카드, 언어 전환에 카드 본문도 바뀐다 ⑲ 이 탭에서 시작하지 않은 귀환 → zkLogin 카드의 한 줄·세션 복원은 그대로
//   ⑳ 서비스 정보 없이 연 선택 창 → "서비스 정보를 받지 못했습니다…"   (2026-12-11 셋째 차례 H1·H3·M1·M3·M4·M5·M8)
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
const fmtN = (n) => Number(n).toLocaleString('ko-KR');
const MAX_BYTES_TEXT = `(이 회로의 최대 ${fmtN(ZKLOGIN_CIRCUIT.maxBytes)}바이트)`;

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
      MODE3_RP_GOOGLE_AUTHORIZE_URL: svcGoogle.authorizeUrl, MODE3_RP_GOOGLE_REDIRECT_URI: '{walletOrigin}/google-relay',
      MODE3_RP_ZKLOGIN_PROOF: '1' } });   // 2026-12-13(스펙 zkl-style-login D7): 무거운 zkLogin 증명은 이 설정이 있을 때만 켜진다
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
  // 브라우저 증명이 없는 카드의 증명 서버 결과(둘째 차례 m-4) — 정확한 글자(숫자만 자리)
  const SERVER_ONLY_RE = /^토큰과 salt 를 증명 서버에 보냈습니다 — 서버가 잰 증명 \d+\.\d초\(witness \d+\.\d초 \+ 증명 \d+\.\d초\), 오간 시간 \d+\.\d초\. 서비스가 이 증명을 확인했습니다\. 이 데모의 증명 서버는 같은 snarkjs\(Node\)입니다 — 논문의 증명 서버는 전용 증명기\(rapidsnark\)로 약 2\.8초입니다\(논문 §5\.2\)\.$/;
  // 증명 서버 없음(둘째 차례 I-1): 지갑 서버의 /zklogin/prove 가 503 zklogin_prover_unavailable 을 낸다(CORS 는 서비스 오리진에)
  const PROVE_URL = () => `${wallet.base}/zklogin/prove`;
  const prover503 = (r) => {
    const cors = { 'Access-Control-Allow-Origin': new URL(rp.base).origin, 'Access-Control-Allow-Methods': 'POST', 'Access-Control-Allow-Headers': 'content-type' };
    if (r.request().method() === 'OPTIONS') return r.fulfill({ status: 204, headers: cors, body: '' });
    if (r.request().method() !== 'POST') return r.fallback();
    return r.fulfill({ status: 503, headers: { ...cors, 'Content-Type': 'application/json' }, body: '{"reason":"zklogin_prover_unavailable"}' });
  };
  /** 실패 카드에서 막힌 곳이 없다: 선택 창의 두 버튼이 풀리고(맨 위의 세션 띠·"세션 복구" 는 2026-12-11 에 없어졌다), "증명 서버로 만들기"·"닫기" 가 보이고 눌린다.
   *  2026-12-18(버튼은 늘 활성): 버튼은 잠기지(disabled) 않는다 — 풀렸다는 것은 증명 중 표시(data-busy)가 없다는 뜻이다 */
  const unlockedAfterFail = () => page.evaluate(() => { const free = (id) => { const b = document.getElementById(id); return !b.disabled && b.dataset.busy !== '1'; }; return ({ zk: free('zkloginBtn'), idp: free('idpLoginBtn'),
    server: document.getElementById('zkloginServerBtn').checkVisibility() && free('zkloginServerBtn'), close: document.getElementById('zkloginCloseBtn').checkVisibility() && free('zkloginCloseBtn'),
    pick: !document.getElementById('zkloginServerPick').disabled }); });
  /** 브라우저 증명을 대신하는 번들 끝 한 줄(증명을 다시 만들지 않으려고 ② 가 서비스에 낸 증명을 돌려준다) — 불린 횟수를 window.__zkBrowserProveCalls 에 센다. 시간·크기는 0(가짜) */
  const fakeBrowserProveHook = () => {
    const fake = { ...JSON.parse(measured.verifyBody), timings: { downloadMs: 0, witnessMs: 0, proveMs: 0 }, bytes: { wasm: 0, zkey: 0 }, threads: null };
    return `\n;(() => { const Z = window.ZkLogin; window.ZkLogin = Object.assign({}, Z, { proveInBrowser: async () => { window.__zkBrowserProveCalls = (window.__zkBrowserProveCalls || 0) + 1; return (${JSON.stringify(fake)}); } }); })();\n`;
  };
  const routeBundle = (hook) => page.route('**/common/dist/zklogin.js', async (r) => { const res = await r.fetch(); await r.fulfill({ status: res.status(), contentType: 'application/javascript; charset=utf-8', body: (await res.text()) + hook }); });
  /** 가짜 증명의 카드(둘째 차례 m-11): 받기·증명 칸은 "—", 카드 어디에도 "0.0초"·"(0MB)" 가 없다 */
  const assertNoZeroCells = async () => {
    const vals = await page.$$eval('#zkTimes dd', (ds) => ds.map((d) => d.textContent.trim()));
    assert.equal(vals[0], '—', j(vals)); assert.equal(vals[2], '—', j(vals));
    const card = await flat('#zkloginCard'); assert.ok(!/(^|[^\d])0\.0초/.test(card) && !card.includes('(0MB)'), `0 인 값이 보인다: ${j(vals)}`);
  };
  const expectedAddr = async (sub) => {
    const salt = await page.evaluate(() => localStorage.getItem('rp.zkloginSalt'));
    assert.match(salt ?? '', /^[0-9]+$/, '이 서비스 오리진에 salt 가 없다');
    return zkAddressFromSeed(await genAddressSeed(salt, 'sub', sub, SVC_ID), svcGoogle.issuer);
  };
  const me = () => page.evaluate(async () => { const r = await fetch('/api/rp/me'); return { status: r.status, body: await r.json().catch(() => null) }; });
  const logins = async () => (await rp.get('/api/mode3/logins', rp.adminHeaders)).body?.logins ?? [];
  let addr1 = null;
  const measured = {};

  // 2026-12-13(스펙 zkl-style-login D7): 이 스택은 MODE3_RP_ZKLOGIN_PROOF=1 — 선택 창은 셋("zkIdP 로 로그인"·"zkLogin 방식으로 로그인"·무거운 "zkLogin 으로 로그인"). 설정이 없을 때의 두 갈래는 test_mode3_user_wrapper_browser.mjs 가 본다
  await t('① "로그인" → 선택 창에 세 버튼("zkIdP 로 로그인"·"zkLogin 방식으로 로그인"·"zkLogin 으로 로그인")과 각 한 줄 설명 — 맨 위·로그인 카드의 버튼 글자는 "로그인"', async () => {
    await openRp();
    for (const id of ['#loginBtn', '#cardLoginBtn']) assert.equal((await text(id)).trim(), '로그인', id);
    await openChooser();
    // 2026-12-21(5차 G1): 맨 아래(무거운 zkLogin 버튼 아래)에 비교용 "Google 로 로그인 (일반 OIDC)" 과 설명 한 줄
    const vis = await page.$$eval('#loginModal button.social-btn', (bs) => bs.filter((b) => b.checkVisibility()).map((b) => ({ id: b.id, text: b.textContent.replace(/\s+/g, ' ').trim(), disabled: b.disabled })));
    assert.deepEqual(vis.map((b) => b.id), ['idpLoginBtn', 'zklBtn', 'zkloginBtn', 'googleLoginBtn'], j(vis));
    assert.deepEqual(vis.map((b) => b.text), ['zkIdP 로 로그인', 'zkLogin 방식으로 로그인', 'zkLogin 으로 로그인', 'G Google 로 로그인 (일반 OIDC)']);
    assert.ok(vis.every((b) => !b.disabled), j(vis));
    const descs = await page.$$eval('#loginModal .social-desc', (ps) => ps.filter((p) => p.checkVisibility()).map((p) => p.textContent.trim()));
    assert.deepEqual(descs, ['Google 은 zkIdP 만 봅니다. 서비스는 누구인지 모릅니다.', '비교용 — zkIdP 가 이 서비스를 알고, 서비스는 모든 서비스에서 같은 식별자(sub)를 받습니다. 증명은 만들지 않습니다.', '비교용 — Google 이 이 서비스를 봅니다. 이 브라우저에서 증명을 만드는 데 수십 초가 걸립니다.',
      '브라우저 대신 증명 서버로 만들기(메모리 약 5GB 가 없는 기기) — 토큰과 salt 를 증명 서버에 보냅니다',
      '비교용 — Google 이 이 서비스의 클라이언트 ID(aud)를 알고, 서비스는 모든 서비스에서 같은 식별자(sub)를 받습니다. 계정 키는 iss·aud·sub 로만 만들어 비밀이 없습니다 — 누구나 계산할 수 있습니다.']);
    // 셀프 피드백 H4: 증명 서버 고르기는 zkLogin 버튼 아래, 기본은 꺼짐(브라우저)
    const pick = await page.evaluate(() => ({ checked: document.getElementById('zkloginServerPick').checked, disabled: document.getElementById('zkloginServerPick').disabled, stored: localStorage.getItem('rp.zkloginProver'),
      after: !!(document.getElementById('zkloginBtn').compareDocumentPosition(document.getElementById('zkloginServerPickRow')) & Node.DOCUMENT_POSITION_FOLLOWING) }));
    assert.deepEqual(pick, { checked: false, disabled: false, stored: null, after: true }, j(pick));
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
      // 셋째 차례 M5: 매초 바뀌는 경과 시간은 aria-live 밖 — 알림 칸(#zkloginLive)에는 숫자 없는 단계가 한 번, 두 판정 칸은 aria-live 가 아니다
      const live1 = await page.$eval('#zkloginLive', (e) => ({ text: e.textContent, live: e.getAttribute('aria-live'), shown: e.getBoundingClientRect().width <= 1 }));
      assert.equal(live1.live, 'polite'); assert.equal(live1.shown, true, '알림 칸이 보인다');
      assert.match(live1.text, /^Google 에서 돌아왔습니다 → 증명 자료를 받았습니다\(\d+MB\) → 증명을 만드는 중$/, j(live1));
      assert.deepEqual(await page.evaluate(() => ['zkloginVerdict', 'zkloginServerVerdict'].map((id) => document.getElementById(id).getAttribute('aria-live'))), [null, null]);
      await page.waitForTimeout(1500);
      assert.equal(await page.$eval('#zkloginLive', (e) => e.textContent), live1.text, '알림 칸이 매초 바뀐다');
      // 증명 중 표시(최종 검토 m-7): 탭이 죽으면 새로 고친 화면이 이것을 보고 한 줄을 남긴다
      assert.match(await page.evaluate(() => sessionStorage.getItem('rp.zkloginRunning')) ?? '', /^\d+$/, '증명 중인데 표시가 없다');
      // 증명 중에는 선택 창의 두 버튼이 잠기고 그 까닭을 말한다(두 번 누르기·증명 중 zkIdP 로그인 — Review Focus 5)
      await openChooser();
      // 2026-12-18(버튼은 늘 활성): "잠김" 은 disabled 가 아니라 증명 중 표시(data-busy) — 누름은 무시하고 선택 창의 안내가 까닭을 말한다
      const lock = await page.evaluate(() => ({ idp: document.getElementById('idpLoginBtn').dataset.busy === '1' && !document.getElementById('idpLoginBtn').disabled, zk: document.getElementById('zkloginBtn').dataset.busy === '1' && !document.getElementById('zkloginBtn').disabled, note: document.getElementById('loginModalNote').checkVisibility() ? document.getElementById('loginModalNote').textContent : '' }));
      assert.deepEqual([lock.idp, lock.zk], [true, true], j(lock)); assert.ok(lock.note.includes('zkLogin 증명을 만드는 중'), j(lock));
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
    assert.ok(card.includes('zkLogin 증명 확인됨(비교 시연)') && card.includes('서비스가 증명을 확인했습니다'), card);   // 셀프 피드백 M3
    assert.equal((await text('#zkloginTitle')).trim(), 'zkLogin 증명 확인됨(비교 시연)'); assert.ok(!card.includes('zkLogin 으로 로그인됨'), card);
    assert.equal(await page.$eval('#zkloginLive', (e) => e.textContent), '서비스가 증명을 확인했습니다 이 서비스의 계정·세션은 만들지 않았습니다 — 시연용이라 새로 고치면 이 카드는 사라집니다.');   // 셋째 차례 M5: 결과는 알림 칸에 한 번
    assert.ok(card.includes(`zkONE(클라이언트 ID ${SVC_ID.slice(0, 8)}…)`), 'Google 이 본 것: 서비스 이름과 ID 앞 8자');
    assert.equal((await text('#zkSeen')).trim(), `Google 은 누가(sub) 이 로그인을 zkONE(클라이언트 ID ${SVC_ID.slice(0, 8)}…)에서 하는지 압니다 — 토큰의 aud 가 그 ID 입니다.`);
    assert.ok(card.includes('zkLogin 논문(arXiv:2401.11735v2)도 §4.4 에서 OP(여기서는 Google)는 한 앱을 쓰는 사용자 전체를 안다고 적고, 이것을 OAuth 에서 오는 작은 누출이라 부릅니다.'), card);   // 셀프 피드백 H1·둘째 차례 §4.4 의 맥락
    assert.equal(card.split('arXiv:2401.11735v2').length - 1, 1, '논문의 전체 이름이 카드에 한 번이 아니다');   // 둘째 차례 m-10
    assert.ok(!card.includes('가르지 못합니다'), card);
    assert.ok(!card.includes(SVC_ID), '클라이언트 ID 전체가 보인다');
    assert.ok(card.includes('zkIdP 로 로그인하면 Google 은 누가 zkIdP 에 로그인하는지 알 뿐, 어느 서비스인지는 모릅니다.'), card);   // 셀프 피드백 L10
    assert.ok(!card.includes('Sui 주소'), '"Sui 주소" 라고 부르면 안 된다');
    const rows = await page.$$eval('#zkTimes dt', (ds) => ds.map((d) => d.textContent.trim()));
    // 셀프 피드백 M4: zkIdP 시간은 같은 표의 줄("증명 생성" 바로 아래) — 아직 없으면 빈 값의 안내, 굵은 문장(.zk-last)은 없다
    assert.deepEqual(rows, ['증명 자료 받기', '입력 준비', '증명 생성', 'zkIdP 로그인 증명(이 서비스·이 브라우저)', '서비스 확인']);
    const vals = await page.$$eval('#zkTimes dd', (ds) => ds.map((d) => d.textContent.trim()));
    assert.equal(vals[3], '— 여기서 zkIdP 로 로그인하면 나옵니다', j(vals));
    assert.ok([0, 1, 2, 4].every((i) => /\d+(\.\d)?초|0\.1초 미만/.test(vals[i])), j(vals));
    // 2026-12-12: 글자 포함(includes)으로 보면 "40.0초" 도 걸린다(증명이 마침 40.0초 걸린 실행에서 실패했다) — 숫자 뒤가 아닌 "0.0초" 만 본다
    assert.ok(!vals.some((v) => /(^|[^\d])0\.0초/.test(v)), `"0.0초" 가 남았다: ${j(vals)}`);   // L2
    assert.equal(await page.$$eval('#zkloginCard .zk-last', (xs) => xs.length), 0, '표 밖의 굵은 zkIdP 문장이 남았다');
    assert.ok(!card.includes('승인 창이 증명 단계에서 잰 값'), 'zkIdP 시간이 없는데 그 시간의 조건 문장이 있다');
    assert.ok(card.includes('1,011,709') && card.includes('20,529'), `제약 수 둘: ${card}`);
    for (const s of ['zkLogin 이 증명하는 내용을 같은 식으로 다시 만든 것입니다', '같은 증명기(snarkjs)·같은 브라우저로 잰 값입니다', '실제 zkLogin 은 증명을 증명 서버에 맡깁니다 — 논문 §5.2 에 따르면', '그 서버는 토큰과 salt 를 봅니다',
      MAX_BYTES_TEXT, 'Sui TypeScript SDK 의 시험 벡터와 같은 값을 냅니다', '임시 키로 서명하지 않습니다', '논문의 약 15.5만의 약 3.5배입니다', "Sui 의 문서는 '공개 입력 해시(public input hash)' 를 말합니다(무엇을 어떻게 묶는지는 적지 않습니다) — 이 재구현은 묶지 않고 7개를 그대로 냅니다.",
      `패딩을 포함해 ${fmtN(ZKLOGIN_CIRCUIT.maxBlocks * 64)}바이트(${ZKLOGIN_CIRCUIT.maxBlocks}블록 — 서명 대상으로는 ${fmtN(ZKLOGIN_CIRCUIT.maxBytes)}바이트)까지 받습니다.`, 'Sui SDK 가 패딩을 포함해 1,920바이트(30블록)까지 받고',
      '그래서 이 데모에서는 zkIdP 서버가 어느 서비스의 화면에서 zkLogin 을 시도했는지 봅니다 — Google 로 떠나기 전의 확인, 증명 자료 받기, 증명 서버 요청이 그 서버로 갑니다(Google 에서 그만둔 시도도 보입니다).']) assert.ok(card.includes(s), `조건 문장 "${s}" 가 없다`);
    // 조정자 결정: zkIdP 서버가 보는 것의 문장은 "증명 자료·증명 서버는 zkIdP 서버와 같은 기계" 문장 바로 뒤
    const lis = await page.$$eval('#zkDetails li', (ls) => ls.map((l) => l.textContent));
    const wi = lis.findIndex((x) => x.startsWith('증명 자료(wasm·증명 키)와 증명 서버는 이 데모에서 zkIdP 서버와 같은 기계에 있습니다'));
    assert.ok(wi >= 0 && lis[wi + 1]?.startsWith('그래서 이 데모에서는 zkIdP 서버가'), JSON.stringify(lis));
    assert.ok(lis[wi + 2]?.startsWith('이 데모의 요청은 Google 로 가는 state 에 서비스 주소를 싣고'), JSON.stringify(lis));   // 셀프 피드백 H1·M6
    assert.equal(await page.$eval('#zkDetails', (d) => d.open), false, '"자세히" 는 접혀 있다');
    // 셀프 피드백 H2·H3: 접히지 않은 비교 문단(크기 줄 바로 아래) — 왜 작은가 · 스레드·잰 조건 · 실제 zkLogin 은 증명 서버
    const cmp = await page.evaluate(() => { const c = document.getElementById('zkCompare'); return { visible: !!c?.checkVisibility(), inDetails: !!c?.closest('details'), afterSize: c?.previousElementSibling?.textContent.startsWith('회로 크기:') ?? false, ps: [...(c?.querySelectorAll('p') ?? [])].map((p) => p.textContent) }; });
    assert.equal(cmp.visible, true, j(cmp)); assert.equal(cmp.inDetails, false); assert.equal(cmp.afterSize, true, j(cmp));
    assert.equal(cmp.ps[0], 'zkIdP 의 증명이 작은 까닭: zkIdP 는 Google 토큰의 검증을 증명 밖에서(zkIdP 서버가) 하고, 증명은 zkIdP 가 서명한 자격증명과 등록부를 확인합니다. zkLogin 은 Google 토큰의 검증(SHA-2 해시·RSA 서명·본문 해석)을 증명 안에서 합니다 — 그만큼 회로가 크고, 그 대신 중간 발급자를 믿지 않아도 됩니다.');
    assert.ok(cmp.ps[1]?.startsWith('두 증명 시간은 같은 증명기(snarkjs)·같은 브라우저로 잰 값입니다.'), j(cmp));
    assert.ok(cmp.ps[2]?.startsWith('실제 zkLogin 은 증명을 증명 서버에 맡깁니다'), j(cmp));
    assert.match(card, /제약 수로 약 \d+배/);   // M5
    // 스레드: 워커 안에서 snarkjs 가 띄운 워커 수 = 4(이 기계의 기본 수보다 적을 때)
    const r = measured.browser1;
    assert.equal(r.threads.used, Math.min(4, r.threads.hardwareConcurrency || 4), j(r.threads));
    // 스레드 문장(검토 m7): 기본 수보다 적게 썼을 때만 "메모리를 줄이려고"
    if (r.threads.hardwareConcurrency > r.threads.used) { assert.ok(cmp.ps[1].includes(`메모리를 줄이려고 스레드 ${r.threads.used}개로`), j(cmp)); assert.ok(cmp.ps[1].includes('zkIdP 증명도 그 PC 에서 스레드 4개로 재면 증명 단계가 약 1.1초입니다'), j(cmp));
      assert.ok(cmp.ps[1].includes('이 데모를 만든 PC(논리 코어 16개, 쓸 수 있는 메모리 약 12GB)에서 재 보니 기본 16개로는 10GB 를 넘겨 측정을 멈췄고, 증명 단계만 보면(witness 제외) 8개로는 약 26초, 4개로는 약 28~33초였습니다.'), j(cmp)); }   // 둘째 차례 m-3
    else assert.ok(!card.includes('메모리를 줄이려고') && cmp.ps[1].includes(`기본 스레드 수(${r.threads.used}개)`), j(cmp));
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
    // 2026-12-21(사용자 결정 ② — T2): 래퍼 화면의 자산 칸은 로그아웃 상태에서도 보인다 — 로그인되지 않았다는 것은 로그인 버튼·로그인 카드와 잔액 "-" 로 본다
    assert.deepEqual(await page.evaluate(() => ({ login: document.getElementById('loginBtn').checkVisibility(), card: document.getElementById('assetsLoggedOut').checkVisibility(), logout: document.getElementById('logoutBtn')?.checkVisibility() ?? false, amts: [...document.querySelectorAll('.balance-list li')].filter((li) => li.checkVisibility()).map((li) => li.querySelector('.bal-amt').textContent) })).then((x) => ({ ...x, amts: x.amts.every((v) => v === '-') })), { login: true, card: true, logout: false, amts: true }, '로그인된 화면이 됐다');
    await shot('zk_card'); await shot('zk_card_narrow', { narrow: true });
    await page.click('#zkDetails summary'); await shot('zk_card_details'); await shot('zk_card_details_narrow', { narrow: true });
    await page.click('#zkDetails summary');   // 다시 접는다(아래 단계는 접힌 카드)
    // ⑯ 가 같은 서비스의 다른 화면 설정에서 쓸 증명(서비스 확인에 낸 몸) — 증명을 다시 만들지 않으려고
    measured.verifyBody = ver[0].body;
    const overflow = await page.evaluate(async () => { const w = window.innerWidth; return document.documentElement.scrollWidth - w; });
    assert.ok(overflow <= 0, `가로로 넘친다: ${overflow}px`);
    NOTE(`브라우저 증명 1: ${j({ timings: r.timings, threads: r.threads, msgBytes: r.msgBytes, rss: r.rss })}`);
  });

  await t('⑤ "증명 서버로 만들기"(브라우저 증명이 끝난 뒤): 확인 창 없이 보내고 "토큰과 salt 를 증명 서버에 보냈습니다" 와 서버가 잰 시간·오간 시간, 서비스가 그 증명도 확인한다(같은 zk_addr)', async () => {
    await needMemory(10, '증명 서버(자식 약 8GB)');
    const n0 = reqs.length;
    assert.equal(await page.$eval('#zkloginServerBtn', (b) => b.disabled || b.dataset.busy === '1'), false);
    await page.click('#zkloginServerBtn');
    await page.waitForFunction(() => /보냈습니다/.test(document.getElementById('zkloginServerVerdict').textContent) && !document.getElementById('zkloginServerVerdict').classList.contains('pending'), null, { timeout: 360_000 });
    const v = await flat('#zkloginServerVerdict');
    assert.ok(v.includes('토큰과 salt 를 증명 서버에 보냈습니다'), v);
    assert.match(v, /서버가 잰 증명 \d+(\.\d)?초/); assert.match(v, /오간 시간 \d+(\.\d)?초/);
    assert.ok(v.includes('같은 zk_addr'), v);   // 브라우저 결과가 있는 길 — 반드시 "같은 zk_addr 입니다"(rp_zklogin_server_sent)
    assert.ok(v.includes('서비스가 이 증명도 확인했습니다 — 같은 zk_addr 입니다. 이 데모의 증명 서버는 같은 snarkjs(Node)입니다 — 논문의 증명 서버는 전용 증명기(rapidsnark)로 약 2.8초입니다(논문 §5.2).'), v);   // 셀프 피드백 M2·둘째 차례 m-10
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
    await Promise.all([ctx.waitForEvent('page'), page.click('#idpLoginBtn')]);   // 2026-12-19: 처음 로그인도 승인 창이 누를 것 없이 패스키를 만든다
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
    // 셀프 피드백 M4: zkIdP 시간이 같은 표의 줄에 숫자로
    const rows = await page.$$eval('#zkTimes dt', (ds) => ds.map((d) => d.textContent.trim())), vals = await page.$$eval('#zkTimes dd', (ds) => ds.map((d) => d.textContent.trim()));
    assert.equal(rows[3], 'zkIdP 로그인 증명(이 서비스·이 브라우저)'); assert.match(vals[3], /^\d+(\.\d)?초$/, j(vals));
    assert.equal(vals[3], `${(measured.zkidpProveMs / 1000).toFixed(1)}초`, '표의 zkIdP 값이 ⑥ 에서 남긴 값이 아니다');
    assert.ok(card.includes('승인 창이 증명 단계에서 잰 값'), `zkIdP 시간의 조건 문장이 없다: ${card}`);
    await shot('zk_card_zkidp'); await shot('zk_card_zkidp_narrow', { narrow: true });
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
    // 확인 I-2: 래퍼 화면에는 Google 로그인 버튼이 없다 — state 가 다른 귀환도 zkLogin 카드의 한 줄로 끝나고(숨은 버튼을 가리키지 않는다), 내 대기 표시는 그대로다
    await page.waitForFunction(() => document.getElementById('zkloginCard').dataset.state === 'failed', null, { timeout: 20_000 });
    const v2 = await flat('#zkloginVerdict');
    assert.ok(v2.includes('zkLogin 로그인을 이어받지 못했습니다'), v2); assert.equal(await page.$$eval('#zkloginVerdict p', (ps) => ps.length), 1, v2);
    assert.deepEqual(await page.$$eval('#zkloginActions button', (bs) => bs.filter((b) => b.checkVisibility()).map((b) => b.textContent.trim())), ['닫기']);
    assert.equal((await page.$eval('#verdict', (e) => e.textContent)).includes('Google 계정으로 로그인'), false, '숨은 Google 버튼을 가리키는 문장이 떴다');
    assert.ok(!reqs.slice(n0).some((x) => x.url.includes('/api/rp/google')), '다른 귀환이 Google 로그인 요청을 보냈다');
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
      assert.match(v, new RegExp(`서명 대상이 [\\d,]+바이트입니다\\(이 회로의 최대 ${fmtN(ZKLOGIN_CIRCUIT.maxBytes)}바이트\\)`), v);   // 셀프 피드백 L5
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
      const st = await page.evaluate(() => { const locked = (id) => { const b = document.getElementById(id); return b.disabled || b.dataset.busy === '1'; }; return ({ zk: locked('zkloginBtn'), idp: locked('idpLoginBtn'),
        close: document.getElementById('zkloginCloseBtn').checkVisibility() && !locked('zkloginCloseBtn'), server: document.getElementById('zkloginServerBtn').checkVisibility() }); });
      assert.deepEqual(st, { zk: false, idp: false, close: true, server: false }, '잠금이 풀리지 않았다');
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
      // 둘째 차례 m-4: 브라우저 증명이 없는 카드 — "이 증명을 확인했습니다"("도" 없이), zk_addr 는 카드 맨 위에만
      assert.match(await page.$eval('#zkloginServerVerdict .summary', (p) => p.textContent), SERVER_ONLY_RE);
      assert.ok(!sv.includes((await text('#zkAddr')).trim()) && !sv.includes('이 증명도'), sv);
      const vals = await page.$$eval('#zkTimes dd', (ds) => ds.map((d) => d.textContent.trim()));
      assert.equal(vals[2], '— (브라우저에서 만들지 못했습니다)', j(vals));
      await page.click('#zkDetails summary');
      // 셀프 피드백 H3: 조건(둘째) 문장은 접히지 않은 비교 문단(#zkCompare)으로 올라갔다 — 카드 어디에도 "같은 브라우저로 잰 값" 이 없다
      const cmpPs = await page.$$eval('#zkCompare p', (ps) => ps.map((p) => p.textContent));
      assert.equal(cmpPs[1], '이 zkLogin 증명은 브라우저에서 만들지 못해 증명 서버(같은 snarkjs, zkIdP 서버와 같은 기계의 Node)가 만들었습니다 — 브라우저에서 잰 zkIdP 증명 시간과 같은 조건이 아닙니다.', j(cmpPs));
      const details = (await text('#zkloginResult')).replace(/\s+/g, ' ');
      assert.ok(!details.includes('같은 브라우저로 잰 값'), `증명 서버로 채운 카드가 "같은 브라우저로 잰 값" 이라고 한다: ${details}`);
      // 셋째 차례 M3: 증명 서버가 채운 카드에는 "증명 서버로 만들기" 가 없다(같은 증명을 한 번 더 만들 뿐이다)
      assert.deepEqual(await page.$$eval('#zkloginActions button', (bs) => bs.filter((b) => b.checkVisibility()).map((b) => b.textContent.trim())), ['닫기']);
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
        during = await page.evaluate(() => { const locked = (id) => { const b = document.getElementById(id); return b.disabled || b.dataset.busy === '1'; }; return ({ idp: locked('idpLoginBtn'), zk: locked('zkloginBtn'),
          note: document.getElementById('loginModalNote').checkVisibility(), close: locked('zkloginCloseBtn') }); });   // 2026-12-18: 잠김 = 증명 중 표시(data-busy), 버튼은 disabled 가 아니다
      } });
      assert.deepEqual(during, { idp: true, zk: true, note: true, close: true }, '증명 중의 잠금');
      assert.equal(await cardState(), 'failed', await flat('#zkloginCard'));
      assert.equal(await page.evaluate(() => sessionStorage.getItem('rp.zkloginRunning')), null, '상한으로 끝났는데 증명 중 표시가 남았다');
      const v = await flat('#zkloginVerdict');
      assert.ok(v.includes('브라우저에서 증명을 만들지 못했습니다') && v.includes('5분') && v.includes('증명 서버로 만들기'), v);
      const after = await page.evaluate(() => { const locked = (id) => { const b = document.getElementById(id); return b.disabled || b.dataset.busy === '1'; }; return ({ modal: !document.getElementById('loginModal').hidden, idp: locked('idpLoginBtn'), zk: locked('zkloginBtn'),
        note: document.getElementById('loginModalNote').checkVisibility(), close: locked('zkloginCloseBtn'),
        server: document.getElementById('zkloginServerBtn').checkVisibility() && !locked('zkloginServerBtn') }); });
      assert.deepEqual(after, { modal: true, idp: false, zk: false, note: false, close: false, server: true }, '상한 뒤 잠금이 풀리지 않았다');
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
    const LINE = '지난 zkLogin 증명이 끝나지 않았습니다 — 탭이 닫혔거나 메모리가 모자랐을 수 있습니다(약 5GB 필요). 다시 하려면 "로그인" → "zkLogin 으로 로그인" 을 누르세요. 메모리가 모자란 기기라면 "증명 서버로 다시 하기" 를 누르세요 — 토큰과 salt 를 증명 서버에 보냅니다.';
    await page.waitForFunction((line) => (document.getElementById('zkloginVerdict').textContent ?? '').includes(line), LINE, { timeout: 10_000 });
    assert.equal(await cardState(), 'failed');
    assert.equal(await page.$$eval('#zkloginVerdict p', (ps) => ps.length), 1, '한 줄이 아니다');
    assert.equal((await page.evaluate(() => document.body.innerText)).split(LINE).length - 1, 1, '그 줄이 한 번이 아니다');
    assert.equal(await page.evaluate(() => sessionStorage.getItem('rp.zkloginRunning')), null, '표시를 지우지 않았다');
    // 셀프 피드백 H4: 그 안내에 "증명 서버로 다시 하기"(닫기와 함께), "증명 서버로 만들기" 는 없다(토큰이 없다)
    await page.waitForFunction(() => document.getElementById('zkloginRetryServerBtn').checkVisibility(), null, { timeout: 10_000 });
    const btns = await page.$$eval('#zkloginActions button', (bs) => bs.filter((b) => b.checkVisibility()).map((b) => b.textContent.trim()));
    assert.deepEqual(btns, ['증명 서버로 다시 하기', '닫기'], j(btns));
    await shot('zk_interrupted'); await shot('zk_interrupted_narrow', { narrow: true });
    await page.reload(); await page.waitForFunction(() => document.documentElement.dataset.rpWrapper === '1', null, { timeout: 20_000 });
    await page.waitForTimeout(1500);
    assert.equal(await cardState(), 'hidden', '다시 새로 고쳤는데 카드가 있다');
    assert.equal((await page.evaluate(() => document.body.innerText)).includes('지난 zkLogin 증명이 끝나지 않았습니다'), false);
    assert.ok(!reqs.slice(n0).some((x) => x.url.includes('/zk/zklogin_like') || x.url.includes('/zklogin/') || x.url.startsWith(svcGoogle.authorizeUrl)), '무언가 다시 돌았다');
  });

  // 셀프 피드백 H4: 메모리가 모자란 기기에서 끝낼 길 — 끝나지 않은 지난 증명의 안내에서 "증명 서버로 다시 하기"
  // 둘째 차례 m-5: "증명 서버로 다시 하기" 는 그 한 번만 증명 서버를 쓴다 — 고르기를 저장하지 않는다(저장은 선택 창의 고르기를 직접 켰을 때뿐)
  await t('⑭ 끝나지 않은 지난 증명의 안내 → "증명 서버로 다시 하기" → 대기 표시에만 prover: server 를 실어 Google(서비스의 ID)로 떠난다 — 고르기는 저장되지 않고 선택 창의 상자도 꺼진 그대로', async () => {
    await openRp();
    await page.evaluate(() => sessionStorage.setItem('rp.zkloginRunning', String(Date.now() - 60_000)));
    await page.reload(); await page.waitForFunction(() => document.documentElement.dataset.rpWrapper === '1', null, { timeout: 20_000 });
    await page.waitForFunction(() => document.getElementById('zkloginRetryServerBtn').checkVisibility(), null, { timeout: 10_000 });
    // 이 단계는 떠나는 길만 본다(증명은 ⑮). Google(대역)로 가는 이동에 204 를 주면 브라우저는 이동하지 않고 서비스 화면에 남는다 — 그 화면에서 서비스 오리진의 저장소를 읽는다
    let left = false;
    const toGoogle = (u) => u.href.startsWith(svcGoogle.authorizeUrl);
    await page.route(toGoogle, (r) => { left = true; return r.fulfill({ status: 204, body: '' }); });
    try {
      const n0 = reqs.length;
      await page.click('#zkloginRetryServerBtn');
      const until = Date.now() + 30_000;
      while (!left) { if (Date.now() > until) throw new Error('Google 로 떠나지 않았다'); await page.waitForTimeout(100); }
      await page.waitForTimeout(500);
      assert.equal(new URL(page.url()).origin, new URL(rp.base).origin);
      const st = await page.evaluate(() => ({ stored: localStorage.getItem('rp.zkloginProver'), pending: JSON.parse(sessionStorage.getItem('rp.zkloginPending') ?? 'null')?.prover ?? null, checked: document.getElementById('zkloginServerPick').checked }));
      assert.deepEqual(st, { stored: null, pending: 'server', checked: false }, j(st));
      const q = new URL(reqs.slice(n0).find((x) => x.url.startsWith(svcGoogle.authorizeUrl)).url).searchParams;
      assert.equal(q.get('client_id'), SVC_ID);
    } finally {
      await page.unroute(toGoogle);
      await page.evaluate(() => sessionStorage.removeItem('rp.zkloginPending')).catch(() => {});
      await openRp();   // "Google 로 가는 중" 에 멈춘 화면을 새로 연다
    }
    assert.equal(await cardState(), 'hidden');
    assert.equal(await page.$eval('#zkloginRetryServerBtn', (b) => b.checkVisibility()), false, '안내가 없는데 "증명 서버로 다시 하기" 가 보인다');
  });

  // 둘째 차례 I-1·m-5: "증명 서버로 다시 하기" 의 길에서 증명 서버가 답하지 않으면 그 길의 할 일("로그인" → "zkLogin 으로 로그인" 을 다시 — 이 브라우저에서), 막힌 곳 없음.
  // 그 뒤 새 화면의 선택 창 상자는 꺼져 있고, 보통 zkLogin 은 브라우저 증명을 시작한다(증명은 가짜로 — ② 의 증명을 돌려준다, 증명 서버 요청 없음)
  await t('⑭b "증명 서버로 다시 하기" → Google → 돌아와 증명 서버로(503 증명 서버 없음) → "…다시 누르면 이 브라우저에서 만듭니다(메모리 약 5GB)…", 브라우저 결과를 보라고 하지 않는다, 버튼이 풀린다 → 새 화면의 고르기는 꺼져 있고 보통 zkLogin 은 브라우저 증명', async () => {
    assert.ok(measured.verifyBody, '② 의 증명이 없다');
    await openRp();
    await page.evaluate(() => sessionStorage.setItem('rp.zkloginRunning', String(Date.now() - 60_000)));
    await page.reload(); await page.waitForFunction(() => document.documentElement.dataset.rpWrapper === '1', null, { timeout: 20_000 });
    await page.waitForFunction(() => document.getElementById('zkloginRetryServerBtn').checkVisibility(), null, { timeout: 10_000 });
    await page.route(PROVE_URL(), prover503);
    try {
      svcGoogle.setNextSub('zk-user-1');
      const n0 = reqs.length;
      await page.click('#zkloginRetryServerBtn');
      const deadline = Date.now() + 30_000;
      while (!reqs.slice(n0).some((r) => r.nav && r.url.startsWith(`${wallet.base}/google-relay`))) { if (Date.now() > deadline) throw new Error('중계 화면으로 가지 않았다'); await page.waitForTimeout(100); }
      await page.waitForURL((u) => u.origin === new URL(rp.base).origin, { timeout: 30_000 });
      await page.waitForFunction(() => document.getElementById('zkloginCard').dataset.state === 'failed', null, { timeout: 60_000 });
      const after = reqs.slice(n0);
      assert.ok(!after.some((x) => x.method === 'GET' && x.url.includes('/zk/zklogin_like')), '그 한 번은 증명 서버인데 브라우저가 증명 자료를 받았다');
      assert.equal(after.filter((x) => x.url === PROVE_URL() && x.method === 'POST').length, 1);
      const v = await flat('#zkloginVerdict');
      assert.ok(v.includes('증명 서버를 쓸 수 없습니다'), v);
      assert.ok(v.includes('"로그인" → "zkLogin 으로 로그인" 을 다시 누르면 이 브라우저에서 만듭니다(메모리 약 5GB — 모자란 기기라면 증명 서버가 돌아온 뒤에 하세요). 증명 서버가 필요하면 build/zklogin 의 증명 키를 두고 데모를 다시 띄우세요.'), v);
      assert.ok(!v.includes('결과를 보세요') && !v.includes('끄고'), `이 길에 맞지 않는 할 일: ${v}`);
      assert.deepEqual(await unlockedAfterFail(), { zk: true, idp: true, server: true, close: true, pick: true }, '막힌 곳이 있다');
      assert.equal(await page.evaluate(() => localStorage.getItem('rp.zkloginProver')), null, '"증명 서버로 다시 하기" 가 고르기를 저장했다');
      await shot('zk_server_unavailable_once'); await shot('zk_server_unavailable_once_narrow', { narrow: true });
    } finally { await page.unroute(PROVE_URL(), prover503); }
    // 새 화면: 고르기는 꺼져 있고, 보통 zkLogin 은 브라우저 증명을 시작한다
    await routeBundle(fakeBrowserProveHook());
    try {
      await openRp(); await openChooser();
      assert.equal(await page.$eval('#zkloginServerPick', (c) => c.checked), false, '"증명 서버로 다시 하기" 뒤에 선택 창의 고르기가 켜져 있다');
      await page.keyboard.press('Escape');
      svcGoogle.setNextSub('zk-user-1');
      const trip = await zkLoginTrip({ timeout: 60_000 });
      assert.equal(await cardState(), 'done', await flat('#zkloginCard'));
      assert.equal(await page.evaluate(() => window.__zkBrowserProveCalls ?? 0), 1, '보통 zkLogin 이 브라우저 증명을 시작하지 않았다');
      assert.equal(trip.filter((x) => x.url === PROVE_URL()).length, 0, '보통 zkLogin 이 증명 서버로 갔다');
      await assertNoZeroCells();   // 둘째 차례 m-11
      await page.click('#zkloginCloseBtn');
    } finally { await page.unroute('**/common/dist/zklogin.js'); }
  });

  await t('⑮ 선택 창에서 증명 서버를 고름(상자를 직접 켜야 저장된다) → 먼저 증명 서버가 없으면(503) "…\"브라우저 대신 증명 서버로 만들기\" 를 끄고 다시 하면 이 브라우저에서 만듭니다(메모리 약 5GB)…", 버튼이 풀린다 → 그다음 브라우저 증명을 시작하지 않고(증명 자료 GET·증명 중 표시 없음) 증명 서버의 증명으로 카드를 채운다 — "고른 대로 증명 서버가 만들었습니다" 조건 문장, 같은 zk_addr', async () => {
    await openRp(); await openChooser();
    assert.equal(await page.$eval('#zkloginServerPick', (c) => c.checked), false, '저장하지 않았는데 고르기가 켜져 있다');
    assert.equal(await page.evaluate(() => localStorage.getItem('rp.zkloginProver')), null);
    await page.click('#zkloginServerPick'); assert.equal(await page.evaluate(() => localStorage.getItem('rp.zkloginProver')), 'server', '직접 켜면 저장한다');
    await page.click('#zkloginServerPick'); assert.equal(await page.evaluate(() => localStorage.getItem('rp.zkloginProver')), null, '끄면 지운다(기본 = 브라우저)');
    await page.click('#zkloginServerPick'); assert.equal(await page.evaluate(() => localStorage.getItem('rp.zkloginProver')), 'server');
    await shot('zk_chooser_server_pick'); await shot('zk_chooser_server_pick_narrow', { narrow: true });
    await page.keyboard.press('Escape');
    // 둘째 차례 I-1: 고른 길 + 증명 서버 없음 → 고르기를 끄고 다시 하라는 할 일(브라우저 결과를 보라고 하지 않는다), 막힌 곳 없음
    await page.route(PROVE_URL(), prover503);
    try {
      svcGoogle.setNextSub('zk-user-1');
      const trip = await zkLoginTrip({ timeout: 60_000 });
      assert.equal(await cardState(), 'failed', await flat('#zkloginCard'));
      assert.ok(!trip.some((x) => x.method === 'GET' && x.url.includes('/zk/zklogin_like')), '증명 서버를 골랐는데 브라우저가 증명 자료를 받았다');
      const v = await flat('#zkloginVerdict');
      assert.ok(v.includes('증명 서버를 쓸 수 없습니다'), v);
      assert.ok(v.includes('"로그인" 에서 "브라우저 대신 증명 서버로 만들기" 를 끄고 다시 하면 이 브라우저에서 만듭니다(메모리 약 5GB). 증명 서버가 필요하면 build/zklogin 의 증명 키를 두고 데모를 다시 띄우세요.'), v);
      assert.ok(!v.includes('결과를 보세요'), `볼 브라우저 결과가 없는데 보라고 한다: ${v}`);
      assert.deepEqual(await unlockedAfterFail(), { zk: true, idp: true, server: true, close: true, pick: true }, '막힌 곳이 있다');
      await shot('zk_server_unavailable_chosen'); await shot('zk_server_unavailable_chosen_narrow', { narrow: true });
      await page.click('#zkloginCloseBtn'); assert.equal(await cardState(), 'hidden');
    } finally { await page.unroute(PROVE_URL(), prover503); }
    await needMemory(10, '증명 서버(자식 약 8GB)');
    svcGoogle.setNextSub('zk-user-1');
    let sawRunning = false, sawProgress = '';
    const trip = await zkLoginTrip({ onWorking: async () => {
      // 둘째 차례 m-8: 진행 줄을 정확한 글자로 — 카드가 끝나서 빠져나가지 않는다(증명 서버의 증명이 수십 초)
      await page.waitForFunction(() => document.querySelector('#zkloginVerdict .summary')?.textContent === 'Google 에서 돌아왔습니다 → 증명 서버에 맡겼습니다', null, { timeout: 60_000 });
      sawProgress = await page.$eval('#zkloginVerdict .summary', (p) => p.textContent);
      sawRunning = (await page.evaluate(() => sessionStorage.getItem('rp.zkloginRunning'))) !== null;
    } });
    assert.equal(sawProgress, 'Google 에서 돌아왔습니다 → 증명 서버에 맡겼습니다');
    await page.waitForFunction(() => !document.getElementById('zkloginServerVerdict').classList.contains('pending') && /보냈습니다/.test(document.getElementById('zkloginServerVerdict').textContent), null, { timeout: 60_000 });
    assert.equal(await cardState(), 'done', await flat('#zkloginCard'));
    assert.equal(sawRunning, false, '증명 서버를 골랐는데 브라우저 증명 중 표시가 섰다');
    assert.ok(!trip.some((x) => x.method === 'GET' && x.url.includes('/zk/zklogin_like')), `브라우저가 증명 자료를 받았다: ${j(trip.filter((x) => x.url.includes('/zk/')).map((x) => `${x.method} ${x.url.slice(0, 80)}`))}`);
    assert.equal(trip.filter((x) => x.url === `${wallet.base}/zklogin/prove` && x.method === 'POST').length, 1);
    assert.equal((await text('#zkAddr')).trim(), addr1, '같은 브라우저·같은 Google 계정인데 zk_addr 가 다르다');
    const vals = await page.$$eval('#zkTimes dd', (ds) => ds.map((d) => d.textContent.trim()));
    assert.equal(vals[0], '— (받지 않았습니다)', j(vals)); assert.equal(vals[2], '— (증명 서버가 만들었습니다)', j(vals));
    const cmp = await page.$$eval('#zkCompare p', (ps) => ps.map((p) => p.textContent));
    assert.equal(cmp[1], '이 zkLogin 증명은 고른 대로 증명 서버(같은 snarkjs, zkIdP 서버와 같은 기계의 Node)가 만들었습니다 — 브라우저에서 잰 zkIdP 증명 시간과 같은 조건이 아닙니다.', j(cmp));
    assert.ok(!(await flat('#zkloginCard')).includes('같은 브라우저로 잰 값'));
    // 둘째 차례 m-4: 고른 길의 결과 — "서비스가 이 증명을 확인했습니다"("도" 없이), zk_addr 는 카드 맨 위에만(두 번 보이지 않는다)
    assert.match(await page.$eval('#zkloginServerVerdict .summary', (p) => p.textContent), SERVER_ONLY_RE);
    assert.equal((await flat('#zkloginCard')).split(addr1).length - 1, 1, 'zk_addr 가 카드에 두 번 보인다');
    assert.deepEqual(await page.$$eval('#zkloginActions button', (bs) => bs.filter((b) => b.checkVisibility()).map((b) => b.textContent.trim())), ['닫기'], '증명 서버가 채운 카드에 "증명 서버로 만들기" 가 있다');   // 셋째 차례 M3
    await shot('zk_card_server_chosen'); await shot('zk_card_server_chosen_narrow', { narrow: true });
    // 다음 단계는 기본(브라우저)으로
    await openChooser(); await page.click('#zkloginServerPick'); await page.keyboard.press('Escape');
    assert.equal(await page.evaluate(() => localStorage.getItem('rp.zkloginProver')), null);
    await page.click('#zkloginCloseBtn');
  });

  // ─── 2026-12-11 셋째 차례(셀프 피드백 2): 상태와 길마다 참인 버튼·문장 ───
  const visibleActions = () => page.$$eval('#zkloginActions button', (bs) => bs.filter((b) => b.checkVisibility()).map((b) => b.textContent.trim()));
  /** ② 의 증명을 돌려주되 공개 값 하나를 바꾼 가짜 브라우저 증명 — 서비스가 거절하는 장면을 증명 없이 만든다(시간·크기 0) */
  const fakeHookWith = (mutate) => {
    const base = JSON.parse(measured.verifyBody), fake = { ...base, publicSignals: mutate([...base.publicSignals]), timings: { downloadMs: 0, witnessMs: 0, proveMs: 0 }, bytes: { wasm: 0, zkey: 0 }, threads: null };
    return `\n;(() => { const Z = window.ZkLogin; window.ZkLogin = Object.assign({}, Z, { proveInBrowser: async () => { window.__zkBrowserProveCalls = (window.__zkBrowserProveCalls || 0) + 1; return (${JSON.stringify(fake)}); } }); })();\n`;
  };
  await t('⑰ H1 서비스가 거절(증명의 서명 키 칸이 모르는 키 → zklogin_wrong_key) → 제목 "zkLogin 비교 시연"·머리말 "zkLogin 비교를 끝내지 못했습니다", 할 일은 처음부터, 버튼은 "닫기" 뿐', async () => {
    assert.ok(measured.verifyBody, '② 의 증명이 없다');
    await routeBundle(fakeHookWith((ps) => { ps[6] = '12345'; return ps; }));
    try {
      await openRp();
      svcGoogle.setNextSub('zk-user-1');
      const trip = await zkLoginTrip({ timeout: 60_000 });
      assert.equal(await cardState(), 'failed', await flat('#zkloginCard'));
      assert.equal(trip.filter((x) => x.url === `${rp.base}/api/rp/zklogin/verify`).length, 1, '서비스 확인이 한 번이 아니다');
      assert.equal((await text('#zkloginTitle')).trim(), 'zkLogin 비교 시연');
      assert.equal((await text('#zkloginVerdict strong')).trim(), 'zkLogin 비교를 끝내지 못했습니다');
      const v = await flat('#zkloginVerdict');
      assert.ok(v.includes('Google 의 지금 공개키로 서명된 토큰이 아닙니다'), v);
      assert.ok(v.includes('서비스 화면의 코드와 서비스 서버의 코드가 서로 다른 판일 수도 있습니다(SYNC=1 로 다시 반영).'), v);   // M2
      assert.ok(v.includes('"로그인" → "zkLogin 으로 로그인" 을 다시 눌러 새 토큰으로 증명을 만드세요.'), v);
      assert.deepEqual(await visibleActions(), ['닫기'], '다시 해도 같은 사유로 끝나는데 다른 버튼이 있다');
      await shot('zk_service_rejected'); await shot('zk_service_rejected_narrow', { narrow: true });
      await page.click('#zkloginCloseBtn'); assert.equal(await cardState(), 'hidden');
    } finally { await page.unroute('**/common/dist/zklogin.js'); }
  });

  await t('⑰b H1 증명 서버를 고른 길에서 증명 서버가 증명 앞에서 거절(zklogin_token_expired) → 할 일은 처음부터, 버튼은 "닫기" 뿐', async () => {
    const expired = (r) => {
      const cors = { 'Access-Control-Allow-Origin': new URL(rp.base).origin, 'Access-Control-Allow-Methods': 'POST', 'Access-Control-Allow-Headers': 'content-type' };
      if (r.request().method() === 'OPTIONS') return r.fulfill({ status: 204, headers: cors, body: '' });
      if (r.request().method() !== 'POST') return r.fallback();
      return r.fulfill({ status: 400, headers: { ...cors, 'Content-Type': 'application/json' }, body: '{"reason":"zklogin_token_expired"}' });
    };
    await openRp(); await openChooser(); await page.click('#zkloginServerPick'); await page.keyboard.press('Escape');
    await page.route(PROVE_URL(), expired);
    try {
      svcGoogle.setNextSub('zk-user-1');
      await zkLoginTrip({ timeout: 60_000 });
      assert.equal(await cardState(), 'failed', await flat('#zkloginCard'));
      const v = await flat('#zkloginVerdict');
      assert.ok(v.includes('Google 토큰의 유효 시간이 지났습니다') && v.includes('"로그인" → "zkLogin 으로 로그인" 을 다시 눌러 새 토큰을 받으세요.'), v);
      assert.deepEqual(await visibleActions(), ['닫기']);
      await shot('zk_server_rejected_chosen');
      await page.click('#zkloginCloseBtn');
    } finally {
      await page.unroute(PROVE_URL(), expired);
      await openChooser(); await page.click('#zkloginServerPick'); await page.keyboard.press('Escape');
      assert.equal(await page.evaluate(() => localStorage.getItem('rp.zkloginProver')), null);
    }
  });

  await t('⑱ M1 서비스 확인에 닿지 못함 → "서비스 확인 다시"(증명 서버 버튼 없음) → 같은 증명을 다시 보내 원래 브라우저 결과로 카드 · M4 언어를 바꾸면 카드 본문도(잰 값 그대로, 다시 돌리지 않는다)', async () => {
    assert.ok(measured.verifyBody, '② 의 증명이 없다');
    await routeBundle(fakeBrowserProveHook());
    const VERIFY = `${rp.base}/api/rp/zklogin/verify`;
    const cut = (r) => r.abort('connectionrefused');
    try {
      await openRp();
      await page.route(VERIFY, cut);
      svcGoogle.setNextSub('zk-user-1');
      const n0 = reqs.length;
      try {
        await zkLoginTrip({ timeout: 60_000 });
        assert.equal(await cardState(), 'failed', await flat('#zkloginCard'));
        const v = await flat('#zkloginVerdict');
        assert.ok(v.includes('서비스 서버에 닿지 못했습니다'), v);
        assert.deepEqual(await visibleActions(), ['서비스 확인 다시', '닫기'], '이미 만든 증명을 다시 확인하는 버튼 하나와 닫기');
        // 확인 I-3: 그 버튼이 보이는 카드의 할 일은 그 버튼을 가리킨다 — "로그인 → zkLogin 다시"(617MB 받기와 증명을 되풀이)가 아니다
        assert.ok(v.includes('"서비스 확인 다시" 를 누르세요 — 이미 만든 증명을 다시 보냅니다(새로 만들지 않습니다).'), v); assert.equal(v.includes('"zkLogin 으로 로그인" 을 다시 누르세요'), false, v);
        await shot('zk_verify_again'); await shot('zk_verify_again_narrow', { narrow: true });
      } finally { await page.unroute(VERIFY, cut); }
      await page.click('#zkloginVerifyAgainBtn');
      await page.waitForFunction(() => document.getElementById('zkloginCard').dataset.state === 'done', null, { timeout: 30_000 });
      const after = reqs.slice(n0), vers = after.filter((x) => x.url === VERIFY && x.method === 'POST');
      assert.equal(vers.length, 2, `서비스 확인 ${vers.length}번`); assert.equal(vers[1].body, vers[0].body, '다시 보낸 몸이 처음 것과 다르다');
      assert.deepEqual(Object.keys(JSON.parse(vers[1].body)).sort(), ['proof', 'publicSignals']);
      assert.equal(await page.evaluate(() => window.__zkBrowserProveCalls ?? 0), 1, '증명을 새로 만들었다');
      assert.equal(after.filter((x) => x.url === PROVE_URL()).length, 0, '증명 서버로 갔다');
      assert.equal((await text('#zkAddr')).trim(), addr1);
      assert.deepEqual((await lastResult()).timings, { downloadMs: 0, witnessMs: 0, proveMs: 0 }, '카드가 원래 브라우저 결과가 아니다');
      await assertNoZeroCells();
      assert.deepEqual(await visibleActions(), ['증명 서버로 만들기', '닫기']);
      // M4: 언어 전환 — 제목·판정뿐 아니라 본문(Google 이 본 것·표·비교 문단·자세히·복사 버튼 이름)도. 요청은 더 없다
      const before = await page.$eval('#zkloginCard', (c) => c.dataset.result), n1 = reqs.length;
      try {
        await page.evaluate(() => window.Demo.setLang('en'));
        const en = await page.evaluate(() => ({ title: document.getElementById('zkloginTitle').textContent.trim(), seen: document.getElementById('zkSeen').textContent, dt: [...document.querySelectorAll('#zkTimes dt')].map((d) => d.textContent.trim()),
          cmp: document.querySelector('#zkCompare p')?.textContent ?? '', summary: document.querySelector('#zkDetails summary')?.textContent ?? '', copy: document.querySelector('#zkloginResult .copy-btn')?.getAttribute('aria-label') }));
        assert.equal(en.title, 'zkLogin proof verified (comparison demo)', j(en));
        assert.ok(en.seen.startsWith('Google knows who (sub) signs in at '), j(en));
        assert.deepEqual(en.dt, ['Downloading proving files', 'Preparing the input', 'Making the proof', 'zkIdP sign-in proof (this service, this browser)', 'Service verification']);
        assert.ok(en.cmp.startsWith('Why the zkIdP proof is small'), j(en)); assert.equal(en.summary, 'Details — conditions of this comparison'); assert.equal(en.copy, 'Copy zk_addr');
        assert.equal(await page.$eval('#zkloginCard', (c) => c.dataset.result), before, '잰 값이 바뀌었다');
        await shot('zk_card_en');
      } finally { await page.evaluate(() => window.Demo.setLang('ko')); }
      assert.ok((await text('#zkSeen')).startsWith('Google 은 누가(sub) 이 로그인을 '));
      assert.ok(!reqs.slice(n1).some((x) => x.url.includes('/zklogin/') || x.url.includes('/zk/')), '언어 전환이 무언가를 다시 돌렸다');
      await page.click('#zkloginCloseBtn');
    } finally { await page.unroute('**/common/dist/zklogin.js'); }
  });

  await t('⑲ H3 이 탭에서 시작하지 않은 귀환(대기 표시가 둘 다 없음) → zkLogin 카드의 한 줄, 숨은 Google 버튼을 가리키지 않는다, 조각을 지운다, 저장한 zkIdP 세션의 복원은 그대로 돈다', async () => {
    await openRp();
    await page.evaluate(() => { sessionStorage.removeItem('rp.zkloginPending'); sessionStorage.removeItem('rp.googlePending'); localStorage.setItem('mode3.rp.session', JSON.stringify({ r_s: 'foreign-return-test', kind: null })); });
    const n0 = reqs.length;
    await page.goto('about:blank'); await page.goto(`${rp.base}/#google_back=1&state=Zm9yZWlnbg.0123abcd&id_token=x.y.z`);
    await page.waitForFunction(() => document.getElementById('zkloginCard').dataset.state === 'failed', null, { timeout: 20_000 });
    assert.equal(await page.$eval('#zkloginVerdict .summary', (p) => p.textContent), 'zkLogin 로그인을 이어받지 못했습니다 — "로그인" → "zkLogin 으로 로그인" 을 다시 누르세요.');
    assert.equal(await page.$$eval('#zkloginVerdict p', (ps) => ps.length), 1);
    assert.deepEqual(await visibleActions(), ['닫기']);
    assert.equal(await page.evaluate(() => location.hash), '', '조각(토큰)이 주소에 남았다');
    const main = await flat('#verdict');
    assert.ok(!main.includes('Google 로그인 요청을 찾지 못했습니다') && !main.includes('Google 계정으로 로그인'), `숨은 Google 버튼을 가리킨다: ${main}`);
    // 복원(restoreSession)이 돌았다: 서버의 세션 목록을 읽는다(그전에는 이 길에서 복원을 건너뛰었다). 2026-12-20(요구 반영 점검 3차 판정 S10): 서버에 없는 세션이어도
    // 데모 초기화(arid 가 바뀜)가 아니면 저장값을 지우지 않고 로그인된 화면으로 연다 — 그래서 목록을 읽었는지만 보고, 뒤 사례를 위해 이 시험이 넣은 저장값은 여기서 지운다
    await page.waitForFunction((u) => performance.getEntriesByType('resource').some((e) => e.name === u), `${rp.base}/api/mode3/sessions`, { timeout: 10_000 }).catch(() => {});
    assert.ok(reqs.slice(n0).some((x) => x.url === `${rp.base}/api/mode3/sessions`), '세션 복원이 서버의 세션 목록을 읽지 않았다');
    await page.evaluate(() => localStorage.removeItem('mode3.rp.session'));
    assert.ok(!reqs.slice(n0).some((x) => x.url.includes('/api/rp/google') || x.url.includes('/zklogin/')), '이 귀환이 무언가를 보냈다');
    await shot('zk_foreign_return'); await shot('zk_foreign_return_narrow', { narrow: true });
    await page.click('#zkloginCloseBtn');
  });

  await t('⑳ M8 서비스 정보(rp_info)를 받지 못한 채 연 선택 창 → zkLogin 은 잠기고 "서비스 정보를 받지 못했습니다 — 새로 고친 뒤 다시 누르세요."', async () => {
    await openRp();
    await page.route('**/api/mode3/rp_info', (r) => r.abort('connectionrefused'));
    try {
      await page.evaluate(() => { info = null; });   // 이 페이지의 전역 상태 — 서비스 정보를 받지 못한 장면(다시 받으려 해도 위 경로가 끊는다)
      await openChooser();
      // 2026-12-18(버튼은 늘 활성): 서비스 정보를 받지 못했어도 버튼은 잠기지 않는다 — 누르면 선택 창에 같은 까닭(이 장면에서는 버튼이 숨지만 숨기 전의 규칙도 같다)
      const st = await page.evaluate(() => ({ zk: document.getElementById('zkloginBtn').disabled, off: document.getElementById('zkloginOff').checkVisibility() ? document.getElementById('zkloginOff').textContent.trim() : '', desc: document.getElementById('zkloginDesc').checkVisibility() }));
      assert.deepEqual(st, { zk: false, off: '서비스 정보를 받지 못했습니다 — 새로 고친 뒤 다시 누르세요.', desc: false }, j(st));
      await shot('zk_chooser_no_info'); await shot('zk_chooser_no_info_narrow', { narrow: true });
      await page.keyboard.press('Escape');
    } finally { await page.unroute('**/api/mode3/rp_info'); }
  });

  // 셀프 피드백 H1: 두 서비스가 Google 클라이언트 ID 하나를 함께 쓰면(MODE3_RP_ZKLOGIN_SHARED_ID=1) "Google 이 본 것" 의 첫 문장이 바뀐다.
  // 증명은 다시 만들지 않는다 — 테스트만 번들 끝에 한 줄을 붙여 ② 가 서비스에 낸 증명(같은 서비스 ID·만료 안)을 돌려준다(서비스는 증명과 공개 값만 본다)
  await t('⑯ 공유 ID 서비스 → 첫 문장 "Google 은 누가(sub) 이 로그인을 클라이언트 ID … 로 하는지 압니다 — 이 데모에서는 두 서비스가 그 ID 를 함께 써서 aud 만으로는 둘이 같아 보입니다…", "가르지 못합니다" 는 없다', async () => {
    assert.ok(measured.verifyBody, '② 의 증명이 없다');
    await stack.restartRp({ MODE3_RP_ZKLOGIN_SHARED_ID: '1' });
    const body = JSON.parse(measured.verifyBody);
    const fake = { ...body, timings: { downloadMs: 0, witnessMs: 0, proveMs: 0 }, bytes: { wasm: 0, zkey: 0 }, threads: null };
    const HOOK = `\n;(() => { const Z = window.ZkLogin; window.ZkLogin = Object.assign({}, Z, { proveInBrowser: async () => (${JSON.stringify(fake)}) }); })();\n`;
    await page.route('**/common/dist/zklogin.js', async (r) => { const res = await r.fetch(); await r.fulfill({ status: res.status(), contentType: 'application/javascript; charset=utf-8', body: (await res.text()) + HOOK }); });
    try {
      await openRp();
      assert.equal((await rp.get('/api/mode3/rp_info')).body.zklogin.sharedClientId, true);
      svcGoogle.setNextSub('zk-user-1');
      await zkLoginTrip({ timeout: 60_000 });
      assert.equal(await cardState(), 'done', await flat('#zkloginCard'));
      assert.equal((await text('#zkSeen')).trim(), `Google 은 누가(sub) 이 로그인을 클라이언트 ID ${SVC_ID.slice(0, 8)}… 로 하는지 압니다 — 이 데모에서는 두 서비스가 그 ID 를 함께 써서 aud 만으로는 둘이 같아 보입니다(실제 배포에서는 서비스마다 ID 가 다릅니다).`);
      const card = await flat('#zkloginCard');
      assert.ok(!card.includes('가르지 못합니다'), card); assert.ok(!card.includes(SVC_ID), '클라이언트 ID 전체가 보인다');
      assert.ok((await text('#zkDetails')).includes('그래서 이 데모의 Google 은 aud 말고 state 로도 서비스를 봅니다.'));
      await assertNoZeroCells();   // 둘째 차례 m-11: 가짜 증명(시간·크기 0)의 칸은 "—" — 이 캡처는 시연용이 아니다(시연 문서)
      await shot('zk_card_shared'); await shot('zk_card_shared_narrow', { narrow: true });
      await page.click('#zkloginCloseBtn');
    } finally { await page.unroute('**/common/dist/zklogin.js'); }
  });

  await t('⑨ zkLogin 이 꺼진 서비스(Google 클라이언트 ID 없음) → 선택 창의 zkLogin 버튼이 잠기고 이유 한 줄, zkIdP 버튼은 그대로', async () => {
    await stack.restartRp({ MODE3_RP_GOOGLE_CLIENT_ID: '' });
    await openRp(); await openChooser();
    const st = await page.evaluate(() => ({ zk: document.getElementById('zkloginBtn').disabled, idp: document.getElementById('idpLoginBtn').disabled, off: document.getElementById('zkloginOff').checkVisibility() ? document.getElementById('zkloginOff').textContent.trim() : '' }));
    // 2026-12-18(버튼은 늘 활성): 꺼진 무거운 zkLogin 버튼도 잠기지 않는다 — 누르면 선택 창에 이유 줄과 같은 까닭
    assert.equal(st.zk, false); assert.equal(st.idp, false);
    await page.click('#zkloginBtn'); await page.waitForFunction(() => document.getElementById('loginModalNote').checkVisibility() && document.getElementById('loginModalNote').textContent.includes('Google 클라이언트 ID'), null, { timeout: 5_000 });
    assert.equal(await page.$eval('#zkloginServerPickRow', (r) => r.checkVisibility()), false, '꺼진 서비스에 증명 서버 고르기가 보인다');
    assert.ok(st.off.includes('Google 클라이언트 ID'), j(st));
    await shot('zk_disabled'); await shot('zk_disabled_narrow', { narrow: true });
    // 둘째 차례 m-6: 이 서비스에는 "증명 서버로 다시 하기" 가 없다 — 끝나지 않은 증명 안내도 그 버튼을 가리키지 않는다
    await page.keyboard.press('Escape');
    await page.evaluate(() => sessionStorage.setItem('rp.zkloginRunning', String(Date.now() - 60_000)));
    await page.reload(); await page.waitForFunction(() => document.documentElement.dataset.rpWrapper === '1' && !document.getElementById('loginBtn').hidden, null, { timeout: 20_000 });
    await page.waitForFunction(() => document.getElementById('zkloginCard').dataset.state === 'failed', null, { timeout: 10_000 });
    await page.waitForTimeout(1000);   // rp_info 를 받은 뒤 다시 그린 글자를 본다
    assert.equal(await page.$eval('#zkloginVerdict .summary', (p) => p.textContent), '지난 zkLogin 증명이 끝나지 않았습니다 — 탭이 닫혔거나 메모리가 모자랐을 수 있습니다(약 5GB 필요).');
    const btns = await page.$$eval('#zkloginActions button', (bs) => bs.filter((b) => b.checkVisibility()).map((b) => b.textContent.trim()));
    assert.deepEqual(btns, ['닫기'], j(btns));
    await shot('zk_interrupted_nobutton'); await shot('zk_interrupted_nobutton_narrow', { narrow: true });
  });
  await ctx.close();
  // 잰 값 — run_tests.sh 는 통과한 파일의 출력을 보이지 않으므로 캡처를 남길 때는 같은 폴더에 적어 둔다(토큰·ID·salt 는 들어 있지 않다)
  delete measured.verifyBody;
  if (SHOT_DIR) fs.writeFileSync(path.join(SHOT_DIR, 'measured.json'), JSON.stringify({ measured, notes: NOTES }, null, 2));
} finally {
  await cleanup();
}
if (NOTES.length) console.log(`\n측정·관찰:\n  ${NOTES.join('\n  ')}`);
console.log(failed ? `\n${failed} 실패` : '\n모두 통과');
process.exit(failed ? 1 : 0);
