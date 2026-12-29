// zkWrapper 의 서비스 로그인(스펙 2026-11-20-mode3-zkwrapper §2.2, 계획 Task 4) — 승인 창이 zkIdP 인증 창 대신 Google 을 다녀온다:
//   · 패스키도 계정도 없는 브라우저: 서비스의 "zk 로그인" → Google(대역 발급자) → 중계 화면 → 지갑 창 → 패스키 만들기 한 번 → 로그인 성공(발급 서버에 그 Google 계정이 생긴다)
//   · 두 번째부터: Google 계정 선택 한 번 + 패스키 한 번
//   · 다른 서비스(zkTWO)는 다른 PPID·조건 증명
// 정적 서버(MODE3_WALLET_SECRETS=passkey-web, MODE3_WRAPPER=1) + 격리 발급 서버(CIA_WRAPPER, Google 대역)·RP 둘 + 결정적 WebAuthn 스텁. hardhat :8545, build/mode3, Chrome 필요(browser 그룹).
//   node tests/test_mode3_user_wrapper_browser.mjs   (MODE3_BROWSER_DEBUG=1 이면 콘솔 출력)
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, createHmac } from 'node:crypto';
import { chromium } from '@playwright/test';
import { startIsolatedMode3Stack, RP_ADMIN_SECRET } from './helpers/isolated_mode3_stack.mjs';
import { buildWebAuthnStub } from './helpers/webauthn_stub.js';
import { uidOf } from '../lib/mode3_oidc_nonce.js';
import { attrCommit } from '../lib/mode3_attr_commit.js';
import { ethers } from 'ethers';
import { createConsoleHelpers } from '../lib/mode3_console.mjs';
import { PUB_INDEX, TX_PUB_INDEX, walletInterface, decodeExecuteCalldata } from '../lib/mode3_onchain.js';
import { zklSub, zklSalt, zklPpid } from '../lib/mode3_zkl.js';

const DEBUG = process.env.MODE3_BROWSER_DEBUG === '1';
const j = (o) => JSON.stringify(o, (k, v) => (typeof v === 'bigint' ? v.toString() : v));
let failed = 0;
// MODE3_CASES(정규식): 이름이 맞는 사례만 돈다 — 사례를 고치는 동안 15분짜리 전체를 돌리지 않으려고(2026-12-11). 앞 사례의 상태(브라우저 A 의 로그인 등)에 기대는 사례는 혼자 돌지 않는다
const ONLY = process.env.MODE3_CASES ? new RegExp(process.env.MODE3_CASES) : null;
async function t(name, fn) { if (ONLY && !ONLY.test(name)) return; try { await fn(); console.log(`ok   ${name}`); } catch (e) { failed++; console.error(`FAIL ${name}\n     ${e.stack ?? e.message}`); } }
async function launchBrowser() {
  const tried = [];
  for (const opts of [{ channel: 'chrome' }, {}]) { try { return await chromium.launch(opts); } catch (e) { tried.push(`${j(opts)}: ${e.message.split('\n')[0]}`); } }
  throw new Error(`BLOCKED: 브라우저를 띄우지 못했다.\n  ${tried.join('\n  ')}`);
}
/** 스텁 패스키의 salt — 페이지와 같은 식(PRF 입력 zkd-s_u-v1, 도메인 zkd-passkey-s_u-v1). */
function stubSalt(secretHex) {
  const salt = createHash('sha256').update(Buffer.concat([Buffer.from('WebAuthn PRF\0'), Buffer.from('zkd-s_u-v1')])).digest();
  const prf = createHmac('sha256', Buffer.from(secretHex, 'hex')).update(salt).digest();
  return (BigInt('0x' + createHash('sha256').update(Buffer.concat([Buffer.from('zkd-passkey-s_u-v1'), prf])).digest('hex')) >> 6n).toString();
}
execFileSync('node', ['scripts/build_user_app.mjs'], { stdio: 'inherit' });
// 속성 도구 번들(mode3/attr/dist — git 이 무시하는 빌드 산출물) — "속성 도구" 사례의 attr.html 이 /attr/dist/attr.js 로 기록을 읽는다(없으면 기록이 있어도 숨긴다).
// 새 체크아웃에는 없어서 그 사례만 실패했다(2026-12-07) — 다른 브라우저 테스트처럼 여기서 만든다.
execFileSync('node', ['scripts/build_attr_tool.mjs'], { stdio: 'inherit' });
const browser = await launchBrowser();
// 지갑 자리와 발급 서버가 한 서버(mode3_zkwrapper.js)다 — 기본. MODE3_TEST_SPLIT=1 이면 Task 4 의 배치(지갑 정적 서버 + 따로 뜬 발급 서버)로 같은 사례를 돈다.
const SPLIT = process.env.MODE3_TEST_SPLIT === '1';
const KIND = 'zkwrapper';   // 서비스가 아는 지갑 종류 — 데모 스크립트처럼 래퍼 방식이면 배치와 관계없이 zkwrapper(서비스 페이지가 지갑 서버를 부르지 않는다)
const EXPLORER = 'http://explorer.test';   // 2026-12-07: 탐색기 주소(가짜 — 링크의 href 만 본다). 세션 끝내기 결과·증명 기록의 거래 링크가 이 주소로 간다(2026-12-10: 서비스 화면의 거절된 거래 링크도 — 서비스에도 준다)
const stack = await startIsolatedMode3Stack({ userMode: SPLIT ? 'web' : 'zkwrapper', walletHost: 'localhost', wrapper: true, autoRelay: true,
  walletEnv: { MODE3_WALLET_SECRETS: 'passkey-web', MODE3_WRAPPER: '1', MODE3_WRAPPER_CLIENT_ID: 'mode3-test-client' }, rpEnv: { MODE3_WALLET_KIND: KIND, MODE3_EXPLORER_URL: EXPLORER, MODE3_ROOT_WINDOW: '0' },
  ciaEnv: { MODE3_WALLET_KIND: 'passkey-web', MODE3_OIDC_REDIRECT_URI: '{walletOrigin}/google-relay', MODE3_EXPLORER_URL: EXPLORER },
  extraRps: [{ name: 'zkTWO', env: { MODE3_WALLET_KIND: KIND, MODE3_EXPLORER_URL: EXPLORER, MODE3_ALLOWED_COUNTRIES: 'KR,JP', MODE3_REQUIRE_DISCLOSURE: '1', MODE3_ROOT_WINDOW: '0' } }] });
// MODE3_ROOT_WINDOW 0(2026-12-11): 라이브 래퍼 데모(demo_split_start.sh 의 ROOT_WINDOW 기본 0)와 같게 — 등록부가 바뀌면 그전 root 의 증명은 바로 StaleRegistryRoot 다.
// 그래야 속성 저장 직후의 옛 세션 거래가 체인에서 거절된다(창이 20이면 지갑이 20블록 동안 지금처럼 revoked 로 끝낸다 — Task 2 의 가드)
const { cia, wallet, rp } = stack;
const rp2 = stack.rps[1], google = stack.oidc;
const SECRET_A = 'a7'.repeat(32), SALT_A = stubSalt(SECRET_A);
const text = (page, sel) => page.$eval(sel, (el) => el.textContent ?? '');
const shot = async (page, name) => { if (process.env.MODE3_SHOT_DIR) await page.screenshot({ path: `${process.env.MODE3_SHOT_DIR}/${name}.png`, fullPage: true }); };   // 눈으로 볼 때만
async function waitText(page, sel, needle, timeout = 30_000) {
  try { await page.waitForFunction(([s, n]) => (document.querySelector(s)?.textContent ?? '').includes(n), [sel, needle], { timeout }); }
  catch { throw new Error(`${sel} 에 "${needle}" 가 나오지 않았다 (${timeout}ms). 지금: ${j(await text(page, sel).catch(() => '?'))}`); }
}
const idbDump = (page) => page.evaluate(async () => { const open = indexedDB.open('mode3-user', 1); open.onupgradeneeded = () => { if (!open.result.objectStoreNames.contains('kv')) open.result.createObjectStore('kv'); }; const db = await new Promise((r, x) => { open.onsuccess = () => r(open.result); open.onerror = () => x(open.error); }); const st = db.transaction('kv', 'readonly').objectStore('kv'); const keys = await new Promise((r) => { const q = st.getAllKeys(); q.onsuccess = () => r(q.result); }); const out = {}; for (const k of keys) out[k] = await new Promise((r) => { const q = st.get(k); q.onsuccess = () => r(q.result); }); db.close(); return JSON.parse(JSON.stringify(out, (k, v) => (v instanceof CryptoKey ? '[CryptoKey]' : v))); });
const accounts = async () => (await cia.adminGet('/cia/accounts')).body.accounts.filter((x) => typeof x.id === 'string' && x.id.includes('@'));
// 창이 거친 주소 — 대역 발급자는 인가 요청에 곧바로 302 를 준다(화면이 없다). 문서 이동 요청도 함께 적는다.
const trackNav = (popup) => {
  const visited = [popup.url()];
  popup.on('request', (r) => { try { if (r.isNavigationRequest() && r.frame() === popup.mainFrame()) visited.push(r.url()); } catch { /* 닫힌 창 */ } });
  popup.on('framenavigated', (f) => { if (f === popup.mainFrame()) visited.push(f.url()); });
  return visited;
};
const went = (visited, base) => visited.some((u) => u.startsWith(base));
async function newBrowserWith(secretHex, extraSecrets = []) {
  const hits = { create: 0, get: 0 };
  const ctx = await browser.newContext();
  // 데모 리셋 표시는 고정값을 준다 — 작업 트리의 reset.json 은 라이브 데모와 같은 파일이라, 테스트 도중 데모를 다시 띄우면 속성 기록이 비워져 실패했다(2026-11-25)
  await ctx.route('**/attr/dist/reset.json', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: '{"epoch":"test-epoch","walletKind":"zkwrapper"}' }));
  await ctx.exposeFunction('__webauthnHit', (k) => { hits[k] = (hits[k] ?? 0) + 1; });
  await ctx.addInitScript({ content: buildWebAuthnStub({ secretHex, extraSecrets }) });
  const dialogs = [];   // 확인 창 문구(2026-11-23: 세션 끝내기 확인 창이 서비스 이름을 말하는지 본다)
  const box = { dismissNext: 0 };   // 다음 확인 창 n 개는 취소한다(2026-12-24 지시문 3 H4 — 끝낸 세션의 끝내기 확인 창을 취소하면 아무것도 보내지 않는다)
  ctx.on('dialog', (d) => { dialogs.push(d.message()); if (box.dismissNext > 0) { box.dismissNext--; d.dismiss(); } else d.accept(); });
  // 이 브라우저에서 나간 모든 요청 — 어느 페이지가(pageOrigin) 어디로(url) 무엇을(body·referer·origin) 보냈는지. Task 5 의 "서버가 무엇을 보는가" 사례가 본다.
  const reqs = [];
  ctx.on('request', (r) => { try { let from = null; try { from = new URL(r.frame().url()).origin; } catch { from = null; } reqs.push({ url: r.url(), method: r.method(), body: r.postData() ?? '', referer: r.headers().referer ?? '', origin: r.headers().origin ?? '', from, nav: r.isNavigationRequest() }); } catch { /* 닫힌 창 */ } });
  ctx.on('page', (p) => { if (DEBUG) { p.on('console', (m) => console.log(`    [${new URL(p.url()).port}] ${m.type()}: ${m.text()}`)); p.on('pageerror', (e) => console.log(`    [page error] ${e.message}`)); } });
  return Object.assign(box, { ctx, hits, reqs, dialogs });
}
/** 쪽이 이동하는 동안(Google 을 다녀온다)에도 조건이 참이 될 때까지 본다 — 이동 중의 평가 실패는 다시 본다. */
async function until(page, fn, ms = 30_000, what = '조건') {
  const t0 = Date.now();
  for (;;) { try { if (await page.evaluate(fn)) return; } catch { /* 이동 중 */ } if (Date.now() - t0 > ms) throw new Error(`${what} 을 기다리다 시간이 지났다(${ms}ms) — ${page.url()}`); await new Promise((r) => setTimeout(r, 200)); }
}
/** /user 잠금 카드의 패스키 연결(2026-12-21 사용자 결정 ① — 만들지 고를지 묻지 않는다): as()(다음 Google 로그인의 대역 설정) → 버튼 하나 → Google → zkIdP 에 계정이 있으면 고르기 창,
 *  없으면 만드는 창이 곧바로 뜬다(T1 보완 — 승인 창과 같은 걸음, 더 누를 것이 없다). 열린 화면까지 기다린다. */
async function lockConnect(page, as) {
  await page.waitForSelector('#userNoPk', { state: 'visible', timeout: 15_000 });
  as(); await page.click('#lockPkBtn');
  await until(page, () => document.getElementById('sessionsCard')?.checkVisibility() === true, 60_000, '열림(누를 것 없이)');
}
const asNew = (sub) => () => { google.setNextSub(sub); google.setNextClaims({ email: `${sub}@example.com`, email_verified: true }); };
/** 서비스 페이지를 연다 — 이 브라우저가 그 서비스에 이미 로그인돼 있으면(쿠키 세션) 로그아웃해 로그인 버튼이 보이게 한다. */
async function openRp(ctx, svc) {
  const rpPage = await ctx.newPage(); await rpPage.goto(`${svc.base}/`);
  // 2026-12-18: 서비스가 끝난·만료된 세션을 잊지 않으므로 저장된 세션의 복원(restoreSession)이 로그인된 화면을 되살리는 일이 잦다 — 복원이 끝날 때까지 본다
  // (저장된 세션이 없고 "로그인" 이 보이거나, "로그아웃" 이 보인다). 그전에는 처음 보인 "로그인" 에서 멈춰, 곧 복원된 화면의 숨은 버튼을 눌렀다
  await rpPage.waitForFunction(() => { const a = document.getElementById('loginBtn'), b = document.getElementById('logoutBtn'); let saved = null; try { saved = localStorage.getItem('mode3.rp.session'); } catch { saved = null; } return (a && !a.hidden && !saved) || (b && b.offsetParent !== null); }, null, { timeout: 15_000 });
  if (await rpPage.$eval('#loginBtn', (b) => b.hidden)) { await rpPage.click('#logoutBtn'); await rpPage.waitForSelector('#loginBtn:not([hidden])'); }
  return rpPage;
}
/** 서비스의 zkIdP 로그인 시작 — "로그인" → 선택 창의 "zkIdP 로 로그인"(2026-12-10 스펙 zklogin-comparison-login §5: 선택 창이 zkIdP·zkLogin 두 갈래가 됐다.
 *  그전(2026-11-30~)에는 "로그인" 버튼이 곧바로 승인 창을 열었다). 이 파일의 로그인은 모두 이 함수로 누른다. */
async function clickLogin(page) {
  await page.click('#loginBtn'); await page.waitForSelector('#loginModal:not([hidden])', { timeout: 15_000 });
  await page.click('#idpLoginBtn');
}
/** 서비스 페이지에서 "로그인" → "zkIdP 로 로그인" 을 눌러 승인 창을 연다. */
async function startLogin(ctx, svc) {
  const rpPage = await openRp(ctx, svc);
  const [popup] = await Promise.all([ctx.waitForEvent('page'), clickLogin(rpPage)]);
  return { rpPage, popup, visited: trackNav(popup) };
}
const seenSessions = new Map();   // r_s → 세션 레코드(로그인마다 모은다 — 뒤의 "서버가 무엇을 보는가" 사례가 쓴다)
const noteSessions = (dump) => { for (const [k, v] of Object.entries(dump.sessions ?? {})) seenSessions.set(k, v); return dump; };
// 래퍼 방식의 화면에 남으면 안 되는 낱말(계획 Task 6) — 별도 IdP·인증 창·π_IdP·비밀번호가 없다.
// 2026-11-30(사용자 결정): 화면의 이름은 "zkIdP" 다 — 옛 이름 "zkWrapper" 가 어디에도 남지 않아야 한다. 다른 방식의 흔적(인증 창·π_IdP·비밀번호)은 그대로 금지
const BANNED = ['zkWrapper', '인증 창', 'π_IdP', '비밀번호'], BANNED_STAFF = ['zkWrapper', '인증 창', 'π_IdP'];
const visibleText = (page) => page.evaluate(() => document.body.innerText);
// 운영자·관리자 화면의 "비밀번호" 는 그 사람들 자신의 로그인(운영자 계정·관리자 시크릿)이라 남는다 — 그 두 화면은 나머지 셋만 본다(장부의 Task 6 Ruling).
const bannedIn = (txt, words = BANNED) => words.filter((w) => txt.includes(w)).map((w) => { const i = txt.indexOf(w); return `${w}: …${txt.slice(Math.max(0, i - 30), i + 30).replace(/\s+/g, ' ')}…`; });
// cacheTimeout -1(2026-12-15 미뤄 둔 Minor — zkl 최종 검토 m3): ethers 의 기본 250ms 캐시가 같은 잔액 읽기를 앞의 값으로 돌려주지 않게
const chainRead = new ethers.JsonRpcProvider('http://127.0.0.1:8545', undefined, { cacheTimeout: -1 });
/** 체인에서 그 거래를 그 블록의 상태로 다시 불러 되돌림 이름을 읽는다(화면 문장을 거치지 않고, 2026-12-15). 되돌려지지 않으면 null. */
const revertNameOf = async (hash) => {
  const tx = await chainRead.getTransaction(hash), rc = await chainRead.getTransactionReceipt(hash);
  try { await chainRead.call({ from: tx.from, to: tx.to, data: tx.data, blockTag: rc.blockNumber }); return null; }
  catch (e) { try { return walletInterface.parseError(e.data)?.name ?? null; } catch { return null; } }
};
/** 블록 b0 뒤에 실린 거래 가운데 그 주소(계정)로 간 것 — 체인에 아무것도 가지 않았는지 본다(2026-12-15). */
const txsTo = async (b0, addr) => {
  const out = [], b1 = await chainRead.getBlockNumber();
  for (let n = b0 + 1; n <= b1; n++) { const blk = await chainRead.getBlock(n, true); for (const tx of blk?.prefetchedTransactions ?? []) if (String(tx.to ?? '').toLowerCase() === String(addr).toLowerCase()) out.push(tx.hash); }
  return out;
};
const accountAddr = (factory, PPID) => new ethers.Contract(factory, ['function computeAddress(uint256) view returns (address)'], chainRead).computeAddress(BigInt(PPID));
const ppidOf = (dump, svcArid) => Object.values(dump.sessions ?? {}).filter((s) => String(s.arid) === String(svcArid)).map((s) => s.PPID);
// 출금 금액(2026-12-19 이상행동 점검 A#16 — 판정 P6): 0·빈 칸은 이제 bad_amount 라 승인 창이 열리지 않는다(그전 사례들은 0 ETH 를 보냈다). 작은 양수를 보낸다 —
// "보냈습니다" 를 보는 사례는 fundShown 으로 그 화면의 내 계정 주소에 ETH 를 넣어 둔다(hardhat_setBalance — 그러지 않으면 계정 안 송금이 실패한다)
const TX_AMT = '0.000001';
async function fundShown(page) {
  await page.waitForFunction(() => /^0x[0-9a-fA-F]{40}$/.test(document.getElementById('accountPPID')?.title ?? ''), null, { timeout: 15_000 });
  const addr = await page.$eval('#accountPPID', (e) => e.title);
  await chainRead.send('hardhat_setBalance', [addr, '0xde0b6b3a7640000']);
}
try {
  const info1 = (await rp.get('/api/mode3/rp_info')).body, info2 = (await rp2.get('/api/mode3/rp_info')).body;
  const A = await newBrowserWith(SECRET_A);
  /** 2026-11-24(사용자 요청): 세션 관리는 /user — 처음에는 잠겨 있고 패스키로 연다(이 탭에서 10분 동안 아무 동작이 없으면 다시 잠긴다). 이미 열려 있으면 패스키를 묻지 않는다. */
  const openUser = async (page, q = '') => {
    await page.goto(`${wallet.base}/user${q}`); await page.waitForSelector('#mainView:not([hidden])');
    // 화면이 잠김·열림을 정한 뒤에 본다(2026-11-28): 그 전에는 카드가 기본값으로 보여 "이미 열렸다" 고 잘못 보고 잠금 해제를 건너뛰었다 — 간헐 실패의 원인이었다
    await page.waitForFunction(() => ['locked', 'open'].includes(document.body.dataset.wrapView), null, { timeout: 15_000 });
    await page.waitForFunction(() => ['userLockCard', 'sessionsCard'].some((id) => document.getElementById(id)?.checkVisibility() === true), null, { timeout: 15_000 });
    if (await page.evaluate(() => document.getElementById('userLockCard')?.checkVisibility() === true)) await page.click('#userUnlockBtn');
    await page.waitForSelector('#sessionsCard', { state: 'visible', timeout: 15_000 });
    return page;
  };
  const UID_A = uidOf(google.provider, 'google-user-A');
  let ppid1 = null, popupBanned = null, ppid2 = null, acct2 = null;
  await t('설정: 지갑 서버가 래퍼 방식을 알린다(/user/config.wrapper), 발급 서버의 돌아올 주소는 지갑의 /google-relay', async () => {
    assert.equal((await wallet.get('/user/config')).body.wrapper, true);
    const k = (await cia.get('/cia/public_keys')).body; assert.equal(k.wrapper, true); assert.equal(k.oidc.redirectUri, `${wallet.base}/google-relay`); assert.equal(k.oidc.authorizeUrl, google.authorizeUrl);
  });
  await t('빈 브라우저: 서비스 "zk 로그인" → Google → 패스키 만들기 한 번 → 로그인 성공 — zkIdP 인증 창(/login)으로 가지 않고, 발급 서버의 계정 표에 Google 계정이 생긴다', async () => {
    google.setNextSub('google-user-A'); google.setNextClaims({ email: 'jihoo@example.com', email_verified: true });
    assert.equal((await accounts()).length, 0);
    // 2026-12-19(사용자 지시 — 승인 창이 만들기·고르기를 묻지 않는다): 누를 것이 없다 — 창이 zkIdP 에 계정이 있는지 묻고 곧바로 만든다. 아래 단언은 발급 요청을 붙잡아 둔 채로 본다
    let releaseIssue = null, issueCame = null; const issueGate = new Promise((r) => { releaseIssue = r; }), issueSeen = new Promise((r) => { issueCame = r; });
    const holdIssue = async (route) => { issueCame(); await issueGate; await route.continue().catch(() => {}); };
    await A.ctx.route('**/cia/issue', holdIssue);
    const { rpPage, popup, visited } = await startLogin(A.ctx, rp);
    await issueSeen; await shot(popup, 'popup_first_login'); await shot(rpPage, 'rp_login_pending');
    assert.equal(A.reqs.filter((r) => r.method === 'POST' && r.url.endsWith('/cia/wrapper/has_account')).length, 1, '계정이 있는지 묻지 않았다');
    assert.deepEqual(A.hits, { create: 1, get: 0 }, `버튼 없이 곧바로 만든다: ${j(A.hits)}`);
    assert.ok(went(visited, google.authorizeUrl), `Google 로 가지 않았다: ${j(visited.map((u) => u.slice(0, 70)))}`);
    assert.ok(went(visited, `${wallet.base}/google-relay`), '중계 화면을 거치지 않았다');
    const authUrl = new URL(visited.find((u) => u.startsWith(google.authorizeUrl)));
    // 2026-11-30(사용자 결정): 계정 고르기 화면을 요청하지 않는다(prompt 없음) — 처음이라 아는 계정이 없어 login_hint 도 없다. prompt=none 은 쓰지 않는다
    assert.equal(authUrl.searchParams.get('prompt'), null); assert.equal(authUrl.searchParams.get('login_hint'), null); assert.ok(authUrl.searchParams.get('nonce').startsWith('wrap:'), authUrl.searchParams.get('nonce'));
    const intro = await text(popup, '#authStatus'); assert.ok(intro.includes('패스키'), intro);
    popupBanned = bannedIn(await visibleText(popup));   // 문구 검사(Task 6)는 아래 사례에서 본다 — 여기서는 창이 떠 있는 동안 글자만 모은다
    assert.equal((await accounts()).length, 0, '발급 전에는 계정이 생기지 않는다(계정이 있는지 묻기만 했다)');
    assert.ok(!(await popup.evaluate(() => location.href)).includes('id_token'), '토큰이 주소창에 남았다');
    releaseIssue(); await A.ctx.unroute('**/cia/issue', holdIssue);
    await waitText(rpPage, '#verdict', '로그인 성공', 120_000); await shot(rpPage, 'rp_logged_in');
    assert.ok(!visited.some((u) => u.startsWith(`${cia.base}/login`)), 'zkIdP 인증 창(아이디·비밀번호)으로 가면 안 된다');
    const acc = await accounts(); assert.equal(acc.length, 1, j(acc.map((a) => a.id)));
    assert.equal(acc[0].id, 'jihoo@example.com'); assert.equal(String(acc[0].uid), UID_A); assert.ok(acc[0].auid, '첫 발급이 곧 등록이다');
    assert.equal(A.hits.create, 1); assert.equal(A.hits.get, 0, `만든 패스키로 바로 로그인된다 — 다시 묻지 않는다(2026-11-30): ${j(A.hits)}`);
    // O1(셀프 피드백 4차): "받은 … 토큰(JWT) 본문 보기" 칸에 본문이 있다 — iss 는 zkIdP, aud 는 가려진 arid_s
    await rpPage.waitForSelector('#seenJwt', { state: 'attached', timeout: 15_000 }).catch(async () => { throw new Error(`#seenJwt 가 없다: ${(await text(rpPage, '#seenBox')).replace(/\s+/g, ' ')}`); });
    { const body = JSON.parse(await rpPage.$eval('#seenJwt', (e) => e.textContent)); assert.ok(typeof body.iss === 'string' && body.iss.length > 0, j(body)); assert.ok(typeof body.aud === 'string' && body.aud.length > 0, j(body)); }
    await rpPage.close();
  });
  const userPage = await A.ctx.newPage();
  await t('저장소에 salt·ID 토큰·대기분이 남지 않는다(localStorage·sessionStorage·IndexedDB 의 값 전부)', async () => {
    await userPage.goto(`${wallet.base}/`); await userPage.waitForSelector('#mainView:not([hidden])');
    const d = noteSessions(await idbDump(userPage));
    assert.equal(String(d.registration.uid), UID_A); assert.equal(d.registration.wrapper, true); assert.equal(d.wrapperKey, undefined, '요청 키가 남았다');
    // 2026-11-24(사용자 결정): 속성 기본값(1990·KR)이 없다 — 속성 도구를 쓰지 않은 첫 등록은 모든 칸이 "값 없음"(0)
    assert.ok((d.registration.attrs ?? []).length === 6 && d.registration.attrs.every((a) => String(a) === '0'), j(d.registration.attrs)); assert.deepEqual(d.registration.profile ?? {}, {});
    const stores = await userPage.evaluate(() => ({ ss: Object.entries(sessionStorage).map(([k, v]) => `${k}=${v}`), ls: Object.entries(localStorage).map(([k, v]) => `${k}=${v}`) }));
    const all = j(d) + j(stores);
    assert.ok(!all.includes(SALT_A), 'salt 가 저장소에 있다'); assert.ok(!/eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}/.test(j(stores)), 'Google 토큰 모양이 웹 저장소에 있다');
    assert.ok(!stores.ss.some((e) => e.startsWith('mode3.wrapper.pending')), j(stores.ss));
    // IndexedDB 에 있어도 되는 토큰은 서비스에 넘기는 세션 토큰(sub = auid_s — 공개값)뿐이다. Google 토큰(sub = Google 계정)은 없어야 한다.
    for (const tok of j(d).match(/eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}/g) ?? []) {
      const pl = JSON.parse(Buffer.from(tok.split('.')[1], 'base64url').toString('utf8'));
      assert.ok(pl.sub !== 'google-user-A' && !('email' in pl), `Google 토큰이 IndexedDB 에 있다: ${j(Object.keys(pl))}`);
    }
    ppid1 = ppidOf(d, info1.arid)[0]; assert.ok(ppid1);
  });
  await t('두 번째 로그인: Google 계정 선택을 한 번 거치고 패스키 1회 — 같은 PPID', async () => {
    google.setNextSub('google-user-A'); google.setNextClaims({ email: 'jihoo@example.com', email_verified: true });
    const g0 = A.hits.get;
    const { rpPage, visited } = await startLogin(A.ctx, rp);
    await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
    assert.equal(visited.filter((u) => u.startsWith(google.authorizeUrl)).length >= 1, true); assert.ok(!visited.some((u) => u.startsWith(`${cia.base}/login`)));
    assert.equal(A.hits.get - g0, 1, j(A.hits)); assert.equal(A.hits.create, 1);
    const ps = ppidOf(noteSessions(await idbDump(userPage)), info1.arid); assert.ok(ps.length >= 1 && ps.every((p) => p === ppid1), j(ps));
    assert.equal((await accounts()).length, 1);
    await rpPage.close();
  });
  // 2026-11-24(사용자 결정): 속성이 비어 있으면 속성을 요구하는 서비스(zkTWO — 국가 KR·JP)만 막는다.
  // 2026-12-18(사용자 결정 둘): ① "zkone 로그인과 zktwo 로그인은 똑같은 순서로" — Google → 패스키 → 그다음 조건 증명(그전 11-24~12-17 에는 Google·패스키보다 먼저 멈추고 기다렸다).
  // ② "구분하지 말고 속성 증명 만들기 실패로 그냥 실패 처리해줘" — 빈 속성도 값이 조건에 맞지 않을 때와 같은 한 가지 실패로 끝난다(따로 안내·기다림이 없다)
  const tripsOf = (visited) => new Set(visited.filter((u) => u.startsWith(google.authorizeUrl))).size;   // 왕복마다 state·nonce 가 달라 주소가 다르다
  const PROOF_FAIL = '속성 증명을 만들지 못했습니다';
  await t('zkTWO(속성 조건 있음): 속성 없이 로그인하면 zkONE 과 같은 순서로 Google·패스키가 먼저 일어나고 "속성 증명을 만들지 못했습니다" 로 끝난다 — 승인 창·서비스 화면이 같은 문장, 기다리지 않는다', async () => {
    google.setNextSub('google-user-A'); google.setNextClaims({ email: 'jihoo@example.com', email_verified: true });
    const g0 = A.hits.get;
    const { rpPage, popup, visited } = await startLogin(A.ctx, rp2);
    await waitText(rpPage, '#verdict', PROOF_FAIL, 120_000);
    assert.equal(tripsOf(visited), 1, `Google 을 한 번 다녀와야 한다: ${j(visited.map((u) => u.slice(0, 70)))}`);
    assert.equal(A.hits.get - g0, 1, `패스키를 한 번 물어야 한다: ${j(A.hits)}`);
    await waitText(popup, '#authHint', PROOF_FAIL, 10_000);
    assert.equal(await popup.$$eval('#authAttrLink, #authAttrStopBtn', (l) => l.length), 0, '속성 전용 안내·기다림이 남았다');
    await shot(popup, 'popup_attrs_proof_fail'); await shot(rpPage, 'rp_attrs_proof_fail');
    await popup.close().catch(() => {}); await rpPage.close();
  });
  // 2026-11-25(스펙 user-attr-card): 속성은 /user 의 "내 속성" 에서 넣는다 — salt 가 화면·저장소·클립보드를 거치지 않는다. 도구와 같은 기록(version 6)이 남는다
  await t('/user "내 속성" 저장 → 서비스에서 다시 zkTWO 로그인: 저장에 패스키 한 번, 기록은 version 6(salt 없음), 조건 증명이 통과하고 PPID 가 zkONE 과 다르다', async () => {
    const reg = (await idbDump(userPage)).registration, page = await openUser(await A.ctx.newPage());
    await page.waitForSelector('#attrCard', { state: 'visible', timeout: 15_000 }); await page.waitForSelector('#wa_country');
    assert.equal(await page.$$eval('#attrCardFields input, #attrCardFields select', (l) => l.map((e) => e.id).join()), 'wa_birthYear,wa_country', '미사용·예비 칸은 없다'); assert.ok((await text(page, '#attrState')).includes('아직 넣지 않았습니다'));
    assert.ok((await text(page, '#attrCard')).includes('보증하지 않습니다'));
    const g0 = A.hits.get, rec = () => page.evaluate(() => JSON.parse(localStorage.getItem('mode3_attr_tool_v1') ?? 'null'));
    // 형식 오류·빈 칸: 패스키를 묻지 않고 기록도 없다
    await page.fill('#wa_birthYear', '12'); await page.selectOption('#wa_country', 'KR'); await page.click('#attrSaveBtn'); await page.waitForFunction(() => document.getElementById('attrCardVerdict').classList.contains('bad'), null, { timeout: 10_000 });
    await page.fill('#wa_birthYear', ''); await page.click('#attrSaveBtn'); await page.waitForFunction(() => document.getElementById('attrCardVerdict').classList.contains('bad'), null, { timeout: 10_000 });
    assert.equal(A.hits.get, g0, '형식 오류에 패스키를 물었다'); assert.equal(await rec(), null);
    // 고치는 중인 칸을 2초 새로고침이 덮지 않는다. 패스키를 취소하면 기록이 없다.
    // 화면을 새로 고치면 연 것은 남지만(탭의 잠금 표시) 코어가 메모리에 들던 salt 는 없다 — 그때의 저장은 패스키를 한 번 묻는다
    await page.reload(); await page.waitForFunction(() => document.body.dataset.wrapView === 'open', null, { timeout: 15_000 }); await page.waitForSelector('#wa_country');
    await page.fill('#wa_birthYear', '1990'); await page.selectOption('#wa_country', 'KR'); await new Promise((res) => setTimeout(res, 3000)); assert.equal(await page.inputValue('#wa_birthYear'), '1990');
    await page.evaluate(() => { const c = navigator.credentials, orig = c.get; Object.defineProperty(c, 'get', { configurable: true, value: () => { Object.defineProperty(c, 'get', { configurable: true, value: orig }); return Promise.reject(new DOMException('cancelled', 'NotAllowedError')); } }); });
    await page.click('#attrSaveBtn'); await waitText(page, '#attrCardVerdict', '저장하지 못했습니다', 10_000); assert.equal(await rec(), null); assert.equal(A.hits.get, g0);
    // 2026-12-18(사용자 결정 — 실패는 실패로): 속성이 없어 실패한 뒤에는 여기서 저장하고 서비스에서 다시 로그인한다(2026-11-30~12-17 에는 기다리던 승인 창이 이어 갔다)
    await page.click('#attrSaveBtn'); await waitText(page, '#attrCardVerdict', '저장했습니다', 120_000);
    google.setNextSub('google-user-A'); google.setNextClaims({ email: 'jihoo@example.com', email_verified: true });
    const { rpPage } = await startLogin(A.ctx, rp2);
    await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
    assert.equal(A.hits.get - g0, 2, `패스키는 저장에 한 번, 다시 한 로그인에 한 번: ${j(A.hits)}`);
    const v = await rec(); assert.deepEqual(Object.keys(v).sort(), ['attrs', 'auid', 'commit', 'createdAt', 'profile', 'schema', 'version']); assert.equal(v.version, 6); assert.equal(v.auid, String(reg.auid)); assert.deepEqual(v.profile, { birthYear: '1990', country: 'KR' });
    assert.equal(v.commit, await attrCommit({ s_u: SALT_A, attrs: v.attrs }), '속성 도구와 같은 커밋먼트');
    await page.reload(); await page.waitForSelector('#sessionsCard', { state: 'visible', timeout: 15_000 }); await page.waitForFunction(() => document.getElementById('wa_birthYear')?.value === '1990' && document.getElementById('wa_country')?.value === 'KR', null, { timeout: 10_000 });
    // salt 는 화면·저장소 어디에도 없고, 보는 길도 없다
    assert.equal(await page.$$eval('#pkShowSaltBtn, #pkSaltModal', (l) => l.length), 0, '"salt 보기" 가 남았다');
    const all = `${await page.content()}${j(await idbDump(page))}${j(await page.evaluate(() => [Object.entries(localStorage), Object.entries(sessionStorage)]))}`; assert.ok(!all.includes(SALT_A), 'salt 가 남았다');
    await shot(page, 'user_attr'); await page.close();
    // 2026-11-24(구조 점검 3번): 속성은 사용자가 스스로 넣은 값이다 — 서비스 화면이 그것을 확인된 사실처럼 말하지 않는다
    await waitText(rpPage, '#loginProof', '보증하지 않습니다', 15_000);
    assert.ok((await text(rpPage, '#loginPolicy')).includes('스스로 넣은'), await text(rpPage, '#loginPolicy'));
    // 속성이 바뀐 로그인은 자격증명을 바꾼다 — 2026-12-14(셀프 피드백 3 F1): 이 브라우저의 앞 세션(zkONE, 옛 자격증명)은 지갑에 남는다(그전에는 지웠다 — 다른 서비스의 화면이 체인 거절 없이
    // "세션이 없다" 가 됐다). 그 세션의 다음 거래는 체인에서 거절된다(아래 "다른 서비스에 다시 로그인해도 열린 세션이 남는다"). 반영되면 카드가 그렇게 말한다
    { const d = await idbDump(userPage), all = Object.values(d.sessions), cur = d.registration.userCred?.Cf_u;
      assert.equal(d.registration.profile.birthYear, '1990');
      assert.ok(all.some((x) => String(x.arid) === String(info1.arid) && String(x.credential?.Cf_u) !== String(cur)), `앞 서비스(zkONE)의 옛 자격증명 세션이 지갑에서 사라졌다: ${j(all.map((x) => [x.serviceName, x.credential?.Cf_u === cur]))}`);
      assert.ok(all.some((x) => String(x.arid) === String(info2.arid) && String(x.credential?.Cf_u) === String(cur)), 'zkTWO 세션이 새 자격증명 위에 없다'); }
    { const up = await openUser(await A.ctx.newPage()); await waitText(up, '#attrState', '반영됐습니다', 15_000); await up.click('#attrSaveBtn'); await waitText(up, '#attrCardVerdict', '마지막으로 로그인한 속성과 같습니다', 20_000); await up.close(); }
    const s2 = (await rp2.get('/api/mode3/sessions')).body.sessions; assert.ok(s2.length >= 1 && s2[0].disclosure?.set, `zkTWO 세션에 공개 집합이 없다: ${j(s2)}`);
    const p2 = ppidOf(noteSessions(await idbDump(userPage)), info2.arid)[0]; assert.ok(p2); assert.notEqual(p2, ppid1);
    // 2026-11-23(사용자 요청): 로그인 직후부터 "내 계정 주소" 는 0x 스마트 계정 주소다 — 잔액 조회 전에도. 그전에는 web 방식에서 잔액을 자동으로 읽지 않아 PPID 10진수로 남았다.
    ppid2 = p2; acct2 = await accountAddr(info2.factoryAddress, p2);
    await rpPage.waitForFunction(() => /^0x/.test(document.getElementById('accountPPID')?.title ?? ''), null, { timeout: 10_000 }).catch(() => {});
    const shown = await rpPage.$eval('#accountPPID', (e) => e.title);
    assert.equal(shown.toLowerCase(), acct2.toLowerCase(), `zkTWO 의 내 계정 주소가 스마트 계정 주소가 아니다: ${shown.slice(0, 24)}`);
    await rpPage.close();
  });
  await t('zk 클라이언트 세션 카드: "PPID" 줄은 PPID 숫자, "계정 주소(PPID 계정)" 줄은 서비스 화면과 같은 0x 주소(2026-11-23 · 이름은 2026-12-28 서비스 화면과 같게)', async () => {
    await openUser(userPage);
    await userPage.waitForFunction((pp) => [...document.querySelectorAll('#sessionActions dd code')].some((e) => e.title === pp), ppid2, { timeout: 15_000 });
    const cards = await userPage.$$eval('#sessionActions dl', (dls) => dls.map((dl) => Object.fromEntries([...dl.querySelectorAll('dt')].map((dt) => [dt.textContent.trim(), dt.nextElementSibling.querySelector('code')?.title ?? dt.nextElementSibling.textContent.trim()]))));
    const c2 = cards.find((o) => o.PPID === ppid2);
    assert.ok(c2, `PPID 줄이 PPID 값을 보이지 않는다: ${j(cards.map((o) => Object.keys(o)))}`);
    assert.equal(String(c2['계정 주소(PPID 계정)'] ?? '').toLowerCase(), acct2.toLowerCase(), j(c2));
    // 2026-11-24(화면 점검 3번): 세션마다 테두리 상자, 맨 위에 서비스 이름, 버튼은 "이 세션 끝내기"
    // 2026-12-11(스펙 attr-save-retires-credential D11): 유효 블록 줄("블록 N까지 · M블록 남음")이 없다 — 세션이 끝나는 때를 미리 말하지 않는다(그전 12-10 에는 그 줄이 "유효 블록" 이었다)
    const box = await userPage.evaluate((pp) => {
      const b = [...document.querySelectorAll('#sessionActions > div')].find((x) => [...x.querySelectorAll('dd code')].some((e) => e.title === pp));
      const dts = [...b.querySelectorAll('dt')];
      return { cls: b.className, head: b.querySelector('.session-head')?.textContent.trim() ?? '', rows: dts.map((d) => d.textContent.trim()), text: b.innerText, btn: b.querySelector('button.danger')?.textContent.trim() ?? '' };
    }, ppid2);
    assert.match(box.cls, /\bsession-box\b/, j(box));
    assert.ok(box.head.startsWith('zkTWO'), j(box));
    assert.ok(!box.rows.includes('서비스'), j(box));
    assert.ok(!box.rows.includes('유효 블록') && !box.rows.includes('만료') && !/블록 \d+까지|남음/.test(box.text), j(box));
    assert.equal(box.btn, '이 세션 끝내기', j(box));
    // 2026-12-26(사용자 결정 — 논문 G5, 세션 상자에 "요청한 조건" 줄): 승인 창이 보인 문장 그대로 남는다 — zkTWO 는 범위와 집합(원소·개수), 조건 없는 zkONE 은 "없음".
    // 원소 이름은 이 페이지가 열 때 받은 zkIdP 의 스키마로 붙는다(못 받았으면 #코드 — 이 시험 스택은 받는다). 줄이 그려질 때까지 기다린다
    const condOf = (pp) => userPage.evaluate((x) => {
      const b = [...document.querySelectorAll('#sessionActions > div')].find((e) => [...e.querySelectorAll('dd code')].some((c) => c.title === x));
      const dt = b ? [...b.querySelectorAll('dt')].find((d) => d.textContent.trim() === '요청한 조건') : null;
      return dt ? dt.nextElementSibling.textContent.trim() : null;
    }, pp);
    await userPage.waitForFunction((x) => { const b = [...document.querySelectorAll('#sessionActions > div')].find((e) => [...e.querySelectorAll('dd code')].some((c) => c.title === x)); return b && /국가: KR/.test(b.textContent); }, ppid2, { timeout: 15_000 })
      .catch(async () => { throw new Error(`zkTWO 세션 상자의 "요청한 조건" 줄: ${j(await condOf(ppid2))}`); });
    assert.match(await condOf(ppid2), /^출생연도 (≤ \d+|\d+–\d+) · 국가: KR, JP 중 하나\(2개\)$/, `zkTWO 세션 상자의 조건 줄: ${j(await condOf(ppid2))}`);
    assert.equal(await condOf(ppid1), '없음 — 이 로그인 요청에는 조건이 없었습니다.', 'zkONE 세션 상자의 조건 줄');
    await userPage.evaluate(() => document.getElementById('sessionActions').scrollIntoView()); await shot(userPage, 'user_session_cond');
  });
  await t('관리자 화면: zkWrapper 의 긴 uid 는 앞자리만 보이고(전체는 title) 표가 화면 밖으로 넘치지 않는다(2026-11-23)', async () => {
    assert.ok(UID_A.length > 40, `대역 Google 계정의 uid 가 짧다: ${UID_A.length}`);
    const c = (await wallet.get('/user/config')).body;
    const p = await A.ctx.newPage(); await p.goto(`${c.ciaUrl}/admin`);
    await p.fill('#adminGate .gate-pwd', cia.adminSecret); await p.click('#adminGate .gate-form button[type=submit]');
    await p.waitForFunction((head) => [...document.querySelectorAll('td')].some((td) => td.textContent.includes(head)), UID_A.slice(0, 12), { timeout: 15_000 });
    const cells = await p.$$eval('td', (tds, head) => tds.filter((td) => td.textContent.includes(head)).map((td) => ({ text: td.textContent.trim(), title: td.querySelector('code')?.title ?? null })), UID_A.slice(0, 12));
    assert.ok(cells.length >= 1);
    for (const x of cells) assert.ok(x.text.length <= 14 && x.title === UID_A, `uid 칸: ${j({ len: x.text.length, title: x.title?.slice(0, 16) ?? null })}`);
    await shot(p, 'admin_open');
    const over = await p.evaluate(() => [...document.querySelectorAll('table')].filter((tb) => tb.offsetParent !== null && tb.scrollWidth > tb.parentElement.clientWidth + 1).map((tb) => `${tb.scrollWidth}>${tb.parentElement.clientWidth}`));
    assert.deepEqual(over, []);
    await p.close();
  });
  // 2026-11-23(사용자 요청): "출금 출처" 선택칸을 없앴다 — 출처는 세션 종류로 정한다(zk 로그인 = 내 계정, 소셜 로그인 = 거래소 보관).
  await t('서비스 화면에 "출금 출처" 선택칸이 없다', async () => {
    const page = await openRp(A.ctx, rp);
    assert.equal(await page.$$eval('#txSource', (l) => l.length), 0); assert.ok(!(await visibleText(page)).includes('출금 출처'));
    await page.close();
  });
  // 2026-11-26(피드백 "버튼 딸깍 말고 콘솔에서"): 옛 증명 시연 버튼(①·②)을 없앴다 — 같은 장면은 체인 콘솔(scripts/mode3_console.mjs, lib/mode3_console.mjs)로 보인다.
  // 여기서는 일반 출금 거래 하나를 만들고(그 증명을 콘솔이 복사한다), 관리자 폐기·게시로 root 를 바꾼 뒤, 콘솔 도우미로 같은 장면을 확인한다.
  let execHash = null;
  // 2026-12-25: 체인에 나가는 증명이 거래용 회로 π_tx(공개 입력 9칸)로 바뀌었다 — 로그인 한 번이 π_RP 하나와 π_tx 하나를 남기고, 출금의 거래 해시는 π_tx 기록에 붙는다
  await t('서비스 일반 출금 — 거래 기록에 서비스 이름·오리진, 옛 증명 시연 버튼은 없다; 로그인이 π_RP 하나·π_tx 하나를 남기고 "영지식 증명" 카드의 π_tx(받는 쪽 "체인(계정 컨트랙트)")는 공개 입력 9칸·검증 통과, 거래 링크는 π_tx 에만 붙고 체인에 실린 호출 데이터의 pub 은 9칸이며 그 세션의 auid_s·arid_s 가 없다', async () => {
    google.setNextSub('google-user-A'); google.setNextClaims({ email: 'jihoo@example.com', email_verified: true });
    const proofIds0 = new Set(((await idbDump(userPage)).proofs ?? []).map((x) => x.id));
    const { rpPage } = await startLogin(A.ctx, rp);
    // 승인 창이 서비스 화면에 돌려주는 로그인 답의 걸린 시간(timings — 거래 증명 txProveMs)을 엿본다. 보고용 한 줄이고 단언하지 않는다
    await rpPage.evaluate(() => { window.__loginTimings = null; window.addEventListener('message', (e) => { if (e.data?.type === 'mode3-authorize-result' && e.data.result?.timings) window.__loginTimings = e.data.result.timings; }); });
    await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
    { const tm = await rpPage.evaluate(() => window.__loginTimings); console.log(`       · 로그인 timings: ${tm ? j(tm) : '(읽지 못함)'}`); }
    const newProofs = ((await idbDump(userPage)).proofs ?? []).filter((x) => !proofIds0.has(x.id));
    // 로그인 때 만들어 두는 π_tx 의 용도는 tx_prepared(화면 "거래용(로그인 때 만들어 둠)") — 거래 준비 때 새로 만든 π_tx 만 tx
    assert.deepEqual(newProofs.map((x) => `${x.kind}:${x.purpose}`).sort(), ['pi_cred:login', 'pi_tx:tx_prepared'], `로그인 한 번이 남긴 증명: ${j(newProofs.map((x) => [x.kind, x.purpose]))}`);
    const credNew = newProofs.find((x) => x.kind === 'pi_cred'), txNew = newProofs.find((x) => x.kind === 'pi_tx');
    assert.equal(credNew.publicSignals.length, PUB_INDEX.COUNT); assert.equal(txNew.publicSignals.length, TX_PUB_INDEX.COUNT);
    assert.equal(await rpPage.$$eval('#txHoldBtn, #txReplayBtn, #txReplayRow, #raceRegBuilt', (l) => l.length), 0, '옛 증명 시연 칸이 남았다');   // #raceRoots 는 다른 방식의 Race (2) 가 쓴다 — 숨어 있기만 하다
    assert.equal(await rpPage.$eval('#raceRoots', (e) => e.hidden), true);
    await rpPage.fill('#txValue', TX_AMT); await fundShown(rpPage);
    await rpPage.click('#txBtn');
    await waitText(rpPage, '#txVerdict', '보냈습니다', 120_000); await shot(rpPage, 'rp_tx_done');
    // 2026-11-25: 거래 기록에 서비스 이름·오리진을 함께 적는다 — 세션이 끝나도 /user 의 목록에 이름이 남는다
    { const x = (await idbDump(userPage)).txs.at(-1); const ss = Object.values((await idbDump(userPage)).sessions).find((y) => String(y.arid) === String(x.arid)); assert.ok(x.serviceName, j(x)); assert.equal(x.serviceName, ss?.serviceName); assert.equal(x.origin, info1.origin); }
    execHash = await rpPage.$eval('#txHashCode', (e) => e.title); assert.match(execHash, /^0x[0-9a-f]{64}$/);
    await rpPage.close();
    // 2026-12-07(스펙 no-rcl): 출금은 로그인 때 만든 증명을 그대로 싣는다 — 그 증명 기록에 거래 해시가 붙고, /user 의 증명 창이 탐색기 링크로 보인다.
    // 2026-12-25: 그 증명은 거래용 π_tx 다 — 해시는 이 로그인의 π_tx 기록에 붙고 π_RP(서비스에 낸 것) 기록에는 붙지 않는다
    const dump = await idbDump(userPage), all = dump.proofs ?? [];
    const hit = all.find((x) => x.kind === 'pi_tx' && (x.txHashes ?? []).includes(execHash)); assert.ok(hit, `거래가 붙은 π_tx 기록이 없다: ${j(all.map((x) => [x.kind, x.txHashes ?? x.txHash ?? null]))}`);
    assert.equal(hit.id, txNew.id, '거래 해시가 이 로그인의 π_tx 가 아닌 기록에 붙었다');
    assert.deepEqual(all.filter((x) => x.kind === 'pi_cred' && (x.txHashes ?? []).includes(execHash)).map((x) => x.id), [], 'π_RP 기록에 거래 해시가 붙었다');
    // 체인에 실린 호출 데이터: pub 은 아홉 칸이고 그 세션의 auid_s·arid_s 가 없다(π_RP 에는 있다 — 값이 맞는 것을 먼저 본다)
    { const xt = dump.txs.find((x) => x.txHash === execHash), sess = dump.sessions?.[String(xt?.r_s)];
      assert.ok(sess && sess.auid_s !== undefined && sess.arid_s !== undefined, `시험 전제: 그 거래의 세션 레코드(auid_s·arid_s): ${j(Object.keys(sess ?? {}))}`);
      assert.equal(String(credNew.publicSignals[PUB_INDEX.AUID_S]), String(sess.auid_s), '시험 전제: π_RP 의 auid_s 가 세션 레코드의 값이다'); assert.equal(String(credNew.publicSignals[PUB_INDEX.ARID_S]), String(sess.arid_s));
      const dec = decodeExecuteCalldata((await chainRead.getTransaction(execHash)).data);
      assert.equal(dec?.pub?.length, TX_PUB_INDEX.COUNT, `호출 데이터의 pub: ${j(dec?.pub)}`);
      for (const [name, v] of [['auid_s', sess.auid_s], ['arid_s', sess.arid_s]]) { assert.ok(!dec.pub.includes(String(v)), `체인에 실린 pub 에 ${name} 가 있다`); assert.ok(!hit.publicSignals.map(String).includes(String(v)), `π_tx 기록의 공개 입력에 ${name} 가 있다`); }
      assert.deepEqual(dec.pub, hit.publicSignals.map(String), '체인에 실린 pub 이 π_tx 기록의 공개 입력과 다르다'); }
    const up = await openUser(await A.ctx.newPage());
    await up.evaluate(() => { const f = document.getElementById('proofsFold'); if (f) f.open = true; });
    // 화면의 목록은 π_RP·π_tx 를 최신이 위로(π_IdP 는 래퍼에 없다)
    const shownList = all.filter((x) => x.kind === 'pi_cred' || x.kind === 'pi_tx').reverse();
    const rowOf = (id) => shownList.findIndex((x) => x.id === id);
    const openRow = async (n) => {
      await up.waitForFunction((k) => document.querySelectorAll('#proofsList .proof-view').length > k, n, { timeout: 15_000 });
      await up.evaluate((k) => document.querySelectorAll('#proofsList .proof-view')[k].click(), n);
      await up.waitForSelector('#proofModal:not([hidden])', { timeout: 15_000 });
    };
    const want = await up.evaluate(() => ({ kind: Demo.t('user_proof_kind_pi_tx'), chain: Demo.t('user_proof_target_chain'), purpose: Demo.t('user_proof_purpose_tx_prepared') }));
    assert.equal(want.chain, '체인(계정 컨트랙트)', j(want)); assert.equal(want.purpose, '거래용(로그인 때 만들어 둠)', j(want));
    { const n = rowOf(hit.id), cells = await up.$$eval('#proofsList tbody tr', (trs, k) => [...trs[k].cells].map((c) => c.textContent), n);
      assert.equal(await up.$$eval('#proofsList tbody tr', (trs, k) => trs[k].dataset.proofKind, n), 'pi_tx');
      assert.equal(cells[1], want.kind, j(cells)); assert.equal(cells[2], want.purpose, `용도 칸: ${j(cells)}`); assert.ok(cells[3].startsWith(want.chain), `받는 쪽 칸: ${j(cells)}`); }
    await openRow(rowOf(hit.id));
    await up.waitForSelector('#proofTxRow:not([hidden])', { timeout: 15_000 });
    assert.ok((await up.$$eval('#proofTxList a.proof-tx-link', (l) => l.map((a) => a.href))).includes(`${EXPLORER}/tx/${execHash}`), await text(up, '#proofTxRow'));
    assert.ok((await up.$$eval('#proofTxList code', (l) => l.map((c) => c.title))).includes(execHash));
    assert.ok((await text(up, '#proofTitle')).startsWith(want.kind), await text(up, '#proofTitle'));
    if (await up.$eval('#proofMoreBtn', (b) => !b.hidden)) await up.click('#proofMoreBtn');   // 숨긴 칸까지 펴서 센다
    assert.equal(await up.$$eval('#proofInputs tbody td.pv code', (l) => l.length), TX_PUB_INDEX.COUNT, '공개 입력이 아홉 칸이 아니다');
    assert.equal(await up.$('#proofOldNote:not([hidden])'), null, '지금 회로의 π_tx 를 옛 형식으로 보였다');
    await up.click('#proofVerifyBtn');
    await up.waitForFunction(() => { const v = document.getElementById('proofVerdict'); return v.classList.contains('ok') || v.classList.contains('bad'); }, null, { timeout: 60_000 });
    assert.equal(await up.$eval('#proofVerdict', (v) => v.classList.contains('ok')), true, `π_tx 검증: ${await text(up, '#proofVerdict')}`);
    await shot(up, 'user_proof_pi_tx');
    // 같은 로그인의 π_RP 기록에는 거래 줄이 없다
    await up.click('#proofCloseBtn'); await up.waitForSelector('#proofModal', { state: 'hidden', timeout: 5_000 });
    await openRow(rowOf(credNew.id));
    assert.equal(await up.$eval('#proofTxRow', (e) => e.hidden), true, `π_RP 기록에 거래 줄이 보인다: ${await text(up, '#proofTxRow')}`);
    await up.click('#proofCloseBtn');
    await up.close();
  });
  // 2026-11-23(사용자 요청): zkWrapper 의 관리자 화면에는 폐기할 곳이 없었다(계정 카드는 11-11 에 숨겼다) — zkWrapper 일 때만 계정 카드를 다시 보인다.
  // 2026-12-07(스펙 no-rcl): zkIdP 는 세션을 끝내지 않는다 — 관리자 화면에 세션 표·세션 폐기가 없다. 옛 증명 시연의 root 바꾸기는 다른 사용자의 가입(등록부 칸 하나)으로 한다.
  await t('관리자 화면(zkIdP): 계정 카드·메뉴가 보이고 세션 표는 없다 — 등록부 상태를 보이고, 다른 사용자가 가입하면 등록부 root 가 바뀐다', async () => {
    const root0 = (await cia.get('/mode3/health')).body.root;
    const c = (await wallet.get('/user/config')).body;
    const p = await A.ctx.newPage(); await p.goto(`${c.ciaUrl}/admin`);
    await p.fill('#adminGate .gate-pwd', cia.adminSecret); await p.click('#adminGate .gate-form button[type=submit]');
    await p.waitForFunction(() => document.getElementById('secAccounts')?.offsetParent !== null, null, { timeout: 15_000 });
    assert.equal(await p.$$eval('.section-menu a[href="#secAccounts"]', (l) => l.length), 1, '메뉴에 계정 항목이 없다');
    // 체인 콘솔 링크(2026-12-04): 절 메뉴의 오른쪽 끝, 새 탭으로
    assert.deepEqual(await p.$eval('#consoleLink', (a) => [a.getAttribute('href'), a.target, a.textContent.trim()]), ['/common/console.html', '_blank', '체인 콘솔 (새 탭)']);
    // 발급자 그림의 zkWrapper 판(2026-11-29, 등록부 없이 띄운 구성에서만 보인다): 받은 것은 Google ID 토큰·요청 키의 서명이고 π_IdP 가 없다 — 검증 목록도 래퍼가 실제로 보는 것이다
    { await p.waitForSelector('#auidMap button[data-figure-uid]', { timeout: 15_000 });
      await p.evaluate(() => document.querySelector('#auidMap button[data-figure-uid]').click()); await p.waitForSelector('#issueFigure:not([hidden]) .flow-fig', { timeout: 10_000 });
      const fig = (await text(p, '#issueFigure')).replace(/\s+/g, ' ');
      for (const w of ['Google ID 토큰', '요청 키의 서명', '패스키의 서명', 'zkIdP', '서비스에 내는 π_RP 가 증명한다']) assert.ok(fig.includes(w), `발급자 그림에 "${w}" 가 없다: ${fig.slice(0, 300)}`);
      for (const w of ['π_IdP', 'zkWrapper']) assert.ok(!fig.includes(w), `발급자 그림에 래퍼에 없는 "${w}" 가 있다`);
      await shot(p, 'admin_issue_figure'); }
    await p.waitForFunction((head) => [...document.querySelectorAll('#accounts tr')].some((tr) => tr.textContent.includes(head)), UID_A.slice(0, 12), { timeout: 15_000 });
    // 계정 줄에 세션을 펴는 버튼이 없다(세션 표·세션 폐기는 Task 3 에서 뺐다)
    assert.equal(await p.evaluate((head) => [...[...document.querySelectorAll('#accounts tr')].find((tr) => tr.textContent.includes(head)).querySelectorAll('button')].some((b) => /세션/.test(b.textContent)), UID_A.slice(0, 12)), false, '계정 줄에 세션 버튼이 있다');
    // 등록부 게시 카드: 이름과 상태 표가 등록부를 말한다 — 폐기 목록·리프 줄이 없다
    assert.equal((await text(p, '#secRcl h3')).trim(), '등록부 게시');
    await p.click('#stateBtn'); await p.waitForFunction(() => (document.getElementById('stateKv')?.textContent ?? '').includes('등록부 칸'), null, { timeout: 15_000 });
    { const kv = (await text(p, '#stateKv')).replace(/\s+/g, ' '); assert.ok(kv.includes('등록부 버전') && kv.includes('게시 대기 등록부 칸') && !/폐기|리프|undefined|null/.test(kv), kv); }
    await waitText(p, '#adminVerdict', '등록부 상태', 15_000);   // 결과 카드는 처리 중을 거쳐 그려진다
    { const v = (await text(p, '#adminVerdict')).replace(/\s+/g, ' '); assert.ok(v.includes('등록부 칸') && !/undefined/.test(v), v); }
    await shot(p, 'admin_registry_state');
    // 2026-12-08(남긴 지적 B12): "게시" 버튼 — 실은 등록부 칸 수로 말한다. 슬롯 변경은 모두 바로 게시되므로 지금은 실을 것이 없다:
    // 실제로 한 번 눌러 "올릴 변경이 없다" 를 보고, 칸이 실린 게시는 서비스 응답을 가로채(같은 모양의 본문) 그 수가 문구에 나오는지 본다
    { const resP = p.waitForResponse((r) => r.url().endsWith('/cia/publish') && r.request().method() === 'POST', { timeout: 60_000 });
      await p.click('#publishBtn');
      const body = await (await resP).json();
      // 실을 칸이 없는지는 그 순간의 공유 상태에 달렸다(남은 슬롯·하트비트) — 전제가 맞지 않으면 이 반쪽은 건너뛰고 적어 둔다(2026-12-09 검토)
      if (body.published === false) await waitText(p, '#publishVerdict', '올릴 변경이 없어 게시하지 않았습니다', 30_000);
      else console.log(`       · 게시 버튼: 그 순간 실을 것이 있어 게시됐다(slots=${body.slots}) — "올릴 변경이 없다" 반쪽은 건너뜀`);
      await p.route('**/cia/publish', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: j({ published: true, heartbeat: false, epoch: Number(body.epoch) + 1, regRoot: body.regRoot, txHash: '0x' + 'cd'.repeat(32), slots: 3 }) }));
      try {
        await p.click('#publishBtn');
        await waitText(p, '#publishVerdict', `판 ${Number(body.epoch) + 1} · 등록부 칸 3개를 체인에 올렸습니다`, 30_000);
        assert.ok(!/undefined|NaN/.test(await text(p, '#publishVerdict')));
        await shot(p, 'admin_publish');
      } finally { await p.unroute('**/cia/publish'); } }
    await p.close();
    // 다른 사용자(Q)가 가입한다 — 첫 발급이 등록부 칸 하나를 채우고 바로 게시한다. Q 는 지우지 않는다: 지우면 그 칸이 0 으로 돌아가 root 도 처음 값으로 돌아간다.
    // 이메일 클레임이 없는 계정이라 뒤 사례의 계정 수(accounts — 이메일 아이디만 센다)를 바꾸지 않는다.
    const Q = await newBrowserWith('b7'.repeat(32));
    try {
      google.setNextSub('google-user-Q'); google.setNextClaims({});
      const { rpPage } = await startLogin(Q.ctx, rp);
      await waitText(rpPage, '#verdict', '로그인 성공', 120_000); await rpPage.close();
    } finally { await Q.ctx.close(); }
    const root1 = (await cia.get('/mode3/health')).body.root;
    assert.notEqual(root1, root0, '다른 사용자가 가입했는데 등록부 root 가 그대로다');
  });
  await t('체인 콘솔: 앞 출금 거래의 증명을 복사해 검사하면 true, root 만 지금 것으로 바꾸면 false — 그대로 다시 보내면 블록에 실리고 NonceMismatch', async () => {
    assert.ok(execHash, '앞 사례의 거래가 없다');
    const signer = await chainRead.getSigner(19);
    const H = createConsoleHelpers({ provider: chainRead, signer, explorer: 'http://explorer.test' });
    const x = await H.tx(execHash);
    assert.equal(x.account.toLowerCase(), (await accountAddr(info1.factoryAddress, ppid1)).toLowerCase(), '내 계정으로 간 거래가 아니다');
    assert.equal((await H.last({ account: x.account }))?.hash, execHash, 'last() 가 그 거래를 찾지 못했다');
    // 2026-12-25: execute 의 pub 은 거래 증명 π_tx 의 아홉 칸(TX_PUB_INDEX) — 그전에는 로그인용 π_RP 의 27칸이었다
    assert.ok(H.show(x).includes('REG_ROOT') && !H.show(x).includes('REV_ROOT') && H.show(x).split('\n').length === TX_PUB_INDEX.COUNT, H.show(x).slice(0, 200));
    assert.equal(await H.verify(x), true, '증명 그대로면 true');
    // roots() 의 regRootNow 는 응용 체인 거울의 값이다 — 게시한 root 가 아직 중계되지 않았으면 증명 안의 값과 같을 수 있다. 그래서 게시된 root(등록부 체인 — zkIdP 의 상태)를 넣는다.
    const logAddr = (await wallet.get('/user/config')).body.logAddress;   // 테스트 스택은 등록부 로그(Mode3Log)도 같은 체인에 있다 — /mode3/health 의 root 는 화면용으로 잘린 값이다
    const R = TX_PUB_INDEX.REG_ROOT, r = await H.roots(x), published = BigInt(await new ethers.Contract(logAddr, ['function regRoot() view returns (bytes32)'], chainRead).regRoot()).toString();
    assert.deepEqual(Object.keys(r).sort(), ['epoch', 'regRootInProof', 'regRootNow'], '폐기 root 칸이 없다'); assert.match(r.epoch, /^[0-9]+$/);
    assert.equal(r.regRootInProof, x.pub[R]); assert.notEqual(published, r.regRootInProof, '앞 사례의 가입으로 등록부 root 가 바뀌었어야 한다');
    const y = H.withRoot(x, published);
    assert.deepEqual(y.a, x.a); assert.equal(y.pub[R], published); assert.equal(x.pub[R], r.regRootInProof, '원본을 바꿨다');
    assert.equal(H.withRoot(x, '0x' + BigInt(published).toString(16)).pub[R], published, '16진(탐색기에서 복사한 값)도 받는다');
    assert.equal(await H.verify(y), false, 'root 만 바꾼 증명이 통과했다');
    const h0 = await chainRead.getBlockNumber();
    const sent = await H.send(x);
    assert.equal(sent.status, 'reverted'); assert.match(sent.reason, /^NonceMismatch\(/, sent.reason); assert.equal(sent.link, `http://explorer.test/tx/${sent.hash}`);
    // 바로 다음 블록이 아닐 수 있다 — 앞 사례의 게시를 서버가 거울에 중계하는 거래가 사이에 낄 수 있다
    assert.ok(sent.block > h0, `블록에 실리지 않았다: ${sent.block} ≤ ${h0}`); assert.equal((await chainRead.getTransactionReceipt(sent.hash)).status, 0);
    assert.equal((await chainRead.getTransaction(sent.hash)).from, await signer.getAddress());
    // 2026-12-07(스펙 no-rcl §9): session(x) — 그 거래의 계정 nonce 와 세션 키의 counter. 끝내지 않았으면 counter 0
    const ss = await H.session(x);
    assert.deepEqual(Object.keys(ss).sort(), ['account', 'bound', 'c', 'ended', 'nonce', 'pk_i']);   // 2026-12-23: endedAtNonce → c(세션 키가 서명한 값)
    assert.equal(ss.account, x.account); assert.equal(ss.pk_i, x.pub[TX_PUB_INDEX.PK_I]); assert.equal(ss.bound, '0'); assert.equal(ss.ended, false); assert.equal(ss.c, null);
    assert.ok(BigInt(ss.nonce) > BigInt(x.payload.nonce), `계정 nonce 가 그 거래 뒤로 오르지 않았다: ${ss.nonce}`);
    assert.deepEqual(await H.session({ account: x.account, pk_i: x.pub[TX_PUB_INDEX.PK_I] }), ss, '{ account, pk_i } 로도 같은 값');
  });
  // 2026-12-04(사용자 요청 "브라우저에서 버튼 누르면 콘솔 뜨게"): 같은 도우미를 브라우저의 콘솔 페이지(/common/console.html)에서 쓴다 — 왼쪽의 줄은 입력 칸에 넣기만 하고 실행은 Enter 다.
  // 입력한 줄은 eval 하지 않는다(지갑 오리진의 CSP 그대로 — 페이지 오류·콘솔 오류가 없어야 한다).
  await t('체인 콘솔 화면: 거래 해시로 꺼내 → 그대로 검사 true → root 만 바꾸면 false(무엇이 달라졌는지 말한다) → 다시 보내면 되돌려짐·NonceMismatch — 줄은 입력 칸에 넣기만 하고 Enter 로 실행한다', async () => {
    assert.ok(execHash, '앞 사례의 거래가 없다');
    const c = (await wallet.get('/user/config')).body;
    const p = await A.ctx.newPage(); const errs = [];
    p.on('pageerror', (e) => errs.push(`pageerror: ${e.message}`)); p.on('console', (m) => { if (m.type() === 'error') errs.push(m.text()); });
    await p.goto(`${c.walletOrigin}/common/console.html?tx=${execHash}`);
    await p.waitForFunction(() => window.__zkdConsole?.ready === true, null, { timeout: 30_000 });
    const idle = () => p.waitForFunction(() => !document.querySelector('#cmd').disabled && !document.querySelector('.con-wait'), null, { timeout: 60_000 });
    const last = () => p.$eval('.con-entry:last-child', (e) => e.innerText);
    assert.match(await p.$eval('#status', (e) => e.innerText), /블록 \d+/); assert.equal(await p.$eval('#status', (e) => e.classList.contains('ok')), true);
    assert.deepEqual(await p.$$eval('.con-step.next', (l) => l.map((e) => e.dataset.step)), ['tx'], '처음에는 첫 단계가 다음 차례다');
    // 주소의 ?tx= 가 해시 칸에 들어와 있다 — "이 해시로 넣기" 는 입력 칸에 넣기만 한다(아직 실행하지 않는다)
    assert.equal(await p.inputValue('#hashIn'), execHash);
    await p.click('#hashPut');
    assert.equal(await p.inputValue('#cmd'), `x = await tx('${execHash}')`); assert.equal(await p.$$eval('.con-entry .con-cmd', (l) => l.length), 0, '넣기만 했는데 실행됐다');
    await p.press('#cmd', 'Enter'); await idle();
    assert.ok((await last()).includes('출금 거래') && (await last()).includes('x 에 담았습니다'), await last());
    assert.equal(await p.$eval('.con-entry:last-child .con-kv dd span[title]', (e) => e.title), execHash, '카드의 거래 해시(전체 값은 title)');
    assert.deepEqual(await p.$$eval('.con-var b', (l) => l.map((e) => e.textContent)), ['x']);
    // 왼쪽의 줄: 넣고 Enter
    const step = async (id) => { await p.click(`.con-step[data-step="${id}"] .con-put`); assert.notEqual(await p.inputValue('#cmd'), ''); await p.press('#cmd', 'Enter'); await idle(); return last(); };
    { const v = await step('show'); assert.ok(v.includes(`[${String(TX_PUB_INDEX.REG_ROOT).padStart(2)}] REG_ROOT`) && !v.includes('REV_ROOT'), v.slice(0, 300)); }
    assert.equal(await p.$$eval('.con-entry:last-child .con-pre .hl', (l) => l.length), 1, 'REG_ROOT 줄을 짚지 않았다');
    { const v = await step('roots'); assert.ok(v.includes('등록부 root') && v.includes('거울의 판(epoch)') && !v.includes('폐기'), v); }
    { const v = await step('verify'); assert.match(v, /^zkd›\s*await verify\(x\)\s*true/); assert.ok(v.includes('검증 컨트랙트가 이 증명을 받았습니다')); }
    // root 만 바꾼다 — 거울이 아직 옛 root 일 수 있으므로(위 사례의 주석) 게시된 root 를 직접 넣는다(시연 문서의 대안 줄과 같다)
    const published = '0x' + BigInt(await new ethers.Contract(c.logAddress, ['function regRoot() view returns (bytes32)'], chainRead).regRoot()).toString(16);
    await p.fill('#cmd', `y = withRoot(x, '${published}')   // 증명은 그대로`); await p.press('#cmd', 'Enter'); await idle();
    { const v = await last(); assert.ok(v.includes('x 와 견주면 증명 a·b·c 는 같습니다') && v.includes(`[${TX_PUB_INDEX.REG_ROOT}] REG_ROOT`) && v.includes('바뀜'), v); }
    { const v = await step('verify2'); assert.match(v, /await verify\(y\)\s*false/); assert.ok(v.includes('검증 컨트랙트가 거절했습니다')); }
    { const v = await step('send'); assert.ok(v.includes('되돌려졌습니다') && v.includes('NonceMismatch(') && v.includes('nonce 를 먼저 봅니다'), v); }
    assert.deepEqual(await p.$$eval('#steps .con-step.done', (l) => l.map((e) => e.dataset.step)), ['tx', 'show', 'roots', 'verify', 'swap', 'verify2', 'send']);
    // 세션 키의 counter(2026-12-07): 안내 한 줄을 넣고 Enter — 끝내지 않은 세션은 "살아 있음"·counter 0
    { const v = await step('session'); assert.ok(v.includes('세션 키의 counter') && v.includes('살아 있음') && v.includes('counter 0') && !v.includes('undefined'), v); }
    assert.deepEqual(await p.$$eval('#sessionSteps .con-step.done', (l) => l.map((e) => e.dataset.step)), ['session']);
    await shot(p, 'console_session_live');
    // 틀린 줄은 까닭과 자리를 말하고, 콘솔은 계속 쓴다. 도우미 밖의 것은 부르지 못한다(eval 이 아니다)
    for (const [line, want] of [['await nope(1)', '모르는 이름입니다: nope'], ['await verify(z)', 'z 가 아직 없습니다'], ['fetch("/user/config")', '모르는 이름입니다: fetch'], ['x.constructor', '이 이름은 쓸 수 없습니다'], ['1 + 1', '읽을 수 없는 글자입니다']]) {
      await p.fill('#cmd', line); await p.press('#cmd', 'Enter'); await idle();
      const v = await last(); assert.ok(v.includes('실행하지 못했습니다') && v.includes(want), `${line} → ${v}`);
    }
    await p.fill('#cmd', 'help()'); await p.press('#cmd', 'Enter'); await idle(); assert.ok((await last()).includes('쓸 수 있는 명령'));
    // ↑ 는 앞서 쓴 명령, 해시가 틀리면 넣지 않고 까닭을 말한다
    await p.press('#cmd', 'ArrowUp'); assert.equal(await p.inputValue('#cmd'), 'help()'); await p.press('#cmd', 'Escape'); assert.equal(await p.inputValue('#cmd'), '');
    await p.fill('#hashIn', '0x1234'); await p.click('#hashPut'); assert.equal(await p.inputValue('#cmd'), ''); assert.equal(await p.$eval('#hashNote', (e) => e.hidden), false);
    await shot(p, 'console_done');
    assert.deepEqual(errs, [], `페이지 오류·콘솔 오류: ${errs.join(' | ')}`);
    await p.close();
  });
  // 2026-11-30(사용자 결정 — 출금에 승인 버튼을 두지 않는다): 패스키 확인이 곧 승인이다. 승인 창이 그렇게 말하고 진행을 보이며, 패스키 창을 닫아도 창이 닫히지 않고 그 자리에서 다시 확인하거나 그만둘 수 있다
  await t('서비스 출금의 승인 창: 승인 버튼 없이 "패스키로 확인하면 보냅니다" — 패스키 창을 닫으면 같은 창에서 다시 확인해 보내거나, 그만두면 아무것도 보내지 않는다', async () => {
    // 다음 패스키 확인 한 번을 취소로 만든다(지갑 오리진의 표시 하나 — 승인 창이 같은 오리진이라 읽는다)
    await A.ctx.addInitScript(() => { const g = navigator.credentials.get.bind(navigator.credentials); navigator.credentials.get = (o) => { let c = null; try { c = localStorage.getItem('__cancelOnce'); if (c) localStorage.removeItem('__cancelOnce'); } catch { c = null; } return c ? Promise.reject(new DOMException('취소(테스트)', 'NotAllowedError')) : g(o); }; });
    google.setNextSub('google-user-A'); google.setNextClaims({ email: 'jihoo@example.com', email_verified: true });
    const { rpPage } = await startLogin(A.ctx, rp);
    await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
    await rpPage.fill('#txValue', TX_AMT); await fundShown(rpPage);
    const sendWithCancel = async () => { await rpPage.waitForFunction(() => document.getElementById('txBtn').dataset.tourBusy !== '1', null, { timeout: 30_000 }); await userPage.evaluate(() => localStorage.setItem('__cancelOnce', '1')); const [popup] = await Promise.all([A.ctx.waitForEvent('page'), rpPage.click('#txBtn')]); await popup.waitForSelector('#authTxRetryBtn', { timeout: 60_000 }); return popup; };
    // ① 취소 → 같은 창에서 다시 확인 → 보낸다
    let popup = await sendWithCancel();
    assert.ok((await text(popup, '#authStatus')).includes('아직 아무것도 보내지 않았습니다'), await text(popup, '#authStatus'));
    assert.equal(await popup.$eval('#authApproveBtn', (b) => b.checkVisibility()), false, '승인 버튼이 보인다');
    assert.ok((await text(rpPage, '#txVerdict')).includes('패스키로 확인하면 보냅니다'), `서비스 화면의 진행 표시: ${await text(rpPage, '#txVerdict')}`);
    assert.ok((await visibleText(popup)).includes('ETH'), '승인 창의 금액이 ETH 로 보이지 않는다');
    await shot(popup, 'popup_tx_retry'); await shot(rpPage, 'rp_tx_pending');
    await popup.click('#authTxRetryBtn');
    await waitText(rpPage, '#txVerdict', '보냈습니다', 120_000);
    if (!popup.isClosed()) await popup.waitForEvent('close', { timeout: 15_000 });   // 같은 이름의 창이 남아 있으면 다음 출금이 그 창을 다시 쓴다(새 창 이벤트가 없다)
    // ② 취소 → "보내지 않기" → 창이 바로 닫히고 서비스 화면은 보내지 않았다고 말한다
    const txs0 = (await idbDump(userPage)).txs.length;
    popup = await sendWithCancel();
    await Promise.all([popup.waitForEvent('close', { timeout: 15_000 }), popup.click('#authTxCancelBtn')]);
    await rpPage.waitForFunction(() => !(document.getElementById('txVerdict')?.textContent ?? '').includes('진행 중'), null, { timeout: 15_000 });
    assert.ok(!(await text(rpPage, '#txVerdict')).includes('보냈습니다'), await text(rpPage, '#txVerdict'));
    assert.equal((await idbDump(userPage)).txs.length, txs0, '그만둔 출금이 기록됐다');
    await rpPage.close();
  });
  await t('Google 에서 돌아온 조각을 다른 창에 붙여도(이 창이 시작한 로그인이 아니다) 발급되지 않는다', async () => {
    const before = (await cia.adminGet('/cia/accounts')).body.accounts.find((a) => String(a.uid) === UID_A).lastAuidS?.value;
    const token = await google.mint({ sub: 'google-user-A', nonce: 'wrap:' + 'ab'.repeat(32), extra: { email: 'jihoo@example.com', email_verified: true } });
    const page = await A.ctx.newPage(); const calls = [];
    page.on('request', (r) => { if (r.url().includes('/cia/issue')) calls.push(r.url()); });
    await page.goto(`${wallet.base}/?authorize=1#google_back=1&state=forged.state&id_token=${token}`);
    await waitText(page, '#authHint', '이어받지 못했습니다', 15_000);
    assert.equal(calls.length, 0, '발급 서버로 갔다'); assert.ok(!(await page.evaluate(() => location.href)).includes('id_token'), '토큰이 주소창에 남았다');
    assert.equal((await cia.adminGet('/cia/accounts')).body.accounts.find((a) => String(a.uid) === UID_A).lastAuidS?.value, before);
    await page.close();
  });
  await t('Google 에서 취소하면(토큰 없음) 서비스에 실패로 알리고 발급하지 않는다', async () => {
    const g0 = A.hits.get;
    const rpPage = await openRp(A.ctx, rp);
    // 대역 발급자가 토큰 대신 오류를 돌려주게: 인가 요청을 가로채 중계 화면으로 error 조각을 보낸다
    await A.ctx.route(`${google.authorizeUrl}**`, async (route) => { const u = new URL(route.request().url()); await route.fulfill({ status: 302, headers: { location: `${u.searchParams.get('redirect_uri')}#error=access_denied&state=${encodeURIComponent(u.searchParams.get('state'))}` } }); });
    try {
      const [popup] = await Promise.all([A.ctx.waitForEvent('page'), clickLogin(rpPage)]);
      await waitText(rpPage, '#verdict', 'Google', 60_000);
      await shot(rpPage, 'rp_login_failed');
      assert.ok(!(await text(rpPage, '#verdict')).includes('로그인 성공')); assert.equal(A.hits.get, g0, '패스키를 묻지 않는다');
      await popup.close().catch(() => {});
    } finally { await A.ctx.unroute(`${google.authorizeUrl}**`); }
    await rpPage.close();
  });
  // ---- Task 6: 홈페이지·화면 문구 ----
  await t('홈: 사용자용 세 단계·운영자용 세 단계·전체 플로우 링크가 있고, 링크가 맞다', async () => {
    const page = await A.ctx.newPage(); await page.goto(`${wallet.base}/`); await page.waitForSelector('#homeGuide:not([hidden])', { timeout: 15_000 });
    const c = (await wallet.get('/user/config')).body;
    assert.equal(await page.$$eval('#homeUserSteps li', (l) => l.length), 3); assert.equal(await page.$$eval('#homeOpSteps li', (l) => l.length), 2, '운영자 칸은 두 단계 — 등록 신청·zk 로그인 버튼(2026-11-27, 관리자 승인 단계는 없다)');
    const hrefs = await page.$$eval('#homeGuide a', (as) => as.map((a) => a.href));
    for (const want of [`${new URL(wallet.base).origin}/common/flow.html`, `${c.ciaUrl}/admin`]) assert.ok(hrefs.includes(want), `${want} 링크가 없다: ${j(hrefs)}`);
    for (const h of hrefs) { const r = await fetch(h); assert.equal(r.status, 200, `${h} → ${r.status}`); }
    assert.ok((await text(page, '#homeGuide')).includes('Google'), '사용자 단계에 Google 이 없다');
    // 2026-11-26(사용자 요청): 관리자 화면은 운영자 안내 안이 아니라 따로 둔 버튼이다
    const adm = await page.$eval('#homeAdminLink', (a) => ({ href: a.href, text: a.textContent.trim(), inOp: !!a.closest('#homeOpSteps'), ghost: a.classList.contains('btn-ghost') }));
    assert.deepEqual(adm, { href: `${c.ciaUrl}/admin`, text: '관리자 화면', inOp: false, ghost: true });
    const box = await page.evaluate(() => { const r = (s) => document.querySelector(s).getBoundingClientRect(); const c = r('#homeGuide'), a = r('#homeAdminLink'), h = r('#homeGuide h3'); return { right: c.right - a.right, top: a.top - c.top, sameRow: a.top < h.bottom && a.bottom > h.top, leftOfIt: h.right <= a.left }; });
    assert.ok(box.right >= 0 && box.right < 40 && box.top < 40 && box.sameRow && box.leftOfIt, `카드 오른쪽 위가 아니다: ${j(box)}`);
    assert.deepEqual(await page.$$eval('#homeOpSteps a', (as) => as.map((a) => ({ href: a.href, text: a.textContent }))), [{ href: `${c.ciaUrl}/rp`, text: '운영자 화면' }], '운영자 안내의 링크는 운영자 화면(/rp) 하나다(이름으로 보인다 — 2026-11-30) — 관리자 화면 링크는 없다');
    // 2026-11-24(사용자 요청): 홈에는 "zk-Delegation 쓰는 법" 만 — 세션 관리는 /user(링크가 있다)
    assert.ok(hrefs.includes(`${new URL(wallet.base).origin}/user`), `/user 링크가 없다: ${j(hrefs)}`);
    // 스펙 home-and-account-recovery 1.2a — H2: 사용자 1단계 뒤에 서비스 링크(설정의 rpServices — 승인된 서비스의 이름·주소), H5: 탭 제목
    const svc = await page.$$eval('#homeSvcLinks a', (as) => as.map((a) => ({ name: a.textContent.trim(), href: a.href })));
    assert.deepEqual(svc.map((x) => x.name).sort(), [info1.name, info2.name].sort(), j(svc));
    assert.deepEqual(svc.map((x) => new URL(x.href).origin).sort(), [new URL(rp.base).origin, new URL(rp2.base).origin].sort(), j(svc));
    assert.equal(await page.title(), 'zkIdP — 홈');
    await page.waitForTimeout(1500);
    const shown = await page.evaluate(() => [...document.querySelectorAll('#mainView > section')].filter((e) => e.checkVisibility()).map((e) => e.id));
    assert.deepEqual(shown, ['homeGuide'], j(shown));
    await page.close();
  });
  // 2026-12-18(사용자 동의 — /user 의 10분 무동작 잠금을 없앤다): 시간으로는 잠기지 않는다 — 옛 시험은 "10분이 지난 것처럼" 하면 잠긴다고 보았다
  await t('/user: 처음에는 잠겨 있고 패스키로 연다 — 새로고침은 열린 채, "잠그기" 로 잠기고 시간으로는 잠기지 않는다', async () => {
    const page = await A.ctx.newPage(); await page.goto(`${wallet.base}/user`);
    await page.waitForSelector('#userLockCard', { state: 'visible', timeout: 15_000 });
    const shown = () => page.evaluate(() => [...document.querySelectorAll('#mainView > section')].filter((e) => e.checkVisibility()).map((e) => e.id));
    assert.deepEqual(await shown(), ['userLockCard'], '잠긴 화면에 다른 카드가 보인다');
    const g0 = A.hits.get; await page.click('#userUnlockBtn');
    await page.waitForSelector('#sessionsCard', { state: 'visible', timeout: 15_000 }); assert.equal(A.hits.get - g0, 1, j(A.hits));
    { const s = await shown(); assert.ok(!s.includes('userLockCard') && !s.includes('homeGuide') && !s.includes('identityCard') && s.includes('userBar'), j(s));
      // 2026-11-25(사용자 요청): 내 신원 카드는 없다 — 속성은 "내 속성" 카드에서
      assert.ok(s.includes('attrCard'), j(s)); assert.equal(await page.$$eval('#storagePanel #pkAttrLink', (l) => l.length), 0); assert.ok(!(await visibleText(page)).includes('내 신원'));
      { const w = (id) => page.$eval(`#${id}`, (e) => e.getBoundingClientRect().width); const full = await w('flowCard'); for (const id of ['sessionsCard', 'storagePanel']) assert.ok(Math.abs((await w(id)) - full) < 2, `${id} 가 전체 폭이 아니다`); }
      await shot(page, 'user_open');
    // "로그인 전체 플로우" 카드(2026-11-29): 래퍼의 로그인에 있는 단계만 그린다 — 한 장 그림(/common/flow.html)과 같다. π_IdP·난수 n·uid 전송은 없고, Google 확인과 사본 읽기가 있다
    { await page.evaluate(() => { const d = document.getElementById('flowDetails'); if (d) d.open = true; });
      await page.waitForFunction(() => (document.getElementById('flowFigure')?.textContent ?? '').length > 50, null, { timeout: 15_000 });
      const ft = await text(page, '#flowFigure');
      for (const w of ['Google 계정으로 본인 확인', '저장해 둔 속성 읽기', '영지식 증명 π_RP 만들기']) assert.ok(ft.includes(w), `플로우 카드에 "${w}" 단계가 없다`);
      for (const w of ['π_IdP', '난수 뽑기']) assert.ok(!ft.includes(w), `플로우 카드에 래퍼에 없는 "${w}" 가 있다`);
      await shot(page, 'user_flow_open'); }
      assert.ok(!s.includes('demoCard'), `시연 카드는 ?demo=1 일 때만: ${j(s)}`); }   // H3
    assert.equal(await page.title(), 'zkIdP — 사용자 페이지');   // H5
    assert.equal(await page.evaluate(() => document.getElementById('attr4')?.checkVisibility() === true || document.getElementById('attr5')?.checkVisibility() === true), false, '"미사용" 칸이 보인다');   // H4
    await page.reload(); await page.waitForSelector('#sessionsCard', { state: 'visible', timeout: 15_000 }); assert.equal(A.hits.get - g0, 1, '새로고침에 패스키를 다시 물었다');
    await page.goto(`${wallet.base}/user?demo=1`); await page.waitForSelector('#demoCard', { state: 'visible', timeout: 15_000 });   // H3: ?demo=1 이면 시연 카드
    await page.click('#userLockBtn'); await page.waitForSelector('#userLockCard', { state: 'visible', timeout: 5_000 }); assert.deepEqual(await shown(), ['userLockCard']);
    await page.click('#userUnlockBtn'); await page.waitForSelector('#sessionsCard', { state: 'visible', timeout: 15_000 });
    await page.evaluate(() => sessionStorage.setItem('mode3_user_unlock_until', String(Date.now() - 1)));   // 옛 값(만료 시각)이 지난 것 — 2026-12-18 부터는 열림 표시일 뿐이다
    await page.waitForTimeout(2500);   // 1초마다 다시 그리는 것이 두 번 넘게 돈다
    assert.equal(await page.evaluate(() => document.body.dataset.wrapView), 'open', '시간이 지났다고 잠겼다'); assert.equal(await page.$eval('#userLockCard', (e) => e.checkVisibility()), false);
    assert.equal((await text(page, '#userBar')).includes('10분'), false, await text(page, '#userBar'));
    await page.close();
  });
  // 2026-12-18(사용자 동의 — /user 의 10분 무동작 잠금을 없앤다): 열린 화면은 패스키로 얻은 salt 를 계속 든다(그전에는 10분 — HOLD_MS) — 11분이 지난 것처럼 해도 속성 저장이 패스키를 다시 묻지 않는다.
  // "잠그기" 를 누르면 버린다 — 다시 열 때 패스키 한 번(그 뒤의 저장은 묻지 않는다)
  await t('/user 는 시간으로 잠기지 않는다: 11분이 지난 것처럼 해도 열린 채이고 속성 저장이 패스키를 다시 묻지 않는다 — "잠그기" 뒤 다시 열 때 패스키 한 번', async () => {
    const T = await newBrowserWith('d7'.repeat(32)), uidT = uidOf(google.provider, 'google-user-lockT');
    try {
      google.setNextSub('google-user-lockT'); google.setNextClaims({ email: 'lock@example.com', email_verified: true });
      { const { rpPage, popup } = await startLogin(T.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000); await rpPage.close(); }
      const page = await openUser(await T.ctx.newPage()); await page.waitForSelector('#wa_country');
      const g0 = T.hits.get;
      // 11분 뒤처럼: 화면·코어가 쓰는 시계(Date.now)를 앞당긴다
      await page.evaluate(() => { const real = Date.now.bind(Date), off = 11 * 60_000; Date.now = () => real() + off; });
      await page.waitForTimeout(2500);
      assert.equal(await page.evaluate(() => document.body.dataset.wrapView), 'open', '11분이 지났다고 잠겼다');
      const save = async (year) => { await page.evaluate(() => { const v = document.getElementById('attrCardVerdict'); v.__verdictArgs = null; v.className = ''; v.textContent = ''; }); await page.fill('#wa_birthYear', year); await page.selectOption('#wa_country', 'KR'); await page.click('#attrSaveBtn'); await waitText(page, '#attrCardVerdict', '저장했습니다', 150_000); };
      await save('1991');
      assert.equal(T.hits.get - g0, 0, `열린 화면의 저장이 11분 뒤에 패스키를 다시 물었다: ${j(T.hits)}`);
      await page.click('#userLockBtn'); await page.waitForSelector('#userLockCard', { state: 'visible', timeout: 5_000 });
      await page.click('#userUnlockBtn'); await page.waitForFunction(() => document.body.dataset.wrapView === 'open', null, { timeout: 30_000 });
      assert.equal(T.hits.get - g0, 1, `잠근 뒤 다시 열 때 패스키를 한 번 묻지 않았다: ${j(T.hits)}`);
      await page.waitForSelector('#wa_country'); await save('1992');
      assert.equal(T.hits.get - g0, 1, `다시 연 뒤의 저장이 패스키를 또 물었다: ${j(T.hits)}`);
      await page.close();
    } finally { await T.ctx.close(); await cia.adminPost('/cia/account/delete', { uid: uidT }).catch(() => {}); }
  });
  await t('래퍼 방식의 화면 어디에도 옛 이름 "zkWrapper"·"인증 창"·"π_IdP"·"비밀번호" 가 없다(홈·승인 창·서비스·운영자·관리자·전체 플로우)', async () => {
    const c = (await wallet.get('/user/config')).body; const hits = [];
    assert.ok(Array.isArray(popupBanned), '승인 창의 글자를 모으지 못했다'); for (const h of popupBanned) hits.push(`승인 창 ${h}`);
    for (const [name, url] of [['홈', `${wallet.base}/`], ['사용자', `${wallet.base}/user`], ['서비스', `${rp.base}/`], ['zkTWO', `${rp2.base}/`], ['운영자', `${c.ciaUrl}/rp`], ['관리자', `${c.ciaUrl}/admin`], ['전체 플로우', `${wallet.base}/common/flow.html`]]) {
      const page = await A.ctx.newPage(); await page.goto(url); await page.waitForLoadState('networkidle').catch(() => {}); await page.waitForTimeout(800);
      // 화면의 래퍼 표기는 서버 상태(/mode3/health 의 wrapper)를 읽은 뒤 켜진다 — 그 표시가 붙을 때까지 기다린다(서비스 페이지는 자기 서버의 상태를 읽으므로 붙지 않는다)
      if (name !== '서비스' && name !== 'zkTWO') await page.waitForFunction(() => document.documentElement.dataset.wrapper === '1', null, { timeout: 15_000 }).catch(() => {});
      for (const h of bannedIn(await visibleText(page), name === '운영자' || name === '관리자' ? BANNED_STAFF : BANNED)) hits.push(`${name} ${h}`);
      if (name === '운영자' || name === '관리자') {
        // 2026-11-26: 두 화면은 서로 이어지지 않는다(홈에서는 관리자 화면이 운영자 안내와 떨어진 버튼이다 — 아래 홈 검사) — 상단 바에는 이름만 있고, 화면 어디에도 상대 화면·내 계정 링크가 없다(숨긴 것도 없다)
        const nav = await page.evaluate(() => ({ bar: document.querySelectorAll('.idp-nav a').length, brand: document.querySelector('.idp-nav .brand')?.checkVisibility() ?? false, cross: [...document.querySelectorAll('a[href]')].filter((a) => !a.getAttribute('href').startsWith('#')).map((a) => new URL(a.href, location.href).pathname.replace(/\/+$/, '')).filter((x) => ['/rp', '/admin', '/user'].includes(x)) }));
        assert.deepEqual(nav.bar, 0, `${name} 상단 메뉴`); assert.ok(nav.brand, `${name} 이름 줄`);
        if (nav.cross.length) hits.push(`${name} 화면에 다른 화면 링크 ${JSON.stringify(nav.cross)}`);
      }
      await shot(page, `page_${['홈', '사용자', '서비스', 'zkTWO', '운영자', '관리자'].indexOf(name)}_${{ 홈: 'home', 사용자: 'user_locked', 서비스: 'rp', zkTWO: 'rp2', 운영자: 'operator', 관리자: 'admin_gate' }[name] ?? 'x'}`);
      if (process.env.MODE3_SHOT_DIR && ['홈', '사용자', '서비스'].includes(name)) { await page.setViewportSize({ width: 390, height: 800 }); await page.waitForTimeout(300); await shot(page, `narrow_${{ 홈: 'home', 사용자: 'user_locked', 서비스: 'rp' }[name]}`);
        const wide = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth); if (wide > 2) hits.push(`${name} 화면이 좁은 폭(390px)에서 옆으로 ${wide}px 넘친다`); }
      await page.close();
    }
    assert.deepEqual(hits, []);
  });
  // 2026-11-23(사용자 요청, C): 세션마다 "이 세션 끝내기" 버튼이 있다(2026-12-07 부터 패스키 — 세션 키의 서명으로 PPID 계정에 기록한다).
  // 계정 자기 폐기(π_IdP·비밀번호를 쓴다)는 여전히 없고 안내만 있다(최종 검토 I-1).
  // 2026-11-24(스펙 home-and-account-recovery 2부): 비밀번호를 묻는 옛 "계정 자기 폐기" 버튼은 없고, 그 자리에 Google 확인으로 하는 "내 계정 폐기" 가 있다
  await t('래퍼 방식의 /user: 세션마다 "이 세션 끝내기" 버튼이 있고, 비밀번호를 묻는 옛 계정 폐기 버튼 대신 "내 계정 폐기" 가 있다', async () => {
    const page = await openUser(await A.ctx.newPage());
    await page.waitForFunction(() => document.querySelectorAll('#sessionActions button.danger').length > 0, null, { timeout: 15_000 }).catch(() => {});
    const st = await page.evaluate(() => ({ cards: document.querySelectorAll('#sessionActions dl').length,
      endBtns: [...document.querySelectorAll('#sessionActions button')].filter((b) => b.offsetParent !== null && /세션 끝내기/.test(b.textContent)).length,
      selfRevoke: document.getElementById('selfRevokeBtn')?.offsetParent !== null, notes: document.getElementById('wrapRevokeAccountBtn')?.checkVisibility() === true ? 1 : 0,
      sessionNotes: [...document.querySelectorAll('#sessionActions .wrap-revoke-note')].filter((e) => e.offsetParent !== null).length }));
    assert.ok(st.cards >= 1, '세션이 그려지지 않았다: ' + j(st));
    assert.equal(st.endBtns, st.cards, j(st)); assert.equal(st.sessionNotes, 0, j(st));
    assert.equal(st.selfRevoke, false, j(st)); assert.ok(st.notes >= 1, j(st));
    await page.close();
  });
  // 2026-11-24(화면 점검 5번): 홈이 길다 — 영지식 증명 표·시연 버튼·공개할 속성 조건은 처음에 접어 두고, 편 상태만 이 브라우저에 기억한다.
  // 2026-12-25: "공개할 속성 조건" 상자는 없어졌다(체인 위 속성 공개를 뺐다) — 남은 둘의 접힘만 보고, 그 상자·"Selective disclosure proof 보내기" 가 문서에 없는지 본다
  await t('래퍼 방식의 홈: 영지식 증명 표·시연 버튼은 처음에 접혀 있고 편 상태는 새로고침해도 남는다 — "트랜잭션 보내기" 카드에 공개할 속성 조건 상자·조건 증명 버튼이 없다', async () => {
    const KEYS = ['mode3_proofs_open', 'mode3_demo_open'];
    const page = await openUser(await A.ctx.newPage(), '?demo=1');
    await page.evaluate((ks) => { for (const k of ks) localStorage.removeItem(k); }, KEYS);
    await page.reload(); await page.waitForSelector('#sessionsCard', { state: 'visible', timeout: 15_000 });
    await page.waitForFunction(() => /\d+개/.test(document.querySelector('#proofsFold > summary')?.textContent ?? ''), null, { timeout: 15_000 });
    const st = await page.evaluate(() => { const vis = (id) => document.getElementById(id)?.checkVisibility() === true;   // 닫힌 <details> 안도 offsetParent 는 있다(Chrome) — checkVisibility 로 본다
      return { proofs: document.getElementById('proofsFold').open, demo: document.getElementById('demoFold').open, list: vis('proofsList'), fake: vis('demoFakeProofBtn'),
        gone: ['discloseBox', 'claimBtn', 'discLo0', 'dk0', 'setSlot', 'setMembers'].filter((id) => document.getElementById(id) !== null) }; });
    assert.deepEqual(st, { proofs: false, demo: false, list: false, fake: false, gone: [] }, j(st));
    { const card = await text(page, '#txCard'); assert.ok(!/Selective disclosure|공개할 속성 조건/.test(card), `거래 카드에 조건 공개의 글자가 남았다: ${card.replace(/\s+/g, ' ').slice(0, 200)}`); }
    await page.click('#proofsFold > summary'); await page.click('#demoFold > summary');
    // toggle 이벤트는 비동기라 클릭 직후 새로고침하면 저장 전일 수 있다 — 기억된 뒤에 새로고침한다
    await page.waitForFunction(() => localStorage.getItem('mode3_proofs_open') === '1' && localStorage.getItem('mode3_demo_open') === '1', null, { timeout: 5_000 });
    await page.reload(); await page.waitForSelector('#sessionsCard', { state: 'visible', timeout: 15_000 });
    await page.waitForFunction(() => document.getElementById('demoFakeProofBtn')?.checkVisibility() === true && document.querySelector('#proofsList .proof-view')?.checkVisibility() === true, null, { timeout: 15_000 })
      .catch(async (e) => { const d = await page.evaluate(() => ({ proofs: document.getElementById('proofsFold')?.open, demo: document.getElementById('demoFold')?.open, ls: [localStorage.getItem('mode3_proofs_open'), localStorage.getItem('mode3_demo_open')], sum: document.querySelector('#proofsFold > summary')?.textContent, list: document.getElementById('proofsList')?.textContent.slice(0, 80) })); throw new Error(`${e.message} ${j(d)}`); });
    await page.evaluate((ks) => { for (const k of ks) localStorage.removeItem(k); }, KEYS);
    await page.close();
  });
  // /user 의 "이 세션 끝내기"(2026-12-07 스펙 no-rcl §8): 확인 창 → 패스키 한 번(세션 키를 꺼낸다) → 서비스가 PPID 계정의 endSession 을 중계 → 결과. Google 에 가지 않는다.
  const endSessionOnHome = async (page, arid) => {
    // 이미 열린 /user 면 다시 불러오지 않는다 — 사례가 그 페이지에 건 장치(패스키 취소 표시·진행 줄 기록)가 남게
    const onUser = await page.evaluate(() => location.pathname === '/user' && document.body.dataset.wrapView === 'open').catch(() => false);
    if (!onUser) await openUser(page);
    const d = await idbDump(page);
    const [r_s, s] = Object.entries(d.sessions ?? {}).find(([, v]) => String(v.arid) === String(arid)) ?? [];
    assert.ok(r_s, `홈에 그 서비스의 세션이 없다: ${j(Object.values(d.sessions ?? {}).map((v) => v.arid))}`);
    await page.waitForFunction((pp) => [...document.querySelectorAll('#sessionActions dd code')].some((e) => e.title === pp), s.PPID, { timeout: 15_000 });
    await page.evaluate((pp) => { const box = [...document.querySelectorAll('#sessionActions > div')].find((b) => [...b.querySelectorAll('dd code')].some((e) => e.title === pp)); [...box.querySelectorAll('button')].find((b) => /세션 끝내기/.test(b.textContent)).click(); }, s.PPID);
    return { r_s, s };
  };
  const consoleH = createConsoleHelpers({ provider: chainRead });
  /** 그 브라우저의 지갑 세션 가운데 C_u(cf) 위에 발급된 것의 r_s — zkIdP 는 세션을 기록하지 않으므로(2026-12-07) 세션이 사는지는 그 자격증명이 지금 C_u 의 것인지로 본다(2026-12-08). */
  const liveOn = async (B, cf) => { const pg = await B.ctx.newPage(); await pg.goto(`${wallet.base}/user`); const d = await idbDump(pg); await pg.close(); return Object.entries(d.sessions ?? {}).filter(([, x]) => String(x.credential?.Cf_u) === String(cf)).map(([k]) => k).sort(); };
  const googleTrips = (B, n0) => B.reqs.slice(n0).filter((r) => r.url.startsWith(google.authorizeUrl));
  await t('세션 끝내기: 패스키 창을 닫으면 끝내지 않는다 — 결과 칸이 까닭("패스키 확인을 취소했습니다")을 말하고, 세션·세션 키가 남고 체인의 counter 도 0, Google 로 가지 않는다', async () => {
    const page = await openUser(await A.ctx.newPage()), n0 = A.reqs.length;
    await page.evaluate(() => localStorage.setItem('__cancelOnce', '1'));   // 다음 패스키 확인 한 번을 취소로(출금 사례가 이 브라우저에 건 장치)
    const { r_s, s } = await endSessionOnHome(page, info2.arid);
    await waitText(page, '#sessionVerdict', '세션을 끝내지 못했습니다', 30_000);   // 버튼·확인 창·성공 문구와 같은 말("끝내기")로 실패도 말한다(2026-11-29)
    // 2026-12-08(남긴 지적 B12): 제목만이 아니라 까닭 — 사유 passkey_cancelled 의 문장
    await waitText(page, '#sessionVerdict', '패스키 확인을 취소했습니다', 5_000);
    assert.ok(A.dialogs.at(-1)?.includes('zkTWO') && A.dialogs.at(-1)?.includes('되돌릴 수 없습니다') && !A.dialogs.at(-1)?.includes('Google'), `확인 창: ${A.dialogs.at(-1)}`);
    { const d = await idbDump(page); assert.ok(d.sessions?.[r_s], '끝내지 못했는데 지갑에서 세션이 지워졌다'); assert.ok(d[`sk:${r_s}`], '끝내지 못했는데 세션 키(암호문)가 지워졌다'); }
    assert.equal((await consoleH.session({ account: s.account, pk_i: s.pk_i })).bound, '0', '체인에서 끝났다');
    assert.deepEqual(googleTrips(A, n0), [], 'Google 로 갔다'); assert.equal(new URL(page.url()).pathname, '/user');
    await shot(page, 'user_session_end_cancelled');
    await page.close();
  });
  // 2026-12-08(남긴 지적 B12·B17): 끝내기가 실패한 경우마다 결과 칸의 문장 — 서비스의 응답을 가로채 만든다(서비스로 보내지 않아 체인에는 아무것도 없다)
  await t('세션 끝내기가 실패한 문장: 서비스에 닿지 않음(rp_unreachable)·체인에서 확인되지 않음(unconfirmed)·체인을 못 읽음(chain_unavailable) — 세션·세션 키가 남고 counter 는 0', async () => {
    const page = await openUser(await A.ctx.newPage());
    const cases = [
      ['rp_unreachable', (route) => route.abort('connectionrefused'), '서비스에 닿지 않아 끝내지 못했습니다'],
      ['unconfirmed', (route) => route.fulfill({ status: 200, contentType: 'application/json', body: j({ ok: true, txHash: '0x' + 'ab'.repeat(32), atNonce: '0', already: false }) }), '서비스는 끝냈다고 답했지만 체인에서 아직 확인되지 않았습니다'],
      ['chain_unavailable', (route) => route.fulfill({ status: 503, contentType: 'application/json', body: j({ ok: false, reason: 'chain_unavailable' }) }), '다시 누르세요: 아직 끝나지 않았으면 끝내고, 이미 끝났으면 계정이 그 끝내기 거래를 거절하고, 결과 칸이 이 세션이 이미 끝났다고 알립니다.'],   // 2026-12-20(9부 검토 판정 N13 — B M6): 다시 누르면 끝내기 거래가 나간다(2차 Q13: 꼬리를 확정으로)
    ];
    for (const [name, handler, needle] of cases) {
      // 앞 시도의 버튼 잠금은 결과를 그린 뒤 목록을 다시 그리며 풀린다 — 풀린 버튼을 누른다(잠긴 버튼의 click 은 아무 일도 하지 않는다)
      await page.waitForFunction(() => { const bs = [...document.querySelectorAll('#sessionActions button')]; return bs.length > 0 && !bs.some((b) => b.disabled); }, null, { timeout: 15_000 });
      await page.route('**/api/mode3/session/end', handler);
      try {
        const { r_s, s } = await endSessionOnHome(page, info2.arid);
        await waitText(page, '#sessionVerdict', needle, 30_000);
        const v = await text(page, '#sessionVerdict');
        assert.ok(v.includes('세션을 끝내지 못했습니다') && v.includes('그대로입니다'), `${name}: ${v}`);
        if (name === 'chain_unavailable') assert.ok(!/hardhat|\.env|CIA_LOG_ADDRESS/.test(v), `${name}: 끝내기 결과에 설정 안내가 나왔다: ${v}`);
        const d = await idbDump(page); assert.ok(d.sessions?.[r_s], `${name}: 세션이 지워졌다`); assert.ok(d[`sk:${r_s}`], `${name}: 세션 키가 지워졌다`);
        assert.equal((await consoleH.session({ account: s.account, pk_i: s.pk_i })).bound, '0', `${name}: 체인에서 끝났다`);
        await shot(page, `user_session_end_${name}`);
      } finally { await page.unroute('**/api/mode3/session/end'); }
    }
    await page.close();
  });
  /** 서비스 화면이 세션이 끝났다고 스스로 말하지 않는다(2026-12-10 스펙 §15.5): 3초 넘게 둔 뒤(2초 주기 확인이 한 번 넘게 돈다) 목록 대조를 한 번 더 부르고 본다 —
   *  띠·"로그아웃됨"·닫힌 로그인 안내가 없고 내 자산이 보인다. 2026-12-11(스펙 attr-save-retires-credential D11): 세션 띠(#sessionBar)는 문서에 아예 없다. */
  const assertServiceUnchanged = async (p, what) => {
    await p.bringToFront(); await p.waitForTimeout(3500);
    await p.evaluate(() => checkSessionAlive());
    const st = await p.evaluate(() => ({ bar: document.getElementById('sessionBar') !== null, assets: document.getElementById('assetsLoggedIn').checkVisibility(), login: document.getElementById('loginBtn').checkVisibility(), body: document.body.innerText }));
    assert.equal(st.bar, false, `${what}: 세션 띠가 있다`); assert.equal(st.assets, true, `${what}: 내 자산이 보이지 않는다`); assert.equal(st.login, false, `${what}: 로그인 버튼이 보인다(로그아웃 상태)`);
    for (const w of ['로그아웃됨', '세션이 끝났습니다', '닫혔습니다', '다시 확인해야', '세션 복구', '거절됐습니다', '받지 않았습니다']) assert.ok(!st.body.includes(w), `${what}: "${w}" 가 보인다`);
  };
  /** 서비스 화면의 출금(value, 기본 0 ETH)이 체인에서 거절되기를 기다린다(needle — 결과 칸의 제목). 승인 창이 닫히기 전에 "거래가 거절됐습니다" 를 말했는지도 본다.
   *  2026-12-11(스펙 D11): 그전에는 거절 뒤 맨 위에 "세션 복구" 띠가 떴다 — 그 뒤(12-11~12-17)에는 띠 없이 로그아웃된 화면이었다.
   *  2026-12-18(사용자 지시 "멋대로 로그아웃하지 말고 로그아웃 버튼 누르기 전에는 항상 로그인 상태 유지"): 화면은 로그인 그대로이고 출금 칸(#txVerdict)에 거절 문장·거래 링크가 남는다 —
   *  누른 뒤 한 번이라도 로그아웃된 화면("로그인" 버튼)이 보였는지를 MutationObserver 로 적는다(loggedOutSeen). */
  const withdrawRejected = async (p, ctx, needle = '거래가 거절됐습니다', value = TX_AMT) => {   // 0 은 이제 bad_amount(점검 A#16)
    await p.bringToFront();
    await p.evaluate(() => {
      window.__loggedOutSeen = false; window.__ob?.disconnect();
      const seen = () => { if (document.getElementById('loginBtn')?.checkVisibility()) window.__loggedOutSeen = true; };
      window.__ob = new MutationObserver(seen); window.__ob.observe(document.body, { subtree: true, childList: true, attributes: true, characterData: true });
      const v = document.getElementById('txVerdict'); v.__verdictArgs = null; v.className = ''; v.textContent = '';   // 앞 누름의 같은 문장을 새 결과로 오인하지 않게
    });
    await p.fill('#txValue', value);
    const [popup] = await Promise.all([ctx.waitForEvent('page'), p.click('#txBtn')]);
    // 승인 창은 페이지를 옮겨 가다(로드 중) 닫힌다 — 한 번의 waitForFunction 은 옮겨 가는 사이 끊겨 거짓으로 끝났다. 닫힐 때까지 0.1초마다 직접 본다
    const popupSaw = (async () => { const end = Date.now() + 120_000; while (Date.now() < end && !popup.isClosed()) { try { if (await popup.evaluate(() => (document.body?.innerText ?? '').includes('거래가 거절됐습니다'))) return true; } catch { /* 옮겨 가는 중·닫힘 */ } await new Promise((r) => setTimeout(r, 100)); } return false; })();
    await p.waitForFunction((nd) => document.getElementById('txVerdict').classList.contains('bad') && document.getElementById('txVerdict').textContent.includes(nd), needle, { timeout: 120_000 })
      .catch(async (e) => { throw new Error(`${e.message} — 결과 ${j(await p.evaluate(() => [document.getElementById('txVerdict').innerText, document.getElementById('verdict').innerText, document.getElementById('loginBtn').checkVisibility()]))}`); });
    const saw = await popupSaw;
    // 승인 창은 답한 뒤 몇 초 있다 닫힌다 — 닫히기 전에 다시 누르면 같은 창을 다시 써 새 창이 열리지 않는다(다시 누르는 사례가 다음 창을 기다린다). 닫히기를 기다린다
    { const end = Date.now() + 20_000; while (!popup.isClosed() && Date.now() < end) await new Promise((r) => setTimeout(r, 200)); }
    return p.evaluate(async (sw) => {
      const v = document.getElementById('txVerdict'), a = v.querySelector('a');
      const me = (await fetch('/api/rp/me')).status;
      return { loggedOutSeen: window.__loggedOutSeen, text: v.innerText, link: a ? { href: a.href, title: a.title, text: a.textContent } : null, popupSaw: sw, me, saved: localStorage.getItem('mode3.rp.session'),
        bar: document.getElementById('sessionBar') !== null, assets: document.getElementById('assetsLoggedIn').checkVisibility(), login: document.getElementById('loginBtn').checkVisibility(),
        logout: document.getElementById('logoutBtn').checkVisibility(), loginCard: document.getElementById('assetsLoggedOut').checkVisibility(), loginVerdict: document.getElementById('verdict').innerText };
    }, saw);
  };
  /** 거절 뒤의 화면(2026-12-18 사용자 지시 — 그전 12-11 D11 에는 로그아웃된 화면이었다): 띠 없이 로그인 그대로 — 맨 위 "로그아웃"·내 자산이 보이고 "로그인"·로그인 카드는 숨는다,
   *  서비스도 그 세션과 쿠키 세션을 잊지 않았다(/api/rp/me 200), 이 브라우저의 저장된 세션도 남는다. 누른 뒤 한 번도 로그아웃된 화면이 되지 않았다. */
  const assertStillLoggedIn = (r, what) => {
    assert.equal(r.bar, false, `${what}: 세션 띠가 있다`); assert.equal(r.loggedOutSeen, false, `${what}: 거절 사이에 로그아웃된 화면이 됐다`);
    assert.equal(r.login, false, `${what}: "로그인" 버튼이 보인다(로그아웃 상태)`); assert.equal(r.logout, true, `${what}: "로그아웃" 버튼이 없다`); assert.equal(r.loginCard, false, `${what}: 로그인 카드가 보인다`); assert.equal(r.assets, true, `${what}: 내 자산이 숨었다`);
    assert.equal(r.me, 200, `${what}: 서비스가 쿠키 세션을 잊었다`); assert.notEqual(r.saved, null, `${what}: 저장된 세션이 지워졌다`);
  };
  /** 새로 고쳐도 로그인 그대로(2026-12-18) — 서비스가 그 세션을 잊지 않았으므로 저장된 세션을 되살린다(restoreSession). */
  const reloadStaysLoggedIn = async (p, what) => {
    await p.reload();
    await p.waitForFunction(() => document.getElementById('logoutBtn')?.checkVisibility() && document.getElementById('assetsLoggedIn')?.checkVisibility(), null, { timeout: 15_000 })
      .catch(async () => { throw new Error(`${what}: 새로 고치니 로그인된 화면이 아니다 — 로그인 버튼 ${await p.evaluate(() => document.getElementById('loginBtn').checkVisibility())}`); });
    await p.waitForTimeout(2500);   // 2초 주기 확인(checkSessionAlive)이 한 번 넘게 돈다
    assert.equal(await p.evaluate(() => document.getElementById('loginBtn').checkVisibility()), false, `${what}: 새로 고친 뒤 로그아웃 상태가 됐다`);
  };
  /** 끝난 세션으로 다시 하려면 "로그아웃" → "로그인"(2026-12-18 — 거절 문장의 할 일). 등록된 브라우저라 Google 계정 고르기 없이 패스키 한 번. as 는 다음 Google 로그인의 대역 설정. */
  const logoutThenLogin = async (p, as) => {
    await p.bringToFront(); await p.click('#logoutBtn'); await p.waitForFunction(() => document.getElementById('loginBtn').checkVisibility(), null, { timeout: 15_000 });
    as(); await clickLogin(p); await waitText(p, '#verdict', '로그인 성공', 120_000);
  };
  /** 사용자 페이지의 세션 상자(그 PPID 의 것) — 글, "끝냄" 줄, 끝내기 버튼이 있는지. 없으면 null. */
  const sessionBox = (page, pp) => page.evaluate((x) => {
    const b = [...document.querySelectorAll('#sessionActions > div')].find((y) => [...y.querySelectorAll('dd code')].some((e) => e.title === x)); if (!b) return null;
    return { text: b.innerText, ended: b.querySelector('.session-ended')?.textContent ?? null, endedHref: b.querySelector('.session-ended a')?.href ?? null, endBtn: [...b.querySelectorAll('button')].some((y) => /세션 끝내기/.test(y.textContent)) };
  }, pp);
  // 2026-12-10(스펙 §15.5, 사용자 지시 "세션 만료를 직접 표시하게 하지 말고, 트랜잭션이 거절되는 걸로"): 끝낸 세션은 목록에 "끝냄" 으로 남고, 서비스 화면은 아무 말도 하지 않는다 —
  // 출금이 체인에서 SessionBounded 로 거절되면 그때 결과 칸의 거절 문장·거래 링크, 그다음 로그아웃된 화면(2026-12-11 D11 — 그전에는 띠). (그전 사례: "서비스 화면은 '세션이 끝났습니다'" — 끝내면 곧 서비스 화면이 바뀌었다)
  // 2026-12-18(사용자 지시 "멋대로 로그아웃하지 말고 로그아웃 버튼 누르기 전에는 항상 로그인 상태 유지"): 거절 뒤에도 로그인 그대로 — 새로 고쳐도 그대로, 다시 누르면 같은 거절 거래, 세션은 지갑·서비스에 남는다
  await t('세션 끝내기: 확인 창 → 패스키 한 번 → "체인에 기록하는 중" → 결과에 거래 해시(탐색기 링크), 세션은 "끝냄" 으로 남는다 — 서비스 화면은 3초 넘게 그대로이고, 출금이 체인에서 SessionBounded 로 거절되면 그때 거절 문장·거래 링크, 화면은 로그인 그대로(새로 고쳐도) — 다시 누르면 같은 거절 거래, 그 세션은 목록에 남는다; Google 에 가지 않는다', async () => {
    // 앞 사례들(openRp)이 zkONE 에서 로그아웃했다 — 다시 로그인한다(끝낸 뒤에도 zkONE 세션이 남는지 본다)
    google.setNextSub('google-user-A'); google.setNextClaims({ email: 'jihoo@example.com', email_verified: true });
    const { rpPage } = await startLogin(A.ctx, rp);
    await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
    // zkTWO 에도 새로 로그인해 그 화면을 열어 둔다 — 끝낸 뒤 이 화면이 스스로 바뀌지 않는지 본다(앞 사례들의 가입으로 등록부 root 가 바뀌어 예전 zkTWO 로그인은 이미 "다시 확인" 상태다)
    google.setNextSub('google-user-A'); google.setNextClaims({ email: 'jihoo@example.com', email_verified: true });
    const { rpPage: p2 } = await startLogin(A.ctx, rp2);
    await waitText(p2, '#verdict', '로그인 성공', 120_000);
    await p2.waitForFunction(() => document.getElementById('assetsLoggedIn')?.checkVisibility() === true, null, { timeout: 15_000 });
    assert.equal(await p2.evaluate(() => document.getElementById('sessionBar')), null, '서비스 화면에 세션 띠가 있다(D11)');
    const page = await openUser(await A.ctx.newPage()), g0 = A.hits.get, n0 = A.reqs.length;   // /user 를 여는 패스키 한 번은 세지 않는다
    await page.evaluate(() => { const f = document.getElementById('sessionsCard'); f?.scrollIntoView(); });
    await shot(page, 'user_session_end_before');
    // 진행 줄을 눈으로 볼 수 있게 서비스의 응답만 5초 늦춘다(체인 기록을 기다리는 동안 보이는 화면 — 2초마다 목록을 다시 그리는 새로고침이 그 사이에 돈다)
    await page.route('**/api/mode3/session/end', async (route) => { await new Promise((r) => setTimeout(r, 5000)); await route.continue(); });
    const d0 = A.dialogs.length, endPosts = () => A.reqs.slice(n0).filter((r) => r.method === 'POST' && r.url.endsWith('/api/mode3/session/end')).length;
    // 결과 칸에 그려진 글을 차례로 모은다(그리는 함수를 감싼다 — 진행 줄이 빨리 바뀌어도 놓치지 않는다)
    await page.evaluate(() => { window.__sv = []; const D = window.Demo, orig = D.renderVerdict.bind(D); D.renderVerdict = (el, a) => { orig(el, a); if (el.id === 'sessionVerdict' && window.__sv.at(-1) !== el.textContent) window.__sv.push(el.textContent); }; });
    const { r_s, s } = await endSessionOnHome(page, info2.arid);
    await waitText(page, '#sessionVerdict', '체인에 기록하는 중', 15_000); await shot(page, 'user_session_ending');
    // 2026-12-07(검토 — 진행 중 재클릭): 목록이 다시 그려져도(2초 주기) 끝내는 중인 세션의 버튼은 끝내는 중 표시가 있고, 눌러도 아무것도 시작하지 않는다
    // 2026-12-18(사용자 지시 "다른 버튼들도 항상 활성화"): 그 버튼은 잠기지(disabled) 않는다 — data-busy 표시뿐이고 재클릭은 화면의 가드(끝내는 중인 r_s)가 무시한다
    const endBtnOf = (pp) => page.evaluate((x) => { const box = [...document.querySelectorAll('#sessionActions > div')].find((b) => [...b.querySelectorAll('dd code')].some((e) => e.title === x)); const b = box && [...box.querySelectorAll('button')].find((y) => /세션 끝내기/.test(y.textContent)); if (!b) return null; const old = b.dataset.t6old === '1'; b.dataset.t6old = '1'; return { disabled: b.disabled, busy: b.dataset.busy === '1', old }; }, pp);
    await endBtnOf(s.PPID);   // 지금 버튼에 표시를 해 둔다 — 다시 그려지면 표시가 없는 새 버튼이다
    await page.waitForFunction((x) => { const box = [...document.querySelectorAll('#sessionActions > div')].find((b) => [...b.querySelectorAll('dd code')].some((e) => e.title === x)); const b = box && [...box.querySelectorAll('button')].find((y) => /세션 끝내기/.test(y.textContent)); return b && b.dataset.t6old !== '1'; }, s.PPID, { timeout: 4_000 });
    { const st = await endBtnOf(s.PPID); assert.equal(st?.old, false, '목록이 다시 그려지지 않았다'); assert.ok(!st.disabled && st.busy, `다시 그린 버튼이 활성·끝내는 중 표시가 아니다: ${j(st)}`); }
    assert.ok((await text(page, '#sessionVerdict')).includes('체인에 기록하는 중'), '시험 전제: 아직 체인을 기다리는 중이다');
    // 끝내는 중에 다시 누른다 — 화면의 가드(끝내는 중인 r_s)가 확인 창·패스키·끝내기를 다시 시작하지 않는다(2026-12-08 남긴 지적 B12 — 아래에서 확인 창 한 번·요청 한 번을 본다)
    await page.evaluate((x) => { const box = [...document.querySelectorAll('#sessionActions > div')].find((b) => [...b.querySelectorAll('dd code')].some((e) => e.title === x)); const b = [...box.querySelectorAll('button')].find((y) => /세션 끝내기/.test(y.textContent)); b.click(); }, s.PPID);
    await new Promise((r) => setTimeout(r, 500));
    await waitText(page, '#sessionVerdict', 'zkTWO 세션을 끝냈습니다', 60_000);
    await page.unroute('**/api/mode3/session/end');
    assert.equal(A.dialogs.length - d0, 1, `확인 창이 다시 떴다: ${j(A.dialogs.slice(d0))}`); assert.equal(endPosts(), 1, '서비스로 끝내기 요청이 두 번 갔다');
    // 확인 창은 어느 서비스를 끝내는지와 되돌릴 수 없다는 것을 말하고, Google 을 말하지 않는다
    assert.equal(A.dialogs.at(-1), 'zkTWO 세션을 끝냅니다. 되돌릴 수 없습니다 — 다시 쓰려면 새로 로그인합니다.');
    // 진행 줄: 패스키 → 체인 → 결과
    { const seen = await page.evaluate(() => window.__sv); const i1 = seen.findIndex((x) => x.includes('패스키를 확인하는 중')), i2 = seen.findIndex((x) => x.includes('체인에 기록하는 중')), i3 = seen.findIndex((x) => x.includes('세션을 끝냈습니다')); assert.ok(i1 >= 0 && i2 > i1 && i3 > i2, j(seen)); }
    const v = await text(page, '#sessionVerdict');
    assert.ok(v.includes('계정이 이 세션 키의 거래를 더 받지 않습니다.'), v); assert.ok(!/H\(C_s\)|관리자|폐기 목록|Google/.test(v), v);
    assert.ok(v.includes('이 세션은 목록에 남아 있다가, 그 서비스에서 로그아웃하거나 다시 로그인하면 사라집니다.'), `세션이 남는다는 문장이 없다: ${v}`);   // 2026-12-18: 거절은 지우지 않는다
    const link = await page.$eval('#sessionVerdict a', (a) => ({ href: a.href, text: a.textContent, title: a.title, target: a.target }));
    assert.match(link.title, /^0x[0-9a-f]{64}$/); assert.equal(link.href, `${EXPLORER}/tx/${link.title}`); assert.equal(link.target, '_blank'); assert.ok(link.text.length < link.title.length, '해시를 줄여 보이지 않았다');
    const rc = await chainRead.getTransactionReceipt(link.title); assert.equal(rc?.status, 1, '결과의 거래가 체인에 없다');
    assert.equal(A.hits.get - g0, 1, `패스키는 세션 키를 꺼내는 한 번: ${j(A.hits)}`);
    assert.deepEqual(googleTrips(A, n0), [], 'Google 로 갔다'); assert.equal(new URL(page.url()).pathname, '/user');
    // 체인: 그 세션 키의 counter 가 적혔다(콘솔 도우미 session 이 읽는 값). 지갑: 세션·세션 키가 남고 ended 에 끝낸 nonce
    const account = s.account ?? (await accountAddr(info2.factoryAddress, s.PPID));
    const ss = await consoleH.session({ account, pk_i: s.pk_i });
    assert.equal(ss.ended, true, j(ss)); assert.equal(BigInt(ss.bound), BigInt(ss.c) + 1n); assert.ok(BigInt(ss.nonce) >= BigInt(ss.c));
    { const d = await idbDump(page); assert.ok(d.sessions?.[r_s], '끝낸 세션이 지갑에서 지워졌다(거래가 거절될 때까지 남아야 한다)'); assert.ok(d[`sk:${r_s}`], '끝낸 세션의 세션 키가 지워졌다');
      assert.equal(String(d.sessions[r_s].ended?.atNonce), String(ss.c), j(d.sessions[r_s].ended)); }
    // 세션 상자: "끝냄 — 체인에 기록됨(c = N)"(2026-12-24 고치기 F11 — 그전 "(nonce N)") 과 끝낸 거래의 링크, 끝내기 버튼은 남는다
    await page.waitForFunction((pp) => [...document.querySelectorAll('#sessionActions .session-ended')].some((e) => e.closest('div') && [...e.closest('div').querySelectorAll('dd code')].some((c) => c.title === pp)), s.PPID, { timeout: 15_000 });
    { const box = await sessionBox(page, s.PPID);
      assert.ok(box.ended?.startsWith(`끝냄 — 체인에 기록됨(c = ${ss.c})`), j(box)); assert.equal(box.endedHref, `${EXPLORER}/tx/${link.title}`, j(box)); assert.equal(box.endBtn, true, '끝낸 세션의 끝내기 버튼이 없다(2026-12-20 9부 M6 — 버튼을 미리 막지 않는다. 누르면 계정이 SessionAlreadyEnded 로 거절한다)');
      // 2026-12-11(D11): 유효 블록 줄이 없다 — "끝냄 — 체인에 기록됨" 은 사용자가 스스로 한 일의 기록이라 남는다
      assert.ok(!/블록 \d+까지|남음|유효 블록/.test(box.text), `끝낸 세션에 유효 블록 줄: ${box.text}`); }
    await page.waitForFunction(() => document.body.dataset.wrapView === 'open', null, { timeout: 15_000 }); await shot(page, 'user_session_ended');
    // 서비스 화면(zkTWO)은 아무 말도 하지 않는다 — 서비스도 그 세션을 잊지 않았다
    await assertServiceUnchanged(p2, '끝낸 뒤 zkTWO 화면');
    assert.ok((await rp2.get('/api/mode3/sessions')).body.sessions.some((x) => x.r_s === `${r_s.slice(0, 8)}…`), '서비스가 끝낸 세션을 잊었다');
    await shot(p2, 'rp_after_end_unchanged');
    // 출금 → 계정이 SessionBounded 로 거절(체인에 실패한 거래가 남는다) → 출금 칸의 거절 문장·거래 링크, 화면은 로그인 그대로(2026-12-18)
    const rj = await withdrawRejected(p2, A.ctx);
    await shot(p2, 'rp_tx_rejected_bounded');
    assert.ok(rj.text.includes(`계정이 이 세션 키의 거래를 받지 않았습니다 — 이 세션 키의 끝내기가 계정에 적혀 있습니다(c = ${ss.c}). 이 세션 키의 거래는 nonce ${ss.c} 부터 받지 않습니다.`), rj.text);
    assert.ok(rj.text.includes('잔액은 그대로입니다'), rj.text); assert.ok(rj.text.includes('"로그아웃" 을 누른 뒤 다시 로그인하세요'), `할 일("로그아웃" → 다시 로그인)이 없다: ${rj.text}`);
    assert.match(rj.link?.title ?? '', /^0x[0-9a-f]{64}$/, j(rj)); assert.equal(rj.link.href, `${EXPLORER}/tx/${rj.link.title}`);
    assert.equal((await chainRead.getTransactionReceipt(rj.link.title))?.status, 0, '거절된 거래가 체인에 실패한 거래로 남지 않았다');
    assertStillLoggedIn(rj, '끝낸 세션의 출금 뒤'); assert.equal(rj.loginVerdict.includes('거절'), false, `로그인 카드의 결과 칸에 판정을 복사했다: ${rj.loginVerdict}`);
    assert.equal(rj.popupSaw, true, '승인 창이 거절을 말하지 않았다');
    // 다시 누르면 같은 거절 — 2026-12-20(9부 M3) 부터 중계가 새 거래로 보내 계정이 다시 거절한다(그전에는 처음 거래의 해시로 repeat), 화면은 그대로
    let rj2Hash = null;
    { const rj2 = await withdrawRejected(p2, A.ctx); assert.match(rj2.link?.title ?? '', /^0x[0-9a-f]{64}$/, j(rj2)); assert.notEqual(rj2.link.title, rj.link.title, `다시 누른 거절이 처음 거래를 보였다: ${j(rj2.link)}`); rj2Hash = rj2.link.title;
      assert.equal((await chainRead.getTransactionReceipt(rj2.link.title))?.status, 0); assert.ok(rj2.text.includes(`(c = ${ss.c}). 이 세션 키의 거래는 nonce ${ss.c} 부터 받지 않습니다`), rj2.text); assertStillLoggedIn(rj2, '다시 누른 출금 뒤'); }
    await reloadStaysLoggedIn(p2, '끝낸 세션의 출금이 거절된 뒤');
    // 지갑·서비스에 그 세션이 남고, "보낸 트랜잭션" 에 사유가 붙는다(한 번만). 다른 서비스(zkONE)의 세션은 그대로
    await page.bringToFront();
    await page.waitForFunction((h) => [...document.querySelectorAll('#txsList tr')].some((tr) => [...tr.querySelectorAll('code')].some((c) => c.title === h) && tr.textContent.includes('거절됨(SessionBounded)')), rj.link.title, { timeout: 15_000 });
    { const d = await idbDump(page); assert.ok(d.sessions?.[r_s], '거절된 뒤 지갑이 세션을 지웠다'); assert.ok(Object.values(d.sessions ?? {}).some((x) => String(x.arid) === String(info1.arid)), 'zkONE 세션까지 지워졌다');
      assert.equal(d.txs.filter((x) => x.txHash === rj.link.title).length, 1, '같은 거절 거래가 보낸 거래 기록에 두 번 남았다'); assert.equal(d.txs.find((x) => x.txHash === rj.link.title)?.rejected, 'SessionBounded', j(d.txs.at(-1))); }
    { const box = await sessionBox(page, s.PPID); assert.ok(box?.ended?.startsWith('끝냄 — 체인에 기록됨'), `거절 뒤 세션 상자: ${j(box)}`); assert.equal(box.endBtn, true); }
    // 2026-12-24 지시문 3 H4: 끝낸 세션의 "이 세션 끝내기" 도 확인 창 — 보낸 거래까지 세어(D3) 더 낮은 c 로 열린 자리를 닫을 수 있는 되돌릴 수 없는 동작이다.
    // 취소하면 아무것도 보내지 않는다. 확인하면 끝내기가 나가 계정이 가린다 — 여기서는 출금이 거절돼 nonce 가 그대로라 같은 c(SessionAlreadyEnded)
    { const clickEnd = () => page.evaluate((x) => { const bx = [...document.querySelectorAll('#sessionActions > div')].find((b) => [...b.querySelectorAll('dd code')].some((e) => e.title === x)); [...bx.querySelectorAll('button')].find((y) => /세션 끝내기/.test(y.textContent)).click(); }, s.PPID);
      const n1 = A.reqs.length, dl = A.dialogs.length, ends = () => A.reqs.slice(n1).filter((r) => r.method === 'POST' && r.url.endsWith('/api/mode3/session/end')).length;
      A.dismissNext = 1; await clickEnd(); await new Promise((r) => setTimeout(r, 1500));
      assert.equal(A.dialogs.length - dl, 1, '끝낸 세션의 끝내기에 확인 창이 없다(H4)');
      assert.equal(A.dialogs.at(-1), 'zkTWO 세션은 이미 끝나 있습니다. 끝내기를 다시 보냅니다 — 계정에 적힌 c 보다 낮은 c 일 때만 적히고(아직 열려 있는 nonce 자리를 닫습니다), 적히면 되돌릴 수 없습니다.');
      assert.equal(ends(), 0, '확인 창을 취소했는데 끝내기를 보냈다');
      await clickEnd(); await waitText(page, '#sessionVerdict', '체인에서 거절됐습니다', 60_000);
      assert.equal(A.dialogs.length - dl, 2); assert.equal(ends(), 1);
      assert.ok((await text(page, '#sessionVerdict')).includes('이 세션 키는 이미 끝나 계정에 적혀 있습니다'), await text(page, '#sessionVerdict')); }
    assert.equal((await rp2.get('/api/mode3/sessions')).body.sessions.some((x) => x.r_s === `${r_s.slice(0, 8)}…`), true, '서비스가 거절된 세션을 잊었다');
    // 서비스 관리자 화면의 거래 목록: 그 거래의 상태 칸에 사유 — 관리자는 다른 사람이다(따로 띄운 브라우저. 이 사용자 브라우저의 요청 기록에 관리자 화면의 요청이 섞이지 않게)
    { const opCtx = await browser.newContext(), ap = await opCtx.newPage(); await ap.goto(`${rp2.base}/admin`); await ap.fill('#adminGate .gate-pwd', RP_ADMIN_SECRET); await ap.click('#adminGate .gate-form button[type=submit]');
      await ap.waitForFunction((h) => [...document.querySelectorAll('#txs tr')].some((tr) => tr.querySelector(`code[title="${h}"]`) && tr.textContent.includes('거절됨(SessionBounded)')), rj.link.title, { timeout: 15_000 })
        .catch(async (e) => { throw new Error(`${e.message} — ${(await text(ap, '#txs')).replace(/\s+/g, ' ').slice(0, 300)}`); });
      await shot(ap, 'rp_admin_tx_rejected'); await opCtx.close(); }
    // 체인 콘솔 화면에서도 같은 값을 본다 — 끝난 세션 키는 "끝남" 과 끝낸 nonce
    { const c = (await wallet.get('/user/config')).body, cp = await A.ctx.newPage();
      await cp.goto(`${c.walletOrigin}/common/console.html`); await cp.waitForFunction(() => window.__zkdConsole?.ready === true, null, { timeout: 30_000 });
      await cp.fill('#cmd', `await session({ account: '${account}', pk_i: '${s.pk_i}' })`); await cp.press('#cmd', 'Enter');
      await cp.waitForFunction(() => !document.querySelector('#cmd').disabled && !document.querySelector('.con-wait'), null, { timeout: 60_000 });
      const out = await cp.$eval('.con-entry:last-child', (e) => e.innerText);
      assert.ok(out.includes('끝남') && out.includes(`이 세션 키의 끝내기가 계정에 적혀 있습니다(c = ${ss.c})`), out);
      await shot(cp, 'console_session_ended'); await cp.close(); }
    await page.close(); await p2.close(); await rpPage.close();
  });
  // 2026-12-10(스펙 §15.5): 유효 블록이 지난 세션도 같다 — 지갑도 서비스 화면도 미리 판정하지 않고, 출금이 체인에서 Expired 로 거절될 때 안다.
  // 이 브라우저만 세션 수명을 짧게(유효 블록 = 지금 블록 + 20) 받아 블록을 조금만 캔다 — 등록부 root 의 나이 상한(maxRootAge)을 넘기지 않아 RootTooOld 보다 Expired 가 먼저다.
  // 2026-12-18(사용자 지시 — 로그아웃 버튼 전에는 로그인 유지): 거절 뒤에도 로그인 그대로(새로 고쳐도), 입금도 expired 문장·로그인 그대로, 다시 누르면 같은 거절 거래 — "로그아웃" → "로그인" 하면 출금이 된다
  await t('유효 블록이 지난 세션: 서비스 화면은 3초 넘게 그대로, 사용자 페이지의 세션 상자에 "만료"·유효 블록 줄이 없다 — 출금이 체인에서 Expired 로 거절되면 그때 거절 문장(유효 블록)·거래 링크, 로그인 그대로(새로 고쳐도); 다시 누르면 같은 거절 거래; 입금은 만료 문장·로그인 그대로; 세션은 목록에 남는다; "로그아웃" → "로그인" 하면 출금이 된다', async () => {
    const X = await newBrowserWith('e5'.repeat(32)), uidX = uidOf(google.provider, 'google-user-X');
    await X.ctx.route('**/user/config', async (r) => { const y = await r.fetch(); await r.fulfill({ response: y, json: { ...(await y.json()), ttlBlocks: 20, heightGrid: 1 } }); });
    try {
      google.setNextSub('google-user-X'); google.setNextClaims({ email: 'xan@example.com', email_verified: true });
      const { rpPage, popup } = await startLogin(X.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
      const up = await openUser(await X.ctx.newPage());
      const [r_s, s] = Object.entries((await idbDump(up)).sessions ?? {}).find(([, x]) => String(x.arid) === String(info1.arid)) ?? [];
      assert.ok(r_s, '지갑에 zkONE 세션이 없다');
      const mh = BigInt(s.credential.max_height), head = BigInt(await chainRead.getBlockNumber());
      assert.ok(mh > head && mh - head <= 25n, `시험 전제(짧은 수명): 유효 블록 ${mh}, 지금 ${head}`);
      await chainRead.send('hardhat_mine', [`0x${(mh - head + 1n).toString(16)}`]);
      // 사용자 페이지: 상자가 남고 끝나는 때를 말하지 않는다 — "만료" 도 유효 블록 줄("블록 N까지"·"남음")도 없다(2026-12-11 D11)
      await up.waitForFunction((x) => [...document.querySelectorAll('#sessionActions > div')].some((y) => [...y.querySelectorAll('dd code')].some((e) => e.title === x)), s.PPID, { timeout: 15_000 });
      { const box = await sessionBox(up, s.PPID); assert.ok(!/만료|블록 \d+까지|남음|유효 블록/.test(box.text), `세션 상자가 끝나는 때를 말한다: ${box.text}`); assert.equal(box.endBtn, true, '지난 세션에도 끝내기 버튼은 있다(끝낸 것이 아니다)'); }
      await shot(up, 'user_session_past_valid_block');
      // 서비스 화면은 아무 말도 하지 않는다(쿠키 세션의 읽기도 열려 있다)
      await assertServiceUnchanged(rpPage, '유효 블록이 지난 뒤');
      await shot(rpPage, 'rp_after_expiry_unchanged');
      const rj = await withdrawRejected(rpPage, X.ctx);
      await shot(rpPage, 'rp_tx_rejected_expired');
      assert.ok(rj.text.includes(`계정이 거래를 받지 않았습니다 — 이 세션의 유효 블록(${mh})이 지났습니다.`), rj.text); assert.ok(rj.text.includes('"로그아웃" 을 누른 뒤 다시 로그인하세요'), rj.text);
      assert.equal(rj.link?.href, `${EXPLORER}/tx/${rj.link?.title}`, j(rj));
      assert.equal((await chainRead.getTransactionReceipt(rj.link.title))?.status, 0, '거절된 거래가 체인에 실패한 거래로 남지 않았다');
      assertStillLoggedIn(rj, '유효 블록이 지난 세션의 출금 뒤');
      assert.equal(rj.popupSaw, true, '승인 창이 거절을 말하지 않았다');
      await reloadStaysLoggedIn(rpPage, '유효 블록이 지난 세션의 출금 뒤');
      // 다시 누르면 같은 거절 — 2026-12-20(9부 M3) 부터 새 거래(다른 해시)로 나가 계정이 다시 Expired 로 거절한다(그전에는 같은 거래 해시의 repeat)
      { const rj2 = await withdrawRejected(rpPage, X.ctx); assert.match(rj2.link?.title ?? '', /^0x[0-9a-f]{64}$/, j(rj2)); assert.notEqual(rj2.link.title, rj.link.title, j(rj2.link));
        assert.equal((await chainRead.getTransactionReceipt(rj2.link.title))?.status, 0); assertStillLoggedIn(rj2, '다시 누른 출금 뒤'); }
      // 입금(체인에 가지 않는 동작): 만료 문장, 로그인 그대로 — 다시 눌러도 같다(서비스가 세션을 잊지 않는다)
      for (let i = 0; i < 2; i++) {
        await rpPage.evaluate(() => { const v = document.getElementById('ledgerVerdict'); v.__verdictArgs = null; v.className = ''; v.textContent = ''; });
        await rpPage.click('#depositBtn'); await rpPage.waitForFunction(() => { const v = document.getElementById('ledgerVerdict'); return v.classList.contains('bad') || v.classList.contains('ok'); }, null, { timeout: 20_000 });
        const lv = (await text(rpPage, '#ledgerVerdict')).replace(/\s+/g, ' '), st = await rpPage.evaluate(async () => ({ login: document.getElementById('loginBtn').checkVisibility(), assets: document.getElementById('assetsLoggedIn').checkVisibility(), me: (await fetch('/api/rp/me')).status }));
        assert.ok(lv.includes('세션이 만료됐습니다') && lv.includes('"로그아웃" 을 누른 뒤 다시 로그인하세요'), `입금 ${i + 1}: ${lv}`); assert.deepEqual(st, { login: false, assets: true, me: 200 }, `입금 ${i + 1}: ${j(st)}`);
      }
      await shot(rpPage, 'rp_ledger_rejected_expired');
      await up.bringToFront();
      await up.waitForFunction((h) => [...document.querySelectorAll('#txsList tr')].some((tr) => [...tr.querySelectorAll('code')].some((c) => c.title === h) && tr.textContent.includes('거절됨(Expired)')), rj.link.title, { timeout: 15_000 });
      assert.ok((await idbDump(up)).sessions?.[r_s], '거절된 뒤 지갑이 세션을 지웠다');
      assert.ok(await sessionBox(up, s.PPID), '거절된 뒤 세션 상자가 사라졌다');
      // "로그아웃" → "로그인" 하면 새 세션으로 출금이 된다(로그아웃이 서비스·지갑의 옛 세션을 지운다)
      await logoutThenLogin(rpPage, () => { google.setNextSub('google-user-X'); google.setNextClaims({ email: 'xan@example.com', email_verified: true }); });
      await rpPage.fill('#txValue', TX_AMT); await fundShown(rpPage); await rpPage.click('#txBtn'); await waitText(rpPage, '#txVerdict', '보냈습니다', 120_000);
      await up.bringToFront();
      { const end = Date.now() + 15_000; while ((await idbDump(up)).sessions?.[r_s] && Date.now() < end) await new Promise((r) => setTimeout(r, 300)); assert.equal((await idbDump(up)).sessions?.[r_s], undefined, '로그아웃 뒤에도 지갑에 옛 세션이 남았다'); }
      await rpPage.close(); await up.close();
    } finally { await X.ctx.close(); await cia.adminPost('/cia/account/delete', { uid: uidX }).catch(() => {}); }
  });
  // 2026-12-10(스펙 §15.5): 끝낸 세션의 다른 길 — 체인에 가지 않는 서비스의 장부 동작(입금)은 그 자리에서 거절되고, 사용자 페이지의 "트랜잭션 보내기" 도 체인에 가서
  // 같은 문장으로 거절되고("보낸 트랜잭션" 에 사유) 서비스에도 그 세션을 잊으라고 알린다 — 그래서 서비스 화면을 다시 열면 로그아웃 상태다(12-10 에 있던 띠와 복원 알림 "이 서비스에 이 세션이
  // 더 없습니다" 는 12-11 에 없어졌다 — 아래 D11 줄).
  // 영수증이 아직 없으면(지갑이 체인에서 확인하지 못함) 서비스의 말만으로 거절이라 하지 않는다. 서비스가 거절 거래로 답했는데(2026-12-20 9부 전에는 처음 거래의 repeat) 지갑에서 그 세션이 이미 지워졌으면
  // (recordTx 404) 오류가 아니라 거절로 보인다. (2026-12-10 검토 반영: 복원 알림·/user 거절 뒤 서비스 알림·영수증 대기)
  // 2026-12-11(스펙 attr-save-retires-credential D11): 띠와 "세션 복구" 가 없어졌다 — 입금 거절은 결과 칸(로그인 카드)의 사유 + 로그아웃된 화면, 다시 연 서비스 화면은 말없이 로그아웃 상태, 다시 하려면 "로그인"
  // 2026-12-18(사용자 지시 "멋대로 로그아웃하지 말고 로그아웃 버튼 누르기 전에는 항상 로그인 상태 유지"): 입금 거절도 입금 칸(#ledgerVerdict)의 사유 + 로그인 그대로, /user 의 거절도 서비스에
  // 그 세션을 잊으라고 알리지 않는다 — 다시 연 서비스 화면은 로그인 상태다. 다시 하려면 "로그아웃" → "로그인"
  await t('끝낸 세션: 서비스의 입금은 입금 칸의 거절 사유·로그인 그대로(다시 눌러도 같다) → "로그아웃" → "로그인"; 사용자 페이지의 "트랜잭션 보내기" 도 같은 거절 문장·"보낸 트랜잭션" 에 사유이고 세션은 남는다(서비스도 잊지 않는다) → 다시 연 서비스 화면은 로그인 상태; 영수증이 없으면 거절이라 하지 않는다; 서비스의 답만 있고 지갑에 세션이 없으면 "서비스는 … 이라고 답했지만 확인하지 못했다"(셀프 피드백 4차 O4 — 그전에는 거절로 보였다)', async () => {
    const W = await newBrowserWith('e6'.repeat(32)), uidW = uidOf(google.provider, 'google-user-W');
    /** 지갑 저장소에서 세션 하나를 지운다(시험용 — 서비스가 거절 거래로 답할 때 그 세션이 이미 지워진 상태를 만든다). */
    const idbDropSession = (pg, key) => pg.evaluate(async (k) => { const open = indexedDB.open('mode3-user', 1); const db = await new Promise((r, x) => { open.onsuccess = () => r(open.result); open.onerror = () => x(open.error); }); const tx = db.transaction('kv', 'readwrite'), st = tx.objectStore('kv'); const ss = await new Promise((r) => { const q = st.get('sessions'); q.onsuccess = () => r(q.result ?? {}); }); delete ss[k]; st.put(ss, 'sessions'); st.delete(`sk:${k}`); await new Promise((r) => { tx.oncomplete = r; }); db.close(); }, key);
    const flatC = async (pg, sel) => (await text(pg, sel)).replace(/\s+/g, ' ').trim();
    const listed = async (k) => (await rp.get('/api/mode3/sessions')).body.sessions.some((x) => x.r_s === `${String(k).slice(0, 8)}…`);
    /** 사용자 페이지의 "트랜잭션 보내기" 로 그 세션의 거래(0 ETH)를 보내고 결과 칸에 "거래가 거절됐습니다" 가 뜨기를 기다린다. */
    const sendFromUser = async (up, k) => {
      await up.bringToFront();
      await up.waitForFunction((x) => [...document.querySelectorAll('#txSession option')].some((o) => o.value === x), k, { timeout: 15_000 });
      await up.selectOption('#txSession', k); await up.fill('#txTo', '0x000000000000000000000000000000000000dEaD'); await up.fill('#txValue', TX_AMT); await up.fill('#txData', '0x');
      await up.click('#txBtn');
      await waitText(up, '#txVerdict', '거래가 거절됐습니다', 120_000);
    };
    try {
      google.setNextSub('google-user-W'); google.setNextClaims({ email: 'won@example.com', email_verified: true });
      let { rpPage, popup } = await startLogin(W.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
      const up = await openUser(await W.ctx.newPage());
      let { r_s, s } = await endSessionOnHome(up, info1.arid);
      await waitText(up, '#sessionVerdict', 'zkONE 세션을 끝냈습니다', 60_000);
      const atNonce = String((await idbDump(up)).sessions?.[r_s]?.ended?.atNonce ?? ''); assert.match(atNonce, /^[0-9]+$/);
      await up.waitForFunction((pp) => [...document.querySelectorAll('#sessionActions .session-ended')].some((e) => [...e.closest('div').querySelectorAll('dd code')].some((c) => c.title === pp)), s.PPID, { timeout: 15_000 });
      { const box = await sessionBox(up, s.PPID); assert.ok(!/블록 \d+까지|남음|유효 블록/.test(box.text) && box.ended?.startsWith('끝냄 — 체인에 기록됨'), `끝낸 세션의 상자: ${box.text}`); }
      // (d) 사용자 페이지의 "트랜잭션 보내기" — 끝낸 세션으로(목록에 남아 고를 수 있다). 서비스 화면은 그대로다
      await assertServiceUnchanged(rpPage, '끝낸 뒤');
      assert.equal(await listed(r_s), true, '시험 전제: 서비스가 끝낸 세션을 들고 있다');
      await sendFromUser(up, r_s);
      { const tv = await text(up, '#txVerdict'); assert.ok(tv.includes(`계정이 이 세션 키의 거래를 받지 않았습니다 — 이 세션 키의 끝내기가 계정에 적혀 있습니다(c = ${atNonce}). 이 세션 키의 거래는 nonce ${atNonce} 부터 받지 않습니다.`), tv);
        const a = await up.$eval('#txVerdict a', (x) => ({ href: x.href, title: x.title })); assert.equal(a.href, `${EXPLORER}/tx/${a.title}`); assert.equal((await chainRead.getTransactionReceipt(a.title))?.status, 0);
        await up.waitForFunction((h) => [...document.querySelectorAll('#txsList tr')].some((tr) => [...tr.querySelectorAll('code')].some((c) => c.title === h) && tr.textContent.includes('거절됨(SessionBounded)')), a.title, { timeout: 15_000 }); }
      // 2026-12-18: 거절 뒤에도 세션은 지갑에 남는다(상자 그대로 — "끝냄")
      await up.waitForTimeout(2500); { const box = await sessionBox(up, s.PPID); assert.ok(box?.ended?.startsWith('끝냄 — 체인에 기록됨'), `거절 뒤 세션 상자: ${j(box)}`); }
      assert.ok((await idbDump(up)).sessions?.[r_s], '사용자 페이지의 거절 뒤 지갑이 세션을 지웠다');
      await shot(up, 'user_tx_rejected_bounded');
      // 사용자 페이지의 거절은 서비스에 그 세션을 잊으라고 알리지 않는다(2026-12-18 — 그전에는 /api/mode3/logout). 그래서 서비스 화면을 다시 열어도 로그인 상태다
      await new Promise((r) => setTimeout(r, 3000));
      assert.equal(await listed(r_s), true, '사용자 페이지에서 거래가 거절됐는데 서비스가 그 세션을 잊었다');
      assert.equal(W.reqs.some((r) => r.method === 'POST' && r.url.endsWith('/api/mode3/logout')), false, '거절 뒤 서비스에 로그아웃을 보냈다');
      await rpPage.close();
      rpPage = await W.ctx.newPage(); await rpPage.goto(`${rp.base}/`);
      await rpPage.waitForFunction(() => document.getElementById('logoutBtn').checkVisibility() && document.getElementById('assetsLoggedIn').checkVisibility(), null, { timeout: 15_000 }); await rpPage.waitForTimeout(2500);
      { const st = await rpPage.evaluate(() => ({ bar: document.getElementById('sessionBar') !== null, verdict: document.getElementById('verdict').textContent.trim(), login: document.getElementById('loginBtn').checkVisibility() }));
        assert.deepEqual(st, { bar: false, verdict: '', login: false }, `다시 연 서비스 화면: ${j(st)}`); }
      await shot(rpPage, 'rp_restore_session_kept');
      /** "로그아웃" → "로그인" 으로 다시 로그인한다 — 등록된 브라우저라 Google 계정 고르기 없이 패스키 한 번(그전에는 거절 뒤 로그아웃된 화면에서 "로그인" 만 눌렀다) */
      const reLogin = async () => { const g = W.hits.get; await logoutThenLogin(rpPage, () => { google.setNextSub('google-user-W'); google.setNextClaims({ email: 'won@example.com', email_verified: true }); }); assert.equal(W.hits.get - g, 1, `다시 로그인은 패스키 한 번: ${j(W.hits)}`); };
      // (c) 새 세션을 끝내고 서비스의 장부 동작(입금) — 체인에 가지 않으므로 그 자리에서 거절: 입금 칸에 사유, 화면은 로그인 그대로(다시 눌러도 같다) → "로그아웃" → "로그인"
      await reLogin();
      ({ r_s, s } = await endSessionOnHome(up, info1.arid)); await waitText(up, '#sessionVerdict', 'zkONE 세션을 끝냈습니다', 60_000);
      await assertServiceUnchanged(rpPage, '다시 끝낸 뒤');
      for (let i = 0; i < 2; i++) {
        await rpPage.evaluate(() => { const v = document.getElementById('ledgerVerdict'); v.__verdictArgs = null; v.className = ''; v.textContent = ''; });
        await rpPage.click('#depositBtn');
        await rpPage.waitForFunction(() => document.getElementById('ledgerVerdict').classList.contains('bad'), null, { timeout: 20_000 });
        const v = await text(rpPage, '#ledgerVerdict'), st = await rpPage.evaluate(async () => ({ bar: document.getElementById('sessionBar') !== null, login: document.getElementById('loginBtn').checkVisibility(), assets: document.getElementById('assetsLoggedIn').checkVisibility(), me: (await fetch('/api/rp/me')).status }));
        assert.ok(v.includes('이 세션은 끝났습니다') && v.includes('"로그아웃" 을 누른 뒤 다시 로그인하세요'), `입금 ${i + 1}: ${v}`); assert.deepEqual(st, { bar: false, login: false, assets: true, me: 200 }, `입금 ${i + 1}: ${j(st)}`);
      }
      await shot(rpPage, 'rp_ledger_rejected_ended');
      await reLogin();
      // 영수증이 아직 없으면(체인 노드에 묻는 영수증을 비워 둔다): 중계는 "거절" 이라 답하지만 지갑이 체인에서 확인하지 못했다 — 거절·띠 없이 "영수증이 아직 없습니다", 세션은 남는다
      ({ r_s, s } = await endSessionOnHome(up, info1.arid)); await waitText(up, '#sessionVerdict', 'zkONE 세션을 끝냈습니다', 60_000);
      const holdReceipts = async (route) => {
        let q = null; try { q = JSON.parse(route.request().postData() ?? 'null'); } catch { q = null; }
        const asks = (Array.isArray(q) ? q : [q]).filter((x) => x?.method === 'eth_getTransactionReceipt').map((x) => x.id);
        if (!asks.length) return route.continue();
        const res = await route.fetch(), b = await res.json(), fix = (x) => (asks.includes(x?.id) ? { ...x, result: null } : x);
        await route.fulfill({ response: res, json: Array.isArray(b) ? b.map(fix) : fix(b) });
      };
      const rpcUrl = (u) => u.port === '8545';
      await W.ctx.route(rpcUrl, holdReceipts);
      try {
        await rpPage.bringToFront(); await rpPage.fill('#txValue', TX_AMT); await rpPage.click('#txBtn');
        // 2026-12-19(이상행동 점검 A#14): 영수증을 못 받은 출금은 "전송 실패"(✕) 가 아니라 "거래를 보냈습니다 — 결과는 아직 확인하지 못했습니다" 카드(… 모양)다
        await rpPage.waitForFunction(() => { const v = document.getElementById('txVerdict'); return v.classList.contains('bad') || v.classList.contains('ok') || (v.textContent ?? '').includes('결과는 아직 확인하지 못했습니다'); }, null, { timeout: 180_000 });
        const tv = await flatC(rpPage, '#txVerdict');
        assert.ok(tv.includes('영수증이 아직 없습니다') && tv.includes('결과는 아직 확인하지 못했습니다') && !tv.includes('거절됐습니다') && !tv.includes('전송 실패'), `영수증 없이 거절이라 했다: ${tv}`);
        assert.equal(await rpPage.evaluate(() => document.getElementById('loginBtn').checkVisibility()), false, '영수증 없이 로그아웃했다');
        assert.ok((await idbDump(up)).sessions?.[r_s], '영수증 없이 지갑이 세션을 지웠다');
        await shot(rpPage, 'rp_tx_receipt_pending');
        // 승인 창은 답한 뒤 3초 있다 닫힌다 — 닫히기 전에 다시 누르면 같은 창을 다시 쓴다(새 창이 열리지 않는다). 닫히기를 기다린다
        { const end = Date.now() + 15_000; while (W.ctx.pages().some((x) => /authorize=1/.test(x.url())) && Date.now() < end) await new Promise((r) => setTimeout(r, 200)); }
      } finally { await W.ctx.unroute(rpcUrl, holdReceipts); }
      // 서비스의 답만 아는 거절: 답을 돌려주기 전에 지갑에서 그 세션을 지운다(recordTx 가 404 no_session) — 승인 창은 서비스의 rejected 로 거절을 보인다.
      // 2026-12-20(9부 M3): 같은 세션 키의 거절 거래도 서비스가 새 거래로 보낸다(그전에는 처음 거래의 repeat)
      let relayed = 0, realRepeat = null;
      await W.ctx.route('**/api/mode3/relay', async (route) => { relayed++; const res = await route.fetch(); const b = await res.json(); realRepeat = b.repeat === true; await idbDropSession(up, r_s); await route.fulfill({ response: res, json: b }); });
      try {
        // 셀프 피드백 4차 O4(B M5): 지갑이 영수증을 보지 못했으므로 서비스가 가스 추정 때 본 이름을 체인의 거절로 단정하지 않는다 — "서비스는 … 이라고 답했지만 이 브라우저는
        // 체인에서 결과를 확인하지 못했습니다" + 거래 링크(그전에는 "계정이 … 받지 않았습니다 — 이 세션은 끝났습니다" 거절 문장이었다)
        await rpPage.bringToFront(); await rpPage.evaluate(() => { const v = document.getElementById('txVerdict'); v.__verdictArgs = null; v.className = ''; v.textContent = ''; });
        await rpPage.fill('#txValue', TX_AMT); await rpPage.click('#txBtn');
        await rpPage.waitForFunction(() => (document.getElementById('txVerdict').textContent ?? '').includes('체인에서 결과를 확인하지 못했습니다'), null, { timeout: 120_000 })
          .catch(async (e) => { throw new Error(`${e.message} — ${await flatC(rpPage, '#txVerdict')}`); });
        const tv = await flatC(rpPage, '#txVerdict'), lk = await rpPage.$eval('#txVerdict a', (a) => ({ href: a.href, title: a.title }));
        await shot(rpPage, 'rp_tx_rejected_wallet_gone');
        assert.equal(relayed, 1); assert.equal(realRepeat, false, '서비스가 처음 거래를 다시 알려 줬다(repeat — 9부에서 없앴다)');
        assert.ok(tv.includes('서비스는 이 거래가 SessionBounded') && !tv.includes('거절됐습니다') && !tv.includes('전송 실패'), `서비스의 말만으로 거절이라 했다: ${tv}`);
        assert.equal(lk.href, `${EXPLORER}/tx/${lk.title}`, j(lk));
        assert.equal((await chainRead.getTransactionReceipt(lk.title))?.status, 0, '새로 나간 거절 거래가 아니다');
        assert.equal(await rpPage.evaluate(() => document.getElementById('loginBtn').checkVisibility()), false, '지갑에 세션이 없는 거절 뒤 로그아웃했다');
      } finally { await W.ctx.unroute('**/api/mode3/relay'); }
      await rpPage.close(); await up.close();
    } finally { await W.ctx.close(); await cia.adminPost('/cia/account/delete', { uid: uidW }).catch(() => {}); }
  });
  // 2026-12-23(스펙 attacks-counter-multinode §3.3): /user 세션 상자의 "거래와 끝내기를 함께 보내기" — 끝내기가 서명된 c 를 싣는다. c = n + 1 이면 함께 보낸 거래(nonce n)는
  // 어느 순서로 채굴돼도 통과하고 그 뒤 거래는 SessionBounded, c = n 이면 끝내기가 먼저 채굴된 때만 거래가 SessionBounded(한 노드라 순서는 닿은 순서 — 결과 문장이 실제 순서와 맞는지 본다)
  await t('거래와 끝내기를 함께 보내기: 버튼 → 칸 → 틀린 주소·금액은 그 칸의 사유(패스키 없음) → 확인 창 → 패스키 한 번 → 결과(c = n + 1: 거래 통과·끝냄·먼저 채굴된 것·두 거래 링크·낸 길) → 그 세션의 다음 거래는 체인에서 SessionBounded; c = n 의 결과 문장이 실제 순서와 맞는다', async () => {
    const R = await newBrowserWith('9f'.repeat(32)), uidR = uidOf(google.provider, 'google-user-RC');
    const asR = () => { google.setNextSub('google-user-RC'); google.setNextClaims({ email: 'race@example.com', email_verified: true }); };
    try {
      asR(); const { rpPage } = await startLogin(R.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
      const up = await openUser(await R.ctx.newPage());
      const sessionOf = async () => { const d = await idbDump(up); return Object.entries(d.sessions ?? {}).find(([, v]) => String(v.arid) === String(info1.arid)) ?? []; };
      const nonceOf = async (addr) => ((await chainRead.getCode(addr)) === '0x' ? 0n : BigInt(await chainRead.call({ to: addr, data: walletInterface.encodeFunctionData('nonce', []) })));
      const P = (rs) => `.race-panel[data-rs="${rs}"]`;
      /** 그 세션 상자의 "거래와 끝내기를 함께 보내기" 를 눌러 칸을 연다(이미 열려 있으면 그대로). */
      const openPanel = async (pp, rs) => {
        await up.waitForFunction((x) => [...document.querySelectorAll('#sessionActions dd code')].some((e) => e.title === x), pp, { timeout: 15_000 });
        if (!(await up.evaluate((sel) => document.querySelector(sel)?.checkVisibility() === true, P(rs)))) {
          await up.evaluate((x) => { const box = [...document.querySelectorAll('#sessionActions > div')].find((b) => [...b.querySelectorAll('dd code')].some((e) => e.title === x)); [...box.querySelectorAll('button')].find((b) => b.textContent === '거래와 끝내기를 함께 보내기').click(); }, pp);
        }
        await up.waitForSelector(`${P(rs)}`, { state: 'visible', timeout: 10_000 });
      };
      const settled = (rs) => up.waitForFunction((sel) => { const v = document.querySelector(`${sel} .race-result`); return v && (v.classList.contains('ok') || v.classList.contains('bad')); }, P(rs), { timeout: 120_000 });
      const clearResult = (rs) => up.evaluate((sel) => { const v = document.querySelector(`${sel} .race-result`); v.__verdictArgs = null; v.className = 'race-result'; v.textContent = ''; }, P(rs));
      let [r_s, s] = await sessionOf(); assert.ok(r_s, '시험 전제: zkONE 세션');
      const account = await accountAddr(s.factoryAddress, s.PPID);
      await openPanel(s.PPID, r_s);
      // 칸: 받는 주소·금액(ETH)·c 고르기 둘(기본 n + 1)·"함께 보내기"
      { const st = await up.evaluate((sel) => { const p = document.querySelector(sel); return { text: p.innerText, radios: [...p.querySelectorAll('input.race-c')].map((r) => [r.value, r.checked]), send: [...p.querySelectorAll('button')].map((b) => b.textContent) }; }, P(r_s));
        assert.deepEqual(st.radios, [['next', true], ['now', false]], j(st)); assert.ok(st.send.includes('함께 보내기'), j(st));
        assert.ok(st.text.includes('c = n + 1 — 함께 보낸 거래까지 셈(counter): 어느 쪽이 먼저 채굴돼도 이 세션의 거래입니다') && st.text.includes('c = n — 함께 보낸 거래를 세지 않음: counter 없이 끝내기가 실린 순간부터 막는 방식과 거래의 결과가 같습니다'), st.text);   // 지시문 3 H2
        { const d = await up.$eval(`${P(r_s)} .race-desc`, (e) => e.textContent.trim()); assert.ok(d.startsWith('이 세션 키로 거래 하나(nonce n)와'), `칸 설명(고치기 F10): ${d}`); }
        assert.ok(!/릴레이|\bRP\b/.test(st.text), `사용자 화면에 릴레이·RP: ${st.text}`); }
      // 형식이 틀린 주소·금액: 패스키·확인 창 없이 그 칸에 사유
      const h0 = { ...R.hits }, d0 = R.dialogs.length;
      for (const [field, val, reason] of [['.race-to', '0x1234', 'bad_address'], ['.race-value', 'abc', 'bad_amount']]) {
        await up.fill(`${P(r_s)} .race-to`, '0x000000000000000000000000000000000000dEaD'); await up.fill(`${P(r_s)} .race-value`, '0');
        await up.fill(`${P(r_s)} ${field}`, val); await clearResult(r_s); await up.click(`${P(r_s)} .race-send`); await settled(r_s);
        const want = await up.evaluate((k) => Demo.reason(k).title, reason);
        await waitText(up, `${P(r_s)} .race-result`, want, 5_000);
      }
      assert.deepEqual(R.hits, h0, '형식 오류에 패스키를 물었다'); assert.equal(R.dialogs.length, d0, '형식 오류에 확인 창이 떴다');
      // c = n + 1
      await up.fill(`${P(r_s)} .race-to`, '0x000000000000000000000000000000000000dEaD'); await up.fill(`${P(r_s)} .race-value`, '0');
      const n = await nonceOf(account), g0 = R.hits.get;
      await clearResult(r_s); await up.click(`${P(r_s)} .race-send`); await settled(r_s);
      assert.ok(R.dialogs.at(-1)?.includes('zkONE') && R.dialogs.at(-1)?.includes('되돌릴 수 없습니다'), `확인 창: ${R.dialogs.at(-1)}`);
      assert.ok(R.hits.get - g0 <= 1, `패스키는 많아야 한 번(열린 /user 가 salt 를 들고 있으면 묻지 않는다): ${R.hits.get - g0}`);
      { const v = await text(up, `${P(r_s)} .race-result`), first = await up.$eval(`${P(r_s)} .race-result`, (e) => e.dataset.first ?? '');
        const links = await up.$$eval(`${P(r_s)} .race-result a`, (as) => as.map((a) => ({ href: a.href, title: a.title })));
        assert.ok(v.includes(`끝내기의 c = ${n + 1n}, 함께 보낸 거래의 nonce = ${n}`), v);
        assert.ok(v.includes(`거래: 계정이 받았습니다 — nonce ${n} 은 c = ${n + 1n} 보다 작아 끝내기가 먼저 실려도 이 세션의 거래입니다.`), v);
        assert.ok(v.includes(`끝내기: 계정에 적혔습니다(c = ${n + 1n}) — 이 세션 키의 거래는 nonce ${n + 1n} 부터 받지 않습니다.`), v);
        // 2026-12-24 사용자 결정 D2: 서비스가 두 거래를 만나는 자리에서 같은 순간에 낸다 — 낸 길은 그 줄에(노드 하나면 "평소 길")
        assert.ok(['tx', 'end'].includes(first), `먼저 채굴된 것: ${first} — ${v}`); assert.ok(v.includes('먼저 채굴된 것:') && v.includes('서비스가 두 거래를 같은 순간에 냈습니다 — 거래: 평소 길 · 끝내기: 평소 길'), v);
        assert.equal(links.length, 2, j(links));
        for (const l of links) { assert.equal(l.href, `${EXPLORER}/tx/${l.title}`, j(l)); assert.equal((await chainRead.getTransactionReceipt(l.title))?.status, 1, j(l)); }
        assert.ok(!/릴레이|\bRP\b/.test(v), v); }
      assert.equal(await nonceOf(account), n + 1n); assert.equal((await consoleH.session({ account, pk_i: s.pk_i })).c, (n + 1n).toString());
      await up.waitForFunction((pp) => [...document.querySelectorAll('#sessionActions .session-ended')].some((e) => [...e.closest('div').querySelectorAll('dd code')].some((c) => c.title === pp)), s.PPID, { timeout: 15_000 });
      await shot(up, 'user_race_next');
      // 이어서 그 세션의 거래(nonce n + 1)는 체인에서 SessionBounded — 사용자 페이지의 "트랜잭션 보내기"
      await up.waitForFunction((x) => [...document.querySelectorAll('#txSession option')].some((o) => o.value === x), r_s, { timeout: 15_000 });
      await up.selectOption('#txSession', r_s); await up.fill('#txTo', '0x000000000000000000000000000000000000dEaD'); await up.fill('#txValue', TX_AMT); await up.fill('#txData', '0x');
      await up.click('#txBtn'); await waitText(up, '#txVerdict', '거래가 거절됐습니다', 120_000);
      { const tv = await text(up, '#txVerdict'), a = await up.$eval('#txVerdict a', (x) => x.title);
        assert.ok(tv.includes(`(c = ${n + 1n}). 이 세션 키의 거래는 nonce ${n + 1n} 부터 받지 않습니다`), tv); assert.equal(await revertNameOf(a), 'SessionBounded'); }
      // 2026-12-24 고치기 F8(검토 m9): 끝난 세션(c = n + 1)에서도 이 버튼은 미리 자르지 않는다 — 같은 상자의 "이 세션 끝내기"·"트랜잭션 보내기" 처럼 두 거래가 체인에 가서 계정이 가린다.
      // 지금 nonce k = n + 1 이라 c = k + 1: 끝내기는 같거나 높은 c 라 SessionAlreadyEnded, 거래(nonce k)는 k + 1 >= n + 2 라 SessionBounded — 사유 문장이 아니라 결과 칸에 두 거래의 결과
      { await openPanel(s.PPID, r_s);
        await up.fill(`${P(r_s)} .race-to`, '0x000000000000000000000000000000000000dEaD'); await up.fill(`${P(r_s)} .race-value`, '0');
        await up.check(`${P(r_s)} input.race-c[value="next"]`);
        const k = await nonceOf(account); assert.equal(k, n + 1n, '시험 전제: 앞의 거래 하나만 실렸다');
        await clearResult(r_s); await up.click(`${P(r_s)} .race-send`); await settled(r_s);
        const v = await text(up, `${P(r_s)} .race-result`);
        const links = await up.$$eval(`${P(r_s)} .race-result a`, (as) => as.map((x) => x.title));
        assert.ok(!v.includes('이 세션은 이미 끝났습니다'), `끝난 세션을 화면에서 미리 잘랐다: ${v}`);
        assert.equal(R.dialogs.at(-1), 'zkONE 세션은 이미 끝나 있습니다. 거래 하나와 끝내기를 함께 보냅니다 — 끝내기는 고른 c 가 계정에 적힌 c 보다 낮을 때만 적히고, 적히면 되돌릴 수 없습니다.', '끝난 세션의 확인 창(고치기 F14)');
        assert.ok(v.includes(`끝내기의 c = ${k + 1n}, 함께 보낸 거래의 nonce = ${k}`), v);
        assert.ok(v.includes('거래: 체인에서 거절됨 — SessionBounded') && v.includes('끝내기: 체인에서 거절됨 — SessionAlreadyEnded'), v);
        assert.equal(links.length, 2, `두 거래의 링크: ${v}`);
        for (const h of links) assert.equal((await chainRead.getTransactionReceipt(h))?.status, 0, `체인에서 거절된 거래가 아니다: ${h}`);
        assert.equal(await nonceOf(account), k, '거절된 거래가 nonce 를 올렸다');
        assert.equal((await consoleH.session({ account, pk_i: s.pk_i })).c, (n + 1n).toString(), '거절된 끝내기가 c 를 바꿨다');
        await shot(up, 'user_race_ended_session'); }
      // c = n: 새로 로그인한 세션 — 결과 문장이 실제로 먼저 채굴된 쪽과 맞는다
      await logoutThenLogin(rpPage, asR);
      await up.waitForFunction((old) => { const t = document.querySelector('#sessionActions')?.innerText ?? ''; return t.length > 0 && !document.querySelector(`.race-panel[data-rs="${old}"]`); }, r_s, { timeout: 30_000 }).catch(() => null);
      [r_s, s] = await sessionOf(); assert.ok(r_s, '시험 전제: 새 zkONE 세션');
      await openPanel(s.PPID, r_s);
      await up.check(`${P(r_s)} input.race-c[value="now"]`);
      const m = await nonceOf(account);
      // 2026-12-23(스펙 §4.4): 결과 칸의 "낸 길" 이름 — 이 시험의 서비스(hardhat 하나)에는 노드 셋의 두 길이 없어 응답의 lane 만 n2·n3 으로 바꿔 화면의 이름을 본다
      // (서비스가 실제로 길을 가르는 것은 test_mode3_rp_lanes.mjs·cluster 그룹이 본다)
      const LANE_AS = { '/api/mode3/relay': 'n2', '/api/mode3/session/end': 'n3' }, LANE_RE = /\/api\/mode3\/(relay|session\/end)$/;
      await up.route(LANE_RE, async (route) => {
        const res = await route.fetch(); let b = null;
        try { b = await res.json(); } catch { return route.fulfill({ response: res }); }
        return route.fulfill({ response: res, json: b?.lane === 'main' ? { ...b, lane: LANE_AS[new URL(route.request().url()).pathname] } : b });
      });
      await clearResult(r_s); await up.click(`${P(r_s)} .race-send`); await settled(r_s);
      await up.unroute(LANE_RE);
      { const v = await text(up, `${P(r_s)} .race-result`), first = await up.$eval(`${P(r_s)} .race-result`, (e) => e.dataset.first ?? '');
        assert.ok(v.includes('거래: 노드 2 · 끝내기: 노드 3'), v);
        const txHash = await up.$eval(`${P(r_s)} .race-result a.race-tx-link`, (a) => a.title);
        const ok = (await chainRead.getTransactionReceipt(txHash))?.status === 1;
        assert.ok(v.includes(`끝내기의 c = ${m}, 함께 보낸 거래의 nonce = ${m}`), v);
        if (first === 'end') { assert.equal(ok, false, '끝내기가 먼저인데 거래가 통과했다'); assert.ok(v.includes('거래: 체인에서 거절됨 — SessionBounded') && v.includes(`끝내기(c = ${m})가 먼저 채굴돼 nonce ${m} 의 거래를 받지 않았습니다.`), v); }
        else { assert.equal(first, 'tx', v); assert.equal(ok, true, '거래가 먼저인데 거절됐다'); assert.ok(v.includes('거래: 계정이 받았습니다 — 끝내기보다 먼저 채굴돼 그때는 세션이 끝나 있지 않았습니다.'), v); }
        console.log(`      c = n 의 실제 순서: ${first === 'end' ? '끝내기 먼저' : '거래 먼저'}`); }
      await shot(up, 'user_race_now');
      // 2026-12-24 사용자 결정 D2: 판 기록 — 세 판(c = n + 1 · 끝난 세션의 c = n + 1 · 새 세션의 c = n)이 "연결된 서비스" 카드 아래 표에 쌓이고, 요약 두 줄은 기록에서 센 값. 새로 고쳐도 남는다
      const logOf = async () => { await up.waitForFunction(() => document.querySelectorAll('#raceLog tbody tr').length >= 3, null, { timeout: 15_000 }); return up.evaluate(() => ({ rows: [...document.querySelectorAll('#raceLog tbody tr')].map((tr) => ({ c: tr.dataset.cMode, tx: tr.dataset.tx, cells: [...tr.cells].map((x) => x.textContent.replace(/\s+/g, ' ').trim()) })), sum: Object.fromEntries([...document.querySelectorAll('#raceLog [data-sum]')].map((e) => [e.dataset.sum, e.textContent.trim()])) })); };
      { const L1 = await logOf();
        assert.deepEqual(L1.rows.map((r) => r.c), ['next', 'next', 'now'], j(L1));
        assert.deepEqual(L1.rows.slice(0, 2).map((r) => r.tx), ['passed', 'rejected'], j(L1));
        assert.ok(L1.rows[1].cells[4].startsWith('거절 — SessionBounded'), j(L1.rows[1]));
        // 둘째 판은 이미 끝난 세션에서 냈다 — 요약의 판 수·통과·거절에 넣지 않고 따로 세고, 표의 c 칸이 그때 적혀 있던 c 를 말한다(2026-12-24 셀프 피드백. 그전에는 "2판 — 거래 통과 1 · 거절 1")
        assert.equal(L1.sum.next, 'c = n + 1: 1판 — 거래 통과 1 · 거절 0 · 이미 끝난 세션에서 낸 판 1(위 수에 넣지 않음)', j(L1.sum));
        assert.match(L1.rows[1].cells[2], /^c = n \+ 1 \(\d+\) — 이미 끝난 세션\(적힌 c = \d+\)$/, j(L1.rows[1]));
        assert.ok(!L1.rows[0].cells[2].includes('이미 끝난') && !L1.rows[2].cells[2].includes('이미 끝난'), j(L1.rows));
        assert.match(L1.sum.now, /^c = n: 1판 — 거래 통과 [01] · 거절 [01]$/, j(L1.sum));
        assert.equal(await up.$$eval('#raceLog tbody a', (as) => as.length) >= 5, true, '판 기록의 해시 링크');
        await up.reload(); await openUser(up);
        const L2 = await logOf(); assert.deepEqual(L2.rows.map((r) => r.cells.slice(2)), L1.rows.map((r) => r.cells.slice(2)), '새로 고친 뒤 판 기록이 다르다');
        await shot(up, 'user_race_log'); }
      await rpPage.close(); await up.close();
    } finally { await R.ctx.close(); await cia.adminPost('/cia/account/delete', { uid: uidR }).catch(() => {}); }
  });
  // 2026-12-24 셀프 피드백 고치기 G6·G5·G2: (G6) 세션 상자를 2초마다 다시 그려도 함께 보내기 칸의 입력 포커스가 남는다 — 키보드로 글자마다 지연을 두고 친다(fill 이 아니다)
  // (G5) 처리 중에 상태 읽기가 한 번 실패해도(IndexedDB 를 잠깐 막는다) 칸·결과가 남고, 다시 누르면 "진행 중" — 같은 판이 두 번 나가지 않는다
  // (G2) 거래가 서비스에서 나가지 않은 판(relay_gas — 노드 셋에서 본 답을 꾸민다)의 결과 칸: "보내지 않았습니다"·순서 없음·nonce n 의 자리가 열려 있다
  await t('함께 보내기 칸(셀프 피드백 고치기 G6·G5·G2): 받는 주소를 2초 넘게 천천히 쳐도 포커스·글자가 남는다 → 보내는 동안 상태 읽기가 실패해도 칸·결과가 남고 다시 누르면 "진행 중" → 거래가 relay_gas 로 나가지 않은 판은 "보내지 않았습니다"·채굴 순서 없음·자리 열림', async () => {
    const R = await newBrowserWith('9e'.repeat(32)), uidR = uidOf(google.provider, 'google-user-RF');
    const asR = () => { google.setNextSub('google-user-RF'); google.setNextClaims({ email: 'race-focus@example.com', email_verified: true }); };
    try {
      asR(); const { rpPage } = await startLogin(R.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
      const up = await openUser(await R.ctx.newPage());
      const d = await idbDump(up); const [r_s, s] = Object.entries(d.sessions ?? {}).find(([, v]) => String(v.arid) === String(info1.arid)) ?? [];
      assert.ok(r_s, '시험 전제: zkONE 세션');
      const P = `.race-panel[data-rs="${r_s}"]`;
      await up.waitForFunction((x) => [...document.querySelectorAll('#sessionActions dd code')].some((e) => e.title === x), s.PPID, { timeout: 15_000 });
      await up.evaluate((x) => { const box = [...document.querySelectorAll('#sessionActions > div')].find((b) => [...b.querySelectorAll('dd code')].some((e) => e.title === x)); [...box.querySelectorAll('button')].find((b) => b.textContent === '거래와 끝내기를 함께 보내기').click(); }, s.PPID);
      await up.waitForSelector(P, { state: 'visible', timeout: 10_000 });
      // G6: 42자를 글자마다 90ms(약 3.8초 — 2초 주기 다시 그리기를 한 번 넘게 지난다)
      const ADDR = '0x000000000000000000000000000000000000dEaD';
      await up.fill(`${P} .race-to`, ''); await up.click(`${P} .race-to`);
      await up.keyboard.type(ADDR, { delay: 90 });
      { const st = await up.evaluate((sel) => { const i = document.querySelector(`${sel} .race-to`); return { value: i.value, focused: document.activeElement === i }; }, P);
        assert.equal(st.value, ADDR, `천천히 친 글자가 남지 않았다(포커스를 잃었다): ${j(st)}`); assert.equal(st.focused, true, j(st)); }
      // 같은 다시 그리기가 "트랜잭션 보내기" 카드의 입력에도 닿는지(보고만 — 그 칸은 세션 상자 밖이다)
      { await up.fill('#txTo', ''); await up.click('#txTo'); await up.keyboard.type(ADDR, { delay: 90 });
        const v = await up.$eval('#txTo', (e) => ({ value: e.value, focused: document.activeElement === e }));
        console.log(`      G6 "트랜잭션 보내기" 의 받는 주소를 천천히 친 결과: ${v.value === ADDR && v.focused ? '글자·포커스 그대로' : `달라짐 ${j(v)}`}`); }
      await up.fill(`${P} .race-value`, '0');
      // G5·G2: 두 요청을 붙잡아 두고(중계는 거래 없이 relay_gas 로 답한다 — 서비스에는 형식이 틀린 본문을 보내 거래가 나가지 않게, 답의 머리말(CORS)은 서비스의 것), 그동안 IndexedDB 를 막아 상태 읽기를 한 번 실패시킨다
      let release; const gate = new Promise((ok) => { release = ok; });
      const seen = { relay: 0, end: 0 };
      await up.route(/\/api\/mode3\/relay$/, async (route) => {
        if (route.request().method() !== 'POST') return route.continue();
        seen.relay++; await gate;
        const res = await route.fetch({ postData: JSON.stringify({ to: '0x0', data: '0x' }) });
        return route.fulfill({ response: res, status: 400, json: { ok: false, reason: 'relay_gas', detail: 'gas 3768374 > cap 1200000' } });
      });
      await up.route(/\/api\/mode3\/session\/end$/, async (route) => { if (route.request().method() !== 'POST') return route.continue(); seen.end++; await gate; return route.continue(); });
      await up.evaluate(() => { if (window.__idbPatched) return; window.__idbPatched = true; const orig = IDBDatabase.prototype.transaction; IDBDatabase.prototype.transaction = function (...a) { if (window.__failIdb) throw new DOMException('시험 — IndexedDB 를 잠깐 막았다', 'InvalidStateError'); return orig.apply(this, a); }; });
      const account = await accountAddr(s.factoryAddress, s.PPID);
      const n = (await chainRead.getCode(account)) === '0x' ? 0n : BigInt(await chainRead.call({ to: account, data: walletInterface.encodeFunctionData('nonce', []) }));
      const d0 = R.dialogs.length;
      await up.click(`${P} .race-send`);
      await up.waitForFunction((sel) => /두 요청을 보내고/.test(document.querySelector(`${sel} .race-result`)?.textContent ?? ''), P, { timeout: 60_000 });
      assert.equal(R.dialogs.length, d0 + 1, '확인 창');
      const unread = await up.evaluate(() => Demo.t('user_status_unread'));
      await up.evaluate(() => { window.__failIdb = true; });
      await waitText(up, '#sessionActions', unread.slice(0, 20), 10_000);
      await up.evaluate(() => { window.__failIdb = false; });
      // 상태가 돌아오면 같은 칸(열린 채·처리 중)이 다시 붙는다 — 다시 누르면 확인 창 없이 "진행 중"
      await up.waitForSelector(P, { state: 'visible', timeout: 15_000 });
      await up.click(`${P} .race-send`);
      await waitText(up, `${P} .busy-note`, '진행 중입니다', 5_000);
      assert.equal(R.dialogs.length, d0 + 1, '처리 중에 다시 누르니 확인 창이 또 떴다(같은 판을 한 번 더 보내려 했다)');
      release();
      await up.waitForFunction((sel) => { const v = document.querySelector(`${sel} .race-result`); return v && (v.classList.contains('ok') || v.classList.contains('bad')); }, P, { timeout: 90_000 });
      const v = await text(up, `${P} .race-result`);
      assert.deepEqual(seen, { relay: 1, end: 1 }, `같은 판이 두 번 나갔다: ${j(seen)}`);
      assert.ok(v.includes(`끝내기의 c = ${n + 1n} · 거래의 nonce = ${n}`) && !v.includes('함께 보낸 거래'), `첫 줄(G2): ${v}`);
      assert.ok(v.includes('거래를 보내지 않아 채굴 순서가 없습니다.') && !v.includes('두 거래가 모두'), `순서 줄(G2): ${v}`);
      assert.ok(v.includes('거래: 보내지 않았습니다 — 서비스가 거래를 보내기 전에 거절했습니다 — 이 거래에 드는 가스가 서비스가 정한 상한을 넘습니다.'), `거래 줄(G2·G11 relay_gas 의 까닭): ${v}`);
      assert.ok(v.includes(`끝내기: 계정에 적혔습니다(c = ${n + 1n})`), v);
      assert.ok(v.includes(`거래를 보내지 않아 nonce ${n} 의 자리가 이 세션 키에 아직 열려 있습니다`), `열린 자리(G2): ${v}`);
      assert.equal(await up.$$eval(`${P} .race-result a.race-tx-link`, (as) => as.length), 0, '보내지 않은 거래의 링크');
      assert.ok(!/릴레이|\bRP\b/.test(v), v);
      await up.unroute(/\/api\/mode3\/relay$/); await up.unroute(/\/api\/mode3\/session\/end$/);
      await shot(up, 'user_race_unsent');
      await rpPage.close(); await up.close();
    } finally { await R.ctx.close(); await cia.adminPost('/cia/account/delete', { uid: uidR }).catch(() => {}); }
  });
  // 2026-11-24(스펙 home-and-account-recovery T1, §6 Q1): 누구에게 로그인하는지 밝히는 이름 — "Google 로 로그인" 처럼
  await t('Google 계정 고르기 화면을 요청하지 않는다: 등록된 브라우저의 로그인은 아는 계정을 login_hint 로 넘기고 prompt 가 없다(prompt=none 도 아니다)', async () => {
    google.setNextSub('google-user-A'); google.setNextClaims({ email: 'jihoo@example.com', email_verified: true });
    const { rpPage, popup, visited } = await startLogin(A.ctx, rp);
    await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
    const u = new URL(visited.find((x) => x.startsWith(google.authorizeUrl)));
    assert.equal(u.searchParams.get('prompt'), null); assert.equal(u.searchParams.get('login_hint'), 'jihoo@example.com');
    // 로그인하면 잔액·시세가 저절로 보인다 — "잔액 새로고침" 을 누르지 않는다(2026-11-30: 래퍼의 장부 요청은 쿠키 세션이라 창이 없다)
    await rpPage.waitForFunction(() => /[0-9]/.test(document.getElementById('buyPrice')?.textContent ?? ''), null, { timeout: 15_000 });
    await popup.close().catch(() => {}); await rpPage.close();
  });
  // 2026-11-30: 고르기 화면을 요청하지 않으니 Google 에 로그인돼 있던 계정이 묻지 않고 온다 — 원하던 계정이 아닐 때 바꿀 길이 있어야 한다.
  // 2026-12-19(사용자 지시 — 승인 창이 만들기·고르기를 묻지 않는다): 첫 로그인 화면이 없어져 곧바로 패스키 창이 뜬다 — 그 길은 패스키 창을 닫은 자리(버튼 하나 + 이 줄)에 있다.
  // 이 사례의 인증기는 만들기를 늘 취소한다(취소는 스텁에 닿지 않는다 — hits 가 0 이다) — 계정이 생기지 않는다
  await t('첫 로그인의 패스키 창을 닫으면 그 자리가 Google 이 확인한 계정을 보이고 "다른 Google 계정으로" 가 고르기 화면(select_account)으로 다시 간다 — 계정은 생기지 않는다', async () => {
    const n0 = (await accounts()).length, Z = await newBrowserWith('e7'.repeat(32));
    try {
      await Z.ctx.addInitScript(() => { navigator.credentials.create = () => Promise.reject(new DOMException('cancelled (test)', 'NotAllowedError')); });
      google.setNextSub('google-user-Z1'); google.setNextClaims({ email: 'zed1@example.com', email_verified: true });
      const { rpPage, popup, visited } = await startLogin(Z.ctx, rp);
      await popup.waitForSelector('#authWrapPasskeyBtn', { timeout: 30_000 });
      assert.ok((await text(popup, '#authWrapGoogleWho')).includes('zed1@example.com'), await text(popup, '#authWrapGoogleWho'));
      google.setNextPick({ sub: 'google-user-Z2', claims: { email: 'zed2@example.com', email_verified: true } });
      await popup.click('#authWrapOtherGoogleBtn');
      await popup.waitForFunction(() => (document.getElementById('authWrapGoogleWho')?.textContent ?? '').includes('zed2@example.com'), null, { timeout: 30_000 });
      const trips = visited.filter((x) => x.startsWith(google.authorizeUrl)).map((x) => new URL(x).searchParams.get('prompt'));
      assert.deepEqual(trips, [null, 'select_account'], j(trips));
      assert.equal(Z.hits.create + Z.hits.get, 0, `패스키를 물었다: ${j(Z.hits)}`); assert.equal((await accounts()).length, n0, '계정이 생겼다');
      await shot(popup, 'popup_first_login'); await popup.close().catch(() => {}); await rpPage.close();
    } finally { await Z.ctx.close(); }
  });
  // 2026-12-13(스펙 zkl-style-login §8): 둘째 갈래는 "zkLogin 방식으로 로그인" — 무거운 zkLogin 증명("zkLogin 으로 로그인")은 MODE3_RP_ZKLOGIN_PROOF=1 일 때만 셋째로 보인다
  await t('서비스의 로그인 버튼은 "로그인" 이고, 누르면 선택 창의 두 갈래("zkIdP 로 로그인"·"zkLogin 방식으로 로그인") — 2026-12-10·12-13', async () => {
    const page = await openRp(A.ctx, rp); await page.waitForFunction(() => document.documentElement.dataset.rpWrapper === '1', null, { timeout: 15_000 });
    for (const id of ['#loginBtn', '#cardLoginBtn']) assert.equal((await text(page, id)).trim(), '로그인', id);
    await page.click('#cardLoginBtn'); await page.waitForSelector('#loginModal:not([hidden])');
    assert.deepEqual(await page.$$eval('#loginModal button.social-btn', (bs) => bs.filter((b) => b.checkVisibility()).map((b) => b.textContent.trim())), ['zkIdP 로 로그인', 'zkLogin 방식으로 로그인']);
    await page.close();
  });
  await t('전체 플로우 한 장: 아랫줄에 Google 이 있고 π_IdP 가 없다 — 실제 값이 채워진다', async () => {
    const page = await A.ctx.newPage(); const asked = []; page.on('request', (r) => asked.push(new URL(r.url()).pathname));
    await page.goto(`${wallet.base}/common/flow.html`);
    await page.waitForFunction(() => (document.getElementById('zkAuidS')?.textContent ?? '').length > 'auid_s'.length, null, { timeout: 15_000 });
    const seq = await page.$eval('#seqZk', (e) => e.textContent);
    assert.ok(seq.includes('Google'), seq.slice(0, 200)); assert.ok(!seq.includes('π_IdP'), 'π_IdP 가 남았다'); assert.ok(seq.includes('zkIdP'), 'zkIdP 가 없다');
    await page.click('#seqZk .st[data-step="3"]'); const det = await text(page, '#detailZk'); assert.ok(det.includes('Google') && !det.includes('π_IdP'), det);
    // 2026-11-24(flow.html 점검): 펴서 보는 설명(①~⑥)에도 zkIdP 가 없다 · ③ 에 커밋먼트·가명 시간 · ④ 이름은 그림과 설명이 같다 · uid 는 줄여서(전체는 title)
    // · ② 패스키는 사용자 대기(인증기 창)와 salt 계산을 나눠 보인다
    const dets = [];
    for (let k = 1; k <= 6; k++) { await page.click(`#seqZk .st[data-step="${k}"]`); dets.push(await text(page, '#detailZk')); }
    assert.deepEqual(dets.filter((d) => /zkWrapper/.test(d)), [], '옛 이름 zkWrapper 가 남은 설명');
    assert.ok(dets[2].includes('커밋먼트 만들기 (C_u, C_s)') && dets[2].includes('가명 만들기 (auid_s, arid_s)'), dets[2]);   // 단계 이름은 /user 의 플로우 카드와 같다(2026-11-30)
    assert.ok(dets[1].includes('사용자 대기') && dets[1].includes('salt 계산'), dets[1]);
    const lbl4 = await page.$eval('#seqZk .st[data-step="4"] .lbl', (e) => e.textContent.trim());
    assert.ok(lbl4.startsWith('④ 세션 토큰') && dets[3].startsWith('④ 세션 토큰'), `${lbl4} / ${dets[3].slice(0, 40)}`);
    // T1: 펼친 설명·그림·머리말 어디에도 옛 이름("zk 클라이언트"·"zk 로그인")이 없다 — 계산하는 주체는 "브라우저"
    { const all = `${dets.join(' ')} ${await visibleText(page)}`; assert.ok(!/zk 클라이언트|zk 로그인/.test(all), all.match(/.{0,30}(zk 클라이언트|zk 로그인).{0,30}/)?.[0]); }
    // 2026-11-25(사용자 지적): 세션 토큰에는 arid_s 가 있다 — "서비스 이름 없음" 이 아니라 가명으로만. 서명하는 여섯 값과 r_rp 를 아는 쪽
    // ③·④ 의 글자가 두 세로선(x 170~578) 사이에, ③ 은 초록 상자(186~564) 안에 들어간다
    const box = (k) => page.$eval(`#seqZk .st[data-step="${k}"] .lbl`, (e) => { const b = e.getBBox(); return [b.x, b.x + b.width]; });
    for (const [k, l, r] of [[3, 186, 564], [4, 170, 578]]) { const [a, b] = await box(k); assert.ok(a >= l && b <= r, `${k} 단계 글자 ${a.toFixed(1)}~${b.toFixed(1)} 가 ${l}~${r} 밖`); }
    assert.ok(lbl4.includes('(서비스는 가명 arid_s 로만)'), lbl4); assert.ok(!seq.includes('서비스 이름 없음') && !dets[3].includes('서비스 이름'), dets[3]);
    for (const w of ['auid_s · arid_s · Cf_u · Cf_s 와 chainid · allowAgent', 'Poseidon(arid, r_rp)', '서비스와 사용자의 브라우저만']) assert.ok(dets[3].includes(w), `없음: ${w} — ${dets[3]}`);
    const uid = await page.$eval('#zkUid', (e) => ({ t: e.textContent, title: e.title }));
    assert.ok(uid.t.length < 30 && uid.title.length > 40, j(uid));
    // 2026-11-25(사용자 요청): ③ Google 토큰 · ④ 세션 토큰을 누르면 그 로그인의 실제 본문이 보인다 — 서명은 없다. 다른 단계에는 토큰 표가 없다
    const flow = (await idbDump(page)).loginFlow, claims = () => page.$$eval('#detailZk table.tok code', (l) => Object.fromEntries(l.map((c) => [c.dataset.claim, c.textContent])));
    const open = async (k) => { if (await page.$eval('#detailZk', (d) => d.hidden) || !(await text(page, '#detailZk')).startsWith('①②③④⑤⑥'[k - 1])) await page.click(`#seqZk .st[data-step="${k}"]`); };
    await open(3); { const c = await claims(); assert.equal(c.sub, 'google-user-A'); assert.equal(c.email, 'jihoo@example.com'); assert.equal(c.aud, google.clientId); assert.equal(c.nonce, flow.values.tokens.google.payload.nonce); assert.equal(c.alg, 'RS256'); }
    await shot(page, 'flow_wallet_google_token');
    await open(4); { const c = await claims(); assert.equal(c.alg, 'ES256'); assert.equal(c.sub, flow.values.auid_s); assert.equal(c.aud, flow.values.arid_s); assert.equal(c.C_u, flow.values.Cf_u);
      const t4 = await text(page, '#detailZk'); for (const v of ['google-user-A', 'jihoo@example.com', UID_A]) assert.ok(!t4.includes(v), `세션 토큰 설명에 ${v}`); }
    await shot(page, 'flow_wallet_session_token');
    for (const k of [1, 2, 5, 6]) { await open(k); assert.equal(await page.$$eval('#detailZk table.tok', (l) => l.length), 0, `${k} 단계에 토큰 표`); }
    // 사실 맞추기: zkWrapper 는 sub·이메일을 받는다, "모른다" 는 로그인 때, 카드 링크는 /user
    const know = `${await text(page, '#kIdpWho')} ${await text(page, '#kIdpSvc')} ${await text(page, '#footOpen')}`;
    for (const s of ['sub 와 이메일', 'sub 의 해시', '로그인 때는', '거래의 공개 입력에도 로그인의 가명은 없다']) assert.ok(know.includes(s), `없음: ${s} — ${know}`);
    // 2026-12-26 셀프 피드백: 거래용 회로(2026-12-25) 뒤로 거짓이 된 옛 문장이 없다 — 그전 단언은 그 옛 문장의 낱말("온체인 거래")을 찾고 있었다
    for (const s of ['공개 입력으로 이어질 수 있다', 'auid_s 가 함께 남아']) assert.equal(know.includes(s), false, `옛 구조의 문장: ${s} — ${know}`);
    assert.equal(await page.$eval('#flowCardLink', (a) => a.getAttribute('href')), '/user#flowCard');
    // 지갑 오리진은 서비스 API 를 부르지 않고, 서비스용 칸은 비어 있다
    assert.deepEqual(asked.filter((p) => p.startsWith('/api/')), []);
    // 2026-11-26(피드백 "OIDC 없애라"): zkWrapper 그림에는 일반 OIDC 줄이 없다(숨긴 것도 아니다)
    // 비교 대상은 zkLogin(Sui) 고정 그림이다 — 앱(aud)이 체인에 드러난다는 점과 출처를 적는다
    { const z = await page.$eval('#cmpZkLogin', (e) => ({ vis: e.checkVisibility(), t: e.innerText })); assert.equal(z.vis, true); for (const w of ['zkLogin', 'aud', '증명 서비스', 'docs.sui.io']) assert.ok(z.t.includes(w), `없음: ${w}`); }
    assert.equal(await page.$$eval('#seqOidc, #recentOidc, #detailOidc, .ctl[data-ctl="oidc"]', (l) => l.length), 0); assert.ok(!(await visibleText(page)).includes('OIDC'), 'OIDC 글자가 남았다');
    await page.close();
    // 홈의 "로그인 전체 플로우" 카드도 패스키를 사용자 대기·salt 계산으로 나눠 적는다
    const home = await openUser(await A.ctx.newPage());
    await home.waitForFunction(() => (document.getElementById('flowSummary')?.textContent ?? '').includes('가장 최근'), null, { timeout: 15_000 });
    const fl = await home.evaluate(() => ({ sum: document.getElementById('flowSummary').textContent, fig: document.getElementById('flowFigure').textContent }));
    assert.ok(fl.sum.includes('사용자 대기') && fl.fig.includes('사용자 대기') && fl.fig.includes('salt 계산'), j({ sum: fl.sum, fig: fl.fig.slice(0, 300) }));
    await home.close();
  });

  // ---- Task 5: zkWrapper 서버가 보는 것(스펙 §5) — 한 서버 배치에서만 ----
  if (!SPLIT) {
    const WO = new URL(wallet.base).origin;
    const toWrapper = () => A.reqs.filter((r) => { try { return new URL(r.url).origin === WO; } catch { return false; } });
    await t('체인 읽기는 설정의 chainRpcUrl 로 간다 — zkWrapper 서버에는 /rpc 요청이 없다', async () => {
      const c = (await wallet.get('/user/config')).body; assert.equal(c.wrapper, true); assert.ok(/^http:\/\/127\.0\.0\.1:8545/.test(c.chainRpcUrl), c.chainRpcUrl);
      assert.ok(A.reqs.some((r) => r.from === WO && r.method === 'POST' && r.url.startsWith(c.chainRpcUrl) && r.body.includes('eth_')), '지갑 페이지가 체인 노드를 직접 부르지 않았다');
      assert.equal(toWrapper().filter((r) => new URL(r.url).pathname.startsWith('/rpc')).length, 0);
    });
    await t('로그인 여러 번 동안 zkWrapper 서버로 간 모든 요청의 주소·본문·머리말에 서비스의 arid·오리진·팩토리 주소·PPID·계정 주소가 없다', async () => {
      noteSessions(await idbDump(userPage)); const sess = [...seenSessions.values()];
      assert.ok(sess.length >= 3 && new Set(sess.map((x) => String(x.arid))).size === 2, `두 서비스의 세션이 모여 있어야 한다: ${sess.length}`);
      const secrets = new Set();
      // 2026-12-25: 서비스 정보에 attrGateAddress 가 없다(AttrGate 를 지웠다)
      for (const svc of [info1, info2]) for (const v of [svc.arid, svc.origin, svc.factoryAddress]) if (v) secrets.add(String(v));
      for (const x of sess) for (const v of [x.PPID, x.account, x.sessionAddress]) if (v) secrets.add(String(v));
      const seen = toWrapper(); assert.ok(seen.some((r) => new URL(r.url).pathname === '/cia/issue'), '발급 요청이 기록되지 않았다');
      for (const r of seen) for (const v of secrets) {
        const hay = `${r.url}\n${r.body}\n${r.referer}\n${r.origin}`.toLowerCase();
        assert.ok(!hay.includes(v.toLowerCase()), `zkWrapper 로 간 요청에 서비스 쪽 값이 있다(${v.slice(0, 24)}…): ${r.method} ${r.url.slice(0, 90)}`);
      }
      assert.equal(seen.filter((r) => new URL(r.url).pathname === '/wallet/presence').length, 0, '존재 신호를 보내면 안 된다');
    });
    await t('서비스 페이지에서 zkWrapper 서버로 가는 것은 승인 창을 여는 것뿐이다(fetch 0건)', async () => {
      const rpOrigins = [new URL(rp.base).origin, new URL(rp2.base).origin];
      const bad = toWrapper().filter((r) => rpOrigins.includes(r.from) && !r.nav);
      assert.equal(bad.length, 0, j(bad.map((r) => `${r.from} → ${r.method} ${r.url}`)));
    });
    await t('Google 중계: 래퍼 전용 클라이언트 ID 로 받은 토큰은 서비스 페이지로 넘기지 않는다 — 다른 ID 의 토큰은 넘긴다', async () => {
      const state = `${Buffer.from(new URL(rp.base).origin).toString('base64url')}.abc`;
      const mine = await google.mint({ sub: 'google-user-A', nonce: 'wrap:' + 'cd'.repeat(32) });
      const page = await A.ctx.newPage();
      await page.goto(`${wallet.base}/google-relay#state=${state}&id_token=${mine}`);
      await waitText(page, '#msg', '넘길 수 없습니다', 15_000);
      assert.equal(new URL(page.url()).origin, WO, '서비스로 넘어갔다');
      const other = await google.mint({ sub: 'google-user-A', nonce: 'n-1', aud: 'some-service-client' });
      await page.close();
      const page2 = await A.ctx.newPage();   // 같은 주소에 조각(#)만 바꿔 다시 열면 브라우저가 페이지를 다시 실행하지 않는다 — 새 창에서
      await page2.goto(`${wallet.base}/google-relay#state=${state}&id_token=${other}`);
      await page2.waitForURL((u) => u.origin === new URL(rp.base).origin, { timeout: 15_000 });
      await page2.close();
    });
  }
  // ---- salt 봉투(계획 2026-11-24 salt-envelope Task 5): /user 의 백업 카드 → 패스키₁ 이 없는 새 브라우저가 백업으로 같은 계정(같은 PPID)을 되찾는다 ----
  // 새 브라우저들도 Google 계정 A 로 로그인한다 — 계정이 새로 생기지 않는다(뒤 사례는 계정이 A 하나뿐이라고 본다). 기기 봉투는 마지막 사례의 관리자 삭제가 계정과 함께 지운다.
  const SECRET_BK = 'b8'.repeat(32);   // 백업 패스키(다른 인증기) — A 의 브라우저에서 만들고, 복구하는 브라우저에도 꽂혀 있다(보안 키처럼)
  const WO_ = new URL(wallet.base).origin;
  const toUserPage = (page) => page.waitForURL((u) => u.origin === WO_ && u.pathname === '/user' && !u.search.includes('authorize'), { timeout: 60_000 });
  const backupCount = (page) => page.$$eval('#backupList li', (l) => l.length);
  const storesOf = async (page) => j(await idbDump(page)) + j(await page.evaluate(() => [Object.entries(sessionStorage), Object.entries(localStorage)]));
  const asA = () => { google.setNextSub('google-user-A'); google.setNextClaims({ email: 'jihoo@example.com', email_verified: true }); };
  let recoveryCode = null;
  await t('/user 백업 카드: 백업 패스키 더하기 → Google → ① 지금 패스키 ② 백업 패스키 만들기(같은 인증기면 거절하고 그 자리에서 다시) → 목록 1', async () => {
    await A.ctx.addInitScript({ content: buildWebAuthnStub({ secretHex: SECRET_A, extraSecrets: [SECRET_BK] }) });   // 이제부터 A 의 페이지에는 인증기가 둘(0번 = 패스키₁)
    const page = await openUser(await A.ctx.newPage());
    // 2026-11-25(사용자 결정): 백업 카드는 화면에 없다 — 복구 경로는 남아 있어 아래 사례가 숨은 버튼을 코드로 눌러 백업을 만든다
    await page.waitForSelector('#storagePanel', { state: 'visible', timeout: 15_000 }); await new Promise((r) => setTimeout(r, 2500));
    assert.equal(await page.$eval('#backupCard', (e) => e.checkVisibility()), false, '백업 카드가 보인다'); assert.ok(!/백업 패스키 더하기|복구 코드 만들기/.test(await visibleText(page)));
    assert.equal(await backupCount(page), 0);
    { const d = await text(page, '#backupCard'); for (const w of ['다른 기기', '보안 키', '동기화', '안전한 곳', '끊기지 않습니다']) assert.ok(d.includes(w), `안내에 "${w}" 가 없다: ${d.slice(0, 300)}`); }
    asA(); const h0 = { ...A.hits }, d0 = A.dialogs.length;
    await page.$eval('#backupPasskeyBtn', (b) => b.click());
    await page.waitForSelector('#authBackupConfirmBtn', { timeout: 60_000 });
    assert.equal(A.dialogs.length, d0, `더하는 동작인데 확인 창이 떴다(규칙: 되돌릴 수 없는 동작에만 묻는다 — 설명은 카드에 있다): ${A.dialogs.at(-1)}`);
    assert.ok(!page.url().includes('id_token'), '토큰이 주소창에 남았다');
    assert.equal(A.hits.get - h0.get, 0, 'Google 에서 돌아오자마자 패스키를 물었다(클릭 한 번에 한 번)');
    await page.click('#authBackupConfirmBtn');
    await page.waitForSelector('#authBackupCreateBtn', { timeout: 30_000 });
    assert.equal(A.hits.get - h0.get, 1, j(A.hits)); assert.equal(A.hits.create - h0.create, 0, '① 에서 패스키를 만들었다');
    // 같은 인증기(패스키₁)에 만들려 하면 excludeCredentials 로 거절된다 — 요청 키가 남아 같은 화면에서 다시 만든다
    await page.evaluate(() => { window.__webauthnCreateIndex = 0; });
    await page.click('#authBackupCreateBtn');
    await waitText(page, '#authStatus', '이미 패스키가 있습니다', 30_000);
    await page.evaluate(() => { window.__webauthnCreateIndex = 1; });
    await page.click('#authBackupCreateBtn');
    await toUserPage(page);
    await waitText(page, '#backupVerdict', '백업을 더했습니다', 30_000);
    await page.waitForFunction(() => document.querySelectorAll('#backupList li').length === 1, null, { timeout: 15_000 });
    assert.ok((await text(page, '#backupList')).includes('백업 패스키'), await text(page, '#backupList'));
    assert.equal(A.hits.create - h0.create, 2, `거절된 만들기 1 + 만든 것 1: ${j(A.hits)}`);
    // ② 는 ① 의 salt 메모를 쓴다 — get 은 ① 1 + 백업 패스키를 만든 뒤의 재계산 1(거절된 만들기는 재계산하지 않는다)
    assert.equal(A.hits.get - h0.get, 2, `① 1 + 만든 백업 패스키의 재확인 1(백업은 잃은 뒤에야 쓰이니 만든 자리에서 확인한다 — 로그인의 "한 번만" 은 여기에 쓰지 않는다): ${j(A.hits)}`);
    assert.ok(!(await storesOf(page)).includes(SALT_A), 'salt 가 저장소에 있다');
    await page.close();
  });
  await t('복구 코드 만들기: Google 을 다녀온 귀로 화면에서 코드를 보이고 다시 입력받는다(다르면 저장하지 않는다) → 목록 2 — 저장소·화면에 코드·salt 가 남지 않는다', async () => {
    const page = await openUser(await A.ctx.newPage());
    await page.waitForFunction(() => document.querySelectorAll('#backupList li').length === 1, null, { timeout: 15_000 });
    asA();
    await page.$eval('#backupCodeBtn', (b) => b.click());
    await page.waitForSelector('#authBackupCode', { timeout: 60_000 });
    const code = (await text(page, '#authBackupCode')).trim();
    assert.match(code, /^([0-9A-HJKMNP-TV-Z]{4}-){6}[0-9A-HJKMNP-TV-Z]{3}$/, code);
    { const st = await storesOf(page); assert.ok(!st.includes(code) && !st.includes(code.replace(/-/g, '')), '코드가 저장소에 있다'); }
    const g0 = A.hits.get;
    await page.click('#authBackupCodeWrittenBtn');
    await page.waitForSelector('#authBackupCodeInput', { timeout: 10_000 });
    assert.ok(!(await visibleText(page)).includes(code), '다시 입력받는 동안 코드가 화면에 보인다');
    // 다르게 넣으면 저장하지 않는다(패스키도 묻지 않는다)
    const other = (code[0] === '0' ? '1' : '0') + code.slice(1);
    await page.fill('#authBackupCodeInput', other); await page.click('#authBackupCodeSaveBtn');
    await waitText(page, '#authStatus', '다릅니다', 10_000);
    assert.equal(A.hits.get, g0, '다른 코드인데 패스키를 물었다');
    await page.fill('#authBackupCodeInput', code.toLowerCase().replace(/-/g, ' ')); await page.click('#authBackupCodeSaveBtn');
    await toUserPage(page);
    await waitText(page, '#backupVerdict', '백업을 더했습니다', 30_000);
    await page.waitForFunction(() => document.querySelectorAll('#backupList li').length === 2, null, { timeout: 15_000 });
    assert.ok((await text(page, '#backupList')).includes('복구 코드'));
    assert.equal(A.hits.get - g0, 1, `저장할 때 패스키 한 번: ${j(A.hits)}`);
    const st = await storesOf(page);
    assert.ok(!st.includes(code) && !st.includes(code.replace(/-/g, '')) && !st.includes(code.replace(/-/g, '').toLowerCase()), '코드가 저장소에 있다');
    assert.ok(!st.includes(SALT_A), 'salt 가 저장소에 있다');
    assert.ok(!(await page.evaluate(() => document.documentElement.outerHTML)).includes(code.replace(/-/g, '').slice(0, 12)), '코드가 화면(DOM)에 남았다');
    recoveryCode = code;
    await page.close();
  });
  // 2026-12-19(사용자 지시 — 승인 창이 만들기·고르기를 묻지 않는다): 이 Google 계정은 계정이 있어 승인 창이 곧바로 고르기 창을 연다 — 이 브라우저의 인증기는 패스키₁ 이 아닌
  // 패스키(스텁의 0번)를 준다 → 발급이 auid_pinned → 복구 화면. 그전에는 "패스키 만들고 로그인" 으로 새 패스키를 만들어 같은 화면에 왔다(create 1 + get 1)
  await t('패스키₁ 이 없는 새 브라우저(다른 패스키 + 백업 패스키): "zkIdP 로 로그인" → 고르기 창이 이 브라우저의 다른 패스키를 준다 → 복구 화면 → "백업 패스키로 복구" → 로그인 성공, PPID 가 A 와 같다 — create 0 + get 2', async () => {
    const R1 = await newBrowserWith('d4'.repeat(32), [SECRET_BK]);
    try {
      asA();
      const { rpPage, popup } = await startLogin(R1.ctx, rp);
      await popup.waitForSelector('#authRecoverList button', { timeout: 120_000 });
      const btns = await popup.$$eval('#authRecoverList button', (bs) => bs.map((b) => `${b.dataset.kind}:${b.textContent.trim()}`));
      assert.ok(btns.some((b) => b.startsWith('passkey:') && b.includes('백업 패스키')) && btns.some((b) => b.startsWith('code:') && b.includes('복구 코드')), j(btns));
      assert.ok(!(await text(rpPage, '#verdict')).includes('로그인 성공'));
      assert.deepEqual(R1.hits, { create: 0, get: 1 }, `복구 화면 전에는 고르기 한 번뿐(다시 묻지 않는다): ${j(R1.hits)}`);
      await popup.click('#authRecoverList button[data-kind="passkey"]');
      await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
      assert.equal(R1.hits.create, 0, j(R1.hits)); assert.equal(R1.hits.get, 2, `고르기 한 번 + 백업 패스키 확인 한 번: ${j(R1.hits)}`);
      const p = await R1.ctx.newPage(); await p.goto(`${wallet.base}/`); await p.waitForSelector('#mainView:not([hidden])');
      const d = await idbDump(p);
      assert.deepEqual(ppidOf(d, info1.arid), [ppid1], 'PPID 가 A 와 다르다'); assert.equal(d.passkey.via, 'envelope');
      assert.ok(!j(d).includes(SALT_A), 'salt 가 저장소에 있다');
      await p.close(); await rpPage.close();
    } finally { await R1.ctx.close(); }
  });
  // 2026-12-19: 고르기 창이 이 브라우저의 다른 패스키를 준다 → auid_pinned → 복구 화면(위 사례와 같다). 그전에는 새 패스키를 만들었다(create 1 + get 0)
  await t('새 브라우저에서 복구 코드로: 한 글자 틀리면 "한 글자가 틀렸습니다"(그 자리에서 다시), 고치면 로그인 성공·같은 PPID — create 0 + get 1(고르기)', async () => {
    assert.ok(recoveryCode, '앞 사례의 코드가 없다');
    const R2 = await newBrowserWith('e5'.repeat(32));
    try {
      asA();
      const { rpPage, popup } = await startLogin(R2.ctx, rp);
      await popup.waitForSelector('#authRecoverList button[data-kind="code"]', { timeout: 120_000 });
      await popup.click('#authRecoverList button[data-kind="code"]');
      await popup.waitForSelector('#authRecoverCode', { state: 'visible', timeout: 10_000 });
      const typo = (recoveryCode[0] === '0' ? '1' : '0') + recoveryCode.slice(1);
      await popup.fill('#authRecoverCode', typo); await popup.click('#authRecoverCodeBtn');
      await waitText(popup, '#authStatus', '한 글자가 틀렸습니다', 30_000);
      assert.ok(!(await text(rpPage, '#verdict')).includes('로그인 성공'));
      await popup.fill('#authRecoverCode', recoveryCode); await popup.click('#authRecoverCodeBtn');
      await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
      assert.equal(R2.hits.create, 0, j(R2.hits)); assert.equal(R2.hits.get, 1, `고르기 한 번 — 복구 코드로는 패스키를 다시 묻지 않는다: ${j(R2.hits)}`);
      const p = await R2.ctx.newPage(); await p.goto(`${wallet.base}/`); await p.waitForSelector('#mainView:not([hidden])');
      const d = await idbDump(p);
      assert.deepEqual(ppidOf(d, info1.arid), [ppid1], 'PPID 가 A 와 다르다');
      const st = j(d); assert.ok(!st.includes(SALT_A) && !st.includes(recoveryCode.replace(/-/g, '')), '저장소에 salt·코드가 있다');
      await p.close(); await rpPage.close();
    } finally { await R2.ctx.close(); }
  });
  // 2026-12-19(7부 — 승인 창이 만들기·고르기를 묻지 않는다): 계정이 있는 Google 계정이면 승인 창은 고르기 창만 연다. 이 사이트의 패스키가 하나도 없는 실제 브라우저에서는 고를 것이 없다 —
  // 그때 복구 화면으로 가는 길: /user 잠금 카드 → 서비스에서 로그인 → 연결된 패스키로 발급을 청해 auid_pinned → 복구 화면.
  // 2026-12-21(결정 ①): 잠금 카드도 만들지 고를지 묻지 않는다 — 계정이 있는 Google 계정이라 고르기 창이 곧바로 뜨고, 이 브라우저(대역)는 그 창에서 자기 패스키(이 계정의 것이 아니다)를 준다
  await t('패스키가 하나도 없는 새 브라우저의 복구 길: /user 잠금 카드(Google → 고르기 창) → 서비스 로그인(승인 창이 묻지 않는다) → 복구 화면 → 복구 코드 → 로그인 성공·같은 PPID', async () => {
    assert.ok(recoveryCode, '앞 사례의 코드가 없다');
    const R3 = await newBrowserWith('e6'.repeat(32));
    try {
      { const up = await R3.ctx.newPage(); await up.goto(`${wallet.base}/user`); await lockConnect(up, asA); await up.close(); }
      assert.deepEqual(R3.hits, { create: 0, get: 1 }, j(R3.hits));
      asA(); const n0 = R3.reqs.length;
      const { rpPage, popup } = await startLogin(R3.ctx, rp);
      await popup.waitForSelector('#authRecoverList button[data-kind="code"]', { timeout: 120_000 });
      assert.equal(R3.reqs.slice(n0).filter((r) => r.url.endsWith('/cia/wrapper/has_account')).length, 0, '연결된 패스키가 있는데 계정이 있는지 물었다');
      await popup.click('#authRecoverList button[data-kind="code"]');
      await popup.waitForSelector('#authRecoverCode', { state: 'visible', timeout: 10_000 });
      await popup.fill('#authRecoverCode', recoveryCode); await popup.click('#authRecoverCodeBtn');
      await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
      assert.equal(R3.hits.create, 0, `승인 창이 패스키를 만들었다: ${j(R3.hits)}`);
      const p = await R3.ctx.newPage(); await p.goto(`${wallet.base}/`); await p.waitForSelector('#mainView:not([hidden])');
      assert.deepEqual(ppidOf(await idbDump(p), info1.arid), [ppid1], 'PPID 가 A 와 다르다');
      await p.close(); await rpPage.close();
    } finally { await R3.ctx.close(); }
  });
  // 2026-11-24 최종 검토 I-1: 지우기도 계정의 auid 를 싣는다 — 돌아온 화면의 버튼을 누를 때 지금 패스키를 한 번 묻는다(클릭 한 번에 한 번).
  await t('백업 지우기: "지우기" → Google → 돌아온 화면의 "지금 패스키로 확인하고 지우기"(패스키 한 번) → 목록 1 — 확인 창이 "이미 복구한 기기는 끊기지 않습니다" 를 말한다', async () => {
    const page = await openUser(await A.ctx.newPage());
    await page.waitForFunction(() => document.querySelectorAll('#backupList li').length === 2, null, { timeout: 15_000 });
    asA(); const g0 = A.hits.get;
    await page.$eval('#backupList li[data-kind="code"] button', (b) => b.click());
    await page.waitForSelector('#authBackupRemoveBtn', { timeout: 60_000 });
    assert.ok(A.dialogs.at(-1)?.includes('끊기지 않습니다') && A.dialogs.at(-1)?.includes('패스키'), `확인 창: ${A.dialogs.at(-1)}`);
    assert.equal(A.hits.get - g0, 0, `Google 에서 돌아오자마자 패스키를 물었다: ${j(A.hits)}`);
    await page.click('#authBackupRemoveBtn');
    await toUserPage(page);
    await waitText(page, '#backupVerdict', '백업을 지웠습니다', 30_000);
    await page.waitForFunction(() => document.querySelectorAll('#backupList li').length === 1, null, { timeout: 15_000 });
    assert.ok(!(await text(page, '#backupList')).includes('복구 코드'));
    assert.equal(A.hits.get - g0, 1, `지우기는 패스키 한 번: ${j(A.hits)}`);
    await page.close();
  });
  // 2026-11-21(셀프 피드백 — 테스트 구멍): 폐기된 계정도 패스키를 쥔다(R11). 래퍼 화면의 안내는 "관리자가 삭제해야 한다" 까지만 말한다 — 삭제 뒤 실제로 같은 패스키로 돌아오는지 본다.
  // 2026-11-24(스펙 home-and-account-recovery 2부): 계정 자기 폐기 — /user 의 "내 계정 폐기" → Google(같은 계정만) → 폐기. 패스키는 묻지 않는다(A2).
  // 2026-11-26(스펙 profile-vault, 피드백 "패스키로 복원한다면 사용자 속성까지 전부"): 같은 패스키의 새 브라우저는 서버의 보관 사본(암호문)으로 속성·자격증명 재료를 되찾는다
  await t('보관 사본: 같은 패스키의 새 브라우저가 첫 로그인에 속성까지 되찾아 zkTWO 에 바로 들어간다 — PPID·C_u 가 같고 다른 기기의 세션이 남는다; 한 기기에서 속성을 바꿔 저장하면 그 자리에서 자격증명이 내려가고(2026-12-11) 다른 기기는 다음 로그인에 맞춘다', async () => {
    const SEC = 'e5'.repeat(32), E = await newBrowserWith(SEC), E2 = await newBrowserWith(SEC);
    const uidE = uidOf(google.provider, 'google-user-E');
    try {
      const asE = () => { google.setNextSub('google-user-E'); google.setNextClaims({ email: 'eve@example.com', email_verified: true }); };
      const ppidAt = (rpPage) => rpPage.evaluate(() => fetch('/api/rp/me').then((r) => r.json())).then((me) => String(me.seen.PPID));
      const acct = async () => (await accounts()).find((x) => String(x.uid) === uidE);
      // 2026-12-07(스펙 no-rcl): zkIdP 는 세션을 기록·폐기하지 않는다(/cia/admin/sessions 없음) — 다른 기기의 세션이 사는지는 C_u(등록부 칸)가 그대로인지로 본다
      // first(2026-12-19): 승인 창이 만들기·고르기를 묻지 않는다 — 처음 로그인도 누를 것이 없다(이름만 남긴다)
      const login = async (B, svc, { first = false } = {}) => { void first; asE(); const { rpPage } = await startLogin(B.ctx, svc); await waitText(rpPage, '#verdict', '로그인 성공', 120_000); const p = await ppidAt(rpPage); await rpPage.close(); return p; };
      // 저장의 결과 문장까지 본다(2026-12-15 간헐 실패 조사): 그전에는 기록(localStorage)만 기다려, 저장이 "응용 체인 반영이 늦습니다"(mirrorLag)로 끝나도 조용히 지나가고 실패가 다음 로그인에서 늦게 드러났다
      const saveAttrs = async (B, year, country) => {
        const p = await openUser(await B.ctx.newPage()); await p.waitForSelector('#wa_country'); await p.fill('#wa_birthYear', year); await p.selectOption('#wa_country', country); await p.click('#attrSaveBtn');
        await p.waitForFunction((c) => JSON.parse(localStorage.getItem('mode3_attr_tool_v1') ?? 'null')?.profile?.country === c, country, { timeout: 20_000 });
        await waitText(p, '#attrCardVerdict', '저장했습니다', 10_000);
        const v = (await p.evaluate(() => document.getElementById('attrCardVerdict').innerText)).replace(/\s+/g, ' ').trim();
        assert.equal(v.replace(/^✓\s*/, ''), '저장했습니다', `저장이 덧붙임과 함께 끝났다(응용 체인 반영 늦음·등록부 미반영 등): ${v}`);
        await p.close();
      };
      const attrsOn = async (B) => { const p = await openUser(await B.ctx.newPage()); await p.waitForSelector('#wa_country'); await p.waitForFunction(() => document.getElementById('wa_birthYear')?.value !== '', null, { timeout: 15_000 }).catch(() => {}); const v = { year: await p.inputValue('#wa_birthYear'), country: await p.inputValue('#wa_country'), reg: (await idbDump(p)).registration.profile, all: `${j(await idbDump(p))}${j(await p.evaluate(() => [Object.entries(localStorage), Object.entries(sessionStorage)]))}` }; await p.close(); return v; };
      // 기기 1: 첫 로그인(zkONE) → 속성 저장 → zkTWO(속성이 반영된 새 C_u) → zkONE 다시(살아 있는 세션 하나)
      const ppid1 = await login(E, rp, { first: true });
      await saveAttrs(E, '1991', 'KR');
      const ppid2 = await login(E, rp2);
      assert.equal(await login(E, rp), ppid1);
      const cf0 = (await acct()).activeCf_u;
      // 전제(2026-12-08 되살림): 기기 1 에 지금 C_u 위의 세션이 둘(zkONE·zkTWO) — 그래야 아래 "C_u 가 그대로" 가 그 세션들이 산다는 뜻이다
      const live0 = await liveOn(E, cf0); assert.ok(live0.length >= 2, j(live0));
      // 기기 2(같은 패스키, 빈 저장소): 조건을 거는 zkTWO 에 바로 — Google 로 가기 전에 멈추지 않고, 로그인 뒤 속성·PPID·C_u 가 기기 1 과 같다
      E2.reqs.length = 0;
      // 기기 2 는 새로 만들지 않고 그 계정의 패스키를 고른다(2026-11-26 — 다른 기기·휴대폰의 패스키를 쓰는 길; 2026-12-19 부터 승인 창이 zkIdP 에 계정이 있는지 물어 묻지 않고 고르기 창을 연다). 만들지 않았다
      assert.equal(await login(E2, rp2, { first: 'existing' }), ppid2, '기기 2 의 PPID 가 다르다'); assert.equal(E2.hits.create, 0, `기기 2 가 패스키를 새로 만들었다: ${j(E2.hits)}`);
      assert.equal(E2.reqs.filter((r) => r.url.includes('/cia/wrapper/vault')).length, 1, '사본을 한 번 받는다');
      assert.equal((await acct()).activeCf_u, cf0, 'C_u 가 바뀌었다 — 다른 기기의 세션이 다시 확인해야 한다');
      assert.deepEqual(await liveOn(E, cf0), live0, '기기 1 의 세션이 지금 C_u 위에 남아 있지 않다');
      { const v = await attrsOn(E2); assert.deepEqual([v.year, v.country], ['1991', 'KR'], '내 속성 카드에 되찾은 값이 없다'); assert.deepEqual(v.reg, { birthYear: '1991', country: 'KR' }); }
      // 서비스로 간 응답에 속성이 없다(창이 떼고 보낸다)
      assert.ok(!E2.reqs.some((r) => r.url.startsWith(rp2.base) && /birthYear|restoredAttr/.test(r.body)), '서비스로 속성이 갔다');
      // 기기 1 에서 속성을 바꾼다(JP) — 2026-12-11(스펙 attr-save-retires-credential): 저장이 그 자리에서 지금 자격증명을 등록부에서 내린다(두 기기의 세션 모두 그 자격증명 위다).
      // 새 자격증명은 다음 로그인이 올린다 → zkTWO 로그인으로 새 C_u. 기기 2 는 다음 로그인(zkONE)에서 사본으로 맞춘다 — 다시 교체하지 않는다
      await saveAttrs(E, '1991', 'JP');
      assert.equal((await acct()).activeCf_u, null, '저장이 자격증명을 등록부에서 내리지 않았다');
      await login(E, rp2);
      const cf1 = (await acct()).activeCf_u; assert.notEqual(cf1, cf0, '속성을 바꿨는데 C_u 가 그대로다');
      assert.equal(await login(E2, rp), ppid1);
      assert.equal((await acct()).activeCf_u, cf1, '기기 2 가 C_u 를 다시 바꿨다');
      { const v = await attrsOn(E2); assert.deepEqual([v.year, v.country], ['1991', 'JP'], '기기 2 의 속성이 맞춰지지 않았다'); }
    } finally { await E.ctx.close(); await E2.ctx.close(); await cia.adminPost('/cia/account/delete', { uid: uidE }).catch(() => {}); }
  });
  // 2026-12-15(간헐 실패 조사 — 위 "보관 사본" 사례의 zkTWO 로그인이 "승인 창에서 진행 중" 에 120초 넘게 머묾): 지갑의 발급 요청에는 상한이 없었다 — zkIdP 가 답하지 않으면
  // (게시 잠금 안의 거래가 실리지 않음 등) 승인 창이 끝없이 "로그인하는 중" 이었다. 이제 60초 뒤 그만두고 서비스 결과 칸이 그 까닭(cia_timeout)을 말한다.
  // 여기서는 zkIdP 에 발급을 끝까지 보내고 답만 붙잡는다 — zkIdP 는 자격증명을 바꿨는데 지갑은 모르는 상태다. 다음 로그인은 손대지 않아도 된다.
  await t('발급의 답이 60초 안에 오지 않으면: 서비스 결과 칸이 "zkIdP 서버가 제한 시간 안에 답하지 않았습니다"(세션을 만들지 않음)를 말하고 승인 창이 닫힌다 — 그 사이 zkIdP 가 자격증명을 바꿨어도 다음 로그인이 손대지 않고 된다', async () => {
    const T = await newBrowserWith('f2'.repeat(32)), uidT = uidOf(google.provider, 'google-user-T');
    const asT = () => { google.setNextSub('google-user-T'); google.setNextClaims({ email: 'tara@example.com', email_verified: true }); };
    const activeOf = async () => (await accounts()).find((x) => String(x.uid) === uidT)?.activeCf_u ?? null;
    const verdictOf = async (pg) => (await text(pg, '#verdict')).replace(/\s+/g, ' ').trim();
    try {
      asT(); let { rpPage, popup } = await startLogin(T.ctx, rp);
      await waitText(rpPage, '#verdict', '로그인 성공', 120_000); await rpPage.close();
      // 속성을 저장해 자격증명을 내린다 — 다음 로그인의 발급이 새 자격증명을 올리고 게시한다(게시 잠금을 지나는 길)
      { const p = await openUser(await T.ctx.newPage()); await p.waitForSelector('#wa_country'); await p.fill('#wa_birthYear', '1992'); await p.selectOption('#wa_country', 'KR'); await p.click('#attrSaveBtn');
        await waitText(p, '#attrCardVerdict', '저장했습니다', 40_000); await p.close(); }
      assert.equal(await activeOf(), null, '전제: 저장이 자격증명을 내렸다');
      let late = null;
      const hold = async (route) => { const res = await route.fetch(); late = { status: res.status(), body: await res.json().catch(() => null) }; };   // 답을 넘기지 않는다 — 지갑의 상한이 요청을 끊는다
      await T.ctx.route('**/cia/issue', hold);
      try {
        asT(); ({ rpPage, popup } = await startLogin(T.ctx, rp));
        const t0 = Date.now();
        await waitText(rpPage, '#verdict', '로그인 실패', 100_000);
        const took = Date.now() - t0, v = await verdictOf(rpPage);
        assert.ok(took >= 55_000 && took < 85_000, `상한(60초)대로 끝나지 않았다: ${took}ms`);
        for (const w of ['zkIdP 서버가 제한 시간 안에 답하지 않았습니다', '60초 안에 답하지 않아', '이 로그인은 세션을 만들지 않았습니다', '다음 로그인이 이어서 맞춥니다']) assert.ok(v.includes(w), `결과 칸에 "${w}" 가 없다: ${v}`);
        assert.ok(!v.includes('닿지 못했습니다'), `닿지 못한 것으로 말한다: ${v}`);
        await popup.waitForEvent('close', { timeout: 15_000 }).catch(() => {}); assert.ok(popup.isClosed(), '승인 창이 닫히지 않았다');
        assert.equal(late?.status, 200, `전제: zkIdP 가 발급을 마쳤다: ${j(late)}`);
        assert.equal(await activeOf(), late.body.Cf_u, 'zkIdP 의 자격증명이 늦은 발급의 것이 아니다');
        await shot(rpPage, 'rp_login_cia_timeout'); await rpPage.close();
      } finally { await T.ctx.unroute('**/cia/issue', hold); }
      // 다음 로그인: 지갑은 늦은 발급의 C_u 를 모른다 — 새 C_u 로 바꿔 로그인된다(사람이 손댈 것이 없다)
      asT(); ({ rpPage, popup } = await startLogin(T.ctx, rp));
      await waitText(rpPage, '#verdict', '로그인 성공', 120_000); await rpPage.close();
      const now1 = await activeOf(); assert.ok(now1 && now1 !== late.body.Cf_u, `다음 로그인이 늦은 발급의 자격증명을 바꾸지 않았다: ${now1}`);
    } finally { await T.ctx.close(); await cia.adminPost('/cia/account/delete', { uid: uidT }).catch(() => {}); }
  });
  // 스펙 profile-vault(2026-11-28 다시 씀) — 속성의 열쇠는 패스키다:
  //  ② 저장은 이 브라우저의 기록과 서버의 임시 사본에 함께 쓴다 ③ /user 를 패스키로 열면 서버의 저장값이 보인다(Google 에 가지 않는다) ④ 로그인은 가장 최근에 저장한 속성을 반영한다.
  await t('내 속성(규칙 ②③④): 모두 지우기 → 패스키로 열면 값이 돌아오고(Google 없음·등록 없음) 로그인은 같은 C_u — 같은 패스키의 다른 기기도 같다; 저장만 한 값은 다른 기기의 /user 에 보이고 그 기기의 로그인이 반영한다; 같은 값 저장은 올리지 않고 지운다; 못 올리면 말하고 지우기가 경고한다; 사본을 못 읽어도 열린다', async () => {
    const SEC = 'f6'.repeat(32), F = await newBrowserWith(SEC), F2 = await newBrowserWith(SEC), G = await newBrowserWith('a9'.repeat(32));
    const uidF = uidOf(google.provider, 'google-user-F'), VAULT = '/cia/wrapper/vault';
    try {
      const asF = () => { google.setNextSub('google-user-F'); google.setNextClaims({ email: 'fay@example.com', email_verified: true }); };
      const ppidAt = (rpPage) => rpPage.evaluate(() => fetch('/api/rp/me').then((r) => r.json())).then((me) => String(me.seen.PPID));
      const acct = async () => (await accounts()).find((x) => String(x.uid) === uidF);
      // 2026-12-07(스펙 no-rcl): zkIdP 는 세션을 기록·폐기하지 않는다(/cia/admin/sessions 없음) — 앞 세션이 사는지는 C_u(등록부 칸)가 그대로인지로 본다(아래 cf0 단언)
      const login = async (B, svc, { first = false } = {}) => { void first; asF(); const { rpPage } = await startLogin(B.ctx, svc); await waitText(rpPage, '#verdict', '로그인 성공', 120_000); const pp = await ppidAt(rpPage); await rpPage.close(); return pp; };
      const record = (page) => page.evaluate(() => JSON.parse(localStorage.getItem('mode3_attr_tool_v1') ?? 'null'));
      const shown = async (page) => [await page.inputValue('#wa_birthYear'), await page.inputValue('#wa_country')];
      const vaultPosts = (B) => B.reqs.filter((r) => r.method === 'POST' && r.url.endsWith(VAULT)).map((r) => JSON.parse(r.body));
      /** "모두 지우기": 기록·등록이 사라지고 화면이 다시 잠긴다(잠금 카드가 다시 열라고 말한다). 확인 창 문구를 돌려준다. */
      const wipe = async (B) => {
        const pg = await openUser(await B.ctx.newPage()); await pg.click('#wipeBtn'); await waitText(pg, '#storageVerdict', '속성 기록', 15_000);
        assert.equal(await record(pg), null); assert.equal((await idbDump(pg)).registration ?? null, null, '등록이 남았다');
        await pg.waitForSelector('#userLockCard', { state: 'visible', timeout: 10_000 }); await waitText(pg, '#userLockVerdict', '패스키로 다시 열면', 10_000);
        await pg.close(); return B.dialogs.at(-1);
      };
      /** /user 를 새 탭에서 패스키로 연다 — 그 자리에서 서버의 저장값을 읽는다. 카드의 결과 문구(needle)와 값(want)을 기다린다. */
      // connect: 패스키 연결이 없는 브라우저 — 잠금 카드의 버튼이 연결하고 그 패스키로 바로 연다(패스키 창 한 번, 2026-11-30). 값은 다음 Google 로그인의 대역 설정
      const openWith = async (B, needle, want, connect = null) => {
        const g0 = B.hits.get + B.hits.create; B.reqs.length = 0;
        let pg;
        if (connect) { pg = await B.ctx.newPage(); await pg.goto(`${wallet.base}/user`); await lockConnect(pg, connect); }   // connect: 그 브라우저의 Google 계정(2026-12-21 결정 ① — 잠금 카드는 버튼 하나)
        else pg = await openUser(await B.ctx.newPage());
        await pg.waitForSelector('#wa_country');
        if (needle) { await waitText(pg, '#attrCardVerdict', needle, 30_000); await pg.waitForFunction((c) => document.getElementById('wa_country')?.value === c, want[1], { timeout: 15_000 }); }
        assert.deepEqual(await shown(pg), want); assert.equal(B.hits.get + B.hits.create - g0, 1, `여는 데 패스키 창은 한 번: ${j(B.hits)}`);
        return pg;
      };
      const saveOnly = async (B, year, country) => {
        const pg = await openUser(await B.ctx.newPage()); await pg.waitForSelector('#wa_country'); B.reqs.length = 0;
        await pg.fill('#wa_birthYear', year); await pg.selectOption('#wa_country', country); await pg.click('#attrSaveBtn');
        await pg.waitForFunction((c) => JSON.parse(localStorage.getItem('mode3_attr_tool_v1') ?? 'null')?.profile?.country === c, country, { timeout: 20_000 });
        await waitText(pg, '#attrCardVerdict', '저장했습니다', 120_000);
        const out = { verdict: await text(pg, '#attrCardVerdict'), copy: await pg.evaluate(() => localStorage.getItem('mode3_attr_copy_v1')), posts: vaultPosts(B).filter((b) => b.op !== 'get') };
        await pg.close(); return out;
      };
      // 준비 — 기기 1: 첫 로그인(zkONE) → 속성 저장 → zkTWO(그 속성의 C_u, 사본이 올라간다) → zkONE
      // 2026-12-11(스펙 attr-save-retires-credential): 로그인한 계정의 저장은 임시 사본과 함께 지금 자격증명을 등록부에서 내린다(op retire, copy retired) — 새 자격증명은 다음 로그인이 올린다.
      // 내린 뒤 다음 로그인 전의 저장은 내릴 것이 없어 지금처럼 임시 사본만(put, stored)이다
      const ppid1 = await login(F, rp, { first: true });
      { const sv = await saveOnly(F, '1992', 'KR'); assert.equal(sv.copy, 'retired'); assert.equal(sv.posts.length, 1); assert.deepEqual(Object.keys(sv.posts[0]).sort(), ['auid', 'ct', 'op', 'prev', 'sig', 'ts'], '저장 요청의 칸 — ID 토큰·속성 칸이 없다'); assert.equal(sv.posts[0].op, 'retire');
        assert.equal((await acct()).activeCf_u, null, '저장이 자격증명을 내리지 않았다'); }
      const ppid2 = await login(F, rp2);
      assert.equal(await login(F, rp), ppid1);
      const cf0 = (await acct()).activeCf_u;
      // 전제(2026-12-08 되살림): 지금 C_u 위의 세션이 둘(zkONE·zkTWO) — 아래의 "C_u 가 그대로" 단언이 앞 세션들이 산다는 뜻이 되게
      { const live0 = await liveOn(F, cf0); assert.ok(live0.length >= 2, j(live0)); }

      // 모두 지우기 → 서비스에서 바로 로그인: 로그인이 사본을 읽어 값·C_u 를 맞춘다(/user 를 열지 않아도)
      // 확인 창은 무엇이 돌아오고 무엇이 사라지는지 말한다. 로그인에 반영된 값만 있을 때는 속성을 잃는다고 하지 않는다
      { const d = await wipe(F); assert.ok(d.includes('계정 주소와 저장해 둔 속성은 돌아옵니다') && d.includes('세션과 기록'), d); assert.ok(!d.includes('되찾을 수 없습니다'), `로그인에 반영된 값만 있는데 잃는다고 물었다: ${d}`); }
      assert.equal(await login(F, rp2), ppid2, '모두 지운 뒤 다시 로그인한 PPID 가 다르다');
      assert.equal((await acct()).activeCf_u, cf0, '모두 지우고 다시 로그인했더니 C_u 가 바뀌었다');

      // ③ 같은 브라우저: 모두 지우기 → 패스키로 열면 값이 보인다 — Google 에 가지 않고(지갑 밖으로 가는 이동이 없다) 등록도 만들지 않는다
      await wipe(F);
      {
        const pg = await openWith(F, '저장해 둔 속성을 불러왔습니다', ['1992', 'KR']);
        assert.deepEqual(vaultPosts(F).map((b) => b.op), ['get']); assert.ok(!F.reqs.some((r) => r.nav && !r.url.startsWith(wallet.base)), 'Google 로 갔다');
        assert.deepEqual(Object.keys(vaultPosts(F)[0]).sort(), ['auid', 'link_sig', 'op', 'ts'], '읽기 요청의 칸 — ID 토큰이 없다');
        const rec = await record(pg); assert.equal(rec.version, 6); assert.ok(!('s_u' in rec) && !('blind_u' in rec), '기록에 비밀이 있다'); assert.deepEqual(rec.profile, { birthYear: '1992', country: 'KR' });
        const dump = await idbDump(pg); assert.equal(dump.registration ?? null, null, '여는 것이 등록을 만들었다');
        assert.equal(await pg.$('#attrRestoreBtn'), null, '되찾기 버튼이 남아 있다');
        await shot(pg, 'attr-open-loaded'); await pg.close();
      }
      // ④ 로그인: 같은 PPID·같은 C_u(교체 없음) — 앞 세션이 산다
      assert.equal(await login(F, rp2), ppid2, '불러온 뒤 로그인한 PPID 가 다르다');
      assert.equal((await acct()).activeCf_u, cf0, '불러온 뒤 로그인이 C_u 를 바꿨다(교체)');
      // 등록된 브라우저를 다시 열면: 서버에 더 새 저장값이 없으니 카드는 그대로이고 결과 문구도 없다
      { const pg = await openWith(F, null, ['1992', 'KR']); assert.equal((await text(pg, '#attrCardVerdict')).trim(), ''); await pg.close(); }

      // 기기 둘(같은 패스키, 빈 저장소): 기기 2 가 /user 에서 패스키를 연결하고 열면 값이 보이고, 로그인해도 기기 1 의 세션이 폐기되지 않는다
      await (await openWith(F2, '저장해 둔 속성을 불러왔습니다', ['1992', 'KR'], asF)).close();   // 같은 Google 계정 — 고르기 창이 곧바로
      assert.equal(await login(F2, rp2), ppid2, '기기 2 의 PPID 가 다르다'); assert.equal(F2.hits.create, 0, j(F2.hits));
      assert.equal((await acct()).activeCf_u, cf0, '기기 2 의 로그인이 C_u 를 바꿨다');

      // ②③④ 저장만 한 값은 기기를 넘는다: 기기 1 이 JP 로 저장만 한다 → 기기 2 의 /user 에 그 값이 "아직 반영되지 않은 값" 으로 보이고 → 기기 2 의 로그인이 반영한다(새 C_u)
      assert.equal((await saveOnly(F, '1992', 'JP')).copy, 'retired'); assert.equal((await acct()).activeCf_u, null, '저장이 자격증명을 내리지 않았다');
      { const pg = await openWith(F2, '저장해 둔 속성을 불러왔습니다', ['1992', 'JP']); await pg.close(); }
      assert.equal(await login(F2, rp2), ppid2);
      const cf1 = (await acct()).activeCf_u; assert.notEqual(cf1, cf0, '저장했던 속성이 다른 기기의 로그인에 반영되지 않았다');
      { const pg = await openUser(await F2.ctx.newPage()); assert.deepEqual((await idbDump(pg)).registration.profile, { birthYear: '1992', country: 'JP' }); await pg.close(); }
      // /user 를 열지 않은 기기의 로그인도 가장 최근에 저장한 값을 반영한다: 기기 2 가 KR 로 저장만 → 기기 1(등록·기록은 JP 저장 때의 것)이 바로 로그인 → KR
      assert.equal((await saveOnly(F2, '1992', 'KR')).copy, 'retired');
      assert.equal(await login(F, rp2), ppid2);
      const cf2 = (await acct()).activeCf_u; assert.notEqual(cf2, cf1, '다른 기기에서 저장한 속성이 이 기기의 로그인에 반영되지 않았다');
      { const pg = await openUser(await F.ctx.newPage()); assert.deepEqual((await idbDump(pg)).registration.profile, { birthYear: '1992', country: 'KR' }); assert.equal((await record(pg))?.profile?.country, 'KR', '로그인이 반영한 값으로 기록이 맞춰지지 않았다'); await pg.close(); }

      // 저장만 하고 지워도 돌아온다: JP 로 저장만 → 모두 지우기(서버에 있는 값이라 경고가 없다) → 패스키로 열면 "마지막으로 저장한" JP
      assert.equal((await saveOnly(F, '1992', 'JP')).copy, 'retired');
      assert.ok(!(await wipe(F)).includes('되찾을 수 없습니다'), '서버에 올라간 값인데 잃는다고 물었다');
      { const pg = await openWith(F, '저장해 둔 속성을 불러왔습니다', ['1992', 'JP']); await pg.close(); }
      assert.equal(await login(F, rp2), ppid2);
      const cf3 = (await acct()).activeCf_u; assert.notEqual(cf3, cf2, '되찾은 저장값이 로그인에 반영되지 않았다');
      // 로그인이 사본을 읽지 못하면 서버의 값을 덮지 않는다(검토 I-1) — 등록된 브라우저: 이 브라우저의 기록대로 로그인하되 그 발급에 사본을 싣지 않아, 다른 기기가 저장만 해 둔 값이 남는다
      // 2026-12-11: 기기 2 의 저장이 지금 자격증명(cf3)을 내렸다 — 그래서 이 로그인은 이 브라우저의 기록대로 새 자격증명을 받는다(그전에는 cf3 그대로였다)
      assert.equal((await saveOnly(F2, '1992', 'KR')).copy, 'retired'); assert.equal((await acct()).activeCf_u, null);
      await F.ctx.route(`**${VAULT}`, (r) => r.fulfill({ status: 500, contentType: 'application/json', body: '{"error":"x"}' }));
      F.reqs.length = 0;
      assert.equal(await login(F, rp2), ppid2); const cf3b = (await acct()).activeCf_u; assert.ok(cf3b && cf3b !== cf3, `사본을 못 읽은 로그인이 내려간 자격증명 대신 새 자격증명을 받지 않았다: ${cf3b}`);
      { const iss = F.reqs.filter((r) => r.method === 'POST' && r.url.endsWith('/cia/issue')).map((r) => JSON.parse(r.body)); assert.equal(iss.length, 1); assert.equal(iss[0].vault, undefined, '사본을 못 읽었는데 발급에 사본을 실었다(서버의 사본·임시 사본을 덮는다)'); }
      await F.ctx.unroute(`**${VAULT}`);
      { const pg = await openWith(F, '저장해 둔 속성을 불러왔습니다', ['1992', 'KR']); await pg.close(); }
      // 그 값(KR)으로 로그인해 반영한다 — 기기 2 의 등록(JP)은 이제 낡았다
      assert.equal(await login(F, rp2), ppid2);
      const cf4 = (await acct()).activeCf_u; assert.notEqual(cf4, cf3b);
      // 가장 최근에 저장한 값이 이긴다(검토 I-2): 기기 2 가 자기 등록과 같은 값(JP)을 다시 저장한다 — 서버의 지금 값(KR)과 다르므로 지우기가 아니라 올리기이고, 기기 2 의 로그인은
      // 등록부와 어긋나 사본(KR)으로 맞춘 뒤에도 방금 저장한 JP 를 반영한다
      { const sv = await saveOnly(F2, '1992', 'JP'); assert.equal(sv.copy, 'retired'); assert.deepEqual(sv.posts.map((b) => b.op), ['retire'], '낡은 등록과 같다고 임시 사본을 지웠다'); }
      assert.equal(await login(F2, rp2), ppid2);
      const cf5 = (await acct()).activeCf_u; assert.notEqual(cf5, cf4, '방금 저장한 값이 옛 로그인에 졌다');
      { const pg = await openUser(await F2.ctx.newPage()); assert.deepEqual((await idbDump(pg)).registration.profile, { birthYear: '1992', country: 'JP' }); assert.equal((await record(pg))?.profile?.country, 'JP', '방금 저장한 기록이 덮였다'); await pg.close(); }
      // 서버의 반영된 값과 같은 값을 저장하면 올리지 않는다 — 남은 임시 사본이 있으면 지우고(값을 바꿨다 되돌린 경우), 없으면 아무것도 보내지 않는다
      { const sv = await saveOnly(F, '1992', 'KR'); assert.equal(sv.copy, 'retired'); assert.deepEqual(sv.posts.map((b) => b.op), ['retire']); }
      // 내린 뒤(다음 로그인 전) 다시 다른 값을 저장하면 내릴 것이 없다 — 지금처럼 임시 사본만(put, stored). 상태 줄은 retired 와 같다
      { const sv = await saveOnly(F, '1993', 'KR'); assert.equal(sv.copy, 'stored'); assert.deepEqual(sv.posts.map((b) => b.op), ['put']); assert.equal(sv.verdict, '✓저장했습니다'); }
      // 2026-12-14(셀프 피드백 3 F7): 서버의 사본과 같은 값(마지막 로그인의 JP)이지만 그 자격증명은 앞 저장이 내렸다 — 표시는 applied 가 아니라 next, 상태 줄은 "로그인에 반영됐습니다" 가 아니다
      { const sv = await saveOnly(F, '1992', 'JP'); assert.equal(sv.copy, 'next'); assert.deepEqual(sv.posts.map((b) => b.op), ['clear']); }
      { const sv = await saveOnly(F, '1992', 'JP'); assert.equal(sv.copy, 'next'); assert.deepEqual(sv.posts, [], '지울 것이 없는데 요청을 보냈다'); }
      { const pg = await openUser(await F.ctx.newPage()); await waitText(pg, '#attrState', '마지막으로 로그인한 값과 같습니다 — 다음 로그인부터 씁니다.', 15_000); assert.ok(!(await text(pg, '#attrState')).includes('반영됐습니다')); await pg.close(); }
      // 올리지 못하면: 저장은 되지만 그렇다고 말하고, "모두 지우기" 확인 창이 그 값을 잃는다고 알린다
      await F.ctx.route(`**${VAULT}`, (r) => r.fulfill({ status: 500, contentType: 'application/json', body: '{"error":"x"}' }));
      { const sv = await saveOnly(F, '1993', 'KR'); assert.equal(sv.copy, 'failed'); assert.ok(sv.verdict.includes('올리지 못했습니다'), sv.verdict); }
      assert.ok((await wipe(F)).includes('되찾을 수 없습니다'), '잃는 값이 있는데 확인 창이 말하지 않았다');
      // 등록이 없는 브라우저는 사본을 읽지 못하면 로그인하지 않는다(검토 I-1) — 빈 속성의 새 C_u 가 다른 기기의 세션을 끊고 그 발급이 저장해 둔 속성을 지우기 때문이다
      { asF(); F.reqs.length = 0; const { rpPage } = await startLogin(F.ctx, rp2); await waitText(rpPage, '#verdict', '저장해 둔 속성을 읽지 못해 로그인하지 않았습니다', 120_000); await rpPage.close();
        assert.equal(F.reqs.filter((r) => r.url.endsWith('/cia/issue')).length, 0, '사본을 못 읽었는데 발급을 요청했다'); assert.equal((await acct()).activeCf_u, null, '사본을 못 읽은 새 브라우저가 자격증명을 올렸다(앞의 저장으로 내려가 있다)'); }
      // 사본을 읽지 못해도 /user 는 열린다 — 닿지 못했으면 그렇다고 말하고(조용히 빈 카드로 두지 않는다), 열리지 않는 사본도 사유로 보인다
      { const pg = await openWith(F, '서버에 저장해 둔 속성을 불러오지 못했습니다', ['', '']); await pg.close(); }
      await F.ctx.unroute(`**${VAULT}`);
      await F.ctx.route(`**${VAULT}`, (r) => r.fulfill({ status: 200, contentType: 'application/json', body: j({ ct: 'A'.repeat(120), slot: 0, at: new Date().toISOString(), draft: null }) }));
      { const pg = await openWith(F, '맡겨 둔 사본을 열지 못했습니다', ['', '']); await pg.close(); }
      await F.ctx.unroute(`**${VAULT}`);
      // 계정이 없는 패스키(다른 패스키의 새 브라우저)·사본이 없는 계정은 빈 카드로 열린다 — 정상이라 오류로 말하지 않는다
      { const pg = await openWith(G, null, ['', ''], asNew('google-user-G-new')); assert.equal((await text(pg, '#attrCardVerdict')).trim(), ''); assert.deepEqual(vaultPosts(G).map((b) => b.op), ['get']); await pg.close(); }
      await F.ctx.route(`**${VAULT}`, (r) => r.fulfill({ status: 200, contentType: 'application/json', body: '{"ct":null,"slot":0,"at":null,"draft":null}' }));
      { const pg = await openWith(F, null, ['', '']); assert.equal((await text(pg, '#attrCardVerdict')).trim(), ''); await pg.close(); }
      await F.ctx.unroute(`**${VAULT}`);
      // 진짜 서버로 다시 열면 마지막으로 로그인했을 때의 값(JP)이 돌아온다
      await (await openWith(F, '저장해 둔 속성을 불러왔습니다', ['1992', 'JP'])).close();
    } finally { await F.ctx.close(); await F2.ctx.close(); await G.ctx.close(); await cia.adminPost('/cia/account/delete', { uid: uidF }).catch(() => {}); }
  });
  // 2026-11-26(스펙 identity-multi-login): 한 신원(패스키의 salt)에 Google 계정 여럿 — /user "로그인 계정" 카드
  await t('/user "로그인 계정": 더하기(Google 두 번 — 지금 계정 → 패스키 한 번 → 더할 계정) → 더한 계정으로 로그인해도 같은 PPID, 떼면 목록에서 빠진다', async () => {
    const D = await newBrowserWith('d4'.repeat(32));
    try {
      const asD = () => { google.setNextSub('google-user-D'); google.setNextClaims({ email: 'dee@example.com', email_verified: true }); };
      const asD2 = () => { google.setNextSub('google-user-D2'); google.setNextClaims({ email: 'dee2@example.com', email_verified: true }); };
      const uidD = uidOf(google.provider, 'google-user-D'), uidD2 = uidOf(google.provider, 'google-user-D2');
      const ppidAt = (rpPage) => rpPage.evaluate(() => fetch('/api/rp/me').then((r) => r.json())).then((me) => String(me.seen.PPID));
      asD();
      let ppidD;
      { const { rpPage, popup } = await startLogin(D.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000); ppidD = await ppidAt(rpPage); await rpPage.close(); }
      const page = await openUser(await D.ctx.newPage());
      const toUser = () => page.waitForURL((u) => u.origin === new URL(wallet.base).origin && u.pathname === '/user' && !u.search.includes('authorize'), { timeout: 60_000 });
      const list = () => page.$$eval('#loginsList li', (l) => l.map((li) => ({ uid: li.dataset.uid, text: li.textContent.trim(), removable: Boolean(li.querySelector('button')) })));
      await page.waitForFunction(() => !document.getElementById('loginsCard').hidden && document.querySelectorAll('#loginsList li').length === 1, null, { timeout: 15_000 });
      { const l = await list(); assert.equal(l[0].uid, uidD); assert.ok(l[0].text.includes('dee@example.com') && l[0].text.includes('첫 계정') && !l[0].removable, j(l)); }
      // 더하기(2026-11-30 — 누른 뒤 더 누르는 것이 없다): 지금 계정(D)의 Google 확인 → 버튼·패스키 없이 이어서 → 더할 계정(D2) 고르기 → /user.
      // 방금 패스키로 연 화면이라 패스키를 다시 묻지 않는다(코어가 연 동안 든 salt 로, 떠나기 전에 서명한다).
      const pickD2 = () => google.setNextPick({ sub: 'google-user-D2', claims: { email: 'dee2@example.com', email_verified: true } });
      const g0 = D.hits.get, d0 = D.dialogs.length; asD(); pickD2(); D.reqs.length = 0;
      assert.ok((await text(page, '#loginsCard')).includes('더할 계정을 고릅니다'), '더하기의 순서 안내가 카드에 없다');
      await page.click('#loginsAddBtn');
      await toUser();   // 이 테스트는 그 뒤 아무것도 누르지 않는다 — 돌아온 화면이 버튼을 기다렸다면 여기까지 오지 못한다
      assert.equal(D.dialogs.length, d0, `더하는 동작인데 확인 창이 떴다: ${D.dialogs.at(-1)}`);
      await waitText(page, '#loginsVerdict', 'Google 계정을 더했습니다', 30_000);
      await page.$eval('#loginsCard', (e) => e.scrollIntoView()); await page.waitForFunction(() => document.body.dataset.wrapView === 'open', null, { timeout: 15_000 }); await shot(page, 'user_logins_added');
      await page.waitForFunction(() => document.querySelectorAll('#loginsList li').length === 2, null, { timeout: 15_000 });
      { const l = await list(); assert.deepEqual(l.map((x) => [x.uid, x.removable]), [[uidD, false], [uidD2, true]], j(l)); assert.ok(l[1].text.includes('dee2@example.com'), j(l)); }
      assert.equal(D.hits.get - g0, 0, `방금 패스키로 연 화면의 더하기가 패스키를 또 물었다: ${j(D.hits)}`);
      // Google 왕복 둘: ① 지금 계정 확인 — 고르기 화면을 요청하지 않는다(아는 계정을 login_hint 로) ② 더할 계정 고르기 — 여기만 select_account 다(2026-11-30)
      { const trips = D.reqs.filter((r) => r.nav && r.url.startsWith(google.authorizeUrl)).slice(-2).map((r) => new URL(r.url).searchParams);
        assert.equal(trips.length, 2, '더하기의 Google 왕복은 둘이다'); assert.equal(trips[0].get('prompt'), null); assert.ok(trips[0].get('login_hint'), '① 에 login_hint 가 없다');
        assert.equal(trips[1].get('prompt'), 'select_account'); assert.equal(trips[1].get('login_hint'), null); }
      assert.deepEqual(D.reqs.filter((r) => r.url.includes('/cia/wrapper/link')).length, 2, 'begin·finish 두 번');
      // 저장소에 토큰이 남지 않는다(Google 을 두 번 다녀오는 사이에도 요청 키만 둔다)
      { const st = await page.evaluate(() => JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage)])); assert.ok(!/eyJ[A-Za-z0-9_-]{10,}\./.test(st), '저장소에 토큰'); }
      { const a = (await accounts()).find((x) => String(x.uid) === uidD); assert.deepEqual(a.logins.map((x) => x.uid), [uidD2]); assert.ok(!(await accounts()).some((x) => String(x.uid) === uidD2), '더한 계정의 레코드가 생겼다'); }
      // 더한 계정으로 로그인: 같은 PPID, 패스키 한 번(C_u 는 그대로라 열려 있던 세션을 폐기하지 않는다)
      asD2(); const g1 = D.hits.get;
      { const { rpPage } = await startLogin(D.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000); assert.equal(await ppidAt(rpPage), ppidD, '다른 Google 계정인데 PPID 가 다르다'); await rpPage.close(); }
      assert.equal(D.hits.get - g1, 1, j(D.hits));
      // 같은 계정을 다시 더하려 하면(둘째 Google 에서 이미 있는 계정을 고름) 서버로 보내지 않고 말한다
      asD(); await page.bringToFront();
      google.setNextPick({ sub: 'google-user-D', claims: { email: 'dee@example.com', email_verified: true } }); await page.click('#loginsAddBtn'); await toUser();
      await waitText(page, '#loginsVerdict', '이미 연결된 계정입니다', 30_000);
      { const v = await text(page, '#loginsVerdict'); assert.ok(v.includes('이 브라우저가 아는 바로는'), `이 브라우저의 목록으로 멈춘 것을 말하지 않는다(D4): ${v}`); }
      await page.waitForFunction(() => document.body.dataset.wrapView === 'open', null, { timeout: 15_000 }); await shot(page, 'user_logins_exists');
      // 떼기: 더한 계정으로 확인해도 된다(이 신원의 아무 계정) → 확인 창 하나, 그 뒤에는 더 누르는 것도 패스키도 없다
      await page.waitForFunction(() => document.querySelectorAll('#loginsList li button').length === 1, null, { timeout: 15_000 });   // /user 로 돌아와 목록을 다시 그린 뒤
      asD2(); const g2 = D.hits.get;
      await page.$eval('#loginsList li:nth-child(2) button', (b) => b.click());
      await toUser();
      assert.ok(D.dialogs.at(-1)?.includes('dee2@example.com'), `확인 창: ${D.dialogs.at(-1)}`);
      await waitText(page, '#loginsVerdict', 'Google 계정을 뗐습니다', 30_000);
      await page.waitForFunction(() => document.querySelectorAll('#loginsList li').length === 1, null, { timeout: 15_000 });
      // Google 을 다녀오면 화면이 새로 실려 코어가 메모리에 들던 salt 는 없다 — 그때는 누른 자리에서 한 번 묻고(떠나기 전), 돌아와서는 묻지 않는다
      assert.equal(D.hits.get - g2, 1, `떼기는 누른 자리에서 패스키 한 번: ${j(D.hits)}`);
      assert.deepEqual((await accounts()).find((x) => String(x.uid) === uidD).logins, []);
      await page.close();
    } finally { await D.ctx.close(); await cia.adminPost('/cia/account/delete', { uid: uidOf(google.provider, 'google-user-D') }).catch(() => {}); }
  });
  // 2026-11-29(사용성 점검 H1): 이미 쓰던 Google 계정인데 새 브라우저에서 "패스키 만들고 로그인" 을 누르면 발급이 auid_pinned 로 거절된다. 그전에는 방금 만든 패스키가 연결된 채 남아
  // 다시 해도 같은 거절이 되풀이됐다 — 이제 그 연결을 끊고 같은 창에서 그 계정의 패스키를 다시 고른다(Google 을 다시 다녀오지 않는다)
  // 2026-12-19(사용자 지시 — 승인 창이 만들기·고르기를 묻지 않는다): 계정이 있는 Google 계정이라 승인 창이 곧바로 고르기 창을 연다. 사용자가 거기서 다른 패스키(다른 계정의 것 등)를 고르면
  // 같은 거절이 온다 — 이 사례의 인증기는 이 창의 첫 고르기에만 다른 패스키(스텁의 1번 secret)를 준다. 그전에는 "패스키 만들고 로그인" 으로 다른 패스키를 만들어 같은 자리에 왔다
  await t('새 브라우저에서 다른 패스키를 골라도 막히지 않는다: auid_pinned → 연결을 끊고 같은 창에서 "이미 있는 패스키로 로그인" 버튼 하나만 → 같은 PPID 로 로그인', async () => {
    const SECRET = '9d'.repeat(32), WRONG = '8e'.repeat(32), P1 = await newBrowserWith(SECRET), P2 = await newBrowserWith(SECRET, [WRONG]);
    try {
      const asP = () => { google.setNextSub('google-user-P'); google.setNextClaims({ email: 'pia@example.com', email_verified: true }); };
      const ppidAt = (rpPage) => rpPage.evaluate(() => fetch('/api/rp/me').then((r) => r.json())).then((me) => String(me.seen.PPID));
      asP(); let ppid1;
      { const { rpPage } = await startLogin(P1.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000); ppid1 = await ppidAt(rpPage); await rpPage.close(); }
      // 새 브라우저: 첫 고르기(allowCredentials 없음)에만 1번 secret 의 패스키를 준다 → 거절 → 같은 창에 다시 고르기(버튼 하나)
      await P2.ctx.addInitScript((wrongHex) => {
        const c = navigator.credentials, og = c.get.bind(c); let first = true;
        c.get = async (o) => {
          if (!first || o?.publicKey?.allowCredentials?.length) return og(o);
          first = false;
          const id = new Uint8Array(await crypto.subtle.digest('SHA-256', Uint8Array.from(wrongHex.match(/../g), (h) => parseInt(h, 16)))).slice(0, 16);
          return og({ ...o, publicKey: { ...o.publicKey, allowCredentials: [{ type: 'public-key', id }] } });
        };
      }, WRONG);
      asP();
      const { rpPage, popup, visited } = await startLogin(P2.ctx, rp);
      await popup.waitForFunction(() => (document.getElementById('authStatus')?.textContent ?? '').includes('다른 패스키와 쓰고 있습니다'), null, { timeout: 60_000 }); await shot(popup, 'popup_pinned_repick');
      assert.deepEqual(await popup.evaluate(() => ({ buttons: [...document.querySelectorAll('#authStatus button')].map((b) => [b.id, b.textContent]), old: Boolean(document.getElementById('authWrapExistingBtn')) })), { buttons: [['authWrapPasskeyBtn', '이미 있는 패스키로 로그인']], old: false });
      const googleTrips = visited.filter((u) => u.startsWith(google.authorizeUrl)).length;
      await popup.click('#authWrapPasskeyBtn');
      await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
      assert.equal(await ppidAt(rpPage), ppid1, '같은 패스키로 돌아왔는데 PPID 가 다르다');
      assert.equal(visited.filter((u) => u.startsWith(google.authorizeUrl)).length, googleTrips, '다시 고르는 데 Google 을 한 번 더 다녀왔다');
      assert.equal(P2.hits.create, 0, j(P2.hits)); await rpPage.close();
    } finally { await P1.ctx.close(); await P2.ctx.close(); await cia.adminPost('/cia/account/delete', { uid: uidOf(google.provider, 'google-user-P') }).catch(() => {}); }   // 뒤 사례는 계정이 A 하나뿐이라고 본다
  });
  await t('/user 의 "내 계정 폐기": 다른 Google 계정으로 돌아오면 서버로 보내지 않고, 같은 계정이면 폐기된다 — 패스키는 묻지 않고, 그 뒤 로그인은 폐기된 계정으로 거절된다', async () => {
    const C = await newBrowserWith('c3'.repeat(32));
    try {
      google.setNextSub('google-user-C'); google.setNextClaims({ email: 'cee@example.com', email_verified: true });
      { const { rpPage, popup } = await startLogin(C.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000); await rpPage.close(); }
      // 잠긴 화면(패스키를 잃었다고 치고 열지 않는다, 2026-11-29): 끊는 일은 Google 만 — "패스키로 열 수 없나요?" 에 "내 계정 폐기" 가 있고, 결과는 잠금 카드에 뜬다. 패스키는 묻지 않는다
      const g0 = C.hits.get;
      { const lp = await C.ctx.newPage(); await lp.goto(`${wallet.base}/user`); await lp.waitForFunction(() => document.body.dataset.wrapView === 'locked', null, { timeout: 15_000 });
        await lp.waitForSelector('#userLockLost:not([hidden])', { timeout: 15_000 }); await lp.click('#userLockLost summary');
        assert.deepEqual(await lp.evaluate(() => ['lockRevokeBtn', 'lockPkDisconnectBtn'].map((id) => document.getElementById(id).checkVisibility())), [true, false], '등록된 브라우저의 잠금 카드: 계정 폐기만'); await shot(lp, 'user_locked_lost');
        google.setNextSub('google-user-A'); google.setNextClaims({ email: 'jihoo@example.com', email_verified: true });
        C.reqs.length = 0;
        await lp.click('#lockRevokeBtn'); await lp.waitForURL((u) => u.origin === new URL(wallet.base).origin && u.pathname === '/user' && !u.search.includes('authorize'), { timeout: 60_000 });
        await waitText(lp, '#userLockVerdict', '폐기하지 못했습니다', 30_000);   // 다른 Google 계정으로 돌아왔다 — 잠긴 채로 그 자리에 결과가 뜬다
        assert.equal(await lp.evaluate(() => document.body.dataset.wrapView), 'locked'); assert.ok(!C.reqs.some((r) => r.url.includes('/cia/account/self_revoke')), '다른 계정의 토큰을 서버로 보냈다');
        assert.equal(C.hits.get - g0, 0, `잠금 카드의 계정 폐기가 패스키를 물었다: ${j(C.hits)}`); await lp.close(); }
      const page = await openUser(await C.ctx.newPage()); const g1 = C.hits.get;
      const toUser = () => page.waitForURL((u) => u.origin === new URL(wallet.base).origin && u.pathname === '/user' && !u.search.includes('authorize'), { timeout: 60_000 });
      assert.equal(await page.$eval('#accountRevokedCard', (e) => e.checkVisibility()), false, '폐기 전인데 폐기 안내가 보인다');
      // 다른 Google 계정으로 돌아오면: 서버로 보내지 않는다(그 계정을 폐기하지 않는다)
      google.setNextSub('google-user-A'); google.setNextClaims({ email: 'jihoo@example.com', email_verified: true });
      C.reqs.length = 0;
      await page.click('#wrapRevokeAccountBtn'); await toUser();
      await waitText(page, '#storageVerdict', '폐기하지 못했습니다', 30_000);
      assert.ok(!C.reqs.some((r) => r.url.includes('/cia/account/self_revoke')), '다른 계정의 토큰을 서버로 보냈다');
      // 2026-12-22(사용자 결정 D4): 이 브라우저의 로그인 계정 목록으로 멈췄다 — 그렇게 말하고, "새로 고치세요"(목록을 고치지 못한다)가 아니라 목록을 맞추는 길을 말한다
      { const v = await text(page, '#storageVerdict'); assert.ok(v.includes('이 브라우저가 아는 바로는') && v.includes('"zkIdP 로 로그인"') && !v.includes('새로 고치'), `D4: ${v}`); }
      assert.ok(C.dialogs.at(-1)?.includes('되돌릴 수 없습니다'), `확인 창: ${C.dialogs.at(-1)}`);
      // 같은 계정이면 폐기된다
      google.setNextSub('google-user-C'); google.setNextClaims({ email: 'cee@example.com', email_verified: true });
      await page.click('#wrapRevokeAccountBtn'); await toUser();
      await waitText(page, '#storageVerdict', '계정을 폐기했습니다', 30_000);
      await page.waitForFunction(() => document.body.dataset.wrapView === 'open', null, { timeout: 15_000 }); await shot(page, 'user_account_revoked_result');
      assert.equal(C.hits.get - g1, 0, `패스키를 물었다: ${j(C.hits)}`);
      // 폐기 뒤의 화면(2026-11-29): 맨 위에서 폐기됐다고 말한다 — 새로 고쳐도 그대로다. 해도 거절될 동작(속성 저장·Google 계정 더하기)은 2026-12-18 부터 잠그지 않고 누르면 까닭을 말한다
      await page.waitForFunction(() => document.getElementById('accountRevokedCard')?.checkVisibility() === true, null, { timeout: 15_000 });
      assert.deepEqual(await page.evaluate(() => ({ revoke: document.getElementById('wrapRevokeAccountBtn').checkVisibility(), save: document.getElementById('attrSaveBtn').disabled, add: document.getElementById('loginsAddBtn').disabled })), { revoke: true, save: false, add: false });   // 2026-12-20 판정 S7: "내 계정 폐기" 도 늘 보이고 누르면 까닭을 말한다(그전에는 숨었다)
      { const n0 = C.reqs.length, u0 = page.url();
        await page.evaluate(() => document.getElementById('attrSaveBtn').click()); await waitText(page, '#attrCardVerdict', '폐기된 계정입니다', 10_000);
        await page.evaluate(() => document.getElementById('loginsAddBtn').click()); await waitText(page, '#loginsVerdict', '폐기된 계정입니다', 10_000);
        // 2026-12-22(사용자 결정 D4): 이 브라우저의 기록만 보고 멈춘 것이라 그렇게 말하고, 기록을 맞추는 길("zkIdP 로 로그인")을 말한다
        for (const id of ['#attrCardVerdict', '#loginsVerdict']) { const v = await text(page, id); assert.ok(v.includes('이 브라우저가 아는 바로는') && v.includes('"zkIdP 로 로그인"'), `${id}: ${v}`); }
        await page.click('#wrapRevokeAccountBtn'); await waitText(page, '#storageVerdict', '이미 폐기된 계정입니다', 10_000);
        await page.waitForTimeout(500);
        assert.equal(page.url(), u0, '폐기된 계정인데 Google 로 떠났다');
        // 저장(사본 put·은퇴)·계정 더하기(Google 로 떠날 준비)를 보내지 않았다 — 2초 새로고침의 읽기(봉투·사본 get)는 세지 않는다
        const sent = C.reqs.slice(n0).filter((r) => r.method === 'POST' && (/\/cia\/wrapper\/(begin|link)/.test(r.url) || (/\/cia\/wrapper\/vault$/.test(r.url) && /"op":"(put|retire)"/.test(r.body))));
        assert.deepEqual(sent.map((r) => r.url), [], '폐기된 계정인데 저장·더하기 요청을 보냈다');
        await shot(page, 'user_revoked_buttons'); }
      await page.reload(); await page.waitForFunction(() => document.getElementById('accountRevokedCard')?.checkVisibility() === true, null, { timeout: 15_000 }); await shot(page, 'user_revoked');
      assert.deepEqual(Object.keys((await idbDump(page)).sessions ?? {}), [], '이 브라우저의 세션이 남았다');
      await page.close();
      // 그 뒤 로그인은 폐기된 계정으로 거절된다
      google.setNextSub('google-user-C'); google.setNextClaims({ email: 'cee@example.com', email_verified: true });
      const { rpPage, popup } = await startLogin(C.ctx, rp);
      const deadline = Date.now() + 120_000; let seen = '';
      while (Date.now() < deadline) {
        const v = await text(rpPage, '#verdict').catch(() => '');
        seen = `${v} | ${popup.isClosed() ? '' : await visibleText(popup).catch(() => '')}`;
        if (/폐기된 계정/.test(seen)) break;
        assert.ok(!v.includes('로그인 성공'), '폐기된 계정이 로그인됐다');
        if (!popup.isClosed()) { const b = await popup.$('#authWrapPasskeyBtn:not([hidden])').catch(() => null); if (b) await b.click().catch(() => {}); }
        await new Promise((r) => setTimeout(r, 500));
      }
      assert.match(seen, /폐기된 계정/, seen.slice(0, 300));
      await popup.close().catch(() => {}); await rpPage.close();
    } finally {
      await C.ctx.close();
      // 뒤 사례(관리자 폐기·삭제)는 Google 계정이 A 하나뿐이라고 본다 — 이 사례의 계정 C 는 관리자 삭제로 정리한다
      await cia.adminPost('/cia/account/delete', { uid: uidOf(google.provider, 'google-user-C') }).catch(() => {});
    }
  });
  await t('관리자 폐기 → "zk 로그인" 은 폐기된 계정으로 거절된다 — 관리자 삭제 뒤 같은 브라우저(같은 패스키)·같은 Google 계정으로 다시 하면 성공하고 PPID 가 같다', async () => {
    assert.equal((await cia.adminPost('/cia/revoke', { uid: UID_A, scope: 'account' })).status, 200);
    google.setNextSub('google-user-A'); google.setNextClaims({ email: 'jihoo@example.com', email_verified: true });
    const first = await startLogin(A.ctx, rp);
    const deadline = Date.now() + 120_000; let seen = '';
    while (Date.now() < deadline) {
      const v = await text(first.rpPage, '#verdict').catch(() => '');
      const p = first.popup.isClosed() ? '' : await visibleText(first.popup).catch(() => '');
      seen = `${v} | ${p}`;
      if (/폐기된 계정/.test(seen)) break;
      assert.ok(!v.includes('로그인 성공'), '폐기된 계정이 로그인됐다');
      if (!p) { const b = await first.popup.$('#authWrapPasskeyBtn').catch(() => null); if (b) await b.click().catch(() => {}); }
      await new Promise((r) => setTimeout(r, 500));
    }
    assert.match(seen, /폐기된 계정/, seen.slice(0, 300));
    assert.match(seen, /관리자가 이 계정을 삭제/, '래퍼 문구(ko_wr)가 보여야 한다: ' + seen.slice(0, 300));
    await first.popup.close().catch(() => {}); await first.rpPage.close();
    assert.equal((await cia.adminPost('/cia/account/delete', { uid: UID_A })).status, 200);
    assert.equal((await accounts()).length, 0);
    google.setNextSub('google-user-A'); google.setNextClaims({ email: 'jihoo@example.com', email_verified: true });
    const again = await startLogin(A.ctx, rp);
    await waitText(again.rpPage, '#verdict', '로그인 성공', 120_000);
    const acc = await accounts(); assert.equal(acc.length, 1, '지운 뒤 다시 하면 새 계정이 하나 생긴다'); assert.equal(String(acc[0].uid), UID_A);
    const ps = ppidOf(noteSessions(await idbDump(userPage)), info1.arid); assert.ok(ps.length >= 1 && ps.every((p) => p === ppid1), j(ps));
    await again.rpPage.close();
  });
  // 2026-11-25(스펙 user-attr-card): /attr.html 은 처음부터 입력 칸(salt 포함)이 없고 /user 로 안내한다 — 처음 여는 브라우저(모드를 모르는 때)에도. 숨긴 폼을 제출해도 계산하지 않는다
  await t('속성 도구(zkWrapper): 입력 칸이 처음부터 안 보이고 /user 로 안내한다 — 제출해도 기록이 생기지 않고 salt 칸을 비운다, 이미 있는 기록은 볼 수만 있다', async () => {
    const html = await (await fetch(`${wallet.base}/attr.html`)).text(); assert.ok(html.includes('data-attr-moved="1"'), '서버가 표시를 붙이지 않았다');
    const ctx = await browser.newContext();
    try {
      const p = await ctx.newPage(); await p.goto(`${wallet.base}/attr.html`, { waitUntil: 'commit' });
      await p.waitForSelector('#attrMovedLink', { state: 'visible', timeout: 15_000 }); assert.equal(await p.$eval('#attrMovedLink', (a) => a.getAttribute('href')), '/user');
      assert.equal(await p.$eval('#attrFormCard', (e) => e.checkVisibility()), false); await p.waitForLoadState('load');
      await p.evaluate((salt) => { document.getElementById('birthYear').value = '1990'; document.getElementById('country').value = 'KR'; document.getElementById('salt').value = salt; document.getElementById('attrForm').requestSubmit?.call(document.getElementById('attrForm')); document.getElementById('attrForm').dispatchEvent(new Event('submit', { cancelable: true })); }, SALT_A);
      await new Promise((res) => setTimeout(res, 1500)); assert.equal(await p.evaluate(() => localStorage.getItem('mode3_attr_tool_v1')), null); assert.equal(await p.$eval('#salt', (e) => e.value), '');
      assert.ok(!/zkWrapper|인증 창|salt 보기/.test(await visibleText(p)), (await visibleText(p)).slice(0, 300));
    } finally { await ctx.close(); }
    const q = await A.ctx.newPage(); await q.goto(`${wallet.base}/attr.html`); await q.waitForSelector('#commitBox:not([hidden])', { timeout: 15_000 });
    await shot(q, 'attr_tool');
    for (const id of ['attrFormCard', 'clearBtn', 'copyBtn']) assert.equal(await q.$eval(`#${id}`, (e) => e.checkVisibility()), false, id);
    await q.close();
  });
  // 2026-11-25(사용자 결정): 서비스의 "Google 로 로그인"(일반 OIDC)은 서비스가 보관하는 계정이다 — 키를 새로 맡지 않고 화면만 정리한다.
  // 주소 줄 대신 계정 번호와 "서비스가 보관" 을, 잔액은 보관 ETH 한 줄만, 그 아래 zkWrapper 로 로그인하면 내가 쥐는 계정을 받는다는 안내를 보인다.
  // 서비스를 Google 설정으로 다시 띄우므로 이 파일의 마지막 사례로 둔다.
  // 2026-11-26(피드백 "OIDC 없애라" · "PPID 계정으로 받을 때 서명 팝업이 잠깐 뜬다"): zkWrapper 서비스의 로그인 창에는 zk 로그인만 있다(Google·네이버·일반 OIDC 버튼,
  // 로그인 수단 연결 카드가 없다). 입금·구매·잔액은 승인 창을 열지 않고 zk 로그인의 쿠키 세션으로 /api/mode3/ledger 에 내며, 산 ETH 는 PPID 계정으로 간다.
  await t('서비스(zkWrapper): 로그인 창에는 zk 로그인만 — 입금·구매는 승인 창 없이, 산 ETH 는 PPID 계정에; 그림; 세션 띠가 없고 다시 로그인의 실패는 로그인 카드에', async () => {
    const page = await openRp(A.ctx, rp);
    const vis = (sel) => page.$eval(sel, (el) => el.checkVisibility());
    await page.waitForFunction(() => document.documentElement.dataset.rpWrapper === '1', null, { timeout: 15_000 });
    // 2026-12-10(스펙 zklogin-comparison-login §5): 선택 창에는 "zkIdP 로 로그인"·"zkLogin 방식으로 로그인"(2026-12-13 — 그전에는 "zkLogin 으로 로그인") 두 갈래만 — Google·네이버·일반 OIDC·아이디/비밀번호는 없다. 고르면 창이 닫히고 승인 창이 열린다
    await page.click('#loginBtn'); await page.waitForSelector('#loginModal:not([hidden])');
    for (const sel of ['#googleLoginBtn', '#naverLoginBtn', '#zkoidcLoginBtn', '#loginGsiSlot', '#directLoginBtn']) assert.equal(await vis(sel), false, `${sel} 가 보인다`);
    // 2026-12-13(스펙 zkl-style-login D7): 둘째 갈래는 "zkLogin 방식으로 로그인"(#zklBtn) — 무거운 zkLogin 증명 버튼(#zkloginBtn)은 설정이 없으면 숨는다(잠긴 채 남지 않는다)
    assert.equal(await vis('#idpLoginBtn'), true); assert.equal(await vis('#zklBtn'), true); assert.equal(await vis('#zkloginBtn'), false);
    const [zkPopup] = await Promise.all([A.ctx.waitForEvent('page'), page.click('#idpLoginBtn')]);
    assert.equal(await vis('#loginModal'), false, '고른 뒤에도 선택 창이 남았다');
    await waitText(page, '#verdict', '로그인 성공', 120_000);
    await zkPopup.close().catch(() => {});
    assert.equal(await vis('#account'), false, '로그인 수단 연결 카드("내 계정")가 보인다');
    const zme = await page.evaluate(() => fetch('/api/rp/me').then((r) => r.json())); assert.equal(zme.via, 'zkid', j(zme.via));
    const acct = await accountAddr(info1.factoryAddress, zme.seen.PPID), bal0 = await chainRead.getBalance(acct);
    // 입금·구매: 창이 열리지 않는다(승인 창 0개), 서명 요청 경로(/api/mode3/request)도 부르지 않는다
    const opened = [], asked = []; const onPage = (pg) => opened.push(pg.url()); A.ctx.on('page', onPage); page.on('request', (r) => asked.push(new URL(r.url()).pathname));
    const amt = (a) => text(page, `.balance-list li[data-asset="${a}"] .bal-amt`);
    try {
      await page.click('#depositBtn');
      await page.waitForFunction(() => document.querySelector('.balance-list li[data-asset="KRW"] .bal-amt').textContent !== '0', null, { timeout: 20_000 });
      await page.fill('#buyAmount', '0.01'); await page.click('#buyBtn');
      await waitText(page, '#ledgerVerdict', '0.01', 30_000);
      await shot(page, 'rp_buy_done');
      await page.waitForTimeout(500);
    } finally { A.ctx.off('page', onPage); }
    assert.deepEqual(opened, [], `창이 열렸다: ${j(opened)}`);
    assert.ok(asked.includes('/api/mode3/ledger') && !asked.includes('/api/mode3/request'), j(asked.filter((x) => x.startsWith('/api/'))));
    assert.notEqual(await amt('KRW'), '0');
    assert.equal((await chainRead.getBalance(acct)) - bal0, 10n ** 16n, '산 ETH 가 PPID 계정에 없다');
    const figVal = (p, id) => p.$eval(`#${id}`, (e) => e.querySelector('title')?.textContent ?? '');
    const openFigure = async () => { const [f] = await Promise.all([A.ctx.waitForEvent('page'), page.click('#flowFigureLink')]); await f.waitForFunction(() => (document.getElementById('recent')?.textContent ?? '').includes('이 서비스에 zkIdP 로'), null, { timeout: 15_000 }); return f; };
    // 쿠키가 없거나(다른 브라우저) JSON 이 아니거나(폼 전송) 출금 본문이면 받지 않는다
    { const r = await fetch(`${rp.base}/api/mode3/ledger`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ body: 'balance' }) }); assert.equal(r.status, 401); assert.equal((await r.json()).reason, 'no_session'); }
    assert.equal(await page.evaluate(() => fetch('/api/mode3/ledger', { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: JSON.stringify({ body: 'balance' }) }).then((r) => r.status)), 415);
    assert.equal(await page.evaluate(() => fetch('/api/mode3/ledger', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ body: `withdraw:0x${'11'.repeat(20)}:1:${Date.now()}` }) }).then((r) => r.status)), 400);
    {
      const f = await openFigure();
      await f.waitForFunction(() => (document.getElementById('zkPpid').textContent ?? '') !== '', null, { timeout: 15_000 });
      assert.equal(await figVal(f, 'zkAuidS'), String(zme.seen.auid_s)); assert.equal(await figVal(f, 'zkAridS'), String(zme.seen.arid_s)); assert.equal(await figVal(f, 'zkPpid'), String(zme.seen.PPID));
      assert.equal(await f.$$eval('#seqOidc, #recentOidc, #oidcSub', (l) => l.length), 0, '서비스에서 연 그림에 일반 OIDC 줄이 남았다'); assert.ok(!(await visibleText(f)).includes('OIDC'), 'OIDC 글자가 남았다');
      assert.ok((await text(f, '#kIdpWho')).includes('이 서비스는 모름')); assert.ok((await text(f, '#zkSaltNote')).includes('모름'));
      // 같은 서비스의 앞 로그인들과: auid_s 는 다르고 PPID 는 같다
      const prev = [...seenSessions.values()].filter((x) => String(x.arid) === String(info1.arid));
      assert.ok(prev.length >= 1 && prev.every((x) => String(x.auid_s) !== String(zme.seen.auid_s)), 'auid_s 가 앞 로그인과 같다'); assert.ok(prev.every((x) => String(x.PPID) === String(zme.seen.PPID)), 'PPID 가 앞 로그인과 다르다');
      // 시간·토큰 표가 없고, 어디에도 저장하지 않는다
      for (let k = 1; k <= 6; k++) { await f.click(`#seqZk .st[data-step="${k}"]`); assert.equal(await f.$$eval('#detailZk table', (l) => l.length), 0, `${k} 단계에 표`); }
      const st = await f.evaluate(async () => ({ dbs: (await indexedDB.databases()).map((d) => d.name), ls: JSON.stringify(Object.entries(localStorage)), ss: JSON.stringify(Object.entries(sessionStorage)) }));
      assert.ok(!st.dbs.includes('mode3-user'), j(st.dbs));
      await shot(f, 'flow_service_zk');
      // 로그아웃(서버 쿠키가 사라짐) 뒤 탭으로 돌아오면 값이 지워진다
      await f.route('**/api/rp/me', (r) => r.fulfill({ status: 401, contentType: 'application/json', body: '{"ok":false}' }));
      await f.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
      await f.waitForFunction(() => document.getElementById('zkPpid').textContent === '', null, { timeout: 10_000 });
      assert.ok(!(await f.content()).includes(String(zme.seen.PPID)), '401 뒤에도 PPID 가 남았다');
      await f.close();
    }
    // 2026-12-11(스펙 attr-save-retires-credential D11): 맨 위의 세션 띠와 "세션 복구" 버튼(그 실패를 띠 안에 보이던 #sessionBarVerdict, 2026-11-25)이 없다.
    // 세션이 끝난 뒤의 화면은 로그아웃 상태라 다시 하는 로그인의 실패는 보이는 로그인 카드(#verdict)에 나온다.
    assert.deepEqual(await page.evaluate(() => [document.getElementById('sessionBar'), document.getElementById('sessionBarBtn'), typeof window.noteSessionReason, typeof window.checkZkidStale]), [null, null, 'undefined', 'undefined']);
    await page.click('#logoutBtn'); await page.waitForSelector('#loginBtn:not([hidden])');
    await page.route('**/api/mode3/challenge', (r) => r.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ ok: false, reason: 'registration_pending' }) }));
    await clickLogin(page);
    await waitText(page, '#verdict', '로그인 실패', 20_000);
    await shot(page, 'rp_relogin_failed');
    assert.equal(await vis('#verdict'), true, '로그인 카드의 실패 사유가 보이지 않는다');
    await page.unroute('**/api/mode3/challenge');
    await page.close();
  });
  // 2026-11-25(사용자 요청): /user 잠금 화면 — 이 브라우저에 패스키가 없으면 서비스에 로그인하라고 하지 않고 여기서 연결한다. 등록이 없어도 패스키로 열린다.
  // 2026-12-21(사용자 결정 ①): 만들지 고를지 묻지 않는다 — 버튼 하나가 Google 로 계정을 확인하고 zkIdP 에 계정이 있는지 물어 정한다(T1 보완: 계정이 없으면 곧바로 만든다 — 승인 창과 같다).
  // 계정 유무의 답은 이 탭에 남아 — 취소한 뒤(새로 고쳐도) 다시 누를 때 Google 을 또 다녀오지 않는다. Google 을 거치는 것은 연결이 없는 이 한 번뿐이다
  await t('/user 잠금: 패스키 없음 → 안내·버튼 하나 → Google → 곧바로 만드는 창; 그 창을 닫으면 사유가 잠금 카드에(버튼 "패스키 만들기") → 새로 고쳐 다시 누르면 Google 없이 만들어 열린다(등록 없음) → 그 패스키로 서비스 첫 로그인', async () => {
    const before = (await accounts()).length; let rpPage2 = null;
    const B = await newBrowserWith('d4'.repeat(32));
    // 돌아온 페이지가 곧바로 만든다 — 첫 만들기만 취소로(이 탭의 sessionStorage 로 센다 — Google 을 다녀와도 이어진다)
    await B.ctx.addInitScript(() => { const c = navigator.credentials; if (!c || c.__denyC) return; const oc = c.create.bind(c); c.__denyC = true; c.create = async (o) => { let n = 1; try { n = Number(sessionStorage.getItem('__denyCreates') ?? '1'); } catch { /* */ } if (n > 0) { try { sessionStorage.setItem('__denyCreates', String(n - 1)); } catch { /* */ } throw new DOMException('cancelled', 'NotAllowedError'); } return oc(o); }; });
    const asLock = () => { google.setNextSub('google-user-lock'); google.setNextClaims({ email: 'lock@example.com', email_verified: true }); };
    const trips = () => B.reqs.filter((r) => r.url.startsWith(google.authorizeUrl)).length;
    try {
      const page = await B.ctx.newPage(); await page.goto(`${wallet.base}/user`);
      const vis = (sel) => page.$eval(sel, (el) => el.checkVisibility());
      await page.waitForSelector('#userNoPk', { state: 'visible', timeout: 15_000 }); await shot(page, 'user_lock_nopk');
      const shown = await page.evaluate(() => [...document.querySelectorAll('#mainView > section')].filter((e) => e.checkVisibility()).map((e) => e.id)); assert.deepEqual(shown, ['userLockCard']);
      assert.equal(await vis('#userUnlockBtn'), false, '패스키가 없는데 "패스키로 열기" 가 보인다');
      assert.deepEqual(await page.evaluate(() => [...document.querySelectorAll('#userLockCard button')].filter((b) => b.checkVisibility()).map((b) => b.id)), ['lockPkBtn'], '만들기·고르기 버튼 쌍이 있다');
      const card = await page.$eval('#userLockCard', (e) => e.innerText);
      assert.ok(card.includes('Google 로 계정을 확인합니다') && card.includes('Google 로 확인하고 패스키 연결'), card); assert.ok(!/로그인한 서비스가 없습니다|서비스에서|이미 있는 패스키 쓰기/.test(card), `옛 문장이 남았다: ${card}`);
      asLock(); await page.click('#lockPkBtn');
      // 돌아오자마자 만드는 창이 뜬다(누를 것 없음) — 이 시험은 그 창을 닫는다: 사유가 잠금 카드에 보이고 다시 누를 수 있다(연결은 되지 않는다)
      await until(page, () => location.pathname === '/user' && document.getElementById('userLockVerdict')?.classList.contains('bad'), 60_000, '만들기 취소의 사유');
      await page.waitForSelector('#userNoPk', { state: 'visible', timeout: 15_000 });
      assert.equal(trips(), 1); assert.deepEqual(B.hits, { create: 0, get: 0 }, '취소한 만들기 말고 패스키를 물었다');
      await shot(page, 'user_lock_cancelled');
      assert.equal(await vis('#userLockVerdict'), true); assert.equal((await idbDump(page)).passkey, undefined); assert.equal(await vis('#lockPkBtn'), true);
      assert.equal((await text(page, '#lockPkBtn')).trim(), '패스키 만들기');
      assert.equal((await text(page, '#lockPkWho')).trim(), 'Google 이 확인한 계정: lock@example.com ·'); assert.equal(await vis('#lockPkOtherGoogle'), true);
      // 만들기 → 연결 → 그 패스키로 바로 열린다(2026-11-30 — "패스키로 열기" 를 다시 누르고 패스키를 또 확인하게 하지 않는다: 패스키 창 한 번). 새로 고쳐도 계정 유무의 답이 이 탭에 남아 Google 에 다시 가지 않는다
      await page.reload(); await page.waitForSelector('#userNoPk', { state: 'visible', timeout: 15_000 });
      await page.waitForFunction(() => document.getElementById('lockPkBtn')?.dataset.i18n === 'user_pk_new_btn', null, { timeout: 10_000 });
      const g0 = B.hits.get; await page.click('#lockPkBtn'); await page.waitForSelector('#sessionsCard', { state: 'visible', timeout: 15_000 });
      assert.equal(B.hits.create, 1, j(B.hits)); assert.equal(B.hits.get - g0, 0, `만든 패스키를 열 때 또 물었다: ${j(B.hits)}`);
      assert.equal(await page.evaluate(() => document.body.dataset.wrapView), 'open');
      assert.equal((await idbDump(page)).registration, undefined, '등록 없이 열렸다');
      await new Promise((res) => setTimeout(res, 2500)); assert.equal(await vis('#pkRecoverCard'), false, '래퍼에 없는 "계정 복구(zkIdP 인증 창)" 카드가 보인다'); assert.equal(await vis('#pkSetupCard'), false, '만들기·고르기 두 버튼의 패스키 설정 카드가 보인다'); assert.deepEqual(bannedIn(await visibleText(page)).filter((x) => !x.startsWith('비밀번호')), []); assert.equal((await accounts()).length, before, '서버 계정이 생겼다');
      assert.equal(trips(), 1, 'Google 에 두 번 갔다');
      // 등록 전에도 속성을 저장할 수 있다 — 첫 로그인이 그 속성으로 등록한다
      const g1 = B.hits.get; await page.fill('#wa_birthYear', '1985'); await page.selectOption('#wa_country', 'JP'); await page.click('#attrSaveBtn'); await waitText(page, '#attrCardVerdict', '저장했습니다', 20_000);
      // ⑦(2026-12-11): 등록 없는 브라우저(서버에 계정도 없다)의 저장은 지금 문장 그대로 — "저장했습니다" 한 마디, 상태 줄은 다음(첫) 로그인이 반영한다고 말한다
      assert.equal(await text(page, '#attrCardVerdict'), '✓저장했습니다'); assert.equal(await page.evaluate(() => localStorage.getItem('mode3_attr_copy_v1')), 'unknown');
      await waitText(page, '#attrState', '저장됨 — 다음 로그인부터 새 속성으로', 10_000); assert.equal(B.hits.get - g1, 0, `방금 패스키로 연 화면의 저장이 패스키를 또 물었다: ${j(B.hits)}`);
      assert.ok(!(await text(page, '#attrCardVerdict')).includes('세션은 끝납니다'), '등록 전인데 세션이 끝난다고 말한다');
      await page.click('#userLockBtn'); await page.waitForSelector('#userUnlockBtn', { state: 'visible', timeout: 5_000 }); assert.equal(await vis('#userNoPk'), false);
      await page.close();
      // 그 패스키로 서비스 첫 로그인 — 패스키를 새로 만들지 않는다
      asLock();
      const { rpPage } = await startLogin(B.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000); assert.equal(B.hits.create, 1, '로그인 때 패스키를 또 만들었다');
      assert.equal((await accounts()).length, before + 1); assert.deepEqual((await idbDump(rpPage2 = await openUser(await B.ctx.newPage()))).registration.profile, { birthYear: '1985', country: 'JP' }, '첫 로그인이 저장한 속성으로 등록되지 않았다');
      // "모두 지우기" 는 속성 기록도 지운다(남으면 다른 패스키에서 로그인이 막힌다)
      await rpPage2.click('#wipeBtn'); await waitText(rpPage2, '#storageVerdict', '속성 기록', 15_000); assert.equal(await rpPage2.evaluate(() => localStorage.getItem('mode3_attr_tool_v1')), null); await rpPage2.close();
      await rpPage.close();
    } finally { await B.ctx.close(); await cia.adminPost('/cia/account/delete', { uid: uidOf(google.provider, 'google-user-lock') }).catch(() => {}); }
  });
  // 2026-11-25(사용자 지적): /user 에서 서비스가 "[object HTMLElement]" 로 보였다 — 세션이 사라진 옛 거래에는 이름·오리진이 없다. 같은 arid 의 이름을 찾고, 없으면 arid 앞부분을 글자로
  await t('/user: 이름·오리진이 없는 기록도 서비스가 글자로 보인다 — 같은 arid 의 이름을 찾고 없으면 arid 앞 8자, "[object" 가 없다', async () => {
    const C = await newBrowserWith('e5'.repeat(32));
    try {
      const page = await C.ctx.newPage(); await page.goto(`${wallet.base}/user`); await lockConnect(page, asNew('google-user-names'));
      const X = '8674111122223333', Y = '5555666677778888', H = (n) => '0x' + String(n).repeat(64);
      await page.evaluate(async ({ X, Y, h1, h2 }) => {
        const db = await new Promise((ok, no) => { const q = indexedDB.open('mode3-user'); q.onsuccess = () => ok(q.result); q.onerror = () => no(q.error); });
        const tx = db.transaction('kv', 'readwrite'), kv = tx.objectStore('kv'), at = new Date().toISOString(), pub = Array(29).fill('0');
        kv.put([{ txHash: h1, r_s: '1', arid: X, at, ok: true }, { txHash: h2, r_s: '2', arid: Y, at, ok: true }], 'txs');
        kv.put([{ id: 'a-1', at: Date.now(), kind: 'pi_cred', ms: 1, purpose: 'login', arid: X, serviceName: 'zkONE', r_s: '1', proof: {}, publicSignals: pub }, { id: 'a-2', at: Date.now(), kind: 'pi_cred', ms: 1, purpose: 'tx', arid: X, r_s: '1', proof: {}, publicSignals: pub }, { id: 'a-3', at: Date.now(), kind: 'pi_cred', ms: 1, purpose: 'tx', arid: Y, r_s: '2', proof: {}, publicSignals: pub }], 'proofs');
        await new Promise((ok, no) => { tx.oncomplete = ok; tx.onerror = () => no(tx.error); }); db.close();
      }, { X, Y, h1: H(1), h2: H(2) });
      await page.reload(); await page.waitForSelector('#sessionsCard', { state: 'visible', timeout: 15_000 });
      const col = (sel, i) => page.$$eval(`${sel} tbody tr`, (l, k) => l.map((tr) => [tr.cells[k].textContent, tr.cells[k].title]), i);
      await page.waitForFunction(() => document.querySelectorAll('#txsList tbody tr').length === 2 && [...document.querySelectorAll('#txsList tbody tr')].some((tr) => tr.cells[1].textContent.startsWith('zkONE')), null, { timeout: 15_000 });
      assert.deepEqual((await col('#txsList', 1)).sort(), [['55556666…', Y], ['zkONE', X]]);
      assert.deepEqual((await col('#proofsList', 3)).sort(), [['55556666…', Y], ['zkONE', X], ['zkONE', X]]);
      assert.ok(!(await page.evaluate(() => document.body.textContent)).includes('[object'), '"[object" 가 보인다');
    } finally { await C.ctx.close(); }
  });
  // 2026-11-25(사용자 지적): 데모를 초기화한 뒤 zkONE 을 열면 "세션 복구" 배너가 떴다 — 초기화(서비스가 다시 등록돼 arid 가 바뀜)와 진짜 만료를 구분한다
  // 2026-12-11(스펙 attr-save-retires-credential D11): 서비스가 모르는 저장된 세션은 까닭(초기화·만료·재시작)과 관계없이 띠·알림 없이 로그아웃된 화면으로 연다(그전에는 arid 가 같으면 "세션 복구" 띠)
  // 2026-12-20(요구 반영 점검 3차 판정 S10 — "로그아웃 버튼 누르기 전에는 항상 로그인 상태"): 서비스 번호(arid)가 바뀐 저장값(초기화)만 지우고 로그아웃 상태로 연다 —
  // 같은 arid·arid 가 없는 옛 기록·아직 등록되지 않은 서비스는 로그인된 화면으로 연다(누르는 동작이 no_rp_session 사유를 말한다). 띠·알림은 어느 쪽에도 없다
  await t('초기화 전 세션이 남은 브라우저: 서비스가 모르는 저장된 세션은 arid 가 바뀌었을 때(초기화)만 띠·알림 없이 옛 기록을 지우고 로그아웃 상태로 연다, 그 밖은 로그인된 화면 — 열어 둔 탭은 초기화 때만 말없이 로그아웃한다', async () => {
    const SK = 'mode3.rp.session', open = async (saved, { arid = undefined } = {}) => {
      const ctx = await browser.newContext(), p = await ctx.newPage();
      if (arid !== undefined) await p.route('**/api/mode3/rp_info', async (x) => { const y = await x.fetch(); await x.fulfill({ response: y, json: { ...(await y.json()), arid } }); });
      await ctx.addInitScript(([k, v]) => { if (!sessionStorage.getItem('seeded')) { sessionStorage.setItem('seeded', '1'); localStorage.setItem(k, v); localStorage.setItem('mode3.walletKind', 'zkwrapper'); } }, [SK, JSON.stringify({ r_s: '1234567890123', allowAgent: '0', PPID: '1', account: null, kind: 'zkwrapper', ...saved })]);
      await p.goto(`${rp.base}/`);
      await p.waitForFunction((k) => localStorage.getItem(k) === null || document.getElementById('logoutBtn')?.offsetParent !== null, SK, { timeout: 15_000 }); await p.waitForTimeout(1500);
      const st = await p.evaluate((k) => ({ bar: document.getElementById('sessionBar') !== null, verdict: document.getElementById('verdict').textContent.trim(), login: document.getElementById('loginBtn').checkVisibility(), kept: localStorage.getItem(k) !== null }), SK); await ctx.close(); return st;
    };
    const old = await open({ arid: '999' }); assert.deepEqual(old, { bar: false, verdict: '', login: true, kept: false }, `초기화: ${j(old)}`);
    for (const [what, saved] of [['같은 arid(초기화 아님)', { arid: String(info1.arid) }], ['arid 가 없는 옛 기록', {}]]) { const st = await open(saved); assert.deepEqual(st, { bar: false, verdict: '', login: false, kept: true }, `${what}: ${j(st)}`); }
    { const st = await open({ arid: String(info1.arid) }, { arid: null }); assert.deepEqual(st, { bar: false, verdict: '', login: false, kept: true }, `아직 등록되지 않은 서비스(승인 전 초기화 직후): ${j(st)}`); }
    // 로그인하면 arid 를 함께 적고, 그 탭을 열어 둔 채 초기화되면(세션 목록이 비고 arid 가 바뀜) 배너 없이 로그아웃 상태로 돌아간다
    const B = await newBrowserWith('f6'.repeat(32));
    try {
      google.setNextSub('google-user-reset'); google.setNextClaims({ email: 'reset@example.com', email_verified: true });
      const { rpPage, popup } = await startLogin(B.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
      assert.equal(await rpPage.evaluate((k) => JSON.parse(localStorage.getItem(k)).arid, SK), String(info1.arid));
      // 2026-12-10(검토): 서비스 목록에서 먼저 빠지고(초기화가 아님 — arid 그대로) 그 뒤에 초기화돼도 말없이 로그아웃한다 — 빠졌을 때는 알리지 않고 그대로 둔다(스펙 §15.5)
      await rpPage.route('**/api/mode3/sessions', (x) => x.fulfill({ status: 200, contentType: 'application/json', body: '{"sessions":[]}' }));
      await rpPage.waitForTimeout(3000);
      assert.equal(await rpPage.evaluate(() => document.getElementById('sessionBar')), null, '세션 띠가 있다'); assert.equal(await rpPage.$eval('#loginBtn', (e) => e.checkVisibility()), false, '목록에서 빠졌다고 로그아웃됐다');
      await rpPage.route('**/api/mode3/rp_info', async (x) => { const y = await x.fetch(); await x.fulfill({ response: y, json: { ...(await y.json()), arid: '424242' } }); });
      await rpPage.route('**/api/rp/me', (x) => x.fulfill({ status: 401, contentType: 'application/json', body: '{"ok":false,"reason":"no_rp_session"}' }));   // 초기화하면 쿠키 세션도 없다
      await rpPage.waitForFunction(() => document.getElementById('loginBtn').checkVisibility(), null, { timeout: 15_000 }); await rpPage.waitForTimeout(3000);
      assert.equal(await rpPage.evaluate(() => document.getElementById('verdict').textContent.trim()), '', '열어 둔 탭: 초기화인데 알림이 뜬다'); assert.equal(await rpPage.evaluate((k) => localStorage.getItem(k), SK), null); await rpPage.close();
    } finally { await B.ctx.close(); await cia.adminPost('/cia/account/delete', { uid: uidOf(google.provider, 'google-user-reset') }).catch(() => {}); }
  });
  // 2026-12-21(결정 ①): 계정이 있는 Google 계정이면 Google 확인 뒤 고르기 창이 곧바로 뜬다 — 누를 것이 없다
  await t('/user 잠금: 계정이 있는 Google 계정 → Google 확인 뒤 고르기 창이 곧바로 → 만들지 않고 연결돼 바로 열린다(패스키 한 번)', async () => {
    const C = await newBrowserWith(SECRET_A);
    try {
      const page = await C.ctx.newPage(); await page.goto(`${wallet.base}/user`); await page.waitForSelector('#userNoPk', { state: 'visible', timeout: 15_000 });
      // 고른 패스키로 바로 열린다 — 패스키 창 한 번(2026-11-30)
      const g0 = C.hits.get; asA(); await page.click('#lockPkBtn'); await until(page, () => document.getElementById('sessionsCard')?.checkVisibility() === true, 60_000, '열림');
      assert.equal(C.hits.create, 0, j(C.hits)); assert.equal(C.hits.get - g0, 1, `고른 패스키를 열 때 또 물었다: ${j(C.hits)}`);
    } finally { await C.ctx.close(); }
  });
  // 2026-12-02(사용자 요청): Google 에 로그인돼 있지 않은 브라우저 — 인가 요청에 Google 의 로그인 화면이 먼저 뜬다(대역 setSignedIn(false): 이메일 칸·다음·취소).
  // 계정 고르기 화면을 요청하지 않게 된 뒤로 "화면 없이 지나간다" 만 확인해 왔다 — 화면이 뜨는 경우의 걸음·안내·취소·창 닫기를 본다.
  await t('Google 에 로그인돼 있지 않을 때: 승인 창에 Google 로그인 화면이 뜨고 서비스는 진행 중으로 기다린다 — 로그인하면 패스키 한 번, 다시 로그인할 때는 이메일이 채워져 있다; 창을 닫거나 취소하면 서비스가 까닭을 말하고 다시 누를 수 있다; /user 의 세션 끝내기는 Google 에 가지 않는다(Google 에 로그인돼 있지 않아도 패스키 한 번으로 끝난다)', async () => {
    const S = await newBrowserWith('c9'.repeat(32)), uidS = uidOf(google.provider, 'google-user-S');
    google.setSignedIn(false); google.loginPages.length = 0;
    google.setNextSub('google-user-S'); google.setNextClaims({ email: 'sol@example.com', email_verified: true });
    try {
      // ① 새 브라우저의 첫 로그인: 아는 계정이 없으니 이메일 칸은 비어 있다. Google 로그인 전에는 패스키를 묻지 않는다
      let { rpPage, popup } = await startLogin(S.ctx, rp);
      await popup.waitForSelector('#stubNext', { timeout: 30_000 });
      assert.equal(await popup.inputValue('#stubEmail'), ''); assert.deepEqual(google.loginPages.at(-1), { loginHint: null, prompt: null });
      assert.ok((await text(rpPage, '#verdict')).includes('승인 창에서 진행 중'), `서비스 화면의 진행 표시: ${await text(rpPage, '#verdict')}`);
      assert.equal(S.hits.create + S.hits.get, 0, `Google 로그인 전에 패스키를 물었다: ${j(S.hits)}`);
      await shot(popup, 'google_signin_first'); await shot(rpPage, 'rp_google_signin_pending');
      await popup.click('#stubNext');
      // 2026-12-19: 돌아온 창은 누를 것 없이 곧바로 패스키를 만든다(그전에는 "Google 이 확인한 계정" 줄과 만들기 버튼을 보였다 — 그 줄은 이제 패스키 창을 닫은 자리에만 있다)
      await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
      assert.ok((await accounts()).some((a) => a.id === 'sol@example.com'), 'Google 이 확인한 계정(sol)으로 가입되지 않았다');
      assert.deepEqual([S.hits.create, S.hits.get], [1, 0], j(S.hits));
      await rpPage.close();
      // ② 다시 로그인: Google 의 로그인 화면에 이 브라우저의 계정이 채워져 있다(login_hint) — 로그인하면 패스키 한 번
      ({ rpPage, popup } = await startLogin(S.ctx, rp));
      await popup.waitForSelector('#stubNext', { timeout: 30_000 });
      assert.equal(await popup.inputValue('#stubEmail'), 'sol@example.com'); assert.deepEqual(google.loginPages.at(-1), { loginHint: 'sol@example.com', prompt: null });
      await shot(popup, 'google_signin_hint');
      await popup.click('#stubNext');
      await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
      assert.deepEqual([S.hits.create, S.hits.get], [1, 1], j(S.hits));
      await rpPage.close();
      // ③ Google 로그인 화면에서 창을 닫으면: 서비스가 "창이 닫혔습니다" 로 말하고, 버튼은 다시 누를 수 있다
      ({ rpPage, popup } = await startLogin(S.ctx, rp));
      await popup.waitForSelector('#stubNext', { timeout: 30_000 }); await popup.close();
      await waitText(rpPage, '#verdict', '닫혔습니다', 15_000);
      assert.ok(!(await text(rpPage, '#verdict')).includes('로그인 성공')); assert.equal(await rpPage.$eval('#loginBtn', (b) => b.hidden || b.disabled || b.dataset.tourBusy === '1'), false, '다시 누를 수 없다');
      await shot(rpPage, 'rp_google_signin_closed');
      // ④ Google 로그인 화면에서 그만두면(access_denied): "Google 로그인을 마치지 않았습니다" — 설정 문제(그 밖의 오류)와 나눠 말한다
      { const [p2] = await Promise.all([S.ctx.waitForEvent('page'), clickLogin(rpPage)]);
        await p2.waitForSelector('#stubCancel', { timeout: 30_000 }); await p2.click('#stubCancel');
        await waitText(rpPage, '#verdict', 'Google 로그인을 마치지 않았습니다', 30_000); assert.ok(!(await text(rpPage, '#verdict')).includes('Google 콘솔'), '그만둔 사람에게 설정 안내를 보였다'); await shot(rpPage, 'rp_google_cancelled'); await p2.close().catch(() => {}); }
      assert.deepEqual([S.hits.create, S.hits.get], [1, 1], `닫기·취소에 패스키를 물었다: ${j(S.hits)}`);
      // ⑤ /user 의 세션 끝내기(2026-12-07 — Google 에 가지 않는다): Google 에 로그인돼 있지 않아도 Google 화면 없이 패스키 한 번으로 끝난다
      { const [p3] = await Promise.all([S.ctx.waitForEvent('page'), clickLogin(rpPage)]); await p3.waitForSelector('#stubNext', { timeout: 30_000 }); await p3.click('#stubNext'); await waitText(rpPage, '#verdict', '로그인 성공', 120_000); }
      await rpPage.close();
      const page = await openUser(await S.ctx.newPage()), g0 = S.hits.get, l0 = google.loginPages.length;
      await endSessionOnHome(page, info1.arid);
      await waitText(page, '#sessionVerdict', '세션을 끝냈습니다', 60_000);
      assert.equal(S.hits.get - g0, 1, `세션 키를 꺼내는 패스키는 한 번: ${j(S.hits)}`);
      assert.equal(google.loginPages.length, l0, 'Google 로그인 화면이 떴다'); assert.equal(new URL(page.url()).pathname, '/user');
      // 2026-12-10(스펙 §15.5): 끝낸 세션은 지갑에 "끝냄"(ended)으로 남는다 — 그 세션의 거래가 체인에서 거절될 때 사라진다
      assert.ok(Object.values((await idbDump(page)).sessions ?? {}).some((v) => String(v.arid) === String(info1.arid) && /^[0-9]+$/.test(String(v.ended?.atNonce ?? ''))), '끝낸 세션이 "끝냄" 으로 남지 않았다');
      await page.close();
    } finally { google.setSignedIn(true); await S.ctx.close(); await cia.adminPost('/cia/account/delete', { uid: uidS }).catch(() => {}); }
  });
  // 2026-12-02(사용자 요청 — "특이한 상황"): 평소 걸음에서 벗어난 입력·순서. 막히거나 뜻 모를 문장이 나오지 않는지 본다.
  const NOTE = (m) => console.log(`       · ${m}`);
  await t('특이한 상황(서비스): 팝업 차단 → 까닭을 말한다; 로그인 버튼 연타 → 승인 창 하나·계정 하나; 입금 없이 구매·이상한 금액 → 까닭; 구매 연타 → 한 번만; 이상한 주소 → 까닭; 잔액보다 큰 출금 → 실제로 내고 계정 안 송금 실패(거래 링크·잔액·로그인 그대로); 다른 탭에서 로그아웃한 뒤의 요청', async () => {
    const U = await newBrowserWith('a4'.repeat(32)), uidU = uidOf(google.provider, 'google-user-U'), n0 = (await accounts()).length;
    google.setNextSub('google-user-U'); google.setNextClaims({ email: 'uma@example.com', email_verified: true });
    try {
      const rpPage = await openRp(U.ctx, rp);
      // ① 팝업 차단
      await rpPage.evaluate(() => { window.__open = window.open; window.open = () => null; });
      await clickLogin(rpPage); await waitText(rpPage, '#verdict', '팝업', 15_000);
      assert.ok((await text(rpPage, '#verdict')).includes('허용'), await text(rpPage, '#verdict')); await shot(rpPage, 'odd_popup_blocked');
      await rpPage.evaluate(() => { window.open = window.__open; });
      // ② 로그인 버튼 연타: 승인 창은 하나만 열리고 로그인도 한 번
      // 2026-12-19: 돌아온 창은 누를 것 없이 곧바로 만들고 로그인해 닫힌다 — 그전에는 만들기 버튼을 기다린 동안 떠 있는 창 수를 셌다. 이제 이 사이에 열린 창의 수를 센다
      let opened = 0; const countPage = () => { opened++; }; U.ctx.on('page', countPage);
      // 2026-12-10: 시작 버튼은 선택 창의 "zkIdP 로 로그인" — 그것을 연타하고, 진행 중에 누른 "로그인" 은 선택 창을 다시 열지 않는다(승인 창을 앞으로)
      await rpPage.click('#loginBtn'); await rpPage.waitForSelector('#loginModal:not([hidden])');
      await Promise.all([U.ctx.waitForEvent('page'), rpPage.evaluate(() => { const b = document.getElementById('idpLoginBtn'); b.click(); b.click(); b.click(); document.getElementById('loginBtn').click(); })]);
      assert.equal(await rpPage.$eval('#loginModal', (m) => m.hidden), true, '진행 중에 누른 "로그인" 이 선택 창을 다시 열었다');
      await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
      U.ctx.off('page', countPage); assert.equal(opened, 1, `연타에 승인 창이 ${opened}개 열렸다`);
      assert.equal((await accounts()).length - n0, 1, '계정이 하나가 아니다'); assert.deepEqual([U.hits.create, U.hits.get], [1, 0], j(U.hits));
      // ③ 입금 없이 구매 / 이상한 금액
      const LV = () => text(rpPage, '#ledgerVerdict');
      await rpPage.fill('#buyAmount', '0.01'); await rpPage.click('#buyBtn'); await waitText(rpPage, '#ledgerVerdict', '모자랍니다', 20_000);
      for (const bad of ['abc', '0', '-1', '1e3', '0.0000000000000000001', ' ']) { await rpPage.fill('#buyAmount', bad); await rpPage.click('#buyBtn'); await waitText(rpPage, '#ledgerVerdict', '금액 형식이 틀렸습니다', 10_000).catch(async () => { throw new Error(`구매 수량 "${bad}": ${await LV()}`); }); }
      await shot(rpPage, 'odd_bad_amount');
      // ④ 구매 연타: 한 번만 산다
      const krw = () => rpPage.$eval('.balance-list li[data-asset="KRW"] .bal-amt', (e) => e.textContent.replace(/[^0-9]/g, ''));
      await rpPage.click('#depositBtn'); await rpPage.waitForFunction(() => document.querySelector('.balance-list li[data-asset="KRW"] .bal-amt').textContent !== '0', null, { timeout: 20_000 });
      const k0 = Number(await krw());
      await rpPage.fill('#buyAmount', '0.01'); await rpPage.evaluate(() => { const b = document.getElementById('buyBtn'); b.click(); b.click(); b.click(); });
      await waitText(rpPage, '#ledgerVerdict', '0.01', 30_000); await rpPage.waitForTimeout(1500);
      assert.equal(k0 - Number(await krw()), 42100, `구매 연타에 KRW 가 ${k0 - Number(await krw())} 줄었다`);
      // ⑤ 이상한 출금: 금액·주소 형식은 창을 열기 전에 까닭을 말한다
      const pagesNow = () => U.ctx.pages().length, p0 = pagesNow();
      for (const [to, val] of [[null, 'abc'], [null, '-1'], ['0x1234', '0.001'], ['안녕', '0.001'], ['0x000000000000000000000000000000000000dEa', '0.001']]) {
        if (to !== null) await rpPage.fill('#txTo', to); await rpPage.fill('#txValue', val); await rpPage.click('#txBtn');
        await rpPage.waitForFunction(() => document.getElementById('txVerdict').classList.contains('bad'), null, { timeout: 15_000 }).catch(async () => { throw new Error(`출금 to=${to} value=${val}: 까닭이 없다 — ${await text(rpPage, '#txVerdict')}`); });
        NOTE(`출금 to=${to ?? '(기본)'} value=${val} → ${(await text(rpPage, '#txVerdict')).replace(/\s+/g, ' ').slice(0, 110)}`);
        await rpPage.waitForTimeout(600);
      }
      assert.equal(pagesNow(), p0, '형식이 틀린 출금인데 승인 창이 열렸다'); await shot(rpPage, 'odd_bad_withdraw');
      // ⑥ 잔액(0.01 ETH)보다 큰 출금: 2026-12-18(사용자 지시 "출금을 초과해서 하면 rp에서 거절하는게 아니라 실제로 내고 거절당하는 걸로") — 승인 창·패스키를 지나 거래가 실제로 나가고
      // 블록에 실린다(계정은 안쪽 송금이 실패해도 되돌리지 않는다 — Executed(success=false)). 결과 칸은 "계정 안 송금이 실패했습니다"·잔액 그대로·거래 링크, 로그인 그대로.
      // (그전 12-02~12-17 에는 창을 열기 전에 "ETH 잔액이 모자랍니다" 로 막았다)
      { const acct = await rpPage.$eval('#accountAddr', (e) => e.title || e.textContent).catch(() => null);
        const eth0 = await rpPage.$eval('.balance-list li[data-asset="ETH"] .bal-amt', (e) => e.textContent.trim());
        await rpPage.fill('#txTo', '0x000000000000000000000000000000000000dEaD');
        const g = U.hits.get, pz = pagesNow();
        const rj = await withdrawRejected(rpPage, U.ctx, '계정 안 송금이 실패했습니다', '5');
        NOTE(`잔액보다 큰 출금 → ${rj.text.replace(/\s+/g, ' ').slice(0, 260)}`);
        assert.equal(U.hits.get - g, 1, `패스키를 한 번 묻지 않았다: ${j(U.hits)}`); assert.ok(pagesNow() >= pz, '승인 창');
        for (const want of ['전송 실패', '계정 안 송금이 실패했습니다', '거래는 블록에 실렸지만', '내 계정의 잔액은 그대로입니다']) assert.ok(rj.text.includes(want), `"${want}" 가 없다: ${rj.text}`);
        // 셀프 피드백 4차 O2: 탐색기에서는 이 거래가 성공으로 보인다는 것과 실패를 어디서 보는지 한 줄
        assert.ok(rj.text.includes('탐색기에서는 이 거래가 성공으로 보입니다') && rj.text.includes('Executed 이벤트의 success 가 false'), `탐색기 안내가 없다: ${rj.text}`);
        assert.equal(/예상치 못한|요청을 끝내지 못했습니다|오류/.test(rj.text), false, rj.text);
        assert.match(rj.link?.title ?? '', /^0x[0-9a-f]{64}$/, j(rj)); assert.equal(rj.link.href, `${EXPLORER}/tx/${rj.link.title}`);
        const rc = await chainRead.getTransactionReceipt(rj.link.title); assert.equal(rc?.status, 1, '거래가 블록에 실리지 않았다');
        assert.equal(rj.popupSaw, false, '승인 창이 "거래가 거절됐습니다" 라고 했다(되돌려진 거래가 아니다)');
        assertStillLoggedIn(rj, '잔액보다 큰 출금 뒤');
        await rpPage.waitForTimeout(1500); assert.equal(await rpPage.$eval('.balance-list li[data-asset="ETH"] .bal-amt', (e) => e.textContent.trim()), eth0, '잔액이 바뀌었다');
        NOTE(`계정 주소 ${acct ?? '-'} · 잔액 ${eth0} ETH 그대로`); }
      await shot(rpPage, 'odd_overdraw');
      // ⑦ 다른 탭에서 로그아웃한 뒤 이 탭에서 누르면: 까닭을 말한다(멈추지 않는다)
      const tab2 = await U.ctx.newPage(); await tab2.goto(`${rp.base}/`); await tab2.waitForSelector('#logoutBtn', { state: 'visible', timeout: 15_000 }); await tab2.click('#logoutBtn'); await tab2.waitForSelector('#loginBtn:not([hidden])'); await tab2.close();
      await rpPage.bringToFront(); await rpPage.click('#balanceBtn');
      // 2026-12-11(D11): 서비스가 그 세션을 잊었다(no_session) — 결과 칸(로그인 카드)에 "로그인되어 있지 않습니다", 화면은 로그아웃 상태
      // 2026-12-18(사용자 지시 — 로그아웃 버튼 전에는 로그인 유지): 이 탭은 스스로 로그아웃하지 않는다 — 잔액 칸에 "서비스가 이 로그인을 모릅니다" 와 할 일("로그아웃" → 다시 로그인)
      await rpPage.waitForFunction(() => document.getElementById('ledgerVerdict').classList.contains('bad'), null, { timeout: 20_000 });
      NOTE(`다른 탭 로그아웃 뒤 잔액 새로고침 → ${(await text(rpPage, '#ledgerVerdict')).replace(/\s+/g, ' ').slice(0, 160)}`);
      assert.ok((await text(rpPage, '#ledgerVerdict')).includes('서비스가 이 로그인을 모릅니다'), await text(rpPage, '#ledgerVerdict'));
      assert.equal(await rpPage.evaluate(() => document.getElementById('loginBtn').checkVisibility()), false, '이 탭이 스스로 로그아웃했다');
      await shot(rpPage, 'odd_logged_out_elsewhere'); await rpPage.close();
    } finally { await U.ctx.close(); await cia.adminPost('/cia/account/delete', { uid: uidU }).catch(() => {}); }
  });
  await t('특이한 상황(승인 창·/user): 첫 로그인 화면에서 창을 새로 고침 → 처음부터 다시 가고 계정은 하나만 생긴다; 로그인 도중 다른 곳에서 Google 왕복을 시작 → 먼저 것은 까닭을 말하고 다시 하면 된다; 뒤로 가기; 다른 탭에서 모두 지우기', async () => {
    const V = await newBrowserWith('b5'.repeat(32)), uidV = uidOf(google.provider, 'google-user-V'), n0 = (await accounts()).length;
    google.setNextSub('google-user-V'); google.setNextClaims({ email: 'vik@example.com', email_verified: true });
    try {
      // ① 첫 로그인의 패스키 창이 뜨기 전에 창을 새로 고침(2026-12-19 — 첫 로그인 화면이 없어졌다: 돌아온 창이 zkIdP 에 계정이 있는지 묻는 동안 새로 고친다)
      let hasCame = null; const hasSeen = new Promise((r) => { hasCame = r; });
      const holdHas = () => { hasCame(); };   // 답하지 않는다 — 새로 고침이 그 요청을 끊는다
      await V.ctx.route('**/cia/wrapper/has_account', holdHas);
      let { rpPage, popup } = await startLogin(V.ctx, rp);
      await hasSeen; await V.ctx.unroute('**/cia/wrapper/has_account', holdHas);
      assert.equal(V.hits.create + V.hits.get, 0, `새로 고치기 전에 패스키를 물었다: ${j(V.hits)}`);
      await popup.reload();
      // 새로 고친 창은 서비스에 다시 요청을 받아 처음부터(Google) 다시 가거나 "이어받지 못했습니다" 를 말한다 — 멈추거나 낯선 문장으로 끝나지 않는다
      const reloaded = await Promise.race([waitText(rpPage, '#verdict', '로그인 성공', 120_000).then(() => 'ok'), popup.waitForFunction(() => /이어받지 못했습니다/.test(document.body.innerText), null, { timeout: 120_000 }).then(() => 'lost')]);
      NOTE(`패스키 창이 뜨기 전에 새로 고침 → ${reloaded}`);
      if (reloaded === 'lost') { await shot(popup, 'odd_popup_reloaded'); assert.equal((await accounts()).length, n0, '새로 고침에 계정이 생겼다'); await popup.close(); await waitText(rpPage, '#verdict', '닫혔습니다', 15_000); await Promise.all([V.ctx.waitForEvent('page'), clickLogin(rpPage)]); await waitText(rpPage, '#verdict', '로그인 성공', 120_000); }
      assert.equal((await accounts()).length - n0, 1, '계정이 하나가 아니다');
      await rpPage.close();
      // ② 로그인 도중(승인 창이 Google 로그인 화면에 있다) /user 에서 다른 Google 왕복을 시작했다가 그만둔다 → 먼저 시작한 로그인은 그대로 된다
      // (2026-12-19 점검 B#3 — 판정 P7: 요청 키가 요청마다 제 칸이다. 그전에는 나중 시작이 한 칸을 덮어 먼저 것이 "이어받을 수 없습니다" 였다)
      google.setSignedIn(false);
      ({ rpPage, popup } = await startLogin(V.ctx, rp)); await popup.waitForSelector('#stubNext', { timeout: 30_000 });
      const page = await openUser(await V.ctx.newPage());
      await page.click('#loginsAddBtn'); await page.waitForSelector('#stubCancel', { timeout: 30_000 }); await page.click('#stubCancel');
      const home = () => page.waitForURL((u) => u.origin === new URL(wallet.base).origin && u.pathname === '/user' && !u.search.includes('authorize'), { timeout: 60_000 });
      await home(); await page.waitForFunction(() => document.body.dataset.wrapView === 'open', null, { timeout: 15_000 });
      await waitText(page, '#loginsVerdict', 'Google 로그인을 마치지 않았습니다', 15_000);
      await popup.bringToFront(); await popup.click('#stubNext');
      await rpPage.waitForFunction(() => { const v = document.getElementById('verdict'); return v.classList.contains('bad') || v.classList.contains('ok'); }, null, { timeout: 60_000 });
      NOTE(`다른 왕복이 끼어든 로그인 → ${(await text(rpPage, '#verdict')).replace(/\s+/g, ' ').slice(0, 200)}`);
      assert.ok((await text(rpPage, '#verdict')).includes('로그인 성공'), await text(rpPage, '#verdict'));
      await shot(rpPage, 'odd_key_replaced');
      google.setSignedIn(true);
      await rpPage.close();
      // /user 의 보내기: 칸의 모양이 틀리면 패스키를 묻기 전에 까닭을 말한다
      await page.bringToFront(); await page.waitForFunction(() => [...document.querySelectorAll('#txSession option')].some((o) => o.value), null, { timeout: 15_000 });
      { const g = V.hits.get, c = V.hits.create;
        await page.fill('#txTo', '0x12'); await page.click('#txBtn'); await waitText(page, '#txVerdict', '받는 주소 형식이 틀렸습니다', 10_000);
        await page.fill('#txTo', '0x000000000000000000000000000000000000dEaD'); await page.fill('#txData', '0xzz'); await page.click('#txBtn'); await waitText(page, '#txVerdict', '데이터 형식이 틀렸습니다', 10_000);
        await page.fill('#txData', '0x'); await page.fill('#txValue', 'abc'); await page.click('#txBtn'); await waitText(page, '#txVerdict', '금액 형식이 틀렸습니다', 10_000); await page.fill('#txValue', TX_AMT);
        assert.deepEqual([V.hits.get, V.hits.create], [g, c], `칸이 틀렸는데 패스키를 물었다: ${j(V.hits)}`); await shot(page, 'odd_user_bad_tx'); }
      // ③ /user 에서 뒤로 가기(방금 다녀온 Google 왕복으로 돌아간다): 다시 일을 하지 않고, 화면이 멈추지 않는다
      await page.bringToFront(); const sess0 = Object.keys((await idbDump(page)).sessions ?? {}).length, acc0 = j((await accounts()).find((x) => String(x.uid) === uidV)?.logins ?? null);
      await page.goBack().catch(() => {}); await page.waitForTimeout(2500);
      NOTE(`뒤로 가기 → ${page.url().replace(/[#?].*/, '').slice(0, 80)} | ${(await visibleText(page)).replace(/\s+/g, ' ').slice(0, 140)}`);
      await shot(page, 'odd_back');
      await page.goto(`${wallet.base}/user`); await page.waitForFunction(() => ['locked', 'open'].includes(document.body.dataset.wrapView), null, { timeout: 15_000 });
      assert.equal(j((await accounts()).find((x) => String(x.uid) === uidV)?.logins ?? null), acc0, '뒤로 가기에 로그인 계정이 바뀌었다');
      // ④ 다른 탭에서 "모두 지우기": 열려 있던 이 탭이 옛 내용을 계속 보이지 않는다(패스키 연결은 남으니 열린 채 — 빈 상태를 보인다)
      const tabB = await openUser(await V.ctx.newPage());
      const tabA = await openUser(page);
      await tabA.waitForFunction(() => document.querySelectorAll('#sessionActions button').length > 0, null, { timeout: 15_000 });
      await tabB.bringToFront(); await tabB.click('#wipeBtn');
      await tabB.waitForFunction(() => document.body.dataset.wrapView === 'locked', null, { timeout: 20_000 });
      await tabA.bringToFront();
      await tabA.waitForFunction(() => document.querySelectorAll('#sessionActions button').length === 0 && document.getElementById('loginsCard').hidden === true, null, { timeout: 20_000 });
      NOTE(`다른 탭에서 지운 뒤 이 탭 → wrapView=${await tabA.evaluate(() => document.body.dataset.wrapView)} | ${(await visibleText(tabA)).replace(/\s+/g, ' ').slice(40, 170)}`);
      await shot(tabA, 'odd_wiped_elsewhere');
      // ⑤ 다른 탭에서 패스키 연결까지 끊으면: 이 탭은 열어 둘 것이 없다 — 스스로 잠기고 "패스키 없음" 을 보인다
      await tabB.bringToFront(); await tabB.click('#userLockLost summary').catch(() => {}); await tabB.click('#lockPkDisconnectBtn');
      await tabB.waitForSelector('#userNoPk', { state: 'visible', timeout: 15_000 });
      await tabA.bringToFront();
      await tabA.waitForFunction(() => document.body.dataset.wrapView === 'locked', null, { timeout: 20_000 });
      await tabA.waitForSelector('#userNoPk', { state: 'visible', timeout: 10_000 }); await shot(tabA, 'odd_disconnected_elsewhere');
      assert.equal(sess0 >= 0, true); await tabA.close(); await tabB.close();
    } finally { google.setSignedIn(true); await V.ctx.close(); await cia.adminPost('/cia/account/delete', { uid: uidV }).catch(() => {}); }
  });
  // 2026-12-02(둘째 묶음): 조건에 맞지 않는 속성 · 패스키 취소 · 네트워크 끊김/지연 · 이메일이 없거나 긴 Google 계정 · 저장소 차단 · 엔터 키 · 연타 · 이미 계정이 있는 Google 계정 더하기
  const cancelOnce = (ctx) => ctx.addInitScript(() => { const g = navigator.credentials.get.bind(navigator.credentials); navigator.credentials.get = (o) => { let c = null; try { c = localStorage.getItem('__cancelOnce'); if (c) localStorage.removeItem('__cancelOnce'); } catch { c = null; } return c ? Promise.reject(new DOMException('취소(테스트)', 'NotAllowedError')) : g(o); }; });
  const settle = (pg, sel = '#verdict', ms = 120_000) => pg.waitForFunction((x) => { const v = document.querySelector(x); return v && (v.classList.contains('bad') || v.classList.contains('ok')); }, sel, { timeout: ms });
  const flat = async (pg, sel) => (await text(pg, sel)).replace(/\s+/g, ' ').trim();
  await t('특이한 상황 2(로그인): 이메일이 없는 Google 계정·아주 긴 이메일; 다시 로그인할 때 패스키를 취소 → 같은 창에서 다시; 발급 서버가 끊김 → 까닭, 다시 누르면 됨; 발급이 느림 → 창이 진행을 말한다; 체인을 못 읽음 → 까닭', async () => {
    const W = await newBrowserWith('d6'.repeat(32)), uidW = uidOf(google.provider, 'google-user-W'); await cancelOnce(W.ctx);
    const long = `${'very.long.account.name.for.layout.check.'.repeat(2)}w@subdomain.example-university.ac.kr`;
    const X = await newBrowserWith('d7'.repeat(32)), uidX = uidOf(google.provider, 'google-user-X');
    try {
      // ① 이메일 클레임이 없는 Google 계정으로 첫 로그인
      google.setNextSub('google-user-X'); google.setNextClaims({});
      { const { rpPage, popup } = await startLogin(X.ctx, rp);
        await Promise.race([popup.waitForSelector('#authWrapPasskeyBtn', { timeout: 30_000 }).then(() => popup.click('#authWrapPasskeyBtn')).catch(() => {}), settle(rpPage)]);
        await settle(rpPage); NOTE(`이메일 없는 Google 계정의 첫 로그인 → ${(await flat(rpPage, '#verdict')).slice(0, 150)}`);
        if ((await text(rpPage, '#verdict')).includes('로그인 성공')) { const up = await openUser(await X.ctx.newPage()); await up.waitForFunction(() => document.querySelectorAll('#loginsList li').length === 1, null, { timeout: 15_000 }); NOTE(`  /user 로그인 계정 줄 → ${await flat(up, '#loginsList')}`); assert.ok(!/undefined|null|\[object/.test(await text(up, '#loginsCard')), await text(up, '#loginsCard')); await up.close(); }
        await rpPage.close(); }
      // ② 아주 긴 이메일: 승인 창·/user 가 옆으로 넘치지 않는다
      // 2026-12-19: 첫 로그인은 누를 것 없이 곧바로 만든다 — 이메일 줄은 패스키 창을 닫은 자리에 보인다. 그 자리를 보려고 첫 만들기 한 번을 취소한다
      await W.ctx.addInitScript(() => { const c = navigator.credentials.create.bind(navigator.credentials); navigator.credentials.create = (o) => { let x = null; try { x = localStorage.getItem('__cancelCreateOnce'); if (x) localStorage.removeItem('__cancelCreateOnce'); } catch { x = null; } return x ? Promise.reject(new DOMException('취소(테스트)', 'NotAllowedError')) : c(o); }; });
      { const up = await W.ctx.newPage(); await up.goto(`${wallet.base}/`); await up.evaluate(() => localStorage.setItem('__cancelCreateOnce', '1')); await up.close(); }
      google.setNextSub('google-user-W'); google.setNextClaims({ email: long, email_verified: true });
      let { rpPage, popup } = await startLogin(W.ctx, rp);
      await popup.waitForSelector('#authWrapPasskeyBtn', { timeout: 30_000 });
      assert.ok((await text(popup, '#authWrapGoogleWho')).includes(long), await text(popup, '#authWrapGoogleWho'));
      const over = (pg) => pg.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      assert.ok((await over(popup)) <= 2, `긴 이메일에 승인 창이 옆으로 ${await over(popup)}px 넘친다`); await shot(popup, 'odd2_long_email_popup');
      await popup.click('#authWrapPasskeyBtn'); await waitText(rpPage, '#verdict', '로그인 성공', 120_000); await rpPage.close();
      { const up = await openUser(await W.ctx.newPage()); await up.waitForFunction(() => document.querySelectorAll('#loginsList li').length === 1, null, { timeout: 15_000 });
        await up.setViewportSize({ width: 390, height: 800 }); await up.waitForTimeout(300);
        assert.ok((await over(up)) <= 2, `긴 이메일에 /user(좁은 화면)가 옆으로 ${await over(up)}px 넘친다`); await up.$eval('#loginsCard', (e) => e.scrollIntoView()); await shot(up, 'odd2_long_email_user'); await up.close(); }
      // ③ 다시 로그인할 때 패스키 창을 취소: 승인 창이 같은 자리에서 다시 묻는다(Google 을 다시 다녀오지 않는다)
      ({ rpPage, popup } = await startLogin(W.ctx, rp));
      { const up = await W.ctx.newPage(); await up.goto(`${wallet.base}/`); await up.evaluate(() => localStorage.setItem('__cancelOnce', '1')); await up.close(); }
      await popup.waitForFunction(() => Boolean(document.querySelector('#authStatus button')) || /로그인 성공/.test(document.body.innerText), null, { timeout: 60_000 }).catch(() => {});
      NOTE(`다시 로그인의 패스키 취소 → 창: ${(await visibleText(popup).catch(() => '(닫힘)')).replace(/\s+/g, ' ').slice(60, 240)} | 서비스: ${(await flat(rpPage, '#verdict')).slice(0, 80)}`);
      await shot(popup, 'odd2_relogin_cancel').catch(() => {});
      { const b = await popup.$('#authStatus button').catch(() => null); if (b) { const trips0 = google.loginPages.length; await b.click(); await waitText(rpPage, '#verdict', '로그인 성공', 120_000); assert.equal(google.loginPages.length, trips0); } else await settle(rpPage); }
      await rpPage.close();
      // ④ 발급 서버가 응답하지 않음(/cia/issue 끊김): 까닭을 말하고, 다시 누르면 된다
      await W.ctx.route('**/cia/issue', (r) => r.abort('connectionrefused'));
      ({ rpPage, popup } = await startLogin(W.ctx, rp)); await settle(rpPage);
      NOTE(`발급 서버 끊김 → ${(await flat(rpPage, '#verdict')).slice(0, 220)}`); await shot(rpPage, 'odd2_issue_down');
      assert.ok((await text(rpPage, '#verdict')).includes('zkIdP 서버에 닿지 못했습니다'), await flat(rpPage, '#verdict'));
      await W.ctx.unroute('**/cia/issue');
      { const [p2] = await Promise.all([W.ctx.waitForEvent('page'), clickLogin(rpPage)]); await waitText(rpPage, '#verdict', '로그인 성공', 120_000); await p2.close().catch(() => {}); }
      await rpPage.close();
      // ⑤ 발급이 느림(6초): 그동안 승인 창이 무엇을 하는지 말한다
      await W.ctx.route('**/cia/issue', async (r) => { await new Promise((res) => setTimeout(res, 6000)); await r.continue(); });
      ({ rpPage, popup } = await startLogin(W.ctx, rp)); await popup.waitForTimeout(4500);
      NOTE(`발급이 느릴 때 승인 창 → ${(await visibleText(popup).catch(() => '(닫힘)')).replace(/\s+/g, ' ').slice(60, 220)}`); await shot(popup, 'odd2_issue_slow').catch(() => {});
      await waitText(rpPage, '#verdict', '로그인 성공', 120_000); await W.ctx.unroute('**/cia/issue'); await rpPage.close();
      // ⑥ 체인을 읽지 못함: 까닭을 말한다
      const c = (await wallet.get('/user/config')).body;
      await W.ctx.route(`${c.chainRpcUrl}/**`, (r) => r.abort('connectionrefused')); await W.ctx.route(c.chainRpcUrl, (r) => r.abort('connectionrefused'));
      ({ rpPage, popup } = await startLogin(W.ctx, rp)); await settle(rpPage);
      NOTE(`체인을 못 읽음 → ${(await flat(rpPage, '#verdict')).slice(0, 220)}`); await shot(rpPage, 'odd2_chain_down');
      assert.ok((await text(rpPage, '#verdict')).includes('체인에 연결할 수 없습니다'), await flat(rpPage, '#verdict'));
      await W.ctx.unroute(`${c.chainRpcUrl}/**`); await W.ctx.unroute(c.chainRpcUrl); await rpPage.close();
    } finally { await W.ctx.close(); await X.ctx.close(); for (const u of [uidW, uidX]) await cia.adminPost('/cia/account/delete', { uid: u }).catch(() => {}); }
  });
  await t('특이한 상황 2(/user·조건): 조건에 맞지 않는 속성으로 조건 서비스에 로그인 → 까닭; 저장 연타 → 한 번; 엔터 키; 범위를 벗어난 출생연도; 이미 자기 계정이 있는 Google 계정 더하기 → 까닭; 저장소가 막힌 브라우저', async () => {
    const Y = await newBrowserWith('d8'.repeat(32)), uidY = uidOf(google.provider, 'google-user-Y');
    const Z2 = await newBrowserWith('d9'.repeat(32)), uidZ2 = uidOf(google.provider, 'google-user-Z9');
    try {
      const asY = () => { google.setNextSub('google-user-Y'); google.setNextClaims({ email: 'yun@example.com', email_verified: true }); };
      asY(); { const { rpPage, popup } = await startLogin(Y.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000); await rpPage.close(); }
      const up = await openUser(await Y.ctx.newPage()); await up.waitForSelector('#wa_country');
      // ① 범위를 벗어난 출생연도·엔터 키로 저장
      for (const y of ['1800', '2999', '19.5', '-1990']) { await up.fill('#wa_birthYear', y); await up.selectOption('#wa_country', 'KR'); await up.click('#attrSaveBtn'); await up.waitForFunction(() => document.getElementById('attrCardVerdict').textContent.trim().length > 0, null, { timeout: 10_000 }); NOTE(`출생연도 ${y} 저장 → ${(await flat(up, '#attrCardVerdict')).slice(0, 110)}`); await up.$eval('#attrCardVerdict', (e) => { e.textContent = ''; e.className = ''; }); }
      // 앞날의 출생연도·엔터 키로 저장
      await up.fill('#wa_birthYear', '2090'); await up.selectOption('#wa_country', 'KR'); await up.press('#wa_birthYear', 'Enter'); await waitText(up, '#attrCardVerdict', '앞날', 10_000);
      // ② 미성년(2015)·허용 국가가 아닌 값으로 저장하고 조건 서비스(zkTWO: 만 19세·KR/JP)에 로그인
      const saveAttr = async (y, cty) => { await up.bringToFront(); await up.fill('#wa_birthYear', y); await up.selectOption('#wa_country', cty); const puts0 = Y.reqs.filter((r) => r.url.includes('/cia/wrapper/vault')).length; await up.evaluate(() => { const b = document.getElementById('attrSaveBtn'); b.click(); b.click(); b.click(); }); await up.waitForFunction((yy) => JSON.parse(localStorage.getItem('mode3_attr_tool_v1') ?? 'null')?.profile?.birthYear === yy, y, { timeout: 20_000 }); await up.waitForTimeout(1200); return Y.reqs.filter((r) => r.url.includes('/cia/wrapper/vault') && /"op":"(put|retire)"/.test(r.body)).length; };
      const p0 = Y.reqs.filter((r) => r.url.includes('/cia/wrapper/vault') && /"op":"(put|retire)"/.test(r.body)).length;
      const p1 = await saveAttr('2015', 'KR'); NOTE(`저장 연타(세 번) → 서버 저장 요청 ${p1 - p0}번`); assert.ok(p1 - p0 <= 1, `저장 연타에 서버 저장이 ${p1 - p0}번 갔다`);
      for (const [y, cty, what] of [['2015', 'KR', '미성년'], ['1990', 'US', '허용 국가 아님']]) {
        await saveAttr(y, cty); asY();
        const { rpPage, popup } = await startLogin(Y.ctx, rp2); await settle(rpPage);
        NOTE(`${what}(${y}·${cty})로 zkTWO 로그인 → ${(await flat(rpPage, '#verdict')).slice(0, 230)}`);
        assert.ok(!(await text(rpPage, '#verdict')).includes('로그인 성공'), `${what}인데 로그인됐다`); await shot(rpPage, `odd2_unmet_${cty}`);
        assert.ok((await text(rpPage, '#verdict')).includes('속성 증명을 만들지 못했습니다'), `${what}: 속성이 빈 때와 같은 문장이 아니다(2026-12-18 — 한 가지 실패)`);
        await popup.close().catch(() => {}); await rpPage.close();
      }
      // 조건에 맞게 고치면 로그인된다
      await saveAttr('1990', 'JP'); asY(); { const { rpPage } = await startLogin(Y.ctx, rp2); await waitText(rpPage, '#verdict', '로그인 성공', 120_000); await rpPage.close(); }
      // ③ 엔터 키: 서비스의 구매 수량·출금 금액 칸에서 엔터
      { asY(); const { rpPage } = await startLogin(Y.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
        await rpPage.fill('#buyAmount', '0.01'); await rpPage.press('#buyAmount', 'Enter');
        await waitText(rpPage, '#ledgerVerdict', '모자랍니다', 20_000);   // 엔터가 "ETH 구매" 와 같다(입금 전이라 KRW 가 모자란다)
        await rpPage.close(); }
      // ④ 이미 자기 계정이 있는 Google 계정을 더하려 함
      google.setNextSub('google-user-Z9'); google.setNextClaims({ email: 'zen@example.com', email_verified: true });
      { const { rpPage, popup } = await startLogin(Z2.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000); await rpPage.close(); }
      asY(); google.setNextPick({ sub: 'google-user-Z9', claims: { email: 'zen@example.com', email_verified: true } });
      await up.bringToFront(); await up.click('#loginsAddBtn');
      await up.waitForURL((u) => u.origin === new URL(wallet.base).origin && u.pathname === '/user' && !u.search.includes('authorize'), { timeout: 60_000 });
      await up.waitForFunction(() => document.body.dataset.wrapView === 'open', null, { timeout: 15_000 }); await settle(up, '#loginsVerdict', 30_000);
      NOTE(`자기 계정이 있는 Google 계정 더하기 → ${(await flat(up, '#loginsVerdict')).slice(0, 220)}`); await shot(up, 'odd2_link_has_account');
      assert.ok(!(await text(up, '#loginsVerdict')).includes('더했습니다')); await up.close();
      // ⑤ 저장소(IndexedDB)가 막힌 브라우저: 빈 화면이 아니라 까닭을 말한다
      const Q = await browser.newContext(); await Q.addInitScript(() => { Object.defineProperty(window, 'indexedDB', { configurable: true, get() { return { open() { throw new DOMException('막힘(테스트)', 'SecurityError'); } }; } }); });
      const q = await Q.newPage(); await q.goto(`${wallet.base}/user`); await q.waitForTimeout(4000);
      NOTE(`저장소가 막힌 브라우저의 /user → ${(await visibleText(q)).replace(/\s+/g, ' ').slice(0, 220)}`); await shot(q, 'odd2_storage_blocked');
      { const body = await visibleText(q); assert.ok(body.includes('저장소를 쓸 수 없습니다'), body.slice(0, 200)); assert.ok(!/미등록|내 신원|uid pwd/.test(body), `다른 방식의 카드가 보인다: ${body.replace(/\s+/g, ' ').slice(0, 160)}`); }
      await Q.close();
    } finally { await Y.ctx.close(); await Z2.ctx.close(); for (const u of [uidY, uidZ2]) await cia.adminPost('/cia/account/delete', { uid: u }).catch(() => {}); }
  });
  // 2026-12-03(셋째 묶음): 서비스 서버가 답하지 않음 · 마지막 제출에서 서비스가 실패 · 로그인 도중 서비스 화면을 새로 고침 · 로그인/로그아웃 되풀이 · 입금 연타·아주 작은 구매 ·
  // 다른 Google 계정으로 돌아옴 · 지갑을 지운 뒤 서비스에서 출금 · 시계가 틀린 브라우저
  await t('특이한 상황 3(서비스·승인 창): 서비스 서버 끊김, 제출 실패, 로그인 도중 새로 고침, 로그인·로그아웃 되풀이, 입금 연타·1 wei 구매, 다른 Google 계정으로 돌아옴, 지갑을 지운 뒤 출금, 시계가 틀린 브라우저', async () => {
    const R = await newBrowserWith('e1'.repeat(32)), uidR = uidOf(google.provider, 'google-user-R');
    const asR = () => { google.setNextSub('google-user-R'); google.setNextClaims({ email: 'ria@example.com', email_verified: true }); };
    try {
      asR();
      // ① 서비스 서버가 챌린지를 주지 않음
      let rpPage = await openRp(R.ctx, rp);
      await R.ctx.route('**/api/mode3/challenge', (r) => r.abort('connectionrefused'));
      await clickLogin(rpPage); await settle(rpPage, '#verdict', 30_000);
      NOTE(`서비스 서버 끊김(챌린지) → ${(await flat(rpPage, '#verdict')).slice(0, 200)}`); await shot(rpPage, 'odd3_challenge_down');
      assert.ok((await text(rpPage, '#verdict')).includes('서비스 서버에 닿지 못했습니다') && !/Failed to fetch/.test(await text(rpPage, '#verdict')), await flat(rpPage, '#verdict'));
      await R.ctx.unroute('**/api/mode3/challenge');
      // ② 정상 첫 로그인 뒤, 마지막 제출(/api/mode3/login)에서 서비스가 500
      { const [popup] = await Promise.all([R.ctx.waitForEvent('page'), clickLogin(rpPage)]); await waitText(rpPage, '#verdict', '로그인 성공', 120_000); }
      await rpPage.close(); rpPage = await openRp(R.ctx, rp);
      let once = true; await R.ctx.route('**/api/mode3/login', (r) => (once ? (once = false, r.fulfill({ status: 500, contentType: 'application/json', body: '{"ok":false,"reason":"internal"}' })) : r.continue()));
      { const [popup] = await Promise.all([R.ctx.waitForEvent('page'), clickLogin(rpPage)]); await settle(rpPage); await popup.close().catch(() => {}); }
      NOTE(`마지막 제출에서 서비스 500 → ${(await flat(rpPage, '#verdict')).slice(0, 200)}`); await shot(rpPage, 'odd3_submit_500');
      { const [popup] = await Promise.all([R.ctx.waitForEvent('page'), clickLogin(rpPage)]); await waitText(rpPage, '#verdict', '로그인 성공', 120_000); await popup.close().catch(() => {}); }
      await R.ctx.unroute('**/api/mode3/login'); await rpPage.close();
      // ③ 로그인 도중(승인 창이 Google 로그인 화면) 서비스 화면을 새로 고침
      google.setSignedIn(false);
      { const { rpPage: p1, popup } = await startLogin(R.ctx, rp); await popup.waitForSelector('#stubNext', { timeout: 30_000 }); await p1.reload(); await p1.waitForSelector('#loginBtn'); await popup.click('#stubNext'); await p1.waitForTimeout(9000);
        NOTE(`로그인 도중 서비스 화면 새로 고침 → 승인 창: ${popup.isClosed() ? '(닫힘)' : (await visibleText(popup)).replace(/\s+/g, ' ').slice(0, 200)} | 서비스: 로그인 버튼 ${await p1.$eval('#loginBtn', (b) => (b.hidden ? '없음(로그인됨)' : '있음'))} · ${(await flat(p1, '#verdict')).slice(0, 80)}`);
        if (!popup.isClosed()) { await shot(popup, 'odd3_opener_reloaded'); await popup.close(); } await p1.close(); }
      google.setSignedIn(true);
      // ④ 로그인·로그아웃을 세 번 되풀이: /user 의 그 서비스 세션이 쌓이는가
      for (let i = 0; i < 3; i++) { const { rpPage: p2 } = await startLogin(R.ctx, rp); await waitText(p2, '#verdict', '로그인 성공', 120_000); await p2.close(); }
      { const up = await openUser(await R.ctx.newPage()); await up.waitForTimeout(2500);
        const n = await up.$$eval('#sessionActions > div', (l) => l.length), opts = await up.$$eval('#txSession option', (l) => l.filter((o) => o.value).length);
        // 2026-12-03(사용자 결정): 같은 서비스에 새로 로그인하면 그 서비스의 옛 세션은 지갑에서 지운다 — 로그인할 때마다 같은 이름의 상자가 늘지 않는다
        assert.deepEqual([n, opts], [1, 1], `같은 서비스의 세션이 쌓였다: 상자 ${n}개 · 선택지 ${opts}개`);
        { const d = await idbDump(up); assert.equal(Object.keys(d.sessions ?? {}).length, 1, j(Object.keys(d.sessions ?? {}))); }
        await shot(up, 'odd3_sessions_piled'); await up.close(); }
      // ⑤ 입금 연타 · 1 wei 구매
      rpPage = (await startLogin(R.ctx, rp)).rpPage; await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
      const krw = () => rpPage.$eval('.balance-list li[data-asset="KRW"] .bal-amt', (e) => Number(e.textContent.replace(/[^0-9]/g, '')));
      await rpPage.evaluate(() => { const b = document.getElementById('depositBtn'); b.click(); b.click(); b.click(); }); await rpPage.waitForTimeout(4000);
      NOTE(`입금 연타(세 번) → KRW ${await krw()}`);
      await rpPage.fill('#buyAmount', '0.000000000000000001'); await rpPage.click('#buyBtn'); await settle(rpPage, '#ledgerVerdict', 30_000);
      NOTE(`1 wei 구매 → ${(await flat(rpPage, '#ledgerVerdict')).slice(0, 160)}`);
      await rpPage.fill('#buyAmount', '99999999999'); await rpPage.click('#buyBtn'); await settle(rpPage, '#ledgerVerdict', 30_000);
      NOTE(`아주 큰 구매 → ${(await flat(rpPage, '#ledgerVerdict')).slice(0, 160)}`); await shot(rpPage, 'odd3_buy_edges');
      await rpPage.close();
      // ⑥ 다시 로그인하는데 Google 이 다른 계정으로 돌아옴
      google.setNextSub('google-user-R-other'); google.setNextClaims({ email: 'other-ria@example.com', email_verified: true });
      { const { rpPage: p3, popup } = await startLogin(R.ctx, rp); await Promise.race([settle(p3), popup.waitForSelector('#authWrapOtherGoogleBtn', { timeout: 60_000 }).catch(() => {})]);
        NOTE(`다른 Google 계정으로 돌아옴 → 서비스: ${(await flat(p3, '#verdict')).slice(0, 220)} | 승인 창: ${popup.isClosed() ? '(닫힘)' : (await visibleText(popup)).replace(/\s+/g, ' ').slice(60, 260)}`);
        await shot(p3, 'odd3_account_mismatch'); if (!popup.isClosed()) await shot(popup, 'odd3_account_mismatch_popup'); await popup.close().catch(() => {}); await p3.close(); }
      asR();
      // ⑦ 서비스에 로그인한 채 지갑을 모두 지우고 서비스에서 출금
      rpPage = (await startLogin(R.ctx, rp)).rpPage; await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
      { const up = await openUser(await R.ctx.newPage()); await up.click('#wipeBtn'); await up.waitForFunction(() => document.body.dataset.wrapView === 'locked', null, { timeout: 20_000 }); await up.close(); }
      await rpPage.bringToFront(); await rpPage.fill('#txValue', TX_AMT); await rpPage.click('#txBtn'); await settle(rpPage, '#txVerdict', 60_000);
      NOTE(`지갑을 지운 뒤 서비스에서 출금 → ${(await flat(rpPage, '#txVerdict')).slice(0, 230)}`);
      await shot(rpPage, 'odd3_wiped_then_withdraw');
      // 2026-12-11(D11): 지갑에서 그 세션이 사라졌다(no_session) — 결과 칸(로그인 카드)에 그 사유, 화면은 로그아웃 상태라 맨 위의 "로그인" 으로 다시 한다(그전에는 띠의 "세션 복구")
      // 2026-12-18(사용자 지시 — 로그아웃 버튼 전에는 로그인 유지): 출금 칸에 그 사유와 할 일("로그아웃" → 다시 로그인), 화면은 로그인 그대로
      assert.ok((await text(rpPage, '#txVerdict')).includes('이 브라우저에 없습니다') && (await text(rpPage, '#txVerdict')).includes('"로그아웃" 을 누른 뒤 다시 로그인하세요'), await flat(rpPage, '#txVerdict'));
      assert.equal(await rpPage.evaluate(() => document.getElementById('sessionBar')), null);
      assert.equal(await rpPage.evaluate(() => document.getElementById('loginBtn').checkVisibility()), false, '지갑을 지운 뒤의 출금이 화면을 로그아웃시켰다');
      { const g = R.hits.get; await logoutThenLogin(rpPage, asR); assert.equal(R.hits.get - g, 1, `다시 로그인은 패스키 한 번: ${j(R.hits)}`); }
      await rpPage.close();
      // ⑧ 시계가 세 시간 빠른 브라우저의 첫 로그인
      const K = await newBrowserWith('e2'.repeat(32)); await K.ctx.addInitScript(() => { const real = Date.now.bind(Date), off = 3 * 3600_000; Date.now = () => real() + off; const D = Date; window.Date = class extends D { constructor(...a) { if (a.length) super(...a); else super(real() + off); } static now() { return real() + off; } }; });
      google.setNextSub('google-user-K'); google.setNextClaims({ email: 'kai@example.com', email_verified: true });
      { const { rpPage: p4, popup } = await startLogin(K.ctx, rp); await Promise.race([popup.waitForSelector('#authWrapPasskeyBtn', { timeout: 40_000 }).then(() => popup.click('#authWrapPasskeyBtn')).catch(() => {}), settle(p4)]); await settle(p4);
        NOTE(`시계가 3시간 빠른 브라우저의 첫 로그인 → ${(await flat(p4, '#verdict')).slice(0, 230)}`); await shot(p4, 'odd3_clock_ahead'); await p4.close(); }
      await K.ctx.close(); await cia.adminPost('/cia/account/delete', { uid: uidOf(google.provider, 'google-user-K') }).catch(() => {});
    } finally { google.setSignedIn(true); await R.ctx.close(); await cia.adminPost('/cia/account/delete', { uid: uidR }).catch(() => {}); }
  });
  // ---- 2026-12-11(스펙 attr-save-retires-credential): "내 속성" 을 바꿔 저장하면 그 자리에서 지금 자격증명을 등록부에서 내린다 ----
  // 그 자격증명으로 만든 세션(이 브라우저·같은 패스키의 다른 기기)의 다음 거래는 계정이 StaleRegistryRoot 로 체인에서 거절하고, 화면은 그때 처음 그것을 말한다(D11 — 띠·안내 없음).
  /** 서비스 화면에서 "로그인" 을 눌러 결과 칸이 정해질 때까지 기다린다(성공·실패) — 남은 승인 창은 닫는다. */
  const reLoginOn = async (B, pg) => { const n = B.ctx.pages().length; await pg.evaluate(() => { const v = document.getElementById('verdict'); v.__verdictArgs = null; v.className = ''; v.textContent = ''; }); await clickLogin(pg); await settle(pg); for (const x of B.ctx.pages().slice(n)) await x.close().catch(() => {}); return flat(pg, '#verdict'); };
  await t('속성 저장이 자격증명을 내린다: /user 는 진행 줄 → "저장했습니다" 한 마디·상태 줄(세션 이야기 없음, 유효 블록 줄 없음) — 열어 둔 서비스 화면은 12초 동안 그대로(띠 없음), 출금하면 셋째 사유의 거절 문장·거래 링크(체인에 실패한 거래), 로그인 그대로(2026-12-18); 같은 패스키의 다른 기기에서 열린 세션도 같다; "로그아웃" → "로그인" 으로 다시 들어가면 새 속성(조건 서비스는 조건 거절, 조건 없는 서비스는 출금 성공)', async () => {
    const SEC = 'b1'.repeat(32), H = await newBrowserWith(SEC), H2 = await newBrowserWith(SEC), uidH = uidOf(google.provider, 'google-user-attrH');
    const asH = () => { google.setNextSub('google-user-attrH'); google.setNextClaims({ email: 'han@example.com', email_verified: true }); };
    const acct = async () => (await accounts()).find((x) => String(x.uid) === uidH);
    const STALE = '계정이 거래를 받지 않았습니다';
    try {
      // 준비: 첫 로그인(zkONE) → 속성 1990·KR 저장 → zkTWO(조건 KR·JP) 로그인 → 같은 패스키의 다른 기기(H2)는 zkONE
      // (H 의 zkONE 세션은 두지 않는다 — 같은 패스키면 PPID 가 같아, H2 의 zkONE 로그인이 그 서비스에서 H 의 세션을 갈아 끼운다: 서비스는 계정마다 세션 하나)
      asH(); { const { rpPage, popup } = await startLogin(H.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000); await rpPage.close(); }
      { const pg = await openUser(await H.ctx.newPage()); await pg.waitForSelector('#wa_country'); await pg.fill('#wa_birthYear', '1990'); await pg.selectOption('#wa_country', 'KR'); await pg.click('#attrSaveBtn'); await waitText(pg, '#attrCardVerdict', '저장했습니다', 120_000); await pg.close(); }
      asH(); const { rpPage: two } = await startLogin(H.ctx, rp2); await waitText(two, '#verdict', '로그인 성공', 120_000);
      asH(); const { rpPage: oneB } = await startLogin(H2.ctx, rp); await waitText(oneB, '#verdict', '로그인 성공', 120_000);   // 2026-12-19: 계정이 있어 승인 창이 곧바로 고르기 창을 연다(누를 것 없음)
      const cf0 = (await acct()).activeCf_u; assert.ok(cf0, '시험 전제: 살아 있는 자격증명');
      // ① /user 에서 국가를 US(zkTWO 의 허용 국가 밖)로 바꿔 저장
      const up = await openUser(await H.ctx.newPage()); await up.waitForSelector('#wa_country');
      await up.evaluate(() => { window.__sv = []; const D = window.Demo, orig = D.renderVerdict.bind(D); D.renderVerdict = (el, a) => { orig(el, a); if (el.id === 'attrCardVerdict' && window.__sv.at(-1) !== el.textContent) window.__sv.push(el.textContent); }; });
      H.reqs.length = 0; const g0 = H.hits.get;
      await up.fill('#wa_birthYear', '1990'); await up.selectOption('#wa_country', 'US'); await up.click('#attrSaveBtn');
      // 저장하는 동안 버튼은 활성이고 저장 중 표시(data-busy) — 다시 눌러도 저장이 두 번 가지 않는다(2026-12-18 — 그전에는 disabled, 아래에서 은퇴 요청 한 번을 본다)
      await up.waitForFunction(() => document.getElementById('attrSaveBtn').dataset.busy === '1' && !document.getElementById('attrSaveBtn').disabled, null, { timeout: 5_000 });
      await up.click('#attrSaveBtn'); await up.click('#attrSaveBtn');
      await up.waitForFunction(() => document.getElementById('attrCardVerdict').classList.contains('ok') || document.getElementById('attrCardVerdict').classList.contains('bad'), null, { timeout: 150_000 });
      { const seen = await up.evaluate(() => window.__sv); assert.ok(seen.some((x) => x.includes('저장하는 중… 등록부에 반영하는 중…')), `진행 줄이 없었다: ${j(seen)}`); }
      assert.equal(await text(up, '#attrCardVerdict'), '✓저장했습니다', '결과는 "저장했습니다" 한 마디');
      await waitText(up, '#attrState', '저장됨 — 다음 로그인부터 새 속성으로', 10_000);
      assert.equal(await up.evaluate(() => document.getElementById('attrSaveBtn').dataset.busy ?? ''), '', '저장이 끝났는데 저장 중 표시가 남았다');
      assert.equal(H.hits.get - g0, 0, `방금 패스키로 연 화면의 저장이 패스키를 또 물었다: ${j(H.hits)}`);
      assert.equal(await up.evaluate(() => localStorage.getItem('mode3_attr_copy_v1')), 'retired');
      assert.equal(H.reqs.filter((r) => r.method === 'POST' && r.url.endsWith('/cia/wrapper/vault') && JSON.parse(r.body).op === 'retire').length, 1, '은퇴 요청이 한 번이 아니다(저장 중 다시 누름이 저장을 또 했다)');
      assert.equal((await acct()).activeCf_u, null, '저장이 자격증명을 등록부에서 내리지 않았다');
      // 이 브라우저의 세션은 그대로(D3) — 세션 상자에 유효 블록 줄이 없다(D11)
      { const d = await idbDump(up); assert.ok(Object.values(d.sessions ?? {}).some((x) => String(x.arid) === String(info2.arid) && String(x.credential?.Cf_u) === String(cf0)), `저장이 zkTWO 세션을 지웠다: ${j(Object.values(d.sessions ?? {}).map((x) => x.serviceName))}`); }
      { const st = await up.evaluate(() => ({ rows: [...document.querySelectorAll('#sessionActions dt')].map((d) => d.textContent.trim()), text: document.getElementById('sessionActions').innerText }));
        assert.ok(!st.rows.includes('유효 블록') && !st.rows.includes('만료') && !/블록 \d+까지|남음/.test(st.text), j(st)); }
      { const card = `${await text(up, '#attrCardVerdict')} ${await text(up, '#attrState')}`; assert.ok(!/세션|만료|끝납니다/.test(card), `저장 문장이 세션을 말한다: ${card}`); }
      await shot(up, 'user_attr_saved_retired'); await up.setViewportSize({ width: 390, height: 800 }); await shot(up, 'narrow_user_attr_saved_retired'); await up.setViewportSize({ width: 1280, height: 720 });
      // ② 열어 둔 서비스 화면은 그대로다 — 12초(옛 10초 주기 확인이 한 번 넘게 돌 시간) 동안 띠·안내가 없다
      await two.bringToFront(); await two.waitForTimeout(12_000); await assertServiceUnchanged(two, '저장 뒤 zkTWO 화면');
      await shot(two, 'rp_after_attr_save_unchanged');
      // ③ zkTWO 에서 출금 → 계정이 StaleRegistryRoot 로 거절(체인에 실패한 거래) → 출금 칸의 셋째 사유, 로그인 그대로(2026-12-18 — 그전에는 로그아웃된 화면)
      const rj = await withdrawRejected(two, H.ctx, STALE);
      await shot(two, 'rp_tx_rejected_stale'); await two.setViewportSize({ width: 390, height: 800 }); await shot(two, 'narrow_rp_tx_rejected_stale'); await two.setViewportSize({ width: 1280, height: 720 });
      for (const want of [STALE, '이 세션을 만든 자격증명이 등록부에 없습니다 — 그 뒤 속성을 바꿔 저장했거나, 계정이 폐기됐거나, 다른 기기의 로그인이 자격증명을 바꿨습니다.', '서비스 화면 맨 위의 "로그아웃" 을 누른 뒤 다시 로그인하면 지금의 속성으로 새 세션을 만듭니다.', '잔액은 그대로입니다']) assert.ok(rj.text.includes(want), `"${want}" 가 없다: ${rj.text}`);
      assert.match(rj.link?.title ?? '', /^0x[0-9a-f]{64}$/, j(rj)); assert.equal(rj.link.href, `${EXPLORER}/tx/${rj.link.title}`);
      assert.equal((await chainRead.getTransactionReceipt(rj.link.title))?.status, 0, '거절된 거래가 체인에 실패한 거래로 남지 않았다');
      assert.equal(await revertNameOf(rj.link.title), 'StaleRegistryRoot', '체인의 되돌림 이름이 StaleRegistryRoot 가 아니다');   // 2026-12-15(셀프 피드백 3 감사 §6): 화면 문장만이 아니라 체인에서
      assertStillLoggedIn(rj, '속성 저장 뒤 zkTWO 출금'); assert.equal(rj.popupSaw, true, '승인 창이 거절을 말하지 않았다');
      // 다시 누르면 옛 증명 캐시로 같은 길 — 2026-12-20(9부 M3) 부터 중계가 새 거래로 보내 계정이 다시 거절한다(그전에는 처음 거래의 repeat)
      { const rj2 = await withdrawRejected(two, H.ctx, STALE); assert.match(rj2.link?.title ?? '', /^0x[0-9a-f]{64}$/, j(rj2)); assert.notEqual(rj2.link.title, rj.link.title, j(rj2.link));
        assert.equal(await revertNameOf(rj2.link.title), 'StaleRegistryRoot'); assertStillLoggedIn(rj2, '속성 저장 뒤 zkTWO 출금 다시'); }
      await reloadStaysLoggedIn(two, '속성 저장 뒤 zkTWO 출금이 거절된 뒤');
      { const pg = await openUser(await H.ctx.newPage()); await pg.waitForFunction((h) => [...document.querySelectorAll('#txsList tr')].some((tr) => [...tr.querySelectorAll('code')].some((c) => c.title === h) && tr.textContent.includes('거절됨(StaleRegistryRoot)')), rj.link.title, { timeout: 20_000 });
        assert.ok(Object.values((await idbDump(pg)).sessions ?? {}).some((x) => String(x.arid) === String(info2.arid)), '거절된 뒤 지갑이 zkTWO 세션을 지웠다'); await pg.close(); }
      // ⑤ 같은 패스키의 다른 기기(H2)의 열린 세션도 같다
      { const rB = await withdrawRejected(oneB, H2.ctx, STALE); await shot(oneB, 'rp_tx_rejected_stale_other_device'); assertStillLoggedIn(rB, '다른 기기의 zkONE'); assert.equal((await chainRead.getTransactionReceipt(rB.link.title))?.status, 0); assert.equal(await revertNameOf(rB.link.title), 'StaleRegistryRoot'); assert.ok(rB.text.includes('이 세션을 만든 자격증명이 등록부에 없습니다'), rB.text); }
      // ④ "로그아웃" → "로그인" 으로 다시(2026-12-18): zkTWO 는 새 속성(US)이라 지금의 조건 거절 화면, zkONE 은 새 자격증명으로 로그인·출금 성공
      await two.click('#logoutBtn'); await two.waitForFunction(() => document.getElementById('loginBtn').checkVisibility(), null, { timeout: 15_000 });
      asH(); { const v = await reLoginOn(H, two); NOTE(`새 속성(US)으로 zkTWO 다시 로그인 → ${v.slice(0, 200)}`); assert.ok(!v.includes('로그인 성공') && /조건|만족/.test(v), v); await shot(two, 'rp_relogin_unmet'); }
      asH(); const { rpPage: one } = await startLogin(H.ctx, rp); await waitText(one, '#verdict', '로그인 성공', 120_000);
      const cf1 = (await acct()).activeCf_u; assert.ok(cf1 && cf1 !== cf0, '다시 로그인이 새 자격증명을 올리지 않았다');
      await one.fill('#txValue', TX_AMT); await fundShown(one); await one.click('#txBtn'); await waitText(one, '#txVerdict', '보냈습니다', 120_000);
      await one.close(); await two.close(); await oneB.close();
    } finally { await H.ctx.close(); await H2.ctx.close(); await cia.adminPost('/cia/account/delete', { uid: uidH }).catch(() => {}); }
  });
  // D8·§7: 응용 체인의 거울이 늦으면 저장은 30초 기다린 뒤 "응용 체인 반영이 늦습니다" 를 덧붙이고, 그동안의 출금은 승인 창이 "등록부 반영을 기다리는 중…" 으로 기다렸다가
  // (패스키를 다시 묻지 않고) 거울이 따라오면 옛 증명을 보내 체인에서 거절된다 — 거울이 뒤처진 동안 옛 증명을 보내면 실행돼 버린다
  // 2026-12-12(최종 검토 M-1): 승인 창이 30초(2초 × 15) 기다려도 거울이 따라오지 않으면 출금 칸은 거래의 문장(mirror_lag — 아무것도 보내지 않았다, 잠시 뒤 다시)이고
  // 로그인 상태 그대로다(세션이 남아 있다 — 다시 로그인하라고 하지 않는다, D11). 다시 누르면 다시 기다린다
  await t('거울이 늦을 때: 저장은 "저장했습니다 응용 체인 반영이 늦습니다 — 잠시 뒤부터 적용됩니다." · 그동안 누른 출금은 승인 창이 "등록부 반영을 기다리는 중…"(패스키 한 번) — 30초 안에 따라오지 않으면 출금 칸에 "응용 체인이 등록부를 아직 따라오지 못했습니다"(로그인 상태 그대로); 다시 누르고 거울이 따라오면 셋째 사유로 거절', async () => {
    const M = await newBrowserWith('b2'.repeat(32)), uidM = uidOf(google.provider, 'google-user-attrM');
    const asM = () => { google.setNextSub('google-user-attrM'); google.setNextClaims({ email: 'mia@example.com', email_verified: true }); };
    const orig = cia.adminPost, hold = () => { cia.adminPost = (p, ...rest) => (p === '/cia/admin/relay' ? Promise.resolve({ status: 200, body: { held: true } }) : orig.call(cia, p, ...rest)); }, release = () => { cia.adminPost = orig; };
    try {
      asM(); const { rpPage, popup } = await startLogin(M.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
      const up = await openUser(await M.ctx.newPage()); await up.waitForSelector('#wa_country');
      hold();
      await up.fill('#wa_birthYear', '1988'); await up.selectOption('#wa_country', 'JP'); await up.click('#attrSaveBtn');
      await up.waitForFunction(() => document.getElementById('attrCardVerdict').classList.contains('ok') || document.getElementById('attrCardVerdict').classList.contains('bad'), null, { timeout: 150_000 });
      assert.equal(await text(up, '#attrCardVerdict'), '✓저장했습니다응용 체인 반영이 늦습니다 — 잠시 뒤부터 적용됩니다.');
      await shot(up, 'user_attr_saved_mirror_lag');
      // 거울이 아직 옛 root 인 동안 출금 → 승인 창이 기다린다
      await rpPage.bringToFront(); await rpPage.fill('#txValue', TX_AMT);
      // 셀프 피드백 3 F10: 기다리는 동안 중계를 부르지 않고 체인에 실패한 거래도 없다 — 글자가 아니라 요청과 블록으로 본다
      const relayPosts = () => M.reqs.filter((r) => r.method === 'POST' && r.url.endsWith('/api/mode3/relay'));
      const account = Object.values((await idbDump(up)).sessions ?? {}).find((x) => String(x.arid) === String(info1.arid))?.account; assert.match(account ?? '', /^0x[0-9a-fA-F]{40}$/, '시험 전제: 세션의 계정 주소');
      const rl0 = relayPosts().length, n0 = await chainRead.getBlockNumber();
      const g0 = M.hits.get;
      const [txPopup] = await Promise.all([M.ctx.waitForEvent('page'), rpPage.click('#txBtn')]);
      await txPopup.waitForFunction(() => (document.body?.innerText ?? '').includes('등록부 반영을 기다리는 중'), null, { timeout: 60_000 });
      await shot(txPopup, 'popup_registry_wait');
      // M-1: 거울을 계속 붙잡아 둔다 — 승인 창이 기다리다 그만두면 출금 칸에 거래의 문장, 화면은 로그인 상태 그대로
      await rpPage.waitForFunction(() => document.getElementById('txVerdict').classList.contains('bad'), null, { timeout: 90_000 });
      { const tv = await flat(rpPage, '#txVerdict');
        for (const want of ['응용 체인이 등록부를 아직 따라오지 못했습니다', '아무것도 보내지 않았습니다', '잠시 뒤 다시 보내세요']) assert.ok(tv.includes(want), `"${want}" 가 없다: ${tv}`);
        assert.ok(!/로그인|세션|만료|게시/.test(tv), `거울 대기 초과의 문장이 로그인·세션을 말한다: ${tv}`);
        assert.equal(await rpPage.evaluate(() => document.getElementById('loginBtn').checkVisibility()), false, '거울 대기 초과로 로그아웃됐다');
        assert.equal(M.hits.get - g0, 1, `기다리는 동안 패스키를 다시 물었다: ${j(M.hits)}`); }
      assert.equal(relayPosts().length, rl0, `거울을 기다리는 동안 중계를 불렀다: ${j(relayPosts().slice(rl0).map((r) => r.body))}`);
      { let failedTx = 0, toAccount = 0; for (let b = n0 + 1; b <= (await chainRead.getBlockNumber()); b++) { const blk = await chainRead.getBlock(b, true); for (const h of blk?.transactions ?? []) { const hash = typeof h === 'string' ? h : h.hash; const [rc, tx] = await Promise.all([chainRead.getTransactionReceipt(hash), chainRead.getTransaction(hash)]); if (rc?.status === 0) failedTx++; if (String(tx?.to ?? '').toLowerCase() === account.toLowerCase()) toAccount++; } }
        assert.deepEqual({ failedTx, toAccount }, { failedTx: 0, toAccount: 0 }, '거울을 기다리는 동안 체인에 거래가 나갔다'); }
      await shot(rpPage, 'rp_tx_mirror_lag');
      { const end = Date.now() + 15_000; while (M.ctx.pages().some((x) => /authorize=1/.test(x.url())) && Date.now() < end) await new Promise((res) => setTimeout(res, 200)); }   // 승인 창이 닫히기를 기다린다
      // 다시 누른다 — 승인 창이 다시 기다리는 동안 거울을 따라오게 한다
      const [txPopup2] = await Promise.all([M.ctx.waitForEvent('page'), rpPage.click('#txBtn')]);
      await txPopup2.waitForFunction(() => (document.body?.innerText ?? '').includes('등록부 반영을 기다리는 중'), null, { timeout: 60_000 });
      await txPopup2.waitForTimeout(3000);
      release();   // 거울을 따라오게 한다(자동 중계)
      // 2026-12-18: 거절 뒤에도 로그인 그대로 — 출금 칸(#txVerdict)의 셋째 사유
      const r = await rpPage.waitForFunction(() => document.getElementById('txVerdict').textContent.includes('계정이 거래를 받지 않았습니다'), null, { timeout: 120_000 }).then(() => true).catch(() => false);
      assert.ok(r, `거울이 따라온 뒤 거절되지 않았다: ${await flat(rpPage, '#txVerdict')} | ${await flat(rpPage, '#verdict')}`);
      assert.equal(await rpPage.evaluate(() => document.getElementById('loginBtn').checkVisibility()), false, '거절 뒤 로그아웃됐다');
      assert.equal(M.hits.get - g0, 2, `기다리는 동안 패스키를 다시 물었다(출금 두 번에 패스키 두 번이어야 한다): ${j(M.hits)}`);
      // F10: 따라온 뒤의 거래는 체인에서 읽는다 — 중계 한 번(표시 expectReject), 영수증 status 0, 되돌림 이름 StaleRegistryRoot, 그 계정으로 간 거래
      { assert.equal(relayPosts().length, rl0 + 1, `중계 호출이 한 번이 아니다: ${j(relayPosts().slice(rl0).map((x) => x.body))}`); assert.equal(JSON.parse(relayPosts().at(-1).body).expectReject, 'StaleRegistryRoot');
        const h = await rpPage.$eval('#txVerdict a', (a) => a.title); assert.match(h, /^0x[0-9a-f]{64}$/);
        const [rc, tx] = await Promise.all([chainRead.getTransactionReceipt(h), chainRead.getTransaction(h)]); assert.equal(rc?.status, 0, '거절된 거래가 체인에 실패한 거래로 남지 않았다'); assert.equal(String(tx.to).toLowerCase(), account.toLowerCase());
        let name = null; try { await chainRead.call({ from: tx.from, to: tx.to, data: tx.data, blockTag: rc.blockNumber }); } catch (e) { try { name = walletInterface.parseError(e.data ?? e.info?.error?.data)?.name ?? null; } catch { name = null; } }
        assert.equal(name, 'StaleRegistryRoot', `되돌림 이름: ${name}`); }
      await rpPage.close(); await up.close();
    } finally { release(); await M.ctx.close(); await cia.adminPost('/cia/account/delete', { uid: uidM }).catch(() => {}); }
  });
  // 2026-12-14(셀프 피드백 3 F1 — 확인 스크립트의 S9): 한 브라우저가 두 서비스에 로그인해 둔 채 속성을 저장하고 다른 서비스(zkTWO)에 다시 로그인하면 — 그 로그인이 되든(ⓐ) 조건 거절로
  // 실패하든(ⓑ) — 열어 둔 zkONE 의 세션은 지갑에 남는다. 그 화면의 출금은 체인에 실패한 거래(StaleRegistryRoot)로 남고 셋째 사유의 거절 문장·거래 링크 → 로그아웃된 화면이다.
  // 2026-12-18(사용자 지시 — 로그아웃 버튼 전에는 로그인 유지): 거절 뒤에도 로그인 그대로이고 지갑의 zkONE 세션도 남는다
  // 그전에는 그 로그인이 지갑의 세션을 모두 지워 출금이 체인에 가지 않고 "이미 끝냈거나 만료돼 이 브라우저에서 사라진 세션입니다" 가 나왔다(사용자에게는 만료로 보였다)
  await t('다른 서비스에 다시 로그인해도 열린 세션이 남는다(셀프 피드백 3 F1·S9): zkONE·zkTWO 로그인 → 속성 저장 → zkTWO 다시 로그인(ⓐ 성공 · ⓑ 조건 거절) → 열어 둔 zkONE 의 출금이 셋째 사유의 거절 문장·거래 링크(체인 status 0·StaleRegistryRoot), 로그인 그대로, /user "보낸 트랜잭션" 에 거절됨·세션은 남는다', async () => {
    const S9 = await newBrowserWith('b6'.repeat(32)), uidS = uidOf(google.provider, 'google-user-s9');
    const asS = () => { google.setNextSub('google-user-s9'); google.setNextClaims({ email: 's9@example.com', email_verified: true }); };
    const STALE = '계정이 거래를 받지 않았습니다';
    const save = async (year, country) => { const pg = await openUser(await S9.ctx.newPage()); await pg.waitForSelector('#wa_country'); await pg.fill('#wa_birthYear', year); await pg.selectOption('#wa_country', country); await pg.click('#attrSaveBtn'); await waitText(pg, '#attrCardVerdict', '저장했습니다', 150_000); await pg.close(); };
    const zkoneSession = async () => { const pg = await openUser(await S9.ctx.newPage()); const d = await idbDump(pg); await pg.close(); return Object.entries(d.sessions ?? {}).find(([, x]) => String(x.arid) === String(info1.arid)) ?? null; };
    /** 열어 둔 zkONE 화면의 출금 → 셋째 사유의 거절 — 체인에서 영수증·되돌림 이름을 읽고, /user 의 "보낸 트랜잭션" 에 거절됨이 남고 지갑에서 그 세션이 사라졌는지 본다. */
    const staleWithdraw = async (one, what) => {
      const rj = await withdrawRejected(one, S9.ctx, STALE);
      for (const want of [STALE, '이 세션을 만든 자격증명이 등록부에 없습니다 — 그 뒤 속성을 바꿔 저장했거나, 계정이 폐기됐거나, 다른 기기의 로그인이 자격증명을 바꿨습니다.', '서비스 화면 맨 위의 "로그아웃" 을 누른 뒤 다시 로그인하면 지금의 속성으로 새 세션을 만듭니다.']) assert.ok(rj.text.includes(want), `${what}: "${want}" 가 없다: ${rj.text}`);
      assert.ok(!/이 브라우저에 없습니다|만료/.test(rj.text), `${what}: 세션이 사라졌다고 말한다: ${rj.text}`);
      assert.match(rj.link?.title ?? '', /^0x[0-9a-f]{64}$/, `${what}: 거래 링크가 없다 ${j(rj)}`); assert.equal(rj.link.href, `${EXPLORER}/tx/${rj.link.title}`);
      const [rc, tx] = await Promise.all([chainRead.getTransactionReceipt(rj.link.title), chainRead.getTransaction(rj.link.title)]);
      assert.equal(rc?.status, 0, `${what}: 체인에 실패한 거래로 남지 않았다`);
      let name = null; try { await chainRead.call({ from: tx.from, to: tx.to, data: tx.data, blockTag: rc.blockNumber }); } catch (e) { try { name = walletInterface.parseError(e.data ?? e.info?.error?.data)?.name ?? null; } catch { name = null; } }
      assert.equal(name, 'StaleRegistryRoot', `${what}: 되돌림 이름 ${name}`);
      assertStillLoggedIn(rj, what); assert.equal(rj.popupSaw, true, `${what}: 승인 창이 거절을 말하지 않았다`);
      const pg = await openUser(await S9.ctx.newPage());
      await pg.waitForFunction((h) => [...document.querySelectorAll('#txsList tr')].some((tr) => [...tr.querySelectorAll('code')].some((c) => c.title === h) && tr.textContent.includes('거절됨(StaleRegistryRoot)')), rj.link.title, { timeout: 20_000 });
      assert.equal(Object.values((await idbDump(pg)).sessions ?? {}).some((x) => String(x.arid) === String(info1.arid)), true, `${what}: 거절된 뒤 지갑이 zkONE 세션을 지웠다`);
      await pg.close();
      return rj;
    };
    try {
      // 준비(S9 와 같다): zkONE 첫 로그인 → 속성 1990·KR 저장 → zkTWO 로그인 → zkONE 다시 로그인 — 두 세션이 지금의 자격증명 위에 있다
      asS(); { const { rpPage, popup } = await startLogin(S9.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000); await rpPage.close(); }
      await save('1990', 'KR');
      asS(); { const { rpPage } = await startLogin(S9.ctx, rp2); await waitText(rpPage, '#verdict', '로그인 성공', 120_000); await rpPage.close(); }
      asS(); let { rpPage: one } = await startLogin(S9.ctx, rp); await waitText(one, '#verdict', '로그인 성공', 120_000);
      // ⓐ 저장(1991·KR) → zkTWO 다시 로그인(성공) — 지갑의 zkONE 세션이 남는다
      await save('1991', 'KR');
      const keptA = await zkoneSession(); assert.ok(keptA, '시험 전제: 저장 뒤 zkONE 세션이 있다');
      asS(); { const { rpPage } = await startLogin(S9.ctx, rp2); await waitText(rpPage, '#verdict', '로그인 성공', 120_000); await shot(rpPage, 's9a_zktwo_relogin'); await rpPage.close(); }
      assert.equal((await zkoneSession())?.[0], keptA[0], 'zkTWO 다시 로그인이 지갑의 zkONE 세션을 지웠다');
      await assertServiceUnchanged(one, 'ⓐ zkTWO 다시 로그인 뒤 zkONE 화면');
      await staleWithdraw(one, 'ⓐ 성공한 zkTWO 로그인 뒤 zkONE 출금');
      await shot(one, 's9a_zkone_withdraw_rejected'); await one.close();
      // ⓑ zkONE 다시 로그인 → 저장(1990·US — zkTWO 의 허용 국가 밖) → zkTWO 다시 로그인이 조건 거절 — 그래도 zkONE 세션이 남는다
      asS(); ({ rpPage: one } = await startLogin(S9.ctx, rp)); await waitText(one, '#verdict', '로그인 성공', 120_000);
      await save('1990', 'US');
      const keptB = await zkoneSession(); assert.ok(keptB, '시험 전제: 저장 뒤 zkONE 세션이 있다');
      asS(); { const { rpPage } = await startLogin(S9.ctx, rp2); await settle(rpPage); const v = await flat(rpPage, '#verdict'); NOTE(`ⓑ 새 속성(US)으로 zkTWO 다시 로그인 → ${v.slice(0, 160)}`); assert.ok(!v.includes('로그인 성공') && /조건|만족/.test(v), v); await shot(rpPage, 's9b_zktwo_refused'); for (const x of S9.ctx.pages()) if (/authorize=1/.test(x.url())) await x.close().catch(() => {}); await rpPage.close(); }
      assert.equal((await zkoneSession())?.[0], keptB[0], '조건 거절로 실패한 zkTWO 로그인이 지갑의 zkONE 세션을 지웠다');
      await staleWithdraw(one, 'ⓑ 조건 거절된 zkTWO 로그인 뒤 zkONE 출금');
      await shot(one, 's9b_zkone_withdraw_rejected'); await one.setViewportSize({ width: 390, height: 800 }); await shot(one, 'narrow_s9b_zkone_withdraw_rejected'); await one.close();
    } finally { await S9.ctx.close(); await cia.adminPost('/cia/account/delete', { uid: uidS }).catch(() => {}); }
  });
  // 2026-12-14(셀프 피드백 3 F8): 승인 창은 /user 와 같은 문서다 — 번들이 돌기 전 첫 그리기에 사용자 화면의 카드(옛 틀의 글자 "uid pwd 출생연도 … 예비 1 …")가 잠깐 보였다.
  // 이제 두 뷰 모두 HTML 에서 숨긴 채로 시작한다. 번들을 붙잡아 둔 채(스크립트가 돌기 전) 그린 화면을 본다
  await t('승인 창의 첫 그리기(셀프 피드백 3 F8·fix round 1 M3): 번들이 돌기 전·/user 가 화면을 정하기 전에는 사용자 화면의 카드가 보이지 않는다 — 번들이 돈 뒤 승인 창은 승인 화면만; 번들을 못 읽으면 10초 뒤 안내 한 줄, JavaScript 가 꺼졌으면 noscript 한 줄', async () => {
    const ctx = await browser.newContext();
    try {
      let release = null; const gate = new Promise((r) => { release = r; });
      await ctx.route('**/dist/user.js', async (route) => { await gate; await route.continue(); });
      const look = (p) => p.evaluate(() => ({ main: document.getElementById('mainView').checkVisibility(), auth: document.getElementById('authorizeView').checkVisibility(), text: document.body.innerText.trim() }));
      // 모듈 번들은 DOMContentLoaded 앞에 돈다 — 번들을 붙잡아 둔 동안에는 그 이벤트가 오지 않으므로, 문서가 다 읽힌 것(마지막 요소)을 보고 그린 뒤를 본다
      const parsed = (p) => p.waitForFunction(() => document.getElementById('pkSaltModal') !== null && document.getElementById('mainView') !== null, null, { timeout: 30_000 });
      const pp = await ctx.newPage(); await pp.goto(`${wallet.base}/?authorize=1`, { waitUntil: 'commit' }); await parsed(pp); await pp.waitForTimeout(500);
      await shot(pp, 'popup_first_paint');
      const up = await ctx.newPage(); await up.goto(`${wallet.base}/user`, { waitUntil: 'commit' }); await parsed(up); await up.waitForTimeout(500);
      for (const [p, what] of [[pp, '승인 창'], [up, '/user']]) {
        const st = await look(p);
        assert.deepEqual([st.main, st.auth], [false, false], `${what}: 번들이 돌기 전에 보이는 뷰가 있다 ${j(st)}`);
        for (const w of ['uid', 'pwd', '출생연도', '예비 1', '사용자 속성 등록', '연결된 서비스']) assert.ok(!st.text.includes(w), `${what}: 첫 그리기에 "${w}" 가 보인다: ${st.text.slice(0, 200)}`);
      }
      release();
      await pp.waitForSelector('#authorizeView:not([hidden])', { timeout: 30_000 });
      assert.equal(await pp.evaluate(() => document.getElementById('mainView').checkVisibility()), false, '승인 창에 사용자 화면이 보인다');
      await up.waitForSelector('#mainView:not([hidden])', { timeout: 30_000 });
      assert.equal(await up.evaluate(() => document.getElementById('authorizeView').checkVisibility()), false, '/user 에 승인 화면이 보인다');
      assert.equal(await up.evaluate(() => document.getElementById('bootFail')), null, '화면을 보인 뒤에도 "불러오지 못했습니다" 줄이 남았다');
      await pp.close(); await up.close();
    } finally { await ctx.close(); }
    // fix round 1 M3: ① 번들이 돈 뒤 화면을 정하기 전(설정을 붙잡아 둔다) /user 에도 옛 틀이 비치지 않는다 — 화면을 정한 뒤 잠금 카드가 보인다
    const c2 = await browser.newContext();
    try {
      let release = null, asked = null; const gate = new Promise((r) => { release = r; }), askedP = new Promise((r) => { asked = r; });
      await c2.route('**/user/config', async (route) => { asked(); await gate; await route.continue(); });
      const up = await c2.newPage(); await up.goto(`${wallet.base}/user`, { waitUntil: 'commit' });
      await askedP;   // 번들이 돌기 시작했다(설정을 묻는다) — 화면은 아직 정하지 못했다
      await up.waitForTimeout(800); await shot(up, 'user_before_mount');
      assert.equal(await up.evaluate(() => document.getElementById('bootFail')?.checkVisibility({ visibilityProperty: true }) ?? false), false, '10초 전에 "불러오지 못했습니다" 가 보인다');
      const st = await up.evaluate(() => ({ main: document.getElementById('mainView').checkVisibility(), text: document.body.innerText }));
      assert.equal(st.main, false, '화면을 정하기 전에 사용자 화면이 보인다');
      for (const w of ['uid', '출생연도', '사용자 속성 등록', '연결된 서비스']) assert.ok(!st.text.includes(w), `화면을 정하기 전에 "${w}" 가 보인다`);
      release();
      await up.waitForFunction(() => ['locked', 'open', 'loading'].includes(document.body.dataset.wrapView) && document.getElementById('mainView').checkVisibility(), null, { timeout: 30_000 });
      await up.close();
    } finally { await c2.close(); }
    // ② 번들을 읽지 못하면 10초 뒤 "화면이 아직 뜨지 않았습니다 …" 한 줄(승인 창·/user) ③ JavaScript 가 꺼졌으면 처음부터 noscript 한 줄
    const c3 = await browser.newContext();
    try {
      await c3.route('**/dist/user.js', (route) => route.abort('failed'));
      const pp = await c3.newPage(); await pp.goto(`${wallet.base}/?authorize=1`, { waitUntil: 'commit' });
      const up = await c3.newPage(); await up.goto(`${wallet.base}/user`, { waitUntil: 'commit' });
      for (const [p, what] of [[pp, '승인 창'], [up, '/user']]) {
        await p.waitForFunction(() => document.getElementById('bootFail')?.checkVisibility({ visibilityProperty: true }) === true, null, { timeout: 20_000 }).catch(() => {});
        const st = await p.evaluate(() => ({ fail: document.getElementById('bootFail')?.checkVisibility({ visibilityProperty: true }) ?? false, text: document.body.innerText.trim() }));
        assert.equal(st.fail, true, `${what}: 번들을 못 읽었는데 안내가 없다 ${j(st)}`); assert.ok(st.text.includes('화면이 아직 뜨지 않았습니다 — 잠시 기다려도 비어 있으면 새로 고치세요.'), st.text);
        assert.equal(/세션|만료/.test(st.text), false, `${what}: 안내가 세션을 말한다`);
      }
      await shot(pp, 'popup_bundle_failed'); await shot(up, 'user_bundle_failed');
    } finally { await c3.close(); }
    const c4 = await browser.newContext({ javaScriptEnabled: false });
    try {
      const up = await c4.newPage(); await up.goto(`${wallet.base}/user`, { waitUntil: 'load' });
      const st = await up.locator('body').innerText();
      assert.ok(st.includes('이 화면은 JavaScript 가 필요합니다'), `JavaScript 가 꺼졌는데 안내가 없다: ${st.slice(0, 200)}`);
      assert.ok(!st.includes('사용자 속성 등록'), '옛 틀이 보인다');
      await shot(up, 'user_noscript');
    } finally { await c4.close(); }
  });
  // 2026-12-12(최종 검토 M-4·M-8(c)): /user "트랜잭션 보내기" 도 승인 창과 같은 준비·전송 한 벌(mode3/user/tx_relay.js)이다 — 거울이 따라올 때까지 기다리고(패스키 한 번),
  // 내려간 자격증명의 세션 거래는 체인에서 거절돼 "보낸 트랜잭션" 에 사유가 남는다. 앞부분은 내리지 못한 저장의 두 문장(notRetired — 화면 시험이 없던 것):
  // 은퇴 요청이 서버에 닿지 않음(임시 사본만 올라감) · 서버가 게시에 실패(publish_failed — 임시 사본도 두지 않는다). 둘 다 은퇴 요청만 가로챈다(테스트의 경로 가로채기)
  await t('/user "트랜잭션 보내기"(M-4): 내리지 못한 저장의 두 문장(닿지 않음·게시 실패) → 거울이 늦는 저장 뒤 옛 세션으로 보내면 결과 칸이 "등록부 반영을 기다리는 중…"(패스키 한 번) → 거울이 따라오면 셋째 사유로 거절, "보낸 트랜잭션" 에 거절됨(StaleRegistryRoot)', async () => {
    const U = await newBrowserWith('b5'.repeat(32)), uidU = uidOf(google.provider, 'google-user-attrU');
    const asU = () => { google.setNextSub('google-user-attrU'); google.setNextClaims({ email: 'uma@example.com', email_verified: true }); };
    const acct = async () => (await accounts()).find((x) => String(x.uid) === uidU);
    const orig = cia.adminPost, hold = () => { cia.adminPost = (p, ...rest) => (p === '/cia/admin/relay' ? Promise.resolve({ status: 200, body: { held: true } }) : orig.call(cia, p, ...rest)); }, release = () => { cia.adminPost = orig; };
    let fault = null;   // 'abort'(은퇴 요청이 서버에 닿지 않는다) | 'publish_failed'(서버가 게시에 실패했다고 답한다) — 은퇴 요청(op retire)만 · 'empty'(사본이 없는 계정처럼: 읽기에 사본 없음, 임시 사본 두기는 409 vault_empty)
    const vaultFault = async (route) => {
      let op = null; try { op = JSON.parse(route.request().postData() ?? '{}').op; } catch { op = null; }
      const cors = { 'Access-Control-Allow-Origin': route.request().headers().origin ?? '*' };
      if (fault === 'empty' && op === 'get') { const resp = await route.fetch(); const b = await resp.json(); return route.fulfill({ response: resp, json: { ...b, ct: null } }); }
      if (fault === 'empty' && (op === 'put' || op === 'retire')) return route.fulfill({ status: 409, contentType: 'application/json', headers: cors, body: JSON.stringify({ error: 'no vault for this account yet', reason: 'vault_empty' }) });
      if (op !== 'retire' || !fault) return route.continue();
      if (fault === 'abort') return route.abort('connectionrefused');
      return route.fulfill({ status: 503, contentType: 'application/json', headers: { 'Access-Control-Allow-Origin': route.request().headers().origin ?? '*' }, body: JSON.stringify({ error: 'publish failed (test)', reason: 'publish_failed' }) });
    };
    try {
      asU(); const { rpPage, popup } = await startLogin(U.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
      const cf0 = (await acct()).activeCf_u; assert.ok(cf0, '시험 전제: 살아 있는 자격증명');
      await U.ctx.route('**/cia/wrapper/vault', vaultFault);
      const up = await openUser(await U.ctx.newPage()); await up.waitForSelector('#wa_country');
      const save = async (year, country) => {
        await up.evaluate(() => { const v = document.getElementById('attrCardVerdict'); v.className = ''; v.textContent = ''; });
        await up.fill('#wa_birthYear', year); await up.selectOption('#wa_country', country); await up.click('#attrSaveBtn');
        await up.waitForFunction(() => document.getElementById('attrCardVerdict').classList.contains('ok') || document.getElementById('attrCardVerdict').classList.contains('bad'), null, { timeout: 150_000 });
        return text(up, '#attrCardVerdict');
      };
      // (c-1) 은퇴 요청이 서버에 닿지 않는다 → 임시 사본만 올라가고(stored) 등록부는 그대로
      fault = 'abort';
      assert.equal(await save('1991', 'KR'), '✓저장했습니다다만 등록부에는 아직 반영하지 못했습니다 — 다시 저장하면 다시 시도하고, 그러지 않아도 다음 로그인 때 반영됩니다.');
      await waitText(up, '#attrState', '저장됨 — 다음 로그인부터 새 속성으로', 10_000);
      assert.equal((await acct()).activeCf_u, cf0, '닿지 않은 은퇴인데 자격증명이 내려갔다');
      await shot(up, 'user_attr_saved_not_applied');
      // (c-2) 서버가 게시에 실패했다 → 서버는 임시 사본까지 되돌렸다(failed) — 이 브라우저에만 있다
      fault = 'publish_failed';
      assert.equal(await save('1992', 'KR'), '✓저장했습니다서버에 임시 사본을 올리지 못했습니다 — 로그인하기 전에 이 브라우저를 지우면 이 값은 되찾을 수 없습니다. 등록부에도 반영하지 못했습니다 — 잠시 뒤 다시 저장하세요.');
      await waitText(up, '#attrState', '이 브라우저에만 있습니다', 10_000);
      assert.equal((await acct()).activeCf_u, cf0, '게시가 실패한 은퇴인데 자격증명이 내려갔다');
      await shot(up, 'user_attr_saved_not_applied_local');
      { const card = `${await text(up, '#attrCardVerdict')} ${await text(up, '#attrState')}`; assert.ok(!/세션|만료/.test(card), `저장 문장이 세션을 말한다: ${card}`); }
      // (c-3) 사본이 없는 계정(vault_empty — 사본 기능 전에 발급된 계정·시연 덮어쓰기 발급): 내릴 자격증명을 정할 수 없고 임시 사본도 둘 수 없다 — 다시 저장해도 같으므로 "다시 저장하면" 을 말하지 않는다(재검토 N4, 2026-12-15)
      fault = 'empty';
      for (const y of ['1994', '1995']) {
        assert.equal(await save(y, 'KR'), '✓저장했습니다서버에 임시 사본을 올리지 못했습니다 — 로그인하기 전에 이 브라우저를 지우면 이 값은 되찾을 수 없습니다. 등록부에는 아직 반영하지 못했습니다 — 이 계정은 서버에 사본이 없어 다시 저장해도 같고, 이 브라우저에서 다음에 로그인할 때 반영됩니다.', `${y}: 사본 없는 계정의 저장 문장`);
        assert.equal((await acct()).activeCf_u, cf0, '사본 없는 계정의 저장인데 자격증명이 내려갔다');
      }
      await waitText(up, '#attrState', '이 브라우저에만 있습니다', 10_000);
      await shot(up, 'user_attr_saved_no_copy');
      // (M-4) 거울을 붙잡고 저장 → 자격증명이 내려가고 거울은 옛 root — 그동안 /user 에서 옛 세션(zkONE)으로 보내면 기다린다
      fault = null; hold();
      assert.equal(await save('1993', 'JP'), '✓저장했습니다응용 체인 반영이 늦습니다 — 잠시 뒤부터 적용됩니다.');
      assert.equal((await acct()).activeCf_u, null, '저장이 자격증명을 내리지 않았다');
      const rs = Object.entries((await idbDump(up)).sessions ?? {}).find(([, x]) => String(x.arid) === String(info1.arid))?.[0]; assert.ok(rs, '시험 전제: zkONE 세션이 남아 있다');
      await up.waitForFunction((x) => [...document.querySelectorAll('#txSession option')].some((o) => o.value === x), rs, { timeout: 15_000 });
      await up.selectOption('#txSession', rs); await up.fill('#txTo', '0x000000000000000000000000000000000000dEaD'); await up.fill('#txValue', TX_AMT); await up.fill('#txData', '0x');
      const g0 = U.hits.get;
      await up.click('#txBtn');
      await waitText(up, '#txVerdict', '등록부 반영을 기다리는 중…', 30_000);
      await shot(up, 'user_tx_registry_wait');
      await up.waitForTimeout(3000);
      release();   // 거울을 따라오게 한다(자동 중계)
      await waitText(up, '#txVerdict', '계정이 거래를 받지 않았습니다', 120_000);
      { const tv = await flat(up, '#txVerdict');
        for (const want of ['이 세션을 만든 자격증명이 등록부에 없습니다 — 그 뒤 속성을 바꿔 저장했거나, 계정이 폐기됐거나, 다른 기기의 로그인이 자격증명을 바꿨습니다.', '서비스 화면 맨 위의 "로그아웃" 을 누른 뒤 다시 로그인하면 지금의 속성으로 새 세션을 만듭니다.']) assert.ok(tv.includes(want), `"${want}" 가 없다: ${tv}`);
        const a = await up.$eval('#txVerdict a', (x) => ({ href: x.href, title: x.title })); assert.equal(a.href, `${EXPLORER}/tx/${a.title}`);
        assert.equal((await chainRead.getTransactionReceipt(a.title))?.status, 0, '거절된 거래가 체인에 실패한 거래로 남지 않았다');
        await up.waitForFunction((h) => [...document.querySelectorAll('#txsList tr')].some((tr) => [...tr.querySelectorAll('code')].some((c) => c.title === h) && tr.textContent.includes('거절됨(StaleRegistryRoot)')), a.title, { timeout: 20_000 }); }
      assert.equal(U.hits.get - g0, 1, `기다리는 동안 패스키를 다시 물었다: ${j(U.hits)}`);
      assert.ok((await idbDump(up)).sessions?.[rs], '거절된 뒤 지갑이 그 세션을 지웠다(2026-12-18 부터 남는다)');
      await shot(up, 'user_tx_rejected_stale');
      await up.close(); await rpPage.close();
    } finally { release(); await U.ctx.unroute('**/cia/wrapper/vault', vaultFault).catch(() => {}); await U.ctx.close(); await cia.adminPost('/cia/account/delete', { uid: uidU }).catch(() => {}); }
  });
  // 2026-12-15(미뤄 둔 Minor A3 — 셀프 피드백 3 재검토 M5): 화면 시험이 없던 두 길.
  // ① cred_pending(자격증명 기록만 바뀌고 이 세션의 리프는 등록부에 그대로): 사본 읽기만 끊어 내리지 못한 저장 → zkTWO 로그인이 그 속성(US)으로 맞춘 뒤 조건으로 실패(발급 전) →
  //    열어 둔 zkONE 에서 출금. 세션을 지우지 않는 사유라 로그인 그대로, 체인·중계에 아무것도 가지 않고, 판정이 공개 값뿐이라 패스키를 묻지 않는다(재검토 N2). 고장은 시험 쪽 가로채기뿐이다
  await t('자격증명 기록만 바뀐 세션(cred_pending): 내리지 못한 저장 → zkTWO 로그인이 발급 전에 실패 → 열린 zkONE 의 출금 — 결과 칸에 그 사유의 세 문장, 로그인 그대로, 패스키 0번·중계 0번·체인에 그 계정으로 간 거래 없음, 지갑에 세션이 남는다', async () => {
    const P = await newBrowserWith('c7'.repeat(32)), uidP = uidOf(google.provider, 'google-user-pend');
    const asP = () => { google.setNextSub('google-user-pend'); google.setNextClaims({ email: 'pia@example.com', email_verified: true }); };
    const acct = async () => (await accounts()).find((x) => String(x.uid) === uidP);
    let getFault = false;
    const vaultGetFault = async (route) => { let op = null; try { op = JSON.parse(route.request().postData() ?? '{}').op; } catch { op = null; } return getFault && op === 'get' ? route.abort('connectionrefused') : route.continue(); };
    try {
      asP(); const { rpPage: one, popup } = await startLogin(P.ctx, rp); await waitText(one, '#verdict', '로그인 성공', 120_000);
      const leaf0 = (await acct()).registryLeaf; assert.notEqual(leaf0, '0', '시험 전제: 살아 있는 자격증명');
      await P.ctx.route('**/cia/wrapper/vault', vaultGetFault);
      const up = await openUser(await P.ctx.newPage()); await up.waitForSelector('#wa_country');
      getFault = true;
      await up.fill('#wa_birthYear', '1990'); await up.selectOption('#wa_country', 'US'); await up.click('#attrSaveBtn');
      await waitText(up, '#attrCardVerdict', '다만 등록부에는 아직 반영하지 못했습니다', 150_000);
      getFault = false;
      assert.equal((await acct()).registryLeaf, leaf0, '시험 전제: 내리지 못한 저장이다(자격증명이 그대로)');
      // zkTWO(허용 국가 KR·JP) 로그인 — 임시 사본(US)으로 맞춘 뒤 조건 거절(발급 전)
      asP(); { const { rpPage: two } = await startLogin(P.ctx, rp2); await settle(two); const v = await flat(two, '#verdict'); assert.ok(!v.includes('로그인 성공'), `시험 전제: zkTWO 로그인이 실패해야 한다 — ${v}`); await two.close(); }
      const d0 = await idbDump(up);
      assert.equal(d0.registration?.userCred ?? null, null, '시험 전제: 이 브라우저의 자격증명 기록이 바뀌었다');
      assert.equal((await acct()).registryLeaf, leaf0, '시험 전제: 세션의 자격증명이 등록부에 살아 있다');
      const [rs1, s1] = Object.entries(d0.sessions ?? {}).find(([, x]) => String(x.arid) === String(info1.arid)) ?? []; assert.ok(rs1, '시험 전제: zkONE 세션');
      const account = s1.account ?? (await accountAddr(info1.factoryAddress, s1.PPID));
      const b0 = await chainRead.getBlockNumber(), g0 = P.hits.get, n0 = P.reqs.length;
      await one.bringToFront(); await one.evaluate(() => { const v = document.getElementById('txVerdict'); v.__verdictArgs = null; v.className = ''; v.textContent = ''; });
      await one.fill('#txValue', TX_AMT); await one.click('#txBtn');
      await one.waitForFunction(() => { const v = document.getElementById('txVerdict'); return v.classList.contains('bad') || v.classList.contains('ok'); }, null, { timeout: 120_000 });
      const tv = await flat(one, '#txVerdict');
      for (const want of ['지금은 이 세션으로 증명할 수 없습니다', '저장한 속성이 다음 로그인을 기다리는 동안 이 브라우저는 이 세션을 만든 자격증명으로 증명하지 못합니다 — 아무것도 보내지 않았고 잔액은 그대로입니다.', '그 서비스에서 로그아웃한 뒤 다시 로그인하세요 — 지금의 속성이 그 서비스의 조건에 맞으면 새 세션을 만듭니다.'])
        assert.ok(tv.includes(want), `"${want}" 가 없다: ${tv}`);
      assert.ok(!/등록부에 없|폐기|만료/.test(tv), `cred_pending 인데 내려갔다·만료됐다고 한다: ${tv}`);
      await shot(one, 'rp_tx_cred_pending');
      // 로그인 그대로(세션을 끝내지 않는 사유), 결과 칸은 그 동작의 칸에만
      const st = await one.evaluate(async () => ({ login: document.getElementById('loginBtn').checkVisibility(), assets: document.getElementById('assetsLoggedIn').checkVisibility(), me: (await fetch('/api/rp/me')).status, saved: localStorage.getItem('mode3.rp.session') !== null }));
      assert.deepEqual(st, { login: false, assets: true, me: 200, saved: true }, j(st));
      assert.equal(P.hits.get - g0, 0, `cred_pending 을 알리려고 패스키를 물었다: ${j(P.hits)}`);
      assert.equal(P.reqs.slice(n0).filter((r) => r.method === 'POST' && r.url.endsWith('/api/mode3/relay')).length, 0, '중계로 보냈다');
      assert.deepEqual(await txsTo(b0, account), [], '체인에 그 계정으로 간 거래가 있다');
      assert.ok((await idbDump(up)).sessions?.[rs1], '지갑이 그 세션을 지웠다');
      await up.close(); await one.close();
    } finally { await P.ctx.unroute('**/cia/wrapper/vault', vaultGetFault).catch(() => {}); await P.ctx.close(); await cia.adminPost('/cia/account/delete', { uid: uidP }).catch(() => {}); }
  });
  // ② 끝낸 옛 세션: 속성 저장으로 자격증명이 내려간 세션을 /user 에서 "이 세션 끝내기" 한 뒤 서비스에서 출금 — 지갑은 옛 증명(표시)을 내고, 계정이 root 보다 먼저 세션 끝을 봐 SessionBounded 로 거절한다
  await t('끝낸 옛 세션의 출금: 로그인 → 속성 저장(자격증명이 내려감) → /user "이 세션 끝내기" → 서비스 출금 — 체인이 SessionBounded 로 거절(영수증 status 0, 그 블록에 건 호출의 되돌림 이름), 결과 칸의 끝낸 세션 문장·거래 링크, 로그인 그대로·지갑에 그 세션이 남는다(2026-12-18)', async () => {
    const E = await newBrowserWith('c8'.repeat(32)), uidE = uidOf(google.provider, 'google-user-endold');
    const asE = () => { google.setNextSub('google-user-endold'); google.setNextClaims({ email: 'eun@example.com', email_verified: true }); };
    const acct = async () => (await accounts()).find((x) => String(x.uid) === uidE);
    try {
      asE(); const { rpPage: one, popup } = await startLogin(E.ctx, rp); await waitText(one, '#verdict', '로그인 성공', 120_000);
      const cf0 = (await acct()).activeCf_u; assert.ok(cf0, '시험 전제: 살아 있는 자격증명');
      const up = await openUser(await E.ctx.newPage()); await up.waitForSelector('#wa_country');
      await up.fill('#wa_birthYear', '1990'); await up.selectOption('#wa_country', 'KR'); await up.click('#attrSaveBtn'); await waitText(up, '#attrCardVerdict', '저장했습니다', 150_000);
      assert.equal((await acct()).activeCf_u, null, '시험 전제: 저장이 자격증명을 내렸다');
      const { r_s, s } = await endSessionOnHome(up, info1.arid);
      await waitText(up, '#sessionVerdict', 'zkONE 세션을 끝냈습니다', 60_000);
      assert.equal(String(s.credential?.Cf_u), String(cf0), '시험 전제: 끝낸 세션은 내려간 자격증명의 것');
      const account = s.account ?? (await accountAddr(info1.factoryAddress, s.PPID));
      const ss = await consoleH.session({ account, pk_i: s.pk_i }); assert.equal(ss.ended, true, j(ss));
      const rj = await withdrawRejected(one, E.ctx);
      await shot(one, 'rp_tx_rejected_bounded_old_session');
      assert.ok(rj.text.includes(`계정이 이 세션 키의 거래를 받지 않았습니다 — 이 세션 키의 끝내기가 계정에 적혀 있습니다(c = ${ss.c}). 이 세션 키의 거래는 nonce ${ss.c} 부터 받지 않습니다.`), rj.text);
      assert.ok(rj.text.includes('잔액은 그대로입니다'), rj.text);
      assert.match(rj.link?.title ?? '', /^0x[0-9a-f]{64}$/, j(rj)); assert.equal(rj.link.href, `${EXPLORER}/tx/${rj.link.title}`);
      const rc = await chainRead.getTransactionReceipt(rj.link.title);
      assert.equal(rc?.status, 0, '거절된 거래가 체인에 실패한 거래로 남지 않았다');
      assert.equal(String(rc.to).toLowerCase(), String(account).toLowerCase(), '그 계정으로 간 거래가 아니다');
      assert.equal(await revertNameOf(rj.link.title), 'SessionBounded', '체인의 되돌림 이름이 SessionBounded 가 아니다');
      assertStillLoggedIn(rj, '끝낸 옛 세션의 출금 뒤'); assert.equal(rj.popupSaw, true, '승인 창이 거절을 말하지 않았다');
      await up.bringToFront(); await up.waitForTimeout(2500);
      { const d = await idbDump(up); assert.ok(d.sessions?.[r_s], '거절된 뒤 지갑이 세션을 지웠다'); assert.equal(d.txs.find((x) => x.txHash === rj.link.title)?.rejected, 'SessionBounded', j(d.txs.at(-1))); }
      await up.close();
    } finally { await E.ctx.close(); await cia.adminPost('/cia/account/delete', { uid: uidE }).catch(() => {}); }
  });
  // 2026-12-12(후속 — 등록부가 바뀌어 거절된 입금·구매를 승인 창으로 다시 확인): 시험 도우미. 서비스 화면이 낸 장부 요청(입금·구매)과 다시 확인 요청, 다음 패스키 확인 한 번을 늦추기
  const ledgerPosts = (B) => B.reqs.filter((r) => r.method === 'POST' && r.url.endsWith('/api/mode3/ledger') && /"body":"(deposit|buy):/.test(r.body));
  const revalPosts = (B) => B.reqs.filter((r) => r.method === 'POST' && r.url.endsWith('/api/mode3/revalidate'));
  const slowPasskeyOnce = async (ctx, ms) => {
    await ctx.addInitScript(() => { const g = navigator.credentials.get.bind(navigator.credentials); navigator.credentials.get = (o) => { let d = null; try { d = localStorage.getItem('__slowOnce'); if (d) localStorage.removeItem('__slowOnce'); } catch { d = null; } return d ? new Promise((r) => setTimeout(r, Number(d))).then(() => g(o)) : g(o); }; });
    const wp = await ctx.newPage(); await wp.goto(`${wallet.base}/`); await wp.evaluate((v) => localStorage.setItem('__slowOnce', String(v)), ms); await wp.close();
  };
  // D10: 정직한 경합 — 준비와 전송 사이에 다른 사용자의 저장으로 등록부 root 가 바뀌면(내 자격증명은 그대로) 중계가 표시 없는 StaleRegistryRoot 로 미리 거절하고, 승인 창이 한 번
  // 자동으로 다시 준비해 보낸다: 성공, 세션 유지, 실패 문장 없음, 체인에 실패 거래 없음. 그 뒤 움직이는 장부 요청(입금)은 root 가 달라 revalidate_required(스펙 §8)
  // → 2026-12-12(후속): 승인 창으로 다시 확인하고 그 입금을 이어 보낸다(로그인 유지). 그전(12-11)에는 결과 칸의 사유와 로그아웃된 화면이었다
  await t('정직한 경합: 출금의 준비와 전송 사이에 다른 사용자가 속성을 저장하면 승인 창이 한 번 자동으로 다시 해 성공(세션 유지·실패 문장 없음); 그 뒤 입금은 revalidate_required → 승인 창이 한 번(패스키 한 번) 다시 확인하고 그 입금을 이어 보내 평소의 결과, 로그인 유지 — 그동안 출금은 잠기고 구매·잔액은 보낸다(D2 — 구매는 다시 확인을 같이 기다려 이어 보내고, 잔액은 그 칸에 다시 확인 중 문장을 남긴 채 보인다), 이어서 구매는 창 없이 된다(후속 사례 1·7)', async () => {
    const J = await newBrowserWith('b3'.repeat(32)), K = await newBrowserWith('b4'.repeat(32)), uidJ = uidOf(google.provider, 'google-user-raceJ'), uidK = uidOf(google.provider, 'google-user-raceK');
    const asJ = () => { google.setNextSub('google-user-raceJ'); google.setNextClaims({ email: 'jay@example.com', email_verified: true }); }, asK = () => { google.setNextSub('google-user-raceK'); google.setNextClaims({ email: 'kim@example.com', email_verified: true }); };
    try {
      asK(); { const { rpPage, popup } = await startLogin(K.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000); await rpPage.close(); }
      const kp = await openUser(await K.ctx.newPage()); await kp.waitForSelector('#wa_country'); await kp.fill('#wa_birthYear', '1977'); await kp.selectOption('#wa_country', 'DE');
      asJ(); const { rpPage, popup } = await startLogin(J.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
      // D2(2026-12-22): 아래에서 다시 확인하는 동안 누르는 구매가 원화 부족으로 끝나지 않게 먼저 한 번 입금해 둔다(등록부가 바뀌기 전 — 창 없이 된다)
      await rpPage.click('#depositBtn'); await rpPage.waitForFunction(() => document.getElementById('ledgerVerdict').classList.contains('ok'), null, { timeout: 30_000 });
      const relays = []; let raceErr = null;   // 가로채는 처리기 안의 오류는 프로세스를 죽인다 — 모아 두었다가 아래에서 던진다
      await J.ctx.route('**/api/mode3/relay', async (route) => {
        try {
          const body = JSON.parse(route.request().postData() ?? '{}');
          if (!relays.length) { await kp.bringToFront(); await kp.click('#attrSaveBtn'); await waitText(kp, '#attrCardVerdict', '저장했습니다', 150_000); }   // 준비는 끝났고 아직 보내지 않았다 — 다른 사용자의 저장(은퇴·게시)이 root 를 바꾼다
          const res = await route.fetch(); const out = await res.json(); relays.push({ body, out }); await route.fulfill({ response: res, json: out });
        } catch (e) { raceErr ??= e; await route.continue().catch(() => {}); }
      });
      const g0 = J.hits.get, n0 = (await chainRead.getBlockNumber());
      await rpPage.bringToFront(); await rpPage.fill('#txValue', TX_AMT); await fundShown(rpPage); await rpPage.click('#txBtn');
      await rpPage.waitForFunction(() => { const v = document.getElementById('txVerdict'); return v.classList.contains('ok') || v.classList.contains('bad'); }, null, { timeout: 240_000 });
      await J.ctx.unroute('**/api/mode3/relay');
      if (raceErr) throw raceErr;
      const tv = await flat(rpPage, '#txVerdict');
      assert.ok(tv.includes('보냈습니다') && !/실패|거절/.test(tv), `자동으로 다시 하지 않았다: ${tv} | ${j(relays.map((x) => x.out))}`);
      assert.equal(relays.length, 2, j(relays.map((x) => x.out)));
      assert.deepEqual([relays[0].out.reason, relays[0].out.detail], ['relay_gas', 'StaleRegistryRoot'], j(relays[0].out)); assert.equal(relays[0].body.expectReject, undefined, '정직한 경합에 표시를 실었다');
      assert.equal(relays[1].out.ok, true, j(relays[1].out)); assert.equal(relays[1].out.rejected, undefined);
      assert.equal(J.hits.get - g0, 1, `다시 하는 데 패스키를 또 물었다: ${j(J.hits)}`);
      assert.equal(await rpPage.evaluate(() => document.getElementById('loginBtn').checkVisibility()), false, '세션이 끝났다(로그아웃 상태)');
      { let failedTx = 0; for (let b = n0 + 1; b <= (await chainRead.getBlockNumber()); b++) { const blk = await chainRead.getBlock(b, true); for (const h of blk?.transactions ?? []) { const rc = await chainRead.getTransactionReceipt(typeof h === 'string' ? h : h.hash); if (rc?.status === 0) failedTx++; } } assert.equal(failedTx, 0, '정직한 경합이 체인에 실패 거래를 남겼다'); }
      await shot(rpPage, 'rp_honest_race_ok');
      // 입금(2026-12-12 후속 — 거절되면 승인 창으로 다시 확인, 그전에는 결과 칸의 사유 + 로그아웃된 화면이었다): 로그인 뒤 등록부 root 가 바뀌어 서비스가 revalidate_required 로
      // 거절하면 승인 창이 한 번 열려 패스키 한 번으로 다시 확인하고(지갑이 새 root 로 다시 증명, 서비스가 세션을 다시 묶는다) 원래 입금을 새 본문으로 한 번 다시 보낸다 —
      // 평소의 입금 결과, 로그인 유지, 띠 없음. 다시 확인하는 동안 입금·구매를 눌러도 창이 하나 더 열리거나 요청이 나가지 않는다(사례 7). 이어서 구매는 창 없이 된다
      await slowPasskeyOnce(J.ctx, 4000);   // 다음 패스키 확인을 4초 늦춘다 — 그동안 승인 창의 문장을 보고 연타한다
      const krwNow = () => rpPage.evaluate(() => Number((document.querySelector('.balance-list li[data-asset="KRW"] .bal-amt')?.textContent ?? '').replace(/[^0-9]/g, '')));
      const g1 = J.hits.get, l0 = ledgerPosts(J).length, rv0 = revalPosts(J).length, krw0 = await krwNow();
      const [rvPopup] = await Promise.all([J.ctx.waitForEvent('page', { timeout: 30_000 }), rpPage.click('#depositBtn')]);
      await waitText(rvPopup, '#authStatus', '등록부가 바뀌어 다시 확인하는 중', 20_000);
      assert.match(await text(rvPopup, '#authTitle'), /^zk\S+ — 다시 확인$/);
      await shot(rvPopup, 'popup_revalidating');
      { const st = await flat(rpPage, '#ledgerVerdict'); assert.ok(st.includes('승인 창에서 다시 확인하는 중입니다'), st); }
      // D2(2026-12-22): 다시 확인하는 동안에도 구매·잔액은 보낸다 — 구매는 revalidate_required 를 받아 같은 다시 확인(창 하나)을 기다렸다 이어 보내고, 잔액은 그 칸에 다시 확인 중 문장을
      // 남긴 채 결과를 보인다. 입금(같은 버튼 — 아직 진행 중)·출금(창이 필요한 동작)은 지금처럼 보내지 않고 창을 더 열지 않는다
      const ledgerOuts = []; const onResp = async (r) => { try { if (r.request().method() === 'POST' && r.url().endsWith('/api/mode3/ledger')) ledgerOuts.push({ body: JSON.parse(r.request().postData() ?? '{}').body, out: await r.json() }); } catch { /* 닫힌 창 */ } };
      rpPage.on('response', onResp);
      { const more = []; const onPage = (p) => more.push(p); J.ctx.on('page', onPage);
        await rpPage.bringToFront(); await rpPage.fill('#buyAmount', '0.001'); await rpPage.click('#buyBtn'); await rpPage.click('#depositBtn'); await rpPage.click('#txBtn');
        await rpPage.click('#balanceBtn'); await rpPage.waitForFunction(() => document.getElementById('ledgerVerdict').textContent.includes('잔액'), null, { timeout: 10_000 });
        { const st = await flat(rpPage, '#ledgerVerdict'); assert.ok(st.includes('승인 창에서 다시 확인하는 중입니다'), `다시 확인하는 동안의 잔액 결과가 다시 확인 중 문장을 지웠다: ${st}`); }
        await rpPage.waitForTimeout(1000);
        J.ctx.off('page', onPage);
        assert.equal(more.length, 0, '다시 확인하는 동안 승인 창이 하나 더 열렸다');
        assert.deepEqual(ledgerPosts(J).slice(l0).map((r) => JSON.parse(r.body).body.split(':')[0]), ['deposit', 'buy'], `다시 확인하는 동안 나간 요청: ${j(ledgerPosts(J).slice(l0).map((r) => r.body))}`); }
      // 둘 다 다시 보낸 뒤(입금·구매가 각각 두 번 — 거절된 본문 하나, 새 본문 하나) 결과 칸은 나중에 끝난 쪽이다
      await rpPage.waitForFunction(() => { const v = document.getElementById('ledgerVerdict'); return (v.classList.contains('ok') || v.classList.contains('bad')) && !v.textContent.includes('다시 확인하는 중'); }, null, { timeout: 120_000 });
      for (let i = 0; i < 40 && ledgerOuts.filter((x) => /^(deposit|buy):/.test(x.body) && x.out?.ok).length < 2; i++) await rpPage.waitForTimeout(250);
      rpPage.off('response', onResp);
      { const lv = await flat(rpPage, '#ledgerVerdict'); assert.ok((lv.startsWith('✓입금 완료') && lv.includes('원을 입금했습니다')) || lv.startsWith('✓구매 완료'), lv); assert.equal(/세션|만료|로그인|등록부/.test(lv), false, `결과에 덧붙인 안내가 있다: ${lv}`); }
      assert.equal(J.hits.get - g1, 1, `다시 확인에 패스키를 한 번이 아니게 물었다: ${j(J.hits)}`);
      const bought = ledgerOuts.find((x) => /^buy:/.test(x.body) && x.out?.ok); assert.ok(bought, `구매가 다시 확인 뒤에 처리되지 않았다: ${j(ledgerOuts.map((x) => [x.body, x.out?.reason ?? x.out?.ok]))}`);
      const cost = Number(String(bought.out.costKrw).replace(/[^0-9]/g, ''));
      assert.equal(await krwNow(), krw0 + 1_000_000 - cost, '입금·구매가 정확히 한 번씩 반영되지 않았다(fix round 1 M-5(b))');
      { const bal = await rpPage.evaluate(async () => (await (await fetch('/api/mode3/ledger', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ body: 'balance' }) })).json()).balance?.ledger?.KRW); assert.equal(Number(String(bal).replace(/[^0-9]/g, '')), krw0 + 1_000_000 - cost, `서비스 장부: ${bal}`); }
      assert.equal(revalPosts(J).length, rv0 + 1, '서비스에 다시 확인을 한 번 보내지 않았다');
      { const rvBody = JSON.parse(revalPosts(J).at(-1).body); assert.deepEqual(Object.keys(rvBody).sort(), ['proof', 'publicSignals', 'r_s', 'sig']); }
      { const sent = ledgerPosts(J).slice(l0).map((r) => JSON.parse(r.body).body), dep = sent.filter((b) => /^deposit:\d+$/.test(b)), buy = sent.filter((b) => /^buy:/.test(b));
        assert.equal(dep.length, 2, j(sent)); assert.equal(buy.length, 2, j(sent)); assert.notEqual(dep[1], dep[0], '다시 보낸 본문이 거절된 본문과 같다(시각을 새로 넣지 않았다)'); assert.notEqual(buy[1], buy[0]); }
      { const st = await rpPage.evaluate(async () => ({ bar: document.getElementById('sessionBar') !== null, login: document.getElementById('loginBtn').checkVisibility(), me: (await fetch('/api/rp/me')).status }));
        assert.deepEqual(st, { bar: false, login: false, me: 200 }, j(st)); }
      await shot(rpPage, 'rp_deposit_after_recheck'); await rpPage.setViewportSize({ width: 390, height: 800 }); await shot(rpPage, 'narrow_rp_deposit_after_recheck'); await rpPage.setViewportSize({ width: 1280, height: 720 });
      { const more = []; const onPage = (p) => more.push(p); J.ctx.on('page', onPage);
        await rpPage.fill('#buyAmount', '0.001'); await rpPage.click('#buyBtn');
        await rpPage.waitForFunction(() => { const v = document.getElementById('ledgerVerdict'); return (v.classList.contains('ok') || v.classList.contains('bad')) && !v.textContent.includes('입금'); }, null, { timeout: 60_000 });
        J.ctx.off('page', onPage);
        const lv = await flat(rpPage, '#ledgerVerdict'); assert.ok(lv.startsWith('✓구매 완료'), lv); assert.equal(more.length, 0, '다시 확인한 뒤의 구매가 승인 창을 열었다'); }
      // 새로 고쳐도 로그인 상태다(서비스가 세션을 다시 묶었다)
      await rpPage.reload(); await rpPage.waitForFunction(() => document.getElementById('logoutBtn')?.checkVisibility(), null, { timeout: 15_000 }); await rpPage.waitForTimeout(2500);
      assert.equal(await rpPage.evaluate(() => document.getElementById('loginBtn').checkVisibility()), false, '새로 고치니 로그아웃 상태다');
      await rpPage.close(); await kp.close();
    } finally { await J.ctx.close(); await K.ctx.close(); for (const u of [uidJ, uidK]) await cia.adminPost('/cia/account/delete', { uid: u }).catch(() => {}); }
  });
  // 2026-12-22(사용자 결정 D3): 등록부가 두 번 연달아 바뀐 경합 — 첫 시도는 지금처럼 조용히 다시 하고(거래 없음), 다시 보낸 둘째 시도에는 표시(expectReject)를 달아 그것도 경합이면
  // 서비스가 그 거래를 실제로 내서 계정이 StaleRegistryRoot 로 거절한다. 문장은 "자격증명이 내려갔다" 가 아니라 "증명을 만든 뒤 등록부가 바뀌었다 — 다시 보내면 된다"(이 세션의
  // 자격증명은 등록부에 그대로다). 서비스 결과 칸·/user "보낸 트랜잭션" 이 같은 말, 로그인 그대로. 그전에는 둘째 시도도 거래 없이 relay_gas 로 끝났다
  await t('D3 두 번 연달아 바뀐 경합: 다시 보낸 둘째 시도에 표시 → 계정이 체인에서 StaleRegistryRoot 로 거절(거래 링크) — 서비스 결과 칸·/user 표가 "등록부가 바뀌었다·자격증명은 그대로" 로 말하고 로그인 그대로; 같은 버튼으로 다시 보내면 보낸다', async () => {
    const J = await newBrowserWith('f3'.repeat(32)), K = await newBrowserWith('f4'.repeat(32)), L = await newBrowserWith('f5'.repeat(32));
    const uidJ = uidOf(google.provider, 'google-user-race2J'), uidK = uidOf(google.provider, 'google-user-race2K'), uidL = uidOf(google.provider, 'google-user-race2L');
    const as = (sub, email) => () => { google.setNextSub(sub); google.setNextClaims({ email, email_verified: true }); };
    const asJ = as('google-user-race2J', 'jay2@example.com'), asK = as('google-user-race2K', 'kim2@example.com'), asL = as('google-user-race2L', 'lee2@example.com');
    const RACED = '블록에 실리기 전에 등록부가 바뀌어';
    try {
      // 등록부를 바꿀 다른 사용자 둘(K·L) — 속성 저장은 그 사용자의 자격증명을 내리므로 한 사람의 둘째 저장은 등록부를 바꾸지 않는다. 그래서 두 번의 변경은 서로 다른 사용자의 저장이다
      const pages = {};
      for (const [B, asX, k] of [[K, asK, 'K'], [L, asL, 'L']]) {
        asX(); { const { rpPage } = await startLogin(B.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000); await rpPage.close(); }
        pages[k] = await openUser(await B.ctx.newPage()); await pages[k].waitForSelector('#wa_country');
      }
      /** 다른 사용자의 속성 저장 — 등록부 root 가 바뀐다(J 의 자격증명은 그대로) */
      const kSave = async (who) => {
        const kp = pages[who]; await kp.bringToFront();
        await kp.fill('#wa_birthYear', '1978'); await kp.selectOption('#wa_country', 'DE'); await kp.click('#attrSaveBtn'); await waitText(kp, '#attrCardVerdict', '저장했습니다', 150_000);
      };
      asJ(); const { rpPage } = await startLogin(J.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
      const relays = []; let raceErr = null;   // 가로채는 처리기 안의 오류는 프로세스를 죽인다 — 모아 두었다가 아래에서 던진다
      await J.ctx.route('**/api/mode3/relay', async (route) => {
        try {
          const body = JSON.parse(route.request().postData() ?? '{}');
          if (relays.length < 2) await kSave(relays.length ? 'L' : 'K');   // 준비는 끝났고 아직 보내지 않았다 — 두 번 다 다른 사용자의 저장이 root 를 바꾼다
          const res = await route.fetch(); const out = await res.json(); relays.push({ body, out }); await route.fulfill({ response: res, json: out });
        } catch (e) { raceErr ??= e; await route.continue().catch(() => {}); }
      });
      const g0 = J.hits.get;
      await rpPage.bringToFront(); await rpPage.fill('#txValue', TX_AMT); await fundShown(rpPage); await rpPage.click('#txBtn');
      await rpPage.waitForFunction(() => { const v = document.getElementById('txVerdict'); return v.classList.contains('ok') || v.classList.contains('bad'); }, null, { timeout: 360_000 });
      await J.ctx.unroute('**/api/mode3/relay');
      if (raceErr) throw raceErr;
      assert.equal(relays.length, 2, j(relays.map((x) => x.out)));
      assert.deepEqual([relays[0].out.reason, relays[0].out.detail, relays[0].body.expectReject], ['relay_gas', 'StaleRegistryRoot', undefined], j(relays[0]));
      assert.equal(relays[1].body.expectReject, 'StaleRegistryRoot', `다시 보낸 둘째 시도에 표시가 없다: ${j(relays[1].body)}`);
      assert.equal(relays[1].out.ok, true, `둘째 시도의 거래를 내지 않았다: ${j(relays[1].out)}`); assert.equal(relays[1].out.rejected, 'StaleRegistryRoot', j(relays[1].out));
      const txHash = relays[1].out.txHash;
      { const rc = await chainRead.getTransactionReceipt(txHash); assert.equal(rc?.status, 0, '둘째 시도가 체인에서 거절된 거래로 남지 않았다'); assert.equal(await revertNameOf(txHash), 'StaleRegistryRoot'); }
      const tv = await flat(rpPage, '#txVerdict');
      assert.ok(tv.startsWith('✕') && tv.includes(RACED) && tv.includes('자격증명은 등록부에 그대로') && tv.includes('로그아웃할 필요는 없습니다'), `서비스 결과 칸: ${tv}`);
      assert.equal(/속성을 바꿔 저장했거나|계정이 폐기됐거나/.test(tv), false, `경합의 거절을 내려간 자격증명으로 말한다: ${tv}`);
      assert.equal(await rpPage.evaluate((h) => [...document.querySelectorAll('#txVerdict a, #txVerdict code')].some((e) => e.title === h), txHash), true, '결과 칸에 그 거래의 링크가 없다');
      assert.equal(J.hits.get - g0, 1, `패스키를 한 번이 아니게 물었다: ${j(J.hits)}`);
      assert.equal(await rpPage.evaluate(() => document.getElementById('loginBtn').checkVisibility()), false, '로그아웃 상태가 됐다');
      await shot(rpPage, 'rp_registry_raced_twice');
      // /user "보낸 트랜잭션": 거절됨(StaleRegistryRoot) + 같은 까닭
      { const up = await openUser(await J.ctx.newPage());
        const t0 = Date.now(); let row = null;
        for (;;) { row = await up.evaluate((h) => { for (const tr of document.querySelectorAll('#txsList tbody tr')) if ([...tr.querySelectorAll('code')].some((c) => c.title === h)) return tr.cells[tr.cells.length - 1].textContent ?? ''; return null; }, txHash); if (row && row.includes('StaleRegistryRoot')) break; if (Date.now() - t0 > 30_000) throw new Error(`보낸 트랜잭션 줄: ${row}`); await up.waitForTimeout(500); }
        assert.ok(row.includes('거절됨(StaleRegistryRoot)') && row.includes(RACED) && !/속성을 바꿔 저장했거나/.test(row), `/user 표: ${row}`);
        await shot(up, 'user_txs_registry_raced'); await up.close(); }
      // 같은 버튼으로 다시 보내면 지금의 등록부로 증명을 새로 만들어 보낸다
      await rpPage.bringToFront(); await rpPage.click('#txBtn');
      await rpPage.waitForFunction(() => { const v = document.getElementById('txVerdict'); return v.classList.contains('ok') || v.classList.contains('bad'); }, null, { timeout: 240_000 });
      { const v = await flat(rpPage, '#txVerdict'); assert.ok(v.startsWith('✓') && v.includes('보냈습니다'), `다시 보낸 출금: ${v}`); }
      await rpPage.close();
    } finally { for (const B of [J, K, L]) await B.ctx.close(); for (const u of [uidJ, uidK, uidL]) await cia.adminPost('/cia/account/delete', { uid: u }).catch(() => {}); }
  });
  /** 새 사용자의 첫 로그인(zkONE) — 등록부에 리프가 하나 더해져 root 가 바뀐다(다른 로그인 사용자의 움직이는 요청이 revalidate_required 가 된다). 만든 uid 를 uids 에 넣는다. */
  const newcomer = async (secretHex, sub, uids) => {
    const N = await newBrowserWith(secretHex); uids.push(uidOf(google.provider, sub));
    try {
      google.setNextSub(sub); google.setNextClaims({ email: `${sub}@example.com`, email_verified: true });
      const { rpPage, popup } = await startLogin(N.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
    } finally { await N.ctx.close(); }
  };
  const settled = (page, sel) => page.waitForFunction((s) => { const v = document.getElementById(s); return v.classList.contains('ok') || v.classList.contains('bad'); }, sel, { timeout: 120_000 });
  // 2026-12-18(사용자 지시 "멋대로 로그아웃하지 말고 로그아웃 버튼 누르기 전에는 항상 로그인 상태 유지"): 아래의 "그 세션을 지운다·로그아웃된 화면·세션을 잊는다" 는 바뀌었다 —
  // 지갑은 revoked 로 답하되 세션을 남기고, 화면은 입금 칸의 사유 + 로그인 그대로, 서비스도 세션을 잊지 않아 새로 고쳐도 로그인 그대로다. 다시 눌러도 같은 사유
  // 2026-12-12(후속 사례 3): 내 속성 저장으로 이 세션을 만든 자격증명이 내려갔으면 다시 확인으로 되살아나지 않는다 — 지갑이 revoked 로 답하고 그 세션을 지운다,
  // 서비스에는 다시 확인 요청이 가지 않고(세션이 다시 묶이지 않는다), 화면은 결과 칸의 사유 + 로그아웃된 화면(서비스에 r_s·쿠키 로그아웃)
  // 2026-12-14(셀프 피드백 3 F4): 내려간 것은 공개 값으로 안다 — 승인 창이 패스키를 묻지 않고 끝낸다(그전에는 패스키 한 번 뒤에 거절). 결과 문장·로그아웃·지갑이 그 세션을 지우는 것은 그대로(F3 — 사용자 결정 대기)
  await t('내려간 자격증명(후속 사례 3): 로그인 → /user 에서 속성 저장 → 입금 → 승인 창이 패스키를 묻지 않고 다시 확인하지 못함 → 입금 칸에 자격증명 사유, 로그인 그대로 — 서비스는 다시 확인 요청을 받지 않고 세션을 잊지 않는다, 새로 고쳐도 로그인 그대로, 다시 눌러도 같은 사유', async () => {
    const R = await newBrowserWith('c1'.repeat(32)), uids = [uidOf(google.provider, 'google-user-retR')];
    try {
      google.setNextSub('google-user-retR'); google.setNextClaims({ email: 'ret@example.com', email_verified: true });
      const { rpPage, popup } = await startLogin(R.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
      const rs = await rpPage.evaluate(() => JSON.parse(localStorage.getItem('mode3.rp.session')).r_s);
      { const up = await openUser(await R.ctx.newPage()); await up.waitForSelector('#wa_country'); await up.fill('#wa_birthYear', '1991'); await up.selectOption('#wa_country', 'KR'); await up.click('#attrSaveBtn'); await waitText(up, '#attrCardVerdict', '저장했습니다', 150_000); await up.close(); }
      const g0 = R.hits.get, rv0 = revalPosts(R).length, l0 = ledgerPosts(R).length;
      await rpPage.bringToFront();
      const [rvPopup] = await Promise.all([R.ctx.waitForEvent('page', { timeout: 30_000 }), rpPage.click('#depositBtn')]);
      const popupSaw = rvPopup.waitForFunction(() => (document.getElementById('authStatus')?.textContent ?? '').includes('다시 확인하지 못했습니다'), null, { timeout: 60_000 }).then(() => true, () => false);
      await rpPage.waitForFunction(() => document.getElementById('ledgerVerdict').classList.contains('bad'), null, { timeout: 60_000 });
      assert.equal(await popupSaw, true, '승인 창이 다시 확인하지 못했다고 말하지 않았다');
      const v = (await text(rpPage, '#ledgerVerdict')).replace(/\s+/g, ' ');
      for (const want of ['자격증명을 더 쓸 수 없습니다', '이 세션을 만든 자격증명이 등록부에 없습니다 — 그 뒤 속성을 바꿔 저장했거나, 계정이 폐기됐거나, 다른 기기의 로그인이 자격증명을 바꿨습니다.', '서비스 화면 맨 위의 "로그아웃" 을 누른 뒤 다시 로그인하면 지금의 속성으로 새 세션을 만듭니다.']) assert.ok(v.includes(want), `"${want}" 가 없다: ${v}`);
      assert.equal(/스냅|MetaMask/.test(v), false, v);
      assert.equal(R.hits.get - g0, 0, `내려간 자격증명인데 패스키를 물었다(셀프 피드백 3 F4): ${j(R.hits)}`);
      assert.equal(revalPosts(R).length, rv0, '내려간 자격증명인데 서비스에 다시 확인을 보냈다');
      assert.equal(ledgerPosts(R).length, l0 + 1, '거절된 요청을 다시 보냈다');
      { const st = await rpPage.evaluate(async () => ({ bar: document.getElementById('sessionBar') !== null, login: document.getElementById('loginBtn').checkVisibility(), assets: document.getElementById('assetsLoggedIn').checkVisibility(), me: (await fetch('/api/rp/me')).status, saved: localStorage.getItem('mode3.rp.session') !== null }));
        assert.deepEqual(st, { bar: false, login: false, assets: true, me: 200, saved: true }, j(st)); }
      { const { sessions } = (await rp.get('/api/mode3/sessions')).body; assert.equal((sessions ?? []).some((x) => x.r_s === `${String(rs).slice(0, 8)}…`), true, '서비스가 그 세션을 잊었다'); }
      { const pg = await openUser(await R.ctx.newPage()); assert.equal(Object.keys((await idbDump(pg)).sessions ?? {}).includes(String(rs)), true, '지갑이 그 세션을 지웠다'); await pg.close(); }
      await shot(rpPage, 'rp_recheck_retired'); await rpPage.setViewportSize({ width: 390, height: 800 }); await shot(rpPage, 'narrow_rp_recheck_retired'); await rpPage.setViewportSize({ width: 1280, height: 720 });
      await reloadStaysLoggedIn(rpPage, '내려간 자격증명의 입금이 거절된 뒤');
      // 다시 눌러도 같은 사유(지갑이 세션을 남겨 같은 판정을 공개 값으로 다시 한다)
      { await rpPage.evaluate(() => { const x = document.getElementById('ledgerVerdict'); x.__verdictArgs = null; x.className = ''; x.textContent = ''; });
        await Promise.all([R.ctx.waitForEvent('page', { timeout: 30_000 }), rpPage.click('#depositBtn')]);
        await rpPage.waitForFunction(() => document.getElementById('ledgerVerdict').classList.contains('bad'), null, { timeout: 60_000 });
        const v2 = (await text(rpPage, '#ledgerVerdict')).replace(/\s+/g, ' '); assert.ok(v2.includes('자격증명을 더 쓸 수 없습니다'), v2);
        assert.equal(await rpPage.evaluate(() => document.getElementById('loginBtn').checkVisibility()), false, '다시 누른 입금이 로그아웃시켰다'); }
      await rpPage.close();
    } finally { await R.ctx.close(); for (const u of uids) await cia.adminPost('/cia/account/delete', { uid: u }).catch(() => {}); }
  });
  // 2026-12-12(후속 사례 2): 조건 서비스(zkTWO — 국가·나이 술어를 요구)에서도 같다 — 지갑이 로그인 때 승인한 술어를 다시 실어 증명하므로 서비스의 술어 검사를 통과한다
  // (서비스 화면은 술어를 보내지 않는다 — 다시 확인에는 동의 화면이 없어 서비스가 더 좁은 술어를 청하면 승인보다 많이 알게 된다)
  await t('조건 서비스(후속 사례 2): zkTWO 로그인 → 다른 사용자의 첫 로그인으로 root 가 바뀜 → 입금 → 승인 창(패스키 한 번)이 로그인 때의 술어로 다시 증명 → 서비스가 받아 입금 성공, 로그인 유지', async () => {
    const P = await newBrowserWith('c2'.repeat(32)), uids = [uidOf(google.provider, 'google-user-condP')];
    const asP = () => { google.setNextSub('google-user-condP'); google.setNextClaims({ email: 'cond@example.com', email_verified: true }); };
    try {
      asP(); { const { rpPage, popup } = await startLogin(P.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000); await rpPage.close(); }
      { const up = await openUser(await P.ctx.newPage()); await up.waitForSelector('#wa_country'); await up.fill('#wa_birthYear', '1990'); await up.selectOption('#wa_country', 'KR'); await up.click('#attrSaveBtn'); await waitText(up, '#attrCardVerdict', '저장했습니다', 150_000); await up.close(); }
      asP(); const { rpPage: two } = await startLogin(P.ctx, rp2); await waitText(two, '#verdict', '로그인 성공', 120_000);
      await newcomer('c3'.repeat(32), 'google-user-condQ', uids);
      const g0 = P.hits.get, rvOut = [];
      await P.ctx.route('**/api/mode3/revalidate', async (route) => { const res = await route.fetch(); const out = await res.json(); rvOut.push(out); await route.fulfill({ response: res, json: out }); });
      await two.bringToFront();
      const [rvPopup] = await Promise.all([P.ctx.waitForEvent('page', { timeout: 30_000 }), two.click('#depositBtn')]);
      await settled(two, 'ledgerVerdict');
      await P.ctx.unroute('**/api/mode3/revalidate');
      const lv = await flat(two, '#ledgerVerdict'); assert.ok(lv.startsWith('✓입금 완료'), `${lv} | ${j(rvOut)}`);
      assert.equal(rvOut.length, 1, j(rvOut)); assert.equal(rvOut[0].ok, true, j(rvOut));
      { const pub = JSON.parse(revalPosts(P).at(-1).body).publicSignals; assert.notEqual(String(pub[PUB_INDEX.SET_SEL]), '0', '다시 확인한 증명에 국가 집합 술어가 없다'); assert.notEqual(String(pub[PUB_INDEX.DISC_MASK]), '0', '다시 확인한 증명에 나이 술어가 없다'); }
      assert.equal(P.hits.get - g0, 1, j(P.hits)); assert.ok(rvPopup, '승인 창이 열리지 않았다');
      assert.equal(await two.evaluate(() => document.getElementById('loginBtn').checkVisibility()), false, '로그아웃됐다');
      await two.close();
    } finally { await P.ctx.close(); for (const u of uids) await cia.adminPost('/cia/account/delete', { uid: u }).catch(() => {}); }
  });
  // 2026-12-12(후속 사례 4·5·6): 다시 확인의 갈래 — 패스키 취소·창 차단·그사이 또 바뀜은 모두 로그인을 그대로 두고 결과 칸에만 말한다
  await t('다시 확인의 갈래(후속 사례 4·5·6): 패스키 취소 → 결과 칸 "패스키 확인을 취소했습니다"·로그인 유지 → 다시 누르면 다시 확인해 입금; 창이 막히면 결과 칸 안내·로그인 유지 → 다음 누름은 요청보다 창을 먼저 열어 입금; 다시 확인한 사이에 등록부가 또 바뀌면 되풀이하지 않고 "등록부가 그사이 다시 바뀌었습니다"·로그인 유지 → 다시 누르면 된다', async () => {
    const X = await newBrowserWith('c4'.repeat(32)), uids = [uidOf(google.provider, 'google-user-brX')];
    try {
      await cancelOnce(X.ctx);
      google.setNextSub('google-user-brX'); google.setNextClaims({ email: 'brx@example.com', email_verified: true });
      const { rpPage, popup } = await startLogin(X.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
      const loggedIn = () => rpPage.evaluate(() => !document.getElementById('loginBtn').checkVisibility() && document.getElementById('assetsLoggedIn').checkVisibility());
      const deposit = async () => { const [pp] = await Promise.all([X.ctx.waitForEvent('page', { timeout: 30_000 }), rpPage.click('#depositBtn')]); await settled(rpPage, 'ledgerVerdict'); return pp; };
      // ④ 패스키 취소
      await newcomer('c5'.repeat(32), 'google-user-brY1', uids);
      { const wp = await X.ctx.newPage(); await wp.goto(`${wallet.base}/`); await wp.evaluate(() => localStorage.setItem('__cancelOnce', '1')); await wp.close(); }
      let l0 = ledgerPosts(X).length, rv0 = revalPosts(X).length;
      await rpPage.bringToFront(); const cp = await deposit();
      { const lv = await flat(rpPage, '#ledgerVerdict'); assert.ok(lv.startsWith('✕') && lv.includes('패스키 확인을 취소했습니다') && lv.includes('다시 눌러 패스키를 확인하세요.'), lv); assert.equal(/세션|만료|스냅|MetaMask/.test(lv), false, lv); }
      assert.equal(await loggedIn(), true, '취소했는데 로그아웃됐다'); assert.equal(ledgerPosts(X).length, l0 + 1); assert.equal(revalPosts(X).length, rv0);
      await shot(rpPage, 'rp_recheck_cancelled'); await rpPage.setViewportSize({ width: 390, height: 800 }); await shot(rpPage, 'narrow_rp_recheck_cancelled'); await rpPage.setViewportSize({ width: 1280, height: 720 });
      if (!cp.isClosed()) await cp.waitForEvent('close', { timeout: 15_000 });   // 실패한 창은 3초 뒤 닫힌다 — 그 전에 누르면 같은 이름의 창을 다시 쓴다(새 창이 아니다)
      await deposit();
      { const lv = await flat(rpPage, '#ledgerVerdict'); assert.ok(lv.startsWith('✓입금 완료'), lv); }
      // ⑤ 창 차단 — 요청의 답을 기다린 뒤 여는 창을 브라우저가 막았다(window.open 이 한 번 null)
      await newcomer('c6'.repeat(32), 'google-user-brY2', uids);
      await rpPage.evaluate(() => { const o = window.open; window.open = () => { window.open = o; return null; }; });
      l0 = ledgerPosts(X).length; rv0 = revalPosts(X).length;
      { const more = []; const onPage = (p) => more.push(p); X.ctx.on('page', onPage);
        await rpPage.click('#depositBtn'); await settled(rpPage, 'ledgerVerdict'); X.ctx.off('page', onPage); assert.equal(more.length, 0); }
      { const lv = await flat(rpPage, '#ledgerVerdict'); assert.ok(lv.startsWith('✕팝업이 차단됐습니다') && lv.includes('버튼을 다시 누르면 승인 창부터 엽니다'), lv); }
      assert.equal(await loggedIn(), true, '창이 막혔는데 로그아웃됐다'); assert.equal(ledgerPosts(X).length, l0 + 1);
      await shot(rpPage, 'rp_recheck_blocked'); await rpPage.setViewportSize({ width: 390, height: 800 }); await shot(rpPage, 'narrow_rp_recheck_blocked'); await rpPage.setViewportSize({ width: 1280, height: 720 });
      // 2026-12-12 fix round 1(M-4): 창부터 연 누름도 막히면(사이트의 팝업 차단) "다시 누르면" 을 되풀이하지 않고 도움이 되는 것(이 사이트의 팝업 허용)을 말한다 — 요청은 보내지 않는다
      await rpPage.evaluate(() => { const o = window.open; window.open = () => { window.open = o; return null; }; });
      { const n0 = ledgerPosts(X).length, more = []; const onPage = (p) => more.push(p); X.ctx.on('page', onPage);
        await rpPage.click('#depositBtn'); await settled(rpPage, 'ledgerVerdict'); X.ctx.off('page', onPage); assert.equal(more.length, 0);
        const lv = await flat(rpPage, '#ledgerVerdict'); assert.ok(lv.startsWith('✕팝업이 차단됐습니다') && lv.includes('이 사이트의 팝업을 허용한 뒤 버튼을 다시 누르세요.') && !lv.includes('승인 창부터 엽니다'), lv);
        assert.equal(ledgerPosts(X).length, n0, '창부터 연 누름이 막혔는데 요청을 보냈다'); assert.equal(await loggedIn(), true); }
      await shot(rpPage, 'rp_recheck_blocked_again'); await rpPage.setViewportSize({ width: 390, height: 800 }); await shot(rpPage, 'narrow_rp_recheck_blocked_again'); await rpPage.setViewportSize({ width: 1280, height: 720 });
      { const n1 = ledgerPosts(X).length;
        const [pp] = await Promise.all([X.ctx.waitForEvent('page', { timeout: 30_000 }), rpPage.click('#depositBtn')]);
        assert.equal(ledgerPosts(X).length, n1, '창보다 요청을 먼저 보냈다'); await pp.waitForLoadState().catch(() => {});
        await settled(rpPage, 'ledgerVerdict');
        const lv = await flat(rpPage, '#ledgerVerdict'); assert.ok(lv.startsWith('✓입금 완료'), lv);
        assert.equal(ledgerPosts(X).length, n1 + 1, '창을 먼저 연 누름은 새 본문 하나만 보낸다'); assert.equal(revalPosts(X).length, rv0 + 1); }
      // 창을 먼저 여는 것은 한 번뿐이다 — 다음 입금은 창 없이 된다
      { const more = []; const onPage = (p) => more.push(p); X.ctx.on('page', onPage);
        await rpPage.click('#depositBtn'); await rpPage.waitForFunction(() => document.getElementById('ledgerVerdict').classList.contains('pending'), null, { timeout: 5_000 }).catch(() => {}); await settled(rpPage, 'ledgerVerdict');
        X.ctx.off('page', onPage); assert.equal(more.length, 0, '다시 확인한 뒤에도 창을 먼저 열었다'); assert.ok((await flat(rpPage, '#ledgerVerdict')).startsWith('✓입금 완료')); }
      // ⑥ 다시 확인한 사이에 또 바뀜 — 서비스가 세션을 다시 묶은 바로 뒤 다른 사용자가 처음 로그인한다
      await newcomer('c7'.repeat(32), 'google-user-brY3', uids);
      let hooked = false, hookErr = null;
      await X.ctx.route('**/api/mode3/revalidate', async (route) => {
        try { const res = await route.fetch(); const out = await res.json(); if (!hooked) { hooked = true; await newcomer('c8'.repeat(32), 'google-user-brY4', uids); } await route.fulfill({ response: res, json: out }); }
        catch (e) { hookErr ??= e; await route.continue().catch(() => {}); }
      });
      l0 = ledgerPosts(X).length; rv0 = revalPosts(X).length; const g0 = X.hits.get;
      { const more = []; const onPage = (p) => more.push(p); X.ctx.on('page', onPage);
        await rpPage.bringToFront(); await rpPage.click('#depositBtn'); await settled(rpPage, 'ledgerVerdict'); X.ctx.off('page', onPage); assert.equal(more.length, 1, `승인 창이 ${more.length}번 열렸다`); }
      await X.ctx.unroute('**/api/mode3/revalidate'); if (hookErr) throw hookErr;
      { const lv = await flat(rpPage, '#ledgerVerdict'); assert.ok(lv.startsWith('✕') && lv.includes('등록부가 그사이 다시 바뀌었습니다') && lv.includes('다시 누르세요.'), lv); assert.equal(/세션|만료|로그인/.test(lv), false, lv); }
      assert.equal(await loggedIn(), true, '또 바뀌었는데 로그아웃됐다');
      assert.equal(ledgerPosts(X).length, l0 + 2, '거절된 요청과 다시 보낸 요청 둘이 아니다'); assert.equal(revalPosts(X).length, rv0 + 1, '다시 확인을 되풀이했다'); assert.equal(X.hits.get - g0, 1);
      await shot(rpPage, 'rp_recheck_changed_again'); await rpPage.setViewportSize({ width: 390, height: 800 }); await shot(rpPage, 'narrow_rp_recheck_changed_again'); await rpPage.setViewportSize({ width: 1280, height: 720 });
      await deposit(); assert.ok((await flat(rpPage, '#ledgerVerdict')).startsWith('✓입금 완료'));
      await rpPage.close();
    } finally { await X.ctx.close(); for (const u of uids) await cia.adminPost('/cia/account/delete', { uid: u }).catch(() => {}); }
  });
  // 2026-12-12 fix round 1(M-5(c)·M-3): 서비스가 다시 확인을 낡은 root(stale_registry_root)로 거절 → "그사이 다시 바뀌었습니다"·다시 보내지 않음, 승인 창을 닫음 → 창이 닫혔다는 사유,
  // 서비스가 다시 확인에 답하지 않음(20초) → 잠금이 풀리고 "닿지 못했습니다 … 보내지 않았습니다", 셋 다 로그인 그대로 — 그 뒤 보통 입금이 된다(서비스의 답은 테스트가 가로채 만든다)
  await t('다시 확인의 갈래 2(fix round 1): 서비스가 다시 확인을 stale_registry_root 로 거절 → "등록부가 그사이 다시 바뀌었습니다"·다시 보내지 않음; 승인 창을 닫음 → "창이 닫혔습니다"; 서비스가 20초 답하지 않음 → 잠금이 풀리고 "서비스 서버에 닿지 못했습니다"; 모두 로그인 그대로 → 그 뒤 입금이 된다', async () => {
    const X = await newBrowserWith('cb'.repeat(32)), uids = [uidOf(google.provider, 'google-user-br2X')];
    try {
      google.setNextSub('google-user-br2X'); google.setNextClaims({ email: 'br2x@example.com', email_verified: true });
      const { rpPage, popup } = await startLogin(X.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
      const loggedIn = () => rpPage.evaluate(() => !document.getElementById('loginBtn').checkVisibility() && document.getElementById('assetsLoggedIn').checkVisibility());
      await newcomer('cc'.repeat(32), 'google-user-br2Y', uids);
      // ⓐ 서비스의 다시 확인이 stale_registry_root — 세션을 다시 묶지 않았으므로 root 는 여전히 다르다(다음 갈래에 그대로 쓴다)
      await X.ctx.route('**/api/mode3/revalidate', (route) => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: false, reason: 'stale_registry_root' }) }));
      let l0 = ledgerPosts(X).length;
      { const [pp] = await Promise.all([X.ctx.waitForEvent('page', { timeout: 30_000 }), rpPage.click('#depositBtn')]); await settled(rpPage, 'ledgerVerdict'); if (!pp.isClosed()) await pp.waitForEvent('close', { timeout: 15_000 }).catch(() => {}); }
      await X.ctx.unroute('**/api/mode3/revalidate');
      { const lv = await flat(rpPage, '#ledgerVerdict'); assert.ok(lv.startsWith('✕') && lv.includes('등록부가 그사이 다시 바뀌었습니다') && lv.includes('다시 누르세요.'), lv); }
      assert.equal(await loggedIn(), true); assert.equal(ledgerPosts(X).length, l0 + 1, '서비스가 다시 확인을 거절했는데 요청을 다시 보냈다');
      // ⓑ 승인 창을 닫음(패스키 확인을 4초 늦춘 사이에 닫는다)
      await slowPasskeyOnce(X.ctx, 4000);
      l0 = ledgerPosts(X).length; const rv0 = revalPosts(X).length;
      { const [pp] = await Promise.all([X.ctx.waitForEvent('page', { timeout: 30_000 }), rpPage.click('#depositBtn')]);
        await waitText(pp, '#authStatus', '등록부가 바뀌어 다시 확인하는 중', 20_000); await pp.close(); await settled(rpPage, 'ledgerVerdict'); }
      { const lv = await flat(rpPage, '#ledgerVerdict'); assert.ok(lv.startsWith('✕') && lv.includes('창이 닫혔습니다'), lv); assert.equal(/세션|만료|스냅/.test(lv), false, lv); }
      assert.equal(await loggedIn(), true); assert.equal(ledgerPosts(X).length, l0 + 1); assert.equal(revalPosts(X).length, rv0);
      await shot(rpPage, 'rp_recheck_popup_closed');
      // ⓒ 서비스가 다시 확인에 답하지 않는다 — 20초 뒤 잠금이 풀리고 결과 칸이 그렇게 말한다(요청은 다시 보내지 않았다)
      const held = [];
      await X.ctx.route('**/api/mode3/revalidate', (route) => { held.push(route); });
      l0 = ledgerPosts(X).length;
      { const [pp] = await Promise.all([X.ctx.waitForEvent('page', { timeout: 30_000 }), rpPage.click('#depositBtn')]);
        await rpPage.waitForFunction(() => document.getElementById('ledgerVerdict').classList.contains('bad'), null, { timeout: 60_000 }); if (!pp.isClosed()) await pp.waitForEvent('close', { timeout: 15_000 }).catch(() => {}); }
      for (const r of held) await r.abort().catch(() => {});
      await X.ctx.unroute('**/api/mode3/revalidate');
      { const lv = await flat(rpPage, '#ledgerVerdict'); assert.ok(lv.includes('서비스 서버에 닿지 못했습니다') && lv.includes('요청은 보내지 않았습니다'), lv); assert.equal(/로그인|세션|만료/.test(lv), false, lv); }
      assert.equal(await loggedIn(), true); assert.equal(ledgerPosts(X).length, l0 + 1, '서비스가 답하지 않았는데 요청을 다시 보냈다'); assert.equal(held.length, 1);
      assert.equal(await rpPage.evaluate(() => windowRun), null, '잠금이 풀리지 않았다');
      await shot(rpPage, 'rp_recheck_unreachable'); await rpPage.setViewportSize({ width: 390, height: 800 }); await shot(rpPage, 'narrow_rp_recheck_unreachable'); await rpPage.setViewportSize({ width: 1280, height: 720 });
      // ⓓ 그 뒤 보통의 다시 확인 → 입금
      { await Promise.all([X.ctx.waitForEvent('page', { timeout: 30_000 }), rpPage.click('#depositBtn')]); await settled(rpPage, 'ledgerVerdict'); assert.ok((await flat(rpPage, '#ledgerVerdict')).startsWith('✓입금 완료')); }
      await rpPage.close();
    } finally { await X.ctx.close(); for (const u of uids) await cia.adminPost('/cia/account/delete', { uid: u }).catch(() => {}); }
  });
  // 2026-12-15(후속 G2): 서비스 화면의 승인 창은 한 번에 하나 — 승인 창이 열린 동안 출금·로그인은 잠기고, 누르면 열린 창을 앞으로 가져오며 그 결과 칸에 진행 중 문장(창이 끝나면 지운다).
  // 2026-12-22(사용자 결정 D2): 입금·구매·잔액은 창이 필요 없어 잠그지 않는다(그전에는 함께 잠갔다).
  // 거절된 입금(revalidate_required)의 답이 출금 창이 열린 동안 오면 다시 확인의 창을 하나 더 열지 않고, 출금 창이 끝나면 "요청은 보내지 않았습니다" — 다음 누름은 다시 확인의 창부터 연다
  await t('승인 창은 한 번에 하나(후속 G2·D2): 출금 창이 열린 동안 입금·구매·출금 → 창이 하나뿐·입금·구매는 보내 그 칸에 결과(출금 칸의 진행 표시는 그대로) → 출금이 끝나도 그 결과가 남고 입금은 평소대로; 거절된 입금의 답이 출금 창이 열린 동안 오면 둘째 창 없음 → 출금이 끝나면 "다른 승인 창이 열려 있어 다시 확인하지 않았습니다" → 다시 누르면 다시 확인의 창부터 열어 입금', async () => {
    const X = await newBrowserWith('cd'.repeat(32)), uids = [uidOf(google.provider, 'google-user-oneW')];
    const NOTE = '승인 창에서 진행 중입니다 — 그 창의 안내를 따르세요.';
    try {
      google.setNextSub('google-user-oneW'); google.setNextClaims({ email: 'onew@example.com', email_verified: true });
      const { rpPage, popup } = await startLogin(X.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
      const loggedIn = () => rpPage.evaluate(() => !document.getElementById('loginBtn').checkVisibility() && document.getElementById('assetsLoggedIn').checkVisibility());
      const krwNow = async () => Number(String(await rpPage.evaluate(async () => (await (await fetch('/api/mode3/ledger', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ body: 'balance' }) })).json()).balance?.ledger?.KRW)).replace(/[^0-9]/g, ''));
      await rpPage.fill('#buyAmount', '0.001'); await rpPage.fill('#txValue', TX_AMT); await fundShown(rpPage);
      // ⓐ 출금 창이 열린 동안(패스키 확인을 늦춘다) 입금·구매·출금을 누른다 — 2026-12-22(사용자 결정 D2): 입금·구매는 창이 필요 없어 보낸다(결과는 입금·구매 칸에,
      // 출금 칸의 진행 표시는 그대로). 출금은 창이 필요한 동작이라 지금처럼 하나 — 열린 창을 앞으로 가져올 뿐 창을 더 열지 않는다. 그전에는 입금·구매도 보내지 않았다
      await slowPasskeyOnce(X.ctx, 15000);
      let l0 = ledgerPosts(X).length; const krw0 = await krwNow();
      const [txWin] = await Promise.all([X.ctx.waitForEvent('page', { timeout: 30_000 }), rpPage.click('#txBtn')]);
      { const more = []; const onPage = (p) => more.push(p); X.ctx.on('page', onPage);
        await rpPage.bringToFront(); const tv0 = await flat(rpPage, '#txVerdict');
        await rpPage.click('#depositBtn'); await settled(rpPage, 'ledgerVerdict');
        { const lv = await flat(rpPage, '#ledgerVerdict'); assert.ok(lv.startsWith('✓입금 완료'), `출금 창이 열린 동안 누른 입금: ${lv}`); }
        await rpPage.click('#buyBtn'); await rpPage.waitForFunction(() => !document.getElementById('ledgerVerdict').textContent.includes('입금'), null, { timeout: 20_000 }); await settled(rpPage, 'ledgerVerdict');
        { const lv = await flat(rpPage, '#ledgerVerdict'); assert.ok(lv.startsWith('✓구매 완료'), `출금 창이 열린 동안 누른 구매: ${lv}`); }
        await rpPage.click('#txBtn'); await rpPage.waitForTimeout(1500);
        X.ctx.off('page', onPage);
        assert.equal(more.length, 0, `출금 창이 열린 동안 승인 창이 ${more.length}개 더 열렸다`);
        assert.equal(txWin.isClosed(), false, '시험 전제: 출금 창이 아직 열려 있다');
        assert.deepEqual(ledgerPosts(X).slice(l0).map((r) => JSON.parse(r.body).body.split(':')[0]), ['deposit', 'buy'], `출금 창이 열린 동안 나간 장부 요청: ${j(ledgerPosts(X).slice(l0).map((r) => r.body))}`);
        assert.equal(await flat(rpPage, '#txVerdict'), tv0, '입금·구매가 출금 칸의 진행 표시를 바꿨다'); }
      await settled(rpPage, 'txVerdict');
      { const tv = await flat(rpPage, '#txVerdict'); assert.ok(tv.includes('보냈습니다'), tv); }
      { const lv = await flat(rpPage, '#ledgerVerdict'); assert.ok(lv.startsWith('✓구매 완료') && !lv.includes('진행 중'), `출금 창이 끝나며 구매 결과를 지우거나 덮었다: ${lv}`); }
      const krwA = await krwNow(); assert.ok(krwA > krw0 && krwA < krw0 + 1_000_000, `창이 열린 동안의 입금·구매가 한 번씩 반영되지 않았다: ${krw0} → ${krwA}`);
      { const more = []; const onPage = (p) => more.push(p); X.ctx.on('page', onPage);
        await rpPage.click('#depositBtn'); await rpPage.waitForFunction(() => document.getElementById('ledgerVerdict').textContent.includes('입금'), null, { timeout: 20_000 }); await settled(rpPage, 'ledgerVerdict'); X.ctx.off('page', onPage);
        assert.equal(more.length, 0); assert.ok((await flat(rpPage, '#ledgerVerdict')).startsWith('✓입금 완료'), await flat(rpPage, '#ledgerVerdict')); }
      assert.equal(await krwNow(), krwA + 1_000_000);
      if (!txWin.isClosed()) await txWin.waitForEvent('close', { timeout: 15_000 }).catch(() => {});
      // ⓑ 등록부를 바꾼 뒤(다른 사용자의 첫 로그인) 입금의 답을 붙잡아 두고 출금 창을 연 다음 놓는다 — 답(revalidate_required)이 출금 창이 열린 동안 온다
      await newcomer('ce'.repeat(32), 'google-user-oneW2', uids);
      await slowPasskeyOnce(X.ctx, 8000);
      let open; const gate = new Promise((r) => { open = r; });
      await X.ctx.route('**/api/mode3/ledger', async (route) => { if (/"body":"deposit:/.test(route.request().postData() ?? '')) await gate; await route.continue().catch(() => {}); });
      l0 = ledgerPosts(X).length; const rv0 = revalPosts(X).length, krw1 = await krwNow(), g0 = X.hits.get;
      await rpPage.bringToFront(); await rpPage.click('#depositBtn');
      const more = []; const onPage = (p) => more.push(p);
      const [txWin2] = await Promise.all([X.ctx.waitForEvent('page', { timeout: 30_000 }), rpPage.click('#txBtn')]);
      X.ctx.on('page', onPage); open();
      await waitText(rpPage, '#ledgerVerdict', NOTE, 6_000);
      await rpPage.waitForTimeout(1000);
      assert.equal(more.length, 0, '거절된 입금이 출금 창이 열린 동안 다시 확인의 창을 하나 더 열었다');
      assert.equal(txWin2.isClosed(), false, '시험 전제: 출금 창이 아직 열려 있다');
      await settled(rpPage, 'txVerdict');
      X.ctx.off('page', onPage); await X.ctx.unroute('**/api/mode3/ledger');
      { const tv = await flat(rpPage, '#txVerdict'); assert.ok(tv.includes('보냈습니다'), tv); }
      await waitText(rpPage, '#ledgerVerdict', '그때 다른 승인 창이 열려 있어 다시 확인하지 않았습니다', 10_000);
      { const lv = await flat(rpPage, '#ledgerVerdict'); assert.ok(lv.startsWith('✕') && lv.includes('요청은 처리되지 않았고 잔액은 그대로입니다') && lv.includes('버튼을 다시 누르면 승인 창부터 엽니다.') && !lv.includes('진행 중'), lv); }
      assert.equal(await loggedIn(), true, '로그인이 풀렸다');
      assert.equal(ledgerPosts(X).length, l0 + 1, '거절된 입금 하나만 나가야 한다'); assert.equal(revalPosts(X).length, rv0, '다시 확인을 보냈다'); assert.equal(await krwNow(), krw1, '거절된 입금이 반영됐다');
      assert.equal(X.hits.get - g0, 1, `출금 하나에 패스키 한 번이 아니다: ${j(X.hits)}`);
      if (!txWin2.isClosed()) await txWin2.waitForEvent('close', { timeout: 15_000 }).catch(() => {});
      // 다음 누름: 요청보다 다시 확인의 창을 먼저 연다(창 하나) → 패스키 한 번 → 입금
      { const n1 = ledgerPosts(X).length;
        const [pp] = await Promise.all([X.ctx.waitForEvent('page', { timeout: 30_000 }), rpPage.click('#depositBtn')]);
        assert.equal(ledgerPosts(X).length, n1, '창보다 요청을 먼저 보냈다'); await pp.waitForLoadState().catch(() => {});
        await settled(rpPage, 'ledgerVerdict');
        const lv = await flat(rpPage, '#ledgerVerdict'); assert.ok(lv.startsWith('✓입금 완료'), lv);
        assert.equal(ledgerPosts(X).length, n1 + 1); assert.equal(revalPosts(X).length, rv0 + 1); }
      assert.equal(await krwNow(), krw1 + 1_000_000, '입금이 정확히 한 번 반영되지 않았다');
      assert.equal(await loggedIn(), true);
      // ⓒ(후속 검토 M-8) 출금 창이 열린 동안 로그인 버튼(로그인돼 있어 숨어 있지만 같은 잠금을 지난다)도 잠긴다 → 사용자가 출금 창을 닫으면 진행 중 문장이 지워지고 곧바로 입금이 평소대로
      { await slowPasskeyOnce(X.ctx, 8000);
        const [txWin3] = await Promise.all([X.ctx.waitForEvent('page', { timeout: 30_000 }), rpPage.click('#txBtn')]);
        const more = []; const onPage = (p) => more.push(p); X.ctx.on('page', onPage);
        await rpPage.evaluate(() => document.getElementById('loginBtn').click()); await rpPage.waitForTimeout(1500);
        assert.equal(more.length, 0, '출금 창이 열린 동안 로그인 버튼이 창을 열었다');
        await waitText(rpPage, '#verdict', NOTE, 5_000);
        await txWin3.close(); await settled(rpPage, 'txVerdict');
        await rpPage.waitForFunction((n) => !document.getElementById('verdict').textContent.includes(n), NOTE, { timeout: 5_000 }).catch(() => {});
        assert.equal((await flat(rpPage, '#verdict')).includes('진행 중'), false, '출금 창을 닫았는데 로그인 칸에 진행 중 문장이 남았다');
        const l1 = ledgerPosts(X).length;
        await rpPage.click('#depositBtn'); await settled(rpPage, 'ledgerVerdict'); X.ctx.off('page', onPage);
        assert.equal(more.length, 0); assert.ok((await flat(rpPage, '#ledgerVerdict')).startsWith('✓입금 완료'), await flat(rpPage, '#ledgerVerdict'));
        assert.equal(ledgerPosts(X).length, l1 + 1); assert.equal(await krwNow(), krw1 + 2_000_000); }
      await shot(rpPage, 'rp_one_window');
      await rpPage.close();
    } finally { await X.ctx.close(); for (const u of uids) await cia.adminPost('/cia/account/delete', { uid: u }).catch(() => {}); }
  });
  // 2026-12-12 fix round 1(M-1): 래퍼에서는 서비스 페이지가 다시 확인에 skipSync 를 실어도 승인 창이 받지 않는다 — skipSync 길은 등록부 확인 없이 캐시 증명을 내줘,
  // 은퇴 뒤 거울이 따라오기 전이면 내려간 자격증명의 세션을 서비스가 다시 묶을 수 있었다. 지금은 보통의 재검증이라 revoked(캐시 증명이 아니다)
  await t('다시 확인의 skipSync(fix round 1 M-1): 로그인 → 속성 저장(은퇴) → 서비스 페이지가 skipSync:true 로 승인 창의 다시 확인을 청해도 캐시 증명이 아니라 revoked — 지갑은 그 세션을 남긴다(2026-12-18)', async () => {
    const S = await newBrowserWith('ca'.repeat(32)), uids = [uidOf(google.provider, 'google-user-skipS')];
    try {
      google.setNextSub('google-user-skipS'); google.setNextClaims({ email: 'skips@example.com', email_verified: true });
      const { rpPage, popup } = await startLogin(S.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
      const rs = await rpPage.evaluate(() => currentSession);
      { const up = await openUser(await S.ctx.newPage()); await up.waitForSelector('#wa_country'); await up.fill('#wa_birthYear', '1992'); await up.selectOption('#wa_country', 'KR'); await up.click('#attrSaveBtn'); await waitText(up, '#attrCardVerdict', '저장했습니다', 150_000); await up.close(); }
      await rpPage.bringToFront();
      const out = await rpPage.evaluate(async () => { try { const r = await popupCall('mode3-revalidate', { ...authorizeRequest({ r_s: currentSession }), skipSync: true }); return { ok: r.ok, reason: r.reason ?? null, cacheHit: r.cacheHit ?? null }; } catch (e) { return { thrown: e.reason ?? e.message }; } });
      assert.deepEqual(out, { ok: false, reason: 'revoked', cacheHit: null }, `skipSync 로 캐시 증명을 받았다: ${j(out)}`);
      { const pg = await openUser(await S.ctx.newPage()); assert.equal(Object.keys((await idbDump(pg)).sessions ?? {}).includes(String(rs)), true, '지갑이 그 세션을 지웠다(2026-12-18 부터 남는다)'); await pg.close(); }
      await rpPage.close();
    } finally { await S.ctx.close(); for (const u of uids) await cia.adminPost('/cia/account/delete', { uid: u }).catch(() => {}); }
  });
  // 2026-11-30(걸음 줄이기): 운영자 가입은 가입한 그 자리에서 로그인까지 한다(래퍼 화면만) — 방금 정한 비밀번호를 곧바로 다시 넣게 하지 않는다
  await t('운영자: 가입하면 바로 로그인돼 서비스 만들기가 보인다 — 비밀번호를 다시 넣지 않는다', async () => {
    const c = (await wallet.get('/user/config')).body;
    const p = await A.ctx.newPage(); await p.goto(`${c.ciaUrl}/rp`);
    await p.waitForFunction(() => document.documentElement.dataset.wrapper === '1', null, { timeout: 15_000 });
    // 화면은 이 단추를 누르면 타이머로 미뤄 아이디 칸에 초점을 준다 — 그 전에 칸을 채우면 비밀번호가 아이디 칸에 들어갈 수 있다(2026-12-26 — tests/test_mode3_robust_zkidp_browser.mjs 의 toOpSignup 과 같은 까닭)
    const toOpSignup = async () => { await p.click('#showOpSignupBtn'); await p.waitForFunction(() => document.activeElement?.id === 'opSignupId', null, { timeout: 10_000 }); };
    await toOpSignup(); await shot(p, 'operator_signup');
    await p.fill('#opSignupId', 'op-wr'); await p.fill('#opSignupPwd', 'operator-wr-1'); await p.fill('#opSignupPwd2', 'operator-wr-1'); await p.click('#opSignupBtn');
    await p.waitForSelector('#rpCreateCard:not([hidden])', { timeout: 15_000 });
    await waitText(p, '#rpVerdict', '가입하고 로그인했습니다', 10_000);
    assert.equal(await p.inputValue('#opSignupPwd'), '', '비밀번호가 칸에 남았다');
    await shot(p, 'operator_in');
    await p.fill('#rpName', 'zkTHREE'); await p.fill('#rpOrigin', 'http://localhost:3999'); await p.click('#rpCreateBtn');
    await waitText(p, '#rpList', 'zkTHREE', 15_000); await shot(p, 'operator_created');
    // 특이한 입력(2026-12-02): 태그가 든 이름·같은 이름·주소가 아닌 주소 — 까닭을 말하고, 넣은 글자가 태그로 그려지지 않는다
    let alerted = false; p.on('dialog', () => { alerted = true; });
    const tryCreate = async (name, origin, needle) => { await p.$eval('#rpVerdict', (e) => { e.textContent = ''; }); await p.fill('#rpName', name); await p.fill('#rpOrigin', origin); await p.click('#rpCreateBtn'); await p.waitForFunction(() => document.getElementById('rpVerdict').textContent.trim().length > 0, null, { timeout: 15_000 }); await waitText(p, '#rpVerdict', needle, 15_000).catch(async () => { throw new Error(`RP 만들기(${name} · ${origin}): ${(await text(p, '#rpVerdict')).replace(/\s+/g, ' ').slice(0, 160)}`); }); NOTE(`RP 만들기(${name.slice(0, 24)} · ${origin}) → ${(await text(p, '#rpVerdict')).replace(/\s+/g, ' ').slice(0, 120)}`); };
    await tryCreate('zk<img src=x onerror=alert(1)>', 'http://localhost:4001', '이름 형식');
    await tryCreate('한글이름', 'http://localhost:4001', '이름 형식');
    await tryCreate('zkFOUR', 'not a url', '주소 형식');
    await tryCreate('zkFOUR', 'http://localhost:4002/path', '주소 형식');
    await tryCreate('zkTHREE', 'http://localhost:4003', '');   // 같은 이름 — 무엇이라 말하는지 본다
    assert.ok((await text(p, '#rpVerdict')).trim().length > 0, '같은 이름에 아무 말이 없다');
    assert.equal(await p.$$eval('#rpList img, #rpVerdict img', (l) => l.length), 0, '넣은 태그가 그려졌다'); assert.equal(alerted, false);
    await shot(p, 'odd_operator_inputs');
    // 가입: 비밀번호 확인이 다르면·이미 있는 아이디면 까닭
    await p.click('#opLogoutBtn'); await toOpSignup();
    await p.fill('#opSignupId', 'op-wr'); await p.fill('#opSignupPwd', 'operator-wr-1'); await p.fill('#opSignupPwd2', 'operator-wr-2'); await p.click('#opSignupBtn');
    await waitText(p, '#opSignupVerdict', '일치하지 않습니다', 10_000);
    await p.fill('#opSignupPwd', 'operator-wr-1'); await p.fill('#opSignupPwd2', 'operator-wr-1'); await p.click('#opSignupBtn');
    await waitText(p, '#opSignupVerdict', '이미 쓰고 있습니다', 10_000); await shot(p, 'odd_operator_signup');
    await p.close();
  });
  // 2026-12-03(셋째 묶음, 맨 끝 — 체인을 진행시키고 서비스 인증서를 회수하므로 뒤에 다른 사례를 두지 않는다)
  // ─── zkLogin 방식(2026-12-13 스펙 zkl-style-login §8·§12, 계획 Task 4) ───
  // 새 브라우저 Z(zkIdP 계정을 먼저 만든다)·Y(계정 없음)로만 돈다 — 앞 사례의 브라우저 A 에 기대지 않아 MODE3_CASES='zkLogin 방식' 로 이 묶음만 돌 수 있다.
  // 다음 사례(관리자·만료)가 zkTWO 의 인증서를 회수하므로 그 앞에 둔다. 끝나면 Z 의 계정을 지운다(관리자 폐기 사례처럼 계정 수를 세는 사례가 있다).
  {
    const SECRET_Z = 'd1'.repeat(32), SALT_Z = stubSalt(SECRET_Z), uidZ = uidOf(google.provider, 'google-user-Z');
    const Z = await newBrowserWith(SECRET_Z);
    // 다음 패스키 확인 한 번을 취소로(⑧) — 지갑 오리진의 localStorage 표시를 본다(출금 사례와 같은 장치)
    await Z.ctx.addInitScript(() => { const g = navigator.credentials.get.bind(navigator.credentials); navigator.credentials.get = (o) => { let c = null; try { c = localStorage.getItem('__cancelOnce'); if (c) localStorage.removeItem('__cancelOnce'); } catch { c = null; } return c ? Promise.reject(new DOMException('취소(테스트)', 'NotAllowedError')) : g(o); }; });
    const zGoogle = () => { google.setNextSub('google-user-Z'); google.setNextClaims({ email: 'zkl@example.com', email_verified: true }); };
    let zPage = null, zkPPID = null, zklSeen1 = null;
    const flatText = async (page, sel) => (await text(page, sel)).replace(/\s+/g, ' ').trim();
    /** 선택 창의 "zkLogin 방식으로 로그인" → 승인 창. 이 탭의 챌린지 응답(r_s)과 /api/rp/zkl/login 의 본문을 적는다. */
    const zklTrip = async (ctx, page) => {
      const seen = { challenge: null, posts: [] };
      const onResp = async (r) => { try { if (new URL(r.url()).pathname === '/api/mode3/challenge') seen.challenge = await r.json(); } catch { /* 닫힌 창 */ } };
      const onReq = (r) => { try { if (new URL(r.url()).pathname === '/api/rp/zkl/login') seen.posts.push(JSON.parse(r.postData() ?? 'null')); } catch { /* */ } };
      page.on('response', onResp); page.on('request', onReq);
      await page.click('#loginBtn'); await page.waitForSelector('#loginModal:not([hidden])');
      const [popup] = await Promise.all([ctx.waitForEvent('page'), page.click('#zklBtn')]);
      return { popup, visited: trackNav(popup), seen, stop: () => { page.off('response', onResp); page.off('request', onReq); } };
    };
    // 2026-12-23(스펙 attacks-counter-multinode §2.1): 서비스 화면에 비교 카드가 없다 — zkLogin 방식으로 로그인한 화면은 다른 로그인과 같은 틀의 "받은 토큰" 칸(#seenBox)만 보인다.
    // 견주는 문장(어느 쪽이 무엇을 안다·모든 서비스에서 같다)은 사용자 화면 어디에도 없다
    const NO_CARD = async (page) => {
      // 요소 손잡이를 assert 에 넘기지 않는다 — 실패 문장을 만들며 Playwright 객체 전체를 펼쳐 메모리를 다 쓴다(고치기 전 실행에서 17GB 로 OOM)
      assert.equal(await page.evaluate(() => document.querySelectorAll('#zklCard, #zklTable').length), 0, '비교 카드가 남았다');
      const all = await visibleText(page);
      for (const w of ['zkLogin 방식 비교', '이것은 zkLogin 이 아닙니다', '모든 서비스에서 같은 값', '검증하지 못했습니다']) assert.equal(all.includes(w), false, `사용자 화면에 견주는 문장: ${w}`);
    };
    /** 받은 토큰 칸(#seenBox)의 값 — data-seen 이 sub·aud 인 줄의 전체 값(title) */
    const seenVal = (page, name) => page.$eval(`#seenBody code[data-seen="${name}"]`, (c) => c.title).catch(() => null);
    let zkAuidS = null, zkPPID2 = null;
    try {
      await t('zkLogin 방식 ① 선택 창: 보이는 버튼은 정확히 "zkIdP 로 로그인"·"zkLogin 방식으로 로그인"(설명 한 줄씩) — 무거운 증명 버튼·이유 줄·증명 서버 고르기는 없다(rp_info.zklogin = not_shown)', async () => {
        assert.equal(info1.zklogin?.reason, 'not_shown', j(info1.zklogin)); assert.deepEqual(info1.zkl, { enabled: true }); assert.deepEqual(info2.zkl, { enabled: true });   // 2026-12-21(T6): 조건 서비스도 같다 — 세션 표시가 없다
        const page = await openRp(A.ctx, rp); await page.waitForFunction(() => document.documentElement.dataset.rpWrapper === '1', null, { timeout: 15_000 });
        await page.click('#loginBtn'); await page.waitForSelector('#loginModal:not([hidden])');
        const vis = await page.$$eval('#loginModal button.social-btn', (bs) => bs.filter((b) => b.checkVisibility()).map((b) => ({ id: b.id, text: b.textContent.trim(), disabled: b.disabled })));
        assert.deepEqual(vis, [{ id: 'idpLoginBtn', text: 'zkIdP 로 로그인', disabled: false }, { id: 'zklBtn', text: 'zkLogin 방식으로 로그인', disabled: false }], j(vis));
        const descs = await page.$$eval('#loginModal .social-desc', (ps) => ps.filter((p) => p.checkVisibility()).map((p) => p.textContent.trim()));
        assert.deepEqual(descs, ['Google 은 zkIdP 만 봅니다. 서비스는 누구인지 모릅니다.', '비교용 — zkIdP 가 이 서비스를 알고, 서비스는 모든 서비스에서 같은 식별자(sub)를 받습니다. 증명은 만들지 않습니다.'], j(descs));
        for (const id of ['zkloginBtn', 'zkloginDesc', 'zkloginServerPickRow', 'zkloginOff', 'zkloginCard']) assert.equal(await page.$eval(`#${id}`, (e) => e.checkVisibility()), false, `#${id} 가 보인다`);
        await shot(page, 'zkl_chooser');
        await page.keyboard.press('Escape'); await page.close();
      });
      await t('zkLogin 방식 ⑥ zkIdP 계정이 없는 브라우저: 승인 창이 요약 한 줄과 안내만(Google·패스키 없음) → 서비스의 결과 칸에 zkl_no_account 의 문장, 로그아웃 화면 그대로', async () => {
        const Y = await newBrowserWith('d2'.repeat(32));
        try {
          const page = await openRp(Y.ctx, rp);
          const trip = await zklTrip(Y.ctx, page);
          try { await waitText(page, '#verdict', 'zkIdP 계정이 없습니다', 60_000); } finally { trip.stop(); }
          const v = await flatText(page, '#verdict'); assert.ok(v.includes('로그인 실패') && v.includes('"zkIdP 로 로그인"'), v);
          await trip.popup.waitForFunction(() => document.body.innerText.includes('zkLogin 방식 — zkIdP 가 이 서비스를 알게 되고'), null, { timeout: 10_000 });
          await shot(trip.popup, 'zkl_popup_no_account'); await shot(page, 'zkl_no_account');
          // 안내가 보이는 동안 진행 줄("서비스를 확인하는 중입니다…")이 남지 않는다(Task 4 에서 고침 — popup.js)
          assert.equal(await trip.popup.evaluate(() => document.getElementById('authStatus')?.checkVisibility() ?? false), false, '진행 줄이 남았다');
          assert.ok(!went(trip.visited, google.authorizeUrl), 'Google 로 갔다'); assert.equal(Y.hits.create + Y.hits.get, 0, j(Y.hits));
          assert.equal(trip.seen.posts.length, 0, '서비스에 로그인을 냈다');
          assert.equal(await page.$eval('#loginBtn', (b) => b.checkVisibility()), true); await NO_CARD(page);
          assert.equal(await page.evaluate(() => fetch('/api/rp/me').then((r) => r.status)), 401);
          await trip.popup.close().catch(() => {}); await page.close();
          // 2026-12-21(사용자 결정 T6 — "selective disclosure proof 빼고는 전부 똑같이"): 조건 서비스(zkTWO)도 버튼·설명·결과 칸의 머리말·승인 창의 제목과 요약이 zkONE 과 글자 그대로 같다
          // (그전에는 "zkLogin 방식 비교 보기"·"비교용 — 이 서비스는 조건 증명이 필요해…"·"zkLogin 방식 비교를 보이지 못했습니다"·"zkTWO — zkLogin 방식 비교" 였다)
          const choice = async (pg) => { await pg.click('#loginBtn'); await pg.waitForSelector('#loginModal:not([hidden])'); const o = { btn: (await text(pg, '#zklBtn')).trim(), desc: (await text(pg, '#zklDesc')).trim() }; await pg.keyboard.press('Escape'); await pg.waitForSelector('#loginModal', { state: 'hidden' }); return o; };
          const p1 = await openRp(Y.ctx, rp), c1 = await choice(p1); await p1.close();
          const p2 = await openRp(Y.ctx, rp2), c2 = await choice(p2);
          assert.deepEqual(c2, c1, `zkTWO 의 zkLogin 방식 버튼·설명이 zkONE 과 다르다: ${j([c1, c2])}`); assert.equal(c2.btn, 'zkLogin 방식으로 로그인');
          const trip2 = await zklTrip(Y.ctx, p2);
          try { await waitText(p2, '#verdict', 'zkIdP 계정이 없습니다', 60_000); } finally { trip2.stop(); }
          { const v2 = await flatText(p2, '#verdict'); assert.ok(v2.includes('로그인 실패') && v2.includes('"zkIdP 로 로그인"'), v2); assert.equal(v2.includes('비교'), false, v2); }
          await trip2.popup.waitForFunction(() => document.body.innerText.includes('zkLogin 방식 — zkIdP 가 이 서비스를 알게 되고'), null, { timeout: 10_000 });
          const pop = await trip2.popup.evaluate(() => ({ title: document.getElementById('authTitle').textContent.trim(), summary: [...document.querySelectorAll('#authSummary dt, #authSummary dd')].map((e) => e.textContent.trim()) }));
          assert.equal(pop.title.includes('비교'), false, j(pop)); assert.ok(pop.summary.includes('로그인 방식'), `승인 창 요약이 zkONE 과 다르다: ${j(pop)}`);
          await shot(trip2.popup, 'zkl_popup_zktwo');
          await trip2.popup.close().catch(() => {}); await p2.close();
        } finally { await Y.ctx.close(); }
      });
      await t('zkLogin 방식 ② 조건 없는 서비스: 승인 창(패스키 1회) → 로그인된 화면 — 배지 "zkLogin 방식", "서비스가 보관하는 계정", 비교 카드는 없고 받은 토큰 칸(iss·sub·aud·본문)이 다른 로그인과 같은 틀', async () => {
        // 먼저 "zkIdP 로 로그인" 으로 계정을 만든다(계정은 그 길에서만 생긴다 — D5)
        zGoogle();
        { const { rpPage, popup } = await startLogin(Z.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
          zkPPID = (await rpPage.evaluate(() => fetch('/api/rp/me').then((r) => r.json()))).seen.PPID; assert.ok(zkPPID); zPage = rpPage; }
        await zPage.click('#logoutBtn'); await zPage.waitForSelector('#loginBtn:not([hidden])');
        const acct = (await accounts()).find((a) => String(a.uid) === uidZ); assert.ok(acct?.auid, 'Z 의 계정이 없다');
        const g0 = Z.hits.get, c0 = Z.hits.create; zGoogle();
        const trip = await zklTrip(Z.ctx, zPage);
        try {
          await zPage.waitForFunction(() => document.getElementById('viaBadge')?.checkVisibility() && document.getElementById('viaBadge').textContent.trim() === 'zkLogin 방식', null, { timeout: 120_000 })
            .catch(async () => { throw new Error(`로그인되지 않았다: ${await flatText(zPage, '#verdict')}`); });
        } finally { trip.stop(); }
        assert.ok(went(trip.visited, google.authorizeUrl), 'Google 로 가지 않았다');
        assert.equal(Z.hits.get - g0, 1, `패스키는 한 번: ${j(Z.hits)}`); assert.equal(Z.hits.create, c0, '패스키를 만들었다');
        // 로그인 CSRF 방어(검토 M-3): 서비스에 낸 r_s 는 이 페이지가 받은 챌린지 그대로다
        assert.equal(trip.seen.posts.length, 1, j(trip.seen.posts.map((p) => Object.keys(p ?? {}))));
        assert.deepEqual(Object.keys(trip.seen.posts[0]).sort(), ['id_token', 'ppid', 'r_s']); assert.equal(trip.seen.posts[0].r_s, trip.seen.challenge.r_s);
        // 보관 계정 보기
        assert.equal(await zPage.$eval('#custodyIdRow', (e) => e.checkVisibility()), true, '계정 번호 줄이 없다');
        assert.ok((await flatText(zPage, '#custodyIdRow')).includes('서비스가 보관하는 계정'));
        assert.equal(await zPage.$eval('#ppidAddrRow', (e) => e.checkVisibility()), false, 'PPID 주소 줄이 보인다');
        const me = await zPage.evaluate(() => fetch('/api/rp/me').then((r) => r.json())); assert.equal(me.via, 'zkl');
        // iss = zkIdP 의 공개 주소(이 스택에서는 지갑 자리와 같은 서버) — PPID 식의 입력이라 토큰 본문의 그 값 그대로 계산한다. PPID 는 지갑이 서비스에 낸 본문의 값
        const iss = me.seen.jwt.payload.iss; assert.ok([wallet.base, cia.base].includes(iss), `iss: ${iss}`);
        const sub = String(await zklSub(acct.auid)), salt = await zklSalt(BigInt(SALT_Z));
        const ppid = String(await zklPpid({ iss, aud: String(BigInt(info1.arid)), sub, salt }));
        assert.equal(me.seen.sub, sub); assert.equal(trip.seen.posts[0].ppid, ppid, '서비스에 낸 PPID 가 독립 계산과 다르다');
        assert.deepEqual(Object.keys(me.seen).sort(), ['aud', 'issuer', 'jwt', 'protocol', 'sub'], '화면이 쓰지 않는 값이 seen 에 있다');
        zklSeen1 = { sub, ppid };
        await NO_CARD(zPage);
        // 받은 토큰 칸 — 다른 로그인과 같은 틀(머리 줄 · iss · sub · aud · 접힌 본문), 견주는 문장·그림 없이
        await zPage.waitForSelector('#seenBox:not([hidden])', { timeout: 10_000 });
        assert.equal(await zPage.$eval('#seenBox', (e) => e.dataset.protocol), 'zkl');
        assert.equal(await seenVal(zPage, 'sub'), sub); assert.equal(await seenVal(zPage, 'aud'), String(BigInt(info1.arid))); assert.equal(await seenVal(zPage, 'iss'), iss);
        { const lines = await zPage.$$eval('#seenBody > div', (ds) => ds.map((d) => d.textContent.replace(/\s+/g, ' ').trim()));
          assert.equal(lines[0], 'zkLogin 방식으로 로그인했습니다.', j(lines)); assert.ok(lines.slice(1).every((l) => !l.includes(' — ')), `값 줄에 설명 문장이 붙었다: ${j(lines)}`); }
        assert.equal(JSON.parse(await text(zPage, '#seenJwt')).sub, sub, '받은 토큰의 본문이 없다');
        assert.equal(await zPage.$eval('#seenFigure', (e) => e.checkVisibility()), false, 'zkLogin 방식 로그인에 다른 방식의 그림이 보인다');
        assert.notEqual(ppid, String(zkPPID), '두 PPID 가 같다');
        assert.equal(await zPage.$eval('#accountAddr', (e) => e.checkVisibility()), false, 'zkLogin 방식의 PPID 가 계정 주소처럼 보인다');
        await shot(zPage, 'zkl_logged_in');
      });
      const amt = (a) => text(zPage, `.balance-list li[data-asset="${a}"] .bal-amt`).then((s) => s.trim());
      await t('zkLogin 방식 ③ 보관 계정: 입금 → 구매(산 ETH 는 보관 주소로 — zkLogin 방식 PPID 의 계정 주소에는 없다) → 잔액보다 큰 보관 출금은 노드가 받지 않음(로그인·잔액 그대로) → 보관 출금(창 없이, 잔액 줄이 줄어든다)', async () => {
        assert.ok(zPage && zklSeen1, '② 가 먼저다');
        assert.equal(await zPage.$eval('.balance-list li[data-asset="ETH"]', (e) => e.checkVisibility()), false, '"ETH (내 계정)" 줄이 보인다');
        assert.ok((await flatText(zPage, '#txDesc')).includes('승인 창도 패스키도 묻지 않고'), await flatText(zPage, '#txDesc'));
        const opened = []; const onPage = (pg) => opened.push(pg.url()); Z.ctx.on('page', onPage);
        try {
          await zPage.click('#depositBtn'); await waitText(zPage, '#ledgerVerdict', '입금 완료', 30_000);
          assert.notEqual(await amt('KRW'), '0');
          await zPage.fill('#buyAmount', '0.01'); await zPage.click('#buyBtn'); await waitText(zPage, '#ledgerVerdict', '구매 완료', 60_000);
          assert.ok((await flatText(zPage, '#ledgerVerdict')).includes('잔액 0.01 ETH'), `결과 문장의 ETH 잔액이 보관 잔액이 아니다: ${await flatText(zPage, '#ledgerVerdict')}`);
          await zPage.waitForFunction(() => /^0x[0-9a-fA-F]{40}$/.test(document.getElementById('custodyAddr').textContent), null, { timeout: 15_000 });
          const custody = await text(zPage, '#custodyAddr');
          assert.equal(await chainRead.getBalance(custody), 10n ** 16n, '산 ETH 가 보관 주소에 없다');
          assert.equal(await chainRead.getBalance(await accountAddr(info1.factoryAddress, zklSeen1.ppid)), 0n, 'zkLogin 방식 PPID 의 계정 주소로 ETH 가 갔다');
          assert.equal(await zPage.$eval('.balance-list li[data-asset="ETH_CUSTODY"]', (e) => e.checkVisibility()), true); assert.equal(await amt('ETH_CUSTODY'), '0.01');
          await shot(zPage, 'zkl_custody_bought');
          const DEAD = '0x000000000000000000000000000000000000dEaD';
          // 2026-12-18(사용자 지시 "출금을 초과해서 하면 rp에서 거절하는게 아니라 실제로 내고 거절당하는 걸로"): 잔액보다 큰 보관 출금은 서비스가 미리 막지 않고 낸다 —
          // 노드가 받지 않아 블록에 실린 거래는 없고, 출금 칸에 그 문장, 잔액·로그인 그대로
          { const held = await chainRead.getBalance(custody), b0 = await chainRead.getBlockNumber();
            await zPage.fill('#txTo', DEAD); await zPage.fill('#txValue', '1'); await zPage.click('#txBtn');
            await waitText(zPage, '#txVerdict', '노드가 출금 거래를 받지 않았습니다', 60_000);
            const tv = (await text(zPage, '#txVerdict')).replace(/\s+/g, ' ');
            assert.ok(tv.includes('서비스가 거래를 체인에 냈지만 노드가 받지 않았습니다') && tv.includes('블록에 실린 거래는 없고 잔액은 그대로입니다'), tv);
            assert.equal(await chainRead.getBalance(custody), held, '노드가 받지 않은 출금인데 보관 잔액이 바뀌었다'); assert.equal(await chainRead.getBlockNumber(), b0, '노드가 받지 않은 출금인데 블록이 생겼다');
            assert.equal(await zPage.evaluate(() => document.getElementById('loginBtn').checkVisibility()), false, '받지 않은 출금 뒤 로그아웃됐다');
            await shot(zPage, 'zkl_custody_overdraw'); }
          await zPage.fill('#txTo', DEAD); await zPage.fill('#txValue', '0.001'); await zPage.click('#txBtn');
          await waitText(zPage, '#txVerdict', '전송 성공', 60_000);
          // 체인의 거래 그대로: 보관 주소에서 받는 주소로 0.001 ETH, 성공(받는 주소의 잔액 차이는 이 파일의 다른 사례도 같은 주소로 보내 쓰지 않는다)
          { const h = await zPage.$eval('#txHashCode', (e) => e.title), tx = await chainRead.getTransaction(h), rc = await chainRead.getTransactionReceipt(h);
            assert.ok(tx && tx.from === ethers.getAddress(custody) && tx.to === ethers.getAddress(DEAD) && tx.value === 10n ** 15n && rc?.status === 1, `보관 출금 거래: ${j({ from: tx?.from, to: tx?.to, value: tx?.value, status: rc?.status })}`); }
          assert.ok((await chainRead.getBalance(custody)) <= 9n * 10n ** 15n, '보관 주소의 잔액이 줄지 않았다');
          await zPage.waitForFunction(() => document.querySelector('.balance-list li[data-asset="ETH_CUSTODY"] .bal-amt').textContent.trim() !== '0.01', null, { timeout: 15_000 });
          assert.ok(Number(await amt('ETH_CUSTODY')) < 0.01, await amt('ETH_CUSTODY'));
          assert.equal(await zPage.$eval('#txHashRow', (e) => e.checkVisibility()), true);
          await zPage.waitForTimeout(300);
        } finally { Z.ctx.off('page', onPage); }
        assert.deepEqual(opened, [], `창이 열렸다: ${j(opened)}`);
        await shot(zPage, 'zkl_custody_withdrawn');
      });
      // 2026-12-21(사용자 결정 T6): 조건 서비스(zkTWO)의 zkLogin 방식도 zkONE 과 같다 — 로그인된 화면(배지·보관 계정)·같은 받은 토큰 칸.
      // 그전(스펙 D3)에는 세션 없이 카드와 "세션을 만들지 않습니다" 문장만 보였고 로그아웃 화면 그대로였다. 2026-12-23: 비교 카드는 없다
      await t('zkLogin 방식 ⑤ 조건 서비스(zkTWO)도 zkONE 과 같다: 승인 창 → 로그인된 화면(배지 "zkLogin 방식"·보관 계정)·받은 토큰 칸 — 카드 없음; 서비스가 받은 sub 는 zkONE 과 같고 PPID 는 다르다', async () => {
        assert.ok(zklSeen1, '② 가 먼저다');
        const p2 = await openRp(Z.ctx, rp2), g0 = Z.hits.get;
        zGoogle();
        const trip = await zklTrip(Z.ctx, p2);
        try {
          await p2.waitForFunction(() => document.getElementById('viaBadge')?.checkVisibility() && document.getElementById('viaBadge').textContent.trim() === 'zkLogin 방식', null, { timeout: 120_000 })
            .catch(async () => { throw new Error(`zkTWO 에 로그인되지 않았다: ${await flatText(p2, '#verdict')}`); });
        } finally { trip.stop(); }
        assert.equal(Z.hits.get - g0, 1, j(Z.hits));
        assert.equal(await p2.$eval('#loginBtn', (b) => b.checkVisibility()), false, '로그아웃 화면이다');
        assert.equal(await p2.evaluate(() => fetch('/api/rp/me').then((r) => r.json()).then((m) => m.via)), 'zkl');
        assert.equal(await p2.$eval('#custodyIdRow', (e) => e.checkVisibility()), true, '보관 계정 줄이 없다');
        assert.equal(await p2.$('#zklNoSession'), null, '"세션을 만들지 않습니다" 문장이 남았다');
        await NO_CARD(p2);
        await p2.waitForSelector('#seenBox:not([hidden])', { timeout: 10_000 });
        assert.equal(await seenVal(p2, 'sub'), zklSeen1.sub, '서비스가 받은 sub 가 서비스마다 다르다'); assert.equal(await seenVal(p2, 'aud'), String(BigInt(info2.arid)));
        assert.notEqual(trip.seen.posts[0].ppid, zklSeen1.ppid, 'PPID 가 서비스마다 같다');
        { const t2 = (await visibleText(p2)); assert.equal(/세션을 만들지 않|비교 보기|조건 증명이 필요해/.test(t2), false, t2.slice(0, 200)); }
        await shot(p2, 'zkl_condition_seen');
        await p2.setViewportSize({ width: 390, height: 844 }); await p2.waitForTimeout(300);
        assert.ok(await p2.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), '좁은 화면에서 옆으로 넘친다');
        await shot(p2, 'zkl_condition_seen_narrow');
        await p2.setViewportSize({ width: 1280, height: 900 });
        await p2.click('#logoutBtn'); await p2.waitForSelector('#loginBtn:not([hidden])');   // 다음 사례가 zkTWO 의 로그인 상태에 기대지 않게
        await p2.close();
      });
      await t('zkLogin 방식 ⑦ 로그아웃 → "zkIdP 로 로그인": 카드 없이 그 로그인의 받은 값 칸(auid_s·arid_s·PPID), 잔액은 zkIdP 계정의 것; /user 의 세션은 하나뿐', async () => {
        assert.ok(zPage && zkPPID, '② 가 먼저다');
        await zPage.bringToFront();
        assert.notEqual(await amt('KRW'), '0', '③ 의 입금이 보이지 않는다');
        await zPage.click('#logoutBtn'); await zPage.waitForSelector('#loginBtn:not([hidden])');
        await NO_CARD(zPage);
        zGoogle(); await clickLogin(zPage); await waitText(zPage, '#verdict', '로그인 성공', 120_000);
        await zPage.waitForFunction(() => document.getElementById('viaBadge').textContent.trim() === 'zkIdP', null, { timeout: 15_000 });
        await NO_CARD(zPage);
        const me = await zPage.evaluate(() => fetch('/api/rp/me').then((r) => r.json()));
        assert.equal(me.seen.protocol, 'zk'); assert.equal(String(me.seen.PPID), String(zkPPID)); zkAuidS = String(me.seen.auid_s);
        assert.equal(await zPage.$eval('#seenBox', (e) => e.dataset.protocol), 'zk');
        // 각 세션은 제 계정을 본다(검토 초점 5) — zkIdP 계정의 장부에는 zkLogin 방식 계정의 입금이 없고, 보관 줄·계정 번호 줄이 없다
        await zPage.waitForFunction(() => document.getElementById('accountPPID').checkVisibility(), null, { timeout: 15_000 });
        await zPage.waitForTimeout(1500);
        assert.equal(await amt('KRW'), '0', 'zkLogin 방식 계정의 원화가 zkIdP 계정에 보인다');
        assert.equal(await zPage.$eval('#custodyIdRow', (e) => e.checkVisibility()), false);
        await shot(zPage, 'zkl_then_zkid');
        const up = await openUser(await Z.ctx.newPage());
        await up.waitForFunction(() => document.querySelectorAll('#sessionActions dl').length > 0, null, { timeout: 15_000 });
        const st = await up.evaluate(() => ({ n: document.querySelectorAll('#sessionActions dl').length, codes: [...document.querySelectorAll('#sessionActions dd code')].map((e) => e.title) }));
        assert.equal(st.n, 1, j(st)); assert.ok(st.codes.includes(String(zkPPID)), j(st));
        assert.ok(!st.codes.includes(zklSeen1.ppid), 'zkLogin 방식의 PPID 가 지갑의 세션에 있다');
        await up.close();
      });
      await t('zkLogin 방식 ⑧ 패스키 취소: 승인 창이 "패스키 확인이 취소됐습니다" 와 다시 확인 버튼 — 지갑이 아닌 곳의 메시지는 받지 않고, 창을 닫으면 결과 칸에 그 문장·로그아웃 화면', async () => {
        await zPage.click('#logoutBtn'); await zPage.waitForSelector('#loginBtn:not([hidden])');
        { const wp = await Z.ctx.newPage(); await wp.goto(`${wallet.base}/`); await wp.evaluate(() => localStorage.setItem('__cancelOnce', '1')); await wp.close(); }
        zGoogle(); const trip = await zklTrip(Z.ctx, zPage);
        try {
          await trip.popup.waitForSelector('#authWrapRetryBtn', { timeout: 60_000 });
          assert.ok((await visibleText(trip.popup)).includes('패스키 확인이 취소됐습니다'));
          // 이 페이지(지갑이 아닌 오리진)가 결과 모양의 메시지를 보내도 받지 않는다 — popupCall 은 지갑 오리진·그 창의 것만 본다
          await zPage.evaluate((r_s) => window.postMessage({ type: 'mode3-zkl-result', r_s, result: { ok: true, id_token: 'x.y.z', ppid: '1', sub: '1' } }, '*'), trip.seen.challenge?.r_s ?? '1');
          await zPage.waitForTimeout(800);
          assert.equal(trip.seen.posts.length, 0, '지갑이 아닌 곳의 메시지로 로그인을 냈다');
          await trip.popup.close();
          await waitText(zPage, '#verdict', '승인 창이 닫혔습니다', 15_000);
        } finally { trip.stop(); }
        assert.equal(await zPage.$eval('#loginBtn', (b) => b.checkVisibility()), true);
        assert.equal(await zPage.evaluate(() => fetch('/api/rp/me').then((r) => r.status)), 401);
        await shot(zPage, 'zkl_cancelled');
      });
      await t('zkLogin 방식 ⑨ 다시 로그인 → 새로 고쳐도 로그인·받은 토큰 칸(본문 포함)이 남고(카드 없음), 원화는 zkLogin 방식 계정의 것; ⑩ 좁은 화면(390px)에서 옆으로 넘치지 않는다', async () => {
        zGoogle(); const trip = await zklTrip(Z.ctx, zPage);
        try { await zPage.waitForFunction(() => document.getElementById('viaBadge').textContent.trim() === 'zkLogin 방식', null, { timeout: 120_000 }); } finally { trip.stop(); }
        await zPage.reload();
        await zPage.waitForFunction(() => document.getElementById('viaBadge')?.textContent.trim() === 'zkLogin 방식' && document.getElementById('seenBox')?.checkVisibility() && document.getElementById('seenBox').dataset.protocol === 'zkl', null, { timeout: 20_000 });
        assert.equal(await seenVal(zPage, 'sub'), zklSeen1.sub); await NO_CARD(zPage);
        assert.ok((await zPage.$('#seenJwt')) !== null, '새로 고친 뒤 토큰 본문 칸이 없다');
        await zPage.waitForFunction(() => document.querySelector('.balance-list li[data-asset="KRW"] .bal-amt').textContent.trim() !== '0', null, { timeout: 15_000 });
        assert.equal(await zPage.evaluate(() => [document.getElementById('sessionBar'), document.querySelector('.session-bar')].filter(Boolean).length), 0, '세션 띠가 있다');
        // 저장소: 토큰은 남지 않는다(표시 값만)
        const st = await zPage.evaluate(() => JSON.stringify({ ls: Object.entries(localStorage), ss: Object.entries(sessionStorage) }));
        assert.ok(!/eyJ[A-Za-z0-9_-]{10,}\.eyJ/.test(st), '토큰이 웹 저장소에 있다');
        await shot(zPage, 'zkl_reloaded');
        await zPage.setViewportSize({ width: 390, height: 844 }); await zPage.waitForTimeout(300);
        const over = await zPage.evaluate(() => ({ doc: document.documentElement.scrollWidth - window.innerWidth, card: ['seenBox', 'assets'].map((id) => { const e = document.getElementById(id); return e.scrollWidth - e.clientWidth; }) }));
        assert.ok(over.doc <= 0 && over.card.every((d) => d <= 1), j(over));
        await shot(zPage, 'zkl_logged_in_narrow');
        await zPage.setViewportSize({ width: 1280, height: 720 });
      });
      // ─── 공격 셋(스펙 2026-12-23 attacks-counter-multinode §2.2~§2.5): 운영자가 자기 화면에서 실제로 해 보인다. 같은 시도를 "zkIdP 로 로그인" 의 기록에 하면 어떻게 되는지도 같은 화면에서 ───
      await t('zkLogin 방식 ⑪ 같은 사람이 zkTWO 에도 "zkIdP 로 로그인"(/user 에 속성을 저장한 뒤) — 두 서비스에 그 사람의 zkIdP 로그인 기록이 있다', async () => {
        const up = await openUser(await Z.ctx.newPage()); await up.waitForSelector('#wa_country');
        await up.fill('#wa_birthYear', '1990'); await up.selectOption('#wa_country', 'KR'); await up.click('#attrSaveBtn');
        await up.waitForFunction(() => JSON.parse(localStorage.getItem('mode3_attr_tool_v1') ?? 'null')?.profile?.birthYear === '1990', null, { timeout: 30_000 });
        await up.waitForTimeout(1200); await up.close();
        zGoogle(); const { rpPage, popup } = await startLogin(Z.ctx, rp2); await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
        const me = await rpPage.evaluate(() => fetch('/api/rp/me').then((r) => r.json()));
        assert.equal(me.seen.protocol, 'zk'); zkPPID2 = String(me.seen.PPID); assert.notEqual(zkPPID2, String(zkPPID), 'zkIdP 로그인의 PPID 가 두 서비스에서 같다');
        await popup.close().catch(() => {}); await rpPage.close();
      });
      const zkidpAdmin = async () => {
        const c = (await wallet.get('/user/config')).body;
        const p = await Z.ctx.newPage(); await p.setViewportSize({ width: 1400, height: 900 }); await p.goto(`${c.ciaUrl}/admin`);
        await p.fill('#adminGate .gate-pwd', cia.adminSecret); await p.click('#adminGate .gate-form button[type=submit]');
        await p.waitForSelector('#secAttackVisits', { state: 'visible', timeout: 15_000 });
        return p;
      };
      await t('zkLogin 방식 ⑫ 공격 ① zkIdP 관리자 "발급 기록으로 본 사용자의 RP 이용": 그 계정을 고르면 그 줄만 — zkLogin 방식 줄은 RP 이름(zkONE·zkTWO), zkIdP 로 로그인 줄은 "알 수 없음 — 가려진 값을 승인된 RP n개와 견줬으나 같은 것이 없음"', async () => {
        assert.ok(zkPPID2, '⑪ 이 먼저다');
        const p = await zkidpAdmin();
        await p.waitForFunction((uid) => [...document.querySelectorAll('#visitsAccount option')].some((o) => o.value === uid), uidZ, { timeout: 15_000 });
        await p.selectOption('#visitsAccount', uidZ);
        await p.waitForFunction(() => document.querySelectorAll('#visits tbody tr').length > 0, null, { timeout: 10_000 });
        const rows = await p.$$eval('#visits tbody tr', (trs) => trs.map((tr) => ({ kind: tr.dataset.kind, cells: [...tr.cells].map((c) => c.textContent.replace(/\s+/g, ' ').trim()) })));
        assert.ok(rows.every((r) => r.cells[1].includes('zkl@example.com')), `고른 계정 밖의 줄: ${j(rows)}`);
        const zl = rows.filter((r) => r.kind === 'zkl'), zk = rows.filter((r) => r.kind === 'zkid');
        // 2026-12-29(사용자 지시 — zkTWO 는 특수 암 검진 센터): 업종을 아는 이름은 "이름(업종)" 으로 찍힌다 — 모르는 이름(이 스택의 첫 서비스)은 이름 그대로
        const labelOf = (n) => (n === 'zkTWO' ? 'zkTWO(특수 암 검진 센터)' : n === 'zkONE' ? 'zkONE(가상자산 거래소)' : n);
        for (const name of [info1.name, info2.name]) assert.ok(zl.some((r) => r.cells[3] === labelOf(name)), `zkLogin 방식 줄에 ${labelOf(name)} 가 없다: ${j(zl)}`);
        assert.ok(zl.every((r) => r.cells[2] === 'zkLogin 방식') && zk.every((r) => r.cells[2] === 'zkIdP 로 로그인'), j(rows));
        assert.ok(zk.length >= 3, `zkIdP 로 로그인 줄이 모자란다: ${j(rows)}`);
        // 2026-12-24 사용자 결정 D1: 결과가 정해진 대조를 걷었다 — zkIdP 가 받은 것만(가려진 값뿐, r_rp 는 오지 않는다)
        for (const r of zk) assert.equal(r.cells[3], '발급 요청만으로는 알 수 없음 — RP 를 가리키는 값은 r_rp 로 가려진 채(arid_s·auid_s)로만 오고, r_rp 는 zkIdP 에 오지 않습니다', j(r));
        { const d = (await text(p, '#secAttackVisits .desc')).trim(); assert.ok(d.includes('발급 요청에서 본 것'), d); }
        assert.equal((await text(p, '#secAttackVisits h3')).trim(), '발급 기록으로 본 사용자의 RP 이용');   // 2026-12-24 고치기 F12: 관리자 화면은 "RP"
        await p.evaluate(() => document.getElementById('secAttackVisits').scrollIntoView()); await shot(p, 'attack1_visits');
        assert.ok(await p.evaluate(() => { const c = document.getElementById('secAttackVisits'); return c.scrollWidth <= c.clientWidth + 1; }), '표가 카드 밖으로 넘친다');
        await p.close();
      });
      await t('zkLogin 방식 ⑬ 공격 ② 서비스 관리자 "다른 RP 와 기록 합치기": zkTWO 에서 내보내 복사 → zkONE 에 붙여 넣고 맞춰 보기 — zkLogin 방식 줄은 같은 sub 로 이어지고, zkIdP 로 로그인 줄은 0쌍; 빈 칸·JSON 이 아닌 글·같은 서비스의 기록은 사유 문장', async () => {
        assert.ok(zkPPID2, '⑪ 이 먼저다');
        const adminOf = async (svc) => {
          const ap = await Z.ctx.newPage(); await ap.setViewportSize({ width: 1400, height: 900 }); await ap.goto(`${svc.base}/admin`);
          await ap.fill('#adminGate .gate-pwd', RP_ADMIN_SECRET); await ap.click('#adminGate .gate-form button[type=submit]');
          await ap.waitForSelector('#attackCard', { state: 'visible', timeout: 15_000 }); return ap;
        };
        const exportOf = async (ap) => { await ap.$eval('#attackExport', (e) => { e.textContent = ''; }); await ap.click('#attackExportBtn'); await ap.waitForFunction(() => document.getElementById('attackExport').textContent.trim().startsWith('{'), null, { timeout: 15_000 }); return ap.$eval('#attackExport', (e) => e.textContent); };
        const two = await adminOf(rp2), theirs = await exportOf(two);
        assert.equal(await two.$eval('#attackExportCopy', (b) => b.checkVisibility()), true, '내보낸 글의 복사 버튼이 없다');
        await shot(two, 'attack2_export');
        const one = await adminOf(rp), mine = await exportOf(one);
        const verdictText = async () => (await text(one, '#attackResult')).replace(/\s+/g, ' ');
        const press = async () => { await one.$eval('#attackResult', (e) => { e.textContent = ''; }); await one.click('#attackLinkBtn'); await one.waitForFunction(() => document.getElementById('attackLinkBtn').dataset.busy !== '1' && document.getElementById('attackResult').textContent.trim().length > 0, null, { timeout: 15_000 });   /* 2026-12-26: 처리 중 한 줄("처리 중…")이 아니라 끝난 결과를 기다린다 */ return verdictText(); };
        await one.fill('#attackPaste', ''); assert.ok((await press()).includes('붙여 넣은 글이 없습니다'), await verdictText());
        await one.fill('#attackPaste', '{"service":'); assert.ok((await press()).includes('JSON 이 아닙니다'), await verdictText());
        await one.fill('#attackPaste', mine); assert.ok((await press()).includes('같은 arid'), await verdictText());
        await one.fill('#attackPaste', theirs); await press();
        const M = JSON.parse(mine), T = JSON.parse(theirs), n = (e, via) => e.records.filter((x) => x.via === via).length;
        const a = n(M, 'zkl'), b = n(T, 'zkl'), c = n(M, 'zkid'), d = n(T, 'zkid');
        assert.ok(a >= 1 && b >= 1 && c >= 1 && d >= 1, j({ a, b, c, d }));
        const sum = await one.evaluate(() => Object.fromEntries([...document.querySelectorAll('#attackResult [data-sum]')].map((e) => [e.dataset.sum, e.textContent.replace(/\s+/g, ' ').trim()])));
        assert.equal(sum.zkl, `zkLogin 방식 기록 ${a} × ${b} 쌍 가운데 ${a * b}쌍이 이어짐`, j(sum));
        assert.ok(sum.zkid.startsWith(`zkIdP 로 로그인 기록 ${c} × ${d} 쌍 가운데 0쌍 — 견준 값: `) && sum.zkid.includes('auid_s') && sum.zkid.includes('pk_i'), j(sum));
        const pairs = await one.$$eval('#attackPairs tbody tr', (trs) => trs.map((tr) => ({ values: [...tr.querySelectorAll('code[data-value]')].map((c) => c.dataset.value), copy: tr.querySelectorAll('.copy-btn').length })));
        assert.equal(pairs.length, a * b, j(pairs));
        for (const p of pairs) { assert.ok(p.values.includes(zklSeen1.sub), `이은 값이 그 sub 가 아니다: ${j(p)}`); assert.ok(p.copy >= 1, '같은 값에 복사 버튼이 없다'); }
        // 로그인 목록의 식별자에도 복사 버튼(시연자가 PPID·auid_s 를 zkIdP 화면으로 옮긴다)
        assert.ok(await one.evaluate(() => document.querySelectorAll('#auids .copy-btn').length > 0), 'auid_s ↔ PPID 표에 복사 버튼이 없다');
        await one.evaluate(() => document.getElementById('attackCard').scrollIntoView()); await shot(one, 'attack2_linked');
        assert.ok(await one.evaluate(() => { const e = document.getElementById('attackCard'); return e.scrollWidth <= e.clientWidth + 1; }), '카드 밖으로 넘친다');
        // 2026-12-26 셀프 피드백: 이 RP 의 기록을 다시 읽는 동안 앞의 결과(이어진 쌍의 표)를 두지 않는다 — 읽기를 붙잡아 둔 동안 결과 칸은 "처리 중…" 한 줄이고, 끝나면 같은 결과가 다시 나온다
        { let release; const held = new Promise((r) => { release = r; });
          await one.route('**/api/mode3/admin/attack/export', async (route) => { await held; await route.continue(); });
          try {
            await one.click('#attackLinkBtn');
            await one.waitForFunction(() => document.getElementById('attackLinkBtn').dataset.busy === '1', null, { timeout: 5_000 });
            assert.ok((await verdictText()).includes('처리 중'), await verdictText());
            assert.equal(await one.$$eval('#attackPairs', (e) => e.length), 0, '답을 기다리는 동안 앞의 표가 남았다');
          } finally { release(); await one.waitForFunction(() => document.getElementById('attackLinkBtn').dataset.busy !== '1', null, { timeout: 15_000 }); await one.unroute('**/api/mode3/admin/attack/export'); }
          assert.equal(await one.$$eval('#attackPairs tbody tr', (trs) => trs.length), a * b, '다시 맞춰 본 결과가 같지 않다'); }
        await two.close(); await one.close();
      });
      await t('zkLogin 방식 ⑭ 공격 ③ zkIdP 관리자 "RP 가 건넨 식별자로 사용자 찾기": 서비스가 받은 sub 로 이메일·무엇과 같았는지·그 계정의 발급 기록 — zkIdP 로 로그인의 PPID·auid_s 로는 "이 zkIdP 의 기록에 없습니다 — 견준 것: 계정 n개의 …" 까지만', async () => {
        assert.ok(zklSeen1 && zkAuidS && zkPPID2, '앞 사례가 먼저다');
        const p = await zkidpAdmin();
        const find = async (v) => { await p.$eval('#whoisResult', (e) => { e.textContent = ''; }); await p.fill('#whoisValue', String(v)); await p.click('#whoisBtn'); await p.waitForFunction(() => document.getElementById('whoisBtn').dataset.busy !== '1' && document.getElementById('whoisResult').textContent.trim().length > 0, null, { timeout: 15_000 });   /* 2026-12-26: 처리 중 한 줄이 아니라 끝난 결과를 기다린다 */ return (await text(p, '#whoisResult')).replace(/\s+/g, ' '); };
        const hit = await find(zklSeen1.sub);
        assert.ok(hit.includes('zkl@example.com') && hit.includes('zkLogin 방식의 sub'), hit);
        assert.ok((await p.$$eval('#whoisResult tbody tr', (trs) => trs.length)) >= 4, '그 계정의 발급 기록이 없다');
        await p.evaluate(() => document.getElementById('secAttackWhois').scrollIntoView()); await shot(p, 'attack3_found');
        // 2026-12-26 셀프 피드백: 답이 오기 전에는 앞의 결과("찾음")를 두지 않는다 — 요청을 붙잡아 둔 동안 결과 칸은 "처리 중…" 한 줄이다(그전에는 앞 값의 이메일이 새 값의 답처럼 남아 있었다)
        { let release; const held = new Promise((r) => { release = r; });
          await p.route('**/cia/admin/attack/whois', async (route) => { await held; await route.continue(); });
          try {
            await p.fill('#whoisValue', String(zkPPID)); await p.click('#whoisBtn');
            await p.waitForFunction(() => document.getElementById('whoisBtn').dataset.busy === '1', null, { timeout: 5_000 });
            const mid = (await text(p, '#whoisResult')).replace(/\s+/g, ' ');
            assert.ok(mid.includes('처리 중') && !mid.includes('zkl@example.com'), `답을 기다리는 동안의 결과 칸: ${mid}`);
          } finally { release(); await p.waitForFunction(() => document.getElementById('whoisBtn').dataset.busy !== '1', null, { timeout: 15_000 }); await p.unroute('**/cia/admin/attack/whois'); } }
        for (const v of [zkPPID, zkPPID2]) {
          const miss = await find(v);
          assert.match(miss, /이 zkIdP 의 기록에 없습니다 — 견준 것: 계정 [0-9]+개의 /, miss); assert.equal(miss.includes('zkl@example.com'), false, miss);
          assert.equal(/찾을 수 없|알 수 없/.test(miss), false, `단정하는 문장: ${miss}`);
        }
        // r_rp 없이 못 찾았으면 공모의 길이 있다는 한 줄(D1)
        assert.ok((await text(p, '#whoisResult')).includes('auid_s 는 RP 가 r_rp 를 함께 건네면 다시 계산해 견줄 수 있습니다.'), await text(p, '#whoisResult'));
        await shot(p, 'attack3_not_in_record');
        // 2026-12-24 사용자 결정 D1: 공모 — 서비스가 그 로그인에 정한 r_rp 를 auid_s 와 함께 건네면 zkIdP 가 다시 계산해 찾는다. 이 시험 스택(TRACE=0)은 발급 기록에 auid_s 를 남기므로
        // 기록에 없는 값으로 본다 — 서비스(zkTWO)의 내보내기에서 그 로그인의 r_rp 를 읽어, 발급하지 않은 새 r_rp 로 같은 계정·zkTWO 의 auid_s 를 계산한다
        { const ex = (await rp2.get('/api/mode3/admin/attack/export', { 'X-RP-Admin-Secret': RP_ADMIN_SECRET })).body;
          const rec = ex.records.find((x) => x.via === 'zkid' && x.ids.auid_s === String(zkAuidS) ) ?? ex.records.find((x) => x.via === 'zkid' && x.ids.r_rp);
          assert.ok(rec?.ids?.r_rp, `zkTWO 의 내보내기에 r_rp 가 없다: ${j(ex.records.filter((x) => x.via === 'zkid').map((x) => Object.keys(x.ids)))}`);
          const auidZ = (await cia.adminGet('/cia/accounts')).body.accounts.find((a) => a.uid === uidZ)?.auid;
          const { auidSOf } = await import('../lib/mode3_credential.js');
          const fresh = 12345678901234567890n, val = (await auidSOf({ auid: BigInt(auidZ), arid: BigInt(info2.arid), r_rp: fresh })).toString();
          await p.fill('#whoisRrp', fresh.toString());
          const hit = await find(val);
          assert.equal(info2.name, 'zkTWO');   // 찾은 서비스도 이름 옆에 업종(2026-12-29)
          assert.ok(hit.includes('zkl@example.com — RP zkTWO(특수 암 검진 센터) 에 로그인한 사용자입니다.') && hit.includes('건넨 r_rp 로 다시 계산한 auid_s'), `공모로 찾기: ${hit}`);
          assert.ok(hit.includes('RP 가 r_rp 를 건넸기 때문에 다시 계산할 수 있었습니다(zkIdP 와 RP 의 공모)'), hit);
          await shot(p, 'attack3_collusion');
          await p.fill('#whoisRrp', (fresh + 1n).toString());
          const miss = await find(val);
          assert.match(miss, /이 zkIdP 의 기록에 없습니다 — 견준 것: .*건넨 r_rp 로 다시 계산한 auid_s/, miss); assert.match(miss, /다시 계산해 견준 것: 계정 [0-9]+개 × 승인된 RP [0-9]+개/, miss);
          await p.fill('#whoisRrp', ''); }
        // auid_s: 추적 기록 전용(라이브 기본)이면 zkIdP 가 남기지 않아 "기록에 없습니다", 발급 기록을 남기는 구성(TRACE=0 — 이 시험 스택)이면 그 기록으로 찾는다(스펙 §2.5 "남기는 zkIdP 라면 답할 수 있다")
        { const traceOnly = (await cia.adminGet('/cia/openings')).body?.disabled === true, a = await find(zkAuidS);
          if (traceOnly) assert.match(a, /이 zkIdP 의 기록에 없습니다 — 견준 것: /, a);
          else assert.ok(a.includes('zkl@example.com') && a.includes('발급 기록의 auid_s'), a); }
        assert.ok((await find('abc')).length > 0);
        assert.equal((await text(p, '#whoisResult')).includes('기록에 없습니다'), false, '형식이 틀린 값을 견준 것처럼 말한다');
        await p.close();
      });
      // 2026-12-24 셀프 피드백 고치기 G9·G10·G7·G12·G8 — 두 관리자 화면의 식별자·설명·낡은 표시(이 묶음의 마지막: 끝에서 Z 의 계정을 관리자 화면으로 지운다)
      const rpAdminZ = async () => {
        const ap = await Z.ctx.newPage(); await ap.setViewportSize({ width: 1400, height: 900 }); await ap.goto(`${rp.base}/admin`);
        await ap.fill('#adminGate .gate-pwd', RP_ADMIN_SECRET); await ap.click('#adminGate .gate-form button[type=submit]');
        await ap.waitForSelector('#attackCard', { state: 'visible', timeout: 15_000 });
        await ap.waitForFunction(() => document.querySelectorAll('#logins tbody tr').length > 0, null, { timeout: 15_000 });
        return ap;
      };
      await t('zkLogin 방식 ⑮ 서비스 관리자 로그인 기록(셀프 피드백 고치기 G9·G10): zkLogin 방식 줄에 그 계정의 sub(줄여 보이고 title 에 전체)와 ⧉ — 설명은 화면에 있는 줄의 종류대로(zkIdP 로 로그인 줄·zkLogin 방식 줄)', async () => {
        assert.ok(zklSeen1, '앞 사례가 먼저다');
        const ap = await rpAdminZ();
        // G9: zkLogin 방식 줄의 sub(줄여 보이고 title 에 전체)와 ⧉
        { const zl = await ap.$$eval('#logins tbody tr', (trs) => trs.map((tr) => { const c = tr.querySelector('code[data-zkl-sub]'); return c ? { sub: c.dataset.zklSub, title: c.title, text: c.textContent, copy: c.parentElement.querySelectorAll('.copy-btn').length } : null; }).filter(Boolean));
          assert.ok(zl.length >= 1, 'zkLogin 방식 줄에 sub 가 없다');
          for (const x of zl) { assert.equal(x.sub, zklSeen1.sub, j(x)); assert.ok(x.title.includes(zklSeen1.sub), j(x)); assert.ok(x.text.startsWith('sub ') && x.text.length < 40, j(x)); assert.equal(x.copy, 1, j(x)); } }
        // G10: 설명은 있는 줄의 종류대로 — 이 서비스에는 zkIdP 로 로그인·zkLogin 방식 줄이 둘 다 있다. "이 주소만 압니다" 를 모든 줄에 대해 말하지 않는다
        { const d = (await text(ap, '#loginsCard .desc')).trim();
          assert.ok(d.includes('zkIdP 로 로그인한 줄') && d.includes('zkLogin 방식 줄') && d.includes('sub'), `로그인 기록 설명: ${d}`);
          assert.equal(d.includes('RP 는 누구인지 모르고 이 주소만 압니다'), false, d); }
        // D1: "auid_s ↔ PPID 대응" 표에 그 로그인의 r_rp 와 ⧉(공모의 재료)
        { const hdr = await ap.$$eval('#auids thead th', (ths) => ths.map((x) => x.textContent.trim()));
          assert.ok(hdr.includes('r_rp'), j(hdr));
          const cells = await ap.$$eval('#auids td[data-col="r_rp"]', (tds) => tds.map((td) => ({ v: td.querySelector('code')?.title ?? '', copy: td.querySelectorAll('.copy-btn').length })));
          assert.ok(cells.some((c) => /^[0-9]{10,}$/.test(c.v) && c.copy === 1), `r_rp 칸: ${j(cells)}`); }
        await ap.close();
      });
      await t('zkLogin 방식 ⑯ 서비스 관리자 "다른 RP 와 기록 합치기"(셀프 피드백 고치기 G7·G12): 내보내기 실패는 옛 글과 ⧉ 를 지우고, 다시 성공하면 실패 카드를 지운다 · 맞춰 보기 중 이 RP 의 기록을 못 읽으면 제목은 "맞춰 보지 못했습니다" · arid 가 아직 없는 서비스의 내보내기·맞춰 보기는 그 까닭', async () => {
        const ap = await rpAdminZ();
        const exportText = () => ap.$eval('#attackExport', (e) => e.textContent.trim());
        const failCards = () => ap.$$eval('#attackResult .verdict.bad', (vs) => vs.map((v) => v.textContent.replace(/\s+/g, ' ').trim()));
        const clickWait = async (sel, done) => { await ap.click(sel); await ap.waitForFunction(done, null, { timeout: 15_000 }); };
        // G7: 성공 → 실패(서버에 닿지 못함): 옛 글과 ⧉ 를 지운다 → 다시 성공: 실패 카드를 지운다
        await clickWait('#attackExportBtn', () => document.getElementById('attackExport').textContent.trim().startsWith('{'));
        await ap.route('**/api/mode3/admin/attack/export', (r) => r.abort());
        await clickWait('#attackExportBtn', () => document.querySelectorAll('#attackResult .verdict.bad').length > 0);
        assert.ok((await failCards())[0].includes('기록을 내보내지 못했습니다'), j(await failCards()));
        assert.equal(await exportText(), '', '내보내기가 실패했는데 옛 글이 남았다');
        assert.equal(await ap.$eval('#attackExportCopy', (b) => b.hidden), true, '내보내기가 실패했는데 ⧉ 가 남았다');
        // 맞춰 보기 중 이 RP 의 기록을 읽지 못함 — 제목은 누른 버튼(맞춰 보기)의 것
        await ap.fill('#attackPaste', '{"service":{"arid":"1"},"exportedAt":"x","records":[]}');
        await ap.$eval('#attackResult', (e) => { e.textContent = ''; });
        await clickWait('#attackLinkBtn', () => document.querySelectorAll('#attackResult .verdict.bad').length > 0);
        { const f = (await failCards())[0]; assert.ok(f.includes('맞춰 보지 못했습니다') && !f.includes('기록을 내보내지 못했습니다'), `맞춰 보기의 실패 제목: ${f}`); }
        await ap.unroute('**/api/mode3/admin/attack/export');
        await clickWait('#attackExportBtn', () => document.getElementById('attackExport').textContent.trim().startsWith('{'));
        assert.deepEqual(await failCards(), [], '내보내기가 성공했는데 앞의 실패 카드가 남았다');
        assert.equal(await ap.$eval('#attackExportCopy', (b) => b.hidden), false);
        // G12: arid 가 아직 없는 서비스(등록 전)의 내보내기·맞춰 보기 — 까닭을 말한다
        await ap.route('**/api/mode3/admin/attack/export', async (r) => { const res = await r.fetch(); const b = await res.json(); return r.fulfill({ response: res, json: { ...b, service: { ...b.service, arid: null } } }); });
        await clickWait('#attackExportBtn', () => document.querySelectorAll('#attackResult .verdict.bad').length > 0);
        { const f = (await failCards())[0]; assert.ok(f.includes('arid') && f.includes('아직'), `arid 없는 내보내기: ${f}`); assert.equal(await exportText(), ''); }
        await ap.$eval('#attackResult', (e) => { e.textContent = ''; });
        await clickWait('#attackLinkBtn', () => document.querySelectorAll('#attackResult .verdict.bad').length > 0);
        { const f = (await failCards())[0]; assert.ok(f.includes('맞춰 보지 못했습니다') && f.includes('arid') && f.includes('아직'), `arid 없는 맞춰 보기: ${f}`); }
        await ap.unroute('**/api/mode3/admin/attack/export');
        await ap.close();
      });
      await t('zkLogin 방식 ⑰ zkIdP 관리자 발급 기록(셀프 피드백 고치기 G8·G12): 첫 읽기가 실패하면 자리 글이 "관리자 비밀번호를 넣으면 …" 이 아니다 · "새로고침" 연타는 한 번만 읽는다 · 설명의 "가장 최근 n줄" 은 서버의 값 · 이 화면에서 계정을 지우면 발급 기록을 다시 읽고 그 계정의 찾기 결과를 비운다(이 묶음의 마지막)', async () => {
        assert.ok(zklSeen1, '앞 사례가 먼저다');
        const c = (await wallet.get('/user/config')).body;
        const p = await Z.ctx.newPage(); await p.setViewportSize({ width: 1400, height: 900 });
        await p.route('**/cia/admin/attack/visits', (r) => r.abort());
        await p.goto(`${c.ciaUrl}/admin`);
        await p.fill('#adminGate .gate-pwd', cia.adminSecret); await p.click('#adminGate .gate-form button[type=submit]');
        await p.waitForSelector('#secAttackVisits', { state: 'visible', timeout: 15_000 });
        await p.waitForFunction(() => !document.getElementById('visitsNote').hidden, null, { timeout: 15_000 });
        { const v = (await text(p, '#visits')).trim(); assert.equal(/비밀번호를 넣으면|시크릿을 넣으면/.test(v), false, `첫 읽기 실패 뒤의 자리 글: ${v}`); assert.ok(v.length > 0, '자리 글이 비었다'); }
        await p.unroute('**/cia/admin/attack/visits');
        // "새로고침" 연타 — 처리 중에는 무시한다(요청 한 번)
        let reads = 0;
        await p.route('**/cia/admin/attack/visits', async (r) => { reads++; await new Promise((ok) => setTimeout(ok, 1500)); return r.continue(); });
        await p.click('#visitsBtn'); await p.click('#visitsBtn'); await p.click('#visitsBtn');
        await p.waitForFunction(() => document.querySelectorAll('#visits tbody tr').length > 0 && !document.getElementById('visitsBtn').dataset.busy, null, { timeout: 15_000 });
        assert.equal(reads, 1, `처리 중의 새로고침이 다시 읽었다: ${reads}번`);
        await p.unroute('**/cia/admin/attack/visits');
        // G12: 카드 설명의 "가장 최근 n줄" 은 서버가 쓰는 값
        { const max = (await cia.adminGet('/cia/admin/attack/visits')).body.max, d = (await text(p, '#secAttackVisits .desc')).trim();
          assert.ok(Number.isInteger(max) && d.includes(`가장 최근 ${max}줄`), `설명의 줄 수(${max}): ${d}`); }
        // G8: 그 계정을 찾은 결과 → 이 화면에서 계정 삭제 → 발급 기록을 다시 읽어 그 계정의 줄이 없고, 찾기 결과도 비워진다
        await p.fill('#whoisValue', String(zklSeen1.sub)); await p.click('#whoisBtn');
        await waitText(p, '#whoisResult', 'zkl@example.com', 15_000);
        await p.waitForFunction(() => [...document.querySelectorAll('#visits tbody tr')].some((tr) => tr.textContent.includes('zkl@example.com')), null, { timeout: 15_000 });
        await p.fill('#uid', uidZ); await p.click('#deleteBtn');
        await waitText(p, '#adminVerdict', uidZ.slice(0, 8), 30_000).catch(() => {});
        await p.waitForFunction(() => ![...document.querySelectorAll('#visits tbody tr')].some((tr) => tr.textContent.includes('zkl@example.com')), null, { timeout: 15_000 })
          .catch(async () => { throw new Error(`계정을 지웠는데 발급 기록에 그 계정의 줄이 남았다: ${(await text(p, '#visits')).slice(0, 300)}`); });
        assert.equal((await text(p, '#whoisResult')).includes('zkl@example.com'), false, '계정을 지웠는데 찾기 결과가 남았다');
        await shot(p, 'admin_after_delete');
        await p.close();
      });
    } finally { await Z.ctx.close().catch(() => {}); await cia.adminPost('/cia/account/delete', { uid: uidZ }).catch(() => {}); }
  }
  // 2026-12-25(논문 G5 "사용자가 고른 범위만"): 승인 창의 "요청한 조건" 칸이 집합 조건의 원소와 개수를 보인다(mode3/user/cond_set.js). 그전에는 "국가: 서비스가 정한 값 중 하나" 한 줄이라
  // 좁은 요청과 넓은 요청이 똑같이 보였다. 원소의 이름은 zkIdP 의 속성 스키마(/cia/attr_schema)로 바꾸는데, 그 요청은 조건이 있든 없든 승인 창마다 똑같이 나가야 한다 —
  // 조건 있는 요청에서만 받으면 zkIdP 가 그 요청의 유무로 조건 서비스의 로그인을 가려낸다. 같은 사용자·같은 상태(계정·패스키 있음)로 zkONE 한 번, zkTWO 한 번을 잰다.
  // 자리: 아래 "특이한 상황 3" 보다 앞 — 그 사례가 zkTWO 의 인증서를 회수해 그 뒤에는 zkTWO 의 승인 창이 열리지 않는다(첫 전체 실행에서 그 자리에 두었다가 창을 기다리다 끝났다)
  await t('승인 창의 "요청한 조건"(G5): zkTWO 는 "국가: KR, JP 중 하나(2개)" 를 나이 줄과 함께 보이고(옛 "서비스가 정한 값 중 하나" 없음), zkONE 은 "없음 — 조건을 공개하지 않고 로그인합니다." — 두 승인 창이 zkIdP 에 낸 속성 스키마 요청(/cia/attr_schema) 수가 같다', async () => {
    const G = await newBrowserWith('5c'.repeat(32)), subG = 'google-user-g5';
    const schemaReqs = () => G.reqs.filter((r) => r.url.includes('/cia/attr_schema'));
    /** 승인 창 요약의 "요청한 조건" 칸 — 창이 Google 을 다녀오는 동안에도 다시 본다. ready(값)가 참이 될 때까지(상한 ms). 스키마가 늦으면 처음에는 #코드로 보였다가 이름으로 바뀐다 */
    const condCell = async (popup, ready, ms = 60_000) => {
      const t0 = Date.now(); let last = null;
      for (;;) {
        const v = await popup.evaluate(() => {
          const els = [...document.querySelectorAll('#authSummary dt, #authSummary dd')];
          const i = els.findIndex((e) => e.tagName === 'DT' && e.textContent.trim() === '요청한 조건');
          return i >= 0 && els[i + 1]?.tagName === 'DD' ? els[i + 1].textContent.trim() : null;
        }).catch(() => undefined);
        if (v !== undefined) last = v;
        if (typeof v === 'string' && ready(v)) return v;
        if (Date.now() - t0 > ms) throw new Error(`승인 창의 "요청한 조건" 칸이 기다린 모양이 되지 않았다(${ms}ms) — 지금: ${j(last)} · ${popup.isClosed() ? '창이 닫혔다' : popup.url()}`);
        await new Promise((r) => setTimeout(r, 150));
      }
    };
    /** 한 서비스에 로그인하며 잰다 — 조건 칸, 그 로그인 동안 이 브라우저가 낸 속성 스키마 요청 수(창이 닫힌 뒤에 센다). */
    const measure = async (svc, ready, verdict, shotName = null) => {
      const n0 = schemaReqs().length;
      asNew(subG)();
      const { rpPage, popup } = await startLogin(G.ctx, svc);
      const cond = await condCell(popup, ready);
      await waitText(rpPage, '#verdict', verdict, 120_000);
      if (shotName && !popup.isClosed()) await shot(popup, shotName).catch(() => {});
      if (!popup.isClosed()) await popup.close().catch(() => {});
      await new Promise((r) => setTimeout(r, 500));
      const got = schemaReqs().slice(n0);
      await rpPage.close();
      return { cond, n: got.length, from: got.map((r) => r.from) };
    };
    try {
      // 계정·패스키를 먼저 만든다 — 아래 두 번은 같은 상태에서 잰다(처음 로그인의 패스키 만들기 걸음이 끼지 않게)
      asNew(subG)();
      { const { rpPage, popup } = await startLogin(G.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000); await popup.close().catch(() => {}); await rpPage.close(); }
      const one = await measure(rp, () => true, '로그인 성공');
      // 속성이 없는 사용자라 zkTWO 로그인은 조건 증명에서 실패한다 — 승인 창의 요약은 그 전에 보인다(이 사례는 요약만 본다)
      const two = await measure(rp2, (v) => v.includes('국가') && !/#\d/.test(v), PROOF_FAIL, 'g5_popup_zktwo');
      assert.equal(one.cond, '없음 — 조건을 공개하지 않고 로그인합니다.', `zkONE 의 조건 칸: ${j(one.cond)}`);
      assert.ok(two.cond.includes('국가: KR, JP 중 하나(2개)'), `zkTWO 의 집합 조건 줄: ${j(two.cond)}`);
      assert.equal(two.cond.includes('서비스가 정한 값 중 하나'), false, `옛 문장이 남았다: ${j(two.cond)}`);
      assert.match(two.cond, /출생연도 (≤ \d+|\d+–\d+) · /, `나이 조건 줄(출생연도 ≤ hi 또는 lo–hi)이 집합 줄 앞에 없다: ${j(two.cond)}`);
      console.log(`       · 속성 스키마 요청: zkONE ${one.n}번(${j(one.from)}) · zkTWO ${two.n}번(${j(two.from)})`);
      assert.ok(one.n > 0, `조건 없는 서비스의 승인 창이 속성 스키마를 받지 않았다: ${j(one)}`);
      assert.equal(two.n, one.n, `두 승인 창의 속성 스키마 요청 수가 다르다 — zkIdP 가 조건 서비스의 로그인을 가려낼 수 있다: ${j({ zkONE: one.n, zkTWO: two.n })}`);
    } finally { await G.ctx.close(); await cia.adminPost('/cia/account/delete', { uid: uidOf(google.provider, subG) }).catch(() => {}); }
  });
  await t('특이한 상황 3(관리자·만료): 관리자 비밀번호 틀림; 로그인한 사용자의 계정을 관리자가 삭제; 블록이 흘러 세션이 만료 → 거절(로그인 그대로) → "로그아웃" → 다시 로그인; 서비스의 인증서를 회수 → 서비스 화면', async () => {
    const M = await newBrowserWith('e3'.repeat(32)), uidM = uidOf(google.provider, 'google-user-M');
    const N = await newBrowserWith('e4'.repeat(32)), uidN = uidOf(google.provider, 'google-user-N');
    const c = (await wallet.get('/user/config')).body;
    try {
      // ① 관리자 비밀번호 틀림
      const adm = await M.ctx.newPage(); await adm.goto(`${c.ciaUrl}/admin`);
      await adm.fill('#adminGate .gate-pwd', 'wrong-password'); await adm.click('#adminGate .gate-form button[type=submit]'); await adm.waitForTimeout(1500);
      NOTE(`관리자 비밀번호 틀림 → ${(await visibleText(adm)).replace(/\s+/g, ' ').slice(0, 160)}`); await shot(adm, 'odd3_admin_wrong_pwd');
      assert.equal(await adm.$eval('#adminGate', (e) => e.hidden), false, '틀린 비밀번호로 들어갔다');
      await adm.fill('#adminGate .gate-pwd', cia.adminSecret); await adm.click('#adminGate .gate-form button[type=submit]'); await adm.waitForFunction(() => document.getElementById('adminGate').hidden, null, { timeout: 15_000 });
      // ② 로그인한 사용자의 계정을 관리자가 삭제
      google.setNextSub('google-user-N'); google.setNextClaims({ email: 'noa@example.com', email_verified: true });
      let { rpPage, popup } = await startLogin(N.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
      const up = await openUser(await N.ctx.newPage());
      assert.equal((await cia.adminPost('/cia/account/delete', { uid: uidN })).status, 200);
      await up.waitForTimeout(5000);
      NOTE(`계정이 삭제된 뒤 /user → ${(await visibleText(up)).replace(/\s+/g, ' ').slice(40, 300)}`); await shot(up, 'odd3_deleted_user');
      await rpPage.bringToFront(); await rpPage.fill('#txValue', TX_AMT); await rpPage.click('#txBtn'); await settle(rpPage, '#txVerdict', 120_000);
      NOTE(`계정이 삭제된 뒤 서비스에서 출금 → ${(await flat(rpPage, '#txVerdict')).slice(0, 230)}`); await shot(rpPage, 'odd3_deleted_withdraw');
      // 다시 로그인하면: 같은 패스키로 새로 등록된다
      await rpPage.close(); ({ rpPage, popup } = await startLogin(N.ctx, rp)); await settle(rpPage);
      NOTE(`계정이 삭제된 뒤 다시 로그인 → ${(await flat(rpPage, '#verdict')).slice(0, 160)}`); await up.close();
      // ③ 블록이 흘러 세션이 만료
      await chainRead.send('hardhat_mine', ['0x258']);   // 600 블록
      // 블록을 한꺼번에 600개 넘긴 것은 테스트의 일이다(실제로는 zkIdP 가 주기적으로 게시한다) — 게시를 한 번 시키고 거울에 올린 뒤(운영의 하트비트) 출금하고 "세션 복구" 가 되는지 본다.
      // 2026-12-10: 그전에는 게시를 출금 뒤에 했다 — 지갑이 만료를 미리 거절했기 때문이다. 이제 거래가 체인에 가므로 root 가 늙어 있으면 RootTooOld(유효 블록보다 먼저 본다)로 막혀 서비스가 보내지 않는다
      await cia.adminPost('/cia/publish', {}).catch(() => {});
      await cia.adminPost('/cia/admin/relay', {}).catch(() => {});
      await rpPage.bringToFront(); await rpPage.fill('#txValue', TX_AMT); await rpPage.click('#txBtn'); await settle(rpPage, '#txVerdict', 120_000).catch(() => settle(rpPage, '#verdict', 5_000));
      NOTE(`세션 만료 뒤 출금 → ${(await flat(rpPage, '#txVerdict')).slice(0, 200)} ${(await flat(rpPage, '#verdict')).slice(0, 200)}`);
      await shot(rpPage, 'odd3_expired');
      // 2026-12-10(스펙 §15.5): 계정이 Expired 로 거절한다(체인에 실패한 거래) — 그때 거절 문장. 2026-12-11(D11): 띠 없이 로그아웃된 화면 → "로그인" 으로 다시. 문장의 세부는 앞의 "유효 블록이 지난 세션" 사례가 본다
      // 2026-12-18(사용자 지시 — 로그아웃 버튼 전에는 로그인 유지): 거절 뒤에도 로그인 그대로 — 출금 칸의 거절 문장, "로그아웃" → "로그인" 으로 다시
      assert.ok((await flat(rpPage, '#txVerdict')).includes('거래가 거절됐습니다') && (await flat(rpPage, '#txVerdict')).includes('유효 블록'), `${await flat(rpPage, '#txVerdict')} | ${await flat(rpPage, '#txLog')}`);
      assert.equal(await rpPage.evaluate(() => document.getElementById('loginBtn').checkVisibility()), false, '출금이 거절된 뒤 로그아웃 상태가 됐다');
      await rpPage.click('#logoutBtn'); await rpPage.waitForFunction(() => document.getElementById('loginBtn').checkVisibility(), null, { timeout: 15_000 });
      google.setNextSub('google-user-N'); google.setNextClaims({ email: 'noa@example.com', email_verified: true });
      await clickLogin(rpPage); await settle(rpPage).catch(() => {});
      NOTE(`다시 로그인 → ${(await flat(rpPage, '#verdict')).slice(0, 160)}`);
      await rpPage.close();
      // ④ 관리자가 zkTWO 의 인증서를 회수 → 서비스 화면
      await adm.bringToFront(); await adm.click('#rpsBtn'); await adm.waitForFunction(() => [...document.querySelectorAll('#rps tr')].some((tr) => tr.textContent.includes('zkTWO')), null, { timeout: 15_000 });
      await adm.evaluate(() => { const tr = [...document.querySelectorAll('#rps tr')].find((x) => x.textContent.includes('zkTWO')); [...tr.querySelectorAll('button')].find((b) => /회수/.test(b.textContent)).click(); });
      await adm.waitForTimeout(2500); NOTE(`인증서 회수 뒤 관리자 화면 → ${(await flat(adm, '#adminVerdict')).slice(0, 160)}`);
      const p2 = await N.ctx.newPage(); await p2.goto(`${rp2.base}/`); await p2.waitForTimeout(9000);
      NOTE(`인증서가 회수된 서비스 화면 → ${(await visibleText(p2)).replace(/\s+/g, ' ').slice(0, 260)}`); await shot(p2, 'odd3_cert_revoked');
      if (await p2.$eval('#loginBtn', (b) => !b.hidden && !b.disabled).catch(() => false)) { await clickLogin(p2).catch(() => {}); await p2.waitForTimeout(6000); NOTE(`회수된 서비스에서 로그인을 누름 → ${(await flat(p2, '#verdict')).slice(0, 200)}`); await shot(p2, 'odd3_cert_revoked_login'); }
      await p2.close(); await adm.close();
    } finally { await M.ctx.close(); await N.ctx.close(); for (const u of [uidM, uidN]) await cia.adminPost('/cia/account/delete', { uid: u }).catch(() => {}); }
  });
  await A.ctx.close();
  // 2026-12-21(사용자 결정 ② — T2): 서비스 화면(zkONE·zkTWO 같은 파일)의 입금·구매·잔액 새로고침·출금 칸은 로그아웃 상태에서도 보이고 누를 수 있다 — 누르면 그 칸의 결과 칸에
  // "로그인하지 않았습니다"(rp_logged_out — no_rp_session 의 "서비스가 이 로그인을 모릅니다" 가 아니다), 요청은 나가지 않는다. 보유·잔액은 지어내지 않는다("-")
  await t('T2 서비스 화면(zkONE·zkTWO): 로그아웃 상태에서도 입금·구매·잔액 새로고침·출금 칸이 보이고 누르면 "로그인하지 않았습니다"(요청 없음) — 로그인 카드도 보이고 잔액은 "-", 로그인 → 로그아웃 뒤 앞 로그인의 잔액이 남지 않는다', async () => {
    const B = await newBrowserWith('ab'.repeat(32));
    const acctRow = (pg) => pg.evaluate(() => ({ row: document.getElementById('ppidAddrRow').checkVisibility(), text: document.getElementById('accountPPID').textContent.trim(), title: document.getElementById('accountPPID').title, copy: document.getElementById('copyPpidBtn').checkVisibility() }));
    const LOGGED_OUT_ROW = { row: true, text: '-', title: '', copy: false };
    try {
      for (const svc of [rp, rp2]) {
        const p = await openRp(B.ctx, svc);
        await p.waitForFunction(() => document.getElementById('assetsLoggedIn')?.checkVisibility() === true, null, { timeout: 15_000 })
          .catch(() => { throw new Error(`${svc.base}: 로그아웃 상태에서 자산 칸이 보이지 않는다`); });
        const st = await p.evaluate(() => ({ login: document.getElementById('loginBtn').checkVisibility(), card: document.getElementById('assetsLoggedOut').checkVisibility(),
          btns: ['depositBtn', 'buyBtn', 'balanceBtn', 'txBtn'].map((id) => document.getElementById(id).checkVisibility()),
          amts: [...document.querySelectorAll('.balance-list li')].filter((li) => li.checkVisibility()).map((li) => li.querySelector('.bal-amt').textContent) }));
        assert.deepEqual({ login: st.login, card: st.card, btns: st.btns }, { login: true, card: true, btns: [true, true, true, true] }, `${svc.base}: ${j(st)}`);
        assert.ok(st.amts.length > 0 && st.amts.every((a) => a === '-'), `${svc.base}: 로그아웃 상태의 잔액이 "-" 가 아니다: ${j(st.amts)}`);
        // 2026-12-22(사용자 지적): 계정 주소 줄도 로그아웃 상태에서는 "-" 이고 복사 버튼이 없다 — 처음 온 브라우저든 로그인했던 브라우저든 같다
        { const a = await acctRow(p); assert.deepEqual(a, LOGGED_OUT_ROW, `${svc.base}: 로그아웃 상태의 계정 주소 줄 — ${j(a)}`); }
        for (const [btn, out] of [['#depositBtn', '#ledgerVerdict'], ['#buyBtn', '#ledgerVerdict'], ['#balanceBtn', '#ledgerVerdict'], ['#txBtn', '#txVerdict']]) {
          await p.evaluate((o) => { const v = document.querySelector(o); v.__verdictArgs = null; v.className = ''; v.textContent = ''; }, out);
          const n0 = B.reqs.length, pages0 = B.ctx.pages().length;
          await p.click(btn);
          await p.waitForFunction((o) => document.querySelector(o).classList.contains('bad'), out, { timeout: 10_000 }).catch(() => { throw new Error(`${svc.base} ${btn}: 결과 칸에 사유가 없다 — ${out}`); });
          const v = (await text(p, out)).replace(/\s+/g, ' ');
          assert.ok(v.includes('로그인하지 않았습니다') && v.includes('로그인한 뒤 다시 누르세요'), `${svc.base} ${btn}: ${v}`); assert.ok(!v.includes('모릅니다'), `${svc.base} ${btn}: no_rp_session 문장 — ${v}`);
          await p.waitForTimeout(300);
          assert.deepEqual(B.reqs.slice(n0).filter((r) => r.method === 'POST').map((r) => r.url), [], `${svc.base} ${btn}: 요청을 보냈다`); assert.equal(B.ctx.pages().length, pages0, `${svc.base} ${btn}: 승인 창을 열었다`);
        }
        await p.close();
      }
      // 로그인해 입금한 뒤 로그아웃: 앞 로그인의 잔액이 남아 보이지 않는다
      google.setNextSub('google-user-t2'); google.setNextClaims({ email: 't2@example.com', email_verified: true });
      const { rpPage } = await startLogin(B.ctx, rp); await waitText(rpPage, '#verdict', '로그인 성공', 120_000);
      await rpPage.click('#depositBtn'); await rpPage.waitForFunction(() => document.querySelector('.balance-list li[data-asset="KRW"] .bal-amt').textContent.replace(/[^0-9]/g, '') !== '' && document.querySelector('.balance-list li[data-asset="KRW"] .bal-amt').textContent !== '0', null, { timeout: 60_000 });
      await rpPage.click('#logoutBtn'); await rpPage.waitForFunction(() => document.getElementById('loginBtn').checkVisibility(), null, { timeout: 15_000 });
      const after = await rpPage.evaluate(() => ({ assets: document.getElementById('assetsLoggedIn').checkVisibility(), amts: [...document.querySelectorAll('.balance-list li')].filter((li) => li.checkVisibility()).map((li) => li.querySelector('.bal-amt').textContent) }));
      assert.equal(after.assets, true); assert.ok(after.amts.every((a) => a === '-'), `로그아웃 뒤 앞 로그인의 잔액이 남았다: ${j(after.amts)}`);
      // 2026-12-22(사용자 지적): 로그아웃 뒤 계정 주소 줄에 앞 로그인의 PPID(10진수)가 "주소" 이름표로 남았다 — "-" 여야 하고, 새로 고쳐도(서비스가 이 브라우저의 지난 PPID 를 알려 줘도) 같다
      { const a = await acctRow(rpPage); assert.deepEqual(a, LOGGED_OUT_ROW, `로그아웃 뒤의 계정 주소 줄 — ${j(a)}`); }
      await rpPage.reload(); await rpPage.waitForFunction(() => document.getElementById('loginBtn')?.checkVisibility() && document.getElementById('assetsLoggedIn')?.checkVisibility(), null, { timeout: 15_000 });
      await rpPage.waitForTimeout(1500);   // 서비스의 /api/rp/me 답이 온 뒤
      { const a = await acctRow(rpPage); assert.deepEqual(a, LOGGED_OUT_ROW, `로그아웃 상태로 새로 고친 뒤의 계정 주소 줄 — ${j(a)}`); }
      await rpPage.close();
    } finally { await B.ctx.close(); await cia.adminPost('/cia/account/delete', { uid: uidOf(google.provider, 'google-user-t2') }).catch(() => {}); }
  });
  // 2026-12-22(사용자 요청): 데모를 다시 띄우면(세대 바뀜) 지갑이 이 브라우저의 등록·패스키 연결을 지운다 — 그 뒤 첫 로그인에도 Google 의 계정 고르기 화면이 뜨지 않게
  // 이 브라우저가 알던 첫 로그인 계정의 이메일만 남겨 login_hint 로 넘긴다. 세대는 /user/config 의 답을 바꿔 흉내 낸다(시험 스택은 세대를 내지 않는다)
  await t('데모 초기화 뒤 첫 로그인: 등록은 지워졌어도 이 브라우저가 알던 Google 계정을 login_hint 로 넘기고(prompt 없음) 로그인이 끝까지 된다 — 초기화 안내가 남긴 것을 말한다', async () => {
    const R = await newBrowserWith('3c'.repeat(32));
    let gen = 'test-gen-1';
    await R.ctx.route('**/user/config', async (route) => { const res = await route.fetch(); await route.fulfill({ response: res, json: { ...(await res.json()), demoGeneration: gen } }); });
    const askOf = (visited) => { const u = new URL(visited.find((x) => x.startsWith(google.authorizeUrl))); return { prompt: u.searchParams.get('prompt'), hint: u.searchParams.get('login_hint') }; };
    try {
      google.setNextSub('google-user-reset'); google.setNextClaims({ email: 'reset@example.com', email_verified: true });
      const one = await startLogin(R.ctx, rp); await waitText(one.rpPage, '#verdict', '로그인 성공', 120_000);
      assert.deepEqual(askOf(one.visited), { prompt: null, hint: null }, '처음에는 아는 계정이 없다');
      await one.rpPage.click('#logoutBtn'); await one.rpPage.waitForFunction(() => document.getElementById('loginBtn').checkVisibility(), null, { timeout: 15_000 });
      await one.popup.close().catch(() => {}); await one.rpPage.close();
      gen = 'test-gen-2';   // 데모가 다시 떴다 — 다음에 뜨는 지갑 화면이 등록을 지운다
      const up = await R.ctx.newPage(); await up.goto(`${wallet.base}/user`);
      await up.waitForFunction(() => document.body.dataset.wrapView === 'locked', null, { timeout: 15_000 });
      await waitText(up, '#userLockVerdict', '데모가 초기화됨', 10_000);
      const note = (await text(up, '#userLockVerdict')).replace(/\s+/g, ' ');
      assert.ok(note.includes('Google 계정의 이메일') && note.includes('모두 지우기'), `초기화 안내가 남긴 것을 말하지 않는다: ${note}`);
      const dump = await idbDump(up);
      assert.deepEqual({ reg: dump.registration ?? null, pk: dump.passkey ?? null, sessions: Object.keys(dump.sessions ?? {}).length, hint: dump.loginHint ?? null, gen: dump.demoGeneration ?? null },
        { reg: null, pk: null, sessions: 0, hint: 'reset@example.com', gen: 'test-gen-2' }, `초기화 뒤의 저장소: ${j(Object.keys(dump))}`);
      await up.close();
      google.setNextSub('google-user-reset'); google.setNextClaims({ email: 'reset@example.com', email_verified: true });
      const two = await startLogin(R.ctx, rp); await waitText(two.rpPage, '#verdict', '로그인 성공', 120_000);
      assert.deepEqual(askOf(two.visited), { prompt: null, hint: 'reset@example.com' }, '초기화 뒤 첫 로그인도 아는 계정을 넘긴다');
      await two.popup.close().catch(() => {}); await two.rpPage.close();
    } finally { await R.ctx.close(); await cia.adminPost('/cia/account/delete', { uid: uidOf(google.provider, 'google-user-reset') }).catch(() => {}); }
  });
} finally {
  await browser.close().catch(() => {});
  await stack.stop();
}
console.log(failed ? `\n${failed} 실패` : '\n모두 통과');
process.exit(failed ? 1 : 0);
