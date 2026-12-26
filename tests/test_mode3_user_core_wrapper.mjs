// tests/test_mode3_user_core_wrapper.mjs — 웹 코어의 래퍼 로그인(스펙 2026-11-20 zkwrapper §2.2, 계획 Task 3)을 Node 에서(메모리 kv·진짜 snarkjs) 격리 발급 서버(CIA_WRAPPER)·
// Google 대역·RP 에 대고 돌린다. 패스키는 대역(derive 호출 수를 센다 — credential 여럿·envKey·excludeCredentialIds 를 흉내 낸다, salt 봉투 계획 Task 4). wrapperBegin(요청 키) → Google 토큰 → wrapperLogin(패스키 한 번 → 발급 → π_RP) → 서비스 검증. :8545·build/mode3 필요. (chain)
import assert from 'node:assert/strict';
import { ethers } from 'ethers';
import { execFileSync } from 'node:child_process';
import { startIsolatedMode3Stack } from './helpers/isolated_mode3_stack.mjs';
import { getProvider } from './helpers/mode3_chain.mjs';
import { createMemKv } from '../mode3/user/core/kv_mem.js';
import { createUserCore } from '../mode3/user/core/user_core.js';
import { randomScalar, auidOf } from '../lib/mode3_credential.js';
import { attrCommit } from '../lib/mode3_attr_commit.js';
import { uidOf } from '../lib/mode3_oidc_nonce.js';
import { wrapperNonce } from '../lib/mode3_wrapper_auth.js';
import { envKeyFromPrf, newRecoveryCode } from '../lib/mode3_salt_envelope.js';
import { keysFromPrf2, openVault, sealVault } from '../lib/mode3_profile_vault.js';
import { createPrfVault, createVault } from '../mode3/user/core/vault.js';
import { linkWalletFromMat, linkProofMessage, signLinkProof } from '../lib/mode3_link_key.js';
import { envKeyFromCode, sealSalt } from '../lib/mode3_salt_envelope.js';
import { PUB_INDEX, TX_PUB_INDEX, factoryAt, walletAt, walletInterface, signSessionEnd, decodeExecuteCalldata, executeSigOk, deployFactory } from '../lib/mode3_onchain.js';
import { MODE3_ROOTS_ABI } from '../lib/mode3_log.js';
import * as snarkjs from 'snarkjs';
import { buildPoseidon } from 'circomlibjs';
import { hashAsciiStrToField } from '../lib/mode3_zklogin.js';

execFileSync('node', ['scripts/build_user_app.mjs'], { stdio: 'inherit' });   // 정적 서버는 dist 가 없으면 기동을 거부한다
// rootWindow 0(2026-12-11 스펙 attr-save-retires-credential — 라이브 zkIdP 데모와 같다): 대체된 등록부 root 를 다음 블록부터 받지 않는다 — 내려간 자격증명의 옛 증명이 체인에서 StaleRegistryRoot 로 거절된다
// 둘째 서비스 W20(2026-12-12 최종 검토 M-8(d)): 팩토리 rootWindow 20 — 자격증명이 내려가도 옛 root 를 계정이 20블록 동안 받는 구성. 그 창 안에서는 지갑이 옛 증명 거래를 내지 않는다(가드 사례 하나만 쓴다)
const stack = await startIsolatedMode3Stack({ userMode: 'web', walletHost: 'localhost', walletEnv: { MODE3_WALLET_SECRETS: 'passkey-web' }, wrapper: true, autoRelay: true, rpEnv: { MODE3_ROOT_WINDOW: '0', MODE3_MIRROR_WAIT_MS: '4000' },
  // W20 은 래퍼 방식의 서비스로 띄운다(MODE3_WALLET_KIND — 라이브의 서비스와 같다): zkLogin 방식의 받기(POST /api/rp/zkl/login)가 그 표시가 있을 때만 열린다(2026-12-13 zkl-style-login)
  extraRps: [{ name: 'W20', env: { MODE3_ROOT_WINDOW: '20', MODE3_WALLET_KIND: 'zkwrapper', MODE3_MIRROR_WAIT_MS: '4000' } },
    // 셋째 서비스 C2(2026-12-12 후속): 조건 서비스(zkTWO 와 같다 — 국가 집합·나이 술어를 로그인·재검증 모두에서 요구). 래퍼의 재검증이 로그인 때의 술어를 다시 싣는지 본다
    { name: 'C2', env: { MODE3_ALLOWED_COUNTRIES: 'KR,JP', MODE3_REQUIRE_DISCLOSURE: '1', MODE3_ROOT_WINDOW: '0' } }] });
const { wallet, rp, cia } = stack;
const stub = stack.oidc;
const provider = getProvider();
// MODE3_CASES(정규식, 2026-12-15): 이름이 맞는 사례만 돈다 — 앞 사례의 상태에 기대지 않는 사례를 하나만 다시 볼 때(브라우저 시험과 같은 이름)
const ONLY = process.env.MODE3_CASES ? new RegExp(process.env.MODE3_CASES) : null;
let fails = 0; async function t(n, f) { if (ONLY && !ONLY.test(n)) return; try { await f(); console.log('ok   -', n); } catch (e) { fails++; console.log('FAIL -', n, '\n      ', e.stack ?? e.message); } }
const j = (o) => JSON.stringify(o, (k, v) => (typeof v === 'bigint' ? v.toString() : v));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// 요청 키는 요청마다 제 칸(wrapperKey:<key>)에 있다(2026-12-19 점검 B#3) — 그 브라우저에 남은 요청 키 하나(없으면 undefined)와 모두 지우기
const WK = 'wrapperKey:';
const reqKeyOf = async (b) => { for (const k of await b.kv.keys()) if (String(k).startsWith(WK)) return b.kv.get(k); return undefined; };
const slotOf = (nonce) => `${WK}${String(nonce).slice('wrap:'.length)}`;
const dropReqKeys = async (b) => { for (const k of await b.kv.keys()) if (String(k).startsWith(WK)) await b.kv.del(k); };
try {
  const config = { ...(await wallet.get('/user/config')).body, wrapper: true };
  assert.equal(config.secrets, 'passkey-web');
  // tx(2026-12-25): 거래 증명 π_tx — 체인에 나가는 증명. cred(로그인용 π_RP)와 다른 회로·다른 키다
  const fullProve = { idp: () => { throw new Error('래퍼 방식은 π_IdP 를 만들지 않는다'); }, cred: (input, w, z) => snarkjs.groth16.fullProve(input, w, z), tx: (input, w, z) => snarkjs.groth16.fullProve(input, w, z) };
  const rnd32 = () => globalThis.crypto.getRandomValues(new Uint8Array(32));
  const cancelled = () => Object.assign(new Error('NotAllowedError'), { reason: 'passkey_cancelled' });
  /** 인증기의 credential 하나 — PRF 바이트(envKey 를 만든다)와 그 PRF 로 나오는 salt(직접 쓰는 salt). */
  const mkCred = (cid, s_u = randomScalar().toString()) => ({ cid, s_u, prf: rnd32() });
  /** 그 credential 의 둘째 PRF 출력에서 온 열쇠들 { vaultKey, copyKey, copyMat }(2026-12-03) — 대역은 둘째 출력을 SHA-256(첫 출력)으로 흉내 낸다(credential 마다 고정). */
  const keys2 = async (c) => keysFromPrf2(new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', c.prf)));
  /** 브라우저 하나 = kv 하나 + 패스키 하나(salt). sent 에 발급 서버로 간 요청 본문을, recv 에 그 응답을 모은다. rewrite(url, body) 가 새 본문을 주면 응답을 바꿔치기한다.
   *  패스키 대역: derive({ credentialId }) 는 그 credential 이 이 브라우저(손에 든 인증기)에 있을 때만(없으면 passkey_cancelled — 맞지 않는 allowCredentials),
   *  create({ excludeCredentialIds }) 는 createQueue 의 다음 credential 을 만든다(제외 목록에 있으면 passkey_already_registered). cancelNext 면 다음 derive 를 취소한다.
   *  chainDownAfterIssue: 처음으로 발급이 200 으로 돌아온 뒤 이 브라우저의 체인 RPC 가 모두 실패한다(한 번만 걸린다, chainDown 을 false 로 돌리면 다시 된다) — 발급 뒤 단계의 실패를 흉내 낸다.
   *  throwAfterIssue(최종 검토 I-2): 처음으로 발급이 200 으로 돌아온 뒤 다음 증명이 던진다(한 번만) — login 이 값을 돌려주지 못하고 끝나는 경우(증명 중 창이 닫힘 등)를 흉내 낸다.
   *  blockIssue: 다음 /cia/issue 요청을 서버로 보내지 않고 fetch 가 실패한다(한 번만) — 발급이 받아들여지지 않은 실패. swapNext: 다음 derive 가 요청과 다른 그 credential 을 돌려준다(한 번만).
   *  ends: 서비스의 세션 끝내기(/api/mode3/session/end)로 간 본문. endMode(한 번만): 'unreachable' 이면 서비스로 보내지 않고 fetch 가 실패하고, 'lose' 면 보낸 뒤 응답을 잃는다(fetch 가 실패),
   *  'fake' 면 서비스로 보내지 않고 체인에 아무것도 내지 않은 채 200 성공을 꾸며 답한다(거짓말하는 서비스). 'unknown' 이면 서비스로 보내지 않고 409 session_end_unknown 으로
   *  답한다(그 세션을 모르는 서비스 — b.wrongHash 가 있으면 답에 txHash 로 싣는다). 'wronghash' 면 서비스로 보내 끝내게 하고, 답의 txHash 만 b.wrongHash(다른 거래의 해시)로 바꿔친다.
   *  'rejectedhash' 는 서비스로 보내지 않고 200 { rejected: b.wrongName, txHash: b.wrongHash } 로, 'oldalready' 는 9부 전 서비스처럼 200 { already: true, txHash: null } 로 꾸며 답한다(2026-12-20 판정 N6·N7).
   *  chainProxy: 체인 RPC 를 가로챈다 — chainFail(method, args) 가 'hang' 이면 그 호출이 끝나지 않고, 참이면 거절된다(chainDown 과 따로, 둘 다 없으면 그대로 간다).
   *  proves: 증명을 만든 횟수(로그인용 π_RP + 거래용 π_tx) — 증명을 새로 만들었는지 센다. txProves: 그 가운데 거래 증명만(2026-12-25 — 로그인 하나에 π_RP 하나·π_tx 하나). beforeSend(url, body): 발급 서버로 가는 요청마다 보내기 직전에 기다린다(그 사이 다른 기기의 동작을 끼운다).
   *  urls: 이 브라우저의 코어가 보낸 모든 요청의 주소(GET 포함). */
  // 같은 패스키(같은 credential·같은 salt)는 어느 브라우저에서나 같은 PRF 를 낸다(2026-12-03: 사본 열쇠가 PRF 에서 오므로 대역도 그래야 "같은 패스키의 새 브라우저" 가 된다)
  const PRFS = new Map();
  const prfFor = (cid, salt) => { const k = `${cid}|${salt}`; if (!PRFS.has(k)) PRFS.set(k, rnd32()); return PRFS.get(k); };
  const browser = (salt = randomScalar().toString(), cid = 'Y2lkLWE', now = Date.now, { prf = prfFor(cid, salt), extra = [], createQueue = [], chainDownAfterIssue = false, throwAfterIssue = false, chainProxy = false, cfg = {} } = {}) => {
    const kv = createMemKv(), b = { kv, salt, cid, calls: 0, sent: [], recv: [], deriveIds: [], creates: [], cancelNext: false, rewrite: null, chainDown: false, armChain: chainDownAfterIssue,
      armThrow: throwAfterIssue, throwProve: false, blockIssue: false, swapNext: null, noPrf2: false, vaultAsked: [], keys2: () => keys2(creds.get(cid)), ends: [], endMode: null, wrongHash: null, proves: 0, txProves: 0, chainFail: null, beforeSend: null, urls: [] };
    // 메서드는 원래 객체에 묶어 돌려준다(ethers 의 private 필드) — chainDown 이면 모든 호출이 거절된다
    // which(2026-12-19 L17): 'app' = 응용 체인(provider — 거울·팩토리·계정), 'canon' = 등록부 체인(canonProvider — 캐노니컬 로그). appFail·canonFail 은 그 쪽만, chainFail 은 둘 다
    const fails = (p, v, tgt, which) => (...args) => {
      const m = (b.chainFail ? b.chainFail(p, args) : false) || ((which === 'canon' ? b.canonFail : b.appFail)?.(p, args) ?? false);
      if (m === 'hang') return new Promise(() => {});
      if (m) return Promise.reject(new Error(`RPC 실패(테스트 — ${String(p)})`));
      return v.apply(tgt, args);
    };
    // provider 칸(2026-12-21): ethers 의 Contract.queryFilter 는 runner.provider 로 로그를 읽는다 — 그 칸이 원래 객체를 돌려주면 가로채기를 건너뛰었다(개봉 알림의 eth_getLogs)
    const proxyOf = (which) => new Proxy(provider, { get(tgt, p, recv) { if (p === 'provider') return recv; const v = Reflect.get(tgt, p, tgt); if (typeof v !== 'function') return v; return b.chainDown ? () => Promise.reject(new Error('RPC 꺼짐(테스트)')) : fails(p, v, tgt, which); } });
    const prov = chainDownAfterIssue || chainProxy ? proxyOf('app') : provider, canonProv = chainDownAfterIssue || chainProxy ? proxyOf('canon') : provider;
    const creds = new Map([[cid, { cid, s_u: salt, prf }], ...extra.map((c) => [c.cid, c])]);
    const passkey = {
      derive: async ({ credentialId, vault = false } = {}) => {
        b.vaultAsked.push(vault === true);
        b.calls++; b.deriveIds.push(credentialId ?? null);
        if (b.cancelNext) { b.cancelNext = false; throw cancelled(); }
        const swap = b.swapNext; b.swapNext = null;
        const c = creds.get(swap ?? credentialId ?? cid);
        if (!c) throw cancelled();
        return { credentialId: c.cid, s_u: c.s_u, envKey: await envKeyFromPrf(c.prf), ...(vault === true && !b.noPrf2 ? await keys2(c) : {}) };   // 둘째 PRF 출력은 요청했을 때만(실제 인증기와 같다)
      },
      create: async ({ excludeCredentialIds = [], vault = false } = {}) => {
        b.creates.push({ excludeCredentialIds: [...excludeCredentialIds] });
        const c = createQueue.shift();
        if (!c) throw cancelled();
        if (excludeCredentialIds.includes(c.cid)) throw Object.assign(new Error('InvalidStateError'), { reason: 'passkey_already_registered' });
        creds.set(c.cid, c);
        return { credentialId: c.cid, s_u: c.s_u, envKey: await envKeyFromPrf(c.prf), ...(vault === true ? await keys2(c) : {}), info: null };
      },
    };
    const fetchInner = async (url, init) => {
      const u = String(url), mine = u.includes('/cia/') && Boolean(init?.body);
      b.urls.push(u);   // 모든 요청의 주소(zkLogin 방식 사례가 "어디에도 묻지 않았다" 를 본다)
      if (u.endsWith('/api/mode3/session/end')) {
        b.ends.push(JSON.parse(init.body));
        const mode = b.endMode; b.endMode = null;
        if (mode === 'unreachable') throw new TypeError('fetch failed(테스트 — 서비스에 닿지 못했다)');
        if (mode === 'lose') { await globalThis.fetch(url, init); throw new TypeError('fetch failed(테스트 — 응답을 잃었다)'); }
        if (mode === 'fake') return new Response(JSON.stringify({ ok: true, txHash: '0x' + 'ab'.repeat(32), atNonce: '0', already: false }), { status: 200, headers: { 'Content-Type': 'application/json' } });
        if (mode === 'unknown') return new Response(JSON.stringify({ ok: false, reason: 'session_end_unknown', ...(b.wrongHash ? { txHash: b.wrongHash } : {}) }), { status: 409, headers: { 'Content-Type': 'application/json' } });
        if (mode === 'wronghash') { const res = await globalThis.fetch(url, init); const body = await res.json(); return new Response(JSON.stringify({ ...body, txHash: b.wrongHash }), { status: res.status, headers: { 'Content-Type': 'application/json' } }); }
        // 'rejectedhash'(2026-12-20 판정 N6): 서비스로 보내지 않고 "체인이 거절했다" 고 꾸며 답한다 — txHash 는 b.wrongHash(이 세션 키의 끝내기가 아닌 거래), rejected 는 b.wrongName
        if (mode === 'rejectedhash') return new Response(JSON.stringify({ ok: true, txHash: b.wrongHash, rejected: b.wrongName ?? 'BadSignature' }), { status: 200, headers: { 'Content-Type': 'application/json' } });
        // 'oldalready'(판정 N7): 9부 전의 서비스 — 이미 끝난 세션에 거래 없이 200 already: true 로 답한다(서비스로 보내지 않는다)
        if (mode === 'oldalready') return new Response(JSON.stringify({ ok: true, txHash: null, atNonce: b.oldAtNonce ?? '0', already: true }), { status: 200, headers: { 'Content-Type': 'application/json' } });
        // 'liename'(2026-12-20 판정 Q8): 서명 한 글자를 바꿔 실제 서비스로 보낸다(계정이 BadSignature 로 거절하는 진짜 거래) — 답의 rejected 만 b.wrongName 으로 바꿔 돌려준다
        if (mode === 'liename') {
          const q = JSON.parse(init.body), at = 10, ch = q.sig[at];
          const res = await globalThis.fetch(url, { ...init, body: JSON.stringify({ ...q, sig: q.sig.slice(0, at) + (ch === '1' ? '2' : '1') + q.sig.slice(at + 1) }) });
          const body = await res.json(); b.liedFrom = body;
          return new Response(JSON.stringify({ ...body, ...(typeof body.rejected === 'string' ? { rejected: b.wrongName } : {}) }), { status: res.status, headers: { 'Content-Type': 'application/json' } });
        }
      }
      // relayMode(한 번만, 2026-12-24 고치기 F3): 'down_after_send' 면 중계로 보내 거래를 실제로 내게 하고, 답만 "보낸 뒤 영수증을 읽지 못한" 서비스의 503 chain_unavailable(+ txHash·lane)으로 바꿔친다 — b.relayReal 에 실제 답
      if (u.endsWith('/api/mode3/relay') && b.relayMode) {
        const mode = b.relayMode; b.relayMode = null;
        if (mode === 'down_after_send') {
          const res = await globalThis.fetch(url, init); const body = await res.json(); b.relayReal = body;
          return new Response(JSON.stringify({ ok: false, reason: 'chain_unavailable', detail: 'test', ...(body.txHash ? { txHash: body.txHash } : {}), ...(body.lane ? { lane: body.lane } : {}) }), { status: 503, headers: { 'Content-Type': 'application/json' } });
        }
        // 2026-12-24 셀프 피드백 고치기 G2·G3: 서비스로 보내지 않고 "거래를 내지 않았다" 는 서비스의 답을 꾸민다 — 'gas' 는 노드 셋에서 본 relay_gas(cap), 'lane_down' 은 경합 길 n2 가 내려간 답
        if (mode === 'gas') return new Response(JSON.stringify({ ok: false, reason: 'relay_gas', detail: 'gas 3768374 > cap 1200000' }), { status: 400, headers: { 'Content-Type': 'application/json' } });
        if (mode === 'lane_down') return new Response(JSON.stringify({ ok: false, reason: 'race_lane_unavailable', lane: 'n2', detail: 'test' }), { status: 503, headers: { 'Content-Type': 'application/json' } });
      }
      if (mine) b.sent.push({ url: u, body: JSON.parse(init.body) });
      if (mine && b.beforeSend) await b.beforeSend(u, JSON.parse(init.body));
      // 늦은 답(2026-12-15 간헐 실패 조사): 발급을 zkIdP 에 끝까지 보내 답을 받아 두고(zkIdP 는 발급을 마친다) 지갑의 상한이 요청을 끊을 때까지 넘기지 않는다 — b.late 에 그 답
      if (mine && b.lateIssue && u.endsWith('/cia/issue')) {
        b.lateIssue = false;
        const { signal, ...rest } = init;
        if (!signal) throw new Error('발급 요청에 상한(signal)이 없다(테스트)');
        const res = await globalThis.fetch(url, rest); b.late = { status: res.status, body: await res.json().catch(() => null) };
        await new Promise((ok) => { if (signal.aborted) ok(); else signal.addEventListener('abort', ok, { once: true }); });
        throw signal.reason ?? new DOMException('aborted', 'AbortError');
      }
      // hangPath(한 번만, 2026-12-19 L14): 그 경로의 요청을 서버로 보내지 않고 답하지 않는다(연결은 받고 답하지 않는 zkIdP) — 상한(signal)이 있으면 그것이 끊을 때 던지고, 없으면 끝나지 않는다
      if (mine && b.hangPath && u.endsWith(b.hangPath)) {
        b.hangPath = null; b.hung = (b.hung ?? 0) + 1;
        const signal = init?.signal;
        if (!signal) return new Promise(() => {});
        await new Promise((ok) => { if (signal.aborted) ok(); else signal.addEventListener('abort', ok, { once: true }); });
        throw signal.reason ?? new DOMException('aborted', 'AbortError');
      }
      // hangGet(한 번만, 2026-12-20 판정 S3): 본문 없는 요청(GET) 가운데 주소가 그 꼬리인 것을 서버로 보내지 않고 답하지 않는다 — 상한(signal)이 있으면 그것이 끊을 때 던지고, 없으면 끝나지 않는다
      if (!mine && b.hangGet && u.endsWith(b.hangGet)) {
        b.hangGet = null; b.hungGet = (b.hungGet ?? 0) + 1;
        const signal = init?.signal;
        if (!signal) return new Promise(() => {});
        await new Promise((ok) => { if (signal.aborted) ok(); else signal.addEventListener('abort', ok, { once: true }); });
        throw signal.reason ?? new DOMException('aborted', 'AbortError');
      }
      if (mine && b.blockIssue && u.endsWith('/cia/issue')) { b.blockIssue = false; throw new TypeError('fetch failed(테스트 — 발급 서버에 닿지 못했다)'); }
      // issueAnswer(한 번만, 2026-12-19 B#11): 다음 /cia/issue 를 서버로 보내지 않고 이 답(status·body 글자)을 준다 — 앞단의 HTML 502·사유 없는 403 을 흉내 낸다
      if (mine && b.issueAnswer && u.endsWith('/cia/issue')) { const a = b.issueAnswer; b.issueAnswer = null; return new Response(a.body, { status: a.status, headers: { 'Content-Type': 'text/html' } }); }
      const res = await globalThis.fetch(url, init);
      if (!mine) return res;
      const body = await res.clone().json().catch(() => null);
      b.recv.push({ url: u, status: res.status, body });
      if (b.armChain && u.endsWith('/cia/issue') && res.status === 200) { b.chainDown = true; b.armChain = false; }   // 한 번만
      if (b.armThrow && u.endsWith('/cia/issue') && res.status === 200) { b.throwProve = true; b.armThrow = false; }
      const nb = b.rewrite && body ? b.rewrite(u, body) : null;
      return nb ? new Response(JSON.stringify(nb), { status: res.status, headers: { 'Content-Type': 'application/json' } }) : res;
    };
    // raceOrder(2026-12-23 — 거래와 끝내기를 함께 보내기): 'end-first' | 'tx-first' 면 race: true 인 두 요청(중계·끝내기) 가운데 정한 쪽을 먼저 보내고, 그 답(서비스는 채굴을 기다려 답한다)이
    // 온 뒤에 다른 쪽을 보낸다 — 한 노드의 자동 채굴에서 두 순서를 차례로 본다. null 이면 지갑이 보낸 그대로(동시에)
    const raceKind = (u, init) => { try { return JSON.parse(init?.body ?? 'null')?.race === true ? (u.endsWith('/api/mode3/relay') ? 'tx' : u.endsWith('/api/mode3/session/end') ? 'end' : null) : null; } catch { return null; } };
    const fetchSpy = async (url, init) => {
      const kind = b.raceOrder ? raceKind(String(url), init) : null;
      if (!kind) return fetchInner(url, init);
      if (!b.raceGate) { let open; const p = new Promise((ok) => { open = ok; }); b.raceGate = { p, open }; }
      const gate = b.raceGate, firstKind = b.raceOrder === 'end-first' ? 'end' : 'tx';
      if (kind !== firstKind) { await gate.p; b.raceGate = null; return fetchInner(url, init); }
      try { const res = await fetchInner(url, init); await res.clone().text().catch(() => null); return res; } finally { gate.open(); }
    };
    const prove = { idp: fullProve.idp, cred: (...a) => { b.proves++; if (b.throwProve) { b.throwProve = false; throw new Error('증명 중 창이 닫혔다(테스트)'); } return fullProve.cred(...a); },
      tx: (...a) => { b.proves++; b.txProves++; if (b.throwTxProve) { b.throwTxProve = false; throw new Error('거래 증명 실패(테스트)'); } return fullProve.tx(...a); } };
    b.core = createUserCore({ kv, config: { ...config, ...cfg }, provider: prov, canonProvider: canonProv, fullProve: prove, passkey, fetch: fetchSpy, now });   // cfg: 설정 덮어쓰기(짧은 세션 수명 ttlBlocks 등)
    b.reload = (provider2) => createUserCore({ kv, config: { ...config, ...cfg }, provider: provider2, canonProvider: canonProv, fullProve: prove, passkey, fetch: fetchSpy, now });   // 새로 고친 화면(같은 kv·패스키의 새 코어 — 메모리 캐시 없음, 2026-12-19 L18)
    b.dump = async () => { const all = {}; for (const k of await kv.keys()) all[k] = await kv.get(k); return j(all); };
    b.issues = () => b.sent.filter((x) => x.url.endsWith('/cia/issue'));
    return b;
  };
  let info = (await rp.get('/api/mode3/rp_info')).body;
  // 서비스가 팩토리를 배포하고 검증기를 켤 때까지(2026-12-25 전에는 맨 끝에 배포되던 AttrGate 주소를 기다렸다 — 없앴다)
  for (let i = 0; i < 50 && !(info.active && info.factoryAddress); i++) { await sleep(200); info = (await rp.get('/api/mode3/rp_info')).body; }
  const loginBody = (ch) => ({ arid: info.arid, origin: info.origin, cert_s: info.cert_s, pk_trace: info.pk_trace, r_s: ch.r_s, r_rp: ch.r_rp, allowAgent: '0', factoryAddress: info.factoryAddress });
  const challenge = async () => (await rp.post('/api/mode3/challenge')).body;
  const mint = (sub, nonce) => stub.mint({ sub, nonce, extra: { email: `${sub}@example.com`, email_verified: true } });
  /** 창이 하는 일: wrapperBegin → Google(대역)에서 그 nonce 의 토큰 → wrapperLogin → 서비스 검증. */
  const wlogin = async (b, sub) => {
    const bg = await b.core.wrapperBegin(); assert.equal(bg.status, 200, j(bg.body));
    const idToken = await mint(sub, bg.body.googleNonce);
    const ch = await challenge();
    const r = await b.core.wrapperLogin(loginBody(ch), { idToken, verifiedOrigin: info.origin, googleMs: 1234 });
    if (r.status !== 200) return { r, ch, idToken };
    const v = await rp.post('/api/mode3/login', { proof: r.body.proof, publicSignals: r.body.publicSignals, sig: r.body.sig, r_s: ch.r_s });
    return { r, ch, v, idToken, PPID: r.body.publicSignals[PUB_INDEX.PPID] };
  };
  const accounts = async () => (await cia.adminGet('/cia/accounts')).body.accounts;
  const A = browser(); const UID_A = uidOf(stub.provider, 'g-anna');
  let first;

  await t('패스키 연결 전: wrapperLogin 은 409 passkey_setup_required — 계정·로컬 등록이 생기지 않는다', async () => {
    const out = await wlogin(A, 'g-anna');
    assert.equal(out.r.status, 409, j(out.r.body)); assert.equal(out.r.body.reason, 'passkey_setup_required');
    assert.equal(await A.kv.get('registration'), undefined); assert.equal((await accounts()).some((a) => a.uid === UID_A), false);
  });
  await t('wrapperBegin: 패스키를 묻지 않는다(derive 0회), googleNonce 는 그 요청 키의 "wrap:"…, 개인키는 꺼낼 수 없다', async () => {
    assert.equal((await A.core.passkeyConnect({ credentialId: A.cid, s_u: A.salt })).status, 200);
    const calls0 = A.calls;
    const bg = await A.core.wrapperBegin(); assert.equal(bg.status, 200, j(bg.body));
    assert.ok(bg.body.googleNonce.startsWith('wrap:')); assert.equal(bg.body.googleNonce, await wrapperNonce(bg.body.pkE));
    const wk = await A.kv.get(slotOf(bg.body.googleNonce)); assert.equal(wk.privateKey.extractable, false); assert.deepEqual(wk.pkE, bg.body.pkE);
    assert.equal(A.calls, calls0);
    const again = await A.core.wrapperBegin(); assert.notEqual(again.body.googleNonce, bg.body.googleNonce, '부를 때마다 새 요청 키');
  });
  await t('wrapperLogin(처음): derive 1회, 계정·로컬 등록이 생기고 서비스 검증 통과 — 발급 요청에 uid·n·tag·proof_idp 가 없다', async () => {
    const calls0 = A.calls; A.sent.length = 0;
    first = await wlogin(A, 'g-anna');
    assert.equal(first.r.status, 200, j(first.r.body)); assert.equal(first.v.status, 200, j(first.v.body));
    assert.equal(A.calls - calls0, 1, '패스키는 한 번');
    const issue = A.sent.filter((x) => x.url.endsWith('/cia/issue')); assert.equal(issue.length, 1);
    for (const k of ['uid', 'n', 'tag', 'proof_idp', 'registration', 'auth_code']) assert.equal(k in issue[0].body, false, `발급 요청에 ${k}`);
    for (const k of ['id_token', 'pk_e', 'sig', 'auid', 'auid_s', 'arid_s', 'C_u_pt', 'C_s_pt']) assert.ok(k in issue[0].body, `발급 요청에 ${k} 가 없다`);
    assert.equal(A.sent.some((x) => /\/cia\/(register|slot|signup)/.test(x.url)), false, '등록·슬롯 경로를 부르지 않는다');
    const reg = await A.kv.get('registration');
    assert.equal(reg.uid, UID_A); assert.equal(reg.auid, (await auidOf({ s_u: BigInt(A.salt) })).toString()); assert.equal(Number.isInteger(reg.slot), true); assert.ok(!reg.pendingIdp); assert.equal(reg.wrapper, true);
    const acct = (await accounts()).find((a) => a.uid === UID_A); assert.equal(acct.auid, reg.auid); assert.equal(acct.id, 'g-anna@example.com');
  });
  await t('끝난 뒤 kv 에 그 로그인의 요청 키·salt·Google 토큰이 없다', async () => {
    assert.equal(await A.kv.get(slotOf(JSON.parse(Buffer.from(first.idToken.split('.')[1], 'base64url').toString('utf8')).nonce)), undefined);   // 앞 사례들이 시작만 한 키(쓰지 않은 칸)는 10분 동안 남는다 — 다음 시작이 치운다(B#3)
    const d = await A.dump(); assert.ok(!d.includes(A.salt), 'salt 가 남았다'); assert.ok(!d.includes(first.idToken), 'Google 토큰이 남았다');
  });
  await t('loginFlow 기록: prove_idp 가 없고 google·passkey·issue·prove_session 이 있다', async () => {
    const f = (await A.core.loginFlow()).body.flow; const keys = f.steps.map((s) => s.key);
    assert.equal(keys.includes('prove_idp'), false, j(keys));
    for (const k of ['google', 'passkey', 'issue', 'prove_session']) assert.ok(keys.includes(k), `${k} 없음: ${j(keys)}`);
    assert.equal(f.steps.find((s) => s.key === 'google').ms, 1234); assert.equal(f.values.uid, UID_A);
  });
  // 2026-11-25(사용자 요청): 그림의 ③·④ 를 누르면 보일 토큰 내용 — 본문의 정해진 클레임만 남기고 서명·원문은 남기지 않는다
  await t('loginFlow 기록의 토큰: Google 토큰·세션 토큰의 머리(alg·kid)와 정해진 클레임만 — 서명이 없고, 세션 토큰에는 uid·이메일·서비스가 없다', async () => {
    const f = (await A.core.loginFlow()).body.flow, { google, session } = f.values.tokens;
    const body = JSON.parse(Buffer.from(first.idToken.split('.')[1], 'base64url').toString('utf8'));
    assert.equal(google.header.alg, 'RS256'); assert.equal(google.payload.sub, body.sub); assert.equal(google.payload.nonce, body.nonce); assert.equal(google.payload.aud, body.aud); assert.equal(google.payload.email, body.email);
    const allowed = ['iss', 'azp', 'aud', 'sub', 'email', 'email_verified', 'nonce', 'iat', 'exp'];
    for (const x of [google, session]) { assert.deepEqual(Object.keys(x).sort(), ['header', 'payload']); assert.deepEqual(Object.keys(x.header).sort(), ['alg', 'kid']); assert.deepEqual(Object.keys(x.payload).filter((k) => !allowed.includes(k)), []); }
    assert.equal(session.header.alg, 'ES256'); assert.deepEqual(Object.keys(session.payload).sort(), ['aud', 'exp', 'iat', 'iss', 'sub']);
    assert.equal(session.payload.sub, f.values.auid_s); assert.equal(session.payload.aud, f.values.arid_s);
    for (const v of [UID_A, String(body.sub), body.email, String(info.arid), info.origin]) assert.ok(!j(session).includes(v), `세션 토큰에 ${v}`);
    assert.equal(f.values.chainid, '31337'); assert.ok(['0', '1'].includes(f.values.allowAgent), j(f.values.allowAgent));
    assert.ok(!j(f).includes(first.idToken.split('.')[2]), 'Google 토큰의 서명이 기록에 있다'); assert.ok(!/eyJ[A-Za-z0-9_-]{10,}/.test(j(f)), '기록에 토큰 원문 모양이 있다');
    assert.ok(!/R8x|R8y|"S"/.test(j(f)), '자격증명 서명이 기록에 있다');
  });
  await t('wrapperLogin(두 번째): derive 1회, 같은 PPID', async () => {
    const calls0 = A.calls;
    const second = await wlogin(A, 'g-anna');
    assert.equal(second.r.status, 200, j(second.r.body)); assert.equal(second.v.status, 200, j(second.v.body));
    assert.equal(A.calls - calls0, 1); assert.equal(second.PPID, first.PPID);
  });
  await t('시연(비밀 바꾸기)의 래퍼 동작: 발급의 salt → 409 auid_pinned(시연 표시, 복구를 권하지 않는다) · 발급의 uid 는 받지 않는다(400) · 증명의 salt/uid → 409 demo_proof_failed · 가짜 증명·서명은 서비스가 거절 — 그 뒤 로그인은 그대로 된다', async () => {
    const run = async (ov) => { const d = await A.core.demoOverride(ov); assert.equal(d.status, 200, j(d.body)); return wlogin(A, 'g-anna'); };
    const s1 = await run({ scope: 'issue', s_u: '777' });
    assert.equal(s1.r.status, 409, j(s1.r.body)); assert.equal(s1.r.body.reason, 'auid_pinned'); assert.equal(s1.r.body.demo, 'override:issue'); assert.equal(s1.r.body.recover, undefined, '시연의 거절에 복구를 권했다');
    const u1 = await A.core.demoOverride({ scope: 'issue', uid: '4242' }); assert.equal(u1.status, 400, j(u1.body)); assert.equal(await A.kv.get('demo'), undefined, '거절한 덮어쓰기가 남았다');
    for (const ov of [{ scope: 'prove', s_u: '777' }, { scope: 'prove', uid: '4242' }]) { const x = await run(ov); assert.equal(x.r.status, 409, j(x.r.body)); assert.equal(x.r.body.reason, 'demo_proof_failed'); assert.equal(x.r.body.demo, 'override:prove'); }
    for (const [scope, reason] of [['fake_proof', 'bad_proof'], ['fake_sig', 'bad_signature']]) { const x = await run({ scope }); assert.equal(x.r.status, 200, j(x.r.body)); assert.equal(x.v.body.reason, reason, j(x.v.body)); }
    const ok = await wlogin(A, 'g-anna'); assert.equal(ok.r.status, 200, j(ok.r.body)); assert.equal(ok.v.status, 200, j(ok.v.body)); assert.equal(ok.PPID, first.PPID);
  });
  // 2026-11-25(스펙 user-attr-card): /user 의 "내 속성" 저장 재료 — 도구와 같은 식, 패스키 한 번, salt 는 응답에 없다. showSalt 는 래퍼에서 거절
  // 2026-12-11(스펙 attr-save-retires-credential §5): 저장은 이 브라우저의 등록·세션을 바꾸지 않고, 서버에 살아 있는 자격증명이 있으면 그것을 등록부에서 내린다(copy retired)
  await t('wrapperAttrRecord: 형식은 패스키 전에, 저장은 패스키 한 번 — auid·commit 이 도구와 같고 salt 는 없다, 이 브라우저의 등록·세션을 바꾸지 않고 등록부의 자격증명은 내린다; showSalt 는 409', async () => {
    const c0 = A.calls, before = await A.dump();
    for (const p of [null, [], { birthYear: '12', country: 'KR' }, { birthYear: '', country: 'KR' }, { birthYear: '1990' }]) { const x = await A.core.wrapperAttrRecord({ profile: p }); assert.equal(x.status, 400, j([p, x.body])); assert.equal(x.body.reason, 'bad_attr'); }
    assert.equal(A.calls, c0, '형식 오류에 패스키를 물었다');
    const c1 = A.calls; const ok = await A.core.wrapperAttrRecord({ profile: { birthYear: ' 1990 ', country: 'KR' } }); assert.equal(ok.status, 200, j(ok.body)); assert.equal(A.calls - c1, 1, '패스키는 한 번');
    assert.equal(ok.body.auid, (await auidOf({ s_u: BigInt(A.salt) })).toString()); assert.equal(ok.body.commit, await attrCommit({ s_u: A.salt, attrs: ok.body.attrs })); assert.deepEqual(ok.body.profile, { birthYear: '1990', country: 'KR' }); assert.equal(ok.body.registered, true); assert.equal(ok.body.same, false);
    assert.ok(!j(ok.body).includes(A.salt), 'salt 가 응답에 있다'); assert.equal(await A.dump(), before, '저장소가 바뀌었다');
    assert.equal(ok.body.copy, 'retired', j(ok.body)); assert.equal((await accounts()).find((a) => a.uid === UID_A).registryLeaf, '0', '등록부의 내 슬롯이 비지 않았다');
    const sh = await A.core.showSalt(); assert.equal(sh.status, 409); assert.equal(sh.body.reason, 'salt_hidden'); assert.ok(!j(sh.body).includes(A.salt));
    const fresh = browser(A.salt, A.cid); const no = await fresh.core.wrapperAttrRecord({ profile: { birthYear: '1990', country: 'KR' } }); assert.equal(no.status, 409); assert.equal(no.body.reason, 'passkey_setup_required');
    await fresh.core.passkeyConnect({ credentialId: fresh.cid, s_u: fresh.salt }); const un = await fresh.core.wrapperAttrRecord({ profile: { birthYear: '1990', country: 'KR' } }); assert.equal(un.status, 200, j(un.body)); assert.equal(un.body.registered, false); assert.equal(un.body.auid, ok.body.auid);
  });
  // 2026-11-30(사용자 지시 — 여러 번 입력시키는 불편함을 없앤다): 열린 /user 가 드는 salt(메모리만, 잠그면 버린다)와 방금 연결한 패스키의 값으로 열기
  await t('열린 /user 가 드는 salt: 연 뒤의 속성 저장은 패스키를 묻지 않는다 — 열지 않았으면 저장마다 묻고, 잠그면(wrapperHold off) 버린다; wrapperOpen({ salt }) 는 방금 연결한 패스키의 값으로 묻지 않고 연다(등록과 다른 값은 쓰지 않는다)', async () => {
    const H = browser(); await H.core.passkeyConnect({ credentialId: H.cid, s_u: H.salt });
    const P = { birthYear: '1990', country: 'KR' }, save = async (B) => { const x = await B.core.wrapperAttrRecord({ profile: P }); assert.equal(x.status, 200, j(x.body)); };
    let c = H.calls; await save(H); await save(H); assert.equal(H.calls - c, 2, '열지 않은 브라우저가 salt 를 들었다');
    c = H.calls; assert.equal((await H.core.wrapperOpen()).status, 200); assert.equal(H.calls - c, 1, '여는 데 패스키 한 번');
    await save(H); await save(H); assert.equal(H.calls - c, 1, '연 뒤의 저장이 패스키를 또 물었다');
    assert.deepEqual((await H.core.wrapperHold({ on: true })).body, { held: true });
    assert.deepEqual((await H.core.wrapperHold({ on: false })).body, { held: false });
    await save(H); assert.equal(H.calls - c, 2, '잠근 뒤에도 들고 있었다');
    // 방금 연결한 패스키의 값으로 연다 — 묻지 않는다. 저장소에는 salt 가 없다
    c = H.calls; { const o = await H.core.wrapperOpen({ salt: H.salt, keys: await H.keys2() }); assert.equal(o.status, 200, j(o.body)); assert.equal(H.calls - c, 0, '방금 얻은 값으로 여는데 패스키를 물었다'); }
    { const all = []; for (const k of await H.kv.keys()) all.push(await H.kv.get(k)); assert.ok(all.length > 0 && !j(all).includes(H.salt), 'salt 가 저장소에 있다'); }
    assert.equal((await H.core.wrapperOpen({ salt: 'x' })).status, 400);
    // 등록이 있는 브라우저: 등록의 auid 와 다른 값은 쓰지 않고 패스키를 묻는다(그 패스키의 값으로 열린다)
    await A.core.wrapperHold({ on: false }); c = A.calls;
    { const o = await A.core.wrapperOpen({ salt: H.salt }); assert.equal(o.status, 200, j(o.body)); assert.equal(A.calls - c, 1, '다른 salt 를 그대로 썼다'); }
    await A.core.wrapperHold({ on: false });
    // 들고 있는 값은 지금 연결된 패스키의 것일 때만 쓴다(리뷰 2026-12-01 I-1): 다른 창이 패스키를 바꿨으면 버리고 패스키를 다시 묻는다
    assert.equal((await H.core.wrapperOpen()).status, 200); c = H.calls; await save(H); assert.equal(H.calls - c, 0);
    { const pk = await H.kv.get('passkey'); await H.kv.set('passkey', { ...pk, credentialId: 'b3RoZXItY2lk' });
      await H.core.wrapperAttrRecord({ profile: P }); assert.equal(H.calls - c, 1, '패스키가 바뀌었는데 옛 salt 를 그대로 썼다');
      assert.deepEqual((await H.core.wrapperHold({ on: true })).body, { held: false }, '바뀐 뒤에도 들고 있다');
      await H.kv.set('passkey', pk); }
    await H.core.wrapperHold({ on: false });
    // 미리 서명(wrapperPresign): 요청 키가 없으면 패스키를 묻기 전에 거절한다
    c = H.calls; { const q = await H.core.wrapperPresign({ kind: 'begin' }); assert.equal(q.status, 409); assert.equal(q.body.reason, 'wrapper_key_missing'); assert.equal(H.calls - c, 0); }
    { const q = await H.core.wrapperPresign({ kind: 'nope' }); assert.equal(q.status, 400); }
  });
  // 2026-11-25(스펙 rp-custody-address): 구매는 KRW 를 먼저 빼고 보낸다 — zk 세션(서명 채널)은 전처럼 PPID 계정으로 들어가고 보관 주소는 쓰지 않는다. 동시에 눌러도 KRW 를 넘지 않는다
  await t('zk 세션의 구매(서명 채널): ETH 는 PPID 계정으로, KRW 는 한 번만 — 동시 구매 둘 중 하나만, 보관 주소는 보이지 않는다', async () => {
    const lg = await wlogin(A, 'g-anna'); assert.equal(lg.v.status, 200, j(lg.v.body)); const rs = String(lg.ch.r_s);
    const L = async (body) => { const q = await A.core.request({ r_s: rs, body, origin: info.origin }); assert.equal(q.status, 200, j(q.body)); return (await rp.post('/api/mode3/request', { r_s: rs, body, sig: q.body.sig })).body; };
    const b0 = (await L('balance')).balance; assert.equal(b0.custodyAddress, null, 'zk 만 쓰는 계정에 보관 주소가 보인다'); assert.equal(b0.ledger.ETH_CUSTODY, '0');
    assert.equal((await L(`deposit:${Date.now()}`)).ok, true);
    const t0 = Date.now(), two = await Promise.all([L(`buy:0.15:${t0}`), L(`buy:0.15:${t0 + 1}`)]);
    assert.deepEqual(two.map((x) => x.ok).sort(), [false, true], j(two)); assert.equal(two.find((x) => !x.ok).reason, 'insufficient_krw');
    const ok = two.find((x) => x.ok); assert.equal(ok.balance.ledger.KRW, '368,500'); assert.equal(ok.balance.ethWei, (BigInt(b0.ethWei) + 15n * 10n ** 16n).toString());
    const tx = await provider.getTransaction(ok.txHash); assert.equal(tx.to, ok.balance.account); assert.equal(ok.balance.custodyAddress, null);
    assert.equal((await L(`withdraw:${tx.to}:1:${Date.now()}`)).reason, 'malformed', '서명 채널로는 보관 출금을 못 한다');
  });
  await t('wrapperBegin 없이 wrapperLogin: 409 wrapper_key_missing — 패스키를 묻지 않는다', async () => {
    const calls0 = A.calls; const ch = await challenge();
    const r = await A.core.wrapperLogin(loginBody(ch), { idToken: await mint('g-anna', 'wrap:' + '0'.repeat(64)), verifiedOrigin: info.origin });
    assert.equal(r.status, 409, j(r.body)); assert.equal(r.body.reason, 'wrapper_key_missing'); assert.equal(A.calls, calls0);
  });
  // 2026-12-19(점검 B#3 — 판정 P7): 그전에는 "그 사이 wrapperBegin 을 다시 불렀으면" 앞 토큰이 409 였다(한 칸을 덮었다). 이제 요청마다 제 칸이라 다른 시작은 앞 토큰을 막지 않는다 —
  // 그 토큰의 칸이 없을 때만(쓰였다·수명이 지나 치워졌다) 409 다. 다른 요청의 칸은 그대로 남는다
  await t('토큰의 요청 키 칸이 없으면 409 wrapper_key_missing — 다른 요청의 칸은 그대로다', async () => {
    const bg1 = await A.core.wrapperBegin(); const stale = await mint('g-anna', bg1.body.googleNonce);
    const bg2 = await A.core.wrapperBegin();
    await A.kv.del(slotOf(bg1.body.googleNonce));
    const r = await A.core.wrapperLogin(loginBody(await challenge()), { idToken: stale, verifiedOrigin: info.origin });
    assert.equal(r.status, 409, j(r.body)); assert.equal(r.body.reason, 'wrapper_key_missing');
    assert.ok(await A.kv.get(slotOf(bg2.body.googleNonce)), '다른 요청의 칸이 지워졌다');
  });
  await t('요청 키에는 수명이 있다(최종 검토 M-8): wrapperBegin 뒤 10분이 지나면 409 wrapper_key_missing — 패스키를 묻지 않고 키를 지운다', async () => {
    let clock = Date.now();
    const C = browser(undefined, undefined, () => clock);
    const bg = await C.core.wrapperBegin(); assert.equal(bg.status, 200, j(bg.body));
    const idToken = await mint('g-late', bg.body.googleNonce);
    clock += 10 * 60_000 + 1;
    const r = await C.core.wrapperLogin(loginBody(await challenge()), { idToken, verifiedOrigin: info.origin });
    assert.equal(r.status, 409, j(r.body)); assert.equal(r.body.reason, 'wrapper_key_missing'); assert.equal(C.calls, 0);
    assert.equal(await reqKeyOf(C), undefined, '오래된 요청 키는 남기지 않는다');
  });
  // 2026-11-29(사용성 점검 H1): 등록이 없는 브라우저의 auid_pinned 는 요청 키를 남긴다 — 창이 그 패스키의 연결을 끊고 같은 토큰으로 그 계정의 패스키를 다시 고를 수 있다(거절된 발급은 토큰을 쓰지 않았다)
  await t('다른 패스키(다른 salt)로 같은 Google 계정: 409 auid_pinned, 로컬 등록이 생기지 않는다 — 요청 키가 남아, 연결을 끊고 맞는 패스키로 같은 토큰을 다시 내면 로그인된다', async () => {
    const B = browser(undefined, 'Y2lkLWI'); await B.core.passkeyConnect({ credentialId: B.cid, s_u: B.salt });
    const out = await wlogin(B, 'g-anna');
    assert.equal(out.r.status, 409, j(out.r.body)); assert.equal(out.r.body.reason, 'auid_pinned');
    assert.equal(await B.kv.get('registration'), undefined); assert.ok(await reqKeyOf(B), '다시 고를 수 있게 요청 키가 남아야 한다');
    // 창이 하는 일: 연결 끊기 → 그 계정의 패스키(A 의 salt)를 고름 → 같은 토큰으로 다시
    assert.equal((await B.core.passkeyDisconnect()).status, 200);
    assert.equal((await B.core.passkeyConnect({ credentialId: A.cid, s_u: A.salt })).status, 200);
    const ch = await challenge();
    const r = await B.core.wrapperLogin(loginBody(ch), { idToken: out.idToken, verifiedOrigin: info.origin, googleMs: 1, salt: A.salt, keys: await A.keys2() });
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.publicSignals[PUB_INDEX.PPID], first.PPID, '맞는 패스키로 돌아왔는데 PPID 가 다르다');
    assert.equal(await reqKeyOf(B), undefined, '로그인이 끝났는데 요청 키가 남았다');
  });
  // 2026-11-25(사용자 결정): C_u 교체의 최소 간격을 없앴다 — 새 브라우저 둘이 잇달아 와도(교체 두 번) 둘 다 로그인된다
  await t('같은 패스키·같은 Google 계정을 새 브라우저에서(새 C_u): 첫 교체도 두 번째 교체도 바로 되고 로컬 등록이 남는다', async () => {
    const C = browser(A.salt, A.cid); await C.core.passkeyConnect({ credentialId: C.cid, s_u: C.salt });
    const first = await wlogin(C, 'g-anna');
    assert.equal(first.r.status, 200, j(first.r.body));
    const D = browser(A.salt, A.cid); await D.core.passkeyConnect({ credentialId: D.cid, s_u: D.salt });
    const out = await wlogin(D, 'g-anna');
    assert.equal(out.r.status, 200, j(out.r.body));
    assert.notEqual(await D.kv.get('registration'), undefined);
  });
  // 2026-12-22(사용자 결정 D4): 이 브라우저의 로그인 계정 목록만 보고 멈춘 갈래는 사유 이름이 따로다(_local — "이 브라우저가 아는 바로는 …", 목록을 맞추는 길을 말한다)
  await t('이 브라우저가 다른 Google 계정에 묶여 있으면 409 wrapper_account_mismatch_local(이 브라우저의 목록으로 판정) — 발급 서버로 가지 않는다', async () => {
    A.sent.length = 0;
    const out = await wlogin(A, 'g-other');
    assert.equal(out.r.status, 409, j(out.r.body)); assert.equal(out.r.body.reason, 'wrapper_account_mismatch_local');
    assert.equal(A.sent.some((x) => x.url.endsWith('/cia/issue')), false); assert.equal((await A.kv.get('registration')).uid, UID_A);
  });
  await t('예전 방식의 로컬 등록(wrapper 표시 없음)은 래퍼 로그인이 새 등록으로 바꾼다', async () => {
    const D = browser(undefined, 'Y2lkLWQ'); await D.core.passkeyConnect({ credentialId: D.cid, s_u: D.salt });
    const auid = (await auidOf({ s_u: BigInt(D.salt) })).toString();
    await D.kv.set('registration', { uid: '777', auid, slot: 3, provider: 'demo', profile: {}, attrs: ['0', '0', '0', '0', '0', '0'], userCred: null });
    const out = await wlogin(D, 'g-dora');
    assert.equal(out.r.status, 200, j(out.r.body)); assert.equal(out.v.status, 200, j(out.v.body));
    const reg = await D.kv.get('registration'); assert.equal(reg.uid, uidOf(stub.provider, 'g-dora')); assert.equal(reg.wrapper, true);
  });
  await t('방금 만든 패스키의 값(salt)을 주면 그 로그인에 바로 쓴다(derive 0회) — 속성 도구 기록은 이 패스키의 것일 때만 쓰고, 아니면 409 attr_record_salt_mismatch', async () => {
    const E = browser(undefined, 'Y2lkLWU'); await E.core.passkeyConnect({ credentialId: E.cid, s_u: E.salt });
    const auidE = (await auidOf({ s_u: BigInt(E.salt) })).toString();
    const go = async (extra) => { const bg = await E.core.wrapperBegin(); const ch = await challenge(); return { ch, r: await E.core.wrapperLogin(loginBody(ch), { idToken: await mint('g-ella', bg.body.googleNonce), verifiedOrigin: info.origin, salt: E.salt, keys: await E.keys2(), ...extra }) }; };
    const bad = await go({ profile: { birthYear: '2001', country: 'KR' }, recordAuid: '12345' });
    assert.equal(bad.r.status, 409, j(bad.r.body)); assert.equal(bad.r.body.reason, 'attr_record_salt_mismatch'); assert.equal(await E.kv.get('registration'), undefined);
    const ok = await go({ profile: { birthYear: '2001', country: 'KR' }, recordAuid: auidE });
    assert.equal(ok.r.status, 200, j(ok.r.body)); assert.equal(E.calls, 0, '방금 만든 값으로 — 패스키를 다시 묻지 않는다');
    assert.equal((await E.kv.get('registration')).profile.birthYear, '2001'); assert.ok(!(await E.dump()).includes(E.salt));
    assert.equal((await go({ salt: 'not-a-number' })).r.body.reason, 'passkey_bad_salt');
  });
  // ---- salt 봉투(계획 2026-11-24 zkwrapper salt-envelope Task 4): 백업 더하기·지우기, auid_pinned 뒤 복구 ----
  /** wrapperBegin → 그 요청 키에 묶인 Google 토큰(대역). */
  const tokenFor = async (b, sub) => { const bg = await b.core.wrapperBegin(); assert.equal(bg.status, 200, j(bg.body)); return mint(sub, bg.body.googleNonce); };
  /** 409 auid_pinned 를 받은 같은 토큰으로 복구 → 서비스 검증. */
  const recoverLogin = async (b, { idToken, envelopeId, code = null }) => {
    const ch = await challenge();
    const r = await b.core.wrapperLoginRecover(loginBody(ch), { idToken, verifiedOrigin: info.origin, envelopeId, code });
    if (r.status !== 200) return { r };
    const v = await rp.post('/api/mode3/login', { proof: r.body.proof, publicSignals: r.body.publicSignals, sig: r.body.sig, r_s: ch.r_s });
    return { r, v, PPID: r.body.publicSignals[PUB_INDEX.PPID] };
  };
  /** 새 계정을 만들고(첫 로그인) 백업을 더한 브라우저. */
  const owner = async (sub, { cid, backups = [] }) => {
    const queue = backups.filter((x) => x.kind === 'passkey').map((x) => x.cred);
    const b = browser(undefined, cid, Date.now, { createQueue: queue });
    assert.equal((await b.core.passkeyConnect({ credentialId: b.cid, s_u: b.salt })).status, 200);
    const f = await wlogin(b, sub); assert.equal(f.r.status, 200, j(f.r.body)); assert.equal(f.v.status, 200, j(f.v.body));
    for (const x of backups) {
      const r = await b.core.wrapperEnvelopeAdd({ idToken: await tokenFor(b, sub), kind: x.kind, ...(x.code ? { code: x.code } : {}) });
      assert.equal(r.status, 200, j(r.body));
    }
    return { b, PPID: f.PPID };
  };
  const pinnedBody = (b) => [...b.recv].reverse().find((x) => x.url.endsWith('/cia/issue') && x.body?.reason === 'auid_pinned')?.body;
  const credB = mkCred('Y2lkLWJhY2t1cA');
  const CODE = newRecoveryCode();
  let BA = null, PPID_BAK = null, C = null, c1 = null;
  await t('봉투 더하기: 백업 패스키(create 의 exclude 에 연결된 cA) → 목록 1, 복구 코드 → 목록 2 — 패스키는 더할 때마다 salt 한 번, 저장소에 salt·코드가 없다', async () => {
    BA = browser(undefined, 'Y2lkLUE', Date.now, { createQueue: [credB] });
    await BA.core.passkeyConnect({ credentialId: BA.cid, s_u: BA.salt });
    const f = await wlogin(BA, 'g-bak'); assert.equal(f.r.status, 200, j(f.r.body)); PPID_BAK = f.PPID;
    const calls0 = BA.calls;
    const add1 = await BA.core.wrapperEnvelopeAdd({ idToken: await tokenFor(BA, 'g-bak'), kind: 'passkey' });
    assert.equal(add1.status, 200, j(add1.body)); assert.equal(add1.body.envelopes.length, 1);
    assert.equal(add1.body.envelopes[0].kind, 'passkey'); assert.equal(add1.body.envelopes[0].credentialId, credB.cid); assert.equal('ct' in add1.body.envelopes[0], false);
    assert.ok(BA.creates[0].excludeCredentialIds.includes(BA.cid), j(BA.creates)); assert.equal(BA.calls - calls0, 1, 'salt 는 패스키 한 번');
    assert.equal(BA.sent.filter((x) => x.url.endsWith('/cia/wrapper/envelope')).at(-1).body.auid, (await auidOf({ s_u: BigInt(BA.salt) })).toString(), '추가 요청에 계정 auid(최종 검토 I-1)');
    const add2 = await BA.core.wrapperEnvelopeAdd({ idToken: await tokenFor(BA, 'g-bak'), kind: 'code', code: CODE });
    assert.equal(add2.status, 200, j(add2.body)); assert.equal(add2.body.envelopes.length, 2); assert.equal(add2.body.envelopes[1].credentialId, null);
    assert.equal((await BA.kv.get('envelopes')).length, 2); assert.equal(await reqKeyOf(BA), undefined);
    const d = await BA.dump();
    for (const secret of [BA.salt, CODE, CODE.replace(/-/g, '')]) assert.ok(!d.includes(secret), '저장소에 salt·코드가 남았다');
  });
  await t('봉투 더하기: 이미 있는 백업 패스키를 또 만들면(같은 인증기) passkey_already_registered — 요청 키는 남는다', async () => {
    // A 와 같은 상태의 브라우저에서 인증기가 이미 등록된 credB 를 다시 내놓는다(같은 GPM) — exclude 에 봉투의 credentialId 가 있어 인증기가 거절한다
    const B2 = browser(BA.salt, BA.cid, Date.now, { createQueue: [credB] });
    await B2.kv.set('passkey', await BA.kv.get('passkey')); await B2.kv.set('envelopes', await BA.kv.get('envelopes'));
    await B2.kv.set('registration', await BA.kv.get('registration'));
    const r = await B2.core.wrapperEnvelopeAdd({ idToken: await tokenFor(B2, 'g-bak'), kind: 'passkey' });
    assert.equal(r.status, 409, j(r.body)); assert.equal(r.body.reason, 'passkey_already_registered');
    assert.ok(B2.creates[0].excludeCredentialIds.includes(credB.cid), j(B2.creates)); assert.ok(await reqKeyOf(B2), '요청 키가 남아야 한다');
    assert.equal(B2.sent.some((x) => x.url.endsWith('/cia/wrapper/envelope')), false);
  });
  await t('새 기기 C 로 같은 계정: 409 auid_pinned + recover.envelopes 2개(id·kind·credentialId 만) — 응답에 암호문·대조값이 없고, 요청 키는 남고, 로컬 등록은 되돌린다', async () => {
    C = browser(undefined, 'Y2lkLUM', Date.now, { extra: [credB] });
    await C.core.passkeyConnect({ credentialId: C.cid, s_u: C.salt });
    c1 = await wlogin(C, 'g-bak');
    assert.equal(c1.r.status, 409, j(c1.r.body)); assert.equal(c1.r.body.reason, 'auid_pinned');
    const envs = c1.r.body.recover.envelopes; assert.equal(envs.length, 2);
    for (const e of envs) assert.deepEqual(Object.keys(e).sort(), ['credentialId', 'id', 'kind']);
    const raw = pinnedBody(C); assert.ok(raw?.auidCheck && raw.envelopes.length === 2, '서버 409 본문');
    const out = j(c1.r.body);
    assert.ok(!out.includes(raw.auidCheck) && !out.includes('auidCheck'), '대조값이 응답에'); for (const e of raw.envelopes) assert.ok(!out.includes(e.ct), '암호문이 응답에');
    assert.ok(!out.includes('"ct"') && !('cia' in c1.r.body));
    assert.ok(await reqKeyOf(C), '요청 키가 남아야 한다'); assert.equal(await C.kv.get('registration'), undefined);
  });
  await t('C 복구(백업 패스키): derive 1회(cB) → 200, PPID = A 의 PPID, 발급에 기기 봉투, kv passkey.via = envelope — 저장소에 salt 가 없다', async () => {
    const envP = c1.r.body.recover.envelopes.find((e) => e.kind === 'passkey');
    const calls0 = C.calls; C.deriveIds.length = 0;
    const rc = await recoverLogin(C, { idToken: c1.idToken, envelopeId: envP.id });
    assert.equal(rc.r.status, 200, j(rc.r.body)); assert.equal(rc.v.status, 200, j(rc.v.body));
    assert.equal(C.calls - calls0, 1); assert.deepEqual(C.deriveIds, [credB.cid]); assert.equal(rc.PPID, PPID_BAK);
    const last = C.issues().at(-1).body; assert.equal(last.envelope.kind, 'device'); assert.equal(last.envelope.credentialId, C.cid);
    const pk = await C.kv.get('passkey'); assert.equal(pk.via, 'envelope'); assert.equal(pk.credentialId, C.cid); assert.equal(pk.envelope.id, last.envelope.id); assert.equal(pk.envelope.ct, last.envelope.ct);
    // 보관 사본(스펙 profile-vault R4 — 2026-11-29 점검 M1): 복구한 기기도 새 브라우저처럼 서버의 사본을 읽어 맞춘다 — 발급의 C_u 가 그 계정의 지금 C_u 와 같아 자격증명이 바뀌지 않는다(다른 기기의 세션이 산다)
    assert.ok(C.sent.some((x) => x.url.endsWith('/cia/wrapper/vault') && x.body.op === 'get'), '복구 로그인이 사본을 읽지 않았다');
    assert.equal(j(last.C_u_pt), j(BA.issues().at(-1).body.C_u_pt), '복구 로그인이 사용자 자격증명(C_u)을 바꿨다');
    assert.equal(await reqKeyOf(C), undefined); assert.ok(!(await C.dump()).includes(BA.salt), 'salt 가 남았다');
  });
  await t('C 의 다음 로그인: derive 1회(cC — 로컬 봉투), 같은 PPID', async () => {
    const calls0 = C.calls; C.deriveIds.length = 0;
    const n = await wlogin(C, 'g-bak');
    assert.equal(n.r.status, 200, j(n.r.body)); assert.equal(n.v.status, 200, j(n.v.body));
    assert.equal(C.calls - calls0, 1); assert.deepEqual(C.deriveIds, [C.cid]); assert.equal(n.PPID, PPID_BAK);
    // 복구한 기기(로컬 봉투)의 "내 속성" 저장도 계정의 salt 로 계산한다 — 이 기기 패스키의 PRF 값이 아니다(2026-11-25). 패스키는 한 번
    const c2 = C.calls, rec = await C.core.wrapperAttrRecord({ profile: { birthYear: '1990', country: 'KR' } }); assert.equal(rec.status, 200, j(rec.body)); assert.equal(C.calls - c2, 1);
    assert.equal(rec.body.auid, (await auidOf({ s_u: BigInt(BA.salt) })).toString()); assert.equal(rec.body.commit, await attrCommit({ s_u: BA.salt, attrs: rec.body.attrs })); assert.ok(!j(rec.body).includes(BA.salt));
  });
  await t('A 가 C 의 기기 봉투를 지운다(Review Focus 4) → 목록에 백업 2개만, C 는 로컬 사본으로 계속 같은 PPID — 지우기도 패스키를 한 번 묻고 auid 를 싣는다(최종 검토 I-1)', async () => {
    const devId = (await C.kv.get('passkey')).envelope.id;
    const calls0 = BA.calls; BA.sent.length = 0;
    const rm = await BA.core.wrapperEnvelopeRemove({ idToken: await tokenFor(BA, 'g-bak'), id: devId });
    assert.equal(rm.status, 200, j(rm.body)); assert.equal(BA.calls - calls0, 1, '지우기는 패스키 한 번');
    const auidBA = (await auidOf({ s_u: BigInt(BA.salt) })).toString();
    const sentRm = BA.sent.filter((x) => x.url.endsWith('/cia/wrapper/envelope')); assert.equal(sentRm.length, 1); assert.equal(sentRm[0].body.auid, auidBA, '삭제 요청에 계정 auid');
    assert.ok(!j(rm.body).includes(auidBA), '응답에 auid 가 있다'); assert.equal(rm.body.envelopes.length, 2); assert.equal(rm.body.envelopes.some((e) => e.kind === 'device' || e.id === devId), false);
    assert.deepEqual(await BA.kv.get('envelopes'), rm.body.envelopes); assert.equal(await reqKeyOf(BA), undefined);
    const n = await wlogin(C, 'g-bak');
    assert.equal(n.r.status, 200, j(n.r.body)); assert.equal(n.PPID, PPID_BAK);
  });
  await t('지우기에서 패스키 창을 취소하면 passkey_cancelled — 서버로 보내지 않고 요청 키가 남아 다시 하면 된다(최종 검토 I-1)', async () => {
    const id = (await BA.kv.get('envelopes'))[0].id;
    const idToken = await tokenFor(BA, 'g-bak');
    BA.cancelNext = true; BA.sent.length = 0;
    const r = await BA.core.wrapperEnvelopeRemove({ idToken, id });
    assert.equal(r.status, 409, j(r.body)); assert.equal(r.body.reason, 'passkey_cancelled'); assert.ok(await reqKeyOf(BA), '요청 키가 남아야 한다');
    assert.equal(BA.sent.some((x) => x.url.endsWith('/cia/wrapper/envelope')), false, '취소했는데 서버로 갔다');
    await dropReqKeys(BA);   // 다음 사례는 새 요청 키로 — 이 키로는 지우지 않는다(백업 2개를 뒤 사례가 쓴다)
  });
  await t('앞선 409 없이 wrapperLoginRecover → 409 recover_offer_missing — 패스키를 묻지 않는다', async () => {
    const calls0 = BA.calls;
    const r = await BA.core.wrapperLoginRecover(loginBody(await challenge()), { idToken: await tokenFor(BA, 'g-bak'), verifiedOrigin: info.origin, envelopeId: '0'.repeat(32) });
    assert.equal(r.status, 409, j(r.body)); assert.equal(r.body.reason, 'recover_offer_missing'); assert.equal(BA.calls, calls0);
  });
  await t('새로 만든 패스키 [I5]: salt·envKey 를 넘긴 wrapperLogin → 409 → 복구 코드 → 200(derive 0회), 다음 로그인은 그 패스키 한 번으로 같은 PPID', async () => {
    const CODE_E = newRecoveryCode();
    const own = await owner('g-rec-e', { cid: 'Y2lkLUVB', backups: [{ kind: 'code', code: CODE_E }] });
    const credE = mkCred('Y2lkLUVF');
    const E = browser(credE.s_u, credE.cid, Date.now, { prf: credE.prf });
    await E.core.passkeyConnect({ credentialId: E.cid, s_u: E.salt });
    const idToken = await tokenFor(E, 'g-rec-e');
    const r1 = await E.core.wrapperLogin(loginBody(await challenge()), { idToken, verifiedOrigin: info.origin, salt: E.salt, envKey: await envKeyFromPrf(credE.prf), keys: await keys2(credE) });
    assert.equal(r1.status, 409, j(r1.body)); assert.equal(r1.body.reason, 'auid_pinned'); assert.equal(r1.body.recover.envelopes.length, 1);
    const rc = await recoverLogin(E, { idToken, envelopeId: r1.body.recover.envelopes[0].id, code: CODE_E.toLowerCase() });
    assert.equal(rc.r.status, 200, j(rc.r.body)); assert.equal(rc.v.status, 200, j(rc.v.body)); assert.equal(E.calls, 0, '패스키를 묻지 않는다'); assert.equal(rc.PPID, own.PPID);
    const n = await wlogin(E, 'g-rec-e');
    assert.equal(n.r.status, 200, j(n.r.body)); assert.equal(E.calls, 1); assert.equal(n.PPID, own.PPID);
    assert.ok(!(await E.dump()).includes(CODE_E), '코드가 남았다');
  });
  await t('첫 시도의 패스키가 바로 백업 패스키 [I4]: 다시 묻지 않고(derive 추가 0회) 200 — 기기 봉투를 보내지 않아 서버 봉투 수 그대로, 다음 로그인도 같은 PPID', async () => {
    const credBF = mkCred('Y2lkLUJG');
    const own = await owner('g-rec-f', { cid: 'Y2lkLUZB', backups: [{ kind: 'passkey', cred: credBF }] });
    const F = browser(credBF.s_u, credBF.cid, Date.now, { prf: credBF.prf });
    await F.core.passkeyConnect({ credentialId: F.cid, s_u: F.salt });
    const f1 = await wlogin(F, 'g-rec-f'); assert.equal(f1.r.status, 409, j(f1.r.body)); assert.equal(F.calls, 1);
    const rc = await recoverLogin(F, { idToken: f1.idToken, envelopeId: f1.r.body.recover.envelopes[0].id });
    assert.equal(rc.r.status, 200, j(rc.r.body)); assert.equal(rc.v.status, 200, j(rc.v.body)); assert.equal(F.calls, 1, '다시 묻지 않는다'); assert.equal(rc.PPID, own.PPID);
    assert.equal('envelope' in F.issues().at(-1).body, false, '기기 봉투를 보내지 않는다');
    const pk = await F.kv.get('passkey'); assert.equal(pk.via, 'envelope'); assert.equal(pk.envelope.id, f1.r.body.recover.envelopes[0].id);
    const probe = browser(undefined, 'Y2lkLVBy'); await probe.core.passkeyConnect({ credentialId: probe.cid, s_u: probe.salt });
    const p = await wlogin(probe, 'g-rec-f'); assert.equal(p.r.status, 409, j(p.r.body)); assert.equal(p.r.body.recover.envelopes.length, 1, '서버 봉투 수 그대로');
    const n = await wlogin(F, 'g-rec-f'); assert.equal(n.r.status, 200, j(n.r.body)); assert.equal(F.calls, 2); assert.equal(n.PPID, own.PPID);
  });
  let D = null, d1 = null;
  const CODE_D = newRecoveryCode();
  await t('복구 코드가 틀리면: 한 글자 → recovery_code_typo, 검사 문자까지 맞는 다른 코드 → envelope_open_failed — 발급 요청을 보내지 않고 요청 키는 남는다. 맞는 코드 → 200', async () => {
    const own = await owner('g-rec-d', { cid: 'Y2lkLURB', backups: [{ kind: 'code', code: CODE_D }] });
    D = browser(undefined, 'Y2lkLUQ'); await D.core.passkeyConnect({ credentialId: D.cid, s_u: D.salt });
    d1 = await wlogin(D, 'g-rec-d'); assert.equal(d1.r.status, 409, j(d1.r.body));
    const envelopeId = d1.r.body.recover.envelopes[0].id;
    const typo = (CODE_D[0] === 'A' ? 'B' : 'A') + CODE_D.slice(1);
    const r1 = await recoverLogin(D, { idToken: d1.idToken, envelopeId, code: typo }); assert.equal(r1.r.body.reason, 'recovery_code_typo', j(r1.r.body));
    const r2 = await recoverLogin(D, { idToken: d1.idToken, envelopeId, code: newRecoveryCode() }); assert.equal(r2.r.body.reason, 'envelope_open_failed', j(r2.r.body));
    assert.equal(D.issues().length, 1, '발급 요청은 첫 시도 한 번뿐'); assert.ok(await reqKeyOf(D));
    const ok = await recoverLogin(D, { idToken: d1.idToken, envelopeId, code: CODE_D });
    assert.equal(ok.r.status, 200, j(ok.r.body)); assert.equal(ok.v.status, 200, j(ok.v.body)); assert.equal(ok.PPID, own.PPID); assert.equal(D.issues().length, 2);
  });
  await t('봉투 바꿔치기(Review Focus 3): 409 본문의 봉투를 다른 계정 것으로 → 그 계정의 코드로도 envelope_open_failed, 발급 없음', async () => {
    const S = browser(undefined, 'Y2lkLVM'); await S.core.passkeyConnect({ credentialId: S.cid, s_u: S.salt });
    const foreign = pinnedBody(C).envelopes;
    S.rewrite = (u, body) => (u.endsWith('/cia/issue') && body.reason === 'auid_pinned' ? { ...body, envelopes: foreign } : null);
    const s1 = await wlogin(S, 'g-rec-d'); assert.equal(s1.r.status, 409, j(s1.r.body)); assert.equal(s1.r.body.recover.envelopes.length, 2);
    const codeEnv = s1.r.body.recover.envelopes.find((e) => e.kind === 'code');
    const r = await recoverLogin(S, { idToken: s1.idToken, envelopeId: codeEnv.id, code: CODE });
    assert.equal(r.r.status, 409, j(r.r.body)); assert.equal(r.r.body.reason, 'envelope_open_failed'); assert.equal(S.issues().length, 1);
  });
  await t('대조값이 맞지 않으면 [I1]: 맞는 코드로 봉투를 열어도 409 recover_auid_mismatch — 발급을 보내지 않는다', async () => {
    // credential ID 는 기기마다 다르다(같으면 I4 로 그 기기 봉투를 고른다) — 앞 사례의 브라우저들과 겹치지 않게 준다
    const S = browser(undefined, 'Y2lkLVMy'); await S.core.passkeyConnect({ credentialId: S.cid, s_u: S.salt });
    S.rewrite = (u, body) => (u.endsWith('/cia/issue') && body.reason === 'auid_pinned' ? { ...body, auidCheck: '0'.repeat(64) } : null);
    const s1 = await wlogin(S, 'g-rec-d'); assert.equal(s1.r.status, 409, j(s1.r.body));
    const codeEnv = s1.r.body.recover.envelopes.find((e) => e.kind === 'code');
    const r = await recoverLogin(S, { idToken: s1.idToken, envelopeId: codeEnv.id, code: CODE_D });
    assert.equal(r.r.status, 409, j(r.r.body)); assert.equal(r.r.body.reason, 'recover_auid_mismatch'); assert.equal(S.issues().length, 1);
  });
  await t('복구 중 백업 패스키 창을 취소(Review Focus 2) → passkey_cancelled, 요청 키가 남아 다시 하면 200', async () => {
    const credBG = mkCred('Y2lkLUJH');
    const own = await owner('g-rec-g', { cid: 'Y2lkLUdB', backups: [{ kind: 'passkey', cred: credBG }] });
    const G = browser(undefined, 'Y2lkLUc', Date.now, { extra: [credBG] });
    await G.core.passkeyConnect({ credentialId: G.cid, s_u: G.salt });
    const g1 = await wlogin(G, 'g-rec-g'); assert.equal(g1.r.status, 409, j(g1.r.body));
    const envelopeId = g1.r.body.recover.envelopes[0].id;
    G.cancelNext = true;
    const r1 = await recoverLogin(G, { idToken: g1.idToken, envelopeId });
    assert.equal(r1.r.status, 409, j(r1.r.body)); assert.equal(r1.r.body.reason, 'passkey_cancelled'); assert.ok(await reqKeyOf(G)); assert.equal(G.issues().length, 1);
    const ok = await recoverLogin(G, { idToken: g1.idToken, envelopeId });
    assert.equal(ok.r.status, 200, j(ok.r.body)); assert.equal(ok.PPID, own.PPID);
  });
  await t('발급이 받아들여진 뒤 실패해도(체인이 끊겨 503) 로컬 봉투 사본을 남긴다 — 요청 키는 지우고, 다음 로그인은 패스키 한 번으로 같은 PPID', async () => {
    const CODE_H = newRecoveryCode();
    const own = await owner('g-rec-h', { cid: 'Y2lkLUhB', backups: [{ kind: 'code', code: CODE_H }] });
    // 2026-11-29: 복구 로그인은 서버의 사본으로 자격증명을 맞추므로 그대로면 게시를 기다리지 않는다(발급 뒤 체인을 읽지 않아 끊겨도 끝난다). 발급 뒤 실패를 만들려고
    // 주인이 속성을 저장한다(임시 사본 — 2026-12-11 부터 지금 자격증명도 등록부에서 내린다) — 복구 로그인이 그 속성으로 가 새 C_u 를 받고, 그 게시를 기다리다 체인이 끊긴다
    { const sv = await own.b.core.wrapperAttrRecord({ profile: { birthYear: '1990', country: 'KR' } }); assert.equal(sv.status, 200, j(sv.body)); assert.equal(sv.body.copy, 'retired', j(sv.body)); }   // 2026-12-11: 로그인한 계정의 저장은 자격증명도 내린다
    const H = browser(undefined, 'Y2lkLUg', Date.now, { chainDownAfterIssue: true });
    await H.core.passkeyConnect({ credentialId: H.cid, s_u: H.salt });
    const h1 = await wlogin(H, 'g-rec-h'); assert.equal(h1.r.status, 409, j(h1.r.body)); assert.equal(H.chainDown, false);
    const rc = await recoverLogin(H, { idToken: h1.idToken, envelopeId: h1.r.body.recover.envelopes[0].id, code: CODE_H });
    assert.equal(rc.r.status, 503, j(rc.r.body)); assert.equal(rc.r.body.reason, 'chain_unavailable'); assert.equal(H.chainDown, true, '발급은 200 이었다');
    const pk = await H.kv.get('passkey'); assert.equal(pk.via, 'envelope', '로컬 사본이 없다'); assert.equal(pk.envelope.id, H.issues().at(-1).body.envelope.id);
    assert.equal((await H.kv.get('registration')).pendingIdp, false); assert.equal(await reqKeyOf(H), undefined, '쓴 토큰의 요청 키가 남았다');
    H.chainDown = false;
    const calls0 = H.calls;
    const n = await wlogin(H, 'g-rec-h');
    assert.equal(n.r.status, 200, j(n.r.body)); assert.equal(n.v.status, 200, j(n.v.body)); assert.equal(H.calls - calls0, 1); assert.equal(n.PPID, own.PPID);
  });
  // 2026-11-24 최종 검토 I-2: 로컬 사본은 대조가 맞은 바로 뒤, 발급을 보내기 전에 쓴다 — login 이 던지거나(증명 중 창이 닫힘·서비스 창의 300초) 받아들여지지 않아도 사본은 검증된 salt 다.
  await t('발급이 받아들여진 뒤 login 이 던져도(증명 중 창이 닫힘 — 최종 검토 I-2) 로컬 사본이 있다 — 요청 키는 지우고, 다음 wrapperLogin 은 패스키 한 번으로 같은 PPID', async () => {
    const CODE_I = newRecoveryCode();
    const own = await owner('g-rec-i', { cid: 'Y2lkLUlB', backups: [{ kind: 'code', code: CODE_I }] });
    const I = browser(undefined, 'Y2lkLUk', Date.now, { throwAfterIssue: true });
    await I.core.passkeyConnect({ credentialId: I.cid, s_u: I.salt });
    const i1 = await wlogin(I, 'g-rec-i'); assert.equal(i1.r.status, 409, j(i1.r.body));
    // login 이 던진 오류는 op 경계(guard)가 500 internal 로 바꾼다 — 그 앞의 단계(사본·되돌림)는 던진 오류가 건너뛴다
    let threw = null, out = null;
    try { out = (await recoverLogin(I, { idToken: i1.idToken, envelopeId: i1.r.body.recover.envelopes[0].id, code: CODE_I })).r; } catch (e) { threw = e; }
    assert.ok(/창이 닫혔다/.test(threw?.message ?? out?.body?.detail ?? ''), `증명에서 던진 오류가 아니다: ${threw?.message ?? j(out)}`);
    assert.equal(I.recv.filter((x) => x.url.endsWith('/cia/issue') && x.status === 200).length, 1, '발급은 200 이었다');
    const pk = await I.kv.get('passkey'); assert.equal(pk?.via, 'envelope', '로컬 사본이 없다'); assert.equal(pk.envelope.id, I.issues().at(-1).body.envelope.id);
    assert.equal(await reqKeyOf(I), undefined, '쓴 토큰의 요청 키가 남았다');
    const calls0 = I.calls;
    const n = await wlogin(I, 'g-rec-i');
    assert.equal(n.r.status, 200, j(n.r.body)); assert.equal(n.v.status, 200, j(n.v.body)); assert.equal(I.calls - calls0, 1); assert.equal(n.PPID, own.PPID);
  });
  await t('발급 서버에 닿지 못한 복구(받아들여지지 않음, 최종 검토 I-2): 로컬 등록은 되돌리고 요청 키는 남는다 — 로컬 사본은 남아 다음 wrapperLogin 이 그 사본으로 같은 PPID', async () => {
    const CODE_J = newRecoveryCode();
    const own = await owner('g-rec-j', { cid: 'Y2lkLUpB', backups: [{ kind: 'code', code: CODE_J }] });
    const J = browser(undefined, 'Y2lkLUo');
    await J.core.passkeyConnect({ credentialId: J.cid, s_u: J.salt });
    const j1 = await wlogin(J, 'g-rec-j'); assert.equal(j1.r.status, 409, j(j1.r.body));
    J.blockIssue = true;
    const rc = await recoverLogin(J, { idToken: j1.idToken, envelopeId: j1.r.body.recover.envelopes[0].id, code: CODE_J });
    assert.notEqual(rc.r.status, 200, j(rc.r.body)); assert.equal(J.blockIssue, false, '발급 요청을 보내려 했다');
    assert.equal(await J.kv.get('registration'), undefined, '받아들여지지 않은 로컬 등록이 남았다'); assert.ok(await reqKeyOf(J), '요청 키가 남아야 한다 [m2]');
    assert.equal((await J.kv.get('passkey'))?.via, 'envelope', '로컬 사본이 없다');
    assert.ok(!(await J.dump()).includes(CODE_J), '코드가 남았다');
    const calls0 = J.calls;
    const n = await wlogin(J, 'g-rec-j');
    assert.equal(n.r.status, 200, j(n.r.body)); assert.equal(n.v.status, 200, j(n.v.body)); assert.equal(J.calls - calls0, 1); assert.equal(n.PPID, own.PPID);
  });
  await t('백업 패스키 대신 다른 패스키를 고르면 envelope_credential_mismatch — 발급을 보내지 않고 요청 키가 남아, 맞는 패스키로 다시 하면 200', async () => {
    const credBK = mkCred('Y2lkLUJL');
    const own = await owner('g-rec-k', { cid: 'Y2lkLUtB', backups: [{ kind: 'passkey', cred: credBK }] });
    const K = browser(undefined, 'Y2lkLUs', Date.now, { extra: [credBK] });
    await K.core.passkeyConnect({ credentialId: K.cid, s_u: K.salt });
    const k1 = await wlogin(K, 'g-rec-k'); assert.equal(k1.r.status, 409, j(k1.r.body));
    const envelopeId = k1.r.body.recover.envelopes[0].id;
    K.swapNext = K.cid;
    const r1 = await recoverLogin(K, { idToken: k1.idToken, envelopeId });
    assert.equal(r1.r.status, 409, j(r1.r.body)); assert.equal(r1.r.body.reason, 'envelope_credential_mismatch');
    assert.equal(K.issues().length, 1, '발급을 보냈다'); assert.ok(await reqKeyOf(K), '요청 키가 남아야 한다');
    const ok = await recoverLogin(K, { idToken: k1.idToken, envelopeId });
    assert.equal(ok.r.status, 200, j(ok.r.body)); assert.equal(ok.v.status, 200, j(ok.v.body)); assert.equal(ok.PPID, own.PPID);
  });
  // ---- 2026-12-03 스펙 zkwrapper-session-key-vault(안 1a — 금고 키는 패스키에서, 저장소에는 암호문만 · §9 — 사본 열쇠는 salt 에서 오지 않는다) ----
  const revalidate = (b, ch) => b.core.revalidate({ r_s: ch.r_s, arid: info.arid, origin: info.origin });
  let V = null, vFirst = null;
  await t('금고: 로그인 뒤 저장소에 푸는 키가 없다(unlock·secrets·meta 없음) — 세션 키·blind_u 는 레코드별 암호문이고 그 패스키의 키로만 열린다', async () => {
    V = browser(undefined, 'Y2lkLVZB'); await V.core.passkeyConnect({ credentialId: V.cid, s_u: V.salt });
    vFirst = await wlogin(V, 'g-vault'); assert.equal(vFirst.r.status, 200, j(vFirst.r.body)); assert.equal(vFirst.v.status, 200, j(vFirst.v.body));
    for (const k of ['unlock', 'secrets', 'meta']) assert.equal(await V.kv.get(k), undefined, `${k} 레코드가 있다`);
    const rs = BigInt(vFirst.ch.r_s).toString(), pv = createPrfVault(V.kv), k2 = await V.keys2();
    assert.ok((await V.kv.get(`sk:${rs}`))?.ct instanceof Uint8Array); assert.ok((await V.kv.get('blind'))?.ct instanceof Uint8Array);
    const priv = await pv.sessionKey(k2.vaultKey, rs);
    assert.match(priv, /^0x[0-9a-f]{64}$/); assert.ok(!(await V.dump()).includes(priv.slice(2)), '세션 개인키가 평문으로 남았다');
    assert.match(await pv.blind(k2.vaultKey), /^[0-9]+$/);
    const other = await keysFromPrf2(rnd32());
    assert.equal(await pv.sessionKey(other.vaultKey, rs), null); assert.equal(await pv.blind(other.vaultKey), null);
  });
  await t('사본 열쇠: 발급에 실린 보관 사본은 salt 만으로 열리지 않는다 — 그 패스키의 둘째 PRF 출력에서 온 열쇠로만 열린다', async () => {
    const body = V.issues().at(-1).body, k2 = await V.keys2();
    assert.equal(typeof body.vault, 'string');
    assert.equal(await openVault({ s_u: BigInt(V.salt), auid: body.auid, ct: body.vault }), null, 'salt 만으로 사본이 열렸다');
    const d = await openVault({ key: k2.copyKey, auid: body.auid, ct: body.vault });
    assert.equal(d?.uid, uidOf(stub.provider, 'g-vault').toString()); assert.match(d.blind_u, /^[0-9]+$/);
  });
  await t('세션 키는 패스키를 확인한 동작만 쓴다: 재검증 = derive 1회 → 200. 같은 서비스에 다시 로그인하면 옛 세션의 암호문 레코드가 사라지고, 상태 읽기는 패스키를 묻지 않는다', async () => {
    let c = V.calls;
    const rv = await revalidate(V, vFirst.ch); assert.equal(rv.status, 200, j(rv.body)); assert.equal(V.calls - c, 1);
    const again = await wlogin(V, 'g-vault'); assert.equal(again.r.status, 200, j(again.r.body));
    assert.equal(await V.kv.get(`sk:${BigInt(vFirst.ch.r_s)}`), undefined, '같은 서비스의 옛 세션 키 암호문이 남았다');
    assert.notEqual(await V.kv.get(`sk:${BigInt(again.ch.r_s)}`), undefined);
    c = V.calls;
    const st = await V.core.status(); assert.equal(st.status, 200); assert.equal(V.calls - c, 0, '상태 읽기가 패스키를 물었다');
    vFirst = again;
  });
  // 2026-12-20(요구 반영 점검 3차 판정 S6 — 로그아웃 버튼 전에는 로그인 그대로): 지우지 않고 사유로 답한다(그전에는 404 no_session 으로 세션·레코드를 지웠다). 다시 로그인하면 새 세션이 그 자리를 바꾼다
  await t('다른 패스키의 암호문(옮겨 온 레코드·손상)은 열 수 없는 세션이다: 재검증 409 session_key_unreadable, 세션과 레코드는 남는다 — 같은 서비스에 다시 로그인하면 새 세션이 바꾼다', async () => {
    const rs = BigInt(vFirst.ch.r_s).toString(), other = await keysFromPrf2(rnd32());
    await createPrfVault(V.kv).putSessionKey(other.vaultKey, rs, '0x' + '11'.repeat(32));
    const rv = await revalidate(V, vFirst.ch); assert.equal(rv.status, 409, j(rv.body)); assert.equal(rv.body.reason, 'session_key_unreadable');
    assert.ok((await V.kv.get('sessions'))[rs], '열리지 않는 세션을 지웠다'); assert.notEqual(await V.kv.get(`sk:${rs}`), undefined, '그 레코드를 지웠다');
    vFirst = await wlogin(V, 'g-vault'); assert.equal(vFirst.r.status, 200, j(vFirst.r.body)); assert.equal(vFirst.v.status, 200, j(vFirst.v.body));
    assert.equal((await V.kv.get('sessions'))[rs], undefined, '새 로그인이 옛 세션을 바꾸지 않았다'); assert.equal(await V.kv.get(`sk:${rs}`), undefined);
  });
  await t('옛 자동 금고 옮기기: 저장소에 옛 키(unlock)와 덩어리(secrets)가 있으면 다음 패스키 확인이 레코드별 암호문으로 옮기고 옛 것을 지운다 — 세션이 그대로 산다', async () => {
    const rs = BigInt(vFirst.ch.r_s).toString(), pv = createPrfVault(V.kv), k2 = await V.keys2();
    const priv = await pv.sessionKey(k2.vaultKey, rs), blind = await pv.blind(k2.vaultKey);
    await pv.clearSessionKeys(); await pv.delBlind();
    const old = createVault(V.kv); await old.setup(null); await old.writeSecrets({ s_u: null, seed: null, blind_u: blind, sessionKeys: { [rs]: priv } });
    assert.ok((await V.kv.get('unlock'))?.key, '시험 전제: 옛 금고의 키가 저장소에 있다');
    const rv = await revalidate(V, vFirst.ch); assert.equal(rv.status, 200, j(rv.body));
    for (const k of ['unlock', 'secrets', 'meta']) assert.equal(await V.kv.get(k), undefined, `${k} 가 남았다`);
    assert.equal(await pv.sessionKey(k2.vaultKey, rs), priv); assert.equal(await pv.blind(k2.vaultKey), blind);
  });
  await t('둘째 PRF 값을 주지 않는 인증기: 409 passkey_vault_unsupported — 발급을 보내지 않고, 첫 값에서 유도한 키로 잠그지도 않는다', async () => {
    const N = browser(undefined, 'Y2lkLU5P'); await N.core.passkeyConnect({ credentialId: N.cid, s_u: N.salt });
    N.noPrf2 = true;
    const r = await wlogin(N, 'g-noprf2'); assert.equal(r.r.status, 409, j(r.r.body)); assert.equal(r.r.body.reason, 'passkey_vault_unsupported');
    assert.equal(N.issues().length, 0); assert.equal(await N.kv.get('blind'), undefined);
    N.noPrf2 = false;
    const ok = await wlogin(N, 'g-noprf2'); assert.equal(ok.r.status, 200, j(ok.r.body));
  });
  await t('같은 패스키의 새 브라우저: 속성과 자격증명이 사본에서 돌아온다(교체 없음) — salt 가 같아도 다른 패스키(다른 둘째 출력)의 기기는 사본을 열지 못해 로그인하지 않는다', async () => {
    assert.equal((await V.core.wrapperAttrRecord({ profile: { birthYear: '1988', country: 'KR' } })).status, 200);
    const up = await wlogin(V, 'g-vault'); assert.equal(up.r.status, 200, j(up.r.body));
    const V2 = browser(V.salt, V.cid); await V2.core.passkeyConnect({ credentialId: V2.cid, s_u: V2.salt });
    const n = await wlogin(V2, 'g-vault'); assert.equal(n.r.status, 200, j(n.r.body)); assert.equal(n.PPID, up.PPID);
    assert.equal((await V2.kv.get('registration')).profile.birthYear, '1988', '속성이 돌아오지 않았다');
    assert.equal((await V2.kv.get('registration')).userCred.Cf_u, (await V.kv.get('registration')).userCred.Cf_u, '새 C_u 를 받았다(교체) — 사본의 자격증명을 쓰지 않았다');
    // salt 와 Google 계정을 함께 쥐었어도 그 패스키가 아니면(2026-12-04 스펙 §11): 연결 열쇠가 달라 서버가 사본을 내주지 않고, 발급도 link_salt_proof 로 막는다 — 원래 기기의 C_u·세션은 그대로다
    const cfBefore = (await V.kv.get('registration')).userCred.Cf_u;
    const X = browser(V.salt, V.cid, Date.now, { prf: rnd32() }); await X.core.passkeyConnect({ credentialId: X.cid, s_u: X.salt });
    const bad = await wlogin(X, 'g-vault'); assert.equal(bad.r.status, 409, j(bad.r.body)); assert.equal(bad.r.body.reason, 'link_salt_proof');
    assert.equal(X.recv.filter((x) => x.url.endsWith('/cia/wrapper/vault')).at(-1)?.body?.reason, 'vault_refused', '다른 열쇠에 사본을 내줬다');
    const still = await wlogin(V, 'g-vault'); assert.equal(still.r.status, 200, j(still.r.body)); assert.equal((await V.kv.get('registration')).userCred.Cf_u, cfBefore, '막힌 발급이 원래 기기의 C_u 를 바꿨다');
  });
  await t('연결 열쇠는 salt 에서 나오지 않는다(스펙 §11): 발급에 실린 주소는 패스키 재료의 것 — salt 만으로 만든 옛 열쇠로는 사본을 받지도, 임시 사본을 덮거나 지우지도 못한다', async () => {
    const aud = (await cia.get('/cia/public_keys')).body.wrapperAud, auid = (await auidOf({ s_u: BigInt(V.salt) })).toString();
    const mine = await linkWalletFromMat((await V.keys2()).copyMat);
    assert.equal(V.issues().at(-1).body.link_key, mine.address, '발급 본문의 연결 열쇠 주소');
    const v1 = new ethers.Wallet(ethers.sha256(ethers.toUtf8Bytes('zkwrapper-link-key-v1|' + BigInt(V.salt).toString())));
    assert.notEqual(v1.address, mine.address);
    const call = async (signer, op, extra = {}) => { const ts = String(Date.now()).padStart(13, '0'); return cia.post('/cia/wrapper/vault', { op, auid, ts, ...extra, link_sig: await signer.signMessage(linkProofMessage({ op: `vault-${op}`, auid, ts }, aud)) }); };
    for (const op of ['get', 'clear']) { const r = await call(v1, op); assert.equal(r.status, 409, j(r.body)); assert.equal(r.body.reason, 'vault_refused', `salt 의 옛 열쇠로 ${op} 가 됐다`); }
    const ok = await call(mine, 'get'); assert.equal(ok.status, 200, j(ok.body)); assert.equal(typeof ok.body.ct, 'string');
    assert.equal(await signLinkProof(mine, { op: 'vault-get', auid, ts: '1700000000000' }, aud), await mine.signMessage(linkProofMessage({ op: 'vault-get', auid, ts: '1700000000000' }, aud)));
  });
  let vOwn = null, CODE_V = null;
  await t('복구(봉투에 사본 열쇠의 재료): 다른 패스키의 기기가 복구 코드로 돌아오면 속성이 그대로다 — 백업 패스키·복구에서 묻는 패스키에는 둘째 PRF 값을 요구하지 않는다', async () => {
    CODE_V = newRecoveryCode();
    const credBak = mkCred('Y2lkLVZCSw');
    vOwn = await owner('g-vrec', { cid: 'Y2lkLVZS', backups: [{ kind: 'code', code: CODE_V }, { kind: 'passkey', cred: credBak }] });
    assert.equal((await vOwn.b.core.wrapperAttrRecord({ profile: { birthYear: '1977', country: 'KR' } })).status, 200);
    const up = await wlogin(vOwn.b, 'g-vrec'); assert.equal(up.r.status, 200, j(up.r.body)); vOwn.PPID = up.PPID;
    const R1 = browser(undefined, 'Y2lkLVIx'); await R1.core.passkeyConnect({ credentialId: R1.cid, s_u: R1.salt });
    const p1 = await wlogin(R1, 'g-vrec'); assert.equal(p1.r.status, 409, j(p1.r.body)); assert.equal(p1.r.body.reason, 'auid_pinned');
    const rc = await recoverLogin(R1, { idToken: p1.idToken, envelopeId: p1.r.body.recover.envelopes.find((e) => e.kind === 'code').id, code: CODE_V });
    assert.equal(rc.r.status, 200, j(rc.r.body)); assert.equal(rc.PPID, vOwn.PPID);
    assert.equal((await R1.kv.get('registration')).profile.birthYear, '1977', '복구한 기기에 속성이 돌아오지 않았다');
    assert.equal((await R1.kv.get('registration')).userCred.Cf_u, (await vOwn.b.kv.get('registration')).userCred.Cf_u, '복구가 새 C_u 를 받았다 — 원래 기기의 세션이 끝난다');
    assert.ok(!(await R1.dump()).includes(vOwn.b.salt), '복구한 기기의 저장소에 salt 가 평문으로 있다');
    const nx = await wlogin(R1, 'g-vrec'); assert.equal(nx.r.status, 200, j(nx.r.body)); assert.equal(nx.PPID, vOwn.PPID);
    // 백업 패스키로 복구: 그 패스키에는 봉투 열쇠(첫 출력)만 묻는다 — 대역은 vault 를 요청하지 않으면 둘째 출력을 주지 않는다
    const R3 = browser(undefined, 'Y2lkLVIz', Date.now, { extra: [credBak] }); await R3.core.passkeyConnect({ credentialId: R3.cid, s_u: R3.salt });
    const p4 = await wlogin(R3, 'g-vrec'); assert.equal(p4.r.status, 409, j(p4.r.body));
    const at = R3.vaultAsked.length;
    const r3 = await recoverLogin(R3, { idToken: p4.idToken, envelopeId: p4.r.body.recover.envelopes.find((e) => e.credentialId === credBak.cid).id });
    assert.equal(r3.r.status, 200, j(r3.r.body)); assert.equal(r3.PPID, vOwn.PPID); assert.deepEqual(R3.vaultAsked.slice(at), [false], '백업 패스키에 둘째 PRF 값을 요구했다');
    assert.equal((await R3.kv.get('registration')).profile.birthYear, '1977');
    // 원래 기기는 그대로다: 같은 C_u, 로그인된다
    const back = await wlogin(vOwn.b, 'g-vrec'); assert.equal(back.r.status, 200, j(back.r.body)); assert.equal(back.PPID, vOwn.PPID);
  });
  await t('옛 봉투(salt 만)로는 복구하지 않는다: 409 envelope_outdated — 발급을 보내지 않고 서버의 사본을 덮지 않아, 원래 패스키의 기기와 새 브라우저가 그대로 로그인된다', async () => {
    // 409 응답의 코드 봉투를 salt 만 든 암호문으로 바꿔 넣는다(같은 코드·같은 AAD) — 이 변경 전에 만든 백업의 모양이다
    const R2 = browser(undefined, 'Y2lkLVIy'); await R2.core.passkeyConnect({ credentialId: R2.cid, s_u: R2.salt });
    const uid = uidOf(stub.provider, 'g-vrec').toString();
    const p2 = await wlogin(R2, 'g-vrec'); assert.equal(p2.r.status, 409, j(p2.r.body));
    const offer = pinnedBody(R2), codeEnv = offer.envelopes.find((e) => e.kind === 'code');
    const oldCt = await sealSalt({ key: await envKeyFromCode(CODE_V), s_u: vOwn.b.salt, uid, id: codeEnv.id, kind: codeEnv.kind, credentialId: codeEnv.credentialId });
    R2.rewrite = (u, body) => (u.endsWith('/cia/issue') && body.reason === 'auid_pinned' ? { ...body, envelopes: body.envelopes.map((e) => (e.id === codeEnv.id ? { ...e, ct: oldCt } : e)) } : null);
    const p3 = await wlogin(R2, 'g-vrec'); assert.equal(p3.r.status, 409, j(p3.r.body)); R2.rewrite = null;
    const n = R2.issues().length;
    const r2 = await recoverLogin(R2, { idToken: p3.idToken, envelopeId: codeEnv.id, code: CODE_V });
    assert.equal(r2.r.status, 409, j(r2.r.body)); assert.equal(r2.r.body.reason, 'envelope_outdated');
    assert.equal(R2.issues().length, n, '발급을 보냈다'); assert.equal(await R2.kv.get('registration'), undefined); assert.notEqual((await R2.kv.get('passkey'))?.via, 'envelope');
    const back = await wlogin(vOwn.b, 'g-vrec'); assert.equal(back.r.status, 200, j(back.r.body)); assert.equal(back.PPID, vOwn.PPID);
    const fresh = browser(vOwn.b.salt, vOwn.b.cid); await fresh.core.passkeyConnect({ credentialId: fresh.cid, s_u: fresh.salt });
    const f = await wlogin(fresh, 'g-vrec'); assert.equal(f.r.status, 200, j(f.r.body)); assert.equal((await fresh.kv.get('registration')).profile.birthYear, '1977', '원래 패스키의 새 브라우저가 사본을 읽지 못했다');
  });
  await t('이 변경 전에 복구한 기기(로컬 봉투에 salt 만): 패스키를 확인해도 재료를 지어내지 않는다 — 409 envelope_outdated, 발급 없음', async () => {
    const R4 = browser(undefined, 'Y2lkLVI0'); await R4.core.passkeyConnect({ credentialId: R4.cid, s_u: R4.salt });
    const uid = uidOf(stub.provider, 'g-vrec').toString(), id = 'ab'.repeat(16);
    const pk = await R4.kv.get('passkey');
    const ct = await sealSalt({ key: await envKeyFromPrf(prfFor(R4.cid, R4.salt)), s_u: vOwn.b.salt, uid, id, kind: 'device', credentialId: R4.cid });
    await R4.kv.set('passkey', { ...pk, via: 'envelope', envelope: { id, kind: 'device', ct, uid } });
    const r = await wlogin(R4, 'g-vrec'); assert.equal(r.r.status, 409, j(r.r.body)); assert.equal(r.r.body.reason, 'envelope_outdated'); assert.equal(R4.issues().length, 0);
    assert.equal((await R4.kv.get('passkey')).envelope.ct, ct, '로컬 봉투를 바꿨다');
  });
  await t('옛 보관 사본(v1 — salt 에서 유도한 키): 새 브라우저가 읽어 속성을 되찾고, 그 로그인의 발급이 사본 열쇠(v2)로 덮는다 — 덮은 뒤에는 salt 만으로 열리지 않는다', async () => {
    const O = browser(undefined, 'Y2lkLU9M'); await O.core.passkeyConnect({ credentialId: O.cid, s_u: O.salt });
    assert.equal((await wlogin(O, 'g-oldcopy')).r.status, 200);   // 계정이 생긴 뒤에야 저장한 속성이 서버에 올라간다
    assert.equal((await O.core.wrapperAttrRecord({ profile: { birthYear: '1966', country: 'KR' } })).status, 200);
    const f = await wlogin(O, 'g-oldcopy'); assert.equal(f.r.status, 200, j(f.r.body)); assert.equal((await O.kv.get('registration')).profile.birthYear, '1966');
    const body = O.issues().at(-1).body, data = await openVault({ key: (await O.keys2()).copyKey, auid: body.auid, ct: body.vault });
    // 서버가 돌려주는 사본을 같은 내용의 v1 암호문으로 바꿔 넣는다(이 변경 전에 쓰인 사본의 모양)
    const enc = (x) => new TextEncoder().encode(x), D = 'zkwrapper-vault-v1|';
    const k1 = await crypto.subtle.importKey('raw', await crypto.subtle.digest('SHA-256', enc(D + BigInt(O.salt).toString())), 'AES-GCM', false, ['encrypt']);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const v1 = Buffer.concat([iv, new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc(D + body.auid) }, k1, enc(JSON.stringify(data))))]).toString('base64url');
    const O2 = browser(O.salt, O.cid); await O2.core.passkeyConnect({ credentialId: O2.cid, s_u: O2.salt });
    O2.rewrite = (u, b2) => (u.endsWith('/cia/wrapper/vault') && typeof b2.ct === 'string' ? { ...b2, ct: v1, draft: null } : null);
    const n = await wlogin(O2, 'g-oldcopy'); assert.equal(n.r.status, 200, j(n.r.body)); assert.equal(n.PPID, f.PPID);
    assert.equal((await O2.kv.get('registration')).profile.birthYear, '1966', '옛 사본에서 속성을 되찾지 못했다');
    const sent = O2.issues().at(-1).body;
    assert.equal(await openVault({ s_u: BigInt(O.salt), auid: sent.auid, ct: sent.vault }), null, '새로 쓴 사본이 salt 만으로 열린다(v1 로 썼다)');
    assert.equal((await openVault({ key: (await O2.keys2()).copyKey, auid: sent.auid, ct: sent.vault }))?.profile?.birthYear, '1966');
  });
  await t('임시 사본은 사본 열쇠로 잠근 것만 받는다: salt 만으로 만든 임시 사본(v1)을 서버가 내밀어도 로그인이 그 속성을 쓰지 않는다', async () => {
    const T1 = browser(undefined, 'Y2lkLVRE'); await T1.core.passkeyConnect({ credentialId: T1.cid, s_u: T1.salt });
    assert.equal((await wlogin(T1, 'g-draft')).r.status, 200);
    assert.equal((await T1.core.wrapperAttrRecord({ profile: { birthYear: '1955', country: 'KR' } })).status, 200);
    const f = await wlogin(T1, 'g-draft'); assert.equal(f.r.status, 200, j(f.r.body)); assert.equal((await T1.kv.get('registration')).profile.birthYear, '1955');
    const auid = T1.issues().at(-1).body.auid;
    const enc = (x) => new TextEncoder().encode(x), D = 'zkwrapper-vault-draft-v1|';
    const k1 = await crypto.subtle.importKey('raw', await crypto.subtle.digest('SHA-256', enc(D + BigInt(T1.salt).toString())), 'AES-GCM', false, ['encrypt']);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const forged = { v: 1, profile: { birthYear: '2010', country: 'KR' }, attrs: ['2010', ...(await T1.kv.get('registration')).attrs.slice(1).map(String)], t: Date.now() };
    const ct = Buffer.concat([iv, new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc(D + auid) }, k1, enc(JSON.stringify(forged))))]).toString('base64url');
    T1.rewrite = (u, b2) => (u.endsWith('/cia/wrapper/vault') && typeof b2.ct === 'string' ? { ...b2, draft: { ct, at: new Date(Date.now() + 60_000).toISOString() } } : null);
    const n = await wlogin(T1, 'g-draft'); assert.equal(n.r.status, 200, j(n.r.body));
    assert.equal((await T1.kv.get('registration')).profile.birthYear, '1955', '꾸민 임시 사본의 속성을 받아들였다');
  });
  // ---- 2026-12-07 스펙 no-rcl §8 — 세션 끝내기는 세션 키 서명으로 서비스에(계정의 sessionBound), 증명은 등록부 root 가 바뀔 때만 새로 ----
  const chainId = (await provider.getNetwork()).chainId;
  const outsider = await provider.getSigner(7);   // 테스트가 직접 내는 거래(계정 배포·endSession·execute)의 가스를 낸다 — 서비스의 중계 계정(0)과 겹치지 않게
  const boundOf = async (account, pk_i) => ((await provider.getCode(account)) === '0x' ? 0n : await walletAt(account, provider).sessionBound(BigInt(pk_i)));
  const sessionOf = async (b, ch) => (await b.kv.get('sessions'))[BigInt(ch.r_s).toString()];
  const alive = async (ch) => (await rp.post('/api/mode3/sessions/check', { r_s: [String(ch.r_s)] }, { Origin: wallet.origin })).body.alive?.[String(ch.r_s)];
  const E = browser(undefined, 'Y2lkLUVO', Date.now, { chainProxy: true }); await E.core.passkeyConnect({ credentialId: E.cid, s_u: E.salt });
  // 계정의 sessionBound 읽기(eth_call) — 이것만 끊어 세션 확인 자리를 본다(동기화·nonce 읽기는 그대로 간다)
  const SB_SEL = walletInterface.getFunction('sessionBound').selector;
  const sessionBoundCall = (p, a) => p === 'call' && String(a[0]?.data ?? '').startsWith(SB_SEL);
  let firstEnd = null, predCase = null;
  // 2026-12-10(스펙 §15.2): 끝내기가 성공해도 세션·세션 키·증명 캐시를 지우지 않는다 — 세션 레코드에 ended 만 적는다. 그 세션의 거래가 체인에서 거절된 것을 본 뒤에 지운다.
  /** 거래 준비 → 서비스의 중계 → recordTx(영수증이 올 때까지). { tx, relay, rec } */
  const relayTx = async (b, rs, body = {}) => {
    const tx = await b.core.prepareTx({ r_s: rs, to: ethers.Wallet.createRandom().address, value: '0', ...body });
    assert.equal(tx.status, 200, j(tx.body));
    const relay = await rp.post('/api/mode3/relay', { to: tx.body.walletAddr, data: tx.body.calldata }, { Origin: wallet.origin });
    assert.equal(relay.status, 200, j(relay.body));
    let rec = { status: 202 };
    for (let i = 0; i < 30 && rec.status === 202; i++) { rec = await b.core.recordTx({ r_s: rs, txHash: relay.body.txHash }); if (rec.status === 202) await sleep(300); }
    return { tx, relay, rec };
  };
  const txOf = async (b, h) => ((await b.kv.get('txs')) ?? []).find((x) => x.txHash === h);
  let endedCase = null;
  await t('세션 끝내기(endSession): 패스키 한 번 → 서비스가 그 세션 키의 서명으로 endSession 을 보낸다 — 200, 세션·세션 키 암호문·증명 캐시가 남고 ended.atNonce 가 계정의 sessionBound − 1, zkIdP 로는 아무것도 가지 않는다; 다시 부르면 끝내기 거래가 SessionAlreadyEnded 로 거절된다(409 session_end_rejected)', async () => {
    const a = await wlogin(E, 'g-end'); assert.equal(a.r.status, 200, j(a.r.body)); assert.equal(a.v.status, 200, j(a.v.body));
    const rs = BigInt(a.ch.r_s).toString(), s = await sessionOf(E, a.ch);
    assert.ok(s.proofCaches?.['0'], '시험 전제: 로그인한 세션에 증명 캐시가 있다'); assert.ok(s.account);
    const c = E.calls, toCia = E.sent.length, steps = [];
    const r = await E.core.endSession({ r_s: rs, onStep: (k) => steps.push(k) });
    assert.equal(r.status, 200, j(r.body)); assert.equal(E.calls - c, 1, '세션 키를 꺼내는 패스키는 한 번');
    assert.deepEqual(steps, ['passkey', 'chain'], '화면의 진행 줄: 패스키 → 체인');
    assert.equal(r.body.ended, true); assert.equal(r.body.already, false); assert.equal(r.body.rpNotified, true); assert.match(r.body.txHash, /^0x[0-9a-f]{64}$/); assert.match(r.body.atNonce, /^[0-9]+$/);
    assert.equal((await provider.getTransactionReceipt(r.body.txHash))?.status, 1, '돌려준 거래 해시가 체인에 없다');
    firstEnd = { txHash: r.body.txHash, pk_i: s.pk_i, account: s.account };
    assert.equal(E.sent.length, toCia, 'zkIdP 로 요청이 갔다');
    assert.deepEqual(Object.keys(E.ends.at(-1)).sort(), ['PPID', 'c', 'pk_i', 'sig']); assert.equal(E.ends.at(-1).pk_i, s.pk_i); assert.equal(E.ends.at(-1).PPID, s.PPID);
    // 2026-12-23(스펙 attacks-counter-multinode §3.2): c 를 주지 않으면 계정의 지금 nonce(미배포면 0) — 그 값으로 서명해 보냈고 계정에 그대로 적혔다
    const nonceNow = (await provider.getCode(s.account)) === '0x' ? 0n : await walletAt(s.account, provider).nonce();
    assert.equal(E.ends.at(-1).c, nonceNow.toString(), '끝내기의 c 기본값이 계정의 지금 nonce 가 아니다');
    const bound = await boundOf(s.account, s.pk_i);
    assert.equal(bound, BigInt(r.body.atNonce) + 1n); assert.equal(r.body.atNonce, E.ends.at(-1).c);
    const after = await sessionOf(E, a.ch);
    assert.ok(after, '끝내기가 세션을 지웠다'); assert.notEqual(await E.kv.get(`sk:${rs}`), undefined, '끝내기가 세션 키 암호문을 지웠다');
    assert.deepEqual(after.proofCaches, s.proofCaches, '끝내기가 증명 캐시를 바꿨다');
    assert.equal(after.ended?.atNonce, (bound - 1n).toString(), `ended.atNonce 가 체인의 값과 다르다: ${j(after.ended)}`);
    assert.equal(after.ended.txHash, r.body.txHash); assert.ok(!Number.isNaN(Date.parse(after.ended.at)), j(after.ended));
    const st = (await E.core.status()).body.sessions[rs];
    assert.ok(st, 'status 의 세션 목록에서 빠졌다'); assert.deepEqual(st.ended, after.ended);
    assert.equal(await alive(a.ch), true, '서비스가 끝낸 세션을 잊었다(화면이 먼저 알리게 된다)');
    // 다시 부르면(2026-12-20 9부 M6 — 그전에는 서비스·패스키 없이 already: true): 미리 자르지 않는다 — 패스키 한 번 → 서비스가 끝내기를 거래로 보내 계정이 SessionAlreadyEnded 로 거절한다.
    // 409 session_end_rejected 에 체인에서 확인한 그 거래의 해시와 끝난 nonce. 이 브라우저의 ended 기록은 그대로(처음 끝낸 거래)
    const c2 = E.calls, n2 = E.ends.length;
    const again = await E.core.endSession({ r_s: rs });
    assert.equal(again.status, 409, j(again.body)); assert.equal(again.body.reason, 'session_end_rejected'); assert.equal(again.body.rejected, 'SessionAlreadyEnded');
    assert.match(again.body.txHash, /^0x[0-9a-f]{64}$/); assert.notEqual(again.body.txHash, after.ended.txHash); assert.equal(again.body.atNonce, after.ended.atNonce);
    assert.equal((await provider.getTransactionReceipt(again.body.txHash))?.status, 0, '거절된 끝내기 거래가 체인에 없다');
    assert.equal(E.ends.length, n2 + 1, '이미 끝낸 세션의 끝내기를 서비스로 보내지 않았다'); assert.equal(E.calls - c2, 1, '세션 키를 꺼내는 패스키는 한 번');
    assert.deepEqual((await sessionOf(E, a.ch)).ended, after.ended, '거절된 끝내기가 ended 기록을 바꿨다');
    endedCase = { a, rs, s, rejectedEnd: again.body.txHash };
  });
  // 2026-12-18(사용자 지시 "멋대로 로그아웃하지 말고 로그아웃 버튼 누르기 전에는 항상 로그인 상태 유지"): 거절을 본 지갑이 세션을 지우지 않는다(그전에는 sessionRemoved true·세션 없음) —
  // 다시 보내면 중계가 새 거래로 보내고(2026-12-20 9부 M3) recordTx 가 같은 사유를 다시 가린다
  await t('끝낸 세션의 거래: 거래 준비가 미리 거절하지 않는다 → 중계가 보내고 계정이 SessionBounded 로 거절(영수증 status 0) → recordTx 가 rejected SessionBounded, 세션·세션 키·증명 캐시가 남는다(sessionRemoved 칸 없음); 보낸 거래 기록에 rejected; 다시 보내면 새 거래·같은 사유', async () => {
    assert.ok(endedCase, '시험 전제: 앞 사례의 끝낸 세션');
    const { a, rs, s } = endedCase;
    const n0 = await walletAt(s.account, provider).nonce();
    const { tx, relay, rec } = await relayTx(E, rs);
    assert.equal(relay.body.rejected, 'SessionBounded', j(relay.body));
    const rc = await provider.getTransactionReceipt(relay.body.txHash); assert.equal(rc.status, 0);
    assert.equal(await walletAt(s.account, provider).nonce(), n0, '거절된 거래가 계정 nonce 를 올렸다');
    assert.equal(rec.status, 200, j(rec.body));
    assert.equal(rec.body.status, 0); assert.equal(rec.body.ok, false); assert.equal(rec.body.rejected, 'SessionBounded');
    assert.equal(rec.body.atNonce, ((await boundOf(s.account, s.pk_i)) - 1n).toString()); assert.equal('sessionRemoved' in rec.body, false, j(rec.body));
    assert.equal(tx.body.nonce, n0.toString());
    assert.ok(await sessionOf(E, a.ch), '거절을 본 뒤 세션을 지웠다'); assert.notEqual(await E.kv.get(`sk:${rs}`), undefined, '거절을 본 뒤 세션 키 암호문을 지웠다');
    assert.ok((await E.core.status()).body.sessions[rs], '상태에 세션이 없다');
    const h = await txOf(E, relay.body.txHash); assert.ok(h, '보낸 거래 기록에 없다'); assert.equal(h.rejected, 'SessionBounded'); assert.equal(h.ok, false);
    // 다시 보내기(2026-12-20 9부 M3 — 그전에는 처음 해시로 repeat): 거래 준비가 다시 200 → 중계가 새 거래로 보내 계정이 다시 거절 → recordTx 가 같은 사유
    const again = await relayTx(E, rs);
    assert.equal('repeat' in again.relay.body, false, j(again.relay.body)); assert.notEqual(again.relay.body.txHash, relay.body.txHash, '다시 보낸 거절이 처음 거래를 돌려줬다'); assert.equal(again.relay.body.rejected, 'SessionBounded');
    assert.equal(again.rec.status, 200, j(again.rec.body)); assert.equal(again.rec.body.rejected, 'SessionBounded'); assert.equal(again.rec.body.atNonce, rec.body.atNonce);
    assert.ok(await sessionOf(E, a.ch), '다시 보낸 뒤 세션을 지웠다');
    assert.equal(((await E.kv.get('txs')) ?? []).filter((x) => x.txHash === relay.body.txHash).length, 1, '같은 거래가 보낸 거래 기록에 두 번 남았다');
    assert.equal((await txOf(E, again.relay.body.txHash))?.rejected, 'SessionBounded');
    endedCase.rejectedTx = relay.body.txHash;
  });
  // ---- 2026-12-23(스펙 attacks-counter-multinode §3.3): 거래와 끝내기를 함께 보내기 — c 는 세션 키가 서명한 값이라 순서에 달리지 않는다(c = n + 1), c = n 이면 끝내기가 먼저일 때만 막힌다 ----
  // 한 노드의 자동 채굴은 닿은 순서가 채굴 순서다 — 시험의 fetch 가 두 요청을 정한 순서로 차례로 보낸다(raceOrder). 사례마다 따로 쓰는 브라우저·계정이라(중계의 분당 한도는 계정별) 위 사례들의 세션을 건드리지 않는다
  const raceBrowser = async (i) => { const b = browser(undefined, `Y2lkLVJBQ0Ut${i}`, Date.now); await b.core.passkeyConnect({ credentialId: b.cid, s_u: b.salt }); return b; };
  const RACE_CASES = [['next', 'end-first', true], ['next', 'tx-first', true], ['now', 'end-first', false], ['now', 'tx-first', true]];
  for (const [i, [cMode, order, txPasses]] of RACE_CASES.entries()) {
    await t(`거래와 끝내기를 함께(c = ${cMode === 'next' ? 'n + 1' : 'n'}, ${order === 'end-first' ? '끝내기 먼저' : '거래 먼저'}): 패스키 한 번·두 요청 모두 race: true — 거래 ${txPasses ? '통과' : 'SessionBounded'}, 끝내기 c 가 계정에 적힘, first 가 실제 순서; 그 뒤 거래는 SessionBounded`, async () => {
      const F = await raceBrowser(i);
      const a = await wlogin(F, `g-race-${i}`); assert.equal(a.v.status, 200, j(a.v.body));
      const rs = BigInt(a.ch.r_s).toString(), s = await sessionOf(F, a.ch);
      const n0 = (await provider.getCode(s.account)) === '0x' ? 0n : await walletAt(s.account, provider).nonce();
      const calls0 = F.calls, ends0 = F.ends.length, steps = [];
      F.raceOrder = order;
      let r; try { r = await F.core.sendWithEnd({ r_s: rs, to: ethers.Wallet.createRandom().address, value: '0', cMode, onStep: (k) => steps.push(k) }); } finally { F.raceOrder = null; F.raceGate = null; }
      assert.equal(r.status, 200, j(r.body)); assert.equal(F.calls - calls0, 1, '패스키는 한 번'); assert.deepEqual(steps, ['passkey', 'chain']);
      const c = cMode === 'next' ? n0 + 1n : n0;
      assert.equal(r.body.n, n0.toString()); assert.equal(r.body.c, c.toString()); assert.equal(r.body.cMode, cMode);
      assert.equal(r.body.endedBefore, false, `살아 있던 세션의 endedBefore(고치기 F13): ${j(r.body)}`);
      assert.equal(F.ends.length, ends0 + 1); assert.equal(F.ends.at(-1).c, c.toString()); assert.equal(F.ends.at(-1).race, true);
      const { tx, end } = r.body;
      assert.equal(end.ok, true, j(end)); assert.equal(end.atNonce, c.toString()); assert.equal(end.lane, 'main'); assert.match(end.txHash, /^0x[0-9a-f]{64}$/);
      assert.equal(tx.lane, 'main'); assert.match(tx.txHash, /^0x[0-9a-f]{64}$/);
      assert.deepEqual([tx.sent, end.sent], ['yes', 'yes'], `둘 다 나간 판의 sent(G2): ${j(r.body)}`);
      for (const y of [tx, end]) { const rc = await provider.getTransactionReceipt(y.txHash); assert.equal(y.blockNumber, rc.blockNumber); assert.equal(y.txIndex, rc.index); }
      assert.equal(r.body.first, order === 'end-first' ? 'end' : 'tx', `먼저 채굴된 쪽: ${j(r.body)}`);
      if (txPasses) { assert.equal(tx.ok, true, j(tx)); assert.equal(tx.rejected, null); assert.equal(tx.status, 1); }
      else { assert.equal(tx.ok, false, j(tx)); assert.equal(tx.rejected, 'SessionBounded'); assert.equal(tx.status, 0); assert.equal(tx.atNonce, c.toString()); }
      assert.equal(await boundOf(s.account, s.pk_i), c + 1n);
      assert.equal(await walletAt(s.account, provider).nonce(), txPasses ? n0 + 1n : n0);
      assert.equal((await sessionOf(F, a.ch)).ended?.atNonce, c.toString(), '끝내기의 뒤처리(ended)가 endSession 과 다르다');
      assert.equal((await txOf(F, tx.txHash))?.rejected ?? null, txPasses ? null : 'SessionBounded', '보낸 거래 기록');
      const next = await relayTx(F, rs);
      assert.equal(next.rec.body.rejected, 'SessionBounded', `그 뒤 거래: ${j(next.rec.body)}`);
    });
  }
  await t('거래와 끝내기를 함께: 끝내기 쪽이 서비스에 닿지 못하면 그쪽만 rp_unreachable(ok false) — 거래 쪽은 그대로 통과, 세션은 끝나지 않았다; 형식이 틀린 주소·금액·c 고르기는 패스키 전에 사유', async () => {
    const F = await raceBrowser('x');
    const a = await wlogin(F, 'g-race-x'); assert.equal(a.v.status, 200, j(a.v.body));
    const rs = BigInt(a.ch.r_s).toString(), s = await sessionOf(F, a.ch);
    const calls0 = F.calls;
    for (const [body, reason] of [[{ to: 'nope' }, 'bad_address'], [{ value: '1.5' }, 'bad_amount'], [{ cMode: 'later' }, 'bad_c_mode']]) {
      const r = await F.core.sendWithEnd({ r_s: rs, to: ethers.Wallet.createRandom().address, value: '0', ...body }); assert.equal(r.status, 400, j(r.body)); assert.equal(r.body.reason, reason);
    }
    assert.equal(F.calls, calls0, '형식 오류에 패스키를 물었다');
    F.endMode = 'unreachable';
    const r = await F.core.sendWithEnd({ r_s: rs, to: ethers.Wallet.createRandom().address, value: '0' });
    assert.equal(r.status, 200, j(r.body));
    assert.equal(r.body.end.ok, false); assert.equal(r.body.end.reason, 'rp_unreachable'); assert.equal(r.body.end.txHash, null); assert.equal(r.body.first, null);
    assert.equal(r.body.end.sent, 'unknown', `닿지 못한 쪽은 나갔는지 모른다(G2): ${j(r.body.end)}`); assert.equal(r.body.tx.sent, 'yes', j(r.body.tx));
    assert.equal(r.body.tx.ok, true, j(r.body.tx));
    assert.equal(await boundOf(s.account, s.pk_i), 0n, '끝내기가 닿지 않았는데 세션이 끝났다');
    assert.equal((await sessionOf(F, a.ch)).ended, undefined);
  });
  // 2026-12-24 고치기 F3(검토 m1): 서비스가 거래를 보낸 뒤 영수증을 읽지 못하면 503 chain_unavailable 에 txHash 를 싣는다 — 지갑은 "거래가 나가지 않았다" 로 다루지 않고 그 거래를 체인에서 읽는다
  await t('고치기 F3: 거래와 끝내기를 함께 — 거래 쪽 답이 503 chain_unavailable + txHash 면 지갑이 그 해시를 체인에서 읽어 결과를 낸다(해시·낸 길이 남고 보낸 거래 기록에 있다)', async () => {
    const F = await raceBrowser('f3');
    const a = await wlogin(F, 'g-race-f3'); assert.equal(a.v.status, 200, j(a.v.body));
    const rs = BigInt(a.ch.r_s).toString();
    F.relayMode = 'down_after_send';
    const r = await F.core.sendWithEnd({ r_s: rs, to: ethers.Wallet.createRandom().address, value: '0' });
    assert.equal(r.status, 200, j(r.body));
    assert.equal(F.relayReal?.ok, true, `시험 전제: 중계가 거래를 냈다 — ${j(F.relayReal)}`);
    const { tx, end } = r.body;
    assert.equal(tx.txHash, F.relayReal.txHash, `해시를 버렸다: ${j(tx)}`);
    assert.equal(tx.lane, 'main', j(tx));
    assert.equal(tx.ok, true, j(tx)); assert.equal(tx.status, 1, j(tx)); assert.notEqual(tx.reason, 'chain_unavailable', j(tx)); assert.equal(tx.sent, 'yes', j(tx));
    assert.ok(await txOf(F, tx.txHash), '보낸 거래 기록에 없다');
    assert.equal(end.ok, true, j(end));
  });
  // 2026-12-24 고치기 F5(검토 m5): 이름을 다시 읽지 못한 거절의 판정이 계정의 식(bound != 0 && nonce + 1 >= bound)을 따른다 — c = n + 1 로 끝낸 뒤에도 nonce n 은 이 세션의 거래다
  await t('고치기 F5: c = n + 1 로 끝낸 뒤 nonce n 의 거래가 다른 까닭(BadSignature)으로 되돌려지고 이름을 다시 읽지 못하면 recordTx 는 unknown — SessionBounded(끝난 세션)라고 하지 않는다', async () => {
    const G = browser(undefined, 'Y2lkLUY1', Date.now, { chainProxy: true }); await G.core.passkeyConnect({ credentialId: G.cid, s_u: G.salt });
    const a = await wlogin(G, 'g-f5'); assert.equal(a.v.status, 200, j(a.v.body));
    const rs = BigInt(a.ch.r_s).toString(), s = await sessionOf(G, a.ch);
    const n = (await provider.getCode(s.account)) === '0x' ? 0n : await walletAt(s.account, provider).nonce();
    const e = await G.core.endSession({ r_s: rs, c: (n + 1n).toString() }); assert.equal(e.status, 200, j(e.body));
    assert.equal(await boundOf(s.account, s.pk_i), n + 2n, '시험 전제: c = n + 1 이 계정에 적혔다');
    const EXEC_SEL = walletInterface.getFunction('execute').selector;
    const p = await G.core.prepareTx({ r_s: rs, to: ethers.Wallet.createRandom().address, value: '0' }); assert.equal(p.status, 200, j(p.body));
    const d = walletInterface.decodeFunctionData('execute', p.body.calldata), sg = d[1];
    const bad = walletInterface.encodeFunctionData('execute', [d[0], sg.slice(0, 10) + (sg[10] === '1' ? '2' : '1') + sg.slice(11), d[2], d[3], d[4], d[5]]);   // 서명 한 글자 — 계정이 BadSignature 로 되돌린다
    const relay = await rp.post('/api/mode3/relay', { to: p.body.walletAddr, data: bad }, { Origin: wallet.origin }); assert.equal(relay.status, 200, j(relay.body));
    let rec = { status: 202 };
    try { G.chainFail = (q, x) => q === 'call' && x[0]?.blockTag != null && String(x[0]?.data ?? '').startsWith(EXEC_SEL);   // 그 블록에 다시 걸어 이름 읽기만 실패
      for (let i = 0; i < 30 && rec.status === 202; i++) { rec = await G.core.recordTx({ r_s: rs, txHash: relay.body.txHash }); if (rec.status === 202) await sleep(300); }
    } finally { G.chainFail = null; }
    assert.equal(relay.body.rejected, 'BadSignature', `시험 전제: 서비스가 읽은 이름 — ${j(relay.body)}`);
    assert.equal(walletInterface.decodeFunctionData('execute', (await provider.getTransaction(relay.body.txHash)).data)[0].nonce, n, '시험 전제: 그 거래의 nonce 는 n');
    assert.equal(rec.status, 200, j(rec.body)); assert.equal(rec.body.status, 0, j(rec.body));
    assert.equal(rec.body.rejected, 'unknown', `끝난 세션이 아닌 거래를 SessionBounded 로 판정했다: ${j(rec.body)}`);
    assert.equal('atNonce' in rec.body, false, j(rec.body));
  });
  // 2026-12-24 고치기 F8(검토 m9): 끝난 세션에서도 "거래와 끝내기를 함께 보내기" 는 체인에 보내 계정이 가린다 — 코어는 미리 자르지 않는다(화면도 이제 자르지 않는다)
  await t('고치기 F8: 끝난 세션(c = n + 1, nonce n 은 아직 안 실림)에서 sendWithEnd — 같은 c 의 끝내기는 SessionAlreadyEnded, 거래(nonce n)는 계정의 식대로 통과; 그다음 c = n 고르기도 같은 c 라 SessionAlreadyEnded, 거래(nonce n + 1)는 SessionBounded', async () => {
    const F = await raceBrowser('f8');
    const a = await wlogin(F, 'g-race-f8'); assert.equal(a.v.status, 200, j(a.v.body));
    const rs = BigInt(a.ch.r_s).toString(), s = await sessionOf(F, a.ch);
    const n = (await provider.getCode(s.account)) === '0x' ? 0n : await walletAt(s.account, provider).nonce();
    const e = await F.core.endSession({ r_s: rs, c: (n + 1n).toString() }); assert.equal(e.status, 200, j(e.body));
    assert.ok((await sessionOf(F, a.ch)).ended, '시험 전제: 끝난 세션');
    const r1 = await F.core.sendWithEnd({ r_s: rs, to: ethers.Wallet.createRandom().address, value: '0', cMode: 'next' });
    assert.equal(r1.status, 200, j(r1.body)); assert.equal(r1.body.n, n.toString()); assert.equal(r1.body.c, (n + 1n).toString());
    assert.equal(r1.body.endedBefore, (n + 1n).toString(), `누르기 전에 계정에 적혀 있던 c(고치기 F13): ${j(r1.body)}`);
    assert.equal(r1.body.end.ok, false, j(r1.body.end)); assert.equal(r1.body.end.rejected, 'SessionAlreadyEnded', j(r1.body.end)); assert.match(String(r1.body.end.txHash ?? ''), /^0x[0-9a-f]{64}$/, j(r1.body.end));
    assert.equal(r1.body.tx.ok, true, `nonce n(< c)의 거래는 계정이 받는다: ${j(r1.body.tx)}`); assert.equal(r1.body.tx.status, 1);
    assert.equal(await walletAt(s.account, provider).nonce(), n + 1n);
    const r2 = await F.core.sendWithEnd({ r_s: rs, to: ethers.Wallet.createRandom().address, value: '0', cMode: 'now' });
    assert.equal(r2.status, 200, j(r2.body)); assert.equal(r2.body.n, (n + 1n).toString()); assert.equal(r2.body.c, (n + 1n).toString());
    assert.equal(r2.body.end.rejected, 'SessionAlreadyEnded', j(r2.body.end));
    assert.equal(r2.body.tx.ok, false, j(r2.body.tx)); assert.equal(r2.body.tx.status, 0); assert.equal(r2.body.tx.rejected, 'SessionBounded', j(r2.body.tx));
    assert.equal(await boundOf(s.account, s.pk_i), n + 2n, '거절된 끝내기가 c 를 바꿨다');
  });
  // 2026-12-24 고치기 F13(재검토 I-1): 끝난 세션(c0 = n + 1, nonce n 은 안 실림)에서 c = n 으로 누르면 끝내기는 낮추기로 통과한다 — 거래(nonce n)는 거래가 먼저면 통과(n < c0),
  // 끝내기가 먼저면 SessionBounded. 답의 endedBefore 는 누르기 전에 계정에 적혀 있던 c(화면이 "그때는 세션이 끝나 있지 않았습니다" 를 말하지 않게)
  await t('고치기 F13: c0 = n + 1 로 끝낸 세션에서 sendWithEnd(c = n) — endedBefore = String(n + 1), 끝내기는 낮추기로 통과(적힌 c = n), 거래는 first 에 따라 통과(tx) 또는 SessionBounded(end)', async () => {
    const F = await raceBrowser('f13');
    const a = await wlogin(F, 'g-race-f13'); assert.equal(a.v.status, 200, j(a.v.body));
    const rs = BigInt(a.ch.r_s).toString(), s = await sessionOf(F, a.ch);
    const n = (await provider.getCode(s.account)) === '0x' ? 0n : await walletAt(s.account, provider).nonce();
    const e = await F.core.endSession({ r_s: rs, c: (n + 1n).toString() }); assert.equal(e.status, 200, j(e.body));
    assert.equal(await boundOf(s.account, s.pk_i), n + 2n, '시험 전제: c0 = n + 1');
    const r = await F.core.sendWithEnd({ r_s: rs, to: ethers.Wallet.createRandom().address, value: '0', cMode: 'now' });
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.n, n.toString()); assert.equal(r.body.c, n.toString());
    assert.equal(r.body.endedBefore, (n + 1n).toString(), j(r.body));
    assert.equal(r.body.end.ok, true, `낮추기: ${j(r.body.end)}`); assert.equal(r.body.end.atNonce, n.toString(), j(r.body.end));
    assert.equal(await boundOf(s.account, s.pk_i), n + 1n, '낮춘 c 가 적히지 않았다');
    assert.ok(r.body.first === 'tx' || r.body.first === 'end', j(r.body));
    if (r.body.first === 'tx') { assert.equal(r.body.tx.ok, true, j(r.body.tx)); assert.equal(r.body.tx.status, 1); assert.equal(await walletAt(s.account, provider).nonce(), n + 1n); }
    else { assert.equal(r.body.tx.ok, false, j(r.body.tx)); assert.equal(r.body.tx.rejected, 'SessionBounded', j(r.body.tx)); assert.equal(await walletAt(s.account, provider).nonce(), n); }
    console.log(`      F13 c = n 의 실제 순서: ${r.body.first === 'tx' ? '거래 먼저' : '끝내기 먼저'}`);
  });
  // 2026-12-24 셀프 피드백 고치기 G2·G3·G4: 한쪽이 거래 없이 끝난 판 — 코어가 그쪽에 sent 'no'(서비스가 내지 않았다고 답함)를 싣고, 낮춘 끝내기는 세션 기록의 c 를 고친다
  await t('G2·G3·G4: 거래 쪽이 거래 없이 거절되면(relay_gas) 거래 sent no·해시 없음, 끝내기는 c = n + 1 로 적힘(sent yes); 그 끝난 세션에서 c = n 으로 다시 — 경합 길이 내려간 거래는 sent no + laneDown n2, 낮춘 끝내기(c = n)가 세션 기록의 ended 를 고친다(같은 화면이 다른 c 를 말하지 않게)', async () => {
    const F = await raceBrowser('g2');
    const a = await wlogin(F, 'g-race-g2'); assert.equal(a.v.status, 200, j(a.v.body));
    const rs = BigInt(a.ch.r_s).toString(), s = await sessionOf(F, a.ch);
    const n = (await provider.getCode(s.account)) === '0x' ? 0n : await walletAt(s.account, provider).nonce();
    F.relayMode = 'gas';
    const r1 = await F.core.sendWithEnd({ r_s: rs, to: ethers.Wallet.createRandom().address, value: '0', cMode: 'next' });
    assert.equal(r1.status, 200, j(r1.body));
    assert.deepEqual([r1.body.tx.ok, r1.body.tx.sent, r1.body.tx.reason, r1.body.tx.detail, r1.body.tx.txHash], [false, 'no', 'relay_gas', 'gas 3768374 > cap 1200000', null], j(r1.body.tx));
    assert.equal(r1.body.end.ok, true, j(r1.body.end)); assert.equal(r1.body.end.sent, 'yes'); assert.equal(r1.body.end.atNonce, (n + 1n).toString()); assert.equal(r1.body.first, null);
    const e1 = (await sessionOf(F, a.ch)).ended; assert.equal(e1?.atNonce, (n + 1n).toString(), j(e1)); assert.equal(e1?.txHash, r1.body.end.txHash);
    F.relayMode = 'lane_down';
    const r2 = await F.core.sendWithEnd({ r_s: rs, to: ethers.Wallet.createRandom().address, value: '0', cMode: 'now' });
    assert.equal(r2.status, 200, j(r2.body));
    assert.deepEqual([r2.body.tx.sent, r2.body.tx.reason, r2.body.tx.laneDown, r2.body.tx.lane, r2.body.tx.txHash], ['no', 'race_lane_unavailable', 'n2', null, null], j(r2.body.tx));
    assert.equal(r2.body.end.ok, true, `낮추기: ${j(r2.body.end)}`); assert.equal(r2.body.end.atNonce, n.toString());
    assert.equal(await boundOf(s.account, s.pk_i), n + 1n, '시험 전제: 낮춘 c 가 계정에 적혔다');
    const e2 = (await sessionOf(F, a.ch)).ended;
    assert.equal(e2?.atNonce, n.toString(), `낮춘 끝내기가 세션 기록의 c 를 고치지 않았다(G4): ${j(e2)}`); assert.equal(e2?.txHash, r2.body.end.txHash, j(e2));
    assert.equal((await F.core.status()).body.sessions[rs]?.ended?.atNonce, n.toString(), '상태(세션 상자)의 c');
  });
  await t('G4: endSession 으로 낮춘 c(n + 2 → n + 1)는 세션 기록을 고치고, 같은 c 로 다시 끝내면(SessionAlreadyEnded) 처음 해시를 지킨다', async () => {
    const F = await raceBrowser('g4');
    const a = await wlogin(F, 'g-race-g4'); assert.equal(a.v.status, 200, j(a.v.body));
    const rs = BigInt(a.ch.r_s).toString(), s = await sessionOf(F, a.ch);
    const n = (await provider.getCode(s.account)) === '0x' ? 0n : await walletAt(s.account, provider).nonce();
    const e1 = await F.core.endSession({ r_s: rs, c: (n + 2n).toString() }); assert.equal(e1.status, 200, j(e1.body));
    assert.equal((await sessionOf(F, a.ch)).ended?.atNonce, (n + 2n).toString());
    const e2 = await F.core.endSession({ r_s: rs, c: (n + 1n).toString() }); assert.equal(e2.status, 200, j(e2.body)); assert.equal(e2.body.atNonce, (n + 1n).toString());
    { const e = (await sessionOf(F, a.ch)).ended; assert.equal(e?.atNonce, (n + 1n).toString(), `낮춘 c 가 기록에 없다: ${j(e)}`); assert.equal(e?.txHash, e2.body.txHash, j(e)); }
    const e3 = await F.core.endSession({ r_s: rs, c: (n + 1n).toString() }); assert.equal(e3.status, 409, j(e3.body)); assert.equal(e3.body.rejected, 'SessionAlreadyEnded', j(e3.body));
    { const e = (await sessionOf(F, a.ch)).ended; assert.equal(e?.atNonce, (n + 1n).toString(), j(e)); assert.equal(e?.txHash, e2.body.txHash, `같은 c 의 거절이 처음 해시를 덮었다: ${j(e)}`); }
  });
  // 2026-12-24 셀프 피드백 고치기 G14(fidelity 높음 3): /user?demo=1 의 "시연: 비밀 바꾸기" 카드의 두 버튼은 코어의 demoOverride(fake_proof·fake_sig)다 — 로그인이 아니라 거래에 쓰이면
  // 중계가 체인에 내고(로그인한 세션 — 미리 자르지 않는다) 계정이 증명 거절·서명 거절로 되돌린다. 버튼은 다음 한 번에만 쓰인다
  await t('G14: 가짜 증명·가짜 서명(demoOverride) 뒤 거래를 보내면 체인에서 InvalidProof·BadSignature(영수증 status 0, 중계 답과 recordTx 가 같은 이름) — 한 번 쓰면 지워지고 다음 거래는 정상', async () => {
    const F = await raceBrowser('g14');
    const a = await wlogin(F, 'g-race-g14'); assert.equal(a.v.status, 200, j(a.v.body));
    const rs = BigInt(a.ch.r_s).toString(), s = await sessionOf(F, a.ch);
    const first = await relayTx(F, rs); assert.equal(first.rec.body.ok, true, `시험 전제: 정상 거래 — ${j(first.rec.body)}`);
    for (const [scope, name] of [['fake_proof', 'InvalidProof'], ['fake_sig', 'BadSignature']]) {
      const d = await F.core.demoOverride({ scope }); assert.equal(d.status, 200, j(d.body));
      const n0 = await walletAt(s.account, provider).nonce();
      const { tx, relay, rec } = await relayTx(F, rs);
      assert.equal(tx.body.demo, `override:${scope}`, j(tx.body));
      assert.equal(relay.body.rejected, name, `중계의 답: ${j(relay.body)}`);
      assert.equal((await provider.getTransactionReceipt(relay.body.txHash))?.status, 0, `${scope}: 체인에서 거절된 거래가 아니다`);
      assert.equal(rec.status, 200, j(rec.body)); assert.equal(rec.body.rejected, name, `recordTx: ${j(rec.body)}`);
      assert.equal(await walletAt(s.account, provider).nonce(), n0, '거절된 거래가 nonce 를 올렸다');
      assert.equal(await F.kv.get('demo'), undefined, `${scope} 가 한 번 쓰이고도 남았다`);
    }
    const after = await relayTx(F, rs); assert.equal(after.rec.body.ok, true, `다음 거래: ${j(after.rec.body)}`);
  });
  // 2026-12-24 사용자 결정 D2("같은 순간에 내기 + 판 표"): sendWithEnd 한 판이 끝날 때마다 지갑이 그 판을 기록(raceLog — 가장 최근 20판, 저장소)에 더한다 — status() 가 싣고, "모두 지우기"(wipe)가 지운다
  await t('D2: 함께 보내기의 판 기록 — 한 판마다 한 줄(시각·서비스·n·c·고른 c·먼저 채굴된 것·만남·두 쪽의 결과·해시), status().raceLog 로 읽고 새 코어(새로 고침)에서도 남는다; 가장 최근 20판; wipe 가 지운다', async () => {
    const F = await raceBrowser('d2');
    const a = await wlogin(F, 'g-race-d2'); assert.equal(a.v.status, 200, j(a.v.body));
    const rs = BigInt(a.ch.r_s).toString(), s = await sessionOf(F, a.ch);
    const r1 = await F.core.sendWithEnd({ r_s: rs, to: ethers.Wallet.createRandom().address, value: '0', cMode: 'next' }); assert.equal(r1.status, 200, j(r1.body));
    F.relayMode = 'gas';
    const r2 = await F.core.sendWithEnd({ r_s: rs, to: ethers.Wallet.createRandom().address, value: '0', cMode: 'now' }); assert.equal(r2.status, 200, j(r2.body));
    const log = (await F.core.status()).body.raceLog;
    assert.ok(Array.isArray(log) && log.length === 2, j(log));
    const [x1, x2] = log;
    assert.deepEqual([x1.svc, x1.arid, x1.n, x1.c, x1.cMode, x1.first, x1.tx.outcome, x1.end.outcome, x1.tx.hash, x1.end.hash], [s.serviceName ?? new URL(s.origin).host, String(s.arid), r1.body.n, r1.body.c, 'next', r1.body.first, 'passed', 'recorded', r1.body.tx.txHash, r1.body.end.txHash], j(x1));
    assert.ok(x1.met === true || x1.met === false || x1.met === null, j(x1)); assert.ok(Math.abs(Date.parse(x1.at) - Date.now()) < 120_000, x1.at);
    assert.deepEqual([x2.cMode, x2.tx.outcome, x2.tx.hash, x2.first], ['now', 'unsent', null, null], j(x2));
    // 둘째 판은 첫 판이 끝낸 세션에서 냈다 — 기록이 그때 적혀 있던 c 를 싣는다(prior, 2026-12-24 셀프 피드백: 요약이 그 판을 따로 센다). 첫 판은 살아 있던 세션
    assert.deepEqual([x1.prior, x2.prior], [null, x1.end.c], j([x1, x2]));
    assert.deepEqual(await F.kv.get('raceLog'), log, '저장소의 기록과 다르다');
    // 가장 최근 20판만
    await F.kv.set('raceLog', Array.from({ length: 25 }, (_, i) => ({ ...x1, n: String(i) })));
    F.relayMode = 'gas';
    await F.core.sendWithEnd({ r_s: rs, to: ethers.Wallet.createRandom().address, value: '0', cMode: 'now' });
    const l2 = (await F.core.status()).body.raceLog; assert.equal(l2.length, 20, j(l2.length)); assert.equal(l2[0].n, '6'); assert.equal(l2.at(-1).cMode, 'now');
    await F.core.wipe(); assert.deepEqual((await F.core.status()).body.raceLog, [], '모두 지우기가 판 기록을 남겼다');
  });
  // ---- 2026-12-24 사용자 결정 D3("보낸 거래까지 세기"): c 를 주지 않은 끝내기의 c = max(체인의 지금 nonce, 이 세션 키로 보냈고 아직 결과를 모르는 거래의 가장 큰 nonce + 1) ----
  // hardhat 에서 "보냈지만 아직 안 실린" 상태: 자동 채굴을 잠깐 끄고 중계로 보낸 뒤(풀에 남는다) 지갑에 그 거래를 적고(noteSentTx — nonce 와 함께) 풀에서 그 거래를 뺀다(hardhat_dropTransaction).
  // 그 뒤 자동 채굴을 켠다 — 지갑에는 결과를 모르는 거래(nonce n)가 남고, 같은 calldata 를 다시 보내면 끝내기 뒤에 실린다
  await t('D3: 결과를 모르는 보낸 거래(nonce n)가 있으면 c 를 주지 않은 끝내기의 c = n + 1(답에 countedNonce) — 그 거래가 끝내기 뒤에 실려도 통과한다', async () => {
    const F = await raceBrowser('d3a');
    const a = await wlogin(F, 'g-race-d3a'); assert.equal(a.v.status, 200, j(a.v.body));
    const rs = BigInt(a.ch.r_s).toString(), s = await sessionOf(F, a.ch);
    const first = await relayTx(F, rs); assert.equal(first.rec.body.ok, true, `시험 전제(배포): ${j(first.rec.body)}`);
    const n = await walletAt(s.account, provider).nonce();
    const p = await F.core.prepareTx({ r_s: rs, to: ethers.Wallet.createRandom().address, value: '0' }); assert.equal(p.status, 200, j(p.body)); assert.equal(p.body.nonce, n.toString());
    let relay;
    await provider.send('evm_setAutomine', [false]);
    try {
      relay = await rp.post('/api/mode3/relay', { to: p.body.walletAddr, data: p.body.calldata }, { Origin: wallet.origin }); assert.equal(relay.status, 200, j(relay.body));
      assert.equal((await F.core.noteSentTx({ r_s: rs, txHash: relay.body.txHash, wallet: p.body.walletAddr, to: null, value: '0', nonce: p.body.nonce })).status, 200);
      await provider.send('hardhat_dropTransaction', [relay.body.txHash]);
    } finally { await provider.send('evm_setAutomine', [true]); }
    assert.equal(await provider.getTransactionReceipt(relay.body.txHash), null, '시험 전제: 그 거래가 실리지 않았다');
    const e = await F.core.endSession({ r_s: rs }); assert.equal(e.status, 200, j(e.body));
    assert.equal(e.body.atNonce, (n + 1n).toString(), `보낸 거래를 세지 않았다: ${j(e.body)}`); assert.equal(e.body.countedNonce, n.toString(), j(e.body));
    assert.equal(await boundOf(s.account, s.pk_i), n + 2n);
    // 같은 calldata(nonce n)를 다시 보낸다 — 끝내기 뒤에 실려도 이 세션의 거래다
    const again = await rp.post('/api/mode3/relay', { to: p.body.walletAddr, data: p.body.calldata }, { Origin: wallet.origin }); assert.equal(again.status, 200, j(again.body));
    assert.equal(again.body.rejected, undefined, j(again.body)); assert.equal((await provider.getTransactionReceipt(again.body.txHash))?.status, 1);
  });
  await t('D3: 보낸 거래가 이미 실렸거나(통과) 체인에서 거절됐으면 세지 않는다 — c = 체인의 지금 nonce(countedNonce 없음); 끝낸 뒤 열려 남은 자리(c = n + 1 인데 거래가 나가지 않음)는 "이 세션 끝내기" 가 낮은 c 로 닫는다', async () => {
    const F = await raceBrowser('d3b');
    const a = await wlogin(F, 'g-race-d3b'); assert.equal(a.v.status, 200, j(a.v.body));
    const rs = BigInt(a.ch.r_s).toString(), s = await sessionOf(F, a.ch);
    const ok = await relayTx(F, rs); assert.equal(ok.rec.body.ok, true, j(ok.rec.body));
    assert.equal((await F.core.demoOverride({ scope: 'fake_sig' })).status, 200);
    const bad = await relayTx(F, rs); assert.equal(bad.rec.body.rejected, 'BadSignature', j(bad.rec.body));
    const n = await walletAt(s.account, provider).nonce();
    // 함께 보내기 c = n + 1 — 거래는 서비스가 내지 않았다(relay_gas): nonce n 의 자리가 열려 남는다
    F.relayMode = 'gas';
    const r = await F.core.sendWithEnd({ r_s: rs, to: ethers.Wallet.createRandom().address, value: '0', cMode: 'next' }); assert.equal(r.status, 200, j(r.body));
    assert.equal(r.body.end.ok, true, j(r.body.end)); assert.equal(await boundOf(s.account, s.pk_i), n + 2n, '시험 전제: c = n + 1');
    const e = await F.core.endSession({ r_s: rs }); assert.equal(e.status, 200, `열린 자리를 닫는 끝내기: ${j(e.body)}`);
    assert.equal(e.body.atNonce, n.toString(), j(e.body)); assert.equal('countedNonce' in e.body, false, `실렸거나 거절된 거래를 셌다: ${j(e.body)}`);
    assert.equal(await boundOf(s.account, s.pk_i), n + 1n, '자리가 닫히지 않았다');
    assert.equal((await sessionOf(F, a.ch)).ended?.atNonce, n.toString(), '세션 상자의 c(G4)');
    // 이제 열린 자리가 없다 — 다시 누르면 체인에서 SessionAlreadyEnded
    const e2 = await F.core.endSession({ r_s: rs }); assert.equal(e2.status, 409, j(e2.body)); assert.equal(e2.body.rejected, 'SessionAlreadyEnded');
  });
  // ---- 2026-12-20(9부 M7): 중계가 컨트랙트의 어떤 거절이든 체인에 낸다 — recordTx 는 그 블록 상태에 같은 호출을 다시 걸어 이름을 읽는다(세션의 상태만 보고 가리지 않는다) ----
  /** 준비한 거래의 calldata 를 바꿔(mutate(dec) → 새 calldata) 중계로 보내고 recordTx 가 끝낼 때까지. { relay, rec } */
  const relayMutated = async (b, rs, mutate) => {
    const tx = await b.core.prepareTx({ r_s: rs, to: ethers.Wallet.createRandom().address, value: '0' }); assert.equal(tx.status, 200, j(tx.body));
    const dec = walletInterface.decodeFunctionData('execute', tx.body.calldata);
    const relay = await rp.post('/api/mode3/relay', { to: tx.body.walletAddr, data: mutate(dec) }, { Origin: wallet.origin });
    assert.equal(relay.status, 200, j(relay.body));
    let rec = { status: 202 };
    for (let i = 0; i < 30 && rec.status === 202; i++) { rec = await b.core.recordTx({ r_s: rs, txHash: relay.body.txHash }); if (rec.status === 202) await sleep(300); }
    return { relay, rec };
  };
  const Q_FIELD = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
  // (끝낸 세션의 사례를 먼저 — 같은 서비스에 새로 로그인하면 지갑이 옛 세션을 지운다)
  await t('M7: 끝낸 세션의 nonce 가 어긋난 거래 — 계정은 nonce 를 counter 보다 먼저 본다: recordTx 가 rejected NonceMismatch(세션의 counter 만 보고 SessionBounded 로 가리지 않는다)', async () => {
    assert.ok(endedCase, '시험 전제: 앞 사례의 끝낸 세션');
    const { relay, rec } = await relayMutated(E, endedCase.rs, (d) => walletInterface.encodeFunctionData('execute', [{ ...d[0].toObject(), nonce: d[0].nonce + 5n }, d[1], d[2], d[3], d[4], d[5]]));
    assert.equal(relay.body.rejected, 'NonceMismatch', j(relay.body));
    assert.equal(rec.status, 200, j(rec.body)); assert.equal(rec.body.rejected, 'NonceMismatch', j(rec.body)); assert.equal('atNonce' in rec.body, false, j(rec.body));
    assert.equal((await txOf(E, relay.body.txHash))?.rejected, 'NonceMismatch');
  });
  // 2026-12-20(9부 검토 A m-6 → 판정 N7): 9부 전의 서비스(이미 끝난 세션에 거래 없이 already: true)와 새 래퍼 지갑 — 성공 갈래가 처음 끝낸 거래 해시를 지우지 않는다
  await t('N7: 이미 끝낸 세션을 옛 서비스가 already: true 로 답해도 ended 기록(처음 끝낸 거래 해시)을 덮어쓰지 않는다', async () => {
    assert.ok(endedCase, '시험 전제: 앞 사례의 끝낸 세션');
    const before = (await sessionOf(E, endedCase.a.ch)).ended;
    assert.match(String(before?.txHash), /^0x[0-9a-f]{64}$/, `시험 전제: 처음 끝낸 거래 해시가 기록돼 있다 — ${j(before)}`);
    E.endMode = 'oldalready'; E.oldAtNonce = before.atNonce;
    let r; try { r = await E.core.endSession({ r_s: endedCase.rs }); } finally { E.oldAtNonce = null; }
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.already, true);
    assert.deepEqual((await sessionOf(E, endedCase.a.ch)).ended, before, '옛 서비스의 already 답이 처음 끝낸 거래의 기록을 덮어썼다');
  });
  await t('M7: 살아 있는 세션의 틀린 증명 거래(곡선 위의 다른 점) — 중계가 보내 계정이 InvalidProof 로 거절 → recordTx 가 rejected InvalidProof(그전에는 사유 없음), 세션이 남고 보낸 거래 기록에 InvalidProof', async () => {
    const a = await wlogin(E, 'g-end'); assert.equal(a.v.status, 200, j(a.v.body));
    const rs = BigInt(a.ch.r_s).toString();
    const { relay, rec } = await relayMutated(E, rs, (d) => walletInterface.encodeFunctionData('execute', [d[0], d[1], [d[2][0], Q_FIELD - d[2][1]], d[3], d[4], d[5]]));
    assert.equal(relay.body.rejected, 'InvalidProof', j(relay.body));
    assert.equal(rec.status, 200, j(rec.body)); assert.equal(rec.body.status, 0); assert.equal(rec.body.ok, false); assert.equal(rec.body.rejected, 'InvalidProof', j(rec.body));
    assert.ok(await sessionOf(E, a.ch), '거절을 본 뒤 세션을 지웠다');
    assert.equal((await txOf(E, relay.body.txHash))?.rejected, 'InvalidProof');
  });
  // 2026-12-20(9부 검토 A m-5 → 판정 N6): 거절된 끝내기의 해시는 그 거래의 입력이 이 세션 키의 endSession 일 때만 보인다 — 같은 계정의 거절된 execute·다른 세션 키의 거절된 끝내기는 아니다.
  // 보이지 못하면 화면이 "체인이 거절했다" 고 단정하지 않도록 txHash 를 싣지 않고, 다시 읽은 세션 상태(ended: true·false·null)를 싣는다
  await t('N6: 서비스가 이 세션 키의 끝내기가 아닌 거절 거래의 해시를 주면(같은 계정의 거절된 execute·다른 세션 키의 거절된 끝내기) 409 session_end_rejected 에 txHash 가 없고 ended false — 세션은 끝나지 않았다', async () => {
    assert.ok(endedCase?.rejectedTx && endedCase?.rejectedEnd, '시험 전제: 앞 사례의 거절된 execute·끝내기 거래');
    const a = await wlogin(E, 'g-end'); assert.equal(a.v.status, 200, j(a.v.body));
    const rs = BigInt(a.ch.r_s).toString(), s = await sessionOf(E, a.ch);
    assert.equal(s.account, endedCase.s.account, '시험 전제: 같은 계정');
    for (const [what, hash, name] of [['거절된 execute', endedCase.rejectedTx, 'BadSignature'], ['다른 세션 키의 거절된 끝내기', endedCase.rejectedEnd, 'SessionAlreadyEnded']]) {
      assert.equal((await provider.getTransactionReceipt(hash))?.status, 0, `시험 전제: ${what} 은 같은 계정으로 간 거절 거래다`);
      E.endMode = 'rejectedhash'; E.wrongHash = hash; E.wrongName = name;
      let r; try { r = await E.core.endSession({ r_s: rs }); } finally { E.wrongHash = null; E.wrongName = null; }
      assert.equal(r.status, 409, `${what}: ${j(r.body)}`); assert.equal(r.body.reason, 'session_end_rejected'); assert.equal(r.body.rejected, name);
      assert.equal('txHash' in r.body, false, `${what}: 이 세션 키의 끝내기가 아닌 거래를 그 끝내기로 보였다 — ${j(r.body)}`);
      assert.equal(r.body.ended, false, `${what}: 다시 읽은 세션 상태(살아 있음)가 없다 — ${j(r.body)}`); assert.equal('atNonce' in r.body, false);
    }
    assert.equal((await sessionOf(E, a.ch)).ended, undefined, '끝나지 않은 세션에 ended 를 적었다');
  });
  // 2026-12-20(9부 셀프 피드백 2차 — 검토 B I-1 → 판정 Q8): 거절된 끝내기의 이름도 서비스의 말을 그대로 옮기지 않는다 — 해시를 이 세션 키의 끝내기로 확인했으면
  //   그 블록 상태에 다시 걸어 읽은 이름을 싣는다. 서비스가 서명을 깨뜨린 끝내기를 보내고(체인은 BadSignature) "SessionAlreadyEnded" 라고 답해도 409 의 이름은 BadSignature·ended false
  await t('Q8: 서비스가 서명을 깨뜨린 끝내기를 보내고 rejected SessionAlreadyEnded 라고 답하면 409 session_end_rejected 의 이름은 체인에서 읽은 BadSignature, ended false — 세션은 끝나지 않았다', async () => {
    const a = await wlogin(E, 'g-end'); assert.equal(a.v.status, 200, j(a.v.body));
    const rs = BigInt(a.ch.r_s).toString(), s = await sessionOf(E, a.ch);
    E.endMode = 'liename'; E.wrongName = 'SessionAlreadyEnded';
    let r; try { r = await E.core.endSession({ r_s: rs }); } finally { E.wrongName = null; }
    assert.equal(E.liedFrom?.rejected, 'BadSignature', `시험 전제: 서비스가 보낸 거래를 계정이 BadSignature 로 거절했다 — ${j(E.liedFrom ?? null)}`);
    assert.equal((await provider.getTransactionReceipt(E.liedFrom.txHash))?.status, 0);
    assert.equal(r.status, 409, j(r.body)); assert.equal(r.body.reason, 'session_end_rejected');
    assert.equal(r.body.rejected, 'BadSignature', `서비스가 댄 이름을 그대로 옮겼다: ${j(r.body)}`);
    assert.equal(r.body.txHash, E.liedFrom.txHash, j(r.body)); assert.equal(r.body.ended, false, j(r.body)); assert.equal('atNonce' in r.body, false, j(r.body));
    assert.equal(await boundOf(s.account, s.pk_i), 0n);
    assert.equal((await sessionOf(E, a.ch)).ended, undefined, '끝나지 않은 세션에 ended 를 적었다');
  });
  let live = null;
  await t('서비스에 닿지 않으면 502 rp_unreachable — 세션·세션 키가 남고 체인에서도 끝나지 않아, 재검증이 그대로 된다', async () => {
    live = await wlogin(E, 'g-end'); assert.equal(live.v.status, 200, j(live.v.body));
    const rs = BigInt(live.ch.r_s).toString(), s = await sessionOf(E, live.ch);
    E.endMode = 'unreachable';
    const r = await E.core.endSession({ r_s: rs });
    assert.equal(r.status, 502, j(r.body)); assert.equal(r.body.reason, 'rp_unreachable');
    assert.ok(await sessionOf(E, live.ch), '닿지 못했는데 세션을 지웠다'); assert.notEqual(await E.kv.get(`sk:${rs}`), undefined, '닿지 못했는데 세션 키를 지웠다');
    assert.equal(await boundOf(s.account, s.pk_i), 0n);
    const rv = await revalidate(E, live.ch); assert.equal(rv.status, 200, j(rv.body));
  });
  // 2026-12-07(진행자 결정 2): 서비스 주소가 없는 세션은 끝낼 곳이 없다 — 패스키를 묻기 전에 거른다(그전에는 패스키를 묻고 서명까지 한 뒤 rp_unreachable 이었다)
  await t('서비스 주소(origin)가 없는 세션: 패스키를 묻지 않고 409 session_no_origin — 세션·세션 키가 남는다', async () => {
    const rs = BigInt(live.ch.r_s).toString(), s = await sessionOf(E, live.ch);
    const put = async (origin) => { const all = await E.kv.get('sessions'); all[rs] = { ...all[rs], origin }; await E.kv.set('sessions', all); };
    await put(null);
    try {
      const c = E.calls, n = E.ends.length, steps = [];
      const r = await E.core.endSession({ r_s: rs, onStep: (k) => steps.push(k) });
      assert.equal(r.status, 409, j(r.body)); assert.equal(r.body.reason, 'session_no_origin');
      assert.equal(E.calls - c, 0, '패스키를 물었다'); assert.equal(E.ends.length, n, '서비스로 보냈다'); assert.deepEqual(steps, [], '진행 단계를 알렸다');
      assert.ok(await sessionOf(E, live.ch)); assert.notEqual(await E.kv.get(`sk:${rs}`), undefined);
    } finally { await put(s.origin); }
  });
  // 2026-12-09(검토): 계정 주소도 팩토리 주소도 없는 세션 — 끝낼 계정을 모른다. 다시 해도 소용없으므로 chain_unavailable 이 아니라 따로 말한다
  await t('계정 주소·팩토리 주소가 없는 세션: 패스키를 묻지 않고 409 session_no_account — 세션·세션 키가 남는다', async () => {
    const rs = BigInt(live.ch.r_s).toString(), s = await sessionOf(E, live.ch);
    const put = async (x) => { const all = await E.kv.get('sessions'); all[rs] = { ...all[rs], ...x }; await E.kv.set('sessions', all); };
    await put({ account: null, factoryAddress: null });
    try {
      const c = E.calls, n = E.ends.length, steps = [];
      const r = await E.core.endSession({ r_s: rs, onStep: (k) => steps.push(k) });
      assert.equal(r.status, 409, j(r.body)); assert.equal(r.body.reason, 'session_no_account');
      assert.equal(E.calls - c, 0, '패스키를 물었다'); assert.equal(E.ends.length, n, '서비스로 보냈다'); assert.deepEqual(steps, [], '진행 단계를 알렸다');
      assert.ok(await sessionOf(E, live.ch)); assert.notEqual(await E.kv.get(`sk:${rs}`), undefined);
    } finally { await put({ account: s.account, factoryAddress: s.factoryAddress }); }
  });
  await t('서비스가 200 성공이라 해도 체인에서 끝나지 않았으면(sessionBound 0) 502 session_end_failed(unconfirmed) — 세션·세션 키·증명 캐시가 남는다', async () => {
    const rs = BigInt(live.ch.r_s).toString(), s = await sessionOf(E, live.ch);
    assert.ok(s.proofCaches?.['0'], '시험 전제: 증명 캐시가 있다');
    E.endMode = 'fake';
    const r = await E.core.endSession({ r_s: rs });
    assert.equal(r.status, 502, j(r.body)); assert.equal(r.body.reason, 'session_end_failed'); assert.equal(r.body.detail, 'unconfirmed');
    const after = await sessionOf(E, live.ch);
    assert.ok(after, '체인이 확인하지 않았는데 세션을 지웠다'); assert.deepEqual(after.proofCaches, s.proofCaches, '증명 캐시가 바뀌었다');
    assert.notEqual(await E.kv.get(`sk:${rs}`), undefined, '체인이 확인하지 않았는데 세션 키를 지웠다');
    assert.equal(await boundOf(s.account, s.pk_i), 0n);
  });
  // 2026-12-08(남긴 지적 B2): 서비스가 거절한 끝내기 — 그 상태·사유 그대로, 아무것도 지우지 않는다
  await t('서비스가 끝내기를 거절하면(409 session_end_unknown) 그 상태·사유 그대로 — 세션·세션 키가 남고 체인에서도 끝나지 않는다', async () => {
    const rs = BigInt(live.ch.r_s).toString(), s = await sessionOf(E, live.ch);
    E.endMode = 'unknown'; E.wrongHash = firstEnd.txHash;   // 거절하면서 엉뚱한 거래 해시(같은 계정의 다른 세션 키를 끝낸 거래)를 싣는다
    let r; try { r = await E.core.endSession({ r_s: rs }); } finally { E.wrongHash = null; }
    assert.equal(r.status, 409, j(r.body)); assert.equal(r.body.reason, 'session_end_unknown');
    assert.equal('txHash' in r.body, false, `실패 응답이 확인하지 않은 거래 해시를 넘겼다: ${j(r.body)}`);
    assert.ok(await sessionOf(E, live.ch), '서비스가 거절했는데 세션을 지웠다'); assert.notEqual(await E.kv.get(`sk:${rs}`), undefined, '서비스가 거절했는데 세션 키를 지웠다');
    assert.equal(await boundOf(s.account, s.pk_i), 0n);
  });
  // 2026-12-08(남긴 지적 B1·B2): 계정의 sessionBound 를 못 읽으면(거절·멈춤) 세션 확인이 닫힌다 — 증명 전에 503, 세션은 남는다
  await t('계정의 sessionBound 를 못 읽으면 재검증이 503 chain_unavailable — 세션·세션 키가 남고 증명을 만들지 않는다; 읽기가 멈춰도 시간 제한으로 같은 답이다; 거래 준비는 sessionBound 를 읽지 않는다(멈춰도 200); 다시 읽히면 그대로 된다', async () => {
    const rs = BigInt(live.ch.r_s).toString(), s = await sessionOf(E, live.ch);
    assert.notEqual(await provider.getCode(s.account), '0x', '시험 전제: 계정이 배포돼 있다(sessionBound 를 실제로 읽는다)');
    const p0 = E.proves;
    try {
      E.chainFail = (p, a) => sessionBoundCall(p, a);
      const rv = await revalidate(E, live.ch);
      assert.equal(rv.status, 503, j(rv.body)); assert.equal(rv.body.reason, 'chain_unavailable');
      E.chainFail = (p, a) => (sessionBoundCall(p, a) ? 'hang' : false);
      const rv2 = await Promise.race([revalidate(E, live.ch), sleep(20_000).then(() => ({ status: 'timeout', body: null }))]);
      assert.equal(rv2.status, 503, `멈춘 sessionBound 읽기를 끝없이 기다렸다: ${j(rv2)}`); assert.equal(rv2.body.reason, 'chain_unavailable');
      // 2026-12-10(스펙 §15.2): 거래 준비는 counter 를 미리 보지 않는다 — 읽기가 멈춰도 바로 준비된다(증명 캐시가 맞아 증명도 새로 만들지 않는다)
      const tx = await Promise.race([E.core.prepareTx({ r_s: rs, to: ethers.Wallet.createRandom().address, value: '0' }), sleep(20_000).then(() => ({ status: 'timeout', body: null }))]);
      assert.equal(tx.status, 200, `거래 준비가 sessionBound 를 읽었다: ${j(tx)}`);
    } finally { E.chainFail = null; }
    assert.equal(E.proves, p0, '세션을 확인하지 못했는데 증명을 만들었다');
    assert.ok(await sessionOf(E, live.ch), '체인을 못 읽었는데 세션을 지웠다'); assert.notEqual(await E.kv.get(`sk:${rs}`), undefined, '체인을 못 읽었는데 세션 키를 지웠다');
    const rv = await revalidate(E, live.ch); assert.equal(rv.status, 200, j(rv.body));
  });
  // 2026-12-19(L9 — 점검 B "보지 못한 것"): 연결은 되는데 답이 없는 체인 — 상태 읽기·서비스 확인의 팩토리 읽기·영수증 기록·속성 저장의 등록부 읽기가 끝없이 기다리지 않는다
  await t('L9 답 없는 체인: status() 의 블록 번호·계정 주소, 서비스 확인(precheck)의 팩토리 읽기, recordTx 의 영수증 읽기가 멈춰도 상한 안에 끝난다(상태는 null 칸, 나머지는 503 chain_unavailable)', async () => {
    const rs = BigInt(live.ch.r_s).toString();
    const within = (p, ms = 20_000) => Promise.race([p, sleep(ms).then(() => ({ status: 'timeout', body: null }))]);
    const all = await E.kv.get('sessions'), keepAccount = all[rs].account;
    const bad = [];   // 자리마다 따로 본다(하나가 멈춰도 나머지를 본다)
    try {
      // status: 블록 번호가 멈춤 → head null. 세션 레코드에 계정 주소가 없으면 다시 묻는다 — 그 읽기(call)가 멈춤 → account null
      E.chainFail = (p) => (p === 'getBlockNumber' ? 'hang' : false);
      const s1 = await within(E.core.status()); if (s1.status !== 200 || s1.body.head !== null) bad.push(`status 블록 번호: ${j(s1).slice(0, 200)}`);
      E.chainFail = null;
      // 계정 주소는 코어 메모리에 캐시된다 — 새로 고친 화면(같은 kv 의 새 코어)에서, 레코드에 주소가 없고 그 읽기(call)가 멈춘다
      delete all[rs].account; await E.kv.set('sessions', all);
      const hangCall = new Proxy(provider, { get(tgt, p) { const v = Reflect.get(tgt, p, tgt); if (typeof v !== 'function') return v; return p === 'call' ? () => new Promise(() => {}) : v.bind(tgt); } });
      const reloaded = createUserCore({ kv: E.kv, config, provider: hangCall, canonProvider: hangCall, fullProve, passkey: { derive: async () => { throw cancelled(); } } });
      const s2 = await within(reloaded.status()); if (s2.status !== 200 || s2.body.sessions?.[rs]?.account !== null) bad.push(`status 계정 주소: ${j(s2).slice(0, 200)}`);
      E.chainFail = (p) => (p === 'call' ? 'hang' : false);
      // precheck: 팩토리의 값 읽기(call)가 멈춤 → 503 chain_unavailable
      const pc = await within(E.core.precheck({ arid: info.arid, origin: info.origin, cert_s: info.cert_s, pk_trace: info.pk_trace, factoryAddress: info.factoryAddress }));
      if (pc.status !== 503 || pc.body?.reason !== 'chain_unavailable') bad.push(`precheck 팩토리: ${j(pc).slice(0, 200)}`);
      // recordTx: 영수증 읽기가 멈춤 → 503 chain_unavailable
      E.chainFail = (p) => (p === 'getTransactionReceipt' || p === 'getTransaction' ? 'hang' : false);
      const rt = await within(E.core.recordTx({ r_s: rs, txHash: `0x${'ab'.repeat(32)}` }));
      if (rt.status !== 503 || rt.body?.reason !== 'chain_unavailable') bad.push(`recordTx 영수증: ${j(rt).slice(0, 200)}`);
    } finally { E.chainFail = null; const cur = await E.kv.get('sessions'); if (cur[rs]) { cur[rs].account = keepAccount; await E.kv.set('sessions', cur); } }
    assert.deepEqual(bad, [], `멈춘 읽기를 끝없이 기다렸거나 다른 답: ${bad.join(' | ')}`);
  });
  // 2026-12-25(논문 정의 4 — 추적 가능성): 팩토리가 추적 기록 등록부에 묶여 있어야 그 계정이 기록과 함께만 생긴다. 지갑은 자기 설정이 아는 등록부와 팩토리의 것을 견준다.
  await t('서비스 확인: 팩토리의 추적 기록 등록부가 지갑의 설정과 다르면 409 bad_factory(traceRegistry) — 등록부를 쓰는 지갑은 열린 팩토리(0)를, 등록부 없는 지갑은 묶인 팩토리를 받지 않는다', async () => {
    const pre = (core, factoryAddress) => core.precheck({ arid: info.arid, origin: info.origin, cert_s: info.cert_s, pk_trace: info.pk_trace, factoryAddress });
    const REGX = ethers.getAddress(`0x${'5e'.repeat(20)}`);   // 지갑의 설정이 아는 등록부 주소(이 사례는 읽기만 한다 — 그 주소에 컨트랙트가 없어도 된다)
    const open = factoryAt(info.factoryAddress, provider);
    assert.equal(await open.traceRegistry(), ethers.ZeroAddress, '이 시험 스택은 등록부를 끈 설정이라 서비스의 팩토리가 열려 있어야 한다');
    // 같은 값으로, 등록부 REGX 에 묶인 팩토리를 하나 더 올린다
    const [verifierAddress, arid, cx, cy, tx, ty, logAddress, maxRootAge, maxLifetime, rootWindow] = await Promise.all([open.verifier(), open.arid(), open.pkCIAX(), open.pkCIAY(), open.pkTraceX(), open.pkTraceY(), open.log(), open.maxRootAge(), open.maxLifetime(), open.rootWindow()]);
    const bound = await deployFactory(await provider.getSigner(7), { verifierAddress, arid, pkCIA: { x: cx, y: cy }, pkTrace: { x: tx, y: ty }, logAddress, maxRootAge, maxLifetime, rootWindow, traceRegistry: REGX });
    const traced = createUserCore({ kv: createMemKv(), config: { ...config, trace: { registry: REGX, pk: { x: '1', y: '2' } } }, provider, canonProvider: provider, fullProve, passkey: { derive: async () => { throw cancelled(); } } });
    // 등록부 없는 지갑(이 스택의 기본)
    assert.equal((await pre(E.core, info.factoryAddress)).status, 200, '열린 팩토리 + 등록부 없는 지갑은 지금처럼 통과해야 한다');
    const a = await pre(E.core, bound); assert.equal(a.status, 409, j(a.body)); assert.equal(a.body.reason, 'bad_factory'); assert.equal(a.body.detail, 'traceRegistry');
    // 등록부를 쓰는 지갑
    const b = await pre(traced, info.factoryAddress); assert.equal(b.status, 409, j(b.body)); assert.equal(b.body.reason, 'bad_factory'); assert.equal(b.body.detail, 'traceRegistry', '열린 팩토리의 서비스에 로그인하면 기록 없는 계정이 생길 수 있다');
    assert.equal((await pre(traced, bound)).status, 200, '제 등록부에 묶인 팩토리는 통과해야 한다');
    // 설정의 주소가 빈 글자면 "등록부 없음" 이다(검토 지적 — 그전 구현은 빈 글자를 주소로 읽어 열린 팩토리까지 거절했다)
    const blank = createUserCore({ kv: createMemKv(), config: { ...config, trace: { registry: '', pk: null } }, provider, canonProvider: provider, fullProve, passkey: { derive: async () => { throw cancelled(); } } });
    assert.equal((await pre(blank, info.factoryAddress)).status, 200, '빈 글자 설정에서 열린 팩토리를 거절했다');
    // 2026-12-25 전의 팩토리(traceRegistry() 가 없다)는 같은 사유로 끝난다 — 그 모양으로 계정 컨트랙트 하나를 쓴다(팩토리와 같은 이름의 읽기가 모두 있고 값도 같다, traceRegistry() 만 없다)
    const rs = BigInt(live.ch.r_s).toString(), acct = (await E.kv.get('sessions'))[rs].account;
    assert.ok(/^0x[0-9a-fA-F]{40}$/.test(acct ?? ''), '시험 전제: 로그인한 세션의 계정 주소');
    for (const c of [E.core, traced]) { const o = await pre(c, acct); assert.equal(o.status, 409, j(o.body)); assert.equal(o.body.reason, 'bad_factory'); assert.equal(o.body.detail, 'traceRegistry', j(o.body)); }
  });
  await t('L9 답 없는 체인: 속성 저장의 등록부 읽기(블록 번호)가 멈춰도 상한 안에 끝난다 — 저장은 되고 "등록부에는 아직 반영하지 못했습니다"(notRetired chain_unavailable)', async () => {
    const F = browser(undefined, 'Y2lkLUw5', Date.now, { chainProxy: true }); await F.core.passkeyConnect({ credentialId: F.cid, s_u: F.salt });
    const a = await wlogin(F, 'g-l9'); assert.equal(a.v.status, 200, j(a.v.body));
    try {
      // 등록부 재생(lib/mode3_registry_sync.js)은 먼저 provider.getBlockNumber 를 부른다 — 그것을 붙잡는다(로그 읽기는 계약 객체가 원래 provider 로 가 이 대역으로 붙잡히지 않는다)
      F.chainFail = (p) => (p === 'getBlockNumber' ? 'hang' : false);
      const r = await Promise.race([F.core.wrapperAttrRecord({ profile: { birthYear: '1977', country: 'JP' } }), sleep(40_000).then(() => ({ status: 'timeout', body: null }))]);
      assert.equal(r.status, 200, `등록부 읽기를 끝없이 기다렸다: ${j(r)}`); assert.equal(r.body.notRetired, 'chain_unavailable', j(r.body));
    } finally { F.chainFail = null; }
  });
  // 2026-12-19(L17 — 4부 L9 가 남긴 것): 연결은 받고 답하지 않는 체인을 응용 체인(거울·팩토리·계정)과 등록부 체인(캐노니컬 로그)으로 따로 — 승인 창의 로그인·출금 준비·재검증과
  // /user 의 상태 읽기가 끝없이 기다리지 않는다. 자리마다 새 브라우저(앞 자리의 멈춘 호출이 잠금을 쥐고 있어 다음 자리가 따라 멈춘 것처럼 보이지 않게)
  await t('L17 답 없는 체인(응용·등록부 각각): 로그인·출금 준비·재검증은 상한 안에 503 chain_unavailable, /user 상태 읽기는 200 — 멈춘 읽기를 끝없이 기다리지 않는다', async () => {
    const within = (p, ms = 40_000) => Promise.race([p, sleep(ms).then(() => ({ status: 'timeout', body: null }))]);
    const bad = [];
    const probes = {
      로그인: async (L) => { const bg = await L.core.wrapperBegin(); const idToken = await mint(L.sub, bg.body.googleNonce); const ch = await challenge(); return L.core.wrapperLogin(loginBody(ch), { idToken, verifiedOrigin: info.origin }); },
      '출금 준비': (L) => L.core.prepareTx({ r_s: L.rs, to: ethers.Wallet.createRandom().address, value: '0' }),
      재검증: (L) => revalidate(L, L.ch),
      '상태 읽기': (L) => L.core.status(),
    };
    let n = 0;
    for (const side of ['canonFail', 'appFail']) for (const [name, run] of Object.entries(probes)) {
      const L = browser(undefined, `Y2lkLUwxNy${n}`, Date.now, { chainProxy: true }); await L.core.passkeyConnect({ credentialId: L.cid, s_u: L.salt });
      L.sub = `g-l17-${n++}`;
      const a = await wlogin(L, L.sub); assert.equal(a.v?.status, 200, j(a.r.body));
      L.rs = BigInt(a.ch.r_s).toString(); L.ch = a.ch;
      L[side] = () => 'hang';
      const t0 = Date.now();
      let r; try { r = await within(run(L)); } finally { L[side] = null; }
      const ok = name === '상태 읽기' ? r.status === 200 : r.status === 503 && r.body?.reason === 'chain_unavailable';
      if (!ok) bad.push(`${side} ${name}(${Date.now() - t0}ms): ${j(r).slice(0, 160)}`);
    }
    assert.deepEqual(bad, [], `멈춘 읽기를 끝없이 기다렸거나 다른 답: ${bad.join(' | ')}`);
  });
  // 2026-12-19(L18 — 6부 L17 이 남긴 것): syncAll 은 지나고 그 뒤의 체인 읽기 하나만 답하지 않는 체인 — 메서드별로(팩토리의 computeAddress 호출만, getCode 만, getNetwork 만).
  // 출금 준비(prepareTx)의 계정 주소·배포 여부·체인 id, 로그인(발급 뒤)의 계정 주소·체인 id 가 상한 안에 503 chain_unavailable 로 끝난다
  await t('L18 syncAll 뒤의 체인 읽기 하나만 멈춘 체인: 출금 준비의 computeAddress·getCode·chainId, 로그인의 계정 주소·chainId 가 상한 안에 503 chain_unavailable', async () => {
    const within = (p, ms = 40_000) => Promise.race([p, sleep(ms).then(() => ({ status: 'timeout', body: null }))]);
    const COMPUTE = factoryAt(info.factoryAddress, provider).interface.getFunction('computeAddress').selector;
    const isCompute = (p, a) => p === 'call' && String(a?.[0]?.data ?? '').startsWith(COMPUTE);
    const hangOn = (pred) => new Proxy(provider, { get(tgt, p) { const v = Reflect.get(tgt, p, tgt); if (typeof v !== 'function') return v; return (...a) => (pred(p, a) ? new Promise(() => {}) : v.apply(tgt, a)); } });
    const bad = [];
    let n = 0;
    const fresh = async (login = true) => {
      const L = browser(undefined, `Y2lkLUwxOC${n}`, Date.now, { chainProxy: true }); await L.core.passkeyConnect({ credentialId: L.cid, s_u: L.salt });
      L.sub = `g-l18-${n++}`;
      if (login) { const a = await wlogin(L, L.sub); assert.equal(a.v?.status, 200, j(a.r.body)); L.rs = BigInt(a.ch.r_s).toString(); }
      return L;
    };
    const loginOf = async (L, core = L.core) => { const bg = await core.wrapperBegin(); const idToken = await mint(L.sub, bg.body.googleNonce); const ch = await challenge(); return core.wrapperLogin(loginBody(ch), { idToken, verifiedOrigin: info.origin }); };
    const prep = (L, core = L.core) => core.prepareTx({ r_s: L.rs, to: ethers.Wallet.createRandom().address, value: '0' });
    const probes = [
      ['출금 준비 · computeAddress', async () => { const L = await fresh(); L.appFail = (p, a) => (isCompute(p, a) ? 'hang' : false); return prep(L); }],
      ['출금 준비 · getCode', async () => { const L = await fresh(); L.appFail = (p) => (p === 'getCode' ? 'hang' : false); return prep(L); }],
      ['출금 준비 · chainId(새로 고친 화면)', async () => { const L = await fresh(); return prep(L, L.reload(hangOn((p) => p === 'getNetwork'))); }],
      ['로그인 · 계정 주소(발급 뒤)', async () => { const L = await fresh(false); L.appFail = (p, a) => (isCompute(p, a) ? 'hang' : false); return loginOf(L); }],
      ['로그인 · chainId(새로 고친 화면)', async () => { const L = await fresh(false); return loginOf(L, L.reload(hangOn((p) => p === 'getNetwork'))); }],
    ];
    for (const [name, run] of probes) {
      const t0 = Date.now();
      const r = await within(run());
      if (r.status !== 503 || r.body?.reason !== 'chain_unavailable') bad.push(`${name}(${Date.now() - t0}ms): ${j(r).slice(0, 160)}`);
    }
    assert.deepEqual(bad, [], `멈춘 읽기를 끝없이 기다렸거나 다른 답: ${bad.join(' | ')}`);
  });
  // 2026-12-20(9부 M6): 두 번째는 서비스가 거래 없이 already 로 답하지 않는다 — 끝내기 거래가 나가 계정이 SessionAlreadyEnded 로 거절하고, 지갑은 체인의 counter 로 끝난 것을 확인해 ended 를 적는다
  await t('응답을 잃은 뒤(서비스는 끝냈다) 다시 하면 끝내기 거래가 SessionAlreadyEnded 로 거절되고(409 session_end_rejected·atNonce) ended 가 적힌다(세션은 남는다)', async () => {
    const rs = BigInt(live.ch.r_s).toString(), s = await sessionOf(E, live.ch);
    E.endMode = 'lose';
    const r1 = await E.core.endSession({ r_s: rs });
    assert.equal(r1.status, 502, j(r1.body)); assert.equal(r1.body.reason, 'rp_unreachable');
    assert.ok(await sessionOf(E, live.ch), '응답을 못 받았는데 세션을 지웠다');
    const bound = await boundOf(s.account, s.pk_i); assert.notEqual(bound, 0n, '시험 전제: 서비스는 끝냈다');
    const r2 = await E.core.endSession({ r_s: rs });
    assert.equal(r2.status, 409, j(r2.body)); assert.equal(r2.body.reason, 'session_end_rejected'); assert.equal(r2.body.rejected, 'SessionAlreadyEnded');
    assert.match(r2.body.txHash, /^0x[0-9a-f]{64}$/); assert.equal(r2.body.atNonce, (bound - 1n).toString());
    assert.equal((await sessionOf(E, live.ch))?.ended?.atNonce, (bound - 1n).toString()); assert.notEqual(await E.kv.get(`sk:${rs}`), undefined);
    assert.equal(await boundOf(s.account, s.pk_i), bound, '다시 보낸 요청이 값을 바꿨다');
  });
  await t('서비스는 끝냈는데 지갑이 확인 단계에서 체인을 못 읽으면 503 chain_unavailable — ended 를 적지 않는다; 다시 하면 끝내기 거래가 SessionAlreadyEnded 로 거절되고 ended 가 적힌다', async () => {
    const a = await wlogin(E, 'g-end'); assert.equal(a.v.status, 200, j(a.v.body));
    const rs = BigInt(a.ch.r_s).toString(), s = await sessionOf(E, a.ch);
    let r1;
    try { E.chainFail = (p, x) => sessionBoundCall(p, x); r1 = await E.core.endSession({ r_s: rs }); } finally { E.chainFail = null; }
    assert.equal(r1.status, 503, j(r1.body)); assert.equal(r1.body.reason, 'chain_unavailable');
    assert.ok(await sessionOf(E, a.ch), '확인하지 못했는데 세션을 지웠다'); assert.notEqual(await E.kv.get(`sk:${rs}`), undefined, '확인하지 못했는데 세션 키를 지웠다');
    assert.equal((await sessionOf(E, a.ch)).ended, undefined, '확인하지 못했는데 ended 를 적었다');
    const bound = await boundOf(s.account, s.pk_i); assert.notEqual(bound, 0n, '시험 전제: 서비스는 끝냈다');
    const r2 = await E.core.endSession({ r_s: rs });
    assert.equal(r2.status, 409, j(r2.body)); assert.equal(r2.body.reason, 'session_end_rejected'); assert.equal(r2.body.rejected, 'SessionAlreadyEnded');
    assert.equal((await sessionOf(E, a.ch))?.ended?.atNonce, (bound - 1n).toString()); assert.notEqual(await E.kv.get(`sk:${rs}`), undefined);
  });
  // 2026-12-08(남긴 지적 B4): 결과의 거래 해시는 영수증에서 이 계정·이 세션 키의 SessionEnded 를 확인한 것만
  await t('서비스가 엉뚱한 거래 해시(같은 계정의 다른 세션 키를 끝낸 거래)를 주면 끝내기는 성공이지만 결과의 txHash 는 null', async () => {
    assert.ok(firstEnd, '시험 전제: 첫 끝내기 거래');
    const a = await wlogin(E, 'g-end'); assert.equal(a.v.status, 200, j(a.v.body));
    const rs = BigInt(a.ch.r_s).toString(), s = await sessionOf(E, a.ch);
    assert.equal(s.account, firstEnd.account, '시험 전제: 같은 계정'); assert.notEqual(s.pk_i, firstEnd.pk_i, '시험 전제: 다른 세션 키');
    E.wrongHash = firstEnd.txHash; E.endMode = 'wronghash';
    const r = await E.core.endSession({ r_s: rs });
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.ended, true); assert.equal(r.body.already, false);
    assert.equal(r.body.txHash, null, '다른 거래의 해시를 그대로 보였다');
    assert.equal(await boundOf(s.account, s.pk_i), BigInt(r.body.atNonce) + 1n);
    assert.equal((await sessionOf(E, a.ch))?.ended?.txHash, null, '확인하지 못한 거래 해시를 기록에 적었다');
  });
  await t('밖에서 끝난 세션: 계정에 직접 endSession 거래를 내면(그 세션 키의 서명) 재검증이 403 revoked_session 이고 지갑이 그 세션과 세션 키를 지운다 — 증명 캐시가 맞아도', async () => {
    const a = await wlogin(E, 'g-end'); assert.equal(a.v.status, 200, j(a.v.body));
    const rs = BigInt(a.ch.r_s).toString(), s = await sessionOf(E, a.ch);
    const priv = await createPrfVault(E.kv).sessionKey((await E.keys2()).vaultKey, rs);
    if ((await provider.getCode(s.account)) === '0x') await (await factoryAt(info.factoryAddress, outsider).deploy(BigInt(s.PPID))).wait();
    const c0 = await walletAt(s.account, provider).nonce();   // 2026-12-23: 끝내기의 c — 지금 nonce
    await (await walletAt(s.account, outsider).endSession(BigInt(s.pk_i), c0, signSessionEnd(new ethers.Wallet(priv), { chainId, wallet: s.account, pk_i: BigInt(s.pk_i), c: c0 }))).wait();
    const p0 = E.proves;
    const rv = await revalidate(E, a.ch);
    assert.equal(rv.status, 403, j(rv.body)); assert.equal(rv.body.reason, 'revoked_session');
    assert.equal(E.proves, p0, '끝난 세션으로 증명을 만들었다');
    // 2026-12-18(사용자 지시 — 로그아웃 버튼 전에는 로그인 유지): 지우지 않는다 — 다시 불러도 같은 답
    assert.ok(await sessionOf(E, a.ch), '끝난 세션의 다시 확인이 세션을 지웠다'); assert.notEqual(await E.kv.get(`sk:${rs}`), undefined);
    { const rv2 = await revalidate(E, a.ch); assert.equal(rv2.status, 403, j(rv2.body)); assert.equal(rv2.body.reason, 'revoked_session'); }
  });
  let txs = null;
  await t('로그인 뒤 거래 준비는 증명을 새로 만들지 않는다(같은 등록부 root) — 증명 호출 0회, 호출 데이터의 공개 입력이 로그인 것 그대로이고 체인이 실행한다; 다음 거래(nonce 1)도 같은 증명', async () => {
    const a = await wlogin(E, 'g-end'); assert.equal(a.v.status, 200, j(a.v.body));
    const rs = BigInt(a.ch.r_s).toString(), to = ethers.Wallet.createRandom().address;
    const send = async (tx) => {
      if (tx.deployNeeded) await (await outsider.sendTransaction({ to: tx.factoryAddress, data: tx.deployCalldata })).wait();
      const h = (await (await outsider.sendTransaction({ to: tx.walletAddr, data: tx.calldata })).wait()).hash;
      const rec = await E.core.recordTx({ r_s: rs, txHash: h }); assert.equal(rec.status, 200, j(rec.body)); assert.equal(rec.body.ok, true, j(rec.body));
      hashes.push(h); return h;
    };
    const hashes = [];
    for (const n of ['0', '1']) {
      const p0 = E.proves;
      const tx = await E.core.prepareTx({ r_s: rs, to, value: '0' });
      assert.equal(tx.status, 200, j(tx.body)); assert.equal(E.proves - p0, 0, `거래(nonce ${n}) 준비가 증명을 새로 만들었다`);
      assert.equal(tx.body.cacheHit, true); assert.equal('root' in tx.body, false); assert.equal(tx.body.regRoot, a.r.body.regRoot);
      // 거래에 실리는 것은 로그인 때 함께 만든 거래 증명이다(2026-12-25) — 공개 입력 아홉 칸 = 로그인 증명의 앞 아홉 칸, auid_s·arid_s·r_s 는 없다
      const pubTx = decodeExecuteCalldata(tx.body.calldata).pub.map(String);
      assert.deepEqual(pubTx, a.r.body.publicSignals.slice(0, TX_PUB_INDEX.COUNT).map(String));
      for (const k of ['AUID_S', 'ARID_S', 'R_S']) assert.equal(pubTx.includes(String(a.r.body.publicSignals[PUB_INDEX[k]])), false, `${k} 가 거래의 공개 입력에 있다`);
      await send(tx.body);
    }
    const sk = await E.core.revalidate({ r_s: rs, skipSync: true, arid: info.arid, origin: info.origin });
    assert.equal(sk.status, 200, j(sk.body)); assert.equal(sk.body.regRoot, a.r.body.regRoot); assert.equal('root' in sk.body, false);
    const st = (await E.core.status()).body; assert.equal('lastRoot' in st, false); assert.match(st.lastRegRoot, /^[0-9]+$/);
    txs = { a, rs, to, send, hashes };
  });
  // 2026-12-10(스펙 §15.2, Review Focus 2): 되돌려지지 않은 거래(안쪽 송금만 실패 — 잔액 부족)는 거절이 아니다 — 세션을 지우지 않는다
  await t('안쪽 호출만 실패한 거래(잔액 부족): 영수증 status 1·ok false — recordTx 에 rejected 없음(sessionRemoved 칸 없음), 세션·세션 키가 남는다', async () => {
    const { rec, relay } = await relayTx(E, txs.rs, { value: '1000000000000000000000000' });
    assert.equal(relay.body.rejected, undefined, j(relay.body));
    assert.equal(rec.status, 200, j(rec.body)); assert.equal(rec.body.status, 1); assert.equal(rec.body.ok, false, '시험 전제: 안쪽 송금이 실패했다');
    assert.equal(rec.body.rejected, null); assert.equal('sessionRemoved' in rec.body, false, j(rec.body));
    assert.ok(await sessionOf(E, txs.a.ch), '거절이 아닌데 세션을 지웠다'); assert.notEqual(await E.kv.get(`sk:${txs.rs}`), undefined);
    assert.equal((await txOf(E, relay.body.txHash)).rejected, null);
    // 셀프 피드백 4차 O2: 그 블록 상태에 안쪽 호출을 다시 걸어 까닭을 읽는다 — 보낸 금액이 계정 잔액보다 크다(transfer_failed). 답과 보낸 거래 기록이 같은 사유
    assert.equal(rec.body.inner, 'transfer_failed', j(rec.body)); assert.equal((await txOf(E, relay.body.txHash)).inner, 'transfer_failed');
    txs.hashes.push(relay.body.txHash);
  });
  // 2026-12-07(진행자 결정 3): 한 증명이 여러 거래에 실린다 — 증명 기록 하나에 거래 해시를 여럿 단다(그전에는 첫 거래만 붙고 다음 거래는 아무 기록에도 붙지 않았다)
  await t('두 번째 거래도 같은 증명 기록에 붙는다 — 기록 하나의 txHashes 에 두 해시가 순서대로, 같은 해시를 다시 기록해도 늘지 않는다', async () => {
    assert.equal(txs.hashes.length, 3, '시험 전제: 앞 사례들의 거래 셋(안쪽 송금만 실패한 거래 포함)');
    // 거래 해시는 거래 증명(pi_tx)의 기록에 붙는다(2026-12-25 — 그전에는 pi_cred). 로그인 증명의 기록에는 붙지 않는다
    const sig = txs.a.r.body.publicSignals.slice(0, TX_PUB_INDEX.COUNT).map(String).join(',');
    const all = (await E.core.proofs()).body.proofs;
    assert.deepEqual(all.filter((x) => x.kind === 'pi_cred' && (x.txHashes ?? []).length), [], '로그인 증명의 기록에 거래 해시가 붙었다');
    const recs = all.filter((x) => x.kind === 'pi_tx' && x.publicSignals.join(',') === sig && (x.txHashes ?? []).length);
    assert.equal(recs.length, 1, j(recs.map((x) => x.txHashes)));
    assert.deepEqual(recs[0].txHashes, txs.hashes); assert.equal('txHash' in recs[0], false, '옛 칸(txHash)을 새로 쓰지 않는다');
    const again = await E.core.recordTx({ r_s: txs.rs, txHash: txs.hashes[1] }); assert.equal(again.status, 200, j(again.body));
    const rec2 = (await E.core.proofs()).body.proofs.find((x) => x.id === recs[0].id); assert.deepEqual(rec2.txHashes, txs.hashes);
  });
  // 셀프 피드백 4차 O2: 대상이 글자로 되돌린 거래 — 영수증 status 1·ok false, 사유는 inner_reverted 와 그 글자.
  // 2026-12-25: 대상은 시험 안에서 바이트코드로 배포한다(그전에는 서비스의 AttrGate.claim — "need slot0". 체인 위 속성 공개와 함께 없앴다)
  await t('O2 안쪽 호출 실패(글자로 되돌리는 대상): recordTx 의 inner 가 inner_reverted·innerText "nope", 보낸 거래 기록에도 같은 값; 성공한 거래에는 inner 가 없다; 서비스 정보에 AttrGate 주소가 없다', async () => {
    assert.equal('attrGateAddress' in info, false);
    const blob = '08c379a0' + ethers.AbiCoder.defaultAbiCoder().encode(['string'], ['nope']).slice(2), len = blob.length / 2, h2 = (n) => n.toString(16).padStart(4, '0');
    const runtime = `61${h2(len)}61${h2(15)}600039` + `61${h2(len)}6000fd` + blob, rlen = runtime.length / 2;
    const reverting = (await (await (await provider.getSigner(1)).sendTransaction({ data: `0x61${h2(rlen)}8061${h2(13)}6000396000f3` + runtime })).wait()).contractAddress;
    const { rec, relay } = await relayTx(E, txs.rs, { to: reverting, data: '0x4e71d92d' });
    assert.equal(rec.status, 200, j(rec.body)); assert.equal(rec.body.status, 1); assert.equal(rec.body.ok, false, '시험 전제: 대상이 되돌렸다');
    assert.equal(rec.body.inner, 'inner_reverted', j(rec.body)); assert.equal(rec.body.innerText, 'nope');
    for (const k of ['disclosure', 'onchainDisclosure']) assert.equal(k in rec.body, false, `recordTx 응답에 ${k} 칸이 남았다`);
    const x = await txOf(E, relay.body.txHash); assert.equal(x.inner, 'inner_reverted'); assert.equal(x.innerText, 'nope'); assert.equal('disclosed' in x, false);
    const good = await relayTx(E, txs.rs); assert.equal(good.rec.body.ok, true, j(good.rec.body)); assert.equal(good.rec.body.inner ?? null, null, j(good.rec.body));
  });
  await t('다른 사용자가 가입해 등록부 root 가 바뀌면 다음 거래 준비가 새 증명을 만든다(옛 증명을 다시 쓰지 않는다) — 새 root 를 싣고 체인이 실행한다', async () => {
    const O = browser(undefined, 'Y2lkLU9U'); await O.core.passkeyConnect({ credentialId: O.cid, s_u: O.salt });
    const o = await wlogin(O, 'g-other'); assert.equal(o.r.status, 200, j(o.r.body));
    assert.notEqual(o.r.body.regRoot, txs.a.r.body.regRoot, '시험 전제: 가입이 등록부 root 를 바꿨다');
    const p0 = E.proves;
    const tx = await E.core.prepareTx({ r_s: txs.rs, to: txs.to, value: '0' });
    assert.equal(tx.status, 200, j(tx.body)); assert.equal(E.proves - p0, 1, '새 증명을 만들지 않았다'); assert.equal(tx.body.cacheHit, false);
    assert.equal(tx.body.regRoot, o.r.body.regRoot);
    assert.equal(String(decodeExecuteCalldata(tx.body.calldata).pub[TX_PUB_INDEX.REG_ROOT]), o.r.body.regRoot);
    await txs.send(tx.body);
  });
  // 2026-12-08(남긴 지적 B3): 로그인 증명의 캐시는 술어(discKey)별 칸. 2026-12-12: 래퍼의 재검증은 로그인 때의 술어를 다시 싣는다 — 같은 root 면 로그인의 술어 증명 그대로다.
  // 2026-12-25(거래용 회로): 거래 증명 π_tx 는 로그인 때 함께 만들어 세션의 txProof 한 칸에 둔다 — 로그인 증명의 칸과 섞이지 않고, 거래에는 조건을 실을 수 없다(tx_disclosure_removed).
  await t('증명 캐시: 술어 로그인은 증명 둘(π_RP 술어 칸 + π_tx 한 칸)을 만든다 → 재검증은 로그인의 술어 증명 그대로(0회) → 거래 준비는 로그인 때의 거래 증명 그대로(0회, 공개 입력 아홉 칸에 auid_s·arid_s 없음) → 조건을 실은 거래 요청은 tx_disclosure_removed; 옛 한 칸 레코드도 읽어 옮긴다; 등록부 root 가 바뀌면 재검증·거래 준비가 저마다 제 증명을 새로 만든다; 시연의 "마지막 증명" 은 로그인 증명이다', async () => {
    const rec = await E.core.wrapperAttrRecord({ profile: { birthYear: '1990', country: 'KR' } }); assert.equal(rec.status, 200, j(rec.body));
    const D = [{ lo: '1900', hi: '2000' }], to = ethers.Wallet.createRandom().address;
    const bg = await E.core.wrapperBegin(); assert.equal(bg.status, 200, j(bg.body));
    const ch = await challenge(), rs = BigInt(ch.r_s).toString();
    let p = E.proves, q = E.txProves;
    const r = await E.core.wrapperLogin({ ...loginBody(ch), disclose: D }, { idToken: await mint('g-end', bg.body.googleNonce), verifiedOrigin: info.origin, profile: rec.body.profile, recordAuid: rec.body.auid });
    assert.equal(r.status, 200, j(r.body)); assert.equal(E.proves - p, 2, '로그인 하나에 증명 둘(π_RP·π_tx)'); assert.equal(E.txProves - q, 1);
    assert.equal(typeof r.body.timings.txProveMs, 'number', j(r.body.timings));
    // 기록(검토 지적 — 문장이 참이도록): 로그인 때 만들어 둔 거래 증명의 용도는 'tx_prepared'(아직 체인에 내지 않았다)이고, 로그인 흐름에서는 제 단계 prove_tx 로 적힌다 —
    // 로그인 증명의 단계(prove_session)에 그 시간이 더해지지 않는다(더해지면 흐름 카드의 π_RP 시간이 두 증명의 합으로 보인다)
    { const recs = (await E.core.proofs()).body.proofs.filter((x) => x.r_s === rs);
      assert.deepEqual(recs.map((x) => `${x.kind}:${x.purpose}`).sort(), ['pi_cred:login', 'pi_tx:tx_prepared'], j(recs.map((x) => [x.kind, x.purpose])));
      const recCred = recs.find((x) => x.kind === 'pi_cred'), recTx = recs.find((x) => x.kind === 'pi_tx');
      assert.deepEqual(recTx.txHashes ?? [], [], '보내지 않은 거래 증명의 기록에 거래 해시가 있다');
      const steps = Object.fromEntries((await E.core.loginFlow()).body.flow.steps.map((x) => [x.key, x.ms]));
      assert.ok('prove_session' in steps && 'prove_tx' in steps, j(Object.keys(steps)));
      assert.ok(steps.prove_tx >= recTx.ms * 0.8, `prove_tx ${steps.prove_tx}ms · 기록 ${recTx.ms}ms`);
      assert.ok(steps.prove_session < recCred.ms + recTx.ms * 0.6, `prove_session ${steps.prove_session}ms 에 거래 증명의 시간이 더해진 것 같다(π_RP ${recCred.ms}ms · π_tx ${recTx.ms}ms)`); }
    assert.equal(r.body.publicSignals.length, PUB_INDEX.COUNT, '서비스에 내는 것은 로그인 증명이다');
    assert.notEqual(String(r.body.publicSignals[PUB_INDEX.DISC_MASK]), '0', '시험 전제: 로그인 증명에 술어가 있다');
    let s = await sessionOf(E, ch); const dk = Object.keys(s.proofCaches).find((k) => k !== '0');
    assert.deepEqual(Object.keys(s.proofCaches), [dk], '로그인 증명의 칸은 로그인의 술어 하나');
    assert.equal(s.txProof.regRoot, r.body.regRoot); assert.equal(s.txProof.publicSignals.length, TX_PUB_INDEX.COUNT);
    assert.deepEqual(s.txProof.publicSignals.map(String), r.body.publicSignals.slice(0, TX_PUB_INDEX.COUNT).map(String), '같은 세션의 두 증명은 앞 아홉 칸이 같다');
    // zkIdP 가 발급 때 적은 값(세션 레코드의 auid_s·arid_s)과 서비스의 r_s·r_rp 는 거래 증명의 공개 입력에 없다 — 로그인 증명에는 있다
    for (const [k, v] of [['auid_s', s.auid_s], ['arid_s', s.arid_s], ['r_s', rs], ['r_rp', s.r_rp]]) assert.equal(s.txProof.publicSignals.map(String).includes(String(v)), false, `${k} 가 거래 증명의 공개 입력에 있다`);
    assert.equal(String(r.body.publicSignals[PUB_INDEX.AUID_S]), String(s.auid_s));
    p = E.proves; const rvP = await revalidate(E, ch); assert.equal(rvP.status, 200, j(rvP.body)); assert.equal(E.proves - p, 0, '재검증이 로그인의 술어 증명을 쓰지 않았다');
    assert.deepEqual(rvP.body.publicSignals.map(String), r.body.publicSignals.map(String), '재검증이 로그인의 술어를 싣지 않았다');
    const txPub = (x) => decodeExecuteCalldata(x.body.calldata).pub.map(String);
    p = E.proves; const nd = await E.core.prepareTx({ r_s: rs, to, value: '0' }); assert.equal(nd.status, 200, j(nd.body)); assert.equal(E.proves - p, 0, '거래 준비가 로그인 때 만든 거래 증명을 쓰지 않았다'); assert.equal(nd.body.cacheHit, true);
    assert.deepEqual(txPub(nd), s.txProof.publicSignals.map(String)); assert.equal('disclosure' in nd.body, false);
    assert.equal(executeSigOk({ chainId, wallet: nd.body.walletAddr, dec: decodeExecuteCalldata(nd.body.calldata) }), true);
    // 조건을 실은 거래 요청: 사유로 끝난다 — 증명·패스키·체인 읽기 없음
    for (const extra of [{ disclose: D }, { set: { slot: 1, members: ['410'] } }, { disclose: D, set: { slot: 1, members: ['410'] } }]) {
      const c0 = E.calls; p = E.proves;
      const bad = await E.core.prepareTx({ r_s: rs, to, value: '0', ...extra });
      assert.equal(bad.status, 400, j(bad.body)); assert.equal(bad.body.reason, 'tx_disclosure_removed', j(bad.body)); assert.equal(E.proves - p, 0); assert.equal(E.calls - c0, 0, '사유로 끝나는 요청이 패스키를 물었다');
    }
    // 옛 레코드(한 칸 proofCache — 술어 칸만 남은 모양): 읽어서 히트한다
    { const all = await E.kv.get('sessions'); const { proofCaches, ...rest } = all[rs]; const { n, ...old } = proofCaches[dk]; all[rs] = { ...rest, proofCache: old }; await E.kv.set('sessions', all); }
    p = E.proves; const rvOld = await revalidate(E, ch); assert.equal(rvOld.status, 200, j(rvOld.body)); assert.equal(E.proves - p, 0, '옛 한 칸 레코드의 술어 증명을 쓰지 않았다');
    // 등록부 root 가 바뀌면: 재검증은 로그인 증명을, 거래 준비는 거래 증명을 저마다 새로 만든다 — 서로의 칸을 건드리지 않는다
    const O = browser(undefined, 'Y2lkLU9UMg'); await O.core.passkeyConnect({ credentialId: O.cid, s_u: O.salt });
    const o = await wlogin(O, 'g-other2'); assert.equal(o.r.status, 200, j(o.r.body)); assert.notEqual(o.r.body.regRoot, r.body.regRoot, '시험 전제: 가입이 등록부 root 를 바꿨다');
    p = E.proves; q = E.txProves; const rv4 = await revalidate(E, ch); assert.equal(rv4.status, 200, j(rv4.body)); assert.equal(E.proves - p, 1); assert.equal(E.txProves - q, 0, '재검증이 거래 증명을 만들었다'); assert.equal(rv4.body.regRoot, o.r.body.regRoot);
    assert.notEqual(String(rv4.body.publicSignals[PUB_INDEX.DISC_MASK]), '0', '새 root 의 재검증이 로그인의 술어를 싣지 않았다');
    s = await sessionOf(E, ch); assert.equal('proofCache' in s, false, '옛 칸이 남았다'); assert.deepEqual(Object.keys(s.proofCaches), [dk], `옛 칸을 그 술어의 칸으로 옮기지 않았다: ${j(Object.keys(s.proofCaches))}`);
    assert.equal(s.txProof.regRoot, r.body.regRoot, '재검증이 거래 증명의 칸을 건드렸다');
    p = E.proves; q = E.txProves; const tx3 = await E.core.prepareTx({ r_s: rs, to, value: '0' }); assert.equal(tx3.status, 200, j(tx3.body)); assert.equal(E.txProves - q, 1, '등록부 root 가 바뀌었는데 옛 거래 증명을 썼다'); assert.equal(E.proves - p, 1); assert.equal(tx3.body.regRoot, o.r.body.regRoot); assert.equal(tx3.body.cacheHit, false);
    s = await sessionOf(E, ch); assert.equal(s.txProof.regRoot, o.r.body.regRoot); assert.deepEqual(Object.keys(s.proofCaches), [dk], '거래 준비가 로그인 증명의 칸을 건드렸다');
    // 거래 준비 때 새로 만든 거래 증명의 용도는 'tx' 다(로그인 때 만들어 둔 것과 구별된다)
    assert.deepEqual((await E.core.proofs()).body.proofs.filter((x) => x.r_s === rs && x.kind === 'pi_tx').map((x) => x.purpose).sort(), ['tx', 'tx_prepared']);
    for (const e of Object.values(s.proofCaches)) assert.equal(e.regRoot, o.r.body.regRoot, '옛 root 의 칸이 남았다');
    // 시연의 "마지막 증명 그대로 다시 내기"(재검증): 서비스에 내는 것이므로 가장 최근 로그인 증명이다 — 거래 증명이 아니다
    const sk = await E.core.revalidate({ r_s: rs, skipSync: true, arid: info.arid, origin: info.origin });
    assert.equal(sk.status, 200, j(sk.body)); assert.deepEqual(sk.body.publicSignals.map(String), rv4.body.publicSignals.map(String));
    predCase = { ch, rs, to, dk, D };
  });
  // 2026-12-09(검토): 칸 상한 — 세션마다 4칸, 넘으면 가장 먼저 만든 칸부터 버린다.
  // 2026-12-25: 거래에 조건을 싣지 못하므로 술어를 바꾸는 길은 재검증이 다시 싣는 세션 레코드의 술어(loginPredicate)뿐이다 — 시험이 그 칸을 바꿔 가며 재검증한다. 거래 증명의 칸(txProof)은 이 상한과 무관하다
  await t('로그인 증명의 캐시 칸은 세션마다 4개까지: 술어 다섯(앞 사례의 술어 하나 + 새 술어 넷) → 4칸, 가장 먼저 만든 칸이 빠지고 마지막 술어는 남는다; 빠진 술어를 다시 청하면 새로 증명한다; 거래 증명의 칸은 그대로다', async () => {
    assert.ok(predCase, '시험 전제: 앞 사례의 술어 세션');
    const { ch, rs, dk, D: D0 } = predCase;
    let s = await sessionOf(E, ch); assert.deepEqual(Object.keys(s.proofCaches), [dk], '시험 전제: 칸 하나(로그인의 술어)');
    const tx0 = j(s.txProof);
    const setPred = async (disclose) => { const all = await E.kv.get('sessions'); all[rs].loginPredicate = { disclose, set: null }; await E.kv.set('sessions', all); };
    const D = (lo) => [{ lo: String(lo), hi: '2000' }, null, null, null];
    const made = [];
    for (const lo of [1901, 1902, 1903, 1904]) {
      const before = Object.keys((await sessionOf(E, ch)).proofCaches);
      await setPred(D(lo));
      const p = E.proves; const rv = await revalidate(E, ch);
      assert.equal(rv.status, 200, j(rv.body)); assert.equal(E.proves - p, 1, `새 술어(${lo})는 새로 증명한다`);
      const after = Object.keys((await sessionOf(E, ch)).proofCaches);
      made.push(after.find((k) => !before.includes(k)));
      assert.ok(after.length <= 4, `칸이 4개를 넘었다: ${after.length}`);
    }
    s = await sessionOf(E, ch); const keys = Object.keys(s.proofCaches);
    assert.equal(keys.length, 4, j(keys));
    assert.equal(keys.includes(dk), false, '가장 먼저 만든 칸이 남았다');
    assert.ok(keys.includes(made.at(-1)), '마지막으로 만든 칸이 없다'); assert.deepEqual(keys.slice().sort(), made.slice().sort());
    await setPred(D0);
    const p = E.proves; const rv = await revalidate(E, ch); assert.equal(rv.status, 200, j(rv.body)); assert.equal(E.proves - p, 1, '빠진 칸(로그인의 술어)을 다시 청했는데 새로 증명하지 않았다');
    s = await sessionOf(E, ch); assert.equal(Object.keys(s.proofCaches).length, 4); assert.equal(Object.keys(s.proofCaches).includes(made[0]), false, '그다음으로 오래된 칸이 빠지지 않았다');
    assert.equal(j(s.txProof), tx0, '로그인 증명의 칸을 채우는 동안 거래 증명의 칸이 바뀌었다');
  });
  // 2026-12-10(스펙 §15.2, Review Focus 2): 거절된 거래인데 체인을 못 읽어 사유를 가리지 못하면 지우지 않는다 — 다시 읽히면 그때 지운다
  await t('다른 세션 키의 거절 거래는 이 세션을 가리지 않는다; 되돌려진 거래인데 체인(sessionBound)을 못 읽으면 recordTx 가 rejected null — 세션이 남는다; 다시 읽히면 SessionBounded 로 가리고 기록에도 적는다(2026-12-18 부터 세션은 그때도 남는다)', async () => {
    const a = await wlogin(E, 'g-end'); assert.equal(a.v.status, 200, j(a.v.body));
    const rs = BigInt(a.ch.r_s).toString();
    const e = await E.core.endSession({ r_s: rs }); assert.equal(e.status, 200, j(e.body));
    // 2026-12-10 검토(F3): 같은 계정의 **다른 세션 키**가 낸 거절 거래로는 이 세션을 가리지도 지우지도 않는다(끝낸 세션이어도)
    assert.ok(endedCase?.rejectedTx, '시험 전제: 앞 사례의 다른 세션 키의 거절 거래');
    const other = await E.core.recordTx({ r_s: rs, txHash: endedCase.rejectedTx });
    assert.equal(other.status, 200, j(other.body)); assert.equal(other.body.status, 0);
    assert.equal(other.body.rejected, null, `다른 세션 키의 거래로 이 세션을 거절됐다고 했다: ${j(other.body)}`); assert.equal('sessionRemoved' in other.body, false);
    assert.ok(await sessionOf(E, a.ch), '다른 세션 키의 거래로 세션을 지웠다');
    const tx = await E.core.prepareTx({ r_s: rs, to: ethers.Wallet.createRandom().address, value: '0' }); assert.equal(tx.status, 200, j(tx.body));
    const relay = await rp.post('/api/mode3/relay', { to: tx.body.walletAddr, data: tx.body.calldata }, { Origin: wallet.origin });
    assert.equal(relay.status, 200, j(relay.body)); assert.equal(relay.body.rejected, 'SessionBounded');
    await provider.waitForTransaction(relay.body.txHash);
    let rec;
    try { E.chainFail = (p, x) => sessionBoundCall(p, x); rec = await E.core.recordTx({ r_s: rs, txHash: relay.body.txHash }); } finally { E.chainFail = null; }
    assert.equal(rec.status, 200, j(rec.body)); assert.equal(rec.body.status, 0); assert.equal(rec.body.ok, false);
    assert.equal(rec.body.rejected, null); assert.equal('sessionRemoved' in rec.body, false, j(rec.body));
    assert.ok(await sessionOf(E, a.ch), '사유를 가리지 못했는데 세션을 지웠다'); assert.notEqual(await E.kv.get(`sk:${rs}`), undefined);
    assert.equal((await txOf(E, relay.body.txHash)).rejected, null);
    // 셀프 피드백 4차 O4: 읽은 이름(SessionBounded)은 버리지 않는다 — 체인 상태로 확인하지 못한 이름(rejectedUnconfirmed)으로 답과 기록에 남는다
    assert.equal(rec.body.rejectedUnconfirmed, 'SessionBounded', j(rec.body)); assert.equal((await txOf(E, relay.body.txHash)).rejectedUnconfirmed, 'SessionBounded');
    // O4: status 0 인데 이름을 가리지 못한 줄은 다음 상태 읽기(status)가 다시 가린다 — recordTx 를 다시 부르지 않아도
    await E.core.status();
    assert.equal((await txOf(E, relay.body.txHash)).rejected, 'SessionBounded', '다음 상태 읽기가 이름을 다시 가리지 않았다');
    assert.equal((await txOf(E, relay.body.txHash)).rejectedUnconfirmed ?? null, null, '가린 뒤에도 "확인하지 못한 이름" 이 남았다');
    const rec2 = await E.core.recordTx({ r_s: rs, txHash: relay.body.txHash });
    assert.equal(rec2.status, 200, j(rec2.body)); assert.equal(rec2.body.rejected, 'SessionBounded'); assert.equal('sessionRemoved' in rec2.body, false);
    assert.ok(await sessionOf(E, a.ch), '거절을 가린 뒤 세션을 지웠다'); assert.notEqual(await E.kv.get(`sk:${rs}`), undefined);
    assert.equal((await txOf(E, relay.body.txHash)).rejected, 'SessionBounded', '다시 읽은 사유가 보낸 거래 기록에 적히지 않았다');
    // O4: 세션을 모르는 확인 전 줄(다른 탭이 세션을 지웠다 등)도 영수증을 읽을 때 되돌림 이름을 남긴다 — 상태로 확인할 수 없으니 확인하지 못한 이름으로.
    // 새 거래를 내지 않는다(계정의 분당 한도) — 같은 거절 거래를 기록에서 지우고, 이 브라우저에 없는 세션의 확인 전 줄로 다시 남긴다
    await E.kv.set('txs', ((await E.kv.get('txs')) ?? []).filter((x) => x.txHash !== relay.body.txHash));
    const noted = await E.core.noteSentTx({ r_s: '7', txHash: relay.body.txHash, wallet: tx.body.walletAddr }); assert.equal(noted.body.noted, true, j(noted.body));
    await E.core.status();
    const y = await txOf(E, relay.body.txHash); assert.equal(y.pending, undefined, j(y)); assert.equal(y.ok, false, j(y)); assert.equal(y.rejectedUnconfirmed, 'SessionBounded', `세션이 없는 줄이 이름을 버렸다: ${j(y)}`);
  });
  // 2026-12-10(스펙 §15.2): 유효 블록이 지난 세션을 지갑이 스스로 지우지 않는다 — 거래가 Expired 로 거절된 것을 본 뒤에 지웠다. 짧은 수명(ttlBlocks 12·grid 1)의 브라우저로 본다.
  // 2026-12-18(사용자 지시 — 로그아웃 버튼 전에는 로그인 유지): 거절을 본 뒤에도 지우지 않는다 — 다시 보내면 새 거래·같은 사유(2026-12-20 9부 M3)
  await t('만료: 유효 블록을 넘겨도 세션이 남는다(상태 읽기·거래 준비가 지우지 않는다) → 중계가 보내고 계정이 Expired 로 거절 → recordTx 가 rejected Expired·maxHeight, 세션은 남는다 → 다시 보내면 새 거래·같은 사유', async () => {
    const X = browser(undefined, 'Y2lkLUVYUA', Date.now, { cfg: { ttlBlocks: 12, heightGrid: 1 } }); await X.core.passkeyConnect({ credentialId: X.cid, s_u: X.salt });
    const a = await wlogin(X, 'g-exp'); assert.equal(a.r.status, 200, j(a.r.body)); assert.equal(a.v.status, 200, j(a.v.body));
    const rs = BigInt(a.ch.r_s).toString(), s = await sessionOf(X, a.ch);
    const mh = BigInt(s.credential.max_height);
    const head = BigInt(await provider.getBlockNumber()); assert.ok(mh - head <= 12n, `시험 전제: 짧은 수명(max_height ${mh}, head ${head})`);
    await provider.send('hardhat_mine', ['0x' + (mh - head + 1n).toString(16)]);
    await stack.relay();   // 하트비트를 한 번 올린다 — 등록부 root 의 나이(RootTooOld)가 아니라 만료로 거절되게
    assert.ok(BigInt(await provider.getBlockNumber()) > mh, '시험 전제: head > max_height');
    assert.ok((await X.core.status()).body.sessions[rs], '유효 블록이 지났다고 상태 읽기가 세션을 지웠다');
    const { relay, rec } = await relayTx(X, rs);
    assert.equal(relay.body.rejected, 'Expired', j(relay.body));
    assert.equal((await provider.getTransactionReceipt(relay.body.txHash)).status, 0);
    assert.equal(rec.status, 200, j(rec.body)); assert.equal(rec.body.status, 0); assert.equal(rec.body.ok, false);
    assert.equal(rec.body.rejected, 'Expired'); assert.equal(rec.body.maxHeight, mh.toString()); assert.equal('sessionRemoved' in rec.body, false, j(rec.body)); assert.equal('atNonce' in rec.body, false);
    assert.ok(await sessionOf(X, a.ch), '거절을 본 뒤 세션을 지웠다'); assert.notEqual(await X.kv.get(`sk:${rs}`), undefined);
    assert.equal((await txOf(X, relay.body.txHash)).rejected, 'Expired');
    const again = await relayTx(X, rs);   // 2026-12-20(9부 M3): 새 거래로 나가 다시 거절된다
    assert.equal('repeat' in again.relay.body, false, j(again.relay.body)); assert.notEqual(again.relay.body.txHash, relay.body.txHash); assert.equal(again.relay.body.rejected, 'Expired');
    assert.equal(again.rec.body.rejected, 'Expired', j(again.rec.body)); assert.equal(again.rec.body.maxHeight, mh.toString());
    assert.ok(await sessionOf(X, a.ch), '다시 보낸 뒤 세션을 지웠다');
    // 2026-12-20(9부 검토 A m-7 → 판정 N8): 체인에서 읽은 이름이 세 이름 가운데 하나면 그 이름의 판정만 본다 — 그 뒤 세션을 끝내도 Expired 로 되돌려진 거래가 SessionBounded 로 바뀌지 않는다
    const ended = await X.core.endSession({ r_s: rs }); assert.equal(ended.status, 200, j(ended.body));
    const later = await X.core.recordTx({ r_s: rs, txHash: relay.body.txHash });
    assert.equal(later.status, 200, j(later.body)); assert.equal(later.body.rejected, 'Expired', `끝낸 뒤 다시 읽은 Expired 거래가 다른 이름으로 보였다 — ${j(later.body)}`); assert.equal(later.body.maxHeight, mh.toString());
  });
  // ---- 2026-12-11 스펙 attr-save-retires-credential §5·§10 — "내 속성" 저장이 지금 자격증명을 등록부에서 내린다(rootWindow 0 스택). 그 자격증명의 세션 거래는 옛 증명
  //      그대로 나가 계정이 StaleRegistryRoot 로 거절하고, recordTx 가 그 거절을 체인에서 확인한 뒤 세션을 지운다. 정직한 경합(남의 변경으로 root 만 바뀜)은 지금처럼 다시 증명한다 ----
  const canonLog = new ethers.Contract(cia.logAddress, MODE3_ROOTS_ABI, cia.revProvider);
  const rootsNow = async () => ({ canonical: BigInt(await canonLog.regRoot()).toString(), mirror: BigInt(await cia.mirrorContract.regRoot()).toString() });
  const vaultSent = (b) => b.sent.filter((x) => x.url.endsWith('/cia/wrapper/vault'));
  const vaultRecv = (b) => b.recv.filter((x) => x.url.endsWith('/cia/wrapper/vault'));
  const acctOf = async (uid) => (await accounts()).find((a) => a.uid === uid);
  const newTx = (b, ch) => b.core.prepareTx({ r_s: BigInt(ch.r_s).toString(), to: ethers.Wallet.createRandom().address, value: '0' });
  /** 준비한 거래를 테스트가 직접 체인에 보낸다(중계를 거치지 않는다 — 되돌려질 거래도 가스 추정 없이) → 영수증. hardhat 은 되돌려진 거래의 eth_sendTransaction 을 오류로 답하되 해시를 싣는다. */
  const sendRaw = async (body) => {
    if (body.deployNeeded && (await provider.getCode(body.walletAddr)) === '0x') await (await outsider.sendTransaction({ to: body.factoryAddress, data: body.deployCalldata })).wait();
    let hash;
    try { hash = (await outsider.sendTransaction({ to: body.walletAddr, data: body.calldata, gasLimit: 3_000_000 })).hash; }
    catch (e) { hash = e?.error?.data?.txHash ?? e?.info?.error?.data?.txHash ?? null; if (!hash) throw e; }
    return provider.waitForTransaction(hash);
  };
  /** 테스트가 따로 읽는 되돌림 이름 — 같은 호출을 그 영수증의 블록 상태에 다시 건다(그 블록 번호로 돈다). 되돌려지지 않으면 null. */
  const revertOf = async (rc) => {
    const tx = await provider.getTransaction(rc.hash);
    try { await provider.call({ from: tx.from, to: tx.to, data: tx.data, blockTag: rc.blockNumber }); return null; }
    catch (e) { try { return walletInterface.parseError(e.data)?.name ?? null; } catch { return null; } }
  };
  /** fn 동안 거울 중계를 멈춘다 — 스택의 자동 중계(autoRelay)가 부르는 관리자 중계 요청만 아무것도 하지 않고 답하게 바꾼다(거울이 뒤처진 창을 만든다). */
  const holdRelay = async (fn) => {
    const orig = cia.adminPost;
    cia.adminPost = (p, ...rest) => (p === '/cia/admin/relay' ? Promise.resolve({ status: 200, body: { held: true } }) : orig.call(cia, p, ...rest));
    try { return await fn(); } finally { cia.adminPost = orig; }
  };
  const mirrorCaughtUp = async () => { for (let i = 0; i < 50; i++) { const r = await rootsNow(); if (r.canonical === r.mirror) return r; await sleep(200); } throw new Error('거울이 따라오지 않았다'); };
  let rt = null;
  await t('속성 저장이 지금 자격증명을 등록부에서 내린다: copy retired, 은퇴 요청의 prev 는 지금 자격증명 — 이 브라우저와 같은 패스키의 다른 기기의 저장소(등록·userCred·세션·세션 키·증명 캐시)는 그대로, 캐노니컬·거울 root 가 바뀌고(거울까지 기다림) 내 슬롯이 비었다', async () => {
    const SA = browser(undefined, 'Y2lkLVJUQQ'); await SA.core.passkeyConnect({ credentialId: SA.cid, s_u: SA.salt });
    const a = await wlogin(SA, 'g-retire'); assert.equal(a.r.status, 200, j(a.r.body)); assert.equal(a.v.status, 200, j(a.v.body));
    const SB = browser(SA.salt, SA.cid); await SB.core.passkeyConnect({ credentialId: SB.cid, s_u: SB.salt });
    const b = await wlogin(SB, 'g-retire'); assert.equal(b.r.status, 200, j(b.r.body)); assert.equal(b.v.status, 200, j(b.v.body));
    const cf = (await SA.kv.get('registration')).userCred.Cf_u, uid = uidOf(stub.provider, 'g-retire');
    assert.equal((await SB.kv.get('registration')).userCred.Cf_u, cf, '시험 전제: 다른 기기가 같은 자격증명으로 로그인했다(교체 없음)');
    assert.notEqual((await acctOf(uid)).registryLeaf, '0');
    const r0 = await rootsNow();
    const beforeA = await SA.dump(), beforeB = await SB.dump();
    const sv = await SA.core.wrapperAttrRecord({ profile: { birthYear: '1985', country: 'KR' } });
    assert.equal(sv.status, 200, j(sv.body)); assert.equal(sv.body.copy, 'retired', j(sv.body)); assert.equal('mirrorLag' in sv.body, false, j(sv.body)); assert.equal('notRetired' in sv.body, false, j(sv.body));
    assert.equal(await SA.dump(), beforeA, '저장이 이 브라우저의 저장소를 바꿨다'); assert.equal(await SB.dump(), beforeB, '저장이 다른 기기의 저장소를 바꿨다');
    const rq = vaultSent(SA).filter((x) => x.body.op === 'retire'); assert.equal(rq.length, 1); assert.equal(rq[0].body.prev, cf); assert.match(rq[0].body.sig, /^0x[0-9a-f]{130}$/);
    const acct = await acctOf(uid); assert.equal(acct.registryLeaf, '0', '내 슬롯이 비지 않았다'); assert.equal(acct.activeCf_u, null);
    const r1 = await rootsNow(); assert.notEqual(r1.canonical, r0.canonical, '캐노니컬 root 가 그대로다'); assert.equal(r1.mirror, r1.canonical, '저장이 거울 반영을 기다리지 않았다');
    rt = { SA, SB, a, b, cf, uid };
  });
  await t('저장 뒤 그 세션의 거래 준비: 200 + expectReject StaleRegistryRoot — 증명 호출 0회, 호출 데이터의 REG_ROOT 는 로그인 때의 옛 root, 세션은 남는다; 같은 패스키의 다른 기기의 세션도 같다', async () => {
    assert.ok(rt, '시험 전제: 앞 사례');
    for (const [B, x] of [[rt.SA, rt.a], [rt.SB, rt.b]]) {
      const p0 = B.proves; const tx = await newTx(B, x.ch);
      assert.equal(tx.status, 200, j(tx.body)); assert.equal(tx.body.expectReject, 'StaleRegistryRoot', j(tx.body)); assert.equal(B.proves - p0, 0, '내려간 자격증명으로 증명을 새로 만들었다');
      assert.equal(String(decodeExecuteCalldata(tx.body.calldata).pub[TX_PUB_INDEX.REG_ROOT]), x.r.body.regRoot); assert.equal(tx.body.regRoot, x.r.body.regRoot);
      assert.ok(await sessionOf(B, x.ch), '거래 준비가 세션을 지웠다');
      x.tx = tx.body;
    }
  });
  // 2026-12-18(사용자 지시 — 로그아웃 버튼 전에는 로그인 유지): 거절을 본 뒤에도 세션·세션 키·옛 증명 캐시가 남는다 — 다시 준비하면 같은 옛 증명 길(expectReject)이고,
  // 중계로 보내면 처음 한 번은 보내고 그다음은 repeat(같은 해시) — recordTx 가 같은 사유를 다시 가린다
  await t('그 거래를 체인에 보내면 StaleRegistryRoot 로 되돌려진다 → recordTx 가 rejected StaleRegistryRoot 를 보낸 거래 기록에 남기고 세션·세션 키는 남는다 → 다시 준비해도 옛 증명(증명 0회)·expectReject, 중계는 누를 때마다 새 거래로 보낸다', async () => {
    const { SA, a } = rt, rs = BigInt(a.ch.r_s).toString();
    const rc = await sendRaw(a.tx); assert.equal(rc.status, 0, '내려간 자격증명의 거래가 실행됐다'); assert.equal(await revertOf(rc), 'StaleRegistryRoot');
    const rec = await SA.core.recordTx({ r_s: rs, txHash: rc.hash });
    assert.equal(rec.status, 200, j(rec.body)); assert.equal(rec.body.status, 0); assert.equal(rec.body.ok, false);
    assert.equal(rec.body.rejected, 'StaleRegistryRoot'); assert.equal('sessionRemoved' in rec.body, false, j(rec.body));
    assert.ok(await sessionOf(SA, a.ch), '거절을 본 뒤 세션을 지웠다'); assert.notEqual(await SA.kv.get(`sk:${rs}`), undefined, '거절을 본 뒤 세션 키 암호문을 지웠다');
    assert.equal((await txOf(SA, rc.hash)).rejected, 'StaleRegistryRoot');
    // 다시 준비 → 옛 거래 증명 캐시(txProof)가 남아 같은 길 → 중계: 첫 번째는 보내고(이 세션 키로는 중계가 처음 보는 거절), 두 번째는 repeat
    const sendVia = async () => {
      const p0 = SA.proves, t2 = await newTx(SA, a.ch); assert.equal(t2.status, 200, j(t2.body)); assert.equal(t2.body.expectReject, 'StaleRegistryRoot', j(t2.body)); assert.equal(SA.proves - p0, 0, '옛 증명 캐시가 없어 새로 증명했다');
      const r2 = await rp.post('/api/mode3/relay', { to: t2.body.walletAddr, data: t2.body.calldata, expectReject: t2.body.expectReject }, { Origin: wallet.origin });
      assert.equal(r2.status, 200, j(r2.body)); assert.equal(r2.body.rejected, 'StaleRegistryRoot', j(r2.body));
      let rr = { status: 202 }; for (let i = 0; i < 30 && rr.status === 202; i++) { rr = await SA.core.recordTx({ r_s: rs, txHash: r2.body.txHash }); if (rr.status === 202) await sleep(300); }
      assert.equal(rr.status, 200, j(rr.body)); assert.equal(rr.body.rejected, 'StaleRegistryRoot', j(rr.body));
      return r2.body;
    };
    const first = await sendVia(), second = await sendVia();   // 2026-12-20(9부 M3): 둘 다 새 거래(그전에는 둘째가 처음 해시의 repeat)
    assert.equal(first.repeat, undefined, j(first)); assert.equal(second.repeat, undefined, j(second)); assert.notEqual(second.txHash, first.txHash, '다시 보낸 거절이 처음 거래를 돌려줬다');
    assert.ok(await sessionOf(SA, a.ch), '다시 보낸 뒤 세션을 지웠다');
  });
  // 2026-12-14(셀프 피드백 3 F1): 이 로그인이 지우는 것은 같은 서비스의 옛 세션뿐이다(서비스 하나에 세션 하나) — 다른 서비스의 세션은 남아 다음 거래가 체인에서 거절된다(아래 "다른 서비스의 세션은 남는다" 사례들)
  await t('저장 뒤 로그인(다른 기기): 임시 사본의 새 속성으로 새 자격증명을 올리고, 같은 서비스의 옛 세션은 새 세션이 바꾼다(서비스 하나에 세션 하나) — 새 세션의 거래는 표시 없이 체인이 실행한다', async () => {
    const { SB, b, cf, uid } = rt;
    const n = await wlogin(SB, 'g-retire'); assert.equal(n.r.status, 200, j(n.r.body)); assert.equal(n.v.status, 200, j(n.v.body));
    const reg = await SB.kv.get('registration'); assert.equal(reg.profile.birthYear, '1985', '임시 사본의 속성을 쓰지 않았다'); assert.notEqual(reg.userCred.Cf_u, cf);
    assert.equal(await sessionOf(SB, b.ch), undefined, '같은 서비스의 옛 세션을 새 세션이 바꾸지 않았다');
    assert.equal((await acctOf(uid)).activeCf_u, reg.userCred.Cf_u);
    const tx = await newTx(SB, n.ch); assert.equal(tx.status, 200, j(tx.body)); assert.equal('expectReject' in tx.body, false, j(tx.body));
    assert.equal((await sendRaw(tx.body)).status, 1);
    rt.cfN = reg.userCred.Cf_u;
  });
  await t('cred_changed(Review Focus 3): 은퇴 요청이 가기 직전 다른 기기가 저장·로그인으로 자격증명을 바꾸면 409 cred_changed — 저장은 다시 읽어 새 자격증명(prev)으로 내린다; 그 다른 기기의 새 세션도 옛 증명 길을 탄다', async () => {
    const { SA, SB, uid } = rt;
    let hooked = null;
    SA.beforeSend = async (u, body) => {
      if (hooked || !u.endsWith('/cia/wrapper/vault') || body.op !== 'retire') return;
      hooked = { prev: body.prev };
      const s2 = await SB.core.wrapperAttrRecord({ profile: { birthYear: '1999', country: 'KR' } }); assert.equal(s2.body.copy, 'retired', j(s2.body));
      hooked.login = await wlogin(SB, 'g-retire'); assert.equal(hooked.login.r.status, 200, j(hooked.login.r.body));
    };
    const s0 = vaultSent(SA).length;
    let sv; try { sv = await SA.core.wrapperAttrRecord({ profile: { birthYear: '1970', country: 'KR' } }); } finally { SA.beforeSend = null; }
    assert.ok(hooked?.login, '시험 전제: 은퇴 요청 앞에서 다른 기기가 로그인했다');
    assert.equal(sv.status, 200, j(sv.body)); assert.equal(sv.body.copy, 'retired', j(sv.body));
    const sent = vaultSent(SA).slice(s0), recv = vaultRecv(SA).slice(s0);
    const ri = sent.map((x, i) => (x.body.op === 'retire' ? i : -1)).filter((i) => i >= 0);
    // 첫 은퇴 요청의 시각은 갈고리(다른 기기의 저장)보다 먼저 정해져 서버가 409 vault_stale 로 답한다 — vaultCall 이 서버 시각으로 한 번 다시 보내고, 그 요청이 cred_changed 를 받는다
    const verdicts = ri.map((i) => (recv[i].status === 200 ? 'ok' : recv[i].body?.reason));
    assert.deepEqual(verdicts.filter((x) => x !== 'vault_stale'), ['cred_changed', 'ok'], j([sent.map((x) => x.body.op), verdicts]));
    const changed = ri.find((i) => recv[i].body?.reason === 'cred_changed'), last = ri.at(-1);
    assert.ok(changed < last && ri.slice(ri.indexOf(changed) + 1).every((i) => i === last), '다시 읽기(get) 없이 같은 prev 로 다시 내렸다');
    assert.ok(sent.slice(changed + 1, last).some((x) => x.body.op === 'get'), 'cred_changed 뒤 사본을 다시 읽지 않았다');
    const cfB = (await SB.kv.get('registration')).userCred.Cf_u;
    assert.equal(sent[changed].body.prev, rt.cfN, '처음 은퇴 요청의 prev 가 그때의 자격증명(다른 기기가 앞 사례에서 올린 것)이 아니다');
    assert.equal(sent[last].body.prev, cfB, '다시 읽은 뒤의 prev 가 다른 기기의 새 자격증명이 아니다');
    assert.equal((await acctOf(uid)).registryLeaf, '0');
    const tx = await newTx(SB, hooked.login.ch); assert.equal(tx.status, 200, j(tx.body)); assert.equal(tx.body.expectReject, 'StaleRegistryRoot', j(tx.body));
  });
  await t('내릴 것이 없는 저장: 한 번도 로그인하지 않은 계정은 지금처럼 unknown(은퇴 요청 없음) · 이미 내려간 계정의 다른 값은 stored(임시 사본만, 은퇴 없음) · 같은 값의 다시 저장은 올리는 요청도 없다', async () => {
    const N = browser(undefined, 'Y2lkLU5FVw'); await N.core.passkeyConnect({ credentialId: N.cid, s_u: N.salt });
    const x = await N.core.wrapperAttrRecord({ profile: { birthYear: '1991', country: 'KR' } });
    assert.equal(x.status, 200, j(x.body)); assert.equal(x.body.copy, 'unknown', j(x.body)); assert.equal(x.body.registered, false);
    assert.equal(vaultSent(N).some((q) => q.body.op === 'retire'), false, '계정이 없는데 은퇴 요청을 보냈다');
    const { SA, uid } = rt; assert.equal((await acctOf(uid)).registryLeaf, '0', '시험 전제: 이 계정에 살아 있는 자격증명이 없다');
    const root0 = await rootsNow(), s0 = vaultSent(SA).length;
    const y = await SA.core.wrapperAttrRecord({ profile: { birthYear: '1971', country: 'KR' } });
    assert.equal(y.status, 200, j(y.body)); assert.equal(y.body.copy, 'stored', j(y.body));
    assert.deepEqual(vaultSent(SA).slice(s0).map((q) => q.body.op), ['get', 'put']);
    const s1 = vaultSent(SA).length;
    const z = await SA.core.wrapperAttrRecord({ profile: { birthYear: '1971', country: 'KR' } });
    assert.equal(z.status, 200, j(z.body)); assert.equal(z.body.copy, 'stored', j(z.body));
    assert.deepEqual(vaultSent(SA).slice(s1).map((q) => q.body.op), ['get'], '같은 값인데 올렸다');
    assert.deepEqual(await rootsNow(), root0, '내릴 것이 없는 저장이 등록부를 바꿨다');
  });
  await t('거울이 뒤처진 동안(Review Focus 2): 저장은 거울을 기다리다 시간을 넘기면 copy retired + mirrorLag — 그 세션의 거래 준비는 503 registry_unpublished(세션 남음·증명 0회), 거울이 따라오면 200 + expectReject', async () => {
    const L = browser(undefined, 'Y2lkLUxBRw', Date.now, { cfg: { mirrorWaitMs: 1500 } }); await L.core.passkeyConnect({ credentialId: L.cid, s_u: L.salt });
    const a = await wlogin(L, 'g-lag'); assert.equal(a.r.status, 200, j(a.r.body)); assert.equal(a.v.status, 200, j(a.v.body));
    const sv = await holdRelay(async () => {
      const x = await L.core.wrapperAttrRecord({ profile: { birthYear: '1984', country: 'KR' } });
      const r = await rootsNow(); assert.notEqual(r.canonical, r.mirror, '시험 전제: 거울이 뒤처졌다');
      const p0 = L.proves; const tx = await newTx(L, a.ch);
      assert.equal(tx.status, 503, j(tx.body)); assert.equal(tx.body.reason, 'registry_unpublished'); assert.equal(L.proves - p0, 0);
      assert.ok(await sessionOf(L, a.ch), '거울을 기다리는 동안 세션을 지웠다');
      return x;
    });
    assert.equal(sv.status, 200, j(sv.body)); assert.equal(sv.body.copy, 'retired', j(sv.body)); assert.equal(sv.body.mirrorLag, true, j(sv.body));
    await stack.relayIfBehind(); await mirrorCaughtUp();
    const tx = await newTx(L, a.ch); assert.equal(tx.status, 200, j(tx.body)); assert.equal(tx.body.expectReject, 'StaleRegistryRoot');
  });
  let honest = null;
  // 다른 사용자(U)는 H 보다 먼저 가입한다 — U 가 H 뒤에 처음 가입한 새 슬롯을 저장으로 비우면 등록부가 H 의 로그인 때와 **같은 트리**로 돌아가 root 가 그대로다(아래 둘째 장면)
  await t('정직한 경합(Review Focus 1): 다른 사용자의 속성 저장으로 root 만 바뀐 세션 — 거래 준비가 새 증명 1회·expectReject 없음, 체인이 실행하고 세션이 남는다; 남의 가입 뒤 저장으로 root 가 예전 값으로 돌아오면 그 root 의 캐시 증명을 그대로 쓴다(표시 없음·실행)', async () => {
    const U = browser(undefined, 'Y2lkLVVTUg'); await U.core.passkeyConnect({ credentialId: U.cid, s_u: U.salt });
    assert.equal((await wlogin(U, 'g-saver')).r.status, 200);
    const H = browser(undefined, 'Y2lkLUhPTg'); await H.core.passkeyConnect({ credentialId: H.cid, s_u: H.salt });
    const h = await wlogin(H, 'g-honest'); assert.equal(h.r.status, 200, j(h.r.body)); assert.equal(h.v.status, 200, j(h.v.body));
    const rs = BigInt(h.ch.r_s).toString();
    const sv = await U.core.wrapperAttrRecord({ profile: { birthYear: '1977', country: 'KR' } }); assert.equal(sv.body.copy, 'retired', j(sv.body));
    const r1 = await rootsNow(); assert.notEqual(r1.mirror, h.r.body.regRoot, '시험 전제: 다른 사용자의 저장이 H 의 로그인 root 를 바꿨다');
    let p0 = H.proves; const tx = await newTx(H, h.ch);
    assert.equal(tx.status, 200, j(tx.body)); assert.equal('expectReject' in tx.body, false, j(tx.body)); assert.equal(H.proves - p0, 1, '새 root 로 다시 증명하지 않았다'); assert.equal(tx.body.regRoot, r1.mirror);
    const rc = await sendRaw(tx.body); assert.equal(rc.status, 1);
    const rec = await H.core.recordTx({ r_s: rs, txHash: rc.hash }); assert.equal(rec.body.ok, true, j(rec.body)); assert.equal(rec.body.rejected, null);
    assert.ok(await sessionOf(H, h.ch));
    // 둘째 장면: 새 사용자 W 가 가입(root r2)한 뒤 저장으로 제 슬롯을 비우면 트리가 r1 로 돌아온다 — H 의 캐시(r1)가 지금 root 의 증명이라 새로 만들지 않고, 체인이 실행한다
    const W = browser(undefined, 'Y2lkLVdTVg'); await W.core.passkeyConnect({ credentialId: W.cid, s_u: W.salt });
    assert.equal((await wlogin(W, 'g-saver2')).r.status, 200); assert.notEqual((await rootsNow()).mirror, r1.mirror, '시험 전제: 가입이 root 를 바꿨다');
    assert.equal((await W.core.wrapperAttrRecord({ profile: { birthYear: '1976', country: 'KR' } })).body.copy, 'retired');
    assert.equal((await rootsNow()).mirror, r1.mirror, '시험 전제: 새 슬롯을 비운 저장이 root 를 가입 전 값으로 되돌렸다');
    p0 = H.proves; const tx2 = await newTx(H, h.ch);
    assert.equal(tx2.status, 200, j(tx2.body)); assert.equal('expectReject' in tx2.body, false, j(tx2.body)); assert.equal(H.proves - p0, 0); assert.equal(tx2.body.cacheHit, true); assert.equal(tx2.body.regRoot, r1.mirror);
    assert.equal((await sendRaw(tx2.body)).status, 1, '지금 root 의 캐시 증명인데 체인이 거절했다');
    honest = { H, h };
  });
  // 2026-12-22(사용자 결정 D3): 둘째 시도가 체인에서 거절되면 그 거절을 "자격증명이 내려갔다" 가 아니라 "증명을 만든 사이 등록부가 바뀌었다" 로 가린다 —
  // rejected StaleRegistryRoot + staleRaced(이 세션의 리프가 캐노니컬 등록부에 그대로). 그전에는 rejected null + rejectedUnconfirmed(까닭을 확인하지 못함)였다
  await t('정직한 경합의 실패 영수증(Review Focus 1·D3): 준비해 둔 거래를 다른 사용자의 가입 뒤에 보내면 StaleRegistryRoot 로 되돌려지고 recordTx 는 rejected StaleRegistryRoot + staleRaced — 세션이 남고 다시 준비하면 실행된다', async () => {
    assert.ok(honest, '시험 전제: 앞 사례'); const { H, h } = honest, rs = BigInt(h.ch.r_s).toString();
    const tx = await newTx(H, h.ch); assert.equal(tx.status, 200, j(tx.body)); assert.equal('expectReject' in tx.body, false);
    const O = browser(undefined, 'Y2lkLUhPTjI'); await O.core.passkeyConnect({ credentialId: O.cid, s_u: O.salt });
    assert.equal((await wlogin(O, 'g-honest-o')).r.status, 200);
    await mirrorCaughtUp();
    const rc = await sendRaw(tx.body); assert.equal(rc.status, 0, '시험 전제: 옛 root 의 거래가 되돌려졌다'); assert.equal(await revertOf(rc), 'StaleRegistryRoot');
    const rec = await H.core.recordTx({ r_s: rs, txHash: rc.hash });
    assert.equal(rec.status, 200, j(rec.body)); assert.equal(rec.body.ok, false); assert.equal('sessionRemoved' in rec.body, false, j(rec.body));
    assert.equal(rec.body.rejected, 'StaleRegistryRoot', j(rec.body)); assert.equal(rec.body.staleRaced, true, `경합의 거절을 가리지 않았다: ${j(rec.body)}`); assert.equal('rejectedUnconfirmed' in rec.body, false, j(rec.body));
    { const row = (await H.kv.get('txs')).find((x) => x.txHash === rc.hash); assert.equal(row?.rejected, 'StaleRegistryRoot', j(row)); assert.equal(row?.staleRaced, true, j(row)); }
    assert.ok(await sessionOf(H, h.ch), '정직한 경합의 실패로 세션을 지웠다'); assert.notEqual(await H.kv.get(`sk:${rs}`), undefined);
    const tx2 = await newTx(H, h.ch); assert.equal(tx2.status, 200, j(tx2.body)); assert.equal('expectReject' in tx2.body, false);
    assert.equal((await sendRaw(tx2.body)).status, 1);
  });
  await t('관리자의 계정 폐기 뒤 그 세션(D7): 거래 준비가 옛 증명 + expectReject → 체인이 StaleRegistryRoot 로 거절 → recordTx 가 그 사유를 가리고 세션은 남는다(2026-12-18)', async () => {
    const V = browser(undefined, 'Y2lkLVJWSw'); await V.core.passkeyConnect({ credentialId: V.cid, s_u: V.salt });
    const v = await wlogin(V, 'g-revoked'); assert.equal(v.r.status, 200, j(v.r.body)); assert.equal(v.v.status, 200, j(v.v.body));
    const rv = await cia.adminPost('/cia/revoke', { scope: 'account', uid: uidOf(stub.provider, 'g-revoked') }); assert.equal(rv.status, 200, j(rv.body));
    await mirrorCaughtUp();
    const tx = await newTx(V, v.ch); assert.equal(tx.status, 200, j(tx.body)); assert.equal(tx.body.expectReject, 'StaleRegistryRoot', j(tx.body));
    const rc = await sendRaw(tx.body); assert.equal(rc.status, 0); assert.equal(await revertOf(rc), 'StaleRegistryRoot');
    const rec = await V.core.recordTx({ r_s: BigInt(v.ch.r_s).toString(), txHash: rc.hash });
    assert.equal(rec.body.rejected, 'StaleRegistryRoot', j(rec.body)); assert.equal('sessionRemoved' in rec.body, false, j(rec.body)); assert.ok(await sessionOf(V, v.ch), '거절을 본 뒤 세션을 지웠다');
  });
  await t('게시가 실패하면(Review Focus 4): copy failed·notRetired publish_failed — 등록부는 그대로이고 그 세션의 거래는 표시 없이 준비된다', async () => {
    const P = browser(undefined, 'Y2lkLVBGQQ'); await P.core.passkeyConnect({ credentialId: P.cid, s_u: P.salt });
    const p = await wlogin(P, 'g-pubfail'); assert.equal(p.r.status, 200, j(p.r.body));
    const uid = uidOf(stub.provider, 'g-pubfail'), leaf0 = (await acctOf(uid)).registryLeaf, root0 = await rootsNow();
    const bal = await provider.getBalance(cia.ethAddress);
    let sv;
    try { await provider.send('hardhat_setBalance', [cia.ethAddress, '0x0']); sv = await P.core.wrapperAttrRecord({ profile: { birthYear: '1983', country: 'KR' } }); }
    finally { await provider.send('hardhat_setBalance', [cia.ethAddress, ethers.toQuantity(bal)]); }
    assert.equal(sv.status, 200, j(sv.body)); assert.equal(sv.body.copy, 'failed', j(sv.body)); assert.equal(sv.body.notRetired, 'publish_failed', j(sv.body));
    assert.equal((await acctOf(uid)).registryLeaf, leaf0, '게시가 실패했는데 슬롯이 비었다'); assert.deepEqual(await rootsNow(), root0);
    const tx = await newTx(P, p.ch); assert.equal(tx.status, 200, j(tx.body)); assert.equal('expectReject' in tx.body, false, j(tx.body));
  });
  // 2026-12-12(최종 검토 M-3): 은퇴 요청의 답이 시간 안에 오지 않으면(30초 — 원격 RPC 가 느려 게시가 길다) 지갑은 다시 읽고 같은 prev 로 다시 은퇴를 보낸다. 서버의 계정 줄에서
  // 첫 요청이 먼저 끝나면 둘째의 답은 200 retired:false(서버에 살아 있는 자격증명이 없다)다 — 실제로는 내려갔다. 여기서는 첫 요청이 늦게 닿는 것으로 흉내 낸다(첫 요청을 붙잡아 두었다가
  // 둘째 요청 바로 앞에 서버로 보낸다). 지갑은 캐노니컬을 한 번 다시 읽어 리프가 없으면 retired 로 본다 — 거짓 덧붙임("등록부에는 아직 반영하지 못했습니다")을 내지 않는다
  await t('은퇴의 답을 잃은 뒤 다시 보낸 은퇴가 200 retired:false(M-3): 캐노니컬에서 내 리프가 없으면 copy retired·notRetired 없음 — 거울까지 기다리고, 그 세션의 거래 준비는 expectReject', async () => {
    const T = browser(undefined, 'Y2lkLVRNTw'); await T.core.passkeyConnect({ credentialId: T.cid, s_u: T.salt });
    const a = await wlogin(T, 'g-lost'); assert.equal(a.r.status, 200, j(a.r.body)); assert.equal(a.v.status, 200, j(a.v.body));
    const uid = uidOf(stub.provider, 'g-lost'); assert.notEqual((await acctOf(uid)).registryLeaf, '0', '시험 전제: 살아 있는 자격증명');
    let n = 0; const held = {};
    T.beforeSend = async (u, body) => {
      if (!u.endsWith('/cia/wrapper/vault') || body.op !== 'retire') return;
      n++;
      if (n === 1) { held.u = u; held.body = body; throw new TypeError('fetch failed(테스트 — 첫 은퇴 요청의 답을 잃었다)'); }
      if (n === 2) { const res = await globalThis.fetch(held.u, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(held.body) }); held.status = res.status; held.res = await res.json().catch(() => null); }
    };
    let sv; try { sv = await T.core.wrapperAttrRecord({ profile: { birthYear: '1982', country: 'KR' } }); } finally { T.beforeSend = null; }
    assert.equal(n, 2, `시험 전제: 은퇴 요청이 두 번 갔다(${n})`); assert.equal(held.status, 200, j(held.res)); assert.equal(held.res?.retired, true, `시험 전제: 늦게 닿은 첫 요청이 내렸다: ${j(held.res)}`);
    const last = vaultRecv(T).filter((x) => x.body && typeof x.body === 'object' && 'retired' in x.body).at(-1);
    assert.equal(last?.body?.retired, false, `시험 전제: 둘째 답은 retired:false: ${j(last)}`);
    assert.equal(sv.status, 200, j(sv.body)); assert.equal(sv.body.copy, 'retired', j(sv.body)); assert.equal('notRetired' in sv.body, false, j(sv.body)); assert.equal('mirrorLag' in sv.body, false, j(sv.body));
    assert.equal((await acctOf(uid)).registryLeaf, '0');
    const r1 = await rootsNow(); assert.equal(r1.mirror, r1.canonical, '저장이 거울 반영을 기다리지 않았다');
    const tx = await newTx(T, a.ch); assert.equal(tx.status, 200, j(tx.body)); assert.equal(tx.body.expectReject, 'StaleRegistryRoot', j(tx.body));
  });
  // 2026-12-12(최종 검토 M-8(d), Task 2 M-5 의 남은 절반): 팩토리 rootWindow 가 0 보다 큰 서비스 — 자격증명이 내려가도 계정이 옛 root 를 창 동안 받는다. 그 창 안에서 옛 증명을 보내면
  // 실행돼 버리므로 지갑은 옛 증명 거래를 내지 않고 지금처럼 403 revoked(세션을 지운다)다 — 표시(expectReject)가 붙은 거래가 중계로 가지 않는다
  await t('창 > 0 인 서비스(M-8(d) — rootWindow 20): 속성 저장 뒤 창 안의 옛 세션 거래 준비는 403 revoked·expectReject 없음·증명 0회 — 세션을 지운다', async () => {
    const rpW = stack.rps[1];
    let iw = (await rpW.get('/api/mode3/rp_info')).body;
    for (let i = 0; i < 50 && !(iw.active && iw.factoryAddress); i++) { await sleep(200); iw = (await rpW.get('/api/mode3/rp_info')).body; }
    assert.equal(BigInt(await factoryAt(iw.factoryAddress, provider).rootWindow()), 20n, '시험 전제: 둘째 서비스의 팩토리 rootWindow 20');
    const W = browser(undefined, 'Y2lkLVcyMA'); await W.core.passkeyConnect({ credentialId: W.cid, s_u: W.salt });
    const bg = await W.core.wrapperBegin(); assert.equal(bg.status, 200, j(bg.body));
    const ch = (await rpW.post('/api/mode3/challenge')).body;
    const r = await W.core.wrapperLogin({ arid: iw.arid, origin: iw.origin, cert_s: iw.cert_s, pk_trace: iw.pk_trace, r_s: ch.r_s, r_rp: ch.r_rp, allowAgent: '0', factoryAddress: iw.factoryAddress },
      { idToken: await mint('g-win20', bg.body.googleNonce), verifiedOrigin: iw.origin, googleMs: 1 });
    assert.equal(r.status, 200, j(r.body));
    const v = await rpW.post('/api/mode3/login', { proof: r.body.proof, publicSignals: r.body.publicSignals, sig: r.body.sig, r_s: ch.r_s }); assert.equal(v.status, 200, j(v.body));
    const sv = await W.core.wrapperAttrRecord({ profile: { birthYear: '1981', country: 'KR' } }); assert.equal(sv.body.copy, 'retired', j(sv.body));
    const p0 = W.proves; const tx = await W.core.prepareTx({ r_s: BigInt(ch.r_s).toString(), to: ethers.Wallet.createRandom().address, value: '0' });
    assert.equal(tx.status, 403, j(tx.body)); assert.equal(tx.body.reason, 'revoked', j(tx.body)); assert.equal('expectReject' in tx.body, false, j(tx.body)); assert.equal(W.proves - p0, 0, '내려간 자격증명으로 증명을 새로 만들었다');
    assert.ok(await sessionOf(W, ch), '창 안의 revoked 로 세션을 지웠다(2026-12-18 부터 남는다)');
  });
  // 2026-12-11 Task 2 검토 I-1: 조건 서비스(술어 로그인)의 세션 — 옛 증명 거래는 실은 증명의 술어로 서명해야 계정이 BadSignature 가 아니라 StaleRegistryRoot 로 거절한다
  /** 술어(D)를 건 로그인 — 처음이면 그 속성으로 등록한다(속성 기록을 먼저 만든다). → { r, ch } */
  const predLogin = async (b, sub, D, profile) => {
    const rec = await b.core.wrapperAttrRecord({ profile }); assert.equal(rec.status, 200, j(rec.body));
    const bg = await b.core.wrapperBegin(); assert.equal(bg.status, 200, j(bg.body));
    const ch = await challenge();
    const r = await b.core.wrapperLogin({ ...loginBody(ch), disclose: D }, { idToken: await mint(sub, bg.body.googleNonce), verifiedOrigin: info.origin, profile: rec.body.profile, recordAuid: rec.body.auid });
    assert.equal(r.status, 200, j(r.body)); assert.notEqual(String(r.body.publicSignals[PUB_INDEX.DISC_MASK]), '0', '시험 전제: 로그인 증명에 술어가 있다');
    return { r, ch };
  };
  /** 준비한 거래를 지금 상태에 걸어 본 되돌림 이름(보내지 않는다 — 계정이 배포돼 있어야 한다). */
  const callRevert = async (body) => { try { await provider.call({ to: body.walletAddr, data: body.calldata }); return null; } catch (e) { try { return walletInterface.parseError(e.data)?.name ?? null; } catch { return null; } } };
  const PRED = [{ lo: '1900', hi: '2000' }];
  await t('조건 서비스의 세션(검토 I-1 → 2026-12-25): 술어 로그인 → 속성 저장 → 출금 준비 → 200 + expectReject, 실은 것은 로그인 때 만들어 둔 거래 증명(아홉 칸 — 로그인의 술어 증명이 아니다)이고 서명이 그 증명과 맞는다 — 체인이 StaleRegistryRoot(BadSignature 아님)로 거절하고 세션은 남는다', async () => {
    const Q = browser(undefined, 'Y2lkLVBSRA'); await Q.core.passkeyConnect({ credentialId: Q.cid, s_u: Q.salt });
    const { r, ch } = await predLogin(Q, 'g-pred', PRED, { birthYear: '1990', country: 'KR' });
    const s0 = await sessionOf(Q, ch);
    assert.deepEqual(Object.keys(s0.proofCaches).filter((k) => k === '0'), [], '시험 전제: 세션에 술어 없는 로그인 증명 칸이 없다');
    assert.equal(s0.txProof?.regRoot, r.body.regRoot, '시험 전제: 로그인이 거래 증명을 만들어 두었다');
    assert.equal((await Q.core.wrapperAttrRecord({ profile: { birthYear: '1985', country: 'KR' } })).body.copy, 'retired');
    const p0 = Q.proves; const tx = await newTx(Q, ch);
    assert.equal(tx.status, 200, j(tx.body)); assert.equal(tx.body.expectReject, 'StaleRegistryRoot', j(tx.body)); assert.equal(Q.proves - p0, 0);
    const dec = decodeExecuteCalldata(tx.body.calldata);
    assert.equal(dec.pub.length, TX_PUB_INDEX.COUNT);
    assert.deepEqual(dec.pub.map(String), s0.txProof.publicSignals.map(String), '옛 증명이 로그인 때의 거래 증명이 아니다');
    assert.notDeepEqual(dec.pub.map(String), r.body.publicSignals.map(String), '거래에 로그인 증명의 공개 입력이 실렸다');
    assert.equal(executeSigOk({ chainId, wallet: tx.body.walletAddr, dec }), true, '세션 키 서명이 실은 증명과 맞지 않는다');
    const rc = await sendRaw(tx.body); assert.equal(rc.status, 0); assert.equal(await revertOf(rc), 'StaleRegistryRoot');
    const rec = await Q.core.recordTx({ r_s: BigInt(ch.r_s).toString(), txHash: rc.hash });
    assert.equal(rec.body.rejected, 'StaleRegistryRoot', j(rec.body)); assert.equal('sessionRemoved' in rec.body, false, j(rec.body)); assert.ok(await sessionOf(Q, ch), '거절을 본 뒤 세션을 지웠다');
  });
  await t('조건 서비스의 세션, 속성 저장 뒤(2026-12-25): 조건을 실은 거래 요청은 tx_disclosure_removed(증명 0회·표시 없음), 조건 없는 거래는 옛 거래 증명 + expectReject 이고 계정이 StaleRegistryRoot 로 거절한다; 거래 증명 캐시가 없는 세션은 로그인 증명 칸이 남아 있어도 403 revoked(로그인 증명을 체인에 내지 않는다)', async () => {
    const Q2 = browser(undefined, 'Y2lkLVBSRDI'); await Q2.core.passkeyConnect({ credentialId: Q2.cid, s_u: Q2.salt });
    const { r, ch } = await predLogin(Q2, 'g-pred2', PRED, { birthYear: '1990', country: 'KR' });
    const s2 = await sessionOf(Q2, ch); assert.equal(Object.keys(s2.proofCaches).length, 1, '시험 전제: 로그인 증명 칸 하나(술어)'); assert.ok(s2.txProof, '시험 전제: 거래 증명 칸');
    assert.equal((await Q2.core.wrapperAttrRecord({ profile: { birthYear: '1984', country: 'KR' } })).body.copy, 'retired');
    const p0 = Q2.proves;
    const txP = await Q2.core.prepareTx({ r_s: BigInt(ch.r_s).toString(), to: ethers.Wallet.createRandom().address, value: '0', disclose: PRED });
    assert.equal(txP.status, 400, j(txP.body)); assert.equal(txP.body.reason, 'tx_disclosure_removed', j(txP.body)); assert.equal('expectReject' in txP.body, false);
    const txN = await newTx(Q2, ch);
    assert.equal(txN.status, 200, j(txN.body)); assert.equal(txN.body.expectReject, 'StaleRegistryRoot', j(txN.body)); assert.equal(Q2.proves - p0, 0);
    const dec = decodeExecuteCalldata(txN.body.calldata);
    assert.equal(executeSigOk({ chainId, wallet: txN.body.walletAddr, dec }), true);
    assert.deepEqual(dec.pub.map(String), s2.txProof.publicSignals.map(String), '옛 거래 증명을 싣지 않았다');
    const rc = await sendRaw(txN.body); assert.equal(rc.status, 0); assert.equal(await revertOf(rc), 'StaleRegistryRoot');
    // 거래 증명 캐시가 없는 세션: 로그인 증명 칸(술어)은 남아 있다 — 그것을 체인에 내지 않고 지금처럼 revoked(세션은 남는다)
    { const all = await Q2.kv.get('sessions'); delete all[BigInt(ch.r_s).toString()].txProof; await Q2.kv.set('sessions', all); }
    assert.equal(Object.keys((await sessionOf(Q2, ch)).proofCaches).length, 1, '시험 전제: 로그인 증명 칸은 그대로');
    const none = await newTx(Q2, ch); assert.equal(none.status, 403, j(none.body)); assert.equal(none.body.reason, 'revoked'); assert.equal('calldata' in none.body, false); assert.ok(await sessionOf(Q2, ch), 'revoked 로 세션을 지웠다(2026-12-18 부터 남는다)');
    assert.equal(r.body.publicSignals.length, PUB_INDEX.COUNT);
  });
  // 2026-12-11 Task 3(스펙 attr-save-retires-credential §6): 지갑 → 서비스의 중계 → 체인. 중계는 표시(expectReject)가 있을 때만 옛 증명 거래를 거절 거래로 보낸다.
  await t('조건 서비스의 옛 증명 거래를 중계로(Task 3): 술어 로그인 → 속성 저장 → 술어 없는 출금 준비(expectReject) — 표시 없이 보내면 400 relay_gas(StaleRegistryRoot)·거래 없음, 표시를 실으면 200 rejected StaleRegistryRoot·실패한 거래가 블록에 실린다 → recordTx 가 세션을 지운다', async () => {
    const Q3 = browser(undefined, 'Y2lkLVBSRDM'); await Q3.core.passkeyConnect({ credentialId: Q3.cid, s_u: Q3.salt });
    const { r, ch } = await predLogin(Q3, 'g-pred3', PRED, { birthYear: '1990', country: 'KR' });
    // 중계의 거절 거래 길은 이 서비스에 로그인한 적 있는 세션 키만 탄다 — 술어 증명으로 서비스에 로그인한다(predLogin 은 지갑까지만 간다)
    const v = await rp.post('/api/mode3/login', { proof: r.body.proof, publicSignals: r.body.publicSignals, sig: r.body.sig, r_s: ch.r_s });
    assert.equal(v.status, 200, j(v.body));
    assert.equal((await Q3.core.wrapperAttrRecord({ profile: { birthYear: '1983', country: 'KR' } })).body.copy, 'retired');
    const rs = BigInt(ch.r_s).toString();
    const tx = await newTx(Q3, ch);
    assert.equal(tx.status, 200, j(tx.body)); assert.equal(tx.body.expectReject, 'StaleRegistryRoot', j(tx.body));
    // 실은 것은 로그인 때 만들어 둔 거래 증명이다(2026-12-25 — 공개 입력 아홉 칸 = 로그인 증명의 앞 아홉 칸. 그전에는 로그인의 술어 증명 27칸을 그대로 실었다)
    assert.deepEqual(decodeExecuteCalldata(tx.body.calldata).pub.map(String), r.body.publicSignals.slice(0, TX_PUB_INDEX.COUNT).map(String), '시험 전제: 로그인 때의 거래 증명을 싣는다');
    const relayer = await (await provider.getSigner(0)).getAddress(), n0 = await provider.getTransactionCount(relayer);
    const deployed0 = (await provider.getCode(tx.body.walletAddr)) !== '0x';
    const plain = await rp.post('/api/mode3/relay', { to: tx.body.walletAddr, data: tx.body.calldata }, { Origin: wallet.origin });
    assert.equal(plain.status, 400, j(plain.body)); assert.deepEqual(plain.body, { ok: false, reason: 'relay_gas', detail: 'StaleRegistryRoot' });
    const n1 = await provider.getTransactionCount(relayer);
    // 2026-12-15(미뤄 둔 Minor — Task 3 검토 M-4): 정확히 — 중계는 가스를 재기 전에 계정을 배포하므로 배포 전이었으면 배포 거래 하나, 이미 배포됐으면 0(표시 없는 옛 증명 거래가 배포 자리를 차지하는 회귀를 놓치지 않게)
    assert.equal(n1 - n0, deployed0 ? 0 : 1, `표시 없는 옛 증명 거래를 보냈다(계정 배포 말고는 거래가 없어야 한다) — 배포 전 ${!deployed0}, 거래 ${n1 - n0}`);
    assert.notEqual(await provider.getCode(tx.body.walletAddr), '0x', '시험 전제: 중계가 계정을 배포했다');
    const sent = await rp.post('/api/mode3/relay', { to: tx.body.walletAddr, data: tx.body.calldata, expectReject: tx.body.expectReject }, { Origin: wallet.origin });
    assert.equal(sent.status, 200, j(sent.body)); assert.equal(sent.body.ok, true); assert.equal(sent.body.rejected, 'StaleRegistryRoot', j(sent.body));
    assert.equal(await provider.getTransactionCount(relayer), n1 + 1);
    const rc = await provider.waitForTransaction(sent.body.txHash); assert.equal(rc.status, 0); assert.equal(await revertOf(rc), 'StaleRegistryRoot');
    let rec = { status: 202 };
    for (let i = 0; i < 30 && rec.status === 202; i++) { rec = await Q3.core.recordTx({ r_s: rs, txHash: sent.body.txHash }); if (rec.status === 202) await sleep(300); }
    assert.equal(rec.status, 200, j(rec.body)); assert.equal(rec.body.rejected, 'StaleRegistryRoot', j(rec.body)); assert.equal('sessionRemoved' in rec.body, false, j(rec.body));
    assert.ok(await sessionOf(Q3, ch), '거절을 본 뒤 세션을 지웠다(2026-12-18 부터 남는다)');
  });
  // ---- 2026-12-12(후속 — 등록부가 바뀌어 거절된 입금·구매를 승인 창으로 다시 확인, 조정자 결정 A): 래퍼의 재검증은 지갑이 로그인 때 승인한 술어를 다시 싣는다.
  //      서비스(화면)가 재검증 요청에 술어를 실어도 받지 않는다 — 재검증에는 동의 화면이 없어, 서비스가 더 좁은 술어를 청하면 사용자가 승인한 것보다 많이 알게 된다 ----
  const rpC = stack.rps[2];
  let ic = (await rpC.get('/api/mode3/rp_info')).body;
  for (let i = 0; i < 50 && !(ic.active && ic.factoryAddress); i++) { await sleep(200); ic = (await rpC.get('/api/mode3/rp_info')).body; }
  /** 조건 서비스 C2 의 로그인 본문 — 서비스 화면(rp.html)이 requireDisclosure 일 때 싣는 것과 같은 술어(출생연도 범위·국가 집합). */
  const condBody = (ch) => ({ arid: ic.arid, origin: ic.origin, cert_s: ic.cert_s, pk_trace: ic.pk_trace, r_s: ch.r_s, r_rp: ch.r_rp, allowAgent: '0', factoryAddress: ic.factoryAddress,
    disclose: [{ lo: String(ic.predicates.birthYearMin ?? '1900'), hi: String(new Date().getUTCFullYear() - Number(ic.predicates.minAge)) }, null, null, null], set: { slot: 1, members: ic.predicates.allowedCountries } });
  /** C2 에 로그인(지갑 + 서비스). 처음이면 그 속성으로 등록한다. → { r, ch, rs } */
  const condLogin = async (b, sub, profile) => {
    let rec = null;
    if (profile) { rec = await b.core.wrapperAttrRecord({ profile }); assert.equal(rec.status, 200, j(rec.body)); }
    const bg = await b.core.wrapperBegin(); assert.equal(bg.status, 200, j(bg.body));
    const ch = (await rpC.post('/api/mode3/challenge')).body;
    const r = await b.core.wrapperLogin(condBody(ch), { idToken: await mint(sub, bg.body.googleNonce), verifiedOrigin: ic.origin, googleMs: 1, ...(rec ? { profile: rec.body.profile, recordAuid: rec.body.auid } : {}) });
    assert.equal(r.status, 200, j(r.body));
    const v = await rpC.post('/api/mode3/login', { proof: r.body.proof, publicSignals: r.body.publicSignals, sig: r.body.sig, r_s: ch.r_s }); assert.equal(v.status, 200, j(v.body)); assert.equal(v.body.ok, true, j(v.body));
    return { r, ch, rs: BigInt(ch.r_s).toString() };
  };
  /** C2 의 서명 요청(장부) — 세션 키로 서명한 입금 본문. → 서비스의 답 */
  const condSigned = async (b, rs, body = `deposit:${Date.now()}`) => { const q = await b.core.request({ r_s: rs, body, arid: ic.arid, origin: ic.origin }); assert.equal(q.status, 200, j(q.body)); return { r_s: rs, body, sig: q.body.sig }; };
  const condRequest = (req) => rpC.post('/api/mode3/request', req);
  const condRevalidate = (b, rs, extra = {}) => b.core.revalidate({ r_s: rs, arid: ic.arid, origin: ic.origin, ...extra });
  let condCase = null;
  await t('조건 서비스의 다시 확인(후속): 술어 로그인 → 다른 사용자의 가입으로 root 가 바뀌면 입금이 revalidate_required → 재검증은 로그인의 술어를 다시 실은 새 증명(요청에 실린 다른 술어는 받지 않는다) → 서비스가 받아 세션을 다시 묶고 입금이 된다', async () => {
    const C = browser(undefined, 'Y2lkLUNPTkQ'); await C.core.passkeyConnect({ credentialId: C.cid, s_u: C.salt });
    const { r, ch, rs } = await condLogin(C, 'g-cond', { birthYear: '1990', country: 'KR' });
    assert.notEqual(String(r.body.publicSignals[PUB_INDEX.SET_SEL]), '0', '시험 전제: 로그인 증명에 국가 집합 술어가 있다');
    assert.deepEqual((await sessionOf(C, ch)).loginPredicate, JSON.parse(JSON.stringify({ disclose: condBody(ch).disclose, set: condBody(ch).set })), '세션 레코드에 로그인의 술어가 없다');
    // 2026-12-26(사용자 결정 — /user 의 세션 상자에 "요청한 조건" 줄): 상태 응답의 세션이 그 요청 그대로를 싣는다(화면은 이것으로 창과 같은 문장을 만든다)
    assert.deepEqual((await C.core.status()).body.sessions[BigInt(ch.r_s).toString()]?.loginPredicate, JSON.parse(JSON.stringify({ disclose: condBody(ch).disclose, set: condBody(ch).set })), '상태(세션 상자)에 로그인의 조건이 없다');
    const O = browser(undefined, 'Y2lkLUNPTkRP'); await O.core.passkeyConnect({ credentialId: O.cid, s_u: O.salt });
    const o = await wlogin(O, 'g-cond-other'); assert.equal(o.r.status, 200, j(o.r.body)); assert.notEqual(o.r.body.regRoot, r.body.regRoot, '시험 전제: 가입이 등록부 root 를 바꿨다');
    const q0 = await condRequest(await condSigned(C, rs)); assert.equal(q0.status, 401, j(q0.body)); assert.equal(q0.body.reason, 'revalidate_required', j(q0.body));
    // 서비스가 더 좁은 술어(출생연도 하나·국가 하나)를 실어 보내도 받지 않는다 — 로그인의 술어 그대로
    const p0 = C.proves, c0 = C.calls;
    const rv = await condRevalidate(C, rs, { disclose: [{ lo: '1990', hi: '1990' }, null, null, null], set: { slot: 1, members: [ic.predicates.allowedCountries[0]] } });
    assert.equal(rv.status, 200, j(rv.body)); assert.equal(C.proves - p0, 1, '새 root 로 다시 증명하지 않았다'); assert.equal(rv.body.regRoot, o.r.body.regRoot);
    assert.equal(C.calls - c0, 1, '정직한 사용자의 다시 확인은 패스키 한 번이어야 한다(셀프 피드백 3 F4)');
    const pub = rv.body.publicSignals.map(String), pub0 = r.body.publicSignals.map(String);
    for (const k of ['DISC_MASK', 'SET_SEL', 'SET_ROOT']) assert.equal(pub[PUB_INDEX[k]], pub0[PUB_INDEX[k]], `${k} 가 로그인의 술어와 다르다`);
    assert.deepEqual(pub.slice(PUB_INDEX.DISC_LO, PUB_INDEX.SET_SEL), pub0.slice(PUB_INDEX.DISC_LO, PUB_INDEX.SET_SEL), '범위가 로그인의 술어와 다르다(요청의 술어를 받았다)');
    const g = await rpC.post('/api/mode3/revalidate', { r_s: rs, proof: rv.body.proof, publicSignals: rv.body.publicSignals, sig: rv.body.sig });
    assert.equal(g.status, 200, j(g.body)); assert.equal(g.body.ok, true, j(g.body)); assert.equal(g.body.regRoot, o.r.body.regRoot);
    const q1 = await condRequest(await condSigned(C, rs)); assert.equal(q1.status, 200, j(q1.body)); assert.equal(q1.body.ok, true, j(q1.body)); assert.ok(q1.body.depositedKrw, j(q1.body));
    condCase = { C, rs, ch };
  });
  await t('조건 서비스의 다시 확인(후속): 내 속성 저장이 먼저면 재검증은 403 revoked — 증명 0회, 지갑이 그 세션을 지우고 서비스의 세션은 다시 묶이지 않는다(그전에 서명해 둔 입금도 revalidate_required)', async () => {
    assert.ok(condCase, '시험 전제: 앞 사례'); const { C, rs, ch } = condCase;
    const pre = await condSigned(C, rs);
    assert.equal((await C.core.wrapperAttrRecord({ profile: { birthYear: '1985', country: 'KR' } })).body.copy, 'retired');
    // 셀프 피드백 3 F4: 내려간 것은 공개 값(캐노니컬 등록부의 내 슬롯·세션의 자격증명)으로 안다 — 패스키를 묻지 않는다
    const p0 = C.proves, c0 = C.calls; const rv = await condRevalidate(C, rs);
    assert.equal(rv.status, 403, j(rv.body)); assert.equal(rv.body.reason, 'revoked', j(rv.body)); assert.equal(C.proves - p0, 0, '내려간 자격증명으로 증명을 만들었다');
    assert.equal(C.calls - c0, 0, '내려간 자격증명인데 패스키를 물었다');
    assert.ok(await sessionOf(C, ch), '지갑이 그 세션을 지웠다(2026-12-18 부터 남는다)');
    const q = await condRequest(pre); assert.equal(q.status, 401, j(q.body)); assert.equal(q.body.reason, 'revalidate_required', '서비스의 세션이 다시 묶였다');
  });
  await t('조건 서비스의 다시 확인(후속): 기억한 술어를 지금 속성으로 만들 수 없으면 술어 없이 증명해 서비스가 predicate_unmet; 이 변경 전의 래퍼 세션(loginPredicate 칸 없음)은 술어 칸이 있으면 409 login_predicate_missing(증명 0회), 술어 없는 세션이면 그대로 200', async () => {
    assert.ok(condCase, '시험 전제: 앞 사례'); const { C } = condCase;
    const { ch, rs } = await condLogin(C, 'g-cond', null);   // 다시 로그인 — 저장한 속성(1985·KR)으로 새 자격증명
    // ① 기억한 술어를 만들 수 없게(출생연도 범위를 내 속성 밖으로) 바꿔 둔다 → 술어 없는 증명 → 서비스가 predicate_unmet
    { const all = await C.kv.get('sessions'); all[rs].loginPredicate = { disclose: [{ lo: '2001', hi: '2002' }, null, null, null], set: null }; await C.kv.set('sessions', all); }
    const rv = await condRevalidate(C, rs); assert.equal(rv.status, 200, j(rv.body)); assert.equal(String(rv.body.publicSignals[PUB_INDEX.DISC_MASK]), '0'); assert.equal(String(rv.body.publicSignals[PUB_INDEX.SET_SEL]), '0');
    const g = await rpC.post('/api/mode3/revalidate', { r_s: rs, proof: rv.body.proof, publicSignals: rv.body.publicSignals, sig: rv.body.sig }); assert.equal(g.body.ok, false, j(g.body)); assert.equal(g.body.reason, 'predicate_unmet');
    // ② 옛 레코드: 칸이 없고 술어 칸의 증명이 있다
    { const all = await C.kv.get('sessions'); delete all[rs].loginPredicate; await C.kv.set('sessions', all); }
    assert.ok(Object.keys((await sessionOf(C, ch)).proofCaches).some((k) => k !== '0'), '시험 전제: 술어 칸이 있다');
    const p0 = C.proves; const old = await condRevalidate(C, rs);
    assert.equal(old.status, 409, j(old.body)); assert.equal(old.body.reason, 'login_predicate_missing', j(old.body)); assert.equal(C.proves - p0, 0);
    // ③ 술어 없는 옛 래퍼 세션(조건 없는 서비스): 칸이 없어도 지금처럼 술어 없이 다시 증명한다
    const pl = await wlogin(C, 'g-cond'); assert.equal(pl.r.status, 200, j(pl.r.body)); assert.equal(pl.v.status, 200, j(pl.v.body));
    // 조건 없는 로그인도 상태에 { disclose: null, set: null } 로 실린다("없음" 줄) — 칸이 없는 옛 세션은 싣지 않는다(화면이 모르는 것을 "없음" 이라 하지 않게)
    assert.deepEqual((await C.core.status()).body.sessions[BigInt(pl.ch.r_s).toString()]?.loginPredicate, { disclose: null, set: null }, '상태: 조건 없는 로그인');
    { const all = await C.kv.get('sessions'); const k = BigInt(pl.ch.r_s).toString(); assert.deepEqual(all[k].loginPredicate, { disclose: null, set: null }); delete all[k].loginPredicate; await C.kv.set('sessions', all); }
    assert.equal('loginPredicate' in ((await C.core.status()).body.sessions[BigInt(pl.ch.r_s).toString()] ?? {}), false, '상태: 칸이 없는 옛 세션에 조건이 실렸다');
    // 세션에 남은 요청에 여분의 칸이 있어도(서비스가 보낸 값 그대로다) 상태에는 조건 줄이 쓰는 칸만 실린다
    { const all = await C.kv.get('sessions'); const k = BigInt(pl.ch.r_s).toString(); all[k].loginPredicate = { disclose: [{ lo: '1990', hi: '2000', junk: 'x'.repeat(50) }, null, null, null], set: { slot: 1, members: ['410'], junk: ['y'] }, more: 1 }; await C.kv.set('sessions', all);
      assert.deepEqual((await C.core.status()).body.sessions[k].loginPredicate, { disclose: [{ lo: '1990', hi: '2000' }, null, null, null], set: { slot: 1, members: ['410'] } }, '상태: 여분의 칸이 실렸다');
      delete all[k].loginPredicate; await C.kv.set('sessions', all); }
    const plain = await revalidate(C, pl.ch); assert.equal(plain.status, 200, j(plain.body));
    assert.equal((await rp.post('/api/mode3/revalidate', { r_s: pl.ch.r_s, proof: plain.body.proof, publicSignals: plain.body.publicSignals, sig: plain.body.sig })).body.ok, true);
  });
  // 2026-12-12 fix round 1(M-5(a)·M-6): 다시 확인으로 다시 묶인 조건 서비스의 세션이 그 뒤 내 저장으로 내려가면 — 술어 없는 출금의 옛 증명 거래는 재검증이 새 root 로 만든 술어 칸을 싣고
  // 서명이 맞아 계정이 StaleRegistryRoot 로 거절하고 recordTx 가 세션을 지운다. 이 사례의 로그인은 허용 국가를 BigInt 로 싣는다(승인 창의 postMessage 는 BigInt 를 그대로 옮긴다) —
  // 그전에는 세션 레코드에 술어를 복사하다 TypeError 로 로그인이 실패했다(M-6). 레코드에는 요청과 같은 10진 문자열로 남는다
  await t('조건 서비스(fix round 1 M-5(a)·M-6): BigInt 술어의 로그인 → 남의 가입 → 재검증(다시 묶임) → 내 속성 저장 → 출금 준비는 로그인 때 만들어 둔 거래 증명을 싣고(재검증은 로그인 증명만 다시 만든다 — 2026-12-25) 서명이 맞아 체인이 StaleRegistryRoot 로 거절 → 세션은 남는다', async () => {
    const C3 = browser(undefined, 'Y2lkLUNPTkQz'); await C3.core.passkeyConnect({ credentialId: C3.cid, s_u: C3.salt });
    const rec = await C3.core.wrapperAttrRecord({ profile: { birthYear: '1990', country: 'KR' } }); assert.equal(rec.status, 200, j(rec.body));
    const bg = await C3.core.wrapperBegin(); assert.equal(bg.status, 200, j(bg.body));
    const ch = (await rpC.post('/api/mode3/challenge')).body, rs = BigInt(ch.r_s).toString();
    const body = condBody(ch); body.set = { slot: 1, members: ic.predicates.allowedCountries.map((m) => BigInt(m)) };
    const r = await C3.core.wrapperLogin(body, { idToken: await mint('g-cond3', bg.body.googleNonce), verifiedOrigin: ic.origin, googleMs: 1, profile: rec.body.profile, recordAuid: rec.body.auid });
    assert.equal(r.status, 200, j(r.body));
    assert.deepEqual((await sessionOf(C3, ch)).loginPredicate.set, { slot: 1, members: ic.predicates.allowedCountries.map(String) }, '술어를 요청과 같은 10진 문자열로 남기지 않았다');
    assert.equal((await rpC.post('/api/mode3/login', { proof: r.body.proof, publicSignals: r.body.publicSignals, sig: r.body.sig, r_s: ch.r_s })).body.ok, true);
    const O3 = browser(undefined, 'Y2lkLUNPTkQzTw'); await O3.core.passkeyConnect({ credentialId: O3.cid, s_u: O3.salt });
    const o = await wlogin(O3, 'g-cond3-other'); assert.equal(o.r.status, 200, j(o.r.body)); assert.notEqual(o.r.body.regRoot, r.body.regRoot);
    const rv = await condRevalidate(C3, rs); assert.equal(rv.status, 200, j(rv.body));
    const g = await rpC.post('/api/mode3/revalidate', { r_s: rs, proof: rv.body.proof, publicSignals: rv.body.publicSignals, sig: rv.body.sig }); assert.equal(g.body.ok, true, j(g.body));
    { const keys = Object.keys((await sessionOf(C3, ch)).proofCaches); assert.equal(keys.length, 1, j(keys)); assert.notEqual(keys[0], '0', '재검증이 술어 칸이 아니다'); }
    assert.equal((await C3.core.wrapperAttrRecord({ profile: { birthYear: '1984', country: 'KR' } })).body.copy, 'retired');
    const p0 = C3.proves; const tx = await newTx(C3, ch);
    assert.equal(tx.status, 200, j(tx.body)); assert.equal(tx.body.expectReject, 'StaleRegistryRoot', j(tx.body)); assert.equal(C3.proves - p0, 0);
    const dec = decodeExecuteCalldata(tx.body.calldata);
    // 거래에 실리는 것은 거래 증명이다 — 재검증(로그인 증명을 새 root 로 다시 만든다)은 거래 증명의 칸을 건드리지 않으므로 로그인 때의 root 그대로다
    assert.deepEqual(dec.pub.map(String), r.body.publicSignals.slice(0, TX_PUB_INDEX.COUNT).map(String), '옛 증명이 로그인 때의 거래 증명이 아니다');
    assert.notEqual(String(dec.pub[TX_PUB_INDEX.REG_ROOT]), String(rv.body.regRoot), '시험 전제: 재검증의 root 는 로그인 때와 다르다');
    assert.equal(executeSigOk({ chainId, wallet: tx.body.walletAddr, dec }), true, '세션 키 서명이 실은 증명의 술어와 맞지 않는다');
    const rc = await sendRaw(tx.body); assert.equal(rc.status, 0); assert.equal(await revertOf(rc), 'StaleRegistryRoot');
    const rcd = await C3.core.recordTx({ r_s: rs, txHash: rc.hash });
    assert.equal(rcd.body.rejected, 'StaleRegistryRoot', j(rcd.body)); assert.equal('sessionRemoved' in rcd.body, false); assert.ok(await sessionOf(C3, ch), '거절을 본 뒤 세션을 지웠다');
  });
  // ---- 2026-12-14(셀프 피드백 3 F1): 속성 저장 뒤의 다음 로그인이 다른 서비스의 세션을 지우지 않는다 — 그 세션은 옛 자격증명으로 만든 세션이라 다음 거래가 옛 증명 길로 가
  //      체인에서 StaleRegistryRoot 로 거절되고, 그때 지갑이 지운다. 실패한 로그인은 어떤 세션도 지우지 않는다(같은 서비스의 옛 세션도) ----
  const skOf = (b, rs) => b.kv.get(`sk:${rs}`);
  /** 옛 자격증명의 세션 하나를 끝까지: 거래 준비(옛 증명 + expectReject, 증명 0회) → 체인 status 0·StaleRegistryRoot → recordTx 가 그 사유를 가린다(2026-12-18 부터 세션·세션 키는 남는다). */
  const staleToChain = async (b, ch, loginRoot, what) => {
    const rs = BigInt(ch.r_s).toString(), p0 = b.proves, c0 = b.calls;
    const tx = await newTx(b, ch);
    assert.equal(tx.status, 200, `${what}: ${j(tx.body)}`); assert.equal(tx.body.expectReject, 'StaleRegistryRoot', `${what}: ${j(tx.body)}`); assert.equal(b.proves - p0, 0, `${what}: 옛 자격증명의 세션으로 증명을 새로 만들었다`);
    // 옛 증명 거래도 세션 키로 서명한다 — 세션 키 암호문을 여는 패스키 한 번(2026-12-15 재검토 N2 를 고친 뒤에도 그대로)
    assert.equal(b.calls - c0, 1, `${what}: 옛 증명 거래의 패스키가 한 번이 아니다`);
    assert.equal(String(decodeExecuteCalldata(tx.body.calldata).pub[TX_PUB_INDEX.REG_ROOT]), String(loginRoot), `${what}: 옛 증명이 아니다`);
    const rc = await sendRaw(tx.body); assert.equal(rc.status, 0, `${what}: 옛 자격증명의 거래가 실행됐다`); assert.equal(await revertOf(rc), 'StaleRegistryRoot', what);
    const rec = await b.core.recordTx({ r_s: rs, txHash: rc.hash });
    assert.equal(rec.body.rejected, 'StaleRegistryRoot', `${what}: ${j(rec.body)}`); assert.equal('sessionRemoved' in rec.body, false, what);
    assert.ok(await sessionOf(b, ch), `${what}: 거절을 본 뒤 세션을 지웠다`); assert.notEqual(await skOf(b, rs), undefined, `${what}: 거절을 본 뒤 세션 키를 지웠다`);
  };
  await t('다른 서비스의 세션은 남는다(셀프 피드백 3 F1): zkONE·C2 로그인 → 속성 저장 → C2 에 다시 로그인(성공) → C2 의 옛 세션만 바뀌고 zkONE 의 세션·세션 키가 남는다 — 그 거래는 옛 증명(증명 0회) → 체인 StaleRegistryRoot → recordTx 가 지운다; C2 의 새 세션은 표시 없이 준비된다', async () => {
    const X = browser(undefined, 'Y2lkLVhTVkM'); await X.core.passkeyConnect({ credentialId: X.cid, s_u: X.salt });
    const c = await condLogin(X, 'g-xsvc', { birthYear: '1990', country: 'KR' });
    const o = await wlogin(X, 'g-xsvc'); assert.equal(o.r.status, 200, j(o.r.body)); assert.equal(o.v.status, 200, j(o.v.body));
    const rsO = BigInt(o.ch.r_s).toString();
    assert.equal((await X.core.wrapperAttrRecord({ profile: { birthYear: '1986', country: 'JP' } })).body.copy, 'retired');
    const n = await condLogin(X, 'g-xsvc', null);   // 임시 사본(1986·JP)을 반영해 새 자격증명으로
    assert.equal((await X.kv.get('registration')).profile.country, 'JP', '임시 사본의 속성을 쓰지 않았다');
    assert.equal(await sessionOf(X, c.ch), undefined, 'C2 의 옛 세션을 새 세션이 바꾸지 않았다(서비스 하나에 세션 하나)');
    assert.ok(await sessionOf(X, o.ch), '다른 서비스(zkONE)의 세션을 지웠다'); assert.notEqual(await skOf(X, rsO), undefined, '다른 서비스(zkONE)의 세션 키를 지웠다');
    await staleToChain(X, o.ch, o.r.body.regRoot, 'zkONE 의 옛 세션');
    const cx = X.calls; const tn = await X.core.prepareTx({ r_s: n.rs, to: ethers.Wallet.createRandom().address, value: '0' });
    assert.equal(tn.status, 200, j(tn.body)); assert.equal('expectReject' in tn.body, false, 'C2 의 새 세션에 표시를 실었다');
    assert.equal(X.calls - cx, 1, '정직한 세션의 거래 준비는 패스키 한 번이어야 한다');
  });
  await t('실패한 로그인은 어떤 세션도 지우지 않는다(셀프 피드백 3 F1): zkONE·C2 로그인 → 국가를 US 로 저장 → C2 다시 로그인이 조건 거절 → 두 세션·세션 키가 남고, 둘 다 다음 거래가 옛 증명 → 체인 StaleRegistryRoot → recordTx 가 지운다', async () => {
    const Y = browser(undefined, 'Y2lkLVhSRUY'); await Y.core.passkeyConnect({ credentialId: Y.cid, s_u: Y.salt });
    const c = await condLogin(Y, 'g-xref', { birthYear: '1990', country: 'KR' });
    const o = await wlogin(Y, 'g-xref'); assert.equal(o.r.status, 200, j(o.r.body)); assert.equal(o.v.status, 200, j(o.v.body));
    assert.equal((await Y.core.wrapperAttrRecord({ profile: { birthYear: '1990', country: 'US' } })).body.copy, 'retired');
    const bg = await Y.core.wrapperBegin(); assert.equal(bg.status, 200, j(bg.body));
    const ch = (await rpC.post('/api/mode3/challenge')).body;
    const r = await Y.core.wrapperLogin(condBody(ch), { idToken: await mint('g-xref', bg.body.googleNonce), verifiedOrigin: ic.origin, googleMs: 1 });
    assert.equal(r.status, 400, j(r.body)); assert.equal(r.body.reason, 'disclosure_unsatisfiable', j(r.body));
    for (const [x, what] of [[o, 'zkONE'], [c, 'C2']]) { assert.ok(await sessionOf(Y, x.ch), `실패한 로그인이 ${what} 의 세션을 지웠다`); assert.notEqual(await skOf(Y, BigInt(x.ch.r_s).toString()), undefined, `실패한 로그인이 ${what} 의 세션 키를 지웠다`); }
    await staleToChain(Y, o.ch, o.r.body.regRoot, '조건 거절 뒤 zkONE 의 옛 세션');
    await staleToChain(Y, c.ch, c.r.body.regRoot, '조건 거절 뒤 C2 의 옛 세션');
    // 셀프 피드백 3 F7: 마지막 로그인의 값(1990·KR)으로 되돌려 저장하면 서버의 사본과 같아(applied) 임시 사본만 지운다 — 내려간 자격증명은 되살아나지 않으므로 credLive false(화면이 "로그인에 반영됐습니다" 라 하지 않게)
    const back = await Y.core.wrapperAttrRecord({ profile: { birthYear: '1990', country: 'KR' } });
    assert.equal(back.status, 200, j(back.body)); assert.equal(back.body.copy, 'applied', j(back.body)); assert.equal(back.body.credLive, false, `살아 있는 자격증명이 없는데 credLive false 가 없다: ${j(back.body)}`);
  });
  await t('같은 패스키의 다른 기기도 같다(셀프 피드백 3 F1): Q 가 zkONE·C2 로그인 → P 가 저장하고 zkONE 에 다시 로그인(새 자격증명) → Q 가 C2 에 다시 로그인(사본으로 맞춤) → Q 의 zkONE 세션이 남고 그 거래가 체인에서 StaleRegistryRoot → recordTx 가 지운다', async () => {
    const P = browser(undefined, 'Y2lkLVhERVY'); await P.core.passkeyConnect({ credentialId: P.cid, s_u: P.salt });
    const pc = await condLogin(P, 'g-xdev', { birthYear: '1990', country: 'KR' }); assert.ok(pc.rs);
    const Q = browser(P.salt, P.cid); await Q.core.passkeyConnect({ credentialId: Q.cid, s_u: Q.salt });
    const qo = await wlogin(Q, 'g-xdev'); assert.equal(qo.r.status, 200, j(qo.r.body)); assert.equal(qo.v.status, 200, j(qo.v.body));
    const qc = await condLogin(Q, 'g-xdev', null);
    assert.equal((await P.core.wrapperAttrRecord({ profile: { birthYear: '1987', country: 'KR' } })).body.copy, 'retired');
    const pn = await wlogin(P, 'g-xdev'); assert.equal(pn.r.status, 200, j(pn.r.body));
    const qn = await condLogin(Q, 'g-xdev', null);   // Q 의 C_u 는 등록부의 것이 아니다 — 사본(P 의 새 자격증명)으로 맞춘 뒤 로그인
    assert.equal((await Q.kv.get('registration')).userCred.Cf_u, (await P.kv.get('registration')).userCred.Cf_u, '시험 전제: Q 가 사본으로 맞췄다');
    assert.equal(await sessionOf(Q, qc.ch), undefined, 'Q 의 C2 옛 세션을 새 세션이 바꾸지 않았다'); assert.ok(qn.rs);
    assert.ok(await sessionOf(Q, qo.ch), '다른 기기(Q)의 다음 로그인이 다른 서비스(zkONE)의 세션을 지웠다');
    await staleToChain(Q, qo.ch, qo.r.body.regRoot, '다른 기기의 zkONE 옛 세션');
  });
  await t('사본을 읽지 못한 저장(셀프 피드백 3 F2): 임시 사본은 올라가도 자격증명을 내리지 못했으면 copy stored·notRetired cia_unavailable — 등록부는 그대로, 그 세션의 거래는 표시 없이 준비된다', async () => {
    const D = browser(undefined, 'Y2lkLUQySA'); await D.core.passkeyConnect({ credentialId: D.cid, s_u: D.salt });
    const a = await wlogin(D, 'g-noread'); assert.equal(a.r.status, 200, j(a.r.body)); assert.equal(a.v.status, 200, j(a.v.body));
    const uid = uidOf(stub.provider, 'g-noread'), leaf0 = (await acctOf(uid)).registryLeaf, s0 = vaultSent(D).length;
    D.beforeSend = async (u, body) => { if (u.endsWith('/cia/wrapper/vault') && body.op === 'get') throw new TypeError('fetch failed(테스트 — 사본을 읽지 못했다)'); };
    let sv; try { sv = await D.core.wrapperAttrRecord({ profile: { birthYear: '1980', country: 'KR' } }); } finally { D.beforeSend = null; }
    assert.equal(sv.status, 200, j(sv.body)); assert.equal(sv.body.copy, 'stored', j(sv.body)); assert.equal(sv.body.notRetired, 'cia_unavailable', `내리지 못했는데 notRetired 가 없다: ${j(sv.body)}`);
    assert.deepEqual(vaultSent(D).slice(s0).map((q) => q.body.op), ['get', 'put']);
    assert.equal((await acctOf(uid)).registryLeaf, leaf0, '시험 전제: 자격증명이 그대로다');
    const tx = await newTx(D, a.ch); assert.equal(tx.status, 200, j(tx.body)); assert.equal('expectReject' in tx.body, false, j(tx.body));
  });
  // ---- 2026-12-14(셀프 피드백 3 fix round 1) ----
  const sessKeys = async (b) => Object.keys((await b.kv.get('sessions')) ?? {}).sort();
  const skKeys = async (b) => (await b.kv.keys()).filter((k) => String(k).startsWith('sk:')).map(String).sort();
  const boxesPerService = async (b) => { const n = {}; for (const x of Object.values((await b.core.status()).body.sessions ?? {})) n[String(x.arid)] = (n[String(x.arid)] ?? 0) + 1; return n; };
  await t('발급 뒤 실패한 로그인(fix round 1 M2): 저장 → 같은 서비스(zkONE) 다시 로그인이 ① 증명 중 던짐 ② 발급 뒤 체인 끊김으로 실패 — 이 시도가 쓴 레코드·세션 키만 지우고, 같은 서비스의 앞 세션·다른 서비스(C2)의 세션은 그대로, 서비스마다 상자 하나; 앞 세션은 옛 증명 길', async () => {
    const Z = browser(undefined, 'Y2lkLVpGQUlM', Date.now, { chainProxy: true }); await Z.core.passkeyConnect({ credentialId: Z.cid, s_u: Z.salt });
    const c = await condLogin(Z, 'g-xfail', { birthYear: '1990', country: 'KR' });
    const o = await wlogin(Z, 'g-xfail'); assert.equal(o.r.status, 200, j(o.r.body)); assert.equal(o.v.status, 200, j(o.v.body));
    const s0 = await sessKeys(Z), k0 = await skKeys(Z); assert.equal(s0.length, 2, j(s0)); assert.equal(k0.length, 2, j(k0));
    assert.equal((await Z.core.wrapperAttrRecord({ profile: { birthYear: '1987', country: 'KR' } })).body.copy, 'retired');
    for (const [arm, what] of [[() => { Z.armThrow = true; }, '① 증명 중 던짐'], [() => { Z.armChain = true; }, '② 발급 뒤 체인 끊김']]) {
      const i0 = Z.issues().length; arm();
      const f = await wlogin(Z, 'g-xfail'); Z.chainDown = false;
      assert.notEqual(f.r.status, 200, `${what}: 시험 전제 — 로그인이 실패해야 한다 ${j(f.r.body)}`);
      assert.ok(Z.issues().length > i0 && Z.recv.filter((x) => x.url.endsWith('/cia/issue')).at(-1)?.status === 200, `${what}: 시험 전제 — 발급은 됐다`);
      assert.deepEqual(await sessKeys(Z), s0, `${what}: 세션 레코드가 바뀌었다(이 시도의 레코드가 남았거나 앞 세션이 지워졌다)`);
      assert.deepEqual(await skKeys(Z), k0, `${what}: 세션 키 레코드가 바뀌었다`);
      assert.deepEqual(Object.values(await boxesPerService(Z)), [1, 1], `${what}: 서비스마다 상자 하나가 아니다`);
    }
    await staleToChain(Z, o.ch, o.r.body.regRoot, '발급 뒤 실패한 로그인 뒤 zkONE 의 앞 세션');
    assert.ok(await sessionOf(Z, c.ch), 'C2 의 세션이 사라졌다');
  });
  await t('내리지 못한 저장 뒤 발급 전에 실패한 로그인(fix round 1 M1): 자격증명 기록은 바뀌었지만 세션의 자격증명은 등록부에 살아 있다 — 거래 준비·다시 확인이 409 cred_pending(세션·세션 키 남음, 증명 0회), revoked 가 아니다', async () => {
    const M = browser(undefined, 'Y2lkLU0xUEVO'); await M.core.passkeyConnect({ credentialId: M.cid, s_u: M.salt });
    const o = await wlogin(M, 'g-pend'); assert.equal(o.r.status, 200, j(o.r.body)); assert.equal(o.v.status, 200, j(o.v.body));
    const uid = uidOf(stub.provider, 'g-pend'), leaf0 = (await acctOf(uid)).registryLeaf; assert.notEqual(leaf0, '0');
    // 사본 읽기만 실패 — 내리지 못하고(notRetired) 임시 사본(1990·US)만 올라간다
    M.beforeSend = async (u, body) => { if (u.endsWith('/cia/wrapper/vault') && body.op === 'get') throw new TypeError('fetch failed(테스트)'); };
    let sv; try { sv = await M.core.wrapperAttrRecord({ profile: { birthYear: '1990', country: 'US' } }); } finally { M.beforeSend = null; }
    assert.equal(sv.body.notRetired, 'cia_unavailable', j(sv.body));
    // C2(KR·JP) 로그인 — 임시 사본(US)을 반영한 뒤 조건 거절(발급 전)
    const bg = await M.core.wrapperBegin(); const ch = (await rpC.post('/api/mode3/challenge')).body;
    const f = await M.core.wrapperLogin(condBody(ch), { idToken: await mint('g-pend', bg.body.googleNonce), verifiedOrigin: ic.origin, googleMs: 1 });
    assert.equal(f.status, 400, j(f.body)); assert.equal(f.body.reason, 'disclosure_unsatisfiable', j(f.body));
    assert.equal((await M.kv.get('registration')).userCred, null, '시험 전제: 자격증명 기록이 바뀌었다');
    assert.equal((await acctOf(uid)).registryLeaf, leaf0, '시험 전제: 세션의 자격증명이 등록부에 살아 있다');
    const rs = BigInt(o.ch.r_s).toString(), p0 = M.proves, c0 = M.calls;
    const tx = await newTx(M, o.ch);
    assert.equal(tx.status, 409, j(tx.body)); assert.equal(tx.body.reason, 'cred_pending', j(tx.body));
    // 2026-12-15(재검토 N2): 판정에 드는 값(자격증명 기록·세션의 Cf_u·slot·캐노니컬 트리)이 모두 공개 값이라 패스키를 묻기 전에 끝난다
    assert.equal(M.calls - c0, 0, '거래 준비가 cred_pending 을 알리려고 패스키를 물었다');
    const rv = await revalidate(M, o.ch);
    assert.equal(rv.status, 409, j(rv.body)); assert.equal(rv.body.reason, 'cred_pending', j(rv.body));
    assert.equal(M.calls - c0, 0, '다시 확인이 cred_pending 을 알리려고 패스키를 물었다');
    assert.equal(M.proves - p0, 0, '증명을 만들었다');
    assert.ok(await sessionOf(M, o.ch), '세션을 지웠다'); assert.notEqual(await skOf(M, rs), undefined, '세션 키를 지웠다');
  });
  // ---- 2026-12-15(후속 G3 — 공개 값으로 정해지는 결과는 패스키를 묻지 않는다) ----
  await t('끝낸 세션이 cred_pending 일 때의 다시 확인(후속 G3 b): 내리지 못한 저장 + 발급 전에 실패한 로그인 뒤 그 세션을 체인에서 끝내면 다시 확인은 403 revoked_session(세션·세션 키 지움, 패스키 0번) — cred_pending 이 아니다; 거래 준비는 그대로 cred_pending(§15.2)', async () => {
    const M = browser(undefined, 'Y2lkLUczQkU'); await M.core.passkeyConnect({ credentialId: M.cid, s_u: M.salt });
    const o = await wlogin(M, 'g-g3b'); assert.equal(o.r.status, 200, j(o.r.body)); assert.equal(o.v.status, 200, j(o.v.body));
    M.beforeSend = async (u, body) => { if (u.endsWith('/cia/wrapper/vault') && body.op === 'get') throw new TypeError('fetch failed(테스트)'); };
    let sv; try { sv = await M.core.wrapperAttrRecord({ profile: { birthYear: '1990', country: 'US' } }); } finally { M.beforeSend = null; }
    assert.equal(sv.body.notRetired, 'cia_unavailable', j(sv.body));
    const bg = await M.core.wrapperBegin(); const ch = (await rpC.post('/api/mode3/challenge')).body;
    const f = await M.core.wrapperLogin(condBody(ch), { idToken: await mint('g-g3b', bg.body.googleNonce), verifiedOrigin: ic.origin, googleMs: 1 });
    assert.equal(f.body.reason, 'disclosure_unsatisfiable', j(f.body));
    const rs = BigInt(o.ch.r_s).toString(), s = await sessionOf(M, o.ch);
    // 그 세션을 체인에서 끝낸다(세션 키 서명 — 시험이 금고에서 직접 꺼내 패스키 횟수에 들지 않는다)
    const priv = await createPrfVault(M.kv).sessionKey((await M.keys2()).vaultKey, rs);
    if ((await provider.getCode(s.account)) === '0x') await (await factoryAt(info.factoryAddress, outsider).deploy(BigInt(s.PPID))).wait();
    const cNow = await walletAt(s.account, provider).nonce();   // 2026-12-23: 끝내기의 c — 지금 nonce
    await (await walletAt(s.account, outsider).endSession(BigInt(s.pk_i), cNow, signSessionEnd(new ethers.Wallet(priv), { chainId, wallet: s.account, pk_i: BigInt(s.pk_i), c: cNow }))).wait();
    assert.notEqual(await boundOf(s.account, s.pk_i), 0n, '시험 전제: 세션이 끝났다');
    const c0 = M.calls, p0 = M.proves;
    const tx = await newTx(M, o.ch);
    assert.equal(tx.status, 409, j(tx.body)); assert.equal(tx.body.reason, 'cred_pending', '거래 준비는 미리 보지 않는다(§15.2) — 그대로 cred_pending');
    const rv = await revalidate(M, o.ch);
    assert.equal(rv.status, 403, j(rv.body)); assert.equal(rv.body.reason, 'revoked_session', j(rv.body));
    assert.equal(M.calls - c0, 0, '끝낸 세션의 다시 확인이 패스키를 물었다'); assert.equal(M.proves - p0, 0, '증명을 만들었다');
    assert.ok(await sessionOf(M, o.ch), '끝낸 세션을 지웠다(2026-12-18 부터 남는다)'); assert.notEqual(await skOf(M, rs), undefined, '세션 키를 지웠다');
  });
  await t('내려간 자격증명의 세션인데 증명 캐시가 없음(후속 G3 a): 거래 준비가 패스키를 묻지 않고(0번) 403 revoked — 세션·세션 키를 남긴다; 정직한 세션은 그대로 한 번', async () => {
    const N = browser(undefined, 'Y2lkLUczQUE'); await N.core.passkeyConnect({ credentialId: N.cid, s_u: N.salt });
    const o = await wlogin(N, 'g-g3a'); assert.equal(o.r.status, 200, j(o.r.body)); assert.equal(o.v.status, 200, j(o.v.body));
    const h = await wlogin(N, 'g-g3a'); assert.equal(h.v.status, 200, j(h.v.body));   // 같은 서비스에 다시 — o 의 세션은 서비스 하나에 세션 하나로 바뀐다
    const rs = BigInt(h.ch.r_s).toString();
    const c1 = N.calls; const honest = await newTx(N, h.ch);
    assert.equal(honest.status, 200, j(honest.body)); assert.equal(N.calls - c1, 1, '정직한 세션의 거래 준비는 패스키 한 번이어야 한다');
    assert.equal((await N.core.wrapperAttrRecord({ profile: { birthYear: '1984', country: 'KR' } })).body.copy, 'retired');
    // 캐시를 잃은 레코드(옛 레코드 등) — 보낼 옛 증명이 없다
    const all = await N.kv.get('sessions'); all[rs].proofCaches = {}; delete all[rs].proofCache; delete all[rs].txProof; await N.kv.set('sessions', all);
    const c0 = N.calls, p0 = N.proves;
    const tx = await newTx(N, h.ch);
    assert.equal(tx.status, 403, j(tx.body)); assert.equal(tx.body.reason, 'revoked', j(tx.body));
    assert.equal(N.calls - c0, 0, '결과가 공개 값으로 정해지는데 거래 준비가 패스키를 물었다'); assert.equal(N.proves - p0, 0, '증명을 만들었다');
    assert.ok(await sessionOf(N, h.ch), '세션을 지웠다(2026-12-18 부터 남는다)'); assert.notEqual(await skOf(N, rs), undefined, '세션 키를 지웠다');
  });
  await t('사본을 못 읽은 저장의 표시(fix round 1 M5·M6): 이미 내려간 계정은 notRetired 없음 · 사본이 없는(vault_empty) 계정에 자격증명이 살아 있으면 notRetired vault_empty', async () => {
    const Q = browser(undefined, 'Y2lkLU02UUE'); await Q.core.passkeyConnect({ credentialId: Q.cid, s_u: Q.salt });
    const o = await wlogin(Q, 'g-m6'); assert.equal(o.r.status, 200, j(o.r.body));
    // 사본 없음(vault_empty)으로 꾸미면 prev 를 정할 수 없다 — 자격증명이 살아 있으므로 내리지 못했다
    Q.rewrite = (u, body) => (u.endsWith('/cia/wrapper/vault') && typeof body.ct === 'string' ? { ...body, ct: null } : null);
    let a; try { a = await Q.core.wrapperAttrRecord({ profile: { birthYear: '1980', country: 'KR' } }); } finally { Q.rewrite = null; }
    assert.equal(a.body.notRetired, 'vault_empty', j(a.body));
    // 내리고 나서(살아 있는 자격증명이 없다) 사본을 못 읽으면 — 내릴 것이 없었으므로 표시가 없다
    assert.equal((await Q.core.wrapperAttrRecord({ profile: { birthYear: '1981', country: 'KR' } })).body.copy, 'retired');
    Q.beforeSend = async (u, body) => { if (u.endsWith('/cia/wrapper/vault') && body.op === 'get') throw new TypeError('fetch failed(테스트)'); };
    let b; try { b = await Q.core.wrapperAttrRecord({ profile: { birthYear: '1982', country: 'KR' } }); } finally { Q.beforeSend = null; }
    assert.equal('notRetired' in b.body, false, `내릴 것이 없었는데 notRetired: ${j(b.body)}`);
  });
  await t('계정 폐기는 패스키 없이(derive 0회) 남은 세션 키 암호문을 모두 지운다', async () => {
    const Z = browser(undefined, 'Y2lkLVpF'); await Z.core.passkeyConnect({ credentialId: Z.cid, s_u: Z.salt });
    const a = await wlogin(Z, 'g-vend'); assert.equal(a.r.status, 200, j(a.r.body));
    const rs = BigInt(a.ch.r_s).toString(); assert.notEqual(await Z.kv.get(`sk:${rs}`), undefined);
    const c = Z.calls;
    const e2 = await Z.core.wrapperRevokeAccount({ idToken: await tokenFor(Z, 'g-vend') });
    assert.equal(e2.status, 200, j(e2.body)); assert.equal(Z.calls - c, 0, '계정 폐기가 패스키를 물었다');
    assert.deepEqual((await Z.kv.keys()).filter((k) => String(k).startsWith('sk:')), [], '세션 키 암호문이 남았다');
  });
  // ---- 2026-12-13 스펙 zkl-style-login §6·§12 — 지갑의 zkLogin 방식(zklLogin): 등록된 지갑이 zkIdP 의 zkl 세션 토큰(aud = 서비스, nonce = r_s)을 받아 PPID' = Poseidon(H(iss), aud, sub, salt) 를
  // 계산한다(증명 없음). 지갑의 저장소·zkIdP 의 등록부는 바뀌지 않는다(D8·D13). 서비스의 받기(POST /api/rp/zkl/login)까지 한 번 끝에서 끝으로 ----
  const AUD_Z = (await cia.get('/cia/public_keys')).body.wrapperAud;
  const rpZ2 = stack.rps[1], infoZ2 = (await rpZ2.get('/api/mode3/rp_info')).body;
  const zklBody = (inf, ch) => ({ arid: inf.arid, origin: inf.origin, cert_s: inf.cert_s, pk_trace: inf.pk_trace, r_s: ch.r_s });
  /** 창이 하는 일(zkLogin 방식): wrapperBegin → Google(대역) → zklLogin. 서비스의 챌린지를 r_s 로. */
  const zklRun = async (b, sub, { inf = info, svc = rp, verifiedOrigin = inf.origin, body = null, idToken = null } = {}) => {
    const ch = (await svc.post('/api/mode3/challenge')).body;
    const tok = idToken ?? await tokenFor(b, sub);
    return { r: await b.core.zklLogin(body ? body(ch) : zklBody(inf, ch), { idToken: tok, verifiedOrigin, googleMs: 1234 }), ch, idToken: tok };
  };
  const payloadOf = (tok) => JSON.parse(Buffer.from(tok.split('.')[1], 'base64url').toString('utf8'));
  /** 독립 계산(lib/mode3_zkl.js 를 쓰지 않는다): 태그는 글자 "MODE3ZKLSUB"·"MODE3ZKLSALT" 의 ASCII 빅엔디언, H(iss) 는 Sui 와 같은 hashAsciiStrToField(…, 62). */
  const PZ = await buildPoseidon(), hz = (xs) => PZ.F.toObject(PZ(xs)), asciiTag = (txt) => BigInt('0x' + Buffer.from(txt, 'ascii').toString('hex'));
  const expectZkl = async ({ iss, arid, s_u }) => {
    const sub = hz([asciiTag('MODE3ZKLSUB'), await auidOf({ s_u: BigInt(s_u) })]), salt = hz([asciiTag('MODE3ZKLSALT'), BigInt(s_u)]);
    return { sub: sub.toString(), ppid: hz([await hashAsciiStrToField(iss, 62), BigInt(arid), sub, salt]).toString() };
  };
  /** 쿠키 그릇 하나(서비스의 쿠키 세션 — tests/test_mode3_rp_zkl.mjs 의 jar 와 같다). */
  const jarZ = () => {
    const m = new Map();
    const call = async (c, p, init = {}) => {
      const r = await fetch(`${c.base}${p}`, { ...init, headers: { ...(init.headers ?? {}), ...(m.size ? { Cookie: [...m].map(([k, v]) => `${k}=${v}`).join('; ') } : {}) } });
      for (const sc of r.headers.getSetCookie()) { const first = sc.split(';')[0], i = first.indexOf('='); m.set(first.slice(0, i), first.slice(i + 1)); }
      return { status: r.status, body: await r.json().catch(() => null) };
    };
    return { get: (c, p) => call(c, p), post: (c, p, body) => call(c, p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body ?? {}) }) };
  };
  /** 지갑의 저장소 전체(요청 키 wrapperKey 만 빼고 — zklLogin 은 그것만 지운다). */
  const kvZ = async (b) => { const all = {}; for (const k of await b.kv.keys()) if (!String(k).startsWith(WK)) all[k] = await b.kv.get(k); return j(all); };
  /** zkIdP 쪽: 등록부(root·epoch·슬롯·게시 대기)·자격증명 수, 이 계정의 줄, 보관 사본·임시 사본(연결 열쇠로 읽는다). */
  const ciaZ = async (b, uid) => {
    const { epoch, credCount, regRoot, registrySlots, pendingSlots } = (await cia.get('/cia/state')).body;
    const acct = (await accounts()).find((a) => a.uid === uid);
    const link = await linkWalletFromMat((await b.keys2()).copyMat), auid = (await auidOf({ s_u: BigInt(b.salt) })).toString(), ts = String(Date.now()).padStart(13, '0');
    const v = await cia.post('/cia/wrapper/vault', { op: 'get', auid, ts, link_sig: await link.signMessage(linkProofMessage({ op: 'vault-get', auid, ts }, AUD_Z)) });
    assert.equal(v.status, 200, j(v.body));
    return j({ epoch, credCount, regRoot, registrySlots, pendingSlots, acct, ct: v.body.ct ?? null, draft: v.body.draft ?? null });
  };
  const ZA = browser(undefined, 'Y2lkLVpLTEE'); await ZA.core.passkeyConnect({ credentialId: ZA.cid, s_u: ZA.salt });
  const UID_ZA = uidOf(stub.provider, 'g-zkla');
  let zkA = null, zklA = null;
  await t('zklLogin ①: 등록된 지갑 — 패스키 한 번, zkIdP 로 zkl_token 하나(auid·arid·nonce = r_s), 답 { id_token, ppid, sub, timings }; ppid·sub 가 독립 계산과 같다', async () => {
    zkA = await wlogin(ZA, 'g-zkla'); assert.equal(zkA.r.status, 200, j(zkA.r.body)); assert.equal(zkA.v.status, 200, j(zkA.v.body));
    const c0 = ZA.calls, n0 = ZA.sent.length;
    const { r, ch } = await zklRun(ZA, 'g-zkla');
    assert.equal(r.status, 200, j(r.body));
    assert.deepEqual(Object.keys(r.body).sort(), ['id_token', 'ppid', 'sub', 'timings']);
    assert.equal(ZA.calls - c0, 1, '패스키는 한 번');
    const sent = ZA.sent.slice(n0);
    assert.deepEqual(sent.map((x) => new URL(x.url).pathname), ['/cia/wrapper/zkl_token'], '발급·사본 경로를 부르지 않는다');
    const q = sent[0].body, auid = (await auidOf({ s_u: BigInt(ZA.salt) })).toString();
    assert.deepEqual(Object.keys(q).sort(), ['arid', 'auid', 'id_token', 'link_sig', 'nonce', 'pk_e', 'sig']);
    assert.deepEqual([q.auid, q.arid, q.nonce], [auid, BigInt(info.arid).toString(), ch.r_s]);
    const pl = payloadOf(r.body.id_token);
    assert.deepEqual([pl.iss, pl.aud, pl.nonce, pl.zkl_style, pl.sub], [AUD_Z, BigInt(info.arid).toString(), ch.r_s, true, r.body.sub]);
    const want = await expectZkl({ iss: pl.iss, arid: info.arid, s_u: ZA.salt });
    assert.equal(r.body.sub, want.sub, 'sub = Poseidon(T_ZKL_SUB, auid)'); assert.equal(r.body.ppid, want.ppid, "PPID' = Poseidon(H(iss), aud, sub, Poseidon(T_ZKL_SALT, s_u))");
    assert.notEqual(r.body.sub, auid, '실제 auid 가 sub 로 나갔다'); assert.notEqual(r.body.ppid, zkA.PPID, 'zkIdP 로 로그인한 PPID 와 같다');
    assert.equal(r.body.timings.googleMs, 1234);
    for (const k of ['passkeyMs', 'tokenMs', 'ppidMs']) assert.ok(Number.isFinite(r.body.timings[k]) && r.body.timings[k] >= 0, `timings.${k}: ${j(r.body.timings)}`);
    assert.equal(await reqKeyOf(ZA), undefined, '요청 키가 남았다');
    const d = await ZA.dump(); assert.ok(!d.includes(r.body.id_token), '세션 토큰이 저장소에 남았다'); assert.ok(!d.includes(r.body.ppid), "PPID' 가 저장소에 남았다");
    zklA = r.body;
  });
  await t('zklLogin ②: 다른 서비스(W20)로 하면 ppid 는 다르고 sub 는 같다 — aud 는 그 서비스의 arid; 그 서비스가 쿠키 세션으로 받는다(끝에서 끝)', async () => {
    assert.ok(zklA, '시험 전제: ①');
    const { r, ch } = await zklRun(ZA, 'g-zkla', { inf: infoZ2, svc: rpZ2 });
    assert.equal(r.status, 200, j(r.body));
    assert.equal(r.body.sub, zklA.sub); assert.notEqual(r.body.ppid, zklA.ppid);
    const pl = payloadOf(r.body.id_token); assert.equal(pl.aud, BigInt(infoZ2.arid).toString()); assert.equal(pl.nonce, ch.r_s);
    assert.equal(r.body.ppid, (await expectZkl({ iss: pl.iss, arid: infoZ2.arid, s_u: ZA.salt })).ppid);
    // 끝에서 끝: 서비스가 받는다 — 쿠키 세션(via zkl), 받은 sub·aud 가 지갑의 값. 2026-12-23(스펙 attacks-counter-multinode §2.1): 로그인 답은 { ok } 뿐이고
    // seen 은 /api/rp/me 에(화면이 쓰는 sub·aud·본문만) — 지갑이 보낸 ppid 는 서비스 계정의 칸에 있어 관리자 내보내기(공격 ②)로 본다
    const B = jarZ();
    const v = await B.post(rpZ2, '/api/rp/zkl/login', { id_token: r.body.id_token, ppid: r.body.ppid, r_s: ch.r_s });
    assert.equal(v.status, 200, j(v.body)); assert.deepEqual(v.body, { ok: true });   // 2026-12-21(T6): 세션 표시(session)는 없다 — 늘 세션이다
    const me = await B.get(rpZ2, '/api/rp/me'); assert.equal(me.status, 200, j(me.body)); assert.equal(me.body.via, 'zkl');
    assert.deepEqual([me.body.seen.sub, me.body.seen.aud], [r.body.sub, BigInt(infoZ2.arid).toString()]);
    const ex = (await rpZ2.get('/api/mode3/admin/attack/export', rpZ2.adminHeaders)).body;
    assert.ok(ex.records.some((x) => x.via === 'zkl' && x.ids.sub === r.body.sub && x.ids.ppid === r.body.ppid), `서비스가 지갑의 ppid 를 갖고 있지 않다: ${j(ex.records.filter((x) => x.via === 'zkl'))}`);
  });
  // 묻지 않는다는 것의 범위(검토 I-1 뒤): 인증서 확인이 계정보다 먼저라 pk_CIA 를 고정하지 않은 이 스택에서는 pk_CIA 를 읽는 GET 하나가 있을 수 있다 — 그 밖에는 zkIdP 의 경로(POST·/cia/wrapper/)도 Google 도 패스키도 없다
  const zklQuiet = (b, u0, n0) => {
    assert.deepEqual(b.sent.slice(n0), [], 'zkIdP 로 POST 를 보냈다');
    const extra = b.urls.slice(u0).filter((u) => !u.endsWith('/cia/public_keys'));
    assert.deepEqual(extra, [], `pk_CIA 읽기 밖의 요청: ${j(extra)}`);
  };
  // 2026-12-19(L14): 연결은 받고 답하지 않는 zkIdP — zkLogin 방식의 토큰 요청은 상한(20초) 안에 끝나 로그인 실패 + 닿지 못했다는 사유(답을 못 받았으니 로그인은 되지 않았다)
  await t('L14 답 없는 zkIdP: zklLogin 의 zkl_token 요청이 멈춰도 상한 안에 502 cia_unavailable 로 끝난다 — 요청 키를 지운다', async () => {
    const ZL = browser(undefined, 'Y2lkLVpMMTQ'); await ZL.core.passkeyConnect({ credentialId: ZL.cid, s_u: ZL.salt });
    const a = await wlogin(ZL, 'g-zkl14'); assert.equal(a.r.status, 200, j(a.r.body));
    ZL.hangPath = '/cia/wrapper/zkl_token';
    const t0 = Date.now();
    const out = await Promise.race([zklRun(ZL, 'g-zkl14'), sleep(45_000).then(() => ({ r: { status: 'timeout', body: null } }))]);
    assert.equal(ZL.hung, 1, '시험 전제: zkl_token 요청을 붙잡았다');
    assert.equal(out.r.status, 502, `멈춘 요청을 끝없이 기다렸거나 다른 답(${Date.now() - t0}ms): ${j(out.r)}`); assert.equal(out.r.body.reason, 'cia_unavailable');
    assert.equal(await reqKeyOf(ZL), undefined, '요청 키가 남았다');
  });
  // 2026-12-19(사용자 지시 "패스키가 있다 없다 구분도 없으면 좋겠는데"): 연결된 패스키가 없는 승인 창이 묻는 "이 Google 계정의 zkIdP 계정이 있는가" —
  // 토큰·요청 키를 쓰지도 지우지도 않는다(바로 뒤의 로그인이 같은 토큰으로 된다). 답하지 않는 zkIdP 는 상한(20초) 안에 닿지 못했다는 사유
  await t('wrapperHasAccount: 없는 Google 계정 false·요청 키는 남는다 → 같은 토큰으로 로그인 200 → 있는 계정 true; 답하지 않는 zkIdP 는 상한 안에 502 cia_unavailable', async () => {
    const HA = browser(undefined, 'Y2lkLUhBQQ');
    const tok = await tokenFor(HA, 'g-has-core');
    const q = await HA.core.wrapperHasAccount({ idToken: tok });
    assert.equal(q.status, 200, j(q.body)); assert.deepEqual(q.body, { exists: false, backup: false });
    assert.ok(await reqKeyOf(HA), '묻기만 했는데 요청 키를 지웠다');
    await HA.core.passkeyConnect({ credentialId: HA.cid, s_u: HA.salt });
    const r = await HA.core.wrapperLogin(loginBody(await challenge()), { idToken: tok, verifiedOrigin: info.origin, googleMs: 1 });
    assert.equal(r.status, 200, `물은 뒤 같은 토큰의 로그인: ${j(r.body)}`);
    assert.deepEqual((await HA.core.wrapperHasAccount({ idToken: await tokenFor(HA, 'g-has-core') })).body, { exists: true, backup: false });
    // 2026-12-19 2차(K8): backup 이 불린이 아닌 답은 exists 가 없는 답과 같이 502 cia_unavailable
    HA.rewrite = (u, b2) => (u.endsWith('/cia/wrapper/has_account') && typeof b2?.exists === 'boolean' ? { exists: b2.exists } : null);
    const bad = await HA.core.wrapperHasAccount({ idToken: await tokenFor(HA, 'g-has-core') }); HA.rewrite = null;
    assert.equal(bad.status, 502, j(bad)); assert.equal(bad.body.reason, 'cia_unavailable');
    HA.hangPath = '/cia/wrapper/has_account';
    const tok3 = await tokenFor(HA, 'g-has-core'), t0 = Date.now();
    const out = await Promise.race([HA.core.wrapperHasAccount({ idToken: tok3 }), sleep(45_000).then(() => ({ status: 'timeout', body: null }))]);
    assert.equal(HA.hung, 1, '시험 전제: has_account 요청을 붙잡았다');
    assert.equal(out.status, 502, `멈춘 요청을 끝없이 기다렸거나 다른 답(${Date.now() - t0}ms): ${j(out)}`); assert.equal(out.body.reason, 'cia_unavailable');
  });
  await t('zklLogin ③: 등록 없는 지갑 → 409 zkl_no_account — 패스키를 묻지 않고 zkIdP 의 경로를 부르지 않는다(pk_CIA 읽기만), 계정·로컬 등록이 생기지 않는다; zklPrecheck 도 같다; 인증서가 틀리면 계정 유무를 말하지 않고 bad_rp_cert', async () => {
    const NB = browser(undefined, 'Y2lkLVpLTE4'); await NB.core.passkeyConnect({ credentialId: NB.cid, s_u: NB.salt });
    const tok = await tokenFor(NB, 'g-zkln');
    const u0 = NB.urls.length, n0 = NB.sent.length, c0 = NB.calls;
    const ch = await challenge();
    const r = await NB.core.zklLogin(zklBody(info, ch), { idToken: tok, verifiedOrigin: info.origin });
    assert.equal(r.status, 409, j(r.body)); assert.equal(r.body.reason, 'zkl_no_account');
    const pre = await NB.core.zklPrecheck(zklBody(info, ch), { verifiedOrigin: info.origin });
    assert.equal(pre.status, 409, j(pre.body)); assert.equal(pre.body.reason, 'zkl_no_account');
    zklQuiet(NB, u0, n0); assert.equal(NB.calls - c0, 0, '패스키를 물었다');
    // 검토 I-1: 인증서가 없는(틀린) 오리진은 이 브라우저에 계정이 있는지 알 수 없다 — 계정 없음보다 bad_rp_cert 가 먼저
    for (const body of [{ ...zklBody(info, ch), cert_s: infoZ2.cert_s }, { ...zklBody(info, ch), cert_s: { R8x: '1', R8y: '2', S: '3' } }]) {
      const w = await NB.core.zklPrecheck(body, { verifiedOrigin: info.origin });
      assert.equal(w.status, 403, j(w.body)); assert.equal(w.body.reason, 'bad_rp_cert', '인증서보다 계정 유무를 먼저 말했다');
    }
    const evil = await NB.core.zklPrecheck({ ...zklBody(info, ch), origin: 'https://evil.example' }, { verifiedOrigin: 'https://evil.example' });
    assert.equal(evil.body.reason, 'bad_rp_cert', j(evil.body));
    assert.equal(await NB.kv.get('registration'), undefined); assert.equal((await accounts()).some((a) => a.uid === uidOf(stub.provider, 'g-zkln')), false);
    // 패스키 연결조차 없는 브라우저도 같다(패스키를 만들지 않는다)
    const NC = browser(undefined, 'Y2lkLVpLTEM');
    const r2 = await NC.core.zklPrecheck(zklBody(info, ch), { verifiedOrigin: info.origin });
    assert.equal(r2.body.reason, 'zkl_no_account'); zklQuiet(NC, 0, 0); assert.equal(NC.calls, 0); assert.deepEqual(NC.creates, []);
  });
  await t('zklLogin ④: 호출 전후로 지갑의 저장소(sessions·registration·증명 기록·loginFlow·세션 키·사본 열쇠 — 요청 키만 빼고 전부)와 zkIdP 의 등록부·자격증명·계정 줄·사본이 같다', async () => {
    assert.ok(zklA, '시험 전제: ①');
    const tok = await tokenFor(ZA, 'g-zkla');
    const kv0 = await kvZ(ZA), cia0 = await ciaZ(ZA, UID_ZA);
    for (const k of ['sessions', 'registration', 'proofs', 'loginFlow']) assert.notEqual(await ZA.kv.get(k), undefined, `시험 전제: ${k} 가 있다`);
    const { r } = await zklRun(ZA, 'g-zkla', { idToken: tok });
    assert.equal(r.status, 200, j(r.body));
    assert.equal(await kvZ(ZA), kv0, '지갑의 저장소가 바뀌었다');
    assert.equal(await ciaZ(ZA, UID_ZA), cia0, 'zkIdP 의 등록부·계정·사본이 바뀌었다');
    assert.equal(await reqKeyOf(ZA), undefined);
    // 2026-12-23(스펙 attacks-counter-multinode §2.2): zkIdP 는 이 서비스를 안다 — 관리자 API 의 발급 기록(공격 ①)에 그 서비스의 줄이 생긴다(그전에는 계정 줄의 lastZkl)
    const z = (await cia.adminGet('/cia/admin/attack/visits')).body.visits.filter((v) => v.uid === UID_ZA && v.kind === 'zkl').at(-1);
    assert.equal(z?.arid, BigInt(info.arid).toString(), 'zkIdP 는 이 서비스를 안다');
  });
  await t('zklLogin ⑤: 같은 서비스에 zkIdP 로 로그인한 세션이 있는 채로 불러도 그 세션·세션 키가 남고(서비스 하나에 세션 하나 규칙을 쓰지 않는다) 그 세션의 출금이 성공한다', async () => {
    assert.ok(zkA, '시험 전제: ①');
    const rs = BigInt(zkA.ch.r_s).toString(), s0 = await sessionOf(ZA, zkA.ch);
    assert.ok(s0?.account, '시험 전제: zk 세션');
    const { r } = await zklRun(ZA, 'g-zkla');
    assert.equal(r.status, 200, j(r.body));
    assert.deepEqual(await sessionOf(ZA, zkA.ch), s0, 'zk 세션이 바뀌거나 지워졌다'); assert.notEqual(await ZA.kv.get(`sk:${rs}`), undefined, '세션 키가 지워졌다');
    assert.equal(await alive(zkA.ch), true, '서비스가 zk 세션을 잊었다');
    await (await outsider.sendTransaction({ to: s0.account, value: ethers.parseEther('0.01') })).wait();
    const to = ethers.Wallet.createRandom().address;
    const { rec } = await relayTx(ZA, rs, { to, value: ethers.parseEther('0.001').toString() });
    assert.equal(rec.status, 200, j(rec.body)); assert.equal(rec.body.ok, true, j(rec.body));
    assert.equal(await provider.getBalance(to), ethers.parseEther('0.001'), '출금이 닿지 않았다');
  });
  await t('zklLogin ⑥: 서비스 확인이 먼저 — 인증서가 다른 서비스의 것이거나 요청 오리진이 다르면 403 bad_rp_cert, 형식이 틀리면 400 zkl_bad_request(어디에도 묻지 않는다); 어느 쪽도 zkIdP 의 토큰을 받지 않아 같은 Google 토큰으로 다시 하면 된다', async () => {
    const tok = await tokenFor(ZA, 'g-zkla');
    const n0 = ZA.sent.length;
    const wrongCert = await zklRun(ZA, 'g-zkla', { idToken: tok, body: (ch) => ({ ...zklBody(info, ch), cert_s: infoZ2.cert_s }) });
    assert.equal(wrongCert.r.status, 403, j(wrongCert.r.body)); assert.equal(wrongCert.r.body.reason, 'bad_rp_cert');
    // A 오리진의 페이지가 B 의 arid·인증서·pk_trace 를 들고 B 의 aud 토큰을 청한다 — 인증서가 오리진을 덮는다(검토 m2)
    const otherSvc = await zklRun(ZA, 'g-zkla', { idToken: tok, body: (ch) => ({ arid: infoZ2.arid, origin: info.origin, cert_s: infoZ2.cert_s, pk_trace: infoZ2.pk_trace, r_s: ch.r_s }) });
    assert.equal(otherSvc.r.status, 403, j(otherSvc.r.body)); assert.equal(otherSvc.r.body.reason, 'bad_rp_cert', 'A 오리진이 B 의 인증서로 B 의 토큰을 청했다');
    // 인증서와 다른 pk_trace — 인증서가 pk_trace 도 덮는다
    const badTrace = await zklRun(ZA, 'g-zkla', { idToken: tok, body: (ch) => ({ ...zklBody(info, ch), pk_trace: { x: '1', y: '2' } }) });
    assert.equal(badTrace.r.status, 403, j(badTrace.r.body)); assert.equal(badTrace.r.body.reason, 'bad_rp_cert');
    const wrongOrigin = await zklRun(ZA, 'g-zkla', { idToken: tok, verifiedOrigin: infoZ2.origin });
    assert.equal(wrongOrigin.r.status, 403, j(wrongOrigin.r.body)); assert.equal(wrongOrigin.r.body.reason, 'bad_rp_cert');
    const u0 = ZA.urls.length;
    for (const bad of [{ r_s: 'abc' }, { r_s: '1'.repeat(81) }, { r_s: '' }, { arid: '0' + info.arid }, { arid: 'x' }, { pk_trace: null }, { origin: 7 }]) {
      const x = await zklRun(ZA, 'g-zkla', { idToken: tok, body: (ch) => ({ ...zklBody(info, ch), ...bad }) });
      assert.equal(x.r.status, 400, j(bad)); assert.equal(x.r.body.reason, 'zkl_bad_request', j(bad));
    }
    assert.deepEqual(ZA.urls.slice(u0), [], '형식 오류에 요청을 보냈다(zkIdP 포함)');
    assert.equal(ZA.sent.slice(n0).some((x) => x.url.endsWith('/cia/wrapper/zkl_token')), false, '거절할 요청으로 zkIdP 의 토큰을 받았다');
    const ok = await zklRun(ZA, 'g-zkla', { idToken: tok });
    assert.equal(ok.r.status, 200, j(ok.r.body));
  });
  await t('zklLogin ⑦: zkIdP 의 답(세션 토큰)의 aud·nonce·iss·sub·zkl_style 이 요청과 다르면(가로챈 답) 502 zkl_token_mismatch — 토큰·ppid 를 내지 않는다', async () => {
    const forge = (tok, edit) => { const [h, , s] = tok.split('.'); const pl = edit(payloadOf(tok)); return [h, Buffer.from(JSON.stringify(pl)).toString('base64url'), s].join('.'); };
    const cases = [['aud', (p) => ({ ...p, aud: BigInt(infoZ2.arid).toString() })], ['nonce', (p) => ({ ...p, nonce: '12345' })], ['iss', (p) => ({ ...p, iss: 'https://evil.example' })],
      ['sub', (p) => ({ ...p, sub: '777' })], ['zkl_style', (p) => { const { zkl_style, ...rest } = p; return rest; }]];
    try {
      for (const [what, edit] of cases) {
        ZA.rewrite = (u, body) => (u.endsWith('/cia/wrapper/zkl_token') && body?.ok ? { ...body, id_token: forge(body.id_token, edit), ...(what === 'sub' ? { sub: '777' } : {}) } : null);
        const { r } = await zklRun(ZA, 'g-zkla');
        assert.equal(r.status, 502, `${what}: ${j(r.body)}`); assert.equal(r.body.reason, 'zkl_token_mismatch', what); assert.equal(r.body.detail, what);
        assert.equal('id_token' in r.body, false); assert.equal('ppid' in r.body, false);
      }
      ZA.rewrite = (u, body) => (u.endsWith('/cia/wrapper/zkl_token') && body?.ok ? { ...body, id_token: 'not-a-token' } : null);
      const { r } = await zklRun(ZA, 'g-zkla'); assert.equal(r.body.reason, 'zkl_token_mismatch'); assert.equal(r.body.detail, 'token');
    } finally { ZA.rewrite = null; }
  });
  await t('zklLogin: 폐기를 아는 브라우저·패스키 연결이 없는 등록된 브라우저는 Google 앞(zklPrecheck)에서 멈춘다(403 account_disabled·409 passkey_setup_required, zkIdP 경로·패스키 없음); 폐기를 모르는 브라우저는 zkIdP 의 사유(403 account_disabled)가 그대로 온다', async () => {
    const ZR = browser(undefined, 'Y2lkLVpLTFI'); await ZR.core.passkeyConnect({ credentialId: ZR.cid, s_u: ZR.salt });
    const a = await wlogin(ZR, 'g-zklr'); assert.equal(a.r.status, 200, j(a.r.body));
    const rv = await ZR.core.wrapperRevokeAccount({ idToken: await tokenFor(ZR, 'g-zklr') }); assert.equal(rv.status, 200, j(rv.body));
    assert.ok((await ZR.kv.get('registration')).accountRevokedAt, '시험 전제: 이 브라우저가 폐기를 안다');
    const ch = await challenge();
    let u0 = ZR.urls.length, n0 = ZR.sent.length, c0 = ZR.calls;
    const pre = await ZR.core.zklPrecheck(zklBody(info, ch), { verifiedOrigin: info.origin });
    assert.equal(pre.status, 403, j(pre.body)); assert.equal(pre.body.reason, 'account_disabled_local', '이 브라우저의 폐기 표시로 멈춘 갈래는 account_disabled_local(D4)');
    zklQuiet(ZR, u0, n0); assert.equal(ZR.calls - c0, 0, '패스키를 물었다');
    // 다른 기기에서 폐기돼 이 브라우저가 모르는 경우: zkIdP 가 거절한다(사유 그대로)
    const reg = await ZR.kv.get('registration'); delete reg.accountRevokedAt; await ZR.kv.set('registration', reg);
    const { r } = await zklRun(ZR, 'g-zklr');
    assert.equal(r.status, 403, j(r.body)); assert.equal(r.body.reason, 'account_disabled');
    // 등록은 있는데 패스키 연결이 없다: Google 앞에서 passkey_setup_required(패스키를 만들지 않는다)
    await ZR.kv.del('passkey');
    u0 = ZR.urls.length; n0 = ZR.sent.length; c0 = ZR.calls;
    const np = await ZR.core.zklPrecheck(zklBody(info, ch), { verifiedOrigin: info.origin });
    assert.equal(np.status, 409, j(np.body)); assert.equal(np.body.reason, 'passkey_setup_required');
    zklQuiet(ZR, u0, n0); assert.equal(ZR.calls - c0, 0); assert.deepEqual(ZR.creates, []);
  });
  // 2026-12-15(간헐 실패 조사 — 승인 창이 "로그인하는 중" 에 120초 넘게 머묾): 래퍼 발급 요청의 상한. zkIdP 가 상한 안에 답하지 않으면 504 cia_timeout 으로 끝내고 세션을 만들지 않는다.
  // 답만 늦고 zkIdP 는 발급을 마쳤으면(계정·자격증명이 바뀜) 이 브라우저는 그 C_u 를 모른다 — 다음 로그인이 손대지 않아도 이어서 맞춘다(첫 로그인·속성 저장 뒤 둘 다)
  await t('발급 상한(cia_timeout): zkIdP 의 답이 상한 뒤에 오면 504 cia_timeout — 세션·세션 키를 쓰지 않고, 그 사이 zkIdP 가 마친 발급(첫 등록·바뀐 자격증명)은 다음 로그인이 이어서 맞춘다', async () => {
    const L = browser(undefined, 'Y2lkLWxhdGU', Date.now, { cfg: { issueTimeoutMs: 1500 } }), UID_L = uidOf(stub.provider, 'g-late');
    const acctL = async () => (await accounts()).find((x) => x.uid === UID_L) ?? null;
    const sessionsOf = async () => Object.values((await L.kv.get('sessions')) ?? {});
    assert.equal((await L.core.passkeyConnect({ credentialId: L.cid, s_u: L.salt })).status, 200);
    // ① 첫 로그인의 답이 늦다: zkIdP 에는 계정·자격증명이 생겼다
    L.lateIssue = true;
    let t0 = Date.now(); const a = await wlogin(L, 'g-late');
    assert.equal(a.r.status, 504, j(a.r.body)); assert.equal(a.r.body.reason, 'cia_timeout', j(a.r.body)); assert.ok(Date.now() - t0 < 15_000, `${Date.now() - t0}ms`);
    assert.equal(L.late?.status, 200, `zkIdP 가 발급을 마치지 않았다: ${j(L.late)}`);
    const x0 = (await acctL())?.activeCf_u; assert.ok(x0, 'zkIdP 에 자격증명이 없다');
    assert.deepEqual(await sessionsOf(), [], '실패한 시도가 세션 레코드를 남겼다');
    assert.equal(await L.kv.get('registration'), undefined, '거절된 첫 로그인의 로컬 등록이 남았다');
    const b1 = await wlogin(L, 'g-late');
    assert.equal(b1.r.status, 200, j(b1.r.body)); assert.equal(b1.v.status, 200, j(b1.v.body));
    { const s = await sessionsOf(); assert.equal(s.length, 1, j(s)); assert.equal(s[0].credential.Cf_u, (await acctL()).activeCf_u, '세션의 자격증명이 zkIdP 의 지금 자격증명이 아니다'); }
    // ② 속성 저장(자격증명을 내림) 뒤의 로그인 답이 늦다: zkIdP 는 새 자격증명 X 를 올렸지만 이 브라우저는 X 를 모른다 → 다음 로그인이 새 C_u 로 X 를 바꾼다
    const sv = await L.core.wrapperAttrRecord({ profile: { birthYear: '1990', country: 'KR' } }); assert.equal(sv.status, 200, j(sv.body)); assert.equal(sv.body.copy, 'retired', j(sv.body));
    assert.equal((await acctL()).activeCf_u, null, '저장이 자격증명을 내리지 않았다');
    L.lateIssue = true; t0 = Date.now();
    const c = await wlogin(L, 'g-late');
    assert.equal(c.r.status, 504, j(c.r.body)); assert.equal(c.r.body.reason, 'cia_timeout'); assert.ok(Date.now() - t0 < 15_000, `${Date.now() - t0}ms`);
    const X = (await acctL()).activeCf_u; assert.ok(X, 'zkIdP 가 늦은 발급의 자격증명을 올리지 않았다'); assert.equal(L.late?.body?.Cf_u, X);
    assert.equal((await sessionsOf()).filter((s) => s.credential?.Cf_u === X).length, 0, '실패한 시도의 세션 레코드가 남았다');
    const d = await wlogin(L, 'g-late');
    assert.equal(d.r.status, 200, j(d.r.body)); assert.equal(d.v.status, 200, j(d.v.body));
    const now1 = (await acctL()).activeCf_u; assert.notEqual(now1, X, '다음 로그인이 늦은 발급의 자격증명을 그대로 썼다(이 브라우저는 그 blind_u 를 모른다)');
    assert.ok((await sessionsOf()).some((s) => s.credential?.Cf_u === now1), '새 세션이 zkIdP 의 지금 자격증명 위에 있지 않다');
    assert.deepEqual((await L.kv.get('registration')).profile, { birthYear: '1990', country: 'KR' }, '저장한 속성이 로그인에 반영되지 않았다(늦은 발급이 임시 사본을 지웠다)');
  });
  // ---- 2026-12-15(후속 G1, 사용자 결정 "스크립트 바꾸고, 반영을 기다렸다 판정"): 래퍼 방식의 서비스는 움직이는 요청(입금·구매) 전에 응용 체인의 거울이 등록부(캐노니컬)를
  //      따라오기를 기다린다(여기서는 상한 4초 — MODE3_MIRROR_WAIT_MS). 거울이 뒤처진 동안 내려간 자격증명의 세션이 입금·구매를 하던 틈(점검 D1)을 닫는다 ----
  const svcG = stack.rps[1], infoG = (await svcG.get('/api/mode3/rp_info')).body;   // W20 — 래퍼 방식의 서비스(쿠키 장부가 열린다)
  const canonG = new ethers.Contract(cia.logAddress, MODE3_ROOTS_ABI, provider), mirG = new ethers.Contract(cia.mirrorAddress, MODE3_ROOTS_ABI, provider);
  const lagging = async () => (await canonG.regRoot()) !== (await mirG.regRoot());
  const untilLag = async (what) => { for (let i = 0; i < 100 && !(await lagging()); i++) await sleep(200); assert.equal(await lagging(), true, `시험 전제(${what}): 거울이 캐노니컬보다 뒤처져 있다`); };
  /** 서비스(기본 W20)에 zkIdP 로그인 → 쿠키 세션. ledger(body) 는 그 쿠키로 /api/mode3/ledger. */
  const cookieLogin = async (b, sub, { svc = svcG, inf = infoG } = {}) => {
    const bg = await b.core.wrapperBegin(); assert.equal(bg.status, 200, j(bg.body));
    const ch = (await svc.post('/api/mode3/challenge')).body;
    const r = await b.core.wrapperLogin({ arid: inf.arid, origin: inf.origin, cert_s: inf.cert_s, pk_trace: inf.pk_trace, r_s: ch.r_s, r_rp: ch.r_rp, allowAgent: '0', factoryAddress: inf.factoryAddress },
      { idToken: await mint(sub, bg.body.googleNonce), verifiedOrigin: inf.origin, googleMs: 1 });
    assert.equal(r.status, 200, j(r.body));
    const v = await svc.raw('/api/mode3/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ proof: r.body.proof, publicSignals: r.body.publicSignals, sig: r.body.sig, r_s: ch.r_s }) });
    assert.equal(v.status, 200, await v.text());
    const cookie = v.headers.get('set-cookie')?.split(';')[0]; assert.ok(cookie);
    const ledger = (body) => svc.post('/api/mode3/ledger', { body }, { Cookie: cookie });
    const krw = async () => { const x = await ledger('balance'); assert.equal(x.status, 200, j(x.body)); return Number(String(x.body.balance?.ledger?.KRW ?? '0').replace(/[^0-9]/g, '')); };
    const PPID = r.body.publicSignals[PUB_INDEX.PPID], account = await factoryAt(inf.factoryAddress, provider).computeAddress(BigInt(PPID));
    const rpLedger = (body) => svc.post('/api/rp/ledger', { body }, { Cookie: cookie });   // 같은 쿠키의 쿠키 장부(재검토 I-A — 화면은 zk 세션에 쓰지 않지만 콘솔·curl 로 닿는다)
    return { ch, cookie, ledger, rpLedger, krw, PPID, account, me: () => svc.get('/api/rp/me', { Cookie: cookie }), svc, inf };
  };
  const dep = (L) => L.ledger(`deposit:${Date.now()}`), buy = (L) => L.ledger(`buy:0.001:${Date.now()}`);
  const txsToSince = async (b0, addr) => { const out = []; for (let n = b0 + 1; n <= await provider.getBlockNumber(); n++) { const blk = await provider.getBlock(n, true); for (const tx of blk?.prefetchedTransactions ?? []) if (String(tx.to ?? '').toLowerCase() === addr.toLowerCase()) out.push(tx.hash); } return out; };
  await t('반영 지연 중 입금·구매(후속 G1): 거울을 멈춘 채 속성을 저장(자격증명이 내려감) → 그 세션의 입금·구매는 4초 기다린 뒤 503 registry_mirror_lag(장부·ETH 그대로, 그 계정으로 간 거래 없음) → 거울이 따라온 뒤에도 입금은 revalidate_required(처리되지 않음), 다시 확인은 revoked', async () => {
    const R = browser(undefined, 'Y2lkLUcxUkU'); await R.core.passkeyConnect({ credentialId: R.cid, s_u: R.salt });
    const L = await cookieLogin(R, 'g-g1-ret');
    const d0 = await dep(L); assert.equal(d0.status, 200, j(d0.body));
    const k0 = await L.krw(), e0 = await provider.getBalance(L.account), b0 = await provider.getBlockNumber();
    await stack.relayIfBehind(); stack.pauseAutoRelay(true);
    let saveP = null;
    try {
      saveP = R.core.wrapperAttrRecord({ profile: { birthYear: '1984', country: 'KR' } });   // 거울을 기다린다(30초) — 아래에서 거울을 풀면 끝난다
      await untilLag('내려간 자격증명');
      const t0 = Date.now(); const a = await dep(L), ms = Date.now() - t0;
      assert.equal(a.status, 503, j(a.body)); assert.equal(a.body.reason, 'registry_mirror_lag', j(a.body)); assert.ok(ms >= 3500, `기다리지 않았다: ${ms}ms`);
      const b = await buy(L); assert.equal(b.status, 503, j(b.body)); assert.equal(b.body.reason, 'registry_mirror_lag', j(b.body));
      // 재검토 I-A: 같은 쿠키의 /api/rp/ledger(입금·구매·보관 출금)도 아무것도 반영되지 않는다 — 2026-12-19(점검 A#4 — 판정 P4)부터는 기다리지 않고 409 use_zk_session(zkIdP 쿠키 세션은 그 길을 쓰지 못한다)
      const cw0 = (await L.ledger('balance')).body.balance?.custodyWei ?? null;
      for (const body of [`deposit:${Date.now()}`, `buy:0.001:${Date.now()}`, `withdraw:${ethers.Wallet.createRandom().address}:1:${Date.now()}`]) {
        const x = await L.rpLedger(body); assert.equal(x.status, 409, `${body}: ${j(x.body)}`); assert.equal(x.body.reason, 'use_zk_session', `${body}: ${j(x.body)}`);
      }
      assert.equal((await L.ledger('balance')).body.balance?.custodyWei ?? null, cw0, '쿠키 장부의 구매·출금이 보관 잔액을 바꿨다');
      assert.equal(await L.krw(), k0, '거울이 뒤처진 동안 내려간 자격증명의 입금·구매가 장부를 바꿨다');
      assert.equal(await provider.getBalance(L.account), e0, '구매가 ETH 를 보냈다'); assert.deepEqual(await txsToSince(b0, L.account), [], '그 계정으로 간 거래가 있다');
      assert.equal((await L.me()).status, 200, '로그인이 풀렸다(상한을 넘긴 요청은 세션을 잊지 않는다)');
    } finally { stack.pauseAutoRelay(false); }
    const sv = await saveP; assert.equal(sv.body.copy, 'retired', j(sv.body));
    assert.equal(await lagging(), false, '시험 전제: 거울이 따라왔다');
    const c = await dep(L); assert.equal(c.status, 401, j(c.body)); assert.equal(c.body.reason, 'revalidate_required', j(c.body));
    { const x = await L.rpLedger(`deposit:${Date.now()}`); assert.equal(x.status, 409, j(x.body)); assert.equal(x.body.reason, 'use_zk_session', j(x.body)); }   // 쿠키 장부는 zkIdP 쿠키 세션이 쓰지 못한다(2026-12-19 점검 A#4 — 그전에는 거울 root ≠ 세션 root 로 401)
    assert.equal(await L.krw(), k0, '거울이 따라온 뒤 내려간 자격증명의 입금이 반영됐다');
    const rv = await R.core.revalidate({ r_s: L.ch.r_s, arid: infoG.arid, origin: infoG.origin }); assert.equal(rv.status, 403, j(rv.body)); assert.equal(rv.body.reason, 'revoked');
    assert.equal(await provider.getBalance(L.account), e0); assert.deepEqual(await txsToSince(b0, L.account), []);
  });
  await t('반영 지연 중 정직한 사용자(후속 G1): 다른 사용자의 저장으로 거울이 뒤처진 동안 — 거울이 4초 안에 따라오면 기다렸다 지금처럼 revalidate_required → 다시 확인(패스키 한 번) → 입금이 정확히 한 번; 끝내 따라오지 않으면 503 registry_mirror_lag·로그인 그대로; 거울과 같으면 기다리지 않는다', async () => {
    const H = browser(undefined, 'Y2lkLUcxSE8'), P = browser(undefined, 'Y2lkLUcxUE8');
    await H.core.passkeyConnect({ credentialId: H.cid, s_u: H.salt }); await P.core.passkeyConnect({ credentialId: P.cid, s_u: P.salt });
    await cookieLogin(P, 'g-g1-other'); const L = await cookieLogin(H, 'g-g1-hon');   // P 의 첫 로그인이 등록부를 바꾸므로 먼저
    { const t0 = Date.now(); const a = await dep(L); assert.equal(a.status, 200, j(a.body)); assert.ok(Date.now() - t0 < 3000, `거울과 같은데 기다렸다: ${Date.now() - t0}ms`); }
    { const t0 = Date.now(); const a = await L.rpLedger(`deposit:${Date.now()}`); assert.equal(a.status, 409, j(a.body)); assert.equal(a.body.reason, 'use_zk_session', j(a.body)); assert.ok(Date.now() - t0 < 3000, `쿠키 장부: 기다렸다: ${Date.now() - t0}ms`); }   // 2026-12-19(점검 A#4 — 판정 P4): zkIdP 쿠키 세션은 쿠키 장부의 움직이는 요청을 쓰지 못한다(그전에는 정직한 사용자면 200) — 기다리지 않고 거절
    const k0 = await L.krw();
    await stack.relayIfBehind(); stack.pauseAutoRelay(true);
    let saveP = null, late = null;
    try {
      saveP = P.core.wrapperAttrRecord({ profile: { birthYear: '1979', country: 'JP' } });
      await untilLag('다른 사용자의 저장');
      // ① 끝내 따라오지 않음 — 상한 뒤 처리하지 않고 로그인 그대로
      const a = await dep(L); assert.equal(a.status, 503, j(a.body)); assert.equal(a.body.reason, 'registry_mirror_lag');
      assert.equal(await L.krw(), k0); assert.equal((await L.me()).status, 200);
      // ② 기다리는 사이 거울이 따라온다 — 지금처럼 revalidate_required(다시 확인으로 이어 간다)
      late = dep(L); await sleep(1500);
    } finally { stack.pauseAutoRelay(false); }
    const b = await late; assert.equal(b.status, 401, j(b.body)); assert.equal(b.body.reason, 'revalidate_required', j(b.body));
    assert.equal((await saveP).body.copy, 'retired');
    const c0 = H.calls;
    const rv = await H.core.revalidate({ r_s: L.ch.r_s, arid: infoG.arid, origin: infoG.origin }); assert.equal(rv.status, 200, j(rv.body));
    assert.equal(H.calls - c0, 1, '정직한 다시 확인의 패스키가 한 번이 아니다');
    const rb = await L.svc.post('/api/mode3/revalidate', { r_s: L.ch.r_s, proof: rv.body.proof, publicSignals: rv.body.publicSignals, sig: rv.body.sig }); assert.equal(rb.body.ok, true, j(rb.body));
    const d = await dep(L); assert.equal(d.status, 200, j(d.body));
    assert.equal(await L.krw(), k0 + 1_000_000, '입금이 정확히 한 번 반영되지 않았다');
  });
  await t('등록부 체인을 못 읽으면(후속 G1) 움직이는 요청은 503 chain_unavailable(처리하지 않음)·읽기는 그대로; MODE3_REV_CHAIN_RPC 가 없으면 지금처럼 거울만 보고 기다리지 않는다', async () => {
    // 첫 서비스를 래퍼 방식(쿠키 장부)으로 다시 띄운다 — 등록부 체인 RPC 를 닫힌 포트로
    await stack.restartRp({ MODE3_WALLET_KIND: 'zkwrapper', MODE3_REV_CHAIN_RPC: 'http://127.0.0.1:9' });
    const info1 = (await rp.get('/api/mode3/rp_info')).body;
    const D = browser(undefined, 'Y2lkLUcxRE4'); await D.core.passkeyConnect({ credentialId: D.cid, s_u: D.salt });
    const L = await cookieLogin(D, 'g-g1-down', { svc: rp, inf: info1 });
    const k0 = await L.krw();
    const a = await dep(L); assert.equal(a.status, 503, j(a.body)); assert.equal(a.body.reason, 'chain_unavailable', j(a.body));
    assert.equal(await L.krw(), k0, '등록부를 못 읽었는데 입금이 반영됐다'); assert.equal((await L.me()).status, 200);
    // 설정 없음(다른 방식·옛 설정): 지금 그대로 — 거울이 뒤처져 있어도 기다리지 않고 거울로만 판정한다
    await stack.restartRp({ MODE3_REV_CHAIN_RPC: '' });
    const N = browser(undefined, 'Y2lkLUcxTk8'), Q = browser(undefined, 'Y2lkLUcxUU8');
    await N.core.passkeyConnect({ credentialId: N.cid, s_u: N.salt }); await Q.core.passkeyConnect({ credentialId: Q.cid, s_u: Q.salt });
    await cookieLogin(Q, 'g-g1-noenv2', { svc: rp, inf: info1 }); const M = await cookieLogin(N, 'g-g1-noenv', { svc: rp, inf: info1 });
    await stack.relayIfBehind(); stack.pauseAutoRelay(true);
    let saveP = null;
    try {
      saveP = Q.core.wrapperAttrRecord({ profile: { birthYear: '1977', country: 'DE' } });
      await untilLag('설정 없음');
      const t0 = Date.now(); const x = await dep(M); assert.equal(x.status, 200, j(x.body)); assert.ok(Date.now() - t0 < 3000, `설정이 없는데 기다렸다: ${Date.now() - t0}ms`);
    } finally { stack.pauseAutoRelay(false); }
    await saveP;
  });
  // 2026-12-18(사용자 결정 — "구분하지 말고 속성 증명 만들기 실패로 그냥 실패 처리해줘"): 속성이 비어 있어 조건을 증명할 수 없는 로그인은 값이 조건에 맞지 않는 로그인과 같은
  // 한 가지 실패(disclosure_unsatisfiable)다 — 패스키 뒤, 발급 전에 끝난다. 그전(2026-11-24~12-17)에는 따로 attrs_unset 이었다
  await t('조건을 증명할 수 없는 로그인(2026-12-18): 속성이 비어 있어도·조건에 맞지 않아도 같은 400 disclosure_unsatisfiable — 패스키 한 번 뒤, 발급 요청 없음, 요청 키·로컬 등록이 남지 않는다(새 브라우저·등록된 브라우저)', async () => {
    const D = [{ lo: '1900', hi: '2000' }];
    const once = async (b, sub, extra = {}) => {
      const bg = await b.core.wrapperBegin(); assert.equal(bg.status, 200, j(bg.body));
      const idToken = await mint(sub, bg.body.googleNonce), ch = await challenge(), c0 = b.calls, i0 = b.issues().length;
      const r = await b.core.wrapperLogin({ ...loginBody(ch), disclose: D }, { idToken, verifiedOrigin: info.origin, ...extra });
      assert.equal(r.status, 400, j(r.body)); assert.deepEqual(Object.keys(r.body).filter((k) => k !== 'detail'), ['reason'], j(r.body)); assert.equal(r.body.reason, 'disclosure_unsatisfiable');
      assert.equal(b.calls - c0, 1, '패스키가 먼저다(한 번)'); assert.equal(b.issues().length, i0, '발급 요청을 보냈다');
      assert.equal(await reqKeyOf(b), undefined, '요청 키가 남았다');
      return r;
    };
    // 새 브라우저(등록 없음·사본 없음): 빈 속성 → 실패, 방금 만든 로컬 등록을 되돌린다
    const G = browser(undefined, 'Y2lkLWdpbmE'); assert.equal((await G.core.passkeyConnect({ credentialId: G.cid, s_u: G.salt })).status, 200);
    await once(G, 'g-gina'); assert.equal(await G.kv.get('registration'), undefined, '실패한 첫 로그인의 로컬 등록이 남았다');
    // 등록된 브라우저(속성이 빈 채 조건 없는 서비스로 등록했다): 빈 속성 → 같은 실패, 조건에 맞지 않는 속성(2015) → 같은 실패, 맞는 속성으로 다시 로그인하면 된다
    const H = browser(undefined, 'Y2lkLWhhbmE'); assert.equal((await H.core.passkeyConnect({ credentialId: H.cid, s_u: H.salt })).status, 200);
    { const f = await wlogin(H, 'g-hana'); assert.equal(f.r.status, 200, j(f.r.body)); assert.equal(f.v.status, 200, j(f.v.body)); }
    const auidH = (await auidOf({ s_u: BigInt(H.salt) })).toString();
    await once(H, 'g-hana');
    await once(H, 'g-hana', { profile: { birthYear: '2015', country: 'KR' }, recordAuid: auidH });
    const bg = await H.core.wrapperBegin(), ch = await challenge();
    const ok = await H.core.wrapperLogin({ ...loginBody(ch), disclose: D }, { idToken: await mint('g-hana', bg.body.googleNonce), verifiedOrigin: info.origin, profile: { birthYear: '1990', country: 'KR' }, recordAuid: auidH });
    assert.equal(ok.status, 200, j(ok.body));
  });
  // 2026-12-19(이상행동 점검 B#3 — 판정 P7): 1회용 요청 키가 kv 한 칸이라 동시에 진행한 두 흐름(zkONE·zkTWO 동시 로그인, 승인 창이 Google 에 가 있는 동안 /user 의 계정 더하기)이
  // 서로의 키를 덮고 지웠다. 이제 요청마다 제 칸이다 — 나중 시작이 앞 흐름을 깨지 않고, 앞 흐름이 끝나도 나중 흐름의 키가 남는다. 미리 한 서명도 다른 시작에 지워지지 않는다
  await t('B#3 요청 키는 요청마다 따로: 시작 둘(A·B) 뒤 A 토큰·B 토큰 로그인이 둘 다 된다, 끝나면 칸이 남지 않는다; 미리 한 서명은 다른 창의 시작 뒤에도 쓰인다', async () => {
    const P = browser(undefined, 'Y2lkLXBpYQ'), sub = 'g-pia';
    assert.equal((await P.core.passkeyConnect({ credentialId: P.cid, s_u: P.salt })).status, 200);
    { const f = await wlogin(P, sub); assert.equal(f.r.status, 200, j(f.r.body)); }
    const b1 = await P.core.wrapperBegin(), b2 = await P.core.wrapperBegin();
    const t1 = await mint(sub, b1.body.googleNonce), t2 = await mint(sub, b2.body.googleNonce);
    const r1 = await P.core.wrapperLogin(loginBody(await challenge()), { idToken: t1, verifiedOrigin: info.origin });
    assert.equal(r1.status, 200, `나중 시작이 앞 흐름의 요청 키를 덮었다: ${j(r1.body)}`);
    const r2 = await P.core.wrapperLogin(loginBody(await challenge()), { idToken: t2, verifiedOrigin: info.origin });
    assert.equal(r2.status, 200, `앞 흐름의 끝이 나중 흐름의 요청 키를 지웠다: ${j(r2.body)}`);
    assert.equal(await reqKeyOf(P), undefined, '끝난 요청의 칸이 남았다');
    const b3 = await P.core.wrapperBegin();
    const ps = await P.core.wrapperPresign({ kind: 'begin', pkE: b3.body.pkE }); assert.equal(ps.status, 200, j(ps.body));
    await P.core.wrapperBegin();   // 다른 창(서비스 로그인)이 그사이 시작했다
    const lb = await P.core.wrapperLinkBegin({ idToken: await mint(sub, b3.body.googleNonce), preOnly: true });
    assert.equal(lb.status, 200, `미리 한 서명이 다른 창의 시작에 지워졌다: ${j(lb.body)}`);
  });
  // 2026-12-19(점검 B#13 — 판정 P6): uint256 밖의 금액은 요청을 만들 수 없다 — 패스키·동기화·증명 전에 400 bad_amount(그전에는 서명·인코딩에서 던져 500 internal)
  await t('B#13 prepareTx: value 가 2^256 이상이면 패스키를 묻지 않고 400 bad_amount — 2^256-1 은 형식 검사를 지난다', async () => {
    const Q = browser(undefined, 'Y2lkLXF1aW4');
    const to = '0x00000000000000000000000000000000000000a1', c0 = Q.calls;
    const r = await Q.core.prepareTx({ r_s: '12345', to, value: (2n ** 256n).toString() });
    assert.equal(r.status, 400, j(r.body)); assert.equal(r.body.reason, 'bad_amount'); assert.equal(Q.calls, c0, '패스키를 물었다');
    const r2 = await Q.core.prepareTx({ r_s: '12345', to, value: (2n ** 256n - 1n).toString() });
    assert.equal(r2.body.reason, 'no_session', j(r2.body));
  });
  // 2026-12-19(점검 B#11): 발급 답에 문자열 사유가 없을 때 — 5xx 는 닿지 못한 것(cia_unavailable), 그 밖은 issue_failed. 사유 없는 403 을 "폐기된 계정" 으로 읽지 않는다(등록에 폐기 표시도 남기지 않는다)
  await t('B#11 발급 답이 JSON 이 아닌 502 면 502 cia_unavailable, 본문 없는 403 이면 issue_failed — account_disabled 가 아니고 accountRevokedAt 이 생기지 않는다', async () => {
    const R1 = browser(undefined, 'Y2lkLXJ1Ynk'), sub = 'g-ruby';
    assert.equal((await R1.core.passkeyConnect({ credentialId: R1.cid, s_u: R1.salt })).status, 200);
    { const f = await wlogin(R1, sub); assert.equal(f.r.status, 200, j(f.r.body)); }
    for (const [status, body, want] of [[502, '<html>502 Bad Gateway</html>', 'cia_unavailable'], [403, '', 'issue_failed']]) {
      R1.issueAnswer = { status, body };
      const out = await wlogin(R1, sub);
      assert.notEqual(out.r.status, 200, j(out.r.body)); assert.equal(out.r.body.reason, want, `${status}: ${j(out.r.body)}`);
      assert.equal((await R1.kv.get('registration')).accountRevokedAt ?? null, null, `${status}: 폐기 표시가 남았다`);
    }
    const ok = await wlogin(R1, sub); assert.equal(ok.r.status, 200, `다시 하면 된다: ${j(ok.r.body)}`);
  });
  // 2026-12-19(점검 B#10): 개발자 도구로 망가뜨린 저장값(txs 가 배열이 아님·credential 없는 세션)이 status 전체를 500 으로 만들어 /user 가 "세션 없음" 처럼 보였다
  await t('B#10 망가진 저장값: txs 가 배열이 아니고 세션 하나에 credential 이 없어도 status 는 200 — 그 항목만 건너뛴다', async () => {
    const S1 = browser(undefined, 'Y2lkLXNhbQ');
    await S1.kv.set('txs', { broken: true });
    await S1.kv.set('sessions', { 111: { arid: '1', PPID: '2' }, 222: 'x' });
    const r = await S1.core.status();
    assert.equal(r.status, 200, j(r.body)); assert.deepEqual(r.body.txs, []); assert.deepEqual(r.body.sessions, {});
  });
  // ---- 요구 반영 점검 3차(2026-12-20) 판정 S3: 상한 없는 읽기 — zkIdP 공개 설정(public_keys)·개봉 알림의 등록부 읽기 ----
  await t('S3 zkIdP 가 공개 설정(/cia/public_keys)에 답하지 않으면 계정 묻기는 상한 안에 502 cia_unavailable(끝없이 기다리지 않는다)', async () => {
    const HK = browser(undefined, 'Y2lkLVMzSw');
    const tok = await tokenFor(HK, 'g-s3-keys');
    HK.hangGet = '/cia/public_keys';
    const t0 = Date.now();
    const out = await Promise.race([HK.core.wrapperHasAccount({ idToken: tok }), sleep(45_000).then(() => ({ status: 'timeout', body: null }))]);
    assert.equal(HK.hungGet, 1, '시험 전제: public_keys 요청을 붙잡았다');
    assert.equal(out.status, 502, `멈춘 요청을 끝없이 기다렸거나 다른 답(${Date.now() - t0}ms): ${j(out)}`); assert.equal(out.body.reason, 'cia_unavailable');
  });
  await t('S3 pk_CIA 읽기(설정에 pkCia 가 없을 때)도 상한 안에 cia_unavailable 로 던진다', async () => {
    const { createIdp } = await import('../mode3/user/core/idp.js');
    const hang = (url, init) => new Promise((ok, no) => { init?.signal?.addEventListener('abort', () => no(init.signal.reason ?? new DOMException('aborted', 'AbortError')), { once: true }); });
    const idp = createIdp({ ciaUrl: 'http://127.0.0.1:9', fetch: hang });
    const t0 = Date.now();
    const got = await Promise.race([idp.pkCia().then(() => 'resolved', (e) => e?.reason ?? 'threw'), sleep(45_000).then(() => 'timeout')]);
    assert.equal(got, 'cia_unavailable', `${got} (${Date.now() - t0}ms)`);
    const pk = await Promise.race([idp.publicKeys().then(() => 'resolved', () => 'threw'), sleep(45_000).then(() => 'timeout')]);
    assert.equal(pk, 'threw', `publicKeys: ${pk}`);
  });
  await t('S3 개봉 알림(traceAlerts): 등록부 읽기가 답하지 않으면 상한 안에 503 chain_unavailable', async () => {
    const TA = browser(undefined, 'Y2lkLVMzVA', Date.now, { chainProxy: true, cfg: { trace: { ...(config.trace ?? {}), registry: ethers.Wallet.createRandom().address } } });
    // 지켜볼 계정이 있어야 체인을 읽는다(2026-12-21 — 내 계정 이벤트만 읽기). 읽기(로그·호출) 어느 것이든 답하지 않게 한다
    await TA.kv.set('tracePpids', { 12345: { account: ethers.Wallet.createRandom().address, serviceName: 'zkONE', origin: null } });
    TA.chainFail = (p) => (p === 'call' || p === 'getLogs' ? 'hang' : false);
    const t0 = Date.now();
    const out = await Promise.race([TA.core.traceAlerts(), sleep(45_000).then(() => ({ status: 'timeout', body: null }))]);
    assert.equal(out.status, 503, `멈춘 읽기를 끝없이 기다렸다(${Date.now() - t0}ms): ${j(out)}`); assert.equal(out.body.reason, 'chain_unavailable');
  });
  // 2026-12-21(사용자 결정 — 개봉 알림 "내 계정 이벤트만 읽기"): 지켜볼 계정(적어 둔 계정·세션의 계정)이 없는 브라우저는 체인을 읽지 않고 빈 목록이다
  await t('개봉 알림(traceAlerts): 지켜볼 계정이 없으면 체인을 읽지 않고 200 빈 목록 — 읽기가 답하지 않는 체인에서도 곧바로', async () => {
    const TB = browser(undefined, 'Y2lkLVQ1Qg', Date.now, { chainProxy: true, cfg: { trace: { ...(config.trace ?? {}), registry: ethers.Wallet.createRandom().address } } });
    const seen = [];
    TB.chainFail = (p) => { seen.push(String(p)); return 'hang'; };
    const out = await Promise.race([TB.core.traceAlerts(), sleep(10_000).then(() => ({ status: 'timeout', body: null }))]);
    assert.equal(out.status, 200, j(out)); assert.deepEqual(out.body.alerts, []); assert.equal(out.body.enabled, true);
    assert.deepEqual(seen.filter((p) => ['call', 'getLogs', 'send', 'getBlockNumber'].includes(p)), [], `지켜볼 계정이 없는데 체인을 읽었다: ${j(seen)}`);
  });
  // ---- 판정 S6: 세션 키가 이 패스키로 열리지 않는 세션 — 지갑이 세션 레코드를 스스로 지우지 않는다(사유로 답한다) ----
  await t('S6 세션 키 암호문이 이 패스키로 열리지 않으면 거래 준비·세션 끝내기는 409 session_key_unreadable — 세션 레코드는 남는다(전에는 지우고 no_session)', async () => {
    const SKB = browser(undefined, 'Y2lkLVM2Sw'); await SKB.core.passkeyConnect({ credentialId: SKB.cid, s_u: SKB.salt });
    const o = await wlogin(SKB, 'g-s6'); assert.equal(o.r.status, 200, j(o.r.body)); assert.equal(o.v.status, 200, j(o.v.body));
    const rs = BigInt(o.ch.r_s).toString();
    const rec = await skOf(SKB, rs); assert.ok(rec, '시험 전제: 세션 키 암호문이 있다');
    const ct = new Uint8Array(rec.ct); ct[0] ^= 1;
    await SKB.kv.set(`sk:${rs}`, { ...rec, ct });   // 손상(또는 다른 패스키로 잠긴 것) — 이 패스키의 금고 키로 열리지 않는다
    const tx = await newTx(SKB, o.ch);
    assert.equal(tx.status, 409, j(tx.body)); assert.equal(tx.body.reason, 'session_key_unreadable', j(tx.body));
    assert.ok(await sessionOf(SKB, o.ch), '세션 레코드를 지웠다');
    const end = await SKB.core.endSession({ r_s: rs });
    assert.equal(end.body?.reason, 'session_key_unreadable', j(end));
    assert.ok(await sessionOf(SKB, o.ch), '끝내기가 세션 레코드를 지웠다');
  });
  await t('래퍼 설정이 아닌 코어에서는 wrapperBegin·wrapperLogin 이 409 not_wrapper_mode', async () => {
    const kv = createMemKv();
    const core = createUserCore({ kv, config: { ...config, wrapper: false }, provider, canonProvider: provider, fullProve, passkey: { derive: async () => ({}) } });
    assert.equal((await core.wrapperBegin()).body.reason, 'not_wrapper_mode');
    assert.equal((await core.wrapperLogin({}, { idToken: 'a.b.c' })).body.reason, 'not_wrapper_mode');
    assert.equal((await core.wrapperLoginRecover({}, { idToken: 'a.b.c' })).body.reason, 'not_wrapper_mode');
    assert.equal((await core.zklLogin({}, { idToken: 'a.b.c' })).body.reason, 'not_wrapper_mode');
    assert.equal((await core.zklPrecheck({}, { verifiedOrigin: 'http://x' })).body.reason, 'not_wrapper_mode');
    assert.equal((await core.wrapperEnvelopeAdd({ idToken: 'a.b.c', kind: 'code' })).body.reason, 'not_wrapper_mode');
    assert.equal((await core.wrapperEnvelopeRemove({ idToken: 'a.b.c', id: '0'.repeat(32) })).body.reason, 'not_wrapper_mode');
  });
  // 2026-12-22(사용자 요청): 데모 초기화(세대 바뀜 — user.js)의 지우기는 이 브라우저가 알던 첫 로그인 계정의 이메일만 남긴다 — 초기화 뒤 첫 로그인에도 login_hint 를 넘겨
  // Google 의 계정 고르기 화면이 뜨지 않게. 화면의 "모두 지우기"(기본 wipe)는 그것도 지운다
  await t('wipe({ keepLoginHint: true }): 등록·세션·패스키 연결은 지우고 첫 로그인 계정의 이메일만 남긴다 — wrapperLogins 가 { registered: false, hint }, 등록 없이 한 번 더 초기화해도 이어지고, 기본 wipe() 는 지운다', async () => {
    const H = browser(undefined, 'Y2lkLWhpbnQ'); await H.core.passkeyConnect({ credentialId: H.cid, s_u: H.salt });
    assert.deepEqual((await H.core.wrapperLogins()).body, { registered: false, logins: [] }, '남긴 것이 없으면 hint 칸이 없다');
    const out = await wlogin(H, 'g-hint'); assert.equal(out.r.status, 200, j(out.r.body));
    const before = (await H.core.wrapperLogins()).body; assert.equal(before.registered, true); assert.equal(before.logins.find((x) => x.primary)?.email, 'g-hint@example.com'); assert.equal('hint' in before, false, '등록이 있으면 hint 칸이 없다');
    assert.equal((await H.core.wipe({ keepPasskey: false, keepLoginHint: true })).status, 200);
    assert.deepEqual(await H.kv.keys(), ['loginHint'], `남은 키: ${j(await H.kv.keys())}`);
    assert.deepEqual((await H.core.wrapperLogins()).body, { registered: false, logins: [], hint: 'g-hint@example.com' });
    assert.equal((await H.core.wipe({ keepPasskey: false, keepLoginHint: true })).status, 200);
    assert.equal((await H.core.wrapperLogins()).body.hint, 'g-hint@example.com', '등록 없이 한 번 더 초기화해도 남긴 값이 이어진다');
    assert.equal((await H.core.wipe()).status, 200);
    assert.deepEqual(await H.kv.keys(), []); assert.deepEqual((await H.core.wrapperLogins()).body, { registered: false, logins: [] }, '"모두 지우기" 는 남긴 이메일도 지운다');
  });
} finally { await stack.stop(); }
console.log(fails ? `\n${fails} 실패` : '\n모두 통과');
process.exit(fails ? 1 : 0);
