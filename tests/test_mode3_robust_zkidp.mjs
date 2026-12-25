// tests/test_mode3_robust_zkidp.mjs — zkIdP 서버의 이상행동(2026-12-19 점검 C — "어떤 이상행동을 해도 동작 후 실패"): 키를 잃은 운영자 슬롯·체인이 끊긴 발급·
// 반쯤 된 첫 가입·관리자 경로의 사유·큰 본문·추적 기록 열기·감사자의 실리지 않는 거래가 사유 있는 실패(또는 다시 쓸 수 있는 상태)로 끝나는지.
// 격리 zkIdP(래퍼, 추적 기록 등록부 켬) + 감사자 프로세스(수동). zkIdP·감사자의 체인 RPC 는 이 시험의 대리 서버를 거친다 — 체인 호출 일부를 일부러 끊는다.
// :8545·build/mode3(pi_cred·pi_trace) 필요. (chain)
//   node tests/test_mode3_robust_zkidp.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import vm from 'node:vm';
import { execFileSync } from 'node:child_process';
import { ethers } from 'ethers';
import * as snarkjs from 'snarkjs';
import { startIsolatedCia } from './helpers/isolated_cia.mjs';
import { spawnTied } from './helpers/spawn_tied.mjs';
import { getProvider } from './helpers/mode3_chain.mjs';
import { TESTUSER_ATTRS } from './helpers/mode3_flow.mjs';
import { linkKeyOf } from './helpers/mode3_zkl_flow.mjs';
import { createRegistration, createSessionKey, buildWrapperIssueBody } from '../lib/mode3_wallet.js';
import { WRAPPER_PREFIX, generateRequestKey, wrapperNonce, signIssue, signDigest, revokeDigest } from '../lib/mode3_wrapper_auth.js';
import { signLinkProof } from '../lib/mode3_link_key.js';
import { uidOf } from '../lib/mode3_oidc_nonce.js';
import { randomScalar, ppid as ppidOf } from '../lib/mode3_credential.js';
import { createShare } from '../lib/mode3_trace.js';
import { traceWitness } from '../lib/mode3_trace_record.js';
import { traceRegistryAt, registryPk } from '../lib/mode3_trace_chain.js';
import { proofToCalldata, deployFactory, FACTORY_ABI } from '../lib/mode3_onchain.js';

const RPC = process.env.CIA_RPC_URL || 'http://127.0.0.1:8545';
const WASM = 'build/mode3/pi_trace_js/pi_trace.wasm', ZKEY = 'build/mode3/pi_trace_final.zkey';
if (!fs.existsSync(ZKEY)) { console.log('BLOCKED: build/mode3/pi_trace_* 가 없다 — bash scripts/build_mode3_circuit.sh pi_trace'); process.exit(1); }
const j = (o) => JSON.stringify(o, (k, v) => (typeof v === 'bigint' ? v.toString() : v));
let fails = 0; async function t(n, f) { try { await f(); console.log('ok   -', n); } catch (e) { fails++; console.log('FAIL -', n, '\n      ', e.stack ?? e.message); } }
const deferred = () => { let resolve; const promise = new Promise((r) => { resolve = r; }); return { promise, resolve }; };
const provider = getProvider();
const upRpc = (method, params = []) => fetch(RPC, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) }).then((r) => r.json());
/** 거래가 가는 주소(raw 서명 거래·노드 계정의 거래 모두). */
const sendTo = (q) => {
  if (q?.method === 'eth_sendTransaction') return String(q.params?.[0]?.to ?? '').toLowerCase() || null;
  if (q?.method !== 'eth_sendRawTransaction') return null;
  try { return ethers.Transaction.from(q.params[0]).to?.toLowerCase() ?? null; } catch { return null; }
};
/** 체인 대리 서버 하나. down: 모든 호출을 503 으로 끊는다 · failSel: 그 함수 선택자의 eth_call 만 끊는다 · hold: 그 메서드의 다음 요청을 붙잡는다 ·
 *  neverMineTo: 그 주소로 가는 다음 거래 하나를 풀에 넣었다가 버린다(해시는 돌려준다 — 영영 블록에 실리지 않는다). */
async function makeRelay() {
  const st = { down: false, failSel: null, hold: null, neverMineTo: null, neverMined: [], asked: [] };
  const srv = http.createServer(async (req, res) => {
    let body = ''; for await (const c of req) body += c;
    if (st.down) { res.writeHead(503, { 'Content-Type': 'text/plain' }).end('chain down (test)'); return; }
    let qs = []; try { qs = [JSON.parse(body)].flat(); } catch { qs = []; }
    // asked(2026-12-19 L22): 거래 해시를 묻는 호출(거래·영수증 읽기)의 [시각, 해시] — 상한 뒤에도 그 거래를 계속 묻는 폴러가 남았는지 센다
    for (const q of qs) if (q?.method === 'eth_getTransactionByHash' || q?.method === 'eth_getTransactionReceipt') st.asked.push([Date.now(), String(q.params?.[0] ?? '').toLowerCase()]);
    if (st.failSel && qs.some((q) => q?.method === 'eth_call' && String(q.params?.[0]?.data ?? q.params?.[0]?.input ?? '').startsWith(st.failSel))) { res.writeHead(503, { 'Content-Type': 'text/plain' }).end('call refused (test)'); return; }
    if (st.hold && qs.some((q) => q?.method === st.hold.method)) { const g = st.hold; st.hold = null; g.seen.resolve(); await g.released.promise; }
    // revertEstimate(셀프 피드백 4차 O22): { to, data } — 그 주소로 가는 다음 가스 추정 하나를 그 되돌림 데이터로 답한다(컨트랙트가 되돌린 것과 같은 모양)
    const rv = st.revertEstimate ? qs.find((q) => q?.method === 'eth_estimateGas' && String(q.params?.[0]?.to ?? '').toLowerCase() === st.revertEstimate.to) : null;
    const rvData = rv ? st.revertEstimate.data : null; if (rv) st.revertEstimate = null;
    const lost = st.neverMineTo ? qs.find((q) => sendTo(q) === st.neverMineTo) : null;
    if (lost) { st.neverMineTo = null; await upRpc('evm_setAutomine', [false]); }
    try {
      const up = await fetch(RPC, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body });
      let out = await up.text();
      if (rv) { const fix = (a) => (a?.id === rv.id ? { jsonrpc: '2.0', id: a.id, error: { code: 3, message: 'execution reverted', data: rvData } } : a); const p = JSON.parse(out); out = JSON.stringify(Array.isArray(p) ? p.map(fix) : fix(p)); }
      if (lost) {
        const ans = [JSON.parse(out)].flat().find((a) => a.id === lost.id);
        if (ans?.result) { await upRpc('hardhat_dropTransaction', [ans.result]); st.neverMined.push(ans.result); }
        await upRpc('evm_setAutomine', [true]);
      }
      res.writeHead(up.status, { 'Content-Type': 'application/json' }).end(out);
    } catch (e) { res.writeHead(502).end(String(e.message)); }
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return Object.assign(st, { url: `http://127.0.0.1:${srv.address().port}`, close: () => new Promise((r) => srv.close(r)) });
}
const ciaRpc = await makeRelay(), audRpc = await makeRelay();

// 추적 기록 등록부 + 기록 하나(tests/test_mode3_trace_flow.mjs 와 같은 꼴 — 실제 π_trace)
const audDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zkd-aud-r-'));
const setup = execFileSync('node', ['scripts/mode3_trace_setup.mjs'], { env: { ...process.env, RPC, MODE3_AUDITOR_DIR: audDir }, encoding: 'utf8' });
const REG = /MODE3_TRACE_REGISTRY=(0x[0-9a-fA-F]{40})/.exec(setup)[1];
const registry = traceRegistryAt(REG, provider), chainid = (await provider.getNetwork()).chainId, ARID = 9002n;
const dummy = await (await provider.getSigner(6)).getAddress();
const FACTORY = await deployFactory(await provider.getSigner(5), { verifierAddress: dummy, arid: ARID, pkCIA: { x: 1n, y: 2n }, pkTrace: { x: 3n, y: 4n }, logAddress: dummy, traceRegistry: REG });   // 2026-12-25: 등록부에 묶인 팩토리 — 계정은 register 안에서만 생긴다
const factory = new ethers.Contract(FACTORY, FACTORY_ABI, provider);
const relayer = await provider.getSigner(3), service = await provider.getSigner(4);
const traced = await (async () => {
  const s_u = randomScalar(), account = await factory.computeAddress(await ppidOf({ s_u, arid: ARID, chainid }));
  const w = await traceWitness({ s_u, arid: ARID, chainid, pk_aud: await registryPk(registry), account });
  const { proof, publicSignals } = await snarkjs.groth16.fullProve(w.input, WASM, ZKEY); const { a, b, c } = await proofToCalldata(proof, publicSignals);
  await (await registry.connect(relayer).register(account, FACTORY, w.PPID, ARID, w.c1.x, w.c1.y, w.c2, a, b, c)).wait();
  return { account };
})();
const requestOpen = async () => { const n = Number(await registry.requestCount()); await (await registry.connect(service).requestOpen(traced.account, ethers.id('이상행동 시험'))).wait(); return n; };

const AUD_PORT = '5395', AUD_TOKEN = 'test-auditor-token-robust-0123456789abcdef0123';
let auditors = null;
/** 감사자 프로세스(수동 응답)를 띄운다 — 조각은 메모리에만 있어 다시 띄우면 낸 부분 복호를 잊는다. */
const startAuditors = () => new Promise((resolve, reject) => {
  const p = spawnTied('mode3_auditors.js', { cwd: process.cwd(), env: { ...process.env, MODE3_AUDITOR_DIR: audDir, MODE3_AUDITOR_RPC: audRpc.url, MODE3_TRACE_REGISTRY: REG, MODE3_AUDITOR_PORT: AUD_PORT, MODE3_AUDITOR_POLL_MS: '500', MODE3_AUDITOR_TOKEN: AUD_TOKEN, MODE3_AUDITOR_AUTO: '0', MODE3_AUDITOR_TX_WAIT_MS: '3000' }, out: 'pipe' });
  let out = ''; const on = (d) => { out += d; if (/up :\d+/.test(out)) resolve(p); };
  p.stdout.on('data', on); p.stderr.on('data', on); p.on('exit', (c) => reject(new Error(`감사자 프로세스가 끝났다(${c}): ${out}`)));
});
const stopAuditors = async () => { if (!auditors || auditors.exitCode !== null) return; const done = new Promise((r) => auditors.once('exit', r)); auditors.kill('SIGTERM'); await done; };
const audRespond = async (id, i, ms = 20_000) => { const r = await fetch(`http://127.0.0.1:${AUD_PORT}/respond/${id}/${i}`, { method: 'POST', headers: { 'X-Auditor-Token': AUD_TOKEN }, signal: AbortSignal.timeout(ms) }); return { status: r.status, body: await r.json().catch(() => null) }; };
auditors = await startAuditors();

const cia = await startIsolatedCia({ wrapper: true, env: { CIA_RPC_URL: ciaRpc.url, CIA_CHAIN_RPCS: `31337=${ciaRpc.url}`, CIA_PUBLISH_TX_WAIT_MS: '4000', MODE3_TRACE_REGISTRY: REG, MODE3_AUDITOR_URL: `http://127.0.0.1:${AUD_PORT}`, MODE3_AUDITOR_TOKEN: AUD_TOKEN } });
const stub = cia.oidc;
const AUD = (await cia.get('/.well-known/openid-configuration')).body.issuer;
/** 쿠키 그릇 하나 = 브라우저 하나(운영자 세션). */
function jar() {
  const m = new Map();
  const call = async (p, init = {}) => {
    const r = await fetch(`${cia.base}${p}`, { ...init, headers: { ...(init.headers ?? {}), ...(m.size ? { Cookie: [...m].map(([k, v]) => `${k}=${v}`).join('; ') } : {}) } });
    for (const sc of r.headers.getSetCookie()) { const first = sc.split(';')[0], i = first.indexOf('='); m.set(first.slice(0, i), first.slice(i + 1)); }
    return { status: r.status, body: await r.json().catch(() => null) };
  };
  return { post: (p, body) => call(p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body ?? {}) }), get: (p) => call(p) };
}
async function person(sub) {
  const uid = BigInt(uidOf(stub.provider, sub));
  const reg = await createRegistration(uid);
  return { sub, uid, s_u: reg.s_u, auid: reg.auid, attrs: [...TESTUSER_ATTRS], blind_u: randomScalar() };
}
/** 래퍼 발급 한 번(브라우저가 하는 일) — 답을 그대로 돌려준다. */
async function wrapIssue(who, arid) {
  const k = await generateRequestKey();
  const id_token = await stub.mint({ sub: who.sub, nonce: await wrapperNonce(k.pkE), extra: { email: `${who.sub}@example.com`, email_verified: true } });
  const max_height = BigInt(await provider.getBlockNumber()) + 300n;
  const built = await buildWrapperIssueBody({ uid: who.uid, s_u: who.s_u, linkKey: (await linkKeyOf(who.s_u)).address, blind_u: who.blind_u, attrs: who.attrs, arid: BigInt(arid), r_rp: randomScalar(), r_s: randomScalar(), session: createSessionKey(), chainid: 31337n, allowAgent: 0n, max_height });
  const sig = await signIssue(k.privateKey, built.body, AUD);
  const link_sig = await signLinkProof(linkKeyOf(who.s_u), { op: 'issue', auid: built.body.auid, key: (await wrapperNonce(k.pkE)).slice(WRAPPER_PREFIX.length) }, AUD);
  return cia.post('/cia/issue', { id_token, pk_e: k.pkE, sig, link_sig, ...built.body });
}
const acctOf = async (uid) => ((await cia.adminGet('/cia/accounts')).body.accounts ?? []).find((a) => String(a.uid) === String(uid)) ?? null;
const hasReason = (r, want) => { assert.equal(typeof r.body?.reason, 'string', `사유 없음: ${r.status} ${j(r.body)}`); if (want) assert.equal(r.body.reason, want, j(r.body)); };

try {
  const S1 = await cia.registerRp('http://127.0.0.1:3181', 's1');

  // ---- C#1(판정 P11) 키를 잃은 운영자 슬롯 ----
  await t('C#1: 만든 RP 의 키를 잃어도(새 세션) 같은 이름·같은 주소로 다시 만들면 201 로 새 키 — 옛 키는 등록에 못 쓰고, 다른 이름·다른 운영자는 사유 있는 409', async () => {
    const A = jar();
    assert.equal((await A.post('/cia/rp/signup', { id: 'op-lost', pwd: 'operator-lost-1' })).status, 201);
    assert.equal((await A.post('/cia/rp/login', { id: 'op-lost', pwd: 'operator-lost-1' })).status, 200);
    const first = await A.post('/cia/rp/create', { name: 'zkLOST', origin: 'http://127.0.0.1:3191' });
    assert.equal(first.status, 201, j(first.body));
    const B = jar();   // 새로 고침·재시작 뒤 = 그 키를 모르는 새 세션
    assert.equal((await B.post('/cia/rp/login', { id: 'op-lost', pwd: 'operator-lost-1' })).status, 200);
    const again = await B.post('/cia/rp/create', { name: 'zkLOST', origin: 'http://127.0.0.1:3191' });
    assert.equal(again.status, 201, `다시 만들 길이 없다: ${j(again.body)}`);
    assert.notEqual(again.body.key, first.body.key); assert.equal(again.body.rekeyed, true, j(again.body));
    assert.equal(((await B.get('/cia/rp/me')).body.rps ?? []).filter((s) => s.name === 'zkLOST').length, 1, '슬롯이 둘이 됐다');
    const share = await createShare(), w = ethers.Wallet.createRandom();
    const reg = (rp_key) => cia.post('/cia/register_rp', { name: 'zkLOST', origin: 'http://127.0.0.1:3191', pk_service: w.address, X_svc: { x: share.X.x.toString(), y: share.X.y.toString() }, rp_key });
    const old = await reg(first.body.key); assert.equal(old.status, 400, j(old.body)); assert.equal(old.body.reason, 'bad_rp_key');
    const other = await B.post('/cia/rp/create', { name: 'zkLOST', origin: 'http://127.0.0.1:3192' }); assert.equal(other.status, 409); hasReason(other, 'name_taken');
    const C = jar();
    await C.post('/cia/rp/signup', { id: 'op-other', pwd: 'operator-other-1' }); await C.post('/cia/rp/login', { id: 'op-other', pwd: 'operator-other-1' });
    const taken = await C.post('/cia/rp/create', { name: 'zkLOST', origin: 'http://127.0.0.1:3191' }); assert.equal(taken.status, 409); hasReason(taken, 'origin_taken');
    // 새 키로 등록 요청이 들어오면(슬롯이 'created' 가 아니다) 다시 만들기는 지금처럼 409
    const ok = await reg(again.body.key); assert.equal(ok.status, 202, j(ok.body));
    const late = await B.post('/cia/rp/create', { name: 'zkLOST', origin: 'http://127.0.0.1:3191' }); assert.equal(late.status, 409); hasReason(late, 'name_taken');
  });

  // ---- C#10 큰 본문·깨진 JSON ----
  await t('C#10: 256kb 넘는 본문은 413 payload_too_large, 깨진 JSON 은 400 malformed — 둘 다 사유가 있다', async () => {
    const big = await fetch(`${cia.base}/cia/issue`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ pad: 'x'.repeat(300_000) }) });
    const bb = await big.json().catch(() => null); assert.equal(big.status, 413, j(bb)); assert.equal(bb?.reason, 'payload_too_large', j(bb));
    const bad = await fetch(`${cia.base}/cia/wrapper/vault`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"op":' });
    const bdy = await bad.json().catch(() => null); assert.equal(bad.status, 400); assert.equal(bdy?.reason, 'malformed', j(bdy));
  });

  // ---- C#6 관리자 경로의 사유(체인과 무관한 것) ----
  await t('C#6(d·e·f): 이미 처리된 RP 의 승인·거절·회수·다시 대기, 없는 RP·계정, 활성 자격증명 없는 바꿔치기 — 모두 사유가 있다', async () => {
    for (const act of ['approve', 'deny', 'reopen']) { const r = await cia.adminPost(`/cia/rps/${S1.arid}/${act}`); assert.equal(r.status, 409, `${act} ${j(r.body)}`); hasReason(r, 'rp_already_decided'); }
    const none = await cia.adminPost('/cia/rps/123/approve'); assert.equal(none.status, 404); hasReason(none, 'unknown_service');
    for (const act of ['deny', 'reopen', 'revoke_cert']) { const r = await cia.adminPost(`/cia/rps/123/${act}`); assert.equal(r.status, 404); hasReason(r, 'unknown_service'); }
    for (const [p, body] of [['/cia/account/delete', { uid: '1' }], ['/cia/account/set_disabled', { uid: '1', disabled: true }], ['/cia/admin/registry/tamper', { uid: '1' }], ['/cia/admin/registry/restore', { uid: '1' }]]) {
      const r = await cia.adminPost(p, body); assert.equal(r.status, 404, `${p} ${j(r.body)}`); hasReason(r, 'unknown_account');
    }
    const ann = await person('g-robust-ann');
    assert.equal((await wrapIssue(ann, S1.arid)).status, 200);
    assert.equal((await cia.adminPost('/cia/revoke', { uid: ann.uid.toString(), scope: 'credential' })).status, 200);
    const tm = await cia.adminPost('/cia/admin/registry/tamper', { uid: ann.uid.toString() }); assert.equal(tm.status, 409); hasReason(tm, 'no_active_credential');
    const rc = await cia.adminPost('/cia/rps/123/revoke_cert'); hasReason(rc);
  });

  // ---- C#2·C#14 체인이 끊긴 첫 발급 ----
  const half = await person('g-robust-half');
  await t('C#2: 응용 체인에 닿지 못하면 래퍼 발급은 503 chain_unavailable(사유가 있다)', async () => {
    ciaRpc.down = true;
    try { const r = await wrapIssue(half, S1.arid); assert.equal(r.status, 503, j(r.body)); hasReason(r, 'chain_unavailable'); }
    finally { ciaRpc.down = false; }
  });
  await t('C#14(판정 P13): 한 번도 발급을 끝내지 못한 계정은 다른 패스키(다른 auid)의 다음 발급이 새 값으로 다시 고정한다 — 그 뒤 옛 패스키는 auid_pinned', async () => {
    const before = await acctOf(half.uid);
    assert.equal(before?.auid, half.auid.toString(), '체인 없는 첫 발급이 auid 를 고정하지 않았다(재현 전제가 다르다)');
    const fresh = await person('g-robust-half');   // 같은 Google 계정, 새 패스키(salt)
    const r = await wrapIssue(fresh, S1.arid);
    assert.equal(r.status, 200, `반쯤 된 계정이 다음 가입을 막았다: ${j(r.body)}`);
    assert.equal((await acctOf(half.uid)).auid, fresh.auid.toString());
    const old = await wrapIssue(half, S1.arid); assert.equal(old.status, 409, j(old.body)); assert.equal(old.body.reason, 'auid_pinned');
  });

  // ---- C#6 게시·거울(체인) ----
  await t('C#6(a): 체인이 끊긴 채 관리자 "게시" 는 사유 chain_unavailable', async () => {
    ciaRpc.down = true;
    try { const r = await cia.adminPost('/cia/publish'); assert.ok(r.status >= 500, j(r.body)); hasReason(r, 'chain_unavailable'); }
    finally { ciaRpc.down = false; }
  });
  await t('C#6(b): 다른 게시가 도는 동안 관리자 "게시" 는 기다리지 않고 409 publish_busy — 도는 게시는 그대로 끝난다', async () => {
    const bo = await person('g-robust-bo');
    ciaRpc.hold = { method: 'eth_sendRawTransaction', seen: deferred(), released: deferred() };
    const g = ciaRpc.hold;
    const inflight = wrapIssue(bo, S1.arid);
    await g.seen.promise;
    try { const r = await cia.adminPost('/cia/publish'); assert.equal(r.status, 409, j(r.body)); hasReason(r, 'publish_busy'); }
    finally { g.released.resolve(); }
    assert.equal((await inflight).status, 200);
  });
  await t('C#6(c): 체인이 끊긴 채 "거울 다시 맞추기" 는 사유가 있는 실패', async () => {
    ciaRpc.down = true;
    try { const r = await cia.adminPost('/cia/admin/relay'); assert.ok(r.status >= 500, j(r.body)); hasReason(r); assert.ok(['mirror_relay_failed', 'chain_unavailable'].includes(r.body.reason), j(r.body)); }
    finally { ciaRpc.down = false; }
  });
  await t('C#6(a-2): 게시 거래가 상한 안에 블록에 실리지 않으면 관리자 "게시" 는 사유 publish_pending(거래 해시와 함께) — 다음 게시가 같은 칸을 싣는다', async () => {
    const cy = await person('g-robust-cy');
    assert.equal((await wrapIssue(cy, S1.arid)).status, 200);
    ciaRpc.neverMineTo = cia.logAddress.toLowerCase();
    const tm = await cia.adminPost('/cia/admin/registry/tamper', { uid: cy.uid.toString() });   // 바꿔치기의 게시가 실리지 않는다 → 게시 대기 칸이 남는다
    assert.equal(tm.status, 200, j(tm.body)); assert.equal(tm.body.published, false, j(tm.body));
    ciaRpc.neverMineTo = cia.logAddress.toLowerCase();
    const r = await cia.adminPost('/cia/publish');
    assert.ok(r.status >= 500, j(r.body)); hasReason(r, 'publish_pending'); assert.match(String(r.body.txHash ?? ''), /^0x[0-9a-f]{64}$/, j(r.body));
    // 셀프 피드백 4차 O21: 바꿔치기의 답은 게시 실패의 사유와 풀에 남은 거래를 버리지 않는다, 상태(/cia/state)에 마지막 게시 실패가 남는다
    assert.equal(tm.body.publishReason, 'publish_pending', j(tm.body)); assert.match(String(tm.body.pendingTx ?? ''), /^0x[0-9a-f]{64}$/, j(tm.body)); assert.equal(tm.body.publishSkipped, undefined, j(tm.body));
    { const s = (await cia.get('/cia/state')).body; assert.equal(s.lastPublishError?.reason, 'publish_pending', j(s)); assert.match(String(s.lastPublishError.pendingTx ?? ''), /^0x[0-9a-f]{64}$/); assert.ok('explorers' in s && 'lastPublishTx' in s, j(s)); }
    const ok = await cia.adminPost('/cia/publish'); assert.equal(ok.status, 200, j(ok.body)); assert.equal(ok.body.published, true, j(ok.body));
    { const s = (await cia.get('/cia/state')).body; assert.equal(s.lastPublishError, null, `성공한 게시 뒤에도 실패가 남았다: ${j(s)}`); assert.equal(s.lastPublishTx, ok.body.txHash); }
    const rs = await cia.adminPost('/cia/admin/registry/restore', { uid: cy.uid.toString() }); assert.equal(rs.status, 200);
    assert.equal(rs.body.published, true, j(rs.body)); assert.match(String(rs.body.publishTx ?? ''), /^0x[0-9a-f]{64}$/, `게시 거래가 답에 없다: ${j(rs.body)}`);
  });
  // 셀프 피드백 4차 O22: 되돌려질 게시(가스 추정이 되돌림)는 internal 이 아니라 publish_reverted + 되돌림 이름 — 마지막 게시 실패에도 남는다
  await t('O22 관리자 "게시" 의 가스 추정이 EpochNotIncreasing 으로 되돌려지면 502 publish_reverted·revertName — internal 아님, 상태의 마지막 게시 실패도 같다; 다음 게시는 된다', async () => {
    const cz = await person('g-robust-cz');
    assert.equal((await wrapIssue(cz, S1.arid)).status, 200);
    const sel = ethers.id('EpochNotIncreasing(uint64,uint64)').slice(0, 10);
    ciaRpc.revertEstimate = { to: cia.logAddress.toLowerCase(), data: sel + ethers.AbiCoder.defaultAbiCoder().encode(['uint64', 'uint64'], [1, 2]).slice(2) };
    const tm = await cia.adminPost('/cia/admin/registry/tamper', { uid: cz.uid.toString() });
    ciaRpc.revertEstimate = null;
    assert.equal(tm.status, 200, j(tm.body)); assert.equal(tm.body.published, false, j(tm.body)); assert.equal(tm.body.publishReason, 'publish_reverted', j(tm.body)); assert.equal(tm.body.revertName, 'EpochNotIncreasing', j(tm.body));
    ciaRpc.revertEstimate = { to: cia.logAddress.toLowerCase(), data: sel + ethers.AbiCoder.defaultAbiCoder().encode(['uint64', 'uint64'], [1, 2]).slice(2) };
    const r = await cia.adminPost('/cia/publish');
    ciaRpc.revertEstimate = null;
    assert.equal(r.status, 502, j(r.body)); hasReason(r, 'publish_reverted'); assert.equal(r.body.revertName, 'EpochNotIncreasing', j(r.body));
    { const s = (await cia.get('/cia/state')).body; assert.equal(s.lastPublishError?.reason, 'publish_reverted', j(s)); assert.equal(s.lastPublishError.revertName, 'EpochNotIncreasing'); }
    const ok = await cia.adminPost('/cia/publish'); assert.equal(ok.status, 200, j(ok.body)); assert.equal(ok.body.published, true, j(ok.body));
    assert.equal((await cia.adminPost('/cia/admin/registry/restore', { uid: cz.uid.toString() })).status, 200);
  });

  // ---- C#3·C#5·C#12 추적 기록 "열기" ----
  const id0 = await requestOpen();
  await t('C#3: 없는 번호는 404 trace_unknown_request, 체인에 닿지 못하면 502 trace_unavailable — 감사자 키(등록부의 pk)를 못 읽어도 502 trace_unavailable', async () => {
    const none = await cia.adminPost('/cia/admin/trace/999/open'); assert.equal(none.status, 404, j(none.body)); hasReason(none, 'trace_unknown_request');
    ciaRpc.down = true;
    try { const r = await cia.adminPost(`/cia/admin/trace/${id0}/open`); assert.equal(r.status, 502, j(r.body)); hasReason(r, 'trace_unavailable'); }
    finally { ciaRpc.down = false; }
    ciaRpc.failSel = ethers.id('pkAudX()').slice(0, 10);
    try { const r = await cia.adminPost(`/cia/admin/trace/${id0}/open`); assert.equal(r.status, 502, j(r.body)); hasReason(r, 'trace_unavailable'); }
    finally { ciaRpc.failSel = null; }
  });
  await t('C#5(서버): 감사자 하나만 응답한 요청을 열면 409 trace_shares_short', async () => {
    assert.equal((await audRespond(id0, 1)).status, 200);
    const r = await cia.adminPost(`/cia/admin/trace/${id0}/open`); assert.equal(r.status, 409, j(r.body)); hasReason(r, 'trace_shares_short');
  });
  await t('C#12: 감사자 둘이 응답한 뒤 감사자 프로세스가 다시 뜨면 열기는 409 trace_shares_lost(체인 표시는 둘인데 조각이 없다) — 감사자를 다시 누르면(체인 거래 없음) 열린다', async () => {
    assert.equal((await audRespond(id0, 2)).status, 200);
    await stopAuditors(); auditors = await startAuditors();
    const r = await cia.adminPost(`/cia/admin/trace/${id0}/open`); assert.equal(r.status, 409, j(r.body)); hasReason(r, 'trace_shares_lost');
    const h0 = await provider.getBlockNumber();
    for (const i of [1, 2]) assert.equal((await audRespond(id0, i)).status, 200);
    assert.equal(await provider.getBlockNumber(), h0, '다시 누른 응답이 체인에 거래를 냈다');
    const ok = await cia.adminPost(`/cia/admin/trace/${id0}/open`); assert.equal(ok.status, 200, j(ok.body));
  });

  // ---- 요구 반영 점검 3차(2026-12-20) 판정 S19·S22 ----
  await t('S19 감사자의 답 모양이 틀리면(공개 조각·부분 복호를 읽지 못함) 열기는 500 internal 이 아니라 502 trace_auditors_unavailable', async () => {
    await stopAuditors();
    const fake = http.createServer((req, res) => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(req.url.startsWith('/pk') ? JSON.stringify({ shares: [{ index: 1, X: 'not-a-point' }, { index: 2, X: null }] }) : JSON.stringify({ parts: [{ index: 1, D: 'x' }, { index: 2 }] })); });
    await new Promise((r) => fake.listen(Number(AUD_PORT), '127.0.0.1', r));
    try { const r = await cia.adminPost(`/cia/admin/trace/${id0}/open`); assert.equal(r.status, 502, j(r.body)); hasReason(r, 'trace_auditors_unavailable'); }
    finally { await new Promise((r) => fake.close(r)); auditors = await startAuditors(); }
  });
  await t('S22 래퍼에서 닫힌 화면 주소(/account·/login)를 브라우저로 열면 날것 JSON 이 아니라 wrapper_mode 의 문장과 홈 링크가 든 작은 화면 — API 요청의 답은 그대로 JSON', async () => {
    for (const p of ['/account', '/login']) {
      const r = await fetch(`${cia.base}${p}`, { headers: { Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8' } });
      const body = await r.text();
      assert.equal(r.status, 403, `${p}: ${r.status}`);
      assert.match(r.headers.get('content-type') ?? '', /text\/html/, `${p}: ${r.headers.get('content-type')}`);
      assert.ok(body.includes('이 서버에는 없는 기능입니다') && /href="\/"/.test(body), `${p}: ${body.slice(0, 300)}`);
      const api = await fetch(`${cia.base}${p}`, { headers: { Accept: 'application/json' } });
      assert.equal(api.status, 403); assert.equal((await api.json()).reason, 'wrapper_mode');
    }
  });

  // ---- C#11 감사자의 실리지 않는 거래 ----
  await t('C#11: 응답 표시 거래가 블록에 실리지 않으면 그 응답은 상한 뒤 502 trace_respond_pending(거래 해시) — 줄이 풀려 다른 감사자의 응답은 끝난다', async () => {
    const id1 = await requestOpen();
    audRpc.neverMineTo = REG.toLowerCase();
    const t0 = Date.now();
    const a = await audRespond(id1, 1, 25_000).catch((e) => ({ status: 0, body: { error: String(e.message) } }));
    // 셀프 피드백 4차 O22: 시간 초과는 trace_respond_pending(나중에 실릴 수 있다 — 그 거래의 해시와 함께), 되돌림·체인 불통과 가른다(그전에는 셋 다 trace_respond_failed)
    assert.equal(a.status, 502, `실리지 않는 거래를 끝없이 기다렸다(${Date.now() - t0}ms): ${j(a.body)}`); hasReason(a, 'trace_respond_pending'); assert.match(String(a.body.txHash ?? ''), /^0x[0-9a-f]{64}$/, j(a.body));
    assert.equal(audRpc.neverMined.length, 1, '거래를 버리는 대리가 돌지 않았다');
    const b = await audRespond(id1, 2, 25_000).catch((e) => ({ status: 0, body: { error: String(e.message) } }));
    assert.equal(b.status, 200, j(b.body)); assert.deepEqual(b.body.ready, [2]);
    const again = await audRespond(id1, 1, 25_000); assert.equal(again.status, 200, `다시 누른 응답: ${j(again.body)}`); assert.deepEqual(again.body.ready?.sort(), [1, 2]);
  });
  // L22(2026-12-19 — C#11 이 남긴 것): 상한을 넘긴 응답 표시 거래를 감사자 프로세스가 그 뒤에도 계속 묻는가(남는 폴러) — 상한 뒤 2초부터 10초 동안 그 해시를 묻는 호출이 없어야 한다
  await t('L22: 상한을 넘긴 응답 표시 거래(블록에 실리지 않음)를 감사자 프로세스가 상한 뒤에 계속 묻지 않는다 — 502 trace_respond_pending 뒤 그 해시를 묻는 호출 0', async () => {
    const id2 = await requestOpen();
    const n0 = audRpc.neverMined.length;
    audRpc.neverMineTo = REG.toLowerCase();
    const a = await audRespond(id2, 1, 25_000).catch((e) => ({ status: 0, body: { error: String(e.message) } }));
    assert.equal(a.status, 502, j(a.body)); hasReason(a, 'trace_respond_pending');   // O22: 시간 초과(그전에는 trace_respond_failed)
    assert.equal(audRpc.neverMined.length, n0 + 1, '거래를 버리는 대리가 돌지 않았다');
    const lost = audRpc.neverMined[n0].toLowerCase();
    await new Promise((r) => setTimeout(r, 2_000));
    const t1 = Date.now();
    await new Promise((r) => setTimeout(r, 10_000));
    const later = audRpc.asked.filter(([at, h]) => at >= t1 && h === lost).length;
    assert.equal(later, 0, `상한을 넘긴 거래를 감사자 프로세스가 그 뒤 10초 동안 ${later}번 더 물었다(남은 폴러)`);
    const b = await audRespond(id2, 1, 25_000); assert.equal(b.status, 200, `다시 누른 응답: ${j(b.body)}`);
  });

  // ---- L12(남긴 것 5부): 사유 없는 실패 — 체인 대리로 재현되는 것만 고친다. 재현되지 않으면 회귀 사례로 남는다 ----
  /** 래퍼 계정 폐기 한 번(/user 의 "계정 폐기" 가 Google 을 다녀와 하는 일). */
  async function selfRevoke(who) {
    const k = await generateRequestKey();
    const id_token = await stub.mint({ sub: who.sub, nonce: await wrapperNonce(k.pkE), extra: { email: `${who.sub}@example.com`, email_verified: true } });
    return cia.post('/cia/account/self_revoke', { id_token, pk_e: k.pkE, sig: await signDigest(k.privateKey, revokeDigest({ scope: 'account' }, AUD)), owner: who.uid.toString() });
  }
  await t('L12: 체인이 끊긴 채(또는 게시 거래가 실리지 않는 채) 래퍼 계정 폐기 — 사유 없는 500 이 아니라 폐기는 걸리고(200, published:false), 실패라면 사유가 있다', async () => {
    for (const how of ['down', 'neverMine']) {
      const who = await person(`g-robust-rv-${how}`);
      assert.equal((await wrapIssue(who, S1.arid)).status, 200);
      if (how === 'down') ciaRpc.down = true; else ciaRpc.neverMineTo = cia.logAddress.toLowerCase();
      let r;
      try { r = await selfRevoke(who); } finally { ciaRpc.down = false; ciaRpc.neverMineTo = null; }
      if (r.status >= 400) hasReason(r);
      else { assert.equal(r.body?.disabled, true, `${how}: ${j(r.body)}`); assert.equal(r.body?.published, false, `${how}: ${j(r.body)}`); }
      assert.equal((await acctOf(who.uid))?.disabled, true, `${how}: 계정이 막히지 않았다`);
    }
    assert.equal((await cia.adminPost('/cia/publish')).status, 200);   // 남은 게시 대기 칸을 싣는다(뒤 사례가 깨끗하게)
  });
  await t('L12: 체인이 끊긴 채 서비스 등록 요청(/cia/register_rp — 서비스 서버가 부른다) — 실패라면 사유가 있다', async () => {
    const share = await createShare(), w = ethers.Wallet.createRandom();
    ciaRpc.down = true;
    let r;
    try { r = await cia.post('/cia/register_rp', { name: 'zkCHAINLESS', origin: 'http://127.0.0.1:3199', pk_service: w.address, X_svc: { x: share.X.x.toString(), y: share.X.y.toString() } }); }
    finally { ciaRpc.down = false; }
    if (r.status >= 400) hasReason(r); else assert.equal(r.status, 202, j(r.body));
  });

  // ---- L23(2026-12-19): 래퍼 방식에서 닿는 경로의 직접 요청 — 틀린 본문·빠진 칸·틀린 형식의 거절(4xx·5xx)에 모두 사유가 있고, 그 이름이 문구 사전에 있다 ----
  globalThis.window ??= {}; vm.runInThisContext(fs.readFileSync(new URL('../mode3/common/strings.js', import.meta.url), 'utf8'));
  const REASONS = globalThis.window.DemoStrings.reasons;
  const reasonless = (rows) => rows.filter(([, r]) => r.status >= 400).flatMap(([label, r]) => (typeof r.body?.reason !== 'string' ? [`${label}: ${r.status} 사유 없음 ${j(r.body).slice(0, 120)}`]
    : REASONS[r.body.reason] ? [] : [`${label}: ${r.status} 사전에 없는 사유 ${r.body.reason}`]));
  await t('L23 zkIdP(cia.js) 직접 요청: 서비스 등록·폐기·래퍼 경로·관리자·운영자·감사자 페이지·추적 결과·발급 기록 개봉의 거절에 모두 사전에 있는 사유', async () => {
    const rows = [];
    const share = await createShare(), w = ethers.Wallet.createRandom(), X = { x: share.X.x.toString(), y: share.X.y.toString() };
    rows.push(['register_rp 빈 본문', await cia.post('/cia/register_rp', {})]);
    rows.push(['register_rp 부분군 밖의 점', await cia.post('/cia/register_rp', { name: 'zkBADPT', origin: 'http://127.0.0.1:3203', pk_service: w.address, X_svc: { x: '1', y: '2' } })]);
    const dn = await cia.post('/cia/register_rp', { name: 'zkDENY', origin: 'http://127.0.0.1:3204', pk_service: w.address, X_svc: X }); assert.equal(dn.status, 202, j(dn.body));
    assert.equal((await cia.adminPost(`/cia/rps/${dn.body.arid}/deny`)).status, 200);
    rows.push(['register_rp 거절된 서비스', await cia.post('/cia/register_rp', { name: 'zkDENY', origin: 'http://127.0.0.1:3204', pk_service: w.address, X_svc: X })]);
    rows.push(['revoke 틀린 scope', await cia.adminPost('/cia/revoke', { scope: 'nope', uid: '1' })]);
    rows.push(['self_revoke 빈 본문', await cia.post('/cia/account/self_revoke', {})]);
    rows.push(['self_revoke 틀린 형식', await cia.post('/cia/account/self_revoke', { id_token: 'x.y.z', pk_e: { x: '1' }, sig: 'zz', owner: 'abc' })]);
    for (const p of ['/cia/issue', '/cia/wrapper/vault', '/cia/wrapper/link', '/cia/wrapper/envelope', '/cia/wrapper/zkl_token', '/cia/wrapper/has_account']) {
      rows.push([`${p} 빈 본문`, await cia.post(p, {})]);
      rows.push([`${p} 틀린 형식`, await cia.post(p, { id_token: 7, pk_e: 'x', sig: 1, op: 'bogus', auid: 'z' })]);
    }
    for (const [p, body] of [['/cia/account/set_disabled', {}], ['/cia/account/delete', {}], ['/cia/admin/registry/tamper', {}], ['/cia/admin/registry/restore', {}], ['/cia/rps/abc/approve', {}],
      ['/cia/admin/trace/abc/open', {}], ['/cia/openings/abc/approve', {}], ['/cia/openings/abc/deny', {}]]) rows.push([`관리자 ${p}`, await cia.adminPost(p, body)]);
    rows.push(['관리자 비밀번호 없는 게시', await cia.post('/cia/publish', {})]);
    const op = jar();
    rows.push(['운영자 가입 빈 본문', await op.post('/cia/rp/signup', {})]);
    rows.push(['운영자 로그인 빈 본문', await op.post('/cia/rp/login', {})]);
    rows.push(['운영자 로그인 전 만들기', await op.post('/cia/rp/create', {})]);
    await op.post('/cia/rp/signup', { id: 'op-l23', pwd: 'operator-l23-1' }); assert.equal((await op.post('/cia/rp/login', { id: 'op-l23', pwd: 'operator-l23-1' })).status, 200);
    rows.push(['운영자 만들기 빈 본문', await op.post('/cia/rp/create', {})]);
    rows.push(['운영자 인증서 요청 빈 본문', await op.post('/cia/rp/request_cert', {})]);
    rows.push(['감사자 페이지 비밀번호 없음', await cia.post('/cia/auditor/respond/0/1', {})]);
    rows.push(['추적 결과 틀린 번호', await cia.get('/cia/trace/result/abc')]);
    rows.push(['발급 기록 개봉 요청(추적 기록 전용)', await cia.post('/cia/open/request', {})]);
    rows.push(['발급 기록 개봉 결과(추적 기록 전용)', await cia.get('/cia/open/abc')]);
    const bad = reasonless(rows);
    assert.deepEqual(bad, [], `사유 없는 거절:\n  ${bad.join('\n  ')}`);
    assert.ok(rows.filter(([, r]) => r.status >= 400).length >= 30, `거절이 너무 적다(시험 전제): ${rows.filter(([, r]) => r.status < 400).map(([l, r]) => `${l} ${r.status}`).join(', ')}`);
  });
  await t('L23 감사자 프로세스(mode3_auditors.js) 직접 요청: 토큰 없음·틀린 토큰·다른 이름(Host)·틀린 번호·체인 끊김의 거절에 모두 사전에 있는 사유', async () => {
    const audRaw = (p, { method = 'GET', token = AUD_TOKEN, host = null } = {}) => new Promise((resolve, reject) => {
      const q = http.request({ host: '127.0.0.1', port: Number(AUD_PORT), path: p, method, timeout: 20_000, headers: { ...(token ? { 'X-Auditor-Token': token } : {}), ...(host ? { Host: host } : {}) } }, (res) => {
        let b = ''; res.on('data', (c) => { b += c; }); res.on('end', () => { let body = null; try { body = JSON.parse(b); } catch { body = null; } resolve({ status: res.statusCode, body }); });
      });
      q.on('error', reject); q.on('timeout', () => q.destroy(new Error('timeout'))); q.end();
    });
    const rows = [];
    rows.push(['토큰 없음', await audRaw('/requests', { token: null })]);
    rows.push(['틀린 토큰', await audRaw('/requests', { token: 'x'.repeat(AUD_TOKEN.length) })]);
    rows.push(['다른 이름(Host)', await audRaw('/pk', { host: 'evil.test' })]);
    rows.push(['틀린 번호 /respond/abc', await audRaw('/respond/abc', { method: 'POST' })]);
    rows.push(['틀린 번호 /respond/abc/1', await audRaw('/respond/abc/1', { method: 'POST' })]);
    rows.push(['틀린 감사자 /respond/0/7', await audRaw('/respond/0/7', { method: 'POST' })]);
    rows.push(['없는 부분 복호 /shares/abc', await audRaw('/shares/abc')]);
    audRpc.down = true;
    try { rows.push(['체인 끊김 /requests', await audRaw('/requests')]); } finally { audRpc.down = false; }
    const bad = reasonless(rows);
    assert.deepEqual(bad, [], `사유 없는 거절:\n  ${bad.join('\n  ')}`);
    assert.equal(rows.filter(([, r]) => r.status >= 400).length, rows.length, `거절되지 않은 요청(시험 전제): ${rows.filter(([, r]) => r.status < 400).map(([l, r]) => `${l} ${r.status}`).join(', ')}`);
  });
} finally {
  await stopAuditors().catch(() => {});
  await cia.stop().catch(() => {});
  await ciaRpc.close(); await audRpc.close();
  provider.destroy();
  fs.rmSync(audDir, { recursive: true, force: true });
}
console.log(fails ? `\n${fails} 실패` : '\n모두 통과');
process.exit(fails ? 1 : 0);
