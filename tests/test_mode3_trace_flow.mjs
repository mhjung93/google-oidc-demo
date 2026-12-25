// 추적 기록의 끝에서 끝(스펙 2026-11-26 ppid-account-trace §4·§5): 등록부 배포(scripts/mode3_trace_setup.mjs) → 사용자의 기록(실제 π_trace) → 개봉 요청 거래 →
// 감사자 프로세스(mode3_auditors.js)가 요청을 본 뒤 부분 복호 → 조합(openFromParts)으로 auid. :8545·build/mode3/pi_trace_*·artifacts 필요. (chain)
//   node tests/test_mode3_trace_flow.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { spawnTied } from './helpers/spawn_tied.mjs';
import { ethers } from 'ethers';
import * as snarkjs from 'snarkjs';
import { traceWitness, openFromParts, partFromJson, ptFromJson } from '../lib/mode3_trace_record.js';
import http from 'node:http';
import { createConsoleHelpers } from '../lib/mode3_console.mjs';
import { traceRegistryAt, registryPk, listOpenRequests, traceCtx } from '../lib/mode3_trace_chain.js';
import { proofToCalldata, deployFactory, FACTORY_ABI } from '../lib/mode3_onchain.js';
import { randomScalar, ppid as ppidOf } from '../lib/mode3_credential.js';

const RPC = 'http://127.0.0.1:8545', WASM = 'build/mode3/pi_trace_js/pi_trace.wasm', ZKEY = 'build/mode3/pi_trace_final.zkey';
if (!fs.existsSync(ZKEY)) { console.log('BLOCKED: build/mode3/pi_trace_* 가 없다 — bash scripts/build_mode3_circuit.sh pi_trace'); process.exit(1); }
let fails = 0; async function t(n, f) { try { await f(); console.log('ok   -', n); } catch (e) { fails++; console.log('FAIL -', n, '\n      ', e.stack ?? e.message); } }
const provider = new ethers.JsonRpcProvider(RPC);
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'zkd-aud-'));
const procs = [];
const TOKEN = 'test-auditor-token-0123456789abcdef0123456789abcdef';   // 테스트 고정값 — 감사자와 조합자가 나눠 갖는 토큰
const startAuditors = (env) => new Promise((resolve, reject) => {
  const p = spawnTied('mode3_auditors.js', { cwd: process.cwd(), env: { ...process.env, MODE3_AUDITOR_DIR: dir, MODE3_AUDITOR_RPC: RPC, MODE3_AUDITOR_POLL_MS: '300', MODE3_AUDITOR_TOKEN: TOKEN, ...env }, out: 'pipe' });   // 시험에 묶는다(2026-12-15 후속 G4)
  procs.push(p); let out = '';
  const on = (d) => { out += d; if (/up :\d+/.test(out)) resolve({ p, out: () => out }); };
  p.stdout.on('data', on); p.stderr.on('data', on); p.on('exit', (c) => reject(new Error(`감사자 프로세스가 끝났다(${c}): ${out}`)));
});
const getJson = async (u, headers = { 'X-Auditor-Token': TOKEN }) => { const r = await fetch(u, { headers }); return { status: r.status, body: await r.json().catch(() => null) }; };
const statusWithHost = (port, p, host) => new Promise((resolve, reject) => { http.get({ host: '127.0.0.1', port, path: p, headers: { Host: host, 'X-Auditor-Token': TOKEN } }, (r) => { r.resume(); resolve(r.statusCode); }).on('error', reject); });
const waitFor = async (fn, ms = 20_000) => { const t0 = Date.now(); for (;;) { const v = await fn(); if (v) return v; if (Date.now() - t0 > ms) throw new Error('기다리다 시간이 지났다'); await new Promise((r) => setTimeout(r, 200)); } };
try {
  const setup = execFileSync('node', ['scripts/mode3_trace_setup.mjs'], { env: { ...process.env, RPC, MODE3_AUDITOR_DIR: dir }, encoding: 'utf8' });
  const REG = /MODE3_TRACE_REGISTRY=(0x[0-9a-fA-F]{40})/.exec(setup)?.[1];
  const registry = traceRegistryAt(REG, provider), chainid = (await provider.getNetwork()).chainId, ARID = 9001n;
  // 2026-12-04(등록부 = 계정 주소 기준): 기록은 그 서비스의 팩토리가 계산한 계정 주소에 붙고, 증명도 그 주소에 묶인다 — 등록 거래가 계정이 없으면 팩토리에 배포를 부탁한다.
  // 팩토리는 실제 컨트랙트다(계정의 검증기·로그 주소는 이 테스트에서 쓰이지 않는다 — 거래를 내지 않는다).
  const dummy = await (await provider.getSigner(6)).getAddress();
  const FACTORY = await deployFactory(await provider.getSigner(5), { verifierAddress: dummy, arid: ARID, pkCIA: { x: 1n, y: 2n }, pkTrace: { x: 3n, y: 4n }, logAddress: dummy, traceRegistry: REG });   // 2026-12-25: 등록부에 묶인 팩토리 — 계정은 register 안에서만 생긴다
  const factory = new ethers.Contract(FACTORY, FACTORY_ABI, provider);
  const NOBODY = '0x000000000000000000000000000000000000dEaD';   // 기록이 없는 주소
  const user = async () => {
    const s_u = randomScalar(), account = await factory.computeAddress(await ppidOf({ s_u, arid: ARID, chainid }));
    const w = await traceWitness({ s_u, arid: ARID, chainid, pk_aud: await registryPk(registry), account });
    const { proof, publicSignals } = await snarkjs.groth16.fullProve(w.input, WASM, ZKEY); const { a, b, c } = await proofToCalldata(proof, publicSignals);
    return { w, account, args: [account, FACTORY, w.PPID, ARID, w.c1.x, w.c1.y, w.c2, a, b, c] };
  };
  const relayer = await provider.getSigner(3), service = await provider.getSigner(4);
  const alice = await user();

  await t('배포: 주소가 나오고 조각 파일은 0600, 출력에 조각 값이 없다 — 두 번째 실행은 같은 키로 새 등록부를 올린다', async () => {
    assert.match(REG ?? '', /^0x[0-9a-fA-F]{40}$/, setup);
    for (const i of [1, 2, 3]) { const f = path.join(dir, `auditor${i}.json`); assert.equal(fs.statSync(f).mode & 0o777, 0o600, f); assert.ok(!setup.includes(JSON.parse(fs.readFileSync(f, 'utf8')).x), '출력에 조각'); }
    const again = execFileSync('node', ['scripts/mode3_trace_setup.mjs'], { env: { ...process.env, RPC, MODE3_AUDITOR_DIR: dir }, encoding: 'utf8' });
    assert.ok(again.includes('이미 있다')); const reg2 = traceRegistryAt(/MODE3_TRACE_REGISTRY=(0x[0-9a-fA-F]{40})/.exec(again)[1], provider);
    assert.deepEqual(await registryPk(reg2), await registryPk(registry));
  });
  await t('기록: 중계자가 사용자의 증명으로 등록한다 → has, 같은 PPID 는 다시 안 된다', async () => {
    await (await registry.connect(relayer).register(...alice.args)).wait();
    assert.equal(await registry.has(alice.account), true);
    await assert.rejects(() => registry.connect(relayer).register.staticCall(...alice.args));
  });
  let aud;
  await t('감사자는 체인의 요청을 본 뒤에만 응답한다 — 요청 전에는 조각이 없고, 요청 뒤 둘(1·2번)이 내며 체인에 표시가 남는다', async () => {
    aud = await startAuditors({ MODE3_TRACE_REGISTRY: REG, MODE3_AUDITOR_PORT: '5391' });
    assert.equal((await getJson('http://127.0.0.1:5391/shares/0')).status, 404);
    assert.equal((await getJson('http://127.0.0.1:5391/respond/0')).status, 404, 'GET 으로는 응답시키지 못한다');
    await (await registry.connect(service).requestOpen(alice.account, ethers.id('테스트 사유'))).wait();
    const got = await waitFor(async () => { const r = await getJson('http://127.0.0.1:5391/shares/0'); return r.status === 200 && r.body.parts.length === 2 ? r.body : null; });
    assert.deepEqual(got.parts.map((p) => p.index).sort(), [1, 2]);
    const reqs = await listOpenRequests(registry); assert.equal(reqs.length, 1); assert.deepEqual(reqs[0].shares, [1, 2]); assert.equal(reqs[0].requester, await service.getAddress());
    assert.ok(!aud.out().includes(JSON.parse(fs.readFileSync(path.join(dir, 'auditor1.json'), 'utf8')).x), '로그에 조각');
  });
  await t('감사자 HTTP 는 토큰이 있어야 답한다(검토 I-3): 토큰 없이·틀린 토큰으로는 조각도 공개키도 승인도 안 되고, Host 가 다른 요청(이름 돌리기)은 받지 않는다 — /health 만 열려 있다', async () => {
    for (const h of [{}, { 'X-Auditor-Token': 'x'.repeat(TOKEN.length) }, { 'X-Auditor-Token': TOKEN.slice(1) }]) {
      for (const u of ['/shares/0', '/pk', '/requests']) assert.equal((await getJson(`http://127.0.0.1:5391${u}`, h)).status, 401, `${u} ${JSON.stringify(h)}`);
      assert.equal((await fetch('http://127.0.0.1:5391/respond/0', { method: 'POST', headers: h })).status, 401);
    }
    assert.equal(await statusWithHost(5391, '/shares/0', 'evil.example:5391'), 421);
    assert.equal((await getJson('http://127.0.0.1:5391/health', {})).status, 200);
    assert.ok(!aud.out().includes(TOKEN), '로그에 토큰');
  });
  await t('조합: 감사자가 낸 둘을 확인해 합치면 그 사용자의 auid — 하나뿐이면·하나를 바꾸면·다른 키의 조각 공개키면 열리지 않는다', async () => {
    const pkj = (await getJson('http://127.0.0.1:5391/pk')).body, sh = (await getJson('http://127.0.0.1:5391/shares/0')).body;
    assert.ok(!JSON.stringify(pkj).includes('"x":"' + JSON.parse(fs.readFileSync(path.join(dir, 'auditor2.json'), 'utf8')).x + '"'), '/pk 에 조각');
    const shareXs = Object.fromEntries(pkj.shares.map((s) => [s.index, ptFromJson(s.X)])), parts = sh.parts.map(partFromJson);
    const r = await registry.recordOf(alice.account), base = { pk: await registryPk(registry), shareXs, c1: { x: r.c1x, y: r.c1y }, c2: r.c2 };
    const ctx = traceCtx({ chainId: chainid, registry: REG, id: 0 }); base.ctx = ctx;
    const opened = await openFromParts({ ...base, parts });
    assert.equal(opened.auid, alice.w.auid); assert.deepEqual(opened.used.sort(), [1, 2]);
    await assert.rejects(() => openFromParts({ ...base, parts, ctx: traceCtx({ chainId: chainid, registry: REG, id: 1 }) }), (e) => e.reason === 'trace_share_bad', '다른 요청 번호의 문맥으로는 통과하지 않는다');
    await assert.rejects(() => openFromParts({ ...base, parts, ctx: 0n }), (e) => e.reason === 'trace_share_bad', '문맥 없이');
    await assert.rejects(() => openFromParts({ ...base, parts: [parts[0]] }), (e) => e.reason === 'trace_shares_short');
    await assert.rejects(() => openFromParts({ ...base, parts: [parts[0], { ...parts[1], D: parts[0].D }] }), (e) => e.reason === 'trace_share_bad');
    await assert.rejects(() => openFromParts({ ...base, parts: [parts[0], { ...parts[0] }] }), (e) => e.reason === 'trace_share_bad', '같은 조각 두 번');
    await assert.rejects(() => openFromParts({ ...base, pk: { x: base.pk.x, y: base.pk.y + 1n }, parts }), (e) => e.reason === 'trace_key_mismatch');
  });
  await t('기록이 없는 PPID 는 요청 자체가 되지 않고, 다른 사용자의 요청은 그 사람의 auid 로 열린다(서로 섞이지 않는다)', async () => {
    const bob = await user();
    await assert.rejects(() => registry.connect(service).requestOpen.staticCall(bob.account, ethers.ZeroHash));
    await (await registry.connect(relayer).register(...bob.args)).wait();
    await (await registry.connect(service).requestOpen(bob.account, ethers.ZeroHash)).wait();
    const sh = await waitFor(async () => { const r = await getJson('http://127.0.0.1:5391/shares/1'); return r.status === 200 && r.body.parts.length === 2 ? r.body : null; });
    const pkj = (await getJson('http://127.0.0.1:5391/pk')).body, r = await registry.recordOf(bob.account);
    const opened = await openFromParts({ pk: await registryPk(registry), shareXs: Object.fromEntries(pkj.shares.map((s) => [s.index, ptFromJson(s.X)])), c1: { x: r.c1x, y: r.c1y }, c2: r.c2, parts: sh.parts.map(partFromJson), ctx: traceCtx({ chainId: chainid, registry: REG, id: 1 }) });
    assert.equal(opened.auid, bob.w.auid); assert.notEqual(opened.auid, alice.w.auid);
  });
  await t('체인 콘솔의 도우미: 기록을 체인에 있는 그대로 읽고(잠긴 값뿐 — auid 가 없다), 콘솔의 계정으로 개봉 요청 거래를 내면 요청 목록에 요청자와 함께 남는다; 기록 없는 PPID·빈 사유는 내지 않는다', async () => {
    const con = await provider.getSigner(19), h = createConsoleHelpers({ provider, signer: con, explorer: 'http://explorer.test', traceRegistry: REG });
    const rec = await h.traceRecord(alice.account);   // 2026-12-04: 계정 주소로 찾는다 — 기록 안에 PPID 가 있다
    assert.deepEqual({ account: rec.account, ppid: rec.ppid, arid: rec.arid, c1x: rec.c1x, c2: rec.c2 }, { account: alice.account, ppid: alice.w.PPID.toString(), arid: ARID.toString(), c1x: alice.w.c1.x.toString(), c2: alice.w.c2.toString() });
    assert.ok(!JSON.stringify(rec).includes(alice.w.auid.toString()), '기록에 auid 가 보인다');
    assert.deepEqual(await h.traceRecord({ account: alice.account.toLowerCase(), pub: [alice.w.PPID.toString()] }), rec, '거래(x — 그 거래가 간 계정)로 줘도 같다');
    assert.equal(await h.traceRecord(NOBODY), null);
    await assert.rejects(() => h.traceRecord(alice.w.PPID), /계정 주소/, 'PPID 값으로는 찾지 않는다');
    const n0 = (await h.traceRequests()).length;
    const sent = await h.traceRequest(alice.account, '콘솔 시연');
    assert.equal(sent.status, 'success'); assert.equal(sent.id, n0); assert.equal(sent.requester, await con.getAddress()); assert.equal(sent.link, `http://explorer.test/tx/${sent.hash}`);
    const list = await h.traceRequests(); assert.equal(list.length, n0 + 1); assert.equal(list[n0].account, alice.account); assert.equal(sent.account, alice.account); assert.equal(list[n0].requester, await con.getAddress());
    await assert.rejects(() => h.traceRequest(NOBODY, '사유'), /추적 기록이 없다/); await assert.rejects(() => h.traceRequest(alice.account, '  '), /사유/);
    assert.equal((await h.traceRequests()).length, n0 + 1);
    assert.equal(createConsoleHelpers({ provider, signer: con }).traceRecord, undefined, '등록부 주소가 없으면 trace 도우미가 없다');
    // 셀프 피드백 4차 O24: 지난 거래의 되돌림 이름 — 기록 없는 계정의 개봉 요청을 가스 추정 없이 체인에 내면 되돌려진다. why() 가 그 블록 상태에 다시 걸어 NotRegistered 를 읽고,
    // tx() 는 execute 가 아닌 그 거래도 오류 대신 상태를 말한다. 성공한 거래는 reason 없이 success
    { const j = (o) => JSON.stringify(o, (k, v) => (typeof v === 'bigint' ? v.toString() : v)), data = registry.interface.encodeFunctionData('requestOpen', [NOBODY, ethers.ZeroHash]);
      let bad; try { bad = (await con.sendTransaction({ to: REG, data, gasLimit: 200_000 })).hash; } catch (e) { bad = JSON.stringify(e, (k, v) => (typeof v === 'bigint' ? v.toString() : v)).match(/"(?:txHash|transactionHash)":"(0x[0-9a-fA-F]{64})"/)?.[1]; }
      assert.match(bad ?? '', /^0x[0-9a-f]{64}$/, '시험 전제: 되돌려진 거래의 해시');
      await waitFor(async () => provider.getTransactionReceipt(bad));
      const w = await h.why(bad); assert.equal(w.status, 'reverted', j(w)); assert.match(String(w.reason), /^NotRegistered\(/, j(w)); assert.equal(w.link, `http://explorer.test/tx/${bad}`);
      const tb = await h.tx(bad); assert.equal(tb.status, 'reverted', j(tb)); assert.ok(String(tb.note).includes('why('), j(tb));
      const ok = await h.why(sent.hash); assert.equal(ok.status, 'success', j(ok)); assert.equal(ok.reason, null); }
  });
  // 2026-12-18(감사자 페이지): 수동 방식(MODE3_AUDITOR_AUTO=0)에서 감사자 한 명씩 응답한다 — POST /respond/:id/:i. 위의 자동 감사자와 섞이지 않게 같은 키로 등록부를 새로 올린다.
  await t('한 명씩 응답(수동): 감사자 1 만 → 그 조각과 체인 표시 하나; 다시 눌러도 거래가 없다; 잘못된 번호 400·꺼진 감사자 409·없는 요청 404(모두 reason); 기다려도 스스로 응답하지 않는다; 둘째까지 → [1, 2]', async () => {
    const again = execFileSync('node', ['scripts/mode3_trace_setup.mjs'], { env: { ...process.env, RPC, MODE3_AUDITOR_DIR: dir }, encoding: 'utf8' });
    const REG2 = /MODE3_TRACE_REGISTRY=(0x[0-9a-fA-F]{40})/.exec(again)[1], reg2 = traceRegistryAt(REG2, provider);
    await (await reg2.connect(relayer).register(...alice.args)).wait();
    const man = await startAuditors({ MODE3_TRACE_REGISTRY: REG2, MODE3_AUDITOR_PORT: '5394', MODE3_AUDITOR_AUTO: '0' });
    const post = async (p, headers = { 'X-Auditor-Token': TOKEN }) => { const r = await fetch(`http://127.0.0.1:5394${p}`, { method: 'POST', headers }); return { status: r.status, body: await r.json().catch(() => null) }; };
    await (await reg2.connect(service).requestOpen(alice.account, ethers.id('수동'))).wait();
    assert.equal((await post('/respond/0/1', {})).status, 401, '토큰 없이 응답했다');
    for (const [p, st, reason] of [['/respond/0/0', 400, 'trace_bad_auditor'], ['/respond/0/4', 400, 'trace_bad_auditor'], ['/respond/0/x', 400, 'trace_bad_auditor'], ['/respond/0/1.5', 400, 'trace_bad_auditor'],
      ['/respond/-1/1', 400, 'trace_bad_request'], ['/respond/0/3', 409, 'trace_auditor_inactive'], ['/respond/9/1', 404, 'trace_unknown_request']]) {
      const r = await post(p); assert.deepEqual([r.status, r.body?.reason], [st, reason], `${p}: ${JSON.stringify(r.body)}`);
    }
    assert.equal(Number((await reg2.requestOf(0)).shareBits), 0, '잘못된 요청이 체인에 표시를 남겼다');
    const one = await post('/respond/0/1'); assert.equal(one.status, 200, JSON.stringify(one.body)); assert.deepEqual(one.body.ready, [1]);
    assert.equal(Number((await reg2.requestOf(0)).shareBits), 1);
    const h0 = await provider.getBlockNumber();
    const twice = await post('/respond/0/1'); assert.equal(twice.status, 200); assert.deepEqual(twice.body.ready, [1]);
    assert.equal(await provider.getBlockNumber(), h0, '같은 감사자를 다시 눌렀더니 거래가 나갔다');
    await new Promise((r) => setTimeout(r, 1200));
    assert.deepEqual((await getJson('http://127.0.0.1:5394/shares/0')).body.parts.map((p) => p.index), [1], '수동인데 스스로 응답했다');
    const two = await post('/respond/0/2'); assert.deepEqual(two.body.ready?.sort(), [1, 2]);
    assert.deepEqual((await listOpenRequests(reg2))[0].shares, [1, 2]);
    assert.deepEqual((await post('/respond/0')).body.ready?.sort(), [1, 2], '옛 길(셋 한꺼번에)');
    assert.ok(!man.out().includes(TOKEN), '로그에 토큰');
  });
  // 2026-12-21(사용자 결정 T7 — "승인 거절 둘 다 할 수 있게"): 감사자 한 명의 결정은 요청마다 한 번 — 승인(POST /respond/:id/:i — 부분 복호 + 체인 표시) 또는 거절(POST /reject/:id/:i).
  // 거절은 이 프로세스의 메모리에만 남는다(체인에는 표시가 없다 — 컨트랙트를 바꾸지 않는다). /requests 의 줄마다 거절한 감사자 목록(rejected)
  await t('감사자의 거절(수동): 거절 → /requests 의 rejected 에 실리고 체인 표시는 없다(다시 눌러도 같다); 거절한 감사자의 승인·승인한 감사자의 거절은 409(trace_already_rejected·trace_already_approved); 잘못된 번호 400·꺼진 감사자 409·없는 요청 404·토큰 없음 401', async () => {
    const again = execFileSync('node', ['scripts/mode3_trace_setup.mjs'], { env: { ...process.env, RPC, MODE3_AUDITOR_DIR: dir }, encoding: 'utf8' });
    const REG4 = /MODE3_TRACE_REGISTRY=(0x[0-9a-fA-F]{40})/.exec(again)[1], reg4 = traceRegistryAt(REG4, provider);
    await (await reg4.connect(relayer).register(...alice.args)).wait();
    await startAuditors({ MODE3_TRACE_REGISTRY: REG4, MODE3_AUDITOR_PORT: '5396', MODE3_AUDITOR_AUTO: '0' });
    const post = async (p, headers = { 'X-Auditor-Token': TOKEN }) => { const r = await fetch(`http://127.0.0.1:5396${p}`, { method: 'POST', headers }); return { status: r.status, body: await r.json().catch(() => null) }; };
    const list = async () => (await getJson('http://127.0.0.1:5396/requests')).body.requests;
    await (await reg4.connect(service).requestOpen(alice.account, ethers.id('거절'))).wait();
    await waitFor(async () => (await list()).length === 1);
    assert.deepEqual((await list())[0].rejected, [], '거절 전인 줄에 rejected 가 없다');
    assert.equal((await post('/reject/0/1', {})).status, 401, '토큰 없이 거절했다');
    for (const [p, st, reason] of [['/reject/0/0', 400, 'trace_bad_auditor'], ['/reject/0/4', 400, 'trace_bad_auditor'], ['/reject/x/1', 400, 'trace_bad_request'], ['/reject/0/3', 409, 'trace_auditor_inactive'], ['/reject/9/1', 404, 'trace_unknown_request']]) {
      const r = await post(p); assert.deepEqual([r.status, r.body?.reason], [st, reason], `${p}: ${JSON.stringify(r.body)}`);
    }
    const h0 = await provider.getBlockNumber();
    const rej = await post('/reject/0/1'); assert.equal(rej.status, 200, JSON.stringify(rej.body)); assert.deepEqual([rej.body.rejected, rej.body.ready], [[1], []]);
    assert.deepEqual((await post('/reject/0/1')).body.rejected, [1], '같은 거절을 다시 누르면 같은 답');
    assert.equal(await provider.getBlockNumber(), h0, '거절이 체인에 거래를 냈다'); assert.equal(Number((await reg4.requestOf(0)).shareBits), 0);
    assert.deepEqual((await list())[0].rejected, [1]);
    const late = await post('/respond/0/1'); assert.deepEqual([late.status, late.body?.reason], [409, 'trace_already_rejected'], JSON.stringify(late.body));
    assert.equal(Number((await reg4.requestOf(0)).shareBits), 0, '거절한 감사자가 승인했다');
    const ok2 = await post('/respond/0/2'); assert.equal(ok2.status, 200, JSON.stringify(ok2.body)); assert.deepEqual(ok2.body.ready, [2]);
    const back = await post('/reject/0/2'); assert.deepEqual([back.status, back.body?.reason], [409, 'trace_already_approved'], JSON.stringify(back.body));
    const row = (await list())[0]; assert.deepEqual([row.rejected, row.ready, row.shares], [[1], [2], [2]]);
  });
  // 2026-12-21(사용자 결정 — 개봉 알림 "내 계정 이벤트만 읽기"): 지갑의 개봉 알림은 OpenRequested 를 색인된 account 로 걸러 내 계정의 요청 번호만 읽는다 —
  // 남이 다른 계정에 요청을 200건 넘게 내도 내 요청이 밀려나지 않는다(그전에는 최근 200건만 읽었다). 위의 자동·수동 감사자와 섞이지 않게 같은 키로 등록부를 새로 올린다
  await t('개봉 알림(내 계정만): 남의 계정에 요청 201건 뒤에도 지갑의 traceAlerts 가 내 계정의 요청(#0)을 보인다 — listOpenRequestsFor 는 내 계정의 번호만·가장 최근 max 건, 계정이 없으면 빈 목록', async () => {
    const again = execFileSync('node', ['scripts/mode3_trace_setup.mjs'], { env: { ...process.env, RPC, MODE3_AUDITOR_DIR: dir }, encoding: 'utf8' });
    const REG3 = /MODE3_TRACE_REGISTRY=(0x[0-9a-fA-F]{40})/.exec(again)[1], reg3 = traceRegistryAt(REG3, provider);
    const carol = await user();
    // 2026-12-25(논문 정의 4): 이 팩토리는 첫 등록부(REG)에 묶여 있다 — 새 계정은 그 등록부의 register 로만 생긴다. 다른 등록부(REG3)에는 이미 있는 계정만 남길 수 있다
    // (읽기 호출로 본다 — 같은 거래를 곧바로 다시 내면 ethers 가 0.25초 안의 같은 가스 추정 요청에 앞의 답(되돌림)을 돌려준다)
    await assert.rejects(() => reg3.connect(relayer).register.staticCall(...carol.args), (e) => e?.data === '0x7b2503fe', '다른 등록부가 이 팩토리의 계정을 만들었다(OnlyTraceRegistry 가 아니다)');
    await (await registry.connect(relayer).register(...carol.args)).wait();
    await (await reg3.connect(relayer).register(...alice.args)).wait();
    await (await reg3.connect(relayer).register(...carol.args)).wait();
    await (await reg3.connect(service).requestOpen(alice.account, ethers.id('내 계정'))).wait();
    const svc = reg3.connect(service);
    for (let i = 0; i < 201; i++) await svc.requestOpen(carol.account, ethers.id(`남의 계정 ${i}`));
    await waitFor(async () => Number(await reg3.requestCount()) === 202);
    assert.equal((await listOpenRequests(reg3)).some((q) => q.id === 0), false, '시험 전제: 최근 200건 읽기에서 #0 이 밀려나야 한다');
    // 지갑 코어(브라우저의 /user 가 10초마다 부르는 것): 지켜볼 계정은 kv 의 tracePpids
    const { createUserCore } = await import('../mode3/user/core/user_core.js'), { createMemKv } = await import('../mode3/user/core/kv_mem.js');
    const kv = createMemKv(); await kv.set('tracePpids', { [alice.w.PPID.toString()]: { account: alice.account, serviceName: 'zkONE', origin: 'https://one.test' } });
    const core = createUserCore({ kv, config: { trace: { registry: REG3 } }, provider, fullProve: { idp: async () => { throw new Error('없음'); }, cred: async () => { throw new Error('없음'); }, tx: async () => { throw new Error('없음'); } } });
    const r = await core.traceAlerts();
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.deepEqual(r.body.alerts.map((q) => q.id), [0], `내 계정의 요청이 보이지 않는다: ${JSON.stringify(r.body.alerts.map((q) => q.id))}`);
    const a = r.body.alerts[0];
    assert.deepEqual({ account: a.account, requester: a.requester, ppid: a.ppid, service: a.service, origin: a.origin, shares: a.shares }, { account: alice.account, requester: await service.getAddress(), ppid: alice.w.PPID.toString(), service: 'zkONE', origin: 'https://one.test', shares: [] });
    assert.equal(typeof a.requestedAt, 'number'); assert.equal(a.reasonHash, ethers.id('내 계정'));
    // 라이브러리: 내 계정의 번호만, 가장 최근 max 건, 계정이 없으면 빈 목록(체인을 읽지 않는다 — 아래 코어 시험이 본다)
    const { listOpenRequestsFor } = await import('../lib/mode3_trace_chain.js');
    assert.equal(typeof listOpenRequestsFor, 'function', 'listOpenRequestsFor 가 없다');
    assert.deepEqual((await listOpenRequestsFor(reg3, [alice.account.toLowerCase()])).map((q) => q.id), [0]);
    assert.deepEqual((await listOpenRequestsFor(reg3, [carol.account], { max: 3 })).map((q) => q.id), [199, 200, 201]);
    assert.deepEqual(await listOpenRequestsFor(reg3, []), []);
    assert.deepEqual((await listOpenRequestsFor(reg3, [NOBODY])), []);
  });
  await t('기동 검사: 등록부의 키가 디렉터리의 키와 다르면 뜨지 않는다 — 토큰이 없거나 짧아도, 조각 파일이 공개 기록과 짝이 아니어도 뜨지 않는다; 키 파일이 일부만 있으면 배포가 멈춘다', async () => {
    const other = fs.mkdtempSync(path.join(os.tmpdir(), 'zkd-aud2-'));
    const boot = (env) => new Promise((resolve) => { const p = spawnTied('mode3_auditors.js', { cwd: process.cwd(), env: { ...process.env, MODE3_AUDITOR_RPC: RPC, MODE3_TRACE_REGISTRY: REG, MODE3_AUDITOR_PORT: '5392', MODE3_AUDITOR_TOKEN: TOKEN, ...env }, out: 'pipe' }); let o = ''; p.stderr.on('data', (d) => { o += d; }); const k = setTimeout(() => p.kill(), 15_000); p.on('exit', (c) => { clearTimeout(k); resolve({ c, o }); }); });
    try {
      for (const tok of ['', 'short']) { const r = await boot({ MODE3_AUDITOR_DIR: dir, MODE3_AUDITOR_TOKEN: tok }); assert.equal(r.c, 2, `token "${tok}"`); assert.ok(r.o.includes('MODE3_AUDITOR_TOKEN'), r.o); }
      execFileSync('node', ['scripts/mode3_trace_setup.mjs'], { env: { ...process.env, RPC, MODE3_AUDITOR_DIR: other }, encoding: 'utf8' });
      const r = await boot({ MODE3_AUDITOR_DIR: other });
      assert.equal(r.c, 2); assert.ok(r.o.includes('pk_aud'), r.o);
      // 조각 파일 하나가 다른 키의 것(공개 기록 pk.json 은 그대로) → 뜨지 않는다
      const mixed = fs.mkdtempSync(path.join(os.tmpdir(), 'zkd-aud3-'));
      try {
        for (const f of ['pk.json', 'auditor1.json', 'auditor3.json']) fs.copyFileSync(path.join(dir, f), path.join(mixed, f));
        fs.copyFileSync(path.join(other, 'auditor2.json'), path.join(mixed, 'auditor2.json'));
        const r2 = await boot({ MODE3_AUDITOR_DIR: mixed }); assert.equal(r2.c, 2); assert.ok(r2.o.includes('감사자 2'), r2.o);
        // 키 파일이 일부만 있으면(조각 하나를 잃음) 배포 스크립트가 새 키를 만들지 않고 멈춘다 — 남은 파일은 그대로다
        fs.rmSync(path.join(mixed, 'auditor3.json')); const before = fs.readFileSync(path.join(mixed, 'auditor1.json'), 'utf8');
        let code = 0, err = ''; try { execFileSync('node', ['scripts/mode3_trace_setup.mjs'], { env: { ...process.env, RPC, MODE3_AUDITOR_DIR: mixed }, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }); } catch (e) { code = e.status; err = String(e.stderr); }
        assert.equal(code, 2); assert.ok(err.includes('MODE3_AUDITOR_REDEAL'), err); assert.equal(fs.readFileSync(path.join(mixed, 'auditor1.json'), 'utf8'), before); assert.ok(!fs.existsSync(path.join(mixed, 'auditor3.json')));
      } finally { fs.rmSync(mixed, { recursive: true, force: true }); }
    } finally { fs.rmSync(other, { recursive: true, force: true }); }
  });
} finally { for (const p of procs) p.kill(); fs.rmSync(dir, { recursive: true, force: true }); }
console.log(fails ? `\n${fails} FAILED` : '\nall ok');
process.exit(fails ? 1 : 0);
