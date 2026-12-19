// tests/test_mode3_rp_relay.mjs — RP 릴레이(스펙 2026-10-15 §5.1, 계획 R6): 양성 1 + 음성 6(비활성·대상·셀렉터·arid·가스 상한·속도 제한)·CORS.
// 2026-10-26 리뷰 E2: 증명이 틀린 calldata 는 배포 전에 relay_bad_proof. E1: 로그인 proof 정규화(로그 줄 크기 상한·비정규 숫자 400).
// 라이브러리로 로그인해 만든 진짜 calldata 를 쓴다(tests/helpers/mode3_flow.mjs 의 loginAtService·executeCalldata — 2026-12-07 전에는 file 모드 에이전트의
// /wallet/tx/prepare 였다. 에이전트는 이 브랜치에서 맞추지 않는다). 증명은 nonce 를 묶지 않아 로그인 때의 π 하나로 모든 거래를 만든다. :8545 와 build/mode3 필요. (chain)
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { ethers } from 'ethers';
import { startIsolatedMode3Stack } from './helpers/isolated_mode3_stack.mjs';
import { getProvider } from './helpers/mode3_chain.mjs';
import { walletInterface, decodeExecuteCalldata, parseExecuteReceipt, factoryAt, walletAt, FACTORY_ABI } from '../lib/mode3_onchain.js';
import { userOf, loginAtService, executeCalldata } from './helpers/mode3_flow.mjs';

// 분당 한도는 50 으로(2026-12-20 9부): 거절될 거래도 한 칸을 써서, 한 계정에 몰린 사례들이 한 분 안에 기본값 10 을 넘는다. 한도 자체는 아래 두 사례가 MODE3_RELAY_RATE 로 따로 본다
const stack = await startIsolatedMode3Stack({ userMode: 'web', rpEnv: { MODE3_RELAY_RATE: '50' } });
const { wallet, rp, cia } = stack;
const provider = getProvider();
let fails = 0; async function t(n, f) { try { await f(); console.log('ok   -', n); } catch (e) { fails++; console.log('FAIL -', n, '\n      ', e.message); } }
const relay = (body, origin = wallet.origin) => rp.post('/api/mode3/relay', body, { Origin: origin });
const relayRaw = (body, headers = {}) => rp.raw('/api/mode3/relay', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: wallet.origin, ...headers }, body: JSON.stringify(body) });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitReceipt(hash) { for (let i = 0; i < 60; i++) { const r = await provider.getTransactionReceipt(hash); if (r) return r; await sleep(300); } throw new Error('영수증 없음 ' + hash); }
try {
  // 준비: 등록 → RP 챌린지 → 발급 → π_RP → RP 로그인(loginAtService). 거래 calldata 는 그 로그인의 π 와 세션 키로 만든다.
  const u = userOf(await cia.registerUser('12345', 'password123'), '12345');
  const info = (await rp.get('/api/mode3/rp_info')).body;
  const L0 = await loginAtService(stack, u, { provider });
  assert.equal(L0.r.body.ok, true, JSON.stringify(L0.r.body));
  // { status, body } 모양은 에이전트의 /wallet/tx/prepare 응답과 같게 둔다(nonce 는 10진 문자열 — 실패 메시지의 JSON.stringify 가 bigint 를 못 쓴다)
  const prepare = async () => { const x = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: L0.proof, publicSignals: L0.publicSignals, session: L0.session }); return { status: 200, body: { ...x, nonce: x.nonce.toString() } }; };
  const factory = factoryAt(info.factoryAddress, provider);
  const reencode = (dec, { a = dec.a, pub = dec.pub, sig = dec.sig } = {}) => walletInterface.encodeFunctionData('execute', [dec.payload, sig, a.map(BigInt), dec.b.map((row) => row.map(BigInt)), dec.c.map(BigInt), pub.map(BigInt)]);
  // 서비스의 중계 계정(MODE3_RELAYER_INDEX 기본 0) — 시험 중에 이 계정으로 거래를 내는 것은 서비스뿐이다. "거래가 없었다" 를 nonce 로 본다
  const relayerAddr = await (await provider.getSigner(0)).getAddress();
  const sentByRelayer = () => provider.getTransactionCount(relayerAddr);
  /** 거절된 거래의 되돌림 이름 — 영수증의 블록 상태에 같은 호출을 같은 가스 한도로 다시 건다(되돌려지지 않으면 null, 이름 없는 되돌림은 'unknown'). */
  const revertOf = async (rc) => {
    const tx = await provider.getTransaction(rc.hash);
    try { await provider.call({ from: tx.from, to: tx.to, data: tx.data, gasLimit: tx.gasLimit, blockTag: rc.blockNumber }); return null; }
    catch (e) { try { return walletInterface.parseError(e.data)?.name ?? 'unknown'; } catch { return 'unknown'; } }
  };
  /** M5(2026-12-20): 거절된 거래가 가스 부족이 아니라 그 사유로 되돌려졌다 — status 0, 되돌림 이름이 응답의 rejected 와 같고, 쓴 가스가 한도의 62/64 아래(증명 검증기 안의
   *  프리컴파일이 가스 부족으로 실패하면 검증기가 false 를 돌려 InvalidProof 로 보이지만 그때는 한도의 63/64 가까이를 쓴다). 돌려준 값은 { rc, tx }. */
  const rejectedOnChain = async (r, name) => {
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.ok, true); assert.equal(r.body.rejected, name, JSON.stringify(r.body)); assert.match(r.body.txHash, /^0x[0-9a-f]{64}$/);
    assert.equal('repeat' in r.body, false, '한 번만(repeat)은 없앴다');
    const rc = await waitReceipt(r.body.txHash), tx = await provider.getTransaction(r.body.txHash);
    assert.equal(rc.status, 0, `${name}: 계정이 거절하지 않았다`);
    assert.equal(await revertOf(rc), name, '영수증의 되돌림 사유가 응답과 다르다');
    assert.ok(rc.gasUsed * 64n < tx.gasLimit * 62n, `${name}: 가스 부족으로 되돌려졌을 수 있다 — gasUsed ${rc.gasUsed} / 한도 ${tx.gasLimit}`);
    return { rc, tx };
  };

  // 첫 양성보다 앞에 둔다 — 계정이 아직 배포되지 않은 상태에서만 "배포하지 않았다" 를 getCode 로 확인할 수 있다.
  // 2026-12-20(9부 M1·M2 — 사용자 지시 "자체적으로 커트하지 않고"): 중계는 증명을 미리 검증해 자르지 않는다. 다만 이 서비스에 로그인한 적 없는 (PPID, pk_i) 의 거절될 거래는
  // 거래도 배포도 없이 사유로 끝난다 — 공격 각본(arid 는 공개(rp_info)이므로 PPID 만 바꾸고 to 를 그 PPID 의 주소로 맞추면 대상 검사·속도 제한(대상별)을 매번 통과한다)은 그대로 막힌다.
  await t('E2·M2(2026-12-20): 로그인한 적 없는 (PPID, pk_i)(PPID 만 바꾼 calldata — 증명이 틀린다)는 400 relay_unknown_session — 배포·거래 없음', async () => {
    const p = await prepare(); assert.equal(p.status, 200, JSON.stringify(p.body)); assert.equal(p.body.deployNeeded, true);
    const dec = decodeExecuteCalldata(p.body.calldata);
    const pub = [...dec.pub]; pub[0] = (BigInt(pub[0]) + 1n).toString();
    const other = await factory.computeAddress(BigInt(pub[0]));
    const n0 = await sentByRelayer();
    const r = await relay({ to: other, data: reencode(dec, { pub }) });
    assert.equal(r.status, 400, JSON.stringify(r.body)); assert.equal(r.body.reason, 'relay_unknown_session');
    assert.equal(await provider.getCode(other), '0x', '임의 PPID 계정을 배포하면 안 된다(릴레이어 가스 소모)');
    assert.equal(await provider.getCode(p.body.walletAddr), '0x');
    assert.equal(await sentByRelayer(), n0, '중계 계정이 거래를 냈다');
  });

  await t('양성: 첫 execute — 릴레이어가 계정을 배포하고 보낸다, 영수증에 Executed·Mode3Auth', async () => {
    const p = await prepare(); assert.equal(p.status, 200, JSON.stringify(p.body)); assert.equal(p.body.deployNeeded, true);
    const r = await relay({ to: p.body.walletAddr, data: p.body.calldata });
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.ok, true); assert.equal(r.body.deployed, true); assert.match(r.body.deployTxHash, /^0x[0-9a-f]{64}$/);
    const rc = await waitReceipt(r.body.txHash);
    assert.equal(rc.status, 1); const parsed = parseExecuteReceipt(rc, p.body.walletAddr); assert.equal(parsed.executed.success, true); assert.ok(parsed.auth);
    const st = (await rp.get(`/api/mode3/relay/${r.body.txHash}`)).body; assert.equal(st.pending, false); assert.equal(st.status, 1);
    assert.equal((await rp.get('/api/mode3/relay/0xzz')).status, 400);
    assert.equal((await rp.get(`/api/mode3/relay/0x${'11'.repeat(32)}`)).body.pending, true);
  });
  await t('양성 2: 두 번째 execute 는 배포 없이(deployed:false), 영수증 성공', async () => {
    const p = await prepare(); assert.equal(p.body.deployNeeded, false);
    const r = await relay({ to: p.body.walletAddr, data: p.body.calldata });
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.deployed, false);
    const rc = await waitReceipt(r.body.txHash); assert.equal(rc.status, 1);
    console.log(`      성공한 execute: gasUsed ${rc.gasUsed}(증명 검증 포함 — 9부 M5 의 비교값, 그전 거절 가스 기본값 200000)`);
  });
  await t('기록(2026-10-21): GET /api/mode3/txs 가 릴레이한 두 건을 보낸 순서대로 담고, 영수증 뒤 상태가 success 다', async () => {
    let txs = []; const deadline = Date.now() + 10_000;
    while (Date.now() < deadline) { txs = (await rp.get('/api/mode3/txs', rp.adminHeaders)).body.txs; if (txs.length >= 2 && txs.slice(0, 2).every((x) => x.status !== 'pending')) break; await new Promise((r) => setTimeout(r, 200)); }
    assert.ok(txs.length >= 2, JSON.stringify(txs));
    for (const x of txs.slice(0, 2)) {
      assert.match(x.txHash, /^0x[0-9a-f]{64}$/); assert.match(x.account, /^0x[0-9a-fA-F]{40}$/); assert.match(x.PPID, /^[0-9]+$/);
      assert.equal(x.status, 'success', JSON.stringify(x)); assert.ok(['transfer', 'claim'].includes(x.kind)); assert.equal(typeof x.blockNumber, 'number');
    }
    assert.match(txs[0].deployTxHash, /^0x[0-9a-f]{64}$/, '첫 건은 계정 배포가 함께 있었다'); assert.equal(txs[1].deployTxHash, null);
  });
  await t('음성: value 가 0 이 아니면·to 가 주소가 아니면·data 가 hex 가 아니면 400 relay_bad_calldata', async () => {
    const p = (await prepare()).body;
    for (const b of [{ to: p.walletAddr, data: p.calldata, value: '1' }, { to: 'nope', data: p.calldata }, { to: p.walletAddr, data: 'zz' }]) { const r = await relay(b); assert.equal(r.status, 400, JSON.stringify(b).slice(0, 60)); assert.equal(r.body.reason, 'relay_bad_calldata'); }
  });
  await t('음성: execute 가 아닌 calldata(팩토리 deploy)는 relay_bad_calldata(selector); pub[1]≠arid 는 2026-12-20(M1) 부터 자르지 않는다 — 실제 거래로 나가 계정이 WrongWallet 으로 거절한다', async () => {
    const p = (await prepare()).body;
    const deployData = new ethers.Interface(FACTORY_ABI).encodeFunctionData('deploy', [1n]);
    const r = await relay({ to: p.walletAddr, data: deployData }); assert.equal(r.status, 400); assert.equal(r.body.reason, 'relay_bad_calldata'); assert.equal(r.body.detail, 'selector');
    const dec = decodeExecuteCalldata(p.calldata);
    const pub = dec.pub.map(BigInt); pub[1] += 1n;
    const tampered = walletInterface.encodeFunctionData('execute', [dec.payload, dec.sig, dec.a.map(BigInt), dec.b.map((row) => row.map(BigInt)), dec.c.map(BigInt), pub]);
    await rejectedOnChain(await relay({ to: p.walletAddr, data: tampered }), 'WrongWallet');
  });
  await t('음성: to 가 pub[0](PPID) 의 계정 주소가 아니면 relay_bad_target', async () => {
    const p = (await prepare()).body;
    const other = await factory.computeAddress(BigInt(decodeExecuteCalldata(p.calldata).pub[0]) + 1n);
    const r = await relay({ to: other, data: p.calldata }); assert.equal(r.status, 400); assert.equal(r.body.reason, 'relay_bad_target');
  });
  // ---- 2026-12-20(9부 M1·M3·M5): 로그인한 세션 키의 거래는 가스 추정이 무슨 이름으로 되돌려지든 실제 거래로 나가고 계정이 거절한다 — 누를 때마다 새 거래
  await t('M1(다)·M3(라): 이미 쓴 nonce 의 calldata 를 다시 보내면 200 rejected NonceMismatch(실제 거래, 영수증 status 0) — 차례로 두 번 내면 서로 다른 거래 둘', async () => {
    const p = (await prepare()).body;
    const ok = await relay({ to: p.walletAddr, data: p.calldata }); assert.equal(ok.status, 200); await waitReceipt(ok.body.txHash);
    const n0 = await sentByRelayer();
    const a = await relay({ to: p.walletAddr, data: p.calldata }); await rejectedOnChain(a, 'NonceMismatch');
    const b = await relay({ to: p.walletAddr, data: p.calldata }); await rejectedOnChain(b, 'NonceMismatch');
    assert.notEqual(a.body.txHash, b.body.txHash, '다시 누른 거절이 처음 거래를 돌려줬다(한 번만은 없앴다)');
    assert.equal(await sentByRelayer(), n0 + 2);
  });
  // 증명 한 칸 바꾸기: 곡선 위의 다른 점(π_A 의 y 를 부호 반대로 — (x, q − y) 도 곡선 위다)으로 바꿔 검증기가 짝 맞춤까지 가서 false 를 내게 한다.
  // 곡선 밖의 점(x + 1)은 프리컴파일이 입력 오류로 실패하고 EVM 규칙대로 넘긴 가스를 모두 쓴다(검증기는 false — 역시 InvalidProof) — 그 가스는 아래 사례에서 잰다.
  const Q = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
  const onCurveBad = (dec) => { const a = [...dec.a]; a[1] = (Q - BigInt(a[1])).toString(); return reencode(dec, { a }); };
  await t('M1(가)·M5: 증명 한 칸을 바꾼 calldata(곡선 위의 다른 점) — 200 rejected InvalidProof, 계정이 증명 검증 끝에 거절한다(가스 부족이 아니다), 계정 nonce 그대로', async () => {
    const p = (await prepare()).body;
    const dec = decodeExecuteCalldata(p.calldata);
    const nonce0 = await walletAt(p.walletAddr, provider).nonce();
    const { rc, tx } = await rejectedOnChain(await relay({ to: p.walletAddr, data: onCurveBad(dec) }), 'InvalidProof');
    console.log(`      InvalidProof(곡선 위) 거절 거래: gasUsed ${rc.gasUsed} / 한도 ${tx.gasLimit}`);
    assert.equal(await walletAt(p.walletAddr, provider).nonce(), nonce0, '거절된 거래가 계정 nonce 를 올렸다');
    // 곡선 밖의 점: 되돌림 이름은 같은 InvalidProof 다(가스는 한도 가까이 — EVM 의 프리컴파일 실패 규칙, 보고용으로 남긴다)
    const offA = [...dec.a]; offA[0] = (BigInt(offA[0]) + 1n).toString();
    const r = await relay({ to: p.walletAddr, data: reencode(dec, { a: offA }) });
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.rejected, 'InvalidProof', JSON.stringify(r.body));
    const rc2 = await waitReceipt(r.body.txHash), tx2 = await provider.getTransaction(r.body.txHash);
    assert.equal(rc2.status, 0); assert.equal(await revertOf(rc2), 'InvalidProof');
    console.log(`      InvalidProof(곡선 밖) 거절 거래: gasUsed ${rc2.gasUsed} / 한도 ${tx2.gasLimit}`);
  });
  await t('M1(나): 세션 키 서명을 다른 키의 것으로 바꾼 calldata — 200 rejected BadSignature(실제 거래)', async () => {
    const thief = ethers.Wallet.createRandom();
    const x = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: L0.proof, publicSignals: L0.publicSignals, session: { ...L0.session, wallet: thief } });
    await rejectedOnChain(await relay({ to: x.walletAddr, data: x.calldata }), 'BadSignature');
  });
  await t('M3(마): 같은 본문의 거절될 요청이 동시에 셋 — 거래는 하나(중계 계정 nonce +1), 답은 모두 같은 txHash', async () => {
    const p = (await prepare()).body;
    const body = { to: p.walletAddr, data: onCurveBad(decodeExecuteCalldata(p.calldata)) };
    const n0 = await sentByRelayer();
    const rs = await Promise.all([relay(body), relay(body), relay(body)]);
    for (const r of rs) { assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.rejected, 'InvalidProof', JSON.stringify(r.body)); }
    assert.equal(new Set(rs.map((r) => r.body.txHash)).size, 1, JSON.stringify(rs.map((r) => r.body)));
    assert.equal(await sentByRelayer(), n0 + 1, '겹친 요청이 거래를 여럿 냈다');
    assert.equal((await waitReceipt(rs[0].body.txHash)).status, 0);
    // 보낸 뒤에는 자리를 비운다 — 같은 본문을 다시 내면 새 거래(M3)
    const again = await relay(body); await rejectedOnChain(again, 'InvalidProof'); assert.notEqual(again.body.txHash, rs[0].body.txHash);
  });
  await t('M2(바): 이 서비스에 로그인한 적 없는 세션 키(증명은 맞다)의 거절될 거래(NonceMismatch) — 400 relay_unknown_session(detail NonceMismatch), 거래 없음', async () => {
    const N = await loginAtService(stack, u, { provider, submit: false });
    const x = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: N.proof, publicSignals: N.publicSignals, session: N.session, nonce: 999n });
    const n0 = await sentByRelayer();
    const r = await relay({ to: x.walletAddr, data: x.calldata });
    assert.equal(r.status, 400, JSON.stringify(r.body)); assert.deepEqual(r.body, { ok: false, reason: 'relay_unknown_session', detail: 'NonceMismatch' });
    assert.equal(await sentByRelayer(), n0, '로그인한 적 없는 키의 거래를 보냈다');
  });
  await t('CORS: 사용자 오리진에만 ACAO(프리플라이트·실제), 다른 오리진은 없음', async () => {
    const pre = await rp.raw('/api/mode3/relay', { method: 'OPTIONS', headers: { Origin: wallet.origin, 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'content-type' } });
    assert.equal(pre.headers.get('access-control-allow-origin'), wallet.origin);
    const real = await relayRaw({ to: 'x', data: 'y' }); assert.equal(real.headers.get('access-control-allow-origin'), wallet.origin);
    const bad = await relayRaw({ to: 'x', data: 'y' }, { Origin: 'http://evil.example' }); assert.equal(bad.headers.get('access-control-allow-origin'), null);
  });
  await t('음성: 가스 상한(MODE3_RELAY_GAS_CAP=100000) 아래로 재기동하면 relay_gas(cap)', async () => {
    await stack.restartRp({ MODE3_RELAY_GAS_CAP: '100000' });
    const p = (await prepare()).body;
    const r = await relay({ to: p.walletAddr, data: p.calldata }); assert.equal(r.status, 400); assert.equal(r.body.reason, 'relay_gas'); assert.match(String(r.body.detail), /cap/);
  });
  await t('음성: 속도 제한(MODE3_RELAY_RATE=1) — 같은 계정의 두 번째 호출은 429(1~4단계를 통과한 호출을 체인 작업 전에 센다)', async () => {
    await stack.restartRp({ MODE3_RELAY_GAS_CAP: '', MODE3_RELAY_RATE: '1' });
    const p = (await prepare()).body;
    const first = await relay({ to: p.walletAddr, data: p.calldata }); assert.equal(first.status, 200, JSON.stringify(first.body)); await waitReceipt(first.body.txHash);
    const second = await relay({ to: p.walletAddr, data: (await prepare()).body.calldata }); assert.equal(second.status, 429); assert.equal(second.body.reason, 'relay_rate_limited');
  });
  // 2026-12-20(9부 M2·M3 (아)): 거절될 거래도 한 칸을 쓴다 — 속도 제한이 유일한 양의 상한이다. 한도를 넘은 요청은 거래 없이 429
  await t('M3(아): 속도 제한(MODE3_RELAY_RATE=2) — 거절될 거래 둘이 두 칸을 쓰고, 셋째(거절될 거래)는 429 relay_rate_limited·거래 없음', async () => {
    await stack.restartRp({ MODE3_RELAY_GAS_CAP: '', MODE3_RELAY_RATE: '2' });
    const p = (await prepare()).body;
    const stale = { to: p.walletAddr, data: reencode(decodeExecuteCalldata(p.calldata), { pub: decodeExecuteCalldata(p.calldata).pub.map((v, i) => (i === 1 ? (BigInt(v) + 1n).toString() : v)) }) };
    await rejectedOnChain(await relay(stale), 'WrongWallet');
    await rejectedOnChain(await relay(stale), 'WrongWallet');
    const n0 = await sentByRelayer();
    const third = await relay(stale); assert.equal(third.status, 429, JSON.stringify(third.body)); assert.equal(third.body.reason, 'relay_rate_limited');
    assert.equal(await sentByRelayer(), n0, '한도를 넘은 요청이 거래를 냈다');
  });
  // E1(2026-10-26): 로그인 proof 는 정규형으로 다시 만들어 검증·기록한다 — 원문을 기록하면 패딩 proof 가 개봉 요청(IdP 256kb)을 413 으로 막는다.
  const LOGIN_LOG = path.join(stack.dir, 'mode3_rp_logins.jsonl');
  const freshLogin = async () => {
    const L = await loginAtService(stack, u, { provider, submit: false });
    return { c: { r_s: L.r_s }, w: { proof: L.proof, publicSignals: L.publicSignals, sig: L.sig } };
  };
  await t('E1: 모르는 키로 200KB 를 덧댄 proof 도 정규 부분이 유효하면 로그인되고, 로그 줄에는 정규 proof 만 남는다; 개봉 요청은 413 이 아니다', async () => {
    const { c, w } = await freshLogin();
    const padded = { ...w.proof, pad: 'x'.repeat(200_000), pi_a: [...w.proof.pi_a] };
    const r = await rp.post('/api/mode3/login', { proof: padded, publicSignals: w.publicSignals, sig: w.sig, r_s: c.r_s });
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.ok, true, JSON.stringify(r.body));
    const line = fs.readFileSync(LOGIN_LOG, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)).reverse().find((l) => l.r_s === c.r_s);
    assert.ok(line, '로그 줄이 있어야 한다');
    assert.ok(JSON.stringify(line).length < 16_000, `로그 줄 크기 ${JSON.stringify(line).length}`);
    assert.deepEqual(Object.keys(line.proof).sort(), ['curve', 'pi_a', 'pi_b', 'pi_c', 'protocol']);
    assert.deepEqual(line.proof, { pi_a: w.proof.pi_a, pi_b: w.proof.pi_b, pi_c: w.proof.pi_c, protocol: 'groth16', curve: 'bn128' });
    const o = await rp.post('/api/mode3/open', { PPID: r.body.PPID }, rp.adminHeaders);
    assert.notEqual(o.status, 413, JSON.stringify(o.body)); assert.ok(o.status < 300, JSON.stringify(o.body)); assert.ok(o.body.id, JSON.stringify(o.body));
  });
  await t('E1: 비정규 숫자 문자열(앞자리 0)·원소를 덧붙인 좌표·필드 밖 좌표가 든 proof 는 400 malformed', async () => {
    const q = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
    const variants = [
      (pr) => ({ ...pr, pi_a: ['0' + pr.pi_a[0], pr.pi_a[1], pr.pi_a[2]] }),
      (pr) => ({ ...pr, pi_c: [...pr.pi_c, '7'] }),
      (pr) => ({ ...pr, pi_b: [pr.pi_b[0], [(BigInt(pr.pi_b[1][0]) + q).toString(), pr.pi_b[1][1]], pr.pi_b[2]] }),
      (pr) => ({ ...pr, pi_a: [Number(1), pr.pi_a[1], pr.pi_a[2]] }),
    ];
    for (const [i, mk] of variants.entries()) {
      const { c, w } = await freshLogin();
      const r = await rp.post('/api/mode3/login', { proof: mk(w.proof), publicSignals: w.publicSignals, sig: w.sig, r_s: c.r_s });
      assert.equal(r.status, 400, `#${i} ${JSON.stringify(r.body)}`); assert.equal(r.body.reason, 'malformed', `#${i}`);
    }
  });
  // 2026-12-17(스펙 ppid-account-trace §12): 추적 기록 등록부가 없으면 개봉 요청 목록은 지금처럼 닫혀 있다(관리자 비밀번호는 그대로 먼저 본다)
  await t('등록부 없는 서비스: 개봉 요청 목록은 비밀번호 없이 401, 있으면 404 trace_disabled', async () => {
    assert.equal((await rp.get('/api/mode3/trace/requests')).status, 401);
    const r = await rp.get('/api/mode3/trace/requests', rp.adminHeaders); assert.deepEqual([r.status, r.body?.reason], [404, 'trace_disabled'], JSON.stringify(r.body));
  });
  // 2026-12-19(이상행동 점검 A#25, "확인 필요"): 아직 배포되지 않은 계정의 첫 거래가 두 탭에서 동시에 오면 둘 다 getCode === '0x' 를 보고 배포를 보낸다 — 점검은 둘째 배포가
  // 되돌려져 500 이 될 것으로 봤으나 두 번 돌려 재현되지 않았다: 팩토리의 deploy 는 이미 배포된 주소면 그 주소를 돌려준다(멱등, contracts/PPIDWalletFactory.sol). 코드는 고치지 않고 회귀 확인으로 남긴다
  await t('A#25 미배포 계정에 중계 두 건이 동시에 와도 500 internal 이 없다 — 하나는 배포·실행, 다른 하나는 사유 있는 답', async () => {
    const u2 = userOf(await cia.registerUser('67890', 'alicepw'), '67890');   // 둘째 데모 계정(계정이 아직 배포되지 않은 사람)
    const L = await loginAtService(stack, u2, { provider }); assert.equal(L.r.body.ok, true, JSON.stringify(L.r.body));
    const mk = () => executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: L.proof, publicSignals: L.publicSignals, session: L.session });
    const x1 = await mk(), x2 = await mk();
    assert.equal(await provider.getCode(x1.walletAddr), '0x', '시험 전제: 계정이 아직 없다');
    const [r1, r2] = await Promise.all([relay({ to: x1.walletAddr, data: x1.calldata }), relay({ to: x2.walletAddr, data: x2.calldata })]);
    for (const r of [r1, r2]) { assert.notEqual(r.status, 500, JSON.stringify(r.body)); assert.ok(typeof r.body?.reason === 'string' || r.body?.ok === true, JSON.stringify(r.body)); }
    assert.ok([r1, r2].some((r) => r.body?.ok === true), JSON.stringify([r1.body, r2.body]));
    assert.notEqual(await provider.getCode(x1.walletAddr), '0x');
  });
  await t('음성: 검증기가 없으면(팩토리 상수 조회 실패) 503 relay_inactive — 마지막 케이스(env 누적)', async () => {
    await stack.restartRp({ MODE3_RELAY_RATE: '', MODE3_RP_FACTORY_ADDRESS: cia.logAddress }, { waitActive: false });
    await sleep(1500);
    const r = await relay({ to: ethers.ZeroAddress, data: '0x' }); assert.equal(r.status, 503); assert.equal(r.body.reason, 'relay_inactive');
  });
} finally { await stack.stop(); }
process.exit(fails ? 1 : 0);
