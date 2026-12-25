// tests/test_mode3_rp_relay.mjs — RP 릴레이(스펙 2026-10-15 §5.1, 계획 R6): 양성 + 음성(비활성·대상·셀렉터·가스 상한·속도 제한)·CORS.
// 2026-12-20(스펙 §15.3 9부): 로그인한 세션 키의 거래는 가스 추정이 무슨 이름으로 되돌려지든 실제 거래로 나가 계정이 거절한다(그전의 relay_bad_proof·relay_bad_sig·arid 대조는 없앴다).
// 2026-10-26 리뷰 E2: 로그인한 적 없는 세션 키가 미배포 계정에 보내는 틀린 증명은 배포 전에 relay_unknown_session(2026-12-20 전에는 relay_bad_proof). E1: 로그인 proof 정규화(로그 줄 크기 상한·비정규 숫자 400).
// 라이브러리로 로그인해 만든 진짜 calldata 를 쓴다(tests/helpers/mode3_flow.mjs 의 loginAtService·executeCalldata — 2026-12-07 전에는 file 모드 에이전트의
// /wallet/tx/prepare 였다. 에이전트는 이 브랜치에서 맞추지 않는다). 증명은 nonce 를 묶지 않아 로그인 때의 π 하나로 모든 거래를 만든다. :8545 와 build/mode3 필요. (chain)
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { ethers } from 'ethers';
import { startIsolatedMode3Stack } from './helpers/isolated_mode3_stack.mjs';
import { getProvider } from './helpers/mode3_chain.mjs';
import { walletInterface, decodeExecuteCalldata, parseExecuteReceipt, factoryAt, walletAt, FACTORY_ABI, deployFactory } from '../lib/mode3_onchain.js';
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
  const prepare = async () => { const x = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: L0.tx.proof, publicSignals: L0.tx.publicSignals, session: L0.session }); return { status: 200, body: { ...x, nonce: x.nonce.toString() } }; };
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
  // 셀프 피드백 4차 O2(2026-12-21): 블록에 실렸지만 계정 안 호출만 실패한 거래(영수증 status 1·Executed(success=false)) — 관리자 목록이 까닭(inner)을 싣는다.
  // 잔액보다 큰 금액은 transfer_failed, 글자로 되돌리는 대상은 inner_reverted + 그 글자, 그 밖의 거래는 inner 칸이 없다
  // 2026-12-25: 글자로 되돌리는 대상은 시험 안에서 바이트코드로 배포한다(그전에는 서비스의 AttrGate.claim — "need slot0". 체인 위 속성 공개와 함께 없앴다). 서비스 정보에 attrGateAddress 가 없다
  await t('O2 계정 안 호출 실패: 잔액보다 큰 금액 → 기록 inner transfer_failed, Error("nope") 으로 되돌리는 대상 → inner_reverted(innerText "nope") — 영수증 status 1, 상태 failed; 서비스 정보에 AttrGate 주소가 없다', async () => {
    assert.equal('attrGateAddress' in (await rp.get('/api/mode3/rp_info')).body, false);
    // 런타임: CODECOPY(0, 15, len) · REVERT(0, len) + 되돌림 값 / 생성: CODECOPY(0, 13, rlen) · RETURN(0, rlen)
    const blob = '08c379a0' + ethers.AbiCoder.defaultAbiCoder().encode(['string'], ['nope']).slice(2), len = blob.length / 2, h2 = (n) => n.toString(16).padStart(4, '0');
    const runtime = `61${h2(len)}61${h2(15)}600039` + `61${h2(len)}6000fd` + blob, rlen = runtime.length / 2;
    const reverting = (await (await (await provider.getSigner(1)).sendTransaction({ data: `0x61${h2(rlen)}8061${h2(13)}6000396000f3` + runtime })).wait()).contractAddress;
    const want = {};
    for (const [label, args] of [['transfer_failed', { value: 10n ** 24n }], ['inner_reverted', { to: reverting, data: '0x4e71d92d' }]]) {
      const x = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: L0.tx.proof, publicSignals: L0.tx.publicSignals, session: L0.session, ...args });
      const r = await relay({ to: x.walletAddr, data: x.calldata }); assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.rejected, undefined, JSON.stringify(r.body));
      const rc = await waitReceipt(r.body.txHash); assert.equal(rc.status, 1); assert.equal(parseExecuteReceipt(rc, x.walletAddr).executed?.success, false, `${label}: 시험 전제 — 안쪽 호출이 실패했다`);
      // 2026-12-23(스펙 attacks-counter-multinode §5): 까닭은 계정이 낸 이벤트에 있다 — 익스플로러의 Logs 에 보이는 것과 같은 사실을 서비스가 읽는다
      const evs = rc.logs.filter((l) => l.address.toLowerCase() === x.walletAddr.toLowerCase()).map((l) => { try { return walletInterface.parseLog(l); } catch { return null; } }).filter(Boolean);
      if (label === 'transfer_failed') assert.ok(evs.some((e) => e.name === 'InnerCallInsufficientBalance'), `${label}: InnerCallInsufficientBalance 이벤트가 없다`);
      else assert.equal(evs.find((e) => e.name === 'InnerCallReverted')?.args.reason, 'nope', `${label}: InnerCallReverted 의 글자`);
      want[r.body.txHash] = label;
    }
    let rows = []; const deadline = Date.now() + 15_000;
    while (Date.now() < deadline) { rows = (await rp.get('/api/mode3/txs', rp.adminHeaders)).body.txs.filter((x) => want[x.txHash]); if (rows.length === 2 && rows.every((x) => x.status !== 'pending')) break; await sleep(200); }
    assert.equal(rows.length, 2, JSON.stringify(rows));
    for (const x of rows) {
      assert.equal(x.status, 'failed', JSON.stringify(x)); assert.equal(x.rejected, null, JSON.stringify(x)); assert.equal(x.inner, want[x.txHash], JSON.stringify(x));
      assert.equal(x.kind, 'transfer', JSON.stringify(x));
      if (x.inner === 'inner_reverted') assert.equal(x.innerText, 'nope'); else assert.equal(x.innerText ?? null, null, JSON.stringify(x));
    }
    const ok = (await rp.get('/api/mode3/txs', rp.adminHeaders)).body.txs.find((x) => x.status === 'success');
    assert.ok(ok && !('inner' in ok), `성공한 거래에 inner 가 있다: ${JSON.stringify(ok)}`);
  });
  await t('음성: value 가 0 이 아니면·to 가 주소가 아니면·data 가 hex 가 아니면 400 relay_bad_calldata', async () => {
    const p = (await prepare()).body;
    for (const b of [{ to: p.walletAddr, data: p.calldata, value: '1' }, { to: 'nope', data: p.calldata }, { to: p.walletAddr, data: 'zz' }]) { const r = await relay(b); assert.equal(r.status, 400, JSON.stringify(b).slice(0, 60)); assert.equal(r.body.reason, 'relay_bad_calldata'); }
  });
  // 2026-12-23(스펙 attacks-counter-multinode §3.3): 경합 시연의 race: true — 이번 작업은 평소 길(lane 'main')로 보내고 채굴된 응답에 블록·블록 안 순번·길을 싣는다. 불리언이 아니면 형식 오류
  await t('race: true 면 채굴을 기다려 blockNumber·txIndex·lane(main)을 싣는다(영수증과 같다); race 가 불리언이 아니면 400 relay_bad_calldata(race) — 거래 없음; race 없이·false 면 그 칸이 없다', async () => {
    const n0 = await sentByRelayer();
    for (const race of ['yes', 1, null, {}]) {
      const p = (await prepare()).body;
      const r = await relay({ to: p.walletAddr, data: p.calldata, race }); assert.equal(r.status, 400, `${JSON.stringify(race)}: ${JSON.stringify(r.body)}`); assert.deepEqual(r.body, { ok: false, reason: 'relay_bad_calldata', detail: 'race' });
    }
    assert.equal(await sentByRelayer(), n0, '형식이 틀린 race 로 거래가 나갔다');
    const p = (await prepare()).body;
    const r = await relay({ to: p.walletAddr, data: p.calldata, race: true });
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.ok, true); assert.equal(r.body.lane, 'main');
    const rc = await provider.getTransactionReceipt(r.body.txHash);
    assert.ok(rc, '응답이 채굴 뒤에 오지 않았다'); assert.equal(rc.status, 1);
    assert.equal(r.body.blockNumber, rc.blockNumber); assert.equal(r.body.txIndex, rc.index);
    for (const race of [undefined, false]) {
      const q = (await prepare()).body;
      const r2 = await relay({ to: q.walletAddr, data: q.calldata, ...(race === undefined ? {} : { race }) });
      assert.equal(r2.status, 200, JSON.stringify(r2.body));
      for (const k of ['blockNumber', 'txIndex', 'lane']) assert.equal(k in r2.body, false, `race ${race}: ${k} 가 있다 — ${JSON.stringify(r2.body)}`);
      await waitReceipt(r2.body.txHash);
    }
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
  // 2026-12-21(사용자 결정 ③): 받는 주소가 이 서비스 팩토리의 배포된 계정이 아니면(미배포 계정 주소·일반 주소·다른 컨트랙트) 지금처럼 거래 없이 relay_bad_target
  await t('음성: to 가 이 서비스 팩토리의 배포된 계정이 아니면(미배포 계정 주소·일반 주소·팩토리 자신) relay_bad_target — 거래·배포 없음', async () => {
    const p = (await prepare()).body;
    const undeployed = await factory.computeAddress(BigInt(decodeExecuteCalldata(p.calldata).pub[0]) + 1000n);
    const n0 = await sentByRelayer();
    for (const [what, to] of [['미배포 계정 주소', undeployed], ['일반 주소', ethers.Wallet.createRandom().address], ['다른 컨트랙트(팩토리)', info.factoryAddress]]) {
      const r = await relay({ to, data: p.calldata }); assert.equal(r.status, 400, `${what}: ${JSON.stringify(r.body)}`); assert.equal(r.body.reason, 'relay_bad_target', what);
    }
    assert.equal(await provider.getCode(undeployed), '0x', '받는 계정을 배포했다');
    assert.equal(await sentByRelayer(), n0, '이 서비스의 계정이 아닌 주소로 거래를 냈다');
  });
  // 2026-12-21(사용자 결정 ③ — "남의 계정 주소로 보낸 거래만 체인에 내서 거절당하게"): 받는 주소가 이 서비스 팩토리의 배포된 다른 계정이면 미리 자르지 않는다 —
  // 그 계정이 거절한다(가스 추정이 되돌려질 때만 보낸다). 답은 거절 거래와 같은 모양 { ok: true, txHash, rejected }. 어느 이름이 나오는지 잰다:
  // 이 계정의 nonce(> 0)를 실은 본문 → NonceMismatch(받는 계정의 nonce 0) / nonce 0 + 보낸 쪽 계정에 묶은 서명 → BadSignature / nonce 0 + 받는 계정에 묶은 서명 → WrongWallet(성명의 PPID)
  let foreign = null;
  await t('③ 받는 주소가 이 서비스의 배포된 남의 계정이면 실제 거래로 나가 그 계정이 거절한다 — NonceMismatch·BadSignature·WrongWallet, 두 계정의 nonce 그대로, 받는 계정을 배포하지 않는다, 관리자 기록의 PPID·계정은 보낸 쪽', async () => {
    const p = (await prepare()).body, dec = decodeExecuteCalldata(p.calldata);
    const otherPpid = BigInt(dec.pub[0]) + 1n;
    foreign = await factory.computeAddress(otherPpid);
    await (await factoryAt(info.factoryAddress, await provider.getSigner(1)).deploy(otherPpid)).wait();   // 다른 서명자로 배포 — 중계 계정의 거래 수를 건드리지 않는다
    const myNonce = await walletAt(p.walletAddr, provider).nonce(), theirNonce = await walletAt(foreign, provider).nonce();
    assert.ok(myNonce > 0n && theirNonce === 0n, `시험 전제: ${myNonce} / ${theirNonce}`);
    const { signPayload, statementDigestFields } = await import('../lib/mode3_onchain.js');
    const chainId = (await provider.getNetwork()).chainId;
    const signedFor = async (wallet, nonce) => {
      const x = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: L0.tx.proof, publicSignals: L0.tx.publicSignals, session: L0.session, nonce });
      const d = decodeExecuteCalldata(x.calldata);
      const sig = signPayload(L0.session.wallet, { chainId, wallet, to: d.payload.to, value: d.payload.value, data: d.payload.data, nonce, ...statementDigestFields(L0.tx.publicSignals) });
      return reencode(d, { sig });
    };
    const n0 = await sentByRelayer();
    for (const [name, data] of [['NonceMismatch', p.calldata], ['BadSignature', await signedFor(p.walletAddr, 0n)], ['WrongWallet', await signedFor(foreign, 0n)]]) {
      const r = await relay({ to: foreign, data });
      const { rc, tx } = await rejectedOnChain(r, name);
      assert.equal(tx.to.toLowerCase(), foreign.toLowerCase(), '받는 계정으로 가지 않았다');
      console.log(`      ③ 남의 계정으로 보낸 거래: ${name} — gasUsed ${rc.gasUsed}, 한도 ${tx.gasLimit}`);
    }
    assert.equal(await sentByRelayer(), n0 + 3, '거래는 셋(배포 없음)');
    assert.equal(await walletAt(p.walletAddr, provider).nonce(), myNonce, '보낸 쪽 계정의 nonce 가 바뀌었다');
    assert.equal(await walletAt(foreign, provider).nonce(), 0n, '받는 계정의 nonce 가 바뀌었다');
    let rows = []; const deadline = Date.now() + 10_000;
    while (Date.now() < deadline) { rows = (await rp.get('/api/mode3/txs', rp.adminHeaders)).body.txs.slice(-3); if (rows.every((x) => x.status !== 'pending')) break; await sleep(200); }
    for (const x of rows) {
      assert.equal(x.PPID, String(dec.pub[0]), `기록의 PPID 가 보낸 쪽이 아니다: ${JSON.stringify(x)}`); assert.equal(x.account.toLowerCase(), p.walletAddr.toLowerCase(), `기록의 계정이 보낸 쪽이 아니다: ${JSON.stringify(x)}`);
      assert.equal(String(x.sentTo).toLowerCase(), foreign.toLowerCase(), `기록에 실제로 보낸 계정이 없다: ${JSON.stringify(x)}`); assert.equal(x.status, 'failed'); assert.ok(['NonceMismatch', 'BadSignature', 'WrongWallet'].includes(x.rejected), JSON.stringify(x));
    }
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
    const x = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: L0.tx.proof, publicSignals: L0.tx.publicSignals, session: { ...L0.session, wallet: thief } });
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
    const x = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: N.tx.proof, publicSignals: N.tx.publicSignals, session: N.session, nonce: 999n });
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
  // ---- 2026-12-20(9부 검토 A I-1 → 판정 N1): 거절될 거래의 가스 한도 = 실행에 넘길 MODE3_RELAY_REJECT_GAS + 거래의 기본 가스. 기본 가스는 노드가 실행 전에 떼는 값 —
  //      21000 + 호출 데이터 0 바이트 4·그 밖 16 이고, hardhat(기본 hardfork osaka)은 EIP-7623 바닥값 21000 + 10 × (0 바이트 + 4 × 그 밖) 보다 작은 한도의 거래를 받지 않는다(재어 확인함).
  //      그 합이 중계 상한(MODE3_RELAY_GAS_CAP 기본 1200000)을 넘으면 거래 없이 400 relay_gas(cap) 이고 속도 제한의 자리를 돌려준다.
  const REJECT_GAS = 600_000n, GAS_CAP = 1_200_000n;
  const rejectLimitOf = (data) => {
    let z = 0n, nz = 0n;
    for (let i = 2; i < data.length; i += 2) { if (data.slice(i, i + 2) === '00') z++; else nz++; }
    const std = 21000n + 4n * z + 16n * nz + REJECT_GAS, floor = 21000n + 10n * (z + 4n * nz);
    return std > floor ? std : floor;
  };
  await t('N1: 로그인한 키 + 큰 payload.data + 틀린 nonce — 한도가 상한 아래면 실제 거래(한도 = 실행 가스 + 기본 가스, 같은 한도로 다시 건 되돌림 이름 = 응답의 NonceMismatch), 위면 거래 없는 400 relay_gas(cap)·자리 그대로(MODE3_RELAY_RATE=2) — 어느 크기에서도 500 이 아니다', async () => {
    await stack.restartRp({ MODE3_RELAY_GAS_CAP: '', MODE3_RELAY_RATE: '2' });
    const big = async (bytes) => executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: L0.tx.proof, publicSignals: L0.tx.publicSignals, session: L0.session, nonce: 999n, data: '0x' + 'ab'.repeat(bytes) });
    // 경계 찾기: payload.data 의 바이트 수(32 의 배수 — ABI 가 32 바이트로 채운다)를 반으로 나눠 가며 한도가 상한 이하인 가장 큰 크기를 찾는다
    let lo = 0, hi = 4096;   // hi × 32 바이트 = 128KB(본문 상한 256kb 의 hex 크기)
    while (hi - lo > 1) { const mid = (lo + hi) >> 1; if (rejectLimitOf((await big(mid * 32)).calldata) <= GAS_CAP) lo = mid; else hi = mid; }
    const below = await big(lo * 32), above = await big(hi * 32);
    console.log(`      경계: payload.data ${lo * 32} 바이트 → 한도 ${rejectLimitOf(below.calldata)} / ${hi * 32} 바이트 → ${rejectLimitOf(above.calldata)} (상한 ${GAS_CAP})`);
    const n0 = await sentByRelayer();
    for (let i = 0; i < 3; i++) {
      const r = await relay({ to: above.walletAddr, data: above.calldata });
      assert.equal(r.status, 400, `위 #${i}: ${JSON.stringify(r.body)}`); assert.equal(r.body.reason, 'relay_gas'); assert.match(String(r.body.detail), new RegExp(`^gas ${rejectLimitOf(above.calldata)} > cap ${GAS_CAP}$`));
    }
    assert.equal(await sentByRelayer(), n0, '상한을 넘는 거절 거래를 보냈다');
    const r = await relay({ to: below.walletAddr, data: below.calldata });
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.rejected, 'NonceMismatch', JSON.stringify(r.body));
    const rc = await waitReceipt(r.body.txHash), tx = await provider.getTransaction(r.body.txHash);
    assert.equal(rc.status, 0); assert.equal(tx.gasLimit, rejectLimitOf(below.calldata), '거절 거래의 한도가 실행 가스 + 기본 가스가 아니다');
    assert.equal(await revertOf(rc), 'NonceMismatch', '가스 부족으로 되돌려졌다(같은 한도로 다시 건 이름이 응답과 다르다)');
    // 자리 그대로: 분당 2 가운데 위의 셋은 자리를 쓰지 않았다 — 아래의 거절 거래 하나 + 정상 거래 하나가 들어간다
    const p = (await prepare()).body;
    const ok = await relay({ to: p.walletAddr, data: p.calldata });
    assert.equal(ok.status, 200, `상한을 넘은 요청이 자리를 썼다: ${JSON.stringify(ok.body)}`); assert.equal((await waitReceipt(ok.body.txHash)).status, 1);
  });
  // 2026-12-20(9부 셀프 피드백 2차 — 검토 A m-8 → 판정 Q18): 위 경계 사례의 이름은 계정이 가장 먼저 보는 NonceMismatch 다 — 큰 본문에서도 실행 가스 600000 이
  //   증명 검증(계정의 마지막 검사)까지 모자라지 않은지는 따로 본다: 상한 바로 아래 크기 + 맞는 nonce·맞는 세션 키 서명 + 곡선 위의 틀린 증명 → 실제 거래, 같은 한도로 그 블록에 다시 건 이름이 InvalidProof.
  //   쓴 가스는 EIP-7623 바닥값이 정해 한도와 같다(실행이 가스를 다 썼는지는 gasUsed 로 가를 수 없다) — 이름과 값만 남긴다
  await t('Q18: 상한 바로 아래 크기의 본문 + 맞는 서명 + 곡선 위의 틀린 증명 — 실제 거래이고 같은 한도로 그 블록에 다시 건 이름이 InvalidProof(가스 부족이 아니다)', async () => {
    await stack.restartRp({ MODE3_RELAY_GAS_CAP: '', MODE3_RELAY_RATE: '' });
    const big = async (bytes) => onCurveBad(decodeExecuteCalldata((await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: L0.tx.proof, publicSignals: L0.tx.publicSignals, session: L0.session, data: '0x' + 'ab'.repeat(bytes) })).calldata));
    let lo = 0, hi = 4096;
    while (hi - lo > 1) { const mid = (lo + hi) >> 1; if (rejectLimitOf(await big(mid * 32)) <= GAS_CAP) lo = mid; else hi = mid; }
    const data = await big(lo * 32), to = (await prepare()).body.walletAddr;
    const nonce0 = await walletAt(to, provider).nonce();
    const r = await relay({ to, data });
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.rejected, 'InvalidProof', JSON.stringify(r.body));
    const rc = await waitReceipt(r.body.txHash), tx = await provider.getTransaction(r.body.txHash);
    let z = 0n, nz = 0n;
    for (let i = 2; i < data.length; i += 2) { if (data.slice(i, i + 2) === '00') z++; else nz++; }
    console.log(`      큰 본문 InvalidProof: payload.data ${lo * 32} 바이트 → 한도 ${tx.gasLimit}(상한 ${GAS_CAP}), 실행에 넘어간 가스(한도 − 표준 기본 가스) ${tx.gasLimit - (21000n + 4n * z + 16n * nz)}, gasUsed ${rc.gasUsed}, 다시 건 이름 ${await revertOf(rc)}`);
    assert.equal(rc.status, 0); assert.equal(tx.gasLimit, rejectLimitOf(data));
    assert.equal(await revertOf(rc), 'InvalidProof', '같은 한도로 다시 건 이름이 InvalidProof 가 아니다(실행 가스가 모자랐을 수 있다)');
    assert.equal(await walletAt(to, provider).nonce(), nonce0, '거절된 거래가 계정 nonce 를 올렸다');
  });
  // 2026-12-20(9부 검토 A I-2 → 판정 N16): 로그인한 적 없는 키의 거절될 요청은 자리를 돌려준다 — 낮은 한도(2)에서 여럿 보낸 뒤 그 계정의 정상 거래 둘이 모두 200
  await t('N16: 모르는 세션 키의 거절될 요청 넷(400 relay_unknown_session) 뒤에도 로그인한 키의 거래 둘이 200(MODE3_RELAY_RATE=2) — 남의 한도를 깎지 않는다', async () => {
    await stack.restartRp({ MODE3_RELAY_GAS_CAP: '', MODE3_RELAY_RATE: '2' });
    const N = await loginAtService(stack, u, { provider, submit: false });
    const x = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: N.tx.proof, publicSignals: N.tx.publicSignals, session: N.session, nonce: 999n });
    const n0 = await sentByRelayer();
    for (let i = 0; i < 4; i++) { const r = await relay({ to: x.walletAddr, data: x.calldata }); assert.equal(r.status, 400, `#${i}: ${JSON.stringify(r.body)}`); assert.equal(r.body.reason, 'relay_unknown_session'); }
    assert.equal(await sentByRelayer(), n0, '모르는 키의 거래를 보냈다');
    for (let i = 0; i < 2; i++) {
      const p = (await prepare()).body;
      const r = await relay({ to: p.walletAddr, data: p.calldata });
      assert.equal(r.status, 200, `정상 거래 #${i} — 모르는 키의 요청이 자리를 썼다: ${JSON.stringify(r.body)}`); assert.equal((await waitReceipt(r.body.txHash)).status, 1);
    }
  });
  // 2026-12-20(9부 검토 A m-4 → 판정 N4): 관리자 거래 목록(GET /api/mode3/txs)은 최근 것만 남긴다 — 기본 5000건, 시험은 MODE3_RELAY_TXS_MAX=3
  await t('N4: 관리자 거래 목록의 길이 상한(MODE3_RELAY_TXS_MAX=3) — 넷을 보내면 가장 오래된 것부터 버리고 최근 셋만 남는다', async () => {
    await stack.restartRp({ MODE3_RELAY_GAS_CAP: '', MODE3_RELAY_RATE: '', MODE3_RELAY_TXS_MAX: '3' });
    try {
      const hashes = [];
      for (let i = 0; i < 4; i++) { const p = (await prepare()).body; const r = await relay({ to: p.walletAddr, data: p.calldata }); assert.equal(r.status, 200, JSON.stringify(r.body)); await waitReceipt(r.body.txHash); hashes.push(r.body.txHash); }
      const txs = (await rp.get('/api/mode3/txs', rp.adminHeaders)).body.txs;
      assert.deepEqual(txs.map((x) => x.txHash), hashes.slice(1), JSON.stringify(txs.map((x) => x.txHash)));
    } finally { await stack.restartRp({ MODE3_RELAY_TXS_MAX: '' }); }   // 2026-12-20(판정 Q18 — 검토 A m-7): 상한 3 이 뒤 사례로 새지 않게(restartRp 는 env 를 누적한다)
  });
  // 2026-12-20(9부 검토 범위 밖 → 판정 N5 (나)): to 의 형식 검사(isAddr)는 대소문자를 가리지 않는다 — 체크섬이 틀린 대소문자 섞인 주소도 같은 주소로 받는다(500 이 아니다)
  await t('N5(나): 체크섬이 틀린 대소문자 섞인 to — 500 internal 이 아니라 그 주소로 중계한다(200)', async () => {
    const p = (await prepare()).body;
    const hex = p.walletAddr.slice(2);
    const i = [...hex].findIndex((ch) => /[a-fA-F]/.test(ch));
    const flipped = '0x' + hex.slice(0, i) + (hex[i] === hex[i].toLowerCase() ? hex[i].toUpperCase() : hex[i].toLowerCase()) + hex.slice(i + 1);
    assert.throws(() => ethers.getAddress(flipped), '시험 전제: 체크섬이 틀린 주소');
    const r = await relay({ to: flipped, data: p.calldata });
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal((await waitReceipt(r.body.txHash)).status, 1);
    // 2026-12-20(판정 Q6 — 검토 A m-6): 관리자 목록의 계정은 체크섬 표기(다른 줄 — 끝내기·구매 — 과 같은 꼴). 들어온 대소문자도 소문자도 아니다
    const rec = (await rp.get('/api/mode3/txs', rp.adminHeaders)).body.txs.find((x) => x.txHash === r.body.txHash);
    assert.equal(rec?.account, ethers.getAddress(p.walletAddr.toLowerCase()), `목록의 계정 표기가 체크섬이 아니다: ${JSON.stringify(rec ?? null)}`);
  });
  // 2026-12-20(판정 N5 (가)): 서로 다른 본문 두 요청이 같은 미배포 계정에 동시에 — 둘 다 배포를 보내도 팩토리의 deploy 가 멱등이라 500 이 아니다(A#25 는 같은 본문이라 하나로 묶였다)
  await t('N5(가): 서로 다른 본문 두 중계가 같은 미배포 계정에 동시에 — 500 internal 이 없고 둘 다 200(하나는 실행, 다른 하나는 체인이 거절하거나 실행)', async () => {
    const su = await cia.post('/cia/signup', { id: 'n5-relay', pwd: 'n5-relay-pw' }); assert.equal(su.status, 201, JSON.stringify(su.body));
    const u3 = userOf(await cia.registerUser(su.body.uid, 'n5-relay-pw'), su.body.uid);
    const L = await loginAtService(stack, u3, { provider }); assert.equal(L.r.body.ok, true, JSON.stringify(L.r.body));
    const mk = (to) => executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: L.tx.proof, publicSignals: L.tx.publicSignals, session: L.session, to });
    const x1 = await mk('0x00000000000000000000000000000000000000a1'), x2 = await mk('0x00000000000000000000000000000000000000a2');
    assert.notEqual(x1.calldata, x2.calldata); assert.equal(await provider.getCode(x1.walletAddr), '0x', '시험 전제: 계정이 아직 없다');
    const rs = await Promise.all([relay({ to: x1.walletAddr, data: x1.calldata }), relay({ to: x2.walletAddr, data: x2.calldata })]);
    for (const r of rs) { assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.ok, true, JSON.stringify(r.body)); }
    const sts = await Promise.all(rs.map(async (r) => (await waitReceipt(r.body.txHash)).status));
    assert.deepEqual(sts.sort(), [0, 1], `하나는 실행되고 하나는 NonceMismatch 로 거절돼야 한다: ${JSON.stringify(rs.map((r) => r.body))}`);
    assert.equal(await walletAt(x1.walletAddr, provider).nonce(), 1n);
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
  // 2026-12-25(거래용 회로 + 보안 검토 지적): 해시로 개봉 요청 — 거래의 호출 데이터에는 auid_s 가 없어(거래 증명 π_tx) 그 거래의 계정(PPID)의 가장 최근 로그인 증명으로 요청한다.
  // 호출 데이터의 PPID 칸은 보낸 쪽이 적는 값이다 — 받는 주소가 이 서비스의 팩토리가 그 PPID 로 만든 계정이 아니면 받지 않는다
  await t('해시로 개봉 요청: 이 서비스의 계정이 실행한 거래의 해시는 그 거래를 낸 세션의 로그인 증명으로 요청된다(2xx·id); 같은 호출 데이터를 Mode3Auth 를 흉내 내는 남의 컨트랙트로 보낸 거래의 해시는 404 not_execute(남의 PPID 의 개봉을 요청하지 않는다); 서비스에 로그인하지 않은 세션이 체인에 직접 낸 거래는 no_transcript(다른 세션의 로그인 증명으로 요청하지 않는다); execute 가 아닌 거래·없는 해시도 사유로 끝난다', async () => {
    const ok = (await rp.get('/api/mode3/txs', rp.adminHeaders)).body.txs.find((x) => x.status === 'success' && x.kind === 'transfer' && !x.sentTo);
    assert.ok(ok, '시험 전제: 앞 사례가 성공한 거래를 남겼다');
    const good = await rp.post('/api/mode3/open', { txHash: ok.txHash }, rp.adminHeaders);
    assert.ok(good.status < 300 && good.body.id, JSON.stringify(good.body));
    // 흉내 내는 컨트랙트: 무엇을 받든 LOG2(Mode3Auth 의 topic0, nonceUsed = 0, 데이터 0 세 워드)를 내고 끝난다 — 런타임 72바이트, 생성 머리 11바이트
    const topic0 = walletInterface.getEvent('Mode3Auth').topicHash.slice(2);
    const runtime = '7f' + '00'.repeat(32) + '7f' + topic0 + '60606000a200';
    assert.equal(runtime.length / 2, 0x48);
    const other = await provider.getSigner(1);
    const mimic = (await (await other.sendTransaction({ data: '0x604880600b6000396000f3' + runtime })).wait()).contractAddress;
    const tx0 = await provider.getTransaction(ok.txHash);
    const fake = await (await other.sendTransaction({ to: mimic, data: tx0.data, gasLimit: 300_000n })).wait();
    assert.equal(fake.status, 1); assert.ok(parseExecuteReceipt(fake, mimic).auth, '시험 전제: 흉내 낸 이벤트가 그 주소의 Mode3Auth 로 읽힌다');
    const bad = await rp.post('/api/mode3/open', { txHash: fake.hash }, rp.adminHeaders);
    assert.equal(bad.status, 404, JSON.stringify(bad.body)); assert.equal(bad.body.reason, 'not_execute', JSON.stringify(bad.body));
    const plain = await (await other.sendTransaction({ to: '0x000000000000000000000000000000000000dEaD', value: 1n })).wait();
    assert.equal((await rp.post('/api/mode3/open', { txHash: plain.hash }, rp.adminHeaders)).body.reason, 'not_execute');
    assert.equal((await rp.post('/api/mode3/open', { txHash: '0x' + 'ab'.repeat(32) }, rp.adminHeaders)).body.reason, 'no_tx');
    // 같은 사용자(같은 계정)의 다른 세션: 토큰만 받고 서비스에는 로그인하지 않은 채(submit: false) 체인에 직접 낸다 — 계정은 받지만(이 스택에는 추적 기록 등록부가 없다)
    // 서비스에는 그 세션 키의 로그인 증명이 없다. 같은 PPID 의 다른 로그인(L0)의 증명으로 요청하지 않는다
    const T2 = await loginAtService(stack, u, { provider, submit: false });
    const x2 = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: T2.tx.proof, publicSignals: T2.tx.publicSignals, session: T2.session });
    assert.equal(x2.deployNeeded, false, '시험 전제: 앞 사례가 이 계정을 배포했다');
    const direct = await (await other.sendTransaction({ to: x2.walletAddr, data: x2.calldata, gasLimit: 900_000n })).wait();
    assert.equal(direct.status, 1); assert.equal(parseExecuteReceipt(direct, x2.walletAddr).executed?.success, true, '시험 전제: 체인은 그 거래를 실행했다');
    const none = await rp.post('/api/mode3/open', { txHash: direct.hash }, rp.adminHeaders);
    assert.equal(none.status, 404, JSON.stringify(none.body)); assert.equal(none.body.reason, 'no_transcript', JSON.stringify(none.body));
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
  let L2 = null;
  await t('A#25 미배포 계정에 중계 두 건이 동시에 와도 500 internal 이 없다 — 하나는 배포·실행, 다른 하나는 사유 있는 답', async () => {
    const u2 = userOf(await cia.registerUser('67890', 'alicepw'), '67890');   // 둘째 데모 계정(계정이 아직 배포되지 않은 사람)
    const L = await loginAtService(stack, u2, { provider }); assert.equal(L.r.body.ok, true, JSON.stringify(L.r.body)); L2 = L;   // 아래 ③ 분당 한도 사례가 이 계정을 받는 쪽으로 쓴다
    const mk = () => executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: L.tx.proof, publicSignals: L.tx.publicSignals, session: L.session });
    const x1 = await mk(), x2 = await mk();
    assert.equal(await provider.getCode(x1.walletAddr), '0x', '시험 전제: 계정이 아직 없다');
    const [r1, r2] = await Promise.all([relay({ to: x1.walletAddr, data: x1.calldata }), relay({ to: x2.walletAddr, data: x2.calldata })]);
    for (const r of [r1, r2]) { assert.notEqual(r.status, 500, JSON.stringify(r.body)); assert.ok(typeof r.body?.reason === 'string' || r.body?.ok === true, JSON.stringify(r.body)); }
    assert.ok([r1, r2].some((r) => r.body?.ok === true), JSON.stringify([r1.body, r2.body]));
    assert.notEqual(await provider.getCode(x1.walletAddr), '0x');
  });
  // 2026-12-21(사용자 결정 ③): 남의 계정으로 보낸 거래는 보낸 쪽(증명의 PPID 계정)의 분당 자리를 쓴다 — 받는 계정의 자리를 깎지 않는다(MODE3_RELAY_RATE=2)
  await t('③ 분당 한도: 남의 계정으로 보낸 거절 거래 둘이 보낸 쪽의 두 칸을 쓰고 셋째는 429(거래 없음) — 받는 계정의 주인은 그 분에도 거래 둘을 200 으로 보낸다(A#25 의 둘째 계정)', async () => {
    await stack.restartRp({ MODE3_RELAY_GAS_CAP: '', MODE3_RELAY_RATE: '2' });
    assert.ok(L2, '시험 전제: A#25 의 둘째 계정 로그인이 없다');
    const own = async () => { const x = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: L2.tx.proof, publicSignals: L2.tx.publicSignals, session: L2.session }); return x; };
    const first = await own(); const ok0 = await relay({ to: first.walletAddr, data: first.calldata }); assert.equal(ok0.status, 200, JSON.stringify(ok0.body)); assert.equal((await waitReceipt(ok0.body.txHash)).status, 1);   // 받는 계정의 주인이 이 분의 첫 칸을 쓴다
    const theirs = first.walletAddr, p = (await prepare()).body;
    await rejectedOnChain(await relay({ to: theirs, data: p.calldata }), 'NonceMismatch');
    await rejectedOnChain(await relay({ to: theirs, data: p.calldata }), 'NonceMismatch');
    const n0 = await sentByRelayer();
    const third = await relay({ to: theirs, data: p.calldata }); assert.equal(third.status, 429, JSON.stringify(third.body)); assert.equal(third.body.reason, 'relay_rate_limited');
    assert.equal(await sentByRelayer(), n0, '한도를 넘은 요청이 거래를 냈다');
    // 받는 계정의 주인: 이 분의 첫 칸은 앞에서 썼다 — 둘째도 200 이어야 한다(남의 요청이 받는 계정의 자리를 썼다면 429)
    const x = await own(); const ok1 = await relay({ to: x.walletAddr, data: x.calldata });
    assert.equal(ok1.status, 200, `남의 계정이 보낸 거래가 받는 계정의 자리를 썼다: ${JSON.stringify(ok1.body)}`); assert.equal((await waitReceipt(ok1.body.txHash)).status, 1);
  });
  await t('음성: 검증기가 없으면(팩토리 상수 조회 실패) 503 relay_inactive — 마지막 케이스(env 누적)', async () => {
    await stack.restartRp({ MODE3_RELAY_RATE: '', MODE3_RP_FACTORY_ADDRESS: cia.logAddress }, { waitActive: false });
    await sleep(1500);
    const r = await relay({ to: ethers.ZeroAddress, data: '0x' }); assert.equal(r.status, 503); assert.equal(r.body.reason, 'relay_inactive');
  });
  // 2026-12-25(논문 정의 4): 팩토리에 박힌 추적 기록 등록부는 바꿀 수 없다 — 설정과 다르면 맞출 길이 없어 기동을 거부한다(상한처럼 온체인 값을 따라가지 않는다).
  // 이 스택의 팩토리는 등록부 없이 배포됐다(열린 팩토리). 등록부를 쓰는 설정으로 다시 띄우면 기록 없는 계정을 받게 되므로 뜨지 않아야 한다.
  await t('음성: 이미 있는 팩토리의 추적 기록 등록부가 설정과 다르면 서비스가 뜨지 않는다(그 까닭을 기록에 남긴다) — 열린 팩토리 + 등록부 설정 · 묶인 팩토리 + 등록부 없음 · 등록부를 모르는 옛 팩토리 · 주소 모양이 아닌 설정. 마지막 케이스(서비스가 내려간 채로 끝난다)', async () => {
    const REGX = ethers.getAddress(`0x${'5e'.repeat(20)}`);
    const boot = async (env) => { try { await stack.restartRp(env, { waitActive: false }); return null; } catch (e) { return String(e.message); } };
    // (1) 이 스택의 팩토리는 열려 있다 — 등록부를 쓰는 설정으로는 뜨지 않는다
    const m1 = await boot({ MODE3_RP_FACTORY_ADDRESS: '', MODE3_TRACE_REGISTRY: REGX });
    assert.ok(m1, '열린 팩토리를 문 채 등록부를 쓰는 설정으로 떴다');
    assert.match(m1, /추적 기록 등록부\(0x0{40}\)가 설정\(MODE3_TRACE_REGISTRY = 0x5E5e/i, m1.slice(-600));
    // (2) 반대 방향: 등록부에 묶인 팩토리를 등록부 없는 설정으로 — 중계가 계정을 만들지 못한다(OnlyTraceRegistry)
    const [verifierAddress, arid, cx, cy, tx, ty, logAddress, maxRootAge, maxLifetime, rootWindow] = await Promise.all([factory.verifier(), factory.arid(), factory.pkCIAX(), factory.pkCIAY(), factory.pkTraceX(), factory.pkTraceY(), factory.log(), factory.maxRootAge(), factory.maxLifetime(), factory.rootWindow()]);
    const bound = await deployFactory(await provider.getSigner(7), { verifierAddress, arid, pkCIA: { x: cx, y: cy }, pkTrace: { x: tx, y: ty }, logAddress, maxRootAge, maxLifetime, rootWindow, traceRegistry: REGX });
    const m2 = await boot({ MODE3_RP_FACTORY_ADDRESS: bound, MODE3_TRACE_REGISTRY: '' });
    assert.ok(m2, '묶인 팩토리를 문 채 등록부 없는 설정으로 떴다');
    assert.match(m2, /추적 기록 등록부\(0x5e5e[0-9a-f]{36}\)가 설정\(MODE3_TRACE_REGISTRY = 없음\)과 다르다/i, m2.slice(-600));
    // (3) 2026-12-25 전의 팩토리 — 상한 둘은 읽히는데 traceRegistry() 가 없다. 그 모양의 컨트랙트로 계정 컨트랙트 하나를 쓴다(같은 이름의 상한 읽기가 있고 traceRegistry() 는 없다).
    //     끝없이 다시 읽지 않고(그동안 503 factory_constants_unavailable) 까닭을 적고 멈춘다
    const ppid = BigInt(ethers.hexlify(ethers.randomBytes(30)));
    await (await factory.connect(await provider.getSigner(7)).deploy(ppid)).wait();
    const likeOld = await factory.computeAddress(ppid);
    assert.equal(await walletAt(likeOld, provider).maxRootAge(), maxRootAge, '시험 전제: 계정 컨트랙트가 같은 이름의 상한을 말한다');
    const m3 = await boot({ MODE3_RP_FACTORY_ADDRESS: likeOld, MODE3_TRACE_REGISTRY: '' });
    assert.ok(m3, 'traceRegistry() 가 없는 팩토리를 문 채 떴다');
    assert.match(m3, /traceRegistry\(\) 가 없다\(추적 기록 등록부를 모르는 옛 팩토리\)/, m3.slice(-600));
    // (4) 값이 있는데 주소 모양이 아니다 — 조용히 "등록부 없음" 으로 뜨지 않는다
    const m4 = await boot({ MODE3_RP_FACTORY_ADDRESS: '', MODE3_TRACE_REGISTRY: 'yes' });
    assert.ok(m4, '주소 모양이 아닌 MODE3_TRACE_REGISTRY 로 떴다');
    assert.match(m4, /MODE3_TRACE_REGISTRY 가 주소 모양/, m4.slice(-600));
  });
} finally { await stack.stop(); }
process.exit(fails ? 1 : 0);
