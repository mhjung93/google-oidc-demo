// 응용 체인 노드 셋 위의 제품 코드(스펙 2026-12-23 attacks-counter-multinode §4.3·§4.4·§4.7) — cluster 그룹. 도커와 이미지 ethereum/client-go:stable(geth 1.10.21)이 필요하다.
// 시험용 이름·포트(zkid-appchain-test, 127.0.0.1:18547·18557·18567, chainId 31339)로 노드 셋을 띄우고(scripts/app_chain_nodes.sh) 사례 셋을 본 뒤 내린다(실패해도 내린다):
//   1) 영수증 도우미(lib/mode3_receipt.js)가 일반 노드(n2)로 낸 거래의 영수증을 n1 에서 다음 블록 없이 받는다
//   2) 계정 컨트랙트 위의 경합 — n2·n3 의 풀린 계정으로 execute(nonce n)와 endSession(c)를 동시에. c = n + 1 이면 모든 시도에서 거래 통과·그 뒤 거래 SessionBounded,
//      c = n 이면 끝내기가 먼저 채굴된 시도에서만 SessionBounded(순서 자체는 단언하지 않고 센 값을 출력한다 — 세션 키는 시도마다 새로)
//   3) 서비스까지: 격리 스택(CIA_RPC_URL = n1, 서비스에 MODE3_RACE_RPC_A/B = n2·n3)에 로그인 → 거래와 끝내기를 race: true 로 동시에 → lane n2·n3.
//      c = n + 1 · c = n 을 CLUSTER_SERVICE_TRIALS 번씩(시도마다 새로 로그인 — 한 판이 그 세션을 끝낸다). 모든 시도에서 중계가 200 이고 relay_gas 가 없다(2026-12-24 셀프 피드백 고치기 G1 —
//      그전에는 중계의 가스 추정이 블록을 고정하지 않아 geth 의 이분 탐색 도중 끝내기가 실리면 엉뚱한 값으로 relay_gas(cap) 가 났다: c = n 에서 12번 중 9번).
//      c = n + 1 은 모두 통과, c = n 은 끝내기가 먼저 채굴된 시도만 체인에서 SessionBounded(영수증 status 0). 두 순서의 수를 출력한다(순서 자체는 단언하지 않는다)
//      2026-12-24 사용자 결정 D2: 서비스가 두 거래를 만나는 자리에서 같은 순간에 낸다 — 모든 시도에서 두 답의 met 이 true
//      2026-12-25 사용자 지시: 먼저 건넬 쪽은 서비스의 동전 — 두 답의 meetFirst 가 같고, 먼저 건넨 쪽의 수와 건넨 순서와 다르게 실린 판의 수도 출력한다
// :8545·운영 이름·운영 포트를 쓰지 않는다. tests/test_app_chain_nodes.mjs(같은 이름·포트)와 동시에 돌리지 않는다 — run_tests.sh cluster 가 차례로 돌린다.
//   node tests/test_app_chain_cluster.mjs            CLUSTER_TRIALS=8(기본, 사례 2 의 c 고르기마다 시도 수) · CLUSTER_SERVICE_TRIALS=6(기본, 사례 3 의 c 고르기마다 시도 수 — 서비스의 분당 한도 50 안이라 8 까지. 10 이면 relay_rate_limited)
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { ethers } from 'ethers';
import { providers } from './test_app_chain_nodes.mjs';
import { waitReceipt, waitMined, waitDeployed } from '../lib/mode3_receipt.js';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const SCRIPT = path.join(ROOT, 'scripts', 'app_chain_nodes.sh');
const NAME = 'zkid-appchain-test', CHAIN_ID = 31339, PORTS = [18547, 18557, 18567];
const URLS = PORTS.map((p) => `http://127.0.0.1:${p}`);
const ENV = { ...process.env, APPCHAIN_NAME: NAME, APPCHAIN_ID: String(CHAIN_ID), APPCHAIN_PORTS: PORTS.join(','), APPCHAIN_BIND: '127.0.0.1' };
const TRIALS = Number(process.env.CLUSTER_TRIALS) || 8;
const SERVICE_TRIALS = Number(process.env.CLUSTER_SERVICE_TRIALS) || 6;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const j = (o) => JSON.stringify(o, (k, v) => (typeof v === 'bigint' ? v.toString() : v));
/** 두 영수증 가운데 먼저 채굴된 쪽 — 'a' | 'b'(블록, 같은 블록이면 블록 안 순번). */
const firstOf = (ra, rb) => (ra.blockNumber < rb.blockNumber || (ra.blockNumber === rb.blockNumber && ra.index < rb.index) ? 'a' : 'b');

// ---- 1) 영수증 도우미 ----
async function caseReceiptHelper(P) {
  const a13 = (await P[1].send('eth_accounts', []))[0], sink = ethers.Wallet.createRandom().address;
  const out = [];
  for (let i = 0; i < 5; i++) {
    const h = await P[1].send('eth_sendTransaction', [{ from: a13, to: sink, value: '0x1' }]);   // 일반 노드(n2)로 낸다
    const t0 = Date.now();
    const rc = await waitReceipt(P[0], h, { timeoutMs: 15_000, pollMs: 50 });   // n1 에서 기다린다
    assert.ok(rc, `n2 로 낸 거래의 영수증이 n1 에 15초 안에 오지 않았다: ${h}`); assert.equal(rc.status, 1);
    assert.equal(await P[0].getBlockNumber(), rc.blockNumber, '영수증을 받는 데 다음 블록이 필요했다(그 사이 블록이 늘었다)');
    out.push(Date.now() - t0);
    await sleep(300);
  }
  // tx.wait 모양(waitMined)·배포(waitDeployed)도 n1 에서 다음 블록 없이 끝난다
  const s1 = await P[0].getSigner(1);
  const rc = await waitMined(P[0], (await s1.sendTransaction({ to: sink, value: 1n })).hash, { timeoutMs: 15_000, pollMs: 50 });
  assert.equal(rc.status, 1); assert.equal(await P[0].getBlockNumber(), rc.blockNumber);
  const runtime = '600160005260206000f3', init = '0x60' + (runtime.length / 2).toString(16).padStart(2, '0') + '80600b6000396000f3' + runtime;
  const c = await new ethers.ContractFactory([], init, await P[0].getSigner(2)).deploy();
  await waitDeployed(c, { timeoutMs: 15_000, pollMs: 50 });
  assert.notEqual(await P[0].getCode(await c.getAddress()), '0x');
  return `n2 로 낸 5건의 영수증을 n1 에서 ${out.join('·')}ms(블록 그대로) · waitMined·waitDeployed 도 다음 블록 없이`;
}

// ---- 2) 계정 컨트랙트 위의 경합 ----
async function caseAccountRace(P) {
  // 계정이 받는 증명은 거래용 pi_tx 다(2026-12-25)
  const WASM = path.join(ROOT, 'build/mode3/pi_tx_js/pi_tx.wasm'), ZKEY = path.join(ROOT, 'build/mode3/pi_tx_final.zkey');
  if (!fs.existsSync(WASM) || !fs.existsSync(ZKEY)) return { skip: 'build/mode3 의 pi_tx 산출물이 없다' };
  const on = await import('../lib/mode3_onchain.js');
  const { buildValidInput, txInputOf } = await import('./helpers/mode3_fixture.mjs');
  const { rootToBytes32 } = await import('../lib/mode3_log.js');
  const snarkjs = await import('snarkjs');
  const deployer = await P[0].getSigner(15);
  const deploy = async (name, args) => { const a = on.readArtifact(name); const c = await new ethers.ContractFactory(a.abi, a.bytecode, deployer).deploy(...args); await waitDeployed(c, { timeoutMs: 30_000 }); return c; };
  const maxHeight = BigInt(await P[0].getBlockNumber()) + 350n;
  const fx0 = await buildValidInput({ pk_i: 1n, chainid: BigInt(CHAIN_ID), maxHeight });
  const log = await deploy('Mode3Log', [await deployer.getAddress(), rootToBytes32(BigInt(fx0.input.regRoot))]);
  const verifier = await deploy('PiTxVerifier', []);
  const factory = await deploy('Mode3WalletFactory', [await verifier.getAddress(), fx0.arid, fx0.ciaPub.x, fx0.ciaPub.y, fx0.pk_trace.x, fx0.pk_trace.y, await log.getAddress(), on.MAX_ROOT_AGE_DEFAULT, on.MAX_LIFETIME_DEFAULT, on.ROOT_WINDOW_DEFAULT, ethers.ZeroAddress]);   // 마지막 = 추적 기록 등록부(2026-12-25) — 이 사례는 등록부 없이(열린 팩토리) 계정을 직접 배포한다
  const ppid = BigInt(fx0.input.PPID), walletAddr = await factory.computeAddress(ppid);
  await waitMined(P[0], (await deployer.sendTransaction({ to: walletAddr, value: ethers.parseEther('1') })).hash, { timeoutMs: 30_000 });
  await waitMined(P[0], (await factory.deploy(ppid)).hash, { timeoutMs: 30_000 });
  const wallet = on.walletAt(walletAddr, P[0]);
  const [a13, a14] = [(await P[1].send('eth_accounts', []))[0], (await P[2].send('eth_accounts', []))[0]];
  const nameOf = async (h) => { const tr = await P[0].send('debug_traceTransaction', [h, { tracer: 'callTracer' }]); try { return on.walletInterface.parseError(tr.output)?.name ?? 'unknown'; } catch { return 'unknown'; } };
  const GAS_TX = ethers.toQuantity(900_000), GAS_END = ethers.toQuantity(200_000);   // 가스는 정해 보낸다 — 거절될 거래도 체인에 남게(중계와 같다), 일반 노드의 늦은 상태로 추정하지 않게
  const counts = { next: { tx: 0, end: 0, passed: 0, bounded: 0 }, now: { tx: 0, end: 0, passed: 0, bounded: 0 } };
  const t0 = Date.now();
  for (const mode of ['next', 'now']) {
    for (let i = 0; i < TRIALS; i++) {
      const session = ethers.Wallet.createRandom(), pk_i = BigInt(session.address);   // 세션 키는 시도마다 새로
      const fx = await buildValidInput({ pk_i, chainid: BigInt(CHAIN_ID), maxHeight });
      const { proof, publicSignals } = await snarkjs.groth16.fullProve(txInputOf(fx), WASM, ZKEY);
      const { a, b, c: pc, pub } = await on.proofToCalldata(proof, publicSignals);
      const n = await wallet.nonce();
      const c = mode === 'next' ? n + 1n : n;
      const execOf = (nonce) => { const payload = { to: ethers.Wallet.createRandom().address, value: 1n, data: '0x', nonce }; const sig = on.signPayload(session, { chainId: BigInt(CHAIN_ID), wallet: walletAddr, ...payload, ...on.statementDigestFields(publicSignals) }); return on.walletInterface.encodeFunctionData('execute', [payload, sig, a, b, pc, pub]); };
      const endSig = on.signSessionEnd(session, { chainId: BigInt(CHAIN_ID), wallet: walletAddr, pk_i, c });
      const endData = on.walletInterface.encodeFunctionData('endSession', [pk_i, c, endSig]);
      const [hTx, hEnd] = await Promise.all([   // 동시에 — 거래는 n2(13번), 끝내기는 n3(14번)
        P[1].send('eth_sendTransaction', [{ from: a13, to: walletAddr, data: execOf(n), gas: GAS_TX }]),
        P[2].send('eth_sendTransaction', [{ from: a14, to: walletAddr, data: endData, gas: GAS_END }]),
      ]);
      const [rTx, rEnd] = await Promise.all([waitReceipt(P[0], hTx, { timeoutMs: 30_000, pollMs: 50 }), waitReceipt(P[0], hEnd, { timeoutMs: 30_000, pollMs: 50 })]);
      assert.ok(rTx && rEnd, `시도 ${mode}#${i}: 영수증이 30초 안에 오지 않았다`);
      assert.equal(rEnd.status, 1, `시도 ${mode}#${i}: 끝내기가 거절됐다 — ${await nameOf(hEnd)}`);
      assert.equal(await wallet.sessionBound(pk_i), c + 1n);
      const first = firstOf(rTx, rEnd) === 'a' ? 'tx' : 'end';
      counts[mode][first]++;
      if (mode === 'next') {
        assert.equal(rTx.status, 1, `c = n + 1 인데 거래가 거절됐다(먼저: ${first}) — ${await nameOf(hTx)}`);
        counts.next.passed++;
        // 그 뒤 거래(nonce n + 1)는 SessionBounded — 가스를 정해 내 체인에서 거절된다
        const h2 = await P[0].send('eth_sendTransaction', [{ from: (await P[0].send('eth_accounts', []))[3], to: walletAddr, data: execOf(n + 1n), gas: GAS_TX }]);
        const r2 = await waitReceipt(P[0], h2, { timeoutMs: 30_000, pollMs: 50 });
        assert.equal(r2.status, 0, 'c = n + 1 로 끝낸 뒤의 거래가 통과했다'); assert.equal(await nameOf(h2), 'SessionBounded');
      } else if (first === 'end') {
        assert.equal(rTx.status, 0, 'c = n 이고 끝내기가 먼저인데 거래가 통과했다'); assert.equal(await nameOf(hTx), 'SessionBounded'); counts.now.bounded++;
      } else {
        assert.equal(rTx.status, 1, `c = n 이고 거래가 먼저인데 거절됐다 — ${await nameOf(hTx)}`); counts.now.passed++;
      }
      await sleep(100 + Math.floor(Math.random() * 150));
    }
  }
  const s = (m) => `${TRIALS}번 — 거래 먼저 ${counts[m].tx} · 끝내기 먼저 ${counts[m].end}`;
  console.log(`      경합(계정 컨트랙트, n2·n3 동시): c = n + 1: ${s('next')}, 거래 통과 ${counts.next.passed}/${TRIALS}, 그 뒤 거래 SessionBounded ${TRIALS}/${TRIALS} · c = n: ${s('now')}, 거래 통과 ${counts.now.passed} · SessionBounded ${counts.now.bounded} (${((Date.now() - t0) / 1000).toFixed(0)}초)`);
  return { counts, summary: `c = n + 1 은 ${TRIALS}번 모두 통과(그 뒤 SessionBounded), c = n 은 끝내기 먼저인 ${counts.now.end}번만 SessionBounded` };
}

// ---- 3) 서비스까지(격리 스택) ----
async function caseService() {
  const WASM = path.join(ROOT, 'build/mode3/pi_cred_js/pi_cred.wasm');
  if (!fs.existsSync(WASM) || !fs.existsSync(path.join(ROOT, 'build/mode3/pi_tx_final.zkey'))) return { skip: 'build/mode3 의 pi_cred(로그인)·pi_tx(거래) 산출물이 없다' };
  // 격리 스택의 도우미·자식은 CIA_RPC_URL 을 체인 주소로 읽는다 — 가져오기 전에 n1 으로
  process.env.CIA_RPC_URL = URLS[0];
  const { startIsolatedMode3Stack } = await import('./helpers/isolated_mode3_stack.mjs');
  const { getProvider } = await import('./helpers/mode3_chain.mjs');
  const { userOf, loginAtService, executeCalldata } = await import('./helpers/mode3_flow.mjs');
  const on = await import('../lib/mode3_onchain.js');
  const stack = await startIsolatedMode3Stack({ userMode: 'web', rpEnv: { MODE3_WALLET_KIND: 'zkwrapper', MODE3_RELAY_RATE: '50', MODE3_RACE_RPC_A: URLS[1], MODE3_RACE_RPC_B: URLS[2] } });
  const provider = getProvider(URLS[0]);
  try {
    const { cia, rp, wallet } = stack;
    assert.match(rp.log(), /경합 시연의 두 길: 거래 → http:\/\/127\.0\.0\.1:18557\(n2\) · 끝내기 → http:\/\/127\.0\.0\.1:18567\(n3\)/, '서비스가 두 길을 알리지 않았다');
    const info = (await rp.get('/api/mode3/rp_info')).body;
    const factory = on.factoryAt(info.factoryAddress, provider);
    const u = userOf(await cia.registerUser('12345', 'password123'), '12345');
    const L = await loginAtService(stack, u, { provider });
    assert.equal(L.r.body.ok, true, j(L.r.body));
    const PPID = L.r.body.PPID, account = await factory.computeAddress(BigInt(PPID));
    const relay = (body) => rp.post('/api/mode3/relay', body, { Origin: wallet.origin });
    const end = (body) => rp.post('/api/mode3/session/end', body, { Origin: wallet.origin });
    const tx = (nonce = null) => executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: L.tx.proof, publicSignals: L.tx.publicSignals, session: L.session, ...(nonce === null ? {} : { nonce }) });
    // 계정을 먼저 배포해 둔다(평소 길) — 배포 전 계정에 두 요청이 동시에 오면 둘 다 배포를 내 하나가 되돌려진다(노드 수와 무관한 지금의 동작)
    const x0 = await tx(); const r0 = await relay({ to: x0.walletAddr, data: x0.calldata });
    assert.equal(r0.status, 200, j(r0.body)); assert.equal((await waitReceipt(provider, r0.body.txHash, { timeoutMs: 30_000 }))?.status, 1);
    // 받는 주소가 이 서비스의 계정이 아닌 컨트랙트(팩토리)면 거래 없이 relay_bad_target(hardhat 과 같게) — geth 는 데이터 없는 되돌림을 data 없는 오류("execution reverted")로 낸다(hardhat 은 0x).
    // 호환 확인에서 test_mode3_rp_relay 의 같은 사례가 503 chain_unavailable 로 끝났다(t3b2_compat_test_mode3_rp_relay.log)
    const rb = await relay({ to: info.factoryAddress, data: x0.calldata });
    assert.equal(rb.status, 400, j(rb.body)); assert.equal(rb.body.reason, 'relay_bad_target', j(rb.body));
    const laneP = providers([URLS[1], URLS[2]]);
    const [a13, a14] = await Promise.all(laneP.map(async (p) => ethers.getAddress((await p.send('eth_accounts', []))[0])));
    for (const p of laneP) p.destroy();
    const counts = { next: { tx: 0, end: 0, passed: 0, bounded: 0, handedTx: 0, swapped: 0 }, now: { tx: 0, end: 0, passed: 0, bounded: 0, handedTx: 0, swapped: 0 } };
    let S = L;   // 첫 시도는 위의 로그인(계정을 배포한 세션)을 쓴다 — 그 뒤는 시도마다 새로 로그인한다(한 판이 그 세션을 끝낸다)
    for (const mode of ['next', 'now']) {
      for (let i = 0; i < SERVICE_TRIALS; i++) {
        const tag = `시도 ${mode === 'next' ? 'c = n + 1' : 'c = n'}#${i}`;
        if (!(mode === 'next' && i === 0)) { S = await loginAtService(stack, u, { provider }); assert.equal(S.r.body.ok, true, `${tag}: 로그인 ${j(S.r.body)}`); assert.equal(S.r.body.PPID, PPID); }
        const txOf = (nonce) => executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: S.tx.proof, publicSignals: S.tx.publicSignals, session: S.session, nonce });
        const n = await on.walletAt(account, provider).nonce(), c = mode === 'next' ? n + 1n : n;
        const x = await txOf(n);
        const endBody = { PPID: String(PPID), pk_i: S.session.pk_i.toString(), c: c.toString(), sig: on.signSessionEnd(S.session.wallet, { chainId: BigInt(CHAIN_ID), wallet: account, pk_i: S.session.pk_i, c }), race: true };
        const [rt, re] = await Promise.all([relay({ to: x.walletAddr, data: x.calldata, race: true }), end(endBody)]);
        // 중계는 거래를 낸다(200) — 가스 추정이 끝내기와 겹쳐도 relay_gas 로 끝나지 않는다(G1)
        assert.equal(rt.status, 200, `${tag}: 중계가 거래를 내지 않았다 — ${rt.status} ${j(rt.body)}`); assert.notEqual(rt.body.reason, 'relay_gas', `${tag}: ${j(rt.body)}`);
        assert.equal(re.status, 200, `${tag}: ${j(re.body)}`); assert.equal(re.body.ok, true, `${tag}: ${j(re.body)}`); assert.equal(re.body.atNonce, c.toString());
        assert.equal(rt.body.lane, 'n2', j(rt.body)); assert.equal(re.body.lane, 'n3', j(re.body));
        // 2026-12-24 사용자 결정 D2: 서비스가 두 거래를 같은 순간에 낸다(만나는 자리) — 두 답 모두 met: true
        assert.equal(rt.body.met, true, `${tag}: ${j(rt.body)}`); assert.equal(re.body.met, true, `${tag}: ${j(re.body)}`);
        // 2026-12-25 사용자 지시: 먼저 건넬 쪽은 서비스의 동전(meetFirst — 두 답이 같은 값). 노드 셋에서는 건넨 순서와 실린 순서가 다를 수 있다(세어 둔다)
        assert.ok(rt.body.meetFirst === 'tx' || rt.body.meetFirst === 'end', `${tag}: ${j(rt.body)}`); assert.equal(re.body.meetFirst, rt.body.meetFirst, `${tag}: ${j(re.body)}`);
        const [rcT, rcE] = [await provider.getTransactionReceipt(rt.body.txHash), await provider.getTransactionReceipt(re.body.txHash)];
        assert.equal(rcE.status, 1, `${tag}: 끝내기가 거절됐다`);
        assert.equal(rt.body.blockNumber, rcT.blockNumber); assert.equal(rt.body.txIndex, rcT.index); assert.equal(re.body.blockNumber, rcE.blockNumber); assert.equal(re.body.txIndex, rcE.index);
        assert.equal(ethers.getAddress((await provider.getTransaction(rt.body.txHash)).from), a13, '거래를 낸 계정이 n2 의 계정이 아니다');
        assert.equal(ethers.getAddress((await provider.getTransaction(re.body.txHash)).from), a14, '끝내기를 낸 계정이 n3 의 계정이 아니다');
        const first = firstOf(rcT, rcE) === 'a' ? 'tx' : 'end';
        counts[mode][first]++; if (rt.body.meetFirst === 'tx') counts[mode].handedTx++; if (rt.body.meetFirst !== first) counts[mode].swapped++;
        if (mode === 'next') {
          assert.equal(rcT.status, 1, `${tag}: c = n + 1 인데 거래가 거절됐다(먼저: ${first}) — ${j(rt.body)}`); assert.equal(rt.body.rejected, undefined, j(rt.body)); counts.next.passed++;
          // 그 뒤 거래(nonce n + 1, race 없음 — 평소 길)는 체인에서 SessionBounded
          const y = await txOf(n + 1n); const ry = await relay({ to: y.walletAddr, data: y.calldata });
          assert.equal(ry.status, 200, j(ry.body)); assert.equal(ry.body.rejected, 'SessionBounded', j(ry.body)); assert.equal('lane' in ry.body, false);
        } else if (first === 'end') {
          assert.equal(rcT.status, 0, `${tag}: 끝내기가 먼저인데 거래가 통과했다`); assert.equal(rt.body.rejected, 'SessionBounded', `${tag}: ${j(rt.body)}`); counts.now.bounded++;
        } else {
          assert.equal(rcT.status, 1, `${tag}: 거래가 먼저인데 거절됐다 — ${j(rt.body)}`); assert.equal(rt.body.rejected, undefined, j(rt.body)); counts.now.passed++;
        }
      }
    }
    const s = (m) => `${SERVICE_TRIALS}번 — 거래 먼저 ${counts[m].tx} · 끝내기 먼저 ${counts[m].end}(먼저 건넨 쪽: 거래 ${counts[m].handedTx} · 끝내기 ${SERVICE_TRIALS - counts[m].handedTx}, 건넨 순서와 다르게 실린 판 ${counts[m].swapped})`;
    console.log(`      서비스를 거친 경합(중계 n2 · 끝내기 n3 — 같은 순간에 냄, 먼저 건넬 쪽은 동전, met 모두 true): c = n + 1: ${s('next')}, 거래 통과 ${counts.next.passed}/${SERVICE_TRIALS}, 그 뒤 거래 SessionBounded ${SERVICE_TRIALS}/${SERVICE_TRIALS} · c = n: ${s('now')}, 거래 통과 ${counts.now.passed} · SessionBounded ${counts.now.bounded} · relay_gas 0`);
    return `로그인 → 거래·끝내기 race 동시(시도마다 새 세션): lane n2·n3(13번·14번), 중계 200 ${SERVICE_TRIALS * 2}/${SERVICE_TRIALS * 2}, c = n + 1 거래 통과 ${counts.next.passed}/${SERVICE_TRIALS}(그 뒤 거래 SessionBounded), c = n 은 끝내기 먼저 ${counts.now.end}번만 SessionBounded`;
  } finally {
    await stack.stop();
    provider.destroy();
  }
}

// ---- 띄우고 내리기(tests/test_app_chain_nodes.mjs 와 같다) ----
function down() { return spawnSync('bash', [SCRIPT, 'down'], { env: ENV, encoding: 'utf8', timeout: 60_000 }).status === 0; }

async function main() {
  const t0 = Date.now();
  const has = spawnSync('docker', ['image', 'inspect', 'ethereum/client-go:stable'], { stdio: 'ignore' });
  if (has.error || has.status !== 0) { console.error('BLOCKED: 도커 또는 이미지 ethereum/client-go:stable 가 없다'); process.exit(1); }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'app-chain-cluster-'));
  const onSignal = (sig) => { down(); fs.rmSync(dir, { recursive: true, force: true }); process.kill(process.pid, sig); };
  process.once('SIGINT', onSignal); process.once('SIGTERM', onSignal);
  let failed = 0;
  try {
    const up = spawnSync('bash', [SCRIPT, 'up'], { env: { ...ENV, APPCHAIN_DIR: dir }, encoding: 'utf8', timeout: 180_000 });
    process.stdout.write(up.stdout); process.stderr.write(up.stderr);
    if (up.status !== 0) { console.error(`${up.status === 2 ? 'BLOCKED' : 'FAIL'}: up 이 ${up.status} 로 끝났다`); failed++; return; }
    const P = providers(URLS);
    const cases = [['영수증 도우미 — n2 로 낸 거래를 n1 에서', caseReceiptHelper], ['계정 컨트랙트 위의 경합(n2 execute · n3 endSession 동시)', caseAccountRace], ['서비스의 두 길(격리 스택 — 로그인 → race 거래·끝내기)', caseService]];
    for (const [name, fn] of cases) {
      const s = Date.now();
      try {
        const out = await fn(P);
        if (out?.skip) console.log(`SKIP ${name} — ${out.skip}`);
        else console.log(`PASS ${name} — ${typeof out === 'string' ? out : out.summary} (${Date.now() - s}ms)`);
      } catch (e) { failed++; console.log(`FAIL ${name} — ${e.stack ?? e.message}`); }
    }
    for (const p of P) p.destroy();
  } finally {
    const ok = down();
    fs.rmSync(dir, { recursive: true, force: true });
    const left = execFileSync('docker', ['ps', '-aq', '--filter', `name=^${NAME}-`], { encoding: 'utf8' }).trim();
    if (!ok || left) { failed++; console.log('FAIL down — 시험 컨테이너가 남았다'); }
    console.log(`${failed ? 'FAILED' : 'ALL PASS'} (${((Date.now() - t0) / 1000).toFixed(1)}초)`);
  }
  process.exit(failed ? 1 : 0);   // snarkjs 의 작업 스레드가 남아 프로세스가 끝나지 않는다
}
await main();
