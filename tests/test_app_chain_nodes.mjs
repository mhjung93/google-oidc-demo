// 응용 체인 노드 셋(scripts/app_chain_nodes.sh — 스펙 2026-12-23 attacks-counter-multinode §4) 시험. 도커와 이미지 ethereum/client-go:stable(geth 1.10.21)이 필요하다.
// 시험용 이름·포트(zkid-appchain-test, 127.0.0.1:18547·18557·18567, chainId 31339)로 up → 사례들 → down(실패해도 내린다). :8545·운영 이름·운영 포트를 쓰지 않는다.
//   node tests/test_app_chain_nodes.mjs
// scripts/run_tests.sh 의 cluster 그룹(2026-12-23 작업 3b-2 — tests/test_app_chain_cluster.mjs 와 같은 이름·포트라 차례로 돈다).
import fs from 'node:fs';
import os from 'node:os';
import http from 'node:http';
import path from 'node:path';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createRequire } from 'node:module';
import { ethers } from 'ethers';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const SCRIPT = path.join(ROOT, 'scripts', 'app_chain_nodes.sh');
const NAME = 'zkid-appchain-test', CHAIN_ID = 31339, PORTS = [18547, 18557, 18567];
const ENV = { ...process.env, APPCHAIN_NAME: NAME, APPCHAIN_ID: String(CHAIN_ID), APPCHAIN_PORTS: PORTS.join(','), APPCHAIN_BIND: '127.0.0.1' };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const HH = createRequire(import.meta.url)('hardhat/internal/core/config/default-config.js');

export const providers = (urls) => urls.map((u) => new ethers.JsonRpcProvider(u, CHAIN_ID, { staticNetwork: true, cacheTimeout: -1 }));

/** 영수증을 짧은 간격으로 직접 묻는다 — ethers 의 tx.wait() 는 첫 확인에서 영수증이 없으면 다음 블록을 기다리는데, 블록 주기 0 체인은 다음 거래가 없으면 블록이 없다. */
export async function waitReceipt(provider, hash, { timeoutMs = 30_000, pollMs = 50 } = {}) {
  const end = Date.now() + timeoutMs;
  for (;;) {
    const r = await provider.getTransactionReceipt(hash);
    if (r) return r;
    if (Date.now() > end) throw new Error(`영수증이 ${timeoutMs}ms 안에 오지 않았다: ${hash}`);
    await sleep(pollMs);
  }
}

/** 되돌림 값을 오류에서 꺼낸다(ethers 가 감싼 모양이 호출마다 다르다). */
const revertData = (e) => e?.data ?? e?.info?.error?.data ?? e?.error?.data ?? null;

// ---- 사례 ----
async function caseUpChecks(P) {
  const hh = HH.defaultHardhatNetworkHdAccountsConfigParams;
  const root = ethers.HDNodeWallet.fromPhrase(hh.mnemonic, undefined, hh.path);
  const want = Array.from({ length: 20 }, (_, i) => root.deriveChild(i).address);
  for (const p of P) assert.equal(Number((await p.getNetwork()).chainId), CHAIN_ID);
  assert.deepEqual(await Promise.all(P.map((p) => p.send('net_peerCount', []).then(Number))), [2, 2, 2]);
  const a1 = (await P[0].send('eth_accounts', [])).map((a) => ethers.getAddress(a));
  assert.deepEqual(a1.slice(0, 20), want, 'n1 의 앞 스물 = hardhat 번호 순서');
  assert.equal(a1.length, 21, 'n1 = 스물 + 서명자');
  // 서명자는 IPC 로 본다(clique 는 HTTP 로 내지 않는다)
  const signers = JSON.parse(execFileSync('docker', ['exec', `${NAME}-n1`, 'geth', 'attach', '--datadir', '/data', '--exec', 'clique.getSigners()', '/data/geth.ipc'], { encoding: 'utf8', timeout: 20_000 }));
  assert.deepEqual(signers.map((a) => ethers.getAddress(a)), [a1[20]], '서명자는 21번째 계정 하나');
  assert.equal(ethers.getAddress((await P[1].send('eth_accounts', []))[0]), want[13]);
  assert.equal(ethers.getAddress((await P[2].send('eth_accounts', []))[0]), want[14]);
  for (const i of [0, 13, 14, 19]) assert.equal(await P[0].getBalance(want[i]), BigInt(HH.DEFAULT_HARDHAT_NETWORK_BALANCE));
  return 'chainId·peer 2·2·2·n1 계정 21(앞 20 번호 순서)·n2=13·n3=14·서명자 1·잔액 10000 ETH';
}

/** 노출 범위: HTTP 로 관리 이름공간이 없고(n1 의 debug 는 있다), Host 는 vhosts(localhost·host.docker.internal)와 IP 만, 브라우저 오리진은 없다. */
async function caseExposure(P) {
  // node:http 로 — Host 머리를 마음대로 바꿔 보낸다
  const call = (port, method, headers = {}) => new Promise((resolve, reject) => {
    const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: [] });
    const req = http.request({ host: '127.0.0.1', port, method: 'POST', timeout: 5000, headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body), ...headers } }, (res) => {
      let t = ''; res.on('data', (d) => { t += d; });
      res.on('end', () => { let j = null; try { j = JSON.parse(t); } catch { /* */ } resolve({ status: res.statusCode, j, acao: res.headers['access-control-allow-origin'] ?? null }); });
    });
    req.on('error', reject); req.on('timeout', () => req.destroy(new Error('timeout')));
    req.end(body);
  });
  for (const port of PORTS) for (const m of ['admin_nodeInfo', 'clique_getSigners', 'miner_stop', 'personal_listAccounts']) {
    const r = await call(port, m);
    assert.match(String(r.j?.error?.message), /does not exist|not available/, `:${port} ${m}`);
  }
  const dbg = await call(PORTS[0], 'debug_traceTransaction');
  assert.doesNotMatch(String(dbg.j?.error?.message), /does not exist|not available/, 'n1 은 debug 를 낸다');
  for (const port of PORTS.slice(1)) assert.match(String((await call(port, 'debug_traceTransaction')).j?.error?.message), /does not exist|not available/);
  const host = {};
  for (const h of ['localhost', 'host.docker.internal', '127.0.0.1', '10.1.2.3', 'evil.example']) host[h] = (await call(PORTS[0], 'eth_chainId', { Host: h })).status;
  assert.equal(host.localhost, 200); assert.equal(host['host.docker.internal'], 200); assert.equal(host['127.0.0.1'], 200); assert.equal(host['10.1.2.3'], 200);
  assert.equal(host['evil.example'], 403);
  const cors = await call(PORTS[0], 'eth_chainId', { Origin: 'https://evil.example' });
  assert.equal(cors.acao, null, 'CORS 오리진을 주지 않으면 허용 헤더가 없다');
  return `관리 API 없음(n1 debug 만) · Host ${Object.entries(host).map(([k, v]) => `${k}=${v}`).join(' ')} · 낯선 Origin 에 허용 헤더 없음`;
}

async function caseSignerTx(P) {
  const s = await P[0].getSigner(1);   // 지금 제품 코드의 방식(provider.getSigner(번호) → eth_sendTransaction)
  const t0 = Date.now();
  const tx = await s.sendTransaction({ to: ethers.Wallet.createRandom().address, value: 1n });
  const r = await waitReceipt(P[0], tx.hash);
  assert.equal(r.status, 1);
  return `getSigner(1) 거래 → 영수증 ${Date.now() - t0}ms (블록 ${r.blockNumber})`;
}

async function casePeriodZero(P) {
  const h0 = await P[0].getBlockNumber();
  await sleep(3000);
  const h1 = await P[0].getBlockNumber();
  assert.equal(h1, h0, '거래 없이 블록이 늘었다');
  return `3초 동안 블록 ${h0} 그대로`;
}

async function caseRace(P, trials = 20) {
  const [a, b] = [(await P[1].send('eth_accounts', []))[0], (await P[2].send('eth_accounts', []))[0]];
  const sink = (await P[0].send('eth_accounts', []))[19];
  let aFirst = 0, bFirst = 0, same = 0;
  for (let i = 0; i < trials; i++) {
    const [ha, hb] = await Promise.all([
      P[1].send('eth_sendTransaction', [{ from: a, to: sink, value: '0x1' }]),
      P[2].send('eth_sendTransaction', [{ from: b, to: sink, value: '0x1' }]),
    ]);
    const [ra, rb] = await Promise.all([waitReceipt(P[0], ha), waitReceipt(P[0], hb)]);   // 두 영수증 모두 n1 에서 읽는다
    assert.equal(ra.status, 1); assert.equal(rb.status, 1);
    if (ra.blockNumber === rb.blockNumber) same++;
    if (ra.blockNumber < rb.blockNumber || (ra.blockNumber === rb.blockNumber && ra.index < rb.index)) aFirst++; else bFirst++;
    await sleep(100 + Math.floor(Math.random() * 150));
  }
  return `n2(13번)·n3(14번) 동시 ${trials}번: 둘 다 채굴 · A(n2) 먼저 ${aFirst} · B(n3) 먼저 ${bFirst} · 같은 블록 ${same}`;
}

/** 4바이트(0xdeadbeef)를 내고 되돌리는 작은 컨트랙트 — 되돌림 값이 어디서 읽히는지 본다. 돌려주는 값은 익스플로러 확인에도 쓴다. */
export async function deployReverter(P) {
  const runtime = '63deadbeef6000526004601cfd';   // PUSH4 deadbeef · MSTORE · REVERT(28, 4)
  const init = '0x60' + (runtime.length / 2).toString(16).padStart(2, '0') + '80600b6000396000f3' + runtime;
  const s = await P[0].getSigner(2);
  const tx = await s.sendTransaction({ data: init });
  const r = await waitReceipt(P[0], tx.hash);
  return r.contractAddress;
}

async function caseRevertData(P) {
  const C = await deployReverter(P);
  const from = (await P[0].send('eth_accounts', []))[2];
  let callData = null, estData = null;
  try { await P[0].call({ to: C, data: '0x' }); } catch (e) { callData = revertData(e); }
  try { await P[0].estimateGas({ to: C, data: '0x', from }); } catch (e) { estData = revertData(e); }
  assert.equal(callData, '0xdeadbeef', 'eth_call 의 되돌림 값');
  assert.equal(estData, '0xdeadbeef', 'eth_estimateGas 의 되돌림 값');
  // 가스를 정해 보내면(추정 없이) 체인에서 되돌린 거래가 남는다
  const h = await P[0].send('eth_sendTransaction', [{ from, to: C, data: '0x', gas: ethers.toQuantity(100000) }]);
  const r = await waitReceipt(P[0], h);
  assert.equal(r.status, 0);
  const tr = await P[0].send('debug_traceTransaction', [h, { tracer: 'callTracer' }]);
  assert.equal(tr.output, '0xdeadbeef');
  assert.match(String(tr.error), /revert/);
  return `eth_call·estimateGas·callTracer 모두 0xdeadbeef (거래 status 0, error "${tr.error}")`;
}

/** 계정 컨트랙트(Mode3Wallet)를 올려 execute 성공 한 건 + 체인에서 거절되는 한 건(같은 서명 재생 → NonceMismatch). 재료가 없으면 { skip }.
 *  있는 도우미를 고치지 않고 가져다 쓴다: tests/helpers/mode3_fixture.mjs(buildValidInput), lib/mode3_onchain.js, build/mode3 의 pi_tx(계정이 받는 거래 증명 — 2026-12-25). */
export async function accountContractCase(P) {
  const WASM = path.join(ROOT, 'build/mode3/pi_tx_js/pi_tx.wasm'), ZKEY = path.join(ROOT, 'build/mode3/pi_tx_final.zkey');
  if (!fs.existsSync(WASM) || !fs.existsSync(ZKEY)) return { skip: 'build/mode3 의 pi_tx 산출물이 없다' };
  const on = await import('../lib/mode3_onchain.js');
  const { buildValidInput, txInputOf } = await import('./helpers/mode3_fixture.mjs');
  const snarkjs = await import('snarkjs');
  const fArt = on.readArtifact('Mode3WalletFactory');
  const nArgs = fArt.abi.find((x) => x.type === 'constructor')?.inputs.length;
  if (nArgs !== 11) return { skip: `Mode3WalletFactory 생성자 인자가 ${nArgs} 개다(이 사례는 11 개를 안다 — 마지막이 추적 기록 등록부, 2026-12-25)` };

  const deployer = await P[0].getSigner(15), relayer = await P[0].getSigner(0);
  const deploy = async (name, args) => {
    const a = on.readArtifact(name);
    const c = await new ethers.ContractFactory(a.abi, a.bytecode, deployer).deploy(...args);
    await waitReceipt(P[0], c.deploymentTransaction().hash);   // waitForDeployment 대신(주기 0 체인)
    return c;
  };
  const session = ethers.Wallet.createRandom();
  const maxHeight = BigInt(await P[0].getBlockNumber()) + 300n;
  const fx = await buildValidInput({ pk_i: BigInt(session.address), chainid: BigInt(CHAIN_ID), maxHeight });
  const { proof, publicSignals } = await snarkjs.groth16.fullProve(txInputOf(fx), WASM, ZKEY);   // 거래 증명 pi_tx(2026-12-25)
  const { a, b, c, pub } = await on.proofToCalldata(proof, publicSignals);

  const { rootToBytes32 } = await import('../lib/mode3_log.js');
  const log = await deploy('Mode3Log', [await relayer.getAddress(), rootToBytes32(BigInt(fx.input.regRoot))]);
  const verifier = await deploy('PiTxVerifier', []);
  const factory = await deploy('Mode3WalletFactory', [await verifier.getAddress(), fx.arid, fx.ciaPub.x, fx.ciaPub.y, fx.pk_trace.x, fx.pk_trace.y, await log.getAddress(), on.MAX_ROOT_AGE_DEFAULT, on.MAX_LIFETIME_DEFAULT, on.ROOT_WINDOW_DEFAULT, ethers.ZeroAddress]);   // 등록부 없이(열린 팩토리) — 계정을 직접 배포한다
  const ppid = BigInt(fx.input.PPID);
  const walletAddr = await factory.computeAddress(ppid);
  await waitReceipt(P[0], (await deployer.sendTransaction({ to: walletAddr, value: ethers.parseEther('1') })).hash);
  await waitReceipt(P[0], (await factory.deploy(ppid)).hash);
  const wArt = on.readArtifact('Mode3Wallet');
  const wallet = new ethers.Contract(walletAddr, wArt.abi, relayer);

  const recipient = ethers.Wallet.createRandom().address;
  const payload = { to: recipient, value: ethers.parseEther('0.1'), data: '0x', nonce: await wallet.nonce() };
  const sig = on.signPayload(session, { chainId: BigInt(CHAIN_ID), wallet: walletAddr, ...payload, ...on.statementDigestFields(publicSignals) });
  const okTx = await wallet.execute(payload, sig, a, b, c, pub);
  const okR = await waitReceipt(P[0], okTx.hash);
  assert.equal(okR.status, 1);
  const parsed = on.parseExecuteReceipt(okR, walletAddr);
  assert.equal(parsed.executed?.success, true, 'Executed(success) 이벤트');
  assert.equal(await P[0].getBalance(recipient), ethers.parseEther('0.1'));

  // 같은 서명을 다시 낸다 — 가스를 정해(추정 없이) 보내 체인에서 거절된 거래로 남긴다
  const badTx = await wallet.execute(payload, sig, a, b, c, pub, { gasLimit: 3_000_000n });
  const badR = await waitReceipt(P[0], badTx.hash);
  assert.equal(badR.status, 0);
  const tr = await P[0].send('debug_traceTransaction', [badTx.hash, { tracer: 'callTracer' }]);
  const err = wallet.interface.parseError(tr.output);
  assert.equal(err?.name, 'NonceMismatch');
  return { okHash: okTx.hash, badHash: badTx.hash, walletAddr, factory: await factory.getAddress(), log: await log.getAddress(), verifier: await verifier.getAddress(),
    summary: `execute 성공(gas ${okR.gasUsed}) · 재생은 체인에서 거절 → ${err.name}(${err.args.join(', ')})` };
}

// ---- 띄우고 내리기 ----
function down() {
  const r = spawnSync('bash', [SCRIPT, 'down'], { env: ENV, encoding: 'utf8', timeout: 60_000 });
  return r.status === 0;
}

async function main() {
  const t0 = Date.now();
  const has = spawnSync('docker', ['image', 'inspect', 'ethereum/client-go:stable'], { stdio: 'ignore' });
  if (has.error || has.status !== 0) { console.error('BLOCKED: 도커 또는 이미지 ethereum/client-go:stable 가 없다'); process.exit(1); }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'app-chain-test-'));
  const onSignal = (sig) => { down(); fs.rmSync(dir, { recursive: true, force: true }); process.kill(process.pid, sig); };
  process.once('SIGINT', onSignal); process.once('SIGTERM', onSignal);
  let failed = 0;
  try {
    const up = spawnSync('bash', [SCRIPT, 'up'], { env: { ...ENV, APPCHAIN_DIR: dir }, encoding: 'utf8', timeout: 180_000 });
    process.stdout.write(up.stdout); process.stderr.write(up.stderr);
    if (up.status !== 0) { console.error(`${up.status === 2 ? 'BLOCKED' : 'FAIL'}: up 이 ${up.status} 로 끝났다`); failed++; return; }
    const P = providers(PORTS.map((p) => `http://127.0.0.1:${p}`));
    const cases = [
      ['up 의 확인들', caseUpChecks], ['노출 범위(API·Host·CORS)', caseExposure], ['n1 의 풀린 계정으로 거래·영수증', caseSignerTx], ['블록 주기 0', casePeriodZero],
      ['n2·n3 으로 동시에 낸 두 거래', caseRace], ['되돌림 값 읽기', caseRevertData], ['계정 컨트랙트 execute 성공·거절', accountContractCase],
    ];
    for (const [name, fn] of cases) {
      const s = Date.now();
      try {
        const out = await fn(P);
        if (out?.skip) console.log(`SKIP ${name} — ${out.skip}`);
        else console.log(`PASS ${name} — ${typeof out === 'string' ? out : out.summary} (${Date.now() - s}ms)`);
      } catch (e) { failed++; console.log(`FAIL ${name} — ${e.message}`); }
    }
    for (const p of P) p.destroy();
  } finally {
    const ok = down();
    fs.rmSync(dir, { recursive: true, force: true });
    const left = execFileSync('docker', ['ps', '-aq', '--filter', `name=^${NAME}-`], { encoding: 'utf8' }).trim();
    if (!ok || left) { failed++; console.log('FAIL down — 시험 컨테이너가 남았다'); }
    console.log(`${failed ? 'FAILED' : 'ALL PASS'} (${((Date.now() - t0) / 1000).toFixed(1)}초)`);
    process.exitCode = failed ? 1 : 0;   // up 이 실패해 try 안에서 return 한 길도 이 값으로 끝난다
  }
  // snarkjs(ffjavascript)의 작업 스레드가 남아 프로세스가 끝나지 않는다 — 끝낼 값으로 바로 끝낸다
  process.exit(failed ? 1 : 0);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();   // 가져다 쓸 때(사례 함수만)는 띄우지 않는다
