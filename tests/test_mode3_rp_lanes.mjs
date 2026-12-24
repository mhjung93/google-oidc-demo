// tests/test_mode3_rp_lanes.mjs — 경합 시연의 두 길(스펙 2026-12-23 attacks-counter-multinode §4.4): 서비스 설정 MODE3_RACE_RPC_A·MODE3_RACE_RPC_B.
// 둘 다 있으면 race: true 의 중계 거래는 A(이름 'n2'), 세션 끝내기는 B('n3')의 노드 계정 0 이 낸다. 하나뿐·형식이 틀림·없음이면 평소 길('main'), 길의 노드가 죽어 있으면
// 평소 길로 돌리지 않고 503 race_lane_unavailable + 그 길 이름(lane)(2026-12-24 셀프 피드백 고치기 G3 — 그전에는 chain_unavailable·길 없음이라 화면이 "체인에 연결할 수 없습니다" 라고 했다).
// race 없는 요청은 그대로다.
// hardhat :8545 하나로 본다 — A·B 에 같은 hardhat 주소를 준다(길의 계정 = 그 노드의 0번). 서비스의 중계 계정을 5번으로 띄워(MODE3_RELAYER_INDEX) 두 계정을 가른다. :8545·build/mode3 필요. (chain)
// 노드 셋 위의 같은 장면(n2·n3 가 서로 다른 노드)은 tests/test_app_chain_cluster.mjs(cluster 그룹)가 본다.
import assert from 'node:assert/strict';
import { ethers } from 'ethers';
import { startIsolatedMode3Stack } from './helpers/isolated_mode3_stack.mjs';
import { freePort } from './helpers/isolated_cia.mjs';
import { getProvider } from './helpers/mode3_chain.mjs';
import { userOf, loginAtService, executeCalldata } from './helpers/mode3_flow.mjs';
import { factoryAt, walletAt, signSessionEnd } from '../lib/mode3_onchain.js';

const HH = process.env.CIA_RPC_URL || 'http://127.0.0.1:8545';
const MAIN_INDEX = 5;
const stack = await startIsolatedMode3Stack({ userMode: 'web', rpEnv: { MODE3_WALLET_KIND: 'zkwrapper', MODE3_RELAYER_INDEX: String(MAIN_INDEX), MODE3_RELAY_RATE: '50', MODE3_RACE_RPC_A: HH, MODE3_RACE_RPC_B: HH } });
const { cia, rp, wallet } = stack;
const provider = getProvider();
const chainId = (await provider.getNetwork()).chainId;
const j = (o) => JSON.stringify(o, (k, v) => (typeof v === 'bigint' ? v.toString() : v));
let fails = 0; async function t(n, f) { try { await f(); console.log('ok   -', n); } catch (e) { fails++; console.log('FAIL -', n, '\n      ', e.stack ?? e.message); } }
const relay = (body) => rp.post('/api/mode3/relay', body, { Origin: wallet.origin });
const end = (body) => rp.post('/api/mode3/session/end', body, { Origin: wallet.origin });
const MAIN = await (await provider.getSigner(MAIN_INDEX)).getAddress();     // 서비스의 중계 계정(평소 길)
const LANE = await (await provider.getSigner(0)).getAddress();              // 길 A·B 의 노드(같은 hardhat) 계정 0
const sentBy = (a) => provider.getTransactionCount(a);
const fromOf = async (h) => (await provider.getTransaction(h)).from;
const warnings = () => (rp.log().match(/경합 시연의 두 길을 쓰지 않는다/g) ?? []).length;
try {
  const info = (await rp.get('/api/mode3/rp_info')).body;
  const factory = factoryAt(info.factoryAddress, provider);
  const u = userOf(await cia.registerUser('12345', 'password123'), '12345');
  const L = await loginAtService(stack, u, { provider });
  assert.equal(L.r.body.ok, true, j(L.r.body));
  const PPID = L.r.body.PPID, account = await factory.computeAddress(BigInt(PPID));
  const tx = async () => executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: L.proof, publicSignals: L.publicSignals, session: L.session });
  const nonceOf = async () => ((await provider.getCode(account)) === '0x' ? 0n : await walletAt(account, provider).nonce());
  /** 끝내기 본문 — c 는 지금 nonce + 20(뒤의 거래가 계속 이 세션의 것이게). */
  const endBody = async () => { const c = (await nonceOf()) + 20n; return { PPID: String(PPID), pk_i: L.session.pk_i.toString(), c: c.toString(), sig: signSessionEnd(L.session.wallet, { chainId, wallet: account, pk_i: L.session.pk_i, c }) }; };

  await t('준비: race 없는 첫 중계 — 평소 길의 중계 계정(5번)이 계정을 배포하고 보낸다, 길 칸이 없다', async () => {
    const x = await tx(); assert.equal(x.deployNeeded, true);
    const r = await relay({ to: x.walletAddr, data: x.calldata });
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.deployed, true);
    for (const k of ['lane', 'blockNumber', 'txIndex']) assert.equal(k in r.body, false, j(r.body));
    assert.equal(await fromOf(r.body.txHash), MAIN); assert.equal(await fromOf(r.body.deployTxHash), MAIN);
    assert.equal(warnings(), 0, '두 길이 맞는데 경고가 나왔다');
  });
  await t('A·B 둘 다: race 중계는 lane n2·그 길의 계정(노드의 0번)이 보낸다 — 블록·순번은 n1(평소 provider)의 영수증과 같다; race 없는 중계는 그대로 5번·길 칸 없음', async () => {
    const x = await tx();
    const r = await relay({ to: x.walletAddr, data: x.calldata, race: true });
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.lane, 'n2', j(r.body)); assert.equal(r.body.rejected, undefined, j(r.body));
    assert.equal(await fromOf(r.body.txHash), LANE, '거래를 낸 계정이 길 A 의 계정이 아니다');
    const rc = await provider.getTransactionReceipt(r.body.txHash); assert.equal(rc.status, 1); assert.equal(r.body.blockNumber, rc.blockNumber); assert.equal(r.body.txIndex, rc.index);
    const y = await tx();
    const r2 = await relay({ to: y.walletAddr, data: y.calldata });
    assert.equal(r2.status, 200, j(r2.body)); assert.equal('lane' in r2.body, false, j(r2.body)); assert.equal(await fromOf(r2.body.txHash), MAIN);
  });
  await t('A·B 둘 다: race 끝내기는 lane n3·그 길의 계정이 보낸다(c 가 계정에 적힌다)', async () => {
    const b = await endBody();
    const r = await end({ ...b, race: true });
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.ok, true); assert.equal(r.body.lane, 'n3', j(r.body)); assert.equal(r.body.atNonce, b.c);
    assert.equal(await fromOf(r.body.txHash), LANE, '끝내기를 낸 계정이 길 B 의 계정이 아니다');
    const rc = await provider.getTransactionReceipt(r.body.txHash); assert.equal(r.body.blockNumber, rc.blockNumber); assert.equal(r.body.txIndex, rc.index);
    assert.equal(await walletAt(account, provider).sessionBound(L.session.pk_i), BigInt(b.c) + 1n);
  });
  await t('A·B 둘 다: race 없는 끝내기는 평소 길(5번)·길 칸 없음', async () => {
    const b = await endBody(); b.c = (BigInt(b.c) - 1n).toString(); b.sig = signSessionEnd(L.session.wallet, { chainId, wallet: account, pk_i: L.session.pk_i, c: BigInt(b.c) });   // 더 낮은 c(낮추기만 받는다)
    const r = await end(b);
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.ok, true, j(r.body)); assert.equal('lane' in r.body, false, j(r.body)); assert.equal(await fromOf(r.body.txHash), MAIN);
  });
  // ---- 2026-12-24 사용자 결정 D2("같은 순간에 내기"): race 인 중계와 끝내기는 준비를 마친 뒤 (PPID, pk_i) 의 만나는 자리에서 기다렸다가 같은 순간에 낸다(짝이 상한 안에 오지 않으면 혼자) ----
  const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
  await t('D2: race 중계와 race 끝내기가 같은 (PPID, pk_i) 로 동시에 오면 만나서 같은 순간에 낸다 — 두 답 모두 met: true, 길은 n2·n3', async () => {
    const x = await tx(), b = await endBody();
    const [r, e] = await Promise.all([relay({ to: x.walletAddr, data: x.calldata, race: true }), end({ ...b, race: true })]);
    assert.equal(r.status, 200, j(r.body)); assert.equal(e.status, 200, j(e.body));
    assert.equal(r.body.met, true, j(r.body)); assert.equal(e.body.met, true, j(e.body));
    assert.equal(r.body.lane, 'n2'); assert.equal(e.body.lane, 'n3');
  });
  // 2026-12-25 사용자 지시("순서는 랜덤이어야 하지 않나"): 만나면 먼저 건넬 쪽을 서비스가 정해 두지 않는다 — 판마다 동전으로 고르고 두 답의 meetFirst('tx' | 'end')에 싣는다.
  // 한 노드에서는 건넨 순서가 채굴 순서다. 그전(12-24 지시문 3 H1)에는 누가 기다렸든 늘 거래를 먼저 건넸고, 그 전에는 기다리던 쪽(늘 먼저 오는 끝내기)을 먼저 건넸다
  await t('만나면 먼저 건넬 쪽은 동전: 어느 쪽이 먼저 와 기다렸든 두 순서가 다 나오고(24판 안), 두 답의 meetFirst 가 같고, 한 노드에서는 그 순서대로 실린다(둘 다 met: true)', async () => {
    const seen = { tx: 0, end: 0 };
    for (let i = 0; i < 24 && !(i >= 4 && seen.tx && seen.end); i++) {
      const x = await tx(), b = await endBody();
      const waiter = i % 2 ? 'tx' : 'end';   // 먼저 와서 만나는 자리에서 기다리는 쪽을 번갈아 — 순서는 기다린 쪽과 무관해야 한다
      const firstP = waiter === 'end' ? end({ ...b, race: true }) : relay({ to: x.walletAddr, data: x.calldata, race: true });
      await sleep(400);
      const second = await (waiter === 'end' ? relay({ to: x.walletAddr, data: x.calldata, race: true }) : end({ ...b, race: true })), first = await firstP;
      const [r, e] = waiter === 'end' ? [second, first] : [first, second];
      assert.equal(r.status, 200, j(r.body)); assert.equal(e.status, 200, j(e.body)); assert.equal(r.body.met, true, j(r.body)); assert.equal(e.body.met, true, j(e.body));
      assert.ok(r.body.meetFirst === 'tx' || r.body.meetFirst === 'end', `${i}: meetFirst 가 없다 — ${j(r.body)}`); assert.equal(e.body.meetFirst, r.body.meetFirst, `${i}: 두 답의 meetFirst 가 다르다 — ${j(e.body)}`);
      const [rt, re] = [await provider.getTransactionReceipt(r.body.txHash), await provider.getTransactionReceipt(e.body.txHash)];
      const mined = rt.blockNumber < re.blockNumber || (rt.blockNumber === re.blockNumber && rt.index < re.index) ? 'tx' : 'end';
      assert.equal(mined, r.body.meetFirst, `${i}: 건넨 순서(${r.body.meetFirst})와 실린 순서가 다르다 — 거래 ${rt.blockNumber}·${rt.index}, 끝내기 ${re.blockNumber}·${re.index}`);
      seen[mined]++;
    }
    assert.ok(seen.tx > 0 && seen.end > 0, `24판 동안 한 순서만 나왔다 — 거래 먼저 ${seen.tx} · 끝내기 먼저 ${seen.end}`);
    console.log(`      먼저 건넨 쪽(동전): 거래 ${seen.tx} · 끝내기 ${seen.end}`);
  });
  await t('D2: 짝이 오지 않은 race 중계는 상한(MODE3_RACE_MEET_MS 기본 3초) 뒤 혼자 낸다 — met: false·meetFirst 칸 없음; race 없는 요청에는 met·meetFirst 칸이 없다', async () => {
    const x = await tx(), t0 = Date.now();
    const r = await relay({ to: x.walletAddr, data: x.calldata, race: true });
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.met, false, j(r.body)); assert.equal('meetFirst' in r.body, false, j(r.body)); assert.ok(Date.now() - t0 >= 2800, `상한 전에 냈다: ${Date.now() - t0}ms`);
    const y = await tx(); const r2 = await relay({ to: y.walletAddr, data: y.calldata });
    assert.equal(r2.status, 200, j(r2.body)); assert.equal('met' in r2.body, false, j(r2.body)); assert.equal('meetFirst' in r2.body, false, j(r2.body));
  });
  await t('D2: 짝이 거래를 내기 전에 끝나면(받는 주소가 이 서비스의 계정이 아님 — relay_bad_target) 기다리던 끝내기가 곧바로 혼자 낸다 — met: false, 상한을 기다리지 않는다', async () => {
    const x = await tx(), b = await endBody(), t0 = Date.now();
    const endP = end({ ...b, race: true });
    await sleep(400);   // 끝내기가 먼저 만나는 자리에서 기다린다
    const rb = await relay({ to: info.factoryAddress, data: x.calldata, race: true });
    assert.equal(rb.status, 400, j(rb.body)); assert.equal(rb.body.reason, 'relay_bad_target', j(rb.body));
    const e = await endP;
    assert.equal(e.status, 200, j(e.body)); assert.equal(e.body.met, false, j(e.body)); assert.ok(Date.now() - t0 < 2500, `짝이 끝났는데 상한까지 기다렸다: ${Date.now() - t0}ms`);
  });
  for (const [label, env, warn] of [
    ['B 만 없음', { MODE3_RACE_RPC_A: HH, MODE3_RACE_RPC_B: '' }, true],
    ['A 만 없음', { MODE3_RACE_RPC_A: '', MODE3_RACE_RPC_B: HH }, true],
    ['A 가 주소가 아님', { MODE3_RACE_RPC_A: 'nope', MODE3_RACE_RPC_B: HH }, true],
    ['둘 다 없음', { MODE3_RACE_RPC_A: '', MODE3_RACE_RPC_B: '' }, false]]) {
    await t(`${label}: ${warn ? '기동 때 까닭을 한 줄 경고하고 ' : ''}race 요청도 평소 길(main·5번)`, async () => {
      const w0 = warnings();
      await stack.restartRp(env);
      assert.equal(warnings() - w0, warn ? 1 : 0, `경고 줄 수: ${rp.log().split('\n').filter((l) => /경합/.test(l)).slice(-3).join(' / ')}`);
      if (warn) assert.match(rp.log().split('\n').filter((l) => /경합 시연의 두 길을 쓰지 않는다/.test(l)).at(-1), env.MODE3_RACE_RPC_A === 'nope' ? /MODE3_RACE_RPC_A 가 http\(s\) 주소가 아니다/ : /MODE3_RACE_RPC_[AB] 가 없다/);
      const x = await tx();
      const r = await relay({ to: x.walletAddr, data: x.calldata, race: true });
      assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.lane, 'main', j(r.body)); assert.equal(await fromOf(r.body.txHash), MAIN);
      const b = await endBody(); b.c = '1'; b.sig = signSessionEnd(L.session.wallet, { chainId, wallet: account, pk_i: L.session.pk_i, c: 1n });
      const e = await end({ ...b, race: true });
      assert.equal(e.status, 200, j(e.body)); assert.equal(e.body.lane, 'main', j(e.body)); assert.equal(await fromOf(e.body.txHash), MAIN);
    });
  }
  const dead = `http://127.0.0.1:${await freePort()}`;
  await t('길 A 의 노드가 죽어 있음: race 중계는 503 race_lane_unavailable + lane n2(G3) — 평소 길로 보내지 않는다(어느 계정도 거래를 내지 않음, 해시 없음); race 없는 중계는 그대로', async () => {
    await stack.restartRp({ MODE3_RACE_RPC_A: dead, MODE3_RACE_RPC_B: HH });
    const m0 = await sentBy(MAIN), l0 = await sentBy(LANE);
    const x = await tx();
    const r = await relay({ to: x.walletAddr, data: x.calldata, race: true });
    assert.equal(r.status, 503, j(r.body)); assert.equal(r.body.reason, 'race_lane_unavailable', j(r.body)); assert.equal(r.body.lane, 'n2', j(r.body)); assert.equal(r.body.txHash, undefined); assert.equal(r.body.maybeSent, undefined);
    assert.equal(await sentBy(MAIN), m0, '평소 길로 보냈다'); assert.equal(await sentBy(LANE), l0);
    const r2 = await relay({ to: x.walletAddr, data: x.calldata });
    assert.equal(r2.status, 200, j(r2.body)); assert.equal(await fromOf(r2.body.txHash), MAIN);
  });
  // 2026-12-24 고치기 F4(검토 m2): 길의 노드가 죽어 거래를 내지 않은 요청은 분당 자리를 먹지 않는다 — 한도를 작게(4) 띄워 본다
  const RATE_DEAD = 4;
  await t(`고치기 F4: 길 A 가 죽은 채 race 중계를 ${RATE_DEAD}번 눌러도(모두 503·거래 없음) 같은 계정의 race 없는 중계가 한도(${RATE_DEAD})만큼 통과한다`, async () => {
    await stack.restartRp({ MODE3_RELAY_RATE: String(RATE_DEAD) });   // 길 A 는 위 사례 그대로 죽어 있다(restartRp 의 설정은 쌓인다)
    const x = await tx();
    for (let i = 0; i < RATE_DEAD; i++) { const r = await relay({ to: x.walletAddr, data: x.calldata, race: true }); assert.deepEqual([r.status, r.body?.reason, r.body?.lane], [503, 'race_lane_unavailable', 'n2'], `${i}: ${j(r.body)}`); }
    for (let i = 0; i < RATE_DEAD; i++) { const y = await tx(); const r = await relay({ to: y.walletAddr, data: y.calldata }); assert.equal(r.status, 200, `race 없는 중계 ${i + 1}번째: ${j(r.body)}`); }
  });
  await t('길 B 의 노드가 죽어 있음: race 끝내기는 503 race_lane_unavailable + lane n3(G3) — 거래 없음, 길 A 의 race 중계는 n2 로 그대로', async () => {
    await stack.restartRp({ MODE3_RACE_RPC_A: HH, MODE3_RACE_RPC_B: dead });
    const m0 = await sentBy(MAIN), l0 = await sentBy(LANE);
    const b = await endBody(); b.c = '0'; b.sig = signSessionEnd(L.session.wallet, { chainId, wallet: account, pk_i: L.session.pk_i, c: 0n });
    const e = await end({ ...b, race: true });
    assert.equal(e.status, 503, j(e.body)); assert.equal(e.body.reason, 'race_lane_unavailable', j(e.body)); assert.equal(e.body.lane, 'n3', j(e.body)); assert.equal(e.body.txHash, undefined);
    assert.equal(await sentBy(MAIN), m0, '평소 길로 보냈다'); assert.equal(await sentBy(LANE), l0);
    const x = await tx();
    const r = await relay({ to: x.walletAddr, data: x.calldata, race: true });
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.lane, 'n2', j(r.body)); assert.equal(await fromOf(r.body.txHash), LANE);
  });
  await t(`고치기 F4: 길 B 가 죽은 채 race 끝내기를 ${RATE_DEAD}번 눌러도(모두 503·거래 없음) 같은 계정의 race 없는 중계가 한도(${RATE_DEAD})만큼 통과한다`, async () => {
    await stack.restartRp({});   // 분당 창을 비운다 — 길 B 는 위 사례 그대로 죽어 있고 한도는 RATE_DEAD 그대로
    const b = await endBody(); b.c = '0'; b.sig = signSessionEnd(L.session.wallet, { chainId, wallet: account, pk_i: L.session.pk_i, c: 0n });
    for (let i = 0; i < RATE_DEAD; i++) { const e = await end({ ...b, race: true }); assert.deepEqual([e.status, e.body?.reason, e.body?.lane], [503, 'race_lane_unavailable', 'n3'], `${i}: ${j(e.body)}`); }
    for (let i = 0; i < RATE_DEAD; i++) { const y = await tx(); const r = await relay({ to: y.walletAddr, data: y.calldata }); assert.equal(r.status, 200, `race 없는 중계 ${i + 1}번째: ${j(r.body)}`); }
  });
} finally {
  await stack.stop();
  provider.destroy();
}
console.log(fails ? `FAILED ${fails}` : 'ALL PASS');
process.exit(fails ? 1 : 0);
