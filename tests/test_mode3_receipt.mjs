// tests/test_mode3_receipt.mjs — 영수증을 직접 묻는 도우미(lib/mode3_receipt.js — 2026-12-23 스펙 attacks-counter-multinode §4.3). 대역 provider 로 돈다(체인 없음). (unit)
// 까닭: ethers 의 tx.wait()·waitForTransaction·waitForDeployment 는 첫 확인에서 영수증이 없으면 다음 블록을 기다리는데, 블록 주기 0 체인(응용 체인 노드 셋)은 다음 거래가 없으면 블록이 없다.
import assert from 'node:assert/strict';
import { waitReceipt, waitMined, waitDeployed } from '../lib/mode3_receipt.js';

let fails = 0; async function t(n, f) { try { await f(); console.log('ok   -', n); } catch (e) { fails++; console.log('FAIL -', n, '\n      ', e.stack ?? e.message); } }
const H = '0x' + 'ab'.repeat(32);
const rc = (status = 1) => ({ hash: H, status, blockNumber: 7, index: 0 });
/** 대역 provider — answers 를 차례로 쓴다(함수면 불러서 그 값/던짐, 'hang' 이면 답하지 않는다). 다 쓰면 마지막 것을 되풀이한다. 부른 수는 calls. */
const fake = (answers) => {
  const p = { calls: 0, hashes: [] };
  p.getTransactionReceipt = (h) => {
    p.hashes.push(h);
    const a = answers[Math.min(p.calls++, answers.length - 1)];
    if (a === 'hang') return new Promise(() => {});
    if (typeof a === 'function') return Promise.resolve().then(a);
    return Promise.resolve(a);
  };
  return p;
};

await t('곧바로 있음: 첫 읽기에서 영수증 — 그 영수증을 돌려준다(한 번만 묻는다)', async () => {
  const p = fake([rc()]);
  assert.deepEqual(await waitReceipt(p, H, { timeoutMs: 1000, pollMs: 10 }), rc());
  assert.equal(p.calls, 1); assert.deepEqual(p.hashes, [H]);
});
await t('늦게 옴: null 두 번 뒤 영수증 — 다음 블록을 기다리지 않고 짧은 간격으로 다시 묻는다', async () => {
  const p = fake([null, null, rc()]);
  const t0 = Date.now();
  assert.deepEqual(await waitReceipt(p, H, { timeoutMs: 5000, pollMs: 20 }), rc());
  assert.equal(p.calls, 3); assert.ok(Date.now() - t0 < 1000, `${Date.now() - t0}ms`);
});
await t('상한 넘김: 계속 null 이면 상한 뒤 null(던지지 않는다)', async () => {
  const p = fake([null]);
  const t0 = Date.now();
  assert.equal(await waitReceipt(p, H, { timeoutMs: 200, pollMs: 20 }), null);
  const took = Date.now() - t0; assert.ok(took >= 180 && took < 1000, `${took}ms`); assert.ok(p.calls >= 3, `${p.calls}번`);
});
await t('상한 넘김: 읽기 하나가 답 없이 멈춰도 상한 안에서 null', async () => {
  const p = fake(['hang']);
  const t0 = Date.now();
  assert.equal(await waitReceipt(p, H, { timeoutMs: 200, pollMs: 20 }), null);
  assert.ok(Date.now() - t0 < 1000);
});
await t('읽기가 던짐: 그 오류를 그대로 던진다(부른 쪽의 chain_unavailable 갈래) — retryErrors 면 상한까지 다시 묻는다', async () => {
  const boom = Object.assign(new Error('connect ECONNREFUSED'), { code: 'UNKNOWN_ERROR' });
  await assert.rejects(waitReceipt(fake([() => { throw boom; }]), H, { timeoutMs: 1000, pollMs: 10 }), (e) => e === boom);
  const p = fake([() => { throw boom; }, null, rc()]);
  assert.deepEqual(await waitReceipt(p, H, { timeoutMs: 1000, pollMs: 10, retryErrors: true }), rc());
  assert.equal(await waitReceipt(fake([() => { throw boom; }]), H, { timeoutMs: 100, pollMs: 10, retryErrors: true }), null);
});
await t('상한 없음(Infinity): 늦게 온 영수증도 받는다', async () => {
  assert.deepEqual(await waitReceipt(fake([null, null, null, rc()]), H, { timeoutMs: Infinity, pollMs: 5 }), rc());
});
await t('기본값: 상한 60초·간격 300ms — 늦게 온 영수증을 받는다', async () => {
  const p = fake([null, rc()]);
  const t0 = Date.now();
  assert.deepEqual(await waitReceipt(p, H), rc());
  const took = Date.now() - t0; assert.ok(took >= 250 && took < 2000, `${took}ms`);
});
await t('waitMined(tx.wait(1, 상한) 과 같은 모양): status 1 → 영수증, status 0 → CALL_EXCEPTION(영수증 실음), 상한 → TIMEOUT, 읽기 오류 → 그 오류', async () => {
  assert.deepEqual(await waitMined(fake([null, rc(1)]), H, { timeoutMs: 1000, pollMs: 10 }), rc(1));
  await assert.rejects(waitMined(fake([rc(0)]), H, { timeoutMs: 1000, pollMs: 10 }), (e) => e.code === 'CALL_EXCEPTION' && e.receipt?.status === 0 && e.shortMessage === 'transaction execution reverted');
  await assert.rejects(waitMined(fake([null]), H, { timeoutMs: 100, pollMs: 10 }), (e) => e.code === 'TIMEOUT' && e.shortMessage === 'wait for transaction timeout');
  const boom = Object.assign(new Error('down'), { code: 'SERVER_ERROR' });
  await assert.rejects(waitMined(fake([() => { throw boom; }]), H, { timeoutMs: 1000, pollMs: 10 }), (e) => e === boom);
  // 상한을 주지 않으면 tx.wait() 처럼 끝없이 기다린다 — 늦게 와도 받는다
  assert.deepEqual(await waitMined(fake([null, null, rc(1)]), H, { pollMs: 5 }), rc(1));
});
await t('waitDeployed(waitForDeployment 대신): 배포 거래의 영수증을 직접 기다려 그 컨트랙트를 돌려준다 — 되돌린 배포는 CALL_EXCEPTION', async () => {
  const p = fake([null, rc(1)]);
  const c = { runner: { provider: p }, deploymentTransaction: () => ({ hash: H }) };
  assert.equal(await waitDeployed(c, { pollMs: 5 }), c); assert.deepEqual(p.hashes, [H, H]);
  const bad = { runner: { provider: fake([rc(0)]) }, deploymentTransaction: () => ({ hash: H }) };
  await assert.rejects(waitDeployed(bad, { pollMs: 5 }), (e) => e.code === 'CALL_EXCEPTION');
  // runner 가 provider 자신인 경우(JsonRpcSigner 가 아닌 provider 로 만든 계약)·provider 를 따로 준 경우
  const p2 = fake([rc(1)]);
  assert.equal(await waitDeployed({ runner: null, deploymentTransaction: () => ({ hash: H }) }, { provider: p2, pollMs: 5 }).then((x) => x !== null), true);
  assert.equal(p2.calls, 1);
});

console.log(fails ? `FAILED ${fails}` : 'ALL PASS');
process.exit(fails ? 1 : 0);
