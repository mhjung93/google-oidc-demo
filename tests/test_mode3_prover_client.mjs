// tests/test_mode3_prover_client.mjs — 증명 워커 클라이언트(mode3/user/prover_client.js)를 가짜 Worker 로(2026-12-19 이상행동 점검 B#14):
// 워커가 뜨지 못하거나 죽은(onerror) 뒤의 증명 요청이 죽은 워커에 메시지를 보내 끝나지 않던 것. 브라우저·증명 없음. node tests/test_mode3_prover_client.mjs (unit)
import assert from 'node:assert/strict';

let fails = 0; async function t(n, f) { try { await f(); console.log('ok   -', n); } catch (e) { fails++; console.log('FAIL -', n, '\n      ', e.stack ?? e.message); } }
const made = [];
globalThis.Worker = class { constructor(url) { this.url = url; this.sent = []; made.push(this); } postMessage(m) { this.sent.push(m); } terminate() { this.dead = true; } };
const { createProver } = await import('../mode3/user/prover_client.js');
const within = (p, ms) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error(`${ms}ms 안에 끝나지 않았다`)), ms))]);

await t('B#14 워커가 onerror 로 죽은 뒤의 증명 요청은 새 워커로 간다 — 답이 오면 끝난다(죽은 워커에 보내 영영 기다리지 않는다)', async () => {
  made.length = 0;
  const p = createProver();
  assert.equal(made.length, 1);
  const first = p.fullProve.cred({ a: 1 });
  made[0].onerror({ message: 'script load failed' });
  await assert.rejects(within(first, 1000), (e) => e.reason === 'zk_assets_unavailable');
  const second = p.fullProve.cred({ a: 2 });
  assert.equal(made.length, 2, '죽은 워커를 그대로 썼다');
  const msg = made[1].sent.at(-1); assert.equal(msg.kind, 'pi_cred');
  made[1].onmessage({ data: { id: msg.id, proof: { x: 1 }, publicSignals: ['1'] } });
  assert.deepEqual(await within(second, 1000), { proof: { x: 1 }, publicSignals: ['1'] });
});

await t('L3 답하지 않는 워커: 상한(짧게 50ms)을 넘기면 기다리던 요청을 proof_timeout 으로 거절하고 그 워커를 버린다 — 다음 요청은 새 워커로 가서 끝난다', async () => {
  made.length = 0;
  const p = createProver({ callTimeoutMs: 50 });
  const a = p.fullProve.cred({ a: 1 }), b = p.verify('pi_cred', {}, []);
  await assert.rejects(within(a, 1000), (e) => e.reason === 'proof_timeout');
  await assert.rejects(within(b, 1000), (e) => e.reason === 'proof_timeout');
  assert.equal(made[0].dead, true, '답하지 않는 워커를 버리지 않았다');
  const c = p.fullProve.trace({ a: 3 });
  assert.equal(made.length, 2, '다음 요청이 새 워커를 띄우지 않았다');
  const msg = made[1].sent.at(-1); assert.equal(msg.kind, 'pi_trace');
  made[1].onmessage({ data: { id: msg.id, proof: { y: 1 }, publicSignals: ['2'] } });
  assert.deepEqual(await within(c, 1000), { proof: { y: 1 }, publicSignals: ['2'] });
});
await t('거래 증명(2026-12-25): fullProve.tx 는 워커에 kind pi_tx 로 가고, 기록 검증도 pi_tx 를 고를 수 있다 — 로그인 증명(pi_cred)과 다른 종류다', async () => {
  made.length = 0;
  const p = createProver();
  assert.deepEqual(Object.keys(p.fullProve).sort(), ['cred', 'idp', 'trace', 'tx']);
  const a = p.fullProve.tx({ s_u: '1' });
  const msg = made[0].sent.at(-1); assert.equal(msg.kind, 'pi_tx'); assert.deepEqual(msg.input, { s_u: '1' });
  made[0].onmessage({ data: { id: msg.id, proof: { z: 1 }, publicSignals: ['1', '2', '3', '4', '5', '6', '7', '8', '9'] } });
  assert.deepEqual((await within(a, 1000)).publicSignals.length, 9);
  const v = p.verify('pi_tx', { z: 1 }, ['1']);
  const vm = made[0].sent.at(-1); assert.equal(vm.kind, 'verify'); assert.equal(vm.which, 'pi_tx');
  made[0].onmessage({ data: { id: vm.id, ok: true, ms: 3 } });
  assert.deepEqual(await within(v, 1000), { ok: true, ms: 3 });
});
await t('L3 상한의 기본값은 120초이고, 제때 온 답은 타이머를 남기지 않는다(프로세스가 바로 끝난다)', async () => {
  made.length = 0;
  const { CALL_TIMEOUT_MS } = await import('../mode3/user/prover_client.js');
  assert.equal(CALL_TIMEOUT_MS, 120_000);
  const p = createProver();
  const a = p.warm(['pi_cred']);
  const msg = made[0].sent.at(-1);
  made[0].onmessage({ data: { id: msg.id, warmed: true } });
  assert.deepEqual(await within(a, 1000), { id: msg.id, warmed: true });
});

if (fails) { console.log(`\n${fails} 실패`); process.exit(1); }
console.log('\n모두 통과');
