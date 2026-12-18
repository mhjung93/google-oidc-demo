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

if (fails) { console.log(`\n${fails} 실패`); process.exit(1); }
console.log('\n모두 통과');
