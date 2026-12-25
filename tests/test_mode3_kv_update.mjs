// tests/test_mode3_kv_update.mjs — 탭 사이 저장소 읽고-고쳐-쓰기 경쟁(2026-12-19 L1 — 점검 B#15): 두 코어(두 탭)가 한 kv 를 나눠 쓰고, kv 의 읽기·쓰기마다 지연이 있을 때
// 같은 칸(sessions·txs)을 동시에 고치면 한쪽의 쓰기가 사라지던 것. kv 에 update(key, fn)(IndexedDB 는 한 readwrite 트랜잭션 — 여기서는 메모리 kv 의 같은 이름)를 두고 코어가 그것을 쓴다.
// 체인·서버·브라우저 없음(대역 provider·fetch). node tests/test_mode3_kv_update.mjs (unit)
import assert from 'node:assert/strict';
import { createMemKv } from '../mode3/user/core/kv_mem.js';
import { createUserCore } from '../mode3/user/core/user_core.js';

let fails = 0; async function t(n, f) { try { await f(); console.log('ok   -', n); } catch (e) { fails++; console.log('FAIL -', n, '\n      ', e.stack ?? e.message); } }
const j = (o) => JSON.stringify(o, (k, v) => (typeof v === 'bigint' ? v.toString() : v));
/** 읽기·쓰기마다 ms 만큼 늦는 kv(IndexedDB 처럼 값은 복사본으로 오간다). 바탕 kv 에 update 가 있으면 같은 이름으로 넘긴다 — 지연은 앞에만(그 안은 한 번에). */
function delayedKv(base, ms = 15) {
  const d = () => new Promise((r) => setTimeout(r, ms));
  const kv = {
    async get(k) { await d(); const v = await base.get(k); return v === undefined ? undefined : structuredClone(v); },
    async set(k, v) { await d(); await base.set(k, structuredClone(v)); },
    async del(k) { await d(); await base.del(k); },
    async clear() { await base.clear(); },
    async keys() { return base.keys(); },
  };
  if (typeof base.update === 'function') kv.update = async (k, fn) => { await d(); return base.update(k, (cur) => fn(cur === undefined ? undefined : structuredClone(cur))); };
  return kv;
}
const provider = { getBlockNumber: async () => 1, getTransactionReceipt: async () => null, getTransaction: async () => null };
const config = { secrets: 'passkey-web', wrapper: true, ciaUrl: 'http://cia.test', rpOrigins: [] };
const fullProve = { idp: () => { throw new Error('없음'); }, cred: () => { throw new Error('없음'); }, tx: () => { throw new Error('없음'); } };
const passkey = { derive: async () => { throw Object.assign(new Error('없음'), { reason: 'passkey_cancelled' }); } };
/** 탭 하나의 코어 — dead: 이 탭이 sessions/check 에 "지웠다"(false) 로 답받는 세션 키들. */
const tab = (kv, dead = []) => createUserCore({ kv, config, provider, fullProve, passkey, now: Date.now,
  fetch: async (url, init) => {
    if (String(url).endsWith('/api/mode3/sessions/check')) { const { r_s } = JSON.parse(init.body); return new Response(JSON.stringify({ alive: Object.fromEntries(r_s.map((k) => [k, dead.includes(k) ? false : null])) }), { status: 200, headers: { 'Content-Type': 'application/json' } }); }
    return new Response('{}', { status: 404, headers: { 'Content-Type': 'application/json' } });
  } });

await t('L1 메모리 kv 의 update(key, fn): 지금 값을 받아 돌려준 값을 쓰고 그 값을 돌려준다(칸이 없으면 undefined 를 받는다)', async () => {
  const kv = createMemKv();
  assert.equal(typeof kv.update, 'function', 'update 가 없다');
  assert.deepEqual(await kv.update('a', (v) => { assert.equal(v, undefined); return [1]; }), [1]);
  assert.deepEqual(await kv.update('a', (v) => [...v, 2]), [1, 2]);
  assert.deepEqual(await kv.get('a'), [1, 2]);
});

await t('L1 두 탭이 같은 sessions 의 서로 다른 세션을 동시에 지워도(서비스가 둘 다 잊었다) 둘 다 지워진다 — 한쪽의 지우기가 사라지지 않는다', async () => {
  for (let round = 0; round < 3; round++) {
    const base = createMemKv();
    await base.set('sessions', { 11: { origin: 'https://x.test', arid: '1' }, 22: { origin: 'https://y.test', arid: '2' } });
    const kv = delayedKv(base);
    await Promise.all([tab(kv, ['11']).status(), tab(kv, ['22']).status()]);
    assert.deepEqual(Object.keys((await base.get('sessions')) ?? {}), [], `${round}회차: 남은 세션 ${j(await base.get('sessions'))}`);
  }
});

await t('L1 두 탭이 동시에 보낸 거래를 남겨도(noteSentTx) "보낸 트랜잭션" 에 둘 다 있다', async () => {
  const base = createMemKv(), kv = delayedKv(base);
  const h1 = `0x${'a1'.repeat(32)}`, h2 = `0x${'b2'.repeat(32)}`;
  const [r1, r2] = await Promise.all([tab(kv).noteSentTx({ r_s: '11', txHash: h1 }), tab(kv).noteSentTx({ r_s: '22', txHash: h2 })]);
  assert.equal(r1.status, 200, j(r1)); assert.equal(r2.status, 200, j(r2));
  assert.deepEqual(((await base.get('txs')) ?? []).map((x) => x.txHash).sort(), [h1, h2].sort());
});

if (fails) { console.log(`\n${fails} 실패`); process.exit(1); }
console.log('\n모두 통과');
