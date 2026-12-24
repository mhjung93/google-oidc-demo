// tests/test_mode3_race_meet.mjs — 경합 시연의 만나는 자리(lib/mode3_race_meet.js): race 인 중계('tx')와 세션 끝내기('end')가 같은 열쇠로 만나 같은 순간에 낸다.
// 2026-12-25 사용자 지시("순서는 랜덤이어야 하지 않나"): 만나면 먼저 건넬 쪽을 서비스가 정해 두지 않고 판마다 동전으로 고른다 — 누가 먼저 와 기다렸는지와 무관하다.
// 먼저 건넬 쪽은 issued(전송을 부른 뒤 부른다)를, 다른 쪽은 after(그것이 불릴 때 풀린다 — 그 뒤에 전송)를 받는다.
// 체인의 채굴 순서는 여기서 보지 않는다 — 한 노드에서도 건넨 순서와 실린 순서가 다른 판이 있었다(2026-12-25, tests/test_mode3_rp_lanes.mjs 가 세어 출력한다). 체인·서버 없이 돈다. node tests/test_mode3_race_meet.mjs
import assert from 'node:assert/strict';
import { createRaceMeet } from '../lib/mode3_race_meet.js';

let fails = 0; async function t(n, f) { try { await f(); console.log('ok   -', n); } catch (e) { fails++; console.log('FAIL -', n, '\n      ', e.stack ?? e.message); } }
const j = (o) => JSON.stringify(o);
const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
/** p 가 ms 안에 풀리는가 */
const settles = (p, ms = 25) => Promise.race([p.then(() => true), sleep(ms).then(() => false)]);
const otherOf = (side) => (side === 'tx' ? 'end' : 'tx');

for (const first of ['tx', 'end']) {
  for (const waiter of ['tx', 'end']) {
    await t(`동전이 ${first} · 먼저 와 기다린 쪽이 ${waiter}: 두 쪽 모두 met true·first ${first}, ${first} 쪽이 issued·다른 쪽이 after(issued 를 부른 뒤에야 풀린다)`, async () => {
      const R = createRaceMeet({ meetMs: 500, coin: () => first });
      const wP = R.meet('k', waiter), o = await R.meet('k', otherOf(waiter)), w = await wP;
      const by = { [waiter]: w, [otherOf(waiter)]: o }, second = otherOf(first);
      assert.deepEqual([w.met, o.met, w.first, o.first], [true, true, first, first], j([w, o]));
      assert.equal(typeof by[first].issued, 'function', '먼저 건넬 쪽에 issued 가 없다'); assert.equal('after' in by[first], false);
      assert.ok(by[second].after instanceof Promise, '나중에 건넬 쪽에 after 가 없다'); assert.equal('issued' in by[second], false);
      assert.equal(await settles(by[second].after), false, 'issued 를 부르기 전에 after 가 풀렸다');
      by[first].issued();
      assert.equal(await settles(by[second].after), true, 'issued 를 불렀는데 after 가 풀리지 않았다');
    });
  }
}
await t('기본 동전: 400번 만나면 기다린 쪽이 어느 쪽이든 두 순서가 다 나온다(한쪽으로 정해져 있지 않다) — 두 쪽이 받는 first 는 늘 같다', async () => {
  const R = createRaceMeet({ meetMs: 500 });
  const seen = { tx: { tx: 0, end: 0 }, end: { tx: 0, end: 0 } };
  for (let i = 0; i < 400; i++) {
    const waiter = i % 2 ? 'tx' : 'end';
    const wP = R.meet(`k${i}`, waiter), o = await R.meet(`k${i}`, otherOf(waiter)), w = await wP;
    assert.equal(w.first, o.first, `${i}: 두 쪽의 first 가 다르다`); assert.ok(o.first === 'tx' || o.first === 'end', j(o));
    seen[waiter][o.first]++;
  }
  // 기다린 쪽마다 200번 — 공정한 동전이면 한 면이 50번에 못 미칠 확률은 1e-12 아래다
  for (const w of ['tx', 'end']) assert.ok(seen[w].tx >= 50 && seen[w].end >= 50, `기다린 쪽 ${w}: 먼저 건넨 쪽이 쏠렸다 — ${j(seen)}`);
  console.log(`      기다린 쪽 끝내기 200번 — 먼저 건넨 쪽 거래 ${seen.end.tx} · 끝내기 ${seen.end.end} / 기다린 쪽 거래 200번 — 거래 ${seen.tx.tx} · 끝내기 ${seen.tx.end}`);
});
await t('meetInto: sent 에 met·meetFirst·issued 를 적고, 나중에 건넬 쪽은 먼저 건넬 쪽이 issued 를 부른 뒤에야 돌아온다(먼저 와 기다렸어도)', async () => {
  const R = createRaceMeet({ meetMs: 500, coin: () => 'end' });
  const sT = {}, sE = {}, order = [];
  const pT = R.meetInto(sT, 'k', 'tx').then(() => order.push('tx'));   // 거래가 먼저 와 기다린다 — 동전은 끝내기
  await sleep(10);
  await R.meetInto(sE, 'k', 'end').then(() => order.push('end'));
  assert.deepEqual([sT.met, sE.met, sT.meetFirst, sE.meetFirst], [true, true, 'end', 'end'], j([sT, sE]));
  assert.equal(typeof sE.issued, 'function'); assert.equal(sT.issued, null);
  assert.equal(await settles(pT), false, '끝내기가 issued 를 부르기 전에 거래 쪽이 돌아왔다'); assert.deepEqual(order, ['end']);
  sE.issued(); await pT; assert.deepEqual(order, ['end', 'tx']);
});
await t('meetInto: 먼저 건넬 쪽이 issued 를 끝내 부르지 않아도 나중 쪽은 상한(meetMs) 뒤에 돌아온다(붙잡아 두지 않는다)', async () => {
  const R = createRaceMeet({ meetMs: 80, coin: () => 'tx' });
  const sT = {}, sE = {};
  const pE = R.meetInto(sE, 'k', 'end'); await R.meetInto(sT, 'k', 'tx');
  const t0 = Date.now(); assert.equal(await settles(pE, 30), false, '상한 전에 돌아왔다'); await pE;
  assert.ok(Date.now() - t0 >= 60 && Date.now() - t0 < 400, `${Date.now() - t0}ms`); assert.equal(sE.met, true);
});
await t('짝이 오지 않으면 상한 뒤 혼자 — { met: false } 뿐(first·issued·after 없음); meetInto 는 meetFirst·issued 를 null 로 적는다', async () => {
  const R = createRaceMeet({ meetMs: 60 });
  const t0 = Date.now(), m = await R.meet('k', 'tx');
  assert.deepEqual(m, { met: false }); assert.ok(Date.now() - t0 >= 45, `${Date.now() - t0}ms`);
  const s = {}; await R.meetInto(s, 'k2', 'end'); assert.deepEqual(s, { met: false, meetFirst: null, issued: null });
});
await t('떠남(leave): 기다리던 짝을 곧바로 풀고(met false), 아직 오지 않은 짝은 상한 동안 곧바로 met false — 상한이 지나면 다시 기다린다; 같은 쪽이 다시 오면 앞의 것을 혼자 보낸다', async () => {
  const R = createRaceMeet({ meetMs: 60, coin: () => 'tx' });
  const pE = R.meet('a', 'end'); R.leave('a', 'tx');
  assert.equal(await settles(pE, 20), true, '짝이 떠났는데 기다린다'); assert.deepEqual(await pE, { met: false });
  R.leave('b', 'tx');
  const mb = R.meet('b', 'end'); assert.equal(await settles(mb, 20), true, '떠난 짝을 기다린다'); assert.deepEqual(await mb, { met: false });
  R.leave('c', 'tx'); await sleep(90);
  const mc = R.meet('c', 'end'); assert.equal(await settles(mc, 20), false, '상한이 지난 떠남 표시로 곧바로 풀렸다'); assert.deepEqual(await mc, { met: false });
  const p1 = R.meet('d', 'end'), p2 = R.meet('d', 'end');
  assert.equal(await settles(p1, 20), true, '같은 쪽의 앞 요청이 풀리지 않았다'); assert.deepEqual(await p1, { met: false });
  const m2 = await R.meet('d', 'tx'); assert.equal(m2.met, true); assert.equal((await p2).met, true);
});

console.log(fails ? `\n${fails} FAIL` : '\nall ok');
process.exit(fails ? 1 : 0);
