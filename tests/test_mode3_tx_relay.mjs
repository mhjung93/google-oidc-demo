// tests/test_mode3_tx_relay.mjs — 거래 준비·중계 한 벌(mode3/user/tx_relay.js — 승인 창의 mode3-tx 와 /user "트랜잭션 보내기" 가 같이 쓴다, 2026-12-12
// 스펙 attr-save-retires-credential §7·D10, 최종 검토 M-1·M-4·M-8). 코어·중계는 대역이다(체인·서버 없음). node tests/test_mode3_tx_relay.mjs
import assert from 'node:assert/strict';
import { prepareAndRelay, REGISTRY_WAIT_TRIES } from '../mode3/user/tx_relay.js';

let fails = 0; async function t(n, f) { try { await f(); console.log('ok   -', n); } catch (e) { fails++; console.log('FAIL -', n, '\n      ', e.stack ?? e.message); } }

/** 대역: 코어(withSalt 범위의 깊이와 범위 밖 호출을 센다), 준비 답의 차례(answers — 마지막 것을 되풀이), 중계 답의 차례(relays — 함수면 부른다). */
function fake({ answers, relays = [] }) {
  const s = { depth: 0, scopes: 0, outside: 0, prepares: [], sends: [], waits: [], reproves: 0, sendings: 0, slept: [] };
  const core = { withSalt: async (fn) => { s.depth++; s.scopes++; try { return await fn(); } finally { s.depth--; } } };
  const prepareOnce = async (confirm) => { if (s.depth === 0) s.outside++; s.prepares.push(confirm); const a = answers[Math.min(s.prepares.length - 1, answers.length - 1)]; return typeof a === 'function' ? a() : a; };
  const send = async (q) => { if (s.depth === 0) s.outside++; s.sends.push(q.body); const r = relays[Math.min(s.sends.length - 1, relays.length - 1)]; return typeof r === 'function' ? r() : r; };
  const opts = { prepareOnce, send, sleep: async (ms) => { s.slept.push(ms); }, onWait: (i) => s.waits.push(i), onReprove: () => { s.reproves++; }, onSending: () => { s.sendings++; } };
  return { s, core, opts };
}
const OK = (extra = {}) => ({ status: 200, body: { walletAddr: '0x' + '11'.repeat(20), calldata: '0xabcd', ...extra } });
const LAG = { status: 503, body: { reason: 'registry_unpublished' } };
const SENT = { ok: true, txHash: '0x' + 'aa'.repeat(32) };
const RACE = { ok: false, reason: 'relay_gas', detail: 'StaleRegistryRoot' };

await t('준비가 503 registry_unpublished 면 2초 간격으로 다시 준비한다 — 따라오면 한 번 보낸다(패스키 확인은 처음 한 번만: confirm true 는 첫 준비뿐), 모두 한 withSalt 범위 안', async () => {
  const { s, core, opts } = fake({ answers: [LAG, LAG, OK()], relays: [SENT] });
  const r = await prepareAndRelay(core, opts);
  assert.equal(r.outcome, 'relay'); assert.equal(r.relay, SENT); assert.equal(r.p.status, 200);
  assert.deepEqual(s.prepares, [true, false, false]); assert.deepEqual(s.waits, [0, 1]); assert.deepEqual(s.slept, [2000, 2000]);
  assert.equal(s.sends.length, 1); assert.equal(s.sendings, 1); assert.equal(s.scopes, 1); assert.equal(s.outside, 0);
});

await t('M-1: 15번 기다려도 거울이 따라오지 않으면 보내지 않고 준비 실패 — 사유는 lagReason(mirror_lag)로 바꾼다(로그인용 문장의 registry_unpublished 가 아니다), lagReason 이 없으면 그대로', async () => {
  { const { s, core, opts } = fake({ answers: [LAG] });
    const r = await prepareAndRelay(core, { ...opts, lagReason: 'mirror_lag' });
    assert.equal(r.outcome, 'prepare'); assert.equal(r.p.status, 503); assert.equal(r.p.body.reason, 'mirror_lag'); assert.equal(r.relay, null);
    assert.equal(s.prepares.length, 1 + REGISTRY_WAIT_TRIES); assert.equal(REGISTRY_WAIT_TRIES, 15); assert.equal(s.sends.length, 0); assert.equal(s.sendings, 0); }
  { const { core, opts } = fake({ answers: [LAG] });
    const r = await prepareAndRelay(core, opts);
    assert.equal(r.outcome, 'prepare'); assert.equal(r.p.body.reason, 'registry_unpublished'); }
});

await t('retry false(래퍼가 아닌 /user): 기다리지도 다시 하지도 않는다 — 503 은 그대로, 정직한 경합의 relay_gas 도 그대로', async () => {
  { const { s, core, opts } = fake({ answers: [LAG] });
    const r = await prepareAndRelay(core, { ...opts, retry: false, lagReason: 'mirror_lag' });
    assert.equal(r.outcome, 'prepare'); assert.equal(r.p.body.reason, 'registry_unpublished'); assert.equal(s.prepares.length, 1); assert.deepEqual(s.slept, []); }
  { const { s, core, opts } = fake({ answers: [OK()], relays: [RACE] });
    const r = await prepareAndRelay(core, { ...opts, retry: false });
    assert.equal(r.outcome, 'relay'); assert.equal(r.relay, RACE); assert.equal(s.sends.length, 1); assert.equal(s.reproves, 0); }
});

await t('D10: 표시 없이 보낸 거래에 400 relay_gas + StaleRegistryRoot(정직한 경합) → 한 번 다시 준비(confirm false)해 보낸다 — 같은 범위 안', async () => {
  const { s, core, opts } = fake({ answers: [OK()], relays: [RACE, SENT] });
  const r = await prepareAndRelay(core, opts);
  assert.equal(r.outcome, 'relay'); assert.equal(r.relay, SENT);
  assert.deepEqual(s.prepares, [true, false]); assert.equal(s.sends.length, 2); assert.equal(s.reproves, 1); assert.equal(s.sendings, 2, "다시 보낼 때 보내는 중 표시가 다시 나오지 않았다"); assert.equal(s.scopes, 1); assert.equal(s.outside, 0);
});

await t('M-8(a): D10 의 둘째도 relay_gas + StaleRegistryRoot 면 셋째는 없다 — 지금의 실패(둘째 답)로 끝난다', async () => {
  const second = { ...RACE, n: 2 };
  const { s, core, opts } = fake({ answers: [OK()], relays: [RACE, second, SENT] });
  const r = await prepareAndRelay(core, opts);
  assert.equal(r.outcome, 'relay'); assert.equal(r.relay, second, '둘째 답이 결과가 아니다'); assert.equal(s.sends.length, 2); assert.equal(s.prepares.length, 2); assert.equal(s.reproves, 1);
});

// 2026-12-22(사용자 결정 D3): 첫 경합은 지금처럼 조용히 다시 하고, 둘째 시도에는 표시(expectReject: StaleRegistryRoot)를 단다 — 둘째도 경합이면 서비스가 그 거래를 실제로 내서
// 계정이 거절한다({ ok: true, txHash, rejected }). 둘째가 통과할 거래면 서비스는 표시와 상관없이 보통 거래로 낸다(표시는 되돌림 갈래에서만 본다)
await t('D3: 다시 보내는 둘째 시도에는 표시(expectReject: StaleRegistryRoot)를 단다 — 첫 시도에는 없다, 준비 답(p.body)도 그 표시를 싣는다', async () => {
  const REJ = { ok: true, txHash: '0x' + 'bb'.repeat(32), rejected: 'StaleRegistryRoot' };
  const { s, core, opts } = fake({ answers: [OK()], relays: [RACE, REJ] });
  const r = await prepareAndRelay(core, opts);
  assert.equal(r.outcome, 'relay'); assert.equal(r.relay, REJ);
  assert.equal(s.sends.length, 2); assert.equal(s.sends[0].expectReject, undefined, '첫 시도에 표시를 달았다');
  assert.equal(s.sends[1].expectReject, 'StaleRegistryRoot', `둘째 시도에 표시가 없다: ${JSON.stringify(s.sends[1])}`);
  assert.equal(r.p.body.expectReject, 'StaleRegistryRoot');
});

await t('M-8(b): 표시(expectReject)를 실은 거래의 relay_gas + StaleRegistryRoot 는 다시 하지 않는다("그 세션 키가 이 서비스에 로그인한 적이 없다")', async () => {
  const { s, core, opts } = fake({ answers: [OK({ expectReject: 'StaleRegistryRoot' })], relays: [RACE, SENT] });
  const r = await prepareAndRelay(core, opts);
  assert.equal(r.outcome, 'relay'); assert.equal(r.relay, RACE); assert.equal(s.sends.length, 1); assert.equal(s.prepares.length, 1); assert.equal(s.reproves, 0);
});

await t('다른 이름의 relay_gas(NonceMismatch 등)·그 밖의 거절은 다시 하지 않는다', async () => {
  for (const rel of [{ ok: false, reason: 'relay_gas', detail: 'NonceMismatch' }, { ok: false, reason: 'relay_rate_limited' }]) {
    const { s, core, opts } = fake({ answers: [OK()], relays: [rel, SENT] });
    const r = await prepareAndRelay(core, opts);
    assert.equal(r.relay, rel); assert.equal(s.sends.length, 1); assert.equal(s.reproves, 0);
  }
});

await t('D10 의 다시 준비도 거울을 기다린다 — 기다린 뒤 보낸다', async () => {
  const { s, core, opts } = fake({ answers: [OK(), LAG, OK()], relays: [RACE, SENT] });
  const r = await prepareAndRelay(core, opts);
  assert.equal(r.outcome, 'relay'); assert.equal(r.relay, SENT); assert.deepEqual(s.prepares, [true, false, false]); assert.deepEqual(s.waits, [0]); assert.equal(s.sends.length, 2);
});

await t('사용자가 그만두면(prepareOnce → null) denied — 처음에도, 다시 준비할 때도; 준비가 다른 까닭으로 실패하면 prepare(보내지 않는다)', async () => {
  { const { s, core, opts } = fake({ answers: [null] }); const r = await prepareAndRelay(core, opts); assert.equal(r.outcome, 'denied'); assert.equal(s.sends.length, 0); }
  { const { core, opts } = fake({ answers: [OK(), null], relays: [RACE] }); const r = await prepareAndRelay(core, opts); assert.equal(r.outcome, 'denied'); }
  { const fail = { status: 403, body: { reason: 'revoked' } }; const { s, core, opts } = fake({ answers: [fail] }); const r = await prepareAndRelay(core, opts); assert.equal(r.outcome, 'prepare'); assert.equal(r.p, fail); assert.equal(s.sends.length, 0); }
  { const c = { status: 423, cancelled: true, body: {} }; const { core, opts } = fake({ answers: [c] }); const r = await prepareAndRelay(core, opts); assert.equal(r.outcome, 'prepare'); assert.equal(r.p.cancelled, true); }
});

await t('중계 호출이 던지면 relay_unavailable(thrown) — 다시 하지 않는다', async () => {
  const { s, core, opts } = fake({ answers: [OK()], relays: [() => { throw new Error('fetch failed'); }, SENT] });
  const r = await prepareAndRelay(core, opts);
  assert.equal(r.outcome, 'relay'); assert.deepEqual(r.relay, { ok: false, reason: 'relay_unavailable', detail: 'fetch failed', thrown: true }); assert.equal(s.sends.length, 1);
});

// 2026-12-19(이상행동 점검 B#5): 중계의 답이 JSON 이 아니면(앞단의 HTML 502 등) 두 화면이 같은 사유 relay_unavailable 로 — 그전에는 승인 창은 internal, /user 는 사유 없음
await t('B#5 relayAnswer: JSON 이 아니거나 객체가 아닌 답은 relay_unavailable(HTTP 상태를 detail 에), 객체 JSON 은 그대로', async () => {
  const tx = await import('../mode3/user/tx_relay.js');
  assert.equal(typeof tx.relayAnswer, 'function', 'relayAnswer 가 없다');
  const res = (body, status = 502) => new Response(body, { status, headers: { 'Content-Type': 'text/html' } });
  assert.deepEqual(await tx.relayAnswer(res('<html>bad gateway</html>')), { ok: false, reason: 'relay_unavailable', detail: 'HTTP 502' });
  assert.deepEqual(await tx.relayAnswer(res('null', 200)), { ok: false, reason: 'relay_unavailable', detail: 'HTTP 200' });
  assert.deepEqual(await tx.relayAnswer(res(JSON.stringify(SENT), 200)), SENT);
});

if (fails) { console.log(`\n${fails} 실패`); process.exit(1); }
console.log('\n모두 통과');
