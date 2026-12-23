// tests/test_mode3_race_result.mjs — /user "거래와 끝내기를 함께 보내기" 결과 칸에서 거래가 통과한 줄의 문장 고르기(mode3/user/race_result.js).
// 2026-12-24 고치기 F13(재검토 I-1): 누르기 전에 세션이 이미 끝나 있었으면(endedBefore = 계정에 적힌 c) "그때는 세션이 끝나 있지 않았습니다"(_first)를 말하지 않는다.
// 그 문장은 끝나 있지 않았음을 읽었을 때(endedBefore === false)만, 못 읽었으면(null) 중립. DOM·체인 없이 돈다. node tests/test_mode3_race_result.mjs
import assert from 'node:assert/strict';
import { raceTxOkLine } from '../mode3/user/race_result.js';

let fails = 0; function t(n, f) { try { f(); console.log('ok   -', n); } catch (e) { fails++; console.log('FAIL -', n, '\n      ', e.stack ?? e.message); } }
const b = (o) => ({ n: '5', c: '5', first: 'tx', endedBefore: false, ...o });

t('누르기 전에 끝나 있었으면(endedBefore = 적힌 c) 거래가 통과한 줄은 _prior — 끝내기가 통과하고 거래가 먼저여도, 끝내기가 거절돼도', () => {
  assert.deepEqual(raceTxOkLine(b({ endedBefore: '6' }), { ok: true }), { key: 'wallet_race_tx_ok_prior', vars: { n: '5', c0: '6' } });
  assert.deepEqual(raceTxOkLine(b({ endedBefore: '6', n: '5', c: '6' }), { ok: false, rejected: 'SessionAlreadyEnded' }), { key: 'wallet_race_tx_ok_prior', vars: { n: '5', c0: '6' } });
  assert.deepEqual(raceTxOkLine(b({ endedBefore: '6', first: 'end' }), { ok: true }), { key: 'wallet_race_tx_ok_prior', vars: { n: '5', c0: '6' } });
});
t('살아 있던 세션(endedBefore false)·끝내기 통과·거래 먼저·n = c → _first', () => {
  assert.deepEqual(raceTxOkLine(b({}), { ok: true }), { key: 'wallet_race_tx_ok_first', vars: {} });
});
t('끝나 있었는지 못 읽었으면(endedBefore null) 같은 조건에서도 중립 _ok', () => {
  assert.deepEqual(raceTxOkLine(b({ endedBefore: null }), { ok: true }), { key: 'wallet_race_tx_ok', vars: {} });
  assert.deepEqual(raceTxOkLine(b({ endedBefore: undefined }), { ok: true }), { key: 'wallet_race_tx_ok', vars: {} });
});
t('살아 있던 세션·끝내기 통과·n < c → _below(순서와 무관)', () => {
  assert.deepEqual(raceTxOkLine(b({ c: '6' }), { ok: true }), { key: 'wallet_race_tx_ok_below', vars: { n: '5', c: '6' } });
  assert.deepEqual(raceTxOkLine(b({ c: '6', first: 'end' }), { ok: true }), { key: 'wallet_race_tx_ok_below', vars: { n: '5', c: '6' } });
});
t('그 밖(끝내기 실패·끝내기가 먼저인데 n = c 등)은 중립 _ok', () => {
  assert.deepEqual(raceTxOkLine(b({}), { ok: false, rejected: 'BadSignature' }), { key: 'wallet_race_tx_ok', vars: {} });
  assert.deepEqual(raceTxOkLine(b({ first: 'end' }), { ok: true }), { key: 'wallet_race_tx_ok', vars: {} });
  assert.deepEqual(raceTxOkLine(b({ first: null }), { ok: true }), { key: 'wallet_race_tx_ok', vars: {} });
});

console.log(fails ? `\n${fails} FAIL` : '\nall ok');
process.exit(fails ? 1 : 0);
