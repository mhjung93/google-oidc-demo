// tests/test_mode3_race_result.mjs — /user "거래와 끝내기를 함께 보내기" 결과 칸에서 거래가 통과한 줄의 문장 고르기(mode3/user/race_result.js).
// 2026-12-24 고치기 F13(재검토 I-1): 누르기 전에 세션이 이미 끝나 있었으면(endedBefore = 계정에 적힌 c) "그때는 세션이 끝나 있지 않았습니다"(_first)를 말하지 않는다.
// 그 문장은 끝나 있지 않았음을 읽었을 때(endedBefore === false)만, 못 읽었으면(null) 중립. DOM·체인 없이 돈다. node tests/test_mode3_race_result.mjs
import assert from 'node:assert/strict';
import { raceTxOkLine, raceLines, sentOf, raceRecordOf, raceSummary } from '../mode3/user/race_result.js';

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

// ---- 2026-12-24 셀프 피드백 고치기 G2·G3·G11: 결과 칸 전체의 줄 고르기(raceLines) ----
// 한쪽이 나가지 않은 판(서비스가 "내지 않았다" 고 답함 — 해시 없는 거절)·답을 받지 못한 판(나갔는지 모름)·둘 다 실린 판을 가른다. 줄 = { key, vars, tail? }, vars·tail 의 값은 글자 또는
// 화면이 푸는 조각({ word } · { t, vars } · { reason } · { relayGas } · { rejectedWhy } · { inner } · { lane }).
const H1 = '0x' + '1'.repeat(64), H2 = '0x' + '2'.repeat(64);
const minedTx = (o = {}) => ({ ok: true, status: 1, sent: 'yes', txHash: H1, blockNumber: 10, txIndex: 0, lane: 'n2', rejected: null, ...o });
const minedEnd = (o = {}) => ({ ok: true, status: 200, sent: 'yes', txHash: H2, blockNumber: 9, txIndex: 0, lane: 'n3', rejected: null, atNonce: '6', ended: true, ...o });
const unsentTx = (reason, o = {}) => ({ ok: false, sent: 'no', reason, txHash: null, blockNumber: null, txIndex: null, lane: null, rejected: null, ...o });
const keys = (ls) => ls.map((l) => l.key);
const lineOf = (ls, prefix) => ls.find((l) => l.key.startsWith(prefix));

t('sentOf: 코어가 실은 sent 를 따르고, 없으면 해시로(있으면 yes, 없으면 unknown — "보내지 않았다" 를 짐작하지 않는다)', () => {
  assert.equal(sentOf({ sent: 'no', txHash: null }), 'no');
  assert.equal(sentOf({ sent: 'unknown' }), 'unknown');
  assert.equal(sentOf({ txHash: H1 }), 'yes');
  assert.equal(sentOf({ txHash: null }), 'unknown');
});
t('둘 다 실린 판(지금 문장 그대로): 첫 줄 "끝내기의 c = …, 함께 보낸 거래의 nonce = …" · 먼저 채굴된 것 · 거래 통과 · 끝내기 적힘 · 낸 길 — 열린 자리 줄 없음', () => {
  const ls = raceLines({ n: '5', c: '6', first: 'end', endedBefore: false, tx: minedTx(), end: minedEnd() });
  assert.deepEqual(keys(ls), ['wallet_race_line_c', 'wallet_race_line_first', 'wallet_race_tx_ok_below', 'wallet_race_end_ok', 'wallet_race_lanes']);
  assert.deepEqual(ls[0].vars, { c: '6', n: '5' });
  assert.deepEqual(ls[1].vars, { first: { word: 'end' }, b1: 9, i1: 0, second: { word: 'tx' }, b2: 10, i2: 0 });
  assert.deepEqual(ls[3].vars, { c: '6' });
  assert.deepEqual(ls[4].vars, { tx: { lane: 'n2' }, end: { lane: 'n3' } });
});
t('H1 — relay_gas(서비스가 거래를 내지 않았다)·끝내기는 실림·c = n + 1: 첫 줄은 "함께 보낸" 이 아니고, 순서가 없고, 거래는 "보내지 않았습니다" + relay_gas 의 세 까닭(detail), nonce n 의 자리가 열려 있다', () => {
  const ls = raceLines({ n: '5', c: '6', first: null, endedBefore: false, tx: unsentTx('relay_gas', { detail: 'gas 3768374 > cap 1200000' }), end: minedEnd() });
  assert.deepEqual(keys(ls), ['wallet_race_line_c_plain', 'wallet_race_first_none', 'wallet_race_tx_unsent', 'wallet_race_end_ok', 'wallet_race_open_slot', 'wallet_race_lanes']);
  assert.deepEqual(ls[1].vars, { side: { word: 'tx' } });
  assert.deepEqual(ls[2].vars, { why: { relayGas: 'gas 3768374 > cap 1200000' } });
  assert.deepEqual(ls[4].vars, { n: '5', c: '6' });
  assert.deepEqual(ls[5].vars, { tx: { lane: null }, end: { lane: 'n3' } });
});
t('relay_gas·끝내기 실림·c = n: 자리 줄 없음(c 가 n 이라 nonce n 도 막힌다)', () => {
  const ls = raceLines({ n: '5', c: '5', first: null, tx: unsentTx('relay_gas', { detail: 'x' }), end: minedEnd({ atNonce: '5' }) });
  assert.equal(lineOf(ls, 'wallet_race_open_slot'), undefined);
});
t('서비스가 내려감(두 쪽 rp_unreachable — 답을 받지 못함): "보내지 않았다" 고 하지 않는다 — 나갔는지 알 수 없다, 순서도 알 수 없다', () => {
  const unk = (o) => ({ ok: false, sent: 'unknown', reason: 'rp_unreachable', txHash: null, blockNumber: null, txIndex: null, lane: null, rejected: null, ...o });
  const ls = raceLines({ n: '5', c: '6', first: null, tx: unk(), end: unk() });
  assert.deepEqual(keys(ls), ['wallet_race_line_c_plain', 'wallet_race_first_unknown_both', 'wallet_race_tx_unknown', 'wallet_race_end_unknown']);
  assert.deepEqual(ls[2].vars, { why: { reason: 'rp_unreachable' } });
  assert.equal(keys(ls).some((k) => /unsent|open_slot|none/.test(k)), false);
});
t('한쪽만 답을 받지 못함(거래 rp_unreachable·끝내기 실림): 순서는 "거래가 나갔는지 알 수 없어 …", 자리 줄은 없다(나갔을 수 있다)', () => {
  const ls = raceLines({ n: '5', c: '6', first: null, tx: { ok: false, sent: 'unknown', reason: 'rp_unreachable', txHash: null, blockNumber: null, txIndex: null, lane: null, rejected: null }, end: minedEnd() });
  assert.deepEqual(keys(ls).slice(0, 4), ['wallet_race_line_c_plain', 'wallet_race_first_unknown_sent', 'wallet_race_tx_unknown', 'wallet_race_end_ok']);
  assert.deepEqual(ls[1].vars, { side: { word: 'tx' } });
  assert.equal(lineOf(ls, 'wallet_race_open_slot'), undefined);
});
t('분당 한도(끝내기만 relay_rate_limited — 내지 않았다)·거래는 통과: 끝내기 "보내지 않았습니다" + 사유, 순서 없음(끝내기 쪽)', () => {
  const ls = raceLines({ n: '5', c: '6', first: null, endedBefore: false, tx: minedTx(), end: { ok: false, status: 429, sent: 'no', reason: 'relay_rate_limited', txHash: null, blockNumber: null, txIndex: null, lane: null, rejected: null } });
  assert.deepEqual(keys(ls).slice(0, 4), ['wallet_race_line_c_plain', 'wallet_race_first_none', 'wallet_race_tx_ok', 'wallet_race_end_unsent']);
  assert.deepEqual(ls[1].vars, { side: { word: 'end' } });
  assert.deepEqual(ls[3].vars, { why: { reason: 'relay_rate_limited' } });
});
t('둘 다 내지 않음: "둘 다 보내지 않아 채굴 순서가 없습니다"', () => {
  const ls = raceLines({ n: '5', c: '6', first: null, tx: unsentTx('trace_required'), end: { ok: false, sent: 'no', reason: 'session_end_unknown', txHash: null, blockNumber: null, txIndex: null, lane: null, rejected: null } });
  assert.deepEqual(keys(ls).slice(0, 4), ['wallet_race_line_c_plain', 'wallet_race_first_none_both', 'wallet_race_tx_unsent', 'wallet_race_end_unsent']);
});
t('G3 — 경합 길 하나가 내려감(race_lane_unavailable, lane n2): 거래 "노드 2 에 닿지 못해 보내지 않았습니다" — 끝내기 쪽(n3)도 같은 꼴', () => {
  const ls = raceLines({ n: '5', c: '6', first: null, tx: unsentTx('race_lane_unavailable', { laneDown: 'n2' }), end: minedEnd() });
  assert.deepEqual(lineOf(ls, 'wallet_race_tx_'), { key: 'wallet_race_tx_lane_down', vars: { node: { t: 'wallet_race_lane_n2' } } });
  const le = raceLines({ n: '5', c: '6', first: null, tx: minedTx(), end: { ok: false, sent: 'no', reason: 'race_lane_unavailable', laneDown: 'n3', txHash: null, blockNumber: null, txIndex: null, lane: null, rejected: null } });
  assert.deepEqual(lineOf(le, 'wallet_race_end_'), { key: 'wallet_race_end_lane_down', vars: { node: { t: 'wallet_race_lane_n3' } } });
});
t('L1 — 체인 거절 줄: 뜻 문장(rejectedWhy)을 붙이고, 이름을 못 읽었으면 "이름 모름", 확인하지 못한 이름은 확정처럼 쓰지 않는다', () => {
  const r = (tx) => lineOf(raceLines({ n: '5', c: '6', first: 'tx', tx, end: minedEnd() }), 'wallet_race_tx_');
  assert.deepEqual(r(minedTx({ ok: false, status: 0, rejected: 'Expired' })), { key: 'wallet_race_tx_rejected', vars: { name: 'Expired' }, tail: [{ rejectedWhy: 'Expired' }] });
  assert.deepEqual(r(minedTx({ ok: false, status: 0, rejected: 'unknown' })), { key: 'wallet_race_tx_rejected', vars: { name: { t: 'tx_status_rejected_unnamed' } }, tail: [{ rejectedWhy: 'unknown' }] });
  assert.deepEqual(r(minedTx({ ok: false, status: 0, rejected: null, rejectedUnconfirmed: 'SessionBounded' })), { key: 'wallet_race_tx_failed', vars: { why: { t: 'tx_rejected_name_unconfirmed', vars: { name: 'SessionBounded' } } } });
  // 끝내기가 먼저 실려 SessionBounded — 그 판의 까닭 문장(지금 문장)
  const b = lineOf(raceLines({ n: '5', c: '5', first: 'end', tx: minedTx({ ok: false, status: 0, rejected: 'SessionBounded' }), end: minedEnd({ atNonce: '5' }) }), 'wallet_race_tx_');
  assert.deepEqual(b, { key: 'wallet_race_tx_rejected', vars: { name: 'SessionBounded' }, tail: [{ t: 'wallet_race_tx_bounded_first', vars: { c: '5', n: '5' } }] });
});
t('L1 — 끝내기 거절: SessionAlreadyEnded 는 다시 읽은 세션이 끝나 있을 때만 그 까닭(c = 적힌 값), 다른 이름은 뜻 문장', () => {
  const e = (end) => lineOf(raceLines({ n: '5', c: '6', first: 'tx', tx: minedTx(), end }), 'wallet_race_end_');
  assert.deepEqual(e(minedEnd({ ok: false, status: 409, rejected: 'SessionAlreadyEnded', atNonce: '4', ended: true })), { key: 'wallet_race_end_rejected', vars: { name: 'SessionAlreadyEnded' }, tail: [{ t: 'tx_revert_SessionAlreadyEnded', vars: { n: '4' } }] });
  assert.deepEqual(e(minedEnd({ ok: false, status: 409, rejected: 'SessionAlreadyEnded', atNonce: undefined, ended: null })), { key: 'wallet_race_end_rejected', vars: { name: 'SessionAlreadyEnded' }, tail: [] });
  assert.deepEqual(e(minedEnd({ ok: false, status: 409, rejected: 'BadSignature', ended: false })), { key: 'wallet_race_end_rejected', vars: { name: 'BadSignature' }, tail: [{ rejectedWhy: 'BadSignature' }] });
});
t('L2 — 끝내기 거절인데 그 거래를 체인에서 확인하지 못함(해시 없음): "체인에서 확인하지 못했습니다" 계열(이름 있음·없음)', () => {
  const e = (end) => lineOf(raceLines({ n: '5', c: '6', first: null, tx: minedTx(), end }), 'wallet_race_end_');
  const base = { ok: false, status: 409, sent: 'yes', txHash: null, blockNumber: null, txIndex: null, lane: 'n3' };
  assert.deepEqual(e({ ...base, rejected: 'SessionAlreadyEnded' }), { key: 'wallet_race_end_failed', vars: { why: { t: 'wallet_session_end_rejected_unseen', vars: { name: 'SessionAlreadyEnded' } } } });
  assert.deepEqual(e({ ...base, rejected: 'unknown' }), { key: 'wallet_race_end_failed', vars: { why: { t: 'wallet_session_end_rejected_unseen_unnamed', vars: { name: 'unknown' } } } });
});
t('L4 — 거래는 나갔고(해시) 결과를 읽지 못함(tx_record_failed·tx_pending): "영수증 기록에 실패" 가 아니라 "보냈지만 결과를 아직 읽지 못했습니다"', () => {
  for (const reason of ['tx_record_failed', 'tx_pending']) {
    const ls = raceLines({ n: '5', c: '6', first: null, tx: { ok: null, sent: 'yes', reason, txHash: H1, blockNumber: null, txIndex: null, lane: 'n2', rejected: null }, end: minedEnd() });
    assert.deepEqual(lineOf(ls, 'wallet_race_tx_'), { key: 'wallet_race_tx_sent_unread' });
    assert.equal(ls[0].key, 'wallet_race_line_c', '나간 거래 — 첫 줄은 그대로');
    assert.equal(ls[1].key, 'wallet_race_first_unknown', '둘 다 나갔지만 하나의 자리를 모른다 — 지금 문장');
  }
});
t('계정 안 호출 실패(status 1)는 지금 줄 그대로', () => {
  const ls = raceLines({ n: '5', c: '6', first: 'tx', tx: minedTx({ ok: false, status: 1, inner: 'transfer_failed', innerText: null }), end: minedEnd() });
  assert.deepEqual(lineOf(ls, 'wallet_race_tx_'), { key: 'wallet_race_tx_inner', vars: { why: { inner: 'transfer_failed', text: null } } });
});

// ---- 2026-12-24 사용자 결정 D2("같은 순간에 내기 + 판 표"): 서비스가 두 거래를 같은 순간에 냈는가(met) 줄 · 판 기록(raceRecordOf) · 요약(raceSummary) ----
t('D2 — 두 쪽이 다 met: true 면 "같은 순간에 냈습니다" 줄(낸 길과 함께), 한쪽이라도 met: false 면 "따로 냈습니다", met 이 없으면(옛 서비스) 낸 길 줄 그대로', () => {
  const both = (m1, m2) => raceLines({ n: '5', c: '6', first: 'end', endedBefore: false, tx: minedTx({ met: m1 }), end: minedEnd({ met: m2 }) });
  assert.deepEqual(both(true, true).at(-1), { key: 'wallet_race_met', vars: { tx: { lane: 'n2' }, end: { lane: 'n3' } } });
  assert.deepEqual(both(true, false).at(-1), { key: 'wallet_race_not_met', vars: { tx: { lane: 'n2' }, end: { lane: 'n3' } } });
  assert.deepEqual(both(false, false).at(-1), { key: 'wallet_race_not_met', vars: { tx: { lane: 'n2' }, end: { lane: 'n3' } } });
  assert.deepEqual(both(undefined, undefined).at(-1), { key: 'wallet_race_lanes', vars: { tx: { lane: 'n2' }, end: { lane: 'n3' } } });
  // 한쪽이 나가지 않았으면 만남을 말하지 않는다 — 낸 길 줄
  const ls = raceLines({ n: '5', c: '6', first: null, tx: unsentTx('relay_gas', { detail: 'x', met: false }), end: minedEnd({ met: false }) });
  assert.equal(ls.at(-1).key, 'wallet_race_lanes');
});
t('D2 — 판 기록 한 줄(raceRecordOf): 시각·서비스·n·c·고른 c·먼저 채굴된 것·만남·두 쪽의 결과(통과/거절+이름/보내지 않음/모름)·해시', () => {
  const at = '2026-12-24T01:00:00.000Z', meta = { at, svc: 'zkONE', arid: '77' };
  const r1 = raceRecordOf({ n: '5', c: '5', cMode: 'now', first: 'end', tx: minedTx({ ok: false, status: 0, rejected: 'SessionBounded', met: true }), end: minedEnd({ atNonce: '5', met: true }) }, meta);
  assert.deepEqual(r1, { at, svc: 'zkONE', arid: '77', n: '5', c: '5', cMode: 'now', first: 'end', met: true, prior: null,
    tx: { outcome: 'rejected', name: 'SessionBounded', hash: H1 }, end: { outcome: 'recorded', name: null, hash: H2, c: '5' } });
  const r2 = raceRecordOf({ n: '5', c: '6', cMode: 'next', first: 'tx', tx: minedTx({ met: true }), end: minedEnd({ met: false }) }, meta);
  assert.deepEqual([r2.tx.outcome, r2.end.outcome, r2.met, r2.first], ['passed', 'recorded', false, 'tx']);
  const r3 = raceRecordOf({ n: '5', c: '6', cMode: 'next', first: null, tx: unsentTx('relay_gas'), end: { ok: false, sent: 'unknown', reason: 'rp_unreachable', txHash: null, rejected: null } }, meta);
  assert.deepEqual([r3.tx, r3.end.outcome, r3.met], [{ outcome: 'unsent', name: null, hash: null }, 'unknown', null]);
  const r4 = raceRecordOf({ n: '5', c: '6', cMode: 'next', first: null, tx: { ok: null, sent: 'yes', reason: 'tx_record_failed', txHash: H1 }, end: minedEnd({ ok: false, status: 409, rejected: 'SessionAlreadyEnded' }) }, meta);
  assert.deepEqual([r4.tx, r4.end.outcome, r4.end.name], [{ outcome: 'unknown', name: null, hash: H1 }, 'rejected', 'SessionAlreadyEnded']);
  // 확인하지 못한 이름은 이름 없이(확정처럼 쓰지 않는다), 안쪽 호출만 실패한 거래는 계정이 받은 거래(inner)
  assert.deepEqual(raceRecordOf({ n: '5', c: '6', cMode: 'next', first: 'tx', tx: minedTx({ ok: false, status: 0, rejected: null, rejectedUnconfirmed: 'Expired' }), end: minedEnd() }, meta).tx, { outcome: 'rejected', name: null, hash: H1 });
  assert.equal(raceRecordOf({ n: '5', c: '6', cMode: 'next', first: 'tx', tx: minedTx({ ok: false, status: 1, inner: 'transfer_failed' }), end: minedEnd() }, meta).tx.outcome, 'inner');
});
t('D2 — 요약(raceSummary): 고른 c 마다 판 수·거래 통과(계정이 받음 — 안쪽 호출 실패 포함)·거절·보내지 않음·모름을 기록에서 센 값으로', () => {
  const rec = (cMode, outcome) => ({ cMode, tx: { outcome } });
  const s = raceSummary([rec('now', 'passed'), rec('now', 'rejected'), rec('now', 'rejected'), rec('now', 'unknown'), rec('next', 'passed'), rec('next', 'inner'), rec('next', 'unsent')]);
  assert.deepEqual(s, { now: { total: 4, passed: 1, rejected: 2, unsent: 0, unknown: 1, prior: 0 }, next: { total: 3, passed: 2, rejected: 0, unsent: 1, unknown: 0, prior: 0 } });
  assert.deepEqual(raceSummary([]), { now: { total: 0, passed: 0, rejected: 0, unsent: 0, unknown: 0, prior: 0 }, next: { total: 0, passed: 0, rejected: 0, unsent: 0, unknown: 0, prior: 0 } });
  assert.deepEqual(raceSummary(null), raceSummary([]));
});
// 2026-12-24 셀프 피드백(화면 갈무리 확인): 누르기 전에 이미 끝나 있던 세션에서 낸 판은 거래의 결과가 그때 적혀 있던 c0 에 먼저 달려 있다(n ≥ c0 이면 고른 c·채굴 순서와 관계없이 거절) —
// 기록에 그 c 를 싣고(prior), 요약의 판 수·통과·거절에 넣지 않고 따로 센다. 그전에는 "c = n + 1: 2판 — 거래 통과 1 · 거절 1" 처럼 섞여 "c = n + 1 은 늘 통과" 가 흐려졌다.
t('끝난 세션의 판 — 기록은 그때 적혀 있던 c(prior)를 싣는다: endedBefore 가 글자열일 때만, 살아 있었거나(false)·못 읽었으면(null) null', () => {
  const meta = { at: '2026-12-24T01:00:00.000Z', svc: 'zkONE', arid: '77' };
  const of = (endedBefore) => raceRecordOf({ n: '1', c: '2', cMode: 'next', first: 'end', endedBefore, tx: minedTx({ ok: false, status: 0, rejected: 'SessionBounded' }), end: minedEnd({ ok: false, status: 409, rejected: 'SessionAlreadyEnded' }) }, meta);
  assert.equal(of('1').prior, '1');
  assert.equal(of(false).prior, null);
  assert.equal(of(null).prior, null);
  assert.equal(of(undefined).prior, null);
});
t('끝난 세션의 판 — 요약은 그 판을 판 수·통과·거절에 넣지 않고 prior 로 따로 센다(prior 가 없는 옛 기록은 그대로 센다)', () => {
  const rec = (cMode, outcome, prior) => ({ cMode, tx: { outcome }, ...(prior === undefined ? {} : { prior }) });
  const s = raceSummary([rec('next', 'passed', null), rec('next', 'rejected', '1'), rec('next', 'passed', '9'), rec('now', 'rejected', null), rec('now', 'unsent', '3'), rec('now', 'passed')]);
  assert.deepEqual(s, { now: { total: 2, passed: 1, rejected: 1, unsent: 0, unknown: 0, prior: 1 }, next: { total: 1, passed: 1, rejected: 0, unsent: 0, unknown: 0, prior: 2 } });
});

console.log(fails ? `\n${fails} FAIL` : '\nall ok');
process.exit(fails ? 1 : 0);
