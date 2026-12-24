// mode3/user/race_result.js — /user "거래와 끝내기를 함께 보내기" 결과 칸(ui.js renderRaceResult)의 줄 고르기. DOM 없는 순수 함수(tests/test_mode3_race_result.mjs).
// 2026-12-24 고치기 F13(재검토 I-1): 누르기 전에 세션이 이미 끝나 있었으면(b.endedBefore = 계정에 적혀 있던 c 의 10진 글자열) 그 사실을 말한다 — c 는 낮추기만 되므로
// 거래가 통과했으면 채굴된 순간의 c ≤ c0 이고 n < 그 c 다(어느 순서·끝내기 결과에서도 n < c0). "그때는 세션이 끝나 있지 않았습니다"(_first)는 끝나 있지 않았음을 읽었을 때만.
// 2026-12-24 셀프 피드백 고치기 G2·G3·G11: 결과 칸 전체를 여기서 고른다(raceLines). 한쪽이 나가지 않은 판을 세 경우로 가른다 —
//   (가) 서비스가 "내지 않았다" 고 답한 쪽(해시 없는 거절: relay_gas·relay_rate_limited·trace_required·race_lane_unavailable …, 코어의 sent 'no'): "보내지 않았습니다"
//   (나) 답을 받지 못한 쪽(rp_unreachable·상한 넘김·읽을 수 없는 답 — sent 'unknown'): 나갔는지 알 수 없다("보내지 않았다" 고 하지 않는다)
//   (다) 둘 다 나간 판: 그전 문장 그대로("끝내기의 c = …, 함께 보낸 거래의 nonce = …").
// 줄 = { key, vars, tail? } — vars·tail 의 값은 글자이거나 화면이 푸는 조각: { word: 'tx'|'end' } · { t: 문구 키, vars } · { reason } · { relayGas: detail } · { rejectedWhy: 이름 } ·
// { inner, text } · { lane }. 화면(ui.js)은 tail 을 공백으로 이어 붙인다.

/** b = sendWithEnd 의 답 본문({ n, c, first, endedBefore }), end = 끝내기 쪽({ ok }) → { key, vars }. 거래가 통과한 때(tx.ok === true)만 부른다. */
export function raceTxOkLine(b, end) {
  if (typeof b.endedBefore === 'string') return { key: 'wallet_race_tx_ok_prior', vars: { n: b.n, c0: b.endedBefore } };
  if (end?.ok === true && BigInt(b.n) < BigInt(b.c)) return { key: 'wallet_race_tx_ok_below', vars: { n: b.n, c: b.c } };
  if (end?.ok === true && b.first === 'tx' && b.endedBefore === false) return { key: 'wallet_race_tx_ok_first', vars: {} };
  return { key: 'wallet_race_tx_ok', vars: {} };
}

/** 한쪽(거래·끝내기)이 나갔는가 — 'yes' | 'no'(서비스가 내지 않았다고 답했다) | 'unknown'(답을 받지 못했다). 코어가 sent 를 싣는다. 없으면 해시로만 — 해시가 없어도 "보내지 않았다" 를 짐작하지 않는다. */
export const sentOf = (x) => (x?.sent === 'yes' || x?.sent === 'no' || x?.sent === 'unknown' ? x.sent : x?.txHash ? 'yes' : 'unknown');

/** 내지 않은 쪽의 줄 — 경합 길의 노드에 닿지 못했으면 그 노드 이름, relay_gas 는 서비스 답의 detail 로 세 까닭을 가른다(Demo.relayGasSummary). */
function unsentLine(side, x) {
  if (x.reason === 'race_lane_unavailable' && (x.laneDown === 'n2' || x.laneDown === 'n3')) return { key: `wallet_race_${side}_lane_down`, vars: { node: { t: `wallet_race_lane_${x.laneDown}` } } };
  return { key: `wallet_race_${side}_unsent`, vars: { why: side === 'tx' && x.reason === 'relay_gas' ? { relayGas: x.detail ?? null } : { reason: x.reason ?? null } } };
}

function firstLine(b, st, se) {
  const { tx, end } = b;
  if (b.first === 'tx' || b.first === 'end') {
    const [x, y] = b.first === 'tx' ? [tx, end] : [end, tx];
    return { key: 'wallet_race_line_first', vars: { first: { word: b.first }, b1: x.blockNumber, i1: x.txIndex, second: { word: b.first === 'tx' ? 'end' : 'tx' }, b2: y.blockNumber, i2: y.txIndex } };
  }
  // 한쪽이라도 나가지 않았으면 채굴 순서가 없다(나머지 쪽이 나갔는지와 관계없다)
  if (st === 'no' && se === 'no') return { key: 'wallet_race_first_none_both', vars: {} };
  if (st === 'no' || se === 'no') return { key: 'wallet_race_first_none', vars: { side: { word: st === 'no' ? 'tx' : 'end' } } };
  if (st === 'unknown' && se === 'unknown') return { key: 'wallet_race_first_unknown_both', vars: {} };
  if (st === 'unknown' || se === 'unknown') return { key: 'wallet_race_first_unknown_sent', vars: { side: { word: st === 'unknown' ? 'tx' : 'end' } } };
  return { key: 'wallet_race_first_unknown', vars: {} };
}

function txLine(b, st) {
  const { tx, end } = b;
  if (tx.ok === true) return raceTxOkLine(b, end);
  if (tx.status === 0) {
    // 체인이 되돌렸다 — 이름은 코어가 체인 상태로 확인한 것(rejected)만 확정으로 쓴다. 확인하지 못한 이름(rejectedUnconfirmed)은 "확인하지 못했다" 문장으로(L1)
    if (!tx.rejected && tx.rejectedUnconfirmed) return { key: 'wallet_race_tx_failed', vars: { why: { t: 'tx_rejected_name_unconfirmed', vars: { name: tx.rejectedUnconfirmed } } } };
    const name = tx.rejected ?? 'unknown';
    const tail = name === 'SessionBounded' && b.first === 'end' && end.ok === true ? [{ t: 'wallet_race_tx_bounded_first', vars: { c: b.c, n: b.n } }] : [{ rejectedWhy: name }];
    return { key: 'wallet_race_tx_rejected', vars: { name: name === 'unknown' ? { t: 'tx_status_rejected_unnamed' } : name }, tail };
  }
  if (tx.status === 1) return { key: 'wallet_race_tx_inner', vars: { why: { inner: tx.inner ?? 'inner_unread', text: tx.innerText ?? null } } };
  if (st === 'no') return unsentLine('tx', tx);
  if (st === 'unknown') return { key: 'wallet_race_tx_unknown', vars: { why: { reason: tx.reason ?? null } } };
  // 나갔고(해시) 결과를 아직 읽지 못했다(L4 — 서비스의 503 + 해시 뒤 이 브라우저의 체인 읽기도 실패·영수증이 상한 안에 오지 않음). 링크는 화면이 단다
  if (tx.txHash) return { key: 'wallet_race_tx_sent_unread' };
  return { key: 'wallet_race_tx_failed', vars: { why: { reason: tx.reason ?? null } } };
}

function endLine(b, se) {
  const { end } = b;
  if (end.ok === true) return { key: 'wallet_race_end_ok', vars: { c: end.atNonce ?? b.c } };
  if (end.rejected) {
    const name = end.rejected;
    // 서비스는 거절됐다고 답했지만 그 거래를 체인에서 확인하지 못했다(L2 — 일반 끝내기의 판정 N6 과 같은 문장)
    if (!end.txHash) return { key: 'wallet_race_end_failed', vars: { why: { t: name === 'unknown' ? 'wallet_session_end_rejected_unseen_unnamed' : 'wallet_session_end_rejected_unseen', vars: { name } } } };
    // SessionAlreadyEnded 의 까닭("이미 끝나 계정에 적혀 있습니다")은 다시 읽은 세션이 끝나 있을 때만(일반 끝내기의 9부 2차 판정 Q9 와 같다)
    const why = name === 'SessionAlreadyEnded'
      ? (end.ended !== true ? null : end.atNonce !== undefined && end.atNonce !== null ? { t: 'tx_revert_SessionAlreadyEnded', vars: { n: end.atNonce } } : { t: 'tx_revert_SessionAlreadyEnded_plain' })
      : { rejectedWhy: name };
    return { key: 'wallet_race_end_rejected', vars: { name: name === 'unknown' ? { t: 'tx_status_rejected_unnamed' } : name }, tail: why ? [why] : [] };
  }
  if (se === 'no') return unsentLine('end', end);
  if (se === 'unknown') return { key: 'wallet_race_end_unknown', vars: { why: { reason: end.reason ?? null } } };
  return { key: 'wallet_race_end_failed', vars: { why: { reason: end.reason ?? null } } };
}

/** b = sendWithEnd 의 답 본문 전체 → 결과 칸의 줄 목록(위 머리말). */
export function raceLines(b) {
  const { tx, end } = b, st = sentOf(tx), se = sentOf(end);
  const out = [
    st === 'yes' && se === 'yes' ? { key: 'wallet_race_line_c', vars: { c: b.c, n: b.n } } : { key: 'wallet_race_line_c_plain', vars: { c: b.c, n: b.n } },
    firstLine(b, st, se), txLine(b, st), endLine(b, se),
  ];
  // 끝내기는 적혔고 거래는 나가지 않았는데 nonce n 이 c 보다 작다(c = n + 1): 그 자리가 이 세션 키에 아직 열려 있다(스펙 §8 의 한계 — 참인 범위에서 말한다)
  if (end.ok === true && st === 'no') { const c = String(end.atNonce ?? b.c); if (BigInt(b.n) < BigInt(c)) out.push({ key: 'wallet_race_open_slot', vars: { n: b.n, c } }); }
  // 2026-12-24 사용자 결정 D2: 서비스가 두 거래를 같은 순간에 냈는가(met — 만나는 자리). 두 쪽이 다 나갔고 서비스가 met 을 실었을 때만 말한다(옛 서비스·한쪽이 나가지 않은 판은 낸 길 줄)
  const lanes = { tx: { lane: tx.lane ?? null }, end: { lane: end.lane ?? null } };
  if (st === 'yes' && se === 'yes' && (typeof tx.met === 'boolean' || typeof end.met === 'boolean')) out.push({ key: tx.met === true && end.met === true ? 'wallet_race_met' : 'wallet_race_not_met', vars: lanes });
  else if (tx.lane || end.lane) out.push({ key: 'wallet_race_lanes', vars: lanes });
  return out;
}

// ---- 판 기록(2026-12-24 사용자 결정 D2 — "같은 순간에 내기 + 판 표") ----
// 한 판을 마치면 그 세션이 끝나 다음 판은 새 로그인이므로, 기록은 세션이 아니라 /user "연결된 서비스" 카드 수준에 둔다(코어가 저장소 raceLog 에 가장 최근 20판).
/** 한 판(sendWithEnd 의 답 본문 b) → 기록 한 줄. meta = { at, svc, arid }. 거래 outcome: passed(계정이 받음) · inner(받았지만 안쪽 호출 실패) · rejected(체인에서 거절 — 확인한 이름만) ·
 *  unsent(서비스가 내지 않았다) · unknown(나갔는지·결과를 모름). 끝내기 outcome: recorded(적힘 — c) · rejected(체인에서 확인한 거절) · unsent · unknown. met: 두 쪽 다 같은 순간이면 true, 한쪽이라도 아니면 false, 모르면 null. */
export function raceRecordOf(b, { at, svc, arid }) {
  const { tx, end } = b, st = sentOf(tx), se = sentOf(end);
  const txOut = tx.ok === true ? 'passed' : tx.status === 0 ? 'rejected' : tx.status === 1 ? 'inner' : st === 'no' ? 'unsent' : 'unknown';
  const endOut = end.ok === true ? 'recorded' : end.rejected && end.txHash ? 'rejected' : se === 'no' ? 'unsent' : 'unknown';
  const named = (x) => (typeof x.rejected === 'string' && x.rejected && x.rejected !== 'unknown' ? x.rejected : null);
  const met = tx.met === true && end.met === true ? true : tx.met === false || end.met === false ? false : null;
  // prior(2026-12-24 셀프 피드백): 누르기 전에 이미 끝나 있던 세션에서 낸 판이면 그때 계정에 적혀 있던 c0(b.endedBefore 가 글자열일 때) — 그 판의 거래 결과는 c0 에 먼저 달려 있어
  // (n ≥ c0 이면 고른 c·채굴 순서와 관계없이 거절) 살아 있는 세션에서 고른 c 를 견주는 판이 아니다: 요약이 판 수·통과·거절에 넣지 않고 따로 센다. 살아 있던 세션·못 읽은 때는 null
  return { at, svc, arid, n: b.n, c: b.c, cMode: b.cMode, first: b.first ?? null, met, prior: typeof b.endedBefore === 'string' ? b.endedBefore : null,
    tx: { outcome: txOut, name: txOut === 'rejected' ? named(tx) : null, hash: tx.txHash ?? null },
    end: { outcome: endOut, name: endOut === 'rejected' ? named(end) : null, hash: end.txHash ?? null, c: endOut === 'recorded' ? String(end.atNonce ?? b.c) : null } };
}
/** 기록 → 고른 c 마다 { total, passed(passed + inner — 계정이 받은 거래), rejected, unsent, unknown, prior }. 기록에서 센 값만 쓴다.
 *  prior = 이미 끝나 있던 세션에서 낸 판의 수 — total·passed·rejected·unsent·unknown 에 넣지 않는다(위 raceRecordOf 의 prior). */
export function raceSummary(records) {
  const zero = () => ({ total: 0, passed: 0, rejected: 0, unsent: 0, unknown: 0, prior: 0 });
  const out = { now: zero(), next: zero() };
  for (const r of Array.isArray(records) ? records : []) {
    const g = r?.cMode === 'now' ? out.now : r?.cMode === 'next' ? out.next : null;
    if (!g) continue;
    if (typeof r.prior === 'string') { g.prior++; continue; }
    g.total++;
    const o = r.tx?.outcome;
    if (o === 'passed' || o === 'inner') g.passed++; else if (o === 'rejected') g.rejected++; else if (o === 'unsent') g.unsent++; else g.unknown++;
  }
  return out;
}
