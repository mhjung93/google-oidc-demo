// mode3/user/race_result.js — /user "거래와 끝내기를 함께 보내기" 결과 칸(ui.js renderRaceResult)에서 거래가 통과한 줄의 문장 고르기. DOM 없는 순수 함수(tests/test_mode3_race_result.mjs).
// 2026-12-24 고치기 F13(재검토 I-1): 누르기 전에 세션이 이미 끝나 있었으면(b.endedBefore = 계정에 적혀 있던 c 의 10진 글자열) 그 사실을 말한다 — c 는 낮추기만 되므로
// 거래가 통과했으면 채굴된 순간의 c ≤ c0 이고 n < 그 c 다(어느 순서·끝내기 결과에서도 n < c0). "그때는 세션이 끝나 있지 않았습니다"(_first)는 끝나 있지 않았음을 읽었을 때만.

/** b = sendWithEnd 의 답 본문({ n, c, first, endedBefore }), end = 끝내기 쪽({ ok }) → { key, vars }. 거래가 통과한 때(tx.ok === true)만 부른다. */
export function raceTxOkLine(b, end) {
  if (typeof b.endedBefore === 'string') return { key: 'wallet_race_tx_ok_prior', vars: { n: b.n, c0: b.endedBefore } };
  if (end?.ok === true && BigInt(b.n) < BigInt(b.c)) return { key: 'wallet_race_tx_ok_below', vars: { n: b.n, c: b.c } };
  if (end?.ok === true && b.first === 'tx' && b.endedBefore === false) return { key: 'wallet_race_tx_ok_first', vars: {} };
  return { key: 'wallet_race_tx_ok', vars: {} };
}
