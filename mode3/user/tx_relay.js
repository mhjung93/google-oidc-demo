// mode3/user/tx_relay.js — 거래 준비·중계 한 벌(2026-12-12 최종 검토 M-4): 승인 창의 mode3-tx(popup.js)와 /user "트랜잭션 보내기"(ui.js)가 같이 쓴다.
// 그전에는 승인 창에만 거울 대기·D10 자동 다시가 있었다(스펙 2026-12-11 attr-save-retires-credential §7·D10). DOM 을 만지지 않는다 — 준비·전송과 진행 표시는 호출자가 넘긴다
// (그래서 Node 단위 테스트 tests/test_mode3_tx_relay.mjs 에서 돈다).

/** 지갑이 503 registry_unpublished(응용 체인의 거울이 등록부를 아직 따라오지 못했다)로 답할 때 다시 준비하는 횟수와 간격 — 최대 약 30초. */
export const REGISTRY_WAIT_TRIES = 15;
export const REGISTRY_WAIT_MS = 2000;
const defaultSleep = (ms) => new Promise((res) => setTimeout(res, ms));

/** 중계의 답(fetch Response)을 본문으로 — JSON 객체가 아니면(앞단의 HTML 502 등) relay_unavailable. 승인 창과 /user 가 같은 사유로 말한다(2026-12-19 점검 B#5 — 그전에는 internal·사유 없음). */
export async function relayAnswer(res) {
  try { const b = await res.json(); if (b && typeof b === 'object' && !Array.isArray(b)) return b; } catch { /* 아래 */ }
  return { ok: false, reason: 'relay_unavailable', detail: `HTTP ${res.status}` };
}

/**
 * 거래를 준비해 서비스의 중계로 보낸다 — 한 번의 사용자 확인(패스키) 안에서. core.withSalt 범위 하나로 감싸 다시 준비해도 패스키를 다시 묻지 않는다(R-8).
 * 범위는 준비·전송까지다 — 영수증을 기다리는 동안에는 열쇠를 들고 있지 않다(영수증은 호출자가 범위 밖에서 기다린다).
 *  · prepareOnce(confirm): 준비 한 번 → 코어 prepareTx 의 { status, body, cancelled? } 또는 null(사용자가 그만뒀다). confirm 은 처음 한 번만 참이다.
 *  · send(q): 준비한 거래를 중계에 보낸다 → 중계의 답 본문. 던지면 { ok: false, reason: 'relay_unavailable', detail, thrown: true }.
 *  · retry(기본 참): 503 registry_unpublished 면 2초 간격으로 최대 15번 다시 준비한다 — 그동안 세션은 남아 있다(옛 증명을 지금 보내면 실행돼 버린다).
 *    그리고 표시(expectReject) 없이 보낸 거래에 중계가 400 relay_gas + StaleRegistryRoot 로 답하면(정직한 경합 — 준비와 전송 사이에 남의 가입·저장으로 root 만 바뀌었다, D10)
 *    한 번만 새로 준비해 보낸다. 표시를 실은 거래에는 중계가 이 답을 내지 않는다(2026-12-20 9부 — 로그인한 세션 키면 실제 거래로 보내
 *    계정이 거절하고, 로그인한 적 없는 세션 키면 400 relay_unknown_session) — 그래서 표시를 실은 거래는 다시 하지 않는다.
 *    2026-12-22(사용자 결정 D3): 다시 보내는 둘째 시도에는 표시를 단다 — 둘째도 경합이면 중계가 그 거래를 실제로 내서 계정이 거절하고({ ok: true, txHash, rejected }),
 *    통과할 거래면 중계는 표시와 상관없이 보통 거래로 낸다(표시는 가스 추정이 되돌려진 갈래에서만 본다). 그전에는 둘째도 거래 없는 relay_gas 로 끝났다.
 *  · lagReason: 15번 기다려도 거울이 따라오지 않았을 때 준비 실패의 사유를 이것으로 바꾼다(래퍼 화면은 'mirror_lag' — registry_unpublished 의 문장은 로그인용이다:
 *    "새 자격증명이 … 다시 로그인하세요". 거래는 아무것도 보내지 않았고 세션은 남아 있다, 최종 검토 M-1). null 이면 그대로.
 *  · onWait(i)·onReprove()·onSending(): 진행 표시(기다림 i번째·다시 증명·보내는 중).
 * → { outcome: 'denied' | 'prepare' | 'relay', p(마지막 준비 답), relay(마지막 중계 답 | null) }
 */
export async function prepareAndRelay(core, { prepareOnce, send, retry = true, lagReason = null, sleep = defaultSleep, onWait = () => {}, onReprove = () => {}, onSending = () => {} }) {
  const lagging = (q) => q && q.status === 503 && q.body?.reason === 'registry_unpublished';
  const prepare = async (confirm) => {
    let q = await prepareOnce(confirm);
    if (!retry) return q;
    for (let i = 0; lagging(q) && i < REGISTRY_WAIT_TRIES; i++) {
      onWait(i);
      await sleep(REGISTRY_WAIT_MS);
      q = await prepareOnce(false);
    }
    return lagReason && lagging(q) ? { ...q, body: { ...q.body, reason: lagReason } } : q;
  };
  const sendSafe = async (q) => {
    try { return await send(q); } catch (e) { return { ok: false, reason: 'relay_unavailable', detail: e?.message ?? String(e), thrown: true }; }
  };
  let p = null, relay = null;
  const outcome = await core.withSalt(async () => {
    p = await prepare(true);
    if (!p) return 'denied';
    if (p.cancelled || p.status !== 200) return 'prepare';
    onSending();
    relay = await sendSafe(p);
    if (retry && !relay.ok && relay.reason === 'relay_gas' && relay.detail === 'StaleRegistryRoot' && !p.body.expectReject) {
      onReprove();
      p = await prepare(false);
      if (!p) return 'denied';
      if (p.cancelled || p.status !== 200) return 'prepare';
      p = { ...p, body: { ...p.body, expectReject: p.body.expectReject ?? 'StaleRegistryRoot' } };
      onSending();
      relay = await sendSafe(p);
    }
    return 'relay';
  });
  return { outcome, p, relay };
}
