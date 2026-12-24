// lib/mode3_race_meet.js — 경합 시연의 만나는 자리(2026-12-24 사용자 결정 D2 — "같은 순간에 내기"). 서비스(mode3_rp.js)가 쓴다.
// 그전에는 두 요청이 각자 준비를 마치는 대로 냈다 — 중계 쪽은 추적 기록 확인·가스 추정이 더 길어 서비스를 거치면 끝내기가 거의 늘 먼저였다(노드 셋에서 12번 중 11번).
// race: true 인 중계('tx')와 끝내기('end')는 (PPID, pk_i) 를 열쇠로 이 자리에서 기다리고, 짝이 오면 동전으로 고른 쪽을 먼저 건네고 같은 틱에 다른 쪽을 건넨다(각자의 길로).
// 짝이 meetMs 안에 오지 않으면 혼자 낸다(막지 않는다). 한쪽이 거래를 내기 전에 끝나면(leave — 한도·relay_gas·모르는 키 등) 기다리는 짝을 곧바로 풀고, 아직 오지 않은 짝을 위해
// "떠났다" 표시를 상한 동안 남긴다.
// 먼저 건넬 쪽은 서비스가 정해 두지 않는다(2026-12-25 사용자 지시 "순서는 랜덤이어야" — 그전: 12-24 지시문 3 H1 은 누가 기다렸든 늘 거래를 먼저, 그 전에는 기다리던 쪽을 먼저 풀어
// 늘 먼저 와 기다리는 끝내기를 먼저 건넸다). 여기서 정하는 것은 **전송을 부르는 순서**뿐이다 — 체인에 실리는 순서는 노드에 닿은 순서와 노드의 처리가 정한다:
// 조정자가 시험 노드 셋에서 잰 값은 끝내기를 먼저 건네면 큰 거래 쪽 먼저 채굴 5 · 끝내기 25, 거래를 먼저 건네면 13 · 17 이었고, 노드 하나(hardhat)에서도 건넨 순서와 다르게 실린 판이 있었다.
import { randomInt } from 'node:crypto';

/** 공정한 동전 — 먼저 건넬 쪽 'tx' | 'end'. */
export const fairCoin = () => (randomInt(2) === 0 ? 'tx' : 'end');

/** 만나는 자리 하나 → { meet, meetInto, leave }. meetMs = 짝을 기다리는 상한(ms), coin = 먼저 건넬 쪽을 고르는 함수(기본은 공정한 동전 — 시험만 바꿔 넣는다). */
export function createRaceMeet({ meetMs, coin = fairCoin }) {
  const rooms = new Map();   // 열쇠 → { side, resolve, timer }(기다리는 쪽) | { gone: side, until }(거래 없이 떠난 쪽)
  /** 만나는 자리 → { met } — 짝을 만나면 met true, 상한을 넘기거나 짝이 이미 떠났으면 false(그때 혼자 낸다).
   *  만났으면 두 쪽 모두 { met: true, first }(first = 동전이 고른 'tx' | 'end' — 답의 meetFirst)를 받고, 먼저 건넬 쪽은 issued(전송을 부른 뒤 부른다)를,
   *  다른 쪽은 after(그것이 풀린 뒤 건넨다 — 같은 틱)를 더 받는다. 누가 먼저 와 기다렸는지는 순서와 무관하다. */
  function meet(key, side) {
    const r = rooms.get(key);
    if (r && 'gone' in r) { rooms.delete(key); if (r.gone !== side && Date.now() < r.until) return Promise.resolve({ met: false }); }
    else if (r && r.side !== side) {
      rooms.delete(key); clearTimeout(r.timer);
      const first = coin();
      let issued; const after = new Promise((ok) => { issued = ok; });
      const forFirst = { met: true, first, issued }, forSecond = { met: true, first, after };
      r.resolve(r.side === first ? forFirst : forSecond);
      return Promise.resolve(side === first ? forFirst : forSecond);
    }
    else if (r) { rooms.delete(key); clearTimeout(r.timer); r.resolve({ met: false }); }   // 같은 쪽이 다시 왔다(겹친 본문이 아닌 두 번째 요청) — 앞의 것을 혼자 보낸다
    return new Promise((resolve) => {
      const timer = setTimeout(() => { if (rooms.get(key)?.resolve === resolve) rooms.delete(key); resolve({ met: false }); }, meetMs);
      rooms.set(key, { side, resolve, timer });
    });
  }
  /** 만나는 자리에서 기다린 뒤 sent 에 만남을 적는다(met · meetFirst · issued) — 나중에 건넬 쪽이면 먼저 건넬 쪽이 전송을 부를 때까지(상한 meetMs) 더 기다린다. */
  async function meetInto(sent, key, side) {
    const m = await meet(key, side);
    sent.met = m.met; sent.meetFirst = m.first ?? null; sent.issued = m.issued ?? null;
    if (m.after) await Promise.race([m.after, new Promise((ok) => setTimeout(ok, meetMs))]);
  }
  /** 거래를 내지 않고 끝난 쪽 — 기다리는 짝을 곧바로 풀고(혼자 낸다), 아직 오지 않은 짝을 위해 상한 동안 떠났다고 남긴다. */
  function leave(key, side) {
    const r = rooms.get(key);
    if (r && !('gone' in r) && r.side !== side) { rooms.delete(key); clearTimeout(r.timer); r.resolve({ met: false }); return; }
    if (!r) { rooms.set(key, { gone: side, until: Date.now() + meetMs }); setTimeout(() => { const x = rooms.get(key); if (x && 'gone' in x && Date.now() >= x.until) rooms.delete(key); }, meetMs + 50).unref?.(); }
  }
  return { meet, meetInto, leave };
}
