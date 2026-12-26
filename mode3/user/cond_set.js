// 승인 창의 집합 조건 줄에 쓸 원소 목록(2026-12-25, 논문 G5 "사용자가 고른 범위만").
// 집합 조건의 증명이 서비스에 알리는 것은 "내 속성이 이 원소들 가운데 하나" 다 — 원소가 하나면 정확한 값이다(논문 §VII-D). 그전의 창은 원소도 개수도 보이지 않아
// ("국가: 서비스가 정한 값 중 하나") 좁은 요청과 넓은 요청이 똑같이 보였다. 여기서는 서비스가 보낸 원소를 그 순서대로, 스키마가 아는 이름으로 바꾼다.
// 순수 함수다(DOM·코어 없음) — tests/test_mode3_cond_set.mjs.

/** 창에 늘어놓는 원소의 상한 — 넘는 만큼은 개수로만 말한다(n 은 늘 전체). */
export const SET_SHOW_MAX = 12;

// 증명 단계가 받는 모양과 같은 선(lib/mode3_wallet.js normalizeSet · lib/mode3_set_tree.js normalizeMembers) — 여기서 목록을 보인 요청은 증명 단계도 받는 요청이어야 한다.
// 그 파일들을 불러오지 않는다(이 모듈은 창이 뜨자마자 쓰이고 그쪽은 해시 라이브러리를 끌고 온다) — 값이 바뀌면 함께 고친다(시험이 256·2^64 경계를 본다).
const CANON_DEC = /^(0|[1-9][0-9]*)$/;
const ATTR_SLOTS = 6, SET_SIZE = 256, ATTR_MAX = 1n << 64n;

/** 그 슬롯의 속성이 이 값을 가질 수 있는가 — 스키마가 아는 만큼만 말한다(모르면 가질 수 있다고 본다). enum: 표에 있는 코드, int: min..max 안. */
function possible(slot, v) {
  if (slot.type === 'enum' && slot.values && typeof slot.values === 'object') return Object.values(slot.values).some((code) => String(code) === v);
  if (slot.type === 'int' && slot.min !== undefined && slot.max !== undefined) { const x = BigInt(v); return x >= BigInt(slot.min) && x <= BigInt(slot.max); }
  return true;
}

/**
 * set = { slot, members } (서비스가 보낸 값 — 믿지 않는다), schema = zkIdP 의 속성 스키마(core.attrSchema 의 schema) 또는 null(아직 못 받음·기본값뿐).
 * → { n, shown, rest, impossible } | null.
 *   n = 이 속성이 가질 수 있는 원소의 수, shown = 그 가운데 앞의 max 개의 표시 글자, rest = 보이지 않은 수,
 *   impossible = 가질 수 없는 원소의 수(스키마에 없는 enum 코드·범위 밖의 int) — 어떤 사용자의 값도 될 수 없으므로 n 에 넣지 않는다.
 *   넣으면 [KR, 없는 코드 둘] 이 "3개 중 하나" 로 보이는데, 통과한 증명이 알리는 것은 정확히 KR 이다(검토 지적 2026-12-25).
 * enum 슬롯의 원소는 스키마의 이름(KR), 숫자 슬롯은 값 그대로, 스키마가 없으면 #코드(무엇이 가질 수 없는 값인지도 모른다 — 전부 센다). 이름을 지어내지 않는다.
 * null: 증명 단계가 거절할 모양(슬롯이 정수 0..5 가 아님·목록이 없거나 빔·정규형 10진이 아닌 원소·중복·2^64 이상·256개 초과)이거나, 가질 수 있는 원소가 하나도 없을 때
 * — 호출자는 원소를 말하지 않는 문장으로 돌아간다.
 */
export function setMembersView(set, schema = null, max = SET_SHOW_MAX) {
  const members = Array.isArray(set?.members) ? set.members : null;
  if (!members || members.length === 0 || members.length > SET_SIZE) return null;
  if (!Number.isInteger(set.slot) || set.slot < 0 || set.slot >= ATTR_SLOTS) return null;
  const slot = schema?.slots?.[set.slot] ?? null, known = slot && slot.type !== 'unused' ? slot : null;
  const seen = new Set(), names = [];
  let impossible = 0;
  for (const m of members) {
    if (typeof m !== 'string' && typeof m !== 'bigint' && !(typeof m === 'number' && Number.isSafeInteger(m))) return null;
    const v = String(m);
    if (!CANON_DEC.test(v) || BigInt(v) >= ATTR_MAX || seen.has(v)) return null;
    seen.add(v);
    if (!known) { names.push(`#${v}`); continue; }
    if (!possible(known, v)) { impossible++; continue; }
    if (known.type === 'enum' && known.values && typeof known.values === 'object') names.push(Object.entries(known.values).find(([, code]) => String(code) === v)[0]);
    else names.push(v);
  }
  if (names.length === 0) return null;
  return { n: names.length, shown: names.slice(0, max), rest: Math.max(0, names.length - max), impossible };
}

/**
 * 조건(범위·집합)을 사람이 읽는 줄들로 — 승인 창의 "요청한 조건" 줄과 사용자 페이지의 세션 상자가 같은 문장을 쓰게 한 곳에 둔다(2026-12-26).
 * pred = { disclose, set }(서비스가 보낸 값 그대로 — 믿지 않는다. 세션에 남긴 loginPredicate 도 같은 모양이다), tt = 문구 채우기(키, 변수), term = 속성 이름표(attrN → "국가").
 * 범위는 숫자로(아래 끝이 0 이면 "≤"), 집합은 setMembersView 의 원소·개수로 — 원소가 하나면 정확한 값을 묻는 문장, 가질 수 없는 값은 세지 않았다고 덧붙인다.
 * 목록을 읽지 못하는 집합은 원소를 말하지 않는 문장(그 요청은 증명 단계가 거절한다). 조건이 없으면 빈 목록.
 */
export function conditionLines(pred, { schema = null, tt, term }) {
  const out = [];
  const d = Array.isArray(pred?.disclose) ? pred.disclose : [];
  for (let i = 0; i < ATTR_SLOTS; i++) {
    const s = d[i];
    if (!s) continue;
    const attr = term(`attr${i}`);
    out.push(String(s.lo ?? '0') === '0' ? tt('wallet_cond_le', { attr, hi: s.hi }) : tt('wallet_cond_range', { attr, lo: s.lo, hi: s.hi }));
  }
  const set = pred?.set;
  if (set && set.slot !== undefined && set.slot !== null) {
    // 슬롯은 받은 그대로 넘긴다(글자 "1" 은 증명 단계가 받지 않는다 — 목록을 보이지 않는다)
    const attr = term(`attr${Number(set.slot)}`), v = setMembersView({ slot: set.slot, members: set.members }, schema);
    const values = v ? (v.rest ? tt('wallet_cond_set_rest', { values: v.shown.join(', '), k: v.rest }) : v.shown.join(', ')) : null;
    const line = !v ? tt('wallet_cond_set', { attr }) : v.n === 1 ? tt('wallet_cond_set_one', { attr, values }) : tt('wallet_cond_set_list', { attr, values, n: v.n });
    out.push(v?.impossible ? tt('wallet_cond_set_impossible', { text: line, k: v.impossible }) : line);
  }
  return out.filter(Boolean);
}
