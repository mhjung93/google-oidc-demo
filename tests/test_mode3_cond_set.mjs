// 승인 창의 집합 조건 줄(2026-12-25, 논문 G5 "사용자가 고른 범위만") — 서비스가 보낸 집합의 원소와 개수를 사람이 읽을 말로 바꾸는 순수 함수(mode3/user/cond_set.js).
// 그전에는 창에 "국가: 서비스가 정한 값 중 하나" 한 줄뿐이라, 원소 하나짜리 집합(= 정확한 값을 묻는 요청)과 넓은 집합이 똑같이 보였다.
// 외부 의존 없음(unit 묶음).
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { setMembersView, conditionLines, SET_SHOW_MAX } from '../mode3/user/cond_set.js';
import { DEFAULT_ATTR_SCHEMA } from '../lib/mode3_attr_schema.js';

let fails = 0;
const t = (name, fn) => { try { fn(); console.log(`ok   - ${name}`); } catch (e) { fails++; console.log(`FAIL - ${name}\n       ${e.message}`); } };
const schema = DEFAULT_ATTR_SCHEMA, COUNTRY = schema.slots.findIndex((s) => s.name === 'country');

t('스키마가 있으면 enum 원소는 이름으로, 개수는 원소 수 그대로 — 서비스가 보낸 순서를 지킨다', () => {
  assert.deepEqual(setMembersView({ slot: COUNTRY, members: ['410', '392', '840'] }, schema), { n: 3, shown: ['KR', 'JP', 'US'], rest: 0, impossible: 0 });
  assert.deepEqual(setMembersView({ slot: COUNTRY, members: [840, 410] }, schema), { n: 2, shown: ['US', 'KR'], rest: 0, impossible: 0 }, '숫자로 와도 같다');
});
t('원소 하나짜리 집합은 n = 1 — 창이 "정확한 값을 묻는다" 를 보일 수 있다', () => {
  assert.deepEqual(setMembersView({ slot: COUNTRY, members: ['410'] }, schema), { n: 1, shown: ['KR'], rest: 0, impossible: 0 });
});
t('스키마가 없으면(아직 못 받음) 원소는 #코드 로 보인다 — 이름을 지어내지 않는다(무엇이 가질 수 없는 값인지도 모른다)', () => {
  assert.deepEqual(setMembersView({ slot: COUNTRY, members: ['410', '999'] }, null), { n: 2, shown: ['#410', '#999'], rest: 0, impossible: 0 });
});
// 검토 지적(2026-12-25): 스키마에 없는 코드는 어떤 사용자의 속성도 될 수 없다 — 그런 값을 섞어 "3개 중 하나" 로 보이게 하면 좁은 요청(사실상 정확한 값)이 넓어 보인다.
t('enum 슬롯: 스키마에 없는 코드는 세지 않고 따로 센다(impossible) — 가질 수 있는 값이 하나면 n = 1', () => {
  assert.deepEqual(setMembersView({ slot: COUNTRY, members: ['410', '999998', '999999'] }, schema), { n: 1, shown: ['KR'], rest: 0, impossible: 2 });
  assert.deepEqual(setMembersView({ slot: COUNTRY, members: ['999', '410', '392'] }, schema), { n: 2, shown: ['KR', 'JP'], rest: 0, impossible: 1 });
  assert.equal(setMembersView({ slot: COUNTRY, members: ['999998', '999999'] }, schema), null, '가질 수 있는 값이 하나도 없으면 원소를 말하지 않는다(그 요청은 누구도 통과하지 못한다)');
});
t('int 슬롯: 스키마의 범위(min..max) 밖의 값은 세지 않는다', () => {
  const intSlot = schema.slots.findIndex((s) => s.type === 'int'), sl = schema.slots[intSlot];
  assert.ok(sl.min !== undefined && sl.max !== undefined, '시험 전제: 기본 스키마의 int 슬롯에 범위');
  assert.deepEqual(setMembersView({ slot: intSlot, members: ['1990', String(sl.max + 1), '5'] }, schema), { n: 1, shown: ['1990'], rest: 0, impossible: 2 });
});
t('enum 이 아닌 슬롯(숫자)은 값 그대로', () => {
  const intSlot = schema.slots.findIndex((s) => s.type === 'int');
  assert.ok(intSlot >= 0, '시험 전제: 기본 스키마에 int 슬롯');
  assert.deepEqual(setMembersView({ slot: intSlot, members: ['1990', '1991'] }, schema), { n: 2, shown: ['1990', '1991'], rest: 0, impossible: 0 });
});
t(`원소가 많으면 앞의 ${SET_SHOW_MAX}개만 보이고 나머지 수를 센다 — n 은 전체`, () => {
  const members = Array.from({ length: SET_SHOW_MAX + 5 }, (_, i) => String(1000 + i));
  const v = setMembersView({ slot: COUNTRY, members }, null);
  assert.equal(v.n, SET_SHOW_MAX + 5); assert.equal(v.shown.length, SET_SHOW_MAX); assert.equal(v.rest, 5);
  assert.equal(v.shown[0], '#1000');
});
t('원소 목록이 없거나 비었거나 정규형 10진이 아닌 원소가 있으면 null — 창은 원소를 말하지 않는 옛 문장으로 돌아가고, 증명 단계가 그 요청을 거절한다', () => {
  for (const set of [null, undefined, {}, { slot: COUNTRY }, { slot: COUNTRY, members: [] }, { slot: COUNTRY, members: 'KR' }, { slot: COUNTRY, members: ['410', '0x1'] },
    { slot: COUNTRY, members: ['410', '-1'] }, { slot: COUNTRY, members: ['410', '0410'] }, { slot: COUNTRY, members: ['410', ''] }, { slot: COUNTRY, members: ['410', null] }, { slot: COUNTRY, members: [{ a: 1 }] }]) {
    assert.equal(setMembersView(set, schema), null, JSON.stringify(set));
  }
});
// 검토 지적: 창이 목록을 보이는 요청은 증명 단계(lib/mode3_wallet.js normalizeSet·lib/mode3_set_tree.js normalizeMembers)가 받는 요청이어야 한다 — 같은 검사를 한다
t('증명 단계가 거절하는 모양은 null: 슬롯이 정수 0..5 가 아님·중복 원소·2^64 이상·256개 초과·안전하지 않은 숫자', () => {
  for (const set of [{ slot: '1', members: ['410'] }, { slot: '', members: ['410'] }, { slot: 1.5, members: ['410'] }, { slot: 6, members: ['410'] }, { slot: -1, members: ['410'] }, { slot: 99, members: ['7'] },
    { slot: COUNTRY, members: ['410', '410'] }, { slot: COUNTRY, members: ['410', 410] }, { slot: COUNTRY, members: [(1n << 64n).toString()] }, { slot: COUNTRY, members: [2 ** 60] },
    { slot: COUNTRY, members: Array.from({ length: 257 }, (_, i) => String(i)) }]) {
    assert.equal(setMembersView(set, schema), null, JSON.stringify(set).slice(0, 80));
    assert.equal(setMembersView(set, null), null, `스키마 없이: ${JSON.stringify(set).slice(0, 80)}`);
  }
  assert.ok(setMembersView({ slot: COUNTRY, members: Array.from({ length: 256 }, (_, i) => String(i)) }, null), '256개는 받는다');
  assert.ok(setMembersView({ slot: COUNTRY, members: [((1n << 64n) - 1n).toString()] }, null), '2^64 − 1 은 받는다');
});

// 2026-12-26(사용자 결정 "추천대로" — /user 의 "연결된 서비스" 상자에 그 로그인의 조건 한 줄): 승인 창과 사용자 페이지가 같은 함수로 같은 문장을 만든다.
// 문구는 실제 사전(래퍼 변형)으로 채운다 — 창이 보인 줄과 글자까지 같아야 한다.
globalThis.window ??= {};
vm.runInThisContext(fs.readFileSync(new URL('../mode3/common/strings.js', import.meta.url), 'utf8'));
const S = globalThis.window.DemoStrings; S.wrapper = true; S.noSnap = true; S.page = 'wallet';
const tt = (k, vars = {}) => { let x = S.text(S.ui[k], 'ko'); for (const [n, v] of Object.entries(vars)) x = x.split(`{${n}}`).join(String(v)); return x; };
const term = (n) => S.terms?.[n]?.ko ?? n;
const BIRTH = schema.slots.findIndex((x) => x.name === 'birthYear');
const disc = (slot, lo, hi) => Array.from({ length: 6 }, (_, i) => (i === slot ? { lo: String(lo), hi: String(hi) } : null));
t('conditionLines: 범위는 숫자로(아래 끝이 0 이면 "≤"), 집합은 원소와 개수로 — 승인 창의 "요청한 조건" 줄과 같은 문장', () => {
  assert.deepEqual(conditionLines({ disclose: disc(BIRTH, 1900, 2007), set: { slot: COUNTRY, members: ['410', '392'] } }, { schema, tt, term }), ['출생연도 1900–2007', '국가: KR, JP 중 하나(2개)']);
  assert.deepEqual(conditionLines({ disclose: disc(BIRTH, 0, 2007), set: null }, { schema, tt, term }), ['출생연도 ≤ 2007']);
  assert.deepEqual(conditionLines({ disclose: null, set: { slot: COUNTRY, members: ['410'] } }, { schema, tt, term }), ['국가: KR 인지 증명합니다(값이 하나뿐이라, 증명이 통과하면 서비스가 정확한 값을 압니다)']);
});
t('conditionLines: 조건이 없으면 빈 목록 — 스키마가 없으면 원소는 #코드, 가질 수 없는 값은 세지 않았다고 말한다, 읽지 못하는 집합은 원소를 말하지 않는 문장', () => {
  for (const pred of [null, undefined, {}, { disclose: null, set: null }, { disclose: Array(6).fill(null), set: null }]) assert.deepEqual(conditionLines(pred, { schema, tt, term }), [], JSON.stringify(pred));
  assert.deepEqual(conditionLines({ disclose: null, set: { slot: COUNTRY, members: ['410', '392'] } }, { schema: null, tt, term }), ['국가: #410, #392 중 하나(2개)']);
  assert.deepEqual(conditionLines({ set: { slot: COUNTRY, members: ['410', '999998'] } }, { schema, tt, term }), ['국가: KR 인지 증명합니다(값이 하나뿐이라, 증명이 통과하면 서비스가 정확한 값을 압니다) — 서비스가 보낸 값 가운데 이 속성이 가질 수 없는 값 1개는 세지 않았습니다']);
  assert.deepEqual(conditionLines({ set: { slot: COUNTRY, members: ['410', '410'] } }, { schema, tt, term }), ['국가: 서비스가 정한 값 중 하나']);
  assert.deepEqual(conditionLines({ disclose: 'x', set: { slot: null } }, { schema, tt, term }), [], '모양이 다른 값은 줄을 만들지 않는다');
});

console.log(fails ? `\n${fails} 실패` : '\n모두 통과');
process.exit(fails ? 1 : 0);
