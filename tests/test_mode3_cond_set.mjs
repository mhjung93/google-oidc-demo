// 승인 창의 집합 조건 줄(2026-12-25, 논문 G5 "사용자가 고른 범위만") — 서비스가 보낸 집합의 원소와 개수를 사람이 읽을 말로 바꾸는 순수 함수(mode3/user/cond_set.js).
// 그전에는 창에 "국가: 서비스가 정한 값 중 하나" 한 줄뿐이라, 원소 하나짜리 집합(= 정확한 값을 묻는 요청)과 넓은 집합이 똑같이 보였다.
// 외부 의존 없음(unit 묶음).
import assert from 'node:assert/strict';
import { setMembersView, SET_SHOW_MAX } from '../mode3/user/cond_set.js';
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

console.log(fails ? `\n${fails} 실패` : '\n모두 통과');
process.exit(fails ? 1 : 0);
