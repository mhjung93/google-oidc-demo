// mode3/common/attack_link.js — 공격 ②(서비스끼리 기록 합치기)의 맞추는 식과 공격 ③(건네받은 식별자로 사용자 찾기)이 같이 쓰는 값 정규화
// (스펙 2026-12-23 attacks-counter-multinode §2.3·§2.4). 전역 스크립트라 화면·zkIdP 서버·이 시험이 같은 파일을 읽는다. 체인 없이 돈다. (unit)
//   node tests/test_mode3_attack_link.mjs
import assert from 'node:assert/strict';
import '../mode3/common/attack_link.js';

const L = globalThis.AttackLink;
let fails = 0; async function t(n, f) { try { await f(); console.log('ok   -', n); } catch (e) { fails++; console.log('FAIL -', n, '\n      ', e.stack ?? e.message); } }

const svc = (name, arid) => ({ name, arid, origin: `https://${name}.test` });
const exp = (service, records) => ({ service, exportedAt: '2026-12-23T00:00:00.000Z', records });
const zkl = (sub, ppid, custodyAddress, at = '2026-12-23T01:00:00.000Z') => ({ via: 'zkl', at, ids: { sub, ppid, custodyAddress } });
const zkid = (n, at = '2026-12-23T02:00:00.000Z') => ({ via: 'zkid', at, ids: { ppid: `1${n}1`, account: `0x${String(n).repeat(40).slice(0, 40)}`, pk_i: `2${n}2`, auid_s: `3${n}3`, arid_s: `4${n}4`, r_s: `5${n}5`, r_rp: `6${n}6` } });   // r_rp: 2026-12-24 사용자 결정 D1 — 서비스가 정한 값도 내보낸다(로그인마다 달라 0쌍 그대로)
const ONE = svc('zkone', '1001'), TWO = svc('zktwo', '2002');

await t('norm: 10진·0x16진은 같은 10진 글자로(앞자리 0·대소문자·앞뒤 공백 무시), 숫자가 아닌 글자·빈 값·200자 넘는 값·글자가 아닌 값은 null', () => {
  assert.equal(L.norm('010'), '10'); assert.equal(L.norm(' 0x0A '), '10'); assert.equal(L.norm('0xAbCd'), L.norm('0xabcd')); assert.equal(L.norm('0xabcd'), String(0xabcd));
  for (const v of ['', '  ', 'abc', 'g-zoe@example.com', '0x', '12a', '1'.repeat(201), 12, null, undefined, {}, ['1']]) assert.equal(L.norm(v), null, JSON.stringify(v));
});

await t('같은 sub 로 이어진다: zkLogin 방식 기록 1 × 1 쌍 가운데 1쌍 — 같은 값의 이름과 값(값은 내 기록의 글자 그대로), PPID·보관 계정은 서비스마다 달라 잇지 않는다', () => {
  const sub = '1234567890123456789';
  const r = L.link(exp(ONE, [zkl(sub, '11', '0x' + 'a'.repeat(40))]), exp(TWO, [zkl(sub, '22', '0x' + 'b'.repeat(40))]));
  assert.equal(r.error, null);
  assert.equal(r.pairs.length, 1);
  assert.deepEqual(r.pairs[0].same, [{ nameMine: 'sub', nameTheirs: 'sub', value: sub }]);
  assert.equal(r.pairs[0].mine.ids.ppid, '11'); assert.equal(r.pairs[0].theirs.ids.ppid, '22');
  assert.deepEqual(r.summary.zkl, { mine: 1, theirs: 1, linked: 1 });
  assert.deepEqual(r.summary.zkid, { mine: 0, theirs: 0, linked: 0, compared: [] });
});

await t('zkIdP 로 로그인 기록끼리는 0쌍 — 요약에 기록 수와 견준 값의 이름(두 기록에 나온 것 전부, 정렬)', () => {
  const r = L.link(exp(ONE, [zkid(1), zkid(2)]), exp(TWO, [zkid(3)]));
  assert.equal(r.error, null); assert.deepEqual(r.pairs, []);
  assert.deepEqual(r.summary.zkid, { mine: 2, theirs: 1, linked: 0, compared: ['account', 'arid_s', 'auid_s', 'pk_i', 'ppid', 'r_rp', 'r_s'] });
  assert.deepEqual(r.summary.zkl, { mine: 0, theirs: 0, linked: 0 });
});

await t('여러 줄: zkLogin 방식 2 × 3 쌍 가운데 같은 sub 를 가진 쌍만(2 × 2 = 4) 이어지고, zkIdP 줄은 섞여 있어도 0쌍', () => {
  const mine = exp(ONE, [zkl('77', '1', null), zkid(1), zkl('77', '1', null)]);
  const theirs = exp(TWO, [zkl('77', '9', null), zkl('88', '8', null), zkid(2), zkl('0x4d', '7', null)]);   // 0x4d = 77
  const r = L.link(mine, theirs);
  assert.equal(r.error, null);
  assert.deepEqual(r.summary.zkl, { mine: 2, theirs: 3, linked: 4 });
  assert.equal(r.summary.zkid.linked, 0); assert.equal(r.pairs.length, 4);
  assert.ok(r.pairs.every((p) => p.mine.via === 'zkl' && p.theirs.via === 'zkl'));
});

await t('표기만 다른 같은 값: 10진 ↔ 0x16진, 16진의 대소문자 — 이름이 달라도(account ↔ custodyAddress) 잡는다', () => {
  const addr = '0x' + 'ab'.repeat(20);
  const mine = exp(ONE, [{ via: 'zkid', at: 'x', ids: { account: addr.toUpperCase().replace('0X', '0x'), ppid: '255' } }]);
  const theirs = exp(TWO, [{ via: 'zkl', at: 'y', ids: { custodyAddress: addr, sub: '0xff' } }]);
  const r = L.link(mine, theirs);
  assert.equal(r.error, null); assert.equal(r.pairs.length, 1);
  const names = r.pairs[0].same.map((s) => `${s.nameMine}=${s.nameTheirs}`).sort();
  assert.deepEqual(names, ['account=custodyAddress', 'ppid=sub']);
});

await t('글자열(붙여 넣은 JSON)도 받는다 — 상대 기록이 JSON 이 아니면 bad_json, 모양이 틀리면 bad_format(pairs 는 비고 summary 는 null)', () => {
  const mine = exp(ONE, [zkl('5', '1', null)]);
  assert.equal(L.link(JSON.stringify(mine), JSON.stringify(exp(TWO, [zkl('5', '2', null)]))).pairs.length, 1);
  for (const [input, why] of [['{"service":', 'bad_json'], ['', 'bad_json'], ['null', 'bad_format'], ['[]', 'bad_format'], [{ service: TWO, records: [] }, 'bad_format'],
    [exp(TWO, 'x'), 'bad_format'], [exp(null, []), 'bad_format'], [exp({ name: 'x', arid: 'abc', origin: null }, []), 'bad_format'],
    [exp(TWO, [{ via: 'google', at: 'x', ids: {} }]), 'bad_format'], [exp(TWO, [{ via: 'zkl', at: 'x', ids: { sub: 5 } }]), 'bad_format'], [exp(TWO, [{ via: 'zkl', at: 'x' }]), 'bad_format']]) {
    const r = L.link(mine, input);
    assert.equal(r.error, why, JSON.stringify(input).slice(0, 80)); assert.deepEqual(r.pairs, []); assert.equal(r.summary, null);
  }
});

await t('같은 서비스(arid 같음 — 표기가 달라도)의 기록이면 same_service; 내 기록이 틀린 모양이면 mine_bad', () => {
  const r = L.link(exp(ONE, [zkl('5', '1', null)]), exp(svc('other-name', '0x3e9'), [zkl('5', '1', null)]));   // 0x3e9 = 1001
  assert.equal(r.error, 'same_service'); assert.deepEqual(r.pairs, []); assert.equal(r.summary, null);
  assert.equal(L.link({ nope: 1 }, exp(TWO, [])).error, 'mine_bad');
});

await t('빈 값·숫자가 아닌 값은 견주지 않는다(null 끼리, 빈 글자끼리 잇지 않는다)', () => {
  const r = L.link(exp(ONE, [{ via: 'zkl', at: 'x', ids: { sub: null, ppid: '', note: 'same' } }]), exp(TWO, [{ via: 'zkl', at: 'y', ids: { sub: null, ppid: '', note: 'same' } }]));
  assert.equal(r.error, null); assert.deepEqual(r.pairs, []); assert.deepEqual(r.summary.zkl, { mine: 1, theirs: 1, linked: 0 });
});

console.log(fails ? `\n${fails} 실패` : '\n모두 통과');
process.exit(fails ? 1 : 0);
