// 개봉 요청·결과 메시지와 서명 (설계 2026-09-16 §6). 외부 의존 없음.
//   node tests/test_mode3_opening.js
import assert from 'node:assert/strict';
import { ethers } from 'ethers';
import { openRequestMessage, openResultMessage, signOpenRequest, signOpenResult, recoverSigner, isFreshTs, traceResultMessage, signTraceResult, traceOpeningFor, keepDelivered } from '../lib/mode3_opening.js';

let failed = 0;
async function t(name, fn) {
  try { await fn(); console.log(`ok   ${name}`); }
  catch (e) { failed++; console.error(`FAIL ${name}\n     ${e.message}`); }
}

const svc = ethers.Wallet.createRandom();
// 2026-11-19(스펙 trace-without-tag T7): 요청을 특정하는 것은 태그의 c1·부분 복호가 아니라 그 로그인의 auid_s 다. 접두어도 바뀌었다(mode3-open2).
const fields = { arid: '22222', PPID: '99999', auid_s: '777', ts: '1789000000' };

await t('메시지 형식: mode3-open2:arid:PPID:auid_s:ts — auid_s 가 요청을 특정한다(태그·D_svc 없음)', () => {
  assert.equal(openRequestMessage(fields), 'mode3-open2:22222:99999:777:1789000000');
  assert.equal(openResultMessage('abcd', '1789000001'), 'mode3-open-result:abcd:1789000001');
});

await t('서명한 요청은 RP 주소로 복원되고, 필드 하나가 바뀌면 다른 주소가 나온다', async () => {
  const sig = await signOpenRequest(svc, fields);
  assert.equal(recoverSigner(openRequestMessage(fields), sig), svc.address);
  assert.notEqual(recoverSigner(openRequestMessage({ ...fields, ts: '1789000001' }), sig), svc.address);
  assert.notEqual(recoverSigner(openRequestMessage({ ...fields, auid_s: '778' }), sig), svc.address, 'auid_s 가 서명에 든다');
  const rsig = await signOpenResult(svc, 'abcd', '1789000001');
  assert.equal(recoverSigner(openResultMessage('abcd', '1789000001'), rsig), svc.address);
});

// 2026-12-17(스펙 ppid-account-trace §12): 추적 기록 개봉의 상태·결과 조회 — 옛 결과 조회(mode3-open-result)와 영역이 나뉘고, 체인·등록부·요청 번호·ts 에 묶인다.
await t('추적 기록 결과 조회 메시지: mode3-trace-result:chainId:등록부(소문자):id:ts — 옛 결과 조회 서명으로는 통과하지 않고, 체인·등록부·번호·ts 하나만 바뀌어도 다른 주소가 나온다', async () => {
  const reg = '0xAbCdEf0123456789aBcDeF0123456789AbCdEf01', f = { chainId: '31337', registry: reg, id: 3, ts: '1789000000' };
  assert.equal(traceResultMessage(f), `mode3-trace-result:31337:${reg.toLowerCase()}:3:1789000000`);
  assert.equal(traceResultMessage({ ...f, chainId: 31337n, registry: reg.toLowerCase(), id: '3' }), traceResultMessage(f), '체인 ID 가 bigint 여도·주소 대소문자가 달라도 같은 메시지');
  const sig = await signTraceResult(svc, f);
  assert.equal(recoverSigner(traceResultMessage(f), sig), svc.address);
  for (const g of [{ chainId: '1' }, { registry: '0x' + '1'.repeat(40) }, { id: 4 }, { ts: '1789000001' }]) assert.notEqual(recoverSigner(traceResultMessage({ ...f, ...g }), sig), svc.address, JSON.stringify(g));
  assert.notEqual(recoverSigner(openResultMessage('3', '1789000000'), sig), svc.address, '옛 결과 조회 메시지로 복원된다');
  const old = await signOpenResult(svc, '3', '1789000000');
  assert.notEqual(recoverSigner(traceResultMessage(f), old), svc.address, '옛 결과 조회 서명이 추적 기록 조회에 통한다');
});

// 2026-12-18(검토 M-1·M-2): 번호로 남긴 열림 기록은 계정 주소까지 같아야 그 요청의 것이다; 같은 결과로 다시 열면 처음 보낸 시각을 잇는다
await t('traceOpeningFor: 번호와 계정 주소(대소문자 무관)가 모두 맞을 때만 — 등록부를 다시 올려 번호가 겹친 다른 계정의 기록은 없다고 본다', () => {
  const A = '0x' + 'aB'.repeat(20), B = '0x' + 'cd'.repeat(20), openings = { 0: { account: A, resolved: true } };
  assert.equal(traceOpeningFor(openings, 0, A.toLowerCase()), openings[0]);
  assert.equal(traceOpeningFor(openings, 0, B), null, '다른 계정');
  assert.equal(traceOpeningFor(openings, 1, A), null, '없는 번호');
  assert.equal(traceOpeningFor(undefined, 0, A), null);
  assert.equal(traceOpeningFor({ __proto__: { 0: { account: A } } }, 0, A), null, '자기 칸이 아닌 값');
});
await t('keepDelivered: 같은 결과(resolved·계정의 uid·email)로 다시 열면 deliveredAt 을 잇고, 결과가 다르면 잇지 않는다', () => {
  const prev = { resolved: true, logins: [{ uid: 'u1', email: 'a@x' }], openedAt: 't0', deliveredAt: 't1' };
  assert.equal(keepDelivered(prev, { resolved: true, logins: [{ uid: 'u1', email: 'a@x', primary: true }], openedAt: 't2' }).deliveredAt, 't1');
  assert.equal(keepDelivered(prev, { resolved: true, logins: [{ uid: 'u1', email: 'a@x' }, { uid: 'u2', email: 'b@x' }], openedAt: 't2' }).deliveredAt, undefined, '계정이 늘었다');
  assert.equal(keepDelivered(prev, { resolved: false, logins: [], openedAt: 't2' }).deliveredAt, undefined);
  assert.equal(keepDelivered(null, { resolved: false, logins: [] }).deliveredAt, undefined);
  assert.equal(keepDelivered({ ...prev, deliveredAt: undefined }, { ...prev, deliveredAt: undefined }).deliveredAt, undefined);
});

await t('깨진 서명은 throw 없이 null', () => {
  assert.equal(recoverSigner('x', '0x00'), null);
  assert.equal(recoverSigner('x', 'not-a-sig'), null);
});

await t('isFreshTs: ±300초 안이면 true, 밖·비수치는 false', () => {
  const now = 1789000000_000;
  assert.equal(isFreshTs('1789000000', now), true);
  assert.equal(isFreshTs('1788999701', now), true);
  assert.equal(isFreshTs('1788999699', now), false);
  assert.equal(isFreshTs('1789000301', now), false);
  assert.equal(isFreshTs('abc', now), false);
  assert.equal(isFreshTs(1789000000, now), false, '10진 문자열만');
});

process.exit(failed === 0 ? 0 : 1);
