// tests/test_mode3_inner_call.mjs — 계정 안 호출 실패의 까닭을 영수증의 이벤트에서 읽는다(2026-12-23 스펙 attacks-counter-multinode §5 [정함]).
// lib/mode3_inner_call.js readInnerFailure: InnerCallInsufficientBalance → transfer_failed, InnerCallReverted 의 reason 이 AttrGate 의 글자면 그 사유·
// 다른 글자면 inner_reverted(+글자)·빈 글자면 inner_refused, 이벤트가 없으면 inner_unread. 체인 없이 돈다 — 대역 provider 는 무엇을 물어도 던진다
// (그 블록에 다시 걸어 보는 옛 길을 타면 inner_unread 가 되어 이 시험이 실패한다).
import assert from 'node:assert/strict';
import { ethers } from 'ethers';
import { readInnerFailure, INNER_REASONS } from '../lib/mode3_inner_call.js';
import { walletInterface } from '../lib/mode3_onchain.js';

let fails = 0; async function t(n, f) { try { await f(); console.log('ok   -', n); } catch (e) { fails++; console.log('FAIL -', n, '\n      ', e.stack ?? e.message); } }

const ACCOUNT = ethers.getAddress('0x' + '12'.repeat(20));
const OTHER = ethers.getAddress('0x' + '34'.repeat(20));
const asked = [];
const deadProvider = new Proxy({}, { get: (_, k) => (...a) => { asked.push(String(k)); throw new Error(`대역 provider: ${String(k)} 를 물으면 안 된다`); } });
const log = (address, name, args) => { const e = walletInterface.encodeEventLog(name, args); return { address, topics: e.topics, data: e.data }; };
const errData = (text) => '0x08c379a0' + ethers.AbiCoder.defaultAbiCoder().encode(['string'], [text]).slice(2);
const receiptOf = (...logs) => ({ status: 1, blockNumber: 7, to: ACCOUNT, logs: [log(ACCOUNT, 'Executed', [3n, OTHER, 5n, false]), ...logs] });
const read = (receipt) => readInnerFailure(deadProvider, { account: ACCOUNT, receipt });

await t('InnerCallInsufficientBalance → transfer_failed(글자 없음) — 체인에 묻지 않는다', async () => {
  assert.deepEqual(await read(receiptOf(log(ACCOUNT, 'InnerCallInsufficientBalance', [3n, 1n, 5n]))), { reason: 'transfer_failed', text: null });
});

await t('InnerCallReverted 의 reason 이 AttrGate 의 글자면 그 사유, 다른 글자면 inner_reverted + 글자, 빈 글자면 inner_refused', async () => {
  const cases = [['need slot0', 'inner_need_slot0'], ['already claimed', 'inner_already_claimed'], ['age', 'inner_age'], ['country', 'inner_country'], ['not a mode3 wallet', 'inner_not_wallet']];
  for (const [text, reason] of cases) assert.deepEqual(await read(receiptOf(log(ACCOUNT, 'InnerCallReverted', [3n, text, errData(text)]))), { reason, text }, text);
  assert.deepEqual(await read(receiptOf(log(ACCOUNT, 'InnerCallReverted', [3n, 'nope', errData('nope')]))), { reason: 'inner_reverted', text: 'nope' });
  assert.deepEqual(await read(receiptOf(log(ACCOUNT, 'InnerCallReverted', [3n, '', '0x']))), { reason: 'inner_refused', text: null });
});

// 2026-12-24 고치기 F1: 이벤트의 reason 이 빈 글자면 함께 실린 returnData 를 revertTextOf 로 푼다 — Panic 은 그전(다시 걸어 읽던 때)처럼 inner_reverted + 'Panic(0x..)',
// 글자로 풀리지 않는 값(사용자 정의 오류·깨진 Error(string)·빈 값)은 inner_refused
await t('F1: reason 이 빈 글자일 때 returnData 가 Panic 이면 inner_reverted + Panic(0x11), 풀리지 않는 값이면 inner_refused', async () => {
  const panic = '0x4e487b71' + ethers.AbiCoder.defaultAbiCoder().encode(['uint256'], [0x11n]).slice(2);
  assert.deepEqual(await read(receiptOf(log(ACCOUNT, 'InnerCallReverted', [3n, '', panic]))), { reason: 'inner_reverted', text: 'Panic(0x11)' });
  const custom = ethers.id('Nope(uint256)').slice(0, 10) + ethers.AbiCoder.defaultAbiCoder().encode(['uint256'], [7n]).slice(2);
  assert.deepEqual(await read(receiptOf(log(ACCOUNT, 'InnerCallReverted', [3n, '', custom]))), { reason: 'inner_refused', text: null });
  const broken = '0x08c379a0' + 'ff'.repeat(32) + '00'.repeat(32);   // 오프셋이 범위 밖
  assert.deepEqual(await read(receiptOf(log(ACCOUNT, 'InnerCallReverted', [3n, '', broken]))), { reason: 'inner_refused', text: null });
});

await t('다른 주소가 낸 같은 이름의 이벤트는 보지 않는다(대상 컨트랙트가 흉내 낼 수 있다) — 계정의 이벤트가 없으면 inner_unread', async () => {
  assert.deepEqual(await read(receiptOf(log(OTHER, 'InnerCallReverted', [3n, 'need slot0', errData('need slot0')]))), { reason: 'inner_unread', text: null });
  assert.deepEqual(await read(receiptOf()), { reason: 'inner_unread', text: null });
  assert.deepEqual(await read(null), { reason: 'inner_unread', text: null });
  assert.deepEqual(await read({ status: 1, logs: 'x' }), { reason: 'inner_unread', text: null });
  // 같은 영수증에 남이 낸 가짜가 앞에 있어도 계정의 것을 쓴다
  assert.deepEqual(await read(receiptOf(log(OTHER, 'InnerCallReverted', [3n, 'age', errData('age')]), log(ACCOUNT, 'InnerCallInsufficientBalance', [3n, 0n, 5n]))), { reason: 'transfer_failed', text: null });
});

await t('영수증을 주지 않고 txHash 만 주면 그 영수증을 한 번 읽는다; 읽지 못하면 inner_unread(던지지 않는다)', async () => {
  const rc = receiptOf(log(ACCOUNT, 'InnerCallReverted', [3n, 'age', errData('age')]));
  const p = { getTransactionReceipt: async (h) => (h === '0xabc' ? rc : null) };
  assert.deepEqual(await readInnerFailure(p, { account: ACCOUNT, txHash: '0xabc' }), { reason: 'inner_age', text: 'age' });
  assert.deepEqual(await readInnerFailure(deadProvider, { account: ACCOUNT, txHash: '0xabc' }), { reason: 'inner_unread', text: null });
  const slow = { getTransactionReceipt: () => new Promise(() => {}) };
  assert.deepEqual(await readInnerFailure(slow, { account: ACCOUNT, txHash: '0xabc', timeoutMs: 50 }), { reason: 'inner_unread', text: null });
});

await t('사유 이름 목록은 그대로다', async () => {
  assert.deepEqual([...INNER_REASONS].sort(), ['inner_age', 'inner_already_claimed', 'inner_country', 'inner_need_slot0', 'inner_not_wallet', 'inner_refused', 'inner_reverted', 'inner_unread', 'transfer_failed']);
});

console.log(fails ? `\n${fails} FAIL` : '\nall ok');
process.exit(fails ? 1 : 0);
