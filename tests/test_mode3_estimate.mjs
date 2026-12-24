// tests/test_mode3_estimate.mjs — 가스 추정을 한 블록에 고정하는 도우미(lib/mode3_estimate.js — 2026-12-24 셀프 피드백 고치기 G1). 대역 provider 로 돈다(체인 없음). (unit)
// 까닭: ethers 6 의 provider.estimateGas 는 eth_estimateGas 에 블록 인자를 싣지 않는다(provider-jsonrpc.js 의 getRpcRequest — 인자가 거래 하나뿐). geth(응용 체인 노드 셋)는 그러면
// pending 상태에서 이분 탐색의 시도마다 상태를 다시 읽어, 탐색 도중 세션 끝내기가 실리면 엉뚱한 값(예: 3,768,374)을 낸다 — 중계가 relay_gas(cap) 로 끝나 거래를 내지 않았다.
// 이 시험이 보는 것: (1) 도우미가 되돌림을 다음 블록의 문맥(eth_call 'pending') 한 번으로 가리고, 블록 번호를 읽어 eth_estimateGas 에 인자 둘(거래, 그 번호의 16진)을 싣는다
// (처음 판은 ② 만 썼다 — block.number 가 하나 작아 root 유효 창 0 의 정직한 경합이 체인 실패 거래가 됐다: 화면 시험 "D3 두 번 연달아 바뀐 경합"·test_mode3_session_end N3(나))
// (2) 되돌림 오류가 provider.estimateGas 와 같은 모양이다(CALL_EXCEPTION + 되돌림 데이터 · geth 의 데이터 없는 "execution reverted") · 잔액 부족은 noFunds 가 읽는 글자 그대로
// (3) ① 은 통과했는데 ② 가 되돌리면 pending 추정으로 한 번 더 묻는다 (4) mode3_rp.js 에 provider.estimateGas( 가 남지 않았다.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { ethers } from 'ethers';
import { estimateGasPinned } from '../lib/mode3_estimate.js';
import { walletInterface } from '../lib/mode3_onchain.js';

let fails = 0; async function t(n, f) { try { await f(); console.log('ok   -', n); } catch (e) { fails++; console.log('FAIL -', n, '\n      ', e.stack ?? e.message); } }
const FROM = '0x' + '11'.repeat(20), TO = '0x' + '22'.repeat(20);
/** 대역 JSON-RPC provider — 요청을 calls 에 적고, answer(method, params) 의 { result } 또는 { error } 로 답한다(ethers 가 진짜 노드의 답처럼 싼다). */
class FakeRpc extends ethers.JsonRpcProvider {
  constructor(answer) { super('http://127.0.0.1:1', 31337, { staticNetwork: true, cacheTimeout: -1, batchMaxCount: 1 }); this.calls = []; this.answer = answer; }
  async _send(payload) {
    const list = Array.isArray(payload) ? payload : [payload];
    return list.map((p) => { this.calls.push({ method: p.method, params: p.params }); return { id: p.id, jsonrpc: '2.0', ...this.answer(p.method, p.params) }; });
  }
}
const at = (block, estimate) => (m, params) => (m === 'eth_blockNumber' ? { result: ethers.toQuantity(block) } : m === 'eth_chainId' ? { result: '0x7a69' } : estimate(m, params));
const sb = walletInterface.encodeErrorResult('SessionBounded', [5n, 4n]);
// geth·hardhat 의 되돌림 오류 모양: code 3 + data(되돌림 값), geth 의 데이터 없는 되돌림, 잔액 부족
const REVERT = { error: { code: 3, message: 'execution reverted', data: sb } };
const REVERT_BARE = { error: { code: -32000, message: 'execution reverted' } };
const NO_FUNDS = { error: { code: -32000, message: 'insufficient funds for gas * price + value: address 0x11 have 0 want 1' } };

await t('되돌림은 eth_call(거래, pending) 한 번으로 가리고, 블록 번호를 읽어 eth_estimateGas 에 인자 둘(거래, 그 번호의 16진)을 싣는다 — 답은 BigInt', async () => {
  const p = new FakeRpc(at(42, (m) => (m === 'eth_estimateGas' ? { result: '0x5208' } : m === 'eth_call' ? { result: '0x' } : { error: { code: -32601, message: `no ${m}` } })));
  assert.equal(await estimateGasPinned(p, { from: FROM, to: TO, data: '0x1234' }), 21000n);
  const i = p.calls.findIndex((c) => c.method === 'eth_estimateGas'), b = p.calls.findIndex((c) => c.method === 'eth_blockNumber'), k = p.calls.findIndex((c) => c.method === 'eth_call');
  assert.ok(k >= 0 && k < b && b < i, `순서(eth_call → eth_blockNumber → eth_estimateGas)가 아니다: ${JSON.stringify(p.calls.map((c) => c.method))}`);
  assert.deepEqual(p.calls[k].params, [{ from: FROM, to: TO, data: '0x1234' }, 'pending']);
  assert.equal(p.calls.filter((c) => c.method === 'eth_estimateGas').length, 1, '추정을 두 번 했다');
  assert.equal(p.calls[i].params.length, 2, JSON.stringify(p.calls[i]));
  assert.deepEqual(p.calls[i].params, [{ from: FROM, to: TO, data: '0x1234' }, '0x2a']);
  p.destroy();
});
await t('금액(BigInt)도 JSON-RPC 의 quantity 로 싣는다(보관 출금의 추정) — provider.estimateGas 와 같은 거래 칸', async () => {
  const p = new FakeRpc(at(7, (m) => (m === 'eth_call' ? { result: '0x' } : { result: '0x5209' })));
  assert.equal(await estimateGasPinned(p, { from: FROM, to: TO, value: 10n ** 18n }), 21001n);
  const mine = p.calls.find((c) => c.method === 'eth_estimateGas').params;
  assert.deepEqual(p.calls.find((c) => c.method === 'eth_call').params[0], mine[0], 'eth_call 과 추정의 거래 칸이 다르다');
  p.calls.length = 0; await p.estimateGas({ from: FROM, to: TO, value: 10n ** 18n });
  const theirs = p.calls.find((c) => c.method === 'eth_estimateGas').params;
  assert.deepEqual(mine[0], theirs[0]); assert.equal(mine[1], '0x7'); assert.equal(theirs.length, 1, 'ethers 의 estimateGas 가 블록 인자를 싣게 바뀌었다 — 이 도우미의 까닭을 다시 본다');
  p.destroy();
});
for (const [label, ans, check] of [
  ['되돌림(데이터 있음) — CALL_EXCEPTION, data 가 되돌림 값이라 이름(SessionBounded)을 읽는다', REVERT, (e) => { assert.equal(e.code, 'CALL_EXCEPTION'); assert.equal(e.data, sb); assert.equal(walletInterface.parseError(e.data).name, 'SessionBounded'); }],
  ['geth 의 데이터 없는 되돌림 — CALL_EXCEPTION, data null, info.error.message "execution reverted"', REVERT_BARE, (e) => { assert.equal(e.code, 'CALL_EXCEPTION'); assert.equal(e.data, null); assert.equal(e.info?.error?.message, 'execution reverted'); }],
]) {
  await t(`되돌림 오류의 모양이 provider.estimateGas 와 같다(① 의 eth_call 이 낸다): ${label}`, async () => {
    const p = new FakeRpc(at(9, (m) => (m === 'eth_estimateGas' || m === 'eth_call' ? ans : { result: '0x0' })));
    const tx = { from: FROM, to: TO, data: '0xabcd' };
    const a = await estimateGasPinned(p, tx).then(() => null, (e) => e), b = await p.estimateGas(tx).then(() => null, (e) => e);
    assert.ok(a && b, '되돌림인데 던지지 않았다');
    check(a); check(b);
    for (const k of ['code', 'data']) assert.deepEqual(a[k], b[k], `${k}: ${a[k]} ≠ ${b[k]}`);
    assert.equal(a.info?.error?.message, b.info?.error?.message);
    assert.equal(p.calls.some((c) => c.method === 'eth_blockNumber'), false, '되돌린 뒤에도 추정했다');
    p.destroy();
  });
}
await t('잔액 부족: ① 의 eth_call 이 던진 오류의 글자가 그대로다 — 보관 출금의 noFunds(/insufficient funds/ 를 info.error.message 에서 읽는다)가 삼키는 갈래', async () => {
  const p = new FakeRpc(at(9, (m) => (m === 'eth_call' || m === 'eth_estimateGas' ? NO_FUNDS : { result: '0x0' })));
  const e = await estimateGasPinned(p, { from: FROM, to: TO, value: 1n }).then(() => null, (x) => x);
  assert.ok(e, '던지지 않았다'); assert.match(String(e.info?.error?.message ?? ''), /insufficient funds/);
  p.destroy();
});
await t('① 은 통과했는데 ② 가 되돌리면(그 사이 마지막 블록이 바뀜·블록 번호 경계) pending 추정(provider.estimateGas)으로 한 번 더 묻는다', async () => {
  const p = new FakeRpc(at(5, (m, params) => (m === 'eth_call' ? { result: '0x' } : m === 'eth_estimateGas' ? (params.length === 2 ? REVERT : { result: '0x7530' }) : { result: '0x0' })));
  assert.equal(await estimateGasPinned(p, { from: FROM, to: TO, data: '0x' }), 30000n);
  assert.deepEqual(p.calls.filter((c) => c.method === 'eth_estimateGas').map((c) => c.params.length), [2, 1]);
  p.destroy();
});
await t('블록 번호를 읽지 못하면 그 오류를 그대로 던진다(추정하지 않는다 — 부른 쪽의 체인 실패 갈래)', async () => {
  const p = new FakeRpc((m) => (m === 'eth_blockNumber' ? { error: { code: -32000, message: 'header not found' } } : { result: '0x5208' }));
  await assert.rejects(estimateGasPinned(p, { from: FROM, to: TO, data: '0x' }), (e) => typeof e.code === 'string');
  assert.equal(p.calls.some((c) => c.method === 'eth_estimateGas'), false);
  p.destroy();
});
await t('소스 훑기: mode3_rp.js 에 provider.estimateGas( 가 남지 않았고, 추정은 모두 estimateGasPinned 로 한다(중계·세션 끝내기·보관 출금 세 곳)', async () => {
  const src = fs.readFileSync(fileURLToPath(new URL('../mode3_rp.js', import.meta.url)), 'utf8');
  assert.equal(/provider\.estimateGas\(/.test(src), false, 'provider.estimateGas( 가 남았다');
  assert.match(src, /import \{ estimateGasPinned \} from '\.\/lib\/mode3_estimate\.js'/);
  assert.equal((src.match(/estimateGasPinned\(provider, /g) ?? []).length, 3, '추정 자리가 셋이 아니다');
});

console.log(fails ? `\n${fails} FAIL` : '\nall ok');
process.exit(fails ? 1 : 0);
