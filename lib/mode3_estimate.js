// 가스 추정을 한 블록에 고정한다(2026-12-24 셀프 피드백 고치기 G1).
// ethers 6 의 provider.estimateGas 는 eth_estimateGas 에 블록 인자를 싣지 않는다(provider-jsonrpc.js getRpcRequest — 인자가 거래 하나뿐). geth(응용 체인 노드 셋, 1.10.21)는 그러면
// pending 상태에서 추정하고, 이분 탐색의 시도마다 상태를 다시 읽는다 — 탐색 도중 세션 끝내기가 실리면 앞의 시도는 성공·뒤의 시도는 SessionBounded 로 실패해 엉뚱한 값이 나온다
// (잰 값: 3,768,374 = (20999 + 7,515,749) / 2, 중계 상한 1,200,000 을 넘어 relay_gas(cap) — 거래를 내지 않았다). hardhat 은 한 번에 답해 드러나지 않았다.
// 여기서는 블록 번호를 먼저 읽고 그 블록으로 추정한다 — 탐색의 모든 시도가 같은 상태를 본다. 오류는 ethers 가 provider.estimateGas 와 같은 모양으로 싼다
// (provider.send 도 getRpcError 를 거친다: 되돌림은 CALL_EXCEPTION + 되돌림 데이터, 잔액 부족은 INSUFFICIENT_FUNDS — tests/test_mode3_estimate.mjs).

/** provider(ethers JsonRpcProvider)·거래 요청 → 가스(BigInt). 블록 번호를 읽지 못하면 그 오류를 던진다(추정하지 않는다). */
export async function estimateGasPinned(provider, tx) {
  const block = await provider.getBlockNumber();
  const out = await provider.send('eth_estimateGas', [provider.getRpcTransaction(tx), '0x' + BigInt(block).toString(16)]);
  return BigInt(out);
}
