// 가스 추정이 도중에 바뀐 상태를 읽지 않게 한다(2026-12-24 셀프 피드백 고치기 G1).
// ethers 6 의 provider.estimateGas 는 eth_estimateGas 에 블록 인자를 싣지 않는다(provider-jsonrpc.js getRpcRequest — 인자가 거래 하나뿐). geth(응용 체인 노드 셋, 1.10.21)는 그러면
// pending 상태에서 추정하고, 이분 탐색의 시도마다 상태를 다시 읽는다 — 탐색 도중 세션 끝내기가 실리면 앞의 시도는 성공·뒤의 시도는 SessionBounded 로 실패해 엉뚱한 값이 나온다
// (잰 값: 3,768,374 = (20999 + 7,515,749) / 2, 중계 상한 1,200,000 을 넘어 relay_gas(cap) — 거래를 내지 않았다). hardhat 은 한 번에 답해 드러나지 않았다.
// 두 걸음으로 나눈다:
//   ① 되돌림은 다음 블록의 문맥(pending — block.number = 마지막 블록 + 1, 대기열의 거래 포함)에서 eth_call **한 번**으로 가린다. 한 번의 실행이라 도중에 상태가 바뀌지 않는다.
//      되돌리면 그 오류를 그대로 던진다(ethers 가 estimateGas 와 같은 CALL_EXCEPTION + 되돌림 데이터로 싼다 — 부르는 쪽의 rejectNameOf 가 그대로 읽는다).
//   ② 가스는 마지막 블록에 고정해(eth_estimateGas(거래, 그 번호)) 추정한다 — 탐색의 모든 시도가 같은 상태를 본다.
// 되돌림을 ① 에서 가리는 까닭(처음 고친 판의 회귀): ② 만 쓰면 block.number 가 실제로 실릴 블록보다 하나 작아, 등록부 root 유효 창 0 에서 바로 그 블록에 대체된 옛 root 를 받아 주는 등
// (Mode3RootHistory.isAcceptableRegRoot — block.number <= supersededAt + window) 블록 번호에 기대는 검사가 추정과 실제에서 갈렸다 — 정직한 경합의 relay_gas(StaleRegistryRoot)가
// 체인에서 실패한 거래가 됐다. ① 은 통과했는데 ② 가 되돌리면(그 사이 마지막 블록이 바뀜·블록 번호 경계) 지금의 pending 추정으로 한 번 더 묻는다.

/** provider(ethers JsonRpcProvider)·거래 요청 → 가스(BigInt). 되돌림·체인 실패는 그 오류를 던진다. */
export async function estimateGasPinned(provider, tx) {
  await provider.call({ ...tx, blockTag: 'pending' });
  const block = await provider.getBlockNumber();
  try { return BigInt(await provider.send('eth_estimateGas', [provider.getRpcTransaction(tx), '0x' + BigInt(block).toString(16)])); }
  catch (e) { if (e?.code === 'CALL_EXCEPTION') return provider.estimateGas(tx); throw e; }
}
