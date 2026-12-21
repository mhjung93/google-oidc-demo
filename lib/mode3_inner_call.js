// lib/mode3_inner_call.js — 계정 안쪽 호출이 실패한 거래의 까닭(셀프 피드백 4차 O2, 2026-12-21).
// 계정(Mode3Wallet.execute)은 안쪽 호출이 실패해도 되돌리지 않고 Executed(success=false) 를 낸다 — 영수증 status 1 이라 탐색기에서는 성공한 거래로 보인다.
// 그 까닭을 그 블록 상태에 안쪽 호출을 다시 걸어 읽는다(from = 계정, to·value·data = 그 거래의 안쪽 호출). 지갑 코어(recordTx)·서비스(중계의 영수증 콜백)가 같이 쓴다.
import { ethers } from 'ethers';
import { PUB_INDEX, decodeExecuteCalldata, walletInterface } from './mode3_onchain.js';

const READ_MS = 3000;
// AttrGate(contracts/AttrGate.sol claim)의 되돌림 글자 → 사유 이름. 모르는 글자는 inner_reverted(글자를 그대로 싣는다)
const TEXT_REASONS = Object.freeze({ 'already claimed': 'inner_already_claimed', age: 'inner_age', country: 'inner_country', 'need slot0': 'inner_need_slot0', 'not a mode3 wallet': 'inner_not_wallet' });
/** 안쪽 호출 실패의 사유 이름 전부 — 화면이 이 이름이면 탐색기 안내 한 줄을 덧붙인다. */
export const INNER_REASONS = Object.freeze(['transfer_failed', 'inner_reverted', 'inner_refused', 'inner_unread', ...Object.values(TEXT_REASONS)]);

/** 계정 execute 가 안쪽 호출에 넘긴 data(Mode3Wallet.sol execute 의 규칙 그대로): payload.data 가 비어 있고 mask·set_sel 이 0 이면 그대로, 아니면 공개 입력 pub[9..23] 15워드를 붙인다. */
export function innerCallData(dec) {
  const pub = dec.pub.map(BigInt), data = dec.payload.data;
  if ((data === '0x' || data.length === 2) && pub[PUB_INDEX.DISC_MASK] === 0n && pub[PUB_INDEX.SET_SEL] === 0n) return data;
  return ethers.concat([data, ...pub.slice(PUB_INDEX.DISC_MASK, PUB_INDEX.SET_ROOT + 1).map((v) => ethers.toBeHex(v, 32))]);
}

/** 되돌림 데이터의 글자 — Error(string) 은 그 글자, Panic(uint) 은 'Panic(0x..)', 계정 ABI 의 오류는 그 이름, 그 밖(빈 데이터·모르는 선택자)은 null. */
export function revertTextOf(e) {
  const data = typeof e?.data === 'string' ? e.data : null;
  if (!data || data.length < 10) return null;
  try {
    if (data.startsWith('0x08c379a0')) return ethers.AbiCoder.defaultAbiCoder().decode(['string'], '0x' + data.slice(10))[0];
    if (data.startsWith('0x4e487b71')) return `Panic(0x${BigInt(ethers.AbiCoder.defaultAbiCoder().decode(['uint256'], '0x' + data.slice(10))[0]).toString(16)})`;
  } catch { return null; }
  try { return walletInterface.parseError(data)?.name ?? null; } catch { return null; }
}

/** 영수증 status 1 이고 Executed.success = false 인 execute 거래의 까닭. account = 그 계정, txData = 바깥 거래의 calldata, blockTag = 영수증의 블록.
 *  { reason, text }: 되돌림 글자가 있으면 그 글자의 사유(AttrGate 의 다섯 글자) 또는 inner_reverted + text, 글자가 없고 보낸 금액이 그 블록의 계정 잔액보다 크면 transfer_failed,
 *  그 밖은 inner_refused. 3초 안에 읽지 못하거나 체인이 답하지 않으면 inner_unread. 던지지 않는다. */
export async function readInnerFailure(provider, { account, txData, blockTag, gasLimit = null, timeoutMs = READ_MS }) {
  const dec = typeof txData === 'string' ? decodeExecuteCalldata(txData) : null;
  if (!dec) return { reason: 'inner_unread', text: null };
  let timer;
  const limit = new Promise((resolve) => { timer = setTimeout(() => resolve({ reason: 'inner_unread', text: null }), timeoutMs); });
  const read = (async () => {
    const value = BigInt(dec.payload.value);
    if (value > 0n && value > BigInt(await provider.getBalance(account, blockTag))) return { reason: 'transfer_failed', text: null };
    try {
      await provider.call({ from: account, to: dec.payload.to, value, data: innerCallData(dec), blockTag, ...(gasLimit ? { gasLimit } : {}) });
      return { reason: 'inner_refused', text: null };   // 다시 걸면 통과한다(그 사이 상태가 바뀜) — 블록 안에서는 받는 쪽이 받지 않았다
    } catch (e) {
      if (e?.code !== 'CALL_EXCEPTION') return { reason: 'inner_unread', text: null };
      const text = revertTextOf(e);
      if (text === null) return { reason: 'inner_refused', text: null };
      return { reason: TEXT_REASONS[text] ?? 'inner_reverted', text };
    }
  })().catch(() => ({ reason: 'inner_unread', text: null }));
  try { return await Promise.race([read, limit]); } finally { clearTimeout(timer); }
}
