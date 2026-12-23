// lib/mode3_inner_call.js — 계정 안쪽 호출이 실패한 거래의 까닭(셀프 피드백 4차 O2, 2026-12-21).
// 계정(Mode3Wallet.execute)은 안쪽 호출이 실패해도 되돌리지 않고 Executed(success=false) 를 낸다 — 영수증 status 1 이라 탐색기에서는 성공한 거래로 보인다.
// 2026-12-23(스펙 attacks-counter-multinode §5 [정함]): 그 까닭을 계정이 낸 이벤트(InnerCallInsufficientBalance·InnerCallReverted)에서 읽는다 — 그 블록에 다시 걸어 보던 것을
// 바꿨다. 익스플로러의 Logs 탭과 우리 화면이 같은 사실을 말한다. 지갑 코어(recordTx)·서비스(중계의 영수증 콜백)·체인 콘솔이 같이 쓴다.
import { ethers } from 'ethers';
import { walletInterface } from './mode3_onchain.js';

const READ_MS = 3000;
// AttrGate(contracts/AttrGate.sol claim)의 되돌림 글자 → 사유 이름. 모르는 글자는 inner_reverted(글자를 그대로 싣는다)
const TEXT_REASONS = Object.freeze({ 'already claimed': 'inner_already_claimed', age: 'inner_age', country: 'inner_country', 'need slot0': 'inner_need_slot0', 'not a mode3 wallet': 'inner_not_wallet' });
/** 안쪽 호출 실패의 사유 이름 전부 — 화면이 이 이름이면 탐색기 안내 한 줄을 덧붙인다. */
export const INNER_REASONS = Object.freeze(['transfer_failed', 'inner_reverted', 'inner_refused', 'inner_unread', ...Object.values(TEXT_REASONS)]);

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

/** 영수증에서 계정(account)이 낸 안쪽 호출 실패 이벤트 → { reason, text }. 계정의 이벤트가 없으면 inner_unread. 다른 주소의 로그는 보지 않는다(대상이 같은 이름을 흉내 낼 수 있다). */
function innerFailureOfReceipt(receipt, account) {
  const want = String(account ?? '').toLowerCase();
  if (!receipt || !Array.isArray(receipt.logs) || !want) return { reason: 'inner_unread', text: null };
  for (const l of receipt.logs) {
    if (String(l?.address ?? '').toLowerCase() !== want) continue;
    let p = null;
    try { p = walletInterface.parseLog({ topics: [...l.topics], data: l.data }); } catch { continue; }
    if (p?.name === 'InnerCallInsufficientBalance') return { reason: 'transfer_failed', text: null };
    if (p?.name === 'InnerCallReverted') {
      const text = String(p.args.reason ?? '');
      if (text === '') {   // 2026-12-24 고치기 F1: 계정은 Error(string) 만 글자로 싣는다 — Panic 은 함께 실린 returnData 를 풀어 그전처럼 inner_reverted + 'Panic(0x..)'
        const fromData = revertTextOf({ data: typeof p.args.returnData === 'string' ? p.args.returnData : null });
        return fromData ? { reason: 'inner_reverted', text: fromData } : { reason: 'inner_refused', text: null };
      }
      return { reason: TEXT_REASONS[text] ?? 'inner_reverted', text };
    }
  }
  return { reason: 'inner_unread', text: null };
}

/** 영수증 status 1 이고 Executed.success = false 인 execute 거래의 까닭. account = 그 계정, receipt = 그 거래의 영수증(없으면 txHash 로 한 번 읽는다).
 *  { reason, text }: InnerCallInsufficientBalance → transfer_failed, InnerCallReverted 의 글자가 AttrGate 의 다섯이면 그 사유·다른 글자면 inner_reverted + text·
 *  빈 글자면 returnData 를 revertTextOf 로 풀어 글자(Panic 등)가 나오면 inner_reverted + 그 글자, 안 나오면 inner_refused.
 *  이벤트를 읽지 못하면(영수증이 없음·3초 안에 못 읽음·계정의 이벤트 없음) inner_unread. 던지지 않는다. */
export async function readInnerFailure(provider, { account, receipt = null, txHash = null, timeoutMs = READ_MS }) {
  if (receipt) return innerFailureOfReceipt(receipt, account);
  if (typeof txHash !== 'string') return { reason: 'inner_unread', text: null };
  let timer;
  const limit = new Promise((resolve) => { timer = setTimeout(() => resolve({ reason: 'inner_unread', text: null }), timeoutMs); });
  const read = Promise.resolve().then(() => provider.getTransactionReceipt(txHash)).then((rc) => innerFailureOfReceipt(rc, account)).catch(() => ({ reason: 'inner_unread', text: null }));
  try { return await Promise.race([read, limit]); } finally { clearTimeout(timer); }
}
