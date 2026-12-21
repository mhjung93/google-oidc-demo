// lib/mode3_trace_chain.js — 추적 기록 등록부(contracts/TraceRegistry.sol)의 ABI·배포·감사자 키 파일(스펙 2026-11-26 ppid-account-trace). Node 전용(파일·배포).
// 브라우저는 ABI(TRACE_REGISTRY_ABI)만 쓴다 — 그 부분은 파일 시스템을 만지지 않는다.
import { ethers } from 'ethers';

export const TRACE_REGISTRY_ABI = [
  'function pkAudX() view returns (uint256)',
  'function pkAudY() view returns (uint256)',
  'function auditors(uint256) view returns (address)',
  // 2026-12-04: 키가 PPID 값에서 **계정 주소**로 바뀌었다(스펙 ppid-account-trace §11). 기록에는 PPID 가 함께 들어 있다.
  'function has(address account) view returns (bool)',
  'function recordOf(address account) view returns (uint256 ppid, uint256 arid, uint256 c1x, uint256 c1y, uint256 c2, uint64 registeredAt)',
  'function register(address account, address factory, uint256 ppid, uint256 arid, uint256 c1x, uint256 c1y, uint256 c2, uint256[2] a, uint256[2][2] b, uint256[2] c)',
  'function requestOpen(address account, bytes32 reasonHash) returns (uint256 id)',
  'function noteShare(uint256 id, bytes32 shareHash)',
  'function requestCount() view returns (uint256)',
  'function requestOf(uint256 id) view returns (address account, address requester, bytes32 reasonHash, uint64 requestedAt, uint8 shareBits)',
  'event TraceRegistered(address indexed account, uint256 indexed ppid, uint256 indexed arid)',
  'event OpenRequested(uint256 indexed id, address indexed account, address indexed requester, bytes32 reasonHash)',
  'event ShareSubmitted(uint256 indexed id, uint8 indexed auditorIndex, bytes32 shareHash)',
  'error AlreadyRegistered(address account)', 'error InvalidProof()', 'error NotRegistered(address account)', 'error NotThatAccount(address account)', 'error UnknownRequest(uint256 id)', 'error NotAuditor()', 'error AlreadySubmitted(uint256 id, uint8 auditorIndex)', 'error BadAuditors()',
];
export const traceRegistryAt = (address, runner) => new ethers.Contract(address, TRACE_REGISTRY_ABI, runner);
export const isAddress = (v) => typeof v === 'string' && /^0x[0-9a-fA-F]{40}$/.test(v);
/** 등록부에 고정된 감사자 공개키. */
export async function registryPk(registry) { return { x: await registry.pkAudX(), y: await registry.pkAudY() }; }
/** 부분 복호가 답하는 요청의 문맥(DLEQ 에 묶는다) — 체인·등록부 주소·요청 번호의 해시(필드에 들어가게 248비트). */
export const traceCtx = ({ chainId, registry, id }) => BigInt(ethers.solidityPackedKeccak256(['uint256', 'address', 'uint256'], [BigInt(chainId), registry, BigInt(id)])) >> 8n;
/** 등록부의 개봉 요청(번호순, 가장 최근 max 건) — { id, account(계정 주소), requester, reasonHash, requestedAt, shares:[index] }. PPID 는 그 계정의 기록(recordOf)에 있다. 하나씩 읽으므로 상한을 둔다(요청은 아무나 낼 수 있다 — 2026-11-26 검토 M-2). */
export async function listOpenRequests(registry, { max = 200 } = {}) {
  const n = Number(await registry.requestCount()), out = [];
  for (let id = Math.max(0, n - max); id < n; id++) {
    const q = await registry.requestOf(id);
    out.push(requestRow(id, q));
  }
  return out;
}
const requestRow = (id, q) => ({ id, account: q.account, requester: q.requester, reasonHash: q.reasonHash, requestedAt: Number(q.requestedAt), shares: [1, 2, 3].filter((i) => (Number(q.shareBits) >> (i - 1)) & 1) });
/** 이 계정들에 온 개봉 요청만(2026-12-21 사용자 결정 — 개봉 알림은 "내 계정 이벤트만 읽기"): OpenRequested 를 색인된 account 로 걸러 읽어(eth_getLogs) 요청 번호를 얻고, 그 번호만
 *  requestOf 로 읽는다 — 남이 다른 계정에 요청을 많이 내도 내 요청이 밀려나지 않는다. 계정이 없으면 체인을 읽지 않고 빈 목록이다. 내 계정에 온 요청이 많으면 가장 최근 max 건.
 *  모양은 listOpenRequests 와 같다(번호순). 지갑의 개봉 알림만 쓴다 — 서비스·zkIdP·감사자·콘솔은 listOpenRequests 그대로. */
export async function listOpenRequestsFor(registry, accounts, { max = 200 } = {}) {
  const list = [...new Set((accounts ?? []).filter(isAddress).map((a) => ethers.getAddress(a.toLowerCase())))];
  if (!list.length) return [];
  const logs = await registry.queryFilter(registry.filters.OpenRequested(null, list), 0, 'latest');
  const ids = [...new Set(logs.map((l) => Number(l.args.id)))].sort((a, b) => a - b).slice(-max);
  // 요청 거래의 해시(셀프 피드백 4차 O15): /user 의 개봉 알림 줄이 체인에서 확인할 링크를 단다
  const hashOf = new Map(logs.map((l) => [Number(l.args.id), l.transactionHash ?? null]));
  const out = [];
  for (const id of ids) out.push({ ...requestRow(id, await registry.requestOf(id)), txHash: hashOf.get(id) ?? null });
  return out;
}
