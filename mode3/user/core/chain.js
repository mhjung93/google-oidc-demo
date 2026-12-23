// mode3/user/core/chain.js — 거울 뷰 동기화(V10 규칙, mode3_wallet_agent.js syncAll 에서 옮겨 왔다 — 에이전트는 RCL 제거(2026-12-07)에 맞추지 않아 아직 폐기 트리도 읽는 옛 모양이다).
// 증분 체크포인트는 없다(계획 R2): 등록부 트리를 창세기부터 재생한다.
// 2026-12-07(스펙 no-rcl §8): 폐기 목록(RCL)은 없다 — 등록부만 읽는다. 세션이 끝났는지는 계정의 세션 키별 counter(sessionBound)로 본다.
import { ethers } from 'ethers';
import { syncRegistryTree } from '../../../lib/mode3_wallet.js';
import { MODE3_ROOTS_ABI } from '../../../lib/mode3_log.js';
import { factoryAt, walletAt, walletInterface } from '../../../lib/mode3_onchain.js';
import { bounded } from '../../../lib/mode3_health.js';
const SESSION_BOUND_MS = 3000;
const REGISTRY_READ_MS = 15_000;   // 캐노니컬 등록부 재생 한 번(로그 읽기 포함)의 상한(L9)
const SYNC_READ_MS = 20_000;   // syncAll 의 거울 읽기 + 등록부 재생 한 번의 상한(L17) — 재생 상한(15초)에 거울 읽기 몫을 더한 값
const POINT_READ_MS = 5_000;   // 체인 id·계정 주소 읽기 한 번의 상한(L18) — user_core 의 CHAIN_READ_MS 와 같은 값
const tagged = (reason, msg) => Object.assign(new Error(msg ?? reason), { reason });
export function createChain({ provider, canonProvider = provider, logAddress, mirrorAddress }) {
  const mirror = mirrorAddress ? new ethers.Contract(mirrorAddress, MODE3_ROOTS_ABI, provider) : null;
  let chainIdCache = null; const acct = new Map(), windows = new Map();
  const missing = () => (!logAddress ? 'CIA_LOG_ADDRESS not configured' : !mirrorAddress ? 'MODE3_MIRROR_ADDRESS not configured' : null);
  const c = {
    missing,
    // 상한(2026-12-19 L18): 연결은 받고 답하지 않는 RPC 에서 첫 체인 id 읽기가 끝없이 기다리지 않게 — 넘기거나 실패하면 chain_unavailable(캐시하지 않는다)
    async chainId() {
      if (chainIdCache === null) {
        try { chainIdCache = (await bounded(provider.getNetwork(), POINT_READ_MS)).chainId; }
        catch (e) { throw tagged('chain_unavailable', e?.shortMessage ?? e?.message); }
      }
      return chainIdCache;
    },
    async head() { return BigInt(await provider.getBlockNumber()); },
    /** 대상 체인 거울의 세 값을 한 블록(head)에서 읽는다 — 서로 다른 블록의 regRoot·epoch 를 짝짓지 않게. */
    async mirrorView() {
      const head = await c.head(); const blockTag = Number(head);
      const [regRoot, epoch, last] = await Promise.all([mirror.regRoot({ blockTag }), mirror.epoch({ blockTag }), mirror.lastPublishedBlock({ blockTag })]);
      return { regRoot: BigInt(regRoot), epoch: BigInt(epoch), head, lastPublishedBlock: BigInt(last) };
    },
    /** 에이전트 syncAll 의 반환 모양에서 폐기 트리 칸을 뺀 것. RPC 실패는 chain_unavailable, 거울·캐노니컬 불일치는 sync_unstable 로 태그한다.
     *  돌려주는 regRoot·epoch·registry 는 **거울 뷰**다(RP·계정 컨트랙트가 거울만 읽는다). canonical 은 캐노니컬 최신 — 내 슬롯 확인용. */
    async syncAll() {
      const m = missing(); if (m) throw tagged('chain_unavailable', m);
      let mv, reg;
      // 상한(2026-12-19 L17): 응용 체인(거울)이나 등록부 체인(캐노니컬 로그)이 연결은 받고 답하지 않으면 로그인·출금 준비·재검증이 여기서 끝없이 기다렸다 — 넘기면 chain_unavailable
      try {
        ({ mv, reg } = await bounded((async () => ({ mv: await c.mirrorView(), reg: await syncRegistryTree(canonProvider, logAddress) }))(), SYNC_READ_MS));
      } catch (e) { if (e.reason) throw e; throw tagged('chain_unavailable', e.shortMessage ?? e.message); }
      const canonical = { regRoot: reg.root, epoch: reg.epoch, registry: reg.tree };
      // 거울이 캐노니컬보다 앞설 수는 없다(거울은 캐노니컬에 게시된 서명만 받는다) — 그렇게 보이면 두 RPC 가 서로 다른 캐노니컬 로그를 보고 있다.
      if (mv.epoch > canonical.epoch) throw tagged('sync_unstable', `sync_unstable: 거울 epoch(${mv.epoch}) 가 캐노니컬 epoch(${canonical.epoch}) 보다 앞서 있다`);
      let registry = reg.tree;
      if (reg.root !== mv.regRoot) {
        // 거울이 뒤처져 있다 — 거울 epoch 시점의 트리로 되감는다(fail-closed: 재생 root 가 거울과 다르면 던진다).
        try { ({ registry } = await bounded(c.replayAt(mv.epoch, mv.regRoot), REGISTRY_READ_MS)); } catch (e) { throw tagged(e?.message === 'timeout' ? 'chain_unavailable' : 'sync_unstable', e.message); }
      }
      return { regRoot: mv.regRoot, epoch: mv.epoch, head: mv.head, registry, chainId: await c.chainId(), mirror: { lastPublishedBlock: mv.lastPublishedBlock }, canonical };
    },
    /** 캐노니컬 이벤트를 epoch 까지만 재생해 regRoot 와 대조한 등록부 트리. 맞지 않으면 미태그 Error. */
    async replayAt(epoch, regRoot) {
      const reg = await syncRegistryTree(canonProvider, logAddress, { untilEpoch: epoch, expectRoot: regRoot });
      return { registry: reg.tree };
    },
    /** 캐노니컬 최신 등록부 트리(창세기부터 재생) — 거울은 읽지 않는다. 속성 저장이 지금 자격증명(내 슬롯의 리프)을 확인하고 recordTx 가 내 리프의 유무를 볼 때 쓴다.
     *  RPC 실패는 chain_unavailable 로 태그한다. */
    async canonicalRegistry() {
      const m = missing(); if (m) throw tagged('chain_unavailable', m);
      // 상한(2026-12-19 L9): 답 없는 RPC 에서 등록부 재생(창세기부터)이 끝없이 기다리지 않게 — 넘기면 chain_unavailable(부르는 쪽이 이미 그 사유를 다룬다)
      try { return (await bounded(syncRegistryTree(canonProvider, logAddress), REGISTRY_READ_MS)).tree; }
      catch (e) { if (e.reason) throw e; throw tagged('chain_unavailable', e.shortMessage ?? e.message); }
    },
    /** 거울에서 그 등록부 root(10진)가 대체된 블록(regSupersededAt — 최신 root·이력 밖의 root 는 0n). 못 읽으면 던진다. */
    async regSupersededAt(root) { return BigInt(await mirror.regSupersededAt(ethers.toBeHex(BigInt(root), 32))); },
    /** 팩토리의 rootWindow(계정이 같은 값을 받는다 — 불변이라 팩토리마다 캐시). 못 읽으면 던진다. */
    async rootWindow(factoryAddress) {
      if (!windows.has(factoryAddress)) windows.set(factoryAddress, BigInt(await factoryAt(factoryAddress, provider).rootWindow()));
      return windows.get(factoryAddress);
    },
    /** 거래 tx 와 같은 호출을 blockTag 의 상태에 다시 걸어 되돌림 이름을 읽는다(계정 ABI 의 오류 이름) — 되돌려지지 않으면 null, 이름을 모르는 되돌림은 'unknown'.
     *  RPC 가 답하지 않거나 그 블록의 상태를 내주지 못하면 던진다(호출자가 가리지 않는다). */
    async revertNameAt(tx, blockTag) {
      try {
        await bounded(provider.call({ from: tx.from, to: tx.to, data: tx.data, value: tx.value ?? 0n, gasLimit: tx.gasLimit, blockTag }), SESSION_BOUND_MS);
        return null;
      } catch (e) {
        if (e?.code !== 'CALL_EXCEPTION' || typeof e.data !== 'string' || e.data.length < 10) throw tagged('chain_unavailable', e?.shortMessage ?? e?.message);
        try { return walletInterface.parseError(e.data)?.name ?? 'unknown'; } catch { return 'unknown'; }
      }
    },
    /** PPID 계정 주소(팩토리 computeAddress) — (factory, PPID) 별 캐시. RPC 실패·상한(5초, L18) 초과면 null(표기만 비운다 — 주소가 꼭 필요한 호출자는 null 을 chain_unavailable 로 다룬다). */
    async accountAddressOf(factoryAddress, PPID) {
      const k = `${factoryAddress}:${PPID}`; if (acct.has(k)) return acct.get(k);
      try { const a = await bounded(factoryAt(factoryAddress, provider).computeAddress(BigInt(PPID)), POINT_READ_MS); acct.set(k, a); return a; } catch { return null; }
    },
    /** 계정의 세션 키별 counter(스펙 no-rcl §3.1): 0 = 끝난 적 없음, 아니면 c + 1(c = 끝내기 요청에 실은 값 — 세션 키가 서명한다, 2026-12-23 스펙 attacks-counter-multinode §3). 계정이 아직 배포되지 않았으면(코드 없음) 0n,
     *  읽지 못하면 null — 호출자가 chain_unavailable 로 다룬다. 3초 안에 답이 없어도 못 읽은 것과 같다(로그인·재검증·거래·끝내기 확인이 모두 이 읽기를 거친다 —
     *  RPC 가 멈추면 화면이 끝없이 기다리지 않게. 다른 체인 읽기의 1.2초보다 넉넉히 두어 정상 응답을 놓치지 않는다). */
    async sessionBound(account, pk_i) {
      try {
        return await bounded((async () => {
          if ((await provider.getCode(account)) === '0x') return 0n;
          return BigInt(await walletAt(account, provider).sessionBound(BigInt(pk_i)));
        })(), SESSION_BOUND_MS);
      } catch { return null; }
    },
    factory: (address) => factoryAt(address, provider),
  };
  return c;
}
