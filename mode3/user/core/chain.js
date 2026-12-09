// mode3/user/core/chain.js — 거울 뷰 동기화(V10 규칙, mode3_wallet_agent.js syncAll 에서 옮겨 왔다 — 에이전트는 RCL 제거(2026-12-07)에 맞추지 않아 아직 폐기 트리도 읽는 옛 모양이다).
// 증분 체크포인트는 없다(계획 R2): 등록부 트리를 창세기부터 재생한다.
// 2026-12-07(스펙 no-rcl §8): 폐기 목록(RCL)은 없다 — 등록부만 읽는다. 세션이 끝났는지는 계정의 세션 키별 counter(sessionBound)로 본다.
import { ethers } from 'ethers';
import { syncRegistryTree } from '../../../lib/mode3_wallet.js';
import { MODE3_ROOTS_ABI } from '../../../lib/mode3_log.js';
import { factoryAt, walletAt } from '../../../lib/mode3_onchain.js';
import { bounded } from '../../../lib/mode3_health.js';
const SESSION_BOUND_MS = 3000;
const tagged = (reason, msg) => Object.assign(new Error(msg ?? reason), { reason });
export function createChain({ provider, canonProvider = provider, logAddress, mirrorAddress }) {
  const mirror = mirrorAddress ? new ethers.Contract(mirrorAddress, MODE3_ROOTS_ABI, provider) : null;
  let chainIdCache = null; const acct = new Map();
  const missing = () => (!logAddress ? 'CIA_LOG_ADDRESS not configured' : !mirrorAddress ? 'MODE3_MIRROR_ADDRESS not configured' : null);
  const c = {
    missing,
    async chainId() { if (chainIdCache === null) chainIdCache = (await provider.getNetwork()).chainId; return chainIdCache; },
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
      try {
        mv = await c.mirrorView();
        reg = await syncRegistryTree(canonProvider, logAddress);
      } catch (e) { if (e.reason) throw e; throw tagged('chain_unavailable', e.shortMessage ?? e.message); }
      const canonical = { regRoot: reg.root, epoch: reg.epoch, registry: reg.tree };
      // 거울이 캐노니컬보다 앞설 수는 없다(거울은 캐노니컬에 게시된 서명만 받는다) — 그렇게 보이면 두 RPC 가 서로 다른 캐노니컬 로그를 보고 있다.
      if (mv.epoch > canonical.epoch) throw tagged('sync_unstable', `sync_unstable: 거울 epoch(${mv.epoch}) 가 캐노니컬 epoch(${canonical.epoch}) 보다 앞서 있다`);
      let registry = reg.tree;
      if (reg.root !== mv.regRoot) {
        // 거울이 뒤처져 있다 — 거울 epoch 시점의 트리로 되감는다(fail-closed: 재생 root 가 거울과 다르면 던진다).
        try { ({ registry } = await c.replayAt(mv.epoch, mv.regRoot)); } catch (e) { throw tagged('sync_unstable', e.message); }
      }
      return { regRoot: mv.regRoot, epoch: mv.epoch, head: mv.head, registry, chainId: await c.chainId(), mirror: { lastPublishedBlock: mv.lastPublishedBlock }, canonical };
    },
    /** 캐노니컬 이벤트를 epoch 까지만 재생해 regRoot 와 대조한 등록부 트리. 맞지 않으면 미태그 Error. */
    async replayAt(epoch, regRoot) {
      const reg = await syncRegistryTree(canonProvider, logAddress, { untilEpoch: epoch, expectRoot: regRoot });
      return { registry: reg.tree };
    },
    /** PPID 계정 주소(팩토리 computeAddress) — (factory, PPID) 별 캐시. RPC 실패면 null(표기만 비운다). */
    async accountAddressOf(factoryAddress, PPID) {
      const k = `${factoryAddress}:${PPID}`; if (acct.has(k)) return acct.get(k);
      try { const a = await factoryAt(factoryAddress, provider).computeAddress(BigInt(PPID)); acct.set(k, a); return a; } catch { return null; }
    },
    /** 계정의 세션 키별 counter(스펙 no-rcl §3.1): 0 = 끝난 적 없음, 아니면 c + 1(c = 끝낸 순간의 계정 nonce). 계정이 아직 배포되지 않았으면(코드 없음) 0n,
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
