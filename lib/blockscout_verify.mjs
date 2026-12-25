// 로컬 Blockscout 컨트랙트 자동 검증의 순수 함수 — 스펙 docs/superpowers/specs/2026-11-18-blockscout-auto-verify-design.md §2.
// 감시자(scripts/blockscout_verify_watch.mjs)가 쓴다. 체인도 Blockscout 도 부르지 않는다 — hardhat 산출물(artifacts/)만 읽는다.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ethers } from 'ethers';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'artifacts');
/** 응용 체인에 올라오는 컨트랙트(스펙 §0)와 등록부 체인(옛 폐기(RCL) 체인)의 캐노니컬 로그 Mode3Log(2026-11-25) — 감시자 둘이 같은 목록을 쓴다(체인에 없는 것은 나타나지 않을 뿐이다).
 *  생성자 인자는 생성 tx 입력에서 떼므로(ctorArgsFromCreation) 생성자 모양이 바뀌어도(2026-12-07 스펙 no-rcl §5: Mode3Log·Mode3Mirror 는 빈 등록부 root 하나) 여기는 그대로다. */
// TraceRegistry·TraceVerifier(2026-11-26 추적 기록): 검증돼야 탐색기가 TraceRegistered·OpenRequested·ShareSubmitted 이벤트를 이름으로 보인다
export const TARGETS = ['Mode3Mirror', 'PiTxVerifier', 'Mode3WalletFactory', 'Mode3Wallet', 'Mode3Log', 'TraceRegistry', 'TraceVerifier'];   // 2026-12-25: 계정의 검증기는 PiTxVerifier(거래용 회로), AttrGate 는 없앴다
/** Mode3WalletFactory.deploy(uint256) — 지갑은 이 호출로만 생긴다(팩토리는 이벤트를 내지 않는다, B6). */
export const DEPLOY_SELECTOR = ethers.id('deploy(uint256)').slice(0, 10);
// 2026-12-21: 2026-12-04(스펙 ppid-account-trace §11)부터 계정은 첫 로그인의 추적 기록 등록 안에서 배포된다 — TraceRegistry.register 가 팩토리의 deploy 를 부른다.
// 그 거래의 받는 곳은 등록부라, 팩토리로 직접 간 deploy 만 보면 계정 컨트랙트를 놓친다(탐색기가 그 계정의 거래 입력·되돌림 이름을 풀지 못했다).
const REGISTER_IFACE = new ethers.Interface(['function register(address account, address factory, uint256 ppid, uint256 arid, uint256 c1x, uint256 c1y, uint256 c2, uint256[2] a, uint256[2][2] b, uint256[2] c)']);
/** TraceRegistry.register(…) 의 선택자 — 본문의 둘째·셋째 인자가 (팩토리, ppid) 다. */
export const REGISTER_SELECTOR = REGISTER_IFACE.getFunction('register').selector;
/** 거래 하나가 부른 계정 배포 — { factory(소문자), ppid } | null. 팩토리로 직접 간 deploy(uint256), 또는 아는 팩토리를 가리키는 등록부의 register.
 *  knownFactories: 소문자 팩토리 주소의 Set·Map(has 만 쓴다). 그 주소에 실제로 계정이 있는지는 부른 쪽이 코드로 확인한다(이미 있던 계정이면 register 는 배포하지 않는다). */
export function walletDeployOf({ to, data }, knownFactories) {
  if (typeof to !== 'string' || typeof data !== 'string') return null;
  const t = to.toLowerCase();
  try {
    if (data.startsWith(DEPLOY_SELECTOR)) {
      if (!knownFactories.has(t)) return null;
      const [ppid] = ethers.AbiCoder.defaultAbiCoder().decode(['uint256'], '0x' + data.slice(10));
      return { factory: t, ppid };
    }
    if (data.startsWith(REGISTER_SELECTOR)) {
      const d = REGISTER_IFACE.decodeFunctionData('register', data), f = String(d.factory).toLowerCase();
      return knownFactories.has(f) ? { factory: f, ppid: d.ppid } : null;
    }
  } catch { return null; }
  return null;
}
/** Mode3Wallet 생성자 인자의 타입(contracts/Mode3Wallet.sol) — ppid 뒤는 팩토리의 public immutable 게터와 같은 순서다. */
const WALLET_CTOR_TYPES = ['uint256', 'uint256', 'uint256', 'uint256', 'uint256', 'uint256', 'address', 'address', 'uint64', 'uint64', 'uint64'];
export const FACTORY_GETTERS = ['arid', 'pkCIAX', 'pkCIAY', 'pkTraceX', 'pkTraceY', 'verifier', 'log', 'maxRootAge', 'maxLifetime', 'rootWindow'];

/** 대상 artifact 와 그 컴파일 job(build-info)을 읽는다. build-info 는 **<이름>.dbg.json 이 가리키는 파일 하나**다 — 같은 소스를 담은 다른 build-info 는
 *  설정(viaIR)이 달라 배포되는 것과 다른 코드를 낼 수 있다(PiTxVerifier). immutable 위치는 artifact 에 없고 build-info 의 output 에만 있다(B4). */
export function loadArtifacts(names = TARGETS, root = ROOT) {
  return names.map((name) => {
    const dir = path.join(root, 'contracts', `${name}.sol`);
    const art = JSON.parse(fs.readFileSync(path.join(dir, `${name}.json`), 'utf8'));
    const buildInfoPath = path.resolve(dir, JSON.parse(fs.readFileSync(path.join(dir, `${name}.dbg.json`), 'utf8')).buildInfo);
    const bi = JSON.parse(fs.readFileSync(buildInfoPath, 'utf8'));
    const refs = bi.output.contracts[art.sourceName][name].evm.deployedBytecode.immutableReferences ?? {};
    return { name, sourceName: art.sourceName, abi: art.abi, bytecode: art.bytecode, deployedBytecode: art.deployedBytecode,
      immutableRefs: Object.values(refs).flat().map(({ start, length }) => ({ start, length })), buildInfoPath, solcLongVersion: bi.solcLongVersion, standardInput: bi.input };
  });
}

const maskedHex = (hex, refs) => { const b = Buffer.from(hex.slice(2), 'hex'); for (const { start, length } of refs) b.fill(0, start, start + length); return b.toString('hex'); };
/** 체인의 런타임 코드가 어느 대상의 것인지 — immutable 자리를 0 으로 가리고 견준다. 맞는 것이 없으면 null(테스트·벤치 컨트랙트는 건너뛴다). */
export function matchRuntime(code, artifacts) {
  if (typeof code !== 'string' || code.length <= 2) return null;
  for (const a of artifacts) {
    if (code.length !== a.deployedBytecode.length) continue;
    if (maskedHex(code.toLowerCase(), a.immutableRefs) === maskedHex(a.deployedBytecode.toLowerCase(), a.immutableRefs)) return a.name;
  }
  return null;
}

/** 직접 배포 tx 의 입력에서 생성자 인자(hex, 0x 없음)를 뗀다 — 입력이 이 artifact 의 생성 코드로 시작하지 않으면 null(B5). */
export function ctorArgsFromCreation(input, artifact) {
  const code = artifact.bytecode.toLowerCase(), data = String(input).toLowerCase();
  return data.startsWith(code) ? data.slice(code.length) : null;
}

/** 팩토리가 만든 지갑의 생성자 인자(hex, 0x 없음) — factoryValues 는 팩토리 게터(FACTORY_GETTERS)로 읽은 값(B6). */
export function walletCtorArgs(factoryValues, ppid) {
  return ethers.AbiCoder.defaultAbiCoder().encode(WALLET_CTOR_TYPES, [ppid, ...FACTORY_GETTERS.map((k) => factoryValues[k])]).slice(2);
}
// 포기한 주소의 다시 보기(2026-12-21 셀프 피드백 4차 O25): 색인되지 않음·제출 횟수 초과로 포기한 주소를 영영 버리지 않는다 — 간격(BS_RETRY_MS, 기본 5분)을 두고
// 처음 상태로 되돌려 다시 대기열에 넣는다. 그 계정의 거절 거래가 탐색기에서 끝내 이름 없이 남지 않게
export const RETRY_PARK_MS_DEFAULT = 5 * 60_000;
/** 포기한 주소 하나를 쉬게 둔다 — retryAt 에 다시 본다. */
export const parkedItem = (item, now, retryMs = RETRY_PARK_MS_DEFAULT) => ({ item, retryAt: now + retryMs });
/** 쉬던 주소를 처음 상태로(제출 0번·색인 기다림을 새로 센다) — rounds 는 몇 번째 다시 보기인지. */
export const revivedItem = (item, now) => ({ ...item, state: 'new', tries: 0, seenAt: now, submittedAt: 0, rounds: (item.rounds ?? 0) + 1 });
