// 로컬 Blockscout 자동 검증의 순수 함수(lib/blockscout_verify.mjs) — 스펙 docs/superpowers/specs/2026-11-18-blockscout-auto-verify-design.md §3.
// 체인도 Blockscout 도 쓰지 않는다. hardhat 컴파일 산출물(artifacts/ — git 에는 없다)만 읽는다: 없으면 BLOCKED 로 끝난다(npx hardhat compile).
//   node tests/test_blockscout_verify.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { ethers } from 'ethers';
import { TARGETS, loadArtifacts, matchRuntime, ctorArgsFromCreation, walletCtorArgs, DEPLOY_SELECTOR, REGISTER_SELECTOR, walletDeployOf } from '../lib/blockscout_verify.mjs';

if (!fs.existsSync(new URL('../artifacts/build-info', import.meta.url))) { console.log('BLOCKED: artifacts/ 가 없다 — npx hardhat compile'); process.exit(1); }

let fails = 0;
function t(name, fn) { try { fn(); console.log('ok   -', name); } catch (e) { fails++; console.log('FAIL -', name, '\n      ', e.message); } }

const arts = loadArtifacts();
const by = Object.fromEntries(arts.map((a) => [a.name, a]));
/** immutable 자리에 0 이 아닌 값을 채운 런타임 코드 — 체인에 올라간 모습을 흉내 낸다. */
const filled = (a, byte = 0xab) => { const b = Buffer.from(a.deployedBytecode.slice(2), 'hex'); for (const { start, length } of a.immutableRefs) b.fill(byte, start, start + length); return '0x' + b.toString('hex'); };

t('대상을 모두 읽는다(2026-11-25: 폐기 체인의 Mode3Log · 2026-12-25: 계정의 검증기는 PiTxVerifier, AttrGate 는 없다)', () => {
  assert.deepEqual(arts.map((a) => a.name), TARGETS);
  assert.deepEqual(TARGETS, ['Mode3Mirror', 'PiTxVerifier', 'Mode3WalletFactory', 'Mode3Wallet', 'Mode3Log', 'TraceRegistry', 'TraceVerifier']);
  for (const a of arts) { assert.match(a.solcLongVersion, /^0\.8\.24\+commit\./, a.name); assert.ok(a.standardInput.sources[a.sourceName], `${a.name}: 표준 입력에 자기 소스`); }
});

// §2: build-info 는 <이름>.dbg.json 이 가리키는 파일 하나다 — PiTxVerifier 는 build-info 여럿에 들어 있고 대부분 배포되는 것과 다른 코드를 낸다.
t('고른 build-info 의 런타임 코드가 artifact 와 같다(여섯 대상 모두)', () => {
  for (const a of arts) {
    const bi = JSON.parse(fs.readFileSync(a.buildInfoPath, 'utf8'));
    assert.equal('0x' + bi.output.contracts[a.sourceName][a.name].evm.deployedBytecode.object, a.deployedBytecode, a.name);
  }
});

t('immutable 자리를 채운 런타임 코드가 자기 이름으로 판별되고 다른 이름과 섞이지 않는다', () => {
  for (const a of arts) { assert.equal(matchRuntime(filled(a), arts), a.name); assert.equal(matchRuntime(a.deployedBytecode, arts), a.name); }
  assert.equal(matchRuntime('0x', arts), null);
  assert.equal(matchRuntime('0x6080604052', arts), null);
});

t('immutable 가림은 그 자리만 가린다 — 다른 바이트가 바뀌면 판별되지 않는다', () => {
  assert.equal(by.Mode3Wallet.immutableRefs.length > 0 && by.Mode3WalletFactory.immutableRefs.length > 0 && by.Mode3Mirror.immutableRefs.length > 0, true);
  assert.equal(by.PiTxVerifier.immutableRefs.length, 0, 'PiTxVerifier 는 immutable 이 없다');
  for (const a of arts) {
    const masked = new Set(); for (const { start, length } of a.immutableRefs) for (let i = start; i < start + length; i++) masked.add(i);
    const b = Buffer.from(filled(a).slice(2), 'hex');
    let i = 0; while (masked.has(i)) i++;   // 가려지지 않는 첫 바이트
    b[i] ^= 0xff;
    assert.equal(matchRuntime('0x' + b.toString('hex'), arts), null, a.name);
  }
});

t('ctorArgsFromCreation: 생성 tx 입력에서 생성자 인자를 되돌린다', () => {
  // 팩토리: constructor(address verifier, uint256 arid, uint256 pkCIAX, uint256 pkCIAY, uint256 pkTraceX, uint256 pkTraceY, address log, uint64 maxRootAge, uint64 maxLifetime, uint64 rootWindow, address traceRegistry) — 마지막은 2026-12-25(추적 기록 등록부, 0 = 열린 팩토리)
  const facCtor = by.Mode3WalletFactory.abi.find((x) => x.type === 'constructor').inputs;
  assert.deepEqual(facCtor.map((i) => i.type), ['address', 'uint256', 'uint256', 'uint256', 'uint256', 'uint256', 'address', 'uint64', 'uint64', 'uint64', 'address']);
  const args = ethers.AbiCoder.defaultAbiCoder().encode(facCtor.map((i) => i.type), ['0x' + '11'.repeat(20), 7n, 1n, 2n, 3n, 4n, '0x' + '22'.repeat(20), 100n, 400n, 20n, '0x' + '44'.repeat(20)]);
  assert.equal(ctorArgsFromCreation(by.Mode3WalletFactory.bytecode + args.slice(2), by.Mode3WalletFactory), args.slice(2));
  assert.equal(ctorArgsFromCreation(by.PiTxVerifier.bytecode, by.PiTxVerifier), '', '인자 없는 생성자');
  // 등록부 체인의 로그: constructor(address cia, bytes32 emptyRegRoot) — 2026-12-07(스펙 no-rcl §5) 폐기 root 가 빠졌다
  const logCtor = by.Mode3Log.abi.find((x) => x.type === 'constructor').inputs;
  assert.deepEqual(logCtor.map((i) => [i.name, i.type]), [['cia_', 'address'], ['emptyRegRoot', 'bytes32']]);
  const la = ethers.AbiCoder.defaultAbiCoder().encode(logCtor.map((i) => i.type), ['0x' + '11'.repeat(20), '0x' + '33'.repeat(32)]);
  assert.equal(ctorArgsFromCreation(by.Mode3Log.bytecode + la.slice(2), by.Mode3Log), la.slice(2)); assert.equal(ctorArgsFromCreation(by.Mode3Log.bytecode + la.slice(2), by.Mode3Mirror), null, '거울과 섞이지 않는다');
  // 거울: constructor(address cia, uint256 canonicalChainId, address canonicalLog, bytes32 emptyRegRoot)
  const mirCtor = by.Mode3Mirror.abi.find((x) => x.type === 'constructor').inputs;
  assert.deepEqual(mirCtor.map((i) => i.type), ['address', 'uint256', 'address', 'bytes32']);
  const ma = ethers.AbiCoder.defaultAbiCoder().encode(mirCtor.map((i) => i.type), ['0x' + '11'.repeat(20), 31338n, '0x' + '44'.repeat(20), '0x' + '33'.repeat(32)]);
  assert.equal(ctorArgsFromCreation(by.Mode3Mirror.bytecode + ma.slice(2), by.Mode3Mirror), ma.slice(2));
  assert.equal(ctorArgsFromCreation('0x6080' + args.slice(2), by.Mode3WalletFactory), null, '이 artifact 의 생성 코드가 아니다');
});

t('walletCtorArgs: Mode3Wallet 생성자 ABI 로 풀면 순서가 맞다(ppid 가 맨 앞, 나머지는 팩토리 값)', () => {
  const f = { arid: 2n, pkCIAX: 3n, pkCIAY: 4n, pkTraceX: 5n, pkTraceY: 6n, verifier: '0x' + '22'.repeat(20), log: '0x' + '33'.repeat(20), maxRootAge: 100n, maxLifetime: 400n, rootWindow: 20n };
  const hex = walletCtorArgs(f, 1n);
  const ctor = by.Mode3Wallet.abi.find((x) => x.type === 'constructor');
  assert.deepEqual(ctor.inputs.map((i) => i.name), ['_ppid', '_arid', '_pkCIAX', '_pkCIAY', '_pkTraceX', '_pkTraceY', '_verifier', '_log', '_maxRootAge', '_maxLifetime', '_rootWindow']);
  const d = ethers.AbiCoder.defaultAbiCoder().decode(ctor.inputs.map((i) => i.type), '0x' + hex);
  assert.deepEqual(d.map((v) => (typeof v === 'string' ? v.toLowerCase() : v)), [1n, 2n, 3n, 4n, 5n, 6n, f.verifier, f.log, 100n, 400n, 20n]);
});

t('DEPLOY_SELECTOR 는 팩토리의 deploy(uint256)', () => {
  assert.equal(DEPLOY_SELECTOR, new ethers.Interface(by.Mode3WalletFactory.abi).getFunction('deploy').selector);
});

// 2026-12-21: 2026-12-04 부터 계정은 첫 로그인의 추적 기록 등록(TraceRegistry.register) 안에서 팩토리가 배포한다 — 거래의 받는 곳이 팩토리가 아니라 등록부라
// 감시자가 계정 컨트랙트를 놓쳤다(탐색기가 그 계정의 거래 입력·되돌림 이름을 풀지 못했다). 등록 거래에서도 (팩토리, ppid) 를 꺼낸다.
t('REGISTER_SELECTOR 는 등록부의 register', () => {
  assert.equal(REGISTER_SELECTOR, new ethers.Interface(by.TraceRegistry.abi).getFunction('register').selector);
});
t('walletDeployOf: 팩토리의 deploy 와 등록부의 register 에서 (팩토리, ppid) 를 꺼낸다 — 모르는 팩토리·다른 호출·팩토리 없는 등록은 null', () => {
  const F = '0x' + 'aa'.repeat(20), G = '0x' + 'bb'.repeat(20), R = '0x' + 'cc'.repeat(20), ACCT = '0x' + 'dd'.repeat(20);
  const known = new Set([F]);
  const fi = new ethers.Interface(by.Mode3WalletFactory.abi), ri = new ethers.Interface(by.TraceRegistry.abi);
  const reg = (factory, ppid) => ri.encodeFunctionData('register', [ACCT, factory, ppid, 7n, 1n, 2n, 3n, [0n, 0n], [[0n, 0n], [0n, 0n]], [0n, 0n]]);
  assert.deepEqual(walletDeployOf({ to: F, data: fi.encodeFunctionData('deploy', [42n]) }, known), { factory: F, ppid: 42n });
  assert.deepEqual(walletDeployOf({ to: F.toUpperCase().replace('0X', '0x'), data: fi.encodeFunctionData('deploy', [42n]) }, known), { factory: F, ppid: 42n }, '주소의 대소문자');
  assert.deepEqual(walletDeployOf({ to: R, data: reg(F, 43n) }, known), { factory: F, ppid: 43n });
  assert.equal(walletDeployOf({ to: G, data: fi.encodeFunctionData('deploy', [42n]) }, known), null, '모르는 팩토리의 deploy');
  assert.equal(walletDeployOf({ to: R, data: reg(G, 43n) }, known), null, '모르는 팩토리를 가리키는 등록');
  assert.equal(walletDeployOf({ to: R, data: reg(ethers.ZeroAddress, 43n) }, known), null, '팩토리 없는 등록');
  assert.equal(walletDeployOf({ to: R, data: ri.encodeFunctionData('requestOpen', [ACCT, ethers.ZeroHash]) }, known), null, '다른 호출');
  assert.equal(walletDeployOf({ to: R, data: REGISTER_SELECTOR + '00' }, known), null, '잘린 본문');
  assert.equal(walletDeployOf({ to: null, data: '0x6080' }, known), null, '직접 배포');
});

// 셀프 피드백 4차 O25: 포기한 주소(색인되지 않음·제출 5번 실패)를 영영 버리지 않는다 — 간격(기본 5분)을 두고 처음 상태로 되돌려 다시 본다
const lib = await import('../lib/blockscout_verify.mjs');
t('O25 포기한 주소는 retryAt 뒤 처음 상태(제출 0번·새로 센 색인 기다림)로 다시 대기열에 — 몇 번째 다시 보기인지(rounds) 센다', () => {
  assert.equal(typeof lib.parkedItem, 'function', 'parkedItem 이 없다'); assert.equal(typeof lib.revivedItem, 'function', 'revivedItem 이 없다');
  assert.equal(lib.RETRY_PARK_MS_DEFAULT, 5 * 60_000);
  const item = { name: 'Mode3Wallet', address: '0xabc', ctorArgs: '0x', state: 'submitted', tries: 5, seenAt: 1, submittedAt: 2 };
  const p = lib.parkedItem(item, 1000, 300_000); assert.equal(p.retryAt, 301_000); assert.equal(p.item, item);
  const r = lib.revivedItem(item, 5000); assert.deepEqual(r, { ...item, state: 'new', tries: 0, seenAt: 5000, submittedAt: 0, rounds: 1 });
  assert.equal(lib.revivedItem(r, 6000).rounds, 2);
});

console.log(fails ? `\n${fails} FAILED` : '\nall ok');
process.exit(fails ? 1 : 0);
