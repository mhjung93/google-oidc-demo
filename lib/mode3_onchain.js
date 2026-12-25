// Mode 3 온체인 실행 유틸 — 설계 2026-09-18 §5·§6. 지갑 에이전트(서명·제출), RP(팩토리 배포·calldata 디코드),
// 컨트랙트 테스트가 전부 여기 하나를 쓴다. 컨트랙트와 바이트 단위로 맞아야 하는 것(payload digest, ABI)만 둔다.
// 테스트 헬퍼 tests/helpers/mode3_chain.mjs(:8545 노드용) 와는 별개다.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ethers } from 'ethers';
import * as snarkjs from 'snarkjs';
import { setRoot } from './mode3_set_tree.js';
// 배포 대기는 영수증을 직접 묻는다(2026-12-23 스펙 attacks-counter-multinode §4.3 — waitForDeployment 는 블록 주기 0 체인에서 다음 블록을 기다리다 멈춘다)
import { waitDeployed } from './mode3_receipt.js';

const ROOT_DIR = fileURLToPath(new URL('..', import.meta.url));

/** 공개 입력 색인(V11, circuits/pi_cred.circom) — 다른 파일은 숫자 대신 이것을 쓴다. AUID_S·ARID_S·R_S 는 V11 에 붙은 세션 바인딩(온체인은 보지 않는다). */
// 2026-11-19(스펙 trace-without-tag T3): 34 → 29개 — pk_trace(10·11)·tag(12~14)를 뺐고 그 뒤가 5칸씩 당겨졌다. 색인의 정본은 여기다.
// 2026-12-07(스펙 no-rcl §3.2): 29 → 27개 — REV_ROOT(6)·COUNTER(28)를 뺐다. 세션 끝내기는 계정의 세션 키별 counter(Mode3Wallet.endSession)가 막는다.
export const PUB_INDEX = Object.freeze({ PPID: 0, ARID: 1, PK_I: 2, MAX_HEIGHT: 3, CHAINID: 4, ALLOW_AGENT: 5, REG_ROOT: 6, PK_CIA_X: 7, PK_CIA_Y: 8, DISC_MASK: 9, DISC_LO: 10, DISC_HI: 16, SET_SEL: 22, SET_ROOT: 23, AUID_S: 24, ARID_S: 25, R_S: 26, COUNT: 27 });
/** 거래 증명 π_tx 의 공개 입력 색인(2026-12-25, circuits/pi_tx.circom) — 계정 컨트랙트의 execute 가 받는 pub 은 이 아홉 칸이다. 앞 아홉 칸의 뜻·순서는 PUB_INDEX 와 같고,
 *  조건 칸과 AUID_S·ARID_S·R_S 는 없다(체인에 나가지 않는다 — 논문 정의 3). execute 호출 데이터의 pub 을 읽는 코드는 PUB_INDEX 가 아니라 이것을 쓴다. */
export const TX_PUB_INDEX = Object.freeze({ PPID: 0, ARID: 1, PK_I: 2, MAX_HEIGHT: 3, CHAINID: 4, ALLOW_AGENT: 5, REG_ROOT: 6, PK_CIA_X: 7, PK_CIA_Y: 8, COUNT: 9 });
export const ATTR_SLOTS = 6;
export const ZERO_SLOTS = Object.freeze([0n, 0n, 0n, 0n, 0n, 0n]);

/** 스펙 §5.3: root 게시 뒤 이만큼 블록이 지나면 지갑이 RootTooOld 로 멈춘다. IdP 하트비트 간격(50)보다 넉넉히. */
export const MAX_ROOT_AGE_DEFAULT = 100n;
/** 스펙 §3.2(갱신): 지갑이 정한 max_height 의 상한 — 검증자는 head ≤ max_height ≤ head + L 을 요구한다. 지갑 기본 TTL 300 + 그리드 100 = 400. */
export const MAX_LIFETIME_DEFAULT = 400n;
/** 2026-10-25 root 유효 창 §6: 대체된 root 를 이만큼의 블록 동안 더 받는다(타 사용자의 등록·은퇴가 내 진행 중 거래를 튕기지 않게 — 2026-12-07 부터 등록부 root 만). 데모(automine) 기본 20. */
export const ROOT_WINDOW_DEFAULT = 20n;

/** 지갑이 RP 팩토리에서 받아들이는 두 상한의 범위(2026-09-25 리뷰 I-3). 참조 코드 대조(verifyReferenceCode)는
 *  immutable 자리를 0 으로 지우고 비교하므로 이 두 생성자 인자는 코드로 잡히지 않는다 — 값으로 직접 본다.
 *  위쪽은 기본값의 2배·4배까지(RP 가 운영 사정에 맞춰 고를 여지는 남긴다), 아래쪽은 0 을 막는다:
 *  maxRootAge 가 크면 AA 가 게시를 멈춰도 온체인 실행이 계속되고(폐기 신선도 상실), 0 이면 그 팩토리로 만든 계정의
 *  모든 execute 가 revert 한다(주소가 이 인자들로 결정돼 다른 값으로 재배포할 수 없어 보낸 자산이 영구 동결된다). */
export const FACTORY_MAX_ROOT_AGE_BAND = Object.freeze({ min: 1n, max: 2n * MAX_ROOT_AGE_DEFAULT });     // 1..200 블록
export const FACTORY_MAX_LIFETIME_BAND = Object.freeze({ min: 1n, max: 4n * MAX_LIFETIME_DEFAULT });     // 1..1600 블록
/** 지갑이 받아들이는 rootWindow 범위 — 0(최신 root 와, 같은 블록에서 대체된 직전 root 만) 부터 maxRootAge 상한과 같은 200 까지. 너무 크면 은퇴한 자격증명의 옛 π 가 그만큼
 *  오래 통과한다(2026-10-25 설계 §7 한계 2). 세션 끝내기는 창과 무관하게 계정의 세션 키별 counter(endSession)가 막으므로 아래쪽은 0 도 허용한다. */
export const FACTORY_ROOT_WINDOW_BAND = Object.freeze({ min: 0n, max: 2n * MAX_ROOT_AGE_DEFAULT });     // 0..200 블록

export const WALLET_ABI = [
  'function ppid() view returns (uint256)',
  'function arid() view returns (uint256)',
  'function nonce() view returns (uint256)',
  'function maxRootAge() view returns (uint64)',
  'function maxLifetime() view returns (uint64)',
  'function rootWindow() view returns (uint64)',
  'function execute((address to,uint256 value,bytes data,uint256 nonce) payload, bytes sig, uint256[2] a, uint256[2][2] b, uint256[2] c, uint256[27] pub) returns (bool)',
  'function endSession(uint256 pk_i, uint256 c, bytes sig)',
  'function sessionBound(uint256 pk_i) view returns (uint256)',
  'event Executed(uint256 indexed nonceUsed, address indexed to, uint256 value, bool success)',
  'event Mode3Auth(uint256 indexed nonceUsed, uint256 pk_i, uint256 maxHeight, uint256 allowAgent)',   // 2026-11-19: 트레이스 태그 없음
  'event Disclosure(uint256 indexed nonceUsed, uint256 mask, uint256[6] lo, uint256[6] hi, uint256 setSel, uint256 setRoot)',
  'event SessionEnded(uint256 indexed pk_i, uint256 c)',
  'event InnerCallInsufficientBalance(uint256 indexed nonceUsed, uint256 balance, uint256 value)',
  'event InnerCallReverted(uint256 indexed nonceUsed, string reason, bytes returnData)',
  'error CounterTooLarge()',
  'error NonceMismatch(uint256 expected, uint256 got)',
  'error BadSignature()',
  'error WrongWallet()',
  'error UntrustedKeys()',
  'error BadAllowAgent()',
  'error StaleRegistryRoot(bytes32 root)',
  'error RootTooOld(uint256 lastPublished, uint256 current)',
  'error Expired(uint256 currentBlock, uint256 maxHeight)',
  'error TooFarExpiry(uint256 currentBlock, uint256 maxHeight)',
  'error InvalidProof()',
  'error BadDisclosure()',
  'error SessionBounded(uint256 pk_i, uint256 bound)',
  'error SessionAlreadyEnded(uint256 pk_i)',
];
export const FACTORY_ABI = [
  'function computeAddress(uint256 ppid) view returns (address)',
  'function deploy(uint256 ppid) returns (address)',
  'function arid() view returns (uint256)',
  'function verifier() view returns (address)',
  'function log() view returns (address)',
  'function pkCIAX() view returns (uint256)',
  'function pkCIAY() view returns (uint256)',
  'function pkTraceX() view returns (uint256)',
  'function pkTraceY() view returns (uint256)',
  'function maxRootAge() view returns (uint64)',
  'function maxLifetime() view returns (uint64)',
  'function rootWindow() view returns (uint64)',
  'function isWallet(address) view returns (bool)',
];
export const ATTR_GATE_ABI = [
  'function claim()',
  'function claimed(address) view returns (bool)',
  'function factory() view returns (address)',
  'function allowedCountriesRoot() view returns (uint256)',
  'function minAge() view returns (uint64)',
  'function yearOf(uint256) pure returns (uint256)',
  'event Claimed(address indexed wallet, uint64 birthYearHi, uint256 setRoot)',
];
export const walletInterface = new ethers.Interface(WALLET_ABI);

/**
 * Mode3Wallet.execute 의 서명 digest:
 * keccak256(abi.encode(chainid, wallet, to, value, data, nonce, discMask, discLo, discHi, setSel, setRoot, maxHeight, allowAgent)).
 * discMask/discLo/discHi/setSel/setRoot 는 π 의 공개 입력 DISC_MASK·DISC_LO(6)·DISC_HI(6)·SET_SEL·SET_ROOT
 * (2026-09-22 §5.1, V7 §4.2) — 다이제스트가 공개 값 15워드 전부를 덮어야 같은 세션키·같은 mask/sel 의 π 를
 * 다른 대상용 lo/hi/setRoot 로 바꿔 끼우지 못한다(리뷰 수정 1).
 * maxHeight/allowAgent 는 π 의 pub[3]·pub[5] 다(2026-09-25 리뷰 A-2): 빠져 있으면 릴레이어가 σ 는 그대로 두고 같은 사용자·같은 세션키의
 * 다른 π 로 바꿔 끼워, 지갑이 내는 Mode3Auth 가 이번 실행을 인가하지 않은 만료·에이전트 허용을 남기게 된다.
 * 2026-11-19(스펙 trace-without-tag T4): 트레이스 태그 셋(tagC1X·tagC1Y·tagC2)은 회로에서 빠져 다이제스트에도 없다.
 * 이 둘에는 **기본값을 두지 않는다** — 안 넘긴 호출부가 조용히 (0 으로 서명한) 틀린 σ 를 만들면 그 실패는
 * 검증 시점에 BadSignature 로만 보여 원인을 찾기 어렵다. 넘겨야 할 값은 언제나 그 π 의 공개 입력 그대로다.
 */
export function payloadDigest({ chainId, wallet, to, value, data, nonce, discMask = 0n, discLo = [...ZERO_SLOTS], discHi = [...ZERO_SLOTS], setSel = 0n, setRoot = 0n, maxHeight, allowAgent }) {
  for (const [k, v] of [['maxHeight', maxHeight], ['allowAgent', allowAgent]]) {
    if (v === undefined || v === null) throw new Error(`payloadDigest: ${k} 필수 — π 의 공개 입력(pub[3]·pub[5])을 그대로 넘겨라`);
  }
  return ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(
    ['uint256', 'address', 'address', 'uint256', 'bytes', 'uint256', 'uint256', 'uint256[6]', 'uint256[6]', 'uint256', 'uint256', 'uint256', 'uint256'],
    [chainId, wallet, to, value, data, nonce, discMask, discLo, discHi, setSel, setRoot, maxHeight, allowAgent],
  ));
}

/** π 의 공개 입력에서 다이제스트의 성명 쪽 두 필드를 뽑는다(2026-09-25 리뷰 A-2). 서명하는 쪽은 언제나 이것을 그대로 쓴다 —
 *  요청이나 세션 기록에서 따로 조립하면 이번에 붙일 π 와 어긋난 σ 가 나온다. pub 은 10진 문자열 27개(snarkjs publicSignals)
 *  또는 hex/bigint 배열(proofToCalldata 의 pub) 둘 다 된다. 색인은 여기 한 곳에만 둔다. */
export const statementDigestFields = (pub) => ({ maxHeight: BigInt(pub[PUB_INDEX.MAX_HEIGHT]), allowAgent: BigInt(pub[PUB_INDEX.ALLOW_AGENT]) });

/** 세션키(ethers.Wallet)로 raw digest 에 secp256k1 서명. EIP-191 없음 — 컨트랙트가 ecrecover(hash) 를 그대로 쓴다. v ∈ {27, 28}. */
export function signPayload(sessionWallet, fields) {
  return ethers.Signature.from(sessionWallet.signingKey.sign(payloadDigest(fields))).serialized;
}

// secp256k1 위수의 절반 — contracts/Mode3Wallet.sol _recover 의 s 상한과 같은 값.
const SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0n;

/** 계정 컨트랙트 _recover 와 같은 규칙으로 raw digest 의 서명 주소를 복원한다 — 65바이트(r‖s‖v), s 는 아래쪽 절반, v ∈ {27, 28}.
 *  규칙에 어긋나거나 복원이 안 되면 null. */
export function recoverRawSig(digest, sig) {
  try {
    const b = ethers.getBytes(sig);
    if (b.length !== 65) return null;
    const r = ethers.hexlify(b.slice(0, 32)), s = ethers.hexlify(b.slice(32, 64)), v = b[64];
    if (BigInt(s) > SECP256K1_HALF_N || (v !== 27 && v !== 28)) return null;
    return ethers.recoverAddress(digest, { r, s, v });
  } catch { return null; }
}

/**
 * execute 호출 데이터(decodeExecuteCalldata 의 결과)의 세션 키 서명이 그 공개 입력의 pk_i 의 것인가 — 계정의 execute 와 같은 다이제스트·같은 규칙이다
 * (복원한 주소 = address(uint160(pk_i)), 0 이 아니어야 한다). 서비스의 중계가 계정이 서명보다 먼저 거절하는 거래(SessionBounded)를 보내기 전에 본다(2026-12-10 스펙 §15.3).
 */
export function executeSigOk({ chainId, wallet, dec }) {
  try {
    const p = dec.pub.map(BigInt), I = PUB_INDEX;
    const digest = payloadDigest({ chainId, wallet, ...dec.payload, discMask: p[I.DISC_MASK], discLo: p.slice(I.DISC_LO, I.DISC_HI), discHi: p.slice(I.DISC_HI, I.SET_SEL), setSel: p[I.SET_SEL], setRoot: p[I.SET_ROOT], ...statementDigestFields(p) });
    const signer = recoverRawSig(digest, dec.sig);
    const want = p[I.PK_I] & ((1n << 160n) - 1n);
    return signer !== null && BigInt(signer) !== 0n && BigInt(signer) === want;
  } catch { return false; }
}

/** Mode3Wallet.SESSION_END_DOMAIN(2026-12-23 스펙 attacks-counter-multinode §3.1 — V2: c 를 덮는다. V1 은 2026-12-07 판). */
export const SESSION_END_DOMAIN = ethers.keccak256(ethers.toUtf8Bytes('MODE3_SESSION_END_V2'));

/** Mode3Wallet.endSession 의 서명 digest: keccak256(abi.encode(SESSION_END_DOMAIN, chainid, wallet, pk_i, c)).
 *  체인·계정 주소·세션 키·c 에 묶여 다른 계정이나 다른 체인에서 다시 쓸 수 없고 c 만 바꿔 낼 수도 없다.
 *  c 에는 기본값을 두지 않는다 — 빠뜨린 호출부가 조용히 틀린 서명을 만들면 체인에서 BadSignature 로만 보인다(payloadDigest 와 같은 까닭). */
export function sessionEndDigest({ chainId, wallet, pk_i, c }) {
  if (c === undefined || c === null) throw new Error('sessionEndDigest: c 필수 — 이 세션 키에 허용하는 거래 번호의 끝(nonce < c)');
  return ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(
    ['bytes32', 'uint256', 'address', 'uint256', 'uint256'],
    [SESSION_END_DOMAIN, chainId, wallet, pk_i, c],
  ));
}

/** 세션 키로 자기 세션 끝내기에 서명한다 — signPayload 와 같은 방식(EIP-191 없음, 65바이트, v ∈ {27, 28}). */
export function signSessionEnd(sessionWallet, fields) {
  return ethers.Signature.from(sessionWallet.signingKey.sign(sessionEndDigest(fields))).serialized;
}

/** snarkjs 증명을 execute 인자(a, b, c, pub) 로. pub 은 hex 문자열 27개 — ethers 가 uint256 으로 받는다. */
export async function proofToCalldata(proof, publicSignals) {
  const [a, b, c, pub] = JSON.parse('[' + (await snarkjs.groth16.exportSolidityCallData(proof, publicSignals)) + ']');
  return { a, b, c, pub };
}

/** execute 트랜잭션의 calldata 를 되돌린다. RP 가 트랜잭션 해시로 개봉 재료를 꺼낼 때 쓴다(§6.2). execute 가 아니면 null. */
export function decodeExecuteCalldata(data) {
  let parsed;
  try { parsed = walletInterface.parseTransaction({ data }); } catch { return null; }
  if (!parsed || parsed.name !== 'execute') return null;
  const [payload, sig, a, b, c, pub] = parsed.args;
  return {
    payload: { to: payload.to, value: payload.value, data: payload.data, nonce: payload.nonce },
    sig,
    a: a.map((v) => BigInt(v).toString()),
    b: b.map((row) => row.map((v) => BigInt(v).toString())),
    c: c.map((v) => BigInt(v).toString()),
    pub: pub.map((v) => BigInt(v).toString()),
  };
}

/**
 * 영수증에서 Executed·Mode3Auth 를 뽑는다. 없으면 각각 null.
 * payload.to 가 악의적 컨트랙트면 내부 호출 중 같은 topic0 의 가짜 Mode3Auth 를 낼 수 있어,
 * 발신 주소로 거른다(지갑은 이벤트를 내부 호출 뒤에 내지만, 그 순서에만 기대지 않는다).
 * walletAddress 를 주면 그 주소의 로그만, 안 주면 receipt.to(트랜잭션 수신 주소) 를 기준으로
 * 거른다 — 둘 다 없을 때만 전부 본다.
 */
export function parseExecuteReceipt(receipt, walletAddress = null) {
  const target = (walletAddress ?? receipt.to ?? null)?.toLowerCase() ?? null;
  let executed = null, auth = null, disclosure = null;
  for (const l of receipt.logs ?? []) {
    if (target && l.address?.toLowerCase() !== target) continue;
    let p = null;
    try { p = walletInterface.parseLog({ topics: [...l.topics], data: l.data }); } catch { continue; }
    if (!p) continue;
    if (p.name === 'Executed') executed = { nonceUsed: p.args.nonceUsed, to: p.args.to, value: p.args.value, success: p.args.success };
    if (p.name === 'Mode3Auth') auth = { nonceUsed: p.args.nonceUsed, pk_i: p.args.pk_i, maxHeight: p.args.maxHeight, allowAgent: p.args.allowAgent };
    if (p.name === 'Disclosure') disclosure = { mask: p.args.mask, lo: [...p.args.lo], hi: [...p.args.hi], setSel: p.args.setSel, setRoot: p.args.setRoot };
  }
  return { executed, auth, disclosure };
}

/** hardhat 아티팩트. 없으면 컴파일부터 하라고 알린다 — 조용히 hardhat 을 부르지 않는다(서버 기동 중 컴파일은 느리고 놀랍다). */
export function readArtifact(name) {
  const p = path.join(ROOT_DIR, 'artifacts', 'contracts', `${name}.sol`, `${name}.json`);
  if (!fs.existsSync(p)) throw new Error(`${p} 가 없다 — 먼저 npx hardhat compile`);
  return JSON.parse(fs.readFileSync(p, 'utf8'));
}

/**
 * 참조 코드 대조(2026-09-23 — 슬라이드 "검증자 주소를 cert_s 에" 공백의 해결책 B). 지갑은 팩토리의 immutable 값만 getter 로 대조했고
 * 팩토리가 가리키는 Groth16 검증자와 팩토리 코드 자체는 보지 않았다 — "무엇이든 통과시키는 검증자"를 가리키는 팩토리를 주면
 * 공개 입력을 증명자가 고르므로 공격자가 pk_i 를 자기 키로 넣어 그 계정을 비울 수 있다. 여기서는 지갑이 이미 신뢰하는 자기 빌드
 * (artifacts/ — zkey·vkey 와 같은 근거)의 deployedBytecode 와 온체인 코드를 비교한다. 검증자는 immutable 이 없어 정확 일치,
 * 팩토리는 build-info 의 immutableReferences 자리를 0 으로 지운 뒤 비교한다(생성자 값은 checkService 가 getter 로 대조).
 * 계정 컨트랙트 코드는 팩토리 안에 박혀 있어 팩토리가 진짜면 자동으로 보증된다.
 */
let referenceCodeP = null;
function loadReferenceCode() {
  return (referenceCodeP ??= Promise.resolve().then(() => {
    const masked = (name) => {
      const artifact = readArtifact(name);
      const dbgPath = path.join(ROOT_DIR, 'artifacts', 'contracts', `${name}.sol`, `${name}.dbg.json`);
      const dbg = JSON.parse(fs.readFileSync(dbgPath, 'utf8'));
      const buildInfo = JSON.parse(fs.readFileSync(path.resolve(path.dirname(dbgPath), dbg.buildInfo), 'utf8'));
      const refs = buildInfo.output.contracts[`contracts/${name}.sol`][name].evm.deployedBytecode.immutableReferences ?? {};
      const slots = Object.values(refs).flat().map(({ start, length }) => [start, length]);
      const code = maskSlots(ethers.getBytes(artifact.deployedBytecode), slots);
      return { hash: ethers.keccak256(code), length: code.length, slots };
    };
    return { factory: masked('Mode3WalletFactory'), verifier: masked('PiCredVerifier') };
  }));
}
function maskSlots(bytes, slots) {
  const out = Uint8Array.from(bytes);
  for (const [start, length] of slots) out.fill(0, start, start + length);
  return out;
}
/** 팩토리와 그 검증자의 온체인 코드를 참조 빌드와 대조한다. { ok:true } | { ok:false, reason: 'no_code' | 'factory_code_mismatch' | 'verifier_code_mismatch' }. */
export async function verifyReferenceCode(provider, factoryAddress) {
  const ref = await loadReferenceCode();
  const factoryCode = ethers.getBytes(await provider.getCode(factoryAddress));
  if (factoryCode.length === 0) return { ok: false, reason: 'no_code' };
  if (factoryCode.length !== ref.factory.length || ethers.keccak256(maskSlots(factoryCode, ref.factory.slots)) !== ref.factory.hash) {
    return { ok: false, reason: 'factory_code_mismatch' };
  }
  const verifierAddress = await factoryAt(factoryAddress, provider).verifier();
  const verifierCode = await provider.getCode(verifierAddress);
  if (ethers.keccak256(verifierCode) !== ref.verifier.hash) return { ok: false, reason: 'verifier_code_mismatch' };
  return { ok: true };
}

export async function deployVerifier(signer) {
  const { abi, bytecode } = readArtifact('PiCredVerifier');
  const c = await new ethers.ContractFactory(abi, bytecode, signer).deploy();
  await waitDeployed(c);
  return c.getAddress();
}

/** V9: Mode3Log 배포(벤치용 — RP·스크립트는 tests/helpers/mode3_chain.mjs 의 deployMode3Log 를 쓴다). 2026-12-07(스펙 no-rcl §5): 빈 등록부 root 하나만 받는다. */
export async function deployLog(signer, { ciaAddress, emptyRegRoot }) {
  const { abi, bytecode } = readArtifact('Mode3Log');
  const c = await new ethers.ContractFactory(abi, bytecode, signer).deploy(ciaAddress, emptyRegRoot);
  await waitDeployed(c);
  return c.getAddress();
}

/** RP 가 자기 팩토리를 배포한다(§6.1). pkCIA·pkTrace 는 {x, y} bigint. */
export async function deployFactory(signer, { verifierAddress, arid, pkCIA, pkTrace, logAddress, maxRootAge = MAX_ROOT_AGE_DEFAULT, maxLifetime = MAX_LIFETIME_DEFAULT, rootWindow = ROOT_WINDOW_DEFAULT }) {
  const { abi, bytecode } = readArtifact('Mode3WalletFactory');
  const c = await new ethers.ContractFactory(abi, bytecode, signer).deploy(
    verifierAddress, BigInt(arid), BigInt(pkCIA.x), BigInt(pkCIA.y), BigInt(pkTrace.x), BigInt(pkTrace.y), logAddress, BigInt(maxRootAge), BigInt(maxLifetime), BigInt(rootWindow),
  );
  await waitDeployed(c);
  return c.getAddress();
}

export const factoryAt = (address, runner) => new ethers.Contract(address, FACTORY_ABI, runner);
export const walletAt = (address, runner) => new ethers.Contract(address, WALLET_ABI, runner);

export const ALLOWED_COUNTRIES_DEFAULT = Object.freeze([410n, 392n, 840n, 276n, 250n]);   // KR·JP·US·DE·FR (ISO 3166 numeric)
export const MIN_AGE_DEFAULT = 19n;
/** 데모 대상 v2(§4.2). root 는 여기서 계산한다 — 하드코딩 금지(lib/mode3_set_tree.js 가 유일한 정의). */
export async function deployAttrGate(signer, { factoryAddress, allowedCountries = ALLOWED_COUNTRIES_DEFAULT, minAge = MIN_AGE_DEFAULT }) {
  const { abi, bytecode } = readArtifact('AttrGate');
  const c = await new ethers.ContractFactory(abi, bytecode, signer).deploy(factoryAddress, await setRoot(allowedCountries), BigInt(minAge));
  await waitDeployed(c);
  return c.getAddress();
}
export const attrGateAt = (address, runner) => new ethers.Contract(address, ATTR_GATE_ABI, runner);
