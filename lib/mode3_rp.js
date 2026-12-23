// RP 검증기. 오프체인 검증기. 온체인 판은 contracts/Mode3Wallet.sol — 같은 순서·같은 규칙(2026-09-18 §5.3).
//
//   a. 체인 뷰 신선도   ← fail-closed (§8.5). 헤드 높이로 판단하므로 하트비트가 필요 없다
//   (b. 폐기 root 일치 — 2026-12-07 스펙 no-rcl §7 로 없어졌다. 폐기 목록이 없고, 끝난 세션은 계정의 sessionBound 가 막는다 — 서버가 따로 읽는다)
//   b′. root 게시 나이   ← head − lastPublishedBlock ≤ maxRootAge (2026-09-23 점검 C-1). 온체인 RootTooOld 와 같은 상한
//   b‴ 등록부 root 일치(V9) ← regRoot 가 같은 스냅샷의 최신 등록부 root 가 아니면 거절 — stale_registry_root
//   b′·b‴ 의 root 는 **이 체인의 거울**이다(V10) — RP 는 등록부 체인의 캐노니컬 Mode3Log 를 직접 읽지 않고
//   자기 체인에 배포된 Mode3Mirror 만 본다(설계 2026-10-02 §2·§5). 거울이 뒤처지면 그 사이 등록부 변경은 아직 반영되지 않는다.
//   r_s·auid_s·arid_s 는 공개 입력 R_S·AUID_S·ARID_S 다(색인은 lib/mode3_onchain.js PUB_INDEX)(V11 2026-10-12 §5.3). 서버가 자기가 준 챌린지 (r_s, r_rp) 를 넘기고 검증기는
//   b⁗. R_S === r_s (재전송 방지 — 토큰의 C_s 가 r_s 를 덮는다), ARID_S === Poseidon(T_ARIDS, arid, r_rp) (이 세션용 토큰인가) 를 본다
//   (코드 자리는 d 다음이다, verifyLogin 아래 b⁗ 주석 참고). 증명은 nonce·counter 를 묶지 않는다(2026-12-07) — 같은 π 를 로그인·재검증·거래에 다시 쓴다.
//   σ 는 그대로 r_s 위에서 확인한다(f).
//   c. 만료             ← head ≤ max_height (블록 높이, 2026-09-18 §3.2). 체인 뷰의 head 를 쓴다
//   c'. chainid         ← credential 의 체인이 RP 가 읽는 체인과 같은가 (신규)
//   d. pk_CIA 고정      ← **유일한 위조 방어선** (§5). 회로는 "어떤 키에 대해" 만 증명한다
//      arid 일치        ← 다른 RP 용 credential 거절
//      (pk_trace 일치·태그 형식 검사는 2026-11-19 trace-without-tag 로 없어졌다 — 공개 입력에 tag·pk_trace 가 없다)
//      allowAgent ≤ 1   ← 회로도 막지만 이벤트·세션에 남는 값이라 한 번 더
//      disc_mask < 64   ← 회로도 막지만 세션·로그에 남는 값이라 한 번 더(2026-09-22 §6.2, V9 6슬롯) — bad_disclosure
//      set_root 정책    ← policySetRoot 를 준 RP 면 집합 술어의 root 가 그 정책 집합인가(2026-09-25 리뷰 I-2).
//                          회로는 "어떤 트리에 속한다" 만 증명한다 — 온체인 AttrGate 의 setRoot == allowedCountriesRoot 와 같은 선
//   e. Groth16
//   f. 챌린지 서명       ← 요청마다 새 σ (§8.4). pk_i 는 주소이므로 ethers.verifyMessage 로 복원
//   g. PPID
import { ethers } from 'ethers';
import * as snarkjs from 'snarkjs';
import { MODE3_ROOTS_ABI } from './mode3_log.js';
import { aridSOf } from './mode3_credential.js';
import { PUB_INDEX, sessionEndDigest } from './mode3_onchain.js';
const PUB_COUNT = PUB_INDEX.COUNT;   // 27(2026-12-07 스펙 no-rcl) — 색인의 정본은 PUB_INDEX

export function createRpVerifier({ provider, logAddress, vkey, pkCIA, arid, chainId, pkTrace, headMaxAgeMs = 10 * 60_000, maxLifetimeBlocks = 400n, maxRootAge = 100n, policySetRoot = null, now = Date.now }) {
  // policySetRoot: 이 RP 의 정책 집합 root. null 이면 집합 술어의 출처를 검사하지 않는다(일반 검증기).
  if (policySetRoot !== null && typeof policySetRoot !== 'bigint') throw new Error('createRpVerifier: policySetRoot 는 bigint 또는 null 이어야 한다 — 문자열·숫자를 넘기면 비교가 늘 어긋나 집합 로그인이 전부 막힌다');
  if (typeof maxLifetimeBlocks !== 'bigint' || maxLifetimeBlocks <= 0n) throw new Error('createRpVerifier: maxLifetimeBlocks(bigint > 0) 가 필요하다 — 지갑이 정한 max_height 의 상한(설계 2026-09-18 §3.2)');
  if (typeof maxRootAge !== 'bigint' || maxRootAge <= 0n) throw new Error('createRpVerifier: maxRootAge(bigint > 0) 가 필요하다 — 컨트랙트 maxRootAge 와 같은 값(2026-09-23 점검 C-1)');
  if (typeof chainId !== 'bigint') throw new Error('createRpVerifier: chainId(bigint) 가 필요하다 — RP 가 읽는 체인(거울이 있는 체인)의 id');
  // 2026-11-19(스펙 trace-without-tag T2·T5): pkTrace 는 더 이상 증명의 공개 입력이 아니다 — 인자는 옛 호출부를 위해 받기만 하고 쓰지 않는다.
  // logAddress 는 거울이든 캐노니컬이든 상관없다 — 둘 다 같은 getter(MODE3_ROOTS_ABI)를 구현한다(V10).
  const log = new ethers.Contract(logAddress, MODE3_ROOTS_ABI, provider);
  let view = null;   // { regRoot, head, lastPublishedBlock, readAt }

  async function refreshChainView() {
    // ethers v6 는 getBlockNumber 를 250ms 캐시하지만 eth_call(regRoot())은 캐시하지 않는다.
    // head 를 먼저 읽고 그 블록에 root 조회를 고정해야 regRoot/head 가 같은 스냅샷이 된다
    // (lib/mode3_registry_sync.js 의 syncRegistryTree 와 같은 규칙).
    // lastPublishedBlock 도 같은 블록에 고정한다 — root 와 그 나이가 서로 다른 블록에서 오면 나이 판정이 어긋난다.
    const head = BigInt(await provider.getBlockNumber());
    const blockTag = Number(head);
    const [regRoot, lastPublishedBlock] = await Promise.all([log.regRoot({ blockTag }), log.lastPublishedBlock({ blockTag })]);
    view = { regRoot: BigInt(regRoot), head, lastPublishedBlock: BigInt(lastPublishedBlock), readAt: now() };
    return view;
  }
  async function chainView() {
    try { return await refreshChainView(); }
    catch {
      // RPC 실패: 10분 안의 캐시만 인정한다. 그보다 오래됐으면 등록부 폐기가 무력화될 수 있으니 거절.
      if (view && now() - view.readAt <= headMaxAgeMs) return view;
      return null;
    }
  }

  async function verifyLogin({ proof: proofIn, publicSignals, sig, r_s, r_rp }) {
    if (!Array.isArray(publicSignals) || publicSignals.length !== PUB_COUNT || !proofIn || typeof sig !== 'string' || typeof r_s !== 'bigint' || typeof r_rp !== 'bigint') {
      return { ok: false, reason: 'malformed' };
    }
    // proof 도 정규형으로 다시 만든다(2026-10-26 리뷰 E1). snarkjs 는 모르는 키·앞자리 0·덧붙인 원소를 그냥 통과시키므로
    // 원문을 기록하면 수백 KB 로 부풀린 proof 가 개봉 요청(IdP 본문 상한 256kb)을 413 으로 막는다 — 검증·기록 모두 이 객체로 한다.
    const proof = canonicalProof(proofIn);
    if (!proof) return { ok: false, reason: 'malformed' };
    // 공개 입력은 **정규 10진 문자열**이어야 한다(2026-09-25 전체 리뷰 C-1, Critical).
    // snarkjs 의 unstringifyBigInts 는 /^[0-9]+$/ 가 아닌 문자열을 BigInt 로 바꾸지 않고 그대로 두고,
    // Scalar.toRprLE 가 그 문자열에 .toString(16) 을 불러 **16진으로** 파싱한다(실측: " 1"→0, " 2000"→0, "2007 "→8199).
    // 그래서 이 검사가 없으면 아래 정책 검사(BigInt)와 groth16.verify 가 서로 다른 값을 본다 — 정상 로그인 π(mask=0)에
    // " 1"·" 2000" 을 실으면 증명은 통과하고 RP 는 "출생연도 ≤ 2000 을 공개했다" 고 믿는다(나이·집합·allowAgent 위조).
    if (!publicSignals.every((v) => typeof v === 'string' && /^[0-9]+$/.test(v))) return { ok: false, reason: 'malformed' };
    let ps;
    try { ps = publicSignals.map((s) => BigInt(s)); } catch { return { ok: false, reason: 'malformed' }; }
    // 색인은 lib/mode3_onchain.js 의 PUB_INDEX(circuits/pi_cred.circom 의 component main 선언 순서)로만 읽는다.
    // 2026-12-07(스펙 no-rcl §4): 27개 — 폐기 root(옛 [6])와 counter(옛 [28])가 빠졌다.
    const I = PUB_INDEX;
    const PPID = ps[I.PPID], aridIn = ps[I.ARID], pk_i = ps[I.PK_I], max_height = ps[I.MAX_HEIGHT], chainIn = ps[I.CHAINID], allowAgent = ps[I.ALLOW_AGENT];
    const regRoot = ps[I.REG_ROOT], ciaX = ps[I.PK_CIA_X], ciaY = ps[I.PK_CIA_Y], discMask = ps[I.DISC_MASK];
    const lo = ps.slice(I.DISC_LO, I.DISC_LO + 6), hi = ps.slice(I.DISC_HI, I.DISC_HI + 6), setSel = ps[I.SET_SEL], setRoot = ps[I.SET_ROOT];
    const auid_s = ps[I.AUID_S], arid_s = ps[I.ARID_S], rsIn = ps[I.R_S];
    const disclosure = maskDisclosure({ mask: discMask, lo, hi, sel: setSel, root: setRoot });

    const v = await chainView();                                   // a
    if (!v) return { ok: false, reason: 'chain_unavailable' };
    // b′ — root 게시 나이(2026-09-23 점검 C-1). 온체인 execute 의 RootTooOld 와 같은 상한. IdP 가 게시(하트비트)를
    // 멈추면 오프체인 로그인도 같이 멈춘다 — 등록부 폐기가 체인에 못 오르는 동안 로그인이 계속되는 것을 막는다.
    if (v.head - v.lastPublishedBlock > maxRootAge) return { ok: false, reason: 'root_too_old' };
    // b‴ — 등록부 root 일치(V9). 같은 스냅샷에서 읽은 regRoot 와 다르면 거절 — 등록부가 갱신됐는데
    // (슬롯 바꿔치기·은퇴·재발급) 지갑이 옛 등록부로 만든 π 를 들고 온 경우다.
    if (regRoot !== v.regRoot) return { ok: false, reason: 'stale_registry_root' };
    if (v.head > max_height) return { ok: false, reason: 'expired' };         // c — 블록 높이
    if (max_height > v.head + maxLifetimeBlocks) return { ok: false, reason: 'bad_expiry' };   // c'' — 지갑이 정한 만료의 상한(L). 없으면 만료 없는 성명이 된다
    if (chainIn !== chainId) return { ok: false, reason: 'wrong_chain' };     // c'
    if (ciaX !== BigInt(pkCIA.x) || ciaY !== BigInt(pkCIA.y)) return { ok: false, reason: 'untrusted_cia' };   // d
    if (aridIn !== BigInt(arid)) return { ok: false, reason: 'wrong_arid' };  // d
    // b⁗(V11): 세션 바인딩. r_s 는 서버가 1회 소비한 챌린지 — 토큰의 C_s 가 덮으므로 같은 토큰을 다른 세션에 재전송할 수 없다.
    if (rsIn !== r_s) return { ok: false, reason: 'bad_r_s' };
    // arid_s 는 서버만 아는 r_rp 로 재계산한다 — 다른 RP(또는 다른 챌린지)용 토큰은 여기서 걸린다. IdP 는 r_rp 를 몰라 이 값을 못 만든다(G4).
    if (arid_s !== await aridSOf({ arid: BigInt(arid), r_rp })) return { ok: false, reason: 'bad_arid_s' };
    if (allowAgent > 1n) return { ok: false, reason: 'bad_allow_agent' };
    if (discMask >= 64n) return { ok: false, reason: 'bad_disclosure' };   // 회로도 막지만 세션·로그에 남는 값이라 한 번 더(2026-09-22 §6.2) — 6슬롯(2^6)
    if (setSel > 6n || (setSel === 0n && setRoot !== 0n)) return { ok: false, reason: 'bad_disclosure' };   // V7 — 회로도 막지만 세션·로그에 남는 값이라 한 번 더(6슬롯)
    // 회로는 "set_root 의 트리에 속한다" 만 증명한다 — **누구 트리인지는 모른다**(2026-09-25 리뷰 I-2).
    // 정책 집합을 아는 RP 는 여기서 못 박는다. 안 하면 자기 국가만 든 집합의 root 로 "허용 집합 소속" 을 주장할 수 있고
    // 세션·로그인 기록·화면이 그것을 보증처럼 싣는다. 온체인 AttrGate 는 이미 setRoot == allowedCountriesRoot 를 요구한다.
    if (policySetRoot !== null && setSel !== 0n && setRoot !== policySetRoot) return { ok: false, reason: 'bad_disclosure' };

    let proofOk = false;                                           // e
    // 정규형(ps)을 넘긴다 — 위 형식 검사와 함께 이중 방어다. 원문을 넘기면 파싱이 갈릴 여지가 남는다(C-1).
    try { proofOk = await snarkjs.groth16.verify(vkey, ps.map(String), proof); } catch { proofOk = false; }
    if (!proofOk) return { ok: false, reason: 'bad_proof' };

    let signer;                                                    // f — σ 는 서버가 준 r_s(10진) 위
    try { signer = BigInt(ethers.verifyMessage(r_s.toString(), sig)); } catch { return { ok: false, reason: 'bad_signature' }; }
    if (signer !== pk_i) return { ok: false, reason: 'bad_signature' };

    // publicSignals 는 정규 10진 문자열로 돌려준다 — 서버는 이것을 기록·개봉에 써야 한다. 원문을 쓰면 앞자리 0 이 붙은
    // 입력이 로그인은 통과하고 개봉 때 IdP 의 문자열 비교·서명 재구성과 어긋나 그 세션을 영영 열 수 없게 된다(2026-09-18 점검 1).
    // proof 도 같은 이유로 정규형을 돌려준다(E1) — 서버는 원문(req.body.proof) 대신 이것을 기록한다.
    return { ok: true, PPID, pk_i, max_height, allowAgent, regRoot, disclosure, auid_s, arid_s, publicSignals: ps.map(String), proof };  // g — 서버가 세션을 만든다
  }

  return { verifyLogin, refreshChainView };
}

// BN254: q 는 좌표(기저체), r 은 공개 입력(스칼라체)의 상한. contracts/PiCredVerifier.sol 의 q·r 과 같은 값이다.
const BN254_Q = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
const BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
// 정규 10진(앞자리 0 없음) 이고 mod 미만. 길이를 먼저 잘라 거대한 문자열을 BigInt 로 파싱하지 않는다(q·r 은 77자리).
const isCanonDec = (v, mod) => typeof v === 'string' && v.length <= 78 && /^(0|[1-9][0-9]*)$/.test(v) && BigInt(v) < mod;

/**
 * snarkjs Groth16 proof 를 정규형 { pi_a:[x,y,'1'], pi_b:[[..],[..],['1','0']], pi_c:[x,y,'1'], protocol, curve } 으로 다시 만든다(2026-10-26 리뷰 E1).
 * 좌표는 정규 10진 문자열 < q, 원소 수는 고정, 사영 좌표는 snarkjs 가 내는 그대로('1'·['1','0'])만 받는다. 모르는 키는 버린다.
 * protocol·curve 는 있으면 'groth16'·'bn128' 이어야 한다. 형식이 하나라도 어긋나면 null.
 * 키 화이트리스트만으로는 앞자리 0·덧붙인 원소 패딩을 못 막아서(snarkjs 가 둘 다 통과시킨다 — V3 실측) 값을 하나씩 다시 쓴다.
 */
export function canonicalProof(proof) {
  if (!proof || typeof proof !== 'object' || Array.isArray(proof)) return null;
  const { pi_a, pi_b, pi_c, protocol, curve } = proof;
  if ((protocol !== undefined && protocol !== 'groth16') || (curve !== undefined && curve !== 'bn128')) return null;
  const g1 = (p) => Array.isArray(p) && p.length === 3 && isCanonDec(p[0], BN254_Q) && isCanonDec(p[1], BN254_Q) && p[2] === '1';
  const fq2 = (p) => Array.isArray(p) && p.length === 2 && isCanonDec(p[0], BN254_Q) && isCanonDec(p[1], BN254_Q);
  const g2 = (p) => Array.isArray(p) && p.length === 3 && fq2(p[0]) && fq2(p[1]) && Array.isArray(p[2]) && p[2].length === 2 && p[2][0] === '1' && p[2][1] === '0';
  if (!g1(pi_a) || !g2(pi_b) || !g1(pi_c)) return null;
  return {
    pi_a: [pi_a[0], pi_a[1], '1'],
    pi_b: [[pi_b[0][0], pi_b[0][1]], [pi_b[1][0], pi_b[1][1]], ['1', '0']],
    pi_c: [pi_c[0], pi_c[1], '1'],
    protocol: 'groth16', curve: 'bn128',
  };
}

/** execute calldata 의 (a, b, c) 를 snarkjs 증명 형식으로 되돌린다. exportSolidityCallData 는 b 의 각 행을 (y, x) 로 뒤집는다 — 되돌린다. */
export function proofFromCalldata({ a, b, c }) {
  return {
    pi_a: [a[0], a[1], '1'],
    pi_b: [[b[0][1], b[0][0]], [b[1][1], b[1][0]], ['1', '0']],
    pi_c: [c[0], c[1], '1'],
    protocol: 'groth16', curve: 'bn128',
  };
}

/**
 * 릴레이용(2026-10-26 리뷰 E2): decodeExecuteCalldata 결과의 Groth16 증명을 오프체인으로 확인한다 — 계정을 배포하기 **전에**.
 * 온체인 검증자와 같은 범위 규칙(공개 입력 < r, 좌표 < q)을 먼저 보고, 로그인 경로와 같은 snarkjs.groth16.verify 를 쓴다.
 * 증명만 본다 — root 신선도·세션 상한(sessionBound)·세션 서명은 estimateGas(온체인 execute)가 판정한다.
 */
export async function verifyCalldataProof({ vkey, a, b, c, pub }) {
  if (!Array.isArray(pub) || !pub.every((v) => isCanonDec(v, BN254_R))) return false;
  const proof = canonicalProof(proofFromCalldata({ a, b, c }));
  if (!proof) return false;
  try { return await snarkjs.groth16.verify(vkey, pub, proof); } catch { return false; }
}

/** 집합 원소의 중복을 값(BigInt) 기준으로 걷어낸다 — 첫 등장 순서 유지. MODE3_ALLOWED_COUNTRIES="KR,410" 처럼 이름과 코드가
 *  겹치면 인코딩 뒤 같은 값이 둘 생기는데, 지갑은 중복 원소를 거절하므로(리뷰 D1 — 동의 창에 보인 개수 = 증명하는 집합) RP 가
 *  요청을 만들기 전에 걷어낸다. root 는 setRoot 가 원래 중복을 걷어내므로 바뀌지 않는다. */
export function uniqueMembers(members) {
  const seen = new Set();
  return members.filter((m) => { const k = BigInt(m); if (seen.has(k)) return false; seen.add(k); return true; });
}

/** mask 비트가 0 인 슬롯의 lo/hi 를 0 으로 지운다. 회로는 그 슬롯의 disc_lo/hi 에 64비트 범위 말고 아무 제약도 걸지 않으므로
 *  (2026-09-22 §4.3), 그 값을 세션·로그·화면에 실으면 "AA 가 보증한 공개"처럼 읽힌다(2026-09-23 점검 C-2). */
export function maskDisclosure({ mask, lo, hi, sel = 0n, root = 0n }) {
  if (!Array.isArray(lo) || !Array.isArray(hi) || lo.length !== 6 || hi.length !== 6) throw new Error('maskDisclosure: disclosure lo/hi 는 길이 6 이어야 한다 — 슬롯 수(6)와 mask 비트가 어긋나면 엉뚱한 슬롯을 지운다');
  const m = BigInt(mask);
  const keep = (arr) => arr.map((v, k) => (((m >> BigInt(k)) & 1n) === 1n ? BigInt(v) : 0n));
  const s = BigInt(sel);
  return { mask: m, lo: keep(lo), hi: keep(hi), sel: s, root: s === 0n ? 0n : BigInt(root) };   // V7: sel 0 이면 root 는 무시되는 값 — 지운다
}

/** 세션 요청 σ 검증 (설계 §7). lib/mode3_wallet.js 의 signSessionRequest 와 메시지 규약을 공유한다. */
export function verifySessionRequest({ pk_i, r_s, body, sig }) {
  try { return BigInt(ethers.verifyMessage(`${r_s.toString()}:${body}`, sig)) === BigInt(pk_i); }
  catch { return false; }
}

// secp256k1 위수의 절반 — contracts/Mode3Wallet.sol _recover 의 s 상한과 같은 값.
const SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0n;
/**
 * 세션 끝내기 서명 검사(2026-12-07 스펙 no-rcl §7, 2026-12-23 스펙 attacks-counter-multinode §3.2 — c 를 받는다) — 계정 컨트랙트의 endSession 과 같은 규칙을 오프체인으로 본다.
 * digest = sessionEndDigest({ chainId, wallet, pk_i, c }), sig 는 65바이트(r‖s‖v). _recover 처럼 s 가 위쪽 절반이거나 v ∉ {27, 28} 이면 거절하고,
 * 복원한 주소가 address(uint160(pk_i)) 여야 한다(0 이면 거절). c 가 없거나 형식이 깨졌으면 false.
 */
export function verifySessionEndSig({ chainId, wallet, pk_i, c, sig }) {
  try {
    const b = ethers.getBytes(sig);
    if (b.length !== 65) return false;
    const r = ethers.hexlify(b.slice(0, 32)), s = ethers.hexlify(b.slice(32, 64)), v = b[64];
    if (BigInt(s) > SECP256K1_HALF_N || (v !== 27 && v !== 28)) return false;
    const signer = ethers.recoverAddress(sessionEndDigest({ chainId, wallet, pk_i, c }), { r, s, v });
    const want = BigInt(pk_i) & ((1n << 160n) - 1n);
    return want !== 0n && BigInt(signer) === want;
  } catch { return false; }
}
