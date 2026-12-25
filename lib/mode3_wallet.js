// Mode 3 지갑 측 라이브러리. 서버가 아니다 — 데모 UI 연동은 이 계획 밖이다.
// 설계 §6.1(등록값), §6.2(발급 요청), §7.1/§7.2(트리 동기화), §5(증명), §8.4(root 일치 규칙).
// 자격증명 이중 구조(2026-09-21): 사용자 자격증명 C_u(사용자당 하나)와 세션 자격증명 C_s(로그인마다). V11(2026-10-12)부터는
// 둘 다 /cia/issue 요청 하나로 받고, C_u 의 바인딩은 π_u(시그마) 대신 세션마다 제출하는 Groth16 π_IdP(lib/mode3_idp_proof.js)가 진다.
// 자격증명(토큰) 은 (Cf_u, Cf_s, auid_s, arid_s, chainid, allowAgent) 위 IdP 서명이다(V11, 등록부 리프는 Poseidon(auid, Cf_u)).
// V9(2026-10-01 §3·§5): 폐기 트리는 세션 리프(sessionLeaf) 하나만 남는다 — 사용자 리프 Poseidon(4, Cf_u) 는 회로도
// IdP 도 더 이상 쓰지 않는다. 사용자 자격증명의 활성 여부는 대신 공개 등록부(슬롯 트리,
// lib/mode3_registry.js: 당시 리프 = Poseidon(cm_u.x, cm_u.y, Cf_u). V11 부터는 cm_u 가 없고 리프 = Poseidon(auid, Cf_u), D4)로
// 옮겨갔다 — 지갑은 자기 슬롯이 자기 자격증명인지
// 로컬에서 먼저 대조하고(buildCredentialProof) 그 포함 증명을 회로 조건 9 로 낸다.
// 2026-10-22 §6.5 의 세션 구간 비멤버십(폐기 트리)은 2026-12-07(스펙 no-rcl §4)에 증명에서 빠졌다 — 세션 끝내기는 계정의 세션 키별
// counter(Mode3Wallet.endSession)가 막는다.
// V11(2026-10-12): auid 등록, 세션마다 π_IdP(lib/mode3_idp_proof.js), C_s = (pk_i, max_height, r_s; r_rp), 토큰 7인자,
// 공개 입력 27(2026-11-19 trace-without-tag 로 tag·pk_trace 다섯 칸이, 2026-12-07 no-rcl 로 revRoot·counter 가 빠졌다 — lib/mode3_onchain.js PUB_INDEX) — 스펙 2026-10-12.
// 2026-11-13(스펙 2026-11-12 no-pk-u): 등록 키(sk_u·pk_u)와 요청 서명(sig_u·sig_reg)을 없앴다 — 요청 넷은 π_IdP 의 ctx·tag 로 인증한다(buildAuthProof·buildIssueRequest).
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, createHash } from 'node:crypto';
import { ethers } from 'ethers';
import { isLinkKey } from './mode3_link_key.js';
import * as snarkjs from 'snarkjs';
import { randomScalar, SCALAR_MAX, ppid, normalizeAttrs, userCommit, sessionCommit, auidOf, auidSOf, aridSOf, issueCtx, tagOf, MAX_HEIGHT_MAX, ATTR_MAX, ATTR_SLOTS } from './mode3_credential.js';
import { setPath, NO_SET } from './mode3_set_tree.js';
import { registryLeaf } from './mode3_registry.js';
import { pointToStrings } from './mode3_issuance.js';
import { proveIdp } from './mode3_idp_proof.js';
export { createRegistrySync, syncRegistryTree } from './mode3_registry_sync.js';

const ROOT_DIR = fileURLToPath(new URL('..', import.meta.url));
export const WASM_PATH = path.join(ROOT_DIR, 'build', 'mode3', 'pi_cred_js', 'pi_cred.wasm');
export const ZKEY_PATH = path.join(ROOT_DIR, 'build', 'mode3', 'pi_cred_final.zkey');
export const VKEY_PATH = path.join(ROOT_DIR, 'build', 'mode3', 'pi_cred_vkey.json');
// 거래용 회로 pi_tx(2026-12-25) — 계정 컨트랙트의 execute 가 받는 증명. 로그인용(위 셋)과 따로 한 세트다.
export const TX_WASM_PATH = path.join(ROOT_DIR, 'build', 'mode3', 'pi_tx_js', 'pi_tx.wasm');
export const TX_ZKEY_PATH = path.join(ROOT_DIR, 'build', 'mode3', 'pi_tx_final.zkey');
export const TX_VKEY_PATH = path.join(ROOT_DIR, 'build', 'mode3', 'pi_tx_vkey.json');

/** V11 §3.1 — s_u 는 2^250 미만, auid = Poseidon(T_AUID2, s_u) 를 IdP 에 낸다. 등록 키(sk_u·pk_u)는 2026-11-13 에 없앴다(스펙 2026-11-12 no-pk-u) —
 *  계정의 비밀은 s_u 하나다. */
/** 복구 시드(2026-10-21): 32바이트 시드에서 s_u(2^250 미만, randomScalar 와 같은 범위)를 SHA-256 으로 결정적으로 유도한다.
 *  시드(복구 코드)만 보관하면 브라우저 저장소가 지워져도 같은 s_u 로 돌아와 모든 RP 에서 PPID 가 그대로다. 브라우저 번들에서는 createHash 쉼(lib/browser)이 돈다. */
export function registrationSecretsFromSeed(seed) {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new Error('registrationSecretsFromSeed: seed 는 32바이트');
  let v = 0n; for (const b of createHash('sha256').update(new Uint8Array(seed)).update('zkd3/s_u').digest()) v = (v << 8n) | BigInt(b);
  return { s_u: v & (SCALAR_MAX - 1n) };
}
export async function createRegistration(uid, seed = randomBytes(32)) {
  if (typeof uid !== 'bigint') throw new Error('createRegistration(uid: bigint) 가 필요하다');
  const { s_u } = registrationSecretsFromSeed(new Uint8Array(seed));   // 2026-10-21: 난수 대신 시드에서 유도(복구 코드)
  return { s_u, auid: await auidOf({ s_u }), seed: Buffer.from(seed).toString('hex') };
}

/** 세션키 = secp256k1. pk_i 는 주소(160비트) — 회로의 Num2Bits(160) 과 맞는다. */
export function createSessionKey() {
  const wallet = ethers.Wallet.createRandom();
  return { wallet, pk_i: BigInt(wallet.address) };
}

/**
 * 지갑이 정하는 만료(설계 2026-09-18 §3.2 갱신): max_height = ceil((head + ttl) / grid) × grid. 그리드로 뭉개는 이유는 V11 은 이 값을
 * π_IdP 공개 입력으로 보고 기록만 하기 때문이다(AA 가 직접 서명하지 않는다 — C_s 가 덮고 토큰 서명이 Cf_s 를 덮는다) — 같은 창의
 * 발급이 같은 값을 가져야 AA 가 시각으로 특정하지 못한다(§2). 검증자는
 * head ≤ max_height ≤ head + L 을 요구하므로 ttl + grid 가 L 을 넘지 않아야 한다.
 */
export function chooseMaxHeight(head, { ttlBlocks = 300n, grid = 100n } = {}) {
  for (const [k, v] of [['head', head], ['ttlBlocks', ttlBlocks], ['grid', grid]]) if (typeof v !== 'bigint' || v < 0n) throw new Error(`chooseMaxHeight: ${k} 는 음이 아닌 bigint`);
  if (grid === 0n) throw new Error('chooseMaxHeight: grid 는 양수');
  return ((head + ttlBlocks + grid - 1n) / grid) * grid;
}

// 리뷰 D1(2026-10-26): Snap 동의 창은 RP 가 준 술어 수(lo·hi·집합 원소)를 받은 그대로 보인다. BigInt 는 '0410'·'0x19a'·' 410' 도
// 410 으로 받으므로, 창에는 서로 다른 37개로 보이던 집합이 실제로는 {410} 이 될 수 있다 — 정규형 10진 문자열이나 String() 이
// 곧 정규형인 음 아닌 안전 정수(내부 호출의 bigint 포함)만 받는다. 그러면 창에 보인 수가 증명하는 수와 같다.
const CANON_DEC = /^(0|[1-9][0-9]*)$/;
function canonicalInt(v) {
  if (typeof v === 'string') return CANON_DEC.test(v) ? BigInt(v) : null;
  if (typeof v === 'number') return Number.isSafeInteger(v) && v >= 0 ? BigInt(v) : null;
  if (typeof v === 'bigint') return v >= 0n ? v : null;
  return null;
}

/**
 * /wallet/tx 의 disclose([{lo,hi}|null ×1..6]) 를 회로 입력 { mask, lo[6], hi[6] } 로. 지갑이 먼저 lo ≤ a_k ≤ hi 를 확인한다 —
 * 안 맞으면 증명이 어차피 안 만들어진다(reason 'disclosure_unsatisfiable'). 형식·범위 오류는 'bad_disclosure'.
 */
export function normalizeDisclosure(disclose, attrs) {
  const fail = (reason, msg) => Object.assign(new Error(msg ?? reason), { reason });
  if (disclose === undefined || disclose === null) return { mask: 0n, lo: Array(ATTR_SLOTS).fill(0n), hi: Array(ATTR_SLOTS).fill(0n) };
  if (!Array.isArray(disclose) || disclose.length === 0 || disclose.length > ATTR_SLOTS) throw fail('bad_disclosure', 'disclose 는 길이 1..6 배열');
  let mask = 0n; const lo = Array(ATTR_SLOTS).fill(0n), hi = Array(ATTR_SLOTS).fill(0n);
  disclose.forEach((d, k) => {
    if (d === null || d === undefined) return;
    const l = canonicalInt(d.lo), h = canonicalInt(d.hi);
    if (l === null || h === null) throw fail('bad_disclosure', `슬롯 ${k}: lo·hi 는 정규형 10진(앞의 0·부호·공백·16진 없음)`);
    if (l < 0n || h < 0n || l >= ATTR_MAX || h >= ATTR_MAX || l > h) throw fail('bad_disclosure', `슬롯 ${k}: 0 ≤ lo ≤ hi < 2^64`);
    if (attrs[k] < l || attrs[k] > h) throw fail('disclosure_unsatisfiable', `슬롯 ${k}: 내 속성이 [${l}, ${h}] 밖`);
    mask |= 1n << BigInt(k); lo[k] = l; hi[k] = h;
  });
  return { mask, lo, hi };
}
export const disclosureKey = (d) => `${d.mask}:${d.lo.join(',')}:${d.hi.join(',')}:${d.sel ?? 0n}:${d.root ?? 0n}`;

/**
 * V7(2026-09-23 §5.1) — 요청의 set({ slot, members }) 를 회로 입력 { sel, root, index, path } 로. root 는 여기서 members 로부터 계산한다 —
 * RP 가 준 root 를 믿지 않는다(증명하는 사실은 항상 "내 속성 ∈ 내가 받은 members"). 없으면 NO_SET.
 */
export async function normalizeSet(set, attrs) {
  const fail = (reason, msg) => Object.assign(new Error(msg ?? reason), { reason });
  if (set === undefined || set === null) return NO_SET;
  if (typeof set !== 'object' || Array.isArray(set)) throw fail('bad_disclosure', 'set 은 { slot, members } 객체');
  const { slot, members } = set;
  if (!Number.isInteger(slot) || slot < 0 || slot >= ATTR_SLOTS) throw fail('bad_disclosure', 'set.slot 은 정수 0..5');
  // 리뷰 D1: 원소도 정규형만, 중복은 거절한다 — 조용히 걷어내면 창에 보인 개수와 증명하는 집합의 크기가 달라진다.
  if (Array.isArray(members)) {
    const seen = new Set();
    for (const m of members) {
      const v = canonicalInt(m);
      if (v === null) throw fail('bad_disclosure', `set.members 원소는 정규형 10진(앞의 0·부호·공백·16진 없음): ${typeof m === 'bigint' ? m : JSON.stringify(m)}`);
      if (seen.has(v)) throw fail('bad_disclosure', `set.members 에 중복 원소: ${v}`);
      seen.add(v);
    }
  }
  const { index, path, root } = await setPath(members, attrs[slot]);   // bad_disclosure / disclosure_unsatisfiable 를 그대로 올린다
  return { sel: BigInt(slot) + 1n, root, index, path };
}

/** 술어가 하나라도 있으면(범위 또는 집합) 캐시 π 를 못 쓰고 새로 증명한다. */
export const hasPredicate = (d) => Boolean(d) && (d.mask !== 0n || (d.sel ?? 0n) !== 0n);

/**
 * 세션 발급 요청 V11(스펙 2026-10-12 §5.2, 그림 3 "DA request"). 한 요청에 (C_u, C_s, π_IdP — 요청은 ctx·tag 로 증명에 묶인다). 옛 /cia/user_cred 요청은 없어졌다 —
 * C_u 가 활성 자격증명과 다르면 IdP 가 등록부 슬롯을 갱신·게시한다(첫 로그인·속성 변경). blind_u 는 호출자가 정한다: 들고 있는
 * 사용자 자격증명을 재사용하면 그 blind_u, 새 C_u 가 필요하면 randomScalar(). auid 는 (uid, s_u) 에서 여기서 계산한다 — 시연
 * 덮어쓰기(가짜 s_u·uid)면 가짜 auid 로 증명돼 IdP 의 DB auid 와 어긋나 bad_idp_proof 가 된다(의도된 실패 경로).
 * r_rp·r_s 는 RP 챌린지의 값이다. max_height 는 지갑이 정한다(chooseMaxHeight).
 * fullProve 가 있으면 proveIdp 에 그대로 넘긴다(브라우저 워커 프록시 자리, 계획 2026-10-15 R7) — 없으면 proveIdp 자신의 기본값(snarkjs)이 쓰인다.
 * n 은 발급 ctx 의 지갑 난수(2026-11-13) — 안 주면 여기서 뽑는다. Google 계정은 토큰 nonce(issueNonce(tag))를 먼저 만들어야 하므로 그때 쓴 n 을 넘긴다.
 */
export async function buildIssueRequest({ uid, s_u, blind_u, attrs, arid, r_rp, r_s, session, chainid, allowAgent = 0n, max_height, n = randomScalar(), idpWasmPath, idpZkeyPath, fullProve, onStep = null }) {
  for (const [k, v] of [['uid', uid], ['s_u', s_u], ['blind_u', blind_u], ['arid', arid], ['r_rp', r_rp], ['r_s', r_s], ['chainid', chainid]]) {
    if (typeof v !== 'bigint') throw new Error(`buildIssueRequest: ${k}(bigint) 가 필요하다`);
  }
  if (typeof allowAgent !== 'bigint' || (allowAgent !== 0n && allowAgent !== 1n)) throw new Error('buildIssueRequest: allowAgent 는 0n 또는 1n');
  if (typeof max_height !== 'bigint' || max_height < 0n || max_height >= MAX_HEIGHT_MAX) throw new Error('buildIssueRequest: max_height(bigint, < 2^64) 가 필요하다 — 지갑이 chooseMaxHeight 로 정한다');
  if (typeof session?.pk_i !== 'bigint') throw new Error('buildIssueRequest: session{pk_i} 가 필요하다(createSessionKey)');
  if (typeof n !== 'bigint' || n < 0n || n >= SCALAR_MAX) throw new Error('buildIssueRequest: n 은 [0, 2^250) bigint');
  const a6 = normalizeAttrs(attrs);
  // onStep(key, ms)(선택 — 스펙 2026-11-19 login-flow F5): 커밋먼트('commit')·가명과 요청 바인딩('pseudonym')·π_IdP('prove_idp')에 걸린 시간을 알린다. 안 주면 재지 않는다.
  const clock = () => globalThis.performance?.now?.() ?? Date.now();
  let t0 = clock();
  const lap = (key) => { if (typeof onStep !== 'function') return; const t1 = clock(); try { onStep(key, t1 - t0); } catch { /* 기록 실패는 발급을 막지 않는다 */ } t0 = clock(); };
  const cu = await userCommit({ uid, s_u, blind_u, attrs: a6 });
  const C_u_pt = { x: cu.Cx, y: cu.Cy };
  const cs = await sessionCommit({ pk_i: session.pk_i, max_height, r_s, r_rp });
  const C_s_pt = { x: cs.Cx, y: cs.Cy };
  lap('commit');
  const auid = await auidOf({ s_u });
  const auid_s = await auidSOf({ auid, arid, r_rp });
  const arid_s = await aridSOf({ arid, r_rp });
  // 요청 바인딩(스펙 2026-11-12 no-pk-u §3.1): ctx 는 π_IdP 공개 입력이 덮지 않는 요청 필드(arid_s·chainid·allowAgent)와 지갑 난수 n 의 해시, tag 는 그 ctx 를 s_u 에 묶는다.
  const ctx = await issueCtx({ arid_s, chainid, allowAgent, n });
  const tag = await tagOf({ s_u, ctx });
  lap('pseudonym');
  const idp = await proveIdp({ uid, s_u, blind_u, attrs: a6, arid, r_rp, pk_i: session.pk_i, r_s, auid, auid_s, C_u_pt, C_s_pt, max_height, ctx, tag, ...(idpWasmPath ? { wasmPath: idpWasmPath } : {}), ...(idpZkeyPath ? { zkeyPath: idpZkeyPath } : {}), ...(fullProve ? { fullProve } : {}) });
  lap('prove_idp');
  const body = {
    uid: uid.toString(), auid_s: auid_s.toString(), arid_s: arid_s.toString(),
    C_u_pt: pointToStrings(C_u_pt), C_s_pt: pointToStrings(C_s_pt),
    chainid: chainid.toString(), allowAgent: allowAgent.toString(), max_height: max_height.toString(),
    n: n.toString(), tag: tag.toString(), proof_idp: idp.proof,
  };
  return { body, C_u_pt, Cf_u: cu.Cf, C_s_pt, Cf_s: cs.Cf, auid, auid_s, arid_s, n, tag, idpPublicSignals: idp.publicSignals };
}

/**
 * 래퍼 방식의 발급 요청 본문(스펙 2026-11-20 zkwrapper §2.2) — buildIssueRequest 에서 π_IdP·ctx·tag 를 뺀 것이다. 본인 확인은 Google ID 토큰이고, 본문에는 요청 키의 서명이
 * 따로 붙는다(lib/mode3_wrapper_auth.js — 호출자가 한다). 가명·커밋먼트가 제대로 만들어졌는지는 발급자가 보지 않고, 서비스에 내는 π_RP 가 증명한다.
 * body 의 값은 모두 10진 문자열이다(서명하는 글의 칸). uid 는 C_u 안에만 들어간다(본문에 없다 — 계정은 발급자가 토큰의 sub 로 정한다).
 */
export async function buildWrapperIssueBody({ uid, s_u, blind_u, attrs, arid, r_rp, r_s, session, chainid, allowAgent = 0n, max_height, linkKey, onStep = null }) {
  for (const [k, v] of [['uid', uid], ['s_u', s_u], ['blind_u', blind_u], ['arid', arid], ['r_rp', r_rp], ['r_s', r_s], ['chainid', chainid]]) {
    if (typeof v !== 'bigint') throw new Error(`buildWrapperIssueBody: ${k}(bigint) 가 필요하다`);
  }
  if (typeof allowAgent !== 'bigint' || (allowAgent !== 0n && allowAgent !== 1n)) throw new Error('buildWrapperIssueBody: allowAgent 는 0n 또는 1n');
  if (typeof max_height !== 'bigint' || max_height < 0n || max_height >= MAX_HEIGHT_MAX) throw new Error('buildWrapperIssueBody: max_height(bigint, < 2^64) 가 필요하다');
  if (typeof session?.pk_i !== 'bigint') throw new Error('buildWrapperIssueBody: session{pk_i} 가 필요하다(createSessionKey)');
  if (!isLinkKey(linkKey)) throw new Error('buildWrapperIssueBody: linkKey(연결 열쇠의 주소) 가 필요하다');
  const a6 = normalizeAttrs(attrs);
  const clock = () => globalThis.performance?.now?.() ?? Date.now();
  let t0 = clock();
  const lap = (key) => { if (typeof onStep !== 'function') return; const t1 = clock(); try { onStep(key, t1 - t0); } catch { /* 기록 실패는 발급을 막지 않는다 */ } t0 = clock(); };
  const cu = await userCommit({ uid, s_u, blind_u, attrs: a6 });
  const C_u_pt = { x: cu.Cx, y: cu.Cy };
  const cs = await sessionCommit({ pk_i: session.pk_i, max_height, r_s, r_rp });
  const C_s_pt = { x: cs.Cx, y: cs.Cy };
  lap('commit');
  const auid = await auidOf({ s_u });
  const auid_s = await auidSOf({ auid, arid, r_rp });
  const arid_s = await aridSOf({ arid, r_rp });
  lap('pseudonym');
  const body = {
    auid: auid.toString(), auid_s: auid_s.toString(), arid_s: arid_s.toString(),
    C_u_pt: pointToStrings(C_u_pt), C_s_pt: pointToStrings(C_s_pt),
    chainid: chainid.toString(), allowAgent: allowAgent.toString(), max_height: max_height.toString(),
    link_key: linkKey,   // 연결 열쇠의 주소 — 서버가 등록(첫 발급) 때 계정에 고정한다(lib/mode3_link_key.js). 2026-12-04: salt 에서 만들지 않는다 — 호출자가 패스키의 재료로 만든 열쇠의 주소를 넘긴다
  };
  return { body, C_u_pt, Cf_u: cu.Cf, C_s_pt, Cf_s: cs.Cf, auid, auid_s, arid_s };
}

/**
 * 발급이 아닌 요청(등록·슬롯 조회·세션 폐기)의 인증(스펙 2026-11-12 no-pk-u §3.2·P4). 같은 π_IdP 회로로 "auid 의 s_u 를 안다 + 이 요청(ctx)에 묶였다" 만 보인다.
 * 세션 부분은 버릴 값이다 — attrs·arid·pk_i·max_height = 0, blind_u·r_rp·r_s = 새 난수(C_u 에 진짜 s_u 가 들어가므로 blind 는 꼭 난수다). IdP 는 검증에만 쓰고
 * 저장하지 않는다. ctx 는 호출자가 lib/mode3_credential.js 의 registerCtx·slotCtx·revokeSessionCtx 로 만든다. 돌려주는 값은 요청 본문에 그대로 펼친다.
 */
export async function buildAuthProof({ uid, s_u, ctx, idpWasmPath, idpZkeyPath, fullProve }) {
  for (const [k, v] of [['uid', uid], ['s_u', s_u], ['ctx', ctx]]) if (typeof v !== 'bigint') throw new Error(`buildAuthProof: ${k}(bigint) 가 필요하다`);
  const blind_u = randomScalar(), r_rp = randomScalar(), r_s = randomScalar();
  const cu = await userCommit({ uid, s_u, blind_u, attrs: [] });
  const cs = await sessionCommit({ pk_i: 0n, max_height: 0n, r_s, r_rp });
  const C_u_pt = { x: cu.Cx, y: cu.Cy }, C_s_pt = { x: cs.Cx, y: cs.Cy };
  const auid = await auidOf({ s_u });
  const auid_s = await auidSOf({ auid, arid: 0n, r_rp });
  const tag = await tagOf({ s_u, ctx });
  const idp = await proveIdp({ uid, s_u, blind_u, attrs: [], arid: 0n, r_rp, pk_i: 0n, r_s, auid, auid_s, C_u_pt, C_s_pt, max_height: 0n, ctx, tag, ...(idpWasmPath ? { wasmPath: idpWasmPath } : {}), ...(idpZkeyPath ? { zkeyPath: idpZkeyPath } : {}), ...(fullProve ? { fullProve } : {}) });
  return { auid_s: auid_s.toString(), C_u_pt: pointToStrings(C_u_pt), C_s_pt: pointToStrings(C_s_pt), max_height: '0', tag: tag.toString(), proof_idp: idp.proof };
}

const ZERO6 = Object.freeze(Array(ATTR_SLOTS).fill(0n));

/**
 * §5 — 공개 입력 27개의 순서는 circuits/pi_cred.circom 의 component main 선언 그대로다(색인은 lib/mode3_onchain.js PUB_INDEX) —
 * 드리프트를 피하려고 여기서 다시 나열하지 않는다. disclosure 를 안 주면(null) mask 0.
 * 2026-11-19(스펙 trace-without-tag T1·T2): 트레이스 태그와 pk_trace 는 회로에서 빠졌다. 2026-12-07(스펙 no-rcl §4): 폐기 트리(tree)·counter 도 빠졌다 —
 * pk_trace·tagR·tree·counter 는 인자로 받지 않는다 — 넘기면 던진다(옛 호출부가 폐기 트리로 증명한다고 믿은 채 돌지 않게).
 * V11: auid_s·arid_s 는 비밀 r_rp 에서 다시 계산해 공개 입력 AUID_S·ARID_S 로 내고, r_s 는 R_S 로 낸다 — 발급 때와 같은 r_rp·r_s 가 아니면
 * 토큰 서명이 맞지 않아 회로가 거절한다. auid 는 **등록 때 IdP 에 낸 값**(파일의 공개 부분)으로 받아 등록부 대조에 쓴다 — 회로는 (uid, s_u) 로
 * 다시 계산하므로, 시연 덮어쓰기(가짜 s_u)는 로컬 대조를 통과하고 회로에서 죽어 호출자가 demo_proof_failed 로 보여 준다.
 * registry 는 동기화된 등록부 트리(lib/mode3_registry_sync.js), slot 은 내 등록 슬롯. 리프 = Poseidon(auid, Cf_u).
 * 증명은 nonce 를 묶지 않는다 — 같은 π 를 로그인·재검증·거래(어느 nonce 든)에 다시 쓴다. nonce 는 세션 키 서명이 묶는다.
 * fullProve(기본 snarkjs.groth16.fullProve)는 브라우저가 워커 프록시를 꽂는 자리다(계획 2026-10-15 R7) — 호출 모양은 snarkjs 와 같다.
 */
export async function buildCredentialProof({ uid, arid, s_u, auid, blind_u, r_rp, r_s, pk_i, attrs, credential, pk_CIA, registry, slot, disclosure = null, wasmPath = WASM_PATH, zkeyPath = ZKEY_PATH, fullProve = snarkjs.groth16.fullProve, ...removed }) {
  // 없어진 인자를 조용히 버리지 않는다 — 옛 호출부(에이전트 등)가 폐기 트리로 증명한다고 믿은 채 돌지 않게 여기서 멈춘다.
  for (const k of ['tree', 'counter', 'pk_trace', 'tagR']) {
    if (Object.hasOwn(removed, k)) throw new Error(`buildCredentialProof: ${k} 는 없어졌다(2026-12-07 RCL 제거)`);
  }
  for (const [k, v] of [['uid', uid], ['arid', arid], ['s_u', s_u], ['auid', auid], ['blind_u', blind_u], ['r_rp', r_rp], ['r_s', r_s], ['pk_i', pk_i]]) {
    if (typeof v !== 'bigint') throw new Error(`buildCredentialProof: ${k}(bigint) 가 필요하다`);
  }
  if (!registry || !Number.isInteger(slot)) throw new Error('buildCredentialProof: registry·slot 이 필요하다');
  const chainid = BigInt(credential.chainid);
  const PPID = await ppid({ s_u, arid, chainid });
  const a6 = normalizeAttrs(attrs);
  const auid_s = await auidSOf({ auid, arid, r_rp });
  const arid_s = await aridSOf({ arid, r_rp });
  // 등록부 대조(V9 조건 9 → V11 리프) — 온체인에 내지 않고 여기서 먼저 "내 슬롯 = 내 자격증명" 을 확인한다(fail-closed).
  // 슬롯이 비어 있으면(0) 은퇴·아직 미게시, 다른 값이면 관리자 바꿔치기 등 — 호출자가 구분해 처리할 수 있도록 reason 을 싣는다.
  const { regPath, regRoot } = await registryPathFor(registry, slot, auid, credential.Cf_u);
  const disc = disclosure ?? { mask: 0n, lo: ZERO6, hi: ZERO6 };
  const st = { sel: disc.sel ?? NO_SET.sel, root: disc.root ?? NO_SET.root, index: disc.index ?? 0, path: disc.path ?? NO_SET.path };
  const input = {
    uid: uid.toString(), s_u: s_u.toString(), blind_u: blind_u.toString(), r_rp: r_rp.toString(),
    attrs: a6.map(String),
    S: credential.sigma.S, R8x: credential.sigma.R8x, R8y: credential.sigma.R8y,
    reg_pathElements: regPath.pathElements.map(String), reg_pathIndices: regPath.pathIndices.map(String),
    PPID: PPID.toString(), arid: arid.toString(), pk_i: pk_i.toString(),
    max_height: BigInt(credential.max_height).toString(), chainid: chainid.toString(),
    allowAgent: BigInt(credential.allowAgent).toString(), regRoot: regRoot.toString(),
    pk_CIA_x: pk_CIA.x.toString(), pk_CIA_y: pk_CIA.y.toString(),
    disc_mask: disc.mask.toString(), disc_lo: disc.lo.map(String), disc_hi: disc.hi.map(String),
    set_sel: st.sel.toString(), set_root: st.root.toString(), set_index: String(st.index), set_path: [...st.path].map(String),
    auid_s: auid_s.toString(), arid_s: arid_s.toString(), r_s: r_s.toString(),
  };
  const { proof, publicSignals } = await fullProve(input, wasmPath, zkeyPath);
  return { proof, publicSignals, regRoot };
}

/** 등록부 대조 — "내 슬롯 = 내 자격증명" 을 증명 전에 확인하고(fail-closed) 그 슬롯의 경로와 root 를 돌려준다. 슬롯이 비어 있으면(0) registry_empty
 *  (은퇴·아직 미게시), 다른 값이면 registry_mismatch(관리자 바꿔치기 등) — reason 을 실어 던진다. 로그인용·거래용 증명이 같이 쓴다. */
async function registryPathFor(registry, slot, auid, Cf_u) {
  const expectedLeaf = await registryLeaf(auid, BigInt(Cf_u));
  const onSlot = registry.leafAt(slot);
  if (onSlot !== expectedLeaf) throw Object.assign(new Error(onSlot === 0n ? 'registry_empty' : 'registry_mismatch'), { reason: onSlot === 0n ? 'registry_empty' : 'registry_mismatch', slot, expected: expectedLeaf.toString(), actual: onSlot.toString() });
  return { regPath: registry.path(slot), regRoot: registry.root() };
}

/**
 * 거래 증명 π_tx(2026-12-25 — circuits/pi_tx.circom). 계정 컨트랙트의 execute 가 받는 증명은 이것이다 — 로그인용 π(buildCredentialProof)는 체인에 내지 않는다
 * (그 공개 입력의 auid_s·arid_s 는 zkIdP 가 발급 때 적는 값이라, 체인에 실리면 zkIdP 가 거래를 발급 기록 하나로 고른다 — 논문 정의 3).
 * 같은 세션 재료에서 만든다: 비공개 s_u·r_rp·r_s·Cf_u·토큰 서명·등록부 경로, 공개 9(lib/mode3_onchain.js TX_PUB_INDEX). uid·blind_u·attrs·술어는 쓰지 않는다.
 * 등록부 대조는 로그인용과 같다(registry_empty·registry_mismatch).
 */
export async function buildTxProof({ arid, s_u, auid, r_rp, r_s, pk_i, credential, pk_CIA, registry, slot, wasmPath = TX_WASM_PATH, zkeyPath = TX_ZKEY_PATH, fullProve = snarkjs.groth16.fullProve }) {
  for (const [k, v] of [['arid', arid], ['s_u', s_u], ['auid', auid], ['r_rp', r_rp], ['r_s', r_s], ['pk_i', pk_i]]) {
    if (typeof v !== 'bigint') throw new Error(`buildTxProof: ${k}(bigint) 가 필요하다`);
  }
  if (!registry || !Number.isInteger(slot)) throw new Error('buildTxProof: registry·slot 이 필요하다');
  const chainid = BigInt(credential.chainid);
  const PPID = await ppid({ s_u, arid, chainid });
  const { regPath, regRoot } = await registryPathFor(registry, slot, auid, credential.Cf_u);
  const input = {
    s_u: s_u.toString(), r_rp: r_rp.toString(), r_s: r_s.toString(), Cf_u: BigInt(credential.Cf_u).toString(),
    S: credential.sigma.S, R8x: credential.sigma.R8x, R8y: credential.sigma.R8y,
    reg_pathElements: regPath.pathElements.map(String), reg_pathIndices: regPath.pathIndices.map(String),
    PPID: PPID.toString(), arid: arid.toString(), pk_i: pk_i.toString(),
    max_height: BigInt(credential.max_height).toString(), chainid: chainid.toString(),
    allowAgent: BigInt(credential.allowAgent).toString(), regRoot: regRoot.toString(),
    pk_CIA_x: pk_CIA.x.toString(), pk_CIA_y: pk_CIA.y.toString(),
  };
  const { proof, publicSignals } = await fullProve(input, wasmPath, zkeyPath);
  return { proof, publicSignals, regRoot };
}

/** §8.4 — π 는 root 가 바뀔 때까지 재사용. 세션이 바뀌면 pk_i 가 달라 재사용 불가. discKey 가 다르면(선택 공개 조건이 다르면) 별개 항목이다. */
export class ProofCache {
  #m = new Map();
  // V10(2026-10-02): 칸 구분자는 '|' — rootKey 가 이제 'chainId:rev:reg' 로 ':' 를 품는다(브리프 형식). discKey 에도 ':' 가 있어
  // ':' 로 나누면 sessionId 자리를 찾을 수 없다. 세 칸 어디에도 '|' 는 없다(10진 문자열·disclosureKey 는 ':'·',' 만 쓴다).
  #key(root, sessionId, discKey) { return `${root}|${sessionId}|${discKey}`; }
  get(root, sessionId, discKey = '0') { return this.#m.get(this.#key(root, sessionId, discKey)) ?? null; }
  set(root, sessionId, value, discKey = '0') { this.#m.set(this.#key(root, sessionId, discKey), value); }
  /** 한 세션(r_s)의 캐시 항목을 전부 지운다 — 세션 만료 정리에서 부른다. 키는 `${root}|${sessionId}|${discKey}` 이고
   *  세 칸 모두 '|' 가 없다 — 그래서 두 번째 필드만 대조한다. */
  deleteSession(sessionId) { for (const k of [...this.#m.keys()]) if (k.split('|')[1] === String(sessionId)) this.#m.delete(k); }
  clear() { this.#m.clear(); }
  /** V9 — root 자리에 두 트리의 root(revRoot, regRoot)를 같이 넣을 때 쓰는 합성 키. V10(2026-10-02 §5): 대상 체인 id 를
   *  앞에 붙인다 — 지갑은 체인마다 그 체인 거울의 (revRoot, regRoot) 로 증명하므로, 같은 root 쌍이라도 체인이 다르면 다른 항목이다.
   *  옛 2인자 호출은 조용히 'rev:reg:undefined' 같은 키를 만들지 않도록 던진다. */
  static rootKey(chainId, rev, reg) {
    if (reg === undefined) throw new Error('ProofCache.rootKey(chainId, rev, reg) — 인자 3개가 필요하다');
    return `${chainId}:${rev}:${reg}`;
  }
}

/** 요청마다 새 σ. EIP-191 personal sign — RP 는 ethers.verifyMessage 로 주소를 복원해 pk_i 와 대조한다. */
export function signChallenge(wallet, challenge) {
  return wallet.signMessage(challenge);
}

/** 세션 안 후속 요청 서명 (설계 §7). 메시지 = `${r_s}:${body}` 위 EIP-191. */
export function signSessionRequest(wallet, r_s, body) {
  return wallet.signMessage(`${r_s.toString()}:${body}`);
}
