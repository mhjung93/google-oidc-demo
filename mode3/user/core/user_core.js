// mode3/user/core/user_core.js — 브라우저 사용자 페이지의 코어(스펙 2026-10-15 §4). mode3_wallet_agent.js 의 라우트 하나하나에 대응하는
// 함수이고 같은 { status, body } 를 돌려준다 — 화면(ui.js·popup.js)이 에이전트 응답을 다루던 코드를 그대로 쓰기 위해서다.
// DOM·fetch 전역에 의존하지 않아 Node 에서도 돈다(tests/test_mode3_user_core.mjs). 비밀은 vault 로만 드나든다.
//
// 저장(kv): registration = 공개 부분만({ uid, auid, slot, provider, profile, attrs, userCred:{C_u_pt,Cf_u,issuedAt}|null } — 에이전트 snap 모드의
// stripSecrets 와 같은 경계), secrets = 금고 암호문({ s_u, blind_u, sessionKeys: r_s → 세션 개인키 hex }) — 래퍼 방식(2026-12-03)은 secrets·unlock 이 없고
// `sk:<r_s>`(세션 키 하나의 암호문)·`blind`(blind_u 의 암호문)를 둔다: 푸는 키는 패스키 확인 때만 생기고 저장하지 않는다(vault.js createPrfVault),
// sessions = r_s → 에이전트 세션 레코드에서 sessionPrivKey·witness 를 뺀 것 + origin·account·sessionAddress·proofCaches(술어별 π 캐시)·ended(끝낸 세션 — { atNonce, txHash, at }), txs = 기록한 tx 배열,
// demo = 시연 덮어쓰기 1회분. 에이전트와 달리 상태는 kv 가 정본이다 — 읽고 바꾼 뒤 곧바로 다시 쓴다(팝업·다른 탭이 같은 kv 를 본다).
// provider = 'demo'(데모 계정) 또는 IdP 의 OIDC provider(Google 등록, 스펙 2026-10-16). 이 필드가 생기기 전의 registration 에는 없다.
import { ethers } from 'ethers';
import { randomBytes } from 'node:crypto';
import { createVault, createPrfVault } from './vault.js';
import { createChain } from './chain.js';
import { createIdp } from './idp.js';
import { encodeProfile, normalizeProfile, assertPredicateTypes, decodeAttrs, schemaInfo } from '../../../lib/mode3_attr_schema.js';
import { createRegistration, registrationSecretsFromSeed, createSessionKey, buildIssueRequest, buildWrapperIssueBody, buildAuthProof, buildCredentialProof, buildTxProof, signChallenge, signSessionRequest, normalizeDisclosure, normalizeSet, disclosureKey, hasPredicate, chooseMaxHeight } from '../../../lib/mode3_wallet.js';
import { registryLeaf } from '../../../lib/mode3_registry.js';
import { signPayload, statementDigestFields, proofToCalldata, parseExecuteReceipt, decodeExecuteCalldata, walletAt, walletInterface, FACTORY_ABI, FACTORY_MAX_ROOT_AGE_BAND, FACTORY_MAX_LIFETIME_BAND, TX_PUB_INDEX, signSessionEnd } from '../../../lib/mode3_onchain.js';
import { SCALAR_MAX, ppid, randomScalar, auidOf, aridSOf, registerCtx, slotCtx, issueCtx, loginCtx, tagOf, userCommit } from '../../../lib/mode3_credential.js';
import { attrCommit } from '../../../lib/mode3_attr_commit.js';
import { verifyRpCert } from '../../../lib/mode3_rp_cert.js';
import { MODE3_ROOTS_ABI } from '../../../lib/mode3_log.js';
import { bounded } from '../../../lib/mode3_health.js';
import { raceRecordOf } from '../race_result.js';   // 함께 보내기의 판 기록 한 줄(2026-12-24 사용자 결정 D2 — 화면의 표와 같은 순수 함수)
import { readInnerFailure } from '../../../lib/mode3_inner_call.js';
import { uidOf, regNonce, issueNonce } from '../../../lib/mode3_oidc_nonce.js';
import { WRAPPER_PREFIX, generateRequestKey, wrapperNonce, signIssue, signDigest, revokeDigest, envelopeDigest, linkDigest, zklTokenDigest, accountDigest } from '../../../lib/mode3_wrapper_auth.js';
import { zklSub, zklSalt, zklPpid } from '../../../lib/mode3_zkl.js';
import { signLinkProof, linkWalletFromMat } from '../../../lib/mode3_link_key.js';
import { sealVault, openVault, sealDraft, openDraft, draftHash, copyKeyFromMat, isCopyMat } from '../../../lib/mode3_profile_vault.js';
import { traceWitness, samePublicSignals } from '../../../lib/mode3_trace_record.js';
import { traceRegistryAt, listOpenRequestsFor } from '../../../lib/mode3_trace_chain.js';
import { envKeyFromCode, newEnvelopeId, sealSalt, openSalt, splitSalt, isEnvelope, auidCheckOf } from '../../../lib/mode3_salt_envelope.js';

export const USER_STATE_VERSION = 1;
export const DEFAULT_PROFILE = Object.freeze({ birthYear: '1990', country: 'KR' });   // 데모 testuser 기본값(에이전트와 같다). 사용자가 등록 폼에서 바꿀 수 있다.
const isDec = (v) => typeof v === 'string' && /^[0-9]+$/.test(v);
const isAddr = (v) => typeof v === 'string' && /^0x[0-9a-fA-F]{40}$/.test(v);
/** RP 정책(허용 국가 코드 목록·최소 나이·출생연도 하한)을 표기용으로 다듬는다 — 문자열 20개·숫자만 남긴다. 아니면 null. */
function sanitizePolicy(pol) {
  if (!pol || typeof pol !== 'object') return null;
  const countries = Array.isArray(pol.allowedCountries) ? pol.allowedCountries.filter((x) => typeof x === 'string' && /^[A-Za-z0-9_-]{1,8}$/.test(x)).slice(0, 20) : null;
  const num = (v) => (v === null || v === undefined ? null : (Number.isFinite(Number(v)) ? Number(v) : null));
  const out = { allowedCountries: countries && countries.length ? countries : null, minAge: num(pol.minAge), birthYearMin: num(pol.birthYearMin) };
  return out.allowedCountries || out.minAge !== null || out.birthYearMin !== null ? out : null;
}
/** 주소를 EIP-55 정규형으로. 체크섬이 틀린 대소문자 혼용 입력은 소문자로 내려 받는다(바이트가 같다). */
const normalizeAddr = (a) => { try { return ethers.getAddress(a); } catch { return ethers.getAddress(String(a).toLowerCase()); } };
const R = (status, body) => ({ status, body });
const LOCKED = () => R(423, { reason: 'locked' });
const tag = (reason, extra = {}) => Object.assign(new Error(reason), { reason, ...extra });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// 복구 코드(2026-10-21): 'zkd1.' + base64url(시드 32B). 시드 없는 옛 등록은 'zkd0.' + base64url(s_u 32B ‖ sk_u 32B). atob/btoa 는 브라우저·Node 22 둘 다 있다.
// 뒤 32바이트(옛 sk_u 자리)는 2026-11-13 부터 읽을 때 무시하고 쓸 때 0 으로 채운다(스펙 no-pk-u §4.5).
const b64u = (u8) => btoa(String.fromCharCode(...u8)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (t) => Uint8Array.from(atob(t.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(t.length / 4) * 4, '=')), (c) => c.charCodeAt(0));
const bytesHex = (u8) => [...u8].map((b) => b.toString(16).padStart(2, '0')).join('');
const hexBytesOf = (h) => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
const scalarBytes = (v) => { const out = new Uint8Array(32); for (let i = 31; i >= 0; i--) { out[i] = Number(v & 255n); v >>= 8n; } return out; };
/** id_token(JWT)의 payload 를 서명 검증 없이 읽는다 — uid 선계산용(서명·iss·aud·exp 는 IdP 가 검증한다). 형식이 아니면 던진다. */
const jwtPayload = (t) => {
  const parts = String(t).split('.');
  if (parts.length !== 3) throw tag('oidc_invalid');
  const b = parts[1].replace(/-/g, '+').replace(/_/g, '/');
  const pad = b + '='.repeat((4 - (b.length % 4)) % 4);
  return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(pad), (c) => c.charCodeAt(0))));
};
/** 전체 플로우 그림(2026-11-25 사용자 요청)에 보일 토큰 내용: 머리의 alg·kid 와 본문의 정해진 클레임만. 서명과 원문은 남기지 않는다 — 남은 기록으로는 토큰을 다시 낼 수 없다.
 *  클레임을 정해 두는 이유: 공급자가 이름·사진 같은 것을 더 실어도 기록에 들어가지 않게. 읽지 못하면 null. */
const TOKEN_CLAIMS = ['iss', 'azp', 'aud', 'sub', 'email', 'email_verified', 'nonce', 'iat', 'exp'];
const tokenView = (t) => {
  if (typeof t !== 'string') return null;
  try {
    const p = jwtPayload(t), h = jwtPayload(`.${t.split('.')[0]}.`);
    return { header: { alg: h.alg ?? null, kid: h.kid ?? null }, payload: Object.fromEntries(TOKEN_CLAIMS.filter((k) => p[k] !== undefined).map((k) => [k, p[k]])) };
  } catch { return null; }
};

/** 증명 기록에 남기는 개수(최근 것부터) — 증명 하나가 몇 KB 라 IndexedDB 에 부담이 없다. */
const PROOF_LOG_MAX = 30;
// 래퍼 로그인의 1회용 요청 키 수명 — Google 왕복과 패스키 확인에 넉넉하고, 버려 둔 창의 키가 오래 남지 않을 만큼(2026-11-21, 최종 검토 M-8).
const WRAPPER_KEY_MAX_MS = 10 * 60_000;
// 래퍼 발급 요청의 상한(2026-12-15) — zkIdP 의 게시 거래 기다림 상한(cia.js PUBLISH_TX_WAIT_MS 30초)과 게시 잠금 앞의 기다림을 넘기는 값. 사유 문장(cia_timeout)이 이 값을 말한다.
// config.issueTimeoutMs 는 시험만 쓴다(서버는 내지 않는다)
export const ISSUE_TIMEOUT_MS = 60_000;
// 체인 읽기 한 번의 상한(2026-12-19 L9): 연결은 되는데 답이 없는 RPC — 상태(블록 번호·계정 주소)·서비스 확인의 팩토리 읽기·영수증 읽기. 세션 키 counter 읽기(chain.js SESSION_BOUND_MS 3초)보다 넉넉히
const CHAIN_READ_MS = 5_000;
// 개봉 알림의 등록부 읽기 상한(2026-12-20 판정 S3): 요청 최대 200건을 읽는다(요청마다 체인 읽기) — 한 번의 읽기보다 길게 둔다
const TRACE_READ_MS = 15_000;
// 등록부를 끈 설정의 팩토리가 말하는 추적 기록 등록부(2026-12-25) — 0 주소. 서비스 확인(checkService)이 팩토리의 traceRegistry() 와 견준다.
const NO_TRACE_REGISTRY = '0x0000000000000000000000000000000000000000';
// 세션의 상태로 사유를 가리는 계정의 되돌림 셋(recordTx — 끝낸 세션의 nonce·유효 블록·등록부에서 내려간 자격증명). 그 밖의 되돌림 이름은 이름 그대로 돌려준다(2026-12-20 9부 M7)
const CHAIN_SESSION_REJECTS = new Set(['SessionBounded', 'Expired', 'StaleRegistryRoot']);
// 래퍼 서버 요청의 상한(2026-12-19 L14) — 백업·로그인 계정·zkLogin 방식 토큰은 zkIdP 가 체인을 기다리지 않는다(Google 키 받기 5초뿐) → 20초.
// 계정 폐기는 zkIdP 가 게시를 기다린다(cia.js PUBLISH_TX_WAIT_MS 30초 — 도는 게시를 기다린 뒤 한 번 더 게시하면 그 두 배 + 체인 읽기) → 90초(관리자 화면의 동작 상한과 같다)
const WRAPPER_POST_MS = 20_000, WRAPPER_REVOKE_MS = 90_000;
export function createUserCore({ kv, config, provider, canonProvider = provider, fetch = globalThis.fetch, fullProve, now = Date.now, log = () => {}, passkey = null }) {
  if (!fullProve?.idp || !fullProve?.cred || !fullProve?.tx) throw new Error('createUserCore: fullProve.idp·fullProve.cred·fullProve.tx 가 필요하다');
  // 증명 기록(2026-11-18 사용자 요청 "각 zkp 를 확인할 수 있게"): 만든 증명과 공개 입력을 kv `proofs` 에 최근 PROOF_LOG_MAX 개 남긴다 — 화면의 "영지식 증명"
  // 카드가 읽는다(proofs()). 공개값뿐이다(IdP·서비스·체인으로 보내는 것 그대로 — salt·blind·세션키는 없다). 꼬리표(용도·대상)는 부르는 쪽이 noted() 로 건다.
  // 캐시에서 다시 쓴 증명은 새로 만든 것이 아니라 기록되지 않는다. 기록 실패는 증명을 막지 않는다.
  let proofNote = null;
  const noted = async (note, fn) => { proofNote = note; try { return await fn(); } finally { proofNote = null; } };
  const recording = (kind, run) => async (...args) => {
    const note = proofNote, t0 = now();
    const out = await run(...args);
    try {
      const item = { id: `${t0.toString(36)}-${Math.random().toString(36).slice(2, 8)}`, at: t0, kind, ms: now() - t0, ...(note ?? {}), proof: out.proof, publicSignals: out.publicSignals.map(String) };
      await kvUpdate('proofs', (v) => [...(Array.isArray(v) ? v : []), item].slice(-PROOF_LOG_MAX));   // 한 번에 읽고 쓴다(L1 — 다른 탭의 기록을 덮지 않게)
    } catch (e) { log(`증명 기록 실패: ${e?.message ?? e}`); }
    return out;
  };
  // tx(2026-12-25): 거래 증명 π_tx(circuits/pi_tx.circom) — 체인에 나가는 것은 이것뿐이다. cred(로그인용 π_RP)는 서비스에만 낸다.
  const provers = { idp: recording('pi_idp', fullProve.idp), cred: recording('pi_cred', fullProve.cred), tx: recording('pi_tx', fullProve.tx) };
  // passkey-web(스펙 2026-11-17-mode3-passkey-web W3·W4): salt 는 패스키 PRF 로 그때그때 만든다 — 주입된 passkey.derive({ credentialId }) → { credentialId, s_u }
  // (브라우저는 Mode3Passkey.derivePrf, 테스트는 대역). salt 는 어디에도 저장하지 않는다 — 금고의 secrets.s_u·seed 는 늘 null 이고, 한 동작(withSalt 범위) 안에서만 메모리로 다시 쓴다.
  const PK = config.secrets === 'passkey-web';
  if (PK && typeof passkey?.derive !== 'function') throw new Error('createUserCore: passkey-web 은 passkey.derive 가 필요하다');
  const vault = createVault(kv, { now });
  // 2026-11-20(사용자 요청): salt 의 10분 보관(금고 kv `passkeyHold`)을 없앴다 — 예전 버전이 남긴 보관분은 처음 한 번(status·saltNow) 지운다.
  let oldHoldPurged = false;
  const purgeOldHold = async () => { if (!PK || oldHoldPurged) return; await kv.del('passkeyHold'); oldHoldPurged = true; };
  const chain = createChain({ provider, canonProvider, logAddress: config.logAddress, mirrorAddress: config.mirrorAddress });
  const idp = createIdp({ ciaUrl: config.ciaUrl, fetch, pinnedPk: config.pkCia ?? null, now });
  const TTL = BigInt(config.ttlBlocks ?? 300), GRID = BigInt(config.heightGrid ?? 100);
  if (TTL <= 0n || GRID <= 0n) throw new Error(`ttlBlocks(${TTL})·heightGrid(${GRID}) 는 양수여야 한다`);
  const factoryInterface = new ethers.Interface(FACTORY_ABI);
  let lastSync = null, lastRegistry = null;   // 페이지 수명 메모리(에이전트와 같다)
  // Google 등록의 보류 재료 { s_u, n, nonce, seed }(prepareRegistration). 메모리에만 둔다 — 금고 비밀번호 전이라 금고가 없을 수 있다.
  let pendingReg = null;
  /** 세 체인 경로(login·revalidate·tx)의 설정 검사 — 에이전트 chainConfigMissing 의 등가. */
  const chainMissing = () => chain.missing();
  // withSalt 범위(계획 R-8): 범위 안에서 처음 얻은 salt 를 메모리로 재사용한다 — 한 범위에서 패스키는 한 번만. 가장 바깥 범위가 끝나면 버린다.
  // 범위 밖의 동작은 salt 가 필요할 때마다 패스키를 묻는다(2026-11-20: 저장된 보관분이 없다).
  let saltDepth = 0, saltMemo = null;
  // keyMemo(래퍼, 2026-12-03 스펙 zkwrapper-session-key-vault 안 1a·§9): 그 salt 와 같은 패스키 확인에서 온 열쇠들 { s_u, vaultKey, copyKey, copyMat } — 수명은 saltMemo 와 같다
  // (keyMemo.s_u 가 saltMemo 와 같을 때만 쓴다). vaultKey = 이 기기의 세션 키·blind_u 암호문을 푸는 키, copyKey·copyMat = 서버 보관 사본의 열쇠와 그 재료. 저장하지 않는다.
  let keyMemo = null;
  // 열린 /user 가 드는 salt(래퍼, 2026-11-30 사용자 결정 — "여러 번 입력시키는 불편함을 없앤다"): /user 를 패스키로 열어 둔 동안 그 salt 를 **이 탭의 메모리에만** 든다.
  // 방금 패스키로 열었는데 바로 다음 동작(속성 저장·로그인 계정 더하기/떼기의 서명)이 또 묻는 것을 없앤다. 화면이 잠기면("잠그기"·모두 지우기 — wrapperHold off) 버린다.
  // 2026-12-18(사용자 동의 — /user 의 10분 무동작 잠금을 없앤다): 열려 있는 동안 계속 든다(그전에는 HOLD_MS 10분이 지나면 쓰지 않았다 — 열린 화면의 속성 저장이 10분 뒤 패스키를 또 물었다).
  // 잃는 것: 열어 둔 탭의 메모리에 salt·사본 열쇠·연결 열쇠가 "잠그기" 나 탭 닫기 전까지 남는다. 저장소·서버로는 가지 않는다. 값을 옮기는 일(보내기·출금)과 로그인은 이것을 쓰지 않고 패스키를 묻는다(패스키 확인이 곧 승인).
  let holdOn = false, saltHold = null;   // saltHold: { s_u, copyKey, link, credentialId, auid } — link(2026-12-04): 연결 열쇠(JS 메모리의 secp256k1 키 — 노출은 salt 와 같다, 스펙 §11.2) — 어느 패스키·어느 auid 의 값인지 함께 둔다. copyKey(2026-12-03): 속성 저장이 사본을 잠그는 열쇠 — 금고 키(vaultKey)는 들지 않는다
  /** 들고 있는 salt — 화면이 열려 있고(holdOn), **지금 연결된 패스키·지금의 등록**의 것일 때만(리뷰 2026-12-01 I-1: 다른 창·탭이 패스키를 바꾸거나 다른 auid 로 등록한 뒤에
   *  옛 값으로 저장·서명하지 않게 — saltNow 의 passkey_mismatch 검사와 같은 대조를 쓸 때마다 한다). 아니면 버리고 null. 2026-12-18 부터 시간 조건은 없다. */
  const held = async () => {
    const h = saltHold;
    if (!(WRAP && holdOn && h)) return null;
    const pk = (await kv.get('passkey')) ?? null, reg = await getReg();
    if (pk?.credentialId !== h.credentialId || (reg && String(reg.auid) !== h.auid)) { saltHold = null; return null; }
    return h;
  };
  const heldSalt = async () => (await held())?.s_u ?? null;
  const holdSalt = async (s, credentialId, copyKey, link) => { saltHold = { s_u: s, copyKey, link, credentialId, auid: (await auidOf({ s_u: BigInt(s) })).toString() }; };
  /** salt·사본 열쇠·연결 열쇠 { s_u, copyKey, link } — 들고 있으면 그 값, 아니면 패스키를 묻는다. 속성 저장과 로그인 계정 더하기·떼기의 서명이 쓴다. */
  const copyHeldOrNow = async () => { const h = await held(); return h ? { s_u: h.s_u, copyKey: h.copyKey, link: h.link } : keysNow(); };
  // salt 봉투(계획 2026-11-24 salt-envelope Task 4, 래퍼 방식만). 둘 다 메모리에만 두고 withSalt 범위를 넘어 남는다 — auid_pinned 뒤의 복구는 다른 동작이다 [I5].
  // recoverMemo = { credentialId, envKey, vaultKey, at }: 이번 요청 키 동안 이 기기 패스키의 봉투 열쇠(추출 불가 CryptoKey) — 복구가 기기 봉투를 만들 때 패스키를 다시 묻지 않게. vaultKey(2026-12-03): 복구한 기기의 금고 키(이 기기 패스키의 것).
  // recoverOffer = { auidCheck, envelopes, uid, at }: 409 auid_pinned 본문의 대조값·봉투(암호문 포함) — 응답·로그에는 싣지 않는다 [m9].
  // 수명은 요청 키와 같다(WRAPPER_KEY_MAX_MS). wrapperBegin·복구 성공·요청 키를 지울 때 함께 지운다.
  const WRAP = PK && config.wrapper === true;
  const pv = createPrfVault(kv);   // 래퍼의 금고(레코드별 암호문 — vault.js). 래퍼가 아니면 쓰지 않는다
  let recoverMemo = null, recoverOffer = null;
  const liveMemo = (m) => (m && Number.isFinite(m.at) && now() - m.at <= WRAPPER_KEY_MAX_MS ? m : null);
  const dropRecover = () => { recoverMemo = null; recoverOffer = null; };
  // ---- 로그인 전체 플로우 기록(스펙 2026-11-19 login-flow-and-phone-passkey F1~F4) ----
  // login() 한 번이 도는 동안의 단계별 시간을 모은다 — 성공하면 kv `loginFlow` 에 가장 최근 것 하나만 둔다(loginFlow() 가 읽는다). 공개값뿐이다.
  // 시간은 performance.now()(밀리초 아래까지 — 가명·난수는 0.1ms 안팎이다), 없으면 주입된 now. login 밖에서는 flowRec 이 null 이라 아무것도 남지 않는다.
  const tick = typeof globalThis.performance?.now === 'function' ? () => globalThis.performance.now() : now;
  let flowRec = null;       // 진행 중인 login() 의 { t0, steps: [{ key, ms, ... }] }
  let scopeDerive = null;   // 이 withSalt 범위(또는 범위 밖의 이 login)에서 패스키로 salt 를 얻었으면 { ms, t0: 묻기 시작한 시각 } — 사람이 누르는 시간이 든다
  const flowStep = (key, ms, extra = null) => {
    if (!flowRec) return;
    const v = Math.max(0, Math.round(Number(ms) * 1000) / 1000);
    const e = flowRec.steps.find((x) => x.key === key);
    if (e) { e.ms = Math.round((e.ms + v) * 1000) / 1000; Object.assign(e, extra ?? {}); }   // 같은 단계를 두 번 돌면(발급 재시도) 더한다
    else flowRec.steps.push({ key, ms: v, ...(extra ?? {}) });
  };
  /** 래퍼 방식(2026-11-24 사용자 결정): 요청이 술어를 거는 칸(disclose 의 null 아닌 칸·set.slot) 가운데 속성이 "값 없음"(0)인 칸 번호.
   *  빈 칸은 어떤 술어도 만족시키지 않는다 — 출생연도 0 은 나이 술어의 hi 검사를 통과하므로(최종 리뷰 I1) 증명 전에 멈춘다. */
  const unsetSlotsOf = (attrs, disclose, set) => {
    const want = new Set();
    if (Array.isArray(disclose)) disclose.forEach((d, k) => { if (d !== null && d !== undefined) want.add(k); });
    if (set && typeof set === 'object' && Number.isInteger(set.slot)) want.add(set.slot);
    return [...want].filter((k) => String(attrs?.[k] ?? '0') === '0').sort((a, b) => a - b);
  };
  // 패스키 연결에 함께 두는 인증기의 공개 정보(같은 스펙 P2) — 아는 값만 남긴다. 형식이 틀리면 undefined.
  const PK_TRANSPORTS = ['hybrid', 'internal', 'usb', 'nfc', 'ble', 'smart-card'];
  const cleanPasskeyInfo = (info) => {
    if (info === null || info === undefined) return null;
    if (typeof info !== 'object' || Array.isArray(info)) return undefined;
    const flag = (v) => (typeof v === 'boolean' ? v : null);
    return {
      attachment: info.attachment === 'platform' || info.attachment === 'cross-platform' ? info.attachment : null,
      transports: Array.isArray(info.transports) ? info.transports.filter((x) => PK_TRANSPORTS.includes(x)).slice(0, PK_TRANSPORTS.length) : null,
      backupEligible: flag(info.backupEligible), backedUp: flag(info.backedUp), hint: info.hint === 'hybrid' ? 'hybrid' : null,
    };
  };
  const isSalt = (v) => isDec(v) && BigInt(v) > 0n && BigInt(v) < SCALAR_MAX;
  /** passkey-web 의 금고는 자동 금고다 — 없으면 만들고, 있는데 키가 없으면(비밀번호 금고가 잠김) locked. */
  async function ensureVault() {
    if (WRAP) return;   // 래퍼(2026-12-03 안 1a): 자동 금고가 없다 — 금고 키는 패스키 확인 때만 생긴다(keysNow)
    await vault.refresh();
    if (!vault.hasVault()) await vault.setup(null);
    else if (!(await vault.key())) throw tag('locked');
  }
  /** 지금 쓸 salt(10진 문자열). passkey-web: withSalt 메모 → 패스키(R-8). 패스키로 얻은 salt 는 credential ID 가 연결된 것과 같고
   *  등록이 있으면 auid 가 맞을 때만 쓴다 — 아니면 passkey_mismatch. 연결된 패스키가 없으면 passkey_setup_required. salt 는 저장하지 않는다(범위 안의 메모뿐).
   *  그 밖의 모드는 금고의 secrets.s_u. */
  async function saltNow() {
    if (!PK) return (await vault.readSecrets()).s_u;
    await purgeOldHold();
    if (saltMemo) return saltMemo;
    return (await deriveNow()).s_u;
  }
  /** 래퍼: salt 와 함께 온 열쇠들 { s_u, vaultKey, copyKey, copyMat } — 범위 안에 같은 salt 의 것이 있으면 그것, 아니면 패스키를 묻는다. */
  async function keysNow() {
    await purgeOldHold();
    if (saltMemo && keyMemo && keyMemo.s_u === saltMemo) return keyMemo;
    return deriveNow();
  }
  /** 꾸러미에 연결 열쇠(link — ethers.Wallet)를 더한다(2026-12-04 스펙 §11 안 A): 재료 copyMat 에서 만든다 — salt 만으로는 만들 수 없다. 원래 패스키의 기기는 PRF 둘째 출력에서,
   *  복구한 기기는 봉투에서 같은 재료를 얻으므로 같은 열쇠가 나온다. 재료가 열쇠가 되지 못하면(확률 약 2^-128) 금고 키를 못 만든 것과 같이 멈춘다. */
  const withLink = async (k) => { try { return { ...k, link: await linkWalletFromMat(k.copyMat) }; } catch { throw tag('passkey_vault_unsupported'); } };
  /** 화면이 방금 만든 패스키에서 얻어 넘긴 열쇠들(keys = { vaultKey, copyKey, copyMat })이 온전한가 — 온전해야 그 salt 를 이 범위의 메모로 쓴다(아니면 패스키를 다시 묻는다). */
  const keysOk = (k) => Boolean(k && k.vaultKey && k.copyKey && isCopyMat(k.copyMat));
  /** 패스키를 묻는다 → { s_u, vaultKey?, copyKey?, copyMat? }(뒤 셋은 래퍼만). 범위 안이면 메모로 둔다. */
  async function deriveNow() {
    const pk = (await kv.get('passkey')) ?? null;
    if (!pk?.credentialId) throw tag('passkey_setup_required');
    await ensureVault();
    // 연결할 때 둔 transports·힌트를 그대로 싣는다(휴대폰 패스키면 브라우저가 곧장 휴대폰으로 간다 — 스펙 2026-11-19 P2)
    const td = tick();
    const d = await passkey.derive({ credentialId: pk.credentialId, ...(pk.info?.transports?.length ? { transports: pk.info.transports } : {}), ...(pk.info?.hint ? { hints: [pk.info.hint] } : {}), ...(WRAP ? { vault: true } : {}) });
    scopeDerive = { ms: tick() - td, t0: td, timing: d?.timing ?? null };
    if (d?.credentialId !== pk.credentialId) throw tag('passkey_mismatch');
    // 래퍼(2026-12-03 안 1a): 둘째 PRF 출력에서 온 금고 키·사본 열쇠가 있어야 한다 — 없는 인증기는 쓸 수 없다고 말한다(첫 출력에서 유도하지 않는다)
    if (WRAP && !keysOk(d)) throw tag('passkey_vault_unsupported');
    // 래퍼 방식: 이 패스키의 봉투 열쇠를 복구 메모로 둔다 — 발급이 auid_pinned 로 거절되면 복구가 이 열쇠로 기기 봉투를 만든다 [I5]. vaultKey: 복구한 기기의 금고도 이 기기 패스키의 것이다
    // 범위(withSalt) 안에서만 둔다 — 가장 바깥 범위가 끝날 때 복구 제안(409 auid_pinned)이 없으면 버린다(리뷰 2026-12-03 I-2: 금고 키가 그 동작 뒤에 남지 않게)
    if (WRAP && d.envKey && saltDepth > 0) recoverMemo = { credentialId: d.credentialId, envKey: d.envKey, vaultKey: d.vaultKey, at: now() };
    const reg = await getReg();
    let raw = d.s_u, copyMat = WRAP ? d.copyMat : null, copyKey = WRAP ? d.copyKey : null;
    if (pk.via === 'envelope') {
      // 복구한 기기(salt 봉투): salt 는 이 패스키의 PRF 가 아니라 로컬 봉투 안에 있다 — 그 패스키의 envKey 로 연다. 봉투의 uid 는 등록의 계정과 같아야 한다.
      const e = pk.envelope;
      if (!e || !d.envKey) throw tag('envelope_open_failed');
      if (reg && String(reg.uid) !== String(e.uid)) throw tag('passkey_mismatch');
      const sp = splitSalt(await openSalt({ key: d.envKey, ct: e.ct, uid: String(e.uid), id: e.id, kind: e.kind ?? 'device', credentialId: pk.credentialId }));
      raw = sp.s_u;
      if (!isSalt(raw)) throw tag('envelope_open_failed');
      // 사본 열쇠는 봉투에 실린 재료에서(§9.3 가) — 이 기기의 패스키는 다른 패스키라 스스로 만들 수 없다. 옛 봉투(salt 만)에는 재료가 없다:
      // 여기서 재료를 지어내면 이 기기의 발급이 서버의 사본을 원래 패스키가 열 수 없는 열쇠로 덮는다(리뷰 2026-12-03 C-1) — 지어내지 않고 멈춘다.
      copyMat = sp.copyMat;
      if (WRAP && copyMat === null) throw tag('envelope_outdated');
      copyKey = WRAP ? await copyKeyFromMat(copyMat) : null;
    } else if (!isSalt(raw)) throw tag('passkey_bad_salt');
    if (reg && (await auidOf({ s_u: BigInt(raw) })).toString() !== String(reg.auid)) throw tag('passkey_mismatch');
    const s = BigInt(raw).toString();
    const keys = WRAP ? await withLink({ s_u: s, vaultKey: d.vaultKey, copyKey, copyMat }) : { s_u: s };
    // 옛 자동 금고(만료 없는 키 + 한 덩어리 암호문)가 남아 있으면 레코드별 암호문으로 옮긴다(§3.7) — 없으면 읽기 두 번으로 끝난다
    if (WRAP) await pv.migrate(keys.vaultKey, Object.keys(await getSessions()));
    if (saltDepth > 0) { saltMemo = s; keyMemo = WRAP ? keys : null; }
    if (WRAP && holdOn) await holdSalt(s, pk.credentialId, copyKey, keys.link);   // /user 가 열려 있는 동안만 든다
    return keys;
  }
  const PASSKEY_MODE = () => R(409, { reason: 'passkey_mode' });

  // ---- 저장 도우미 ----
  const getReg = async () => (await kv.get('registration')) ?? null;
  const getSessions = async () => (await kv.get('sessions')) ?? {};
  const putSessions = (s) => kv.set('sessions', s);
  const txsOf = (v) => (Array.isArray(v) ? v.filter((x) => x && typeof x === 'object') : []);
  const getTxs = async () => txsOf(await kv.get('txs'));   // 망가진 값(배열 아님)은 빈 목록으로(2026-12-19 점검 B#10)
  // 읽고-고쳐-쓰기(2026-12-19 L1 — 점검 B#15): kv.update(key, fn) — IndexedDB 는 한 readwrite 트랜잭션 안에서 get → fn(지금 값) → put 이라 다른 탭의 쓰기가 그 사이에 끼지 않는다.
  // fn 은 동기 함수다(그 안에서 기다리지 않는다). update 가 없는 kv(옛 대역)는 따로 된 get·set 으로.
  const RACE_LOG_MAX = 20;   // 함께 보내기 판 기록의 줄 수(D2)
  const kvUpdate = (k, fn) => (typeof kv.update === 'function' ? kv.update(k, fn) : (async () => { const v = fn(await kv.get(k)); if (v !== undefined) await kv.set(k, v); return v; })());
  /** 보낸 거래 기록(txs)을 고친다 — fn(목록)이 그 자리에서 고친다(돌려준 값은 쓰지 않는다). */
  const updateTxs = (fn) => kvUpdate('txs', (v) => { const list = txsOf(v); fn(list); return list; });
  // 바꿀 때마다 kv 에서 새로 읽어 고친 뒤 쓴다 — 한 동작 안의 다른 쓰기(세션키 저장 등)를 옛 사본으로 덮지 않게.
  async function updateReg(fn) { let out = null; await kvUpdate('registration', (r) => { if (!r) return undefined; fn(r); out = r; return r; }); return out; }
  // 한 신원에 Google 계정 여럿(스펙 2026-11-26 identity-multi-login M8): 이 등록의 계정인가 — 이 브라우저가 처음 등록한 uid 이거나, 발급·연결 응답으로 알게 된 logins 의 uid.
  // C_u 안의 uid 는 늘 reg.uid 다(어느 계정으로 로그인해도 C_u 가 바뀌지 않는다). logins 는 서버가 준 { uid, email, primary? } — 공개값뿐이다.
  const mineUid = (reg, uid) => String(reg?.uid) === uid || (Array.isArray(reg?.logins) && reg.logins.some((l) => String(l?.uid) === uid));
  const cleanLogins = (list) => (Array.isArray(list) ? list.filter((l) => l && typeof l.uid === 'string' && /^[0-9]{1,80}$/.test(l.uid)).slice(0, 8)
    .map((l) => ({ uid: l.uid, email: typeof l.email === 'string' ? l.email.slice(0, 200) : null, ...(l.primary === true ? { primary: true } : {}) })) : null);
  // 데모 리셋이 남긴 Google 계정 이메일(kv loginHint — wipe 의 keepLoginHint, 2026-12-22): Google 에 login_hint 로만 쓴다. 없으면 null
  const keptLoginHint = async () => { const e = await kv.get('loginHint'); return typeof e === 'string' && e ? e.slice(0, 200) : null; };
  /** 이 브라우저가 아는 Google 계정의 이메일(login_hint 로 넘길 값) — 등록이 있으면 그 첫 로그인 계정(이메일을 모르면 null — 앞서 남긴 값은 다른 계정의 것일 수 있다), 등록이 없으면 앞서 남긴 값. */
  const loginHintNow = async () => {
    const reg = await getReg();
    if (!reg || reg.wrapper !== true || reg.pendingIdp) return keptLoginHint();
    const l = cleanLogins(reg.logins) ?? [], e = (l.find((x) => x.primary) ?? l[0])?.email;
    return typeof e === 'string' && e ? e : null;
  };
  async function updateSessions(fn) { await kvUpdate('sessions', (v) => { const s = v ?? {}; fn(s); return s; }); }
  async function updateSecrets(fn) { const s = await vault.readSecrets(); s.sessionKeys ??= {}; fn(s); await vault.writeSecrets(s); }
  // 세션 키(래퍼 2026-12-03 안 1a: 레코드별 암호문 — 읽기·쓰기는 그 동작의 금고 키(keys.vaultKey)로, 지우기는 키 없이). 그 밖의 모드는 금고의 secrets.sessionKeys 그대로.
  /** 세션 개인키 | null. 래퍼: 세션 레코드가 있는데 이 패스키로 열리지 않는 암호문(다른 패스키의 것·손상)이면 throw('session_key_unreadable') — 레코드는 지우지 않는다
   *  (2026-12-20 판정 S6 — 로그아웃 버튼 전에는 로그인 그대로. 그전에는 레코드까지 지우고 no_session 이었다). 서비스에서 로그아웃한 뒤 다시 로그인하면 새 세션이 그 자리를 바꾼다. */
  const sessionKeyOf = async (rsKey, keys = null) => {
    if (!WRAP) return (await vault.readSecrets()).sessionKeys?.[rsKey] ?? null;
    const priv = await pv.sessionKey((keys ?? await keysNow()).vaultKey, rsKey);
    if (priv === null && (await getSessions())[rsKey]) throw tag('session_key_unreadable');
    return priv;
  };
  const putSessionKey = async (rsKey, priv, keys) => { if (WRAP) await pv.putSessionKey(keys.vaultKey, rsKey, priv); else await updateSecrets((s) => { s.sessionKeys[rsKey] = priv; }); };
  const delSessionKeys = async (list) => { if (WRAP) { for (const k of list) await pv.delSessionKey(k); } else await updateSecrets((s) => { for (const k of list) delete s.sessionKeys[k]; }); };
  const clearSessionKeys = async () => { if (WRAP) await pv.clearSessionKeys(); else await updateSecrets((s) => { s.sessionKeys = {}; }); };
  /** 비밀 공급원(에이전트 SecretSource 의 등가): 공개 registration + 금고의 secrets 를 합친 뷰. 미등록이면 null, 잠겨 있으면 'locked'.
   *  등록 확인이 먼저다 — 미등록 사용자는 금고가 없을 수 있다. */
  async function source() {
    const reg = await getReg(); if (!reg) return null;
    // 래퍼(2026-12-03 안 1a): 순서가 "패스키 → (salt, 금고 키) → 암호문 읽기" 다 — 잠긴 상태가 없다(패스키 창이 곧 여는 일이다). keys 는 이 동작이 세션 키·사본에 쓴다
    const keys = WRAP ? await keysNow() : null;
    if (!WRAP && !(await vault.key())) return 'locked';
    const sec = WRAP ? { blind_u: await pv.blind(keys.vaultKey) } : await vault.readSecrets();
    const s_u = WRAP ? keys.s_u : PK ? await saltNow() : sec.s_u;   // R-7: passkey-web 은 패스키(범위 안이면 메모)로 미리 받는다(아래 동기 registration() 이 읽는다)
    return {
      keys,
      registration: () => ({ uid: reg.uid, s_u, attrs: reg.attrs, auid: reg.auid, slot: reg.slot, profile: reg.profile ?? null }),
      // blind_u 가 금고에 없으면(손상) 자격증명이 없는 것으로 본다 — chooseUserCred 가 새 C_u 를 받는다.
      userCred: () => (reg.userCred && sec.blind_u ? { ...reg.userCred, blind_u: sec.blind_u } : null),
      async setUserCred(uc) {
        reg.userCred = uc ? { C_u_pt: uc.C_u_pt, Cf_u: uc.Cf_u, issuedAt: uc.issuedAt } : null; sec.blind_u = uc ? uc.blind_u : null;
        if (WRAP) await pv.putBlind(keys.vaultKey, sec.blind_u); else await updateSecrets((s) => { s.blind_u = sec.blind_u; });
        await updateReg((r) => { r.userCred = reg.userCred; });
      },
      async setSlot(slot) { reg.slot = slot; await updateReg((r) => { r.slot = slot; }); },
    };
  }
  /** 시연 덮어쓰기(에이전트 takeOverride 의 등가) — kv `demo` 의 scope 가 맞을 때만 꺼내고 지운다. 다르면 그대로 둔다. */
  /** 발급이 아닌 요청의 인증 증명(스펙 2026-11-12 no-pk-u §3.2) — 에이전트와 같은 lib 함수, π_IdP 는 주입된 fullProve.idp 로(브라우저는 워커 프록시). */
  const authProof = (uid, s_u, ctx, note) => noted(note, () => buildAuthProof({ uid: BigInt(uid), s_u: BigInt(s_u), ctx, fullProve: provers.idp }));   // note: 증명 기록의 꼬리표({ purpose, … })
  async function takeOverride(scope) { const ov = await kv.get('demo'); if (!ov || ov.scope !== scope) return null; await kv.del('demo'); return ov; }
  /** 세션 전부를 버린다(공개 레코드·π 캐시·세션키). */
  async function dropSessions() { await putSessions({}); await clearSessionKeys(); }
  /** 세션 하나를 버린다 — 에이전트의 `delete state.sessions[rsKey]; cache.deleteSession(rsKey); persist()` 등가(π 캐시는 레코드 안에 있다). */
  async function deleteSession(rsKey) { await updateSessions((s) => { delete s[rsKey]; }); await delSessionKeys([rsKey]); }
  /** 폐기한 세션을 서비스에도 알린다(최선 노력, 2026-10-21) — 서비스가 세션을 잊어 그 페이지가 곧 로그아웃 상태가 된다. 실패해도 폐기는 끝났다(게시 뒤 서비스는 어차피 거절한다). */
  async function notifyRpLogout(s, rsKey) {
    if (typeof s.origin !== 'string' || !/^https?:\/\//.test(s.origin)) return false;
    const ctl = typeof AbortController === 'function' ? new AbortController() : null;
    const timer = ctl ? setTimeout(() => ctl.abort(), 1500) : null;
    try { return (await fetch(`${s.origin}/api/mode3/logout`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ r_s: rsKey }), signal: ctl?.signal })).ok; }
    catch { return false; } finally { if (timer) clearTimeout(timer); }
  }
  /** Google 첫 로그인의 로컬 등록(2026-10-16): 보류 재료(pend)로 uid·auid 를 정하고 금고(없으면 자동)에 비밀을, kv 에 registration(slot 없음, pendingIdp)을 쓴다.
   *  IdP 쪽 등록은 하지 않는다 — 발급 요청의 registration 으로 IdP 가 그 자리에서 한다. 성공 null, 실패 { status, body }. */
  async function localRegister({ uid, provider, pend }) {
    let schema;
    try { schema = (await schemaFor()).schema; } catch (e) { if (e.reason === 'schema_invalid') return R(503, { reason: 'schema_invalid', detail: e.message }); throw e; }
    const profile = Object.fromEntries(Object.entries(DEFAULT_PROFILE).filter(([k]) => schema.slots.some((s) => s.type !== 'unused' && s.name === k)));
    let attrs;
    try { attrs = await encodeProfile(schema, profile, { allowEmptyRequired: false }); }
    catch (e) { if (e.reason === 'bad_attr') return R(400, { reason: 'bad_attr', slot: e.slot, field: e.field, detail: e.detail, message: e.message }); throw e; }
    const normalized = normalizeProfile(schema, profile);
    await vault.refresh();
    if (!vault.hasVault()) await vault.setup(null);
    else if (!(await vault.key())) return LOCKED();
    const auid = await auidOf({ s_u: pend.s_u });
    await vault.writeSecrets({ s_u: pend.s_u.toString(), seed: pend.seed ?? null, blind_u: null, sessionKeys: {} });
    await kv.set('registration', { uid, auid: auid.toString(), slot: null, profile: normalized, attrs, userCred: null, provider, pendingIdp: true });
    await putSessions({});
    return null;
  }
  /** 래퍼 방식의 로컬 등록(스펙 2026-11-20 zkwrapper §2.1): 계정(uid)은 Google 토큰의 sub 가 정하고 auid 는 이 패스키의 salt 가 정한다. 발급 서버에는 따로 등록하지 않는다 —
   *  첫 발급이 곧 등록이다(pendingIdp). salt 는 저장하지 않는다(passkey-web W4). 성공 null, 실패 { status, body }. */
  async function wrapperLocalRegister({ uid, provider, s_u, profileIn = null, recordAuid = null }) {
    if (profileIn !== null && (typeof profileIn !== 'object' || Array.isArray(profileIn))) return R(400, { reason: 'bad_attr', detail: 'profile_required' });
    const auid = await auidOf({ s_u: BigInt(s_u) });
    // 속성 도구 기록의 속성은 그 기록이 이 패스키(auid)의 것일 때만 쓴다 — 아니면 등록하지 않는다(syncProfileFromRecord 와 같은 규칙).
    if (profileIn !== null && !(isDec(String(recordAuid ?? '')) && BigInt(recordAuid).toString() === auid.toString())) return R(409, { reason: 'attr_record_salt_mismatch' });
    let schema;
    try { schema = (await schemaFor()).schema; } catch (e) { if (e.reason === 'schema_invalid') return R(503, { reason: 'schema_invalid', detail: e.message }); throw e; }
    // 2026-11-24(사용자 결정): 래퍼 방식에는 속성 기본값(1990·KR)이 없다 — 속성 도구 기록이 없으면 모든 칸을 "값 없음"(0)으로 등록한다.
    // 빈 칸은 어떤 술어도 만족시키지 않는다(unsetSlotsOf — 그 칸에 조건을 거는 서비스는 disclosure_unsatisfiable 로 멈춘다, 2026-12-18 전에는 attrs_unset). int·enum 은 이름이 있어야 한다(빈 값).
    const profile = profileIn ?? Object.fromEntries(schema.slots.filter((x) => x.type === 'int' || x.type === 'enum').map((x) => [x.name, '']));
    let attrs;
    try { attrs = await encodeProfile(schema, profile, { allowEmptyRequired: profileIn === null }); }
    catch (e) { if (e.reason === 'bad_attr') return R(400, { reason: 'bad_attr', slot: e.slot, field: e.field, detail: e.detail, message: e.message }); throw e; }
    const normalized = normalizeProfile(schema, profile);
    // 새 등록은 빈 금고로 시작한다(2026-12-03 안 1a: 레코드를 지운다 — 키가 필요 없다). 옛 자동 금고가 남아 있었으면 그것도 지운다
    await pv.delBlind(); await pv.clearSessionKeys(); await kv.del('secrets'); await kv.del('unlock'); await kv.del('meta'); vault.reset();
    await kv.set('registration', { uid, auid: auid.toString(), slot: null, provider, profile: normalized, attrs, userCred: null, pendingIdp: true, wrapper: true });
    await putSessions({}); await kv.del('loginFlow');   // 앞 등록(예전 방식)의 세션·"가장 최근 로그인" 기록을 남기지 않는다
    return null;
  }
  // ---- 보관 사본(스펙 2026-11-26 profile-vault — 2026-11-28 다시 씀) ----
  // 규칙(스펙의 R1~R4): R1 속성의 열쇠는 패스키다 — 서버의 사본은 연결 열쇠(패스키의 재료에서 유도)의 서명으로 읽고 쓴다(Google 에 가지 않는다).
  //       R2 "저장" 은 이 브라우저의 기록과 서버의 임시 사본에 함께 쓴다. R3 /user 를 패스키로 열면 서버에 더 새 저장값이 있을 때 그 값이 보인다.
  //       R4 로그인은 가장 최근에 저장한 속성을 반영한다(어느 기기에서 저장했든) — 그 값이 지금의 자격증명과 같으면 자격증명(C_u)은 그대로다.
  const VAULT_TIMEOUT_MS = 4000;
  // 속성 저장의 은퇴(op 'retire', 2026-12-11 스펙 attr-save-retires-credential §4)는 서버가 게시 거래가 블록에 실릴 때까지 기다린 뒤 답한다 — 읽기·쓰기보다 넉넉히
  const RETIRE_TIMEOUT_MS = 30_000;
  /** 서버의 사본 경로를 한 번 부른다(op 'get' | 'put' | 'clear' | 'retire') → 응답, 닿지 못했거나 시간 안에 답이 없으면 null(4초, retire 는 30초). 던지지 않는다.
   *  seal(ts) 는 put·retire 의 암호문을 만든다(평문 안에 그 시각이 든다). retire 는 내릴 자격증명의 Cf_u(prev, 10진)를 서명에 함께 묶는다.
   *  서버가 "그 시각은 낡았다"(이 기기의 시계가 어긋났거나, 시계가 빠른 다른 기기가 기준을 올려 뒀다)며
   *  서버 시각 now 와 기준 min_ts 를 주면 그에 맞춘 시각으로 한 번 다시 보낸다 — 읽기도 그렇다(시계 때문에 사본을 못 읽으면 로그인이 사본 없이 가게 된다). */
  async function vaultCall({ link, auid, op, seal = null, prev = null }) {
    const work = (async () => {
      const keys = await idp.publicKeys();
      const aud = keys.status === 200 && keys.body?.wrapper === true && typeof keys.body.wrapperAud === 'string' ? keys.body.wrapperAud : null;
      if (!aud) return null;
      const send = async (ts) => {
        if (op === 'retire') {
          const ct = await seal(Number(ts));
          return idp.post('/cia/wrapper/vault', { op, auid, ct, prev, ts, sig: await signLinkProof(link, { op: 'vault-retire', auid, hash: await draftHash(ct), prev, ts }, aud) });
        }
        if (op !== 'put') return idp.post('/cia/wrapper/vault', { op, auid, ts, link_sig: await signLinkProof(link, { op: `vault-${op}`, auid, ts }, aud) });
        const ct = await seal(Number(ts));
        return idp.post('/cia/wrapper/vault', { op, auid, ct, ts, link_sig: await signLinkProof(link, { op: 'vault-put', auid, hash: await draftHash(ct), ts }, aud) });
      };
      const r = await send(String(Math.trunc(now())));
      if (!(r.status === 409 && r.body?.reason === 'vault_stale' && /^[0-9]{13}$/.test(String(r.body.now ?? '')))) return r;
      const min = op !== 'get' && /^[0-9]{1,13}$/.test(String(r.body.min_ts ?? '')) ? Number(r.body.min_ts) : 0;
      return send(String(Math.max(Number(r.body.now), min + 1)).padStart(13, '0'));
    })().catch(() => null);
    let timer;
    try { return await Promise.race([work, new Promise((res) => { timer = setTimeout(() => res(null), op === 'retire' ? RETIRE_TIMEOUT_MS : VAULT_TIMEOUT_MS); })]); }
    finally { clearTimeout(timer); }
  }
  /** 저장한 속성을 서버의 임시 사본으로 올린다(스펙 profile-vault R2) — clear: 등록된 값과 같다(반영할 것이 없다) → 올리지 않고 남은 임시 사본을 지운다.
   *  { result: 'stored' | 'cleared' | 'failed', at(올렸으면 서버가 붙인 시각 ms — 기록의 시각으로 쓴다: 기기들의 시계가 달라도 "어느 저장이 나중인가" 를 한 시계로 견준다) }.
   *  저장 자체는 이 결과와 관계없이 끝난다. */
  async function saveDraft({ link, copyKey, auid, profile, attrs, clear = false }) {
    const r = await vaultCall({ link, auid, op: clear ? 'clear' : 'put', seal: (t) => sealDraft({ key: copyKey, auid, data: { v: 1, profile, attrs: attrs.map(String), t } }) });
    const at = r?.status === 200 && typeof r.body?.at === 'string' ? Date.parse(r.body.at) : NaN;
    return { result: r?.status === 200 ? (clear ? 'cleared' : 'stored') : 'failed', at: Number.isFinite(at) ? at : null };
  }
  /** 서버의 사본을 받아 연다. 상태를 바꾸지 않는다. 성공 { ok: true, d(사본의 본문), schema, normalized, attrs, auid, slot, at(사본의 서버 시각 ms | null), draft } — draft 는 저장만 해 둔 더 새 속성
   *  { normalized, attrs, at(서버가 받은 시각 ms) } 또는 null. 실패 { ok: false, reason }: cia_unavailable | vault_refused(이 패스키의 계정이 없다·폐기됐다) | vault_empty(맡겨 둔 사본이 없다) |
   *  vault_open_failed | vault_profile_mismatch. **vault_refused·vault_empty 만 "서버에 쓸 것이 없다" 는 확인이다** — 그 밖의 실패는 "모른다" 다(호출자가 사본을 덮지 않게 가른다 — vaultKnown).
   *  임시 사본은 사본보다 새것이고(서버가 붙인 시각) 속성이 사본과 다를 때만 돌려준다. 두 평문 안의 시각(만든 브라우저의 시계)으로 임시 사본이 사본보다 10분 넘게 앞서면 쓰지 않는다 —
   *  서버가 **지금의 사본과 함께** 오래전 저장값을 최신이라며 내미는 것을 막는다(옛 사본까지 함께 내미는 서버는 막지 못한다 — 서버는 원래 옛것을 줄 수 있다).
   *  임시 사본을 읽다 난 오류는 사본을 막지 않는다. */
  const vaultKnown = (v) => v.ok || v.reason === 'vault_refused' || v.reason === 'vault_empty';
  // copyKey(2026-12-03 §9): 사본을 여는 열쇠 — 패스키의 둘째 PRF 출력에서 온다. link(2026-12-04 §11): 요청에 서명하는 연결 열쇠 — 같은 재료에서 온다.
  // s_u 는 auid 를 계산하고 옛 사본(v1 — salt 에서 유도한 키)을 **읽을 때만** 쓴다(쓰는 것은 copyKey 뿐, 서명은 link 뿐).
  async function fetchVault({ s_u, copyKey, link }) {
    const auid = (await auidOf({ s_u: BigInt(s_u) })).toString();
    const r = await vaultCall({ link, auid, op: 'get' });
    if (!r) return { ok: false, reason: 'cia_unavailable' };
    if (r.status !== 200) return { ok: false, reason: typeof r.body?.reason === 'string' ? r.body.reason : 'cia_unavailable' };
    if (typeof r.body?.ct !== 'string') return { ok: false, reason: 'vault_empty' };
    const d = await openVault({ key: copyKey, s_u, auid, ct: r.body.ct });
    if (!d) return { ok: false, reason: 'vault_open_failed' };
    const { schema } = await schemaFor();
    const blank = Object.fromEntries(schema.slots.filter((x) => x.type === 'int' || x.type === 'enum').map((x) => [x.name, '']));
    const normalized = normalizeProfile(schema, d.profile ?? {});
    const attrs = await encodeProfile(schema, { ...blank, ...normalized }, { allowEmptyRequired: true });
    if (JSON.stringify(attrs.map(String)) !== JSON.stringify(d.attrs)) return { ok: false, reason: 'vault_profile_mismatch' };
    const atMs = typeof r.body.at === 'string' ? Date.parse(r.body.at) : NaN, at = Number.isFinite(atMs) ? atMs : null;   // 시각은 코어 안에서 ms 숫자 하나로(사본·임시 사본·기록 모두)
    let draft = null;
    try {
      const dr = r.body.draft;
      if (dr && typeof dr.ct === 'string' && typeof dr.at === 'string' && (at === null || Date.parse(dr.at) > at)) {
        const dd = await openDraft({ key: copyKey, auid, ct: dr.ct });   // 임시 사본은 사본 열쇠로만 연다(v1 을 읽지 않는다 — lib 머리말)
        if (dd && !(Number.isSafeInteger(dd.t) && Number.isSafeInteger(d.t) && dd.t + 10 * 60_000 < d.t)) {
          const n2 = normalizeProfile(schema, dd.profile), a2 = await encodeProfile(schema, { ...blank, ...n2 }, { allowEmptyRequired: true });
          if (JSON.stringify(a2.map(String)) === JSON.stringify(dd.attrs) && JSON.stringify(a2.map(String)) !== JSON.stringify(attrs.map(String))) draft = { normalized: n2, attrs: a2, at: Date.parse(dr.at) };
        }
      }
    } catch { draft = null; }
    return { ok: true, d, schema, normalized, attrs, auid, slot: Number.isInteger(r.body.slot) && r.body.slot >= 0 ? r.body.slot : null, at, draft };
  }
  // 속성 저장의 거울 대기 상한(스펙 attr-save-retires-credential D8) — 설정 mirrorWaitMs 로 바꿀 수 있다(시험)
  const MIRROR_WAIT_MS = Number.isFinite(Number(config.mirrorWaitMs)) && Number(config.mirrorWaitMs) >= 0 ? Number(config.mirrorWaitMs) : 30_000;
  /** 이 계정의 살아 있는 자격증명(속성 저장의 prev — 스펙 attr-save-retires-credential §5): 캐노니컬 등록부에서 내 슬롯(서버가 사본과 함께 준 슬롯, 없으면 이 브라우저의 것)의 리프를
   *  ① 사본에서 계산한 C_u(같은 패스키의 다른 기기가 마지막으로 로그인했어도 맞다) ② 이 브라우저의 C_u 와 견준다.
   *  → { prev(10진), slot, leaf, attrs(그 자격증명의 속성) } | null(리프 0 — 살아 있는 자격증명이 없다) | { unknown: 'chain_unavailable' | 'cred_unknown' }(체인을 못 읽음 · 슬롯을 모름 ·
   *  어느 쪽도 리프와 맞지 않음 — 짐작해 내리지 않는다). 던지지 않는다. */
  async function liveCredential(v, { s_u, reg }) {
    const slot = v.slot ?? (Number.isInteger(reg?.slot) ? reg.slot : null);
    if (slot === null || !isDec(String(v.auid ?? ''))) return { unknown: 'cred_unknown' };
    let tree;
    try { tree = await chain.canonicalRegistry(); } catch { return { unknown: 'chain_unavailable' }; }
    const leaf = tree.leafAt(slot), auid = BigInt(v.auid);
    if (leaf === 0n) return null;
    try {
      const cu = await userCommit({ uid: BigInt(v.d.uid), s_u: BigInt(s_u), blind_u: BigInt(v.d.blind_u), attrs: v.attrs.map(BigInt) });
      if ((await registryLeaf(auid, cu.Cf)) === leaf) return { prev: cu.Cf.toString(), slot, leaf, attrs: v.attrs };
    } catch { /* 사본이 온전하지 않다 — 이 브라우저의 값으로 본다 */ }
    const mine = reg?.userCred?.Cf_u;
    if (isDec(String(mine ?? '')) && String(reg.auid) === auid.toString() && (await registryLeaf(auid, BigInt(mine))) === leaf) return { prev: BigInt(mine).toString(), slot, leaf, attrs: reg.attrs ?? [] };
    return { unknown: 'cred_unknown' };
  }
  /** 이 계정의 슬롯(reg.slot)에 캐노니컬 등록부의 리프가 있는가 — 살아 있는 자격증명이 있다(2026-12-14 셀프 피드백 3 F2, fix round 1 M6 — 사본을 읽지 못한 저장이 "내리지 못했다" 고 말할지).
   *  누구의 C_u 인지는 보지 않는다(다른 기기가 올린 것도 이 계정의 것이다). 공개 값뿐이다. 슬롯을 모르면 false, 체인을 못 읽으면 true(모른다 — 내리지 못했을 수 있다고 말하는 쪽). */
  async function slotLive(reg) {
    if (!Number.isInteger(reg?.slot)) return false;
    try { return (await chain.canonicalRegistry()).leafAt(reg.slot) !== 0n; } catch { return true; }
  }
  /** 은퇴 뒤 응용 체인의 거울이 따라올 때까지 기다린다(스펙 D8 — 거울이 뒤처진 동안은 옛 증명이 응용 체인에서 통과한다): 거울 epoch ≥ 답의 epoch(모르면 보지 않는다)이고
   *  거울 뷰의 내 슬롯이 내린 리프가 아닐 때까지. 0.25초부터 두 배씩(최대 2초), 최대 MIRROR_WAIT_MS. 따라왔으면 true, 시간을 넘기면 false. 체인을 못 읽는 동안도 기다린다. */
  async function waitMirrorRetired({ slot, leaf, epoch }) {
    const deadline = now() + MIRROR_WAIT_MS;
    let wait = 250, slept = 0;
    for (;;) {
      try {
        const sy = await chain.syncAll();
        lastSync = syncSnapshot(sy);
        if ((epoch === null || sy.epoch >= epoch) && sy.registry.leafAt(slot) !== leaf) return true;
      } catch { /* 체인을 못 읽었다 — 시간 안에서 다시 */ }
      if (now() >= deadline || slept >= MIRROR_WAIT_MS) return false;
      const ms = Math.min(wait, MIRROR_WAIT_MS - slept); await sleep(ms); slept += ms; wait = Math.min(wait * 2, 2000);
    }
  }
  /** 속성 기록의 본문(내 속성 카드·속성 도구가 읽는 모양) — 속성이 하나도 없으면 null. */
  async function attrRecordBody({ schema, auid, normalized, attrs, s_u }) {
    return attrs.some((v) => String(v) !== '0') ? { schema: { id: schema.id, version: schema.version }, auid, profile: normalized, attrs, commit: await attrCommit({ s_u, attrs }) } : null;
  }
  /** 받은 사본(v — fetchVault 의 성공 결과)으로 이 브라우저의 등록을 맞춘다: uid(C_u 안의 값)·프로필·속성·슬롯·C_u·blind_u. 사본의 자격증명을 그대로 쓰므로 교체가 없다.
   *  leaf: 이미 등록된 브라우저가 등록부와 어긋났을 때 — 사본의 C_u 가 등록부의 내 슬롯 리프일 때만 맞춘다. 옛 C_u 의 세션은 남긴다(2026-12-14 셀프 피드백 3 F1 — 다음 거래가 체인에서 거절된다. 2026-12-18 부터 거절 뒤에도 지우지 않는다).
   *  sameAttrsOnly: 방금 만든 로컬 등록이 다른 속성(이 브라우저의 기록·더 새 임시 사본)으로 만들어졌다 — 사본의 속성이 그 값과 같을 때만 맞춘다(다르면 새 C_u 를 받는다).
   *  맞췄으면 속성 기록의 본문 { record }, 아니면 null. 던지지 않는다. */
  async function applyVault(v, { s_u, vaultKey, leaf = null, sameAttrsOnly = false }) {
    try {
      const { d, schema, normalized, attrs, auid, slot } = v;
      if (sameAttrsOnly && JSON.stringify(((await getReg())?.attrs ?? []).map(String)) !== JSON.stringify(attrs.map(String))) return null;
      const cu = await userCommit({ uid: BigInt(d.uid), s_u: BigInt(s_u), blind_u: BigInt(d.blind_u), attrs: attrs.map(BigInt) });
      if (leaf !== null && (await registryLeaf(BigInt(auid), cu.Cf)).toString() !== String(leaf)) return null;
      const issuedAt = new Date(v.at ?? now()).toISOString();
      const reg = await updateReg((x) => {
        x.uid = d.uid; x.profile = normalized; x.attrs = attrs;
        if (slot !== null && (x.slot === null || x.slot === undefined)) x.slot = slot;
        x.userCred = { C_u_pt: { x: cu.Cx.toString(), y: cu.Cy.toString() }, Cf_u: cu.Cf.toString(), issuedAt };
      });
      if (!reg) return null;
      await pv.putBlind(vaultKey, d.blind_u);
      return { record: await attrRecordBody({ schema, auid, normalized, attrs, s_u }) };
    } catch { return null; }
  }
  /** 추적 기록(스펙 2026-11-26 ppid-account-trace §4.3): 이 서비스의 PPID 에 기록이 아직 없으면, auid 를 감사자 키로 잠근 값과 π_trace 를 만들어 **로그인 응답에 싣는다** —
   *  서비스가 로그인(π_RP)을 확인한 뒤 릴레이어로 올린다(따로 보내지 않는다 — 증명된 로그인에만 릴레이가 붙는다, 검토 I-1).
   *  등록부 주소와 감사자 키는 **이 지갑의 설정**(config.trace — zkWrapper 서버가 자기 노드에서 읽은 값)만 믿는다. 서비스나 브라우저의 RPC 가 준 키로 잠그면 그쪽이 auid 를 읽는다(검토 I-2).
   *  체인에는 "이 PPID 의 기록이 있나" 를 **처음에만** 묻는다 — 있다고 확인하면 kv tracePpids 에 적고 다음부터는 묻지 않는다(이 확인이 노드에 가는 것은 서비스마다 많아야 두 번, 검토 M-7·M-8).
   *  다만 로그인마다 가는 읽기가 따로 있다(2026-12-25 셀프 피드백 — 그전 문장은 "노드가 이 IP 와 PPID 를 잇는 것은 많아야 두 번" 이라고 했다): 서비스 확인이 그 서비스의 팩토리를 읽고,
   *  issueSession 이 계정 주소를 팩토리에 묻고(computeAddress(PPID)), 증명 전에 sessionBound(pk_i) 를 읽는다 — 브라우저가 읽는 노드는 로그인마다 이 IP·서비스(팩토리)·PPID·pk_i 를 본다.
   *  그 노드를 zkIdP 운영자가 돌리면 "zkIdP 는 어느 서비스인지 모른다" 가 성립하지 않는다(docs/MODE3_DEMO.md "수용한 한계" 의 논문 기준 점검).
   *  → { trace: null }(꺼짐·이미 있음) | { trace: { ppid, c1x, c1y, c2, a, b, c } } | { err: { status, body } }. */
  // 2026-12-04(등록부 = 계정 주소 기준): 기록은 그 서비스의 계정 주소(팩토리가 PPID 로 계산한 값)에 붙고, 증명도 그 주소에 묶는다(π_trace 의 공개 입력 [8]) —
  // 체인에 공개된 내 증명을 남이 다른 주소 아래에 다시 내지 못한다. kv tracePpids 의 항목에 그 주소(account)를 함께 적는다 — 개봉 알림은 그 주소로 온 요청을 거른다.
  async function buildTrace({ arid, origin, serviceName = null, s_u, factoryAddress = null }) {
    const addr = config.trace?.registry;
    if (!addr) return { trace: null };
    const t0 = tick();
    try {
      const chainid = await chain.chainId();
      const PPID = await ppid({ s_u: BigInt(s_u), arid: BigInt(arid), chainid });
      const noted = (await kv.get('tracePpids')) ?? {};
      if (noted[PPID.toString()]?.account && !noted[PPID.toString()].pending) return { trace: null };
      const account = factoryAddress ? await chain.accountAddressOf(factoryAddress, PPID.toString()) : null;
      if (!account) return { err: R(503, { reason: 'trace_unavailable', detail: 'account' }) };
      const note = { arid: String(arid), origin: origin ?? null, serviceName, account, at: new Date(now()).toISOString() };
      // 체인을 읽은 뒤에는 읽어 둔 사본(noted)을 통째로 되쓰지 않고 이 PPID 칸만 지금 값에 더한다(2026-12-19 L1 — 그 사이 다른 탭이 적은 칸을 지우지 않게)
      const putNote = (v) => kvUpdate('tracePpids', (cur) => ({ ...(cur && typeof cur === 'object' ? cur : {}), [PPID.toString()]: v }));
      if (await traceRegistryAt(addr, provider).has(account)) {
        await putNote(note);
        return { trace: null };
      }
      // 2026-12-18: 기록을 싣는 첫 로그인에서도 계정 주소를 적어 둔다(pending — 체인의 기록은 아직 확인 전이라 다음 로그인이 다시 묻는다). 그전에는 두 번째 로그인에야 적어서,
      // 한 번만 로그인한 세션이 지워지면(체인이 거래를 거절한 뒤 등) 그 주소로 온 개봉 요청의 알림이 오지 않았다. 개봉 알림(traceAlerts)은 pending 이어도 지켜본다.
      await putNote({ ...note, pending: true });
      const pin = config.trace.pk;
      if (!pin || !/^[0-9]+$/.test(String(pin.x)) || !/^[0-9]+$/.test(String(pin.y))) return { err: R(503, { reason: 'trace_unavailable', detail: 'pk_aud' }) };
      if (typeof fullProve?.trace !== 'function') return { err: R(503, { reason: 'zk_assets_unavailable', detail: 'pi_trace' }) };
      const w = await traceWitness({ s_u: BigInt(s_u), arid: BigInt(arid), chainid, pk_aud: { x: BigInt(pin.x), y: BigInt(pin.y) }, account });
      const { proof, publicSignals } = await fullProve.trace(w.input);
      if (!samePublicSignals(publicSignals, w.publicSignals)) return { err: R(500, { reason: 'trace_unavailable', detail: 'public signals' }) };
      const { a, b, c } = await proofToCalldata(proof, publicSignals);
      flowStep('trace', tick() - t0);
      return { trace: { ppid: PPID.toString(), account, c1x: w.c1.x.toString(), c1y: w.c1.y.toString(), c2: w.c2.toString(), a, b, c } };
    } catch (e) { return { err: R(503, { reason: e?.reason ?? 'chain_unavailable', detail: e?.message ?? null }) }; }
  }
  /** 래퍼 서버를 한 번 부른다 — 닿지 못하면 502 cia_unavailable, 200 이 아니면 서버의 사유 그대로. 성공 { r }, 실패 { err }. 계정 폐기·백업·로그인 계정이 같은 모양으로 쓴다.
   *  limitMs(2026-12-19 남긴 것 L14): 답을 기다리는 상한(연결은 받고 답하지 않는 zkIdP 에 /user·승인 창이 끝없이 기다리지 않게). moving: 처리됐을 수 있는 요청 —
   *  상한을 넘기면 "실패" 가 아니라 504 cia_unconfirmed(판정 P1). 아니면(답을 못 받았으니 일이 되지 않았다) 502 cia_unavailable. */
  async function wrapperPost(path, body, { limitMs = WRAPPER_POST_MS, moving = false } = {}) {
    let r;
    try { r = await idp.post(path, body, { limitMs }); }
    catch (e) { return { err: R(moving && e?.reason === 'cia_timeout' ? 504 : 502, { reason: moving && e?.reason === 'cia_timeout' ? 'cia_unconfirmed' : 'cia_unavailable', detail: e.message }) }; }
    return r.status === 200 ? { r } : { err: R(r.status, r.body ?? {}) };
  }
  /** zkLogin 방식(스펙 2026-12-13 zkl-style-login §6, 래퍼만)의 앞부분 — 승인 창이 Google 로 가기 전(zklPrecheck)과 돌아온 뒤(zklLogin)에 같은 검사를 한다.
   *  형식(arid·r_s — Google 토큰은 1회용이라 될 수 없는 요청으로 Google 을 다녀오지 않는다) → 요청 오리진 = 인증서 오리진 → 서비스 인증서(checkService — zkIdP 는 arid 를
   *  페이지의 오리진과 맞춰 보지 못한다: 남의 서비스 토큰을 받아 가지 못하게 토큰 요청 앞에서) → 이 브라우저의 zkIdP 계정(없으면 409 zkl_no_account — D5) → 이 브라우저가 아는
   *  폐기(403 account_disabled) → 패스키 연결(409 passkey_setup_required). 인증서가 계정보다 먼저다(검토 I-1): 계정이 있는지는 인증서를 가진 서비스 오리진에만 알린다
   *  (mode3-config 가 설정의 서비스 오리진에만 알리는 것과 같다). pk_CIA 가 고정이면 인증서 확인은 로컬이라 계정이 없을 때 어디에도 묻지 않는다.
   *  팩토리는 보지 않는다 — 이 방식에는 PPID 스마트 계정이 없다(D2). 통과면 { reg }, 아니면 { err }. */
  async function zklFront(body, verifiedOrigin) {
    if (!WRAP) return { err: R(409, { reason: 'not_wrapper_mode' }) };
    const { arid, origin, cert_s, pk_trace, r_s } = body ?? {};
    const canon = (v) => typeof v === 'string' && /^(0|[1-9][0-9]{0,79})$/.test(v);
    if (!canon(arid) || BigInt(arid) >= SCALAR_MAX || typeof r_s !== 'string' || !/^[0-9]{1,80}$/.test(r_s)) return { err: R(400, { reason: 'zkl_bad_request', detail: 'arid(10진)·r_s(10진 1~80자) 필요' }) };
    if (typeof origin !== 'string' || !origin || !cert_s || typeof cert_s !== 'object' || !pk_trace || !isDec(pk_trace.x) || !isDec(pk_trace.y)) return { err: R(400, { reason: 'zkl_bad_request', detail: 'origin, cert_s, pk_trace{x,y} 필요' }) };
    if (verifiedOrigin !== origin) return { err: R(403, { reason: 'bad_rp_cert' }) };
    const bad = await checkService({ arid, origin, cert_s, pk_trace, factoryAddress: null });
    if (bad) return { err: bad };
    const reg = await getReg();
    if (!reg || reg.wrapper !== true || reg.pendingIdp) return { err: R(409, { reason: 'zkl_no_account' }) };
    if (reg.accountRevokedAt) return { err: R(403, { reason: 'account_disabled_local' }) };   // 이 브라우저의 폐기 표시로 멈춘다(2026-12-22 D4 — 문장이 "이 브라우저가 아는 바로는" 이다)
    if (!(await kv.get('passkey'))?.credentialId) return { err: R(409, { reason: 'passkey_setup_required' }) };
    return { reg };
  }
  /** 래퍼 요청의 공통 앞부분(로그인·복구·계정 폐기·백업·로그인 계정이 모두 이것을 쓴다): Google 토큰의 모양, 그 토큰이 **지금의 1회용 요청 키**에 묶였는가(아니면 서버가 어차피
   *  거절한다 — 패스키를 묻기 전에 걸러 처음부터 다시 하게 한다)와 그 키의 수명, 서버의 공개 설정. 성공 { claims, wk, pub, uid(토큰의 계정) }, 실패 { err }.
   *  dropStale(로그인 경로): 수명이 지난 키를 지운다 — 창을 버려 두면 키가 다음 로그인까지 남지 않게(최종 검토 M-8). 다른 경로는 호출자가 끝에서 지운다. */
  async function wrapperPre(idToken, { dropStale = false } = {}) {
    if (typeof idToken !== 'string' || !idToken) return { err: R(400, { reason: 'wrapper_bad_request', detail: 'idToken(문자열) 필요' }) };
    let claims;
    try { claims = jwtPayload(idToken); } catch { return { err: R(400, { reason: 'oidc_invalid', detail: 'id_token 형식이 아니다' }) }; }
    if (typeof claims?.sub !== 'string' || !claims.sub) return { err: R(400, { reason: 'oidc_invalid', detail: 'sub 가 없다' }) };
    // 요청 키는 요청마다 따로 둔다(2026-12-19 점검 B#3 — 판정 P7): 토큰의 nonce 로 그 칸을 찾는다. 다른 창의 흐름이 만든 키를 덮거나 지우지 않는다
    const slot = typeof claims.nonce === 'string' && claims.nonce.startsWith(WRAPPER_PREFIX) ? wkSlot(claims.nonce.slice(WRAPPER_PREFIX.length)) : null;
    const wk = slot ? (await kv.get(slot)) ?? null : null;
    if (!wk?.privateKey || !wk.pkE || claims.nonce !== await wrapperNonce(wk.pkE)) return { err: R(409, { reason: 'wrapper_key_missing' }) };
    if (!(Number.isFinite(wk.at) && now() - wk.at <= WRAPPER_KEY_MAX_MS)) { if (dropStale) { await kv.del(slot); dropRecover(); } return { err: R(409, { reason: 'wrapper_key_missing' }) }; }
    let keys;
    try { keys = await idp.publicKeys(); } catch (e) { return { err: R(502, { reason: 'cia_unavailable', detail: e.message }), slot }; }
    const pub = keys.status === 200 ? keys.body : null;
    if (pub?.wrapper !== true || typeof pub.wrapperAud !== 'string' || typeof pub.oidc?.provider !== 'string') return { err: R(503, { reason: 'wrapper_disabled' }), slot };
    return { claims, wk, pub, uid: uidOf(pub.oidc.provider, claims.sub), slot };
  }
  /** 요청 키의 저장 칸(요청마다 하나 — 2026-12-19 B#3). key: nonce 의 "wrap:" 뒤 글자. 미리 한 서명(wrapperPresign)도 그 키의 칸에 둔다. */
  const WK_PREFIX = 'wrapperKey:', PRE_PREFIX = 'wrapperPre:';
  function wkSlot(key) { return `${WK_PREFIX}${key}`; }
  const keyOfPkE = async (pkE) => (await wrapperNonce(pkE)).slice(WRAPPER_PREFIX.length);
  /** 새 요청 키를 제 칸에 둔다 — 수명이 지난 칸(요청 키·미리 한 서명)과 옛 판의 한 칸(wrapperKey·wrapperPre)은 이때 치운다. 돌려주는 값은 그 칸의 이름. */
  async function putWrapperKey(k) {
    for (const name of await kv.keys()) {
      const n = String(name);
      if (n === 'wrapperKey' || n === 'wrapperPre') { await kv.del(name); continue; }
      if (!n.startsWith(WK_PREFIX) && !n.startsWith(PRE_PREFIX)) continue;
      const v = await kv.get(name);
      if (!(Number.isFinite(v?.at) && now() - v.at <= WRAPPER_KEY_MAX_MS)) await kv.del(name);
    }
    const slot = wkSlot(await keyOfPkE(k.pkE));
    await kv.set(slot, { privateKey: k.privateKey, pkE: k.pkE, at: now() });
    return slot;
  }
  /** 자기 요청 키만 지운다(칸을 모르면 아무것도 지우지 않는다 — 10분 뒤 다음 시작이 치운다). */
  async function dropWrapperKey(slot) { if (slot) await kv.del(slot); dropRecover(); }
  /** 연결 요청의 앞부분(wrapperLinkBegin·Finish·Remove): 이 브라우저의 등록 + 공통 앞부분. 성공 { reg, wk, pub, uid(토큰의 계정), slot }, 실패 { err, slot }. */
  /** wrapperPresign 이 둔 서명을 꺼낸다(한 번 쓰고 지운다) — 그 요청 키의 칸에서, 종류가 같고 그 키의 수명 안일 때만. 아니면 null. */
  async function takePre(kind, key) {
    const pre = (await kv.get(`${PRE_PREFIX}${key}`)) ?? null;
    if (pre) await kv.del(`${PRE_PREFIX}${key}`);
    return pre && pre.kind === kind && pre.key === key && Number.isFinite(pre.at) && now() - pre.at <= WRAPPER_KEY_MAX_MS && typeof pre.auid === 'string' && typeof pre.link_sig === 'string' ? pre : null;
  }
  async function linkPre(idToken) {
    if (!WRAP) return { err: R(409, { reason: 'not_wrapper_mode' }) };
    if (typeof idToken !== 'string' || !idToken) return { err: R(400, { reason: 'wrapper_bad_request', detail: 'idToken(문자열) 필요' }) };
    const reg = await getReg();
    if (!reg || reg.wrapper !== true || reg.pendingIdp) return { err: R(409, { reason: 'not_registered' }) };
    const p = await wrapperPre(idToken);
    return p.err ? { err: p.err, slot: p.slot ?? null } : { reg, wk: p.wk, pub: p.pub, uid: p.uid, claims: p.claims, slot: p.slot };
  }
  /** salt 봉투 추가·삭제의 공통 왕복(계획 2026-11-24 salt-envelope Task 4) — 계정 폐기와 같은 결속: wrapperBegin 의 1회용 요청 키에 묶인 Google 토큰 + envelopeDigest 서명.
   *  build({ uid }) 가 요청({ op, envelope } 또는 { op, id })을 만든다(패스키·코드가 필요하면 그 안에서). 토큰의 계정이 이 브라우저의 등록 계정과 다르면 보내지 않는다.
   *  패스키 창 취소·코드 오타처럼 보내기 전에 멈추면 요청 키를 남긴다(같은 화면에서 다시). 보낸 뒤에는 결과와 관계없이 지운다(토큰은 1회용이다).
   *  200 이면 kv envelopes(목록 메타 — 암호문 없음)를 응답으로 바꾼다. */
  async function envelopeCall(idToken, build) {
    let keepKey = false, slot = null;
    try {
      const p = await linkPre(idToken); slot = p.slot ?? null; if (p.err) return p.err;
      const { reg, claims, wk, pub } = p;
      if (p.uid !== String(reg.uid)) return R(409, { reason: mineUid(reg, p.uid) ? 'envelope_primary_only' : 'wrapper_account_mismatch_local' });   // 백업은 첫 계정으로만 다룬다(연결한 계정으로는 안 된다 — 봉투의 암호문이 첫 계정의 uid 에 묶여 있다)
      // build 는 { req(서버로 가는 본문), link(방금 패스키로 얻은 연결 열쇠 — 이 요청에 서명한다) } 를 돌려준다
      let req, link;
      try { ({ req, link } = await build({ uid: String(reg.uid) })); }
      catch (e) {
        if (typeof e?.reason === 'string' && e.reason.startsWith('recovery_code_')) { keepKey = true; return R(400, { reason: e.reason }); }
        if (typeof e?.reason === 'string' && e.reason.startsWith('passkey_')) { keepKey = true; return R(409, { reason: e.reason }); }
        throw e;
      }
      const sig = await signDigest(wk.privateKey, envelopeDigest(req, pub.wrapperAud));
      // 붙이는 일은 Google + 패스키(규칙 R1) — 패스키의 몫: 연결 열쇠가 이 요청(무엇을·어느 계정에·이 1회용 요청 키로)에 서명한다. auid 만으로는 패스키를 지금 갖고 있다는 증거가 못 된다
      const link_sig = await signLinkProof(link, { op: 'envelope', what: req.op, auid: req.auid, key: claims.nonce.slice(WRAPPER_PREFIX.length) }, pub.wrapperAud);
      const q = await wrapperPost('/cia/wrapper/envelope', { id_token: idToken, pk_e: wk.pkE, sig, link_sig, ...req }, { moving: true }); if (q.err) return q.err;
      const r = q.r;
      const list = (Array.isArray(r.body?.envelopes) ? r.body.envelopes : []).map(({ id, kind, credentialId, createdAt }) => ({ id, kind, credentialId: credentialId ?? null, createdAt: createdAt ?? null }));
      await kv.set('envelopes', list);
      return R(200, { envelopes: list });
    } finally { if (!keepKey) await dropWrapperKey(slot); }
  }
  /** 발급 요청에 실을 등록 재료(Google 첫 로그인) — auid 뿐이다. IdP 는 이 발급 증명을 그 auid 로 검증한 뒤 등록한다(스펙 2026-11-12 no-pk-u §3.2). */
  function regMaterials(src) { return { auid: String(src.registration().auid) }; }
  /** RP 가 모르는 세션 정리(2026-10-16): 세션의 RP 오리진마다 POST /api/mode3/sessions/check 로 살아 있는지 묻고, 명시적으로 false 인 것만 지운다
   *  (로그아웃·재로그인 대체·RP 재시작). 응답이 없거나 형식이 다르면 아무것도 지우지 않는다. status() 가 부른다 — 화면의 주기 새로고침이 곧 정리다. */
  async function pruneUnknownSessions() {
    const all = await getSessions();
    const byOrigin = new Map();
    // 경쟁 조건(2026-10-16): 지갑은 증명을 만들기 전에 세션을 저장하고, RP 는 RP 페이지가 결과를 제출한 뒤에야 세션을 안다. 그래서 RP 는 **모르는** 세션에
    // null 을 답하고(묘비가 있는 '지운' 세션만 false), 지갑은 false 만 지운다 — 유예 시간은 두지 않는다(로그아웃 직후 바로 사라져야 한다).
    for (const [k, s] of Object.entries(all)) { if (typeof s.origin !== 'string' || !/^https?:\/\//.test(s.origin)) continue; if (!byOrigin.has(s.origin)) byOrigin.set(s.origin, []); byOrigin.get(s.origin).push(k); }
    await Promise.allSettled([...byOrigin.entries()].map(async ([origin, keys]) => {
      const ctl = typeof AbortController === 'function' ? new AbortController() : null;
      const timer = ctl ? setTimeout(() => ctl.abort(), 1500) : null;
      try {
        const r = await fetch(`${origin}/api/mode3/sessions/check`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ r_s: keys }), signal: ctl?.signal });
        if (!r.ok) return;
        const { alive } = await r.json();
        if (!alive || typeof alive !== 'object') return;
        for (const k of keys) if (alive[k] === false) await deleteSession(k);
      } catch { /* RP 를 못 읽으면 그대로 둔다 */ } finally { if (timer) clearTimeout(timer); }
    }));
  }
  // 만료 정리(head > max_height 인 세션을 걷어내던 pruneSessions)는 2026-12-10(스펙 §15.2)에 없앴다 — 유효 블록이 지난 세션도 지갑이 스스로 지우지 않는다.
  // 그 세션의 거래가 체인에서 Expired 로 거절된 것을 recordTx 가 본 뒤에 지웠다(끝낸 세션의 SessionBounded 와 같다) — 2026-12-18(사용자 지시) 부터는 그때도 지우지 않는다.
  /** 사용자 자격증명을 바꿔 앉힌다(null 이면 버린다). 래퍼가 아닌 방식: 옛 자격증명의 세션은 다음 게시에 죽으므로 지금 지우고 증명 캐시도 비운다.
   *  래퍼(2026-12-14 셀프 피드백 3 F1): 세션·세션 키·증명 캐시를 남긴다 — 옛 자격증명으로 만든 세션은 다음 거래가 옛 증명 길(staleSessionProof)로 가 체인에서 StaleRegistryRoot 로
   *  거절된다(2026-12-18 부터 recordTx 도 지우지 않는다 — 다시 보내면 같은 거절). 여기서 지우면 다른 서비스의 열린 화면이 체인 거절 없이 "세션이 없다" 가 됐다(사용자에게는 만료처럼 보였다). */
  async function replaceUserCred(src, userCred) { await src.setUserCred(userCred); if (!WRAP) await dropSessions(); }
  /** 래퍼의 "서비스 하나에 세션 하나"(2026-12-03 사용자 결정): 같은 서비스(arid)의 다른 세션과 그 세션 키를 지운다 — 서비스는 브라우저 하나에 세션 하나만 쓰므로 옛 것은 이미 쓸 수 없고,
   *  남겨 두면 /user 에 같은 이름의 상자가 로그인할 때마다 하나씩 늘었다. 2026-12-14(셀프 피드백 3 F1): 발급 때가 아니라 **로그인이 끝까지 된 뒤에** 부른다 — 발급 뒤 실패한 로그인
   *  (증명·게시 대기·추적 기록 실패, 창을 닫음)이 그 서비스의 옛 세션을 지우지 않게. */
  async function replaceServiceSessions(arid, keepRs) {
    const replaced = [];
    await updateSessions((all) => { for (const [k, e] of Object.entries(all)) if (k !== keepRs && String(e.arid) === String(arid)) { delete all[k]; replaced.push(k); } });
    if (replaced.length) await delSessionKeys(replaced);
  }
  /** lastSync(status 의 lastRegRoot)에 남길 거울 뷰. 트리는 남기지 않는다(쓰는 곳이 없다). skipSync 는 세션의 π 캐시(proofCaches)를 쓴다. */
  const syncSnapshot = (synced) => ({ regRoot: synced.regRoot.toString(), epoch: synced.epoch.toString(), head: synced.head.toString(), chainId: synced.chainId.toString(), lastPublishedBlock: synced.mirror.lastPublishedBlock.toString(), canonicalEpoch: synced.canonical.epoch.toString() });
  /** registryCheck 에 넘길 캐노니컬 최신 뷰(V10 — 내 슬롯 확인은 캐노니컬 최신으로). */
  const canonicalView = (synced) => ({ registry: synced.canonical.registry, regRoot: synced.canonical.regRoot, regEpoch: synced.canonical.epoch });
  // d.sel ?? d.setSel: 지갑이 계산한 disclosure 는 {sel,root}, parseExecuteReceipt 가 읽은 온체인 값은 {setSel,setRoot} — 둘 다 받는다.
  const discStrings = (d) => (d ? { mask: d.mask.toString(), lo: d.lo.map(String), hi: d.hi.map(String), set: (d.sel ?? d.setSel ?? 0n) !== 0n ? { sel: (d.sel ?? d.setSel).toString(), root: (d.root ?? d.setRoot).toString() } : null } : null);
  /** 세션 π 캐시 키 — (체인, 거울의 regRoot, 술어). 2026-12-07(스펙 no-rcl §8): 폐기 root 도 counter 도 없다 —
   *  같은 세션의 로그인·재검증·거래가 등록부 root 가 바뀔 때까지 같은 π 를 쓴다(nonce 는 세션 키 서명이 묶는다). */
  const proofCacheKey = (chainId, regRoot, discKey) => `${chainId}:${regRoot}|${discKey}`;
  /** 키의 술어 부분(discKey)과 나머지(체인·regRoot). */
  const keyDisc = (key) => String(key).slice(String(key).lastIndexOf('|') + 1);
  const keyRoot = (key) => String(key).slice(0, String(key).lastIndexOf('|'));
  /** 거래 증명 π_tx 의 캐시(2026-12-25): sessions[r_s].txProof = { key, proof, publicSignals, regRoot } 한 칸 — 술어가 없어 칸이 하나다. 키의 술어 자리는 TX_CACHE.
   *  로그인용 π(아래 proofCaches)와 섞지 않는다 — 로그인 증명은 체인에 내지 않고(공개 입력의 auid_s·arid_s 는 zkIdP 가 발급 때 적는 값이다), 거래 증명은 서비스에 내지 않는다. */
  const TX_CACHE = 'tx';
  /** 세션의 로그인용 π 캐시 칸 — 술어(discKey)별 sessions[r_s].proofCaches[discKey] = { key, proof, publicSignals, regRoot, n }(n = 만든 차례, 클수록 최근).
   *  2026-12-08(남긴 지적 B3): 전에는 세션마다 한 칸(proofCache)이라 조건 서비스에서 재검증(술어 없음)이 술어 π 를 덮어 다음 조건 거래가 다시 증명했다.
   *  옛 한 칸만 있는 레코드는 그 칸의 키의 술어 칸으로 읽는다(다음 저장이 새 모양으로 옮긴다). */
  const PROOF_CACHE_SLOTS = 4;
  const proofCachesOf = (s) => {
    if (s?.proofCaches && typeof s.proofCaches === 'object') return s.proofCaches;
    if (s?.proofCache?.key) return { [keyDisc(s.proofCache.key)]: { ...s.proofCache, n: 0 } };
    return {};
  };
  /** 방금 만든 π 를 그 술어 칸에 넣는다. 등록부 root(또는 체인)가 다른 칸은 모두 버리고, 칸이 PROOF_CACHE_SLOTS 를 넘으면 가장 오래 전에 만든 것부터 버린다. */
  function putProofCache(rec, discKey, entry) {
    const old = Object.entries(proofCachesOf(rec));
    const n = old.reduce((m, [, e]) => Math.max(m, Number(e.n) || 0), 0) + 1;
    const kept = old.filter(([d, e]) => d !== discKey && keyRoot(e.key) === keyRoot(entry.key)).sort((a, b) => (Number(a[1].n) || 0) - (Number(b[1].n) || 0));
    while (kept.length >= PROOF_CACHE_SLOTS) kept.shift();
    rec.proofCaches = Object.fromEntries([...kept, [discKey, { ...entry, n }]]);
    delete rec.proofCache;
  }
  /** 가장 최근에 만든 칸(시연의 "마지막 증명 그대로 다시 내기"용) — 없으면 null. */
  const latestProofCache = (s) => Object.values(proofCachesOf(s)).reduce((a, e) => (!a || (Number(e.n) || 0) > (Number(a.n) || 0) ? e : a), null);

  /** 보관 스키마(에이전트 schemaFor 의 등가). hashHint(IdP 응답의 schemaHash)가 보관 해시와 다를 때만 즉시 다시 받는다.
   *  검증 실패 상태면 Error{ reason:'schema_invalid' } — 술어가 있는 요청·등록·속성 저장만 부른다. */
  async function schemaFor(hashHint = null) {
    let s = await idp.schema();
    if (hashHint && hashHint !== s?.hash) s = await idp.schema(true);
    if (idp.schemaInvalid()) throw tag('schema_invalid', { message: `IdP 의 속성 스키마가 검증에 실패했다: ${idp.schemaInvalid()}` });
    if (hashHint && s.hash !== hashHint) log(`[user-core] IdP 응답의 schemaHash(${hashHint})가 보관 스키마(${s.hash})와 다르다`);
    return s;
  }
  /** 등록 응답의 schemaHash 로 보관 스키마를 맞춰 본다. 검증 실패는 이미 기록됐고 등록 자체는 막지 않는다(에이전트 noteSchemaHint). */
  const noteSchemaHint = (hashHint) => schemaFor(hashHint).catch((e) => { if (e.reason !== 'schema_invalid') throw e; });

  // ---- 에이전트 함수의 등가(본문은 mode3_wallet_agent.js 의 같은 이름 함수에서 옮긴다) ----

  /** 에이전트 registryCheck 의 등가. 등록부 확인(설계 §8.2): 내 슬롯의 리프 == Poseidon(auid, Cf_u). 자격증명이 없으면 null.
   *  view 는 { registry, regRoot, regEpoch } — 호출자는 캐노니컬 최신(canonicalView(synced))을 넘긴다. */
  async function registryCheck(view, reg, uc) {
    if (!reg || !Number.isInteger(reg.slot)) return null;
    const leaf = view.registry.leafAt(reg.slot);
    const expected = uc ? await registryLeaf(BigInt(reg.auid), BigInt(uc.Cf_u)) : 0n;
    const r = { slot: reg.slot, leaf: leaf.toString(), expected: expected.toString(), match: uc ? leaf === expected : null, regRoot: view.regRoot.toString(), epoch: view.regEpoch.toString(), checkedAt: new Date(now()).toISOString() };
    lastRegistry = r;
    return r;
  }
  /** 에이전트 mirrorLeafMatches 의 등가. V10(§5): 거울 뷰 등록부의 내 슬롯이 내 자격증명인가. 캐노니컬에는 게시됐어도 거울이 아직
   *  못 따라왔으면 false — 그 상태로는 거울 뷰 트리에서 등록부 증인이 안 만들어진다. 자격증명·슬롯이 없으면 판정 대상이 아니다(true). */
  async function mirrorLeafMatches(synced, reg, uc) {
    if (!uc || !reg || !Number.isInteger(reg.slot)) return true;
    return synced.registry.leafAt(reg.slot) === await registryLeaf(BigInt(reg.auid), BigInt(uc.Cf_u));
  }
  /** 에이전트 chooseUserCred 의 등가(snap 분기 없음). 들고 있는 C_u 가 등록부에서 내 슬롯에 살아 있으면 재사용(blind_u 그대로),
   *  없거나 은퇴(슬롯 0)면 새 blind_u. 남의 리프면 registry_mismatch — IdP 의 부정(또는 내가 모르는 재발급).
   *  돌려주는 값: { blind_u, fresh } 또는 { status:403, reason, registry? }. */
  async function chooseUserCred(synced, src) {
    const reg = src.registration();
    const uc = src.userCred();
    if (!uc) return { blind_u: randomScalar(), fresh: true };
    const chk = await registryCheck(canonicalView(synced), reg, uc);   // V10: 캐노니컬 최신 — 은퇴·바꿔치기를 거울보다 먼저 안다
    if (!chk) return { status: 403, reason: 'registry_slot_unknown' };
    if (chk.match) return { blind_u: BigInt(uc.blind_u), fresh: false };
    if (chk.leaf !== '0') return { status: 403, reason: 'registry_mismatch', registry: chk };
    return { blind_u: randomScalar(), fresh: true };   // 슬롯 0: 은퇴됐다 — 새로 받는다
  }
  /** 에이전트 checkService 의 등가 — login·precheck 가 같이 쓴다. 통과면 null, 아니면 { status, body }.
   *  cert_s 가 pk_CIA 서명이어야 하고(오리진은 호출자가 대조한다), 팩토리는 인증서의 arid·pk_trace, 고정된 pk_CIA·거울 주소와 온체인 값이
   *  같아야 한다(2026-09-18 점검 3). 팩토리·검증자 코드의 참조 빌드 대조(verifyReferenceCode)는 하지 않는다 — 스펙 2026-10-15 §6:
   *  브라우저에는 참조 아티팩트가 없고, web 모드에서는 팩토리 코드 대조를 RP 의 책임으로 두고 한계에 적는다. */
  async function checkService({ arid, origin, cert_s, pk_trace, factoryAddress }) {
    // IdP 가 죽어 pk_CIA 를 못 받은 것이지 체인 문제가 아니다 — reason 목록엔 없지만 원인을 구분해 둔다.
    let pk;
    try { pk = await idp.pkCia(); } catch (e) { return R(503, { reason: 'cia_unavailable', detail: e.message }); }
    if (!(await verifyRpCert(pk, { arid: BigInt(arid), origin, pk_trace, cert: cert_s }))) return R(403, { reason: 'bad_rp_cert' });
    if (factoryAddress !== null) {
      try {
        const f = chain.factory(factoryAddress);
        const [fa, fl, fx, fy, tx, ty, fra, flt, ftr] = await bounded(Promise.all([f.arid(), f.log(), f.pkCIAX(), f.pkCIAY(), f.pkTraceX(), f.pkTraceY(), f.maxRootAge(), f.maxLifetime(), f.traceRegistry().catch((e) => (e?.code === 'CALL_EXCEPTION' || e?.code === 'BAD_DATA' ? null : Promise.reject(e)))]), CHAIN_READ_MS);   // 상한(L9) — 넘기면 아래 catch 가 chain_unavailable
        // V10(2026-10-02 §5): 계정 컨트랙트는 대상 체인의 거울을 읽는다 — 팩토리의 log() 는 캐노니컬이 아니라 거울이어야 한다.
        if (fa !== BigInt(arid) || fl.toLowerCase() !== config.mirrorAddress.toLowerCase() || fx !== pk.x || fy !== pk.y || tx !== BigInt(pk_trace.x) || ty !== BigInt(pk_trace.y)) {
          return R(409, { reason: 'bad_factory' });
        }
        // 상한 두 개도 본다(2026-09-25 리뷰 I-3): 너무 크면 AA 가 게시를 멈춰도 온체인 실행이 계속되고(폐기 신선도 상실), 0 이면 그 계정의
        // 모든 execute 가 revert 해 이미 넣은 자산이 영구 동결된다(주소가 이 인자들로 결정돼 다른 값으로 재배포할 수 없다).
        if (BigInt(fra) < FACTORY_MAX_ROOT_AGE_BAND.min || BigInt(fra) > FACTORY_MAX_ROOT_AGE_BAND.max) return R(409, { reason: 'bad_factory', detail: 'maxRootAge out of band' });
        if (BigInt(flt) < FACTORY_MAX_LIFETIME_BAND.min || BigInt(flt) > FACTORY_MAX_LIFETIME_BAND.max) return R(409, { reason: 'bad_factory', detail: 'maxLifetime out of band' });
        // 추적 기록 등록부(2026-12-25, 논문 정의 4): 팩토리가 이 지갑의 설정이 아는 등록부에 묶여 있어야 한다 — 그래야 그 팩토리의 계정이 기록과 함께만 생긴다.
        // 열린 팩토리(0)나 다른 등록부에 묶인 팩토리의 서비스에는 로그인하지 않는다. 등록부를 끈 설정(config.trace 없음)에서는 열린 팩토리만 받는다.
        // (traceRegistry() 가 없는 옛 팩토리는 위에서 null — 같은 사유로 끝난다. 설정의 주소가 빈 글자여도 "등록부 없음" 으로 읽는다.)
        if (String(ftr).toLowerCase() !== String(config.trace?.registry || NO_TRACE_REGISTRY).toLowerCase()) return R(409, { reason: 'bad_factory', detail: 'traceRegistry' });
      } catch (e) {
        // 체인에 닿지 못한 것과 값이 틀린 것을 나눈다(2026-12-02) — 체인이 내려가 있을 때 "팩토리를 믿을 수 없습니다" 라고 했다
        const net = ['NETWORK_ERROR', 'SERVER_ERROR', 'TIMEOUT', 'UNKNOWN_ERROR'].includes(e?.code) || e?.message === 'timeout' || /fetch|network|ECONNREFUSED|missing response|could not detect network/i.test(String(e?.shortMessage ?? e?.message ?? ''));
        return net ? R(503, { reason: 'chain_unavailable', detail: e.shortMessage ?? e.message }) : R(409, { reason: 'bad_factory', detail: e.shortMessage ?? e.message });
      }
    }
    return null;
  }
  /** 에이전트 issueSession 의 등가. 세션 발급(V11 §5.2): C_u(blind_u)·C_s·π_IdP 를 한 요청으로. 200 이면 세션을 저장하고, 새 C_u 였으면
   *  사용자 자격증명도 바꿔 앉힌다(래퍼가 아닌 방식은 옛 세션을 함께 버린다 — replaceUserCred). π_IdP 는 주입된 fullProve.idp 로 만든다(브라우저는 워커 프록시, 계획 R7).
   *  세션 개인키는 금고(secrets.sessionKeys[r_s])에만, 공개 레코드에는 origin·account(PPID 계정 주소)·sessionAddress 를 함께 둔다. */
  async function issueSession({ arid, r_s, r_rp, pk_trace, allowAgent, factoryAddress, head, src, blind_u, n, origin, serviceName = null, policy = null, oidc = null, auth_code = null, wrapper = null, loginPredicate = null }) {
    const reg = src.registration();
    const tk = tick();
    const session = createSessionKey();
    flowStep('session_key', tick() - tk);
    const chainid = await chain.chainId();
    const ov = await takeOverride('issue');   // 시연(설계 §8.3): 이번 발급의 s_u·uid 를 한 번만 덮어쓴다 — 가짜 auid 로 증명돼 IdP 가 bad_idp_proof 를 낸다(래퍼: 가짜 salt 의 auid 라 auid_pinned)
    const material = {
      uid: BigInt(ov?.uid ?? reg.uid), s_u: BigInt(ov?.s_u ?? reg.s_u), blind_u, attrs: (reg.attrs ?? []).map(BigInt), arid: BigInt(arid), r_rp, r_s,
      session, chainid, allowAgent: BigInt(allowAgent), max_height: chooseMaxHeight(head, { ttlBlocks: TTL, grid: GRID }), onStep: flowStep,
      ...(wrapper ? { linkKey: src.keys.link.address } : {}),   // 연결 열쇠의 주소(2026-12-04: 패스키의 재료에서 — salt 가 아니다. 시연의 비밀 바꾸기(ov)도 이 열쇠는 바꾸지 않는다)
    };
    // 래퍼 방식(스펙 2026-11-20 zkwrapper §2.2): π_IdP 가 없다 — 본문은 가명·커밋먼트뿐이고, Google 토큰과 요청 키의 서명이 본인 확인이다.
    const req = wrapper ? await buildWrapperIssueBody(material)
      : await noted({ purpose: 'issue', arid: String(arid), origin: origin ?? null, serviceName, r_s: BigInt(r_s).toString() }, () => buildIssueRequest({ ...material, n, fullProve: provers.idp }));
    if (ov?.uid && !wrapper) req.body.uid = reg.uid;   // 요청 본문의 uid 는 진짜 — C_u·π_IdP 안의 uid 만 바뀐다(스펙 §8.3)
    if (wrapper) {
      // 복구 발급의 기기 봉투(salt 봉투 [I6]): 서명 앞에 싣는다 — issueDigest 가 봉투까지 덮는다. 없으면 본문·서명은 예전과 같다.
      if (wrapper.envelope) req.body.envelope = wrapper.envelope;
      // 보관 사본(스펙 2026-11-26 profile-vault): 이 발급이 쓰는 속성·blind_u·C_u 안의 uid 를 사본 열쇠(2026-12-03: 패스키의 둘째 PRF 출력에서 — salt 가 아니다)로 잠가 싣는다 — 서버는 열지 못하고, 같은 패스키의 다른 브라우저가
      // 받아 연다. 시연(비밀 바꾸기)의 발급에는 싣지 않는다(가짜 값을 사본으로 남기지 않는다).
      // noVault: 이 로그인이 서버의 사본을 읽지 못했다 — 무엇이 있는지 모르고 덮지 않는다(서버는 사본 없는 발급에서 사본·임시 사본을 건드리지 않는다)
      if (!ov && !wrapper.noVault) req.body.vault = await sealVault({ key: src.keys.copyKey, auid: req.body.auid, data: { v: 1, uid: String(reg.uid), profile: reg.profile ?? null, attrs: (reg.attrs ?? []).map(String), blind_u: blind_u.toString(), t: Math.trunc(now()) } });
      Object.assign(req.body, { id_token: wrapper.idToken, pk_e: wrapper.pkE, sig: await signIssue(wrapper.privateKey, req.body, wrapper.aud) });
      // 패스키의 몫(R1 "로그인 = Google + 패스키"): 연결 열쇠(패스키의 재료에서 유도 — salt 가 아니다)가 이 발급(auid·이 1회용 요청 키)에 서명한다 — 서버는 계정에 고정한 열쇠로 본다. 붙이는 일·속성 사본과 같은 방법이다
      req.body.link_sig = await signLinkProof(src.keys.link, { op: 'issue', auid: req.body.auid, key: (await wrapperNonce(wrapper.pkE)).slice(WRAPPER_PREFIX.length) }, wrapper.aud);
    }
    // OIDC 래퍼(RP 로그인 흐름, 2026-10-16): Google 토큰을 발급 요청에 싣는다. IdP 에 계정이 아직 없으면(첫 로그인) 등록 재료도 함께 — IdP 가 그 자리에서 등록·발급.
    if (oidc?.id_token) { req.body.id_token = oidc.id_token; if (oidc.registration) req.body.registration = oidc.registration; }
    // 인증 코드(CIA_ISSUE_AUTH=code, passkey-web W5): 인증 창이 낸 1회용 발급 코드를 그대로 싣는다(저장·기록하지 않는다).
    if (auth_code) req.body.auth_code = auth_code;
    const ti = tick();
    // 서버에 닿지 못한 것(연결 끊김)은 사유를 붙여 돌려준다 — 그전에는 던져져 "예상치 못한 오류" 로 보였다(2026-12-02)
    // 래퍼 방식(2026-12-15 간헐 실패 조사): 발급 요청에 상한을 둔다 — 그전에는 zkIdP 가 답하지 않으면(게시 잠금 안의 거래가 실리지 않음 등) 승인 창이 "로그인하는 중" 에 끝없이 머물렀다.
    // 넘기면 504 cia_timeout. 이 시도는 세션 레코드·세션 키·자격증명을 아직 쓰지 않았다(아래는 200 일 때만). zkIdP 가 그 뒤에 발급을 마쳐 자격증명을 바꿨어도,
    // 이 브라우저는 그 C_u 를 모르므로 다음 로그인이 새 C_u 로 그것을 바꾼다(다른 방식은 예전처럼 상한 없음)
    let r;
    try { r = await idp.post('/cia/issue', req.body, wrapper ? { limitMs: config.issueTimeoutMs ?? ISSUE_TIMEOUT_MS } : {}); }
    catch (e) { r = e?.reason === 'cia_timeout' ? { status: 504, body: { reason: 'cia_timeout', detail: e.message } } : { status: 502, body: { reason: 'cia_unavailable', detail: e?.message ?? null } }; }
    flowStep('issue', tick() - ti);
    if (r.status !== 200) return { r, demo: ov ? 'override:issue' : undefined };
    if (oidc?.registration || wrapper) await updateReg((x) => { x.pendingIdp = false; delete x.accountRevokedAt; const l = wrapper ? cleanLogins(r.body?.logins) : null; if (l) x.logins = l; });   // IdP 가 등록을 받았다(래퍼 방식은 첫 발급이 곧 등록이다). logins: 이 신원의 Google 계정 목록(2026-11-26)
    // V10(§4.5): 계정 폐기로 슬롯이 은퇴된 뒤 되살아난 계정의 재발급은 새 슬롯을 받는다 — 응답의 슬롯을 따른다.
    if (Number.isInteger(r.body?.slot) && r.body.slot >= 0 && r.body.slot !== reg.slot) await src.setSlot(r.body.slot);
    const uc = src.userCred();
    if (!uc || uc.Cf_u !== req.Cf_u.toString()) await replaceUserCred(src, { C_u_pt: { x: req.C_u_pt.x.toString(), y: req.C_u_pt.y.toString() }, Cf_u: req.Cf_u.toString(), blind_u: blind_u.toString(), issuedAt: new Date(now()).toISOString() });
    const PPID = await ppid({ s_u: BigInt(reg.s_u), arid: BigInt(arid), chainid });
    const rsKey = r_s.toString();
    const account = factoryAddress ? await chain.accountAddressOf(factoryAddress, PPID.toString()) : null;
    // 개인키를 먼저 금고에 넣고 공개 레코드를 쓴다 — 레코드가 있는데 키가 없는 순간을 만들지 않는다.
    await putSessionKey(rsKey, session.wallet.privateKey, src.keys);
    // 래퍼의 "서비스 하나에 세션 하나"(같은 서비스의 옛 세션을 지운다)는 여기가 아니라 로그인이 끝까지 된 뒤에 한다(replaceServiceSessions — 2026-12-14 셀프 피드백 3 F1)
    await updateSessions((all) => {
      all[rsKey] = {
        arid, PPID: PPID.toString(), pk_trace: { x: pk_trace.x.toString(), y: pk_trace.y.toString() }, factoryAddress, allowAgent,
        r_rp: r_rp.toString(), auid_s: req.auid_s.toString(), arid_s: req.arid_s.toString(),
        credential: r.body, pk_i: session.pk_i.toString(), issuedAt: new Date(now()).toISOString(),
        // 이 세션이 어느 RP 오리진의 것인지 남긴다(2026-09-25 리뷰 D-4) — 세션 경로가 요청 오리진과 대조한다. 호출자가 인증서와 대조를 마친 값이다.
        origin, account, sessionAddress: session.wallet.address, proofCaches: {},
        // 2026-10-16: 화면 표기용 서비스 이름(RP 가 보낸 값 — 팝업이 오리진 대조 뒤 48자로 다듬어 넘긴다). 검증에 쓰지 않는다.
        serviceName: typeof serviceName === 'string' && serviceName ? serviceName.slice(0, 48) : null,
        // RP 가 알린 로그인 조건(허용 국가·최소 나이, 2026-10-16) — 화면 표시용. 2026-12-25 전에는 거래의 선택 공개 폼 기본값이었고 체인의 AttrGate 가 검증했다(둘 다 없앴다).
        policy: sanitizePolicy(policy),
        // 래퍼(2026-12-12 후속 — 등록부가 바뀌어 거절된 입금·구매를 다시 확인): 이 로그인이 증명한 술어(요청 그대로의 disclose·set — 승인 창이 보인 조건). 재검증은 이것을 다시 싣는다(revalidate).
        // 서비스 화면이 재검증 때 술어를 다시 주지 않는다 — 재검증에는 동의 화면이 없어, 서비스가 더 좁은 술어를 청하면 사용자가 승인한 것보다 많이 알게 된다(조정자 결정)
        ...(loginPredicate ? { loginPredicate } : {}),
      };
    });
    return { r, demo: ov ? 'override:issue' : undefined };
  }
  // ---- 내려간 자격증명의 세션(2026-12-11 스펙 attr-save-retires-credential §5 — 원칙은 no-rcl §15: 세션이 끝난 것은 체인에서 거절된 거래로 안다) ----
  /** 이 세션을 만든 자격증명(s.credential.Cf_u)의 리프가 그 등록부 트리(캐노니컬 또는 거울 뷰)의 내 슬롯에 없는가:
   *  true = 없다(속성 저장·계정 폐기로 내려갔거나 다른 자격증명으로 바뀌었다), false = 그대로다(정직한 경합 — 남의 변경으로 root 만 바뀌었다), null = 슬롯·자격증명을 몰라 가리지 못한다.
   *  이 브라우저의 지금 userCred 가 아니라 **세션의 것**으로 본다 — 저장한 이 브라우저(userCred 를 바꾸지 않는다)와 같은 패스키의 다른 기기, 저장과 겹친 로그인의 세션이 모두 같은 식이다.
   *  거래 준비(staleSessionProof — 캐노니컬과 거울 둘 다)와 영수증(staleRejection — 캐노니컬)이 이 함수 하나를 쓴다. */
  // 슬롯도 세션의 것(발급 응답의 slot)으로 본다(2026-12-14 셀프 피드백 3 F1) — 그 뒤의 로그인이 이 브라우저의 슬롯을 바꿨어도(은퇴된 슬롯 뒤의 새 슬롯) 이 세션의 리프가 있던 자리를 본다.
  // 발급 응답에 slot 이 없는 옛 세션은 이 브라우저의 등록의 슬롯. auid 는 등록의 것(이 브라우저의 salt — 세션마다 같다). 모두 공개 값이라 패스키 없이 부를 수 있다.
  async function sessionLeafGone(registry, reg, s) {
    const cf = s?.credential?.Cf_u, slot = Number.isInteger(s?.credential?.slot) && s.credential.slot >= 0 ? s.credential.slot : reg?.slot;
    if (!reg || !Number.isInteger(slot) || !isDec(String(reg.auid ?? '')) || !isDec(String(cf ?? ''))) return null;
    return registry.leafAt(slot) !== await registryLeaf(BigInt(reg.auid), BigInt(cf));
  }
  /** cred_pending 을 공개 값만으로 가린다(2026-12-15 재검토 N2 — 패스키를 묻기 전에): 이 브라우저의 자격증명 기록(공개 registration.userCred 의 Cf_u)이 세션의 것과 다르고,
   *  그 세션의 리프가 캐노니컬 등록부에 그대로다(gone === false). 공개 기록이 다르면 proveSession 의 userCred()(기록 + 금고의 blind_u)도 다르거나 없으므로 거기서도 credMoved 다 —
   *  같은 판정이라 결과가 바뀌지 않는다. 공개 기록이 같은데 금고의 blind_u 가 없는 드문 경우는 여기서 가리지 않는다(지금처럼 패스키 뒤에 안다). */
  const credPendingPublic = (pubReg, s, gone) => gone === false && (pubReg?.userCred?.Cf_u ?? null) !== (s?.credential?.Cf_u ?? null);
  /** 이 세션이 체인에서 끝났는가(계정의 sessionBound — 공개 값, 패스키 없이): true = 끝났다, false = 아니다(계정이 아직 없으면 끝낼 곳도 없다), null = 못 읽음·계정을 모름.
   *  2026-12-15(후속 G3 b): 다시 확인의 cred_pending 사전 판정이 끝낸 세션을 가리지 않게 그 앞에서 본다 — proveSession 의 재검증 확인과 같은 값이다. */
  async function sessionEndedPublic(s) {
    const account = s.account ?? (s.factoryAddress ? await chain.accountAddressOf(s.factoryAddress, s.PPID) : null);
    if (!account) return null;
    const bound = await chain.sessionBound(account, s.pk_i);
    return bound === null ? null : bound !== 0n;
  }
  /** 그 등록부 root(10진)를 계정이 다음 블록부터 받지 않는가 — Mode3RootHistory.isAcceptableRegRoot(root, rootWindow) 의 반대를 블록 head + 1 에서 계산한다:
   *  거울의 지금 root 가 아니고, 이력 밖(대체 블록 0)이거나 대체된 지 rootWindow 블록이 지났다. 창은 팩토리의 rootWindow(계정과 같은 값). 못 읽으면 chain_unavailable. */
  async function rootRejectedNext(factoryAddress, root, synced) {
    if (BigInt(root) === synced.regRoot) return false;
    let at, win;
    try { [at, win] = await Promise.all([chain.regSupersededAt(root), chain.rootWindow(factoryAddress)]); } catch { throw tag('chain_unavailable'); }
    return at === 0n || synced.head + 1n > at + win;
  }
  /** 거래(purpose 'tx')에서 이 세션의 자격증명이 등록부에 맞지 않을 때 — 지우지 않고 **가장 최근에 캐시한 옛 증명을 그대로** 낸다(새로 만들 수 없다: 그 리프가 트리에 없다).
   *  계정이 StaleRegistryRoot 로 거절하고, recordTx 가 그 거절을 체인에서 확인한다(2026-12-18 부터 세션은 지우지 않는다 — 다시 보내면 같은 거절). 돌려주는 것:
   *  · 캐노니컬에 이 세션의 리프가 그대로다(이 브라우저의 userCred 만 다르다 등) → null — 호출자가 지금처럼 revoked
   *  · 거래 증명 캐시(txProof)가 없다 → null(revoked) — 보낼 것이 없다(로그인 때 만들어 두므로 보통은 있다. 로그인용 증명은 체인에 내지 않는다 — 2026-12-25)
   *  · 캐노니컬에는 없는데 거울에는 아직 있다(거울이 뒤처짐) → throw registry_unpublished(세션 남음) — 지금 옛 증명을 보내면 계정이 **실행한다**
   *  · 옛 증명의 root 를 계정이 다음 블록에도 받는다(팩토리의 rootWindow 안) → null(revoked) — 거절되지 않고 실행될 거래를 내지 않는다(rootWindow 0 이면 일어나지 않는다)
   *  · 그 밖 → proveSession 과 같은 모양 + stale: 'StaleRegistryRoot'(prepareTx 가 expectReject 로 싣는다). 시연 덮어쓰기는 쓰지 않는다.
   *  prepareTx 는 **실은 증명의 공개 입력으로** 세션 키 서명을 만든다(계정이 서명을 root 검사보다 먼저 본다). */
  async function staleSessionProof(rsKey, s, sessionWallet, reg, synced) {
    if ((await sessionLeafGone(synced.canonical.registry, reg, s)) !== true) return null;
    const pc = s.txProof ?? null;
    if (!pc) return null;
    if ((await sessionLeafGone(synced.registry, reg, s)) !== true) throw tag('registry_unpublished');
    if (!s.factoryAddress || !(await rootRejectedNext(s.factoryAddress, pc.regRoot, synced))) return null;
    const sig = await signChallenge(sessionWallet, rsKey);
    return { proof: pc.proof, publicSignals: pc.publicSignals, sig, pk_i: s.pk_i, r_s: rsKey, regRoot: BigInt(pc.regRoot).toString(), cacheHit: true, allowAgent: s.allowAgent, max_height: s.credential.max_height, stale: 'StaleRegistryRoot' };
  }
  /** 되돌려진 이 세션의 거래가 "자격증명이 내려간 세션의 거래" 로 거절된 것인가(recordTx — 스펙 attr-save-retires-credential §5): 체인 상태로만 본다.
   *  ① 같은 호출을 영수증 블록의 상태에 다시 걸어(eth_call) 되돌림 이름이 StaleRegistryRoot 이고 ② 캐노니컬 등록부의 내 슬롯이 이 세션의 리프가 아니면(sessionLeafGone) 참.
   *  ②가 아니면(내 리프가 그대로 — 정직한 경합의 실패가 새어 든 것) 거짓 — 세션을 지우지 않는다. 체인을 못 읽거나 그 블록의 상태를 내주지 못하면 거짓(가리지 않는다 — 다시 부르면 그때 가린다).
   *  블록 바로 앞(N−1)이 아니라 그 블록(N)의 상태에 건다: eth_call 은 그 블록 번호로 돌아서(hardhat 확인) rootWindow 0 에서 N−1 에 대체된 root 를 N−1 에서는 받는다 — 막 내려간 직후의
   *  거래를 가리지 못하게 된다. 되돌려진 거래는 계정·거울 상태를 바꾸지 않으므로 N 의 상태는 그 거래 직전의 상태와 같다(같은 블록에서 그 뒤에 온 거래만 다르다 — 그때 이름이 달라지면 가리지 않는다).
   *  2026-12-22(사용자 결정 D3): 셋으로 답한다 — 'retired'(위의 참), 'raced'(이름은 StaleRegistryRoot 인데 내 리프가 그대로 — 증명을 만든 뒤 블록에 실리기 전에 남의 변경으로 root 만 바뀐 경합.
   *  지갑이 다시 보낸 둘째 시도도 경합이면 중계가 표시를 보고 그 거래를 체인에 낸다), null(그 밖·못 읽음). 그전에는 참·거짓이라 경합은 "까닭을 확인하지 못함" 으로 보였다. */
  async function staleRejection(tx, receipt, s) {
    let name;
    try { name = await chain.revertNameAt(tx, Number(receipt.blockNumber)); } catch { return null; }
    if (name !== 'StaleRegistryRoot') return null;
    let tree;
    try { tree = await chain.canonicalRegistry(); } catch { return null; }
    const gone = await sessionLeafGone(tree, await getReg(), s);
    return gone === true ? 'retired' : gone === false ? 'raced' : null;
  }
  /** staleRejection 의 답 → recordTx 의 사유(경합이면 staleRaced 표시를 함께). */
  const staleVerdict = (kind) => (kind === 'retired' ? { rejected: 'StaleRegistryRoot' } : kind === 'raced' ? { rejected: 'StaleRegistryRoot', staleRaced: true } : null);
  /** 에이전트 proveSession 의 등가. 세션의 성명으로 거울의 지금 regRoot 에 대한 π 를 만든다(캐시 — 술어(disclosure)별 칸, proofCachesOf).
   *  V9: 사용자 자격증명의 활성 여부는 등록부로 본다 — 내 슬롯이 내 자격증명이 아니면 throw('revoked'). 2026-12-07(스펙 no-rcl §8): 세션이 끝났는지는
   *  계정의 sessionBound(pk_i)로 본다 — 0 이 아니면 throw('revoked_session'), 읽지 못하면 throw('chain_unavailable'). 세션이 없으면 throw('no_session').
   *  2026-12-10(스펙 §15.2): 그 확인은 로그인·재검증에만 한다 — 거래(purpose 'tx')는 미리 보지 않는다(끝낸 세션의 거래는 계정이 SessionBounded 로 거절하고, recordTx 가 그 사유를 가린다 —
   *  2026-12-18 부터 세션은 지우지 않는다).
   *  시연 덮어쓰기(scope='prove')가 걸려 있으면 증명 실패를 throw('demo_proof_failed') 로. disclosure 가 없으면(mask 0) 기본 π. 증명은 주입된 fullProve.cred 로 만든다.
   *  π 는 nonce 를 묶지 않으므로 등록부 root 가 같은 동안 같은 π 를 다시 쓴다.
   *  2026-12-25: purpose 'tx' 는 **다른 증명**을 만든다 — 거래 증명 π_tx(buildTxProof·fullProve.tx, 공개 입력 9, 캐시는 세션의 txProof 한 칸). 술어(disclosure)는 쓰지 않는다.
   *  그 밖('login' — 로그인·재검증)은 로그인용 π_RP(buildCredentialProof·fullProve.cred, 술어별 칸)다. 두 증명은 서로의 자리에 쓰이지 않는다. */
  async function proveSession(rsKey, synced, timings, disclosure = null, src, purpose = 'login', notePurpose = purpose) {   // notePurpose: 증명 기록의 용도 꼬리표(로그인 때 만들어 두는 거래 증명은 'tx_prepared')
    const s = (await getSessions())[rsKey];
    if (!s) throw tag('no_session');
    const priv = await sessionKeyOf(rsKey, src.keys);
    if (!priv) throw tag('no_session');   // 금고에 세션키가 없으면 이 세션으로는 서명할 수 없다 — 없는 세션과 같이 다룬다
    const reg = src.registration();
    const uc = src.userCred();
    const sessionWallet = new ethers.Wallet(priv);
    const TX = purpose === 'tx';
    const discKey = TX ? TX_CACHE : hasPredicate(disclosure) ? disclosureKey(disclosure) : '0';
    // V10(2026-10-02): 등록부·세션 확인은 캐시 히트여도 한다. 캐시 키는 거울 뷰 regRoot 인데, 거울이 뒤처진 동안 캐노니컬에서 은퇴가 일어나거나
    // 세션이 체인에서 끝나도 키가 그대로라 히트가 나고, 미스일 때만 보면 이미 아는 사실을 놓친 채 옛 π 를 계속 낸다.
    // 세션이 물린 사용자 자격증명 위에 발급된 경우(동시 로그인 경합으로 그 사이 새 C_u 를 받았다) — 지금 C_u 의 blind_u 로는 증명이
    // 안 만들어진다. 그 세션은 다음 게시에 어차피 죽으므로 revoked 로 정리한다.
    // 2026-12-11(스펙 attr-save-retires-credential §5): 거래만은 여기서 끝내지 않는다 — 이 세션의 자격증명이 등록부(캐노니컬·거울 둘 다)에서 내려갔으면 옛 증명을 그대로 낸다(staleSessionProof).
    // 로그인·재검증은 지금 그대로 revoked(2026-12-18 부터 세션은 지우지 않는다). 내 리프가 그대로인 정직한 경합은 여기를 지나 아래에서 새 root 로 다시 증명한다.
    const credMoved = s.credential.Cf_u !== uc?.Cf_u;
    const chk = credMoved ? null : await registryCheck(canonicalView(synced), reg, uc);   // V10: 캐노니컬 최신으로 — π 는 아래에서 거울 뷰 트리로 만든다
    if (!credMoved && !chk) throw tag('registry_slot_unknown');
    if (credMoved || !chk.match) {
      const old = WRAP && TX ? await staleSessionProof(rsKey, s, sessionWallet, reg, synced) : null;   // 래퍼 방식만(다른 방식은 지금 그대로 revoked — 검토 M-1)
      if (old) return old;
      // 래퍼(2026-12-14 fix round 1 M1): 이 브라우저의 자격증명 기록은 바뀌었는데(로그인이 저장한 속성으로 맞춘 뒤 발급 전에 실패 — blind_u 를 버렸다) 이 세션의 리프는 캐노니컬에 그대로다.
      // 자격증명이 내려간 것이 아니므로 revoked(지움, "등록부에 없습니다")가 아니다 — 이 브라우저가 지금 이 세션으로 증명하지 못할 뿐이다. 세션은 지우지 않는다(다음 성공한 로그인이 그 자격증명을 바꾸면 옛 증명 길로 간다)
      if (WRAP && credMoved && (await sessionLeafGone(synced.canonical.registry, reg, s)) === false) {
        // 2026-12-15(후속 G3 b): 다시 확인(입금·구매)은 끝낸 세션이면 cred_pending 이 아니라 revoked_session 이다 — 아래 끝낸 세션 확인과 같은 값을 먼저 본다. 거래는 미리 보지 않는다(§15.2)
        if (purpose !== 'tx' && (await sessionEndedPublic(s)) === true) throw tag('revoked_session');
        throw tag('cred_pending');
      }
      throw credMoved ? tag('revoked') : tag('revoked', { registry: chk });
    }
    // 2026-12-07(스펙 no-rcl §3.1·§8): 계정이 세션 키마다 둔 counter — 이 세션 키가 (어디서든) 끝났으면 서비스·계정이 어차피 거절한다. 계정이 없는 세션(팩토리 없음)은 끝낼 곳도 없다.
    // 거래는 건너뛴다(2026-12-10 스펙 §15.2 — 판정은 계정이 한다).
    const account = purpose === 'tx' ? null : s.account ?? (s.factoryAddress ? await chain.accountAddressOf(s.factoryAddress, s.PPID) : null);
    if (purpose !== 'tx' && s.factoryAddress && !account) throw tag('chain_unavailable');
    if (account) {
      const bound = await chain.sessionBound(account, s.pk_i);
      if (bound === null) throw tag('chain_unavailable');
      if (bound !== 0n) throw tag('revoked_session');
    }
    const key = proofCacheKey(synced.chainId, synced.regRoot, discKey);
    const pc = TX ? s.txProof : proofCachesOf(s)[discKey];
    let cached = pc && pc.key === key ? { proof: pc.proof, publicSignals: pc.publicSignals, regRoot: BigInt(pc.regRoot) } : null;
    const cacheHit = Boolean(cached);
    let proveFlowMs = 0;
    if (!cached) {
      // V10: 캐노니컬에서는 내 슬롯이 맞지만 거울이 아직 못 따라왔다 — 거울 뷰로는 증명이 안 된다. 세션은 그대로 두고 503 으로(릴레이 뒤 다시).
      if (!(await mirrorLeafMatches(synced, reg, uc))) throw tag('registry_unpublished');
      const t = now(), tp = tick();
      const ov = await takeOverride('prove');   // 시연(설계 §8.3): 다음 증명의 s_u·uid 를 한 번만 바꿔치기
      const prove = async (registry) => {
        try {
          const common = { arid: BigInt(s.arid), s_u: BigInt(ov?.s_u ?? reg.s_u), auid: BigInt(reg.auid), r_rp: BigInt(s.r_rp), r_s: BigInt(rsKey), pk_i: BigInt(s.pk_i),
            credential: s.credential, pk_CIA: { x: BigInt(s.credential.pk_CIA.x), y: BigInt(s.credential.pk_CIA.y) }, registry, slot: reg.slot };
          return await noted({ purpose: notePurpose, arid: s.arid ?? null, origin: s.origin ?? null, serviceName: s.serviceName ?? null, r_s: rsKey }, () => (TX
            ? buildTxProof({ ...common, fullProve: provers.tx })
            : buildCredentialProof({ ...common, uid: BigInt(ov?.uid ?? reg.uid), blind_u: BigInt(uc.blind_u), attrs: (reg.attrs ?? []).map(BigInt), disclosure, fullProve: provers.cred })));
        } catch (e) {
          // 시연 덮어쓰기가 걸려 있었다면 원인은 거의 항상 그것이다(가짜 s_u·uid 로는 witness 가 안 만들어진다) — 500 대신 호출자가 409 로 보여준다.
          if (ov) throw tag('demo_proof_failed', { detail: e.message });
          throw e;
        }
      };
      cached = await prove(synced.registry);
      // V10: π 는 반드시 거울의 regRoot 를 실어야 한다 — RP·계정 컨트랙트는 거울만 읽는다. 어긋나면 거울 epoch 시점의
      // 격리 트리(untilEpoch 재생)로 한 번만 다시 증명하고, 그래도 다르면 sync_unstable 로 끝낸다(에이전트와 같다 — 이 코어는 트리를
      // 공유하지 않아 보통은 일어나지 않는다).
      if (cached.regRoot !== synced.regRoot) {
        try {
          const t2 = await chain.replayAt(synced.epoch, synced.regRoot);
          cached = await prove(t2.registry);
        } catch (e) {
          // 재생 root 불일치는 미태그 Error 라 그대로 두면 호출자의 503 매핑을 빠져나가 500 이 된다 — 사유가 없는 오류만 sync_unstable 로 태그한다.
          if (e.reason) throw e;
          throw tag('sync_unstable', { detail: e.message });
        }
        if (cached.regRoot !== synced.regRoot) throw tag('sync_unstable');
      }
      timings.proveMs = now() - t;
      proveFlowMs = tick() - tp;
      const entry = { key: proofCacheKey(synced.chainId, cached.regRoot, discKey), proof: cached.proof, publicSignals: cached.publicSignals, regRoot: cached.regRoot.toString() };
      await updateSessions((all) => { if (!all[rsKey]) return; if (TX) all[rsKey].txProof = entry; else putProofCache(all[rsKey], discKey, entry); });
    }
    const regRoot = cached.regRoot.toString();
    flowStep('prove_session', proveFlowMs, { cacheHit });
    const tsg = tick();
    const sig = await signChallenge(sessionWallet, rsKey);
    flowStep('sign', tick() - tsg);
    // 시연(가짜 증명, 사용자 요청 2026-10-14): pi_a·pi_c 를 바꿔친다 — 둘 다 유효한 G1 점이라 형식은 그대로지만 페어링이 깨져 RP(bad_proof)·
    // 체인(InvalidProof) 모두 거절한다. 캐시가 쥔 원본은 손대지 않는다 — 복사본(얕은 복제) 쪽만 맞바꾼다. 원본을 고치면 이 세션의 다음
    // (정상) 요청까지 가짜 증명을 받는다.
    const fakeProof = await takeOverride('fake_proof');
    const proof = fakeProof ? { ...cached.proof, pi_a: cached.proof.pi_c, pi_c: cached.proof.pi_a } : cached.proof;
    return { proof, publicSignals: cached.publicSignals, sig, pk_i: s.pk_i, r_s: rsKey, regRoot, cacheHit, allowAgent: s.allowAgent, max_height: s.credential.max_height, ...(fakeProof ? { demo: 'override:fake_proof' } : {}) };
  }
  /** 세션 끝내기 거래 해시를 체인에서 확인한다: 영수증에 계정(account)이 낸 SessionEnded(pk_i) 로그가 있으면 그 해시, 아니면 null(없음·못 읽음·다른 거래).
   *  다른 체인 읽기처럼 시간 제한을 둔다(끝내기 확인의 sessionBound 와 같은 3초). */
  async function sessionEndTxOf(txHash, account, pk_i) {
    if (!txHash) return null;
    try {
      const rc = await bounded(provider.getTransactionReceipt(txHash), 3000);
      for (const l of rc?.logs ?? []) {
        if (String(l.address).toLowerCase() !== String(account).toLowerCase()) continue;
        let ev; try { ev = walletInterface.parseLog({ topics: [...l.topics], data: l.data }); } catch { continue; }
        if (ev?.name === 'SessionEnded' && BigInt(ev.args.pk_i) === BigInt(pk_i)) return txHash;
      }
    } catch { /* 못 읽음 — 보이지 않는다 */ }
    return null;
  }
  /** 계정이 거절한 끝내기 거래를 체인에서 확인한다(2026-12-20 9부 M6): 영수증이 있고 status 0 이고 받는 쪽이 그 계정이고, 거래의 입력이 이 세션 키(pk_i)의 endSession 이면
   *  { txHash, tx, receipt }(부르는 쪽이 같은 거래를 다시 읽지 않고 그 블록에 다시 건다 — 9부 2차 판정 Q8), 아니면 null(없음·못 읽음·다른 거래 — 같은 계정의 거절된 execute·
   *  다른 세션 키의 끝내기, 9부 검토 판정 N6). 상한은 위와 같은 3초. */
  async function rejectedTxOf(txHash, account, pk_i) {
    if (!txHash) return null;
    try {
      const [rc, tx] = await bounded(Promise.all([provider.getTransactionReceipt(txHash), provider.getTransaction(txHash)]), 3000);
      if (!rc || rc.status !== 0 || String(rc.to ?? '').toLowerCase() !== String(account).toLowerCase() || !tx) return null;
      const args = walletInterface.decodeFunctionData('endSession', tx.data);   // 선택자가 다르면 던진다 — 아래 catch 가 null
      if (BigInt(args[0]) === BigInt(pk_i)) return { txHash, tx, receipt: rc };
    } catch { /* 못 읽음·끝내기가 아님 — 보이지 않는다 */ }
    return null;
  }
  /** 에이전트 sessionMatchesRequester 의 등가(origin 은 Origin 헤더 자리). 남의 RP 세션은 "없는 것"과 같이 다룬다. 있는 단서는 전부 본다:
   *  요청 오리진과 세션 오리진이 둘 다 있으면 같아야 하고, arid 가 있으면 세션 arid 와 같아야 한다. */
  const sessionMatches = (s, origin, arid) => !(origin && s.origin && origin !== s.origin) && (arid === undefined || arid === null || String(arid) === String(s.arid));
  /** proveSession 이 던진 사유 → 응답(revalidate·prepareTx 공통). 모르는 사유는 null.
   *  2026-12-18(사용자 지시 "멋대로 로그아웃하지 말고 로그아웃 버튼 누르기 전에는 항상 로그인 상태 유지"): 래퍼 방식은 revoked·revoked_session 이어도 그 세션을 지우지 않는다 —
   *  같은 사유로 답하고, 다시 부르면 같은 답이다. 래퍼 지갑이 세션을 지우는 때는 서비스가 그 세션을 잊었을 때(로그아웃 — 상태 새로고침의 sessions/check)·같은 서비스의 새 로그인·
   *  /user 의 저장소 지우기·데모 초기화·계정 폐기뿐이다. 다른 방식(이 코어를 쓰는 passkey-web 등)은 그 흐름을 바꾸지 않는다 — 지금처럼 지운다. */
  async function sessionProofFailure(e, rsKey, timings) {
    // 사용자 자격증명은 그대로 둔다 — 다음 로그인의 chooseUserCred 가 등록부로 알아채 새로 받는다.
    if (e.reason === 'revoked') { if (!WRAP) await deleteSession(rsKey); return R(403, { reason: 'revoked', registry: e.registry, timings }); }
    // 이 세션 하나만 끝났다(계정의 sessionBound — 스펙 no-rcl §8)
    if (e.reason === 'revoked_session') { if (!WRAP) await deleteSession(rsKey); return R(403, { reason: 'revoked_session', timings }); }
    if (e.reason === 'cred_pending') return R(409, { reason: 'cred_pending', timings });   // 래퍼(fix round 1 M1) — 세션을 지우지 않는다
    if (e.reason === 'chain_unavailable') return R(503, { reason: 'chain_unavailable', timings });
    if (e.reason === 'demo_proof_failed') return R(409, { reason: e.reason, detail: e.detail, demo: 'override:prove', timings });
    if (e.reason === 'registry_slot_unknown') return R(403, { reason: 'registry_slot_unknown', timings });
    if (e.reason === 'registry_unpublished') return R(503, { reason: 'registry_unpublished', timings });
    if (e.reason === 'sync_unstable') return R(503, { reason: 'chain_unavailable', detail: e.message, timings });
    return null;
  }

  /** 등록 공통부 — 에이전트 POST /wallet/register(file 모드 규칙)의 등가 + 금고, + OIDC 분기(스펙 2026-10-16 §3.1). register(데모 계정)와
   *  completeRegistration(Google)이 같이 쓴다. V11 §3.1·§3.3 — salt(s_u) 는 지갑이 만들고(reg) auid = Poseidon(T_AUID2, s_u)
   *  를 IdP 에 낸다. 속성은 사용자가 넣는다(D15): profile(기본 DEFAULT_PROFILE)을 공개 스키마로 인코딩해 attrs 를 만든다 — IdP 는 받지 않는다.
   *  금고가 없으면 vaultPassword 로 만들고(IdP 호출 직전), 있으면 잠금 해제 상태여야 한다. kv 에는 공개 부분(registration)만 평문으로,
   *  s_u 는 금고(secrets)에만 둔다. auth 는 IdP 인증({ uid, pwd } 또는 { id_token }) — 요청 본문에 그대로 펼친다.
   *  makeReg 는 등록 재료 { s_u, auid, seed, n? } 를 만드는 썽크다 — 검사를 모두 통과한 뒤(금고 설정 직전)에 부른다.
   *  providerName 은 IdP 응답에 provider 가 없을 때 registration 에 남길 값이다. */
  async function registerWith({ uid, auth, makeReg, profileIn, vaultPassword, providerName, extraBody = null }) {
    if (profileIn !== null && (typeof profileIn !== 'object' || Array.isArray(profileIn))) return R(400, { reason: 'bad_attr', detail: 'profile_required' });
    const existing = await getReg();
    if (existing) return R(409, { reason: 'already_registered', uid: existing.uid });
    await vault.refresh();
    const needSetup = !vault.hasVault();
    const hasVaultPw = typeof vaultPassword === 'string' && vaultPassword.length > 0;
    // 2026-10-16: 금고 비밀번호 없이 등록하면 자동 금고(vault.setup(null) — 추출 불가 키, 만료 없음)를 만든다. 비밀번호를 주면 예전처럼 비밀번호 금고.
    // 금고가 이미 있으면 절대 다시 만들지 않고, 비밀번호가 함께 왔으면 **그 비밀번호로 연다**(맞지 않으면 IdP 호출 전에 400 bad_password).
    // 복구 시나리오: 첫 등록이 IdP 401(IdP 비밀번호 오타) 등으로 실패하면 금고(비밀번호 A)만 남고 30분 동안 해제돼 있다. 재시도에서 사용자가
    // 금고 비밀번호를 B 로 넣었는데 조용히 무시하고 A 의 키로 s_u 를 암호화하면, 30분 뒤 B 로는 열리지 않고(A 가 오타였다면 영구히)
    // IdP 쪽은 이미 등록돼 있어 wipe 후 재등록도 409 다. 잠긴 금고에 비밀번호를 함께 보낸 경우도 같은 규칙으로 연다. 비밀번호 없이 잠겨 있으면 423.
    if (!needSetup) {
      if (hasVaultPw) { if (!(await vault.unlock(vaultPassword))) return R(400, { reason: 'bad_password' }); }
      else if (!(await vault.key())) return LOCKED();
    }
    let schema;
    try { schema = (await schemaFor()).schema; } catch (e) { if (e.reason === 'schema_invalid') return R(503, { reason: 'schema_invalid', detail: e.message }); throw e; }
    // profile 을 안 보냈을 때만 DEFAULT_PROFILE 을 스키마의 슬롯 이름으로 거른다 — IdP 가 country 같은 이름을 빼면 encodeProfile 이
    // 그 키를 unknown_field 로 거절하므로, 기본값은 "그 스키마가 아는 이름"만 남긴다. 사용자가 직접 보낸 profile 은 그대로 둔다.
    const profile = profileIn ?? Object.fromEntries(Object.entries(DEFAULT_PROFILE).filter(([k]) => schema.slots.some((s) => s.type !== 'unused' && s.name === k)));
    let attrs;
    try { attrs = await encodeProfile(schema, profile, { allowEmptyRequired: false }); }
    catch (e) { if (e.reason === 'bad_attr') return R(400, { reason: 'bad_attr', slot: e.slot, field: e.field, detail: e.detail, message: e.message }); throw e; }
    const normalized = normalizeProfile(schema, profile);
    const reg = await makeReg();
    // 금고는 IdP 에 등록하기 **전에** 만든다 — 등록이 끝났는데 비밀을 둘 곳이 없는 상태(재로그인 불가)를 만들지 않는다.
    if (needSetup) await vault.setup(hasVaultPw ? vaultPassword : null);
    // 인증(스펙 2026-11-12 no-pk-u §3.2): 등록용 ctx(n)에 묶인 π_IdP. Google 은 토큰 nonce 에 쓴 n(보류 재료), 그 밖은 여기서 뽑는다.
    // 패스키 가입(스펙 2026-11-20 passkey-google-signup G6)은 Google 로 가기 전에 만들어 둔 요청 본문(reg.body — auid·n·증명, 공개값뿐)을 그대로 낸다 — 이때는 s_u 가 없다.
    const n = reg.n ?? randomScalar();
    const proofBody = reg.body ?? { auid: reg.auid.toString(), n: n.toString(), ...(await authProof(uid, reg.s_u, await registerCtx({ n }), { purpose: 'register' })) };
    const r = await idp.post('/cia/register', { ...auth, ...proofBody });
    if (r.status !== 201) {
      // OIDC 사유(oidc_disabled·oidc_invalid·oidc_nonce_mismatch·oidc_unavailable)는 그 사유·상태 그대로 — 화면이 원인을 나눠 보여준다.
      if (typeof r.body?.reason === 'string' && (r.body.reason.startsWith('oidc_') || r.body.reason.startsWith('signup_'))) return R(r.status, { reason: r.body.reason, cia: r.body });   // signup_*(2026-11-20): 가입 길의 사유도 그대로 — 창이 signup_exists 의 uid 로 복구한다
      const status = r.status === 401 || r.status === 409 ? r.status : 502;
      return R(status, { reason: 'register_failed', cia: r.body });
    }
    // uid 는 지갑이 auid 에 넣은 값이다 — 201 이면 IdP 가 증명을 자기 uid 로 검증했으므로 응답의 uid 와 같아야 한다. 다르면 IdP 의 오동작이라
    // 이 재료로는 증명이 안 만들어진다 — 비밀·registration 을 쓰기 전에 실패로 끝낸다.
    if (r.body.uid !== undefined && r.body.uid !== uid) return R(502, { reason: 'register_failed', detail: 'uid 불일치', cia: r.body });
    await noteSchemaHint(r.body.schemaHash ?? null);
    // 비밀을 먼저 금고에 쓰고 공개 부분을 쓴다 — registration 이 있으면 비밀도 있다.
    // passkey-web: salt 는 저장하지 않는다(W4) — secrets.s_u·seed 는 null, salt 는 패스키로만.
    await vault.writeSecrets({ s_u: PK ? null : reg.s_u.toString(), seed: PK ? null : (reg.seed ?? null), blind_u: null, sessionKeys: {} });
    const savedProvider = r.body.provider ?? providerName;
    await kv.set('registration', { uid, auid: reg.auid.toString(), slot: r.body.slot, provider: savedProvider, profile: normalized, attrs, userCred: null });
    await putSessions({}); await kv.del('loginFlow');   // 앞 등록의 "가장 최근 로그인" 기록(다른 uid·PPID)을 남기지 않는다
    const body = { uid, slot: r.body.slot, auid: reg.auid.toString(), attrs, profile: normalized, ...(extraBody ? extraBody(r.body) : {}) };
    // provider 는 OIDC 경로의 응답에만 싣는다 — 데모 register 의 응답 키는 그대로 둔다(데모 쪽은 status().provider 로 본다).
    return R(201, 'id_token' in auth ? { ...body, provider: savedProvider } : body);
  }

  /** 패스키 가입 응답에서 화면이 쓰는 것 — 아이디가 된 이메일과 복구 여부. */
  const signupExtra = (cia) => ({ email: typeof cia.email === 'string' ? cia.email : null, ...(cia.restored === true ? { restored: true } : {}) });

  /** 확인 전 거래(noteSentTx — 2026-12-19 L7)의 영수증을 다시 읽어 결과로 바꾼다. status() 가 부른다 — 화면의 주기 새로고침이 곧 다시 읽기다. 체인 읽기는 상한 안에서(못 읽거나 아직 없으면 그대로 둔다).
   *  세션이 남아 있으면 recordTx 가 사유(거절)까지 가린다. 세션이 그 사이 사라졌으면 항목에 적어 둔 계정 주소로 영수증의 실행 결과만 적는다(되돌려진 거래는 실패 — 사유는 가리지 않는다). 던지지 않는다. */
  /** 세션 끝내기의 마지막 실패 한 번(셀프 피드백 4차 O14, 래퍼): 세션 레코드의 lastEndTry = { at, reason, rejected?, txHash } — /user 세션 상자가 새로 고친 뒤에도 보인다. */
  async function noteEndTry(rsKey, { reason, rejected = null, txHash = null }) {
    await updateSessions((all) => { if (all[rsKey]) all[rsKey].lastEndTry = { at: new Date(now()).toISOString(), reason, ...(rejected ? { rejected } : {}), txHash }; });
  }
  /** 계정의 nonce, 아직 없으면 0(2026-12-23 — 끝내기의 c 기본값). nonce() 를 먼저 묻는다 — 코드 읽기(getCode)는 빈 답이 왔을 때만(배포 전인지 가린다). */
  async function accountNonce(addr) {
    try { return await walletAt(addr, provider).nonce(); }
    catch (e) { if (e?.code === 'BAD_DATA' && (await provider.getCode(addr)) === '0x') return 0n; throw e; }
  }
  /** POST JSON(60초 상한) → { res, body(JSON 이 아니면 null) }. 닿지 못했거나 상한을 넘기면 던진다(부르는 쪽의 rp_unreachable). */
  async function postJson(url, payload, ms = 60_000) {
    const ctl = typeof AbortController === 'function' ? new AbortController() : null;
    const timer = ctl ? setTimeout(() => ctl.abort(), ms) : null;
    try {
      const res = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload), signal: ctl?.signal });
      return { res, body: await res.json().catch(() => null) };
    } finally { if (timer) clearTimeout(timer); }
  }
  /** 끝내기 응답의 뒤처리(endSession·sendWithEnd 가 같이 쓴다 — 2026-12-23 에 endSession 에서 옮겼다): 체인에서 확인한 뒤에만 세션에 ended 를 적고, 확인한 거래 해시만 싣는다.
   *  규칙은 endSession 의 머리말 그대로다. */
  /** 이 세션 키로 보냈고 아직 결과를 모르는 거래의 가장 큰 nonce(2026-12-24 사용자 결정 D3) — 없으면 null. 끝내기 직전에 그 세션의 확인 전(pending) 거래를 한 번 다시 읽는다(상한 안에서):
   *  영수증이 있으면(실렸다 — 통과든 체인에서 거절이든) 세지 않고 기록을 결과로 바꾼다(recordTx — 거절된 거래의 nonce 자리를 세지 않아야 그 자리가 닫힌다). 영수증이 없거나 다시 읽지 못하면 보낸 것으로 센다.
   *  nonce 는 기록의 것(noteSentTx), 없으면(옛 기록) 그 해시의 거래를 읽어 calldata 에서 푼다 — 못 하면 세지 않는다. 체인의 지금 nonce(chainNonce)보다 작은 것은 세지 않는다. 던지지 않는다. */
  async function pendingTopNonce(rsKey, chainNonce) {
    let top = null;
    const mine = (await getTxs()).filter((x) => x.r_s === rsKey && x.pending === true && typeof x.txHash === 'string');
    for (const x of mine) {
      let rc;
      try { rc = await bounded(provider.getTransactionReceipt(x.txHash), 3000); } catch { rc = undefined; }
      if (rc) { try { await bounded(ops.recordTx({ r_s: rsKey, txHash: x.txHash }), 6000); } catch { /* 결과로 바꾸지 못해도 실린 거래는 세지 않는다 */ } continue; }
      let n = isDec(String(x.nonce ?? '')) ? BigInt(x.nonce) : null;
      if (n === null) { try { const tx = await bounded(provider.getTransaction(x.txHash), 3000); n = tx?.data ? BigInt(decodeExecuteCalldata(tx.data)?.payload?.nonce ?? -1) : null; if (n < 0n) n = null; } catch { n = null; } }
      if (n === null || n < chainNonce) continue;
      if (top === null || n > top) top = n;
    }
    return top;
  }
  /** a 가 b 보다 작은 c 인가(둘 다 10진 글자열) — 저장된 값(b)을 읽지 못하면(옛 모양) false(고치지 않는다). */
  const lowerC = (a, b) => { try { return BigInt(String(a)) < BigInt(String(b)); } catch { return false; } };
  async function settleEndAnswer(rsKey, s, account, res, body) {
      const txHash = typeof body?.txHash === 'string' && /^0x[0-9a-fA-F]{64}$/.test(body.txHash) ? body.txHash : null;
      if (res.status !== 200 || body?.ok !== true) {
        const reason = typeof body?.reason === 'string' ? body.reason : 'session_end_failed';
        // 실패 응답의 거래 해시도 성공과 같이 확인한 것만 넘긴다(2026-12-09 검토 — B4 와 같은 규칙). 보낸 뒤 체인을 못 읽은 503 은 진짜 해시를 싣는다.
        const shownFail = await sessionEndTxOf(txHash, account, s.pk_i);
        // 셀프 피드백 4차 O14(래퍼): 거래가 나간 실패는 새로 고친 뒤에도 세션 상자에 남긴다(마지막 한 번 — 시각·사유·확인한 해시)
        if (WRAP && shownFail) await noteEndTry(rsKey, { reason, txHash: shownFail });
        return R(res.status === 200 ? 502 : res.status, { reason, ...(body?.detail !== undefined ? { detail: body.detail } : {}), ...(shownFail ? { txHash: shownFail } : {}) });
      }
      // 체인이 거절한 끝내기(2026-12-20 9부 M6): 서비스가 보낸 거래를 계정이 되돌렸다(BadSignature·SessionAlreadyEnded …). 그 거래가 이 계정으로 가서 되돌려졌는지 체인에서 확인한 뒤
      // 409 session_end_rejected { rejected, txHash } — 확인하지 못하면 거래 해시를 보이지 않는다. 그 세션 키가 체인에서 이미 끝나 있으면(SessionAlreadyEnded — 다른 탭·기기·콘솔이 끝냈다)
      // 이 브라우저의 세션 기록에도 ended 를 적고(이미 적혀 있으면 그대로) atNonce 를 싣는다
      if (typeof body.rejected === 'string') {
        let rejected = /^[A-Za-z0-9_]{1,64}$/.test(body.rejected) ? body.rejected : 'unknown';
        const shown = await rejectedTxOf(txHash, account, s.pk_i);
        // 이름도 서비스의 말을 옮기지 않는다(9부 2차 판정 Q8 — recordTx 와 같다): 이 세션 키의 끝내기로 확인한 거래면 그 블록 상태에 같은 호출을 같은 한도로 다시 걸어 읽은 이름.
        // 읽지 못했거나(던짐) 다시 건 호출이 되돌려지지 않으면(null) 서비스가 댄 이름을 그대로 둔다. 래퍼만(recordTx 의 다시 읽기처럼) — 다른 방식은 그대로다
        if (WRAP && shown) { try { const named = await chain.revertNameAt(shown.tx, Number(shown.receipt.blockNumber)); if (named) rejected = named; } catch { /* 못 읽음 — 서비스의 이름 */ } }
        const bound = await chain.sessionBound(account, s.pk_i);
        const atNonce = bound !== null && bound !== 0n ? (bound - 1n).toString() : null;
        // 저장된 c 보다 체인의 c 가 낮으면(다른 끝내기가 낮췄다 — G4) 체인의 값으로 고친다. 그 거래는 이 응답의 것이 아니라 해시는 비운다
        if (atNonce !== null) await updateSessions((all) => { const e = all[rsKey]; if (e && (!e.ended || lowerC(atNonce, e.ended.atNonce))) e.ended = { atNonce, txHash: null, at: new Date(now()).toISOString() }; });
        // O14(래퍼): 체인이 거절한 끝내기를 새로 고친 뒤에도 세션 상자에 남긴다 — 이름과(확인한 것만) 그 거래
        if (WRAP) await noteEndTry(rsKey, { reason: 'session_end_rejected', rejected, txHash: shown ? shown.txHash : null });
        return R(409, { reason: 'session_end_rejected', rejected, ...(shown ? { txHash: shown.txHash } : {}), ...(atNonce !== null ? { atNonce } : {}), ended: bound === null ? null : bound !== 0n });
      }
      // 체인에서 확인한다(2026-12-07 검토 결정): 서비스의 200 만으로는 지우지 않는다 — 거짓이거나 틀린 답이면 세션을 잃은 채 그 키가 계속 살아 있게 된다.
      // 못 읽거나 아직 0 이면 지우지 않는다 — 다시 하면 끝내기 거래가 나가(이미 끝났으면 계정이 SessionAlreadyEnded 로 거절한다) 그때 확인된다. atNonce 는 체인의 값(bound − 1)이다.
      const bound = await chain.sessionBound(account, s.pk_i);
      if (bound === null) return R(503, { reason: 'chain_unavailable' });
      if (bound === 0n) return R(502, { reason: 'session_end_failed', detail: 'unconfirmed' });
      // 거래 해시도 서비스의 말을 그대로 옮기지 않는다(2026-12-08 남긴 지적 B4): 그 거래의 영수증에 이 계정이 낸 이 세션 키의 SessionEnded 가 있을 때만 보인다 —
      // 못 읽거나 맞지 않으면 null(끝난 것은 위에서 sessionBound 로 확인했으므로 성공은 그대로). 2026-12-20(9부 M6) 부터 서비스는 이미 끝난 세션에 거래 없이 답하지 않는다(위의 rejected 갈래) —
      // already 는 그전 서비스(거래 없이 already: true)의 답일 때만 참이다
      const already = body.already === true;
      const shown = already ? null : await sessionEndTxOf(txHash, account, s.pk_i);
      const atNonce = (bound - 1n).toString();
      // 이미 ended 기록이 있으면 같은 c 일 때 덮어쓰지 않는다(9부 검토 판정 N7 — 옛 서비스의 already 답이 처음 끝낸 거래 해시를 지우지 않게).
      // 2026-12-24 셀프 피드백 고치기 G4(states M2): 체인에 적힌 c 가 저장된 것보다 낮으면(더 낮은 c 로 다시 끝냈다 — 낮추기만 된다) 이 끝내기의 c·거래로 고친다 — 세션 상자와 결과 칸이 다른 c 를 말하지 않게
      await updateSessions((all) => { const e = all[rsKey]; if (!e) return; if (!e.ended || lowerC(atNonce, e.ended.atNonce)) e.ended = { atNonce, txHash: shown, at: new Date(now()).toISOString() }; delete e.lastEndTry; });
      // rpNotified: 이 요청이 서비스에 닿아 서비스가 체인에 기록했다(서비스는 그 세션을 잊지 않는다 — 스펙 §15.4).
      return R(200, { ended: true, txHash: shown, atNonce, already, rpNotified: true });
  }
  async function settleSentTxs() {
    // 셀프 피드백 4차 O4(래퍼): 되돌려졌는데(status 0) 이름을 가리지 못한 줄도 다음 상태 읽기에서 다시 가린다 — 한 줄에 다섯 번까지(가릴 수 없는 줄을 끝없이 다시 읽지 않게)
    const again = (x) => WRAP && x.status === 0 && !x.rejected && (x.settleTries ?? 0) < 5;
    const pend = (await getTxs()).filter((x) => (x.pending === true || again(x)) && typeof x.txHash === 'string').slice(-5);
    await Promise.allSettled(pend.map(async (x) => {
      const rc = await bounded(provider.getTransactionReceipt(x.txHash), 3000);
      if (!rc) return;
      if (again(x) && x.pending !== true) await updateTxs((txs) => { const e = txs.find((y) => y.txHash === x.txHash); if (e) e.settleTries = (e.settleTries ?? 0) + 1; });
      const s = (await getSessions())[x.r_s];
      if (s?.factoryAddress) { await bounded(ops.recordTx({ r_s: x.r_s, txHash: x.txHash }), 6000); return; }
      if (x.pending !== true) return;
      const wallet = typeof x.wallet === 'string' ? x.wallet : null;
      const res = wallet ? receiptResult(rc, wallet) : null;
      // 세션이 그 사이 사라진 줄(O4): 이름을 버리지 않는다 — 되돌려졌으면 그 블록 상태에 다시 걸어 읽은 이름(세 이름은 세션의 상태로 확인할 수 없어 "확인하지 못한 이름"),
      // 계정 안 호출만 실패했으면 그 까닭(O2). 못 읽으면 지금처럼 비운다
      let named = null, inner = null;
      if (WRAP && rc.status === 0 && rc.blockNumber != null) { try { const tx = await bounded(provider.getTransaction(x.txHash), 3000); named = tx ? await chain.revertNameAt(tx, Number(rc.blockNumber)) : null; } catch { named = null; } }
      if (WRAP && rc.status === 1 && res?.ok === false && wallet) inner = await readInnerFailure(provider, { account: wallet, receipt: rc });   // 계정이 낸 까닭 이벤트(2026-12-23 스펙 §5)
      await updateTxs((txs) => {
        const e = txs.find((y) => y.txHash === x.txHash && y.pending === true);
        if (!e) return;
        delete e.pending;
        Object.assign(e, { ok: rc.status === 0 ? false : res?.ok ?? null, nonce: res?.nonce ?? null, status: rc.status });
        if (named) Object.assign(e, CHAIN_SESSION_REJECTS.has(named) ? { rejectedUnconfirmed: named } : { rejected: named });
        if (inner) Object.assign(e, { inner: inner.reason, innerText: inner.text });
      });
    }));
  }

  // ---- 동작(에이전트 라우트의 등가) ----
  const ops = {
    /** 에이전트 GET /wallet/status 의 등가(sync:true = ?sync=1). 비밀 없음 — 세션의 sessionAddress 는 레코드에 저장해 둔 값이다. rcl 은 null(R2). */
    async status({ sync = false } = {}) {
      await purgeOldHold();
      await vault.refresh();
      await pruneUnknownSessions();   // RP 가 잊은 세션(로그아웃·대체)은 목록에서도 바로 사라진다(2026-10-16)
      let head = null;
      // 체인 읽기는 상한 안에서(2026-12-19 L9 — 연결은 되는데 답이 없는 RPC 에서 상태 읽기가 끝없이 기다리지 않게). 못 읽으면 null
      try { head = (await bounded(provider.getBlockNumber(), CHAIN_READ_MS)).toString(); } catch { /* 체인 없음 */ }
      const reg = await getReg();
      // 새로고침 버튼(sync=1, V9 §8.2): 강제로 다시 동기화해 등록부 확인 줄(lastRegistry)을 갱신한다. 실패해도 응답은 지금까지의 값으로 낸다.
      if (sync && config.logAddress && reg) {
        try { const synced = await chain.syncAll(); await registryCheck(canonicalView(synced), reg, reg.userCred); } catch { /* 체인 없음 */ }
      }
      // V10(§5): 대상 체인 거울과 캐노니컬 로그의 지금 값. 읽지 못하면 null — 상태 응답 자체는 그대로 낸다.
      let mirrorStatus = { address: config.mirrorAddress ?? null, epoch: null, lastPublishedBlock: null };
      if (config.mirrorAddress) {
        try { const m = new ethers.Contract(config.mirrorAddress, MODE3_ROOTS_ABI, provider); const [e, l] = await bounded(Promise.all([m.epoch(), m.lastPublishedBlock()]), 1200); mirrorStatus = { address: config.mirrorAddress, epoch: e.toString(), lastPublishedBlock: l.toString() }; } catch { /* 못 읽음 */ }
      }
      let canonicalEpoch = null;
      if (config.logAddress) { try { canonicalEpoch = (await bounded(new ethers.Contract(config.logAddress, MODE3_ROOTS_ABI, canonProvider).epoch(), 1200)).toString(); } catch { /* 못 읽음 */ } }
      const sessions = {};
      // 세션에는 서비스가 보낸 요청 그대로가 남아 있다(여분의 칸이 있을 수 있다) — 화면이 2초마다 읽는 상태에는 조건 줄이 쓰는 칸만 고른다(범위의 lo·hi, 집합의 slot·members)
      const predicateView = (lp) => ({
        disclose: Array.isArray(lp.disclose) ? lp.disclose.slice(0, 6).map((x) => (x && typeof x === 'object' ? { ...(x.lo !== undefined ? { lo: x.lo } : {}), hi: x.hi } : null)) : null,
        set: lp.set && typeof lp.set === 'object' ? { slot: lp.set.slot, members: lp.set.members } : null,
      });
      for (const [r_s, e] of Object.entries(await getSessions())) {
        if (!e || typeof e !== 'object' || !e.credential || typeof e.credential !== 'object') continue;   // 모양이 망가진 항목은 건너뛴다 — 하나 때문에 목록 전체가 500 이 되지 않게(B#10)
        // 세션의 PPID 계정 주소(CREATE2 라 배포 전에도 정해진다). 로그인 때 못 구했으면(RPC 실패) 여기서 다시 묻는다(캐시).
        const account = e.account ?? (e.factoryAddress ? await bounded(chain.accountAddressOf(e.factoryAddress, e.PPID), CHAIN_READ_MS).catch(() => null) : null);   // 상한(L9) — 못 읽으면 null(표기만 비운다)
        // ended(2026-12-10 스펙 §15.2): 이 지갑이 끝낸 세션 — { atNonce, txHash, at }. 끝내도 세션은 그 거래가 체인에서 거절될 때까지 남는다.
        sessions[r_s] = { account, arid: e.arid, PPID: e.PPID, max_height: e.credential.max_height, chainid: e.credential.chainid, allowAgent: e.allowAgent, factoryAddress: e.factoryAddress, sessionAddress: e.sessionAddress ?? null, issuedAt: e.issuedAt, pk_trace: e.pk_trace, serviceName: e.serviceName ?? null, origin: e.origin ?? null, allowedCountries: e.policy?.allowedCountries ?? null, minAge: e.policy?.minAge ?? null, ...(e.ended ? { ended: e.ended } : {}), ...(e.lastEndTry ? { lastEndTry: e.lastEndTry } : {}),
          // 이 로그인의 조건(2026-12-26 — 요청의 disclose·set, 승인 창이 보인 조건): 사용자 페이지의 세션 상자가 "요청한 조건" 줄로 보인다. 공개값뿐이다(서비스가 보낸 범위·집합). 이 칸이 없는 옛 세션은 싣지 않는다
          ...(e.loginPredicate && typeof e.loginPredicate === 'object' ? { loginPredicate: predicateView(e.loginPredicate) } : {}) };
      }
      // userCred.revoked 는 마지막 등록부 확인(lastRegistry)으로 판정한다(여기서 다시 확인하지 않는다, V9 §8.2). 아직 확인이 없으면 null.
      const uc = reg?.userCred ?? null;
      const userCred = uc ? { Cf_u: uc.Cf_u, issuedAt: uc.issuedAt, revoked: lastRegistry ? !lastRegistry.match : null } : null;
      const sch = await idp.schema();
      const ov = await kv.get('demo');
      // 보낸 트랜잭션(2026-10-16): 최신순, 세션이 남아 있으면 그 이름·오리진을, 없으면 기록할 때 적어 둔 것을 쓴다(2026-11-25 — 전에는 세션이 끝나면 arid 만 남았다).
      // 확인 전 항목(2026-12-19 L7)은 여기서 영수증을 다시 읽는다
      try { await settleSentTxs(); } catch { /* 못 읽으면 확인 전 그대로 */ }
      const txs = (await getTxs()).slice().reverse().map((x) => ({ ...x, arid: sessions[x.r_s]?.arid ?? x.arid ?? null, serviceName: sessions[x.r_s]?.serviceName ?? x.serviceName ?? null, origin: sessions[x.r_s]?.origin ?? x.origin ?? null }));
      return R(200, {
        txs, registered: Boolean(reg), accountRevoked: Boolean(reg?.accountRevokedAt), uid: reg?.uid ?? null, provider: reg?.provider ?? null, auid: reg?.auid ?? null, slot: reg?.slot ?? null, attrs: reg?.attrs ?? null, userCred, sessions,
        profile: reg?.profile ?? null, attrSchema: sch ? schemaInfo(sch.schema, sch.hash) : null,
        attrsView: reg && sch ? decodeAttrs(sch.schema, reg.attrs, reg.profile ?? null) : null,
        registry: lastRegistry, demoOverride: ov ? { scope: ov.scope, fields: Object.keys(ov).filter((k) => k !== 'scope') } : null,
        head, lastRegRoot: lastSync?.regRoot ?? null, logAddress: config.logAddress ?? null, ciaUrl: config.ciaUrl,
        mirror: mirrorStatus, canonical: { rpc: config.revRpcUrl ?? config.rpcUrl ?? null, logAddress: config.logAddress ?? null, epoch: canonicalEpoch },
        rcl: null,
        raceLog: WRAP ? ((await kv.get('raceLog')) ?? []) : [],   // 함께 보내기의 판 기록(D2)
      });
    },
    /** 에이전트 GET /wallet/attr_schema 의 등가 — 지갑 화면이 이름 ↔ 코드를 바꾸는 데 쓰는 전체 스키마. */
    /** 증명 기록(최신이 앞) — { id, at, kind: 'pi_idp'|'pi_cred'|'pi_tx'(거래 증명 — 2026-12-25. 용도 'tx_prepared' = 로그인 때 만들어 둔 것, 'tx' = 거래 때 만든 것), ms, purpose, arid?, origin?, serviceName?, r_s?, txHashes?(옛 기록은 txHash), proof, publicSignals }. 공개값뿐이다. */
    async proofs() { return R(200, { proofs: ((await kv.get('proofs')) ?? []).slice().reverse() }); },
    async attrSchema() {
      try { const s = await schemaFor(); return R(200, { schema: s.schema, hash: s.hash, source: s.source }); }
      catch (e) { if (e.reason === 'schema_invalid') return R(503, { reason: 'schema_invalid', detail: e.message }); throw e; }
    },
    /** 에이전트 POST /wallet/register(file 모드 규칙)의 등가 + 금고 — 데모 계정(uid·pwd) 경로. 규칙은 registerWith 에 있다. */
    async register({ uid, pwd, profile: profileIn = null, vaultPassword = null } = {}) {
      if (PK) return PASSKEY_MODE();   // R-6: passkey-web 의 등록은 서비스 로그인 중의 인증 창 코드 등록(registerWithCode) 하나뿐
      if (!isDec(uid) || typeof pwd !== 'string') return R(400, { error: 'uid(10진 문자열), pwd 필요' });
      if (BigInt(uid) >= SCALAR_MAX) return R(400, { error: 'uid 는 2^250 미만' });
      return registerWith({ uid, auth: { uid, pwd }, makeReg: () => createRegistration(BigInt(uid)), profileIn, vaultPassword, providerName: 'demo' });
    },
    /** Google(OIDC) 등록 2단계(스펙 2026-10-16 §3.1): 토큰의 sub 로 uid = uidOf(provider, sub) 를 선계산하고(서명은 IdP 가 검증한다)
     *  보류 재료로 auid 를 만들어 registerWith 로 낸다 — IdP 에는 { id_token, auid, n, π_IdP }. 보류 재료는 성공해야 비운다(실패하면
     *  같은 재료·nonce 로 다시 시도할 수 있다). 토큰은 IdP 요청 본문에만 싣고 저장·기록하지 않는다. */
    async completeRegistration({ idToken, profile: profileIn = null, vaultPassword = null } = {}) {
      if (PK) return PASSKEY_MODE();   // R-6: Google 래퍼는 passkey-web 에서 쓰지 않는다(spec §8 후속)
      const existing = await getReg();
      if (existing) return R(409, { reason: 'already_registered', uid: existing.uid });   // 토큰·보류 재료보다 먼저(registerWith 도 다시 본다)
      const pend = pendingReg;
      if (!pend) return R(409, { reason: 'no_pending_registration' });
      if (typeof idToken !== 'string' || !idToken) return R(400, { reason: 'wrapper_bad_request', detail: 'idToken(문자열) 필요' });
      let claims;
      try { claims = jwtPayload(idToken); } catch { return R(400, { reason: 'oidc_invalid', detail: 'id_token 형식이 아니다' }); }
      if (typeof claims?.sub !== 'string' || !claims.sub || typeof claims.nonce !== 'string') return R(400, { reason: 'oidc_invalid', detail: 'sub·nonce 가 없다' });
      if (claims.nonce !== pend.nonce) return R(400, { reason: 'oidc_nonce_mismatch' });
      let keys;
      try { keys = await idp.publicKeys(); } catch (e) { return R(502, { reason: 'cia_unavailable', detail: e.message }); }
      if (keys.status !== 200) return R(502, { reason: 'cia_unavailable', detail: `public_keys HTTP ${keys.status}` });
      const oidc = keys.body?.oidc;
      if (!oidc?.enabled || typeof oidc.provider !== 'string' || !oidc.provider) return R(503, { reason: 'oidc_disabled' });
      const uid = uidOf(oidc.provider, claims.sub);
      const makeReg = async () => ({ s_u: pend.s_u, n: pend.n, seed: pend.seed ?? null, auid: await auidOf({ s_u: pend.s_u }) });
      const r = await registerWith({ uid, auth: { id_token: idToken }, makeReg, profileIn, vaultPassword, providerName: oidc.provider });
      if (r.status === 201 && pendingReg === pend) pendingReg = null;   // 그 사이 다시 prepare 했으면 새 재료는 남긴다
      return r;
    },
    /** 에이전트 PUT /wallet/profile 의 등가. V11 §3.3 — 스키마 검증 → attrs 재인코딩 → 바뀌었으면 옛 C_u·세션·π 캐시를 버린다(다음 로그인이
     *  새 C_u 를 발급받는다 — PPID 는 그대로). 바뀌면 금고의 blind_u·세션키도 지우므로 잠겨 있으면 423(아무것도 바꾸기 전에).
     *  래퍼(2026-12-14 셀프 피드백 3 F1): 옛 C_u(blind_u)만 버리고 세션·세션 키·π 캐시는 남긴다(아래). */
    async saveProfile(profile) {
      const reg = await getReg();
      if (!reg) return R(409, { reason: 'not_registered' });
      if (!profile || typeof profile !== 'object' || Array.isArray(profile)) return R(400, { reason: 'bad_attr', detail: 'profile_required' });
      let schema;
      try { schema = (await schemaFor()).schema; } catch (e) { if (e.reason === 'schema_invalid') return R(503, { reason: 'schema_invalid', detail: e.message }); throw e; }
      let attrs;
      try { attrs = await encodeProfile(schema, profile, { allowEmptyRequired: false }); }
      catch (e) { if (e.reason === 'bad_attr') return R(400, { reason: 'bad_attr', slot: e.slot, field: e.field, detail: e.detail, message: e.message }); throw e; }
      const normalized = normalizeProfile(schema, profile);
      const changed = JSON.stringify(attrs) !== JSON.stringify(reg.attrs ?? []);
      if (changed && !WRAP && !(await vault.key())) return LOCKED();
      // 래퍼(2026-12-14 셀프 피드백 3 F1): blind_u 만 버리고 세션·세션 키는 남긴다 — 이 저장은 다음 로그인(syncProfileFromRecord)이 부르는데, 그 로그인이 실패해도(조건 거절 등)
      // 다른 서비스의 세션까지 지워졌다. 남긴 세션은 옛 자격증명의 세션이라 다음 거래가 체인에서 거절된 뒤에 지워진다(recordTx)
      if (changed) { if (WRAP) await pv.delBlind(); else { await updateSecrets((s) => { s.blind_u = null; s.sessionKeys = {}; }); await putSessions({}); } }
      await updateReg((r) => { r.profile = normalized; if (changed) { r.attrs = attrs; r.userCred = null; } });
      return R(200, { attrs, profile: normalized, changed });
    },
    /** Google 로그인 준비(RP 로그인 흐름): 이 로그인의 ID 토큰 nonce = issueNonce(tag) — tag = Poseidon(T_TAG, s_u, issueCtx(arid_s, chainid, allowAgent, n))
     *  (2026-11-13 스펙 no-pk-u §3.3; 전에는 pk_u). 등록이 없으면 등록 재료를 만들어 메모리에 보류한다(uid 는 토큰의 sub 로 정해지므로 auid 는 login 에서).
     *  등록된 브라우저는 금고의 s_u 가 필요하다 — 잠겨 있으면 423(계획 Ruling R6). n 은 여기서 뽑는 발급 난수(2026-11-13) — 호출자가 login 의 n 으로 다시 넘긴다.
     *  반환 { nonce, n, registered, provider, pendingIdp }. */
    async loginPrepare(body) {
      if (PK) return PASSKEY_MODE();   // R-6: Google 래퍼 로그인 준비
      const { arid, r_rp, allowAgent } = body ?? {};
      if (!isDec(arid) || !isDec(r_rp)) return R(400, { error: 'arid, r_rp 필요' });
      if (BigInt(arid) >= SCALAR_MAX || BigInt(r_rp) >= SCALAR_MAX) return R(400, { error: 'arid·r_rp 는 2^250 미만' });
      if (allowAgent !== '0' && allowAgent !== '1') return R(400, { error: 'allowAgent 는 "0" 또는 "1"' });
      const reg = await getReg();
      let s_u;
      if (reg) {
        if (!(await vault.key())) return LOCKED();
        s_u = BigInt(await saltNow());
      } else { await core.prepareRegistration(); s_u = pendingReg.s_u; }
      const arid_s = await aridSOf({ arid: BigInt(arid), r_rp: BigInt(r_rp) });
      const n = randomScalar();
      const tag = await tagOf({ s_u, ctx: await issueCtx({ arid_s, chainid: await chain.chainId(), allowAgent: BigInt(allowAgent), n }) });
      return R(200, { nonce: issueNonce(tag), n: n.toString(), registered: Boolean(reg), provider: reg?.provider ?? null, pendingIdp: Boolean(reg?.pendingIdp) });
    },
    /** 에이전트 POST /wallet/authorize/precheck 의 등가 — 팝업이 동의 화면을 띄우기 전에 인증서·팩토리를 검사한다. 오리진 대조는 여기서
     *  하지 않는다: 팝업이 postMessage 의 event.origin 으로 확인한 값을 login 의 verifiedOrigin 으로 낸다. 비밀이 필요 없다. */
    async precheck(body) {
      const { arid, origin, cert_s, pk_trace, factoryAddress = null, r_s = null } = body ?? {};
      if (!isDec(arid) || typeof origin !== 'string' || !cert_s || !pk_trace || !isDec(pk_trace.x) || !isDec(pk_trace.y)) return R(400, { error: 'arid, origin, cert_s, pk_trace{x,y} 필요' });
      if (factoryAddress !== null && !isAddr(factoryAddress)) return R(400, { error: 'factoryAddress 는 주소' });
      if (chainMissing()) return R(503, { reason: 'chain_unavailable', detail: chainMissing() });
      const bad = await checkService({ arid, origin, cert_s, pk_trace, factoryAddress });
      if (bad) return bad;
      // 재승인(r_s 있음): 동의 창의 "AI 에이전트 허용" 은 RP 가 보낸 값이 아니라 **이 세션의 실제 값**이어야 한다(2026-09-23 점검 B-I1).
      // 인증서 검사를 통과한 뒤에만 답한다 — 남의 오리진이 세션의 allowAgent 를 물어볼 수 없다.
      if (r_s !== null) {
        if (!isDec(r_s)) return R(400, { error: 'r_s 는 10진 문자열' });
        const s = (await getSessions())[BigInt(r_s).toString()];
        // 남의 RP 세션은 없는 것과 같이 다룬다 — 유효한 인증서를 가진 RP A 가 RP B 세션의 r_s 로 A 의 이름이 적힌 동의 창을 띄우지 못하게 한다.
        if (!s || String(s.arid) !== String(arid)) return R(404, { reason: 'no_session' });
        return R(200, { ok: true, sessionAllowAgent: String(s.allowAgent) });
      }
      return R(200, { ok: true });
    },
    /** 에이전트 POST /wallet/login 의 등가. 오리진은 snap 모드 규칙 — 팝업이 postMessage 의 event.origin 으로 확인한 verifiedOrigin 을
     *  인증서 오리진(body.origin)과 대조한다(피싱 페이지는 인증서의 오리진에서 메시지를 보낼 수 없다). 비밀은 금고에서(witness 없음).
     *  사유·상태 코드·검사 순서는 에이전트와 같다. 성공 본문에는 비밀·uid 가 없다. */
    async login(body, { verifiedOrigin = null, serviceName = null, policy = null, idToken = null, n: nIn = null, authCode = null, wrapper = null } = {}) {
      // wrapper(래퍼 방식, 내부용 — wrapperLogin·wrapperLoginRecover 가 부른다): { idToken, privateKey, pkE, aud, googleMs, envelope?(복구의 기기 봉투), onPinned?(409 auid_pinned 본문을 받는다) }. Google 을 다녀온 시간은 이 로그인이 시작되기 전의 것이다(before).
      if (wrapper && Number.isFinite(wrapper.googleMs)) flowStep('google', wrapper.googleMs, { before: true });
      if (PK && idToken !== null) return PASSKEY_MODE();   // R-6: Google 래퍼 로그인
      // 인증 코드(W5, CIA_ISSUE_AUTH=code): 인증 창이 낸 1회용 발급 코드 — /cia/issue 의 auth_code 로 그대로 싣는다(cred_revoked 재시도도 같은 코드).
      if (authCode !== null && (typeof authCode !== 'string' || !authCode)) return R(400, { error: 'authCode 는 문자열' });
      const { arid, origin, cert_s, pk_trace, r_s, r_rp, allowAgent = '0', factoryAddress = null, disclose = null, set = null } = body ?? {};
      if (!isDec(arid) || typeof origin !== 'string' || !cert_s || !pk_trace || !isDec(pk_trace.x) || !isDec(pk_trace.y) || !isDec(r_s) || !isDec(r_rp)) return R(400, { error: 'arid, origin, cert_s, pk_trace{x,y}, r_s, r_rp 필요' });
      if (allowAgent !== '0' && allowAgent !== '1') return R(400, { error: 'allowAgent 는 "0" 또는 "1"' });
      if (factoryAddress !== null && !isAddr(factoryAddress)) return R(400, { error: 'factoryAddress 는 주소' });
      // 발급 ctx 의 지갑 난수 n(2026-11-13): Google 토큰을 싣는 로그인은 loginPrepare 가 뽑아 토큰 nonce 에 쓴 값을 다시 받아야 한다(다르면 IdP 가 oidc_nonce_mismatch).
      // 그 밖은 여기서 뽑는다. cred_revoked 재시도도 같은 n 을 쓴다.
      if (nIn !== null && !(isDec(nIn) && BigInt(nIn) < SCALAR_MAX)) return R(400, { error: 'n 은 10진, 2^250 미만' });
      const trn = tick();
      const issueN = nIn !== null ? BigInt(nIn) : randomScalar();
      const randomMs = tick() - trn;
      // OIDC 래퍼 — RP 로그인 흐름(2026-10-16): Google 버튼으로 들어온 로그인은 ID 토큰을 함께 낸다. 이 브라우저에 등록이 없으면 loginPrepare 의 보류 재료로
      // 로컬 등록을 먼저 만들고(IdP 쪽 등록은 발급 요청에 실어 IdP 가 그 자리에서 한다), 있으면 토큰만 싣는다. 데모 계정으로 등록된 브라우저면 토큰은 쓰지 않는다.
      let oidcReq = null;
      if (idToken !== null) {
        if (typeof idToken !== 'string' || !idToken) return R(400, { reason: 'wrapper_bad_request', detail: 'idToken(문자열) 필요' });
        let claims;
        try { claims = jwtPayload(idToken); } catch { return R(400, { reason: 'oidc_invalid', detail: 'id_token 형식이 아니다' }); }
        if (typeof claims?.sub !== 'string' || !claims.sub) return R(400, { reason: 'oidc_invalid', detail: 'sub 가 없다' });
        const existing0 = await getReg();
        // 토큰을 IdP 로 보낼 로그인(미등록·Google 계정)만 n 을 요구한다 — 데모 계정으로 등록된 브라우저는 토큰을 쓰지 않는다.
        if ((!existing0 || (existing0.provider && existing0.provider !== 'demo')) && nIn === null) return R(400, { error: 'idToken 로그인은 n(loginPrepare 가 준 값) 필요' });
        if (!existing0) {
          const pend = pendingReg;
          if (!pend) return R(409, { reason: 'no_pending_registration' });
          let keys;
          try { keys = await idp.publicKeys(); } catch (e) { return R(502, { reason: 'cia_unavailable', detail: e.message }); }
          const oidcCfg = keys.status === 200 ? keys.body?.oidc : null;
          if (!oidcCfg?.enabled || typeof oidcCfg.provider !== 'string') return R(503, { reason: 'oidc_disabled' });
          const uidG = uidOf(oidcCfg.provider, claims.sub);
          const made = await localRegister({ uid: uidG, provider: oidcCfg.provider, pend });
          if (made) return made;
          if (pendingReg === pend) pendingReg = null;
          oidcReq = { id_token: idToken };
        } else if (existing0.provider && existing0.provider !== 'demo') {
          oidcReq = { id_token: idToken };
        }
      }
      const pubReg = await getReg();
      if (!pubReg) return R(409, { reason: 'not_registered' });
      if (pubReg.pendingIdp && !oidcReq && !wrapper) return R(401, { reason: 'oidc_required', detail: 'IdP 등록이 아직 없는 Google 계정 — Google 로 로그인해야 한다' });
      if (chainMissing()) return R(503, { reason: 'chain_unavailable', detail: chainMissing() });
      const rs = BigInt(r_s), rrp = BigInt(r_rp);
      if (rs >= SCALAR_MAX || rrp >= SCALAR_MAX) return R(400, { error: 'r_s·r_rp 는 2^250 미만' });
      // r_s 는 세션 식별자다 — 같은 값으로 두 번 로그인할 정당한 경로가 없고, 덮어쓰면 캐시의 옛 π 와 새 세션키가 어긋난다.
      if ((await getSessions())[rs.toString()]) return R(409, { reason: 'duplicate_session' });
      // V7: 로그인 성명에도 술어를 실을 수 있다(스펙 §6). 형식·불만족은 체인 작업 전에 걸러낸다(attrs 는 공개 부분).
      let disclosure = null;
      if (disclose || set) {
        // 2026-12-18(사용자 결정 — "구분하지 말고 속성 증명 만들기 실패로 그냥 실패 처리해줘"): 빈 속성도 값이 조건에 맞지 않을 때와 같은 한 가지 실패다(그전 2026-11-24~ 에는 따로 409 attrs_unset)
        if (pubReg.wrapper === true && unsetSlotsOf(pubReg.attrs, disclose, set).length) return R(400, { reason: 'disclosure_unsatisfiable' });
        try { assertPredicateTypes((await schemaFor()).schema, disclose, set); }
        catch (e) {
          if (e.reason === 'schema_invalid') return R(503, { reason: 'schema_invalid', detail: e.message });
          if (e.reason === 'predicate_type') return R(400, { reason: 'predicate_type', detail: e.message });
          throw e;
        }
        try { const attrs = (pubReg.attrs ?? []).map(BigInt); disclosure = { ...normalizeDisclosure(disclose, attrs), ...(await normalizeSet(set, attrs)) }; }
        catch (e) { if (e.reason) return R(400, { reason: e.reason, detail: e.message }); throw e; }
      }
      // RP 인증(설계 §3·§4): cert_s 가 pk_CIA 서명이고, 요청을 보낸 오리진이 cert 의 오리진과 같아야 한다.
      // pk_trace 는 인증서가 덮는다 — RP 가 자기만 아는 키를 주면 RP 혼자 태그를 연다(2026-09-16 §2).
      if (verifiedOrigin !== origin) return R(403, { reason: 'bad_rp_cert' });
      const tcs = tick();
      const bad = await checkService({ arid, origin, cert_s, pk_trace, factoryAddress });
      if (bad) return bad;
      flowStep('check_service', tick() - tcs);

      // 비밀이 처음 필요한 자리 — 에이전트의 secretSourceFor 위치. 잠겨 있으면 여기서 423(인증서·팩토리 검사는 비밀 없이 끝났다).
      const tsrc = tick();
      const src = await source();
      // 패스키 단계: 이 범위에서 패스키로 얻었으면 그 시간(사람이 누르는 시간 포함), 금고에서 읽었으면(web 모드) held — passkey-web 은 늘 패스키에서 얻는다(held 아님)
      // before(리뷰 2026-11-19 I-1): 같은 승인 창에서 로그인 함수에 들어오기 전(등록하면서)에 패스키를 물었다 — 그 시간은 totalMs(로그인 시작부터) 밖이라 화면이 합계에서 뺀다.
      // 2026-11-24: 패스키가 시간을 둘로 재 줬으면(인증기 창의 사용자 대기 · salt 계산) 함께 남긴다 — 화면이 나눠 보인다
      const pkT = scopeDerive?.timing;
      const pkSplit = pkT && Number.isFinite(pkT.waitMs) && Number.isFinite(pkT.calcMs) ? { waitMs: Math.round(pkT.waitMs * 1000) / 1000, calcMs: Math.round(pkT.calcMs * 1000) / 1000 } : {};
      flowStep('passkey', scopeDerive ? scopeDerive.ms : tick() - tsrc, { held: !scopeDerive, ...pkSplit, ...(scopeDerive && flowRec && scopeDerive.t0 < flowRec.t0 ? { before: true } : {}) });
      if (src === null) return R(409, { reason: 'not_registered' });
      if (src === 'locked') return LOCKED();
      // V9: 옛 등록(슬롯 없음)은 IdP 의 /cia/slot 으로 되찾는다.
      const reg = src.registration();
      if ((reg.slot === null || reg.slot === undefined) && !pubReg.pendingIdp && !wrapper) {   // IdP 에 계정이 아직 없으면(Google 첫 로그인) 슬롯은 발급 응답이 준다
        const nonce = randomScalar();
        const r0 = await idp.post('/cia/slot', { uid: reg.uid, nonce: nonce.toString(), ...(await authProof(reg.uid, reg.s_u, await slotCtx({ nonce }), { purpose: 'slot' })) });
        // 슬롯은 음이 아닌 정수여야 한다(리뷰 Minor 1) — IdP 가 망가진 값을 주면 registryCheck 가 영구히 null 을 돌려주게 된다.
        if (r0.status !== 200 || !Number.isInteger(r0.body?.slot) || r0.body.slot < 0) return R(502, { reason: 'slot_failed', cia: r0.body });
        await src.setSlot(r0.body.slot);
      }
      const timings = { syncMs: 0, userCredMs: 0, issueMs: 0, proveMs: 0 };
      let t = now();
      const tsy = tick();
      let synced;
      try { synced = await chain.syncAll(); }
      catch (e) { return R(503, { reason: 'chain_unavailable', detail: e.message }); }
      timings.syncMs = now() - t;
      flowStep('sync', tick() - tsy);
      if (!wrapper) flowStep('random', randomMs, nIn !== null ? { given: true } : null);   // 래퍼 방식은 n 을 쓰지 않는다
      lastSync = syncSnapshot(synced);

      // V11: 사용자 자격증명은 발급 요청에 함께 실려 간다 — 들고 있는 C_u 를 재사용할지(등록부에 살아 있음) 새로 만들지(없음·은퇴)를 먼저 정한다.
      let pick = await chooseUserCred(synced, src);
      // 새 브라우저가 보관 사본으로 맞춘 C_u 가 등록부의 것이 아니다(사본이 낡았다) — 속성만 쓰고 새 C_u 를 받는다(스펙 2026-11-26 profile-vault)
      if (wrapper?.restored === 'fresh' && pick.status === 403 && pick.reason === 'registry_mismatch') { await replaceUserCred(src, null); pick = await chooseUserCred(synced, src); }
      if (pick.status === 403) return R(403, { reason: pick.reason, ...(pick.registry ? { registry: pick.registry } : {}), timings });
      const issueArgs = { arid, r_s: rs, r_rp: rrp, pk_trace: { x: BigInt(pk_trace.x), y: BigInt(pk_trace.y) }, allowAgent, factoryAddress: factoryAddress ? ethers.getAddress(factoryAddress) : null, head: synced.head, src, origin, n: issueN,
        // 래퍼만 — 재검증이 같은 술어를 다시 싣는다(2026-12-12). 복사는 BigInt 를 10진 문자열로(fix round 1 M-6 — 승인 창의 postMessage 는 BigInt 를 그대로 옮기고 정규화는 그것을 받으므로,
        // 그대로 JSON 으로 옮기면 검증을 다 지난 로그인이 여기서 던졌다). 같은 값의 10진 문자열이라 다시 정규화한 술어는 로그인 때와 같다
        loginPredicate: WRAP ? JSON.parse(JSON.stringify({ disclose: disclose ?? null, set: set ?? null }, (k, v) => (typeof v === 'bigint' ? v.toString() : v))) : null };
      t = now();
      const oidcArg = oidcReq ? { ...oidcReq, registration: pubReg.pendingIdp ? await regMaterials(src) : null } : null;
      const issued = await issueSession({ ...issueArgs, blind_u: pick.blind_u, serviceName, policy, oidc: oidcArg, auth_code: authCode, wrapper });
      timings.issueMs = now() - t;
      timings.userCredMs = pick.fresh ? timings.issueMs : 0;   // 새 C_u 를 받은 로그인만 0 이 아니다(테스트·화면이 본다)
      let r = issued.r, demo = issued.demo;
      // V10 no_user_cred 재시도의 V11 등가물: IdP 가 "이미 물린 C_u" 라며 거절하면(경합 등) 버리고 새 C_u 로 한 번만 다시 시도한다.
      // 인증 코드(authCode)는 1회용이다 — 게시 경합으로 IdP 가 첫 요청에서 이미 코드를 태웠다면 재시도는 401 bad_code 가 되고, 그때는 다시 로그인(인증 창)해야 한다
      // (에이전트와 같은 알려진 한계).
      if (r.status === 409 && r.body?.reason === 'cred_revoked') {
        await replaceUserCred(src, null);
        t = now();
        const retried = await issueSession({ ...issueArgs, blind_u: randomScalar(), serviceName, policy, oidc: oidcArg, auth_code: authCode, wrapper });
        const retryMs = now() - t;
        timings.issueMs += retryMs;
        timings.userCredMs = retryMs;
        r = retried.r; demo = retried.demo;
      }
      // 발급 뒤 실패(2026-12-14 셀프 피드백 3 fix round 1 M2): 발급이 200 이면 이 시도가 세션 레코드·세션 키를 방금 썼다(issueSession) — 서비스에 건넨 적이 없으므로 이 로그인이
      // 200 으로 끝나지 않으면(게시 대기·추적 기록·증명 실패, 던짐) **그것만** 지운다. 이 서비스의 앞 세션·다른 서비스의 세션은 그대로다(F1). 창을 닫아 코드가 멈추면 남는다 — 그 서비스의 다음 성공한 로그인이 지운다
      const wroteRs = wrapper && r.status === 200 ? rs.toString() : null;
      let loginDone = false;
      try {
      // 래퍼 방식의 거절(wrapper_*·auid_pinned·auid_taken·auid_s_taken·cf_u_taken·account_disabled …)은 사유·상태 그대로 — 창이 사유별로 안내한다.
      if (wrapper && r.status !== 200 && typeof r.body?.reason === 'string') {
        // salt 봉투 [m9]: auid_pinned 의 대조값·봉투(암호문)는 응답(cia 칸)에 싣지 않는다 — 부른 쪽(wrapperLogin)이 onPinned 로 받아 메모리에만 둔다.
        if (r.body.reason === 'auid_pinned') { wrapper.onPinned?.(r.body); return R(r.status, { reason: 'auid_pinned', timings, ...(demo ? { demo } : {}) }); }
        // 폐기된 계정으로 거절됐다 — 이 브라우저의 등록에 적어 둔다(/user 가 맨 위에서 그 상태를 말한다). 받아들여진 발급이 지운다(관리자가 계정을 복구한 뒤)
        if (r.body.reason === 'account_disabled') await updateReg((x) => { x.accountRevokedAt ??= Math.trunc(now()); });
        return R(r.status, { reason: r.body.reason, cia: r.body, timings });
      }
      if (typeof r.body?.reason === 'string' && (r.body.reason.startsWith('oidc_') || r.body.reason === 'uid_mismatch')) return R(r.status, { reason: r.body.reason, cia: r.body, timings });   // 래퍼 사유는 그대로(2026-10-16)
      // R-13: 인증 코드 정책의 401(코드 없음·틀린/쓴 코드)은 issue_failed 로 뭉개지 않고 사유·상태 그대로 — 화면이 인증 창으로 다시 보낸다.
      // passkey-web 에서만이다 — web 모드는 이전처럼 아래 502 issue_failed(2026-11-17 미뤄 둔 Minor C: "web 은 바꾸지 않는다").
      if (PK && r.status === 401 && (r.body?.reason === 'auth_code_required' || r.body?.reason === 'bad_code')) return R(401, { reason: r.body.reason, cia: r.body, timings });
      // 래퍼의 사유 없는 거절(2026-12-19 점검 B#11 — 앞단의 HTML 502·빈 본문): 5xx 는 서버에 닿지 못한 것, 그 밖은 issue_failed. 사유 없는 403 을 폐기된 계정으로 읽지 않는다
      if (wrapper && r.status !== 200) return R(r.status >= 500 ? 502 : r.status, { reason: r.status >= 500 ? 'cia_unavailable' : 'issue_failed', cia: r.body, timings });
      if (r.status === 403) return R(403, { reason: 'account_disabled', timings });
      if (r.status === 400 && r.body?.reason === 'bad_idp_proof') return R(502, { reason: 'user_cred_failed', cia: r.body, ...(demo ? { demo } : {}), timings });
      if (r.status !== 200) return R(502, { reason: 'issue_failed', cia: r.body, ...(demo ? { demo } : {}), timings });
      // 방금 새 사용자 자격증명을 받았으면(fresh) 그 슬롯이 등록부에 게시될 때까지 기다린다 — 안 그러면 바로 이어지는 proveSession 이
      // 아직 옛(또는 빈) 슬롯을 보고 죽는다(2026-10-01 §8.3). V10: π 는 거울 뷰로 만들고 RP 도 거울을 읽으므로 **거울의 regRoot 가 내 리프를
      // 담을 때까지** 기다린다. fresh 가 아니어도 거울 뷰에 내 리프가 없으면(관리자 바꿔치기를 되돌린 직후 등) 같은 이유로 기다린다.
      if (pick.fresh || !(await mirrorLeafMatches(synced, src.registration(), src.userCred()))) {
        const tpw = tick();
        const deadline = now() + 30_000;
        // 2026-10-21: 2초 고정 → 0.25초부터 두 배씩(최대 2초). IdP 게시·거울 중계는 보통 0.1초 안에 끝나는데, 첫 확인이 그보다
        // 먼저 돌면 2초를 통째로 쉬어 첫 로그인이 그만큼 늘었다(타임라인 실측). 오래 걸리는 체인에서는 예전처럼 2초 간격이 된다.
        let wait = 250;
        for (;;) {
          // 다른 동기화 호출부와 같은 모양으로 감싼다 — 일시적 RPC 오류가 세션이 저장된 뒤에 분류 안 된 500 이 되지 않게.
          try { synced = await chain.syncAll(); }
          catch (e) { return R(503, { reason: 'chain_unavailable', detail: e.message }); }
          lastSync = syncSnapshot(synced);
          const chk = await registryCheck(canonicalView(synced), src.registration(), src.userCred());
          if (!chk) return R(403, { reason: 'registry_slot_unknown', timings });
          if (chk.match && synced.registry.leafAt(chk.slot).toString() === chk.expected) break;   // 캐노니컬에 있고 거울 뷰에도 반영됐다
          if (now() > deadline) return R(503, { reason: 'registry_unpublished', registry: chk, timings });
          await sleep(wait);
          wait = Math.min(wait * 2, 2000);
        }
        flowStep('publish_wait', tick() - tpw);
      }
      // 추적 기록(2026-11-26): 서비스가 로그인에서 "이 PPID 의 기록이 있다" 를 요구한다 — 없으면 지금 만들어 로그인 응답에 싣는다(서비스마다 한 번, 증명 한 번 — 거래는 서비스가 낸다)
      const tr = await buildTrace({ arid, origin, serviceName, s_u: src.registration().s_u, factoryAddress });
      if (tr.err) return R(tr.err.status, { ...tr.err.body, timings });
      let out;
      try { out = await proveSession(rs.toString(), synced, timings, disclosure, src); }
      catch (e) {
        if (e.reason === 'no_session') return R(409, { reason: 'no_session', timings });
        if (e.reason === 'demo_proof_failed') return R(409, { reason: e.reason, detail: e.detail, demo: 'override:prove', timings });
        if (e.reason === 'registry_slot_unknown') return R(403, { reason: 'registry_slot_unknown', timings });
        if (e.reason === 'registry_unpublished') return R(503, { reason: 'registry_unpublished', timings });
        if (e.reason === 'sync_unstable' || e.reason === 'chain_unavailable') return R(503, { reason: 'chain_unavailable', detail: e.message, timings });
        throw e;
      }
      // 시연(가짜 서명, 사용자 요청 2026-10-14): 세션키 대신 매번 새로 뽑는 임의 키로 서명한다 — RP 의 verifyLogin 이 복원한 주소가 pk_i 와
      // 달라 bad_signature 로 거절한다. tx 경로는 prepareTx 의 signPayload 호출부에서 따로 takeOverride 한다.
      const fakeSig = await takeOverride('fake_sig');
      if (fakeSig) out = { ...out, sig: await signChallenge(ethers.Wallet.createRandom(), rs.toString()), demo: 'override:fake_sig' };
      // 거래 증명 π_tx(2026-12-25, 래퍼만): 로그인 때 함께 만들어 세션에 둔다 — 출금이 증명을 기다리지 않고, 이 세션의 자격증명이 뒤에 내려가도(속성 저장) 그 옛 증명을 실은 거래가
      // 체인에서 StaleRegistryRoot 로 거절되는 길이 남는다(내려간 뒤에는 새로 만들 수 없다). 서비스에는 보내지 않는다. 만들지 못해도 로그인은 그대로다 — 거래 때 다시 만든다(그때의 사유가 화면에 보인다).
      // 시연 덮어쓰기(가짜 증명·가짜 서명)가 걸린 로그인에서는 만들지 않는다 — 덮어쓰기는 한 번만 쓰이는 값이라 다음 거래의 몫으로 남긴다
      // 기록(2026-12-25 검토 지적): 이 증명의 시간은 로그인 증명의 단계(prove_session·sign)에 더하지 않고 제 단계(prove_tx)로 적는다 — 흐름 카드의 π_RP 시간이 실제보다 길어 보이지 않게.
      // 증명 기록의 용도는 'tx_prepared'(만들어 두었고 아직 체인에 내지 않았다 — 거래를 보내면 그 기록에 거래 해시가 붙는다). 거래 때 새로 만든 증명은 'tx' 다
      if (WRAP && factoryAddress && !out.demo) {
        const ttx = now(), tfx = tick(), keepFlow = flowRec;
        let made = false;
        flowRec = null;
        try { await proveSession(rs.toString(), synced, { syncMs: 0, issueMs: 0, proveMs: 0, txMs: 0 }, null, src, 'tx', 'tx_prepared'); made = true; timings.txProveMs = now() - ttx; }
        catch (e) { log(`[user-core] 거래 증명을 로그인 때 만들지 못했다(${e?.reason ?? e?.message ?? e}) — 거래 때 다시 만든다`); }
        finally { flowRec = keepFlow; }
        if (made) flowStep('prove_tx', tick() - tfx);
      }
      // id_token(2026-11-19 스펙 oidc-comparison): IdP 가 발급 때 준 zkIdP ID 토큰(sub = auid_s·aud = arid_s — 공개값뿐이다)을 서비스에 그대로 넘긴다. 에이전트 /wallet/login 과 같다 —
      // 서비스가 증명의 공개 신호와 맞춰 보고, 화면이 "서비스가 받은 토큰" 으로 보인다. 없으면 null(서비스는 토큰 없이도 로그인을 받는다).
      const zkToken = (await getSessions())[rs.toString()]?.credential?.id_token;
      if (wrapper) await replaceServiceSessions(arid, rs.toString());   // 로그인이 끝까지 됐다 — 이제 같은 서비스의 옛 세션을 바꾼다
      loginDone = true;
      return R(200, { ...out, issued: true, allowAgent, timings, disclosure: hasPredicate(disclosure) ? discStrings(disclosure) : null, id_token: typeof zkToken === 'string' ? zkToken : null, ...(tr.trace ? { trace: tr.trace } : {}) });
      } finally { if (wroteRs && !loginDone) await deleteSession(wroteRs).catch(() => {}); }
    },
    /** 래퍼 로그인 1단계(스펙 2026-11-20 zkwrapper §2.2) — Google 로 가기 전: 1회용 요청 키를 만들어(개인키는 꺼낼 수 없다 — CryptoKey 그대로 kv 에) Google 인가 요청의 nonce 를 낸다.
     *  패스키를 묻지 않는다(salt 가 필요 없다). 부를 때마다 새 키로 덮는다 — 앞선 키로 받은 토큰은 쓸 수 없게 된다. */
    async wrapperBegin() {
      if (!WRAP) return R(409, { reason: 'not_wrapper_mode' });
      const k = await generateRequestKey();
      dropRecover();   // 앞선 요청 키의 복구 메모·제안은 새 키와 함께 쓰지 않는다(이 창의 메모리 — 다른 창의 것이 아니다)
      // 2026-12-19(점검 B#3 — 판정 P7): 새 칸에 둔다. 다른 창이 진행 중인 요청의 키·미리 한 서명은 덮거나 지우지 않는다(그전에는 한 칸이라 동시에 한 두 흐름 가운데 하나가 wrapper_key_missing)
      await putWrapperKey(k);
      return R(200, { pkE: k.pkE, googleNonce: await wrapperNonce(k.pkE) });
    },
    /** 래퍼 로그인 2단계 — Google 에서 돌아온 뒤: 패스키(한 번) → salt → 발급 요청(가명·커밋먼트 + Google 토큰 + 요청 키의 서명, π_IdP 없음) → 세션 토큰 → π_RP.
     *  응답은 login 과 같다. 이 브라우저에 등록이 없으면(또는 예전 방식의 등록이면) 토큰의 계정으로 로컬 등록을 만든다 — 발급이 거절되면 되돌린다.
     *  요청 키는 끝나면 지운다(패스키를 취소·실패한 경우만 남긴다 — 토큰을 아직 쓰지 않았으니 창이 다시 물을 수 있다).
     *  salt: 창이 방금 만든 패스키의 값(있으면 그 로그인에 바로 쓴다 — 첫 등록에서만, 패스키를 다시 묻지 않는다). profile·recordAuid·recordAt(저장한 시각 ms): 이 브라우저의 속성 기록 — 그 기록이 이 패스키의 것일 때만 쓴다.
     *  envKey(salt 봉투 [I5]): 방금 만든 패스키의 봉투 열쇠(createPasskey 가 준 추출 불가 CryptoKey) — 복구 메모에만 둔다.
     *  409 auid_pinned(이 Google 계정은 다른 salt 에 묶였다)이고 서버에 봉투가 있으면 recover.envelopes(id·kind·credentialId)를 싣고 요청 키를 남긴다 — 창이 wrapperLoginRecover 로 이어 간다.
     *  암호문·대조값은 코어 메모리(recoverOffer)에만 둔다 [m9]. */
    async wrapperLogin(body, { idToken = null, verifiedOrigin = null, serviceName = null, policy = null, googleMs = null, profile = null, recordAuid = null, recordAt = null, salt = null, envKey = null, keys = null } = {}) {
      if (!WRAP) return R(409, { reason: 'not_wrapper_mode' });
      if (typeof idToken !== 'string' || !idToken) return R(400, { reason: 'wrapper_bad_request', detail: 'idToken(문자열) 필요' });
      if (salt !== null && !isSalt(salt)) return R(400, { reason: 'passkey_bad_salt' });
      const p = await wrapperPre(idToken, { dropStale: true }); if (p.err) return p.err;
      const { claims, wk, pub } = p;
      const uid = uidOf(pub.oidc.provider, claims.sub);
      const prev = await getReg();
      // 이 브라우저(이 패스키)는 한 Google 계정에 묶인다 — 다른 계정으로 오면 서버가 auid_taken 으로 거절할 일이라, 가기 전에 까닭을 말한다.
      // 2026-12-22(D4): 이 브라우저의 로그인 계정 목록(reg.logins — 발급·연결의 답이 고친다)으로 판정한 갈래는 _local 사유다 — 목록이 낡았을 수 있다고 말한다
      if (prev?.wrapper === true && !mineUid(prev, uid)) return R(409, { reason: 'wrapper_account_mismatch_local' });   // 2026-11-26: 연결한 계정(logins)도 이 신원의 것이다
      // 복구한 기기의 로컬 봉투도 한 계정의 salt 다(등록이 지워진 뒤에도) — 다른 계정으로는 쓰지 않는다
      const pkNow = (await kv.get('passkey')) ?? null;
      if (pkNow?.via === 'envelope' && String(pkNow.envelope?.uid) !== uid) return R(409, { reason: 'wrapper_account_mismatch' });
      let keepKey = false, pinned = null;
      try {
        return await core.withSalt(async () => {
          let created = false;
          if (prev?.wrapper !== true && salt !== null) {   // 방금 만든 패스키: 연결된 패스키가 있을 때만 그 값을 이 범위의 메모로 둔다(저장하지 않는다)
            const pkMade = (await kv.get('passkey')) ?? null;
            if (!pkMade?.credentialId) return R(409, { reason: 'passkey_setup_required' });
            // keys(2026-12-03): 그 패스키 확인에서 함께 온 금고 키·사본 열쇠 — 온전할 때만 메모로 쓴다(없으면 아래 keysNow 가 패스키를 묻는다)
            if (keysOk(keys)) { const km = await withLink({ s_u: BigInt(salt).toString(), vaultKey: keys.vaultKey, copyKey: keys.copyKey, copyMat: keys.copyMat }); saltMemo = km.s_u; keyMemo = km; }
            if (WRAP && envKey) recoverMemo = { credentialId: pkMade.credentialId, envKey, vaultKey: keys?.vaultKey ?? null, at: now() };
          }
          // 보관 사본(스펙 profile-vault R4): 로그인은 가장 최근에 저장한 속성을 반영한다. 패스키 뒤에 서버의 사본을 읽어 —
          //  · 저장만 해 둔 더 새 속성(임시 사본)이 이 브라우저의 기록보다 새것이면 그 속성으로 간다(다른 기기에서 저장했어도). 서버에 닿지 못하면 이 브라우저의 기록대로 간다.
          //  · 새 브라우저(방금 로컬 등록)는 사본의 자격증명(blind_u·C_u)까지 맞춘다 — 속성이 사본과 같으면 교체가 없어 같은 패스키의 다른 기기 세션이 산다.
          //  · 사본을 읽지 못했으면(닿지 못함·4초·열리지 않음 — "없다" 는 확인이 아니다) 서버의 사본을 덮지 않는다(검토 2026-11-28 I-1): 새 브라우저는 로그인하지 않고(빈 속성의 새 C_u 가
          //    다른 기기의 세션을 끊고 그 발급이 사본·임시 사본을 지운다), 등록된 브라우저는 이 브라우저의 기록대로 가되 그 발급에 사본을 싣지 않는다(서버가 사본·임시 사본을 그대로 둔다).
          let flowT0 = prev?.wrapper === true ? tick() : null;   // 등록된 브라우저: 패스키를 여기서 묻는다 — 그 시간을 이 로그인의 것으로 센다
          const k = await keysNow(), s = k.s_u;
          const tv = tick();
          const v = await fetchVault({ s_u: s, copyKey: k.copyKey, link: k.link });
          const vaultMs = tick() - tv;
          if (!vaultKnown(v) && prev?.wrapper !== true) return R(503, { reason: 'vault_unavailable', detail: v.reason });
          // "더 새것" 은 서버가 붙인 시각으로 견준다 — 이 브라우저의 기록 시각(recordAt)도 올릴 때 서버가 준 시각이다(기기들의 시계가 달라도 한 시계다)
          const adopt = v.ok && v.draft && (profile === null || (Number.isFinite(recordAt) && v.draft.at > recordAt)) ? v.draft : null;
          const useProfile = adopt ? adopt.normalized : profile, useAuid = adopt ? v.auid : recordAuid;
          let restored = adopt ? { record: await attrRecordBody({ schema: v.schema, auid: v.auid, normalized: adopt.normalized, attrs: adopt.attrs, s_u: s }) } : null, vaultApplied = false;
          if (prev?.wrapper !== true) {
            const made = await wrapperLocalRegister({ uid, provider: pub.oidc.provider, s_u: s, profileIn: useProfile, recordAuid: useAuid });
            if (made) return made;
            created = true;
            const got = v.ok ? await applyVault(v, { s_u: s, vaultKey: k.vaultKey, sameAttrsOnly: useProfile !== null }) : null;
            if (got) { vaultApplied = true; restored ??= got; }
          } else if (useProfile !== null) {
            const sy = await ops.syncProfileFromRecord({ recordAuid: useAuid, profile: useProfile });   // 속성 변경(W5): 그 속성으로 맞춘다 — 이번 로그인이 새 속성의 C_u 를 받는다
            if (sy.status !== 200) return sy;
          }
          let flowPre = [['vault', vaultMs]];   // 사본 읽기 왕복 — 이 로그인의 단계로 남긴다(합계에 들어간다)
          const loginOpts = () => ({ verifiedOrigin, serviceName, policy, flowPre, ...(flowT0 !== null ? { flowT0 } : {}),
            wrapper: { idToken, privateKey: wk.privateKey, pkE: wk.pkE, aud: pub.wrapperAud, googleMs, onPinned: (b) => { pinned = b; }, ...(vaultApplied && created ? { restored: 'fresh' } : {}), ...(vaultKnown(v) ? {} : { noVault: true }) } });
          let r = await ops.login(body, loginOpts());
          // 이미 등록된 브라우저인데 내 C_u 가 등록부의 것이 아니다 = 같은 패스키의 다른 기기가 속성을 바꿔 새 C_u 를 받았다. 사본의 C_u 가 그 리프와 같으면(사본은 salt 의 키로만 만든다 —
          // 서버가 꾸며 낼 수 없다) 그것으로 맞추고 한 번 더 한다. 같지 않으면 지금처럼 registry_mismatch 로 멈춘다(바꿔치기일 수 있다).
          if (!created && r.status === 403 && r.body?.reason === 'registry_mismatch' && typeof r.body.registry?.leaf === 'string') {
            const got = v.ok ? await applyVault(v, { s_u: s, vaultKey: k.vaultKey, leaf: r.body.registry.leaf }) : null;
            if (got) {
              // 맞춘 뒤에도 가장 최근에 저장한 값이 이긴다(등록된 값과 같아 위에서 바꾸지 않았던 경우): 더 새 임시 사본, 또는 그 사본(다른 기기의 로그인)보다 나중에 저장한 이 브라우저의 기록(검토 I-2)
              const mineNewer = !adopt && profile !== null && Number.isFinite(recordAt) && v.at !== null && recordAt > v.at;
              if (adopt || mineNewer) { const sy = await ops.syncProfileFromRecord({ recordAuid: adopt ? v.auid : recordAuid, profile: adopt ? adopt.normalized : profile }); if (sy.status !== 200) return sy; }
              if (!adopt) restored = mineNewer ? null : got;
              flowT0 = tick(); flowPre = [];   // 다시 하는 로그인의 시간은 여기서부터 센다(앞 시도는 합계에 넣지 않는다)
              r = await ops.login(body, loginOpts());
            }
          }
          // 창이 속성 기록(내 속성 카드)을 맞춘다 — 서비스로는 넘기지 않는다. at: 그 값의 서버 시각(임시 사본을 받은 시각, 아니면 사본의 시각) — 기록의 시각으로 쓴다
          if (r.status === 200 && restored) r.body.restoredAttr = { record: restored.record ?? null, at: adopt ? adopt.at : (v.ok ? v.at : null) };
          // 이 브라우저의 기록대로 간 로그인: 그 값이 서버의 사본에 실렸으면(사본을 읽은 로그인만 싣는다) 창이 기록의 표시를 '반영됨' 으로 바꾼다
          else if (r.status === 200 && vaultKnown(v)) r.body.attrApplied = true;
          // 발급이 거절된 첫 로그인: 방금 만든 로컬 등록을 되돌린다(서버에 없는 계정을 가리키는 등록을 남기지 않는다). 발급이 된 뒤의 실패는 남긴다.
          if (r.status !== 200 && created && (await getReg())?.pendingIdp) { await kv.del('registration'); await putSessions({}); }
          // 시연(비밀 바꾸기 — 다음 발급의 salt): 가짜 salt 라 "다른 패스키" 로 거절된 것이다 — 복구를 권하지 않고 시연 표시를 붙여 그대로 보인다
          if (r.status === 409 && r.body?.reason === 'auid_pinned' && r.body.demo) return R(409, { reason: 'auid_pinned', demo: r.body.demo });
          if (r.status === 409 && r.body?.reason === 'auid_pinned') {
            // 복구 제안(salt 봉투): 봉투가 있으면 대조값·암호문은 메모리에, 응답에는 고를 수 있게 id·kind·credentialId 만. 봉투가 없고 등록된 브라우저면 다시 할 길이 없어 요청 키도 지운다.
            const envs = Array.isArray(pinned?.envelopes) ? pinned.envelopes.filter(isEnvelope) : [];
            if (envs.length && typeof pinned.auidCheck === 'string') { recoverOffer = { auidCheck: pinned.auidCheck, envelopes: envs, uid, at: now() }; keepKey = true; }
            // 이 브라우저에 등록이 없었으면(방금 만든·고른 패스키) 요청 키를 남긴다 — 창이 그 패스키의 연결을 끊고 같은 토큰으로 다른 패스키를 다시 고를 수 있다(거절된 발급은 토큰을 쓰지 않았다)
            if (prev?.wrapper !== true) keepKey = true;
            return R(409, { reason: 'auid_pinned', recover: { envelopes: envs.map(({ id, kind, credentialId }) => ({ id, kind, credentialId })) } });
          }
          return r;
        });
      } catch (e) {
        if (typeof e?.reason === 'string' && e.reason.startsWith('passkey_')) keepKey = true;
        throw e;
      } finally { if (!keepKey) await dropWrapperKey(p.slot); }
    },
    /** 이 Google 계정에 zkIdP 계정이 있는가(2026-12-19 사용자 지시 "패스키가 있다 없다 구분도 없으면 좋겠는데") — 연결된 패스키가 없는 승인 창이 묻지 않고 만들기·고르기를 정한다.
     *  POST /cia/wrapper/has_account(요청 키에 묶인 Google 토큰 + accountDigest 서명). 토큰·요청 키를 쓰지도 지우지도 않는다 — 바로 뒤의 로그인(wrapperLogin)이 같은 것으로 발급받는다.
     *  200 { exists, backup }, 실패는 사유 그대로(닿지 못하거나 상한을 넘기면 502 cia_unavailable — 묻기만 하는 요청이라 처리됐을 수 있는 일이 없다).
     *  backup(2026-12-19 2차 K8): 다른 패스키로 발급을 청하면 복구 화면(백업)이 뜨는가 — 승인 창이 "패스키를 잃었나요" 링크를 둘지 정한다. */
    async wrapperHasAccount({ idToken = null } = {}) {
      if (!WRAP) return R(409, { reason: 'not_wrapper_mode' });
      const p = await wrapperPre(idToken); if (p.err) return p.err;
      const sig = await signDigest(p.wk.privateKey, accountDigest(p.pub.wrapperAud));
      const q = await wrapperPost('/cia/wrapper/has_account', { id_token: idToken, pk_e: p.wk.pkE, sig }); if (q.err) return q.err;
      const { exists, backup, disabled } = q.r.body ?? {};
      return typeof exists === 'boolean' && typeof backup === 'boolean' ? R(200, { exists, backup, ...(disabled === true ? { disabled: true } : {}) }) : R(502, { reason: 'cia_unavailable', detail: 'exists·backup 이 없는 답' });   // disabled: 폐기된 계정(판정 S23)
    },
    /** zkLogin 방식의 1단계(승인 창이 Google 로 가기 전) — zklFront 의 검사만. 패스키를 묻지 않는다. 통과면 200 { ok: true }. */
    async zklPrecheck(body, { verifiedOrigin = null } = {}) {
      const f = await zklFront(body, verifiedOrigin);
      return f.err ?? R(200, { ok: true });
    },
    /** zkLogin 방식(스펙 2026-12-13 zkl-style-login §6, 래퍼만) — Google 에서 돌아온 뒤: zklFront → 패스키 한 번(salt·연결 열쇠) → POST /cia/wrapper/zkl_token
     *  (요청 키의 서명 zkwrapper|zkl|… + 연결 열쇠의 서명 op 'zkl' — 발급과 같은 결속) → 받은 세션 토큰의 zkl_style·aud(= arid)·nonce(= r_s)·iss(= zkIdP 주소)·sub(= zklSub(auid))를
     *  대조하고(다르면 502 zkl_token_mismatch — 내보내지 않는다) → PPID' = zklPpid({ iss, aud: arid, sub, salt: zklSalt(s_u) }). 증명은 없다(U2).
     *  지갑의 sessions·registration·사본·증명 기록·증명 캐시를 쓰지 않고 "서비스 하나에 세션 하나" 도 쓰지 않는다(D13) — 요청 키만 지운다(패스키 취소면 남긴다 — 같은 창에서 다시).
     *  zkIdP 의 거절(계정 없음·폐기·다른 패스키 auid_pinned — 봉투 없는 답이라 복구로 잇지 않는다·모르는 서비스)은 사유 그대로. 응답 { id_token, ppid, sub, timings }. */
    async zklLogin(body, { idToken = null, verifiedOrigin = null, googleMs = null } = {}) {
      const f = await zklFront(body, verifiedOrigin); if (f.err) return f.err;
      if (typeof idToken !== 'string' || !idToken) return R(400, { reason: 'wrapper_bad_request', detail: 'idToken(문자열) 필요' });
      const p = await wrapperPre(idToken, { dropStale: true }); if (p.err) return p.err;
      const { wk, pub } = p, reg = f.reg;
      if (!mineUid(reg, p.uid)) return R(409, { reason: 'wrapper_account_mismatch_local' });
      const aud = pub.wrapperAud, arid = BigInt(body.arid).toString(), nonce = body.r_s, auid = BigInt(reg.auid).toString();
      let keepKey = false;
      try {
        return await core.withSalt(async () => {
          const tp = tick();
          const k = await keysNow();   // 등록의 auid 와 맞지 않는 패스키면 여기서 passkey_mismatch(deriveNow)
          const passkeyMs = tick() - tp;
          const key = (await wrapperNonce(wk.pkE)).slice(WRAPPER_PREFIX.length);
          const req = { id_token: idToken, pk_e: wk.pkE, sig: await signDigest(wk.privateKey, zklTokenDigest({ aud, auid, arid, nonce })), auid, arid, nonce,
            link_sig: await signLinkProof(k.link, { op: 'zkl', auid, key }, aud) };
          const tt = tick();
          const q = await wrapperPost('/cia/wrapper/zkl_token', req); if (q.err) return q.err;
          const tokenMs = tick() - tt;
          const tok = q.r.body?.id_token;
          let pl = null;
          try { pl = typeof tok === 'string' ? jwtPayload(tok) : null; } catch { pl = null; }
          const sub = (await zklSub(auid)).toString();
          const off = !pl ? 'token' : pl.zkl_style !== true ? 'zkl_style' : pl.aud !== arid ? 'aud' : pl.nonce !== nonce ? 'nonce' : pl.iss !== aud ? 'iss'
            : pl.sub !== sub || q.r.body?.sub !== sub ? 'sub' : null;
          if (off) return R(502, { reason: 'zkl_token_mismatch', detail: off });
          const tz = tick();
          const ppidZ = (await zklPpid({ iss: pl.iss, aud: arid, sub, salt: await zklSalt(BigInt(k.s_u)) })).toString();
          const ppidMs = tick() - tz;
          const ms = (v) => Math.round(v * 1000) / 1000;
          return R(200, { id_token: tok, ppid: ppidZ, sub, timings: { googleMs: Number.isFinite(googleMs) ? googleMs : null, passkeyMs: ms(passkeyMs), tokenMs: ms(tokenMs), ppidMs: ms(ppidMs) } });
        });
      } catch (e) {
        if (typeof e?.reason === 'string' && e.reason.startsWith('passkey_')) keepKey = true;
        throw e;
      } finally { if (!keepKey) await dropWrapperKey(p.slot); }
    },
    /** salt 봉투 복구(계획 2026-11-24 salt-envelope Task 4) — wrapperLogin 이 409 auid_pinned 를 받은 뒤 **같은 요청 키·같은 Google 토큰** 으로: 백업 봉투를 열어 계정의 salt 를
     *  되찾고(서버가 준 대조값과 맞을 때만 — 아니면 발급을 보내지 않는다 [I1]), 이 기기 패스키로 잠근 기기 봉투를 실어 다시 발급받는다 [I8]. 응답은 login 과 같다.
     *  envelopeId: 고른 봉투. 복구 메모의 패스키(첫 시도에 고른 패스키)가 어떤 봉투의 credential 이면 그 봉투를 다시 묻지 않고 열고, 새 봉투도 만들지 않는다 —
     *  그 봉투가 이 기기의 로컬 사본이 된다 [I4]. code: 복구 코드 봉투의 코드(저장하지 않는다).
     *  로컬 사본(kv passkey 의 via:'envelope')은 대조가 맞은 뒤 발급을 보내기 전에 쓴다(최종 검토 I-2 — 발급 뒤 login 이 던지거나 창이 닫혀도 이 기기가 막히지 않게).
     *  발급이 받아들여지지 않고 실패하면 방금 만든 로컬 등록을 되돌리고 요청 키는 남긴다 — 10분 안에 같은 화면에서 다시 할 수 있다 [m2]. 토큰을 이미 썼거나 계정이 폐기됐으면 키·메모를 지운다. */
    async wrapperLoginRecover(body, { idToken = null, verifiedOrigin = null, serviceName = null, policy = null, envelopeId = null, code = null } = {}) {
      if (!WRAP) return R(409, { reason: 'not_wrapper_mode' });
      if (typeof idToken !== 'string' || !idToken) return R(400, { reason: 'wrapper_bad_request', detail: 'idToken(문자열) 필요' });
      const p = await wrapperPre(idToken, { dropStale: true }); if (p.err) return p.err;
      const { claims, wk, pub } = p;
      const uid = uidOf(pub.oidc.provider, claims.sub);
      // 제안·메모는 이 토큰의 계정·이 기기의 연결된 패스키 것이어야 한다 — 아니면(창을 새로 열었다 등) 처음부터 다시 한다. 패스키를 묻기 전에 거른다.
      const offer = liveMemo(recoverOffer), memo = liveMemo(recoverMemo);
      const pk = (await kv.get('passkey')) ?? null;
      if (!offer || offer.uid !== uid || !memo || !pk?.credentialId || memo.credentialId !== pk.credentialId) return R(409, { reason: 'recover_offer_missing' });
      const prev = await getReg();
      if (prev?.wrapper === true && String(prev.uid) !== uid) return R(409, { reason: 'wrapper_account_mismatch' });
      // 1. 봉투와 열쇠 [I4]: 첫 시도의 패스키가 곧 백업이면 그 열쇠로. 아니면 고른 봉투 — 패스키 봉투는 그 credential 의 패스키에서, 코드 봉투는 코드에서.
      const own = offer.envelopes.find((e) => e.credentialId !== null && e.credentialId === memo.credentialId) ?? null;
      const env = own ?? offer.envelopes.find((e) => e.id === envelopeId) ?? null;
      if (!env) return R(404, { reason: 'envelope_unknown' });
      // 이 기기의 금고 키는 이 기기 패스키의 것이다(memo.vaultKey) — 없으면(둘째 PRF 출력을 주지 않는 인증기) 쓸 수 없다. 백업 패스키를 묻기 전에 거른다(리뷰 2026-12-03 I-3)
      if (!memo.vaultKey) return R(409, { reason: 'passkey_vault_unsupported' });
      let key, derived = null;
      if (own) key = memo.envKey;
      else if (env.kind === 'code') {
        try { key = await envKeyFromCode(code); }
        catch (e) { if (typeof e?.reason === 'string' && e.reason.startsWith('recovery_code_')) return R(400, { reason: e.reason }); throw e; }
      } else {
        const td = tick();
        const d = await passkey.derive({ credentialId: env.credentialId, vault: false });   // 백업 패스키에서는 봉투 열쇠(첫 PRF 출력)만 쓴다 — 둘째 출력을 요구하지 않는다
        derived = { ms: tick() - td, t0: td, timing: d?.timing ?? null };
        if (d?.credentialId !== env.credentialId) return R(409, { reason: 'envelope_credential_mismatch' });
        if (!d.envKey) return R(409, { reason: 'envelope_open_failed' });
        key = d.envKey;
      }
      // 2. 열고 대조한다 — 다른 계정·다른 봉투의 암호문(AAD 가 다르다)이나 틀린 열쇠면 envelope_open_failed, 계정의 auid 가 아니면 recover_auid_mismatch. 둘 다 발급 전이다.
      let s_u, copyMat;
      try { ({ s_u, copyMat } = splitSalt(await openSalt({ key, ct: env.ct, uid, id: env.id, kind: env.kind, credentialId: env.credentialId }))); }
      catch (e) { if (e?.reason === 'envelope_open_failed') return R(409, { reason: e.reason }); throw e; }
      if (!isSalt(s_u)) return R(409, { reason: 'envelope_open_failed' });
      // 사본 열쇠(2026-12-03 §9.3 가): 봉투에 실린 재료로 — 잃은 패스키와 같은 열쇠라 속성·blind_u 가 돌아온다.
      // 옛 봉투(salt 만)로는 복구하지 않는다(리뷰 2026-12-03 C-1): 재료를 지어내 발급하면 서버의 사본을 원래 패스키가 열 수 없는 열쇠로 덮어, 그 패스키의 기기들이 잠긴다. 아무것도 바꾸지 않고 멈춘다.
      if (copyMat === null) return R(409, { reason: 'envelope_outdated' });
      const rkeys = await withLink({ vaultKey: memo.vaultKey, copyKey: await copyKeyFromMat(copyMat), copyMat });   // 연결 열쇠도 같은 재료에서 — 원래 기기와 같은 열쇠다
      s_u = BigInt(s_u).toString();
      if ((await auidCheckOf(uid, (await auidOf({ s_u: BigInt(s_u) })).toString())) !== offer.auidCheck) return R(409, { reason: 'recover_auid_mismatch' });
      // 3. 이 기기의 사본 [I8]: I4 면 그 백업 봉투 그대로, 아니면 이 기기 패스키의 열쇠로 새 기기 봉투(발급 본문에 실려 서버에도 남는다).
      let envelope = null, local;
      if (own) local = { id: env.id, kind: env.kind, ct: env.ct, uid };
      else {
        const id = newEnvelopeId();
        const ct = await sealSalt({ key: memo.envKey, s_u, copyMat, uid, id, kind: 'device', credentialId: memo.credentialId });
        envelope = { id, kind: 'device', credentialId: memo.credentialId, ct };
        local = { id, kind: 'device', ct, uid };
      }
      // 4. 로컬 사본은 발급을 보내기 **전에** 쓴다(최종 검토 I-2) — 사본의 salt 는 위에서 대조까지 맞춘 값이라 발급의 결과와 관계없이 맞다.
      // 발급이 받아들여진 뒤 login 이 던지거나(증명 중 창이 닫힘 — 서비스 창은 300초에 닫는다) 받아들여지지 않아도, 이 기기의 다음 wrapperLogin 은 이 사본으로 된다
      // (등록이 없으면 saltNow 가 사본의 uid 로 연다). 목록 메타(암호문 없음)도 함께: 제안의 봉투 + 이 기기 봉투(같은 credential 의 옛 기기 봉투는 서버가 바꿔 넣는다).
      await kv.set('passkey', { ...pk, via: 'envelope', envelope: local });
      const meta = offer.envelopes.filter((e) => !(envelope && e.kind === 'device' && e.credentialId === envelope.credentialId)).map(({ id, kind, credentialId }) => ({ id, kind, credentialId, createdAt: null }));
      if (envelope) meta.push({ id: envelope.id, kind: 'device', credentialId: envelope.credentialId, createdAt: null });
      await kv.set('envelopes', meta);
      let registered = false, r = null;
      try {
        r = await core.withSalt(async () => {
          // 보관 사본(스펙 profile-vault R4 — 2026-11-29 점검 M1): 복구한 기기도 새 브라우저다. wrapperLogin 의 새 브라우저와 같게 간다 — 사본을 읽어 속성·자격증명(blind_u·C_u)을 맞추고,
          // 저장만 해 둔 임시 사본이 있으면 그 속성으로. 읽지 못했으면 로그인하지 않는다(빈 속성의 새 C_u 가 다른 기기의 세션을 끊고, 그 발급이 사본·임시 사본을 덮는다).
          // 이때도 위에서 쓴 로컬 사본은 남아, 다음 로그인은 이 기기 패스키 하나로 된다.
          const tv = tick();
          const v = await fetchVault({ s_u, copyKey: rkeys.copyKey, link: rkeys.link });
          const vaultMs = tick() - tv;
          if (!vaultKnown(v)) return R(503, { reason: 'vault_unavailable', detail: v.reason });
          const adopt = v.ok && v.draft ? v.draft : null;
          const made = await wrapperLocalRegister({ uid, provider: pub.oidc.provider, s_u, ...(adopt ? { profileIn: adopt.normalized, recordAuid: v.auid } : {}) });
          if (made) return made;
          registered = true;
          saltMemo = s_u; keyMemo = { s_u, ...rkeys };
          if (derived) scopeDerive = derived;   // 로그인 기록의 passkey 단계 = 백업 패스키를 물은 시간
          const got = v.ok ? await applyVault(v, { s_u, vaultKey: rkeys.vaultKey, sameAttrsOnly: adopt !== null }) : null;
          const restored = adopt ? { record: await attrRecordBody({ schema: v.schema, auid: v.auid, normalized: adopt.normalized, attrs: adopt.attrs, s_u }) } : got;
          const lr = await ops.login(body, { verifiedOrigin, serviceName, policy, flowPre: [['vault', vaultMs]], wrapper: { idToken, privateKey: wk.privateKey, pkE: wk.pkE, aud: pub.wrapperAud, ...(envelope ? { envelope } : {}), ...(got ? { restored: 'fresh' } : {}) } });
          if (lr.status === 200 && restored) lr.body.restoredAttr = { record: restored.record ?? null, at: adopt ? adopt.at : (v.ok ? v.at : null) };
          return lr;
        });
        return r;
      } finally {
        // 발급이 받아들여졌는가 — issueSession 이 200 을 받으면 방금 쓴 등록의 pendingIdp 를 내린다. 그 뒤 단계(게시 대기·증명)가 실패하거나 던져도 서버는 계정을 받았다:
        // 등록을 남기고, 토큰은 쓰였으니 요청 키·메모를 지운다. 받아들여지지 않았으면(던진 경우 포함) 방금 쓴 등록을 되돌리고 요청 키는 남긴다 [m2] —
        // 같은 토큰으로는 다시 해도 안 되는 실패(wrapper_token_used·account_disabled)만 지운다.
        const accepted = registered && (await getReg())?.pendingIdp === false;
        if (registered && !accepted) { await kv.del('registration'); await putSessions({}); }
        if (accepted || r?.body?.reason === 'wrapper_token_used' || r?.body?.reason === 'account_disabled') await dropWrapperKey(p.slot);
      }
    },
    /** 에이전트 POST /wallet/revalidate 의 등가(origin 은 Origin 헤더 자리 — 팝업이 event.origin 을 넘긴다). */
    async revalidate({ r_s, skipSync = false, arid = null, origin = null, onStep = null } = {}) {
      if (!isDec(r_s)) return R(400, { error: 'r_s 필요' });
      const rsKey = BigInt(r_s).toString();
      const s = (await getSessions())[rsKey];
      if (!s || !sessionMatches(s, origin, arid)) return R(404, { reason: 'no_session' });
      if (chainMissing()) return R(503, { reason: 'chain_unavailable', detail: chainMissing() });
      // 래퍼(2026-12-14 셀프 피드백 3 F4): 이 세션을 만든 자격증명이 캐노니컬 등록부에서 내려갔으면(속성 저장·계정 폐기) 패스키를 묻기 전에 revoked 로 끝낸다 — 판정은 공개 값뿐이고
      // (등록의 auid·세션의 Cf_u·slot, 캐노니컬 트리). 결과는 그전과 같다(proveSession 이 같은 판정으로 revoked — 증명을 만들지 않는다). 2026-12-18 부터 세션은 지우지 않는다.
      // 리프가 그대로이거나(정직한 경합) 가리지 못하면(체인을 못 읽음·슬롯 모름) 아래 보통 길 — 패스키 한 번.
      if (WRAP) {
        let gone = null;
        const pubReg = await getReg();
        try { gone = await sessionLeafGone(await chain.canonicalRegistry(), pubReg, s); } catch { gone = null; }
        if (gone === true) return R(403, { reason: 'revoked', timings: { syncMs: 0, issueMs: 0, proveMs: 0 } });
        // 2026-12-15(재검토 N2): cred_pending 도 공개 값으로 패스키 전에 안다 — 아래 login_predicate_missing 이 먼저인 옛 레코드와 skipSync 는 그 길 그대로 둔다(결과를 바꾸지 않는다)
        const predMissing = s.loginPredicate === undefined && Object.keys(proofCachesOf(s)).some((k) => k !== '0');
        if (!skipSync && !predMissing && credPendingPublic(pubReg, s, gone)) {
          // 2026-12-15(후속 G3 b): 끝낸 세션이면 cred_pending 이 아니라 끝낸 세션의 다시 확인이 하는 그대로(revoked_session — 2026-12-18 부터 세션은 지우지 않는다) — 계정의 sessionBound 는 공개 값이라 패스키가 필요 없다.
          // 못 읽으면 지금처럼 cred_pending(새 실패를 만들지 않는다)
          if ((await sessionEndedPublic(s)) === true) return R(403, { reason: 'revoked_session', timings: { syncMs: 0, issueMs: 0, proveMs: 0 } });
          return R(409, { reason: 'cred_pending', timings: { syncMs: 0, issueMs: 0, proveMs: 0 } });
        }
      }
      // onStep(선택, 래퍼만): 'passkey' — 패스키를 묻기 직전(승인 창의 진행 줄). 던져도 동작은 계속한다.
      if (WRAP && typeof onStep === 'function') { try { onStep('passkey'); } catch { /* 화면의 표시일 뿐이다 */ } }
      // 세션키·비밀이 필요하다 — 동기화(전체 재생) 전에 잠김을 본다.
      const src = await source();
      if (src === null) return R(409, { reason: 'not_registered' });
      if (src === 'locked') return LOCKED();
      const timings = { syncMs: 0, issueMs: 0, proveMs: 0 };
      // 시연용: 동기화를 건너뛰고 이 세션의 마지막 π 를 그 regRoot 그대로 재제출한다(RP 의 stale_registry_root 거절을 보이기 위해).
      // 에이전트는 프로세스 메모리의 lastSync 로 캐시 항목을 찾았지만, web 모드에서는 RP 동작마다 새 팝업 페이지가 열려 lastSync 가 늘 비어 있다 —
      // 그래서 kv(IndexedDB)에 남은 세션의 π 캐시를 쓴다. 술어별 칸 가운데 가장 최근에 만든 것(로그인 증명의 칸만 — 거래 증명의 칸 txProof 는 서비스에 내지 않는다, 2026-12-25).
      if (skipSync) {
        const pc = latestProofCache(s);
        if (!pc) return R(409, { reason: 'no_cached_proof' });
        const priv = await sessionKeyOf(rsKey, src.keys);
        if (!priv) return R(404, { reason: 'no_session' });
        const sig = await signChallenge(new ethers.Wallet(priv), rsKey);
        return R(200, { proof: pc.proof, publicSignals: pc.publicSignals, sig, pk_i: s.pk_i, r_s: rsKey, regRoot: pc.regRoot, cacheHit: true, timings });
      }
      // 래퍼(2026-12-12 후속, 조정자 결정 — 에이전트의 리뷰 C-I1 과 같은 설계): 로그인 때 증명한 술어를 지금 속성으로 다시 맞춰 싣는다 — 속성이 그대로면 조건 서비스의 술어 검사를
      // 통과하고, 더는 만들 수 없으면(속성이 바뀜) 술어 없이 내 서비스가 predicate_unmet 으로 답하게 둔다(그때는 그 문장이 참이다). 술어는 이 세션 레코드에서만 온다 —
      // 요청(서비스 화면)이 주는 술어는 받지 않는다. 이 변경 전에 만든 래퍼 세션(loginPredicate 칸이 없다)인데 술어 칸의 증명이 있으면 같은 술어를 다시 만들 수 없다 —
      // "조건을 만족하지 않는다" 는 거짓이 되므로 login_predicate_missing(다시 로그인)으로 답한다. 다른 방식은 지금 그대로 술어 없이 증명한다.
      let disclosure = null;
      if (WRAP) {
        const lp = s.loginPredicate;
        if (lp === undefined && Object.keys(proofCachesOf(s)).some((k) => k !== '0')) return R(409, { reason: 'login_predicate_missing' });
        if (lp && (lp.disclose || lp.set)) {
          try { const attrs = ((await getReg())?.attrs ?? []).map(BigInt); disclosure = { ...normalizeDisclosure(lp.disclose ?? null, attrs), ...(await normalizeSet(lp.set ?? null, attrs)) }; }
          catch { disclosure = null; }
        }
      }
      const t = now();
      let synced;
      try { synced = await chain.syncAll(); }
      catch (e) { return R(503, { reason: 'chain_unavailable', detail: e.message }); }
      timings.syncMs = now() - t;
      lastSync = syncSnapshot(synced);
      // 유효 블록이 지났는지는 보지 않는다(2026-12-10 스펙 §15.2) — 서비스의 재검증이 expired 로 거절한다. 끝낸 세션은 아래 proveSession 이 계정의 sessionBound 로 닫는다.
      try {
        let out = await proveSession(rsKey, synced, timings, disclosure, src);
        // 시연(가짜 서명): login 과 같다 — 다음 1회만 임의 키로 서명한다.
        const fakeSig = await takeOverride('fake_sig');
        if (fakeSig) out = { ...out, sig: await signChallenge(ethers.Wallet.createRandom(), rsKey), demo: 'override:fake_sig' };
        return R(200, { ...out, timings });
      } catch (e) {
        const mapped = await sessionProofFailure(e, rsKey, timings);
        if (mapped) return mapped;
        if (e.reason === 'no_session') return R(404, { reason: 'no_session', timings });
        throw e;
      }
    },
    /** 에이전트 POST /wallet/request 의 등가 — 세션 안 후속 요청에 세션키로 서명한다(메시지 = `${r_s}:${body}`). */
    async request({ r_s, body, arid = null, origin = null } = {}) {
      if (!isDec(r_s) || typeof body !== 'string') return R(400, { error: 'r_s, body(string) 필요' });
      const rsKey = BigInt(r_s).toString();
      const s = (await getSessions())[rsKey];
      if (!s || !sessionMatches(s, origin, arid)) return R(404, { reason: 'no_session' });
      if (!WRAP && !(await vault.key())) return LOCKED();
      const priv = await sessionKeyOf(rsKey);   // 래퍼: 세션 키를 읽으려면 패스키를 확인한다(금고 키가 저장소에 없다)
      if (!priv) return R(404, { reason: 'no_session' });
      const sig = await signSessionRequest(new ethers.Wallet(priv), BigInt(r_s), body);
      return R(200, { sig, pk_i: s.pk_i });
    },
    /** 에이전트 buildExecute + POST /wallet/tx/prepare 의 등가: 검증 → 동기화 → π(캐시) → 지갑 주소·nonce → 세션키 서명 → execute calldata.
     *  보내는 것은 RP 의 릴레이(계획 R6)다 — 에이전트의 /wallet/tx(provider.getSigner 경로)는 없다. */
    async prepareTx(body) {
      const { r_s, to, value = '0', data = '0x', disclose = null, set = null } = body ?? {};
      if (!isDec(r_s) || !isAddr(to) || !isDec(value) || typeof data !== 'string' || !/^0x([0-9a-fA-F]{2})*$/.test(data)) {
        return R(400, { error: 'r_s, to(주소), value(wei 10진, 선택), data(hex, 선택) 필요' });
      }
      // 2026-12-25: 거래에는 속성 조건을 싣지 않는다 — 거래 증명 π_tx 에 그 칸이 없다(체인 위 속성 공개를 뺐다, 사용자 결정). 조건을 실은 요청은 조용히 버리지 않고 사유로 끝낸다
      if (disclose !== null || set !== null) return R(400, { reason: 'tx_disclosure_removed' });
      // uint256 밖의 금액(2026-12-19 점검 B#13 — 판정 P6)은 거래로 만들 수 없다 — 패스키를 묻기 전에 bad_amount(그전에는 서명·인코딩에서 던져 500 internal). 잔액 초과는 막지 않는다(체인이 거절한다)
      if (BigInt(value) >= 2n ** 256n) return R(400, { reason: 'bad_amount', detail: 'value 는 uint256 범위(2^256 미만)여야 한다' });
      const rsKey = BigInt(r_s).toString();
      const s = (await getSessions())[rsKey];
      if (!s) return R(404, { reason: 'no_session' });
      if (!s.factoryAddress) return R(409, { reason: 'no_factory', detail: '서비스가 로그인 때 factoryAddress 를 주지 않았다' });
      if (chainMissing()) return R(503, { reason: 'chain_unavailable', detail: chainMissing() });
      const pubReg = await getReg();
      if (!pubReg) return R(409, { reason: 'not_registered' });
      // 2026-12-15(재검토 N2): 자격증명 기록만 바뀌고 이 세션의 리프가 캐노니컬에 그대로면(cred_pending) 패스키를 묻기 전에 끝낸다 — proveSession 이 같은 판정으로 같은 409 를 낸다.
      // 등록부는 기록이 세션의 것과 다를 때만 읽는다 — 정직한 세션의 거래 준비는 읽기가 늘지 않는다
      if (WRAP && credPendingPublic(pubReg, s, false)) {
        let gone = null;
        try { gone = await sessionLeafGone(await chain.canonicalRegistry(), pubReg, s); } catch { gone = null; }
        if (credPendingPublic(pubReg, s, gone)) return R(409, { reason: 'cred_pending', timings: { syncMs: 0, issueMs: 0, proveMs: 0, txMs: 0 } });
      }
      // 2026-12-15(후속 G3 a): 이 세션의 자격증명이 캐노니컬 등록부에서 내려갔는데 보낼 옛 증명(캐시)이 하나도 없으면 proveSession 은 staleSessionProof(캐시 없음 → null)를 거쳐
      // revoked 로 답한다 — 그것도 공개 값(등록의 기록·세션의 Cf_u·slot, 캐노니컬 트리)으로 패스키 전에 끝낸다(2026-12-18 부터 세션은 지우지 않는다). 등록부는 거래 증명 캐시가 없을 때만 읽는다(정직한 세션은 로그인 때 만든 거래 증명이 있다 — 2026-12-25).
      // 기록이 세션의 것과 같은데 세션의 슬롯이 등록의 슬롯과 다르면 proveSession 은 등록의 슬롯을 보므로 그 길에 둔다(같은 판정이 아닐 수 있다)
      if (WRAP && !s.txProof) {
        const sameRec = (pubReg.userCred?.Cf_u ?? null) === (s.credential?.Cf_u ?? null);
        const sSlot = Number.isInteger(s.credential?.slot) && s.credential.slot >= 0 ? s.credential.slot : pubReg.slot;
        if (!sameRec || sSlot === pubReg.slot) {
          let gone = null;
          try { gone = await sessionLeafGone(await chain.canonicalRegistry(), pubReg, s); } catch { gone = null; }
          if (gone === true) return R(403, { reason: 'revoked', timings: { syncMs: 0, issueMs: 0, proveMs: 0, txMs: 0 } });
        }
      }
      // 세션키·비밀이 필요하다 — 동기화(전체 재생) 전에 잠김을 본다.
      const src = await source();
      if (src === null) return R(409, { reason: 'not_registered' });
      if (src === 'locked') return LOCKED();
      const timings = { syncMs: 0, issueMs: 0, proveMs: 0, txMs: 0 };
      const t = now();
      let synced;
      try { synced = await chain.syncAll(); }
      catch (e) { return R(503, { reason: 'chain_unavailable', detail: e.message }); }
      timings.syncMs = now() - t;
      lastSync = syncSnapshot(synced);
      // 끝냈거나 유효 블록이 지난 세션도 미리 거절하지 않는다(2026-12-10 스펙 §15.2) — 그 거래는 계정이 SessionBounded·Expired 로 거절하고, recordTx 가 그 사유를 가린다(2026-12-18 부터 세션은 지우지 않는다 —
      // 다시 보내면 중계가 새 거래로 보내고(2026-12-20 9부 M3) recordTx 가 같은 사유를 다시 가린다).
      // 지갑 주소·nonce — nonce 는 세션 키 서명(payload)만 묶는다. π 는 nonce 를 싣지 않아(스펙 no-rcl §4) 로그인 때의 π 를 등록부 root 가 같은 동안 그대로 쓴다.
      // 아직 배포 전이면 nonce 는 0(uint256 기본값) — 릴레이가 배포 트랜잭션을 먼저 보낸 뒤 execute 가 이 nonce 로 들어간다
      // 상한(2026-12-19 L18): syncAll 은 지났는데 이 읽기 하나가 답하지 않는 체인에서 끝없이 기다리지 않게 — 넘기거나 실패하면 503 chain_unavailable(아직 아무것도 서명·전송하지 않았다)
      let walletAddr, deployNeeded, nonce;
      try {
        ({ walletAddr, deployNeeded, nonce } = await bounded((async () => {
          const w = await chain.factory(s.factoryAddress).computeAddress(BigInt(s.PPID));
          const fresh = (await provider.getCode(w)) === '0x';
          return { walletAddr: w, deployNeeded: fresh, nonce: fresh ? 0n : await walletAt(w, provider).nonce() };
        })(), CHAIN_READ_MS));
      } catch (e) { return R(503, { reason: 'chain_unavailable', detail: e?.shortMessage ?? e?.message, timings }); }
      let proved;
      try { proved = await proveSession(rsKey, synced, timings, null, src, 'tx'); }   // 거래 증명 π_tx — regRoot 가 같으면 캐시(로그인 때 만든 것), 아니면 다시 증명
      catch (e) {
        const mapped = await sessionProofFailure(e, rsKey, timings);
        if (mapped) return mapped;
        if (e.reason === 'no_session') return R(404, { reason: 'no_session', timings });
        throw e;
      }
      // 받는 주소(2026-10-16): 대소문자 체크섬(EIP-55)이 안 맞는 입력도 받는다 — 같은 바이트이므로 소문자로 내려 정규형으로 만든다(틀린 글자는 isAddr 가 먼저 걸러낸다).
      const payload = { to: normalizeAddr(to), value: BigInt(value), data, nonce };
      // 시연(가짜 서명, 사용자 요청 2026-10-14): 세션키 대신 임의 키로 서명한다 — 컨트랙트의 _recover 가 복원한 주소가 pub[2](pk_i)와 달라
      // BadSignature 로 거절한다. proveSession 의 signChallenge 가 아니라 여기서 따로 take 하는 이유는 그쪽 sig(세션 챌린지 서명)는 이 경로에서
      // 쓰지 않기 때문이다 — 거기서 소비되면 실제로 보내는 이 서명은 멀쩡한 채로 나간다.
      const fakeSig = await takeOverride('fake_sig');
      const priv = fakeSig ? null : await sessionKeyOf(rsKey, src.keys);
      if (!fakeSig && !priv) return R(404, { reason: 'no_session', timings });
      const signer = fakeSig ? ethers.Wallet.createRandom() : new ethers.Wallet(priv);
      // 다이제스트의 성명 쪽 두 필드(max_height·allowAgent)는 이번에 붙일 π 의 공개 입력에서 그대로 가져온다(2026-09-25 리뷰 A-2) — 옛 증명 거래(proved.stale)도 실은 증명의 것이다.
      const sig = signPayload(signer, { chainId: await chain.chainId(), wallet: walletAddr, ...payload, ...statementDigestFields(proved.publicSignals) });
      const { a, b, c, pub } = await proofToCalldata(proved.proof, proved.publicSignals);
      // demo: fake_proof 는 proveSession 이 이미 proved.demo 로 알려줬고, fake_sig 는 여기서 막 소비했다 — 둘은 같은 요청에서 동시에 일어날 수 없다.
      const demo = proved.demo ?? (fakeSig ? 'override:fake_sig' : undefined);
      return R(200, {
        walletAddr, factoryAddress: s.factoryAddress, deployNeeded,
        deployCalldata: deployNeeded ? factoryInterface.encodeFunctionData('deploy', [BigInt(s.PPID)]) : null,
        calldata: walletInterface.encodeFunctionData('execute', [payload, sig, a, b, c, pub]),
        nonce: nonce.toString(),
        cacheHit: proved.cacheHit, regRoot: proved.regRoot, timings, ...(demo ? { demo } : {}), ...(proved.race ? { race: proved.race } : {}),
        // 내려간 자격증명의 세션(2026-12-11): 옛 증명을 실은 거래 — 계정이 이 이름으로 거절한다. 서비스 중계는 이 표시가 있을 때만 그 거절 거래를 체인으로 보낸다(스펙 §6)
        ...(proved.stale ? { expectReject: proved.stale } : {}),
      });
    },
    /** 에이전트 POST /wallet/tx/record 의 등가 — 릴레이가 보낸 execute 의 영수증을 provider 로 읽어 파싱한다. 아직 없으면 202 { pending:true }
     *  (기다리지 않는다 — 화면이 다시 부른다). 처음 보는 txHash 면 txs 에 한 번 남긴다(health 의 txs 가 다시 읽기를 넘긴다 — disclosedTxs 는 2026-12-25 부터 늘 0 이다).
     *  2026-12-10(스펙 §15.2): 되돌려진 거래(status 0)면 체인을 직접 읽어 사유를 가린다 — 그 세션 키의 sessionBound 가 0 이 아니면 'SessionBounded'(+ atNonce),
     *  아니면 영수증의 블록이 세션의 max_height 를 넘었으면 'Expired'(+ maxHeight), 아니면 그 거래가 StaleRegistryRoot 로 되돌려졌고 이 세션의 자격증명이 캐노니컬 등록부에 없으면
     *  'StaleRegistryRoot'(2026-12-11 — staleRejection; 2026-12-22 D3 부터 정직한 경합의 실패(내 리프가 그대로)도 'StaleRegistryRoot' + staleRaced: true — 그전에는 null), 모두 아니면 null. 호출 데이터의 세션 키가 이 세션의 것이 아니면(같은 계정의 다른 세션) 늘 null.
     *  sessionBound 를 못 읽으면 사유를 가리지 않는다(null) — 다시 부르면 그때 가린다.
     *  2026-12-18(사용자 지시 "멋대로 로그아웃하지 말고 로그아웃 버튼 누르기 전에는 항상 로그인 상태 유지"): 래퍼 방식은 거절된 거래를 보고 세션·세션 키·π 캐시를 지우던 것(sessionRemoved)을 없앴다 —
     *  세션은 남고, 같은 세션으로 다시 보내면 중계가 새 거래로 보내 이 함수가 그 영수증으로 같은 사유를 다시 답한다. 다른 방식은 지금처럼 지우고 sessionRemoved 를 싣는다.
     *  2026-12-20(9부 M7, 래퍼만): 중계가 컨트랙트의 어떤 거절이든 체인에 내므로, 되돌려진 이 세션의 거래는 먼저 그 블록 상태에 다시 걸어 이름을 읽는다 — 세 이름 밖이면 그 이름(InvalidProof·
     *  BadSignature·NonceMismatch·WrongWallet …), 세 이름이면 위의 판정, 어느 것으로도 가리지 못하면 'unknown'(counter 를 못 읽었으면 지금처럼 null).
     *  응답에는 늘 rejected(그 밖의 거래는 null)가 있고, 되돌려진 거래는 ok: false 다. 보낸 거래 기록(txs)의 항목에도 rejected 를 남긴다. */
    async recordTx({ r_s, txHash } = {}) {
      if (!isDec(r_s) || typeof txHash !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(txHash)) return R(400, { error: 'r_s, txHash(32바이트 hex) 필요' });
      const rsKey = BigInt(r_s).toString();
      const s = (await getSessions())[rsKey];
      if (!s) return R(404, { reason: 'no_session' });
      if (!s.factoryAddress) return R(409, { reason: 'no_factory' });
      // 체인 읽기는 상한 안에서(2026-12-19 L9): 답 없는 RPC 에서 끝없이 기다리지 않고 503 chain_unavailable(다시 부르면 그때 읽는다). 그 밖의 오류는 지금처럼
      let walletAddr, receipt, tx;
      try {
        walletAddr = await bounded(chain.factory(s.factoryAddress).computeAddress(BigInt(s.PPID)), CHAIN_READ_MS);
        [receipt, tx] = await bounded(Promise.all([provider.getTransactionReceipt(txHash), provider.getTransaction(txHash)]), CHAIN_READ_MS);
      } catch (e) { if (e?.message === 'timeout') return R(503, { reason: 'chain_unavailable', detail: 'timeout' }); throw e; }
      if (!receipt) return R(202, { pending: true, txHash, wallet: walletAddr });
      // 이 세션의 지갑으로 간 트랜잭션만 받는다 — 배포 tx 나 남의 트랜잭션을 실행 결과로 오인하지 않는다(리뷰 Minor)
      const txTo = receipt.to ?? tx?.to ?? null;
      if (!txTo || txTo.toLowerCase() !== walletAddr.toLowerCase()) return R(409, { reason: 'not_our_tx', txHash, wallet: walletAddr });
      const dec = tx ? decodeExecuteCalldata(tx.data) : null;
      const result = receiptResult(receipt, walletAddr);
      // 되돌려진 거래의 사유(2026-12-10 스펙 §15.2) — 계정이 실행하지 않았으므로 ok 는 false 다(Executed 이벤트가 없다)
      let rejection = { rejected: null };
      if (receipt.status === 0) result.ok = false;
      // 사유는 이 세션의 거래일 때만 가린다 — 이 세션의 계정으로 갔고(위의 not_our_tx 검사) 호출 데이터의 세션 키가 이 세션의 것. 같은 계정의 다른 세션 키가 낸 거절 거래로 이 세션을 지우지 않는다.
      if (receipt.status === 0 && dec && String(dec.pub[TX_PUB_INDEX.PK_I]) === String(s.pk_i)) {
        // 2026-12-20(9부 M7, 래퍼만): 중계가 컨트랙트의 어떤 거절이든 체인에 낸다 — 그 블록 상태에 같은 호출을 다시 걸어 되돌림 이름을 먼저 읽는다(InvalidProof·BadSignature·NonceMismatch …).
        // 세 이름(SessionBounded·Expired·StaleRegistryRoot)은 아래의 지금 판정이 사유를 가린다 — 읽은 이름이 그 밖이면 그 이름, 읽지 못했거나(체인) 이름이 없으면 아래 판정 뒤 'unknown'.
        // InvalidProof 를 끝난 세션으로 가리지 않는다(계정은 nonce·counter·서명·성명·증명 차례로 본다 — 지금 상태의 counter 만 보면 틀린 증명의 거래도 SessionBounded 로 보인다)
        let named = null, stale = null;
        // 그 거래가 끝난 세션의 것인가 — 계정의 식(execute: bound != 0 && payload.nonce + 1 >= bound) 그대로(2026-12-24 고치기 F5 — c = n + 1 로 끝낸 뒤 nonce n 은 이 세션의 거래다)
        const boundsNonce = (bound) => bound !== 0n && BigInt(dec.payload.nonce) + 1n >= bound;
        if (WRAP && tx && receipt.blockNumber != null) { try { named = await chain.revertNameAt(tx, Number(receipt.blockNumber)); } catch { named = null; } }
        if (WRAP && named && !CHAIN_SESSION_REJECTS.has(named)) rejection = { rejected: named };
        // 읽은 이름이 세 이름 가운데 하나면 그 이름의 판정만 본다(9부 검토 판정 N8) — 지금 상태의 다른 사유로 바꿔 보이지 않는다(예: Expired 로 되돌려진 뒤 세션을 끝내도 SessionBounded 가 아니다).
        // 상태가 그 이름을 받쳐 주지 않거나 counter 를 못 읽으면 null(아래와 같은 규칙)
        // 셀프 피드백 4차 O4: 받쳐 주지 못해도 읽은 이름은 버리지 않는다 — rejectedUnconfirmed(화면은 "이름은 … 이지만 체인 상태로 확인하지 못했다")
        else if (WRAP && named === 'SessionBounded') { const bound = await chain.sessionBound(walletAddr, s.pk_i); rejection = bound !== null && boundsNonce(bound) ? { rejected: 'SessionBounded', atNonce: (bound - 1n).toString() } : { rejected: null, rejectedUnconfirmed: named }; }
        else if (WRAP && named === 'Expired') rejection = receipt.blockNumber != null && BigInt(receipt.blockNumber) > BigInt(s.credential.max_height) ? { rejected: 'Expired', maxHeight: String(s.credential.max_height) } : { rejected: null, rejectedUnconfirmed: named };
        else if (WRAP && named === 'StaleRegistryRoot') rejection = (receipt.blockNumber != null ? staleVerdict(await staleRejection(tx, receipt, s)) : null) ?? { rejected: null, rejectedUnconfirmed: named };
        else {
          const bound = await chain.sessionBound(walletAddr, s.pk_i);
          if (bound === null) rejection = { rejected: null };
          else if (boundsNonce(bound)) rejection = { rejected: 'SessionBounded', atNonce: (bound - 1n).toString() };
          else if (receipt.blockNumber != null && BigInt(receipt.blockNumber) > BigInt(s.credential.max_height)) rejection = { rejected: 'Expired', maxHeight: String(s.credential.max_height) };
          else if (WRAP && tx && receipt.blockNumber != null && (stale = staleVerdict(await staleRejection(tx, receipt, s)))) rejection = stale;   // 래퍼 방식만(검토 M-1)
          // 래퍼: 체인은 읽었고(status 0) 이름을 못 읽었으며(이름 없는 되돌림·다시 걸기 실패) 세 사유로도 가리지 못했다 — 'unknown'. 세 이름 가운데 하나를 읽었는데 세션의 상태가 그 사유를
          // 받쳐 주지 않으면(예: 만료되지 않은 세션의 Expired, 등록부를 못 읽은 StaleRegistryRoot) 지금처럼 null(그 이름의 문장이 거짓이 되지 않게). counter 를 못 읽었으면(bound null) 가리지 않는다
          else if (WRAP && named === null) rejection = { rejected: 'unknown' };
        }
      }
      // 계정 안 호출만 실패한 거래(셀프 피드백 4차 O2, 래퍼): 영수증 status 1·Executed(success=false) — 계정이 낸 까닭 이벤트를 읽는다(2026-12-23 스펙 §5 — 익스플로러의 Logs 와 같은 사실, 없으면 inner_unread)
      const inner = WRAP && receipt.status === 1 && result.ok === false ? await readInnerFailure(provider, { account: walletAddr, receipt }) : null;
      const innerFields = inner ? { inner: inner.reason, innerText: inner.text } : {};
      // to·value 는 execute 호출 데이터에서 되돌린다(2026-10-16, 목록 표기용) — 디코드가 안 되면 null.
      const entry = { txHash, r_s: rsKey, arid: s.arid, origin: s.origin ?? null, serviceName: s.serviceName ?? null, at: new Date(now()).toISOString(), ok: result.ok, wallet: walletAddr, nonce: result.nonce, to: dec?.payload?.to ?? null, value: dec?.payload?.value != null ? String(dec.payload.value) : null, rejected: rejection.rejected,
        ...(WRAP ? { status: receipt.status } : {}), ...(rejection.rejectedUnconfirmed ? { rejectedUnconfirmed: rejection.rejectedUnconfirmed } : {}), ...(rejection.staleRaced ? { staleRaced: true } : {}), ...innerFields };
      // 체인을 읽은 뒤의 쓰기는 지금 값에 이 거래 하나만 적용한다(2026-12-19 L1)
      await updateTxs((txs) => {
        const known = txs.find((x) => x.txHash === txHash);
        // 확인 전 항목(noteSentTx — 2026-12-19 L7)이면 그 자리를 결과로 바꾼다(보낸 시각은 그대로)
        if (!known) txs.push(entry);
        else if (known.pending === true) { delete known.pending; Object.assign(known, { ...entry, at: known.at ?? entry.at }); }
        else if (rejection.rejected && (!known.rejected || known.rejected === 'unknown')) { known.rejected = rejection.rejected; delete known.rejectedUnconfirmed; if (rejection.staleRaced) known.staleRaced = true; }   // 처음 기록할 때 체인을 못 읽어 사유를 몰랐다 — 이번에 가린 사유를 적는다
        else if (rejection.rejectedUnconfirmed && !known.rejected) known.rejectedUnconfirmed = rejection.rejectedUnconfirmed;
        if (known && known.pending !== true && WRAP) { if (known.status === undefined) known.status = receipt.status; if (inner && !known.inner) Object.assign(known, innerFields); }
      });
      // 증명 기록: 이 거래에 실린 증명(공개 입력이 호출 데이터의 것과 글자 그대로 같다)에 거래 해시를 붙인다 — 화면이 탐색기 링크를 건다.
      // 2026-12-07(스펙 no-rcl): 한 증명이 여러 거래에 실린다(등록부 root 가 같은 동안) — 기록 하나에 해시를 여럿 단다(txHashes). 옛 기록의 txHash 하나는 그 목록의 처음으로 옮긴다.
      // 같은 공개 입력의 기록이 여럿이면(같은 root 로 다시 증명) 가장 최근 것에 붙인다 — 이미 그 해시가 붙은 기록이 있으면 그대로 둔다.
      if (dec) {
        const sig = dec.pub.map((v) => BigInt(v).toString()).join(',');
        const hashesOf = (x) => (Array.isArray(x.txHashes) ? x.txHashes : x.txHash ? [x.txHash] : []);
        await kvUpdate('proofs', (ps) => {
          if (!Array.isArray(ps)) return undefined;
          const same = ps.filter((x) => x.kind === 'pi_tx' && x.publicSignals.join(',') === sig);   // 거래에 실리는 것은 거래 증명이다(2026-12-25 — 그전에는 pi_cred)
          const hit = same.some((x) => hashesOf(x).includes(txHash)) ? null : same.at(-1);
          if (!hit) return undefined;
          hit.txHashes = [...hashesOf(hit), txHash]; delete hit.txHash;
          return ps;
        });
      }
      if (WRAP) return R(200, { ...result, ...rejection, ...innerFields });
      // 다른 방식(흐름을 바꾸지 않는다): 체인이 이 세션을 거절했으면 세션·세션 키·π 캐시를 지운다
      const sessionRemoved = rejection.rejected !== null;
      if (sessionRemoved) await deleteSession(rsKey);
      return R(200, { ...result, ...rejection, sessionRemoved });
    },
    /** 중계가 거래 해시를 돌려준 그 순간 txs 에 "영수증 미확인" 항목(pending: true)을 남긴다(2026-12-19 L7 — 점검 B#2 나머지): 그 뒤 창이 닫히거나 영수증을 못 읽어도
     *  /user "보낸 트랜잭션" 에 링크와 함께 "확인 전" 으로 남고, recordTx·status(settleSentTxs)가 영수증을 읽으면 결과로 바뀐다. wallet·to·value 는 부르는 쪽이 아는 값(prepareTx 의 walletAddr·요청)이다 —
     *  세션이 그 사이 사라져도 이 주소로 영수증의 실행 결과를 읽는다. 이미 있는 해시는 그대로 둔다.
     *  nonce(2026-12-24 사용자 결정 D3): 그 거래의 nonce(prepareTx 의 nonce) — c 를 주지 않은 끝내기가 "보냈고 아직 결과를 모르는" 거래까지 센다. */
    async noteSentTx({ r_s, txHash, wallet = null, to = null, value = null, nonce = null } = {}) {
      if (!isDec(r_s) || typeof txHash !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(txHash)) return R(400, { error: 'r_s, txHash(32바이트 hex) 필요' });
      const rsKey = BigInt(r_s).toString();
      const s = (await getSessions())[rsKey] ?? null;
      const addr = (v) => (typeof v === 'string' && /^0x[0-9a-fA-F]{40}$/.test(v) ? v : null);
      const entry = { txHash, r_s: rsKey, arid: s?.arid ?? null, origin: s?.origin ?? null, serviceName: s?.serviceName ?? null, at: new Date(now()).toISOString(), ok: null, pending: true, wallet: addr(wallet), nonce: isDec(String(nonce ?? '')) ? BigInt(nonce).toString() : null, to: addr(to), value: isDec(String(value ?? '')) ? String(value) : null, rejected: null };
      let noted = false;
      await updateTxs((txs) => { if (!txs.some((x) => x.txHash === txHash)) { txs.push(entry); noted = true; } });
      return R(200, { noted });
    },
    /** 세션 끝내기(2026-12-07 스펙 no-rcl §8 — 옛 revokeSession(π_IdP 로 zkIdP 에)·wrapperRevokeSession(Google 을 다녀와 zkIdP 에)을 대신한다):
     *  그 세션의 키로 "이 계정에서 이 세션 키를 끝낸다"(SESSION_END_DOMAIN 다이제스트)에 서명해 그 서비스의 /api/mode3/session/end 로 보낸다 — 서비스가 계정의
     *  endSession 을 중계하고, 계정이 그 키의 sessionBound 에 c + 1 을 적는다(c = 세션 키가 서명한 값 — 2026-12-23 스펙 attacks-counter-multinode §3; 주지 않으면 계정의 지금 nonce).
     *  zkIdP 로는 아무것도 가지 않는다. 래퍼는 세션 키를 꺼내려고 패스키를 한 번 묻는다.
     *  서비스가 200 으로 답하고(이미 끝나 있던 경우 already: true 포함) **체인의 sessionBound 가 적혀 있을 때만** 세션 레코드에 ended = { atNonce, txHash, at } 를 적는다 — 지갑은 서비스가 아니라
     *  체인을 믿는다: 200 인데 체인에 없으면 502 session_end_failed(detail unconfirmed), 체인을 못 읽으면 503 chain_unavailable. 닿지 못했거나 응답을 잃었으면 502 rp_unreachable,
     *  서비스가 거절하면 그 상태·사유 그대로 — 어느 쪽이든 ended 를 적지 않는다(다시 하면 된다 — 서비스가 이미 끝냈으면 래퍼는 다음 끝내기 거래가 SessionAlreadyEnded 로 거절돼
     *  409 session_end_rejected 이고 그때 ended 를 적는다. 9부 전의 서비스는 already: true 로 답했다).
     *  2026-12-10(스펙 §15.2): 끝내도 세션·세션 키·π 캐시를 지우지 않는다 — 그 세션의 거래는 체인에서 SessionBounded 로 거절된다(2026-12-18 부터 그 뒤에도 지우지 않는다 — 서비스에서 로그아웃하거나 다시 로그인하면 지운다).
     *  이미 ended 인 세션은 서비스에 가지 않고 패스키도 묻지 않고 200 already: true(적어 둔 atNonce·txHash, rpNotified false) — 다른 방식만.
     *  2026-12-20(9부 M6): 서비스는 끝내기를 미리 자르지 않는다 — 틀린 서명·이미 끝난 세션의 끝내기도 거래로 나가 계정이 거절하고, 서비스가 200 { rejected, txHash } 로 답한다.
     *  그때 이 함수는 409 session_end_rejected { rejected, txHash(체인에서 이 세션 키의 끝내기로 확인한 것만), atNonce(그 키가 이미 끝나 있으면), ended(다시 읽은 세션 상태 — true·false, 못 읽으면 null) }.
     *  txHash 가 없으면 화면은 "체인이 거절했다" 고 단정하지 않는다(서비스의 답만 있다 — 판정 N6). 래퍼는 ended 인 세션도 서비스에 보낸다(계정이 SessionAlreadyEnded 로 거절한다).
     *  서비스 주소가 없는 세션은 패스키를 묻기 전에 409 session_no_origin(끝낼 곳이 없다 — 계정 폐기로 막는다), 계정 주소도 팩토리 주소도 없는 세션은 409 session_no_account.
     *  돌려주는 txHash 는 영수증에서 이 계정·이 세션 키의 SessionEnded 를 확인한 것만이다(sessionEndTxOf — 아니면 null).
     *  onStep(선택): 화면의 진행 줄 — 'passkey'(래퍼: 세션 키를 꺼내려고 패스키를 묻기 직전), 'chain'(서비스에 보내 체인 기록을 기다리기 직전). 던져도 동작은 계속한다. */
    async endSession({ r_s, c = null, onStep = null } = {}) {
      if (!isDec(r_s)) return R(400, { error: 'r_s 필요' });
      // c(2026-12-23 스펙 attacks-counter-multinode §3.2): 세션 키가 서명하는 값 — 주지 않으면 계정의 지금 nonce(읽은 값, 미배포면 0)
      if (c !== null && c !== undefined && !(isDec(String(c)) && BigInt(c) < 2n ** 256n)) return R(400, { error: 'c(10진, uint256) 필요' });
      const rsKey = BigInt(r_s).toString();
      const s = (await getSessions())[rsKey];
      if (!s) return R(404, { reason: 'no_session' });
      if (typeof s.origin !== 'string' || !/^https?:\/\//.test(s.origin)) return R(409, { reason: 'session_no_origin' });
      // 계정 주소도 팩토리 주소도 없는 세션(서비스가 로그인 때 factoryAddress 를 주지 않았다): 끝낼 계정을 알 수 없다 — 다시 해도 소용없으므로 패스키를 묻기 전에 따로 말한다(2026-12-09 검토).
      if (!s.account && !s.factoryAddress) return R(409, { reason: 'session_no_account' });
      // 이 지갑이 이미 끝내고 체인에서 확인했다 — 다른 방식은 서비스에 가지 않고 already. 래퍼(2026-12-20 9부 M6)는 미리 자르지 않는다: 서비스가 끝내기를 보내 계정이 SessionAlreadyEnded 로 거절한다
      if (s.ended && !WRAP) return R(200, { ended: true, txHash: s.ended.txHash ?? null, atNonce: String(s.ended.atNonce), already: true, rpNotified: false });
      const step = (k) => { try { if (typeof onStep === 'function') onStep(k); } catch { /* 화면의 표시일 뿐이다 */ } };
      if (!WRAP && !(await vault.key())) return LOCKED();
      if (WRAP) step('passkey');
      const priv = await sessionKeyOf(rsKey);   // 래퍼: 세션 키를 읽으려면 패스키를 확인한다(금고 키가 저장소에 없다)
      if (!priv) return R(404, { reason: 'no_session' });
      const account = s.account ?? (s.factoryAddress ? await chain.accountAddressOf(s.factoryAddress, s.PPID) : null);
      if (!account) return R(503, { reason: 'chain_unavailable', detail: '계정 주소를 읽지 못했다' });   // 팩토리는 있다(위에서 걸렀다) — 체인 읽기 실패
      let cc, counted = null;
      try { cc = c !== null && c !== undefined ? BigInt(c) : await bounded(accountNonce(account), CHAIN_READ_MS); }
      catch { return R(503, { reason: 'chain_unavailable', detail: '계정 nonce 를 읽지 못했다' }); }
      // 2026-12-24 사용자 결정 D3("보낸 거래까지 세기" — 10-30 자료 "폐기 트랜잭션 이전 트랜잭션은 모두 유효"): c 를 주지 않았으면 c = max(체인의 지금 nonce,
      // 이 세션 키로 보냈고 아직 결과를 모르는 거래의 가장 큰 nonce + 1). 그전에는 체인의 nonce 그대로라, 보낸 직후의 거래는 끝내기가 먼저 실리면 SessionBounded 였다
      if (c === null || c === undefined) { counted = await pendingTopNonce(rsKey, cc); if (counted !== null && counted + 1n > cc) cc = counted + 1n; else counted = null; }
      // 체인 id 는 이 세션의 자격증명이 묶인 체인(발급 때 chain.chainId() 로 정했다) — 계정이 있는 체인이다.
      const sig = signSessionEnd(new ethers.Wallet(priv), { chainId: BigInt(s.credential.chainid), wallet: account, pk_i: BigInt(s.pk_i), c: cc });
      step('chain');
      // 서비스는 거래 영수증을 기다린 뒤 답한다(최대 30초, 계정 배포가 함께면 더) — 넉넉히 기다리고, 넘기면 닿지 못한 것과 같이 둔다(다시 하면 끝내기 거래가 나가 이미 끝났으면 SessionAlreadyEnded 로 거절된다).
      let res, body;
      try { ({ res, body } = await postJson(`${s.origin}/api/mode3/session/end`, { PPID: String(s.PPID), pk_i: String(s.pk_i), c: cc.toString(), sig })); }
      catch (e) { return R(502, { reason: 'rp_unreachable', detail: e?.message ?? null }); }
      const out = await settleEndAnswer(rsKey, s, account, res, body);
      // 보낸 거래를 세어 c 가 체인의 nonce 보다 커졌으면 그 nonce 를 싣는다(D3 — 결과 칸이 "아직 실리지 않은 거래(nonce n)까지 셌습니다" 를 말한다)
      if (counted !== null && out.body && typeof out.body === 'object') out.body.countedNonce = counted.toString();
      return out;
    },
    /** 거래와 끝내기를 함께 보내기(2026-12-23 스펙 attacks-counter-multinode §3.3, 래퍼만): 계정의 nonce n 을 읽고 거래(nonce n — prepareTx 그대로)와
     *  끝내기(c = n + 1 'next' 또는 n 'now')에 한 번의 패스키로 서명해 **두 요청을 동시에** 그 서비스에 보낸다(둘 다 race: true). 둘이 끝나면
     *  { n, c, cMode, tx, end, first } — tx·end = { ok, txHash, blockNumber, txIndex, lane, rejected, … }(블록·순번은 지갑이 체인의 영수증에서 읽은 값), first = 먼저 채굴된 쪽('tx' | 'end',
     *  둘 다 채굴된 것을 확인하지 못했으면 null). 거래 쪽의 기록은 recordTx 그대로(거절이면 체인에서 읽은 오류 이름), 끝내기 쪽의 뒤처리는 endSession 과 같다(settleEndAnswer).
     *  한쪽이 서비스에 닿지 못하거나 시간 안에 채굴되지 않으면 그쪽은 ok false/null + reason(rp_unreachable·relay_unavailable·tx_pending …), 닿은 쪽은 그대로 — 거짓 성공 없음.
     *  거래 준비가 실패하면(아무것도 보내지 않았다) prepareTx 의 답 그대로. */
    async sendWithEnd({ r_s, to, value = '0', cMode = 'next', onStep = null } = {}) {
      if (!WRAP) return R(409, { reason: 'wrapper_only' });
      if (!isDec(r_s)) return R(400, { error: 'r_s 필요' });
      if (cMode !== 'next' && cMode !== 'now') return R(400, { reason: 'bad_c_mode' });
      if (!isAddr(to)) return R(400, { reason: 'bad_address' });
      if (!isDec(String(value)) || BigInt(value) >= 2n ** 256n) return R(400, { reason: 'bad_amount' });
      const rsKey = BigInt(r_s).toString();
      const s = (await getSessions())[rsKey];
      if (!s) return R(404, { reason: 'no_session' });
      if (typeof s.origin !== 'string' || !/^https?:\/\//.test(s.origin)) return R(409, { reason: 'session_no_origin' });
      if (!s.account && !s.factoryAddress) return R(409, { reason: 'session_no_account' });
      const step = (k) => { try { if (typeof onStep === 'function') onStep(k); } catch { /* 화면의 표시일 뿐이다 */ } };
      step('passkey');
      // 한 번의 패스키(withSalt 범위): 거래 준비(증명·세션 키 서명)와 끝내기 서명이 같은 세션 키를 쓴다
      let p = null, sig = null, account = null, n = null, c = null;
      await core.withSalt(async () => {
        p = await ops.prepareTx({ r_s: rsKey, to, value: String(value), data: '0x' });
        if (p.status !== 200) return;
        const priv = await sessionKeyOf(rsKey);
        if (!priv) { p = R(404, { reason: 'no_session' }); return; }
        account = p.body.walletAddr;
        n = BigInt(p.body.nonce);
        c = cMode === 'next' ? n + 1n : n;
        sig = signSessionEnd(new ethers.Wallet(priv), { chainId: BigInt(s.credential.chainid), wallet: account, pk_i: BigInt(s.pk_i), c });
      });
      if (p.status !== 200) return p;
      const b = p.body;
      // 누르기 전에 이 세션 키가 이미 끝나 있었는가(2026-12-24 고치기 F13): false = counter 0, 글자열 = 계정에 적힌 c, null = 못 읽음(3초 상한 — 막지 않는다). 화면이 거래 줄의 까닭을 고른다
      const boundBefore = await chain.sessionBound(account, s.pk_i);
      const endedBefore = boundBefore === null ? null : boundBefore === 0n ? false : (boundBefore - 1n).toString();
      step('chain');
      const receiptPos = async (txHash) => {
        if (!txHash) return { blockNumber: null, txIndex: null };
        const rc = await bounded(provider.getTransactionReceipt(txHash), CHAIN_READ_MS).catch(() => null);
        return { blockNumber: rc?.blockNumber ?? null, txIndex: rc?.index ?? null };
      };
      // 나갔는가(2026-12-24 셀프 피드백 고치기 G2 — 결과 칸이 race_result.js sentOf 로 가른다): 'yes' 서비스가 거래를 냈다(해시) · 'no' 서비스가 내지 않았다고 답했다(해시 없는 거절) ·
      // 'unknown' 답을 받지 못했다(닿지 못함·상한 넘김·JSON 이 아닌 답·500 internal·보내던 중 체인 실패 maybeSent) — 그때는 "보내지 않았다" 고 하지 않는다
      const unsentOrUnknown = (body) => (!body || typeof body.reason !== 'string' || body.reason === 'internal' || body.maybeSent === true ? 'unknown' : 'no');
      const txSide = async () => {
        const none = { txHash: null, blockNumber: null, txIndex: null, lane: null, rejected: null };
        let res, body;
        try { ({ res, body } = await postJson(`${s.origin}${config?.relayPath ?? '/api/mode3/relay'}`, { to: b.walletAddr, data: b.calldata, race: true, ...(b.expectReject ? { expectReject: b.expectReject } : {}) })); }
        catch (e) { return { ok: false, sent: 'unknown', reason: 'rp_unreachable', detail: e?.message ?? null, ...none }; }
        const txHash = typeof body?.txHash === 'string' && /^0x[0-9a-fA-F]{64}$/.test(body.txHash) ? body.txHash : null;
        // 서비스가 거래를 보낸 뒤 영수증을 읽지 못한 답(503 chain_unavailable + txHash — 2026-12-24 고치기 F3)은 "나가지 않았다" 가 아니다: 그 해시를 아래처럼 체인에서 읽는다
        const sentUnread = body?.ok !== true && body?.reason === 'chain_unavailable' && Boolean(txHash);
        // 경합 길 하나가 내려가 내지 않았다(G3 — race_lane_unavailable): 그 길 이름을 싣는다(낸 길이 아니므로 lane 은 비운다)
        if ((body?.ok !== true && !sentUnread) || !txHash) return { ok: false, sent: body?.ok === true ? 'unknown' : unsentOrUnknown(body), reason: typeof body?.reason === 'string' ? body.reason : 'relay_unavailable', detail: body?.detail ?? `HTTP ${res.status}`, ...none, ...(body?.reason === 'race_lane_unavailable' && typeof body.lane === 'string' ? { laneDown: body.lane } : {}) };
        const lane = typeof body.lane === 'string' ? body.lane : null;
        const met = typeof body.met === 'boolean' ? { met: body.met } : {};   // 서비스가 끝내기와 같은 순간에 냈는가(D2)
        await ops.noteSentTx({ r_s: rsKey, txHash, wallet: b.walletAddr, to, value: String(value), nonce: b.nonce });
        // 결과는 지갑이 체인에서 읽는다(recordTx — 영수증이 아직 없으면 202). 서비스의 rejected 는 쓰지 않는다
        let rec = { status: 202 };
        for (let i = 0; i < 40 && rec.status === 202; i++) { rec = await ops.recordTx({ r_s: rsKey, txHash }); if (rec.status === 202) await new Promise((ok) => setTimeout(ok, 500)); }
        if (rec.status !== 200) return { ok: null, sent: 'yes', reason: rec.status === 202 ? 'tx_pending' : 'tx_record_failed', txHash, blockNumber: null, txIndex: null, lane, rejected: null, ...met };
        const x = rec.body;
        return { ok: x.status !== 0 && x.ok === true, sent: 'yes', status: x.status ?? null, txHash, ...(await receiptPos(txHash)), lane, rejected: x.rejected ?? null, ...met,
          ...(x.atNonce !== undefined ? { atNonce: x.atNonce } : {}), ...(x.rejectedUnconfirmed ? { rejectedUnconfirmed: x.rejectedUnconfirmed } : {}), ...(x.staleRaced ? { staleRaced: true } : {}), ...(x.inner ? { inner: x.inner, innerText: x.innerText ?? null } : {}) };
      };
      const endSide = async () => {
        let res, body;
        try { ({ res, body } = await postJson(`${s.origin}/api/mode3/session/end`, { PPID: String(s.PPID), pk_i: String(s.pk_i), c: c.toString(), sig, race: true })); }
        catch (e) { return { ok: false, sent: 'unknown', reason: 'rp_unreachable', detail: e?.message ?? null, txHash: null, blockNumber: null, txIndex: null, lane: null, rejected: null }; }
        const r = await settleEndAnswer(rsKey, s, account, res, body);
        const x = r.body ?? {};
        const txHash = typeof x.txHash === 'string' ? x.txHash : null;   // settleEndAnswer 가 체인에서 확인한 것만 싣는다
        // 나갔는가(G2): 서비스의 답 그대로로 가른다 — 확인한 해시가 없어도 서비스가 낸 끝내기(200·503 + 해시·504 session_end_timeout 의 detail)는 'yes'
        const hex = (v) => typeof v === 'string' && /^0x[0-9a-fA-F]{64}$/.test(v);
        const sent = body?.ok === true || hex(body?.txHash) || (body?.reason === 'session_end_timeout' && hex(body?.detail)) ? 'yes' : unsentOrUnknown(body);
        const lane = body?.ok === true && typeof body?.lane === 'string' ? body.lane : null;
        return { ok: r.status === 200, status: r.status, ...x, sent, txHash, ...(await receiptPos(txHash)), lane, rejected: x.rejected ?? null, ...(typeof body?.met === 'boolean' ? { met: body.met } : {}), ...(body?.reason === 'race_lane_unavailable' && typeof body.lane === 'string' ? { laneDown: body.lane } : {}) };
      };
      const [tx, end] = await Promise.all([txSide(), endSide()]);
      const mined = (y) => Number.isInteger(y.blockNumber) && Number.isInteger(y.txIndex);
      const first = mined(tx) && mined(end) ? (tx.blockNumber < end.blockNumber || (tx.blockNumber === end.blockNumber && tx.txIndex < end.txIndex) ? 'tx' : 'end') : null;
      const result = { n: n.toString(), c: c.toString(), cMode, tx, end, first, endedBefore };
      // 판 기록(2026-12-24 사용자 결정 D2): 한 판마다 한 줄 — 가장 최근 20판(저장소 raceLog, "모두 지우기" 가 지운다). 다음 판은 새 로그인이라 세션이 아니라 이 브라우저에 둔다
      try { const line = raceRecordOf(result, { at: new Date(now()).toISOString(), svc: s.serviceName ?? (() => { try { return new URL(s.origin).host; } catch { return null; } })(), arid: String(s.arid) }); await kvUpdate('raceLog', (v) => [...(Array.isArray(v) ? v : []), line].slice(-RACE_LOG_MAX)); } catch { /* 기록을 못 남겨도 결과는 돌려준다 */ }
      return R(200, result);
    },
    /** 래퍼 방식의 계정 자기 폐기(2026-11-24 스펙 home-and-account-recovery 2부): Google 을 다녀오는 왕복 — 1회용 요청 키에 묶인 Google 토큰 + "계정 폐기" 에 대한
     *  서명으로 /cia/account/self_revoke 를 부른다. 패스키는 쓰지 않는다(A2 — 기기를 잃었을 때 쓰는 기능이다). 토큰의 계정이 이 브라우저의 등록 계정과 다르면
     *  서버로 보내지 않는다(계정 고르기 창에서 다른 계정을 고르면 그 계정이 폐기되므로). 받아들여지면 이 브라우저의 세션을 모두 지우고 서비스에 로그아웃을 알린다(최선 노력, A4).
     *  등록은 남긴다(R11 — 폐기된 계정도 auid 를 쥔다). 요청 키는 결과와 관계없이 지운다(A5). */
    async wrapperRevokeAccount({ idToken } = {}) {
      if (!WRAP) return R(409, { reason: 'not_wrapper_mode' });
      if (typeof idToken !== 'string' || !idToken) return R(400, { reason: 'wrapper_bad_request', detail: 'idToken(문자열) 필요' });
      let slot = null;
      try {
        const reg = await getReg();
        if (!reg || reg.wrapper !== true) return R(409, { reason: 'not_registered' });
        const p = await wrapperPre(idToken); slot = p.slot ?? null; if (p.err) return p.err;
        const { claims, wk, pub } = p;
        if (!mineUid(reg, uidOf(pub.oidc.provider, claims.sub))) return R(409, { reason: 'wrapper_account_mismatch_local' });   // 연결한 계정의 토큰이어도 신원 전체가 폐기된다(M7)
        const sig = await signDigest(wk.privateKey, revokeDigest({ scope: 'account' }, pub.wrapperAud));
        // owner: 이 브라우저가 폐기하려는 신원 — 서버가 토큰의 신원과 대조한다(이 브라우저의 로그인 계정 목록이 낡았을 때 다른 신원을 폐기하지 않게)
        const q = await wrapperPost('/cia/account/self_revoke', { id_token: idToken, pk_e: wk.pkE, sig, owner: String(reg.uid) }, { limitMs: WRAPPER_REVOKE_MS, moving: true }); if (q.err) return q.err;
        const sessions = Object.entries(await getSessions());
        let rpNotified = 0;
        for (const [k, s] of sessions) { await deleteSession(k); if (await notifyRpLogout(s, k)) rpNotified++; }
        await updateReg((x) => { x.accountRevokedAt = Math.trunc(now()); });   // 등록은 남긴다(R11) — 폐기됐다는 것만 적어 /user 가 그렇게 보인다
        // 셀프 피드백 4차 O21: zkIdP 가 등록부에 아직 게시하지 못했으면(게시 실패 — 다음 하트비트가 올린다) 그 사실을 화면에 넘긴다(게시할 것이 없던 경우는 아니다)
        const unpublished = q.r?.body?.published === false && q.r?.body?.publishSkipped !== true;
        return R(200, { revoked: true, sessions: sessions.length, rpNotified, ...(unpublished ? { unpublished: true } : {}) });
      } finally { if (slot) await kv.del(slot); }
    },
    /** salt 봉투 — 백업 더하기(계획 2026-11-24 salt-envelope Task 4): kind 'passkey'(백업 패스키) 또는 'code'(복구 코드). 지금의 salt(패스키 한 번)를 그 백업의 열쇠로 잠가
     *  서버에 둔다. 백업 패스키는 여기서 만든다 — 같은 인증기에 백업이 생기지 않게 연결된 패스키와 이미 아는 봉투들의 credential 을 뺀다 [I7]. 사용자 동작이 필요한 브라우저를 위해
     *  만들기를 먼저 부른다(창이 버튼 클릭으로 이 동작을 시작한다). code: 화면이 만들어 보이고 다시 입력받은 코드 — 저장하지 않는다. 응답 { envelopes }(암호문 없음). */
    async wrapperEnvelopeAdd({ idToken = null, kind = null, code = null } = {}) {
      if (!WRAP) return R(409, { reason: 'not_wrapper_mode' });
      if (kind !== 'passkey' && kind !== 'code') return R(400, { reason: 'envelope_bad' });
      return envelopeCall(idToken, async ({ uid }) => {
        const id = newEnvelopeId();
        let key, credentialId = null;
        if (kind === 'passkey') {
          if (typeof passkey?.create !== 'function') throw tag('passkey_unsupported');
          const pk = (await kv.get('passkey')) ?? null;
          const known = ((await kv.get('envelopes')) ?? []).map((e) => e?.credentialId).filter((c) => typeof c === 'string');
          const c = await passkey.create({ excludeCredentialIds: [...new Set([pk?.credentialId, ...known].filter(Boolean))], verify: true, vault: false });   // 백업은 잃은 뒤에야 쓰인다 — 만들 때 값과 다시 계산한 값이 같은지 여기서 확인한다(로그인의 "한 번만" 은 여기에 쓰지 않는다, 리뷰 2026-12-01 I-2)
          if (!c?.credentialId || !c.envKey) throw tag('passkey_unsupported');
          if (c.credentialId === pk?.credentialId) throw tag('passkey_already_registered');
          key = c.envKey; credentialId = c.credentialId;
        } else key = await envKeyFromCode(code);
        const { s_u, copyMat, link } = await keysNow();   // 사본 열쇠의 재료도 함께 싣는다(2026-12-03 §9.3 가) — 이 백업으로 복구한 기기가 속성을 되찾는다(연결 열쇠도 그 재료에서 나온다)
        // auid: 어느 계정의 요청인지 — 서버가 계정의 auid 와 맞춰 본다(응답에는 없다). 패스키를 지금 갖고 있다는 증거는 envelopeCall 이 붙이는 연결 열쇠의 서명(link_sig)이다
        return { link, req: { op: 'add', auid: (await auidOf({ s_u: BigInt(s_u) })).toString(), envelope: { id, kind, credentialId, ct: await sealSalt({ key, s_u, copyMat, uid, id, kind, credentialId }) } } };
      });
    },
    /** salt 봉투 — 지우기(백업이든 복구한 기기의 봉투든, id 로). 패스키를 한 번 묻는다(Google 계정만으로는 지우지 못하게 — 그 salt 의 연결 열쇠로 요청에 서명한다;
     *  withSalt 범위 안이면 그 메모). 취소하면 보내지 않고 요청 키를 남긴다. 이미 복구한 기기는 자기 로컬 사본으로 계속 된다 [m6]. 응답 { envelopes }. */
    async wrapperEnvelopeRemove({ idToken = null, id = null } = {}) {
      if (!WRAP) return R(409, { reason: 'not_wrapper_mode' });
      if (typeof id !== 'string' || !/^[0-9a-f]{32}$/.test(id)) return R(400, { reason: 'envelope_bad' });
      return envelopeCall(idToken, async () => { const { s_u, link } = await keysNow(); return { link, req: { op: 'remove', auid: (await auidOf({ s_u: BigInt(s_u) })).toString(), id } }; });
    },
    // ---- 한 신원에 Google 계정 여럿(스펙 2026-11-26 identity-multi-login M3·M5): /user "로그인 계정" 카드의 더하기·떼기 ----
    /** 더하기 1/2 — 지금 계정을 Google 로 확인하고 돌아온 뒤: 패스키(한 번)로 auid 를 만들고, **다음 요청 키**를 만들어 그 해시와 함께 서명해 서버에 알린다.
     *  받아들여지면 요청 키를 다음 것으로 바꾸고 그 nonce(googleNonce)를 돌려준다 — 화면이 그 nonce 로 Google 에 다시 가서 더할 계정을 고른다.
     *  토큰은 저장하지 않는다. 패스키를 취소·실패하면 요청 키를 남긴다(같은 토큰으로 다시 할 수 있다). */
    async wrapperLinkBegin({ idToken = null, preOnly = false } = {}) {
      let keepKey = false, slot = null;
      try {
        const p = await linkPre(idToken); slot = p.slot ?? null; if (p.err) return p.err;
        if (!mineUid(p.reg, p.uid)) return R(409, { reason: 'wrapper_account_mismatch_local' });
        const key = p.claims.nonce.slice(WRAPPER_PREFIX.length);
        // 미리 한 서명(wrapperPresign — Google 로 가기 전, 누른 자리에서 만든 것): 이 요청 키의 것이면 그대로 쓴다(패스키를 다시 묻지 않는다). 없으면 예전처럼 여기서 묻는다.
        const pre = await takePre('begin', key);
        // preOnly(돌아온 화면의 첫 시도): 미리 한 서명이 없으면 여기서 패스키를 묻지 않는다 — 화면이 버튼을 보이고 그 클릭으로 다시 부른다(버튼 없이 뜨는 패스키 창을 막는 브라우저가 있다)
        if (preOnly && !pre) { keepKey = true; return R(409, { reason: 'presign_missing' }); }
        const k2 = pre?.k2?.pkE ? pre.k2 : await generateRequestKey(), nonce2 = await wrapperNonce(k2.pkE), next = nonce2.slice(WRAPPER_PREFIX.length);
        // 패스키(한 번) → salt 와 연결 열쇠: auid 와, 연결 열쇠로 이 요청(next)에 한 서명(link_sig — 서버가 등록 때 고정한 주소로 확인한다). salt 는 이 범위 밖으로 나가지 않는다.
        let auid, link_sig;
        if (pre && pre.next === next) { auid = pre.auid; link_sig = pre.link_sig; }
        else try { const { s_u, link } = await copyHeldOrNow(); auid = (await auidOf({ s_u: BigInt(s_u) })).toString(); link_sig = await signLinkProof(link, { op: 'begin', next, key }, p.pub.wrapperAud); }
        catch (e) { if (typeof e?.reason === 'string' && e.reason.startsWith('passkey_')) { keepKey = true; return R(409, { reason: e.reason }); } throw e; }
        const sig = await signDigest(p.wk.privateKey, linkDigest({ op: 'begin', auid, next }, p.pub.wrapperAud));
        const q = await wrapperPost('/cia/wrapper/link', { op: 'begin', auid, next, link_sig, id_token: idToken, pk_e: p.wk.pkE, sig }, { moving: true }); if (q.err) return q.err;
        const r = q.r;
        // 다음 요청 키를 제 칸에 두고 이번 키의 칸은 지운다(이번 토큰은 썼다) — 다른 창의 키는 그대로
        await putWrapperKey(k2); await kv.del(slot); keepKey = true;
        return R(200, { googleNonce: nonce2 });
      } finally { if (!keepKey) await dropWrapperKey(slot); }
    },
    /** 더하기 2/2 — 더할 계정을 Google 에서 고르고 돌아온 뒤: 그 토큰(다음 요청 키에 묶였다)과 서명을 낸다. 패스키는 묻지 않는다. 응답 { logins }. */
    async wrapperLinkFinish({ idToken = null } = {}) {
      let slot = null;
      try {
        const p = await linkPre(idToken); slot = p.slot ?? null; if (p.err) return p.err;
        if (mineUid(p.reg, p.uid)) return R(409, { reason: 'link_exists_local' });   // 같은 계정을 다시 골랐다(이 브라우저의 목록으로 — D4) — 서버에 보내지 않는다
        const sig = await signDigest(p.wk.privateKey, linkDigest({ op: 'finish' }, p.pub.wrapperAud));
        const q = await wrapperPost('/cia/wrapper/link', { op: 'finish', id_token: idToken, pk_e: p.wk.pkE, sig }, { moving: true }); if (q.err) return q.err;
        const r = q.r;
        const logins = cleanLogins(r.body?.logins) ?? [];
        // 받은 목록에 이 브라우저의 계정이 없으면 다른 신원의 목록이다 — 저장하지 않는다(보안 검토 M-4: 낯선 계정을 "내 계정" 으로 받아들이지 않게)
        if (!logins.some((l) => l.uid === String(p.reg.uid))) return R(409, { reason: 'link_owner_mismatch' });
        await updateReg((x) => { x.logins = logins; });
        return R(200, { logins });
      } finally { await dropWrapperKey(slot); }
    },
    /** 떼기 — 이 신원의 아무 계정으로 Google 확인 뒤: 패스키(한 번)로 auid 를 만들어 뗄 uid 와 함께 서명해 낸다. 첫 계정은 서버가 거절한다. 응답 { logins }. */
    async wrapperLinkRemove({ idToken = null, uid = null, preOnly = false } = {}) {
      if (typeof uid !== 'string' || !/^[0-9]{1,80}$/.test(uid)) return R(400, { reason: 'link_bad' });
      let keepKey = false, slot = null;
      try {
        const p = await linkPre(idToken); slot = p.slot ?? null; if (p.err) return p.err;
        if (!mineUid(p.reg, p.uid)) return R(409, { reason: 'wrapper_account_mismatch_local' });
        const key = p.claims.nonce.slice(WRAPPER_PREFIX.length), pre = await takePre('remove', key);
        if (preOnly && !(pre && pre.uid === uid)) { keepKey = true; return R(409, { reason: 'presign_missing' }); }
        let auid, link_sig;
        if (pre && pre.uid === uid) { auid = pre.auid; link_sig = pre.link_sig; }
        else try { const { s_u, link } = await copyHeldOrNow(); auid = (await auidOf({ s_u: BigInt(s_u) })).toString(); link_sig = await signLinkProof(link, { op: 'remove', uid, key }, p.pub.wrapperAud); }
        catch (e) { if (typeof e?.reason === 'string' && e.reason.startsWith('passkey_')) { keepKey = true; return R(409, { reason: e.reason }); } throw e; }
        const sig = await signDigest(p.wk.privateKey, linkDigest({ op: 'remove', auid, uid }, p.pub.wrapperAud));
        const q = await wrapperPost('/cia/wrapper/link', { op: 'remove', auid, uid, link_sig, id_token: idToken, pk_e: p.wk.pkE, sig }, { moving: true }); if (q.err) return q.err;
        const r = q.r;
        const logins = cleanLogins(r.body?.logins) ?? [];
        await updateReg((x) => { x.logins = logins; });
        return R(200, { logins });
      } finally { if (!keepKey) await dropWrapperKey(slot); }
    },
    /** /user 의 잠금 상태를 코어에 알린다(래퍼) — on:true(열려 있다)면 그 뒤 패스키에서 얻는 salt 를 메모리에 들고, on:false(잠겼다)면 들고 있던 것을 버린다. 응답 { held }. */
    async wrapperHold({ on = false } = {}) {
      if (!WRAP) return R(409, { reason: 'not_wrapper_mode' });
      holdOn = on === true;
      if (!holdOn) saltHold = null;
      return R(200, { held: (await heldSalt()) !== null });
    },
    /** 로그인 계정 더하기·떼기의 패스키 몫을 **Google 로 가기 전에**, 사용자가 누른 그 자리에서 만든다(2026-11-30 — 돌아온 화면이 버튼·패스키 없이 이어 간다).
     *  열린 /user 가 salt 를 들고 있으면 패스키를 묻지 않고, 아니면 여기서 한 번 묻는다. 방금 wrapperBegin 이 만든 요청 키에 묶인 서명이라 그 Google 왕복 하나에만 쓰인다.
     *  서명은 이 브라우저의 저장소(kv wrapperPre)에 두고 화면으로 내보내지 않는다 — wrapperLinkBegin/Remove 가 꺼내 쓰고 지운다. begin 은 다음 요청 키도 여기서 만들어 둔다.
     *  패스키를 취소·실패하면 409 { reason: passkey_… } — 화면은 Google 로 가지 않는다. salt 는 이 범위 밖으로 나가지 않는다. */
    async wrapperPresign({ kind = null, uid = null, pkE = null } = {}) {
      if (!WRAP) return R(409, { reason: 'not_wrapper_mode' });
      if (kind !== 'begin' && kind !== 'remove') return R(400, { reason: 'link_bad' });
      if (kind === 'remove' && (typeof uid !== 'string' || !/^[0-9]{1,80}$/.test(uid))) return R(400, { reason: 'link_bad' });
      // pkE: 방금 wrapperBegin 이 돌려준 요청 키(그 칸의 서명이 된다 — 2026-12-19 B#3). 없으면 이 브라우저의 가장 최근 요청 키
      let wk = null;
      try { wk = pkE ? (await kv.get(wkSlot(await keyOfPkE(pkE)))) ?? null : null; } catch { wk = null; }
      if (!pkE) for (const name of await kv.keys()) { if (!String(name).startsWith(WK_PREFIX)) continue; const v = await kv.get(name); if (v?.pkE && (!wk || v.at > wk.at)) wk = v; }
      if (!wk?.pkE || !(Number.isFinite(wk.at) && now() - wk.at <= WRAPPER_KEY_MAX_MS)) return R(409, { reason: 'wrapper_key_missing' });
      let keys;
      try { keys = await idp.publicKeys(); } catch (e) { return R(502, { reason: 'cia_unavailable', detail: e.message }); }
      const aud = keys.status === 200 && keys.body?.wrapper === true ? keys.body.wrapperAud : null;
      if (typeof aud !== 'string') return R(503, { reason: 'wrapper_disabled' });
      const key = (await wrapperNonce(wk.pkE)).slice(WRAPPER_PREFIX.length);
      let s_u, link;
      try { ({ s_u, link } = await copyHeldOrNow()); }
      catch (e) { if (typeof e?.reason === 'string' && e.reason.startsWith('passkey_')) return R(409, { reason: e.reason }); throw e; }
      const auid = (await auidOf({ s_u: BigInt(s_u) })).toString();
      if (kind === 'remove') {
        await kv.set(`${PRE_PREFIX}${key}`, { kind, key, uid, auid, link_sig: await signLinkProof(link, { op: 'remove', uid, key }, aud), at: now() });
        return R(200, { ok: true });
      }
      const k2 = await generateRequestKey(), next = (await wrapperNonce(k2.pkE)).slice(WRAPPER_PREFIX.length);
      await kv.set(`${PRE_PREFIX}${key}`, { kind, key, next, k2: { privateKey: k2.privateKey, pkE: k2.pkE }, auid, link_sig: await signLinkProof(link, { op: 'begin', next, key }, aud), at: now() });
      return R(200, { ok: true });
    },
    /** /user 열기(래퍼, 스펙 profile-vault R3): 패스키 한 번으로 이 브라우저의 auid 를 확인하고, 같은 자리에서 서버에 저장된 속성을 읽는다(Google 에 가지 않는다).
     *  attr: 화면이 "내 속성" 기록으로 삼을 후보 { record(속성 기록의 본문 | null), pending, at(그 값의 서버 시각 ms | null) } 또는 null —
     *   · 저장만 해 둔 더 새 속성(임시 사본)이 있으면 그 값(pending: 다음 로그인에 반영된다). 화면은 이 브라우저의 기록보다 새것일 때만 쓴다.
     *   · 없고 이 브라우저에 등록이 없으면("모두 지우기" 뒤·같은 패스키의 새 브라우저) 마지막으로 로그인했을 때의 값.
     *   · 등록이 있으면 null(카드는 등록된 값을 보인다 — 다른 기기가 로그인으로 바꾼 값은 다음 로그인이 맞춘다).
     *  등록·비밀은 만들지 않는다. 사본을 읽지 못한 것은 여는 것을 막지 않는다 — attrError 로 사유만 싣는다(계정 없음·사본 없음은 정상이라 싣지 않는다). */
    async wrapperOpen({ salt = null, keys = null } = {}) {
      if (!WRAP) return R(409, { reason: 'not_wrapper_mode' });
      if (salt !== null && !isSalt(salt)) return R(400, { reason: 'passkey_bad_salt' });
      return core.withSalt(async () => {
        // salt: 화면이 방금 만들거나 고른 패스키에서 얻은 값 — 그 패스키가 이 브라우저에 연결돼 있고 등록의 auid 와 맞을 때만 이 범위의 메모로 쓴다(패스키를 곧바로 또 묻지 않는다). 아니면 예전처럼 묻는다.
        if (salt !== null) {
          const pk = (await kv.get('passkey')) ?? null, reg = await getReg();
          if (keysOk(keys) && pk?.credentialId && pk.via !== 'envelope' && (!reg || (await auidOf({ s_u: BigInt(salt) })).toString() === String(reg.auid))) { const km = await withLink({ s_u: BigInt(salt).toString(), vaultKey: keys.vaultKey, copyKey: keys.copyKey, copyMat: keys.copyMat }); saltMemo = km.s_u; keyMemo = km; }
        }
        const k = await keysNow(), s = k.s_u, auid = (await auidOf({ s_u: BigInt(s) })).toString();
        // 여는 것이 곧 들기 시작이다 — 응답을 다 만든 뒤에 든다(도중에 던지면 화면은 잠긴 채라, 들고 있으면 버려 줄 사람이 없다). 화면이 잠기면 wrapperHold({ on: false }) 로 버린다
        const opened = async (body) => { holdOn = true; await holdSalt(s, ((await kv.get('passkey')) ?? null)?.credentialId ?? null, k.copyKey, k.link); return R(200, body); };
        const v = await fetchVault({ s_u: s, copyKey: k.copyKey, link: k.link });
        if (!v.ok) return opened({ auid, attr: null, ...(['vault_refused', 'vault_empty'].includes(v.reason) ? {} : { attrError: v.reason }) });
        const use = v.draft ? { ...v.draft, pending: true } : (await getReg()) ? null : { normalized: v.normalized, attrs: v.attrs, at: v.at, pending: false };
        return opened({ auid, attr: use ? { record: await attrRecordBody({ schema: v.schema, auid, normalized: use.normalized, attrs: use.attrs, s_u: s }), pending: use.pending, at: use.at } : null });
      });
    },
    /** 개봉 알림(스펙 2026-11-26 ppid-account-trace §5): 등록부의 개봉 요청 가운데 **이 브라우저의 PPID** 에 온 것. 체인을 직접 읽는다 — 요청 전체를 받아 여기서 거른다
     *  (어느 계정을 지켜보는지 노드에 알리지 않는다). 내 계정 주소는 체인에서 기록을 확인하고 적어 둔 것(kv tracePpids 의 account)과 지금 세션의 것이다 — 이 브라우저로 로그인한 적 없는 서비스의 PPID 는 보지 못한다. 꺼져 있으면 { enabled: false }. */
    async traceAlerts() {
      const addr = config.trace?.registry;
      if (!addr) return R(200, { enabled: false, alerts: [] });
      // 2026-12-04: 개봉 요청은 계정 주소로 온다 — 내 계정 주소(적어 둔 것·지금 세션의 것)로 거른다. 소문자로 맞춘다(체인이 주는 표기와 저장한 표기가 다를 수 있다)
      const mine = new Map();
      for (const [p, v] of Object.entries((await kv.get('tracePpids')) ?? {})) if (typeof v?.account === 'string') mine.set(v.account.toLowerCase(), { ppid: p, serviceName: v.serviceName ?? null, origin: v.origin ?? null });
      for (const x of Object.values(await getSessions())) if (typeof x?.account === 'string' && !mine.has(x.account.toLowerCase())) mine.set(x.account.toLowerCase(), { ppid: x.PPID ? String(x.PPID) : null, serviceName: x.serviceName ?? null, origin: x.origin ?? null });
      // 2026-12-21(사용자 결정 — "내 계정 이벤트만 읽기"): 지켜볼 계정이 없으면 체인을 읽지 않는다. 있으면 그 계정들에 온 요청만 읽는다(최근 200건만 읽던 것은 남의 요청에 밀렸다)
      if (!mine.size) return R(200, { enabled: true, registry: addr, watching: 0, alerts: [] });
      try {
        const all = await bounded(listOpenRequestsFor(traceRegistryAt(addr, provider), [...mine.keys()]), TRACE_READ_MS);   // 상한(2026-12-20 판정 S3) — 넘기면 아래 catch 가 chain_unavailable
        const hit = (q) => mine.get(String(q.account).toLowerCase());
        return R(200, { enabled: true, registry: addr, watching: mine.size, alerts: all.filter(hit).map((q) => ({ ...q, ppid: hit(q).ppid, service: hit(q).serviceName, origin: hit(q).origin })) });
      } catch (e) { return R(503, { reason: 'chain_unavailable', detail: e.message }); }
    },
    /** 이 브라우저가 아는 로그인 계정 목록 — 발급·연결 응답으로 받은 것. 아직 받은 적이 없으면 이 브라우저가 등록한 계정 하나(이메일 모름).
     *  등록이 없으면 데모 리셋이 남긴 이메일(hint — wipe 의 keepLoginHint, 2026-12-22)을 함께 준다: Google 에 login_hint 로만 쓴다(없으면 칸이 없다). */
    async wrapperLogins() {
      const reg = await getReg();
      if (!reg || reg.wrapper !== true || reg.pendingIdp) { const hint = await keptLoginHint(); return R(200, { registered: false, logins: [], ...(hint ? { hint } : {}) }); }
      return R(200, { registered: true, logins: cleanLogins(reg.logins) ?? [{ uid: String(reg.uid), email: null, primary: true }] });
    },
    /** salt 봉투 — 이 브라우저가 아는 목록(Task 5 의 /user 백업 카드가 읽는다): 더하기·지우기·복구 응답으로 바뀐 kv envelopes 그대로(id·kind·credentialId·createdAt — 암호문 없음).
     *  다른 기기에서 바꾼 것은 이 브라우저가 다음에 더하거나 지울 때 응답으로 맞춰진다(목록만 묻는 서버 경로는 없다). */
    async wrapperEnvelopes() {
      if (!WRAP) return R(409, { reason: 'not_wrapper_mode' });
      const list = (await kv.get('envelopes')) ?? [];
      return R(200, { envelopes: list.map(({ id, kind, credentialId, createdAt }) => ({ id, kind, credentialId: credentialId ?? null, createdAt: createdAt ?? null })) });
    },
    /** 에이전트 POST /wallet/self_revoke 의 등가 — IdP /cia/account/self_revoke 를 직접 부른다(cia.js CORS, Task 6). 비밀번호는 넘길 뿐
     *  어디에도 남기지 않는다. 이 지갑이 들고 있는 계정만 — 임의 uid·pwd 를 IdP 에 던져 보는 통로가 되지 않게. */
    async selfRevoke({ uid, pwd } = {}) {
      if (!isDec(uid) || typeof pwd !== 'string') return R(400, { error: 'uid(10진 문자열), pwd 필요' });
      const reg = await getReg();
      if (!reg) return R(409, { reason: 'not_registered' });
      if (uid !== reg.uid) return R(403, { reason: 'uid_mismatch' });
      try { const r = await idp.post('/cia/account/self_revoke', { uid, pwd }); return R(r.status, r.body ?? {}); }
      catch (e) { return R(502, { reason: 'cia_unavailable', detail: e.message }); }
    },
    /** Google(OIDC) 계정의 자기 폐기(스펙 2026-10-16 §3.3) — 폐기용 nonce("revoke:…")로 받은 id_token 을 IdP 에 넘긴다. 토큰의 서명·provider·
     *  nonce 목적은 IdP 가 검증한다(등록 토큰은 400 oidc_nonce_mismatch). 토큰은 넘길 뿐 어디에도 남기지 않는다. */
    async selfRevokeWithIdToken({ idToken } = {}) {
      if (typeof idToken !== 'string' || !idToken) return R(400, { reason: 'wrapper_bad_request', detail: 'idToken(문자열) 필요' });
      let claims;
      try { claims = jwtPayload(idToken); } catch { return R(400, { reason: 'oidc_invalid', detail: 'id_token 형식이 아니다' }); }
      if (typeof claims?.sub !== 'string' || !claims.sub) return R(400, { reason: 'oidc_invalid', detail: 'sub 가 없다' });
      const reg = await getReg();
      if (!reg) return R(409, { reason: 'not_registered' });
      // 폐기는 되돌릴 수 없고 "이 지갑이 가진 계정인가"는 지갑만 판단할 수 있다 — Google 창에서 다른 계정을 고른 토큰이면 IdP 를 부르지 않는다
      // (selfRevoke 의 uid_mismatch 와 같은 불변식).
      if (!reg.provider || reg.provider === 'demo' || uidOf(reg.provider, claims.sub) !== reg.uid) return R(403, { reason: 'uid_mismatch' });
      try { const r = await idp.post('/cia/account/self_revoke', { id_token: idToken }); return R(r.status, r.body ?? {}); }
      catch (e) { return R(502, { reason: 'cia_unavailable', detail: e.message }); }
    },
    /** 에이전트 POST /wallet/demo/override 의 등가(설계 §8.3, 2026-10-14 확장): 다음 발급/증명/서명을 한 번만 덮어쓴다(kv `demo`).
     *  issue·prove: s_u·uid 를 바꿔친다. fake_proof·fake_sig: 발급·증명은 정상으로 끝내고 **보내는 복사본**만 바꿔친다. */
    async demoOverride({ scope = null, s_u = null, uid: uidIn = null, clear = false } = {}) {
      if (clear) { await kv.del('demo'); return R(200, { ok: true, override: null }); }
      if (!['issue', 'prove', 'fake_proof', 'fake_sig'].includes(scope)) return R(400, { error: "scope 는 'issue'·'prove'·'fake_proof'·'fake_sig' 중 하나" });
      if (scope === 'fake_proof' || scope === 'fake_sig') { await kv.set('demo', { scope }); return R(200, { ok: true, override: { scope, fields: [] } }); }
      if ((s_u !== null && (!isDec(s_u) || BigInt(s_u) >= SCALAR_MAX)) || (uidIn !== null && (!isDec(uidIn) || BigInt(uidIn) >= SCALAR_MAX))) return R(400, { error: 's_u·uid 는 10진, 2^250 미만' });
      if (s_u === null && uidIn === null) return R(400, { error: 's_u 또는 uid 가 필요하다' });
      // 래퍼의 발급에는 π_IdP 가 없어 서버가 C_u 안의 uid 를 볼 수 없다 — 가짜 uid 의 C_u 가 그대로 발급돼(자격증명 교체) 증명에서야 깨진다. 거절하는 장면이 아니라 받지 않는다
      if (WRAP && scope === 'issue' && uidIn !== null) return R(400, { error: 'zkIdP 의 발급에서는 uid 를 바꿔 보일 수 없습니다 — "다음 증명" 에서 바꾸세요(발급은 salt 만)' });
      const ov = { scope, ...(s_u !== null ? { s_u } : {}), ...(uidIn !== null ? { uid: uidIn } : {}) };
      await kv.set('demo', ov);
      return R(200, { ok: true, override: { scope, fields: Object.keys(ov).filter((k) => k !== 'scope') } });
    },
    /** 이 브라우저의 등록·비밀·세션을 모두 지운다(되돌릴 수 없다 — IdP 쪽 계정은 그대로). */
    /** 복구 코드(2026-10-21, 설계 선택 1번): 시드가 있으면 'zkd1.'+base64url(시드), 옛 등록(시드 없음)은 'zkd0.'+base64url(s_u‖0 32바이트 — 옛 sk_u 자리). 어디에도 보내지 않는다 — 화면이 보여 줄 뿐. */
    async recoveryCode() {
      if (PK) return PASSKEY_MODE();   // R-6: 복구 코드(zkd1·zkd0)는 영구 salt·시드가 있어야 한다 — passkey-web 의 복구는 패스키 + 등록 코드(restored)
      const src = await source();
      if (src === null) return R(409, { reason: 'not_registered' });
      if (src === 'locked') return LOCKED();
      const sec = await vault.readSecrets();
      if (sec.seed) return R(200, { code: `zkd1.${b64u(hexBytesOf(sec.seed))}`, format: 'seed' });
      const raw = new Uint8Array(64); raw.set(scalarBytes(BigInt(sec.s_u)), 0);   // 뒤 32바이트(옛 sk_u 자리)는 0
      return R(200, { code: `zkd0.${b64u(raw)}`, format: 'raw' });
    },
    /** 복구(2026-10-21): uid + 복구 코드로 s_u 를 되살리고, IdP 의 슬롯 되찾기(/cia/slot, π_IdP 인증)로 계정·비밀이 맞는지 확인한 뒤 등록 상태를 다시 만든다.
     *  속성은 등록 때처럼 profile(기본 DEFAULT_PROFILE)로 — 다음 로그인이 새 C_u 를 받는다. 같은 uid·s_u 라 모든 RP 의 PPID 가 그대로다. 이미 등록돼 있으면 409(먼저 모두 지우기). */
    async recover({ uid, code, profile: profileIn = null } = {}) {
      if (PK) return PASSKEY_MODE();
      if (!isDec(uid) || typeof code !== 'string') return R(400, { error: 'uid, code(string) 필요' });
      if (await kv.get('registration')) return R(409, { reason: 'already_registered' });
      let s_u, seedHex = null;
      try {
        const m = /^zkd([01])\.([A-Za-z0-9_-]+)$/.exec(code.trim()); if (!m) throw new Error('format');
        const bytes = unb64u(m[2]);
        if (m[1] === '1') { if (bytes.length !== 32) throw new Error('len'); ({ s_u } = registrationSecretsFromSeed(bytes)); seedHex = bytesHex(bytes); }
        else { if (bytes.length !== 64) throw new Error('len'); let v = 0n; for (const b of bytes.subarray(0, 32)) v = (v << 8n) | BigInt(b); s_u = v; }   // 뒤 32바이트(옛 sk_u 자리)는 무시
        if (s_u >= SCALAR_MAX) throw new Error('range');
      } catch { return R(400, { reason: 'bad_recovery_code' }); }
      if (BigInt(uid) >= SCALAR_MAX) return R(400, { error: 'uid 는 2^250 미만' });
      const nonce = randomScalar();
      const auth = await authProof(uid, s_u, await slotCtx({ nonce }), { purpose: 'slot' });   // 증명 실패(지역 오류)는 502 로 뭉개지 않게 IdP 호출 밖에서 만든다
      let r0;
      try { r0 = await idp.post('/cia/slot', { uid, nonce: nonce.toString(), ...auth }); }
      catch (e) { return R(502, { reason: 'cia_unavailable', detail: e.message }); }
      if (r0.status === 404) return R(404, { reason: 'unknown_account' });
      if (r0.status !== 200 || !Number.isInteger(r0.body?.slot) || r0.body.slot < 0) return R(401, { reason: 'recover_bad_code', cia: r0.body });
      let schema;
      try { schema = (await schemaFor()).schema; } catch (e) { if (e.reason === 'schema_invalid') return R(503, { reason: 'schema_invalid', detail: e.message }); throw e; }
      const profile = profileIn ?? Object.fromEntries(Object.entries(DEFAULT_PROFILE).filter(([k]) => schema.slots.some((x) => x.type !== 'unused' && x.name === k)));
      let attrs;
      try { attrs = await encodeProfile(schema, profile, { allowEmptyRequired: false }); }
      catch (e) { if (e.reason === 'bad_attr') return R(400, { reason: 'bad_attr', slot: e.slot, field: e.field, detail: e.detail, message: e.message }); throw e; }
      const normalized = normalizeProfile(schema, profile);
      await vault.refresh();
      if (!vault.hasVault()) await vault.setup(null);
      else if (!(await vault.key())) return LOCKED();
      const auid = await auidOf({ s_u });
      await vault.writeSecrets({ s_u: s_u.toString(), seed: seedHex, blind_u: null, sessionKeys: {} });
      await kv.set('registration', { uid, auid: auid.toString(), slot: r0.body.slot, provider: 'demo', profile: normalized, attrs, userCred: null });
      await putSessions({}); await kv.del('loginFlow'); lastSync = null; lastRegistry = null;
      return R(200, { uid, slot: r0.body.slot, auid: auid.toString(), format: seedHex ? 'seed' : 'raw' });
    },
    async wipe({ keepPasskey = true, keepLoginHint = false } = {}) {
      // R-12: passkey-web 은 패스키 연결(credential ID — 공개값)을 남긴다 — 금고·등록·세션은(예전 버전의 salt 보관분도) 지운다. 연결 끊기는 passkeyDisconnect.
      // 2026-11-18(사용자 요청): 데모 리셋은 연결도 끊는다 — 사용자 페이지가 데모 세대가 바뀌었을 때 keepPasskey:false 로 부른다(화면의 "모두 지우기" 는 기본값 그대로).
      // 2026-12-22(사용자 요청 — 래퍼 방식): 데모 리셋은 이 브라우저가 알던 첫 로그인 계정의 이메일만 남긴다(keepLoginHint) — 리셋 뒤 첫 로그인에도 login_hint 를 넘겨 Google 의 계정 고르기 화면이
      // 뜨지 않게(wrapperLogins 의 hint). 화면의 "모두 지우기" 는 남기지 않는다
      const keep = PK && keepPasskey ? ((await kv.get('passkey')) ?? null) : null;
      const hint = WRAP && keepLoginHint ? await loginHintNow() : null;
      await kv.clear(); vault.reset(); lastSync = null; lastRegistry = null; pendingReg = null; saltMemo = null; keyMemo = null; saltHold = null; dropRecover();
      if (keep) await kv.set('passkey', keep);
      if (hint) await kv.set('loginHint', hint);
      return R(200, { ok: true });
    },
    /** 가장 최근에 성공한 로그인의 단계별 기록(스펙 2026-11-19 login-flow F1) — 없으면 flow null. 화면의 "로그인 전체 플로우" 카드가 읽는다. */
    async loginFlow() { return R(200, { flow: (await kv.get('loginFlow')) ?? null }); },
    // ---- passkey-web(스펙 2026-11-17-mode3-passkey-web; 에이전트 /wallet/passkey/* 의 등가) ----
    /** 연결된 패스키(공개값). salt 는 싣지 않는다. */
    async passkeyState() {
      if (!PK) return R(409, { reason: 'not_passkey_mode' });
      const pk = (await kv.get('passkey')) ?? null;
      return R(200, { credentialId: pk?.credentialId ?? null, createdAt: pk?.createdAt ?? null, info: pk?.info ?? null });
    },
    /** 패스키 연결(만들기 또는 이미 있는 것 쓰기): 화면이 PRF 로 만든 s_u 를 함께 낸다. 등록이 있으면 그 auid 와 대조하고(아니면 저장하지 않는다 —
     *  에이전트 리뷰 I-2), 자동 금고를 만들고 credential(공개값)을 저장한다. s_u 는 형식·대조에만 쓰고 저장하지 않는다(2026-11-20: 10분 보관 제거) —
     *  등록 전에는 대조할 것이 없다(그때의 salt 는 등록할 때 패스키에서 다시 얻는다). */
    async passkeyConnect({ credentialId, s_u = null, info: infoIn = null } = {}) {
      if (!PK) return R(409, { reason: 'not_passkey_mode' });
      if (typeof credentialId !== 'string' || !/^[A-Za-z0-9_-]{1,1024}$/.test(credentialId)) return R(400, { reason: 'bad_credential_id' });
      // info(선택 — 스펙 2026-11-19 P2): 인증기가 알려 준 공개 정보(붙는 방식·transports·동기화 표시)와 고른 곳(hint). 표시와 다음 확인의 옵션에만 쓴다.
      const info = cleanPasskeyInfo(infoIn);
      if (info === undefined) return R(400, { reason: 'bad_passkey_info' });
      if (!isSalt(s_u)) return R(400, { reason: 'passkey_bad_salt' });
      const pk = (await kv.get('passkey')) ?? null;
      if (pk && pk.credentialId !== credentialId) return R(409, { reason: 'passkey_already_set' });
      const reg = await getReg();
      if (reg && (await auidOf({ s_u: BigInt(s_u) })).toString() !== String(reg.auid)) return R(409, { reason: 'passkey_mismatch' });
      await ensureVault();
      const keepInfo = info ?? pk?.info ?? null;   // 다시 연결하면 새 정보로 바꾼다 — 안 주면 있던 것을 둔다
      // 복구한 기기의 로컬 봉투(salt 봉투, 래퍼 방식)는 같은 패스키를 다시 연결해도 남긴다 — 없으면 예전과 같은 모양이다
      const keepEnv = pk?.via === 'envelope' ? { via: pk.via, envelope: pk.envelope } : {};
      if (!pk || info) await kv.set('passkey', { credentialId, createdAt: pk?.createdAt ?? now(), ...(keepInfo ? { info: keepInfo } : {}), ...keepEnv });
      return R(200, { ok: true });
    },
    /** 패스키 연결 끊기 — 등록이 남아 있으면 409 registered(그 계정을 쓸 수 없게 된다). withSalt 메모(와 예전 버전의 보관분)도 지운다. */
    async passkeyDisconnect() {
      if (!PK) return R(409, { reason: 'not_passkey_mode' });
      if (await getReg()) return R(409, { reason: 'registered' });
      await kv.del('passkey'); await kv.del('passkeyHold'); saltMemo = null; keyMemo = null; saltHold = null; dropRecover();   // 진행 중인 withSalt 범위의 메모도 — 끊은 뒤에는 그 salt 를 쓰지 않는다
      return R(200, { ok: true });
    },
    /** "salt 보기"(§2 4단계 — 속성 도구에 넣을 값): 패스키에서 얻는다. 화면에만 보인다. */
    async showSalt() {
      if (!PK) return R(409, { reason: 'not_passkey_mode' });
      if (WRAP) return R(409, { reason: 'salt_hidden' });   // 2026-11-25(스펙 user-attr-card): 래퍼에서는 salt 가 코어 밖으로 나오지 않는다 — 속성도 여기서 계산한다(wrapperAttrRecord)
      return R(200, { s_u: await saltNow() });
    },
    /** /user 의 "내 속성" 저장(스펙 2026-11-25 user-attr-card, 래퍼만): 속성 기록의 재료를 만든다 — 속성 도구와 같은 식(auidOf·attrCommit)이고 salt 는 돌려주지 않는다.
     *  형식은 패스키를 묻기 전에 본다. 이 브라우저의 등록·userCred·세션·세션 키·증명 캐시는 건드리지 않는다(반영은 다음 로그인의 syncProfileFromRecord·wrapperLocalRegister) — 즉시 세션을 지우는 saveProfile 과 다르다.
     *  2026-12-11(스펙 attr-save-retires-credential §5): 저장한 값이 서버의 반영된 값과 다르고 계정에 살아 있는 자격증명이 있으면 임시 사본과 함께 그 자격증명을 등록부에서 내린다(op 'retire',
     *  prev = liveCredential) — 그 자격증명의 세션(이 브라우저·다른 기기)의 거래는 체인에서 거절된다. 내린 뒤 거울이 따라올 때까지 기다린다(D8). 409 cred_changed 는 "아무 일 없음" 이 아니다 —
     *  다시 읽고 다시 판단한다(최대 세 차례). 결과 copy: retired(+ 거울 대기가 시간을 넘기면 mirrorLag: true) | applied | stored | failed | unknown(뜻은 그대로).
     *  내리려 했는데 내리지 못했으면 notRetired 에 까닭(chain_unavailable·cred_unknown·publish_failed·cred_changed·cia_unavailable·서버 사유) — 그때 copy 는 지금 길의 값이다
     *  (publish_failed 는 서버가 임시 사본까지 되돌렸으므로 다시 올리지 않고 failed — "이 브라우저에만"). 사본을 읽지 못해 내리지 못했을 때도 notRetired(그 까닭 — 2026-12-14 F2).
     *  applied 인데 이 계정에 살아 있는 자격증명이 없으면 credLive: false(2026-12-14 F7 — 그 값은 다음 로그인이 올린다). */
    async wrapperAttrRecord({ profile } = {}) {
      if (!WRAP) return R(409, { reason: 'not_wrapper_mode' });
      if (!profile || typeof profile !== 'object' || Array.isArray(profile)) return R(400, { reason: 'bad_attr', detail: 'profile_required' });
      let schema;
      try { schema = (await schemaFor()).schema; } catch (e) { if (e.reason === 'schema_invalid') return R(503, { reason: 'schema_invalid', detail: e.message }); throw e; }
      const blank = Object.fromEntries(schema.slots.filter((s) => s.type === 'int' || s.type === 'enum').map((s) => [s.name, '']));
      let attrs, normalized;
      try { normalized = normalizeProfile(schema, profile); attrs = await encodeProfile(schema, { ...blank, ...normalized }, { allowEmptyRequired: false }); }
      catch (e) { if (e.reason === 'bad_attr') return R(400, { reason: 'bad_attr', slot: e.slot, field: e.field, detail: e.detail, message: e.message }); throw e; }
      return core.withSalt(async () => {
        const { s_u: s, copyKey, link } = await copyHeldOrNow(), reg = await getReg(), auid = (await auidOf({ s_u: BigInt(s) })).toString();
        // copy(R2): 저장한 값을 서버의 **지금 값**과 견준다(이 브라우저의 등록은 낡았을 수 있다 — 다른 기기가 그 뒤 로그인으로 바꿨으면 "같은 값" 이 아니다. 검토 2026-11-28 I-2).
        //  · 서버의 반영된 값(사본)과 같다 → 올릴 것이 없다. 남은 임시 사본이 있으면 지운다(값을 바꿨다 되돌린 경우) — 'applied'
        //  · 서버의 임시 사본과 같다 → 이미 올라가 있다 — 'stored'
        //  · 다르거나 서버의 값을 모른다 → 올린다 — 'stored' | 'failed' | 'unknown'(이 브라우저에 등록이 없고 서버가 받지 않았다 — 한 번도 로그인하지 않았을 수 있다)
        const eq = (a) => JSON.stringify((a ?? []).map(String)) === JSON.stringify(attrs.map(String));
        let v = await fetchVault({ s_u: s, copyKey, link });
        const same = v.ok ? eq(v.attrs) : Boolean(reg) && eq(reg.attrs);
        //  · (2026-12-11) 서버의 반영된 값과 다르고 살아 있는 자격증명이 있다 → 임시 사본을 올리며 그 자격증명을 내린다 — 'retired'
        let up = null, notRetired = null, sentPrev = null;
        const atOf = (r) => { const ms = typeof r?.body?.at === 'string' ? Date.parse(r.body.at) : NaN; return Number.isFinite(ms) ? ms : null; };
        for (let round = 0; round < 3 && !up; round++) {
          if (round > 0) v = await fetchVault({ s_u: s, copyKey, link });
          // 사본을 읽지 못했다("모른다" — 닿지 못함·열리지 않음): 내릴 자격증명(prev)을 정할 수 없어 내리지 않는다. 이 브라우저에 등록이 있고 그 속성과 다른 값이면 내려야 했을 수 있으므로
          // 까닭을 남긴다(2026-12-14 셀프 피드백 3 F2 — 그전에는 임시 사본만 올라가 "저장했습니다" 만 나왔고 옛 세션의 거래가 계속 됐다). 화면이 "등록부에는 아직 반영하지 못했습니다" 를 붙인다
          // 이 계정의 슬롯에 자격증명이 아직 살아 있을 때만(이 브라우저의 것이든 다른 기기가 올린 것이든 — 체인을 못 읽으면 모른다, 그때도 말한다). 이미 내려갔으면 내릴 것을 못 내린 것이 아니다.
          // vault_empty(사본 없이 발급된 계정)도 같다 — 살아 있는 자격증명이 있으면 prev 를 정할 수 없어 못 내렸다(fix round 1 M6). vault_refused(계정 없음·폐기)는 내릴 것이 없다
          if (!v.ok) { if (reg && v.reason !== 'vault_refused' && !eq(reg.attrs) && (await slotLive(reg))) notRetired = v.reason; break; }
          if (eq(v.attrs)) break;
          const live = await liveCredential(v, { s_u: s, reg });
          if (live?.unknown) { notRetired = live.unknown; break; }
          if (live === null) {
            // 살아 있는 자격증명이 없다. 앞 차례의 은퇴가 답을 잃었거나 넘어갔는데 그 리프가 내려갔고 서버의 임시 사본이 이 값이면 — 그 은퇴가 된 것이다
            if (sentPrev && v.draft && eq(v.draft.attrs)) up = { result: 'retired', at: v.draft.at, wait: { slot: sentPrev.slot, leaf: sentPrev.leaf, epoch: null } };
            break;
          }
          if (eq(live.attrs)) break;
          sentPrev = live;
          const r = await vaultCall({ link, auid, op: 'retire', prev: live.prev, seal: (t) => sealDraft({ key: copyKey, auid, data: { v: 1, profile: normalized, attrs: attrs.map(String), t } }) });
          if (r?.status === 200 && r.body?.retired === true) up = { result: 'retired', at: atOf(r), wait: { slot: live.slot, leaf: live.leaf, epoch: isDec(String(r.body.epoch ?? '')) ? BigInt(r.body.epoch) : null } };
          // 서버는 살아 있는 자격증명이 없다고 봤다 — 임시 사본만 받았다. 지갑은 캐노니컬에서 살아 있는 리프를 봤으므로 내려갔다고 말하지 않는다(검토 M-4: 서버 로컬과 체인이 어긋난 경우 옛 세션이 거래할 수 있다)
          // 다만 캐노니컬을 한 번 다시 읽어 그 슬롯이 이제 비었으면 내려간 것이다(2026-12-12 최종 검토 M-3): 앞 차례의 은퇴가 답을 잃었는데(30초 초과) 그 게시가 이 요청보다 먼저 끝났다 —
          // 서버의 계정 줄에서 이 요청은 "자격증명 없음" 을 본다. 그때는 은퇴한 것으로 보고 거울을 기다린다(거짓 "등록부에는 아직 반영하지 못했습니다" 를 내지 않는다)
          else if (r?.status === 200) {
            let gone = false;
            try { gone = (await chain.canonicalRegistry()).leafAt(live.slot) === 0n; } catch { gone = false; }
            if (gone) up = { result: 'retired', at: atOf(r), wait: { slot: live.slot, leaf: live.leaf, epoch: null } };
            else { up = { result: 'stored', at: atOf(r) }; notRetired = 'server_no_cred'; }
          }
          else if (r?.status === 503 && r.body?.reason === 'publish_failed') { up = { result: 'failed', at: null }; notRetired = 'publish_failed'; }
          else {
            notRetired = r && typeof r.body?.reason === 'string' ? r.body.reason : 'cia_unavailable';
            // 409 cred_changed(다른 기기가 먼저 바꿨다 — 옛 자격증명이 이미 내려갔을 수도 있다)·답을 잃음은 다시 읽고 판단한다. 그 밖의 거절은 지금 길로
            if (!(r === null || (r.status === 409 && r.body?.reason === 'cred_changed'))) break;
          }
        }
        if (!up) {
          if (v.ok && eq(v.attrs)) up = v.draft ? await saveDraft({ link, copyKey, auid, profile: normalized, attrs, clear: true }) : { result: 'cleared', at: null };
          else if (v.ok && v.draft && eq(v.draft.attrs)) up = { result: 'stored', at: v.draft.at };
          else up = await saveDraft({ link, copyKey, auid, profile: normalized, attrs });
        }
        // credLive(2026-12-14 셀프 피드백 3 F7): 서버의 반영된 값과 같은데(applied — 바꿨다가 되돌린 값 등) 이 계정에 살아 있는 자격증명이 없다(앞 저장이 내렸다) — false.
        // 그 값은 다음 로그인이 새 자격증명으로 올린다. 화면이 상태 줄을 "로그인에 반영됐습니다" 대신 그렇게 말한다. 살아 있거나 가리지 못하면 싣지 않는다
        let credLive = null;
        if (up.result === 'cleared' && v.ok) { const live = await liveCredential(v, { s_u: s, reg }); if (live === null) credLive = false; }
        let mirrorLag = false;
        if (up.result === 'retired') { notRetired = null; mirrorLag = !(await waitMirrorRetired(up.wait)); }
        // publish_failed: 서버가 임시 사본까지 되돌렸다 — 이 브라우저에 등록이 없어도 "서버에 올리지 못했다"(failed)다(검토 M-3 — unknown 이면 화면이 경고 없이 넘어간다)
        const copy = up.result === 'retired' ? 'retired' : up.result === 'cleared' ? 'applied' : up.result === 'stored' ? 'stored' : reg || notRetired === 'publish_failed' ? 'failed' : 'unknown';
        // at: 그 값을 서버가 받은 시각(올렸을 때) — 화면이 기록의 시각으로 쓴다
        return R(200, { schema: { id: schema.id, version: schema.version }, auid, profile: normalized, attrs, commit: await attrCommit({ s_u: s, attrs }), registered: Boolean(reg), same, copy, at: up.at,
          ...(mirrorLag ? { mirrorLag: true } : {}), ...(notRetired ? { notRetired } : {}), ...(credLive === false ? { credLive: false } : {}) });
      });
    },
    /** zkIdP 페이지의 증명 로그인(스펙 2026-11-19 passkey-proof-login L8): IdP 가 그 브라우저 세션에 내준 nonce 로 "이 계정 auid 의 s_u 를 안다" 는 π_IdP 를 만든다
     *  (ctx = loginCtx(nonce)). 본문은 uid·nonce·증명 필드뿐이다(비밀 없음) — 승인 창이 IdP 오리진이 연 창에만 돌려준다. 미등록·형식 오류는 salt 를 얻기 전에 끝난다. */
    async idpLoginProof({ nonce } = {}) {
      if (!PK) return R(409, { reason: 'not_passkey_mode' });   // 리뷰 M10: 증명 로그인은 passkey-web 의 것 — web 모드의 동작은 그대로
      let ctx;
      try { if (!isDec(nonce)) throw new Error('nonce'); ctx = await loginCtx({ nonce: BigInt(nonce) }); } catch { return R(400, { reason: 'malformed' }); }
      if (!(await getReg())) return R(409, { reason: 'not_registered' });
      const src = await source();
      if (src === null) return R(409, { reason: 'not_registered' });
      if (src === 'locked') return LOCKED();
      const reg = src.registration();
      return R(200, { uid: String(reg.uid), nonce, ...(await authProof(reg.uid, reg.s_u, ctx, { purpose: 'idp_login' })) });
    },
    // ---- 패스키 가입(스펙 2026-11-20 passkey-google-signup §2) — zkIdP 페이지의 "패스키로 로그인" 이 미등록 브라우저에서 Google 로 확인한 이메일로 계정을 만든다 ----
    /** 1단계(Google 로 가기 전): 패스키 → s_u, zkIdP 에서 uid 를 예약받아 등록 증명과 (loginNonce 가 있으면) zkIdP 로그인 증명을 미리 만든다. π_IdP 의 공개 입력에
     *  uid 가 들어가서 uid 를 먼저 받아야 한다. 돌려주는 것은 공개값뿐이다(uid·auid·n·tag·증명) — 창이 Google 을 다녀오는 동안 sessionStorage 에 둔다. salt 는 싣지 않는다.
     *  googleNonce = regNonce(tag): Google 토큰을 이 패스키의 이 등록 요청에 묶는다(G4). salt: 방금 만든 패스키의 값(창이 넘긴다 — 패스키를 다시 묻지 않게), 없으면 패스키에서. */
    async signupPrepare({ loginNonce = null, salt = null } = {}) {
      if (!PK) return R(409, { reason: 'not_passkey_mode' });
      const existing = await getReg();
      if (existing) return R(409, { reason: 'already_registered', uid: existing.uid });
      let lctx = null;
      if (loginNonce !== null) { try { if (!isDec(loginNonce)) throw new Error('nonce'); lctx = await loginCtx({ nonce: BigInt(loginNonce) }); } catch { return R(400, { reason: 'malformed' }); } }
      if (!((await kv.get('passkey')) ?? null)?.credentialId) return R(409, { reason: 'passkey_setup_required' });
      if (salt !== null && !isSalt(salt)) return R(400, { reason: 'passkey_bad_salt' });
      const s = salt !== null ? BigInt(salt).toString() : await saltNow();
      const auid = (await auidOf({ s_u: BigInt(s) })).toString();
      let rv;
      try { rv = await idp.post('/cia/signup/reserve', {}); } catch (e) { return R(502, { reason: 'idp_unreachable', detail: e.message }); }
      if (rv.status !== 200 || !isDec(rv.body?.uid) || BigInt(rv.body.uid) >= SCALAR_MAX) return R(rv.status === 403 ? 403 : 502, { reason: typeof rv.body?.reason === 'string' ? rv.body.reason : 'signup_failed', cia: rv.body });
      const uid = BigInt(rv.body.uid).toString(), n = randomScalar();
      const reg = { auid, n: n.toString(), ...(await authProof(uid, s, await registerCtx({ n }), { purpose: 'register' })) };
      const login = lctx ? { uid, nonce: loginNonce, ...(await authProof(uid, s, lctx, { purpose: 'idp_login' })) } : null;
      return R(200, { uid, googleNonce: regNonce(BigInt(reg.tag)), reg, login });
    },
    /** 2단계(Google 에서 돌아온 뒤): 1단계의 요청 본문과 Google 토큰으로 가입+등록한다 — 패스키를 묻지 않는다(증명은 이미 있다). 속성은 기본값(G5).
     *  이미 그 Google 계정의 zkIdP 계정이 있으면 409 signup_exists(본문 cia.uid) — 창이 signupRestore 로 잇는다. */
    async signupFinish({ idToken, uid, reg } = {}) {
      if (!PK) return R(409, { reason: 'not_passkey_mode' });
      if (typeof idToken !== 'string' || !idToken || !isDec(uid) || !reg || typeof reg !== 'object' || !isDec(reg.auid) || !isDec(reg.n)) return R(400, { reason: 'malformed' });
      return registerWith({ uid: BigInt(uid).toString(), auth: { signup: true, uid: BigInt(uid).toString(), id_token: idToken }, makeReg: async () => ({ s_u: null, auid: BigInt(reg.auid), seed: null, body: reg }), profileIn: null, vaultPassword: null, providerName: 'demo', extraBody: signupExtra });
    },
    /** 복구(G3·G7): 그 Google 계정의 zkIdP 계정(uid)이 이미 있고 같은 패스키다 — 그 uid 로 등록 증명을 다시 만들어(패스키 한 번) 기존 등록을 돌려받는다.
     *  n 은 1단계의 값 그대로여야 한다 — tag 가 같아야 같은 Google 토큰이 이 요청에 맞는다. */
    async signupRestore({ idToken, uid, n } = {}) {
      if (!PK) return R(409, { reason: 'not_passkey_mode' });
      if (typeof idToken !== 'string' || !idToken || !isDec(uid) || BigInt(uid) >= SCALAR_MAX || !isDec(n)) return R(400, { reason: 'malformed' });
      const s = await saltNow();
      return registerWith({ uid: BigInt(uid).toString(), auth: { signup: true, uid: BigInt(uid).toString(), id_token: idToken }, makeReg: async () => ({ s_u: BigInt(s), auid: await auidOf({ s_u: BigInt(s) }), seed: null, n: BigInt(n) }), profileIn: null, vaultPassword: null, providerName: 'demo', extraBody: signupExtra });
    },
    /** 이 패스키 salt 의 auid — 인증 창(등록·복구)에 넣는 값. salt 는 응답에 없다. */
    async passkeyAuid() {
      if (!PK) return R(409, { reason: 'not_passkey_mode' });
      return R(200, { auid: (await auidOf({ s_u: BigInt(await saltNow()) })).toString() });
    },
    /** 인증 창 등록 코드로 등록(W5·W6, 에이전트 /wallet/register {uid, code, s_u} 의 등가): salt 는 패스키에서. IdP 를 부르기 **전에**
     *  속성 도구 기록(recordAuid — 2026-11-20 부터 기록에는 salt 가 없고 그 salt 의 auid 만 있다. 옛 기록은 recordSalt)과 인증 창에 넣은 auid 를 대조한다 — 다르면 등록 코드를 태우지 않고 409. 같은 계정·같은 auid 의 재등록(계정 복구)이면
     *  IdP 가 기존 슬롯을 돌려주며 restored:true 를 싣는다. 201 본문의 issue_code 는 이어지는 발급(login 의 authCode)용 — 저장하지 않는다. */
    async registerWithCode({ uid, code, auid = null, profile = null, recordSalt = null, recordAuid = null } = {}) {
      if (!PK) return R(409, { reason: 'not_passkey_mode' });
      if (!isDec(uid) || typeof code !== 'string' || !code) return R(400, { error: 'uid(10진 문자열), code 필요' });
      if (BigInt(uid) >= SCALAR_MAX) return R(400, { error: 'uid 는 2^250 미만' });
      const existing = await getReg();
      if (existing) return R(409, { reason: 'already_registered', uid: existing.uid });   // 패스키를 묻기 전에(registerWith 도 다시 본다)
      const s = await saltNow();
      const myAuid = (await auidOf({ s_u: BigInt(s) })).toString();
      if (recordSalt !== null && !(isDec(String(recordSalt)) && BigInt(recordSalt).toString() === s)) return R(409, { reason: 'attr_record_salt_mismatch' });
      if (recordAuid !== null && !(isDec(String(recordAuid)) && BigInt(recordAuid).toString() === myAuid)) return R(409, { reason: 'attr_record_salt_mismatch' });   // 다른 salt 로 만든 기록(사유 이름은 그대로)
      if (auid !== null && !(isDec(String(auid)) && BigInt(auid).toString() === myAuid)) return R(409, { reason: 'register_auid_mismatch' });
      return registerWith({
        uid, auth: { uid, code }, makeReg: async () => ({ s_u: BigInt(s), auid: BigInt(myAuid), seed: null }), profileIn: profile, vaultPassword: null, providerName: 'demo',
        extraBody: (cia) => ({ issue_code: typeof cia.issue_code === 'string' ? cia.issue_code : null, ...(cia.restored === true ? { restored: true } : {}) }),
      });
    },
    /** 속성 도구 기록으로 속성 맞추기(W5): 기록의 auid(2026-11-20 — 기록에는 salt 가 없다. 옛 기록은 그 salt 로 계산)가 등록과 같을 때만 saveProfile — 다르면 409(속성을 바꾸지 않는다). */
    async syncProfileFromRecord({ recordSalt = null, recordAuid = null, profile } = {}) {
      const reg = await getReg();
      if (!reg) return R(409, { reason: 'not_registered' });
      const recAuid = recordAuid !== null ? (isDec(String(recordAuid)) ? BigInt(recordAuid).toString() : null) : isSalt(String(recordSalt ?? '')) ? (await auidOf({ s_u: BigInt(recordSalt) })).toString() : null;
      if (recAuid === null || recAuid !== String(reg.auid)) return R(409, { reason: 'attr_record_salt_mismatch' });
      return ops.saveProfile(profile);
    },
  };
  /** execute 영수증 → 응답 공통부(에이전트 receiptResult 의 등가). 2026-12-25: 체인 위 속성 공개가 없어 disclosure·onchainDisclosure 칸이 없다. */
  function receiptResult(receipt, walletAddr) {
    const parsed = parseExecuteReceipt(receipt, walletAddr);
    return {
      txHash: receipt.hash, wallet: walletAddr, status: receipt.status, blockNumber: receipt.blockNumber ?? null, ok: parsed.executed?.success ?? null, gasUsed: receipt.gasUsed.toString(),
      nonce: parsed.executed ? parsed.executed.nonceUsed.toString() : null,
      executed: parsed.executed ? { nonceUsed: parsed.executed.nonceUsed.toString(), to: parsed.executed.to, value: parsed.executed.value.toString(), success: parsed.executed.success } : null,
    };
  }
  // 모든 동작은 던지지 않는다(에이전트의 라우트 catch·전역 오류 핸들러 자리): 금고가 도중에 잠기면(만료) 423, 그 밖은 500 internal.
  const guard = (name, fn) => async (...args) => {
    try { return await fn(...args); }
    catch (e) {
      if (e?.reason === 'locked') return LOCKED();
      // passkey-web: salt 공급원(saltNow)과 주입된 패스키(derive)가 태그한 사유 — passkey_setup_required·passkey_mismatch·passkey_cancelled 등. web 모드는 이전처럼 아래 500.
      if (PK && typeof e?.reason === 'string' && e.reason.startsWith('passkey_')) return R(409, { reason: e.reason });
      // 래퍼 방식의 salt 봉투(복구한 기기의 로컬 봉투가 열리지 않는 등) — 사유 그대로. 그 밖의 모드에는 이 사유가 없다.
      if (WRAP && typeof e?.reason === 'string' && /^(envelope_|recover_)/.test(e.reason)) return R(409, { reason: e.reason });
      if (WRAP && typeof e?.reason === 'string' && e.reason.startsWith('recovery_code_')) return R(400, { reason: e.reason });
      // 워커·자산 로더가 태그한 사유는 보존한다(페이지가 "증명 키를 받을 수 없습니다" 로 안내).
      if (e?.reason === 'zk_assets_unavailable') return R(503, { reason: 'zk_assets_unavailable', detail: e.message });
      if (e?.reason === 'proof_timeout') return R(503, { reason: 'proof_timeout', detail: e.message });   // 증명 워커가 상한 안에 답하지 않았다(2026-12-19 L3 — prover_client.js)
      if (WRAP && e?.reason === 'chain_unavailable') return R(503, { reason: 'chain_unavailable', detail: e.message });   // 상한을 넘긴 체인 id 읽기 등(2026-12-19 L18 — chain.js 가 태그한다)
      if (WRAP && e?.reason === 'session_key_unreadable') return R(409, { reason: 'session_key_unreadable' });   // 세션 키가 이 패스키로 열리지 않는다 — 세션은 남긴다(2026-12-20 판정 S6)
      log(`[user-core] ${name} 처리되지 않은 오류: ${e?.stack ?? e}`);
      return R(500, { reason: 'internal', detail: e?.message ?? String(e) });
    }
  };
  // 로그인 전체 플로우(스펙 2026-11-19 login-flow F1·F2): login 을 감싸 단계 기록을 모으고, 성공했을 때만 남긴다. 값은 저장된 세션 레코드의 공개값이다.
  const loginRun = ops.login;
  ops.login = async (body, opts) => {
    const flow = { t0: Number.isFinite(opts?.flowT0) ? opts.flowT0 : tick(), steps: [] };   // flowT0: 래퍼 로그인이 패스키를 로그인 함수 앞에서 물었을 때 그 시작 시각
    flowRec = flow;
    if (saltDepth === 0) scopeDerive = null;   // 범위 밖의 로그인: 앞선 동작의 패스키 시간을 이 로그인의 것으로 세지 않는다
    for (const [k, ms] of Array.isArray(opts?.flowPre) ? opts.flowPre : []) flowStep(k, ms);   // 로그인 함수 앞에서 잰 단계(래퍼의 사본 읽기)
    let r;
    try { r = await loginRun(body, opts); } finally { if (flowRec === flow) flowRec = null; }
    // 시연용 변조(fake_sig·fake_proof)를 건 로그인은 코어에서는 200 이지만 서비스가 거절한다 — "성공한 로그인" 으로 남기지 않는다(F1, 리뷰 M-6).
    if (r?.status === 200 && !r.body?.demo) {
      try {
        let rsKey = String(body.r_s); try { rsKey = BigInt(body.r_s).toString(); } catch { /* 형식 검사는 login 이 했다 */ }   // 세션은 정규형(앞자리 0 없는 10진)으로 저장된다(리뷰 M-7)
        const s = (await getSessions())[rsKey] ?? null;
        const reg = await getReg();
        await kv.set('loginFlow', {
          at: now(), arid: String(body.arid), origin: body.origin ?? null, serviceName: s?.serviceName ?? null,
          totalMs: Math.round((tick() - flow.t0) * 1000) / 1000, steps: flow.steps,
          values: {
            r_s: rsKey, r_rp: String(body.r_rp), uid: reg ? String(reg.uid) : null, pk_i: s?.pk_i ?? null, auid_s: s?.auid_s ?? null, arid_s: s?.arid_s ?? null,
            Cf_u: s?.credential?.Cf_u ?? null, Cf_s: s?.credential?.Cf_s ?? null, max_height: s?.credential?.max_height != null ? String(s.credential.max_height) : null,
            PPID: s?.PPID ?? null, regRoot: r.body.regRoot ?? null, hasIdToken: typeof r.body.id_token === 'string',
            // 래퍼 방식만: 보낸 Google 토큰과 돌려받은 세션 토큰의 내용(서명 없이), 서명된 자격증명의 나머지 칸 — /common/flow.html 의 ③·④ 를 누르면 보인다
            ...(WRAP && opts?.wrapper ? { chainid: s?.credential?.chainid != null ? String(s.credential.chainid) : null, allowAgent: s?.credential?.allowAgent != null ? String(s.credential.allowAgent) : null,
              tokens: { google: tokenView(opts.wrapper.idToken), session: tokenView(r.body.id_token) } } : {}),
          },
        });
      } catch (e) { log(`[user-core] 로그인 플로우 기록 실패: ${e?.message ?? e}`); }   // 기록 실패는 로그인을 막지 않는다
    }
    return r;
  };
  const core = { vault, chain, idp };
  for (const [name, fn] of Object.entries(ops)) core[name] = guard(name, fn);
  /** 한 동작 = 패스키 최대 한 번(R-8): fn 안의 동작은 처음 얻은 salt 를 메모리로 다시 쓴다. 중첩 가능 — 가장 바깥 범위가 끝나면(던져도) 메모를 버린다.
   *  fresh(스펙 2026-11-19 passkey-proof-login L4): 호출부 호환으로 받는다 — 2026-11-20 부터 저장된 보관분이 없어 모든 범위의 첫 salt 가 패스키에서 오므로,
   *  남은 뜻은 "앞선(바깥 범위의) 메모를 비운다" 뿐이다. */
  core.withSalt = async (fn, { fresh = false } = {}) => {
    if (saltDepth === 0) scopeDerive = null;
    saltDepth++;
    if (fresh) { saltMemo = null; keyMemo = null; }   // L4: 앞선 메모로 건너뛰지 않는다. 패스키가 실패하면 그대로 실패한다
    try { return await fn(); }
    finally { if (--saltDepth === 0) { saltMemo = null; keyMemo = null; if (!liveMemo(recoverOffer)) recoverMemo = null; } }
  };
  /** Google(OIDC) 등록 1단계(스펙 2026-10-16 §3.1; 2026-11-13 스펙 no-pk-u §3.3): 등록 재료(s_u)와 난수 n 을 먼저 만들고 토큰을 그 등록 요청의 tag 에 묶을
   *  nonce = regNonce(Poseidon(T_TAG, s_u, registerCtx(n))) 를 낸다 — uid 는 토큰의 sub 로 정해지므로 auid 는 completeRegistration 에서 만든다. 재료는 이 페이지의
   *  메모리(pendingReg)에만 두고, 부를 때마다 새로 만든다(토큰은 1회용). { status, body } 가 아니라 { nonce, pending:true } 를 돌려준다. */
  core.prepareRegistration = async () => {
    if (PK) throw tag('passkey_mode');   // R-6: 무작위 salt 등록 재료는 passkey-web 에서 만들지 않는다
    const seedBytes = new Uint8Array(randomBytes(32));
    const { s_u } = registrationSecretsFromSeed(seedBytes);   // 2026-10-21: 복구 코드용 시드에서 유도
    const n = randomScalar();
    const nonce = regNonce(await tagOf({ s_u, ctx: await registerCtx({ n }) }));
    pendingReg = { s_u, n, nonce, seed: bytesHex(seedBytes) };
    return { nonce, pending: true };
  };
  /** 존재 신호 6개(정적 서버 POST /wallet/presence 의 본문). 세션 수·rpCount 는 저장 세션에서, txs·disclosedTxs 는 txs 배열에서 센다 —
   *  다시 읽기를 넘긴다. rpCount 는 "지금 몇 RP 에 로그인 상태인가"다(세션이 지워지면 함께 준다). 던지지 않는다. */
  core.health = async () => {
    try {
      const reg = await getReg(); const sessions = await getSessions(); const txs = await getTxs();
      return { registered: Boolean(reg), hasCred: Boolean(reg?.userCred), sessions: Object.keys(sessions).length, rpCount: new Set(Object.values(sessions).map((s) => String(s.arid))).size, txs: txs.length, disclosedTxs: txs.filter((t) => t.disclosed).length };
    } catch (e) {
      log(`[user-core] health 오류: ${e?.stack ?? e}`);
      return { registered: false, hasCred: false, sessions: 0, rpCount: 0, txs: 0, disclosedTxs: 0 };
    }
  };
  return core;
}
