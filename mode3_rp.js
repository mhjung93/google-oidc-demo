// Mode 3 RP (:3100). 스펙: docs/superpowers/specs/2026-09-10-mode3-demo-ui-design.md §4
//
// server.js(:3000, Mode 1/2)와 나란히 두는 별도 프로세스다. 그쪽 코드를 import 하지 않는다.
// 검증(설계 §6.3 7단계)은 전부 lib/mode3_rp.js 에 있고 여기는 등록·challenge 관리 + HTTP 만이다.
// 세션은 메모리 Map(r_s → PPID·pk_i·max_height·allowAgent·regRoot·auid_s·arid_s·r_rp) 뿐이고 쿠키는 없다 — 데모의 요점은 검증 결과다(스펙 §4.2).
// V4(2026-09-18): 팩토리 배포(§6.1), 로그인 V4(max_height·allowAgent, σ 는 서버 챌린지 위), 트랜잭션 해시 개봉(§6.2).
import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash, timingSafeEqual, randomBytes, randomInt } from 'node:crypto';
import { ethers } from 'ethers';
import { createRpVerifier, verifySessionRequest, canonicalProof, proofFromCalldata, verifyCalldataProof, uniqueMembers } from './lib/mode3_rp.js';
import { VKEY_PATH } from './lib/mode3_wallet.js';
import { readJson, writeJsonAtomic } from './lib/mode3_state.js';
import { verifyRpCert } from './lib/mode3_rp_cert.js';
import { randomScalar } from './lib/mode3_credential.js';
import { createShare, combinePublicKey, verifyShare } from './lib/mode3_trace.js';
import { traceRegistryAt, listOpenRequests } from './lib/mode3_trace_chain.js';
import { signOpenRequest, signOpenResult, signTraceResult } from './lib/mode3_opening.js';
import { deployVerifier, deployFactory, deployAttrGate, decodeExecuteCalldata, parseExecuteReceipt, walletInterface, factoryAt, walletAt, FACTORY_ABI, MAX_ROOT_AGE_DEFAULT, MAX_LIFETIME_DEFAULT, ROOT_WINDOW_DEFAULT, ALLOWED_COUNTRIES_DEFAULT, MIN_AGE_DEFAULT, PUB_INDEX } from './lib/mode3_onchain.js';
import { setRoot } from './lib/mode3_set_tree.js';
import { buildRpHealth, applyHealthHeaders, bounded, originList } from './lib/mode3_health.js';
import { DEFAULT_ATTR_SCHEMA, loadSchema, slotIndexOf, encodeMembers, schemaInfo } from './lib/mode3_attr_schema.js';
import { createRemoteJWKSet, jwtVerify } from 'jose';   // zkIdP ID 토큰(ES256) 검증(2026-11-09 Phase 1)
import session from 'express-session';
import { openAccountStore, AccountError } from './lib/mode3_rp_accounts.js';
import { openCustody, custodySeedFileOf } from './lib/mode3_rp_custody.js';
import { socialConfigFromEnv, mountRpSocial, setRpSession, jwtPublicView } from './lib/mode3_rp_social.js';
import { listenMaybeTls } from './lib/mode3_tls.js';
import { loadZkLogin, mountZkLogin } from './lib/mode3_rp_zklogin.js';
import { mountRpZkl, createZklTokenVerifier, tokenKind } from './lib/mode3_rp_zkl.js';
import { MODE3_ROOTS_ABI } from './lib/mode3_log.js';
import { readInnerFailure, revertTextOf } from './lib/mode3_inner_call.js';
import { waitReceipt, waitMined } from './lib/mode3_receipt.js';
import { estimateGasPinned } from './lib/mode3_estimate.js';   // 가스 추정을 한 블록에 고정한다(2026-12-24 셀프 피드백 고치기 G1 — geth 의 pending 추정이 이분 탐색 도중 상태가 바뀌어 엉뚱한 값을 냈다)

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.MODE3_RP_PORT) || 3100;
// 수신 주소(2026-10-20, VM 분리 데모): 기본은 지금처럼 127.0.0.1. 다른 기계에서 붙게 하려면 MODE3_BIND_HOST=0.0.0.0.
const BIND_HOST = process.env.MODE3_BIND_HOST || '127.0.0.1';
const CIA_URL = process.env.MODE3_CIA_URL || 'http://127.0.0.1:4100';
// 브라우저용 IdP 주소(2026-11-09 리뷰 I-2): 분리 데모는 브라우저가 IdP 를 localhost:4100(SSH 터널)으로 연다 — 페이지 링크(rp_info.ciaUrl)·health CORS 는
// 이 값을, 서버 간 호출(위 CIA_URL)은 VM 주소를 쓴다. 없으면 CIA_URL 과 같다.
const CIA_BROWSER_URL = process.env.MODE3_CIA_BROWSER_URL || CIA_URL;
/** 오리진 정규화(리뷰 C-M8, 2026-11-03): 끝의 '/'·경로가 섞여 들어와도 브라우저가 보내는 Origin 헤더와 같은 꼴로 맞춘다. */
const normOrigin = (u) => { try { return new URL(u).origin; } catch { return u; } };
const WALLET_ORIGIN = normOrigin(process.env.MODE3_WALLET_AGENT_ORIGIN || 'http://127.0.0.1:5100');
// 지갑 모드(2026-11-18): 페이지 문구에만 쓴다 — passkey-web 이면 화면이 "스냅" 대신 "zk 클라이언트" 라 부른다(/mode3/health 의 walletKind, cia.js 와 같다).
const WALLET_KIND = process.env.MODE3_WALLET_KIND || '';
// 추적 기록 등록부(스펙 2026-11-26 ppid-account-trace): 주소가 있으면 로그인에 "그 PPID 의 기록이 있다" 를 요구하고, 사용자의 증명을 대신 올려 주며(중계), 개봉을 체인의 거래로 요청한다.
// 없으면 꺼진 것이다 — 아무 경로도 바뀌지 않는다.
const TRACE_REGISTRY = /^0x[0-9a-fA-F]{40}$/.test(process.env.MODE3_TRACE_REGISTRY || '') ? process.env.MODE3_TRACE_REGISTRY : null;
const LOG_ADDRESS = process.env.CIA_LOG_ADDRESS || null;   // 캐노니컬 표시용(/api/mode3/rp_info) — 검증기는 이 주소를 읽지 않는다(V10). MODE3_REV_CHAIN_RPC 가 있으면 움직이는 요청의 판정 전에 이 로그의 root 를 읽는다(후속 G1, 아래 canonicalRegRoot)
const MIRROR_ADDRESS = process.env.MODE3_MIRROR_ADDRESS || null;
const RPC_URL = process.env.CIA_RPC_URL || 'http://127.0.0.1:8545';
// 2026-11-18(전체 리뷰 1): 120초 → 360초. 챌린지는 승인 창을 열기 전에 발급되고 창이 끝난 뒤 /login 에서 소비된다 — 창 대기 시간(mode3/rp.html POPUP_TIMEOUT_MS 300초)보다
// 짧으면 첫 로그인(등록·발급·게시 대기·증명)이 창에서는 성공하고 여기서 bad_challenge 로 끝난다. 창 대기 시간을 늘리면 이 값도 함께 늘린다(tests/test_mode3_rp_challenge_ttl.mjs).
const CHALLENGE_TTL_MS = Number(process.env.MODE3_CHALLENGE_TTL_MS) || 360_000;

if (!LOG_ADDRESS) { console.error('[rp] CIA_LOG_ADDRESS 가 없다'); process.exit(1); }
// V10: RP 는 등록부 체인의 캐노니컬 Mode3Log 를 직접 읽지 않고 자기 체인의 거울(Mode3Mirror)만 읽는다(설계 §2·§5).
if (!MIRROR_ADDRESS) { console.error('[rp] MODE3_MIRROR_ADDRESS 가 없다 — 이 체인의 Mode3Mirror 주소(V10)'); process.exit(1); }

// pk_CIA 고정(설계 §5 — 유일한 위조 방어선). env 가 있으면 그것, 없으면 기동 시 IdP 에서 한 번 받아
// 프로세스 수명 동안 고정한다(TOFU, 데모 단축). 기동 후에는 IdP 에 다시 묻지 않는다(설계 §9.9).
// IdP 가 알려 준 하트비트 주기(블록). 아래 TOFU 경로에서만 받는다 — pk_CIA 를 env 로 박으면 IdP 에 묻지 않으므로 null 이고,
// 그때는 maxRootAge 와 대조할 수 없다(경고를 위해 새 RPC·HTTP 호출을 만들지는 않는다. 2026-09-23 최종 리뷰 M4).
let ciaHeartbeatBlocks = null;
// oidc(스펙 2026-10-16 §2): IdP 가 Google 등록을 켰는지 — 같은 응답에서 함께 받아 rp_info 로 페이지에 중계한다(모달의 Google 버튼 활성).
// env 경로는 IdP 를 부르지 않으므로 알 수 없다 — 꺼진 것으로 본다(버튼은 지금처럼 "데모 미지원" 안내).
async function resolvePkCia() {
  const { MODE3_PK_CIA_X: x, MODE3_PK_CIA_Y: y } = process.env;
  if (x && y) return { x: BigInt(x), y: BigInt(y), source: 'env', oidc: { enabled: false } };
  const r = await fetch(`${CIA_URL}/cia/public_keys`);
  if (!r.ok) throw new Error(`IdP ${CIA_URL} 에서 pk_CIA 를 받지 못했다 (${r.status})`);
  const k = await r.json();
  if (Number.isFinite(k.heartbeatBlocks)) ciaHeartbeatBlocks = BigInt(k.heartbeatBlocks);
  console.warn(`[rp] pk_CIA 를 IdP 에서 받아 고정한다(TOFU). 운영이라면 env 로 박는다:\n  MODE3_PK_CIA_X=${k.pk_CIA.x}\n  MODE3_PK_CIA_Y=${k.pk_CIA.y}`);
  return { x: BigInt(k.pk_CIA.x), y: BigInt(k.pk_CIA.y), source: 'tofu', oidc: k.oidc ?? { enabled: false } };
}

const pkCIA = await resolvePkCia();

// 속성 스키마(스펙 2 §5.4): IdP 가 공개하는 것을 기동 때 한 번 받는다(pk_CIA 와 같은 TOFU 성격). 못 받으면(HTTP 오류·네트워크) 공유 모듈
// 기본 스키마 + 경고 — 프로세스 수명 동안 그대로다. 받았는데 검증에 실패하면 기동 거부(스펙 §7 첫 행, 최종 리뷰 I4) — 연결 실패와 구분한다.
async function resolveAttrSchema() {
  let b;
  try {
    const r = await fetch(`${CIA_URL}/cia/attr_schema`);
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    b = await r.json();
  } catch (e) {
    console.warn(`[rp] 속성 스키마를 IdP 에서 받지 못해 기본 스키마를 쓴다: ${e.message}`);
    return { ...loadSchema(DEFAULT_ATTR_SCHEMA), source: 'default' };
  }
  try { return { ...loadSchema(b?.schema), source: 'cia' }; }
  catch (e) { console.error(`[rp] 기동 거부: IdP 의 속성 스키마가 검증에 실패했다 — ${e.message}`); process.exit(1); }
}
const ATTR_SCHEMA = await resolveAttrSchema();
const COUNTRY_SLOT = slotIndexOf(ATTR_SCHEMA.schema, 'country');     // -1 이면 국가 술어를 요구할 수 없다(predicate_unavailable)
const BIRTH_SLOT = slotIndexOf(ATTR_SCHEMA.schema, 'birthYear');

// ---- RP 등록(설계 2026-09-16 §3) ----
// 키 둘: secp256k1 서명키(pk_service, 개봉 요청)와 Baby Jubjub 조각(x_svc, 태그). 첫 기동에서 만들어 파일에 두고 IdP 에
// 등록한다. IdP 는 pending 으로 받고 운영자가 승인하면 조합 키 pk_trace 와 cert_s 를 준다 — 그때까지는 대기 상태로 뜬다.
const REG_FILE = process.env.MODE3_RP_REGISTRATION_FILE || path.join(__dirname, 'mode3_rp_registration.json');
const REG_VERSION = 3;
const PUBLIC_ORIGIN = process.env.MODE3_RP_PUBLIC_ORIGIN || `http://127.0.0.1:${PORT}`;
const RP_NAME = process.env.MODE3_RP_NAME || 'demo-rp';
// 관리자 페이지 비밀번호(2026-11-05, 사용자 요청): 로그인 기록·거래 기록·개봉 요청/조회는 이 값을 X-RP-Admin-Secret 헤더로 받아야 한다.
// 데모 편의로 기본값은 RP 이름 소문자(zkONE → zkone, zkTWO → zktwo). 세션 목록(/api/mode3/sessions)은 고객 페이지가 자기 세션 만료 블록을
// 찾는 데 쓰므로 그대로 둔다. 관리자 페이지는 세션 목록을 읽지 않는다.
const RP_ADMIN_SECRET = process.env.MODE3_RP_ADMIN_SECRET || RP_NAME.toLowerCase();
function secretMatches(a, b) {
  const A = createHash('sha256').update(String(a)).digest(), B = createHash('sha256').update(String(b)).digest();
  return timingSafeEqual(A, B);
}
function requireRpAdmin(req, res, next) {
  const p = req.get('X-RP-Admin-Secret');
  if (typeof p !== 'string' || !secretMatches(p, RP_ADMIN_SECRET)) return res.status(401).json({ ok: false, reason: 'admin_unauthorized' });
  next();
}
// 운영자가 IdP RP 페이지(Task 11, 스펙 §3.3·§6)에서 만든 RP 슬롯에 등록을 묶는 비밀. 없으면(zkONE·zkTWO 의 기동 자동
// 등록처럼) 지금과 같은 키 없는 등록이다.
const RP_KEY = process.env.MODE3_RP_KEY || null;
const POLL_MS = Number(process.env.MODE3_RP_REGISTRATION_POLL_MS) || 5000;
const LOGIN_LOG = process.env.MODE3_RP_LOGIN_LOG || path.join(__dirname, 'mode3_rp_logins.jsonl');
// RP 계정(2026-11-10 스펙 rp-social-logins §2): 계정 하나에 로그인 수단 세 칸(zkid=PPID·google·naver)·KRW. 11-09 Phase 1 의
// byPPID 파일(version 1 — PPID → { attrCommit, … })은 열 때 PPID 계정만 옮긴다(커밋먼트는 버린다, 2026-11-11). 비밀은 없다(sub 은 파일에만).
const ACCOUNTS_FILE = process.env.MODE3_RP_ACCOUNTS_FILE || path.join(__dirname, 'mode3_rp_accounts.json');
const accountStore = openAccountStore({ file: ACCOUNTS_FILE });
// 서비스가 보관하는 계정(2026-11-25 스펙 rp-custody-address): 소셜·일반 OIDC 로그인 계정의 체인 주소. 시드 파일 하나가 이 서비스 보관 계정 전부의 키다 — 로그·응답에 내지 않는다.
// 시드를 잃었거나 바뀌었으면(계정 파일의 지문과 다르면) 기동하지 않는다.
let custody;
try { custody = openCustody({ file: process.env.MODE3_RP_CUSTODY_SEED_FILE || custodySeedFileOf(ACCOUNTS_FILE), expect: accountStore.custodyKey() }); }
catch (e) { console.error(`[rp] 기동 중단 — ${e.name === 'CustodyError' ? e.message : '보관 계정 시드를 열지 못했다'}`); process.exit(1); }
if (!accountStore.custodyKey()) accountStore.setCustodyKey(custody.fingerprint);
const EXPLORER_URL = /^https?:\/\/[^\s/]+/.test(process.env.MODE3_EXPLORER_URL || '') ? process.env.MODE3_EXPLORER_URL.replace(/\/+$/, '') : null;   // 보관 주소의 탐색기 링크(없으면 링크 없음)
const SOCIAL = socialConfigFromEnv(process.env, { publicOrigin: PUBLIC_ORIGIN });
// zkLogin 비교 로그인(스펙 2026-12-10 zklogin-comparison-login §6): 이 서비스의 Google 클라이언트 ID 로 받은 토큰에 대한 zkLogin 식 증명을 확인만 한다(계정·세션 없음).
// 켜짐 = Google 클라이언트 ID + 돌아올 주소 + 검증 키(MODE3_RP_ZKLOGIN_DIR, 기본 build/zklogin). 증명 자료는 지갑 서버(WALLET_ORIGIN)가 낸다.
// MODE3_RP_ZKLOGIN_SHARED_ID=1: 두 서비스가 클라이언트 ID 하나를 함께 쓴다(결과 카드가 그렇게 덧붙인다).
// MODE3_RP_ZKLOGIN_PROOF=1 일 때만 켠다(2026-12-13 스펙 zkl-style-login D7 — 그 자리는 "zkLogin 방식" 이 차지한다). 없으면 꺼짐 이유 not_shown, 경로는 꺼진 서비스처럼 503.
const ZKLOGIN = loadZkLogin({ google: SOCIAL.google, dir: process.env.MODE3_RP_ZKLOGIN_DIR || path.join(__dirname, 'build', 'zklogin'), assetsOrigin: WALLET_ORIGIN, sharedClientId: process.env.MODE3_RP_ZKLOGIN_SHARED_ID === '1', proof: process.env.MODE3_RP_ZKLOGIN_PROOF === '1' });
console.log(`[rp] zkLogin 비교 로그인: ${ZKLOGIN.public.enabled ? '켜짐' : `꺼짐(${ZKLOGIN.public.reason})`}`);
// zkIdP ID 토큰 검증: 키는 MODE3_CIA_URL 의 JWKS 에서(서버 간), issuer 는 같은 곳의 discovery 문서에서 읽는다 — IdP 의 CIA_PUBLIC_URL 과 이 RP 의
// MODE3_CIA_URL 이 다른 형태(127.0.0.1 vs VM 주소)여도 된다. sub·aud 는 호출자가 π_RP 의 공개 신호(auid_s·arid_s)로 넘긴다 — 토큰이 이 증명의 것임을 묶는다.
const idpJwks = createRemoteJWKSet(new URL(`${CIA_URL}/.well-known/jwks.json`), { cooldownDuration: 5_000, cacheMaxAge: 600_000 });
let idpIssuerPromise = null;
function idpIssuer() {
  if (!idpIssuerPromise) {
    idpIssuerPromise = bounded(fetch(`${CIA_URL}/.well-known/openid-configuration`).then((r) => { if (!r.ok) throw new Error(`discovery HTTP ${r.status}`); return r.json(); }), 3000)
      .then((d) => { if (typeof d?.issuer !== 'string' || !d.issuer) throw new Error('discovery 에 issuer 가 없다'); return d.issuer; })
      .catch((e) => { idpIssuerPromise = null; throw e; });   // 실패는 캐시하지 않는다 — 다음 로그인이 다시 읽는다
  }
  return idpIssuerPromise;
}
async function verifyIdToken(token, { sub, aud }) {
  try {
    const issuer = await idpIssuer();
    const { payload } = await jwtVerify(token, idpJwks, { issuer, audience: aud, algorithms: ['ES256'] });
    if (payload.sub !== sub) return { ok: false, detail: 'sub ≠ auid_s' };
    if (payload.zkid_plain === true) return { ok: false, detail: 'plain oidc token' };   // 일반 OIDC(비교용) 토큰은 zk 로그인에 쓸 수 없다(스펙 oidc-comparison §5)
    if (tokenKind(payload) !== 'zk') return { ok: false, detail: `${tokenKind(payload)} token` };   // zkLogin 방식의 토큰(zkl_style)도 쓸 수 없다(2026-12-13 스펙 zkl-style-login D10)
    const name = typeof payload.name === 'string' ? payload.name : undefined;
    return { ok: true, name };
  } catch (e) { return { ok: false, detail: e.message }; }
}
if (fs.existsSync(LOGIN_LOG)) fs.chmodSync(LOGIN_LOG, 0o600);   // 옛 실행이 남긴 파일의 권한도 조인다

let reg = readJson(REG_FILE, null);
// v2 → v3(2026-09-18): 팩토리·검증자 주소 필드. 조각(x_svc)은 그대로 — 버리면 이전 로그인 로그의 태그를 열 수 없다.
if (reg && reg.version === 2) { reg = { ...reg, version: 3, factoryAddress: null, verifierAddress: null }; writeJsonAtomic(REG_FILE, reg, 0o600); }
if (reg && (reg.version !== REG_VERSION || reg.origin !== PUBLIC_ORIGIN)) {
  console.warn(`[rp] 등록 파일이 옛 형식이거나 origin(${reg.origin}) 이 현재(${PUBLIC_ORIGIN}) 와 달라 새로 등록한다` +
    ` — 옛 RP 조각(x_svc)도 버려지므로 이전 로그인 로그의 태그는 더 이상 열 수 없다`);
  reg = null;
}
if (!reg) {
  const w = ethers.Wallet.createRandom();
  const share = await createShare();
  // attrGateAddress: 배포된 AttrGate 주소. attrGateFactory: 그 배포에 실제로 쓰인 factoryAddress — 팩토리가
  // 바뀌면(재배포로 factoryAddress 가 달라지면) ensureAttrGate() 가 이 값과 비교해 다시 배포할지 정한다(2026-09-22 리뷰).
  reg = { version: REG_VERSION, origin: PUBLIC_ORIGIN, pk_service: w.address, sk_service: w.privateKey, X_svc: { x: share.X.x.toString(), y: share.X.y.toString() }, x_svc: share.x.toString(), status: 'pending', arid: null, pk_trace: null, cert_s: null, issuedAt: null, factoryAddress: null, verifierAddress: null, attrGateAddress: null, attrGateFactory: null };
  writeJsonAtomic(REG_FILE, reg, 0o600);
}
const serviceWallet = new ethers.Wallet(reg.sk_service);

/** pk_trace == X_svc + X_AA 이고 X_AA 의 Schnorr PoK 가 (arid, X_svc) 에 대해 검증되는가. 형식이 깨지면 false. */
async function verifyCiaShare(arid, pk_trace, X_AA, share_pok) {
  try {
    const P = (o) => ({ x: BigInt(o.x), y: BigInt(o.y) });
    const X_svc = P(reg.X_svc), Xaa = P(X_AA), pt = P(pk_trace);
    const pok = { T: P(share_pok.T), c: BigInt(share_pok.c), z: BigInt(share_pok.z) };
    if (!(await verifyShare(Xaa, pok, { arid: BigInt(arid), X_svc }))) return false;
    const sum = await combinePublicKey(X_svc, Xaa);
    return sum.x === pt.x && sum.y === pt.y;
  } catch { return false; }
}

/** IdP 에 등록/조회. 200 이면 파일을 채우고 true. 202 면 false. 403 이면 throw. */
async function registerOnce({ quiet = false } = {}) {   // quiet: 활성 중 재확인(startRecheck) — 상태가 그대로면 로그를 남기지 않는다
  const wasApproved = reg.status === 'approved';
  const r = await fetch(`${CIA_URL}/cia/register_rp`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: RP_NAME, origin: PUBLIC_ORIGIN, pk_service: reg.pk_service, X_svc: reg.X_svc, ...(RP_KEY ? { rp_key: RP_KEY } : {}) }) });
  const b = await r.json().catch(() => ({}));
  if (r.status === 202) { reg.arid = b.arid; reg.status = 'pending'; writeJsonAtomic(REG_FILE, reg, 0o600); return false; }
  // 403(거절)은 영구 상태로 기록한다. 408·429 를 뺀 나머지 4xx(예: 409 service_key_mismatch, 400 형식 오류)도
  // 재시도해 봤자 같은 응답이 반복될 뿐이라 영구 실패다 — IdP 가 죽었거나 네트워크가 끊긴 것(5xx·예외)만 일시적이라 계속 재시도한다.
  if (r.status === 403) { reg.arid = b.arid; reg.status = 'denied'; writeJsonAtomic(REG_FILE, reg, 0o600); throw Object.assign(new Error(`IdP 가 등록을 거절했다 (arid=${b.arid})`), { permanent: true }); }
  if (r.status >= 400 && r.status < 500 && r.status !== 408 && r.status !== 429) {
    throw Object.assign(new Error(`IdP 등록 실패 (${r.status}) ${JSON.stringify(b)}`), { permanent: true });
  }
  if (r.status !== 200) throw new Error(`IdP 등록 실패 (${r.status}) ${JSON.stringify(b)}`);
  const pk_trace = { x: BigInt(b.pk_trace.x), y: BigInt(b.pk_trace.y) };
  if (!(await verifyRpCert(pkCIA, { arid: BigInt(b.arid), origin: PUBLIC_ORIGIN, pk_trace, cert: b.cert_s }))) throw Object.assign(new Error('IdP 가 준 cert_s 가 pk_CIA 로 검증되지 않는다'), { permanent: true });
  // IdP 조각 검사(2026-09-21, rogue key 방지): pk_trace 가 정말 "내 조각 + IdP 가 이산로그를 아는 조각"인지.
  // IdP 가 X_AA = X′ − X_svc 로 골라 조합 키 전체를 혼자 알게 되는 것을 막는다 — 스펙 2026-09-16 §2.
  if (!(await verifyCiaShare(b.arid, b.pk_trace, b.X_AA, b.share_pok))) throw Object.assign(new Error('IdP 조각 X_AA 의 지식 증명이 검증되지 않거나 pk_trace ≠ X_svc + X_AA — rogue key 의심'), { permanent: true });
  reg = { ...reg, arid: b.arid, status: 'approved', pk_trace: b.pk_trace, cert_s: b.cert_s, X_AA: b.X_AA, share_pok: b.share_pok, issuedAt: new Date().toISOString() };
  writeJsonAtomic(REG_FILE, reg, 0o600);
  if (!(quiet && wasApproved)) console.log(`[rp] IdP 등록 승인됨: arid=${reg.arid} origin=${reg.origin} → ${REG_FILE}`);
  return true;
}

const vkey = JSON.parse(fs.readFileSync(VKEY_PATH, 'utf8'));
const provider = new ethers.JsonRpcProvider(RPC_URL, undefined, { cacheTimeout: -1 });
const chainId = (await provider.getNetwork()).chainId;
// 캐노니컬 등록부 읽기(2026-12-15 후속 G1, 사용자 결정 "스크립트 바꾸고, 반영을 기다렸다 판정"): MODE3_REV_CHAIN_RPC(등록부 체인)가 있으면 움직이는 요청(입금·구매)은
// 캐노니컬 root 가 이 체인의 거울 root 와 같아질 때까지(상한 MIRROR_WAIT_MS) 기다린 뒤 지금처럼 판정한다 — 속성 저장 직후 거울이 따라오기 전 몇 초 동안 내려간 자격증명의
// 세션이 입금·구매를 하던 틈(점검 D1)을 닫는다. 서비스는 세션의 리프(auid·Cf_u — 증명의 비공개 입력)를 모르므로 root 로 본다. 없으면(다른 방식·옛 설정) 지금 그대로다.
const REV_CHAIN_RPC = process.env.MODE3_REV_CHAIN_RPC || null;
const MIRROR_WAIT_MS = (() => { const n = Number(process.env.MODE3_MIRROR_WAIT_MS); return Number.isFinite(n) && n > 0 ? n : 15_000; })();
// 읽기는 JSON-RPC eth_call 을 직접(3초에 끊는다 — 재검토 M-d·M-f): ethers provider 는 등록부 체인이 꺼져 있으면 네트워크 감지를 1초마다 다시 하며 로그를 채우고, 상한을 넘긴 호출이 매달려 남는다
const CANON_ON = Boolean(REV_CHAIN_RPC);
const rootsIface = new ethers.Interface(MODE3_ROOTS_ABI);
if (CANON_ON) {
  // 기동 때 한 번 닿는지 본다(재검토 M-f) — 닿지 않아도 뜬다(움직이는 요청은 chain_unavailable 로 닫힌다). 원인이 로그에 한 줄로 남게. CIA_LOG_ADDRESS 가 없으면 위에서 이미 기동을 거부했다
  fetch(REV_CHAIN_RPC, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }), signal: AbortSignal.timeout(3000) })
    .then((r) => r.json()).then((j) => console.log(`[rp] 등록부 체인 ${REV_CHAIN_RPC}(chainId ${BigInt(j.result)})의 캐노니컬 로그 ${LOG_ADDRESS} 를 입금·구매 전에 읽는다(거울 기다림 상한 ${MIRROR_WAIT_MS}ms)`))
    .catch((e) => console.warn(`[rp] 경고: MODE3_REV_CHAIN_RPC(${REV_CHAIN_RPC})에 닿지 못했다(${e?.message ?? e}) — 닿을 때까지 입금·구매는 chain_unavailable 로 거절된다`));
}
let verifier = null;   // 승인 뒤에만 만든다 — arid 와 pk_trace 가 있어야 한다

// ---- 팩토리(설계 2026-09-18 §6.1): 승인 뒤 한 번 배포. env 가 있으면 그것. 배포자·가스는 hardhat 언락 계정(개인키 없음). ----
const RELAYER_INDEX = Number(process.env.MODE3_RELAYER_INDEX ?? 0);
// PINNED_ENV(tests/helpers/isolated_mode3_stack.mjs)가 빈 문자열로 고정한다 — 다른 CIA_* env 와 같은 관례로
// 빈 문자열도 "기본값 사용"이어야 한다(?? 는 빈 문자열을 값으로 본다 — cia.js 의 envBig 과 같은 이유로 || 를 쓴다).
const MAX_ROOT_AGE = BigInt(process.env.MODE3_MAX_ROOT_AGE || MAX_ROOT_AGE_DEFAULT);
// 지갑이 정한 max_height 의 상한 L(설계 2026-09-18 §3.2 갱신): head ≤ max_height ≤ head + L. RP·컨트랙트가 같은 값을 쓴다.
const MAX_LIFETIME = BigInt(process.env.MODE3_MAX_LIFETIME_BLOCKS || MAX_LIFETIME_DEFAULT);
// 2026-10-25 root 유효 창 §6: 계정 컨트랙트가 대체된 root 를 더 받는 블록 수 G. 팩토리 immutable 이라 바꾸려면 팩토리를 재배포한다.
const ROOT_WINDOW = BigInt(process.env.MODE3_ROOT_WINDOW || ROOT_WINDOW_DEFAULT);
// V7 술어 정책(설계 2026-09-23 §4.3·§6): AttrGate 배포와 오프체인 로그인 정책이 같은 값을 쓴다.
// 스펙 2: MODE3_ALLOWED_COUNTRIES 는 이름(KR,JP)과 코드(410,392)를 모두 받아 country 슬롯의 인코더로 바꾼다. 표에 없으면 기동 실패.
const ALLOWED_COUNTRY_TOKENS = (process.env.MODE3_ALLOWED_COUNTRIES ?? '').split(',').map((s) => s.trim()).filter(Boolean);
let ALLOWED_COUNTRIES = [];
if (ALLOWED_COUNTRY_TOKENS.length) {
  if (COUNTRY_SLOT < 0) { console.error('[rp] 속성 스키마에 country 슬롯이 없어 MODE3_ALLOWED_COUNTRIES 를 해석할 수 없다'); process.exit(1); }
  // 이름·코드가 겹치면("KR,410") 같은 값이 둘 — 지갑이 중복 원소를 거절하므로(리뷰 D1) 첫 순서로 하나만 남긴다.
  try { ALLOWED_COUNTRIES = uniqueMembers(await encodeMembers(ATTR_SCHEMA.schema, COUNTRY_SLOT, ALLOWED_COUNTRY_TOKENS)); }
  catch (e) { console.error(`[rp] MODE3_ALLOWED_COUNTRIES 해석 실패: ${e.message}`); process.exit(1); }
}
const ALLOWED_COUNTRIES_EFFECTIVE = ALLOWED_COUNTRIES.length ? ALLOWED_COUNTRIES : [...ALLOWED_COUNTRIES_DEFAULT];
const countryName = (code) => { const s = COUNTRY_SLOT >= 0 ? ATTR_SCHEMA.schema.slots[COUNTRY_SLOT] : null; const hit = s ? Object.entries(s.values).find(([, c]) => BigInt(c) === code) : null; return hit ? hit[0] : `#${code}`; };
const ALLOWED_COUNTRY_NAMES = ALLOWED_COUNTRIES_EFFECTIVE.map(countryName);
const MIN_AGE = BigInt(process.env.MODE3_MIN_AGE || MIN_AGE_DEFAULT);
const ALLOWED_COUNTRIES_ROOT = await setRoot(ALLOWED_COUNTRIES_EFFECTIVE);
async function ensureFactory() {
  if (process.env.MODE3_RP_FACTORY_ADDRESS) { reg.factoryAddress = ethers.getAddress(process.env.MODE3_RP_FACTORY_ADDRESS); return; }
  if (reg.factoryAddress) return;
  const signer = await provider.getSigner(RELAYER_INDEX);
  const verifierAddress = process.env.MODE3_VERIFIER_ADDRESS || reg.verifierAddress || await deployVerifier(signer);
  // V10: 팩토리가 온체인 지갑에 물려주는 root 소스도 거울이다 — 온체인·오프체인 검증기가 같은 체인을 본다.
  const factoryAddress = await deployFactory(signer, { verifierAddress, arid: reg.arid, pkCIA, pkTrace: { x: BigInt(reg.pk_trace.x), y: BigInt(reg.pk_trace.y) }, logAddress: MIRROR_ADDRESS, maxRootAge: MAX_ROOT_AGE, maxLifetime: MAX_LIFETIME, rootWindow: ROOT_WINDOW });
  reg = { ...reg, verifierAddress, factoryAddress };
  writeJsonAtomic(REG_FILE, reg, 0o600);
  console.log(`[rp] 팩토리 배포: ${factoryAddress} (verifier ${verifierAddress}, maxRootAge ${MAX_ROOT_AGE}, maxLifetime ${MAX_LIFETIME}, rootWindow ${ROOT_WINDOW}) → ${REG_FILE}`);
}
// 팩토리가 이미 있으면 그 immutable(maxRootAge·maxLifetime)이 진실이다 — env 를 나중에 바꿔도 온체인은 안 바뀌므로
// 오프체인 검증기는 온체인 값을 채택하고 경고한다(2026-09-23 점검 D-I2). 바꾸려면 팩토리를 재배포한다(문서 "처음 한 번" 6).
let EFFECTIVE_MAX_ROOT_AGE = MAX_ROOT_AGE, EFFECTIVE_MAX_LIFETIME = MAX_LIFETIME;
async function adoptFactoryConstants() {
  const f = new ethers.Contract(reg.factoryAddress, FACTORY_ABI, provider);
  const [ra, ml] = await Promise.all([f.maxRootAge(), f.maxLifetime()]);
  EFFECTIVE_MAX_ROOT_AGE = BigInt(ra); EFFECTIVE_MAX_LIFETIME = BigInt(ml);
  if (EFFECTIVE_MAX_ROOT_AGE !== MAX_ROOT_AGE || EFFECTIVE_MAX_LIFETIME !== MAX_LIFETIME) {
    console.warn(`[rp] 팩토리 ${reg.factoryAddress} 의 maxRootAge=${EFFECTIVE_MAX_ROOT_AGE}·maxLifetime=${EFFECTIVE_MAX_LIFETIME} 가 env(${MAX_ROOT_AGE}·${MAX_LIFETIME})와 다르다 — 온체인 값을 쓴다. 바꾸려면 팩토리를 재배포한다`);
  }
}
// 팩토리는 있는데 상수 조회만 실패하는 경우(RPC 일시 오류·팩토리가 아닌 주소·ABI 불일치) env 값으로 되돌아가면
// D-I2 가 그대로 재발한다 — 온체인은 100/400 인데 오프체인만 env 값으로 계속 서비스하게 된다(2026-09-23 리뷰 I-1).
// 그래서 검증기를 아예 만들지 않고(fail-closed) 주기적으로 다시 시도한다. 그 동안 로그인·재검증·세션 요청은
// 503 factory_constants_unavailable 이다(등록 대기와 구분한다).
const FACTORY_CONSTANTS_RETRY_MS = Number(process.env.MODE3_FACTORY_CONSTANTS_RETRY_MS) || 5000;
let factoryConstantsFailed = false;
let constantsRetryTimer = null;
let syncingConstants = false;
/** 검증기가 없을 때 돌려줄 사유. 팩토리 상수를 못 읽은 것과 등록 대기를 구분한다. */
const inactiveReason = () => (factoryConstantsFailed ? 'factory_constants_unavailable' : 'registration_pending');
/** 팩토리 상수를 채택한 뒤에만 검증기를 만든다. 조회에 실패하면 검증기를 비우고 재시도를 건다. */
async function syncFactoryConstantsAndVerifier() {
  if (syncingConstants) return;
  syncingConstants = true;
  try {
    if (reg.factoryAddress) {
      try { await adoptFactoryConstants(); }
      catch (e) {
        factoryConstantsFailed = true;
        verifier = null;
        console.warn(`[rp] 팩토리 ${reg.factoryAddress} 의 maxRootAge/maxLifetime 조회 실패 — 검증기를 만들지 않는다(fail-closed): ${e.message}`);
        startFactoryConstantsRetry();
        return;
      }
    }
    factoryConstantsFailed = false;
    // policySetRoot: 집합 술어를 실은 성명은 **이 RP 의 정책 집합**이어야 한다(2026-09-25 리뷰 I-2).
    // 회로는 "어떤 트리에 속한다" 만 증명하므로, 대조하지 않으면 자기 국가만 든 집합의 root 로 "허용 집합 소속" 을
    // 주장할 수 있다. AttrGate(온체인)는 이미 같은 대조를 한다 — 로그인·재검증에도 같은 선을 긋는다.
    // V10: 검증기는 캐노니컬(LOG_ADDRESS)이 아니라 이 체인의 거울(MIRROR_ADDRESS)을 읽는다(설계 §2·§5).
    verifier = createRpVerifier({ provider, logAddress: MIRROR_ADDRESS, vkey, pkCIA, arid: BigInt(reg.arid), chainId, pkTrace: { x: BigInt(reg.pk_trace.x), y: BigInt(reg.pk_trace.y) }, maxLifetimeBlocks: EFFECTIVE_MAX_LIFETIME, maxRootAge: EFFECTIVE_MAX_ROOT_AGE, policySetRoot: ALLOWED_COUNTRIES_ROOT });
    // 하트비트 주기가 상한 이상이면 폐기가 없어도 root 나이가 상한을 넘는 창이 생겨 **전원**이 root_too_old(온체인 RootTooOld)로
    // 막힌다. 두 값은 서로 다른 프로세스의 env 라 아무도 대조하지 않는다(2026-09-23 최종 리뷰 M4).
    if (ciaHeartbeatBlocks !== null && ciaHeartbeatBlocks > 0n && ciaHeartbeatBlocks >= EFFECTIVE_MAX_ROOT_AGE) {
      console.warn(`[rp] IdP 하트비트 주기 ${ciaHeartbeatBlocks} 블록 ≥ maxRootAge ${EFFECTIVE_MAX_ROOT_AGE} — 정상 운영에서도 root_too_old 가 난다. IdP 의 CIA_HEARTBEAT_BLOCKS 를 낮추거나 더 큰 maxRootAge 로 팩토리를 재배포한다`);
    }
  } finally { syncingConstants = false; }
}
function startFactoryConstantsRetry() {
  if (constantsRetryTimer) return;
  constantsRetryTimer = setInterval(async () => {
    await syncFactoryConstantsAndVerifier();
    if (!factoryConstantsFailed) {
      clearInterval(constantsRetryTimer); constantsRetryTimer = null;
      console.log(`[rp] 팩토리 상수 조회 성공 — 검증기 활성화(maxRootAge ${EFFECTIVE_MAX_ROOT_AGE}, maxLifetime ${EFFECTIVE_MAX_LIFETIME})`);
    }
  }, FACTORY_CONSTANTS_RETRY_MS);
  constantsRetryTimer.unref();
}
// AttrGate(설계 2026-09-22 §5.3): 팩토리 다음에 한 번 배포하는 데모 대상. 정책은 국가 ∈ MODE3_ALLOWED_COUNTRIES, 올해 − 출생연도 ≥ MODE3_MIN_AGE.
// reg.attrGateFactory(그 배포가 물린 팩토리)가 지금의 reg.factoryAddress 와 다르면 다시 배포한다 — factoryAddress 가
// 파일에 없는 채 env(MODE3_RP_FACTORY_ADDRESS)로만 매번 정해지는 경로에서도, factoryAddress 자체는 안 바뀌었는데
// attrGateAddress 유무만으로 리셋하던 옛 방식(재기동마다 불필요하게 재배포)과 달리 실제로 팩토리가 바뀐 경우에만 걸린다.
// 정책(root·minAge)이 바뀌어도 다시 배포한다 — AttrGate 는 immutable 이라 env 를 바꾼 뒤 재기동만으로는 온체인이 안 바뀐다.
async function ensureAttrGate() {
  // AttrGate(불변)는 "출생연도 = 슬롯 0, 국가 = set_sel 2(슬롯 1)" 을 코드에 박고 있다(스펙 2 §3.2) — 스키마가 다르면 배포하지 않는다.
  if (BIRTH_SLOT !== 0 || COUNTRY_SLOT !== 1) { console.warn(`[rp] 속성 스키마의 birthYear(${BIRTH_SLOT})·country(${COUNTRY_SLOT}) 슬롯이 AttrGate 의 전제(0·1)와 달라 AttrGate 배포를 건너뛴다`); return; }
  if (!reg.factoryAddress) { console.warn('[rp] 팩토리가 없어 AttrGate 배포를 건너뛴다'); return; }
  if (reg.attrGateAddress && reg.attrGateFactory === reg.factoryAddress && reg.attrGatePolicy?.root === ALLOWED_COUNTRIES_ROOT.toString() && reg.attrGatePolicy?.minAge === MIN_AGE.toString()) return;
  const signer = await provider.getSigner(RELAYER_INDEX);
  const attrGateAddress = await deployAttrGate(signer, { factoryAddress: reg.factoryAddress, allowedCountries: ALLOWED_COUNTRIES_EFFECTIVE, minAge: MIN_AGE });
  reg = { ...reg, attrGateAddress, attrGateFactory: reg.factoryAddress, attrGatePolicy: { root: ALLOWED_COUNTRIES_ROOT.toString(), minAge: MIN_AGE.toString() } };
  writeJsonAtomic(REG_FILE, reg, 0o600);
  console.log(`[rp] AttrGate 배포: ${attrGateAddress} (factory ${reg.factoryAddress}, 국가∈{${ALLOWED_COUNTRY_NAMES.join(',')}}, minAge ${MIN_AGE}) → ${REG_FILE}`);
}
async function activate() {
  // 팩토리를 먼저 본다(2026-09-23 점검 D-I2): 이미 배포된 팩토리가 있으면 그 immutable 이 오프체인 검증기의 상한이 된다.
  // 팩토리를 **배포하지 못한** 경우(주소 자체가 없다)는 오프체인 로그인만 된다 — 대조할 온체인 상수가 없으니
  // env 값이 곧 상한이고 /wallet/tx 만 no_factory 가 된다. 팩토리는 있는데 상수를 못 읽는 경우는 다르다(아래 fail-closed).
  try { await ensureFactory(); } catch (e) { console.warn(`[rp] 팩토리 배포 실패(오프체인 로그인만 가능): ${e.message}`); }
  await syncFactoryConstantsAndVerifier();
  try { await ensureAttrGate(); } catch (e) { console.warn(`[rp] AttrGate 배포 실패: ${e.message}`); }
}
// 활성 중 등록 재확인 주기(2026-11-06, 아래 startRecheck). 기동 블록이 startRecheck() 를 바로 부르므로 선언이 그보다 앞에 있어야 한다(TDZ).
const RECHECK_MS = Number(process.env.MODE3_RP_RECHECK_MS ?? 30000);
let recheckTimer = null;
if (reg.status === 'approved' && reg.cert_s) {
  if (!(await verifyRpCert(pkCIA, { arid: BigInt(reg.arid), origin: reg.origin, pk_trace: { x: BigInt(reg.pk_trace.x), y: BigInt(reg.pk_trace.y) }, cert: reg.cert_s }))) {
    throw new Error('등록 파일의 cert_s 가 현재 pk_CIA 로 검증되지 않는다 — IdP 키가 바뀌었으면 파일을 지우고 재기동');
  }
  // 2026-09-21 이전에 승인된 등록 파일에는 X_AA·share_pok 가 없다. 등록을 다시 받으면 x_svc 가 바뀌어 옛 태그를 못 열므로
  // 강제하지 않고 경고만 남긴다 — 조각 검사를 원하면 파일을 지우고 재등록한다.
  if (reg.X_AA && reg.share_pok) {
    if (!(await verifyCiaShare(reg.arid, reg.pk_trace, reg.X_AA, reg.share_pok))) throw new Error('등록 파일의 IdP 조각 증명(share_pok)이 검증되지 않는다 — 파일이 손상됐거나 pk_trace ≠ X_svc + X_AA');
  } else {
    console.warn('[rp] 등록 파일에 IdP 조각 증명(X_AA·share_pok)이 없다(2026-09-21 이전 승인) — rogue key 검사를 건너뛴다');
  }
  await activate();
  startRecheck();
} else {
  if (await registerOnce()) { await activate(); startRecheck(); }
  else startRegistrationPolling();
}
/** 승인 대기 폴링: 승인되면 활성화한다. 한 틱이 끝나기 전에(특히 activate() 의 팩토리 배포는 느리다) 다음 틱이 시작하지 않도록 재진입을 막는다 —
 *  clearInterval 만으로는 부족하다: 두 틱이 거의 동시에 registerOnce() 를 시작해 버리면 clearInterval 이 걸리기 전에 이미 둘 다 진행 중이라 팩토리가
 *  중복 배포되고 reg.factoryAddress 가 경합으로 덮어써진다. 2026-11-06: 기동 때뿐 아니라 인증서 회수 뒤에도 쓴다. */
function startRegistrationPolling() {
  console.log(`[rp] 등록 대기 (arid=${reg.arid}) — IdP 관리자가 승인하면 ${POLL_MS} ms 안에 활성화된다`);
  let activating = false;
  const timer = setInterval(async () => {
    if (activating) return;
    activating = true;
    try { if (await registerOnce()) { clearInterval(timer); await activate(); startRecheck(); } }
    catch (e) {
      // 거절·인증서 검증 실패는 영구 상태라 멈춘다. 그 외(IdP 일시 장애·네트워크 오류)는 계속 재시도한다.
      if (e.permanent) { console.error(`[rp] ${e.message}`); clearInterval(timer); }
      else console.warn(`[rp] 등록 조회 실패, 다시 시도: ${e.message}`);
    } finally { activating = false; }
  }, POLL_MS);
  timer.unref();
}
/** 2026-11-06(사용자 요청 — 인증서 회수 데모): 활성 상태에서도 RECHECK_MS 마다 IdP 에 같은 등록 본문을 다시 보내 상태를 확인한다. 관리자가 인증서를
 *  회수해 202(pending) 가 오면 검증기를 내려 비활성(registration_pending)으로 돌아가고 승인 폴링을 다시 시작한다 — 재승인은 같은 arid·pk_trace 라
 *  팩토리·계정 주소가 그대로다. 5xx·네트워크 오류는 무시(다음 틱). 0 이면 끈다. */
function startRecheck() {
  if (!RECHECK_MS || recheckTimer) return;
  recheckTimer = setInterval(async () => {
    try {
      if (!(await registerOnce({ quiet: true }))) {   // 202: 회수됐다(registerOnce 가 reg.status='pending' 으로 적었다)
        clearInterval(recheckTimer); recheckTimer = null;
        verifier = null;
        console.warn('[rp] IdP 가 인증서를 회수했다 — 비활성으로 돌아가 재승인을 기다린다');
        startRegistrationPolling();
      }
    } catch (e) {
      if (e.permanent) { clearInterval(recheckTimer); recheckTimer = null; verifier = null; console.error(`[rp] 등록 재확인: ${e.message}`); }
    }
  }, RECHECK_MS);
  recheckTimer.unref();
}

// ---- r_s·r_rp: 메모리, TTL, 로그인 때 1회 소비. 소비된 r_s 는 세션 식별자가 된다(설계 §7). r_rp 는 세션 가명·C_s 블라인딩의 재료(V11 §3.2) — IdP 에 보내지 않는다 ----
const challenges = new Map();   // r_s(10진) → { expiresAt(ms), r_rp(10진) }
// 2026-10-16: 이 RP 가 지운 세션의 묘비(r_s). 사용자 페이지의 세션 확인(/api/mode3/sessions/check)이 "지운 것"과 "아직 모르는 것"(로그인 결과가
// 제출되기 전)을 가르는 데 쓴다 — 모르는 것은 null 로 답해 지갑이 방금 만든 세션을 지우지 않게 한다. 최근 1000개만 남긴다.
const removedSessions = new Set();
// 2026-10-21: 모르는 세션(RP 재시작 뒤 등)의 로그아웃도 묘비를 남긴다 — 그 세션은 어차피 이 RP 에서 못 쓰므로, 사용자 페이지가 목록에서 지우게 둔다.
const forgetSession = (k) => { const had = sessions.delete(k); removedSessions.add(k); if (removedSessions.size > 1000) removedSessions.delete(removedSessions.values().next().value); return had; };
const sessions = new Map();     // r_s(10진) → { PPID, pk_i, max_height, allowAgent, regRoot, disclosure, auid_s, arid_s, r_rp, at }
function sweepChallenges() { const now = Date.now(); for (const [c, e] of challenges) if (e.expiresAt < now) challenges.delete(c); }
function issueChallenge() {
  sweepChallenges();
  const r_s = randomScalar().toString(), r_rp = randomScalar().toString();
  const expiresAt = Date.now() + CHALLENGE_TTL_MS;
  challenges.set(r_s, { expiresAt, r_rp });
  return { r_s, r_rp, expiresAt };
}
/** 소비. 모르거나 만료면 null, 아니면 그 챌린지의 r_rp(10진). */
function consumeChallenge(r_s) {
  const e = challenges.get(r_s);
  if (e === undefined) return null;
  challenges.delete(r_s);
  return Date.now() <= e.expiresAt ? e.r_rp : null;
}

// 마지막으로 본 head − lastPublishedBlock(health 표시용, 설계 2026-09-25 §1.1 "RP 가 마지막으로 본 값").
// 체인 조회를 새로 하지 않는다 — 세션 요청이 이미 읽은 view 에서만 기록하므로 아직 본 적이 없으면 null 이다.
let lastRootAge = null;
// 체험 모드의 4·5단계 판정용 프로세스 안 카운터(설계 §3.2 — 관리자·계정 페이지에는 페이지 메모리가 없다).
// 개수만 health 에 싣고, 서버를 다시 띄우면 0 부터다.
let requestCount = 0;          // 받아들인 세션 요청(/api/mode3/request)
let disclosedLoginCount = 0;   // 공개 조건을 실은 로그인(mask ≠ 0 이거나 집합 공개)

// 2026-11-06: 재기동해도 관리자 화면의 로그인 기록이 비지 않게 로그 파일(LOGIN_LOG)에서 되살린다 — 전에는 메모리만이어서 재기동마다 비었다.
// 조회 API 모양은 그대로(r_s 는 축약, 트랜스크립트·pk_i 는 내지 않는다). readLoginLog 는 함수 선언이라 여기서 불러도 된다.
// 이 서비스에 로그인한 적 있는 (PPID, pk_i)(2026-12-07 검토 반영) — 세션 끝내기 중계(/api/mode3/session/end)의 문턱. 메모리 세션은 재기동·새 로그인의 대체로
// 사라지므로 로그인 로그(zkid 줄의 PPID·pk_i)에서 기동 때 한 번 만들고, zkid 로그인이 성공할 때마다 더한다.
const loginKey = (PPID, pk_i) => `${PPID}|${pk_i}`;
// 로그 파일은 기동 때 한 번만 읽어 둘(logins·loggedInKeys)을 함께 만든다 — 줄 배열(증명까지 든 줄)은 이 블록 밖에 남기지 않는다.
const { logins, loggedInKeys } = (() => {
  const lines = readLoginLog();
  return {
    logins: lines.map((l) => ({ via: l.via ?? 'zkid', rpAccount: l.rpAccount ?? null, PPID: String(l.PPID ?? ''), at: l.at, regRoot: String(l.regRoot ?? ''), r_s: typeof l.r_s === 'string' ? l.r_s.slice(0, 8) + '…' : '', allowAgent: String(l.allowAgent ?? '0'), disclosure: l.disclosure ?? null, auid_s: typeof l.auid_s === 'string' ? l.auid_s : null, r_rp: typeof l.r_rp === 'string' ? l.r_rp : null })),   // r_rp: 2026-12-24 부터의 줄에만(D1)   // { PPID, at, regRoot, r_s, allowAgent, disclosure, auid_s } — 2026-12-07 전의 줄에는 regRoot 가 없다(빈 값)
    loggedInKeys: new Set(lines.filter((l) => (l.via ?? 'zkid') === 'zkid' && typeof l.PPID === 'string' && typeof l.pk_i === 'string').map((l) => loginKey(l.PPID, l.pk_i))),
  };
})();
// 릴레이가 보낸 트랜잭션 기록(2026-10-21, RP 관리자 페이지) — 로그인 기록과 같이 메모리만. RP 가 원래 아는 것(계정·PPID·calldata 의 받는 주소·금액)만 담는다.
const relayedTxs = [];   // { at, txHash, account, PPID, kind, target, value, deployTxHash, status, blockNumber, rejected? }
// 길이 상한(2026-12-20 9부 검토 판정 N4): 거절될 거래도 누를 때마다 나가므로(§15.3 9부) 공개된 (PPID, pk_i) 만으로 목록이 끝없이 자랄 수 있다 — 최근 것만 남기고
// 넘으면 가장 오래된 것부터 버린다. 기본 5000건(그전의 forwardedRejects 와 같은 크기), MODE3_RELAY_TXS_MAX 로 바꾼다(1 이상의 정수 — 아니면 기동하지 않는다)
const RELAYED_TXS_MAX = (() => {
  const raw = process.env.MODE3_RELAY_TXS_MAX || '5000';
  if (!/^[1-9][0-9]{0,8}$/.test(raw)) { console.error(`[rp] MODE3_RELAY_TXS_MAX(${raw}) 는 1 이상의 정수여야 한다`); process.exit(1); }
  return Number(raw);
})();
function recordRelayedTx(rec) {
  relayedTxs.push(rec);
  if (relayedTxs.length > RELAYED_TXS_MAX) relayedTxs.splice(0, relayedTxs.length - RELAYED_TXS_MAX);
}
/** 서비스가 sendAndWait 으로 낸 거래 하나를 관리자 목록에 남긴다(셀프 피드백 4차 O7·O9 — 구매·보관 출금·추적 기록 등록·개봉 요청). 거래가 없으면(r.tx 없음) 남기지 않는다.
 *  확인 시간 안에 영수증이 오지 않은 줄("대기")은 영수증이 오는 대로 상태를 채운다(중계·끝내기와 같은 뒤따라 읽기 — 10분까지). failed 는 onFailed(rec) 가 이름을 채운다. */
function recordSentTx(r, fields, onFailed = null) {
  if (!r?.tx) return null;
  const rec = { at: new Date().toISOString(), txHash: r.tx.hash, deployTxHash: null, status: r.state === 'unknown' ? 'pending' : r.state === 'success' ? 'success' : 'failed', blockNumber: r.rc?.blockNumber ?? null, ...fields };
  if (rec.status === 'failed') onFailed?.(rec);
  recordRelayedTx(rec);
  if (rec.status === 'pending') {
    // 영수증을 2초마다 직접 읽는다(10분까지) — 확인 시간을 넘긴 tx.wait 뒤에는 waitForTransaction 이 영수증을 알리지 않았다(시험에서 확인)
    (async () => {
      for (const end = Date.now() + 600_000; Date.now() < end; await new Promise((ok) => setTimeout(ok, 2000))) {
        const rc = await provider.getTransactionReceipt(rec.txHash).catch(() => null);
        if (!rc) continue;
        rec.blockNumber = rc.blockNumber ?? null;
        if (rc.status !== 1) onFailed?.(rec);
        rec.status = rc.status === 1 ? 'success' : 'failed';
        return;
      }
    })();   // 10분 안에 오지 않으면 "대기" 그대로(탐색기 링크로 본다)
  }
  return rec;
}
// r_s 전문은 내지 않는다 — (PPID, 시각) 과 함께 RP 의 사용자 활동 기록이다(설계 2026-09-16 §5).
const rsShort = (r) => r.slice(0, 8) + '…';
// 선택 공개(2026-09-22 §6.2) — verifyLogin 이 돌려주는 bigint 조각을 세션·로그인 로그·조회 API 에 쓸 문자열로.
const discOf = (d) => ({ mask: d.mask.toString(), lo: d.lo.map(String), hi: d.hi.map(String), set: d.sel !== 0n ? { sel: d.sel.toString(), root: d.root.toString() } : null });

// ---- 앱 ----
const app = express();
// zkLogin 비교 로그인의 확인 경로 — 쿠키 세션·전역 JSON 파서(256kb)보다 먼저 붙인다: 몸 상한은 64kb 이고, 이 요청은 쿠키 세션을 지나지 않는다(세션·계정·로그인 기록을 만들지 않는다).
mountZkLogin(app, { verifier: ZKLOGIN.verifier });
// 본문 상한은 IdP(cia.js) 와 같은 256kb(2026-10-26 리뷰 E1). 정상 로그인 본문은 수 KB, 릴레이 calldata 도 수십 KB 안이다.
// 더 크면 기록해 둔 트랜스크립트가 개봉 요청에서 IdP 상한에 걸리는 비대칭이 생긴다(기록은 정규 proof 로만 하지만 이중 방어).
app.use(express.json({ limit: '256kb' }));
// 쿠키 세션(2026-11-10): 소셜 로그인·zkIdP 로그인 모두 { rpAccount, via } 를 둔다. 이름을 RP 마다 다르게 — localhost 에서는 포트가 달라도
// 쿠키를 함께 쓰므로 같은 이름이면 zkONE·zkTWO·IdP(cia.sid) 세션이 서로 덮어쓴다. 비밀이 기동마다 바뀌면 재기동 뒤 옛 쿠키는 무효(계정·장부는 파일에 남는다).
const SESSION_COOKIE = `${RP_NAME.toLowerCase().replace(/[^a-z0-9_-]/g, '') || 'rp'}.sid`;
// 쿠키 수명 30일(2026-12-20 판정 S10 — 로그아웃 버튼 전에는 로그인 그대로): 그전에는 수명 없는 브라우저 세션 쿠키라 브라우저를 닫으면 사라져, 다시 연 화면은 로그인돼 보이는데
// 입금·구매·잔액이 쿠키 없음으로 거절됐다. 저장소는 여전히 메모리라 서비스를 다시 띄우면 사라진다(그때는 누르는 동작이 no_rp_session 사유를 말한다)
const SESSION_COOKIE_MAX_AGE_MS = 30 * 24 * 3600 * 1000;
app.use(session({ name: SESSION_COOKIE, secret: process.env.MODE3_RP_SESSION_SECRET || randomBytes(32).toString('hex'), resave: false, saveUninitialized: false, cookie: { httpOnly: true, sameSite: 'lax', maxAge: SESSION_COOKIE_MAX_AGE_MS } }));
// 리뷰(2026-11-03 E-M7): 이 페이지들을 남의 프레임에 넣지 못하게(클릭재킹) — 팝업·새 창으로만 쓰이고 프레임 임베드는 없다.
app.use((req, res, next) => { res.setHeader('X-Frame-Options', 'DENY'); res.setHeader('Content-Security-Policy', "frame-ancestors 'none'"); next(); });
// 거절한 요청(셀프 피드백 4차 O10, 2026-12-21): 체인에 실리지 않은 거절(로그인 거절, 입금·구매·출금의 거절과 노드가 받지 않은 거래, 중계·끝내기의 사전 거름, 개봉 요청 실패)은
// 그 순간의 결과 칸에만 있었다 — 메모리 목록(거래 목록과 같은 길이 상한)에 남겨 관리자 화면이 보인다(GET /api/mode3/refusals). 서비스가 원래 아는 공개값만 싣는다:
// 시각·동작·로그인 방식·계정(쿠키 세션의 계정 id 또는 중계의 보낸 쪽 계정 주소 — 아는 만큼)·사유 이름·상태 코드. 증명·서명·토큰·본문은 싣지 않는다. 서버 기록에도 한 줄(값 없이 사유 이름)
const refusals = [];
const REFUSAL_ROUTES = { '/api/mode3/login': ['login', 'zkid'], '/api/rp/zkl/login': ['login', 'zkl'], '/api/rp/google': ['login', 'google'], '/api/mode3/ledger': ['ledger', 'zkid'],
  '/api/mode3/request': ['ledger', 'zkid'], '/api/rp/ledger': ['ledger', null], '/api/mode3/relay': ['relay', 'zkid'], '/api/mode3/session/end': ['session_end', 'zkid'], '/api/mode3/trace/open': ['trace_open', 'admin'] };
const ledgerAction = (body) => { const m = /^(deposit|buy|withdraw):/.exec(typeof body === 'string' ? body : ''); return m ? m[1] : body === 'balance' ? 'balance' : 'ledger'; };
app.use((req, res, next) => {
  const route = req.method === 'POST' ? REFUSAL_ROUTES[req.path] : null;
  if (!route) return next();
  const json = res.json.bind(res);
  res.json = (b) => {
    try {
      if (res.statusCode >= 400 && typeof b?.reason === 'string') {
        const action = route[0] === 'ledger' ? ledgerAction(req.body?.body) : route[0], via = route[1] ?? (typeof req.session?.via === 'string' ? req.session.via : 'cookie');
        const account = typeof res.locals.refusalAccount === 'string' ? res.locals.refusalAccount : typeof req.session?.rpAccount === 'string' ? req.session.rpAccount : null;
        refusals.push({ at: new Date().toISOString(), action, via, account, reason: b.reason, status: res.statusCode });
        if (refusals.length > RELAYED_TXS_MAX) refusals.splice(0, refusals.length - RELAYED_TXS_MAX);
        console.log(`[rp] 거절 ${action} ${via} ${b.reason} (${res.statusCode})`);
      }
    } catch { /* 목록에 남기지 못해도 답은 그대로 */ }
    return json(b);
  };
  next();
});

// 데모 공통 레이어(설계 2026-09-24-mode3-demo-ux §1.2) — mode3/common 만 정적으로 낸다.
app.use('/common', express.static(path.join(__dirname, 'mode3', 'common')));

app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'mode3', 'rp.html')));
// 2026-10-16: 운영자 화면(로그인 기록·승인 개봉) — 고객 페이지에서 떼어냈다. 같은 서버·같은 API, 페이지만 다르다.
app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'mode3', 'rp_admin.html')));

// rp_info 와 health(§1.1)가 같은 정책 값을 쓴다 — 한 곳에서만 만든다.
// birthYearMin(최종 리뷰 I1): 나이 술어의 lo 하한 = 스키마의 출생연도 min. 페이지가 lo 로 보내고 로그인 검사가 lo ≥ 이 값을 요구한다.
const BIRTH_MIN = BIRTH_SLOT >= 0 ? BigInt(ATTR_SCHEMA.schema.slots[BIRTH_SLOT].min ?? 0) : null;
const currentPredicates = () => ({ allowedCountries: ALLOWED_COUNTRIES_EFFECTIVE.map(String), allowedCountryNames: ALLOWED_COUNTRY_NAMES, allowedCountriesRoot: ALLOWED_COUNTRIES_ROOT.toString(), minAge: MIN_AGE.toString(), birthYearMin: BIRTH_MIN === null ? null : BIRTH_MIN.toString(), attrSchema: schemaInfo(ATTR_SCHEMA.schema, ATTR_SCHEMA.hash) });

// 2026-10-21: MODE3_REQUIRE_DISCLOSURE=1(데모의 zkTWO)이면 로그인 때 국가 집합·나이 술어를 **서버가** 요구한다 — 페이지의 체크박스와 무관. 기본은 끔(zkONE: 누구나).
const REQUIRE_DISCLOSURE = process.env.MODE3_REQUIRE_DISCLOSURE === '1';
// RP 소셜 로그인·계정 연결(2026-11-10) — lib/mode3_rp_social.js. 로그인 기록에 수단(via)을 남긴다.
/**
 * zkIdP 로 만든 쿠키 세션이 아직 유효한지(리뷰 I1) — 그 r_s 세션이 살아 있고, /api/mode3/request 와 같은 게이트(만료 블록·세션 끝남·regRoot 일치)를 지나야 한다.
 * 등록부 폐기로 regRoot 가 바뀌면 r_s 세션은 재검증 전까지 요청을 받지 않는데(revalidate_required), 쿠키 경로가 그 사이 거래소 보관 출금까지 하면 폐기를 우회한다.
 * 재검증(/api/mode3/revalidate)이 세션의 regRoot 를 새로 묶으면 다시 열린다. 계정에서 끝난 세션(sessionBound ≠ 0)·만료된 세션은 거절한다. 체인을 못 읽으면 닫는다. 소셜로 만든 세션은 zk 와 무관하다(스펙 §6).
 * 2026-12-18(사용자 지시 "멋대로 로그아웃하지 말고 로그아웃 버튼 누르기 전에는 항상 로그인 상태 유지"): 끝난·만료된 세션도 잊지 않는다(그전에는 forgetSession) — 같은 사유
 *   (expired·revoked_session — req.rpRefusal)로 계속 거절하고, 새로 고쳐도 로그인된 화면이 남는다. 세션을 잊는 것은 로그아웃·같은 PPID 의 새 로그인·서버 재시작뿐이다.
 * read(2026-12-10 스펙 §15.4): 읽기 경로(/api/rp/me·쿠키 장부의 balance)만 — 만료·세션 끝남은 보지 않는다(서비스 화면이 먼저 알리지 않게). 그 세션이 서비스에 남아 있고 체인을 읽을 수 있어야 한다.
 *   2026-12-11(스펙 attr-save-retires-credential D5): 읽기는 regRoot 일치도 보지 않는다 — 누구의 첫 로그인·속성 저장이든 root 가 바뀔 때마다 모든 로그인 사용자의 읽기가 닫히지 않게.
 *   잃는 것: 끝났거나 만료된 세션의 쿠키로 잔액·기록을 계속 읽을 수 있다(움직이는 동작은 read 없이 불러 지금처럼 거절한다).
 *   자격증명이 내려간(속성 저장·계정 폐기) 세션의 쿠키도 서비스가 그 세션을 잊을 때까지 읽는다 — root 불일치(revalidate_required)는 잊는 까닭이 아니다(2026-12-12 Task 3 검토 M-2).
 */
async function zkidCookieAlive(req, { read = false } = {}) {
  if (req.session?.via !== 'zkid') return true;
  const rs = typeof req.session.rs === 'string' ? req.session.rs : null;
  const s = rs ? sessions.get(rs) : null;
  if (!s || !verifier) return false;
  let view = await verifier.refreshChainView().catch(() => null);
  if (!view) return false;
  if (read) return true;
  // 재검토 I-A(2026-12-15 후속 G1): 같은 zkIdP 쿠키의 /api/rp/ledger(입금·구매·보관 출금)도 /api/mode3/ledger 와 같이 거울이 캐노니컬을 따라온 뒤에 판정한다 — 그러지 않으면
  // 거울이 늦는 동안 내려간 자격증명의 세션이 이 길로 입금·구매(실제 ETH)를 할 수 있었다. 거절의 까닭은 req.rpRefusal 로 넘긴다(쿠키 장부가 그 사유로 답한다)
  if (CANON_ON) { const w = await mirrorCaughtUp(view); if (!w.view) { req.rpRefusal = { status: 503, reason: w.reason }; return false; } view = w.view; }
  if (view.head > BigInt(s.max_height)) { req.rpRefusal = { status: 401, reason: 'expired' }; return false; }
  const ended = await sessionEnded(s.PPID, s.pk_i);
  if (ended !== false) { req.rpRefusal = ended ? { status: 401, reason: 'revoked_session' } : { status: 503, reason: 'chain_unavailable' }; return false; }
  if (view.regRoot.toString() !== s.regRoot) return false;
  req.rpGuard = canonGuard(s);   // 계정 잠금 안에서 반영 직전에 한 번 더(재검토 M-a)
  return true;
}
// zkIdP 일반 OIDC — 비교용(스펙 2026-11-19 oidc-comparison C7). MODE3_RP_ZKOIDC=1 일 때만. 클라이언트 ID 는 이 RP 의 arid(zkIdP 가 승인한 뒤에 생긴다), 브라우저는
// MODE3_CIA_BROWSER_URL 의 인가 화면으로 가고 코드 교환은 서버끼리(MODE3_CIA_URL) 한다. 토큰은 zk-Delegation 토큰과 같은 발급자·같은 키(ES256)다 — aud 를 자기 arid 와,
// nonce 를 이 로그인의 것과 대조하고 zkid_plain 클레임이 있는 것만 받는다(zk 토큰은 sub = auid_s·aud = arid_s 이고 그 클레임이 없다).
const ZKOIDC = {
  enabled: process.env.MODE3_RP_ZKOIDC === '1',
  clientId: () => (reg?.status === 'approved' && reg.arid ? String(reg.arid) : null),
  authorizeUrl: `${CIA_BROWSER_URL}/oidc/authorize`, redirectUri: `${PUBLIC_ORIGIN}/api/rp/zkoidc/callback`,
  async exchange({ code, verifier }) {
    const fail = (d) => Object.assign(new Error(`zkoidc_token_failed: ${d}`), { reason: 'zkoidc_token_failed' });
    let r;
    try { r = await fetch(`${CIA_URL}/oidc/token`, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'authorization_code', code, client_id: ZKOIDC.clientId() ?? '', redirect_uri: ZKOIDC.redirectUri, code_verifier: verifier }), signal: AbortSignal.timeout(8000) }); }
    catch (e) { throw fail(e?.name ?? 'network'); }
    const j = await r.json().catch(() => null);
    if (!r.ok || typeof j?.id_token !== 'string') throw fail(`HTTP ${r.status}${j?.error ? ` ${j.error}` : ''}`);
    return j.id_token;
  },
  async verify(token, { nonce }) {
    const bad = (reason, d) => Object.assign(new Error(`${reason}: ${d}`), { reason });
    let payload;
    try { ({ payload } = await jwtVerify(token, idpJwks, { issuer: await idpIssuer(), audience: ZKOIDC.clientId() ?? ' ', algorithms: ['ES256'], requiredClaims: ['exp', 'iat', 'sub'] })); }
    catch (e) { throw bad('oidc_invalid', e?.code ?? e?.name ?? 'unknown'); }
    // 종류(2026-12-13 D10): zkid_plain 만 있는 토큰 — zkLogin 방식의 토큰(zkl_style)은 aud 가 같은 arid 라도 여기서 걸린다
    if (tokenKind(payload) !== 'plain' || typeof payload.sub !== 'string' || !/^[0-9]+$/.test(payload.sub)) throw bad('oidc_invalid', 'not a plain token');
    if (payload.nonce !== nonce) throw bad('bad_nonce', 'nonce');
    return { sub: payload.sub, jwt: jwtPublicView(token) };
  },
};
/** 이 로그인에서 zkIdP 가 이 서비스에 알려 준 것(스펙 oidc-comparison C8, 2026-11-19 시나리오: "JWT 에 uid·rid 가 드러난다 / auid_s·arid_s 로 가려진다").
 *  일반 OIDC: uid(= sub)·rid(= aud = 이 서비스의 arid). zk-Delegation: 그 세션의 auid_s(= sub)·arid_s(= aud)와 PPID. 둘 다 받은 토큰의 머리·본문(jwt)을 함께 준다 —
 *  zk 쪽은 지갑이 토큰을 넘겼을 때만(없으면 null, 값은 증명의 공개 신호에서). 그 밖(Google·네이버)은 null. */
function seenOf(req, account) {
  // zkLogin 방식(2026-12-13 스펙 zkl-style-login §7): 로그인 때 확인한 토큰의 sub·aud·본문 — 쿠키 세션에 둔 것(계정의 칸과 같은 sub 일 때만). 2026-12-23: 화면이 쓰는 만큼만(ppid·iss 칸 없음)
  if (req.session?.via === 'zkl') { const z = req.session.zklReceived; return z && accountStore.get(account)?.zkl?.sub === z.sub ? z : null; }
  if (req.session?.via === 'zkoidc') { const sub = accountStore.get(account)?.zkoidc?.sub; return sub ? { protocol: 'oidc', issuer: 'zkidp', uid: sub, rid: ZKOIDC.clientId(), jwt: req.session.zkoidcJwt ?? null } : null; }
  // Google(실제 OIDC, 2026-11-19 시나리오 3·4): 서비스는 Google 의 sub(uid)를 그대로 받고, aud 는 이 서비스의 클라이언트 ID(rid — Google 이 아는 서비스 식별자)다.
  if (req.session?.via === 'google') { const sub = accountStore.get(account)?.google?.sub; return sub ? { protocol: 'oidc', issuer: 'google', uid: sub, rid: SOCIAL.google.clientId, jwt: req.session.googleJwt ?? null } : null; }
  if (req.session?.via === 'zkid') { const s = sessions.get(req.session.rs); return s ? { protocol: 'zk', issuer: 'zkidp', auid_s: s.auid_s, arid_s: s.arid_s, PPID: s.PPID, jwt: s.idToken ?? null,
    // received(2026-11-19 시나리오 7 — "서비스가 무엇을 받아 검증하는지" 그림): 이 로그인에서 받은 증명의 공개값 요약. 전부 공개값이다.
    received: { arid: String(reg.arid), pk_i: s.pk_i, max_height: s.max_height, regRoot: s.regRoot, r_s: rsShort(req.session.rs), hasIdToken: Boolean(s.idToken) } } : null; }
  return null;
}
/** 쿠키 전용 로그인의 기록(소셜·일반 OIDC·zkLogin 방식) — PPID 칸은 비운다(관리자 화면이 PPID 로 계정 주소를 계산하지 않게). */
function logCookieLogin({ account, via }) {
  const at = new Date().toISOString();
  logins.push({ via, rpAccount: account, PPID: '', at, regRoot: '', r_s: '', allowAgent: '0', disclosure: null });
  fs.appendFileSync(LOGIN_LOG, JSON.stringify({ at, via, rpAccount: account }) + '\n', { mode: 0o600 });
}
// 2026-12-19(이상행동 점검 A#4 — 판정 P4): 래퍼 방식에서 zkIdP 로그인으로 만든 쿠키 세션은 쿠키 장부(/api/rp/ledger)의 움직이는 요청을 쓰지 못한다 — 그 길은 구매한 ETH 를
// 서비스 보관 주소로 보내고 출금을 서비스 보관 키로 서명한다(패스키 없이). 화면은 그 세션을 r_s 로 되살려 /api/mode3/ledger·승인 창으로 간다. 읽기(balance)는 그대로
app.post('/api/rp/ledger', (req, res, next) => {
  if (WALLET_KIND === 'zkwrapper' && req.session?.via === 'zkid' && typeof req.body?.body === 'string' && LEDGER_CMD.test(req.body.body)) return res.status(409).json({ ok: false, reason: 'use_zk_session' });
  next();
});
mountRpSocial(app, { store: accountStore, cfg: SOCIAL, ledgerOp, ledgerRead: (body) => isLedgerRead(body), sessionAlive: zkidCookieAlive, zkoidc: ZKOIDC, seenOf, onLogin: logCookieLogin,
  // A#4: 래퍼 방식의 zkIdP 쿠키 세션이면 그 세션 값(r_s)을 함께 준다 — 이 탭의 저장값이 지워져도 화면이 서비스가 아는 세션으로 되살린다(같은 오리진의 쿠키 요청에만 답한다)
  meExtra: (req) => (WALLET_KIND === 'zkwrapper' && req.session?.via === 'zkid' && typeof req.session.rs === 'string' ? { r_s: req.session.rs } : {}) });
// zkLogin 방식(2026-12-13 스펙 zkl-style-login §7): zkIdP 방식의 서비스만. 토큰은 zk 로그인과 같은 JWKS·discovery 의 발급자로, aud 는 이 서비스의 arid 로 확인한다.
// 조건 서비스(REQUIRE_DISCLOSURE)도 세션을 만든다(2026-12-21 사용자 결정 — 스펙 D3 뒤집힘: 이 로그인에는 증명이 없어 조건을 확인하지 않는다, 그 서비스의 Google 로그인과 같은 취급).
// 챌린지는 zk 로그인과 같은 1회용 저장소(/api/mode3/challenge)다.
const ZKL_ENABLED = WALLET_KIND === 'zkwrapper';
mountRpZkl(app, { enabled: ZKL_ENABLED, inactive: () => (verifier ? null : inactiveReason()), consumeChallenge,
  verify: createZklTokenVerifier({ jwks: idpJwks, issuer: idpIssuer, arid: () => (reg?.status === 'approved' && reg.arid ? String(reg.arid) : null) }), store: accountStore, onLogin: logCookieLogin });
if (SOCIAL.google.enabled || SOCIAL.naver.enabled) console.log(`[rp] 소셜 로그인: Google ${SOCIAL.google.enabled ? '켜짐' : '꺼짐'} · 네이버 ${SOCIAL.naver.enabled ? `켜짐(콜백 ${SOCIAL.naver.redirectUri})` : '꺼짐'}`);
app.get('/api/mode3/rp_info', (req, res) => {
  res.json({ name: RP_NAME, requireDisclosure: REQUIRE_DISCLOSURE,   // 2026-10-15: 페이지 브랜드(zkONE/zkTWO) 표기용
       status: reg.status, arid: reg.arid, origin: reg.origin, cert_s: reg.cert_s, pk_trace: reg.pk_trace, logAddress: LOG_ADDRESS, mirrorAddress: MIRROR_ADDRESS, walletAgentOrigin: WALLET_ORIGIN, walletKind: WALLET_KIND, explorerUrl: EXPLORER_URL, trace: TRACE_REGISTRY ? { registry: TRACE_REGISTRY } : null, ciaUrl: CIA_BROWSER_URL, pkCiaSource: pkCIA.source, chainId: chainId.toString(), active: Boolean(verifier), factoryAddress: reg.factoryAddress ?? null, verifierAddress: reg.verifierAddress ?? null, attrGateAddress: reg.attrGateAddress ?? null, predicates: currentPredicates(),
       social: { google: { enabled: SOCIAL.google.enabled, clientId: SOCIAL.google.clientId, authorizeUrl: SOCIAL.google.authorizeUrl, redirectUri: SOCIAL.google.redirectUri }, naver: { enabled: SOCIAL.naver.enabled }, zkoidc: { enabled: ZKOIDC.enabled && ZKOIDC.clientId() !== null } },   // zkoidc: zkIdP 일반 OIDC(비교용, 2026-11-19)   // 2026-11-10 RP 소셜 버튼
       zkl: { enabled: ZKL_ENABLED },   // 2026-12-13 zkLogin 방식(스펙 zkl-style-login §7). 2026-12-21(T6): 조건 서비스도 세션을 만든다 — 세션 표시(session)를 없앴다
       zklogin: ZKLOGIN.public,   // 2026-12-10 zkLogin 비교 로그인(스펙 zklogin-comparison-login §6) — enabled·reason·클라이언트 ID·돌아올 주소·증명 자료 오리진·회로 크기
       oidc: pkCIA.oidc });   // 2026-10-16: IdP 의 public_keys.oidc 중계 — 페이지는 enabled·provider, 2026-11-09 부터 providers.{google,naver}.enabled(버튼 활성)를 본다
});

// 상태 엔드포인트(설계 2026-09-25 §1) — 민감정보 없음, 지갑·AA 오리진에만 CORS.
// 허용 오리진은 설정값에서 origin 만 남겨 만든다 — MODE3_CIA_URL 끝의 '/' 같은 것이 CORS 를 조용히 깨뜨리지 않게.
const HEALTH_ALLOW = originList(WALLET_ORIGIN, CIA_URL, CIA_BROWSER_URL);
app.get('/mode3/health', async (req, res) => {
  applyHealthHeaders(req, res, HEALTH_ALLOW);
  let chain = null;
  // 체인 조회 예산은 1.2초 — 페이지의 요청 예산(3초)보다 넉넉히 짧게 둔다(설계 §1.3).
  try { chain = { id: chainId.toString(), head: (await bounded(provider.getBlockNumber(), 1200)).toString() }; } catch { /* 체인 없음·응답 없음 */ }
  const p = currentPredicates();
  res.json(buildRpHealth({ now: new Date().toISOString(), chain, status: reg.status, active: !!verifier, inactiveReason: verifier ? null : inactiveReason(), maxRootAge: Number(EFFECTIVE_MAX_ROOT_AGE), rootAge: lastRootAge,
    sessions: sessions.size, requests: requestCount, disclosures: disclosedLoginCount,
    predicates: { countries: p.allowedCountries.length, minAge: Number(p.minAge) }, walletAgentOrigin: WALLET_ORIGIN, walletKind: WALLET_KIND, ciaUrl: CIA_BROWSER_URL }));
});
app.post('/api/mode3/challenge', (req, res) => {
  // 봉투를 다른 라우트와 같은 { ok, reason } 으로 맞춘다 — 페이지가 상태 코드가 아니라 본문으로 사유를 읽는다(2026-09-23 최종 리뷰 M3).
  if (!verifier) return res.status(503).json({ ok: false, reason: inactiveReason() });
  res.json({ ok: true, ...issueChallenge(), factoryAddress: reg.factoryAddress ?? null, attrGateAddress: reg.attrGateAddress ?? null });
});

async function verifyBody(req, res, r_s, r_rp) {
  const { proof, publicSignals, sig } = req.body ?? {};
  if (!proof || !Array.isArray(publicSignals) || typeof sig !== 'string') { res.status(400).json({ ok: false, reason: 'malformed' }); return null; }
  // proof 정규형(2026-10-26 리뷰 E1): 비정규 숫자·덧붙인 원소·필드 밖 좌표는 형식 오류(400)다. verifyLogin 도 같은 검사를 하고 정규형을 돌려준다.
  const canon = canonicalProof(proof);
  if (!canon) { res.status(400).json({ ok: false, reason: 'malformed', detail: 'proof' }); return null; }
  return verifier.verifyLogin({ proof: canon, publicSignals, sig, r_s, r_rp });
}

/** 요구 술어(countrySet·minAge) 검사 — 로그인과 재검증이 같은 함수를 쓴다(리뷰 C-I1, 2026-11-03). 어긋나면 사유, 맞으면 null.
 *  슬롯 번호는 스키마에서 찾는다(스펙 2 §5.4). 슬롯이 없으면 그 조건은 요구할 수 없다 — predicate_unavailable. */
function requiredPredicateReason(d, requireP) {
  if (requireP.countrySet) {
    if (COUNTRY_SLOT < 0) return 'predicate_unavailable';
    if (!(d.sel === BigInt(COUNTRY_SLOT) + 1n && d.root === ALLOWED_COUNTRIES_ROOT)) return 'predicate_unmet';
  }
  if (requireP.minAge) {
    if (BIRTH_SLOT < 0) return 'predicate_unavailable';
    // lo ≥ 스키마 min(최종 리뷰 I1): 출생연도 0 은 "값 없음"인데 hi 만 보면 [0, 올해 − minAge] 가 통과한다. 지갑이 lo ≤ a₀ 를
    // 강제하므로 0 인 계정은 이 술어를 만들 수 없다. 온체인 AttrGate(불변)는 hi 만 본다 — 런북 "수용한 한계".
    if (!(((d.mask >> BigInt(BIRTH_SLOT)) & 1n) === 1n && d.lo[BIRTH_SLOT] >= BIRTH_MIN && d.hi[BIRTH_SLOT] + MIN_AGE <= BigInt(new Date().getUTCFullYear()))) return 'predicate_unmet';
  }
  return null;
}
app.post('/api/mode3/login', async (req, res) => {
  try {
    if (!verifier) return res.status(503).json({ ok: false, reason: inactiveReason() });
    const { r_s } = req.body ?? {};
    if (typeof r_s !== 'string' || !/^[0-9]+$/.test(r_s)) return res.status(400).json({ ok: false, reason: 'malformed' });
    // V7 술어 요구(스펙 §6, Ruling 항목 5): 요구는 페이지가 `require` 로 싣는다 — 서버 정책 게이트가 아니다(데모 의미).
    // 운영이라면 서버가 강제해야 한다. 여기서는 형식만 검사한다 — plain object 가 아니면(배열 등) 조용히 무시하지 않고 막는다.
    let requireP = req.body.require ?? null;
    if (requireP !== null && (typeof requireP !== 'object' || Array.isArray(requireP))) return res.status(400).json({ ok: false, reason: 'malformed' });
    // 2026-10-21: 서버 정책 게이트 — MODE3_REQUIRE_DISCLOSURE=1 이면 페이지가 뭘 보내든 국가 집합·나이 술어를 요구한다(없으면 아래서 predicate_unmet).
    if (REQUIRE_DISCLOSURE) requireP = { ...(requireP ?? {}), countrySet: true, minAge: true };
    // id_token 형식(2026-11-09): 다른 형식 오류처럼 챌린지를 소비하기 전에 본다(400 malformed).
    const idTok = req.body.id_token ?? null;
    if (idTok !== null && (typeof idTok !== 'string' || idTok.length > 4096)) return res.status(400).json({ ok: false, reason: 'malformed', detail: 'id_token' });
    const rsStr = BigInt(r_s).toString();
    const r_rp = consumeChallenge(rsStr);   // 검증 전에 소비
    if (r_rp === null) return res.status(401).json({ ok: false, reason: 'bad_challenge' });
    const v = await verifyBody(req, res, BigInt(rsStr), BigInt(r_rp)); if (v === null) return;
    if (!v.ok) return res.json({ ok: false, reason: v.reason });
    if (requireP) { const why = requiredPredicateReason(v.disclosure, requireP); if (why) return res.json({ ok: false, reason: why }); }
    // 계정에서 끝난 세션 키(2026-12-07 스펙 no-rcl §7): 증명은 nonce 를 묶지 않아 끝난 세션의 옛 증명·같은 키의 새 토큰도 검증을 통과한다 — 계정의 sessionBound 로 거절한다.
    const ended = await sessionEnded(v.PPID, v.pk_i);
    if (ended === null) return res.status(503).json({ ok: false, reason: 'chain_unavailable' });
    // 2026-12-18(사용자 지시 — 로그아웃 버튼 전에는 로그인 유지): 거절만 한다 — 그 키의 서비스 세션을 잊던 것(forgetSessionsOf)을 뺐다(세션을 잊는 것은 로그아웃·새 로그인·재시작뿐)
    if (ended) return res.json({ ok: false, reason: 'revoked_session' });
    // 추적 기록(2026-11-26): 이 PPID 의 기록이 등록부에 있어야 로그인된다 — 없으면 이 요청에 실려 온 기록(trace)을 릴레이어가 올린다(registerTrace). 체인을 못 읽으면 닫는다.
    if (TRACE_REGISTRY) {
      const registry = traceRegistryAt(TRACE_REGISTRY, provider);
      // 2026-12-04: 등록부의 키는 계정 주소다(이 서비스의 팩토리가 계산한 값) — PPID 값이 아니다
      let has = null; try { has = await registry.has(await accountOf(v.PPID.toString())); } catch { has = null; }
      if (has === null) return res.status(503).json({ ok: false, reason: 'chain_unavailable' });
      if (!has) { const tr = await registerTrace(registry, v.PPID.toString(), req.body.trace); if (tr) return res.status(tr.status).json({ ok: false, ...tr.body }); }
    }
    // zkIdP ID 토큰(2026-11-09 Phase 1, 선택): 있으면 서명·iss·exp 와 sub=auid_s·aud=arid_s(이 증명의 공개 신호)를 확인한다. 틀린 토큰은 로그인 자체를 거절한다(bad_id_token).
    // 없으면(옛 지갑·web 모드) 예전처럼 로그인만 한다. 2026-11-11(사용자 결정): 사용자 속성 커밋먼트(name)는 받지도 고정하지도 않는다 — RP 마다 같은 값이라 RP 간 연결이 된다.
    if (idTok !== null) {
      const vt = await verifyIdToken(idTok, { sub: v.auid_s.toString(), aud: v.arid_s.toString() });
      if (!vt.ok) return res.json({ ok: false, reason: 'bad_id_token', detail: vt.detail });
    }
    // RP 계정(2026-11-10): link:true 면 지금 쿠키 세션 계정의 zkIdP 칸에 이 PPID 를 붙이고(이미 다른 계정의 PPID 면 409 — r_s 세션도 만들지 않는다),
    // 아니면 PPID 의 계정으로 들어간다(없으면 새로). 어느 쪽이든 쿠키 세션은 그 계정(via zkid).
    const PPIDs = v.PPID.toString();
    let rpAccount;
    try {
      if (req.body.link === true) {
        rpAccount = req.session?.rpAccount && accountStore.get(req.session.rpAccount) ? req.session.rpAccount : null;
        if (!rpAccount) return res.status(401).json({ ok: false, reason: 'no_rp_session' });
        accountStore.link(rpAccount, 'zkid', { PPID: PPIDs });
      } else rpAccount = accountStore.loginOrCreate('zkid', { PPID: PPIDs }).id;
    } catch (e) { if (e instanceof AccountError) return res.status(e.status).json({ ok: false, reason: e.reason }); throw e; }
    // zkIdP 로 만든 쿠키 세션은 이 r_s 세션에 묶는다(sessionAlive) — r_s 가 끝나거나·로그아웃·대체되면 쿠키 세션도 끝난다(안 그러면 폐기를 우회한다).
    // 연결(link)은 지금 세션(소셜)을 그대로 둔다.
    if (req.body.link !== true) await setRpSession(req, rpAccount, 'zkid', { rs: rsStr });
    const at = new Date().toISOString();
    const disclosure = discOf(v.disclosure);
    sessions.set(rsStr, { rpAccount, PPID: v.PPID.toString(), pk_i: v.pk_i.toString(), max_height: v.max_height.toString(), allowAgent: v.allowAgent.toString(), regRoot: v.regRoot.toString(), disclosure, auid_s: v.auid_s.toString(), arid_s: v.arid_s.toString(), r_rp, at, idToken: idTok !== null ? jwtPublicView(idTok) : null });   // idToken: 검증한 zkIdP 토큰의 머리·본문(화면 표시용, 2026-11-19)
    // 2026-10-16: 같은 계정(PPID)의 이전 세션은 새 로그인이 대체한다 — "RP 당 활성 세션 하나". 체인은 건드리지 않는다(강한 무효화는 계정의 세션 끝내기 — /api/mode3/session/end).
    for (const [k, s] of sessions) if (k !== rsStr && s.PPID === v.PPID.toString()) forgetSession(k);
    if (disclosure.mask !== '0' || disclosure.set) disclosedLoginCount++;
    logins.push({ via: 'zkid', rpAccount, PPID: v.PPID.toString(), at, regRoot: v.regRoot.toString(), r_s: rsShort(rsStr), allowAgent: v.allowAgent.toString(), disclosure, auid_s: v.auid_s.toString(), r_rp });   // auid_s: 관리자 "auid_s ↔ PPID" 표(2026-11-11). r_rp: 그 로그인에 이 서비스가 정한 값(2026-12-24 사용자 결정 D1 — 공격 ③ 의 공모에 건넨다)
    // 끝내기 문턱의 색인은 로그 파일 쓰기보다 먼저 더한다 — 쓰기가 던져도(500) 세션은 이미 만들어졌으므로 그 키를 끝낼 수 있어야 한다.
    loggedInKeys.add(loginKey(v.PPID.toString(), v.pk_i.toString()));
    // §5 로그인 로그 — 전체 r_s 와 트랜스크립트(태그 포함). 개봉 요청의 재료다. 조회 API 로는 내지 않는다.
    fs.appendFileSync(LOGIN_LOG, JSON.stringify({ at, via: 'zkid', rpAccount, PPID: v.PPID.toString(), r_s: rsStr, pk_i: v.pk_i.toString(), max_height: v.max_height.toString(), allowAgent: v.allowAgent.toString(), regRoot: v.regRoot.toString(), disclosure, auid_s: v.auid_s.toString(), arid_s: v.arid_s.toString(), r_rp, publicSignals: v.publicSignals, proof: v.proof }) + '\n', { mode: 0o600 });
    // wallet(2026-11-23): 이 PPID 의 스마트 계정 주소(CREATE2 라 배포 전에도 정해진다) — 화면이 로그인 직후부터 0x 주소를 보인다. 못 구하면 null(잔액 조회 때 다시).
    const wallet = await accountOfCached(v.PPID.toString()).catch(() => null);
    res.json({ ok: true, account: rpAccount, wallet, via: 'zkid', PPID: v.PPID.toString(), pk_i: v.pk_i.toString(), r_s: rsStr, regRoot: v.regRoot.toString(), allowAgent: v.allowAgent.toString(), disclosure });
  } catch (e) { res.status(500).json({ ok: false, reason: 'internal', detail: e.message }); }
});

app.post('/api/mode3/revalidate', async (req, res) => {
  try {
    if (!verifier) return res.status(503).json({ ok: false, reason: inactiveReason() });
    const { r_s } = req.body ?? {};
    if (typeof r_s !== 'string' || !/^[0-9]+$/.test(r_s)) return res.status(400).json({ ok: false, reason: 'malformed' });
    const rsStr = BigInt(r_s).toString();
    const s = sessions.get(rsStr);
    if (!s) return res.status(401).json({ ok: false, reason: 'no_session' });
    const v = await verifyBody(req, res, BigInt(rsStr), BigInt(s.r_rp)); if (v === null) return;
    if (!v.ok) return res.json({ ok: false, reason: v.reason });
    if (v.PPID.toString() !== s.PPID || v.pk_i.toString() !== s.pk_i) return res.status(401).json({ ok: false, reason: 'session_mismatch' });
    // 계정에서 끝난 세션(2026-12-07 스펙 no-rcl §7) — 로그인과 같은 검사. 2026-12-18(사용자 지시): 거절만 하고 이 세션을 잊지 않는다(그전에는 forgetSession)
    const ended = await sessionEnded(s.PPID, s.pk_i);
    if (ended === null) return res.status(503).json({ ok: false, reason: 'chain_unavailable' });
    if (ended) return res.json({ ok: false, reason: 'revoked_session' });
    // 리뷰 C-I1(2026-11-03): 서버 정책 게이트는 재검증에도 적용한다 — 안 그러면 술어 없는 재검증 π 가 disclosure 를 비워 덮어써,
    // 속성이 바뀐 뒤에도 재검증만 반복하면 세션이 무기한 유지된다. 지갑은 로그인 때의 술어를 재검증 π 에 다시 싣는다(mode3_wallet_agent.js).
    if (REQUIRE_DISCLOSURE) { const why = requiredPredicateReason(v.disclosure, { countrySet: true, minAge: true }); if (why) return res.json({ ok: false, reason: why }); }
    // 재검증은 세션을 **마지막 증명에 다시 묶는다**(2026-09-25 리뷰 C-4). regRoot·disclosure 만 갱신하면
    // allowAgent=1 로 만든 세션이 allowAgent=0 인 성명으로 재검증된 뒤에도 1 로 남아, 세션 상태가 실제로
    // 보증된 것보다 넓어진다(만료 max_height 도 같다 — /api/mode3/request 의 만료 판정이 그 값을 쓴다).
    s.regRoot = v.regRoot.toString();
    s.disclosure = discOf(v.disclosure);
    s.max_height = v.max_height.toString();
    s.allowAgent = v.allowAgent.toString();
    res.json({ ok: true, r_s: rsStr, regRoot: s.regRoot });
  } catch (e) { res.status(500).json({ ok: false, reason: 'internal', detail: e.message }); }
});

// 2026-11-05(B안): 거래소 꾸밈 장부 — KRW 는 RP 메모리 장부(PPID 별, 재시작하면 0), ETH 는 세션 계정(팩토리 computeAddress(PPID))의 **실제 체인 잔액**.
// "입금(시연)" 은 KRW 를 더하고, "구매" 는 시세로 KRW 를 깎은 뒤 RP 릴레이어가 그 수량의 ETH 를 세션 계정으로 실제로 보낸다 — 그래야 "온체인 출금" 이
// 그 계정에서 진짜 ETH 를 내보낼 수 있다(그전에는 넣어 주는 곳이 없어 0 wei 만 성공했고, 잔액은 고정 상수 KRW 1,000,000·BTC 0.02·ETH 0.5 였다).
// 본문은 세션키로 서명되므로 금액은 위조할 수 없고, 같은 서명 본문의 재전송(입금·구매 되풀이)은 본문 끝의 클라이언트 시각(±5분)과 "쓴 본문" 집합으로 막는다.
// 2026-10-21 의 "온체인 계정 잔액은 내지 않는다" 는 사용자 결정으로 되돌렸다(2026-11-05).
const ETH_PRICE_KRW = 4_210_000n;            // rp.html 시세표의 ETH 가격과 같은 값(표는 장식으로 흔들리지만 체결은 이 고정값)
const DEMO_DEPOSIT_KRW = 1_000_000n;
const LEDGER_TS_WINDOW_MS = 5 * 60_000;
const usedLedgerBodies = new Set();           // `${계정}|${body}` — 입금·구매·출금 재전송 방지(메모리)
const fmtKrw = (n) => n.toLocaleString('ko-KR');
/** '0.05' 같은 ETH 10진 문자열 → wei(bigint), 형식이 틀리면 null. 소수 18자리까지. */
const parseEth = (str) => { const m = /^([0-9]+)(?:\.([0-9]{1,18}))?$/.exec(str); return m ? BigInt(m[1]) * 10n ** 18n + BigInt(((m[2] ?? '') + '0'.repeat(18)).slice(0, 18)) : null; };
/** wei → 사람이 읽는 ETH('0.05', '1', '0') — 뒤따르는 0 과 점을 뗀다. */
const fmtEth = (wei) => ethers.formatEther(wei).replace(/\.?0+$/, '') || '0';
const accountOf = (PPID) => (reg.factoryAddress ? new ethers.Contract(reg.factoryAddress, FACTORY_ABI, provider).computeAddress(BigInt(PPID)) : Promise.resolve(null));
const TX_WAIT_MS = 60_000, PLAIN_SEND_GAS = 21_000n;
// 받는 쪽이 되돌리는 보관 출금의 가스 한도(2026-12-20 판정 S12): 추정이 되돌림이면 미리 자르지 않고 이 한도로 낸다 — 블록에서 되돌려져 영수증 status 0 과 해시로 끝난다
const CUSTODY_REJECT_GAS = 100_000n;
/** 보관 계정이 낼 수수료 — 검사한 값을 그대로 거래에 적는다(검사와 실제가 어긋나지 않게). */
async function custodyFees() {
  const f = await provider.getFeeData();
  return f.maxFeePerGas ? { maxFeePerGas: f.maxFeePerGas, maxPriorityFeePerGas: f.maxPriorityFeePerGas ?? 0n } : { gasPrice: f.gasPrice ?? 0n };
}
const feeCap = (fees) => fees.maxFeePerGas ?? fees.gasPrice;
/** 계정의 장부 보기 — KRW 는 RP 장부, ETH 는 PPID 계정(있으면), ETH_CUSTODY 는 서비스가 보관하는 주소의 실제 체인 잔액(2026-11-25 — 그전에는 장부 숫자).
 *  보관 주소는 소셜·일반 OIDC 수단이 있거나 잔고가 있는 계정에만 낸다 — zk 만 쓰는 사람에게 쓸 일 없는 주소를 보이지 않는다. 한 계정에 함께 연결돼도 두 주소는 따로다. */
async function ledgerView(acctId) {
  const a = accountStore.get(acctId), PPID = a?.zkid?.PPID ?? null;
  // 2026-12-19(이상행동 점검 A#23): 계정 주소 계산(체인의 eth_call)이 실패해도 던지지 않는다 — 입금·구매를 반영한 뒤 이 보기에서 던지면 반영된 요청이 500 으로 보여
  // 다시 누르면 두 번 처리됐다. 주소를 모르면 그 줄(ETH)만 "-"
  const account = PPID ? await accountOf(PPID).catch(() => null) : null;
  let wei = null;
  if (account) { try { wei = await provider.getBalance(account); } catch { wei = null; } }
  const addr = custody.addressOf(acctId);
  let held = null, max = null;
  try { held = await provider.getBalance(addr); } catch { held = null; }
  const shown = Boolean(a?.google || a?.naver || a?.zkoidc || a?.zkl) || (held ?? 0n) > 0n;   // zkl(2026-12-13): zkLogin 방식의 ETH 는 보관 계정에만 있다
  if (shown && held !== null) { try { const left = held - PLAIN_SEND_GAS * feeCap(await custodyFees()); max = left > 0n ? left : 0n; } catch { max = null; } }
  return { ledger: { KRW: fmtKrw(accountStore.krw(acctId)), ETH: wei === null ? '-' : fmtEth(wei), ETH_CUSTODY: !shown ? '0' : held === null ? '-' : fmtEth(held) }, account, ethWei: wei === null ? null : wei.toString(),
    custodyAddress: shown ? addr : null, custodyWei: held === null ? null : held.toString(), custodyMaxEth: max === null ? null : fmtEth(max), priceKrw: ETH_PRICE_KRW.toString() };
}
/** 입금·구매·출금 본문의 재전송 방지 — 클라이언트 시각이 ±5분 안이고 같은 (계정, 본문) 을 아직 쓰지 않았을 때만 null, 아니면 거절 사유.
 *  2026-12-19(이상행동 점검 A#9): 시각이 어긋난 것(request_clock_skew — 기기의 시계가 서버와 5분 넘게 다르다, 다시 눌러도 같다)과 같은 본문을 다시 보낸 것(request_replayed)을 가른다.
 *  그전에는 둘 다 request_replayed 라 "다시 누르세요" 가 시계가 어긋난 기기에서 영영 풀리지 않았다. */
function freshLedgerBody(acctId, body, tsMs) {
  if (!Number.isFinite(tsMs) || Math.abs(Date.now() - tsMs) > LEDGER_TS_WINDOW_MS) return 'request_clock_skew';
  const key = `${acctId}|${body}`;
  if (usedLedgerBodies.has(key)) return 'request_replayed';
  usedLedgerBodies.add(key);
  if (usedLedgerBodies.size > 5000) usedLedgerBodies.delete(usedLedgerBodies.values().next().value);
  return null;
}
/** 계정마다 장부 명령을 한 줄로 세운다(2026-11-25) — 동시 구매가 KRW 를 넘지 않게, 동시 보내기가 같은 nonce 를 쓰지 않게. */
const acctLocks = new Map();   // acctId → 마지막 작업의 Promise
async function withAcctLock(id, fn) {
  const prev = acctLocks.get(id) ?? Promise.resolve();
  const run = prev.then(fn, fn);
  const tail = run.then(() => {}, () => {});
  acctLocks.set(id, tail);
  try { return await run; } finally { if (acctLocks.get(id) === tail) acctLocks.delete(id); }
}
/** 거래를 내고 확인을 기다린다 → { tx, rc, state }: sent(해시 없음 = 나가지 않음) 'none' | 'success' | 'failed'(체인에서 되돌려짐) | 'unknown'(냈지만 확인하지 못함). */
async function sendAndWait(send) {
  let tx;
  try { tx = await send(); } catch (e) { return { tx: null, rc: null, state: 'none', error: e }; }
  // 영수증은 직접 묻는다(2026-12-23 스펙 attacks-counter-multinode §4.3 — tx.wait(1, 상한) 과 같은 모양: status 0 은 CALL_EXCEPTION, 상한은 TIMEOUT)
  try { const rc = await waitMined(provider, tx.hash, { timeoutMs: TX_WAIT_MS }); return { tx, rc, state: rc?.status === 1 ? 'success' : 'failed' }; }
  catch (e) { return { tx, rc: e?.receipt ?? null, state: e?.code === 'CALL_EXCEPTION' ? 'failed' : 'unknown', error: e }; }
}
const LEDGER_CMD = /^(deposit|buy|withdraw):/;
/** 노드가 잔액 부족으로 거래를 받지 않았는가(2026-12-18) — ethers 의 INSUFFICIENT_FUNDS, 또는 hardhat 의 "Sender doesn't have enough funds to send tx"(ethers 가 UNKNOWN_ERROR 로 낸다). */
const noFunds = (e) => e?.code === 'INSUFFICIENT_FUNDS' || /insufficient funds|enough funds/i.test(String(e?.error?.message ?? e?.info?.error?.message ?? e?.message ?? ''));
// 함수 선언이어야 한다 — 위의 mountRpSocial 이 이 줄보다 먼저 쓴다.
function ledgerOp(args) { return typeof args.body === 'string' && LEDGER_CMD.test(args.body) ? withAcctLock(args.account, () => ledgerOpNow(args)) : ledgerOpNow(args); }
/**
 * 장부 요청 하나(2026-11-10) — channel 'signed' 는 zkIdP r_s 세션의 세션키 서명 요청(/api/mode3/request), 'cookie' 는 쿠키 세션(/api/rp/ledger).
 * 구매: RP 릴레이어가 실제 ETH 를 보낸다 — signed 면 PPID 계정으로, cookie 면 서비스가 보관하는 이 계정의 주소로(2026-11-25). KRW 는 먼저 빼고, 나가지 않은 것이 확실할 때만 돌려준다.
 * 출금(cookie 만): 보관 주소의 키로 서명해 보낸다(from = 그 주소, 가스도 그 잔고에서). 결과 { status?, body }.
 */
async function ledgerOpNow({ account, body, channel, PPID = null, guard = null }) {
  const bad = (reason, extra = {}) => ({ status: 400, body: { ok: false, reason, ...extra } });
  if (typeof body !== 'string' || body.length > 200) return bad('malformed');
  if (body === 'balance') return { body: { ok: true, echo: body, balance: await ledgerView(account) } };
  // 재검토 M-a: 반영 직전(계정 잠금 안)에 등록부를 한 번 더 — 본문을 쓰기 전이라 거절된 요청은 다시 보낼 수 있다
  if (guard) { const g = await guard(); if (g) return { status: g.status, body: { ok: false, reason: g.reason } }; }
  const dep = /^deposit:([0-9]{10,16})$/.exec(body);
  if (dep) {
    { const f = freshLedgerBody(account, body, Number(dep[1])); if (f) return { status: 409, body: { ok: false, reason: f } }; }
    accountStore.addKrw(account, DEMO_DEPOSIT_KRW);
    return { body: { ok: true, echo: body, depositedKrw: DEMO_DEPOSIT_KRW.toString(), balance: await ledgerView(account) } };
  }
  const buy = /^buy:([0-9]+(?:\.[0-9]{1,18})?):([0-9]{10,16})$/.exec(body);
  if (buy) {
    const wei = parseEth(buy[1]);
    if (wei === null || wei <= 0n) return bad('bad_amount');
    const cost = (wei * ETH_PRICE_KRW + 10n ** 18n - 1n) / 10n ** 18n;   // KRW 올림
    const have = accountStore.krw(account);
    if (have < cost) return bad('insufficient_krw', { detail: { needKrw: fmtKrw(cost), haveKrw: fmtKrw(have) } });
    { const f = freshLedgerBody(account, body, Number(buy[2])); if (f) return { status: 409, body: { ok: false, reason: f } }; }
    if (channel === 'signed' && !reg.factoryAddress) return { status: 503, body: { ok: false, reason: 'relay_inactive', detail: 'no_factory' } };
    // 2026-12-19(남긴 것 L11 — A#23 과 같은 꼴): 계정 주소 계산(체인의 eth_call)이 실패하면 사유 없는 500 이 아니라 chain_unavailable — 원화를 빼기 전이라 아무것도 바뀌지 않았다(다시 누르면 된다)
    const target = channel === 'signed' ? await accountOf(PPID).catch(() => null) : custody.addressOf(account);
    if (!target) return { status: 503, body: { ok: false, reason: 'chain_unavailable' } };
    accountStore.addKrw(account, -cost);
    const r = await sendAndWait(async () => (await provider.getSigner(RELAYER_INDEX)).sendTransaction({ to: target, value: wei }));
    recordSentTx(r, { account: target, PPID, kind: 'buy', target, value: wei.toString() });
    // 거래가 나갔으면(체인에서 되돌려짐) 그 해시를 싣는다 — 결과 칸이 거래 링크를 단다(셀프 피드백 4차 O6)
    if (r.state === 'none' || r.state === 'failed') { accountStore.addKrw(account, cost); return { status: 502, body: { ok: false, reason: 'buy_transfer_failed', detail: r.error?.shortMessage ?? r.error?.message ?? null, ...(r.tx ? { txHash: r.tx.hash } : {}) } }; }
    if (r.state === 'unknown') return { status: 502, body: { ok: false, reason: 'buy_unconfirmed', txHash: r.tx.hash } };
    return { body: { ok: true, echo: body, txHash: r.tx.hash, boughtWei: wei.toString(), costKrw: fmtKrw(cost), balance: await ledgerView(account) } };
  }
  // 금액 자리 수(2026-12-19 이상행동 점검 A#17 — 판정 P6): 그전에는 30자리까지만 받아 1조 ETH 이상이 malformed("요청 형식이 잘못됐습니다")였다 — uint256 안이면 미리 막지 않고 낸다(노드가 받지 않으면
  // insufficient_custody), uint256 밖이면 bad_amount. 본문 전체가 200자 이하라 자리 수는 그 안에서 끝난다
  const wd = /^withdraw:([^:]+):([0-9]+):([0-9]{10,16})$/.exec(body);
  if (wd) {
    if (channel !== 'cookie') return bad('malformed', { detail: '보관 계정 출금은 /api/rp/ledger 로' });
    let to; try { if (!/^0x[0-9a-fA-F]{40}$/.test(wd[1])) throw new Error('shape'); to = ethers.getAddress(wd[1]); } catch { return bad('bad_address'); }
    const wei = BigInt(wd[2]);
    // 0 ETH(2026-12-22 사용자 결정 D1, 래퍼 방식만): 미리 막지 않고 단순 송금으로 낸다 — 서비스 화면·/user 의 출금과 같은 규칙. 다른 방식은 그대로 0 이 bad_amount
    if ((WALLET_KIND !== 'zkwrapper' && wei <= 0n) || wei >= 2n ** 256n) return bad('bad_amount');
    const from = custody.addressOf(account);
    let fees;
    try { fees = await custodyFees(); } catch { return { status: 503, body: { ok: false, reason: 'withdraw_failed' } }; }
    // 2026-12-18(사용자 지시 "출금을 초과해서 하면 rp에서 거절하는게 아니라 실제로 내고 거절당하는 걸로"): 잔액 사전 검사 둘(insufficient_custody — 금액 > 잔액,
    // insufficient_gas — 금액 + 수수료 > 잔액)을 없앴다 — 그대로 체인에 낸다. 일반 계정의 잔액 초과 거래는 블록에 실리지 않고 노드가 제출에서 받지 않는다(ethers INSUFFICIENT_FUNDS,
    // hardhat 은 "Sender doesn't have enough funds" 로 답해 ethers 가 UNKNOWN_ERROR 로 낸다 — noFunds 가 둘 다 본다). 그때 사유는 insufficient_custody(문장: 냈지만 노드가 받지 않았다 —
    // 블록에 실린 거래는 없고 잔액은 그대로). 본문은 보내기 전에 "쓴 본문" 에 넣지만 화면은 누를 때마다 새 시각을 붙이므로 다시 누름을 막지 않는다.
    // 일반 주소로 보내면 정확히 21000 — 추정값(노드에 따라 21001)을 쓰면 화면의 "보낼 수 있는 최대" 를 그대로 보낼 때 가스 부족이 된다. 받는 쪽이 컨트랙트면 추정한다.
    let gasLimit = PLAIN_SEND_GAS, estName = null;
    try { if ((await provider.getCode(to)) !== '0x') gasLimit = await estimateGasPinned(provider, { from, to, value: wei }); }
    catch (e) {
      // 받는 컨트랙트가 되돌린다(2026-12-20 판정 S12 — 사용자 지시 "실제로 내고 거절당하는 걸로"): 미리 자르지 않고 정해 둔 한도로 낸다. 잔액 부족은 삼키고 낸다(노드가 답한다).
      // 되돌림이 아닌 실패(RPC 불통 등)만 거래 없이 끝낸다. 되돌림의 글자·이름은 기록·응답에 싣는다(셀프 피드백 4차 O5 — 읽지 못하면 'unknown')
      if (rejectNameOf(e) !== null) { gasLimit = CUSTODY_REJECT_GAS; estName = revertTextOf(e) ?? 'unknown'; }
      else if (!noFunds(e)) return { status: 502, body: { ok: false, reason: 'withdraw_failed', detail: e.shortMessage ?? null } };
    }
    { const f = freshLedgerBody(account, body, Number(wd[3])); if (f) return { status: 409, body: { ok: false, reason: f } }; }
    const r = await sendAndWait(() => custody.signerOf(account, provider).sendTransaction({ to, value: wei, gasLimit, ...fees }));
    // hardhat 노드는 되돌려진 거래를 채굴하고도 제출에 오류로 답한다(그 오류의 data.txHash — 중계와 같다): 해시가 있으면 낸 거래다 — 영수증으로 되돌려졌는지 본다
    if (!r.tx && sentTxHashOf(r.error)) {
      const h = sentTxHashOf(r.error), rc = await bounded(provider.getTransactionReceipt(h), 3000).catch(() => null);
      Object.assign(r, { tx: { hash: h }, rc, state: rc ? (rc.status === 1 ? 'success' : 'failed') : 'unknown' });
    }
    recordSentTx(r, { account: from, PPID: null, kind: 'custody_withdraw', target: to, value: wei.toString() }, (rec) => { rec.rejected = estName ?? 'unknown'; });
    if (r.state === 'none' && noFunds(r.error)) return bad('insufficient_custody', { balance: await ledgerView(account) });
    // 블록에서 되돌려졌다(받는 쪽이 받지 않았다) — 거래 해시·되돌림 이름(추정 때 읽은 것 — 없으면 'unknown', O5)과 지금 잔액(가스만 빠졌다)을 싣는다
    if (r.state === 'failed') return { status: 502, body: { ok: false, reason: 'withdraw_reverted', txHash: r.tx.hash, rejected: estName ?? 'unknown', balance: await ledgerView(account).catch(() => null) } };
    if (r.state === 'none') return { status: 502, body: { ok: false, reason: 'withdraw_failed', detail: r.error?.shortMessage ?? null } };
    if (r.state === 'unknown') return { status: 502, body: { ok: false, reason: 'withdraw_unconfirmed', txHash: r.tx.hash } };
    return { body: { ok: true, echo: body, txHash: r.tx.hash, balance: await ledgerView(account) } };
  }
  // 리뷰 I3: 장부 명령 모양(deposit:·buy:·withdraw:)인데 위 형식에 안 맞으면 400 — 성공(echo)으로 빠지면 화면이 "보냈습니다" 를 띄운다.
  // 쿠키 채널은 장부 명령만 받는다(세션키 서명 요청은 지금처럼 임의 본문을 echo — 서명 요청 시연).
  if (/^(deposit|buy|withdraw):/.test(body) || channel === 'cookie') return bad('malformed');
  return { body: { ok: true, echo: body } };
}
/**
 * 그 세션 키가 계정에서 끝났는가(2026-12-07 스펙 no-rcl §3.1·§7) — 이 서비스의 팩토리가 PPID 로 계산한 계정의 sessionBound(pk_i) 가 0 이 아니면 true.
 * 계정에 코드가 없으면(또는 팩토리가 없으면) false — 끝낼 계정이 아직 없다. 체인을 못 읽으면 null(호출자가 chain_unavailable 로 닫는다).
 * 서비스는 PPID 와 pk_i 를 이미 안다 — 이 조회로 새로 아는 것이 없다.
 */
async function sessionEnded(PPID, pk_i) {
  try {
    const account = await accountOfCached(String(PPID));   // 주소는 PPID 로 정해진다 — 캐시가 던져도(RPC) 아래 catch 가 null 로 받는다
    if (!account || (await provider.getCode(account)) === '0x') return false;
    return (await walletAt(account, provider).sessionBound(BigInt(pk_i))) !== 0n;
  } catch { return null; }
}
/** 장부 요청 가운데 읽기(아무것도 움직이거나 바꾸지 않는 것) — 'balance' 하나다. deposit·buy·withdraw 는 움직이는 동작이다(2026-12-10 스펙 §15.4). */
const isLedgerRead = (body) => body === 'balance';
/**
 * r_s 세션이 지금 요청을 받을 수 있는지 — 세션키 서명 요청(/api/mode3/request)과 zkWrapper 의 쿠키 장부 요청(/api/mode3/ledger)이 같은 검사를 쓴다.
 * read(2026-12-10 스펙 §15.4): 장부 읽기(/api/mode3/ledger 의 balance)만 — 만료·세션 끝남은 보지 않고 잊지도 않는다(/api/rp/me 와 같다). root 나이는 그대로 본다.
 *   2026-12-11(스펙 attr-save-retires-credential D5): 읽기는 regRoot 일치를 보지 않는다. 움직이는 동작은 root 가 다르면 지금처럼 revalidate_required.
 * 통과하면 null, 아니면 { status, reason }. 효력을 갖는 지점 둘: 계정에서 그 세션 키가 끝났으면(sessionBound ≠ 0) revoked_session,
 * 계정·자격증명 폐기로 등록부 root(regRoot)가 바뀌었으면 세션은 재검증 전까지 요청을 받지 않는다.
 * 2026-12-18(사용자 지시 "멋대로 로그아웃하지 말고 로그아웃 버튼 누르기 전에는 항상 로그인 상태 유지"): 만료(expired)·끝난(revoked_session) 세션을 잊지 않는다(그전에는 forgetSession) —
 *   같은 사유로 계속 거절하고, 서비스 화면은 새로 고쳐도 로그인 그대로다. 세션을 잊는 것은 로그아웃(/api/mode3/logout)·같은 PPID 의 새 로그인·서버 재시작뿐이다.
 */
/** 캐노니컬 등록부 root(등록부 체인의 CIA_LOG_ADDRESS) — 3초 안에 못 읽으면 null(요청을 끊는다). */
async function canonicalRegRoot() {
  try {
    const r = await fetch(REV_CHAIN_RPC, { method: 'POST', headers: { 'Content-Type': 'application/json' }, signal: AbortSignal.timeout(3000),
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_call', params: [{ to: LOG_ADDRESS, data: rootsIface.encodeFunctionData('regRoot') }, 'latest'] }) });
    const j = await r.json();
    return typeof j?.result === 'string' ? BigInt(rootsIface.decodeFunctionResult('regRoot', j.result)[0]) : null;
  } catch { return null; }
}
/** 계정 잠금 안에서 반영 직전에 한 번 더(재검토 M-a — 게이트는 잠금 밖이라 같은 계정의 앞선 구매가 잠금을 쥐는 동안 등록부가 바뀔 수 있다): 캐노니컬 root 가 세션의 root 와
 *  다르면 반영하지 않고 revalidate_required(기다리지 않는다 — 다시 확인이 이어 간다), 못 읽으면 chain_unavailable. 설정이 없으면 null(검사 없음). */
const canonGuard = (s) => (CANON_ON ? async () => {
  const c = await canonicalRegRoot();
  if (c === null) return { status: 503, reason: 'chain_unavailable' };
  return c.toString() === s.regRoot ? null : { status: 401, reason: 'revalidate_required' };
} : null);
/** 거울(이 체인)의 root 가 캐노니컬과 같아질 때까지 0.5초마다 다시 읽는다(상한 MIRROR_WAIT_MS). { view } | { reason: 'chain_unavailable' | 'registry_mirror_lag' }. */
async function mirrorCaughtUp(view) {
  const deadline = Date.now() + MIRROR_WAIT_MS;
  for (;;) {
    const canon = await canonicalRegRoot();
    if (canon === null) return { reason: 'chain_unavailable' };
    if (canon === view.regRoot) return { view };
    if (Date.now() >= deadline) return { reason: 'registry_mirror_lag' };
    await new Promise((r) => setTimeout(r, 500));
    view = await bounded(verifier.refreshChainView(), 3000).catch(() => null);   // 재검토 M-d: 거울 읽기도 3초 상한
    if (!view) return { reason: 'chain_unavailable' };
  }
}
async function sessionGate(rsKey, s, { read = false } = {}) {
  let view = await verifier.refreshChainView().catch(() => null);
  if (view) lastRootAge = Number(view.head - view.lastPublishedBlock);   // health 표시용(§1.1)
  if (!view) return { status: 503, reason: 'chain_unavailable' };
  // 후속 G1: 움직이는 요청은 거울이 캐노니컬을 따라온 뒤에 판정한다(MODE3_REV_CHAIN_RPC 가 있을 때만). 못 읽으면 닫힌 쪽(chain_unavailable), 상한을 넘기면 registry_mirror_lag
  // (요청은 처리하지 않았다 — 세션은 그대로, 로그인 그대로). 같으면 기다리지 않는다 — 정직한 사용자의 요청은 읽기 하나만 는다.
  // 만료·세션 끝남보다 먼저 기다린다(재검토 M-b) — 기다리는 사이 만료되거나 끝낸 세션도 아래에서 그대로 거절된다.
  if (!read && CANON_ON) {
    const w = await mirrorCaughtUp(view);
    if (!w.view) return { status: 503, reason: w.reason };
    view = w.view;
  }
  if (!read) {
    if (view.head > BigInt(s.max_height)) return { status: 401, reason: 'expired' };
    const ended = await sessionEnded(s.PPID, s.pk_i);
    if (ended === null) return { status: 503, reason: 'chain_unavailable' };
    if (ended) return { status: 401, reason: 'revoked_session' };
  }
  if (!read && view.regRoot.toString() !== s.regRoot) return { status: 401, reason: 'revalidate_required' };
  // b′ — root 게시 나이(2026-09-23 점검 C-1, 리뷰 Ruling 1). verifyLogin 의 b′ 와 같은 상한·같은 위치(root 일치 뒤).
  // IdP 게시가 멈추면 새 로그인뿐 아니라 이미 있는 세션의 요청도 함께 멈춘다. 세션 상태가 아니라 게시 생존의
  // 문제이므로 chain_unavailable 과 같은 503 이다.
  if (view.head - view.lastPublishedBlock > EFFECTIVE_MAX_ROOT_AGE) return { status: 503, reason: 'root_too_old' };
  return null;
}
app.post('/api/mode3/request', async (req, res) => {
  try {
    if (!verifier) return res.status(503).json({ ok: false, reason: inactiveReason() });
    const { r_s, body, sig } = req.body ?? {};
    if (typeof r_s !== 'string' || !/^[0-9]+$/.test(r_s) || typeof body !== 'string' || typeof sig !== 'string') return res.status(400).json({ ok: false, reason: 'malformed' });
    const rsKey = BigInt(r_s).toString();   // login·revalidate 와 같은 정규 키(2026-09-18 점검 9)
    const s = sessions.get(rsKey);
    if (!s) return res.status(401).json({ ok: false, reason: 'no_session' });
    const g = await sessionGate(rsKey, s);
    if (g) return res.status(g.status).json({ ok: false, reason: g.reason });
    if (!verifySessionRequest({ pk_i: s.pk_i, r_s: rsKey, body, sig })) return res.status(401).json({ ok: false, reason: 'bad_signature' });
    requestCount++;
    const acctId = s.rpAccount ?? accountStore.loginOrCreate('zkid', { PPID: s.PPID }).id;   // 2026-11-10 전에 만든 세션(rpAccount 없음)도 받는다
    const r = await ledgerOp({ account: acctId, body, channel: 'signed', PPID: s.PPID, guard: canonGuard(s) });   // 재검토 M-a — 읽기(balance)는 guard 앞에서 답한다
    return res.status(r.status ?? 200).json({ ...r.body, PPID: s.PPID });
  } catch (e) { res.status(500).json({ ok: false, reason: 'internal', detail: e.message }); }
});

// zkWrapper 방식의 장부 요청(2026-11-26, 피드백 "PPID 계정으로 받을 때 서명 팝업이 잠깐 뜬다 — 잘못이면 없애라"): 세션키가 zkWrapper 오리진에만 있어
// 입금·구매·잔액마다 승인 창을 열어 서명하고 닫았다(동의도 없고 무엇에 서명하는지도 보이지 않는 창). 장부 요청은 zk 로그인 때 만든 쿠키 세션으로 받는다 —
// 그 쿠키가 묶인 r_s 세션에 서명 요청과 같은 검사(만료·세션 끝남·regRoot 일치·root 나이)를 한다. 구매는 서명 요청처럼 PPID 계정으로 보낸다(channel 'signed' 와 같은 장부 동작).
// 출금은 여기로 받지 않는다(계정에서 돈이 나가는 일 — 받는 주소·금액을 보이는 승인 창의 온체인 출금). 다른 방식은 지금처럼 서명 요청이다(404).
// JSON 만 받는다 — 다른 사이트의 폼 전송(쿠키가 실리는 단순 요청)은 Content-Type 에서 막힌다(/api/rp/ledger 와 같다).
const WRAPPER_LEDGER_BODY = /^(balance|deposit:[0-9]{10,16}|buy:[0-9]+(?:\.[0-9]{1,18})?:[0-9]{10,16})$/;
app.post('/api/mode3/ledger', async (req, res) => {
  try {
    if (WALLET_KIND !== 'zkwrapper') return res.status(404).json({ ok: false, reason: 'not_found' });
    if (!req.is('application/json')) return res.status(415).json({ ok: false, reason: 'json_only' });
    if (!verifier) return res.status(503).json({ ok: false, reason: inactiveReason() });
    const body = req.body?.body, claimed = req.body?.r_s;
    if (typeof body !== 'string' || !WRAPPER_LEDGER_BODY.test(body)) return res.status(400).json({ ok: false, reason: 'malformed' });
    if (claimed !== undefined && (typeof claimed !== 'string' || !/^[0-9]{1,80}$/.test(claimed))) return res.status(400).json({ ok: false, reason: 'malformed' });
    const rsKey = req.session?.via === 'zkid' && typeof req.session.rs === 'string' ? req.session.rs : null;
    const s = rsKey ? sessions.get(rsKey) : null;
    if (!s) return res.status(401).json({ ok: false, reason: 'no_session' });
    // 2026-12-19(이상행동 점검 A#2 — 판정 P3): 화면은 그 탭이 아는 세션(r_s)을 싣는다. 다른 탭에서 로그아웃하고 다른 계정으로 다시 로그인해 쿠키가 바뀌었으면 그 계정의 장부를
    // 움직이거나 읽지 않고 session_switched 로 거절한다(화면은 사유만 보이고 로그인 상태를 바꾸지 않는다 — 판정 P3 의 이름 session_mismatch 는 재검증의 다른 뜻으로 이미 쓰여 새 이름을 썼다). r_s 가 없는 요청(직접 부른 것)은 지금처럼 쿠키의 세션으로
    if (claimed !== undefined && BigInt(claimed).toString() !== rsKey) return res.status(401).json({ ok: false, reason: 'session_switched' });
    const g = await sessionGate(rsKey, s, { read: isLedgerRead(body) });   // 읽기는 끝난·만료된 세션에도 답한다(스펙 §15.4) — 입금·구매는 거절한다(2026-12-18 부터 잊지는 않는다)
    if (g) return res.status(g.status).json({ ok: false, reason: g.reason });
    requestCount++;
    const acctId = s.rpAccount ?? accountStore.loginOrCreate('zkid', { PPID: s.PPID }).id;
    const r = await ledgerOp({ account: acctId, body, channel: 'signed', PPID: s.PPID, guard: canonGuard(s) });   // 재검토 M-a — 읽기(balance)는 guard 앞에서 답한다
    return res.status(r.status ?? 200).json({ ...r.body, PPID: s.PPID });
  } catch (e) { res.status(500).json({ ok: false, reason: 'internal', detail: e.message }); }
});

// ---- 추적 기록(스펙 2026-11-26 ppid-account-trace §4.3·§5) ----
// 등록: 사용자의 브라우저가 만든 π_trace 와 암호문을 이 서비스의 릴레이어가 등록부에 올린다(가스는 서비스가 낸다). 증명은 PPID·이 서비스의 arid·암호문에 묶여 있어
// 다른 값으로 바꿔 올릴 수 없다 — 컨트랙트가 검증한다. 지갑 오리진에서만 부른다. 이미 있으면 그대로 ok.
// 개봉 요청: 서비스 관리자가 **자기 서비스의** PPID 의 개봉을 체인의 거래로 요청한다 — 그 이벤트가 사용자에게 가는 알림이다. 사유는 필수이고(해시가 체인에, 원문은 이 서버의 로그에) 감사자가 심사할 근거다.
const dec = (v) => typeof v === 'string' && /^[0-9]{1,80}$/.test(v);
/** 추적 기록을 등록부에 올린다 — **로그인 안에서만** 부른다: π_RP 로 증명된(등록된 사용자의) PPID 의 기록만 릴레이어가 가스를 낸다.
 *  따로 열린 엔드포인트였을 때는 무작위 s_u 로 만든 증명마다 거래가 나갔다(π_trace 는 등록 여부를 보지 않는다 — 2026-11-26 검토 I-1).
 *  t = { ppid, c1x, c1y, c2, a, b, c }(브라우저가 만든 것). 성공(또는 그 사이 누가 올렸으면) null, 실패 { status, body }. */
async function registerTrace(registry, ppid, t) {
  if (!t || typeof t !== 'object') return { status: 409, body: { reason: 'trace_required' } };
  // 2026-12-04(등록부 = 계정 주소 기준): 기록은 그 PPID 의 계정 주소에 붙는다 — 증명도 그 주소에 묶여 있다(공개 입력 [8]). 계정이 아직 없으면 등록 거래가 팩토리에 배포를 부탁한다
  // (그래서 계정은 첫 출금이 아니라 첫 로그인 때 배포된다). 브라우저가 다른 주소에 묶은 증명을 보내면 컨트랙트가 InvalidProof 로 막는다.
  const account = await accountOf(ppid);
  if (!account) return { status: 503, body: { reason: 'chain_unavailable' } };
  const { c1x, c1y, c2, a, b, c } = t;
  const pair = (x) => Array.isArray(x) && x.length === 2 && x.every((y) => typeof y === 'string' && /^(0x[0-9a-fA-F]{1,64}|[0-9]{1,80})$/.test(y));
  if (t.ppid !== ppid || ![c1x, c1y, c2].every(dec) || !pair(a) || !pair(c) || !Array.isArray(b) || b.length !== 2 || !b.every(pair)) return { status: 400, body: { reason: 'trace_bad_request' } };
  const relayer = await provider.getSigner(RELAYER_INDEX), args = [account, reg.factoryAddress, ppid, String(reg.arid), c1x, c1y, c2, a, b, c];
  try { await registry.connect(relayer).register.staticCall(...args); }
  catch (e) { if (e?.revert?.name === 'AlreadyRegistered') return null; return { status: 400, body: { reason: 'trace_bad_proof', detail: e?.revert?.name ?? e?.shortMessage ?? null } }; }
  const r = await sendAndWait(() => registry.connect(relayer).register(...args));
  recordSentTx(r, { account, PPID: String(ppid), kind: 'trace_register', target: TRACE_REGISTRY, value: '0' });   // 관리자 목록(O9) — 계정 배포가 이 거래 안에서 일어난다
  if (r.state === 'success') return null;
  if (await registry.has(account).catch(() => false)) return null;
  return { status: 502, body: { reason: 'trace_register_failed', ...(r.tx ? { txHash: r.tx.hash } : {}) } };
}
app.post('/api/mode3/trace/open', requireRpAdmin, async (req, res) => {
  try {
    if (!TRACE_REGISTRY) return res.status(404).json({ ok: false, reason: 'trace_disabled' });
    const { PPID, reason } = req.body ?? {};
    if (!dec(PPID) || typeof reason !== 'string' || !reason.trim() || reason.length > 200) return res.status(400).json({ ok: false, reason: 'trace_bad_request' });
    const registry = traceRegistryAt(TRACE_REGISTRY, provider);
    // 서비스 관리자는 자기 장부의 PPID 로 고른다 — 체인에는 그 계정 주소로 요청한다(2026-12-04: 등록부의 키가 계정 주소다). 이 서비스의 팩토리가 계산한 주소라 남의 서비스 계정일 수 없다
    const account = await accountOf(PPID);
    if (!account || !(await registry.has(account))) return res.status(404).json({ ok: false, reason: 'trace_not_registered' });
    const rec = await registry.recordOf(account);
    if (rec.arid.toString() !== String(reg?.arid) || rec.ppid.toString() !== String(PPID)) return res.status(403).json({ ok: false, reason: 'trace_not_mine' });
    const relayer = await provider.getSigner(RELAYER_INDEX);
    const r = await sendAndWait(() => registry.connect(relayer).requestOpen(account, ethers.id(reason)));
    recordSentTx(r, { account, PPID: String(PPID), kind: 'trace_request', target: TRACE_REGISTRY, value: '0' });   // 관리자 목록(O9)
    // 체인이 답하지 않았다(낸 뒤 확인하지 못함·되돌림이 아닌 제출 실패 — 판정 S9): 거절이 아니라 chain_unavailable(낸 거래가 있으면 그 해시)
    if (r.state === 'unknown' || (r.state === 'none' && chainFailed(r.error))) return res.status(503).json({ ok: false, reason: 'chain_unavailable', ...(r.tx ? { txHash: r.tx.hash } : {}) });
    if (r.state !== 'success') return res.status(502).json({ ok: false, reason: 'trace_open_failed', ...(r.tx ? { txHash: r.tx.hash } : {}) });
    const ev = r.rc.logs.map((l) => { try { return registry.interface.parseLog(l); } catch { return null; } }).find((x) => x?.name === 'OpenRequested');
    console.log(`[trace] 개봉 요청 #${ev ? Number(ev.args.id) : '?'} · 계정 ${account} · PPID ${PPID} · 사유: ${JSON.stringify(reason)}`);
    res.json({ ok: true, txHash: r.tx.hash, id: ev ? Number(ev.args.id) : null, account, requester: await relayer.getAddress() });
  } catch (e) { if (chainFailed(e)) return res.status(503).json({ ok: false, reason: 'chain_unavailable', detail: e?.shortMessage ?? e.message }); res.status(500).json({ ok: false, reason: 'internal', detail: e.message }); }
});
// 2026-12-17(스펙 ppid-account-trace §12): 이 서비스가 낸 개봉 요청의 목록(관리자). 체인에서 읽고(번호·계정 주소·블록·감사자 응답), 요청마다 상태와 — 열린 뒤에만 — 결과(로그인 계정의 email·uid)를
// 서비스 지갑의 서명으로 zkIdP 에 물어 붙인다. 결과는 저장하지 않는다(물을 때마다 받아 온다). zkIdP 에 닿지 못하면 체인에서 읽은 것만 보이고 그 사유를 싣는다.
const TRACE_STATUSES = ['requested', 'ready', 'opened'];
/** zkIdP 의 답에서 쓰는 칸만 옮긴다 — { status, result? } 또는 { reason }. */
async function traceResultFromCia(id) {
  const ts = Math.floor(Date.now() / 1000).toString();
  const sig = await signTraceResult(serviceWallet, { chainId, registry: TRACE_REGISTRY, id, ts });
  let r;
  try { r = await fetch(`${CIA_URL}/cia/trace/result/${id}?ts=${ts}&sig=${encodeURIComponent(sig)}`, { signal: AbortSignal.timeout(4000) }); }
  catch { return { reason: 'trace_cia_unreachable' }; }
  const b = await r.json().catch(() => null);
  const code = typeof b?.reason === 'string' && /^[a-z0-9_]{1,64}$/.test(b.reason) ? b.reason : null;   // zkIdP 가 거절한 사유(예: trace_stale) — 알아볼 수 없는 답이면 닿지 못한 것으로 본다
  if (!r.ok || !b || !TRACE_STATUSES.includes(b.status)) return { reason: code ?? 'trace_cia_unreachable' };
  const out = { status: b.status };
  if (b.status === 'opened' && b.result && typeof b.result === 'object') {
    out.result = { resolved: b.result.resolved === true, openedAt: typeof b.result.openedAt === 'string' ? b.result.openedAt : null,
      logins: (Array.isArray(b.result.logins) ? b.result.logins : []).map((l) => ({ email: typeof l?.email === 'string' ? l.email : null, uid: typeof l?.uid === 'string' ? l.uid : null })) };
  }
  return out;
}
app.get('/api/mode3/trace/requests', requireRpAdmin, async (req, res) => {
  try {
    if (!TRACE_REGISTRY) return res.status(404).json({ ok: false, reason: 'trace_disabled' });
    // 다른 관리자 경로와 같이 fail-closed — 검증기가 없는 서비스(승인 전·팩토리 없음)는 zkIdP 에 서명한 조회를 내지 않는다
    if (!verifier) return res.status(503).json({ ok: false, reason: inactiveReason() });
    const registry = traceRegistryAt(TRACE_REGISTRY, provider);
    const rows = [];
    try {
      const me = (await (await provider.getSigner(RELAYER_INDEX)).getAddress()).toLowerCase();
      for (const q of await listOpenRequests(registry)) {
        if (q.requester.toLowerCase() !== me) continue;   // 이 서비스(의 릴레이어)가 낸 요청만
        // 이 서비스의 계정만 — 기록의 arid 가 내 것이고, 내 팩토리가 기록의 PPID 로 계산한 주소가 요청의 계정 주소다
        const rec = await registry.recordOf(q.account), PPID = rec.ppid.toString();
        if (rec.arid.toString() !== String(reg.arid) || (await accountOfCached(PPID))?.toLowerCase() !== q.account.toLowerCase()) continue;
        rows.push({ id: q.id, account: q.account, PPID, block: q.requestedAt, shares: q.shares });
      }
    } catch { return res.status(502).json({ ok: false, reason: 'trace_unavailable' }); }
    let reason = null;
    for (const row of rows) {
      // 한 번 닿지 못하면 나머지는 묻지 않는다(요청마다 4초씩 기다리지 않게)
      const got = reason === 'trace_cia_unreachable' ? { reason } : await traceResultFromCia(row.id);
      Object.assign(row, got);
      if (got.reason && !reason) reason = got.reason;
    }
    res.json({ ok: true, requests: rows, ...(reason ? { reason } : {}) });
  } catch (e) { res.status(500).json({ ok: false, reason: 'internal', detail: e.message }); }
});

// ---- 릴레이(설계 2026-10-15 §5.1, 계획 R6): 브라우저 사용자 페이지의 execute 를 RP 의 릴레이어 계정이 대신 보낸다 ----
// 릴레이어는 서명만 한다 — 사용자 비밀을 보지 않는다. 검열(거부·지연) 가능성은 런북의 한계에 적는다.
// 검사 순서: 활성 → 본문 형식(value 0 고정) → execute 셀렉터·pub 27(2026-12-07 스펙 no-rcl) → (같은 본문이 보내는 중이면 그 답을 같이 받는다)
//   → to = computeAddress(pub[0]) 또는 이 팩토리의 배포된 남의 계정(결정 ③) → 추적 기록 → 속도 제한(보낸 쪽 계정) → (코드 없으면 deploy — 남의 계정 갈래는 배포 없음) → estimateGas → (되돌려지면 아래 규칙) → 전송.
// 2026-12-20(스펙 §15.3 9부 — 사용자 지시 "모든 동작들을 제한없이 보일 수 있게 됐어? 자체적으로 커트하지 않고 말이야"): 중계는 컨트랙트의 판정을 미리 하지 않는다.
//   이 서비스에 로그인한 적 있는 (PPID, pk_i) 의 거래는 가스 추정이 무슨 이름으로 되돌려지든(InvalidProof·BadSignature·NonceMismatch·WrongWallet·Expired·SessionBounded·이름 없는 되돌림 …)
//   실제 거래로 보내고 계정이 거절한다 — 응답 { ok: true, txHash, rejected: <이름> }. 그전에 하던 증명 검증(relay_bad_proof)·세션 키 서명 검증(relay_bad_sig)·pub[1]=arid 대조·
//   "(계정, 세션 키)마다 한 번만"(repeat) 은 없앴다 — 누를 때마다 새 거래가 나간다. 양의 상한은 계정별 분당 횟수(RELAY_RATE) 하나다(거절될 거래도 한 칸을 쓴다).
//   같은 본문의 요청이 보내는 중에 겹쳐 오면(연타·두 탭) 하나만 보내고 같은 답을 돌려준다(relayInflight — 보낸 뒤에는 자리를 비운다).
//   남는 거름(거래로 만들 수 없거나 이 서비스의 것이 아닌 것): 본문 형식·선택자(relay_bad_calldata), 이 서비스의 계정이 아닌 받는 주소(relay_bad_target — 2026-12-21 결정 ③ 부터 이 팩토리가 배포한
//   남의 계정은 거름이 아니다: 추정이 되돌려지면 보내 그 계정이 거절한다), 추적 기록 없음(trace_required),
//   이 서비스에 로그인한 적 없는 (PPID, pk_i) 의 거절될 거래(relay_unknown_session — 그 거래·한도 소모 없음, 증명이 맞는 미배포 계정이면 배포 하나는 나간다(아래). 성공할 거래는 지금처럼 묻지 않는다),
//   한도(relay_rate_limited·relay_gas cap — 거절될 거래의 한도 = max(실행 가스 RELAY_REJECT_GAS + 표준 기본 가스, EIP-7623 바닥값)이고, 그 한도가 상한을 넘어도 relay_gas(cap) 이다 — 판정 N1.
//   세션 끝내기의 거절 거래도 같은 식이다 — 2차 판정 Q1).
//   로그인한 적 없는 키가 아직 배포되지 않은 계정에 보내면 배포하기 전에는 성공할지 알 수 없다 — 그때만 증명을 오프체인으로 확인해, 틀리면(거절될 거래가 분명하다) 같은 relay_unknown_session 으로
//   배포 없이 끝낸다(2026-10-26 리뷰 E2 의 공격 — PPID 만 바꿔 가며 릴레이어 가스로 빈 계정을 배포시키기 — 를 그대로 막는다).
//   잃는 것: (PPID, pk_i) 는 체인에 공개돼 있다(execute 의 공개 입력) — 그것만 알면 서명·증명 없이 그 계정의 분당 한도만큼 거절 거래를 내게 할 수 있고(중계 계정의 가스, 그 계정 사용자의
//   중계·세션 끝내기 자리), 거래 하나의 비용은 본문 크기로 한도 가까이 올릴 수 있다. 2026-12-20 사용자가 이 상한(분당 10건·거절 거래의 한도 max(실행 가스 600000 + 표준 기본 가스, EIP-7623 바닥값), 그 한도는 중계 상한 1200000 이하)을 받아들였다.
// 2026-12-11(스펙 attr-save-retires-credential §6·D6): StaleRegistryRoot 는 요청 몸에 지갑의 표시 expectReject: 'StaleRegistryRoot' 가 있을 때만 보낸다. 중계는 "자격증명이 내려감" 과
//   "정직한 경합(prepare 와 send 사이 남의 변경으로 root 만 바뀜 — rootWindow 0 이면 매번)" 을 가를 수 없다 — 둘 다 같은 되돌림이다. 표시가 없으면 400 relay_gas 이고 자리를 돌려주며,
//   지갑이 새 root 로 한 번 자동으로 다시 증명해 보낸다(D10 — 성공으로 가는 길이라 9부에서도 그대로 둔다). 표시가 있어도 다른 이름으로 되돌려지면 그 이름으로 보낸다.
//   2026-12-22(사용자 결정 D3): 지갑은 그 다시 보내는 둘째 시도에 표시를 단다 — 둘째도 경합이면 여기서 거절 거래로 체인에 나가 계정이 거절한다(통과할 거래면 표시와 상관없이 보통 거래).
const RELAY_GAS_CAP = BigInt(process.env.MODE3_RELAY_GAS_CAP || 1_200_000);
const RELAY_RATE = Number(process.env.MODE3_RELAY_RATE || 10);     // 계정당 분당
// 거절될 거래의 가스 — 주면 정수이고 21000 ≤ 값 ≤ 중계 상한이어야 한다. 아니면 기동하지 않는다(조용히 자르거나 고치지 않는다). 2026-12-20(판정 N1) 부터 중계의 거절 거래에는
// 이 값이 실행에 넘기는 가스이고 한도는 rejectGasLimit(아래 — 표준 기본 가스를 더하고 EIP-7623 바닥값 이상)이다. 세션 끝내기의 거절 거래도 같은 한도다(2차 판정 Q1 — 그전에는 이 값을
// 한도로 그대로 써서 바닥값(본문 196바이트에 약 2.6만)보다 낮은 값이면 노드가 받지 않아 500 이었다). 끝내기 본문은 크기가 고정이라 상한 비교는 하지 않는다.
// 주지 않으면 600000 과 중계 상한 가운데 작은 값(상한을 낮춰 띄운 서비스가 이 값 때문에 기동을 거부하지 않게).
// 2026-12-20(9부 M5): 그전 기본 200000 은 증명 검증까지 가는 InvalidProof 에 모자랐다 — 잰 값: 곡선 위의 틀린 증명의 거절 421922, 성공한 execute 432555(증명 검증이 계정의 마지막 검사라
// 어떤 거절도 그 앞에서 멈춘다). 모자라면 검증기 안의 프리컴파일이 가스 부족으로 실패하고 검증기가 false 를 돌려 "가스 부족" 이 InvalidProof 로 보인다. 600000 은 그 값의 약 1.4 배다.
// 위로 두지 않는 까닭: 곡선 밖의 점을 넣은 증명은 프리컴파일이 입력 오류로 실패하며 EVM 규칙대로 넘긴 가스를 모두 쓴다(한도 1200000 에서 1167872) — 거절 거래 하나의 비용이 한도에 비례한다.
const RELAY_REJECT_GAS = (() => {
  const raw = process.env.MODE3_RELAY_REJECT_GAS || (RELAY_GAS_CAP < 600_000n ? RELAY_GAS_CAP : 600_000n).toString();
  const g = /^[0-9]{1,12}$/.test(raw) ? BigInt(raw) : null;
  if (g === null || g < 21_000n || g > RELAY_GAS_CAP) { console.error(`[rp] MODE3_RELAY_REJECT_GAS(${raw}) 는 21000 이상 중계 가스 상한(${RELAY_GAS_CAP}) 이하의 정수여야 한다`); process.exit(1); }
  return g;
})();
// 작은 execute 본문(payload.data 없음)의 표준 기본 가스(2차 판정 Q2) — 잰 값: 그 거절 거래의 한도 634,236 = 600,000 + 34,236(9부 검토 고치기 보고, hardhat osaka). 증명 값에 따라 수십 가스 다를 수 있다.
// RELAY_REJECT_GAS 에 이것을 더한 값이 중계 상한을 넘으면 거절될 중계 거래는 어느 것도 체인에 가지 못하고 relay_gas(cap) 로 끝난다 — 기동은 막지 않고(사용자 결정 몫) 한 줄 알린다.
const SMALL_EXECUTE_BASE_GAS = 34_236n;
if (RELAY_REJECT_GAS + SMALL_EXECUTE_BASE_GAS > RELAY_GAS_CAP) {
  console.warn(`[rp] 경고: MODE3_RELAY_REJECT_GAS(${RELAY_REJECT_GAS}) + 작은 execute 본문의 기본 가스(약 ${SMALL_EXECUTE_BASE_GAS})가 중계 가스 상한(${RELAY_GAS_CAP})을 넘는다 — 이 구성에서는 거절될 중계 거래가 모두 relay_gas(cap) 로 끝난다(체인에 보내지 않는다)`);
}
const MARKED_REJECT = 'StaleRegistryRoot';   // 지갑의 표시(expectReject)가 있을 때만 보내는 되돌림
/** 거절될 중계·세션 끝내기 거래의 가스 한도(2026-12-20 9부 검토 판정 N1, 끝내기는 2차 Q1) — 실행에 넘길 RELAY_REJECT_GAS + 거래의 기본 가스(노드가 실행 전에 떼는 값: 21000 + 호출 데이터 0 바이트 4·그 밖 16).
 *  다만 EIP-7623 바닥값 21000 + 10 × (0 바이트 + 4 × 그 밖) 보다 작으면 노드가 거래를 받지 않는다(hardhat 기본 hardfork osaka 에서 재어 확인함 — 한도가 1 모자라면 받지 않는다).
 *  그전에는 RELAY_REJECT_GAS 하나였다 — 서명 검사가 없어진 뒤(9부) 본문을 키운 요청이 노드에서 거절돼 500 이 되거나, 실행 가스가 모자라 가스 부족으로 되돌려졌다. */
function rejectGasLimit(data) {
  let zero = 0n, other = 0n;
  for (let i = 2; i < data.length; i += 2) { if (data[i] === '0' && data[i + 1] === '0') zero++; else other++; }
  const withExec = 21_000n + 4n * zero + 16n * other + RELAY_REJECT_GAS, floor = 21_000n + 10n * (zero + 4n * other);
  return withExec > floor ? withExec : floor;
}
/** 블록에서 되돌려진 거래의 되돌림 이름 — 그 블록 상태에 같은 호출을 보낸 거래의 가스 한도로 다시 걸어 읽는다(되돌려지지 않거나 이름이 없으면 'unknown'). 세션 끝내기와 중계의 관리자 목록이 같이 쓴다.
 *  한도를 넘기는 까닭(2차 판정 Q4): 노드 기본 가스로 다시 걸면 블록 안에서 가스 때문에 되돌려진 거래가 통과해 'unknown' 이 된다 — 지갑 chain.revertNameAt·시험의 revertOf 와 같은 조건. 던지지 않는다. */
async function revertNameAtBlock(from, to, data, blockTag, gasLimit) {
  try { await provider.call({ from, to, data, blockTag, gasLimit }); return 'unknown'; } catch (e) { return rejectNameOf(e) ?? 'unknown'; }
}
// 보내는 중인 요청(2026-12-20 9부 M3): 같은 본문(to·data·표시) → 그 처리의 답 Promise<{ status, body }>. 처리가 끝나면 지운다 — 보낸 뒤 다시 오면 새 거래다.
const relayInflight = new Map();
// 세션 끝내기도 같다: `${PPID}|${pk_i}|${sig}` → Promise<{ status, body }>
const sessionEndInflight = new Map();
/** 같은 열쇠의 처리가 돌고 있으면 그 답을 같이 받고, 아니면 run() 을 돌려 자리를 잡는다(끝나면 자리를 비운다). */
function joinInflight(map, key, run) {
  let job = map.get(key);
  if (!job) { job = run().finally(() => map.delete(key)); map.set(key, job); }
  return job;
}
/** 가스 추정·호출의 되돌림 이름(계정 ABI 의 오류) — 이름을 모르는 되돌림(빈 0x·모르는 선택자)은 'unknown'. 되돌림이 아닌 실패는 null:
 *  ethers 는 eth_estimateGas·eth_call 의 어떤 RPC 오류든 CALL_EXCEPTION 으로 싸므로(되돌림 데이터 없음 — data null) 데이터가 있는 것만 되돌림으로 본다(지갑 chain.revertNameAt 과 같은 판단). */
const rejectNameOf = (e) => {
  if (e?.code !== 'CALL_EXCEPTION') return null;
  // geth(응용 체인 노드 셋, 2026-12-23)는 데이터 없는 되돌림을 data 없는 RPC 오류 "execution reverted" 로 낸다(hardhat 은 data '0x') — ethers 가 그것을 data null 로 싼다. 이름 없는 되돌림이다
  if (e.data == null && /^execution reverted$/i.test(String(e.info?.error?.message ?? ''))) return 'unknown';
  if (typeof e.data !== 'string' || !/^0x([0-9a-fA-F]{2})*$/.test(e.data)) return null;
  if (e.data.length < 10) return 'unknown';
  try { return walletInterface.parseError(e.data)?.name ?? 'unknown'; } catch { return 'unknown'; }
};
/** 되돌림이 아닌 체인 실패인가(RPC 불통·답 없음·상한 초과 — 2026-12-20 판정 S9): 세션 끝내기의 rejected === null 갈래와 같은 기준(rejectNameOf 가 null)에서, ethers 오류(code 가 있다)와
 *  상한 초과(bounded 의 'timeout')만 넣는다 — 코드의 버그(TypeError 등)는 그대로 500 internal. */
const chainFailed = (e) => rejectNameOf(e) === null && (typeof e?.code === 'string' || e?.message === 'timeout');
/** 체인 실패의 답 — 503 chain_unavailable, 이미 낸 거래가 있으면 그 해시. 거래를 보내는 중에 실패해 해시가 없으면 maybeSent: true(나갔는지 모른다 — 2026-12-24 셀프 피드백 고치기 G2:
 *  지갑의 결과 칸이 "보내지 않았습니다" 라고 하지 않게). */
const chainDown = (e, sent) => ({ status: 503, body: { ok: false, reason: 'chain_unavailable', detail: e?.shortMessage ?? e?.message ?? null, ...(sent.deployTxHash ? { deployTxHash: sent.deployTxHash } : {}), ...(sent.txHash ? { txHash: sent.txHash } : sent.sending ? { maybeSent: true } : {}), ...metFields(sent) } });
/** 경합 길의 노드에 닿지 못한 답(G3) — 거래를 내지 않았다. lane = 'n2' | 'n3'. */
/** 경합 응답의 만남 칸 — met(짝과 같은 순간에 냈는가)과, 만났으면 meetFirst(동전이 고른 먼저 건넨 쪽 'tx' | 'end' — 2026-12-25). 만나는 자리에 닿기 전에 끝났으면 칸이 없다. */
const metFields = (sent) => (typeof sent.met === 'boolean' ? { met: sent.met, ...(sent.met ? { meetFirst: sent.meetFirst } : {}) } : {});
const laneDownBody = (e) => ({ ok: false, reason: 'race_lane_unavailable', lane: e.laneDown, detail: e?.shortMessage ?? e?.message ?? null });
/** to 가 이 서비스 팩토리가 배포한 계정인가(2026-12-21 결정 ③) — 코드가 있고, 그 계정의 ppid() 로 팩토리가 계산한 주소가 to 다. ppid() 를 읽지 못하는 컨트랙트(되돌림·모르는 답)는
 *  아니다. 되돌림이 아닌 체인 실패는 던진다(relayOnce 가 503 chain_unavailable). */
async function isOurAccount(factory, to) {
  if ((await provider.getCode(to)) === '0x') return false;
  let p;
  try { p = await walletAt(to, provider).ppid(); } catch (e) { if (rejectNameOf(e) !== null || e?.code === 'BAD_DATA') return false; throw e; }
  return (await factory.computeAddress(p)).toLowerCase() === to.toLowerCase();
}
/** 이 서비스에 로그인한 적 있는 (PPID, pk_i) 인가 — 메모리의 세션 또는 로그인 로그의 색인(loggedInKeys). 중계·세션 끝내기의 같은 문턱. */
const knownSessionKey = (PPID, pk_i) => loggedInKeys.has(loginKey(PPID, pk_i)) || [...sessions.values()].some((x) => x.PPID === PPID && x.pk_i === pk_i);
const relayCors = cors({ origin: (origin, cb) => cb(null, origin === WALLET_ORIGIN), methods: ['POST', 'GET'], allowedHeaders: ['Content-Type'] });
app.options('/api/mode3/relay', relayCors);
const relayHits = new Map();   // 계정 주소(소문자 — 중계는 보낸 쪽 계정, 2026-12-21 결정 ③) → [ms, …] 지난 60초
/** 계정별 분당 횟수 창 — 중계와 세션 끝내기(/api/mode3/session/end)가 같은 창을 쓴다. 자리가 있으면 하나 쓰고 true. */
function takeRelaySlot(account) {
  const key = account.toLowerCase(), now = Date.now();
  const hits = (relayHits.get(key) ?? []).filter((t) => now - t < 60_000);
  if (hits.length >= RELAY_RATE) { relayHits.set(key, hits); return false; }
  hits.push(now); relayHits.set(key, hits);
  return true;
}
/** takeRelaySlot 이 쓴 자리 하나를 돌려준다 — 거래를 보내지 않고 끝낸 요청(모르는 키·표시 없는 경합 StaleRegistryRoot·거절될 거래의 한도가 상한 초과)일 때(2차 판정 Q7). */
function giveBackRelaySlot(account) {
  const hits = relayHits.get(account.toLowerCase());
  if (hits?.length) hits.pop();
}
/** 보낸 거래의 해시 — hardhat 노드는 되돌려진 거래를 채굴하고도 eth_sendTransaction 에 오류로 답한다(그 오류의 data.txHash). 해시가 없으면 null. */
const sentTxHashOf = (e) => { const h = e?.error?.data?.txHash ?? e?.info?.error?.data?.txHash ?? null; return typeof h === 'string' && /^0x[0-9a-fA-F]{64}$/.test(h) ? h : null; };
const isAddr = (v) => typeof v === 'string' && /^0x[0-9a-fA-F]{40}$/.test(v);
const revertName = (e) => { try { const n = e?.data ? walletInterface.parseError(e.data)?.name : null; if (n) return n; } catch { /* 모르는 에러 */ } return e?.revert?.name ?? e?.shortMessage ?? e?.message ?? 'revert'; };
app.post('/api/mode3/relay', relayCors, async (req, res) => {
  try {
    if (!verifier || !reg.factoryAddress) return res.status(503).json({ ok: false, reason: 'relay_inactive', detail: verifier ? 'no_factory' : inactiveReason() });
    // 2026-11-26: 옛 증명 시연(demo: 'replay_old_proof')은 없앴다 — 같은 장면은 체인 콘솔(scripts/mode3_console.mjs)로 보인다. demo 칸이 있으면 거절한다.
    const { to, data, value, demo, expectReject, race } = req.body ?? {};
    if (demo !== undefined) return res.status(400).json({ ok: false, reason: 'relay_bad_calldata', detail: 'demo' });
    if (expectReject !== undefined && expectReject !== null && expectReject !== MARKED_REJECT) return res.status(400).json({ ok: false, reason: 'relay_bad_calldata', detail: 'expectReject' });
    // 경합 시연(2026-12-23 스펙 attacks-counter-multinode §3.3): race 는 불리언만 — 참이면 채굴을 기다려 블록·블록 안 순번·길을 싣는다(laneFor)
    if (race !== undefined && typeof race !== 'boolean') return res.status(400).json({ ok: false, reason: 'relay_bad_calldata', detail: 'race' });
    if (value !== undefined && String(value) !== '0') return res.status(400).json({ ok: false, reason: 'relay_bad_calldata', detail: 'value' });
    if (!isAddr(to) || typeof data !== 'string' || !/^0x([0-9a-fA-F]{2})*$/.test(data)) return res.status(400).json({ ok: false, reason: 'relay_bad_calldata', detail: 'format' });
    const dec = decodeExecuteCalldata(data);
    if (!dec || dec.pub.length !== PUB_INDEX.COUNT) return res.status(400).json({ ok: false, reason: 'relay_bad_calldata', detail: 'selector' });
    // to 는 소문자로 받아 체크섬 표기로 다룬다(판정 N5 (나)·2차 Q6): isAddr 는 대소문자를 가리지 않는 40자리 hex 다 — 체크섬이 틀린 대소문자 섞인 주소를 ethers 가 받지 않아 500 이 되던 것을
    // 같은 주소로 받고, 관리자 목록의 계정은 다른 줄(끝내기·구매)처럼 체크섬으로 남긴다. 겹친 요청의 열쇠는 소문자다
    const account = ethers.getAddress(to.toLowerCase());
    const { status, body, sender } = await joinInflight(relayInflight, `${account.toLowerCase()}|${data.toLowerCase()}|${expectReject ?? ''}|${race === true ? 'race' : ''}`, () => relayOnce({ to: account, data, expectReject, dec, race: race === true }));
    if (sender) res.locals.refusalAccount = sender;
    res.status(status).json(body);
  } catch (e) { res.status(500).json({ ok: false, reason: 'internal', detail: e.message }); }
});
/** 중계 한 번(본문 형식은 부른 쪽이 봤다) — { status, body }. 되돌림이 아닌 체인 실패(RPC 불통·배포 대기 상한)는 503 chain_unavailable(낸 배포 거래가 있으면 그 해시 — 2026-12-20 판정 S9·S11),
 *  그 밖의 예외는 던진다(부른 쪽의 500 internal). */
async function relayOnce(args) {
  const sent = { deployTxHash: null, txHash: null };
  // 경합 시연(D2): (PPID, pk_i) 의 만나는 자리 — 거래를 내기 전에 끝나면(어느 갈래든) 기다리는 짝을 곧바로 풀어 준다
  const meetKey = args.race ? raceKey(args.dec.pub[PUB_INDEX.PPID], args.dec.pub[PUB_INDEX.PK_I]) : null;
  try { return await relayOnceRun({ ...args, meetKey }, sent); } catch (e) { if (chainFailed(e)) return chainDown(e, sent); throw e; }
  finally { if (meetKey && typeof sent.met !== 'boolean') raceLeave(meetKey, 'tx'); sent.issued?.(); }   // 만난 뒤 거래를 내기 전에 던졌어도 짝을 붙잡아 두지 않는다
}
async function relayOnceRun({ to, data, expectReject, dec, race = false, meetKey = null }, sent) {
  const factory = new ethers.Contract(reg.factoryAddress, FACTORY_ABI, provider);
  const ppid = BigInt(dec.pub[PUB_INDEX.PPID]);
  const expected = await factory.computeAddress(ppid);   // 보낸 쪽 계정 — 증명의 PPID 로 정해진다
  const out = (status, body) => ({ status, body, sender: expected });   // sender: 거절한 요청 목록(O10)의 계정 — 답에는 싣지 않는다
  // 남의 계정(2026-12-21 사용자 결정 ③ — "남의 계정 주소로 보낸 거래만 체인에 내서 거절당하게"): to 가 이 팩토리가 배포한 다른 계정이면(코드가 있고, 그 계정의 ppid() 로 계산한
  // 주소가 to) 미리 자르지 않는다 — 가스 추정이 되돌려질 때만 실제로 보내 그 계정이 거절한다(아래). 그 밖(미배포·일반 주소·다른 컨트랙트)은 지금처럼 거래 없이 relay_bad_target.
  // 받는 계정도 보낸 쪽 계정도 이 갈래에서 배포하지 않는다. 분당 자리·추적 기록 검사·기록의 PPID 는 보낸 쪽 계정의 것이다
  const foreign = expected.toLowerCase() !== to.toLowerCase();
  if (foreign && !(await isOurAccount(factory, to))) return out(400, { ok: false, reason: 'relay_bad_target' });
  // 추적 기록(2026-11-26 검토 M-1): 로그인을 건너뛰고 릴레이만 불러 기록 없는 계정으로 거래하지 못하게 — 로그인과 같은 검사
  if (TRACE_REGISTRY && !(await traceRegistryAt(TRACE_REGISTRY, provider).has(expected))) return out(409, { ok: false, reason: 'trace_required' });   // 2026-12-04: 키는 계정 주소
  if (!takeRelaySlot(expected)) return out(429, { ok: false, reason: 'relay_rate_limited' });
  const known = knownSessionKey(ppid.toString(), dec.pub[PUB_INDEX.PK_I]);
  // 길의 노드에 닿지 못하면 거래를 내지 않았다 — 잡은 자리를 돌려준다(2026-12-24 고치기 F4). 답은 503 race_lane_unavailable + 그 길 이름(셀프 피드백 고치기 G3 — 그전에는
  // chain_unavailable 이라 화면이 "체인에 연결할 수 없습니다" 라고 했다. 다른 길·평소 길은 닿는다)
  let lane;
  try { lane = await laneFor(race, 'tx'); } catch (e) { giveBackRelaySlot(expected); if (e?.laneDown) return out(503, laneDownBody(e)); throw e; }
  const relayer = lane.signer;
  let deployTxHash = null;
  if (!foreign && (await provider.getCode(to)) === '0x') {
    // 로그인한 적 없는 키가 미배포 계정에(위 머리말): 증명이 틀리면 거절될 거래가 분명하다 — 배포하지 않고 끝낸다(남의 한도를 깎지 않게 자리를 돌려준다)
    if (!known && !(await verifyCalldataProof({ vkey, a: dec.a, b: dec.b, c: dec.c, pub: dec.pub }))) { giveBackRelaySlot(expected); return out(400, { ok: false, reason: 'relay_unknown_session', detail: 'InvalidProof' }); }
    // 배포 대기에 상한(판정 S11): 블록이 실리지 않으면 TX_WAIT_MS 뒤 ethers 의 TIMEOUT — relayOnce 가 그 해시를 실은 503 으로 끝내고, 겹친 요청의 자리(relayInflight)가 풀린다
    const dtx = await factory.connect(relayer).deploy(ppid); sent.deployTxHash = dtx.hash; await waitMined(provider, dtx.hash, { timeoutMs: TX_WAIT_MS }); deployTxHash = dtx.hash;
  }
  let gas, rejected = null;
  try { gas = await estimateGasPinned(provider, { from: await relayer.getAddress(), to, data }); }
  catch (e) {
    const name = rejectNameOf(e);
    // 되돌림이 아닌 실패(RPC 오류 등)는 바꾸기 전처럼 relay_gas(그 글자) — 거래로 만들 수 있는지 모른다
    if (name === null) return out(400, { ok: false, reason: 'relay_gas', detail: revertName(e) });
    // 표시 없는 StaleRegistryRoot(정직한 경합 — M4)는 자리를 돌려준다(2026-12-12 최종 검토 M-5) — 지갑이 한 번 자동으로 다시 보내므로(D10) 한 번의 출금이 두 칸을 쓰지 않게
    if (name === MARKED_REJECT && expectReject !== MARKED_REJECT) { giveBackRelaySlot(expected); return out(400, { ok: false, reason: 'relay_gas', detail: name }); }
    // 이 서비스에 로그인한 적 없는 (PPID, pk_i) 의 거절될 거래 — 거래도 한도 소모도 없다(M2)
    if (!known) { giveBackRelaySlot(expected); return out(400, { ok: false, reason: 'relay_unknown_session', detail: name }); }
    rejected = name;
  }
  // 안전 조건(결정 ③): 남의 계정에서 실행될 거래는 중계가 내지 않는다 — 가스 추정이 되돌려지지 않았으면 보내지 않고 relay_bad_target(자리를 돌려준다)
  if (foreign && !rejected) { giveBackRelaySlot(expected); return out(400, { ok: false, reason: 'relay_bad_target' }); }
  if (!rejected && gas > RELAY_GAS_CAP) return out(400, { ok: false, reason: 'relay_gas', detail: `gas ${gas} > cap ${RELAY_GAS_CAP}` });
  const gasLimit = rejected ? rejectGasLimit(data) : (gas * 12n) / 10n > RELAY_GAS_CAP ? RELAY_GAS_CAP : (gas * 12n) / 10n;
  // 거절될 거래의 한도가 상한을 넘으면(본문이 크다 — 판정 N1) 거래 없이 같은 relay_gas(cap) 이고, 보내지 않았으므로 자리를 돌려준다
  if (rejected && gasLimit > RELAY_GAS_CAP) { giveBackRelaySlot(expected); return out(400, { ok: false, reason: 'relay_gas', detail: `gas ${gasLimit} > cap ${RELAY_GAS_CAP}` }); }
  // 경합 시연(2026-12-24 사용자 결정 D2 — "같은 순간에 내기"): 준비(검사·배포·고정된 가스 추정·한도)를 다 마친 뒤 끝내기와 만나는 자리에서 기다렸다가 같은 틱에 낸다(짝이 RACE_MEET_MS 안에 오지 않으면 혼자)
  if (meetKey) await raceMeetInto(sent, meetKey, 'tx');
  let txHash;
  sent.sending = true;   // 보내는 중의 체인 실패는 거래가 나갔는지 모른다 — chainDown 이 maybeSent 를 싣는다(G2)
  // 만났으면 동전이 고른 쪽이 먼저 건네고, 그 전송을 부른 바로 그 틱에 짝을 푼다(sent.issued — 2026-12-25. 그전 12-24 지시문 3 H1 은 늘 거래를 먼저 건넸다)
  // race 는 sendUncheckedTransaction — sendTransaction 은 eth_sendTransaction 앞에 블록 번호를 한 번 더 물어(그 왕복이 길마다 달라) 건넨 순서가 뒤바뀔 수 있다. 해시만 받는다(영수증은 아래에서 따로 묻는다)
  try { const p = meetKey ? relayer.sendUncheckedTransaction({ to, data, gasLimit }) : relayer.sendTransaction({ to, data, gasLimit }).then((x) => x.hash); sent.issued?.(); txHash = await p; }
  catch (e) { txHash = sentTxHashOf(e); if (!txHash) throw e; }
  sent.txHash = txHash;   // 이 뒤에 체인 실패로 끝나도 응답(chainDown)에 낸 해시가 간다(2026-12-24 고치기 F3)
  const gate = reg.attrGateAddress ? String(reg.attrGateAddress).toLowerCase() : null;
  // 남의 계정으로 보낸 거래(결정 ③): 기록의 계정·PPID 는 보낸 쪽이고, 실제로 거래를 보낸 계정은 sentTo 에 둔다
  const rec = { at: new Date().toISOString(), txHash, account: expected, PPID: ppid.toString(), kind: gate && String(dec.payload.to).toLowerCase() === gate ? 'claim' : 'transfer',
    target: dec.payload.to, value: dec.payload.value.toString(), deployTxHash, status: 'pending', blockNumber: null, rejected, ...(foreign ? { sentTo: to } : {}) };
  recordRelayedTx(rec);
  // 영수증이 오면 상태를 채운다. 계정 안 호출이 실패했으면(Executed.success=false) 트랜잭션이 들어갔어도 실패로 본다. 거절된 거래(rejected)는 되돌려져 status 0 이다.
  // 이름은 영수증을 따른다(2026-12-20 9부 검토 판정 N3): 추정 때 되돌려졌는데 블록에서는 실행됐으면(그 사이 상태가 바뀜) rejected 를 지우고, 추정은 통과했는데 블록에서 되돌려졌으면
  // 세션 끝내기처럼 그 블록 상태에 다시 걸어 이름을 채운다(못 읽으면 'unknown'). 상태(status)는 이름을 정한 뒤에 바꾼다 — 목록을 읽는 쪽이 pending 이 아닌 기록을 보면 이름도 정해져 있다
  const relayerAddr = await relayer.getAddress();
  const settle = async (rc) => {
    let executed = null;
    try { executed = rc?.status === 1 ? parseExecuteReceipt(rc, to).executed?.success ?? null : null; } catch { executed = null; }
    if (rc?.status === 1) rec.rejected = null;
    else if (rc && !rec.rejected) rec.rejected = await bounded(revertNameAtBlock(relayerAddr, to, data, rc.blockNumber, gasLimit), 3000).catch(() => 'unknown');   // 끝내기와 같은 3초 상한(고치기 F3)
    // 블록에 실렸지만 계정 안 호출만 실패(셀프 피드백 4차 O2): 계정이 낸 까닭 이벤트를 읽는다(2026-12-23 스펙 §5 — 익스플로러의 Logs 와 같은 사실, 못 읽으면 inner_unread)
    if (rc?.status === 1 && executed === false) { const inner = await readInnerFailure(provider, { account: to, receipt: rc }); rec.inner = inner.reason; rec.innerText = inner.text; }
    rec.blockNumber = rc?.blockNumber ?? null;
    rec.status = rc?.status === 1 && executed !== false ? 'success' : 'failed';
  };
  // 경합 시연(race): 채굴을 기다려 블록·블록 안 순번·길을 싣는다 — 이름도 영수증을 따른 뒤의 것(settle). 상한 안에 채굴되지 않으면 그 칸은 null 이고 기록은 영수증이 오는 대로 채운다
  if (race) {
    // 영수증을 못 읽으면(RPC 불통) 거래가 들어갔는지 모른다 — 끝내기 길처럼 503 chain_unavailable 에 낸 해시·길을 싣고, 기록은 영수증이 오는 대로 채운다(2026-12-24 고치기 F3)
    let rc;
    try { rc = await receiptWithin(txHash, RACE_WAIT_MS); }
    catch { settleWhenMined(txHash, settle, rec); return out(503, { ok: false, reason: 'chain_unavailable', txHash, lane: lane.name, ...metFields(sent) }); }
    if (rc) await settle(rc); else settleWhenMined(txHash, settle, rec);
    const named = rc ? rec.rejected : rejected;
    return out(200, { ok: true, txHash, ...(named ? { rejected: named } : {}), deployed: Boolean(deployTxHash), deployTxHash, blockNumber: rc?.blockNumber ?? null, txIndex: rc?.index ?? null, lane: lane.name, ...metFields(sent) });
  }
  settleWhenMined(txHash, settle, rec);
  return out(200, { ok: true, txHash, ...(rejected ? { rejected } : {}), deployed: Boolean(deployTxHash), deployTxHash });
}
/** 경합 시연의 두 길(2026-12-23 스펙 attacks-counter-multinode §4.4): MODE3_RACE_RPC_A·MODE3_RACE_RPC_B — 응용 체인 노드 셋의 일반 노드 n2·n3 주소(시작 스크립트가 노드 셋일 때 넣는다).
 *  둘 다 http(s) 주소면 race: true 의 거래는 A(이름 'n2'), 끝내기는 B('n3')로 그 노드의 풀린 계정(번호 0)이 낸다. 하나라도 없거나 형식이 틀리면 한 줄 경고하고 평소 길만 쓴다.
 *  가스 추정·nonce 확인·영수증·이름 다시 읽기는 모두 평소 provider(n1)다 — 일반 노드는 늦다(실험 기록 함정 3). */
const RACE_LANES = (() => {
  const a = String(process.env.MODE3_RACE_RPC_A ?? '').trim(), b = String(process.env.MODE3_RACE_RPC_B ?? '').trim();
  if (!a && !b) return null;
  const isUrl = (u) => { try { const x = new URL(u); return (x.protocol === 'http:' || x.protocol === 'https:') && !x.username && !x.password; } catch { return false; } };
  const why = !a || !b ? `${a ? 'MODE3_RACE_RPC_B' : 'MODE3_RACE_RPC_A'} 가 없다(둘 다 있어야 한다)` : !isUrl(a) || !isUrl(b) ? `${!isUrl(a) ? 'MODE3_RACE_RPC_A' : 'MODE3_RACE_RPC_B'} 가 http(s) 주소가 아니다` : null;
  if (why) { console.warn(`[rp] 경고: 경합 시연의 두 길을 쓰지 않는다 — ${why}. race: true 도 평소 길로 보낸다`); return null; }
  // staticNetwork: 그 노드가 꺼져 있어도 네트워크 감지를 되풀이하며 요청을 붙잡지 않는다 — 닿지 못하면 곧바로 던진다(아래 laneFor)
  const mk = (u) => new ethers.JsonRpcProvider(u, chainId, { staticNetwork: true, cacheTimeout: -1 });
  console.log(`[rp] 경합 시연의 두 길: 거래 → ${a}(n2) · 끝내기 → ${b}(n3) — 읽기·영수증은 ${RPC_URL}`);
  return { tx: { name: 'n2', provider: mk(a) }, end: { name: 'n3', provider: mk(b) } };
})();
/** 경합 시연(race: true)의 길(2026-12-23 스펙 attacks-counter-multinode §3.3·§4.4) — 길을 고르는 곳은 여기 한 곳이다. kind 'tx'(중계) | 'end'(세션 끝내기).
 *  두 길이 설정돼 있고 race 면 그 노드의 계정 0(이름 'n2'·'n3'), 아니면 평소 길(이름 'main', 서비스의 중계 계정 RELAYER_INDEX — race 없는 요청은 늘 이것).
 *  그 길의 노드가 답하지 않으면 평소 길로 돌리지 않고 던진다(laneDown = 그 길 이름) — 부른 쪽이 503 race_lane_unavailable + lane(2026-12-24 셀프 피드백 고치기 G3 — 그전에는 chain_unavailable·길 없음). */
async function laneFor(race, kind) {
  const l = race && RACE_LANES ? RACE_LANES[kind] : null;
  if (!l) return { name: 'main', signer: await provider.getSigner(RELAYER_INDEX) };
  try { return { name: l.name, signer: await l.provider.getSigner(0) }; }
  catch (e) { const m = `경합 길 ${l.name} 의 노드에 닿지 못했다: ${e?.shortMessage ?? e?.message ?? e}`; throw Object.assign(new Error(m), { code: typeof e?.code === 'string' ? e.code : 'LANE_UNAVAILABLE', shortMessage: m, laneDown: l.name }); }
}
const RACE_WAIT_MS = 30_000;
// ---- 경합 시연의 만나는 자리(2026-12-24 사용자 결정 D2 — "같은 순간에 내기") ----
// 그전에는 두 요청이 각자 준비를 마치는 대로 냈다 — 중계 쪽은 추적 기록 확인·가스 추정이 더 길어 서비스를 거치면 끝내기가 거의 늘 먼저였다(노드 셋에서 12번 중 11번).
// race: true 인 중계와 끝내기는 (PPID, pk_i) 를 열쇠로 이 자리에서 기다리고, 짝이 오면 동전으로 고른 쪽을 먼저 건네고 같은 틱에 다른 쪽을 건넨다(각자의 길로). 짝이 RACE_MEET_MS 안에 오지 않으면 혼자 낸다(막지 않는다).
// 한쪽이 거래를 내기 전에 끝나면(raceLeave — 한도·relay_gas·모르는 키 등) 기다리는 짝을 곧바로 풀고, 아직 오지 않은 짝을 위해 "떠났다" 표시를 상한 동안 남긴다. 답의 met 은 짝과 같은 순간에 냈는가
const RACE_MEET_MS = (() => {
  const raw = process.env.MODE3_RACE_MEET_MS || '3000';
  const v = /^[0-9]{1,6}$/.test(raw) ? Number(raw) : NaN;
  if (!(v <= 60_000)) { console.error(`[rp] MODE3_RACE_MEET_MS(${raw}) 는 0 이상 60000 이하의 정수(ms)여야 한다`); process.exit(1); }
  return v;
})();
const raceRooms = new Map();   // 열쇠 → { side, resolve, timer }(기다리는 쪽) | { gone: side, until }(거래 없이 떠난 쪽)
const raceKey = (PPID, pk_i) => `${BigInt(PPID)}|${BigInt(pk_i)}`;
/** 만나는 자리 → { met } — 짝을 만나면 met true, 상한을 넘기거나 짝이 이미 떠났으면 false(그때 혼자 낸다).
 *  만났으면 먼저 건넬 쪽을 판마다 동전으로 고른다(2026-12-25 사용자 지시 "순서는 랜덤이어야" — 서비스가 순서를 정해 두지 않는다. 그전: 12-24 지시문 3 H1 은 누가 기다렸든 늘 거래를 먼저,
 *  그 전에는 기다리던 쪽을 먼저 풀어 늘 먼저 와 기다리는 끝내기를 먼저 건넸다). 조정자가 시험 노드 셋에서 잰 값: 채굴 순서는 먼저 건넨 쪽과 본문 크기가 정한다 —
 *  끝내기를 먼저 건네면 큰 거래 쪽 먼저 채굴 5 · 끝내기 25, 거래를 먼저 건네면 13 · 17.
 *  두 쪽 모두 { met: true, first }(first = 'tx' | 'end' — 답의 meetFirst)를 받고, 먼저 건넬 쪽은 issued(전송을 부른 뒤 부른다)를, 다른 쪽은 after(그것이 풀린 뒤 건넨다 — 같은 틱)를 더 받는다. */
function raceMeet(key, side) {
  const r = raceRooms.get(key);
  if (r && 'gone' in r) { raceRooms.delete(key); if (r.gone !== side && Date.now() < r.until) return Promise.resolve({ met: false }); }
  else if (r && r.side !== side) {
    raceRooms.delete(key); clearTimeout(r.timer);
    const first = randomInt(2) === 0 ? 'tx' : 'end';
    let issued; const after = new Promise((ok) => { issued = ok; });
    const forFirst = { met: true, first, issued }, forSecond = { met: true, first, after };
    r.resolve(r.side === first ? forFirst : forSecond);
    return Promise.resolve(side === first ? forFirst : forSecond);
  }
  else if (r) { raceRooms.delete(key); clearTimeout(r.timer); r.resolve({ met: false }); }   // 같은 쪽이 다시 왔다(겹친 본문이 아닌 두 번째 요청) — 앞의 것을 혼자 보낸다
  return new Promise((resolve) => {
    const timer = setTimeout(() => { if (raceRooms.get(key)?.resolve === resolve) raceRooms.delete(key); resolve({ met: false }); }, RACE_MEET_MS);
    raceRooms.set(key, { side, resolve, timer });
  });
}
/** 만나는 자리에서 기다린 뒤 sent 에 만남을 적는다(met · meetFirst · issued) — 나중에 건넬 쪽이면 먼저 건넬 쪽이 전송을 부를 때까지(상한 RACE_MEET_MS) 더 기다린다. */
async function raceMeetInto(sent, key, side) {
  const m = await raceMeet(key, side);
  sent.met = m.met; sent.meetFirst = m.first ?? null; sent.issued = m.issued ?? null;
  if (m.after) await Promise.race([m.after, new Promise((ok) => setTimeout(ok, RACE_MEET_MS))]);
}
/** 거래를 내지 않고 끝난 쪽 — 기다리는 짝을 곧바로 풀고(혼자 낸다), 아직 오지 않은 짝을 위해 상한 동안 떠났다고 남긴다. */
function raceLeave(key, side) {
  const r = raceRooms.get(key);
  if (r && !('gone' in r) && r.side !== side) { raceRooms.delete(key); clearTimeout(r.timer); r.resolve({ met: false }); return; }
  if (!r) { raceRooms.set(key, { gone: side, until: Date.now() + RACE_MEET_MS }); setTimeout(() => { const x = raceRooms.get(key); if (x && 'gone' in x && Date.now() >= x.until) raceRooms.delete(key); }, RACE_MEET_MS + 50).unref?.(); }
}
/** 영수증을 ms 안에서 직접 묻는다(300ms 간격, lib/mode3_receipt.js) — 상한 안에 없으면 null. 읽기가 던지면 그대로 던진다(부른 쪽의 chain_unavailable). */
const receiptWithin = (txHash, ms) => waitReceipt(provider, txHash, { timeoutMs: ms, pollMs: 300 });
/** 응답 뒤에 영수증이 오는 대로 관리자 목록의 기록을 채운다(그전의 provider.waitForTransaction 자리 — 2026-12-23 스펙 §4.3: 블록 이벤트를 기다리지 않고 직접 묻는다).
 *  읽기 실패는 다시 묻고, 10분 안에 오지 않으면 "대기" 그대로다(recordSentTx 와 같은 상한). settle 이 던지면 그 기록은 failed. */
function settleWhenMined(txHash, settle, rec) {
  waitReceipt(provider, txHash, { timeoutMs: 600_000, pollMs: 1000, retryErrors: true }).then((rc) => (rc ? settle(rc) : undefined)).catch(() => { rec.status = 'failed'; });
}
app.get('/api/mode3/relay/:txHash', relayCors, async (req, res) => {
  try {
    const { txHash } = req.params;
    if (!/^0x[0-9a-fA-F]{64}$/.test(txHash)) return res.status(400).json({ ok: false, reason: 'malformed' });
    const rc = await provider.getTransactionReceipt(txHash);
    if (!rc) return res.json({ ok: true, pending: true });
    // executed(2026-11-15): 계정 안 호출의 성패(Executed.success) — 거래가 실려도(status 1) 잔액 부족 등으로 안쪽 송금이 실패할 수 있다. 이벤트가 없으면 null.
    let executed = null;
    try { executed = parseExecuteReceipt(rc, rc.to).executed?.success ?? null; } catch { executed = null; }
    res.json({ ok: true, pending: false, status: rc.status, executed, blockNumber: rc.blockNumber, gasUsed: rc.gasUsed.toString(), to: rc.to });
  } catch (e) { res.status(500).json({ ok: false, reason: 'internal', detail: e.message }); }
});

// ---- 세션 끝내기 중계(2026-12-07 스펙 no-rcl §3.1·§7) ----
// 지갑(사용자 페이지)이 그 세션 키로 서명한 끝내기를 이 서비스의 중계 계정이 계정 컨트랙트의 endSession 으로 보낸다. 권한은 서명이다 — zkIdP 는 모른다.
// 검사 순서: 활성 → 형식 → (같은 본문이 보내는 중이면 그 답을 같이 받는다)
//   → 이 서비스에 로그인한 적 있는 (PPID, pk_i) 인가(메모리 세션 또는 로그인 로그의 색인 loggedInKeys — 모르면 session_end_unknown, 한도·배포·거래 없음)
//   → 속도 제한(중계와 같은 계정별 창) → (미배포면 팩토리로 배포) → 가스 추정 → 전송·영수증(최대 30초).
// 2026-12-20(스펙 §15.3 9부 M6 — 중계와 같은 원칙): 서명을 오프체인으로 확인해 자르던 것(session_end_bad_sig)과 이미 끝난 세션에 거래 없이 답하던 것(already: true)을 없앴다 —
//   가스 추정이 되돌려지면 그 거래를 그대로 보내 계정이 거절한다(BadSignature·SessionAlreadyEnded). 응답은 중계의 거절 거래와 같은 모양 { ok: true, txHash, rejected }
//   (+ 그 세션 키가 이미 끝나 있으면 atNonce). 성공은 { ok: true, txHash, atNonce }.
// 2026-12-23(스펙 attacks-counter-multinode §3.2): 본문에 c(세션 키가 서명한 값 — 계정은 nonce < c 인 거래만 그 세션의 것으로 받는다). atNonce 는 계정에 적힌 c 다.
//   이미 끝난 세션의 끝내기도 지금처럼 거래로 나가 계정이 가린다 — 더 낮은 c 면 다시 끝나고(낮추기), 같거나 높으면 SessionAlreadyEnded. race: true 면 응답에 blockNumber·txIndex·lane.
// 2026-12-10(스펙 §15.4): 끝내도 그 pk_i 의 서비스 세션(r_s)을 잊지 않는다 — 서비스 화면이 그대로 있어야 한다(끝났다는 것은 그 세션의 거래가 체인에서 거절될 때 안다).
//   체인에 가지 않는 동작(세션 요청·장부·쿠키의 연결·떼기)은 sessionGate·zkidCookieAlive 가 계정의 sessionBound 를 보고 지금처럼 거절한다(2026-12-18 부터 그때도 잊지 않는다).
// 로그인한 적 있는 키만 받는 까닭(2026-12-07 검토 반영): PPID 는 체인에 공개돼 있어(execute 의 공개 입력) 계약은 아무 키의 끝내기도 받지만, 서비스가 그것을
// 중계하면 누구나 남의 계정의 중계 한도를 다 쓰고 중계 계정의 가스·계정의 저장 칸을 쓰게 할 수 있다 — 중계 경로처럼 남의 몫을 깎는 요청은 한도에 닿기 전에 거른다.
const SESSION_END_WAIT_MS = 30_000;
const isU256 = (v) => typeof v === 'string' && /^(0|[1-9][0-9]{0,77})$/.test(v) && BigInt(v) < 2n ** 256n;
app.options('/api/mode3/session/end', relayCors);
app.post('/api/mode3/session/end', relayCors, async (req, res) => {
  try {
    if (!verifier || !reg.factoryAddress) return res.status(503).json({ ok: false, reason: 'relay_inactive', detail: verifier ? 'no_factory' : inactiveReason() });
    // c(2026-12-23 스펙 attacks-counter-multinode §3.2): 세션 키가 서명한 값 — 10진 글자열 필수. race 는 불리언만(참이면 응답에 블록·블록 안 순번·길)
    const { PPID, pk_i, c, sig, race } = req.body ?? {};
    if (!isU256(PPID) || !isU256(pk_i) || !isU256(c) || typeof sig !== 'string' || !/^0x[0-9a-fA-F]{130}$/.test(sig) || (race !== undefined && typeof race !== 'boolean')) return res.status(400).json({ ok: false, reason: 'malformed' });
    const { status, body } = await joinInflight(sessionEndInflight, `${PPID}|${pk_i}|${c}|${sig.toLowerCase()}|${race === true ? 'race' : ''}`, () => sessionEndOnce({ PPID, pk_i, c, sig, race: race === true }));
    res.status(status).json(body);
  } catch (e) { res.status(500).json({ ok: false, reason: 'internal', detail: e.message }); }
});
/** 세션 끝내기 한 번(형식은 부른 쪽이 봤다) — { status, body }. 되돌림이 아닌 체인 실패는 503 chain_unavailable(낸 거래가 있으면 그 해시 — 판정 S9), 그 밖의 예외는 던진다(500 internal). */
async function sessionEndOnce(args) {
  const sent = { deployTxHash: null, txHash: null };
  const meetKey = args.race ? raceKey(args.PPID, args.pk_i) : null;   // 경합 시연(D2)의 만나는 자리 — 중계와 같은 열쇠
  try { return await sessionEndOnceRun({ ...args, meetKey }, sent); } catch (e) { if (chainFailed(e)) return chainDown(e, sent); throw e; }
  finally { if (meetKey && typeof sent.met !== 'boolean') raceLeave(meetKey, 'end'); sent.issued?.(); }   // 만난 뒤 끝내기를 내기 전에 던졌어도 짝을 붙잡아 두지 않는다
}
async function sessionEndOnceRun({ PPID, pk_i, c, sig, race = false, meetKey = null }, sent) {
  const out = (status, body) => ({ status, body });
  if (!knownSessionKey(PPID, pk_i)) return out(409, { ok: false, reason: 'session_end_unknown' });
  const account = await accountOfCached(PPID);   // 주소는 PPID 로 정해진다(팩토리가 바뀌면 캐시 키도 바뀐다)
  const boundOf = () => walletAt(account, provider).sessionBound(BigInt(pk_i));
  /** 그 세션 키가 끝나 있으면 계정에 적힌 c(= sessionBound − 1, 10진 문자열), 아니면·못 읽으면 null — 거절 응답에 싣는다(지갑이 "계정에 적혀 있습니다(c = …)" 를 말한다). */
  const endedAt = async () => { try { const b = await boundOf(); return b !== 0n ? (b - 1n).toString() : null; } catch { return null; } };
  if (!takeRelaySlot(account)) return out(429, { ok: false, reason: 'relay_rate_limited' });
  let lane;
  try { lane = await laneFor(race, 'end'); } catch (e) { giveBackRelaySlot(account); if (e?.laneDown) return out(503, laneDownBody(e)); throw e; }   // 거래를 내지 않았다 — 자리를 돌려준다(고치기 F4), 사유는 G3
  const relayer = lane.signer;
  /** 경합 시연(race)의 응답 칸 — 그 끝내기 거래의 블록·블록 안 순번·낸 길. */
  const raceFields = (r) => (race ? { blockNumber: r.blockNumber, txIndex: r.index, lane: lane.name, ...metFields(sent) } : {});
  let deployTxHash = null;
  if ((await provider.getCode(account)) === '0x') { const dtx = await factoryAt(reg.factoryAddress, relayer).deploy(BigInt(PPID)); sent.deployTxHash = dtx.hash; await waitMined(provider, dtx.hash, { timeoutMs: TX_WAIT_MS }); deployTxHash = dtx.hash; }   // 상한(판정 S11)
  const data = walletInterface.encodeFunctionData('endSession', [BigInt(pk_i), BigInt(c), sig]);
  let gas, rejected = null;
  try { gas = await estimateGasPinned(provider, { from: await relayer.getAddress(), to: account, data }); }
  catch (e) {
    rejected = rejectNameOf(e);
    // 되돌림이 아닌 실패(RPC 불통 등): 거래를 보내지 않는다. 다시 읽기조차 던지면 503 chain_unavailable, 읽히면 502 session_end_failed(그 글자)
    if (rejected === null) { try { await boundOf(); } catch { return out(503, { ok: false, reason: 'chain_unavailable' }); } return out(502, { ok: false, reason: 'session_end_failed', detail: revertName(e) }); }
  }
  // 거절될 끝내기의 한도는 중계와 같은 식(2차 판정 Q1 — rejectGasLimit). 끝내기 본문은 196바이트로 고정이라 상한 비교는 두지 않는다
  const gasLimit = rejected ? rejectGasLimit(data) : (gas * 12n) / 10n;
  const relayerAddr = await relayer.getAddress();
  // 중계와 만나 같은 틱에 낸다(D2) — 먼저 건넬 쪽은 동전이 고른다(2026-12-25. 그전 12-24 지시문 3 H1 은 늘 거래가 건네진 뒤에 건넸다)
  if (meetKey) await raceMeetInto(sent, meetKey, 'end');
  let txHash;
  sent.sending = true;   // 보내는 중의 체인 실패는 나갔는지 모른다 — chainDown 이 maybeSent(G2)
  try { const p = meetKey ? relayer.sendUncheckedTransaction({ to: account, data, gasLimit }) : relayer.sendTransaction({ to: account, data, gasLimit }).then((x) => x.hash); sent.issued?.(); txHash = await p; }   // race: 중계와 같은 까닭으로 unchecked(H1)
  catch (e) { txHash = sentTxHashOf(e); if (!txHash) throw e; }   // hardhat 노드는 되돌려진 거래를 채굴하고도 오류로 답한다(중계와 같다)
  // 관리자 거래 목록(relayedTxs)에 남긴다 — 중계 거래와 같은 모양, 받는 쪽은 계정 자신(값 0). 그것이 부른 계정 배포는 deployTxHash 로.
  const rec = { at: new Date().toISOString(), txHash, account, PPID, kind: 'session_end', target: account, value: '0', deployTxHash, status: 'pending', blockNumber: null, rejected };
  recordRelayedTx(rec);
  // 영수증으로 기록을 정한다(2차 판정 Q3 — 중계의 영수증 콜백과 같은 꼴): status 1 이면 rejected 를 비우고, status 0 인데 이름이 없으면(추정은 통과했는데 블록에서 되돌려짐) 그 블록 상태에
  // 보낸 한도로 다시 걸어 이름을 채운다(3초 상한 — 넘기면 'unknown', 판정 Q5). 상태는 이름을 정한 뒤에 바꾼다 — pending 이 아닌 기록을 보면 이름도 정해져 있다. 503·504 뒤 나중에 온 영수증도 이것을 쓴다
  const settleNamed = async (r) => {
    if (r?.status === 1) rec.rejected = null;
    else if (r && !rec.rejected) rec.rejected = await bounded(revertNameAtBlock(relayerAddr, account, data, r.blockNumber, gasLimit), 3000).catch(() => 'unknown');
    rec.blockNumber = r?.blockNumber ?? null; rec.status = r?.status === 1 ? 'success' : 'failed';
  };
  const settleLater = () => settleWhenMined(txHash, settleNamed, rec);
  // 영수증(최대 30초). 못 읽으면(RPC 불통) 거래가 들어갔는지 모른다 — 503 chain_unavailable 에 그 해시를 싣는다. 시간 초과는 504 이고 목록의 상태는 영수증이 오는 대로 채운다
  let rc = null;
  // 영수증 읽기 하나가 답 없이 멈춰도 상한 안에서 끝난다(2026-12-20 9부 검토 판정 N2 — 그전의 tx.wait(1, 상한) 과 같다): 남은 시간을 넘기면 아래 504 갈래(receiptWithin — 중계의 race 와 같은 도우미).
  // 영수증 뒤의 읽기 둘(이름 다시 읽기·endedAt)은 3초씩이다(2차 판정 Q5)
  try { rc = await receiptWithin(txHash, SESSION_END_WAIT_MS); }
  catch { settleLater(); return out(503, { ok: false, reason: 'chain_unavailable', txHash }); }
  if (!rc) { settleLater(); return out(504, { ok: false, reason: 'session_end_timeout', detail: txHash }); }
  await settleNamed(rc);
  if (rc.status !== 1) {
    // 계정이 거절했다 — 가스 추정이 통과했는데 되돌려졌으면(다른 요청이 먼저 끝냈다 등) settleNamed 가 그 블록 상태에 다시 걸어 읽은 이름
    rejected = rec.rejected;
    const at = await bounded(endedAt(), 3000).catch(() => null);
    return out(200, { ok: true, txHash, rejected, ...(at !== null ? { atNonce: at } : {}), ...raceFields(rc) });
  }
  const ev = rc.logs.filter((l) => l.address.toLowerCase() === account.toLowerCase())
    .map((l) => { try { return walletInterface.parseLog(l); } catch { return null; } }).find((x) => x?.name === 'SessionEnded');
  // atNonce = 이번에 적힌 c(SessionEnded 의 c — 2026-12-23 부터 세션 키가 서명한 값). 응답의 이름은 그대로 둔다(지갑·화면이 읽는다)
  const atNonce = ev ? BigInt(ev.args.c).toString() : await bounded(endedAt(), 3000).catch(() => null);
  return out(200, { ok: true, txHash, atNonce, ...raceFields(rc) });
}

// ---- §6 개봉(서비스 관리자 인증 — requireRpAdmin) ----
/** 로그인 로그 파일의 줄들(오래된 것부터). 마지막 줄이 쓰다 만 채로 잘려 있을 수 있다 — 파싱 안 되는 줄만 건너뛰고 나머지는 그대로 쓴다. */
function readLoginLog() {
  if (!fs.existsSync(LOGIN_LOG)) return [];
  let dropped = 0;
  const lines = fs.readFileSync(LOGIN_LOG, 'utf8').split('\n').filter(Boolean)
    .map((l) => { try { return JSON.parse(l); } catch { dropped++; return null; } }).filter(Boolean);
  if (dropped > 0) console.warn(`[rp] 로그인 로그 손상 줄 ${dropped}개 건너뜀`);
  return lines;
}
function lastTranscriptOf(PPID) {
  // 소셜 줄(2026-11-10)에는 트랜스크립트가 없다. 공개 입력 수가 지금 회로와 다른 줄(재빌드 전의 로그)은 건너뛴다 — 그대로 내면 zkIdP 가 400 으로 거절한다.
  return readLoginLog().reverse().find((l) => l.r_s && l.PPID === PPID && Array.isArray(l.publicSignals) && l.publicSignals.length === Number(PUB_INDEX.COUNT)) ?? null;
}
// 2026-11-06(사용자 결정): 관리자 화면은 PPID 숫자 대신 세션 계정의 0x 주소(팩토리 computeAddress(PPID))를 보인다. 주소 → PPID 는 되돌릴 수 없으므로
// 이 RP 가 본 PPID(로그인 로그·메모리 목록)마다 주소를 계산해 대조한다. 팩토리가 바뀌면(재배포) 캐시 키가 달라져 다시 계산한다.
const accountCache = new Map();   // `${factoryAddress}|${PPID}` → 0x 주소
async function accountOfCached(PPID) {
  if (!reg.factoryAddress) return null;
  const k = `${reg.factoryAddress}|${PPID}`;
  if (!accountCache.has(k)) accountCache.set(k, await accountOf(PPID));
  return accountCache.get(k);
}
async function ppidOfAccount(address) {
  const want = address.toLowerCase();
  const seen = new Set([...logins.map((l) => l.PPID), ...readLoginLog().map((l) => l.PPID)].filter(Boolean));   // 소셜 줄은 PPID 가 없다
  for (const PPID of seen) { const a = await accountOfCached(PPID); if (a && a.toLowerCase() === want) return PPID; }
  return null;
}
/** 트랜잭션 해시에서 개봉 재료(§6.2): calldata 의 (a, b, c, pub) 을 snarkjs 증명 형식으로 되돌린다. 성공한 execute 만 받는다. */
async function transcriptFromTx(txHash) {
  const tx = await provider.getTransaction(txHash);
  if (!tx) return { error: 'no_tx' };
  const d = decodeExecuteCalldata(tx.data);
  if (!d) return { error: 'not_execute' };
  const receipt = await provider.getTransactionReceipt(txHash);
  if (!receipt || receipt.status !== 1 || !parseExecuteReceipt(receipt, tx.to).auth) return { error: 'tx_failed' };
  // exportSolidityCallData 는 b 의 각 행을 (y, x) 로 뒤집는다 — proofFromCalldata 가 되돌린다(릴레이의 증명 확인과 같은 변환).
  return { publicSignals: d.pub, proof: proofFromCalldata(d), PPID: d.pub[0] };
}
app.post('/api/mode3/open', requireRpAdmin, async (req, res) => {
  try {
    // 추적 기록 등록부가 켜져 있으면(래퍼 방식의 기본, 2026-11-26) 개봉은 체인의 요청(/api/mode3/trace/open)으로만 한다 — 발급 기록으로 찾는 이 길은 닫혀 있다
    if (TRACE_REGISTRY) return res.status(409).json({ ok: false, reason: 'opening_disabled' });
    if (!verifier) return res.status(503).json({ ok: false, reason: inactiveReason() });
    const { PPID, txHash, account } = req.body ?? {};
    let T;
    if (typeof txHash === 'string') {
      if (!/^0x[0-9a-fA-F]{64}$/.test(txHash)) return res.status(400).json({ ok: false, reason: 'malformed' });
      T = await transcriptFromTx(txHash);
      if (T.error) return res.status(404).json({ ok: false, reason: T.error });
    } else if (typeof account === 'string') {
      // 2026-11-06: 관리자 화면이 보이는 0x 계정 주소로도 요청한다 — 이 RP 의 로그인 기록에서 그 주소의 PPID 를 찾는다.
      if (!/^0x[0-9a-fA-F]{40}$/.test(account)) return res.status(400).json({ ok: false, reason: 'malformed' });
      const ppid = await ppidOfAccount(account);
      if (!ppid) return res.status(404).json({ ok: false, reason: 'unknown_rp_account' });
      T = lastTranscriptOf(ppid);
      if (!T) return res.status(404).json({ ok: false, reason: 'no_transcript' });
    } else if (typeof PPID === 'string') {
      T = lastTranscriptOf(PPID);
      if (!T) return res.status(404).json({ ok: false, reason: 'no_transcript' });
    } else return res.status(400).json({ ok: false, reason: 'malformed' });
    // 2026-11-19(스펙 trace-without-tag T7·T9): 태그를 열지 않는다 — 그 PPID 의 가장 최신 로그인(또는 그 거래)의 증명 한 벌을 낸다. 공개 입력의 auid_s 를 zkIdP 가 발급 기록에서 찾는다.
    const auid_s = T.publicSignals[PUB_INDEX.AUID_S];
    const ts = Math.floor(Date.now() / 1000).toString();
    const sig = await signOpenRequest(serviceWallet, { arid: reg.arid, PPID: T.PPID, auid_s, ts });
    const r = await fetch(`${CIA_URL}/cia/open/request`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ arid: reg.arid, publicSignals: T.publicSignals, proof: T.proof, ts, sig, account: await accountOfCached(T.PPID) }) });   // account: 관리자 표시용(2026-11-09)
    res.status(r.status).json(await r.json().catch(() => ({})));
  } catch (e) { res.status(500).json({ ok: false, reason: 'internal', detail: e.message }); }
});
app.get('/api/mode3/open/:id', requireRpAdmin, async (req, res) => {
  try {
    if (TRACE_REGISTRY) return res.status(409).json({ ok: false, reason: 'opening_disabled' });
    // 다른 라우트와 같이 fail-closed(2026-09-25 리뷰 C-5) — 검증기가 없는 RP 가 IdP 로 서명한 조회를 중계하지 않는다.
    if (!verifier) return res.status(503).json({ ok: false, reason: inactiveReason() });
    const ts = Math.floor(Date.now() / 1000).toString();
    const sig = await signOpenResult(serviceWallet, req.params.id, ts);
    const r = await fetch(`${CIA_URL}/cia/open/${encodeURIComponent(req.params.id)}?ts=${ts}&sig=${encodeURIComponent(sig)}`);
    res.status(r.status).json(await r.json().catch(() => ({})));
  } catch (e) { res.status(500).json({ ok: false, reason: 'internal', detail: e.message }); }
});

// 2026-11-06: 각 기록에 세션 계정의 0x 주소(account)를 붙인다 — 관리자 화면이 PPID 대신 보인다(팩토리 전이면 null).
app.get('/api/mode3/logins', requireRpAdmin, async (req, res) => {
  // 2026-12-19(이상행동 점검 A#10): 계정 주소 계산(체인)이 실패한 줄은 주소만 비운다 — 그전에는 하나라도 실패하면 목록 전체가 500 이라 화면이 "로그인 기록이 없습니다" 가 됐다
  // 2026-12-24 셀프 피드백 고치기 G9(스펙 §2.4): zkLogin 방식 줄에는 그 계정의 sub(zklSub) — 관리자 화면이 ⧉ 로 zkIdP 의 "찾기" 에 옮긴다(이 경로는 관리자 인증 뒤에만 열린다)
  const zklSubOf = (l) => (l.via === 'zkl' ? { zklSub: (typeof l.rpAccount === 'string' ? accountStore.get(l.rpAccount)?.zkl?.sub : null) ?? null } : {});
  try { res.json({ logins: await Promise.all(logins.map(async (l) => ({ ...l, account: l.PPID ? await accountOfCached(l.PPID).catch(() => null) : null, ...zklSubOf(l) }))) }); }
  catch (e) { res.status(500).json({ ok: false, reason: 'internal', detail: e.message }); }
});
// 공격 ②(스펙 2026-12-23 attacks-counter-multinode §2.3): 다른 서비스의 운영자에게 건넬 "내 기록" — 로그인마다 이 서비스가 받았거나 정한 식별자 가운데 실제로 가진 것 전부(줄이지 않은 값).
// zkLogin 방식: sub(토큰)·ppid(지갑이 보낸 값 — 계정의 칸)·보관 계정 주소(이 서비스가 정한 것). zkIdP 로 로그인: ppid·계정 주소(팩토리 computeAddress)·세션 키 pk_i·auid_s·arid_s·r_s·r_rp(로그인 기록 파일 — r_rp 는 2026-12-24 부터).
// 로그인 기록 파일에서 만든다(재기동해도 남는다). 계정이 지워졌거나 없는 zkLogin 방식 줄은 빼고, 다른 수단(Google 등)의 줄은 싣지 않는다. 맞춰 보기는 관리자 화면이 한다(/common/attack_link.js)
app.get('/api/mode3/admin/attack/export', requireRpAdmin, async (req, res) => {
  try {
    const records = [];
    const str = (v) => (typeof v === 'string' && v ? v : null);
    for (const l of readLoginLog()) {
      const via = l.via ?? 'zkid';
      if (via === 'zkl') {
        const z = typeof l.rpAccount === 'string' ? accountStore.get(l.rpAccount)?.zkl : null;
        if (!z) continue;
        records.push({ via, at: l.at, ids: { sub: z.sub, ppid: z.ppid, custodyAddress: custody.addressOf(l.rpAccount) } });
      } else if (via === 'zkid' && str(l.PPID)) {
        // r_rp(2026-12-24 사용자 결정 D1): 그 로그인에 이 서비스가 정한 값 — 로그인 기록 파일에 남긴 새 줄부터(옛 줄에는 없다 → 가진 것만)
        const ids = { ppid: l.PPID, account: await accountOfCached(l.PPID).catch(() => null), pk_i: str(l.pk_i), auid_s: str(l.auid_s), arid_s: str(l.arid_s), r_s: str(l.r_s), r_rp: str(l.r_rp) };
        records.push({ via, at: l.at, ids: Object.fromEntries(Object.entries(ids).filter(([, v]) => v !== null)) });
      }
    }
    res.json({ service: { name: RP_NAME, arid: reg?.arid ? String(reg.arid) : null, origin: reg?.origin ?? PUBLIC_ORIGIN }, exportedAt: new Date().toISOString(), records });
  } catch (e) { res.status(500).json({ ok: false, reason: 'internal', detail: e.message }); }
});
app.get('/api/mode3/txs', requireRpAdmin, (req, res) => res.json({ txs: relayedTxs }));   // 관리자 페이지가 읽는다(2026-11-05 비밀번호 필요)
app.get('/api/mode3/refusals', requireRpAdmin, (req, res) => res.json({ refusals }));   // 거절한 요청(셀프 피드백 4차 O10) — 관리자 페이지가 읽는다
// 2026-10-16 로그아웃: 이 RP 가 세션을 잊는다(세션키 서명은 요구하지 않는다 — 피해가 없는 동작). 그 r_s 는 이후 unknown_session.
// 2026-10-21: 사용자 페이지(지갑 오리진)도 부른다 — 세션을 지운 뒤 이 RP 에 알려 RP 페이지가 바로 로그아웃 상태가 되게(최선 노력 — 체인의 효력은 세션 끝내기(/api/mode3/session/end)가 낸다).
app.options('/api/mode3/logout', relayCors);
app.post('/api/mode3/logout', relayCors, (req, res) => {
  const { r_s } = req.body ?? {};
  if (typeof r_s !== 'string' || !/^[0-9]+$/.test(r_s)) return res.status(400).json({ ok: false, reason: 'malformed' });
  const key = BigInt(r_s).toString();
  const removed = forgetSession(key);
  res.json({ ok: true, removed });
});
// 2026-10-16 세션 확인(사용자 페이지용, 지갑 오리진 CORS): 지갑이 자기 세션들이 이 RP 에 아직 있는지 묻고 없는 것을 목록에서 정리한다.
// RP 가 이미 아는 r_s 만 오간다(새로 새는 정보 없음). 최대 50개.
app.options('/api/mode3/sessions/check', relayCors);
app.post('/api/mode3/sessions/check', relayCors, (req, res) => {
  const list = Array.isArray(req.body?.r_s) ? req.body.r_s.filter((x) => typeof x === 'string' && /^[0-9]+$/.test(x)).slice(0, 50) : null;
  if (!list) return res.status(400).json({ reason: 'malformed' });
  // true=있다, false=이 RP 가 지웠다(로그아웃·대체·만료), null=모른다(아직 제출 전이거나 RP 재시작) — 지갑은 false 만 정리한다.
  const alive = {}; for (const x of list) { const k = BigInt(x).toString(); alive[x] = sessions.has(k) ? true : (removedSessions.has(k) ? false : null); }
  res.json({ alive });
});
app.get('/api/mode3/sessions', (req, res) => res.json({ sessions: [...sessions.entries()].map(([r_s, s]) => ({ r_s: rsShort(r_s), PPID: s.PPID, pk_i: s.pk_i, max_height: s.max_height, allowAgent: s.allowAgent, regRoot: s.regRoot, disclosure: s.disclosure, auid_s: rsShort(s.auid_s), arid_s: rsShort(s.arid_s), at: s.at })) }));

// 라우트 밖으로 샌 오류의 마지막 그물(2026-10-11): JSON 파싱 실패 400 malformed, 그 밖 500 internal — 다른 라우트와 같은 { ok, reason } 봉투.
// 2026-12-19(이상행동 점검 A#20): /api 아래의 없는 경로·틀린 메서드는 express 의 HTML 404 대신 같은 봉투 — 직접 요청한 사람에게 사유를 준다
app.use('/api', (req, res) => res.status(404).json({ ok: false, reason: 'not_found' }));
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  if (err?.type === 'entity.parse.failed') return res.status(400).json({ ok: false, reason: 'malformed' });
  // 본문 상한(256kb)을 넘은 요청(A#20): 그전에는 마지막 그물이 500 internal 로 바꿨다. 그 밖의 4xx(본문 파서)는 그 상태 그대로 malformed
  if (err?.type === 'entity.too.large') return res.status(413).json({ ok: false, reason: 'payload_too_large' });
  if (Number.isInteger(err?.status) && err.status >= 400 && err.status < 500) return res.status(err.status).json({ ok: false, reason: 'malformed' });
  console.error(`[rp] 처리되지 않은 라우트 오류 ${req.method} ${req.path}: ${err?.stack ?? err}`);
  res.status(500).json({ ok: false, reason: 'internal', detail: err?.message });
});
process.on('unhandledRejection', (e) => console.error(`[rp] unhandledRejection: ${e?.stack ?? e}`));
listenMaybeTls(app, { port: PORT, host: BIND_HOST, onListening: (scheme) => {
  console.log(`Mode 3 RP at ${scheme}://${BIND_HOST}:${PORT} (arid=${reg.arid ?? '-'} status=${reg.status}, origin=${reg.origin}, log=${LOG_ADDRESS}, wallet=${WALLET_ORIGIN}, pk_CIA=${pkCIA.source}, chain=${chainId})`);
} });
