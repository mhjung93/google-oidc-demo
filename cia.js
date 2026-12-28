// Mode 3 IdP (Credential Issuing Authority).
// 설계: docs/superpowers/specs/2026-09-09-mode3-cia-revocation-design.md §3, §6
//
// Mode 2 의 custom_idp.js 와 나란히 두는 별도 서버다(:4100). 그쪽 코드를 import 하지 않는다.
// 하는 일 넷: 등록(§6.1), 발급(§6.2), 폐기(§6.5), root 게시(§6.5). 로그인 검증은 하지 않는다 —
// 그것은 RP 의 일이고(§6.3) IdP 는 조회 경로에 있어서는 안 된다(§9.9).
// V4(2026-09-18): 만료는 블록 높이(max_height), allowAgent, 체인 헤드 조회, 하트비트 게시, 개봉 평문 역조회 — 설계 2026-09-18-mode3-onchain-execution-design.md §4·§6.
// V5(2026-09-21): 자격증명 이중 구조 — 사용자 자격증명(/cia/user_cred, π_u — V11 에서 삭제)과 세션 발급(/cia/issue, ZKP 없음)을 나눈다. 폐기 리프는 Cf_u 에서
//   나오므로 세션 기록(issued)이 없다 — 설계 2026-09-21-mode3-two-tier-credential §3·§4.
// V8(2026-09-24): 세션 단위 폐기 — 발급이 accounts[uid].sessions 에 기록을 남기고, /cia/revoke scope=session 이 세션 리프(Cf_s) 를
//   트리에 넣는다. 만료된 기록은 하트비트에서 지운다(리프는 남는다) — 설계 2026-09-24-mode3-session-revocation §2.2·§6.
// V10(2026-10-02): 게시 서명은 V3 다이제스트(캐노니컬 chainid·로그 주소). 계정·자격증명 폐기는 IdP 서명 접수증을 돌려주고,
//   게시는 로그의 접수증 대기열(pendingSlots)을 먼저 따른다(슬롯 0·영구 은퇴 → 재발급은 새 슬롯) — 설계
//   2026-10-02-mode3-revocation-chain-design §4.
// V11(2026-10-12): auid·π_IdP 도입 — /cia/issue 가 /cia/user_cred 를 흡수해(세션마다 π_IdP 검증) 사용자·세션 자격증명을 한 요청으로
//   낸다. 상태는 v12(cm_u·attrs 삭제, auid 필수) — 설계 2026-10-12-mode3-v11-figure-protocol-design.md §5.2·§7.
// Task 10(B1, 2026-10-22): 계정 비밀번호 가입·로그인(/cia/signup, /cia/user/*)과 1회용 코드(등록·발급, CIA_ISSUE_AUTH=code)로
//   IdP 사용자 페이지를 뒷받침한다 — 설계 2026-10-22-mode3-idp-pages-design.md §3.1~3.3.
// Task 11(B2, 2026-10-22): 같은 스펙 §3.3 — RP 운영자 계정(/cia/rp/*)·RP 슬롯(rp_key)·공개 /cia/rp_origins 를 더한다.
// bound(2026-10-22): 세션 폐기 리프가 Cf_s 하나가 아니라 (H'(Cf_s), 허용 거래 수 bound) 묶음이다 — 설계
//   2026-10-22-mode3-revocation-counter-bound-design.md §3(lib/mode3_revocation.js 의 세션 리프). 발급·폐기 모두 bound 를 함께 남긴다.
// 2026-11-13(스펙 2026-11-12-mode3-no-pk-u-design.md): IdP 는 사용자 키(pk_u)를 갖지 않는다 — 등록·슬롯 조회·발급·세션 폐기를 서명 대신
//   π_IdP 의 공개 입력 ctx·tag 로 인증한다(checkIdpAuth). 상태는 v14(2026-11-13 random-salt — auid = H(T_AUID2, salt), 옛 버전은 기동 거부).
// RCL 제거(2026-12-07, 스펙 2026-12-07-mode3-no-rcl-session-counter §6): 폐기 트리·세션 기록(accounts[uid].sessions)·세션 폐기(scope=session)·거울 세션 상한을
//   없앴다 — 위 V8·bound 의 세션 폐기는 더 이상 없다. 세션은 PPID 계정의 endSession 이 끝내고 zkIdP 는 세션을 모른다. 게시는 등록부 root 하나(Mode3Log 도메인 V5), 상태는 v15.
import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import session from 'express-session';
import path from 'node:path';
import fs from 'node:fs';
import { randomBytes, timingSafeEqual, createHash, scryptSync, generateKeyPairSync, createPrivateKey } from 'node:crypto';
import { SignJWT } from 'jose';
import { fileURLToPath } from 'node:url';
import { ethers } from 'ethers';
import { buildEddsa, buildPoseidon } from 'circomlibjs';
import * as snarkjs from 'snarkjs';
import { readJson, writeJsonAtomic } from './lib/mode3_state.js';
import { credMessageV11, compressPoint, randomScalar, issueCtx, registerCtx, slotCtx, loginCtx, auidSOf, SCALAR_MAX } from './lib/mode3_credential.js';
import { DEFAULT_ATTR_SCHEMA, loadSchema, schemaInfo } from './lib/mode3_attr_schema.js';
import { isValidPoint, pointFromStrings } from './lib/mode3_issuance.js';
import { PUB_INDEX } from './lib/mode3_onchain.js';
import { loadIdpVkey, idpPublicSignals, verifyIdp, IDP_VKEY_PATH } from './lib/mode3_idp_proof.js';
import { MODE3_LOG_ABI, MODE3_MIRROR_ABI, rootToBytes32, signPublicationV3, entryHashes, signReceipt } from './lib/mode3_log.js';
import { createRegistryTree, registryLeaf } from './lib/mode3_registry.js';
import { signRpCert } from './lib/mode3_rp_cert.js';
import { isTracePoint, createShare, combinePublicKey, proveShare } from './lib/mode3_trace.js';   // 2026-11-19: 태그 복호(partialDecrypt·combineDecrypt·resolveTagPlaintext)는 쓰지 않는다 — 조합 키는 등록에만 남아 있다
import { openRequestMessage, openResultMessage, traceResultMessage, traceOpeningFor, keepDelivered, recoverSigner, isFreshTs } from './lib/mode3_opening.js';
import { CIA_STATE_VERSION, defaultCiaState, migrateCiaState, rpKeyTag, findRpSlotByKey } from './lib/mode3_cia_state.js';
import { buildAaHealth, applyHealthHeaders, bounded, originList } from './lib/mode3_health.js';
import { createOidcVerifier, GOOGLE_DEFAULTS } from './lib/mode3_oidc.js';
import { uidOf, regNonce, issueNonce, isRevokeNonce, REG_PREFIX, REVOKE_PREFIX, ISSUE_PREFIX } from './lib/mode3_oidc_nonce.js';
import { WRAPPER_PREFIX, wrapperNonce, verifyDigest, issueDigest, revokeDigest, envelopeDigest, linkDigest, zklTokenDigest, accountDigest } from './lib/mode3_wrapper_auth.js';
import { zklSub, ZKL_CLAIM } from './lib/mode3_zkl.js';
import { isLinkKey, linkProofOk, linkProofSigner } from './lib/mode3_link_key.js';
import './mode3/common/attack_link.js';   // 공격 ③ 의 값 정규화(2026-12-23) — 서비스 관리자 화면의 맞추는 식과 같은 파일(전역 AttackLink)
import { isVaultCt, draftHash } from './lib/mode3_profile_vault.js';
import { openFromParts, partFromJson, ptFromJson } from './lib/mode3_trace_record.js';
import { traceRegistryAt, registryPk, listOpenRequests, traceCtx } from './lib/mode3_trace_chain.js';
import { isEnvelope, auidCheckOf, BACKUP_LIMIT, DEVICE_LIMIT } from './lib/mode3_salt_envelope.js';
import { mountUserApp, userAppCsp, adminPageCsp, userDistReady } from './lib/mode3_user_app_routes.js';
import { listenMaybeTls } from './lib/mode3_tls.js';
import { waitMined } from './lib/mode3_receipt.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.CIA_PORT) || 4100;
// OIDC 모양의 ID 토큰 발급자(2026-11-09 Phase 1): iss 클레임·discovery 문서의 issuer. RP 는 자기 MODE3_CIA_URL 로 discovery 를 읽어 issuer 를
// 알아내므로 둘이 같은 형태가 아니어도 되지만, 분리 데모에서는 VM 주소(CIA_PUBLIC_URL=http://192.168.226.10:4100)로 맞춘다.
const PUBLIC_URL = (process.env.CIA_PUBLIC_URL || `http://127.0.0.1:${PORT}`).replace(/\/+$/, '');
const ID_TOKEN_TTL_SEC = 10 * 60;   // 발급 → 지갑 → RP 로그인 사이만 살면 된다(세션 자격증명 자체의 수명은 max_height 가 정한다)
// 수신 주소(2026-10-20, VM 분리 데모): 기본은 지금처럼 127.0.0.1. 다른 기계에서 붙게 하려면 MODE3_BIND_HOST=0.0.0.0.
const BIND_HOST = process.env.MODE3_BIND_HOST || '127.0.0.1';
const STATE_FILE = process.env.CIA_STATE_FILE || path.join(__dirname, 'cia_state.json');
const KEYS_FILE = process.env.CIA_KEYS_FILE || path.join(__dirname, 'cia_keys.json');
const IDP_VKEY = process.env.MODE3_IDP_VKEY_PATH || IDP_VKEY_PATH;
const VKEY_PATH = process.env.MODE3_VKEY_PATH || path.join(__dirname, 'build', 'mode3', 'pi_cred_vkey.json');
// 속성 매핑 계층(스펙 2, 2026-10-07): 스키마는 공유 모듈의 기본값이고 CIA_ATTR_SCHEMA_FILE(JSON)로 바꿀 수 있다. 검증 실패는 기동 거부.
const ATTR_SCHEMA_FILE = process.env.CIA_ATTR_SCHEMA_FILE || null;
let ATTR_SCHEMA, ATTR_SCHEMA_HASH;
try {
  ({ schema: ATTR_SCHEMA, hash: ATTR_SCHEMA_HASH } = loadSchema(ATTR_SCHEMA_FILE ? JSON.parse(fs.readFileSync(ATTR_SCHEMA_FILE, 'utf8')) : DEFAULT_ATTR_SCHEMA));
} catch (e) {
  console.error(`[cia] 기동 거부: 속성 스키마 오류(${ATTR_SCHEMA_FILE ?? '기본 스키마'}) — ${e.message}`);
  process.exit(1);
}
const ADMIN_SECRET = process.env.CIA_ADMIN_SECRET;
// 데모 설정(2026-10-21, 사용자 요청): CIA_ADMIN_OPEN=1 이면 관리자 경로가 시크릿을 묻지 않는다(관리자 페이지는 입력칸을 숨긴다).
// 이 IdP 에 닿는 누구나 RP 승인·폐기·개봉 승인을 할 수 있으므로 데모 전용이다. 기본은 꺼짐(지금처럼 시크릿 필요).
const ADMIN_OPEN = process.env.CIA_ADMIN_OPEN === '1';
// 리뷰 A-I2(2026-11-03): 무인증 /cia/register_rp 가 만들 수 있는 미승인(pending·denied) 항목 수 상한 — 넘으면 새 origin 은 429.
const MAX_UNAPPROVED_RPS = Number(process.env.CIA_MAX_UNAPPROVED_RPS || 200);
// 사용자 오리진(web 모드 사용자 페이지 또는 에이전트, 스펙 2026-10-15 §5.3). health 의 허용 목록과 아래 userCors 가 같은 값을 쓴다.
const WALLET_AGENT_ORIGIN = process.env.MODE3_WALLET_AGENT_ORIGIN || 'http://127.0.0.1:5100';
// 지갑 모드(snap·passkey·web·passkey-web, 2026-11-18): 페이지 문구에만 쓴다 — passkey-web 이면 화면이 "스냅" 대신 "zk 클라이언트" 라 부른다(/mode3/health 의 walletKind).
const WALLET_KIND = process.env.MODE3_WALLET_KIND || '';
// 일반 OIDC(스펙 2026-11-19 oidc-comparison C1): 비교용 — zkIdP 가 sub = uid·aud = rid 인 토큰을 내는 보통의 OIDC 공급자 노릇도 한다. 기본 꺼짐.
const PLAIN_OIDC = process.env.CIA_PLAIN_OIDC === '1';
// OIDC 래퍼(스펙 2026-10-16): Google ID 토큰을 체인 밖에서 검증해 계정을 만든다. 클라이언트 ID 가 없으면 꺼진다(데모 계정만).
const envStr = (k, d) => (process.env[k] === undefined || process.env[k] === '' ? d : process.env[k]);
const OIDC_PROVIDER = envStr('MODE3_OIDC_PROVIDER', GOOGLE_DEFAULTS.provider), OIDC_ISSUER = envStr('MODE3_OIDC_ISSUER', GOOGLE_DEFAULTS.issuer), OIDC_JWKS_URL = envStr('MODE3_OIDC_JWKS_URL', GOOGLE_DEFAULTS.jwksUrl), OIDC_CLIENT_ID = envStr('MODE3_OIDC_CLIENT_ID', envStr('GOOGLE_CLIENT_ID', null));
const OIDC = { enabled: Boolean(OIDC_CLIENT_ID), provider: OIDC_PROVIDER, issuer: OIDC_ISSUER, jwksUrl: OIDC_JWKS_URL, clientId: OIDC_CLIENT_ID ?? null, verifier: OIDC_CLIENT_ID ? createOidcVerifier({ issuer: OIDC_ISSUER, jwksUrl: OIDC_JWKS_URL, clientId: OIDC_CLIENT_ID }) : null };
const OIDC_STATUS = { oidc_invalid: 401, oidc_nonce_mismatch: 400, oidc_unavailable: 502 };
// 공유 클라이언트 ID 경고(2026-10-16 최종 리뷰 I2): GOOGLE_CLIENT_ID 폴백으로 켜지면 Mode 1 과 aud 가 같다. Mode 1 server.js 의
// /login?custom_nonce= 는 고른 nonce 로 같은 aud 의 토큰을 받게 해 주므로 reg:·revoke: nonce 의 결속(D4)이 무력해진다. 폴백은 두고(스펙 D3·§6) 알리기만 한다.
if (OIDC.enabled) {
  console.log(`[cia] OIDC 래퍼 켜짐: provider=${OIDC.provider}, issuer=${OIDC.issuer}`);
  if (envStr('MODE3_OIDC_CLIENT_ID', null) === null) console.warn('[cia] 경고: OIDC 래퍼가 Mode 1 의 클라이언트 ID(GOOGLE_CLIENT_ID)를 함께 쓴다 — 같은 aud 로 토큰을 받는 흐름(Mode 1 의 /login?custom_nonce=)이 등록·폐기 nonce(reg:·revoke:)를 고른 토큰을 만들 수 있다. MODE3_OIDC_CLIENT_ID 로 Mode 3 전용 클라이언트를 쓰기를 권한다.');
}
/** id_token 을 검증해 { uid, sub, nonce } 를 돌려준다. 실패는 { status, body } 로(라우트가 그대로 낸다). */
async function oidcUid(idToken, noncePrefix) {
  if (!OIDC.enabled) return { error: { status: 503, body: { error: 'oidc_disabled', reason: 'oidc_disabled' } } };
  try { const v = await OIDC.verifier.verify(idToken, { noncePrefix }); return { uid: uidOf(OIDC.provider, v.sub), sub: v.sub, nonce: v.nonce, email: v.email ?? null, emailVerified: v.emailVerified === true }; }
  catch (e) { const status = OIDC_STATUS[e.reason]; if (!status) throw e; return { error: { status, body: { error: e.reason, reason: e.reason, detail: e.detail } } }; }
}
// 사용자 페이지가 브라우저에서 직접 부르는 라우트에만 연다(계획 2026-10-15 Task 6). 관리자 헤더는 허용 목록에 없다 —
// 교차 오리진에서 관리자 경로를 부를 수 없다(관리자 페이지는 같은 오리진 /admin 이다). 문자열이 아니라 함수형 origin 이어야
// 일치할 때만 헤더가 붙는다(에이전트의 loginCors 와 같은 이유).
const userCors = cors({ origin: (origin, cb) => cb(null, origin === WALLET_AGENT_ORIGIN), methods: ['GET', 'POST'], allowedHeaders: ['Content-Type'] });
const RPC_URL = process.env.CIA_RPC_URL || 'http://127.0.0.1:8545';
const LOG_ADDRESS = process.env.CIA_LOG_ADDRESS || null;
// dotenv 는 이미 있는 키를 덮지 않으므로 격리 테스트 하네스는 "기본값 사용"을 빈 문자열로 표시한다(isolated_cia.mjs).
// `||` 는 빈 문자열을 falsy 로 봐 기본값으로 떨어지지만 `??` 는 아니라서 `BigInt('') === 0n` 이 그대로 상수가 돼
// 버린다 — 하트비트가 경고 없이 꺼지는 등 조용한 오설정으로 이어진다. 미설정·빈 문자열만 "기본값"으로 다룬다:
// 하트비트를 끄려면 명시적으로 '0' 이어야 한다.
const envBig = (k, d) => { const v = process.env[k]; return v === undefined || v === '' ? BigInt(d) : BigInt(v); };
// 만료 max_height 는 지갑이 정하고 IdP 는 그대로 서명한다(설계 2026-09-18 §3.2 갱신, zkLogin 의 max_epoch 와 같은 구조).
// 상한은 검증자(RP·컨트랙트)가 head + L 로 강제한다. IdP 는 발급 때 헤드를 읽지 않는다 — 체인 가용성만 확인한다.
// 하트비트(설계 §4.5): 마지막 게시에서 이만큼 블록이 지나면 같은 root 를 새 epoch 로 재게시한다. 지갑 컨트랙트의
// MAX_ROOT_AGE(기본 100) 보다 작아야 한다. 0 이면 끈다(테스트) — envBig 은 빈 문자열을 기본값으로 보므로 끄려면
// 명시적으로 '0' 을 줘야 한다(격리 하네스가 그렇게 한다).
const HEARTBEAT_BLOCKS = envBig('CIA_HEARTBEAT_BLOCKS', 50);
const HEARTBEAT_POLL_MS = Number(process.env.CIA_HEARTBEAT_POLL_MS) || 5000;
for (const k of ['CIA_TTL_SECONDS', 'CIA_REVOKE_SKEW_SECONDS', 'CIA_CHAIN_IDS', 'CIA_TTL_BLOCKS', 'CIA_HEIGHT_GRID', 'CIA_REVOKE_SKEW_BLOCKS']) {
  if (process.env[k]) console.warn(`[cia] ${k} 는 더 이상 읽지 않는다(2026-09-18: 블록 높이·CIA_CHAIN_RPCS, 2026-09-21: 세션 기록 없음) — 무시`);
}
// 발급을 허용하는 체인과 그 헤드를 읽을 RPC(설계 §4.2). "chainid=url,chainid=url". 비어 있으면 기동 시 자기 provider 의
// chainId 하나를 RPC_URL 로 등록한다. 요청의 chainid 가 여기 없으면 400.
const CHAIN_RPCS = new Map();
for (const item of (process.env.CIA_CHAIN_RPCS || '').split(',').map((s) => s.trim()).filter(Boolean)) {
  const i = item.indexOf('=');
  if (i <= 0) throw new Error(`CIA_CHAIN_RPCS 항목 "${item}" 은 chainid=url 형식이어야 한다`);
  let id;
  try { id = BigInt(item.slice(0, i).trim()).toString(); } catch { throw new Error(`CIA_CHAIN_RPCS 의 chainid "${item.slice(0, i)}" 은 정수가 아니다`); }
  CHAIN_RPCS.set(id, item.slice(i + 1).trim());
}
const chainProviders = new Map();   // chainid → JsonRpcProvider (재사용)
// V10(2026-10-02 설계 §5 결정 3) 거울 릴레이. "chainid=mirrorAddress,…". 각 chainid 의 RPC 는 CIA_CHAIN_RPCS 에서 찾는다 —
// 거울 주소만 있고 그 체인을 읽을 길이 없으면 거울이 늙어 그 체인이 전원 Stale 로 멈추므로 기동부터 막는다.
// 주기 H_X(CIA_MIRROR_HEARTBEAT_BLOCKS)는 거울 체인 X 의 블록 기준이다(기본 50, '0' = 끔 — 격리 하네스 기본값).
const MIRROR_HEARTBEAT_BLOCKS = envBig('CIA_MIRROR_HEARTBEAT_BLOCKS', 50);
const MIRROR_POLL_MS = Number(process.env.CIA_MIRROR_POLL_MS) || 5000;
// 2026-10-05(전체 코드 리뷰 3번): 캐노니컬 게시가 성공하면 곧바로 뒤처진 거울에 중계한다 — 등록부 변경이 다음 주기(H 블록)까지
// 거울에 안 실려 첫 로그인이 지갑의 30초 대기(registry_unpublished)를 넘기고, 폐기 반영에도 시간 상한이 없던 문제. 주기 틱은 안전망
// (실패 재시도·behindSince 상한·불일치 복구)으로 남는다. '0' 이면 예전처럼 주기 틱만 — 거울 지연을 눈으로 보이는 시연용.
// 릴레이 자체가 꺼져 있으면(CIA_MIRROR_HEARTBEAT_BLOCKS=0, 격리 하네스 기본값) 이것도 꺼진다.
const MIRROR_RELAY_ON_PUBLISH = (process.env.CIA_MIRROR_RELAY_ON_PUBLISH ?? '1').trim() !== '0';
// 시연(2026-11-12 Race (2))의 CIA_REVOKE_PUBLISH_AFTER_BLOCKS(세션 폐기 뒤 N블록에 게시)는 세션 폐기와 함께 없앴다(2026-12-07 RCL 제거).
if (process.env.CIA_REVOKE_PUBLISH_AFTER_BLOCKS) console.warn('[cia] CIA_REVOKE_PUBLISH_AFTER_BLOCKS 는 더 이상 읽지 않는다(2026-12-07: 세션 폐기 없음) — 무시');
const MIRROR_SPECS = [];   // [{ chainStr, address }] — provider·서명자는 키를 읽은 뒤 initMirrors() 가 붙인다
for (const item of (process.env.CIA_MIRRORS || '').split(',').map((s) => s.trim()).filter(Boolean)) {
  const i = item.indexOf('=');
  if (i <= 0) throw new Error(`CIA_MIRRORS 항목 "${item}" 은 chainid=address 형식이어야 한다`);
  let chainStr;
  try { chainStr = BigInt(item.slice(0, i).trim()).toString(); } catch { throw new Error(`CIA_MIRRORS 의 chainid "${item.slice(0, i)}" 은 정수가 아니다`); }
  const address = ethers.getAddress(item.slice(i + 1).trim());
  if (!CHAIN_RPCS.has(chainStr)) throw new Error(`CIA_MIRRORS 의 chainid ${chainStr} 에 대한 RPC 가 CIA_CHAIN_RPCS 에 없다`);
  MIRROR_SPECS.push({ chainStr, address });
}
// 자기 provider(RPC_URL)의 chainId — health 의 chain.id. head 를 읽는 provider 와 같은 체인이어야 하므로
// CHAIN_RPCS 의 첫 키를 쓰지 않는다(여러 체인이 설정돼 있으면 어긋난다). 기동 시 한 번 읽는다.
let selfChainId = null;

// 데모 계정 — 비밀번호·uid 만(D15: 속성은 지갑이 들고 IdP 는 모른다. 옛 profile·attrs 필드는 2026-10-12 에 지웠다).
const DEMO_ACCOUNTS = {
  testuser: { password: 'password123', uid: '12345' },
  alice: { password: 'alicepw', uid: '67890' },
};
// Task 10(B1, 2026-10-22 스펙 §3.1~3.3): 발급 인증 정책 — key(기본·테스트) = /cia/issue 는 π_IdP 만. code(데모) = provider 'demo' 계정은
// /cia/auth/code 로 받은 1회용 코드(auth_code)가 추가로 필요하다. DEMO_SEED 는 기동 때 DEMO_ACCOUNTS(testuser·alice)를 상태에 심는다 —
// 옛 흐름·기존 테스트 호환용이고, 가입(POST /cia/signup)만 쓰는 데모에서는 꺼 둔다(CIA_DEMO_ACCOUNTS 미설정).
const ISSUE_AUTH = process.env.CIA_ISSUE_AUTH === 'code' ? 'code' : 'key';
// 증명 로그인의 챌린지 수명(스펙 2026-11-19 passkey-proof-login L7) — zkIdP 페이지가 지갑 창을 기다리는 시간보다 길게. 2026-11-20: 180초 → 360초 —
// 미등록 브라우저의 "패스키로 로그인" 은 지갑 창이 Google 을 다녀와 계정을 만든 뒤 이 챌린지로 로그인한다(페이지는 그 창을 300초 기다린다).
const LOGIN_CHALLENGE_TTL_MS = (() => { const n = Number(process.env.CIA_LOGIN_CHALLENGE_TTL_MS); return Number.isFinite(n) && n > 0 ? n : 360_000; })();
const DEMO_SEED = process.env.CIA_DEMO_ACCOUNTS === '1';
// zkWrapper(스펙 2026-11-20 zkwrapper): 별도 IdP 없이 Google ID 토큰으로 발급한다 — 계정·비밀번호·인증 창·π_IdP 가 없고, 토큰은 1회용 요청 키에 묶인다(lib/mode3_wrapper_auth.js).
// 깃발이 꺼져 있으면(기본) 이 파일의 모든 경로가 지금까지와 같다 — 스냅·에이전트·web·passkey-web 의 기존 방식이 그대로 쓴다.
const WRAPPER = process.env.CIA_WRAPPER === '1';
// 게시·거울 거래가 블록에 실리기를 기다리는 상한(zkIdP 만, 2026-12-15 간헐 실패 조사). 그 기다림은 게시 잠금 안이다 — 실리지 않는 거래 하나(풀에서 사라진 거래 등)가
// 잠금을 영영 쥐어 그 뒤의 발급·저장·릴레이가 모두 멈췄다(승인 창이 "로그인하는 중" 에 끝없이 머물렀다). 넘기면 그 게시·릴레이는 실패로 끝나 잠금을 푼다 —
// 백로그는 남아 다음 게시가 싣고, 늦게라도 실렸으면 다음 게시의 대조(reconcileWithChain)가 체인 epoch 를 따라잡는다. 다른 방식은 0(상한 없음 — 예전 그대로).
// 래퍼에서 CIA_PUBLISH_TX_WAIT_MS 의 0·빈 값·숫자 아님은 기본값 30초로 본다 — 상한을 끌 수 없다(후속 검토 M-2).
const PUBLISH_TX_WAIT_MS = WRAPPER ? (Number(process.env.CIA_PUBLISH_TX_WAIT_MS) || 30_000) : 0;
const WRAPPER_OIDC = WRAPPER ? { authorizeUrl: envStr('MODE3_OIDC_AUTHORIZE_URL', 'https://accounts.google.com/o/oauth2/v2/auth'), redirectUri: envStr('MODE3_OIDC_REDIRECT_URI', null) } : null;
// 서비스들이 쓰는 Google 클라이언트 ID 목록(쉼표) — 래퍼와 패스키 가입은 이 ID 들과 같은 ID 로는 열지 않는다(스펙 zkwrapper §10 C2).
const RP_GOOGLE_DENY = String(process.env.MODE3_RP_GOOGLE_CLIENT_ID_DENY ?? '').split(',').map((x) => x.trim()).filter(Boolean);
// IdP 허용 목록(2026-12-03, zkLogin 분석 논문 권고 2 — 스펙 trace-variants-and-zklogin-comparison "IdP 허용 목록" R2·R4): 목록의 IdP 는 한 줄 { provider, issuer, jwksUrl } 이다.
// uid = H(provider | sub) 이므로 이름(provider)과 issuer·JWKS 주소가 서로 다른 IdP 의 것이면 한 IdP 의 sub 가 다른 IdP 의 이름공간에 들어간다. 환경 변수 셋을 따로 덮어
// 어긋난 조합을 만들 수 없게 한다: 셋 가운데 하나라도 목록의 줄과 같으면 셋이 모두 그 줄이어야 한다(목록에 없는 IdP 는 셋이 모두 달라야 한다 — 테스트 대역).
const OIDC_IDP_TABLE = Object.freeze([GOOGLE_DEFAULTS]);
const idpRowMismatch = () => {
  const row = OIDC_IDP_TABLE.find((r) => r.provider === OIDC.provider || r.issuer === OIDC.issuer || r.jwksUrl === OIDC.jwksUrl);
  if (!row) return null;
  return ['provider', 'issuer', 'jwksUrl'].filter((k) => row[k] !== OIDC[k]).map((k) => `${k} 가 ${row.provider} 의 것이 아니다`).join(', ') || null;
};
if (WRAPPER) {
  // 래퍼의 Google 클라이언트 ID 는 전용이어야 한다(스펙 §10 C2): 서비스가 같은 ID 로 Google 로그인을 하면, 그 서비스가 자기 요청 키의 nonce 로 사용자의 토큰을 받아 낼 수 있다.
  const deny = RP_GOOGLE_DENY;
  // 최종 검토 I-2(a): MODE3_OIDC_CLIENT_ID 를 직접 줘야 한다 — 없을 때 떨어지는 GOOGLE_CLIENT_ID(Mode 1 공유 ID)로는 뜨지 않는다.
  const explicitId = envStr('MODE3_OIDC_CLIENT_ID', null), sharedId = envStr('GOOGLE_CLIENT_ID', null);
  const why = !OIDC.enabled || explicitId === null ? 'MODE3_OIDC_CLIENT_ID 가 없다 — 래퍼 방식은 래퍼 전용 Google 클라이언트 ID 를 직접 줘야 한다(GOOGLE_CLIENT_ID 로 떨어지지 않는다)'
    : sharedId !== null && sharedId === explicitId ? 'MODE3_OIDC_CLIENT_ID 가 GOOGLE_CLIENT_ID(Mode 1 공유 ID)와 같다 — 래퍼는 전용 클라이언트 ID 가 필요하다'
    : WRAPPER_OIDC.redirectUri === null ? 'MODE3_OIDC_REDIRECT_URI 가 없다 — Google 에서 돌아올 주소'
    : deny.includes(OIDC.clientId) ? '서비스와 같은 Google 클라이언트 ID 를 쓴다 — 래퍼는 전용 클라이언트 ID 가 필요하다(MODE3_RP_GOOGLE_CLIENT_ID_DENY 에 든 값)'
    : idpRowMismatch() ? `MODE3_OIDC_PROVIDER·MODE3_OIDC_ISSUER·MODE3_OIDC_JWKS_URL 이 한 IdP 의 것이 아니다(${idpRowMismatch()}) — 허용 목록의 IdP 는 이름·issuer·JWKS 주소가 한 줄로만 온다` : null;
  if (why) { console.error(`[cia] 래퍼 방식으로 뜰 수 없다: ${why}`); process.exit(1); }
  console.log('[cia] 래퍼 방식(CIA_WRAPPER): Google ID 토큰으로 발급한다 — 계정·비밀번호·π_IdP 경로는 닫는다');
}
// zkWrapper 서버(mode3_zkwrapper.js 가 켠다 — 스펙 2026-11-20 zkwrapper §1·§4): 이 서버가 사용자 앱(브라우저 지갑)도 함께 낸다 — 사람이 여는 주소 하나에 홈·승인 창·발급 API 가 있다.
// 체인 읽기는 이 서버를 거치지 않는다(스펙 §5): 브라우저가 아래 두 주소의 노드를 직접 부른다. 기본은 이 서버가 쓰는 주소(한 머신 데모) — 브라우저에서 닿는 주소가 다르면 따로 준다.
const USER_APP = process.env.CIA_USER_APP === '1';
// 추적 기록 등록부(스펙 2026-11-26 ppid-account-trace): 응용 체인(첫 거울의 체인)에 있다. 주소가 없으면 꺼진 것이다 — 아무 경로도 바뀌지 않는다. 감사자 프로세스는 이 PC 의 것만(127.0.0.1) 부른다.
const TRACE_REGISTRY = (() => { const v = envStr('MODE3_TRACE_REGISTRY', null); return v && /^0x[0-9a-fA-F]{40}$/.test(v) && MIRROR_SPECS[0] ? ethers.getAddress(v) : null; })();
const TRACE_CHAIN = MIRROR_SPECS[0]?.chainStr ?? null;
// 추적 기록 전용(2026-11-26 사용자 결정): 래퍼 방식이고 등록부가 켜져 있으면 개봉은 추적 기록(체인의 요청 + 감사자 2-of-3)으로만 한다 —
// 발급 기록 방식의 개봉(/cia/open/*·/cia/openings)을 끄고, 발급 때 본 가명(auid_s·arid_s)을 계정에 남기지 않는다(기록 auidSLog 도, 화면 표시용 최신 값 lastAuidS·lastAridS·lastIssue 도).
// 남기면 이 서버가 체인의 거래(공개 입력의 auid_s)와 맞춰 혼자 열 수 있다. 등록부 없이 띄우면(TRACE=0) 2026-11-19 의 방식 그대로다.
// 한계: 이 서버는 발급 요청에서 uid 와 auid_s 를 함께 **본다** — 남기지 않는 것은 규칙이지 암호가 아니다(스펙 ppid-account-trace §7).
// 2026-12-25: 체인 쪽은 닫았다 — 거래에는 거래용 증명 π_tx 가 실리고 그 공개 입력에 auid_s·arid_s 가 없다(circuits/pi_tx.circom). 남겨도 체인의 거래와 값으로 맞출 수 없다.
const TRACE_ONLY = WRAPPER && Boolean(TRACE_REGISTRY);
const AUDITOR_URL = envStr('MODE3_AUDITOR_URL', 'http://127.0.0.1:5300').replace(/\/+$/, '');
const AUDITOR_TOKEN = envStr('MODE3_AUDITOR_TOKEN', '');   // 감사자와 나눠 갖는 토큰(없으면 감사자가 답하지 않는다 — 2026-11-26 검토 I-3). 값은 로그·응답에 내지 않는다
const auditorGet = (p) => fetch(`${AUDITOR_URL}${p}`, { headers: { 'X-Auditor-Token': AUDITOR_TOKEN }, signal: AbortSignal.timeout(4000) });
// 응답(부분 복호 + noteShare 거래)은 앞선 응답 뒤에 줄을 서므로 넉넉히 기다린다
const auditorPost = (p) => fetch(`${AUDITOR_URL}${p}`, { method: 'POST', headers: { 'X-Auditor-Token': AUDITOR_TOKEN }, signal: AbortSignal.timeout(30_000) });
// 감사자 페이지(/auditor, 2026-12-18 사용자 승인 "감사자별로 해줘"): 사람이 감사자 1·2·3 을 따로 눌러 응답시킨다. 비밀번호는 관리자 것과 따로다 — 없으면 감사자 API 가 503,
// 관리자 비밀번호와 같으면 역할이 섞이므로 켜지 않는다(503). 값은 로그·응답에 내지 않는다. 감사자 토큰(AUDITOR_TOKEN)은 이 서버 안에만 있다(브라우저로 나가지 않는다).
const AUDITOR_PAGE_SECRET = (() => {
  const v = envStr('MODE3_AUDITOR_PAGE_SECRET', null);
  if (v && ADMIN_SECRET && v === ADMIN_SECRET) { console.warn('[cia] MODE3_AUDITOR_PAGE_SECRET 가 관리자 비밀번호와 같아 감사자 페이지를 끈다(역할 분리)'); return null; }
  return v;
})();
// 감사자 키(pk_aud)는 이 서버가 **자기 노드**에서 한 번 읽어 설정으로 내려준다(검토 I-2) — 브라우저가 자기 RPC 가 준 키로 auid 를 잠그면, 그 노드가 제 키를 내밀어 auid 를 읽을 수 있다.
let TRACE_PK = null, tracePkBusy = null;
function loadTracePk() {
  if (!TRACE_REGISTRY || TRACE_PK || tracePkBusy) return;
  try { tracePkBusy = registryPk(traceRegistryAt(TRACE_REGISTRY, providerFor(TRACE_CHAIN))).then((pk) => { TRACE_PK = { x: pk.x.toString(), y: pk.y.toString() }; }).catch(() => {}).finally(() => { tracePkBusy = null; }); }
  catch { tracePkBusy = null; }
}
// 기동 뒤 읽힐 때까지 1초마다 다시 읽는다(노드가 늦게 뜨는 경우) — 읽히면 멈춘다
if (TRACE_REGISTRY) { const t = setInterval(() => { loadTracePk(); if (TRACE_PK) clearInterval(t); }, 1000); t.unref?.(); }
const APP_RPC_BROWSER = USER_APP ? envStr('MODE3_CHAIN_RPC_BROWSER', (MIRROR_SPECS[0] && CHAIN_RPCS.get(MIRROR_SPECS[0].chainStr)) || RPC_URL) : null;
const REV_RPC_BROWSER = USER_APP ? envStr('MODE3_REV_RPC_BROWSER', RPC_URL) : null;
if (USER_APP) {
  let why = null, u = null;
  try { u = new URL(PUBLIC_URL); } catch { why = `CIA_PUBLIC_URL 이 URL 이 아니다 — ${PUBLIC_URL}`; }
  const isIp = u && (/^\d+\.\d+\.\d+\.\d+$/.test(u.hostname) || u.hostname.includes(':'));
  if (!why && !WRAPPER) why = 'CIA_USER_APP 은 래퍼 방식(CIA_WRAPPER=1)에서만 쓴다 — mode3_zkwrapper.js 로 띄운다';
  // 패스키(WebAuthn)의 RP ID 제약 — passkey-web 정적 서버와 같은 규칙이다.
  if (!why && (isIp || (u.protocol !== 'https:' && u.hostname !== 'localhost'))) why = `공개 주소는 IP 가 아닌 호스트여야 하고 https 이거나 localhost 여야 한다(패스키) — ${PUBLIC_URL}`;
  if (!why) for (const [k, v] of [['MODE3_CHAIN_RPC_BROWSER', APP_RPC_BROWSER], ['MODE3_REV_RPC_BROWSER', REV_RPC_BROWSER]]) { try { if (!/^https?:$/.test(new URL(v).protocol)) throw new Error('x'); } catch { why = `${k} 는 http(s) 주소여야 한다 — ${v}`; } }
  if (!why && !userDistReady()) why = 'mode3/user/dist/user.js 가 없다 — npm run user:build 먼저';
  if (why) { console.error(`[cia] zkIdP(래퍼 방식) 서버로 뜰 수 없다: ${why}`); process.exit(1); }
}
// 패스키 가입(스펙 2026-11-20 passkey-google-signup G9): zkIdP 페이지의 "패스키로 로그인" 이 미등록 브라우저에서 계정을 스스로 만드는 길. 발급 정책이 key 이고
// Google(OIDC) 클라이언트 ID 와 돌아올 주소(MODE3_OIDC_REDIRECT_URI — 지갑 정적 서버의 /google-relay)가 모두 있을 때만 연다. 지갑 창이 이 주소들로 Google 에 다녀온다.
// C2(2026-11-22, 래퍼와 같은 약점): 그 ID 가 서비스의 ID 나 Mode 1 공유 ID(GOOGLE_CLIENT_ID)와 같으면 닫는다 — 같은 aud 면 악의적 서비스가 자기가 고른 nonce
// (공격자 패스키의 tag)로 피해자의 토큰을 받아, 피해자 Google 계정의 zkIdP 계정을 공격자 패스키로 먼저 만들 수 있다. 아이디·비밀번호 가입은 그대로다.
const SIGNUP_SHARED_ID = !OIDC.enabled ? null
  : RP_GOOGLE_DENY.includes(OIDC.clientId) ? '서비스와 같은 Google 클라이언트 ID(MODE3_RP_GOOGLE_CLIENT_ID_DENY 에 든 값)'
  : envStr('GOOGLE_CLIENT_ID', null) === OIDC.clientId ? 'Mode 1 공유 클라이언트 ID(GOOGLE_CLIENT_ID)와 같은 ID' : null;
const OIDC_SIGNUP = !WRAPPER && ISSUE_AUTH === 'key' && OIDC.enabled && envStr('MODE3_OIDC_REDIRECT_URI', null) !== null && SIGNUP_SHARED_ID === null
  ? { authorizeUrl: envStr('MODE3_OIDC_AUTHORIZE_URL', 'https://accounts.google.com/o/oauth2/v2/auth'), redirectUri: envStr('MODE3_OIDC_REDIRECT_URI', null) } : null;
if (!WRAPPER && ISSUE_AUTH === 'key' && envStr('MODE3_OIDC_REDIRECT_URI', null) !== null && SIGNUP_SHARED_ID !== null) console.warn(`[cia] 패스키 가입 꺼짐: ${SIGNUP_SHARED_ID}를 쓴다 — 패스키 가입에는 zkIdP 전용 클라이언트 ID 가 필요하다(아이디·비밀번호 가입은 그대로)`);
if (OIDC_SIGNUP) console.log(`[cia] 패스키 가입 켜짐: Google 로 확인한 이메일이 아이디가 된다(돌아올 주소 ${OIDC_SIGNUP.redirectUri})`);
// 수정 라운드 1: 0 이하(파싱 실패 포함)는 "코드가 즉시 만료"라는 조용한 오설정이 되므로 경고 뒤 기본값(5분)으로 떨어진다.
const CODE_TTL_MS = (() => {
  const raw = process.env.CIA_CODE_TTL_MS;
  if (raw === undefined || raw === '') return 5 * 60_000;
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) { console.warn(`[cia] CIA_CODE_TTL_MS="${raw}" 는 양수가 아니다 — 기본값(5분)을 쓴다`); return 5 * 60_000; }
  return n;
})();

// ---- 키 ----
// EdDSA-Poseidon(credential 서명)과 secp256k1(root 게시) 둘. 파일은 0600.
let eddsa, poseidon, F;
let ciaPrv;        // Buffer 32 — signPoseidon 이 요구하는 형식
let ciaPub;        // [Ax, Ay]
let ethWallet;     // ethers.Wallet
let idTokenKey;    // KeyObject(P-256 개인키) — ID 토큰 ES256 서명(2026-11-09)
let idTokenJwk;    // 공개 JWK(+kid·use·alg) — /.well-known/jwks.json

function loadOrCreateKeys() {
  let keys = readJson(KEYS_FILE, null);
  if (!keys) {
    keys = { eddsaPrv: randomBytes(32).toString('hex'), ethPrv: ethers.Wallet.createRandom().privateKey };
    writeJsonAtomic(KEYS_FILE, keys, 0o600);
  }
  // ID 토큰 키(2026-11-09 Phase 1): 기존 키 파일에 없으면 여기서 더한다 — EdDSA·ETH 키는 그대로라 재배포 연쇄가 없다.
  if (!keys.idTokenJwk) {
    keys = { ...keys, idTokenJwk: generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ format: 'jwk' }) };
    writeJsonAtomic(KEYS_FILE, keys, 0o600);
  }
  idTokenKey = createPrivateKey({ key: keys.idTokenJwk, format: 'jwk' });
  const { d: _d, ...pub } = keys.idTokenJwk;   // 공개 부분만 — d 는 절대 내보내지 않는다
  idTokenJwk = { ...pub, kid: createHash('sha256').update(`${pub.x}.${pub.y}`).digest('hex').slice(0, 16), use: 'sig', alg: 'ES256' };
  ciaPrv = Buffer.from(keys.eddsaPrv, 'hex');
  ciaPub = eddsa.prv2pub(ciaPrv);
  const ethPrv = process.env.CIA_ETH_PRIVATE_KEY || keys.ethPrv;   // 테스트는 배포한 로그와 맞는 키를 주입한다
  // ethers 의 250ms eth_blockNumber 캐시를 끈다(RP·지갑과 같이). /cia/state·readChain 이 항상 최신 값을 보게
  // 한다. headOf() 가 쓰는 체인별 provider(providerFor)도 같은 옵션으로 만든다 — 그래야 race 테스트의
  // eth_blockNumber 게이트가 결정적으로 걸린다(캐시가 있으면 조회가 캐시에 합류해 게이트를 건너뛸 수 있다).
  ethWallet = new ethers.Wallet(ethPrv, new ethers.JsonRpcProvider(RPC_URL, undefined, { cacheTimeout: -1 }));
}

// ---- 상태 ----
// accounts:  uid → { auid(10진 — Poseidon(T_AUID2, s_u), V11 D4), disabled, slot, tampered, creds, receipt, slotRetired,
//                    profile?:{ name, updatedAt } }   (attrs 없음 — D15. profile.name 은 2026-11-09 부터: 사용자가 붙여 넣는 속성 커밋먼트 C_attr —
//                    IdP 에는 불투명한 문자열이다 — 2026-11-11 부터 ID 토큰에 싣지 않는다(RP 로 가지 않음). 속성·blind 는 속성 도구 페이지에만 있다.)
//            (등록 키 pk_u 는 2026-11-13 에 없앴다 — 스펙 2026-11-12 no-pk-u. 등록됨의 표지는 auid 다)
//            creds 중 revoked:false 는 하나뿐(사용자당 활성 자격증명 하나, 2026-09-21 §3.1).
// rps:       arid → { name, origin, pk_service, X_svc, x_AA, pk_trace, status, requestedAt, decidedAt }   (2026-09-16 §3)
// openings:  [ { id, arid, PPID, auid_s, key, account, allowAgent, max_height, chainid, status, requestedAt, decidedAt,
//                uid|null, resolved } ]   영구 감사 기록(§6). uid·resolved 는 approved 에만 의미 있다.
//            2026-11-19(스펙 trace-without-tag): 태그·복호 재료(c1·c2·D_svc)는 없다 — 재요청 대조는 key = H(arid, PPID, auid_s) 가 맡는다. 태그 시절의 옛 항목에는 auid_s 가 없다
// registry:  { depth, next, leaves: {"<index>": "<leaf>"(10진)}, pendingSlots: [{index, leaf}] }   사용자 자격증명 등록부(V9, 2026-10-01 §3)
// V10(2026-10-02): accounts[uid].receipt(마지막 폐기 접수증 또는 null)·slotRetired(대기열로 영구 은퇴된 슬롯이면 true),
//            lastPublication = { regRoot, epoch, hIdx, hSlots, sig, txHash } (마지막 성공 게시 — 거울 릴레이용. 2026-12-07 부터 등록부 root 만)
//            signedEpochMax = 서명한 가장 큰 epoch(게시 성공 여부 무관, 2026-10-02 최종 리뷰 I-2) — 다음 게시는 이보다 큰 epoch 를 쓴다
// epoch   (폐기 트리·거울 세션 상한·세션 기록은 2026-12-07 RCL 제거로 없다)
// 버전·이행은 lib/mode3_cia_state.js (v15, 2026-12-07).
const STATE_VERSION = CIA_STATE_VERSION;
let state;
let registry;        // 등록부(설계 2026-10-01 §3) — state.registry.leaves 에서 복원
function defaultState() { return defaultCiaState(); }
function persist() { writeJsonAtomic(STATE_FILE, state, 0o600); }

async function readChain() {
  const log = new ethers.Contract(LOG_ADDRESS, MODE3_LOG_ABI, ethWallet);
  const [regRoot, epoch] = await Promise.all([log.regRoot(), log.epoch()]);
  return { onchainRegRoot: BigInt(regRoot), onchainEpoch: Number(epoch) };
}
// 로컬 게시 기록을 온체인 (regRoot, epoch) 과 대조한다. 기동 시와 게시 직전 둘 다 이 함수를 쓴다 — 기동 때 RPC 가 죽어 대조를
// 건너뛰었거나 IdP 가 켜진 채로 로그가 재배포된 경우를 게시 직전 대조가 잡는다(2026-09-12 리뷰 반영).
//   - 게시 tx 는 성공했는데 persist() 전에 죽은 경우: epoch 은 컨트랙트를 진실로 삼아 따라잡고, 로컬 등록부가 체인과 같으면
//     이미 실린 pendingSlots 를 걷어낸다(다시 올려도 무해하지만 걷어내는 쪽이 정확하다).
// (2026-12-07 RCL 제거 전에는 폐기 트리의 "게시된 접두사" 를 온체인 root 와 맞춰 보고, 어느 접두사도 맞지 않으면 기동·게시를 거부했다.
//  폐기 트리가 없어져 그 판단도 없다 — 등록부는 아래처럼 전 칸을 다시 싣는 복구 길이 있다.)
//
// 등록부(V9) 쪽 대조(fullRegistryRebuild). registry.root() 는 "아직 게시 안 된
// pendingSlots 까지 포함한" 전체 현재 상태라서, 게시 직전(publishNow 안)에는 onchainRegRoot 와 다른 것이
// **정상**이다 — 로컬이 pendingSlots 만큼만 앞서 있을 뿐이다. 그때는 손대지 않는다: pendingSlots 가 이미
// 정확히 그 칸들이다(2026-10-01 리뷰 2차) — 여기서 "지금 non-zero 인 칸 전부" 를 섞으면(1차 수정의 실수)
// 사용자가 N 명이면 매 게시마다 N 칸이 전부 실려 가스·SlotUpdated 양이 가입자 수에 비례해 버린다. IdP 키만
// 게시할 수 있으므로 런타임에 "로컬 − pendingSlots" 와 체인이 달라지는 경우는 보통 기동 호출
// (fullRegistryRebuild: true)이 잡지만, RPC 가 안 떠 기동 대조 자체를 건너뛰었거나(아래 loadState 의
// chain === null 분기) IdP 가 켜진 채로 로그가 같은 주소로 재배포된 경우는 기동 호출을 거치지 않으므로
// pendingSlots 가 그 순간 비어 있지 않으면 놓칠 수 있다 — epochDiverged 를 추가 신호로 쓰는 이유다(2026-10-01
// 리뷰 3차, 아래). pendingSlots 가 비어 있는데도 불일치하면(기동이든 런타임이든) 설명할 길이 없는 진짜
// 어긋남이므로 마찬가지로 0..next-1 전부(설계 §3.4, 비어 있어 0 인 칸 포함)를 다시 내보낸다 — 지갑은
// SlotUpdated 를 순서대로 재생해 root 를 맞추므로 중복은 무해하다.
async function reconcileWithChain({ onchainRegRoot, onchainEpoch }, { fullRegistryRebuild = false } = {}) {
  let changed = false;
  // epoch 은 이 함수의 따라잡기 줄(바로 아래)과 publishNow() 의 tx.wait() 뒤에서만 바뀐다 — 정상 런타임이면
  // 항상 state.epoch === onchainEpoch 다. 어긋나면(재배포는 <, 옛 백업 복원은 >) 등록부 쪽도 진짜 어긋났다는
  // 신호로 쓴다(2026-10-01 리뷰 3차) — 드문 경우라 비용은 전 칸 재발행 한 번뿐이다.
  const epochDiverged = onchainEpoch !== state.epoch;
  if (onchainEpoch > state.epoch) {
    console.warn(`[cia] 상태 파일 epoch(${state.epoch})가 체인 epoch(${onchainEpoch})보다 뒤처져 있어 맞춘다`);
    state.epoch = onchainEpoch;
    changed = true;
  }
  if (registry.root() === onchainRegRoot) {
    if (state.registry.pendingSlots.length) { state.registry.pendingSlots = []; changed = true; }
  } else if (fullRegistryRebuild || epochDiverged || state.registry.pendingSlots.length === 0) {
    state.registry.pendingSlots = Array.from({ length: state.registry.next }, (_, i) => ({ index: i, leaf: registry.leafAt(i).toString() }));
    changed = true;
  } else {
    // 로컬이 pendingSlots 만큼만 앞서 있다 — 게시 직전의 정상 상태. 할 일 없음(이미 정확히 그 칸들이다).
  }
  if (changed) persist();
}

async function loadState() {
  state = readJson(STATE_FILE, defaultState());
  let migrated;
  try { migrated = migrateCiaState(state); }
  catch (e) {
    console.error(`[cia] 기동 거부: ${e.message}. V11(2026-10-12)은 옛 상태를 이행하지 않는다 — 재시연 세트(로그·거울 재배포 → 상태 파일 새로)로 새로 시작할 것.`);
    process.exit(1);
  }
  state = migrated.state;
  for (const n of migrated.notes) console.warn(`[cia] 상태 파일 이행 ${n}`);
  // 최종 리뷰 I4: 스키마는 지갑이 C_u 에 넣는 속성의 공통 인코딩 규칙이라, 바뀌면 이미 발급된 C_u 의 의미가 달라진다 —
  // 그래서 바뀐 스키마로는 뜨지 않는다(다시 인코딩할 길이 없다 — 지갑 쪽 상태). 해시가 없는 파일(이 필드 이전 또는
  // v10 이행)은 지금 스키마를 기록한다.
  let schemaHashRecorded = false;
  if (state.attrSchemaHash === null) { state.attrSchemaHash = ATTR_SCHEMA_HASH; schemaHashRecorded = true; }
  else if (state.attrSchemaHash !== ATTR_SCHEMA_HASH) {
    console.error(`[cia] 기동 거부: 속성 스키마가 바뀌었다(저장 ${state.attrSchemaHash} ≠ 현재 ${ATTR_SCHEMA_HASH}) — 다시 인코딩할 길이 없다(지갑 쪽 상태). ` +
      `스키마를 되돌리거나(CIA_ATTR_SCHEMA_FILE) 상태 파일을 새로 시작할 것.`);
    process.exit(1);
  }
  // 데모 시드(Task 10, 2026-10-22): CIA_DEMO_ACCOUNTS=1 일 때만 기동 때 DEMO_ACCOUNTS(testuser·alice)를 상태에 넣는다 — 가입 전용
  // 데모(§8 리셋 스크립트)에서는 꺼 둔다. 이미 있으면(재시작) 건드리지 않는다 — pwHash 를 매번 새로 만들지 않는다.
  let seeded = false;
  if (DEMO_SEED) {
    for (const [name, a] of Object.entries(DEMO_ACCOUNTS)) {
      const existing = state.accounts[a.uid];
      // 아이디 가입(2026-11-03): 시드 계정도 이름(testuser·alice)을 아이디로 받는다 — 이미 다른 계정이 그 아이디를 썼으면 uid 로만 로그인한다.
      const loginId = state.loginIds[name] && state.loginIds[name] !== a.uid ? null : name;
      if (!existing) {
        state.accounts[a.uid] = newAccountRecord({ ...newPw(a.password), loginId });
        if (loginId) state.loginIds[name] = a.uid;
        seeded = true;
      } else if (!existing.pwHash) {
        // 수정 라운드 1: 이 필드 이전에 만들어진(또는 손으로 적은) 시드 계정 — 등록 상태(auid·slot·creds 등)는 그대로 두고 비밀번호만 채운다.
        Object.assign(existing, newPw(a.password));
        seeded = true;
      }
      // 리뷰(2026-11-03) I-2: 이 필드 이전 상태 파일의 시드 계정에도 아이디(testuser·alice)를 채운다 — 없으면 /user 에서 이름으로 로그인할 수 없다.
      if (existing && existing.loginId == null && loginId) { existing.loginId = loginId; state.loginIds[name] = a.uid; seeded = true; }
    }
  }
  // 체인은 첫 persist() 바로 앞에서 읽는다 — 아래 "상태 파일 유실" 거부가 그 자리에 새 상태 파일을 써 두지 않게(백업을 그 경로로
  // 되돌릴 때 빈 파일이 덮여 있지 않게). 다른 기동 거부(옛 상태 버전·속성 스키마)의 순서는 그대로다. 읽은 값은 뒤의 기동 대조가 쓴다.
  let chain = null;
  if (LOG_ADDRESS) {
    try { chain = await readChain(); }
    catch (e) { console.warn(`[cia] 기동 시 체인 확인 실패, root 대조 없이 계속 진행: ${e.message}`); }
    // 상태 파일 유실(2026-12-07 RCL 제거 뒤 검토 결정): 한 번도 게시하지 않았고 등록부도 빈 상태인데 로그에는 게시 기록이 있으면 기동하지 않는다 —
    // 그대로 게시하면 서명한 regRoot 가 체인의 SlotUpdated 재생 결과와 달라 전원이 막힌다. (전에는 폐기 트리 대조가 이 경우를 잡았다.)
    // 빈 상태 + 새 로그(epoch 0)는 그대로 뜨고, 비어 있지 않은 상태 + 재배포한 로그는 아래 대조가 전 칸을 다시 싣는다. 게시 경로에는 두지 않는다.
    // 판정에 쓰는 칸(epoch·registry.next·signedEpochMax·lastPublication)은 위의 스키마 기록·데모 시드도, 아래 리프 채움도 바꾸지 않는다.
    const neverPublished = state.epoch === 0 && state.registry.next === 0 && !(state.signedEpochMax > 0) && state.lastPublication === null;
    if (chain && neverPublished && chain.onchainEpoch > 0) {
      console.error(`[cia] 기동 거부: 상태 파일이 비어 있는데 로그(${LOG_ADDRESS})에는 게시 기록이 있다(온체인 epoch ${chain.onchainEpoch}) — ` +
        `상태 파일이 유실됐거나 다른 로그를 가리킨다. CIA_STATE_FILE 과 CIA_LOG_ADDRESS 를 확인할 것`);
      process.exit(1);
    }
  }
  registry = await createRegistryTree(state.registry.depth);
  for (const [i, leaf] of Object.entries(state.registry.leaves)) registry.set(Number(i), BigInt(leaf));
  if (migrated.notes.length || schemaHashRecorded || seeded) persist();
  // 손으로 만든 상태 파일 방어(리프 비어 있는 슬롯 채움): 활성 자격증명의 리프를 채운다 — Poseidon 이 비동기라 이행 함수가 못 한다.
  let filled = 0;
  for (const [uid, acct] of Object.entries(state.accounts)) {
    const cur = activeCred(uid);
    if (!cur || !Number.isInteger(acct.slot) || state.registry.leaves[acct.slot] !== undefined) continue;
    const leaf = await registryLeaf(BigInt(acct.auid), BigInt(cur.Cf_u));
    setSlot(uid, leaf); filled++;
  }
  if (filled) { console.warn(`[cia] 등록부: 활성 자격증명 ${filled}개의 슬롯을 채웠다 — 다음 게시에 나간다`); persist(); }
  // 기동 시 대조(체인은 위에서 읽었다). RPC 가 아직 안 떠 있으면 대조 없이 기동한다 — 발급은 headOf() 가 503 을 내거나
  // (CIA_CHAIN_RPCS 도 없어 허용 목록이 비어 있으면) chainid 허용 목록 검사에서 503 을 내고,
  // 게시는 게시 직전 대조에서 다시 확인된다.
  if (chain) await reconcileWithChain(chain, { fullRegistryRebuild: true });
  try { selfChainId = (await ethWallet.provider.getNetwork()).chainId.toString(); }
  catch (e) { console.warn(`[cia] 기동 시 chainId 를 읽지 못했다 — health 의 chain.id 가 비고, CIA_CHAIN_RPCS 가 없으면 발급은 503: ${e.message}`); }
  if (CHAIN_RPCS.size === 0 && selfChainId) CHAIN_RPCS.set(selfChainId, RPC_URL);
  // 백로그(등록부 pendingSlots)가 남아 있으면 게시를 한 번 자동으로 시도한다 — 이행이나 리프 채움이
  // 없었어도 마찬가지다: setSlot+persist() 뒤 게시가 성공하기 전에 죽으면 리프는 이미 저장돼 있어 migrated.notes·filled
  // 가 둘 다 0 이지만 pendingSlots 는 남는다(2026-10-01 리뷰 Important 1) — 이행만 조건으로 두면 그 백로그가 다음
  // 하트비트까지(꺼져 있으면 영영) 게시되지 않아, 폐기된 자격증명이 체인에서는 계속 유효한 것으로 보인다.
  // RPC 가 아직 없으면(또는 다른 이유로 게시가 실패하면) 경고만 남긴다 — 기동 자체는 막지 않는다.
  if (state.registry.pendingSlots.length > 0 || migrated.notes.length || filled) {
    try {
      const r = await publishNow();
      if (r.published) console.log(`[cia] 이행 뒤 자동 게시: epoch ${r.epoch}, 슬롯 ${r.slots ?? 0}개`);
      else console.log('[cia] 이행 뒤 자동 게시: 게시할 것이 없어 건너뜀');
    } catch (e) {
      console.warn(`[cia] 이행 뒤 자동 게시 실패(${e.message}) — 등록부 pendingSlots ${state.registry.pendingSlots.length}개가 남아 있다. ` +
        `체인이 준비되면 /cia/publish 를 수동으로 호출할 것.`);
    }
  }
}

// ---- 유틸 ----
const S = (o) => ({ x: F.toObject(o[0]).toString(), y: F.toObject(o[1]).toString() });
const isDec = (v) => typeof v === 'string' && /^[0-9]+$/.test(v);
const isPt = (p) => p && isDec(p.x) && isDec(p.y);
function secretMatches(a, b) {
  const A = Buffer.from(a), B = Buffer.from(b);
  return A.length === B.length && timingSafeEqual(A, B);
}
// 계정 비밀번호(Task 10, 스펙 §3.1). scrypt(N=16384, r=8, p=1) — 보안 리뷰(2026-10-23)로 브리프·스펙의 sha256(salt‖pwd) 대신
// Node 내장 KDF 로 바꿨다(별도 의존성 없음). pwAlgo 를 계정에 같이 적어 두어 나중에 다른 알고리즘으로 옮길 길을 남긴다.
// 비밀번호·salt·해시는 로그에 남기지 않는다.
const hashPw = (saltHex, pwd) => scryptSync(String(pwd), Buffer.from(saltHex, 'hex'), 32, { N: 16384, r: 8, p: 1 }).toString('hex');
const newPw = (pwd) => { const pwSalt = randomBytes(16).toString('hex'); return { pwSalt, pwHash: hashPw(pwSalt, pwd), pwAlgo: 'scrypt' }; };
// 수정 라운드 1: pwAlgo 가 'scrypt' 가 아니면(알고리즘을 옮긴 뒤의 다른 값, 또는 손상) 거절 — hashPw 는 scrypt 전용이라
// 다른 알고리즘의 pwHash 와 비교해 봐야 의미가 없다. secretMatches 를 재사용해 길이·timingSafeEqual 중복을 없앤다.
const pwOk = (acct, pwd) => Boolean(acct?.pwHash) && acct.pwAlgo === 'scrypt' && typeof pwd === 'string' && secretMatches(acct.pwHash, hashPw(acct.pwSalt, pwd));
/** 계정 레코드 공통 스캐폴드(수정 라운드 1 — 가입/시드/등록 세 곳의 리터럴을 하나로). 비밀번호 없이 만들면(OIDC 선등록)
 *  pwSalt·pwHash·pwAlgo 가 전부 null — pwOk 는 pwAlgo 검사로 자연히 거절한다. */
function newAccountRecord({ pwSalt = null, pwHash = null, pwAlgo = null, auid = null, slot = null, provider = 'demo', loginId = null } = {}) {
  return { pwSalt, pwHash, pwAlgo, createdAt: new Date().toISOString(), auid, slot, provider, loginId, tampered: false, disabled: false, creds: [], receipt: null, slotRetired: false, lastAuidS: null };
}
// ---- 사용자 요청 인증: π_IdP(ctx·tag) — 스펙 2026-11-12 no-pk-u §3.2 ----
// 경로(/cia/register·/cia/slot·/cia/issue·/cia/user/login_proof)가 함께 쓴다(/cia/revoke scope=session 은 2026-12-07 RCL 제거로 없어졌다). IdP 는 사용자 키를 갖지 않는다 — 지갑은 "이 계정 auid 의 s_u 를 안다" 는
// 증명을 요청마다 내고, 그 증명은 tag = Poseidon(T_TAG, s_u, ctx) 로 요청에 묶인다. ctx 는 호출자가 요청 필드에서 **스스로 계산해** 넘긴다(지갑이 보낸 ctx 는
// 받지 않는다). 공개 입력도 여기서 조립한다: uid·auid 는 호출자가 정한 값(계정·DB — 등록 경로만 요청의 auid), 나머지는 요청의 점·값과 계산한 ctx.
// 성공 { cupt, cspt, auidS, mh, tag }(점·bigint), 실패 { error: { status, body } }. 발급이 아닌 요청의 C_u·C_s·auid_s 는 버릴 값이다 — 호출자는 저장하지 않는다.
// tag·증명 값은 로그에 남기지 않는다.
const AUTH_FIELDS = 'auid_s, C_u_pt{x,y}, C_s_pt{x,y}, max_height, tag, proof_idp';
async function checkIdpAuth({ uid, auid, ctx, body }) {
  const fail = (status, b) => ({ error: { status, body: b } });
  const { auid_s, C_u_pt, C_s_pt, max_height, tag, proof_idp } = body ?? {};
  if (!isDec(auid_s) || !isPt(C_u_pt) || !isPt(C_s_pt) || !isDec(max_height) || !isDec(tag) || !proof_idp || typeof proof_idp !== 'object' || Array.isArray(proof_idp)) return fail(400, { error: `${AUTH_FIELDS} required` });
  const mh = BigInt(max_height), auidS = BigInt(auid_s), tagV = BigInt(tag);
  if (mh >= (1n << 64n)) return fail(400, { error: 'max_height must be < 2^64' });
  if (auidS >= F.p || tagV >= F.p) return fail(400, { error: 'auid_s and tag must be field elements (< p)' });
  const cupt = pointFromStrings(C_u_pt), cspt = pointFromStrings(C_s_pt);
  if (!(await isValidPoint(cupt))) return fail(400, { error: 'C_u_pt is not a valid subgroup point' });
  if (!(await isValidPoint(cspt))) return fail(400, { error: 'C_s_pt is not a valid subgroup point' });
  let vk;
  // 리뷰 S4: 응답에는 고정 사유만 — 절대경로·ENOENT 는 지갑을 거쳐 페이지까지 가므로 서버 로그에만 남긴다.
  try { vk = await loadIdpVkey(IDP_VKEY); } catch (e) { console.error(`[cia] π_IdP vkey 를 읽지 못했다: ${e.message}`); return fail(503, { error: 'idp_vkey_unavailable', reason: 'idp_vkey_unavailable' }); }
  let pub;
  try { pub = idpPublicSignals({ uid: BigInt(uid), auid: BigInt(auid), auid_s: auidS, C_u_pt: cupt, C_s_pt: cspt, max_height: mh, ctx, tag: tagV }); }
  catch { return fail(400, { error: 'bad idp proof', reason: 'bad_idp_proof' }); }   // uid ≥ 2^250 같은 범위 밖 — 증명이 있을 수 없다
  if (!(await verifyIdp(vk, pub, proof_idp))) return fail(400, { error: 'bad idp proof', reason: 'bad_idp_proof' });
  return { cupt, cspt, auidS, mh, tag: tagV };
}
// 아이디 가입(2026-11-03, /user 페이지 재구성): 사용자가 정하는 로그인 아이디. 프로토콜의 uid 는 그대로 IdP 내부 번호(가입 때 배정)이고,
// 아이디는 로그인 폼에서 uid 를 찾는 열쇠일 뿐이다 — 대소문자를 가리지 않고(색인 키는 소문자) 계정당 하나, 바꿀 수 없다.
// 리뷰(2026-11-03) I-1: 숫자만으로 된 아이디는 금지한다 — 허용하면 남의 uid("12345")로 가입해 그 계정의 uid 로그인을 가릴 수 있다(색인이 먼저 이긴다).
const LOGIN_ID_RE = /^(?!\d+$)[a-z0-9][a-z0-9._-]{2,31}$/i;
const loginIdKey = (id) => id.toLowerCase();
/** 로그인 입력 한 칸의 해석(리뷰 I-1·I-2 공통): 아이디 색인 → 없으면 10진 uid. /cia/user/login 과 /cia/auth/code 가 같은 규칙을 쓴다. 숫자만인 아이디는 가입이 막혀 두 이름공간이 겹치지 않는다. */
/** 색인·계정 맵은 JSON 객체라 'constructor'·'__proto__' 같은 키가 프로토타입 속성에 걸린다(리뷰 A-Minor) — 자기 속성만 본다. */
const own = (o, k) => Object.prototype.hasOwnProperty.call(o ?? {}, k);
const resolveLogin = (id) => uidByLoginId(id) ?? (isDec(id) ? id : null);
const uidByLoginId = (id) => (typeof id === 'string' && LOGIN_ID_RE.test(id) && own(state.loginIds, loginIdKey(id)) ? state.loginIds[loginIdKey(id)] : null);
function requireAdmin(req, res, next) {
  // 리뷰 E-I1(2026-11-03): 데모(ADMIN_OPEN)에서도 상태를 바꾸는 요청은 헤더(자리표시 'open' 이라도)가 있어야 한다 — 교차 사이트 폼 POST 는
  // 사용자 지정 헤더를 실을 수 없으므로 CSRF 로 승인·게시가 눌리지 않는다. 목록 GET 은 그대로 헤더 없이 연다(관리자 페이지·데모 스크립트 호환).
  if (ADMIN_OPEN) {
    if (req.method !== 'GET' && typeof req.get('X-CIA-Admin-Secret') !== 'string') return res.status(401).json({ error: 'unauthorized', reason: 'admin_header_required' });
    return next();
  }
  if (!ADMIN_SECRET) return res.status(503).json({ error: 'admin endpoints disabled: CIA_ADMIN_SECRET is not configured', reason: 'admin_secret_required' });
  const p = req.get('X-CIA-Admin-Secret');
  if (typeof p !== 'string' || !secretMatches(p, ADMIN_SECRET)) return res.status(401).json({ error: 'unauthorized', reason: 'admin_unauthorized' });
  next();
}
async function headHeight() {
  if (!LOG_ADDRESS) throw Object.assign(new Error('CIA_LOG_ADDRESS not configured'), { status: 503 });
  try {
    return BigInt(await ethWallet.provider.getBlockNumber());
  } catch {
    // RPC 가 안 뜬 상태면 fail-closed — CIA_LOG_ADDRESS 미설정과 같은 취급(503)으로 통일한다.
    throw Object.assign(new Error('chain unavailable'), { status: 503 });
  }
}
function providerFor(chainStr) {
  if (!chainProviders.has(chainStr)) chainProviders.set(chainStr, new ethers.JsonRpcProvider(CHAIN_RPCS.get(chainStr), undefined, { cacheTimeout: -1 }));
  return chainProviders.get(chainStr);
}
/** 그 체인의 헤드. 발급 직전의 체인 가용성 확인(fail-closed, 기반 설계 §2.1)을 겸한다 — 못 읽으면 503. */
async function headOf(chainStr) {
  if (!LOG_ADDRESS) throw Object.assign(new Error('CIA_LOG_ADDRESS not configured'), { status: 503 });
  if (!CHAIN_RPCS.has(chainStr)) throw Object.assign(new Error(`bad chainid ${chainStr}: allowed ${[...CHAIN_RPCS.keys()].join(',')}`), { status: 400 });
  try { return BigInt(await providerFor(chainStr).getBlockNumber()); }
  catch { throw Object.assign(new Error('chain head unavailable'), { status: 503, reason: 'chain_unavailable' }); }   // reason(2026-12-19 점검 C#2): 승인 창이 "체인에 연결할 수 없습니다" 를 보인다
}
/** 경로 밖으로 던져진 실패의 사유(2026-12-19 점검 C#2·C#6): 던진 쪽이 정한 reason, 없으면 체인에 닿지 못한 것(503·ethers 의 연결·서버 오류)은 chain_unavailable, 그 밖은 internal. */
const failReason = (e) => e?.reason ?? (e?.status === 503 || ['NETWORK_ERROR', 'SERVER_ERROR'].includes(e?.code) ? 'chain_unavailable' : 'internal');
// 등록부 로그·거울의 되돌림 이름(셀프 피드백 4차 O22) — 컨트랙트(contracts/Mode3Log.sol·Mode3Mirror.sol)의 오류를 모두 담는다(MODE3_LOG_ABI 에는 일부만 있다)
const CHAIN_ERRORS = new ethers.Interface(['error EpochNotIncreasing(uint64 got, uint64 have)', 'error BadSignature()', 'error LengthMismatch()', 'error PendingRevocationNotApplied(uint32 slot)', 'error SlotIsRetired(uint32 slot)']);
const revertNameOf = (e) => { if (e?.revert?.name) return e.revert.name; const d = typeof e?.data === 'string' ? e.data : typeof e?.info?.error?.data === 'string' ? e.info.error.data : null; if (!d || d.length < 10) return 'unknown'; try { return CHAIN_ERRORS.parseError(d)?.name ?? 'unknown'; } catch { return 'unknown'; } };
/** 게시·거울 거래의 실패 사유(O22): 상한을 넘겨 풀에 남은 거래 → publish_pending, 가스 추정(또는 블록)에서 되돌려짐 → publish_reverted + 되돌림 이름, 그 밖은 failReason. */
function publishFailOf(e) {
  if (e?.pendingTx) return { reason: 'publish_pending' };
  if (e?.code === 'CALL_EXCEPTION') return { reason: 'publish_reverted', revertName: revertNameOf(e) };
  return { reason: failReason(e) };
}
// 마지막 게시 실패(O21) — 메모리. 게시가 성공하면 지운다. /cia/state 가 싣고 관리자 "등록부 게시" 카드가 한 줄로 보인다
let lastPublishError = null;
// 탐색기 주소(O20): 응용 체인(계정·거울·추적 기록 — MODE3_EXPLORER_URL)과 등록부 체인(캐노니컬 로그 — MODE3_REGISTRY_EXPLORER_URL). 시작 스크립트가 :4000·:4001 을 넘긴다
const explorerOf = (v) => { const s = String(v ?? '').replace(/\/+$/, ''); return /^https?:\/\/[^\s/]+/.test(s) ? s : null; };
const EXPLORERS = { app: explorerOf(process.env.MODE3_EXPLORER_URL), registry: explorerOf(process.env.MODE3_REGISTRY_EXPLORER_URL) };
function notePublishError(e) { lastPublishError = { at: new Date().toISOString(), ...publishFailOf(e), ...(e?.pendingTx ? { pendingTx: e.pendingTx } : {}) }; }
/** 폐기·바꿔치기·되돌리기·속성 저장의 답에 싣는 게시 결과(O21): 게시했으면 그 거래, 게시할 것이 없었으면 publishSkipped, 실패했으면 사유와 풀에 남은 거래. */
const publishInfo = (pub, tried = true) => ({ published: Boolean(pub.published), ...(pub.txHash ? { publishTx: pub.txHash } : {}),
  ...(!tried || (!pub.published && !pub.error) ? { publishSkipped: true } : {}), ...(pub.error ? { publishReason: pub.reason ?? 'internal', ...(pub.revertName ? { revertName: pub.revertName } : {}), ...(pub.pendingTx ? { pendingTx: pub.pendingTx } : {}) } : {}) });
/** 사용자당 활성 자격증명 하나(설계 §3.1). 없으면 null. */
function activeCred(uid) {
  return (state.accounts[uid]?.creds ?? []).find((c) => !c.revoked) ?? null;
}
/** 등록부 슬롯 갱신(설계 2026-10-01 §3.2). leaf 0 = 비움. 다음 게시(pendingSlots)에 실린다 — 호출자가 persist·publish 한다. */
function setSlot(uid, leaf) {
  const acct = state.accounts[uid];
  if (!Number.isInteger(acct?.slot)) throw new Error(`setSlot: ${uid} 에 슬롯이 없다`);
  const v = BigInt(leaf);
  registry.set(acct.slot, v);
  if (v === 0n) delete state.registry.leaves[acct.slot]; else state.registry.leaves[acct.slot] = v.toString();
  state.registry.pendingSlots.push({ index: acct.slot, leaf: v.toString() });
}
/** 등록부가 바뀐 직후의 즉시 게시. 실패해도 상태는 유지하고 pendingSlots 가 남아 하트비트가 재시도한다(§3.3).
 *  이미 다른 게시가 진행 중이면(publishing) 그 promise 를 먼저 기다린 뒤 한 번 더 시도한다(2026-10-01 최종 리뷰
 *  A2) — publishNow 를 바로 불러 409 를 맞고 그대로 { published: false } 를 돌려주면, 그 사이 들어온 이 호출의
 *  슬롯·폐기 변경은 (먼저 끝난 게시의 스냅샷에 이미 끼어 있지 않은 한) pendingSlots/pending 에만 남아 다음
 *  하트비트 — 꺼져 있으면 사실상 다음 변경 — 까지 게시되지 않는다. 기다렸다 다시 부르면 그 백로그를 이 호출이
 *  그대로 집어간다. */
async function publishSafely() {
  try { return await publishNow({ wait: true }); }
  catch (e) {
    // 상한을 넘긴 게시(후속 검토 I-1·M-1): 그 거래는 풀에 남아 나중에 실릴 수 있다 — 해시·nonce 를 남기고(그 nonce 뒤에 다음 거래들이 줄 선다) pendingTx 로 알린다
    const pend = e?.pendingTx ? ` — 거래 ${e.pendingTx}(nonce ${e.pendingNonce}, epoch ${e.pendingEpoch})는 아직 실리지 않았다(나중에 실릴 수 있다)` : '';
    console.warn(`[cia] 즉시 게시 실패(다음 하트비트가 재시도): ${e.message}${pend}`);
    notePublishError(e);
    return { published: false, error: e.message, ...publishFailOf(e), ...(e?.pendingTx ? { pendingTx: e.pendingTx, pendingEpoch: e.pendingEpoch } : {}) };
  }
}
/** 활성 자격증명을 revoked 로 돌린다(V9: 폐기 트리에 넣지 않는다 — 슬롯을 0 으로 두는 것이 호출자의 몫). 돌려주는 값은 물린 개수. */
function retireActiveCred(uid) {
  let n = 0;
  for (const c of state.accounts[uid]?.creds ?? []) if (!c.revoked) { c.revoked = true; n++; }
  return n;
}
// V10(2026-10-02 §4) 캐노니컬 = 이 IdP 가 게시하는 로그(RPC_URL 의 체인, LOG_ADDRESS). 게시 서명·접수증 둘 다 이 값을 덮는다.
// chainId 는 처음 필요할 때 한 번 읽어 둔다 — 읽기에 실패하면 캐시하지 않아 다음 호출이 다시 시도한다.
let canonical = null;
async function canonicalParams() {
  if (!LOG_ADDRESS) throw Object.assign(new Error('CIA_LOG_ADDRESS not configured'), { status: 503 });
  return (canonical ??= { canonicalChainId: (await ethWallet.provider.getNetwork()).chainId, canonicalLogAddress: LOG_ADDRESS });
}
/** 폐기 접수증(설계 §4.1) — "이 슬롯은 비어 있어야 한다" 는 IdP 의 약속. uid 는 넣지 않는다(슬롯은 SlotUpdated 로 어차피 공개). */
async function makeReceipt(slot) {
  const c = await canonicalParams();
  const params = { ...c, slot, epochAtRequest: BigInt(state.epoch), requestedAt: BigInt(Math.floor(Date.now() / 1000)) };
  const sig = await signReceipt(ethWallet, params);
  return { slot, epochAtRequest: params.epochAtRequest.toString(), requestedAt: params.requestedAt.toString(), sig, canonicalChainId: c.canonicalChainId.toString(), canonicalLogAddress: c.canonicalLogAddress };
}
/** 계정 폐기의 접수증. 같은 슬롯의 것이 이미 있으면 그대로(멱등 재요청), 슬롯이 바뀌었으면(은퇴 뒤 새 슬롯) 새로 낸다.
 *  만들지 못하면(로그 미설정·체인 chainId 를 못 읽음) null — 폐기 자체(disabled·슬롯 0)는 체인과 무관하게 이미 걸려 있어야
 *  하므로(§6.5.1) 접수증 실패로 폐기를 실패시키지 않는다. 저장하지 않으니 다음 재요청이 다시 시도한다. 호출자가 persist 한다. */
async function receiptFor(uid) {
  const acct = state.accounts[uid];
  if (acct.receipt && acct.receipt.slot === acct.slot) return acct.receipt;
  try { acct.receipt = await makeReceipt(acct.slot); }
  catch (e) { console.warn(`[cia] 폐기 접수증을 만들지 못했다(slot ${acct.slot}): ${e.message}`); return null; }
  return acct.receipt;
}

// ---- 1회용 코드(Task 10, 스펙 §3.3) ----
// state.codes 에 저장한다(메모리가 아니다) — 재시작 뒤에도 expiresAt 검사로 일관되게 만료된다. 32B hex, uid·purpose·auid 에 묶여
// 다른 계정·다른 목적(register vs issue)에는 못 쓴다. 발급마다 만료분을 함께 쓸어 상태 파일이 자라지 않게 한다.
const CODE_FORMAT = /^[0-9a-f]{64}$/;
function issueCode({ uid, purpose, auid = null }) {
  const code = randomBytes(32).toString('hex');
  const entry = { uid, purpose, auid, expiresAt: Date.now() + CODE_TTL_MS };
  state.codes[code] = entry;
  for (const [k, v] of Object.entries(state.codes)) if (v.expiresAt < Date.now()) delete state.codes[k];
  persist();
  return { code, expiresAt: entry.expiresAt };   // 수정 라운드 1: 위 청소 루프가 지웠을 수 있으니 state.codes[code] 를 다시 읽지 않는다
}
/** 코드가 지금 쓸 수 있는지만 본다(지우지 않음) — 형식·존재·만료·{uid, purpose, auid} 일치. 수정 라운드 1(리뷰): auid 는 purpose 'issue' 면
 *  정확히 같아야 한다 — 와일드카드(auid===null 이면 통과)를 없앴다. purpose 'register' 는 2026-11-11 부터 인증 창이 auid 를 묶어 낸다(사용자가
 *  속성 도구에서 복사해 붙여 넣은 값) — 묶여 있으면 등록하는 auid 와 같아야 하고, 옛 /cia/user/register_code 코드(auid 없음)는 그대로 통과한다. */
function peekCode(code, { uid, purpose, auid = null }) {
  if (typeof code !== 'string' || !CODE_FORMAT.test(code)) return false;
  if (!Object.hasOwn(state.codes, code)) return false;
  const c = state.codes[code];
  if (c.expiresAt < Date.now()) return false;
  if (c.uid !== uid || c.purpose !== purpose) return false;
  return purpose === 'register' ? (c.auid === null || c.auid === auid) : c.auid === auid;
}
/** 1회용 코드 소비 — peekCode 와 같은 조건일 때만 지우고 true. 형식이 틀리거나 없거나 안 맞으면 false 고 아무것도 지우지 않는다
 *  (스펙 "성공 시 소진" — 호출자가 서명·증명 검증을 모두 통과한 뒤, 상태 변경 바로 앞에서만 부른다). */
function consumeCode(code, { uid, purpose, auid = null }) {
  if (!peekCode(code, { uid, purpose, auid })) return false;
  delete state.codes[code];
  persist();
  return true;
}

// ---- 앱 ----
const app = express();
app.use(express.json({ limit: '256kb' }));
// zkWrapper 서버: 사용자 앱의 경로(홈 / · /dist · /common · /attr · /zk · /google-relay · /user/config)를 붙인다. CSP 는 그 경로에만 — 관리자·운영자 화면은 지금 그대로다.
// 서비스 목록(rpOrigins)과 CSP 의 연결 대상은 승인된 서비스에서 그때그때 만든다 — 서비스를 새로 승인하면 지갑이 다시 뜨지 않아도 안다.
if (USER_APP) {
  const approvedOrigins = () => Object.values(state?.rps ?? {}).filter((r) => r.status === 'approved').map((r) => r.origin);
  const rpcOrigins = [...new Set([APP_RPC_BROWSER, REV_RPC_BROWSER].map((x) => new URL(x).origin))];
  const big = (k, d) => { const v = process.env[k]; return v === undefined || v === '' ? String(d) : String(BigInt(v)); };
  const explorer = (process.env.MODE3_EXPLORER_URL || '').replace(/\/+$/, '');
  mountUserApp(app, {
    csp: () => userAppCsp([...rpcOrigins, ...approvedOrigins()]),
    // 2026-12-28(사용자 요청 — 관리자 화면에 전체 플로우 그림): 전체 플로우 한 장만은 같은 오리진의 화면(관리자 화면의 카드)이 프레임에 싣는다 — 읽기만 하는 그림이다. 남의 오리진의 프레임은 그 한 장도 여전히 막힌다
    sameOriginFrames: ['/common/flow.html'],
    config: () => ({
      secrets: 'passkey-web', wrapper: true, popupConsent: process.env.MODE3_POPUP_CONSENT === '1', explorerUrl: /^https?:\/\/[^\s/]+/.test(explorer) ? explorer : null,
      walletOrigin: PUBLIC_URL, ciaUrl: PUBLIC_URL, rpcUrl: APP_RPC_BROWSER, revRpcUrl: REV_RPC_BROWSER, chainRpcUrl: APP_RPC_BROWSER,
      chainId: MIRROR_SPECS[0]?.chainStr ?? selfChainId, logAddress: LOG_ADDRESS, mirrorAddress: MIRROR_SPECS[0]?.address ?? null,
      ttlBlocks: big('MODE3_TTL_BLOCKS', 300), heightGrid: big('MODE3_HEIGHT_GRID', 100), rpOrigins: approvedOrigins(), pkCia: S(ciaPub),
      // 2026-11-24(스펙 home-and-account-recovery H2): 홈 안내의 "가 볼 서비스" — 승인된 서비스의 이름·주소(공개값)
      rpServices: Object.values(state?.rps ?? {}).filter((r) => r.status === 'approved').map((r) => ({ name: typeof r.name === 'string' ? r.name : null, origin: r.origin })),
      // 추적 기록 등록부(2026-11-26 스펙 ppid-account-trace): 브라우저는 **이 값**의 주소만 믿는다(서비스가 알려 준 주소로 암호화하지 않는다 — 가짜 등록부면 남의 키로 auid 를 잠근다)
      // pk: 감사자 키 — 이 서버가 자기 노드에서 읽은 값(아직 못 읽었으면 null 이고 브라우저는 기록을 만들지 않는다. 다음 요청 때 다시 읽는다)
      trace: TRACE_REGISTRY ? (loadTracePk(), { registry: TRACE_REGISTRY, pk: TRACE_PK }) : null,
      relayPath: process.env.MODE3_RELAY_PATH || '/api/mode3/relay', demoGeneration: process.env.MODE3_DEMO_GENERATION || null, wrapperClientId: OIDC.clientId,
    }),
  });
}
// 래퍼 방식에서 닫는 경로(스펙 zkwrapper §4): 아이디·비밀번호 계정, 로그인 화면·인증 창, 등록·슬롯(π_IdP), 증명 로그인, 패스키 가입, 일반 OIDC. 서비스 등록·관리자·개봉·발급·폐기는 그대로다.
const WRAPPER_BLOCKED = [/^\/cia\/signup(\/|$)/, /^\/cia\/user\//, /^\/cia\/register$/, /^\/cia\/slot$/, /^\/oidc\//, /^\/login(\/|$)/, /^\/user(\/info)?\/?$/, /^\/account(\/|$)/];   // /user/config(사용자 앱의 공개 설정)는 막지 않는다. 사용자 앱이 붙으면(USER_APP) /user 는 위 mountUserApp 이 먼저 받는다 — "내 세션 관리"(2026-11-24)
// Express 는 대소문자와 끝 슬래시를 가리지 않고 경로를 맞춘다(/CIA/Register·/cia/register/ 도 같은 처리기로 간다) — 같은 식으로 고른 주소에 대고 본다(2026-11-20 보안 검토).
// 브라우저로 연 화면 주소(GET 이고 HTML 을 먼저 받는 요청 — 옛 링크·북마크, 2026-12-20 판정 S22)는 날것 JSON 대신 wrapper_mode 의 문장과 홈 링크가 든 작은 화면. API 요청의 답은 그대로 JSON
const WRAPPER_MODE_PAGE = `<!DOCTYPE html><html lang="ko"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>zkIdP</title></head><body>
<h1>이 서버에는 없는 기능입니다</h1><p>zkIdP 에는 아이디·비밀번호 계정과 로그인 화면이 없습니다 — 본인 확인은 Google 이 합니다. 서비스 페이지의 로그인 버튼으로 시작하세요.</p>
<p lang="en">Not available on this server — zkIdP has no ID/password accounts or sign-in screen; Google confirms who you are. Start from the sign-in button on a service page.</p>
<p><a href="/">zkIdP 홈으로 / zkIdP home</a></p></body></html>`;
if (WRAPPER) app.use((req, res, next) => {
  const p = req.path.toLowerCase().replace(/\/+$/, '') || '/';
  if (!WRAPPER_BLOCKED.some((re) => re.test(p))) return next();
  if (req.method === 'GET' && req.accepts(['json', 'html']) === 'html') return res.status(403).type('html').send(WRAPPER_MODE_PAGE);
  return res.status(403).json({ error: 'not available in wrapper mode', reason: 'wrapper_mode' });
});
// JSON 본문만 받는 경로용(2026-11-19: 증명 로그인·일반 OIDC 결정) — 다른 사이트의 폼 POST 는 여기서 끝난다(이 서버는 그 경로들에 CORS 를 열지 않는다).
const jsonBodyOnly = (req, res, next) => (req.is('application/json') ? next() : res.status(415).json({ error: 'json only', reason: 'json_only' }));
// 리뷰(2026-11-03 E-M7): 이 페이지들을 남의 프레임에 넣지 못하게(클릭재킹) — 팝업·새 창으로만 쓰이고 프레임 임베드는 없다. (2026-12-28: 래퍼 방식의 /common/flow.html 한 장만 관리자 화면이 같은 오리진의 프레임에 싣는다 — 그 응답은 이 미들웨어보다 앞에 붙는 mountUserApp 이 내고, 거기서 frame-ancestors 'self' 를 붙인다)
app.use((req, res, next) => { res.setHeader('X-Frame-Options', 'DENY'); res.setHeader('Content-Security-Policy', "frame-ancestors 'none'"); next(); });
// 셀프 피드백 4차 O26(2026-12-21): 래퍼 경로(Google 토큰 → 세션 토큰·금고·연결·계정 폐기)의 거절은 그 순간의 결과 칸에만 있었다 — 서버 기록에 한 줄(경로와 사유 이름만, 값·토큰·이메일 없이)
const WRAPPER_LOG_PATH = /^\/cia\/(?:wrapper\/[a-z_]+|issue|account\/self_revoke)$/;
app.use((req, res, next) => {
  if (!WRAPPER || req.method !== 'POST' || !WRAPPER_LOG_PATH.test(req.path)) return next();
  const json = res.json.bind(res);
  res.json = (b) => { try { if (res.statusCode >= 400 && typeof b?.reason === 'string' && /^[a-z0-9_]{1,64}$/.test(b.reason)) console.log(`[cia] 거절 ${req.path} ${b.reason} (${res.statusCode})`); } catch { /* 기록하지 못해도 답은 그대로 */ } return json(b); };
  next();
});
// 사용자 세션(Task 10, 스펙 §3.2): 메모리 저장소, 쿠키 cia.sid. 재기동하면 로그인이 풀린다(데모 수용) —
// CIA_SESSION_SECRET 이 없으면 기동마다 난수를 쓴다.
app.use(session({ name: 'cia.sid', secret: process.env.CIA_SESSION_SECRET || randomBytes(32).toString('hex'), resave: false, saveUninitialized: false, cookie: { httpOnly: true, sameSite: 'lax' } }));

// 사용자 오리진이 브라우저에서 직접 부르는 5 개 POST 라우트의 프리플라이트(계획 2026-10-15 Task 6).
for (const p of ['/cia/register', '/cia/issue', '/cia/slot', '/cia/revoke', '/cia/account/self_revoke', '/cia/signup/reserve']) app.options(p, userCors);

// 데모 공통 레이어(설계 2026-09-24-mode3-demo-ux §1.2) — mode3/common 만 정적으로 낸다.
app.use('/common', express.static(path.join(__dirname, 'mode3', 'common')));

// 관리자 패널(스펙 §5). 페이지 하나만 허용 목록으로 내보낸다 — express.static 은 쓰지 않는다.
// zkWrapper 서버의 관리자·운영자 화면(최종 검토 I-3): 지갑과 같은 오리진이라(IndexedDB 금고·패스키 RP ID 를 함께 쓴다) 사용자 앱처럼 엄격한 CSP 를 단다.
// 두 화면의 인라인 스크립트는 하나씩이고 인라인 처리기(onclick= 등)가 없다 — 그 스크립트의 해시만 허용한다(파일을 그때그때 읽어 계산한다: 작업 트리가 바뀌어도 맞는다).
if (USER_APP) {
  const PAGE_FILES = { '/admin': 'cia_admin.html', '/rp': 'cia_rp.html', '/auditor': 'auditor.html' };   // /auditor: 감사자 페이지(2026-12-18)
  app.use((req, res, next) => {
    // 재검토(2026-11-21): Express 는 대소문자·끝 슬래시를 가리지 않고 같은 화면을 내보낸다 — 정규화해 찾는다(아니면 /Admin 링크로 정책을 피한다).
    const f = PAGE_FILES[req.path.toLowerCase().replace(/\/+$/, '')]; if (!f || req.method !== 'GET') return next();
    let hashes = [];
    try {
      const html = fs.readFileSync(path.join(__dirname, 'mode3', f), 'utf8');
      hashes = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map((m) => `'sha256-${createHash('sha256').update(m[1], 'utf8').digest('base64')}'`);
    } catch { hashes = []; }
    const approved = Object.values(state?.rps ?? {}).filter((r) => r.status === 'approved').map((r) => r.origin);
    // 최소 권한(재검토): wasm·워커·체인 노드는 쓰지 않는다. 다른 곳으로의 연결은 상태 패널이 부르는 서비스들의 /mode3/health 뿐이다.
    res.set('Content-Security-Policy', adminPageCsp(approved, hashes));
    next();
  });
}
// 운영자(/rp)·관리자(/admin) 화면(2026-11-26 사용자 결정): 래퍼 방식에서는 두 화면이 서로를 모른다 — 상단 메뉴("RP 운영자 | 관리자")를 숨기지 않고 빼고 낸다. 다른 방식은 파일 그대로.
const staffPage = (file) => (req, res) => {
  if (!WRAPPER) return res.sendFile(path.join(__dirname, 'mode3', file));
  const html = fs.readFileSync(path.join(__dirname, 'mode3', file), 'utf8'), out = html.replace(/\n[ \t]*<div class="nav-menu">[\s\S]*?<\/div>/, '');
  if (out === html) return res.status(500).type('text/plain').send(`${file}: 상단 메뉴를 찾지 못했다`);   // 화면 파일이 바뀌어 메뉴를 못 빼면 내지 않는다
  res.set('Cache-Control', 'no-cache').type('html').send(out);
};
app.get('/admin', staffPage('cia_admin.html'));
// 감사자 페이지(2026-12-18 사용자 승인 "감사자별로 해줘"): zkIdP 서버(사용자 앱이 붙은 5100)에서만 — 위의 화면 CSP(스크립트 해시)를 받는다. 상단 메뉴가 없는 화면이라 파일 그대로 낸다.
if (USER_APP) app.get('/auditor', (req, res) => res.set('Cache-Control', 'no-cache').type('html').send(fs.readFileSync(path.join(__dirname, 'mode3', 'auditor.html'), 'utf8')));

// IdP 사용자·RP·인증 창 페이지(Task 12, 2026-10-22 B3 — 설계 §3.4). 사용자가 찾아가는 입구는 지갑이 아니라 IdP 자신이다.
app.get('/', (req, res) => res.redirect(WRAPPER ? '/rp' : '/user'));   // 래퍼 방식에는 /user 가 없다 — 사용자 앱이 붙어 있으면(zkWrapper 서버) 위에서 홈이 먼저 받는다   // 2026-11-05(7차): 주소만 치면 404 였다 — 사용자 페이지로
app.get('/user', (req, res) => res.sendFile(path.join(__dirname, 'mode3', 'cia_user.html')));
app.get('/user/info', (req, res) => res.sendFile(path.join(__dirname, 'mode3', 'cia_user_info.html')));   // 2026-11-10: "내 계정" 하위 메뉴 "내 정보"(읽기 전용)
app.get('/rp', staffPage('cia_rp.html'));
app.get('/login', (req, res) => res.sendFile(path.join(__dirname, 'mode3', 'cia_login.html')));
// "내 계정" 페이지 — Google/OIDC 계정 관리·Google 재로그인 폐기 UI. /user(일반 가입·발급)와는 다른 입구라
// 되돌리지 않는다(F-0, 컨트롤러 판정 2026-10-23 — Task 12 의 302 리다이렉트는 회귀였다).
app.get('/account', (req, res) => res.sendFile(path.join(__dirname, 'mode3', 'cia_account.html')));

// OIDC discovery·JWKS(2026-11-09 Phase 1) — RP 가 서버에서 읽어 ID 토큰(ES256)을 검증한다. 공개 자료뿐이라 인증·CORS 가 없다.
app.get('/.well-known/openid-configuration', (req, res) => {
  res.json({ issuer: PUBLIC_URL, jwks_uri: `${PUBLIC_URL}/.well-known/jwks.json`, id_token_signing_alg_values_supported: ['ES256'],
    subject_types_supported: PLAIN_OIDC ? ['pairwise', 'public'] : ['pairwise'], response_types_supported: PLAIN_OIDC ? ['id_token', 'code'] : ['id_token'],
    claims_supported: ['sub', 'aud', 'iss', 'iat', 'exp'], scopes_supported: ['openid'],   // 2026-11-11: name(C_attr) 클레임 없음
    // 일반 OIDC(2026-11-19 스펙 oidc-comparison C4)가 켜졌을 때만 — 인가 코드 + PKCE
    ...(PLAIN_OIDC ? { authorization_endpoint: `${PUBLIC_URL}/oidc/authorize`, token_endpoint: `${PUBLIC_URL}/oidc/token`, code_challenge_methods_supported: ['S256'] } : {}) });
});
app.get('/.well-known/jwks.json', (req, res) => res.json({ keys: [idTokenJwk] }));
/** ID 토큰 서명(ES256). 2026-11-11(사용자 결정): 프로필의 속성 커밋먼트(C_attr)는 싣지 않는다 — RP 마다 같은 값이라 두 RP 가 맞대면
 *  같은 사람임을 알게 된다(PPID 를 RP 마다 다르게 만든 의미가 깨진다). 프로필은 IdP 에만 저장된다. */
async function signIdToken({ sub, aud, claims = {} }) {   // claims: 일반 OIDC 토큰의 nonce·zkid_plain(2026-11-19) — zk-Delegation 토큰은 비워 둔다
  const jwt = new SignJWT({ ...claims }).setProtectedHeader({ alg: 'ES256', kid: idTokenJwk.kid, typ: 'JWT' }).setIssuer(PUBLIC_URL).setSubject(sub).setAudience(aud).setIssuedAt().setExpirationTime(`${ID_TOKEN_TTL_SEC}s`);
  return jwt.sign(idTokenKey);
}

// ---- 일반 OIDC — 비교용(스펙 2026-11-19-mode3-oidc-comparison) ----
// zk-Delegation 과 견주려고 zkIdP 가 보통의 OIDC 공급자 노릇도 한다: 인가 코드 + PKCE(S256), 공개 클라이언트. 클라이언트는 **승인된 서비스**이고 client_id 는 그 서비스의
// arid(이 흐름에서의 rid), redirect_uri 는 등록된 origin 의 고정 경로와 글자 그대로 같아야 한다(C2). 토큰은 sub = uid·aud = rid — 서비스는 누구인지를, zkIdP 는 어느 서비스인지를
// 안다. 이것이 기준선이다: 화면에 "비교용" 이라 적고, CIA_PLAIN_OIDC=1 일 때만 켠다. 동의는 기억하지 않는다(매번 무엇이 넘어가는지 보인다, C3).
const OIDC_CODE_TTL_MS = 60_000, OIDC_CODE_MAX = 2000, OIDC_CALLBACK_PATH = '/api/rp/zkoidc/callback';
const oidcCodes = new Map();   // code(32B hex) → { client_id, redirect_uri, code_challenge, nonce, uid, expiresAt }
const plainOidcOff = (res) => res.status(404).json({ error: 'plain oidc disabled', reason: 'plain_oidc_disabled' });
const oidcStr = (v, max) => typeof v === 'string' && v.length > 0 && v.length <= max;
/** 인가 요청 검사(C2·§5). 성공 { client: { rid, name, origin }, redirect_uri, state, nonce, code_challenge }, 실패 { reason } — 실패는 화면에 보일 뿐 어디로도 돌려보내지 않는다. */
function oidcRequest(q) {
  const { response_type, client_id, redirect_uri, scope, state: st, nonce, code_challenge, code_challenge_method } = q ?? {};
  const rp = isDec(client_id) && Object.hasOwn(state.rps, client_id) ? state.rps[client_id] : null;
  if (!rp || rp.status !== 'approved') return { reason: 'oidc_client_unknown' };
  if (redirect_uri !== `${rp.origin}${OIDC_CALLBACK_PATH}`) return { reason: 'oidc_redirect_mismatch' };
  if (response_type !== 'code' || typeof scope !== 'string' || !scope.split(' ').includes('openid') || !oidcStr(st, 512) || !oidcStr(nonce, 256)
    || code_challenge_method !== 'S256' || typeof code_challenge !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(code_challenge)) return { reason: 'oidc_request_invalid' };
  return { client: { rid: client_id, name: rp.name, origin: rp.origin }, redirect_uri, state: st, nonce, code_challenge };
}
app.get('/oidc/authorize', (req, res) => (PLAIN_OIDC ? res.sendFile(path.join(__dirname, 'mode3', 'cia_oidc.html')) : plainOidcOff(res)));
// 동의 화면이 읽는다(같은 오리진): 요청이 맞는지, 어느 서비스인지, 지금 누구로 로그인돼 있는지. 화면이 보일 값뿐이다.
app.get('/oidc/authorize/info', (req, res) => {
  if (!PLAIN_OIDC) return plainOidcOff(res);
  const r = oidcRequest(req.query);
  if (r.reason) return res.status(400).json({ ok: false, reason: r.reason });
  const uid = req.session?.uid && state.accounts[req.session.uid] ? req.session.uid : null;
  res.set('Cache-Control', 'no-store').json({ ok: true, client: r.client, user: uid ? { uid, id: state.accounts[uid].loginId ?? null } : null, issueAuth: ISSUE_AUTH });
});
// "계속"·"취소" — 같은 오리진의 JSON POST + 로그인 세션으로만(다른 사이트가 대신 누르지 못한다). 응답은 서비스로 돌아갈 주소다(화면이 그리로 간다).
app.post('/oidc/authorize/decision', jsonBodyOnly, (req, res) => {
  if (!PLAIN_OIDC) return plainOidcOff(res);
  const uid = req.session?.uid && state.accounts[req.session.uid] ? req.session.uid : null;
  if (!uid) return res.status(401).json({ error: 'login required', reason: 'login_required' });
  if (state.accounts[uid].disabled) return res.status(403).json({ error: 'account disabled', reason: 'account_disabled' });   // 폐기된 계정은 일반 OIDC 로도 로그인하지 못한다
  const r = oidcRequest(req.body);
  if (r.reason) return res.status(400).json({ ok: false, reason: r.reason });
  const back = new URL(r.redirect_uri);
  back.searchParams.set('state', r.state);
  if (req.body.approve !== true) { back.searchParams.set('error', 'access_denied'); return res.json({ ok: true, redirect: back.toString() }); }
  const now = Date.now();
  for (const [k, v] of oidcCodes) if (v.expiresAt < now) oidcCodes.delete(k);
  while (oidcCodes.size >= OIDC_CODE_MAX) oidcCodes.delete(oidcCodes.keys().next().value);
  const code = randomBytes(32).toString('hex');
  oidcCodes.set(code, { client_id: r.client.rid, redirect_uri: r.redirect_uri, code_challenge: r.code_challenge, nonce: r.nonce, uid, expiresAt: now + OIDC_CODE_TTL_MS });
  // C5: zkIdP 가 본 서비스 — 가장 최신 값 하나(이력 아님). 일반 OIDC 에서는 어느 서비스인지 그대로 안다.
  state.accounts[uid].lastOidc = { rid: r.client.rid, name: r.client.name, at: new Date(now).toISOString() };
  persist();
  back.searchParams.set('code', code);
  res.json({ ok: true, redirect: back.toString() });
});
// 서비스 서버가 부른다(OAuth 의 모양 그대로 — 폼 본문, 오류는 { error }). 코드는 1회용: 찾는 즉시 지우고(틀린 시도도 태운다) 묶인 값·PKCE 를 대조한다.
app.post('/oidc/token', express.urlencoded({ extended: false, limit: '8kb' }), async (req, res) => {
  if (!PLAIN_OIDC) return plainOidcOff(res);
  const { grant_type, code, client_id, redirect_uri, code_verifier } = req.body ?? {};
  if (grant_type !== 'authorization_code') return res.status(400).json({ error: 'unsupported_grant_type' });
  const rec = typeof code === 'string' ? oidcCodes.get(code) ?? null : null;
  if (rec) oidcCodes.delete(code);
  const pkceOk = rec && typeof code_verifier === 'string' && /^[A-Za-z0-9._~-]{43,128}$/.test(code_verifier) && createHash('sha256').update(code_verifier).digest('base64url') === rec.code_challenge;
  if (!rec || rec.expiresAt < Date.now() || client_id !== rec.client_id || redirect_uri !== rec.redirect_uri || !pkceOk) return res.status(400).json({ error: 'invalid_grant' });
  if (!state.accounts[rec.uid] || state.accounts[rec.uid].disabled) return res.status(400).json({ error: 'invalid_grant' });   // 코드를 받은 뒤 폐기·삭제된 계정
  try {
    const id_token = await signIdToken({ sub: rec.uid, aud: rec.client_id, claims: { nonce: rec.nonce, zkid_plain: true } });   // zkid_plain: zk-Delegation 토큰(sub = auid_s)과 섞이지 않게(§5)
    res.set('Cache-Control', 'no-store').json({ id_token, token_type: 'Bearer', expires_in: ID_TOKEN_TTL_SEC });
  } catch (err) { res.status(500).json({ error: 'server_error' }); }
});

app.get('/cia/public_keys', userCors, (req, res) => {
  // V10: canonicalChainId = 게시 로그가 있는 체인(selfChainId 와 같은 provider). mirrors = CIA_MIRRORS(릴레이 대상 거울, 2026-10-02 Task 6).
  res.json({ pk_CIA: S(ciaPub), ethAddress: ethWallet.address, heartbeatBlocks: Number(HEARTBEAT_BLOCKS), chainIds: [...CHAIN_RPCS.keys()], logAddress: LOG_ADDRESS,
    canonicalChainId: selfChainId, mirrors: MIRRORS.map(({ chainStr, address }) => ({ chainId: chainStr, address })),
    oidc: { enabled: OIDC.enabled, provider: OIDC.provider, clientId: OIDC.clientId, issuer: OIDC.issuer, ...(OIDC_SIGNUP ? { signup: OIDC_SIGNUP } : {}), ...(WRAPPER ? WRAPPER_OIDC : {}) },
    ...(WRAPPER ? { wrapper: true, wrapperAud: PUBLIC_URL } : {}),   // 래퍼 방식(2026-11-20): 지갑이 이 표시를 보고 Google 토큰으로 발급받는다. wrapperAud = 요청 서명에 넣는 서버 주소   // signup(2026-11-20): 패스키 가입이 켜져 있을 때만 — 꺼져 있으면 키가 없다
    issueAuth: ISSUE_AUTH });   // 2026-11-19(스펙 passkey-proof-login L2): 발급 정책 — 지갑이 인증 창을 거칠지 이 값으로 정한다   // 2026-11-10: 11-09 의 providers(zkIdP 쪽 연결)는 없앴다
});

// 속성 스키마 공개(스펙 2 §5.2, 인증 없음). 지갑·RP 가 기동 때 받아 술어 타입·정책 이름을 해석하고, 화면이 이름값을 그린다.
app.get('/cia/attr_schema', userCors, (req, res) => res.json({ schema: ATTR_SCHEMA, hash: ATTR_SCHEMA_HASH }));

// 상태 엔드포인트(설계 2026-09-25 §1) — 민감정보 없음, 승인된 RP·지갑 오리진에만 CORS.
app.get('/mode3/health', async (req, res) => {
  const rpOrigins = Object.values(state.rps).filter((r) => r.status === 'approved').map((r) => r.origin);
  // 허용 오리진은 origin 으로 정규화한다 — 설정값 끝의 '/' 같은 것이 CORS 를 조용히 깨뜨리지 않게.
  applyHealthHeaders(req, res, originList(rpOrigins, WALLET_AGENT_ORIGIN));
  let chain = null, last = null;
  // 두 조회를 함께 돌리고 한 예산(1.2초)만 씌운다 — 직렬로 1.5초씩 걸면 페이지의 요청 예산을 넘길 수 있다(설계 §1.3).
  try {
    const log = LOG_ADDRESS ? new ethers.Contract(LOG_ADDRESS, MODE3_LOG_ABI, ethWallet) : null;
    const [head, lastPub] = await bounded(Promise.all([headHeight(), log ? log.lastPublishedBlock().catch(() => null) : null]), 1200);
    chain = { id: selfChainId ?? '', head: head.toString() };
    last = lastPub === null || lastPub === undefined ? null : lastPub.toString();
  } catch { /* 체인 없음·응답 없음 */ }
  const mirrors = await readMirrorsHealth();   // 거울마다 따로 1.2초 예산(병렬) — 실패는 null 항목
  // 2026-12-07(RCL 제거): 게시하는 root 는 등록부 root 하나다 — root 칸은 그 값(화면용으로 잘린 것), pendingSlots 는 아직 게시 안 된 등록부 슬롯 수다.
  res.json({ ...buildAaHealth({ now: new Date().toISOString(), chain, root: registry.root().toString(), epoch: state.epoch, lastPublishedBlock: last, heartbeatBlocks: Number(HEARTBEAT_BLOCKS),
    pendingSlots: state.registry.pendingSlots.length, pendingRps: Object.values(state.rps).filter((r) => r.status === 'pending').length, pendingOpenings: state.openings.filter((o) => o.status === 'pending').length,
    accounts: Object.keys(state.accounts).length, walletOrigin: WALLET_AGENT_ORIGIN, walletKind: WALLET_KIND, rpOrigins, mirrors, attrSchema: schemaInfo(ATTR_SCHEMA, ATTR_SCHEMA_HASH) }), ...(WRAPPER ? { wrapper: true } : {}) });   // 래퍼 표시(2026-11-20)는 buildAaHealth 가 모르는 칸이라 밖에서 덧붙인다
});

// §3(2026-09-16) RP 등록 — pending 으로 받고 운영자가 승인하면 IdP 조각을 만들어 조합 키 pk_trace 와 cert_s(V2)를
// 낸다. 같은 origin·같은 키의 재호출은 현재 상태를 돌려준다(상태 조회를 겸한다). arid 는 요청 시점에 배정한다.
const isAddr = (v) => typeof v === 'string' && /^0x[0-9a-fA-F]{40}$/.test(v);
app.post('/cia/register_rp', async (req, res) => {
  try {
    const { name, origin, pk_service, X_svc, rp_key } = req.body ?? {};
    if (typeof name !== 'string' || name.length === 0 || typeof origin !== 'string' || !/^https?:\/\/[^/\s]+$/.test(origin) || !isAddr(pk_service) || !isPt(X_svc)) {
      return res.status(400).json({ error: 'name, origin(http(s)://host[:port], 경로 없음), pk_service(주소), X_svc{x,y} required', reason: 'malformed' });
    }
    const addr = ethers.getAddress(pk_service);
    const Xs = pointFromStrings(X_svc);
    // 항등원·부분군 밖은 거절 — 항등원 X_svc 면 pk_trace 가 IdP 조각만으로 열린다(§2).
    if (!(await isTracePoint(Xs))) return res.status(400).json({ error: 'X_svc is not a valid subgroup point', reason: 'malformed' });
    const Xn = { x: Xs.x.toString(), y: Xs.y.toString() };   // 정규 인코딩으로 저장·대조 — 비정규 입력이 다른 값으로 오인되지 않게
    let arid = Object.keys(state.rps).find((a) => state.rps[a].origin === origin);
    let e = arid ? state.rps[arid] : null;
    if (e && e.pk_service === null) {
      // v3 에서 넘어온 등록(키 없음): 키를 처음 내면 pending 으로 돌려 운영자 승인을 다시 받게 한다 —
      // 그러지 않으면 첫 호출자가 승인 없이 조합 키를 얻어 진짜 RP 가 잠긴다(§3).
      e.pk_service = addr; e.X_svc = Xn;
      e.status = 'pending'; e.requestedAt = new Date().toISOString(); e.decidedAt = null;
      e.x_AA = null; e.pk_trace = null;
      persist();
    }
    if (e && (e.pk_service !== addr || e.X_svc.x !== Xn.x || e.X_svc.y !== Xn.y)) {
      // 리뷰 A-I2(2026-11-03): 승인되지 않은 항목(pending·denied)은 운영자 키(rp_key, 이름 일치)로 다시 등록할 수 있다 — 무인증 선점이
      // 진짜 RP 를 영구히 잠그지 않게. 승인된 항목은 그대로 409(승인된 키를 바꾸는 길은 없다). arid 는 그대로 두고 pending 으로 되돌린다.
      if (e.status === 'approved' || typeof rp_key !== 'string') return res.status(409).json({ error: 'service_key_mismatch', reason: 'service_key_mismatch' });
      // 이 항목에 이미 묶인 슬롯(status pending, findRpSlotByKey 는 'created' 만 본다)이면 그 슬롯의 키로, 아니면 다른 'created' 슬롯으로 본다.
      const bound = Object.values(state.rpSlots).find((sl) => sl.arid === arid);
      const slot = (bound && bound.keyTag === rpKeyTag(rp_key) && pwOk(bound, rp_key)) ? bound : findRpSlotByKey(state.rpSlots, rp_key, pwOk);
      if (!slot || slot.name !== name) return res.status(400).json({ error: 'bad_rp_key', reason: 'bad_rp_key' });
      if (slot.origin && slot.origin !== origin) return res.status(400).json({ error: 'origin_mismatch', reason: 'origin_mismatch' });   // 2026-11-06: 슬롯에 적은 서비스 주소와 다르다
      for (const sl of Object.values(state.rpSlots)) if (sl !== slot && sl.arid === arid) { sl.status = 'created'; sl.arid = null; }   // 옛 선점 항목에 묶였던 슬롯은 푼다
      Object.assign(e, { name, pk_service: addr, X_svc: Xn, x_AA: null, pk_trace: null, status: 'pending', requestedAt: new Date().toISOString(), decidedAt: null, operator: slot.opId });
      slot.status = 'pending'; slot.arid = arid;
      persist();
    }
    if (!e) {
      if (Object.values(state.rps).filter((r) => r.status !== 'approved').length >= MAX_UNAPPROVED_RPS) return res.status(429).json({ error: 'too_many_pending_rps', reason: 'too_many_pending_rps' });
      // Task 11(B2, 2026-10-22 스펙 §3.3): rp_key 가 있으면 운영자가 /cia/rp/create 로 만든 슬롯에 묶는다 — 처음 등록하는
      // origin(이 분기)에서만 본다. rp_key 는 상태에 평문으로 있지 않다(newPw/pwOk 로 해시해 둔다). 리뷰 C2(2026-10-26): 예전처럼
      // 'created' 슬롯 전부에 scrypt 를 돌지 않고 keyTag(SHA-256) 로 한 슬롯을 찾아 그 슬롯에만 pwOk — 무인증 증폭 DoS 차단
      // (lib/mode3_cia_state.js findRpSlotByKey). 키가 안 맞거나 이름이 다르면 둘 다 bad_rp_key.
      let slot = null;
      if (rp_key !== undefined) {
        if (typeof rp_key !== 'string') return res.status(400).json({ error: 'rp_key must be a string', reason: 'bad_rp_key' });
        slot = findRpSlotByKey(state.rpSlots, rp_key, pwOk);
        if (!slot || slot.name !== name) return res.status(400).json({ error: 'bad_rp_key', reason: 'bad_rp_key' });
        if (slot.origin && slot.origin !== origin) return res.status(400).json({ error: 'origin_mismatch', reason: 'origin_mismatch' });   // 2026-11-06: 슬롯에 적은 서비스 주소와 다르다
      }
      // 키 없는 등록은 어떤 슬롯에도 묶이지 않는다(운영자 없음) — 운영자가 뒤에 /cia/rp/create 에서 같은 이름·주소로 만들면 그쪽이 묶는다.
      // (2026-11-06 리뷰 HIGH-2: 여기서 이름·주소만 보고 미리 만든 슬롯에 묶으면 키로 쓸 슬롯을 키 없는 가짜 등록이 차지할 수 있었다.)
      arid = randomScalar().toString();
      e = state.rps[arid] = { name, origin, pk_service: addr, X_svc: Xn, x_AA: null, pk_trace: null, status: 'pending', requestedAt: new Date().toISOString(), decidedAt: null, operator: slot ? slot.opId : null };
      if (slot) { slot.status = 'pending'; slot.arid = arid; }
      persist();
    }
    if (e.status === 'denied') return res.status(403).json({ arid, status: 'denied', reason: 'rp_denied' });
    if (e.status === 'pending') return res.status(202).json({ arid, status: 'pending' });
    const cert_s = await signRpCert(ciaPrv, { arid: BigInt(arid), origin, pk_trace: e.pk_trace });
    // IdP 조각 X_AA 와 그 지식 증명(2026-09-21, rogue key 방지). 저장하지 않고 x_AA 로 매번 새로 낸다 — 옛 상태 파일의 승인 항목에도 그대로 나간다.
    // RP 는 pk_trace = X_svc + X_AA 와 PoK 를 확인한다(mode3_rp.js). 지갑은 cert_s 만 본다 — 인증서 형식은 그대로다.
    const pok = await proveShare(BigInt(e.x_AA), { arid: BigInt(arid), X_svc: pointFromStrings(e.X_svc) });
    const S = (o) => ({ x: o.x.toString(), y: o.y.toString() });
    res.json({ arid, name: e.name, origin, pk_trace: e.pk_trace, cert_s, X_AA: S(pok.X), share_pok: { T: S(pok.T), c: pok.c.toString(), z: pok.z.toString() } });
  } catch (err) { res.status(500).json({ error: err.message, reason: failReason(err) }); }
});

/** IdP 조각을 만들어 조합 키를 채운다. 승인 때 한 번 — await 사이 다른 요청이 먼저 채웠으면 덮어쓰지 않는다. */
async function makeShare(arid) {
  const e = state.rps[arid];
  if (e.pk_trace) return;
  const share = await createShare();
  if (e.pk_trace) return;
  const pk = await combinePublicKey(pointFromStrings(e.X_svc), share.X);
  if (e.pk_trace) return;
  e.x_AA = share.x.toString();
  e.pk_trace = { x: pk.x.toString(), y: pk.y.toString() };
  persist();
}

/** 승인(관리자 /cia/rps/:arid/approve — 2026-11-06 운영자는 /cia/rp/request_cert 로 요청만 한다): 조각을 먼저 만들고 성공한 **뒤에** status 를 바꾼다
 *  (2026-09-25 리뷰 B-6). makeShare 의 persist 는 status 변경 전이다(이미 조각이 있어 일찍 반환한 경우 아예 안 쓴다). */
async function approveRp(arid) {
  const e = state.rps[arid];
  const X0 = e.X_svc;
  await makeShare(arid);
  // await 사이에 거절(deny)·되찾기(register_rp 의 키 재등록이 X_svc 를 바꾼다)가 끼었으면 승인하지 않는다(2026-11-06 리뷰 LOW-1) — 조각은 버린다.
  if (e.status !== 'pending' || e.X_svc !== X0) { e.x_AA = null; e.pk_trace = null; persist(); throw Object.assign(new Error('rp changed during approval'), { status: 409, reason: 'state_changed' }); }
  e.status = 'approved'; e.decidedAt = new Date().toISOString();
  persist();
}

const rpView = (arid, e) => ({ arid, name: e.name, origin: e.origin, pk_service: e.pk_service, X_svc: e.X_svc, pk_trace: e.pk_trace, status: e.status, requestedAt: e.requestedAt, decidedAt: e.decidedAt, operator: e.operator ?? null, certRequestedAt: e.certRequestedAt ?? null });
app.get('/cia/rps', requireAdmin, (req, res) => res.json({ rps: Object.entries(state.rps).map(([a, e]) => rpView(a, e)) }));
// 공개 RP 주소 목록(Task 11, 스펙 §3.3·§5.4) — 지갑 에이전트가 10초마다 폴링해 동적 CORS 허용 목록을 넓힌다.
// 인증 없음. origin 만 낸다 — arid·운영자·키는 내지 않는다(IdP 가 어차피 공개하는 정보라 CORS 는 다른 공개 라우트와 같다).
app.get('/cia/rp_origins', userCors, (req, res) => {
  res.json({ origins: Object.values(state.rps).filter((e) => e.status === 'approved').map((e) => e.origin) });
});
app.post('/cia/rps/:arid/approve', requireAdmin, async (req, res) => {
  try {
    const e = state.rps[req.params.arid];
    if (!e) return res.status(404).json({ error: 'unknown service', reason: 'unknown_service' });
    if (e.status !== 'pending') return res.status(409).json({ error: `already ${e.status}`, reason: 'rp_already_decided' });   // 다른 탭에서 먼저 처리했다(2026-12-19 점검 C#6)
    if (!e.X_svc) return res.status(409).json({ error: 'no service key registered', reason: 'rp_not_registered' });
    // 조각을 먼저 만들고, 성공한 **뒤에** status 를 바꾼다(2026-09-25 리뷰 B-6). 순서가 반대면 makeShare 가 던졌을 때
    // pk_trace = null 인 approved 로 굳는다 — 재승인은 409(already approved)고, 재등록도 status 가 pending 이 아니라
    // 조각을 다시 만들지 않는다. 그 RP 는 영영 조합 키를 못 받는다.
    await approveRp(req.params.arid);
    res.json({ arid: req.params.arid, status: e.status });
  } catch (err) { res.status(err.status ?? 500).json({ error: err.message, reason: failReason(err) }); }
});
// 2026-11-06(사용자 요청): 인증서 회수 — 승인된 RP 를 다시 pending 으로 돌려 "요청 → 승인" 과정을 다시 보일 수 있게 한다. 조합 키(x_AA·pk_trace)는
// 그대로 두어 재승인 때 조각을 새로 만들지 않는다(RP 의 팩토리·계정 주소가 바뀌지 않는다). 운영자의 발급 요청 표시(certRequestedAt)는 지운다.
// 한계(데모): 이미 발급된 cert_s 는 IdP 서명이라 지갑 쪽에서는 여전히 검증된다 — 막히는 것은 공개 RP 목록(rp_origins → 지갑 CORS)·개봉 요청이고,
// RP 서버는 주기 재확인(mode3_rp.js MODE3_RP_RECHECK_MS)으로 202 를 보면 스스로 비활성이 되어 다시 폴링한다.
app.post('/cia/rps/:arid/revoke_cert', requireAdmin, (req, res) => {
  const e = state.rps[req.params.arid];
  if (!e) return res.status(404).json({ error: 'unknown service', reason: 'unknown_service' });
  if (e.status !== 'approved') return res.status(409).json({ error: `not approved (${e.status})`, reason: 'rp_already_decided' });
  e.status = 'pending'; e.decidedAt = null; e.certRequestedAt = null; e.certRevokedAt = new Date().toISOString();
  persist();
  res.json({ arid: req.params.arid, status: e.status });
});
// 2026-11-06: 거절된 RP 를 다시 승인 대기로(관리자) — 데모 복구용. 거절은 원래 되돌릴 수 없는 설계였지만(A-I2: 키로 재등록), 데모에서는 관리자가 잘못
// 거절한 RP 를 되살릴 길이 필요했다(2026-11-06 12:23 zkONE·zkTWO 거절 사고). 키·조각은 그대로 두고 상태만 pending 으로; RP 서버는 재기동(또는 재확인)으로 폴링을 재개한다.
app.post('/cia/rps/:arid/reopen', requireAdmin, (req, res) => {
  const e = state.rps[req.params.arid];
  if (!e) return res.status(404).json({ error: 'unknown service', reason: 'unknown_service' });
  if (e.status !== 'denied') return res.status(409).json({ error: `not denied (${e.status})`, reason: 'rp_already_decided' });
  e.status = 'pending'; e.decidedAt = null; e.certRequestedAt = null; e.reopenedAt = new Date().toISOString();
  persist();
  res.json({ arid: req.params.arid, status: e.status });
});
app.post('/cia/rps/:arid/deny', requireAdmin, (req, res) => {
  const e = state.rps[req.params.arid];
  if (!e) return res.status(404).json({ error: 'unknown service', reason: 'unknown_service' });
  if (e.status !== 'pending') return res.status(409).json({ error: `already ${e.status}`, reason: 'rp_already_decided' });
  e.status = 'denied'; e.decidedAt = new Date().toISOString(); persist();
  res.json({ arid: req.params.arid, status: e.status });
});

// ---- Task 11(B2, 2026-10-22 스펙 §3.3): RP 운영자 계정·RP 슬롯(rp_key)·공개 RP 주소 목록 ----
// 세션 가드는 requireUser(아래)와 같은 모양 — 운영자 세션은 req.session.operator.
// 수정 라운드 1(2026-10-23, 스펙 §3.2 "같은 브라우저에서 둘 다 가질 수 있다"): 사용자(uid)·운영자(operator) 세션은
// 같은 쿠키에 공존할 수 있다 — 애덤덤의 "regenerate 가 둘 다 지우는 단순한 쪽" 판정은 스펙을 간과해 철회됐다.
// 로그인·로그아웃 모두 세션 고정 방지(regenerate 로 sid 회전)는 유지하면서 다른 역할의 필드를 보존한다.
const requireOperator = (req, res, next) => { if (!req.session?.operator || !own(state.operators, req.session.operator)) return res.status(401).json({ error: 'login required', reason: 'login_required' }); next(); };
const OPERATOR_ID_RE = /^[a-z0-9_-]{3,32}$/;
const RP_SLOT_NAME_RE = /^zk[A-Za-z0-9]{1,15}$/;
/** newAccountRecord(위) 와 같은 스캐폴드 — 운영자는 등록 상태가 없어 그보다 작다. */
function newOperatorRecord({ pwSalt, pwHash, pwAlgo }) {
  return { pwSalt, pwHash, pwAlgo, createdAt: new Date().toISOString() };
}
/** 로그인 공통(수정 라운드 1): sid 를 회전해(세션 고정 방지) role 필드(uid 또는 operator)에 value 를 쓴다. 로그인 전
 *  세션에 other 역할 필드가 있으면 새 세션에도 그대로 옮긴다 — 두 역할이 같은 쿠키에 공존한다(스펙 §3.2). 저장에
 *  성공하면 onSaved() 를 부른다(라우트마다 응답 모양이 달라 호출자가 res.json 을 쓴다). */
function loginKeepingOtherRole(req, res, { role, value, other }, onSaved) {
  const keep = req.session?.[other] ? { [other]: req.session[other] } : {};
  req.session.regenerate((err) => {
    if (err) return res.status(500).json({ error: 'session', reason: 'session' });
    Object.assign(req.session, keep, { [role]: value });
    req.session.save((e2) => (e2 ? res.status(500).json({ error: 'session', reason: 'session' }) : onSaved()));
  });
}
/** 로그아웃 공통(수정 라운드 1): other 역할 필드가 없으면 지금처럼 세션 전체를 지운다(destroy+clearCookie). 있으면
 *  이 역할(role)만 지우고 regenerate 로 sid 를 회전해 other 역할을 보존한다 — 둘 다 응답은 { ok:true }. */
function logoutRole(req, res, role, other) {
  const keep = req.session?.[other] ? { [other]: req.session[other] } : null;
  if (!keep) return req.session.destroy(() => { res.clearCookie('cia.sid'); res.json({ ok: true }); });
  delete req.session[role];
  req.session.regenerate((err) => {
    if (err) return res.status(500).json({ error: 'session', reason: 'session' });
    Object.assign(req.session, keep);
    req.session.save((e2) => (e2 ? res.status(500).json({ error: 'session', reason: 'session' }) : res.json({ ok: true })));
  });
}

app.post('/cia/rp/signup', (req, res) => {
  const { id, pwd } = req.body ?? {};
  if (typeof id !== 'string' || !OPERATOR_ID_RE.test(id)) return res.status(400).json({ error: 'id 는 소문자·숫자·_·- 3~32자', reason: 'signup_failed' });
  if (typeof pwd !== 'string' || pwd.length < 8) return res.status(400).json({ error: 'pwd 는 8자 이상', reason: 'signup_failed' });
  if (own(state.operators, id)) return res.status(409).json({ error: 'id_taken', reason: 'id_taken' });
  state.operators[id] = newOperatorRecord(newPw(pwd));
  persist();
  res.status(201).json({ id });
});
app.post('/cia/rp/login', (req, res) => {
  const { id, pwd } = req.body ?? {};
  if (typeof id !== 'string' || !own(state.operators, id) || !pwOk(state.operators[id], pwd)) return res.status(401).json({ error: 'invalid credentials', reason: 'operator_login_failed' });
  loginKeepingOtherRole(req, res, { role: 'operator', value: id, other: 'uid' }, () => res.json({ id }));
});
app.post('/cia/rp/logout', (req, res) => logoutRole(req, res, 'operator', 'uid'));
/** 슬롯 하나의 공개 모양. arid 가 생기면(register_rp 로 묶이면) state.rps[arid] 의 status·origin 이 슬롯 자신의 것을 덮고,
 *  requestedAt 도 그 등록 요청 시각(e.requestedAt)이 된다 — 아직 묶이지 않았으면 슬롯을 만든 시각(slot.createdAt)이
 *  "요청"에 가장 가깝다(수정 라운드 1: 필드 의미대로). createdAt 은 슬롯 생성 시각을 묶임 여부와 상관없이 늘 낸다.
 *  rp_key 는 pwOk 와 같은 방식으로 해시해 두므로(평문 없음) 다시 보여줄 수 없다 — 'created' 상태라도 key 를 echo
 *  하지 않는다(컨트롤러 판정: 평문은 /cia/rp/create 의 1회 응답에만). */
function rpSlotView(slot) {
  const e = slot.arid ? state.rps[slot.arid] : null;
  return { name: slot.name, status: e ? e.status : slot.status, origin: e ? e.origin : (slot.origin ?? null), arid: slot.arid, requestedAt: e ? e.requestedAt : slot.createdAt, createdAt: slot.createdAt, certRequestedAt: e?.certRequestedAt ?? null };
}
app.get('/cia/rp/me', requireOperator, (req, res) => {
  const opId = req.session.operator;
  const rps = Object.values(state.rpSlots).filter((s) => s.opId === opId).map(rpSlotView);
  res.json({ id: opId, rps });
});
const RP_ORIGIN_RE = /^https?:\/\/[^/\s]+$/;   // register_rp 와 같은 모양 — http(s)://host[:port], 경로 없음
/** 서비스 주소(2026-11-06): 앞뒤 공백·끝 슬래시만 떼고, 그 뒤에는 **정규형**(URL.origin 과 같음 — 소문자 호스트, 기본 포트 생략, 경로 없음)만 받는다.
 *  register_rp 는 RP 가 보낸 origin 을 그대로 대조·인증서에 넣으므로(정규화하지 않는다) 슬롯 주소도 RP 가 보낼 문자열 그대로여야 한다.
 *  IPv6 리터럴은 받지 않는다(new_rp.sh --host 에 못 쓴다). 형식이 아니면 null. (리뷰 HIGH-1)
 *  2026-11-11(사용자 지적): 스킴 없이 "localhost:3100" 처럼 넣으면 http:// 를 붙여 본다 — 그 밖의 정규화(대문자·경로)는 여전히 하지 않는다. */
function canonicalOrigin(v) {
  if (typeof v !== 'string') return null;
  let s = v.trim().replace(/\/+$/, '');
  if (s && !/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = `http://${s}`;
  if (!RP_ORIGIN_RE.test(s)) return null;
  let u; try { u = new URL(s); } catch { return null; }
  if (u.origin !== s || u.hostname.startsWith('[')) return null;
  return s;
}
/** 기동 명령(§6): 주소에서 포트·호스트를 채운다. new_rp.sh 는 로컬이면 http://localhost:PORT, --host IP 면 http://IP:PORT 로 등록하므로 그 밖의
 *  주소(127.0.0.1, https, 기본 포트)는 --public-origin 으로 그대로 넘긴다(2026-11-06 리뷰 HIGH-1). 그전에는 자리표시(<port>) 였다. */
function rpStartCommand(name, origin, key) {
  const u = new URL(origin);
  const port = u.port || (u.protocol === 'https:' ? '443' : '80');
  const plainHttp = u.protocol === 'http:' && u.port !== '';
  if (u.hostname === 'localhost' && plainHttp) return `bash scripts/new_rp.sh ${name} ${port} ${key}`;
  const loopback = u.hostname === '127.0.0.1';
  const hostArg = loopback ? '' : ` --host ${u.hostname}`;
  const pubArg = (plainHttp && !loopback) ? '' : ` --public-origin ${origin}`;
  return `bash scripts/new_rp.sh ${name} ${port} ${key}${hostArg}${pubArg}`;
}
app.post('/cia/rp/create', requireOperator, (req, res) => {
  const { name, origin: originIn } = req.body ?? {};
  if (typeof name !== 'string' || !RP_SLOT_NAME_RE.test(name)) return res.status(400).json({ error: 'name 은 zk 로 시작하는 영문·숫자 1~15자', reason: 'bad_name' });
  // 2026-11-06: 서비스 주소(origin)도 받는다 — RP 서버가 등록할 때 보내는 origin 과 맞아야 하고(register_rp 의 origin_mismatch), 기동 명령의 포트·호스트를 여기서 채운다.
  const origin = canonicalOrigin(originIn);
  if (!origin) return res.status(400).json({ error: 'origin 은 정규형 http(s)://host[:port] (소문자 호스트, 기본 포트 생략, 경로 없음, IPv6 리터럴 불가)', reason: 'bad_origin' });
  const opId = req.session.operator;
  // 키를 잃은 슬롯(2026-12-19 점검 C#1, 판정 P11): 키는 이 응답에만 있다 — 복사하기 전에 새로 고치거나 로그아웃하면 그 이름·주소로 다시 만들 길이 없었다(409).
  // 같은 운영자가 같은 이름·같은 주소로 다시 만들면, 그 슬롯이 아직 'created'(등록 요청이 한 번도 없다)일 때만 키를 새로 낸다 — 옛 키는 해시가 바뀌어 더 쓰이지 않는다.
  const mine = Object.values(state.rpSlots).find((s) => s.opId === opId && s.name === name);
  if (mine && mine.origin === origin && mine.status === 'created' && !mine.arid) {
    const key = randomBytes(32).toString('hex');
    Object.assign(mine, newPw(key), { keyTag: rpKeyTag(key), rekeyedAt: new Date().toISOString() });
    persist();
    return res.status(201).json({ name, origin, key, command: rpStartCommand(name, origin, key), status: 'created', arid: null, rekeyed: true });
  }
  if (mine) return res.status(409).json({ error: 'name_taken', reason: 'name_taken' });
  // 주소는 운영자를 넘어 슬롯 하나에만 — 누가든 그 주소로 만든(거부되지 않은) 슬롯이 있거나, 다른 운영자에게 이미 묶인 등록이 있으면 409.
  const slotStatus = (sl) => (sl.arid ? state.rps[sl.arid]?.status : sl.status);
  if (Object.values(state.rpSlots).some((sl) => sl.origin === origin && !['denied', 'retired'].includes(slotStatus(sl)))) return res.status(409).json({ error: 'origin_taken', reason: 'origin_taken' });
  // 거부된 주소를 넘겨받는 경우 옛 슬롯은 은퇴시킨다(status 'retired', arid 해제) — 그 키는 더 이상 되찾기(register_rp)에 쓰이지 않아
  // 두 운영자가 pending 항목을 번갈아 가져가는 핑퐁이 없다(2026-11-06 리뷰 MEDIUM-2).
  for (const sl of Object.values(state.rpSlots)) if (sl.origin === origin && slotStatus(sl) === 'denied') { sl.status = 'retired'; sl.arid = null; }
  // 같은 주소로 이미 들어온 운영자 없는 등록(zkONE·zkTWO 의 기동 자동 등록)이 있으면 이 슬롯에 묶는다 — 운영자 계정을 데모 때 만들어도
  // RP 서버를 다시 띄우지 않고 아래 "인증서 발급" 으로 이어진다. 이름이 다르면 묶지 않고 409(그 주소의 RP 는 다른 이름으로 등록돼 있다).
  const bindArid = Object.keys(state.rps).find((a) => state.rps[a].origin === origin && state.rps[a].status !== 'denied') ?? null;
  const bindE = bindArid ? state.rps[bindArid] : null;
  if (bindE && bindE.operator != null) return res.status(409).json({ error: 'origin_taken', reason: 'origin_taken' });
  if (bindE && bindE.name !== name) return res.status(409).json({ error: 'origin_name_mismatch', reason: 'origin_name_mismatch', registeredName: bindE.name });
  const key = randomBytes(32).toString('hex');
  const slotId = randomBytes(16).toString('hex');   // 상태의 object key — rp_key(비밀) 가 아니라 내부 식별자일 뿐이다
  const slot = state.rpSlots[slotId] = { opId, name, origin, ...newPw(key), keyTag: rpKeyTag(key), status: 'created', createdAt: new Date().toISOString(), arid: null };   // keyTag: 조회 인덱스(리뷰 C2)
  if (bindE) { bindE.operator = opId; slot.arid = bindArid; slot.status = 'pending'; }   // 묶인 뒤의 상태·주소는 rpSlotView 가 state.rps 쪽을 본다
  persist();
  const view = rpSlotView(slot);
  res.status(201).json({ name, origin, key, command: rpStartCommand(name, origin, key), status: view.status, arid: view.arid });
});
// 2026-11-06(사용자 결정): 운영자는 인증서를 **요청**만 한다 — 발급(승인)은 관리자(/admin 의 /cia/rps/:arid/approve)가 한다. 요청은 등록(arid)이
// 묶인 pending 항목에 certRequestedAt 을 찍는 것뿐이고(멱등), 관리자 목록에 "발급 요청됨" 으로 보인다. 승인되면 운영자 표가 "발급됨" 으로 바뀌고
// RP 서버는 다음 폴링(5초)에 cert_s 를 받는다. (그전에 있던 운영자 자체 승인 /cia/rp/issue 는 뺐다 — 관리자 승인이 신뢰의 기준이다.)
app.post('/cia/rp/request_cert', requireOperator, (req, res) => {
  const { name } = req.body ?? {};
  const slot = Object.values(state.rpSlots).find((s) => s.opId === req.session.operator && s.name === name);
  if (!slot) return res.status(404).json({ error: 'unknown_rp', reason: 'unknown_rp' });
  const e = slot.arid ? state.rps[slot.arid] : null;
  if (!e) return res.status(409).json({ error: 'rp_not_registered', reason: 'rp_not_registered' });
  if (e.status === 'approved') return res.status(409).json({ error: 'already_issued', reason: 'already_issued' });
  if (e.status !== 'pending') return res.status(409).json({ error: `already ${e.status}`, reason: 'rp_denied' });
  if (!e.certRequestedAt) { e.certRequestedAt = new Date().toISOString(); persist(); }
  res.json({ name, arid: slot.arid, status: e.status, requested: true, certRequestedAt: e.certRequestedAt });
});

// ---- Task 10(B1, 2026-10-22 스펙 §3.1~3.3): 사용자 계정·세션·1회용 코드 ----
// 모두 같은 오리진(IdP 자신의 /user·/login 페이지)에서만 부른다 — CORS 를 열지 않는다(스펙 §3.3).
const requireUser = (req, res, next) => { if (!req.session?.uid || !state.accounts[req.session.uid]) return res.status(401).json({ error: 'login required', reason: 'login_required' }); next(); };
/** 사용자당 활성 자격증명의 Cf_u(없으면 null) — /cia/user/me·/cia/accounts 가 같이 쓴다. */
function activeCfU(a) { return (a.creds ?? []).find((c) => !c.revoked)?.Cf_u ?? null; }

app.post('/cia/signup', (req, res) => {
  const { id, pwd } = req.body ?? {};
  // 아이디(2026-11-03): 영문·숫자로 시작하는 3~32자(영문·숫자·. _ -). 형식이 틀리면 400 bad_id, 이미 있으면 409 id_taken — 가입 폼은 두 사유를 따로 보인다.
  if (typeof id !== 'string' || !LOGIN_ID_RE.test(id)) return res.status(400).json({ error: 'id 는 영문·숫자로 시작하는 3~32자(영문·숫자·. _ -)', reason: 'bad_id' });
  if (typeof pwd !== 'string' || pwd.length < 8) return res.status(400).json({ error: 'pwd 는 8자 이상', reason: 'signup_failed' });
  if (uidByLoginId(id)) return res.status(409).json({ error: 'id already taken', reason: 'id_taken' });
  // 수정 라운드 1: nextUid 가 이미 쓰인 자리를 가리킬 수 있는 드문 경우(손으로 적은 상태 파일 등)에 500 대신 다음 uid 로 재시도한다 —
  // 가입은 사용자가 거의 실패를 겪지 않아야 하는 경로라 조용히 건너뛰는 쪽을 골랐다(대안인 409 는 사용자에게 "다시 눌러라" 를 요구한다).
  let uid;
  do { uid = String(state.nextUid++); } while (state.accounts[uid]);
  state.accounts[uid] = newAccountRecord({ ...newPw(pwd), loginId: id });
  state.loginIds[loginIdKey(id)] = uid;
  persist();
  res.status(201).json({ uid, id });
});
app.post('/cia/user/login', (req, res) => {
  const { id, uid: uidIn, pwd } = req.body ?? {};
  // 아이디(2026-11-03)가 오면 색인 → 10진 uid 순으로 해석한다(resolveLogin — 아이디 없는 옛 계정·시드·Google 계정은 uid 를 아이디 칸에 넣는다).
  // 옛 경로의 uid 필드도 그대로 받는다. 모르는 아이디도 401 로 같게 답한다(응답 시간·가입의 409 로는 존재가 드러날 수 있다 — 데모 범위).
  const uid = typeof id === 'string' ? resolveLogin(id) : (isDec(uidIn) ? uidIn : null);
  if (!uid || !pwOk(state.accounts[uid], pwd)) return res.status(401).json({ error: 'invalid credentials', reason: 'invalid_credentials' });
  // 세션 고정 방지(보안 리뷰 2026-10-23) + 운영자 세션 공존(수정 라운드 1, loginKeepingOtherRole 위) — 로그인마다
  // 세션 id 를 새로 받으면서(로그인 전에 심어 둔 sid 로 로그인 뒤 들어오지 못하게) 운영자 세션이 있으면 보존한다.
  loginKeepingOtherRole(req, res, { role: 'uid', value: uid, other: 'operator' }, () => res.json({ uid, id: state.accounts[uid].loginId ?? null }));
});
app.post('/cia/user/logout', (req, res) => logoutRole(req, res, 'uid', 'operator'));
// ---- 증명 로그인(스펙 2026-11-19 passkey-proof-login L7·L9·L10) ----
// 비밀번호 대신 "이 계정 auid 의 s_u 를 안다" 는 π_IdP 로 들어온다(passkey-web: 패스키 → s_u). 발급 정책이 key 일 때만 받는다 — code 정책(스냅 데모)에서는
// 비밀번호가 계정 관리의 관문으로 남는다. 같은 오리진(/user 페이지) 전용이라 CORS 를 열지 않는다. 증명은 지갑 창이 만들어 /user 페이지에 돌려준다.
// 챌린지는 그 브라우저에 묶는다 — 한 번 낸 증명은 그 브라우저의 그 챌린지에만 맞는다(tag 가 ctx = loginCtx(nonce) 에 묶인다).
// 리뷰(2026-11-19) M1·M2·M3: 묶는 자리는 로그인 세션(cia.sid)이 아니라 **전용 쿠키(cia.lc) + 서버의 표**다. 로그인 전 요청이 세션을 만들면 (1) 인증 없는 요청이
// 만료 없는 세션을 끝없이 쌓고 (2) 남의 사이트의 폼 POST 가 새 세션 쿠키로 로그인을 풀 수 있고 (3) 세션 저장이 응답 때라 "시도하면 지운다" 가 동시 요청에 깨진다.
// 표는 크기 상한을 두고(넘치면 오래된 것부터 버린다) 검증 **전에** 동기적으로 지운다. JSON 이 아닌 POST 는 받지 않는다(다른 사이트의 폼은 여기서 끝난다).
const proofLoginOff = (res) => res.status(403).json({ error: 'proof login disabled', reason: 'proof_login_disabled' });
const LC_COOKIE = 'cia.lc', LC_PATH = '/cia/user', LC_MAX = 2000;
const loginChallenges = new Map();   // 쿠키 값(32B hex) → { nonce, expiresAt }
const readCookie = (req, name) => {
  for (const part of String(req.headers.cookie ?? '').split(';')) { const i = part.indexOf('='); if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim(); }
  return null;
};
app.post('/cia/user/login_challenge', jsonBodyOnly, (req, res) => {
  if (ISSUE_AUTH !== 'key') return proofLoginOff(res);
  const now = Date.now();
  for (const [k, v] of loginChallenges) if (v.expiresAt < now) loginChallenges.delete(k);
  while (loginChallenges.size >= LC_MAX) loginChallenges.delete(loginChallenges.keys().next().value);
  const id = randomBytes(32).toString('hex');
  const ch = { nonce: randomScalar().toString(), expiresAt: now + LOGIN_CHALLENGE_TTL_MS };
  loginChallenges.set(id, ch);
  res.cookie(LC_COOKIE, id, { httpOnly: true, sameSite: 'lax', path: LC_PATH, maxAge: LOGIN_CHALLENGE_TTL_MS });
  res.json(ch);
});
app.post('/cia/user/login_proof', jsonBodyOnly, async (req, res) => {
  try {
    if (ISSUE_AUTH !== 'key') return proofLoginOff(res);
    const { uid, nonce } = req.body ?? {};
    const lc = readCookie(req, LC_COOKIE);
    const ch = lc ? loginChallenges.get(lc) ?? null : null;
    if (lc) { loginChallenges.delete(lc); res.clearCookie(LC_COOKIE, { path: LC_PATH }); }   // 1회용 — 아래의 await 전에 지운다. 무엇으로 끝나든 이 챌린지는 다시 못 쓴다
    if (!ch || typeof ch.nonce !== 'string' || !(ch.expiresAt >= Date.now()) || nonce !== ch.nonce) return res.status(401).json({ error: 'login challenge expired', reason: 'login_challenge_expired' });
    // 모르는 계정·등록 전 계정(auid 없음)·형식이 틀린 요청·틀린 증명을 가르지 않는다(L10 — 비밀번호 로그인과 같은 원칙). 계정 상태 규칙도 비밀번호 로그인과 같다.
    const denied = () => res.status(401).json({ error: 'invalid credentials', reason: 'invalid_credentials' });
    const a = isDec(uid) && Object.hasOwn(state.accounts, uid) ? state.accounts[uid] : null;
    if (!a?.auid) return denied();
    const au = await checkIdpAuth({ uid, auid: a.auid, ctx: await loginCtx({ nonce: BigInt(ch.nonce) }), body: req.body });
    if (au.error) return au.error.status === 503 ? res.status(503).json(au.error.body) : denied();
    loginKeepingOtherRole(req, res, { role: 'uid', value: uid, other: 'operator' }, () => res.json({ uid, id: a.loginId ?? null }));
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// 2026-11-13(사용자 결정): 속성 도구(스냅 오리진의 /attr.html)가 uid 를 묻지 않고 zkIdP 로그인 세션에서 받아온다. 쿠키를 싣는 교차 오리진 읽기는 이 경로 하나뿐이고
// (credentials:true — userCors 와 따로 둔다), 스냅 오리진에만 열며 uid 만 돌려준다 — 프로필·auid·슬롯은 /cia/user/me(같은 오리진 전용)에 그대로 둔다.
// 스냅 오리진은 등록 때 어차피 uid 를 받는다(등록 코드와 함께). 세션 쿠키는 SameSite=Lax 라 같은 사이트(localhost)의 스냅 화면에서만 실린다.
const uidCors = cors({ origin: (origin, cb) => cb(null, origin === WALLET_AGENT_ORIGIN), methods: ['GET'], credentials: true });
app.get('/cia/user/uid', uidCors, requireUser, (req, res) => res.json({ uid: req.session.uid }));
app.get('/cia/user/me', requireUser, (req, res) => {
  const uid = req.session.uid, a = state.accounts[uid];
  res.json({ uid, id: a.loginId ?? null, registered: Boolean(a.auid), auid: a.auid, slot: a.slot, provider: a.provider, signup: a.signup ? { provider: a.signup.provider } : null, disabled: a.disabled, activeCf_u: activeCfU(a), registryLeaf: a.slot === null ? null : registry.leafAt(a.slot).toString(), profile: a.profile ?? null });
});
// 프로필(2026-11-09 Phase 1): OIDC profile 스코프의 `name` 한 칸. 사용자가 속성 도구(지갑 오리진 /attr.html)에서 만든 커밋먼트를 붙여 넣는다 —
// IdP 는 형식만 보고(한 줄·256자 이하) 뜻은 모른다(불투명). 지갑 등록 여부와 무관하게 로그인만 하면 저장할 수 있다(사용자 결정: MetaMask 와 별개 흐름).
// 빈 문자열이면 지운다. 2026-11-11 부터 ID 토큰에는 싣지 않는다(RP 간 연결 방지) — IdP 에만 남는다.
// 2026-11-11(사용자 결정): 이미 저장된 값을 **다른 값으로** 바꾸면 속성 변경으로 보고 retireForAttrChange 를 탄다(첫 저장·같은 값·비우기는 아님).
app.post('/cia/user/profile', requireUser, async (req, res) => {
  try {
    const { name } = req.body ?? {};
    if (typeof name !== 'string' || name.length > 256 || /[\u0000-\u001f\u007f]/.test(name)) return res.status(400).json({ error: 'bad_profile', reason: 'bad_profile' });
    const a = state.accounts[req.session.uid];
    const v = name.trim();
    const changed = Boolean(v) && Boolean(a.profile?.name) && a.profile.name !== v;
    if (v) a.profile = { name: v, updatedAt: new Date().toISOString() }; else delete a.profile;
    persist();
    const r = changed ? await retireForAttrChange(req.session.uid) : { retired: 0, published: false };
    res.json({ profile: a.profile ?? null, ...r });
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});
/** 속성 변경(2026-11-11): 활성 C_u 를 은퇴시키고 슬롯을 비운다(scope=credential 과 같다 — 다음 로그인이 새 속성의 C_u 로 다시 채운다).
 *  2026-12-07(RCL 제거): 살아 있는 세션을 폐기 트리에 넣던 일은 없어졌다 — zkIdP 는 세션을 모른다. 옛 C_u 의 세션은 등록부 대조(슬롯 0)로 막히고,
 *  등록부 root 유효 창 동안만 옛 root 로 남을 수 있다. */
async function retireForAttrChange(uid) {
  const retired = retireActiveCred(uid);
  if (retired) setSlot(uid, 0n);
  persist();
  const pub = retired ? await publishSafely() : { published: false };
  return { retired, published: Boolean(pub.published) };
}
app.post('/cia/user/register_code', requireUser, (req, res) => {
  const a = state.accounts[req.session.uid];
  if (a.auid) return res.status(409).json({ error: 'already registered', reason: 'already_registered' });
  res.json(issueCode({ uid: req.session.uid, purpose: 'register' }));
});
// 세션 버전의 자기 폐기(Task 12, B3, `/user` 페이지). 비밀번호는 요청 본문에 받지만 uid 는 요청에 싣지 않는다 —
// 세션이 이미 세운 uid 에 묶인다(다른 uid 를 적어 보내도 무시된다). 처리는 /cia/account/self_revoke(§6.5.1, 세션
// 없이 {uid, pwd} 를 함께 받는 옛 경로 — web 모드가 그대로 쓴다)와 같은 revokeAccount 를 탄다.
app.post('/cia/user/self_revoke', requireUser, async (req, res) => {
  try {
    const { pwd } = req.body ?? {};
    const uid = req.session.uid;
    if (!pwOk(state.accounts[uid], pwd)) return res.status(401).json({ error: 'invalid credentials', reason: 'invalid_credentials' });
    // 가입만 하고 등록 전인 계정(auid:null)도 "미등록" — /cia/account/self_revoke 와 같은 기준(아래 §6.5.1 주석).
    if (!state.accounts[uid]?.auid) return res.status(404).json({ error: 'unknown account' });
    const r = await revokeAccount(uid);
    res.json(r);
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});
// 2026-11-06(사용자 요청): 지갑 연결 해제 — 계정은 남기고 지갑 등록(auid·슬롯)만 푼다. 활성 자격증명은 은퇴·게시(계정 폐기와 같은 등록부 처리)하되
// disabled 는 걸지 않아 같은 아이디로 새 지갑을 다시 등록할 수 있다(registerAccount 는 auid 가 없으면 받고 슬롯은 새로 배정한다 — 번호 재사용 없음).
// 지갑(Snap·에이전트) 쪽은 사용자가 "Snap 초기화" 로 비운다.
app.post('/cia/user/unlink_wallet', requireUser, async (req, res) => {
  try {
    const { pwd } = req.body ?? {};
    const uid = req.session.uid, acct = state.accounts[uid];
    if (!pwOk(acct, pwd)) return res.status(401).json({ error: 'invalid credentials', reason: 'invalid_credentials' });
    if (!acct.auid) return res.status(409).json({ error: 'not registered', reason: 'not_registered' });
    const retired = retireActiveCred(uid);
    if (retired) setSlot(uid, 0n);
    acct.auid = null; acct.slotRetired = true;
    acct.lastAuidS = null;   // 최신 auid_s(2026-11-12)는 방금 푼 auid 에서 나온 값이다 — 함께 지운다
    acct.lastAridS = null;   // 최신 arid_s(2026-11-19)도 같은 발급의 값이다
    acct.lastIssue = null;
    persist();
    const pub = retired ? await publishSafely() : { published: false };
    res.json({ unlinked: true, retired, published: Boolean(pub.published) });
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});
// 인증 창(§4)이 부른다 — 세션 없이도 된다. pwd 검사 → 등록 상태 → auid 일치 순으로 본다(틀린 비밀번호에는 등록 여부를 알려주지 않는다).
// 2026-11-10: 본인 확인은 아이디·비밀번호뿐이다 — 11-09 의 method=google|naver(연결된 외부 계정)는 RP 직접 연결로 옮겨 없앴다(bad_method).
app.post('/cia/auth/code', (req, res) => {
  const { uid: uidIn, id, pwd, auid, purpose = 'issue', method = 'password' } = req.body ?? {};
  if (purpose !== 'issue' && purpose !== 'register') return res.status(400).json({ error: 'bad_purpose', reason: 'bad_purpose' });
  if (method !== 'password') return res.status(400).json({ error: 'bad_method', reason: 'bad_method' });
  // 2026-11-03: 인증 창은 아이디를 보낸다(id). 아이디 색인에 없으면 10진 uid 로 본다(한 칸에 "아이디 또는 uid") — API 의 uid 는 그대로.
  const uid = typeof id === 'string' ? resolveLogin(id) : (isDec(uidIn) ? uidIn : null);
  const a = uid ? state.accounts[uid] : null;
  if (!pwOk(a, pwd)) return res.status(401).json({ error: 'invalid credentials', reason: 'invalid_credentials' });
  // 등록 코드(2026-11-09, 사용자 결정): 지갑 등록은 zkIdP 페이지가 아니라 서비스의 "zkIdP 로 로그인" 중에 처음 한 번 일어난다 — 팝업이 이 인증 창을 등록 모드로 열고
  // 아이디·비밀번호와 auid(2026-11-11 — 속성 도구가 계산해 보여 준 값)를 넣으면 등록 코드와 uid 를 받아 /cia/register 로 간다. 이미 등록된 계정이면 409.
  if (purpose === 'register') {
    // 2026-11-11(사용자 결정): 첫 등록에도 auid 를 받는다 — 속성 도구가 salt 로 계산해 보여 준 값(2026-11-13 부터 uid 없음). 코드에 묶어 /cia/register 의 auid 와 대조한다.
    if (!isDec(auid)) return res.status(400).json({ error: 'auid required', reason: 'bad_auid' });
    // 2026-11-12(스펙 snap-derived-secrets S3): 이미 등록된 계정도 같은 auid 면 등록 코드를 준다 — 복구(같은 비밀로 다시 등록). 다르면 409.
    if (a.auid && String(a.auid) !== BigInt(auid).toString()) return res.status(409).json({ error: 'already registered', reason: 'already_registered' });
    return res.json({ ...issueCode({ uid, purpose: 'register', auid: BigInt(auid).toString() }), uid, purpose: 'register' });
  }
  if (!a.auid) return res.status(409).json({ error: 'not registered', reason: 'not_registered' });
  if (!isDec(auid) || BigInt(auid).toString() !== a.auid) return res.status(403).json({ error: 'auid mismatch', reason: 'auid_mismatch' });
  res.json(issueCode({ uid, purpose: 'issue', auid: a.auid }));
});

// V11 §3.1 등록. 지갑이 auid = Poseidon(T_AUID2, s_u) 를 내고 "그 s_u 를 안다" 는 π_IdP 로 인증한다(스펙 2026-11-12 no-pk-u — 등록 키와 등록 서명은 없다).
// IdP 는 슬롯 번호를 배정한다. 속성은 받지 않는다(D15). 신원은 데모 계정 {uid, pwd|code} 또는 Google ID 토큰 {id_token}(nonce 는 이 요청의 tag 에 묶임) 중 하나.
// ---- 패스키 가입(스펙 2026-11-20 passkey-google-signup §3) ----
// π_IdP 의 공개 입력에 uid 가 들어가므로, 지갑 창은 Google 로 가기 전에 uid 를 예약받아 등록 증명을 만든다. 예약은 메모리에만 둔다(재시작하면 사라진다 —
// 그 가입은 처음부터 다시 한다). 인증이 없다 — /cia/signup(아이디·비밀번호 가입)과 같다. 버려진 예약만큼 uid 번호가 건너뛴다.
const SIGNUP_RESERVE_TTL_MS = 10 * 60_000, SIGNUP_RESERVE_MAX = 500;
const signupReservations = new Map();   // uid(10진) → expiresAt
const signupOff = (res) => res.status(403).json({ error: 'passkey signup disabled', reason: 'signup_disabled' });
const signupReserved = (uid) => { const e = signupReservations.get(uid); return e !== undefined && e >= Date.now() && !state.accounts[uid]; };
const SIGNUP_EMAIL_RE = /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}$/;   // 모양만 본다(확인은 Google 이 했다 — email_verified). 화면에 아이디로 찍히는 값이라 글자 종류를 좁게 둔다
app.post('/cia/signup/reserve', userCors, jsonBodyOnly, (req, res) => {
  if (!OIDC_SIGNUP) return signupOff(res);
  const now = Date.now();
  for (const [u, e] of signupReservations) if (e < now) signupReservations.delete(u);
  while (signupReservations.size >= SIGNUP_RESERVE_MAX) signupReservations.delete(signupReservations.keys().next().value);
  let uid;
  do { uid = String(state.nextUid++); } while (state.accounts[uid]);
  signupReservations.set(uid, now + SIGNUP_RESERVE_TTL_MS);
  persist();   // nextUid — 재시작 뒤에도 같은 번호를 다시 내주지 않는다
  res.json({ uid });
});
/** /cia/register 의 세 번째 길(signup: true): Google 토큰으로 확인한 이메일을 아이디로 계정을 만들고 그 자리에서 등록한다. 같은 Google 계정(sub)의 계정은 하나다 —
 *  이미 있으면 그 uid 를 알려 주고(409 signup_exists), 그 uid 로 같은 패스키(auid)가 오면 기존 등록을 돌려준다(복구). 토큰 nonce 는 검증된 tag 에 대조한다(G4). */
async function signupRegister(req, res) {
  const { signup, uid, id_token, auid } = req.body ?? {};
  if (signup !== true || !isDec(uid) || BigInt(uid).toString() !== uid || typeof id_token !== 'string' || !isDec(auid)) return res.status(400).json({ error: `signup: true, uid, id_token, auid, n, ${AUTH_FIELDS} required` });
  if (!OIDC_SIGNUP) return signupOff(res);
  const o = await oidcUid(id_token, REG_PREFIX); if (o.error) return res.status(o.error.status).json(o.error.body);
  if (!o.emailVerified || typeof o.email !== 'string' || !SIGNUP_EMAIL_RE.test(o.email)) return res.status(403).json({ error: 'email not verified', reason: 'signup_email_unverified' });
  const sub = createHash('sha256').update(`${OIDC.provider}|${o.sub}`).digest('hex');   // sub 원문은 두지 않는다
  const owner = Object.entries(state.accounts).find(([, a]) => a?.signup?.provider === OIDC.provider && a.signup.sub === sub)?.[0] ?? null;
  if (owner !== null && owner !== uid) return res.status(409).json({ error: 'google account already signed up', reason: 'signup_exists', uid: owner });
  if (owner !== null && state.accounts[owner].auid && state.accounts[owner].auid !== BigInt(auid).toString()) return res.status(409).json({ error: 'another passkey', reason: 'signup_other_passkey' });
  if (owner === null && !signupReserved(uid)) return res.status(409).json({ error: 'uid not reserved', reason: 'signup_reservation_invalid' });
  const checkTag = (tag) => (o.nonce === regNonce(tag) ? null : { status: 400, body: { error: 'oidc_nonce_mismatch', reason: 'oidc_nonce_mismatch', detail: 'nonce 가 이 등록 요청의 tag 와 다르다' } });
  // 새 계정은 증명·nonce 를 본 뒤, 등록 바로 앞에서 만든다(예약 소진과 함께 — 동기). registerAccount 가 그 레코드에 auid·슬롯을 채우고 한 번에 저장한다.
  const beforeCommit = owner !== null ? undefined : () => {
    if (!signupReserved(uid)) return false;
    signupReservations.delete(uid);
    state.accounts[uid] = Object.assign(newAccountRecord({ loginId: o.email }), { signup: { provider: OIDC.provider, sub, email: o.email } });
    return true;
  };
  const made = await registerAccount({ uid, provider: 'demo', auid, auth: req.body, checkTag, beforeCommit });
  if (made.error) return res.status(made.error.status).json(made.error.body);
  res.status(201).json({ slot: made.slot, schemaHash: ATTR_SCHEMA_HASH, uid, provider: 'demo', email: state.accounts[uid].loginId ?? null, ...(made.restored ? { restored: true } : {}) });
}
app.post('/cia/register', userCors, async (req, res) => {
  // 패스키 가입(2026-11-20) — 아래 두 길과 섞이지 않는다
  if (req.body?.signup !== undefined) return signupRegister(req, res).catch((e) => { if (!res.headersSent) res.status(500).json({ error: e.message }); });
  const { uid: uidIn, pwd, code, id_token, auid } = req.body ?? {};
  if (!isDec(auid)) return res.status(400).json({ error: `auid, n, ${AUTH_FIELDS} required` });
  // 수정 라운드 1: 모호성 검사를 uid 뿐 아니라 pwd·code 도 보게 복원한다 — {pwd 또는 code} 가 uid 없이 id_token 과 함께 오는 것도
  // "둘 다 있음" 으로 막는다(이전엔 uid 가 없으면 통과해 id_token 경로로 조용히 흘렀다).
  const demoPath = uidIn !== undefined || pwd !== undefined || code !== undefined, oidcPath = id_token !== undefined;
  if (demoPath === oidcPath) return res.status(400).json({ error: '{uid, pwd 또는 code} 또는 {id_token} 중 하나만' });   // 둘 다 없거나 둘 다 있음
  let uid, provider, oidcNonce = null;
  if (oidcPath) {
    if (typeof id_token !== 'string') return res.status(400).json({ error: 'id_token 은 문자열' });
    const o = await oidcUid(id_token, REG_PREFIX); if (o.error) return res.status(o.error.status).json(o.error.body);
    oidcNonce = o.nonce;   // 아래 registerAccount 가 증명을 본 뒤 이 요청의 tag 에 대조한다
    // 연결 로그인 L3(2026-11-09 리뷰 I-1): 이미 아이디 계정에 연결된 Google 은 래퍼 계정을 따로 만들지 않는다(같은 신원이 두 계정으로 갈라지지 않게).
    uid = o.uid; provider = OIDC.provider;
  } else {
    if (!isDec(uidIn)) return res.status(400).json({ error: `uid, (pwd 또는 code), auid, n, ${AUTH_FIELDS} required` });
    // 가입 계정(§3.1): POST /cia/user/register_code 로 받은 1회용 코드(purpose register), 또는(API·옛 흐름 호환) 가입 비밀번호.
    // 수정 라운드 1(스펙 "성공 시 소진"): code 는 여기서 조회만 하고(peek, 소비 안 함) — 실제 소비는 π_IdP 검증을 통과한 뒤
    // registerAccount 의 beforeCommit 이 상태 변경 바로 앞에서 한다. 그래야 증명이 틀려 등록이 실패해도 코드가 타지 않는다.
    if (code !== undefined) {
      // 2026-11-11: 코드에 묶인 auid(인증 창에 붙여 넣은 값)와 지금 등록하는 auid 가 다르면 — 속성 커밋먼트와 다른 salt 로 등록하려는 경우 — 따로 알린다.
      const ce = typeof code === 'string' && Object.hasOwn(state.codes, code) ? state.codes[code] : null;
      if (ce && ce.purpose === 'register' && ce.uid === uidIn && ce.auid !== null && ce.auid !== BigInt(auid).toString()) return res.status(403).json({ error: 'register auid mismatch', reason: 'register_auid_mismatch' });
      if (!peekCode(code, { uid: uidIn, purpose: 'register', auid: BigInt(auid).toString() })) return res.status(401).json({ error: 'bad_code', reason: 'bad_code' });
    } else {
      if (typeof pwd !== 'string') return res.status(400).json({ error: `uid, (pwd 또는 code), auid, n, ${AUTH_FIELDS} required` });
      if (!pwOk(state.accounts[uidIn], pwd)) return res.status(401).json({ error: 'invalid credentials', reason: 'invalid_credentials' });
    }
    uid = uidIn; provider = 'demo';
  }
  const beforeCommit = (oidcPath || code === undefined) ? undefined : () => consumeCode(code, { uid: uidIn, purpose: 'register', auid: BigInt(auid).toString() });
  // Google: 토큰의 nonce 는 **검증된** tag 에 묶여 있어야 한다 — 증명을 본 뒤, 상태를 바꾸기 전에 대조한다(리뷰 C1 의 순서 요건).
  const checkTag = oidcNonce === null ? undefined : (tag) => (oidcNonce === regNonce(tag) ? null : { status: 400, body: { error: 'oidc_nonce_mismatch', reason: 'oidc_nonce_mismatch', detail: 'nonce 가 이 등록 요청의 tag 와 다르다' } });
  const made = await registerAccount({ uid, provider, auid, auth: req.body, checkTag, beforeCommit });
  if (made.error) return res.status(made.error.status).json(made.error.body);
  // 2026-11-09: 등록 코드로 등록했으면(서비스 첫 로그인 중의 등록) 같은 사용자가 비밀번호를 다시 넣지 않고 바로 발급으로 이어 가게 이 auid 에 묶인
  // 발급 코드를 함께 준다(인증 창에서 방금 비밀번호를 확인했다). ISSUE_AUTH 가 key 모드면 쓰이지 않을 뿐 해는 없다(1회용·TTL).
  const issue_code = code !== undefined ? issueCode({ uid, purpose: 'issue', auid: BigInt(auid).toString() }).code : undefined;
  // 복구(2026-11-12)는 저장된 provider 가 정본 — 같은 상태로 201 을 준다(에이전트·헬퍼가 201 만 등록 성공으로 본다, 계획 Ruling P1).
  res.status(201).json({ slot: made.slot, schemaHash: ATTR_SCHEMA_HASH, uid, provider: made.restored ? (state.accounts[uid].provider ?? provider) : provider, ...(issue_code ? { issue_code } : {}), ...(made.restored ? { restored: true } : {}) });
});
/** 계정 등록의 공통 부분(/cia/register 와 /cia/issue 의 id_token 암묵 등록이 같이 쓴다): 409·auid 범위·π_IdP 인증·슬롯 배정.
 *  auth: /cia/register 의 요청 본문({ n, …π_IdP }) — 여기서 ctx = registerCtx(n) 으로 검증한다. verified:true 는 /cia/issue 의 암묵 등록 —
 *  호출자가 **발급 증명을 이 auid 로 이미 검증**했다(등록용 증명을 따로 받지 않는다, 스펙 §3.2).
 *  checkTag(tag): 증명을 본 뒤 부른다 — Google 등록이 토큰 nonce 를 tag 에 대조한다. null 이 아닌 { status, body } 를 돌려주면 그대로 실패.
 *  beforeCommit: 인증을 통과한 뒤, 상태 변경 바로 앞에서 동기로 부른다 — code 경로가 1회용 코드를 "성공 시에만" 태운다. false 면 401 bad_code.
 *  성공 { slot, restored? }, 실패 { error: { status, body } }. */
/** R11: uid 가 아닌 계정이 이 auid(스냅·패스키의 가명)를 쥐고 있는가. 한 스냅의 계정은 같은 IdP 에서 하나다.
 *  2026-11-21(사용자 결정 — 11-13 결정을 되돌림): 폐기된 계정도 auid 를 쥔다. 놓아 주면 장치를 훔친 사람이 새 계정(래퍼 방식이면 Google 계정 하나)으로 같은 패스키·같은 PPID 에
 *  돌아온다 — 피해자의 폐기가 그를 끊지 못한다. auid 가 풀리는 길은 관리자 삭제(/cia/account/delete)와 연결 해제(auid 를 비운다)뿐이다. */
const auidHeldByOther = (uid, auidStr) => Object.entries(state.accounts).some(([u, a]) => u !== String(uid) && a?.auid === auidStr);
async function registerAccount({ uid, provider, auid, auth = null, verified = false, checkTag, beforeCommit, fields = null }) {
  const fail = (status, body) => ({ error: { status, body } });
  if (!isDec(auid)) return fail(400, { error: 'auid required' });
  // "이미 등록됨" 은 auid 가 채워져 있을 때다(P3). 가입만 하고 등록 전인 계정·연결 해제한 계정(auid:null)은 막지 않는다.
  // 복구(스펙 snap-derived-secrets S3): 스냅 비밀이 시드에서 유도되므로, MetaMask 를 다시 깐 사용자는 같은 auid 로 다시 등록한다 — 저장값과 같고 증명이 맞으면
  // 슬롯을 새로 잡지 않고 기존 등록을 돌려준다(상태 변경·게시 없음). 다르면 409. 폐기된 계정은 되살리지 않는다.
  const prev = state.accounts[uid];
  const same = Boolean(prev?.auid) && String(prev.auid) === BigInt(auid).toString();
  if (prev?.auid && !same) return fail(409, { error: 'already registered' });
  if (same && prev.disabled) return fail(409, { error: 'account disabled', reason: 'account_disabled' });
  if (BigInt(auid) >= F.p) return fail(400, { error: 'auid is not a field element' });   // Poseidon 출력 범위 — 비정규 값은 등록부 리프·π 와 어긋난다
  if (!verified) {
    if (!auth || !isDec(auth.n) || BigInt(auth.n) >= F.p) return fail(400, { error: `n, ${AUTH_FIELDS} required` });
    const au = await checkIdpAuth({ uid, auid, ctx: await registerCtx({ n: BigInt(auth.n) }), body: auth });
    if (au.error) return au;
    const bad = checkTag ? checkTag(au.tag) : null;
    if (bad) return fail(bad.status, bad.body);
  }
  if (same) {
    if (beforeCommit && !beforeCommit()) return fail(401, { error: 'bad_code', reason: 'bad_code' });
    return { slot: prev.slot, restored: true };
  }
  // R11(2026-11-13 스펙 random-salt): auid = Poseidon(T_AUID2, salt) 는 스냅의 가명이라 계정이 달라도 같은 스냅이면 같다 — 같은 IdP 에서 한 스냅의 계정은 하나다.
  // 다른 계정이 이 auid 를 들고 있으면 거절한다 — 폐기된 계정도 쥔다(2026-11-21 사용자 결정, auidHeldByOther). 폐기된 계정 자신은 위에서 account_disabled.
  // 연결 해제로 auid 가 비워진 계정은 막지 않는다. 증명을 본 **뒤에** 검사한다 — 틀린 요청에
  // auid 가 등록돼 있는지를 알려 주지 않는다. 1회용 코드를 태우기 전이다. 아래 검사는 동기라 await 사이 경합에도 같은 답이다.
  const auidStr = BigInt(auid).toString();
  if (auidHeldByOther(uid, auidStr)) return fail(409, { error: 'auid taken', reason: 'auid_taken' });
  if (state.accounts[uid]?.auid) return fail(409, { error: 'already registered' });   // await 사이 경합
  // 다른 신원의 로그인 계정으로 붙은 uid 는 자기 계정을 만들지 못한다(보안 검토 2026-11-26 M-1 — 발급의 await 사이에 연결이 끝난 경우). 이 검사와 아래 기록은 같은 동기 구간이다.
  if (linkOwner(uid) !== null) return fail(409, { error: 'this login belongs to another account', reason: 'link_has_account' });
  if (beforeCommit && !beforeCommit()) return fail(401, { error: 'bad_code', reason: 'bad_code' });
  const slot = state.registry.next++;
  // 가입 때 만든 레코드(pwSalt·pwHash·pwAlgo·createdAt)가 있으면 그 자리를 채운다 — 새 객체로 덮어 비밀번호를 잃지 않는다(Task 10).
  const acct = state.accounts[uid] ??= newAccountRecord();
  Object.assign(acct, { auid: auidStr, slot, provider, ...(fields ?? {}) });
  persist();
  return { slot };
}

// V9: 옛 지갑 상태 파일(슬롯 없음)·복구가 자기 슬롯 번호를 되찾는다. 인증은 π_IdP, ctx = Poseidon(D_CTX_SLOT, nonce)(스펙 2026-11-12 no-pk-u §3.1).
// nonce 의 신선도는 보지 않는다 — 다시 보내도 같은 답(공개 슬롯 번호)이다.
app.post('/cia/slot', userCors, async (req, res) => {
  try {
    const { uid, nonce } = req.body ?? {};
    if (!isDec(uid) || !isDec(nonce) || BigInt(nonce) >= F.p) return res.status(400).json({ error: `uid, nonce, ${AUTH_FIELDS} required` });
    const acct = state.accounts[uid];
    if (!acct?.auid) return res.status(404).json({ error: 'unknown account' });   // 가입만 하고 등록 전인 계정도 404
    const au = await checkIdpAuth({ uid, auid: acct.auid, ctx: await slotCtx({ nonce: BigInt(nonce) }), body: req.body });
    if (au.error) return res.status(au.error.status).json(au.error.body);
    res.json({ slot: acct.slot });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// V11(스펙 2026-10-12 §5.2, 그림 3 "DA request") 세션 발급 = (C_u, C_s, π_IdP — tag 로 요청에 묶인다) 한 요청. 옛 /cia/user_cred 를 흡수했다 — 요청의 C_u 가
// 활성 자격증명과 다르면(첫 로그인·사용자의 속성 변경) 등록부 슬롯을 갱신·게시한 뒤 토큰을 낸다. 속성 값은 받지 않는다(D15).
// 검사 순서: 형식 → max_height 범위 → 계정·disabled → chainid 허용 → C_u·C_s 부분군 → π_IdP(ctx·tag) → 체인 생존(fail-closed) → disabled 재확인 →
// (C_u 교체: 은퇴 → creds 추가 → setSlot → persist → 즉시 게시) → 토큰 서명 → 발급 기록. arid_s 는 서명·토큰에만 쓰고 저장하지 않는다(D1).
// 세션 기록은 없다(2026-12-07 RCL 제거). auid_s 는 세션마다 남기지 않되, 2026-11-12(사용자 결정 — D1 수정)부터 계정마다 가장 최신 값 하나를 덮어써 두고(acct.lastAuidS — 관리자 화면 표시용),
// 2026-11-19(스펙 trace-without-tag T6)부터 발급마다 계정의 기록(acct.auidSLog)에도 덧붙인다 — 개봉의 근거다.
// /cia/issue — 데모 계정은 π_IdP 만, 래퍼(Google) 계정은 π_IdP + id_token(+첫 로그인이면 registration{auid}). 2026-10-16, 2026-11-13.
/** 발급의 뒷부분 — 인증(π_IdP, 또는 래퍼 방식의 Google 토큰)을 지난 요청을 받아 등록부 갱신·게시, 서명, 발급 기록을 한다. 기존 발급과 래퍼 발급이 함께 쓴다(2026-11-20).
 *  consume(): 상태를 바꾸기 바로 앞에서 동기로 부르는 1회용 재료의 소비(인증 코드 또는 토큰 nonce) — false 면 consumeFail 로 거절한다. wrapper: 래퍼 방식의 추가 대조. extra: 응답에 더할 값. */
// 진행 중인 발급(최종 검토 C-1, 재검토 2026-11-21): auid_s → { uid, n }(그 auid_s 로 지금 발급받는 요청 수), uid → 진행 중인 발급 수(발급 기록 상한에 센다).
// 같은 계정의 요청은 같은 auid_s 를 함께 쥘 수 있다 — 수를 세어 마지막 요청이 끝날 때 푼다(먼저 끝난 요청이 다른 요청의 예약을 지우지 않게).
const inflightAuidS = new Map(), inflightIssues = new Map();
function reserveIssue(hold, auidS, uid) {
  const e = inflightAuidS.get(auidS) ?? { uid, n: 0 }; e.n++; inflightAuidS.set(auidS, e);
  inflightIssues.set(uid, (inflightIssues.get(uid) ?? 0) + 1);
  hold.auidS = auidS; hold.uid = uid;
}
function releaseIssue(hold) {
  if (hold.auidS === null) return;
  const e = inflightAuidS.get(hold.auidS);
  if (e && --e.n <= 0) inflightAuidS.delete(hold.auidS);
  const n = (inflightIssues.get(hold.uid) ?? 1) - 1;
  if (n <= 0) inflightIssues.delete(hold.uid); else inflightIssues.set(hold.uid, n);
  hold.auidS = null;
}
async function finishIssue(res, opts) {
  // 진행 중인 발급의 예약(아래 reserve)은 어느 길로 끝나든 여기서 푼다 — 성공했으면 이미 발급 기록(auidSLog)에 있다.
  const hold = { auidS: null, uid: null };
  try { return await finishIssueInner(res, opts, hold); } finally { releaseIssue(hold); }
}
async function finishIssueInner(res, { uid, acct, cupt, cspt, auidS, aridS, mh, chainStr, agent, consume = null, consumeFail = null, unconsume = null, wrapper = false, by = null, vault = null, extra = null, envelope = null }, hold) {
  // Cf_u·Cf_s 는 IdP 가 점에서 스스로 유도한다(설계 §6.2) — 사용자가 보낸 Cf 를 서명하면 증명된 점과 무관한 값에 서명이 붙는다.
  const Cf_u = await compressPoint(cupt), Cf_s = await compressPoint(cspt);
  await headOf(chainStr);   // fail-closed: 체인이 죽어 있으면 발급하지 않는다(게시도 불가하므로 폐기가 닿지 않는 세션이 된다)
  const cfu = Cf_u.toString();
  // 이 await 를 끝으로 아래 물리기→push→setSlot→persist 구간은 동기다(2026-10-01 리뷰 Important 2 와 같은 이유).
  const newLeaf = await registryLeaf(BigInt(acct.auid), Cf_u);
  if (acct.disabled) return res.status(403).json({ error: 'account disabled', reason: 'account_disabled' });   // await 사이의 폐기
  // 이 로그인의 계정이 await 사이에 이 신원에서 떼어졌으면 내지 않는다(보안 검토 2026-11-26 M-2). by 는 래퍼 방식의 로그인 uid.
  const removedLogin = () => by !== null && ownerOf(by) !== uid;
  if (removedLogin()) return res.status(403).json({ error: 'this login was removed from the account', reason: 'login_removed' });
  // 발급 기록이 찼다 — 기록 없이 서명하면 그 로그인(과 그 뒤의 거래)을 개봉할 수 없다. 1회용 코드·자격증명 교체보다 먼저 막는다(아무것도 바꾸지 않는다).
  // 진행 중인 그 계정의 발급도 센다(재검토 2026-11-21) — 기록은 아래 await(게시·서명) 뒤에 쓰므로, 세지 않으면 동시 요청이 함께 지나가 상한을 넘는다.
  if (!TRACE_ONLY && (acct.auidSLog?.length ?? 0) + (inflightIssues.get(uid) ?? 0) >= AUID_S_LOG_MAX) return res.status(409).json({ error: 'issuance record is full for this account', reason: 'auid_log_full' });
  // (추적 기록 전용 구성 TRACE_ONLY 에서는 발급 기록을 남기지 않아 아래 검사는 **진행 중인 발급끼리만** 본다 — 개봉이 이 기록에 기대지 않으므로 해는 없다.)
  // 세션 가명은 전체에서 한 번만(스펙 zkwrapper §3·§10 C1) — 다른 계정의 발급 기록에 있는(또는 다른 계정이 지금 발급받는 중인) auid_s 로는 발급하지 않는다.
  // 래퍼 방식은 π_IdP 가 없어 주운 남의 auid_s 를 자기 기록에 심을 수 있다. 2026-11-21(사용자 결정, 재검토 M-7 (가))부터 모든 모드에 적용한다 — 기존 모드도 연결을 푼
  // 계정의 스냅을 다른 계정이 등록하면 같은 auid 가 두 계정에 있어, r_rp 를 일부러 같게 내면 같은 auid_s 가 두 기록에 남아 개봉이 답을 못 한다(uidOfAuidS).
  // 최종 검토 C-1: 검사와 예약을 같은 동기 구간에서 한다(이 아래 첫 await 전). 예약은 finishIssue 가 끝에 푼다.
  const x = auidS.toString(), holder = inflightAuidS.get(x);
  if (auidSOwners(x).some((u) => u !== uid) || (holder !== undefined && holder.uid !== uid)) return res.status(409).json({ error: 'auid_s already issued to another account', reason: 'auid_s_taken' });
  reserveIssue(hold, x, uid);
  acct.creds ??= [];
  const cur = activeCred(uid);
  let published = false;
  if (!cur || cur.Cf_u !== cfu) {
    // 물린 적 있는 C_u 는 다시 받지 않는다 — 은퇴·폐기의 되감기를 막는다.
    if (acct.creds.some((c) => c.Cf_u === cfu)) return res.status(409).json({ error: 'this user credential was revoked; make a new one', reason: 'cred_revoked' });
    // 래퍼 방식(스펙 §10 I2): 다른 계정이 낸 적 있는 C_u 는 받지 않는다(같은 리프를 두 슬롯에 넣어 계정 폐기를 피하지 못하게).
    // C_u 교체의 최소 간격(§10 I1, 10분)은 2026-11-25(사용자 결정) 없앴다 — 속성을 바꿀 때마다 폐기·등록 리프가 하나씩 늘고 횟수 제한이 없다(데모라 받아들인다).
    if (wrapper && Object.entries(state.accounts).some(([u, a]) => u !== uid && (a.creds ?? []).some((c) => c.Cf_u === cfu))) return res.status(409).json({ error: 'this user credential belongs to another account', reason: 'cf_u_taken' });
    // 코드 소비(F-7): π_IdP 뿐 아니라 headOf(503)·위 cred_revoked 사전 검사까지 모두 지난 뒤, 상태 변경(발급 기록) 바로
    // 앞에서 동기로 소비한다 — 동시 요청도 하나만 통과한다. 이보다 앞에서 태우면 체인 오류·폐기 충돌로 끝내 실패해도 코드가 사라진다.
    if (consume && !consume()) return res.status(consumeFail.status).json(consumeFail.body);
    retireActiveCred(uid);
    // V10(§4.5): 대기열로 영구 은퇴된 슬롯에는 0 아닌 리프를 쓸 수 없다(컨트랙트 SlotIsRetired) — 새 슬롯을 받는다. PPID 는 (s_u, arid, chainid) 에만 걸려 있어 슬롯이 바뀌어도 그대로다.
    if (acct.slotRetired) { acct.slot = state.registry.next++; acct.slotRetired = false; }
    acct.creds.push({ Cf_u: cfu, C_u_pt: { x: cupt.x.toString(), y: cupt.y.toString() }, issuedAt: new Date().toISOString(), revoked: false });
    setSlot(uid, newLeaf);
    persist();
    published = Boolean((await publishSafely()).published);
    if (acct.disabled) return res.status(403).json({ error: 'account disabled', reason: 'account_disabled' });   // 게시 await 사이의 폐기
    if (removedLogin()) return res.status(403).json({ error: 'this login was removed from the account', reason: 'login_removed' });
    // 리뷰 S2(2026-10-13): 게시 await 사이에 이 C_u 가 물렸으면(같은 uid 의 다른 새 C_u 발급, 관리자 scope=credential) 토큰을 내지 않는다 —
    // 은퇴된 Cf_u 위의 토큰은 등록부에 없어 쓸 수 없고, 지갑이 그 C_u 를 보관하면 다음 로그인이 registry_mismatch 에서 못 빠져나온다.
    // 지갑은 cred_revoked 에 새 C_u 로 한 번만 다시 시도한다(mode3_wallet_agent.js /wallet/login).
    // 래퍼 방식(최종 검토 M-3): 이 요청은 토큰을 내지 못했으니 Google 토큰(nonce)을 돌려준다 — 코어가 같은 토큰·요청 키로 새 C_u 를 내 한 번 다시 한다.
    if (activeCred(uid)?.Cf_u !== cfu) { if (unconsume) unconsume(); return res.status(409).json({ error: 'this user credential was retired while publishing; make a new one', reason: 'cred_revoked' }); }
  } else if (consume && !consume()) {
    // 같은 C_u 로 재서명만 하는 경로(F-7) — 발급 기록이 없으므로 여기서는 signPoseidon 바로 앞이 "상태 변경 직전" 이다.
    return res.status(consumeFail.status).json(consumeFail.body);
  }
  const s = eddsa.signPoseidon(ciaPrv, F.e(await credMessageV11(auidS, aridS, Cf_u, Cf_s, BigInt(chainStr), agent)));
  // 2026-12-07(RCL 제거): 세션 기록(accounts[uid].sessions — V8 세션 폐기의 재료)은 남기지 않는다. zkIdP 는 세션을 끝내지 않는다.
  const issuedAt = new Date().toISOString();
  // 2026-11-12(사용자 결정 — D1 수정): 가장 최신 auid_s 하나만 덮어쓴다 — 앞 값은 사라진다(기록 아님). 어느 세션(Cf_s)의 것인지는 적지 않는다.
  // TRACE_ONLY(2026-11-26): 아래 넷(lastAuidS·lastAridS·auidSLog·lastIssue)을 남기지 않는다 — 개봉은 추적 기록으로만 하고, 이 서버가 가명으로 거래를 잇지 못하게
  if (!TRACE_ONLY) acct.lastAuidS = { value: auidS.toString(), at: issuedAt };
  // 2026-11-19(스펙 oidc-comparison C5, 사용자 결정 — D1 의 두 번째 예외): 가장 최신 arid_s 하나도 같은 모양으로 덮어쓴다 — 관리자 화면이 "zk-Delegation 에서 zkIdP 가 본 서비스" 로
  // 보인다. 가려진 값이라 발급 때는 어느 서비스인지 모른다. 기록(이력)은 없다. 2026-12-25 전에는 그 로그인이 온체인 거래로 이어지면 거래의 공개 입력에 arid 와 auid_s 가 함께 있어
  // 아래 auidSLog 로 "이 uid 가 그 서비스(arid)의 그 계정(PPID)을 쓴다" 까지 zkIdP 가 혼자 이을 수 있었다(스펙 trace-without-tag §3 — T6 의 대가). 이제 거래의 공개 입력(π_tx)에 auid_s 가 없다 —
  // auidSLog 로 이을 수 있는 것은 서비스가 건넨 로그인 증명(개봉 요청)뿐이다.
  if (!TRACE_ONLY) acct.lastAridS = { value: aridS.toString(), at: issuedAt };
  // 2026-11-19(데모 시나리오 6 — "IdP 가 무엇을 받아 검증하는지" 그림): 가장 최근 발급 요청에서 받은 공개값 한 벌. 이력이 아니다(덮어쓴다) — 전부 이 요청으로 zkIdP 가 원래 받는 값이고
  // 비밀은 없다(tag·증명·난수 n 은 남기지 않는다 — 요청을 묶는 값이라 화면에 둘 이유가 없다).
  // 2026-11-19(스펙 trace-without-tag T6, 사용자 결정 "IdP 는 기록을 갖고 있는 형태"): 발급마다 auid_s 를 계정에 남긴다 — 개봉은 서비스가 낸 auid_s 를 이 기록에서 찾는다.
  // 지금까지의 "auid_s 는 남기지 않는다"(D1)를 뒤집는다. 연결 해제·폐기에도 지우지 않는다(추적의 근거다). 오래된 것을 밀어내지 않는다 — 계정마다 AUID_S_LOG_MAX 개가 차면
  // 위에서 발급을 거절한다(리뷰 2026-11-19 I-1: 밀어내면 사용자가 발급을 되풀이해 지난 거래의 기록을 스스로 지울 수 있다).
  // by(2026-11-26 스펙 identity-multi-login M6): 이 로그인에 쓴 계정이 주인과 다를 때만 — 개봉은 그 로그인의 uid 하나를 돌려준다.
  if (!TRACE_ONLY) acct.auidSLog = [...(acct.auidSLog ?? []), { value: auidS.toString(), at: issuedAt, ...(by !== null && by !== uid ? { by } : {}) }];
  if (!TRACE_ONLY) acct.lastIssue = { at: issuedAt, auid_s: auidS.toString(), arid_s: aridS.toString(), Cf_u: cfu, Cf_s: Cf_s.toString(), max_height: mh.toString(), chainid: chainStr, allowAgent: agent.toString() };
  // 보관 사본(스펙 2026-11-26 profile-vault): 이 발급이 받아들여졌으니 그 요청에 실린 암호문이 이 계정의 최신 사본이다(속성·blind_u — 서버는 열지 못한다). 아래 persist 가 함께 저장한다.
  // 임시 사본은 이 발급으로 뜻을 잃는다 — 로그인하는 브라우저는 발급 전에 임시 사본을 읽어 더 새것이면 그 속성으로 온다(규칙: 로그인은 가장 최근에 저장한 속성을 반영한다).
  // 올리기의 시각 기준(draftTs)은 남긴다(옛 요청을 다시 보내지 못하게).
  if (wrapper && vault !== null) { acct.vault = { ct: vault, at: issuedAt }; acct.draft = null; }
  // salt 봉투(계획 2026-11-24 salt-envelope [I2]): 복구 발급에 실린 기기 봉투는 서명(signPoseidon)이 끝난 뒤, 발급 기록을 쓰는 이 마지막 동기 구간에서 함께 더한다
  // (바로 아래 persist 가 같이 저장한다) — 앞에서 실패했거나(cred_revoked 등) 토큰을 돌려준 요청은 봉투를 남기지 않는다. 같은 봉투가 다시 와도(새 토큰으로 재시도) 하나로 남는다.
  // 마지막 폐기 검사(acct.disabled)는 이보다 앞이고 그 뒤에도 await(credMessageV11)가 있다 — 그 사이에 계정이 폐기되면 이 발급의 발급 기록과 함께 봉투도 더해진다
  // (폐기된 계정의 봉투는 남긴다는 규칙(스펙 §6 Q6)과 같은 결과다 — 폐기 계정에 새로 더하지 않는다는 검사는 /cia/wrapper/envelope 에만 있다).
  if (envelope) addDeviceEnvelope(acct, envelope, issuedAt);
  persist();
  // OIDC 모양의 ID 토큰(2026-11-09 Phase 1): sub=auid_s(세션 가명), aud=arid_s(세션 RP 가명) — 둘 다 π_RP 의 공개 신호라 RP 가 증명과 맞춰 본다.
  // name = 프로필의 커밋먼트(없으면 클레임 자체가 없다). IdP 는 여기서도 RP 가 누구인지 모른다(arid_s 는 블라인딩된 값).
  const zkidToken = await signIdToken({ sub: auidS.toString(), aud: aridS.toString() });   // 요청 본문의 id_token(Google)과 이름이 겹치지 않게
  res.json({
    Cf_u: cfu, Cf_s: Cf_s.toString(), max_height: mh.toString(), chainid: chainStr, allowAgent: agent.toString(),
    sigma: { R8x: F.toObject(s.R8[0]).toString(), R8y: F.toObject(s.R8[1]).toString(), S: s.S.toString() },
    pk_CIA: S(ciaPub), slot: acct.slot, regRoot: registry.root().toString(), epoch: state.epoch, published, id_token: zkidToken, ...(extra ?? {}),
  });
}
// ---- salt 봉투(계획 2026-11-24 zkwrapper salt-envelope, 래퍼 방식만) ----
// 서버는 암호문(ct)·kind·credentialId·id·createdAt 만 가진다 — 열쇠(PRF·복구 코드)와 salt 는 오지 않는다. 백업(passkey·code)은 계정당 BACKUP_LIMIT,
// 복구한 기기의 봉투(device)는 따로 DEVICE_LIMIT 이고 발급으로만 더한다[I3]. 폐기된 계정에는 더하지 않고, 관리자 삭제 때 계정과 함께 사라진다.
const isBackupEnv = (e) => e.kind !== 'device';
const storedEnvelope = (e, createdAt) => ({ id: e.id, kind: e.kind, credentialId: e.credentialId, ct: e.ct, createdAt });   // 요청에 딸려 온 다른 칸은 저장하지 않는다
/** 기기 봉투를 계정에 더한다(동기). 같은 id·credentialId·ct 면 그대로(멱등), 같은 credentialId(또는 같은 id)의 다른 기기 봉투는 바꿔 넣고, 기기 봉투가 한도를 넘으면 가장 오래된 것(배열 앞쪽)을 민다.
 *  백업 봉투는 발급이 건드리지 않는다 — 같은 credentialId·같은 id 의 백업이 이미 있으면 그 패스키로 이미 열리므로 더하지 않는다. */
function addDeviceEnvelope(acct, env, at) {
  const list = acct.envelopes ?? [];
  if (list.some((e) => isBackupEnv(e) && (e.id === env.id || e.credentialId === env.credentialId))) return;
  if (list.some((e) => e.id === env.id && e.credentialId === env.credentialId && e.ct === env.ct)) return;
  const kept = list.filter((e) => isBackupEnv(e) || (e.id !== env.id && e.credentialId !== env.credentialId));
  kept.push(storedEnvelope(env, at));
  let over = kept.filter((e) => !isBackupEnv(e)).length - DEVICE_LIMIT;
  acct.envelopes = kept.filter((e) => isBackupEnv(e) || over-- <= 0);
}
/** 409 auid_pinned — 계정의 auid 는 싣지 않고 대조값(auidCheck)과 봉투(암호문 포함)만 준다[I1]. 브라우저가 봉투로 salt 를 되찾고 같은 대조값이 나오는지 본다. */
async function auidPinned(res, uid) {
  const a = state.accounts[uid];
  const envelopes = (a.envelopes ?? []).map(({ id, kind, credentialId, ct }) => ({ id, kind, credentialId, ct }));   // 대조값과 같은 순간의 목록
  return res.status(409).json({ error: 'this account is bound to another passkey', reason: 'auid_pinned', auidCheck: await auidCheckOf(uid, a.auid), envelopes });
}

/** 그 auid_s 가 발급 기록(또는 최신 값)에 있는 계정들. 개봉과 래퍼 방식의 중복 검사가 쓴다. */
function auidSOwners(auidS) {
  return Object.entries(state.accounts).filter(([, a]) => a.lastAuidS?.value === auidS || (a.auidSLog ?? []).some((r) => r.value === auidS)).map(([uid]) => uid);
}

// ---- 래퍼 방식의 인증(스펙 2026-11-20 zkwrapper §2.2·§10) ----
// Google ID 토큰(nonce = "wrap:" + H(pk_e)) + 요청 본문에 대한 pk_e 의 서명. 토큰은 한 번만 쓴다 — 발급·백업·로그인 계정·계정 폐기는 검사를 다 지난 뒤 상태를 바꾸기 바로 앞에서, 세션 끝내기(/cia/revoke)·계정 폐기도 같다(2026-11-29 — 그전에는 세션 끝내기만 인증 직후에 소비했다).
// 쓴 nonce → 잊어도 되는 시각(ms). Google 토큰 수명(약 1시간)보다 길게 둔다. 상태 파일에 둔다(최종 검토 M-1 — 메모리에만 두면 재기동 뒤 같은 요청을 다시 받는다).
const WRAPPER_NONCE_KEEP_MS = 2 * 3600_000;
const wrapperNonceUsed = (n) => { const e = state.wrapperNonces[n]; return e !== undefined && e >= Date.now(); };
function consumeWrapperNonce(n) {
  if (wrapperNonceUsed(n)) return false;
  const now = Date.now();
  for (const [k, e] of Object.entries(state.wrapperNonces)) if (e < now) delete state.wrapperNonces[k];
  state.wrapperNonces[n] = now + WRAPPER_NONCE_KEEP_MS;
  persist();   // 소비는 상태 변경 바로 앞의 동기 구간이다 — 그 뒤가 실패해도 쓴 토큰은 쓴 것으로 남는다
  return true;
}
/** 토큰을 돌려준다 — 그 토큰으로 아무것도 내지 못한 요청(게시 중 은퇴로 409 cred_revoked)만 부른다(M-3). */
function releaseWrapperNonce(n) { delete state.wrapperNonces[n]; persist(); }
const TOKEN_USED = { status: 409, body: { error: 'token already used', reason: 'wrapper_token_used' } };
// ---- 한 신원에 Google 계정 여럿(2026-11-26 스펙 identity-multi-login) ----
// 신원 = 계정 레코드(accounts[첫 uid]). 연결한 계정은 그 레코드의 logins: [{ uid, email, at }] 에 있다 — 자기 계정 레코드가 없고, 한 신원에만 붙는다(linkWrapper 가 지킨다).
const LOGIN_LIMIT = 4;                 // 첫 계정 말고 더 붙일 수 있는 수
const LINK_PENDING_MS = 10 * 60_000;   // begin 뒤 finish 까지
const pendingLinks = new Map();        // 더할 계정의 토큰이 묶일 nonce("wrap:" + next) → { owner, by(begin 을 한 계정), auid(그때의 계정 auid), exp }. 메모리에만 둔다 — 재기동하면 begin 부터 다시 한다(M3)
/** 그 uid 가 로그인 수단으로 붙어 있는 계정의 uid — 없으면 null. */
function linkOwner(uid) { for (const [k, a] of Object.entries(state.accounts)) if ((a.logins ?? []).some((l) => l.uid === uid)) return k; return null; }
/** 그 uid 의 신원(주인 계정의 uid) — 자기 계정이 있으면 자신, 붙어 있으면 주인, 둘 다 아니면 자신(아직 계정이 없는 uid). */
const ownerOf = (uid) => (Object.hasOwn(state.accounts, uid) ? uid : linkOwner(uid) ?? uid);
/** 이 신원의 로그인 계정 목록(첫 계정이 맨 앞). 값은 uid 와 Google 이 확인한 이메일뿐이다. */
const loginsView = (uid) => { const a = state.accounts[uid]; return a ? [{ uid, email: a.loginId ?? null, primary: true }, ...(a.logins ?? []).map((l) => ({ uid: l.uid, email: l.email ?? null, at: l.at ?? null }))] : []; };
/** 래퍼 응답(발급·로그인 계정 더하기/떼기·추적 기록 열기)에 싣는 로그인 계정 목록 — 모양은 하나다: { uid, email, primary? }. 연결 시각(at)은 싣지 않는다. */
const loginsPublic = (uid) => loginsView(uid).map(({ uid: u, email, primary }) => ({ uid: u, email, ...(primary ? { primary: true } : {}) }));
/** Google 이 확인한 이메일(아이디로 보일 수 있는 모양일 때만), 아니면 null — 계정의 아이디·연결한 계정의 표시에 같은 기준을 쓴다. */
const verifiedEmail = (o) => (o?.emailVerified && typeof o.email === 'string' && SIGNUP_EMAIL_RE.test(o.email) ? o.email : null);
/** 토큰·요청 키·서명을 확인한다. digestOf(body) 는 서명하는 글(틀린 본문이면 던진다). 성공 { uid, o(토큰 클레임), nonce }, 실패 { error: { status, body } }. consume:true 면 여기서 nonce 를 소비한다. */
async function wrapperAuth(body, digestOf, { consume = false } = {}) {
  const fail = (status, b) => ({ error: { status, body: b } });
  const { id_token, pk_e, sig } = body ?? {};
  if (typeof id_token !== 'string' || !pk_e || typeof pk_e !== 'object') return fail(400, { error: 'id_token, pk_e, sig required', reason: 'wrapper_bad_request' });
  const o = await oidcUid(id_token, WRAPPER_PREFIX); if (o.error) return o;
  let want = null; try { want = await wrapperNonce(pk_e); } catch { want = null; }
  if (want === null || o.nonce !== want) return fail(400, { error: 'token is not bound to this request key', reason: 'wrapper_nonce_mismatch' });
  let digest = null; try { digest = digestOf(body); } catch { digest = null; }
  if (digest === null || typeof sig !== 'string' || !(await verifyDigest(pk_e, digest, sig))) return fail(400, { error: 'bad request signature', reason: 'wrapper_bad_signature' });
  if (consume ? !consumeWrapperNonce(o.nonce) : wrapperNonceUsed(o.nonce)) return fail(TOKEN_USED.status, TOKEN_USED.body);
  // 2026-11-26(스펙 identity-multi-login M2): uid 는 그 토큰의 계정이 속한 신원(주인 계정), loginUid 는 토큰의 계정 자신이다 — 연결하지 않았으면 둘이 같다.
  return { uid: ownerOf(o.uid), loginUid: o.uid, o, nonce: o.nonce };
}
/** 래퍼 방식의 발급(POST /cia/issue): { id_token, pk_e, sig, link_key, link_sig, auid, auid_s, arid_s, C_u_pt, C_s_pt, chainid, allowAgent, max_height }. 계정은 토큰의 sub 에서 정한다(uid = H(provider|sub)).
 *  본인 확인은 셋이다: Google 토큰(어느 계정인가) + 요청 키의 서명(이 본문) + 연결 열쇠의 서명 link_sig(패스키를 지금 갖고 있다 — 2026-11-29).
 *  π_IdP 가 없다 — 가명·커밋먼트가 제대로 만들어졌는지는 서비스에 내는 π_RP 가 증명한다(pi_cred ②⑤⑦·등록부 리프 H(auid, Cf_u)). 발급자가 지키는 것은 발급의 부수효과다:
 *  계정당 auid 고정(첫 발급), 한 auid 는 한 계정(R11 — registerAccount), auid_s 전역 유일·남의 C_u 거절(finishIssue), 토큰 1회 소비. */
/** 한 번도 발급을 끝내지 못한 계정(2026-12-19 C#14): auid 는 고정됐지만 자격증명(활성·은퇴)·봉투·사본·초안·연결한 계정·접수증이 하나도 없다. */
const neverIssued = (a) => Boolean(a?.auid) && !a.disabled && !(a.creds?.length) && !(a.envelopes?.length) && !a.vault && !a.draft && !(a.logins?.length) && !a.receipt;
const wrapIssuing = new Map();   // uid → 지금 도는 래퍼 발급 수(응답이 닫히면 뺀다) — 반쯤 된 가입의 다시 고정은 그 계정의 다른 발급이 없을 때만
async function issueWrapper(req, res) {
  const { auid, auid_s, arid_s, C_u_pt, C_s_pt, chainid, allowAgent, max_height, envelope, link_key, link_sig, vault } = req.body ?? {};
  if (vault !== undefined && !isVaultCt(vault)) return res.status(400).json({ error: 'vault must be a base64url ciphertext', reason: 'vault_bad' });
  if (link_key !== undefined && !isLinkKey(link_key)) return res.status(400).json({ error: 'link_key must be an address', reason: 'link_bad' });
  // 복구 발급의 기기 봉투(선택) — 모양은 토큰을 보기 전에 본다(형식이 틀린 요청이 토큰을 쓰지 않게). 백업 봉투는 /cia/wrapper/envelope 로만 더한다.
  if (envelope !== undefined && !(isEnvelope(envelope) && envelope.kind === 'device')) return res.status(400).json({ error: 'envelope must be a device envelope', reason: 'envelope_bad' });
  if (!isDec(auid) || !isDec(auid_s) || !isDec(arid_s) || !isPt(C_u_pt) || !isPt(C_s_pt) || !isDec(chainid) || (allowAgent !== '0' && allowAgent !== '1') || !isDec(max_height)) {
    return res.status(400).json({ error: 'id_token, pk_e, sig, auid, auid_s, arid_s, C_u_pt{x,y}, C_s_pt{x,y}, chainid, allowAgent("0"|"1"), max_height required', reason: 'wrapper_bad_request' });
  }
  const mh = BigInt(max_height);
  if (mh >= (1n << 64n)) return res.status(400).json({ error: 'max_height must be < 2^64', reason: 'wrapper_bad_request' });
  if (BigInt(auid) >= F.p || BigInt(auid_s) >= F.p || BigInt(arid_s) >= F.p) return res.status(400).json({ error: 'auid, auid_s and arid_s must be field elements (< p)', reason: 'wrapper_bad_request' });
  const au = await wrapperAuth(req.body, (b) => issueDigest(b, PUBLIC_URL));
  if (au.error) return res.status(au.error.status).json(au.error.body);
  const uid = au.uid, auidStr = BigInt(auid).toString();
  let acct = state.accounts[uid] ?? null;
  if (acct?.disabled) return res.status(403).json({ error: 'account disabled', reason: 'account_disabled' });
  // 반쯤 된 첫 가입(2026-12-19 점검 C#14, 판정 P13): 등록(auid·연결 열쇠의 고정)은 발급보다 먼저 저장된다 — 그 첫 발급이 끝나지 못했으면(체인 끊김 등) 자격증명·봉투·사본 없이
  // auid 만 남아, 그 패스키를 잃으면 다른 패스키의 가입이 auid_pinned(되찾을 봉투 없음)로 막혔다. 한 번도 발급을 끝내지 못한 계정은, 그 계정의 다른 발급이 돌고 있지 않을 때 이 요청이 새로 고정한다.
  const repin = Boolean(acct?.auid) && acct.auid !== auidStr && neverIssued(acct) && !(wrapIssuing.get(uid) > 0);
  wrapIssuing.set(uid, (wrapIssuing.get(uid) ?? 0) + 1);
  res.once('close', () => { const n = (wrapIssuing.get(uid) ?? 1) - 1; if (n <= 0) wrapIssuing.delete(uid); else wrapIssuing.set(uid, n); });
  // 계정당 auid 는 첫 발급 때 고정한다 — 다른 auid(다른 salt)로는 발급하지 않는다. "Google 계정 하나 = salt 하나 = 서비스마다 PPID 하나".
  if (acct?.auid && acct.auid !== auidStr && !repin) return await auidPinned(res, uid);
  // 패스키(R1 "로그인 = Google + 패스키", 2026-11-29 점검 M2): auid 는 바뀌지 않는 공개값이라 Google 계정과 auid 만으로 발급을 낼 수 있었다 — 서비스에는 못 들어가도(π_RP 를 못 만든다)
  // 그 발급이 속성 사본을 덮고 C_u 를 바꿔 다른 기기의 세션을 끊었다. 다른 길과 같게 연결 열쇠(패스키의 재료에서 유도)의 서명을 본다: 등록된 계정은 고정한 열쇠로, 첫 발급은 지금 고정할 열쇠로.
  // 서명은 이 발급의 1회용 요청 키에 묶인다(그 키의 서명이 본문 전체를 덮는다). 토큰을 쓰기 전에 본다 — 거절된 요청의 토큰은 남는다.
  const lk = acct?.auid && !repin ? acct.linkKey : link_key;
  if (!isLinkKey(lk)) return res.status(409).json({ error: 'this account has no link key', reason: 'link_key_missing' });
  if (!linkProofOk(lk, { op: 'issue', auid: auidStr, key: au.nonce.slice(WRAPPER_PREFIX.length) }, PUBLIC_URL, link_sig)) return res.status(409).json({ error: 'passkey proof does not match this account', reason: 'link_salt_proof' });
  const chainStr = BigInt(chainid).toString();
  if (CHAIN_RPCS.size === 0) return res.status(503).json({ error: 'chain id unknown: CIA_CHAIN_RPCS not configured and RPC unreachable at startup', reason: 'chain_unavailable' });
  if (!CHAIN_RPCS.has(chainStr)) return res.status(400).json({ error: `bad chainid ${chainStr}: allowed ${[...CHAIN_RPCS.keys()].join(',')}`, reason: 'wrapper_bad_request' });
  // 점의 부분군 검사 — 지금까지는 checkIdpAuth 가 했다. 증명이 없어도 서명할 점은 유효해야 한다.
  const cupt = pointFromStrings(C_u_pt), cspt = pointFromStrings(C_s_pt);
  if (!(await isValidPoint(cupt))) return res.status(400).json({ error: 'C_u_pt is not a valid subgroup point', reason: 'wrapper_bad_request' });
  if (!(await isValidPoint(cspt))) return res.status(400).json({ error: 'C_s_pt is not a valid subgroup point', reason: 'wrapper_bad_request' });
  if (wrapperNonceUsed(au.nonce)) return res.status(TOKEN_USED.status).json(TOKEN_USED.body);   // 위 await 사이에 같은 토큰의 다른 요청이 먼저 끝났다
  if (!acct?.auid || repin) {
    // 다시 고정(C#14): 위 await 사이에 그 계정의 다른 발급이 시작됐거나 첫 발급이 끝났으면 하지 않는다 — 이 검사와 아래 등록은 같은 동기 구간이다(registerAccount 의 verified 길에는 await 가 없다)
    let prevPin = null;
    if (repin) {
      if (wrapIssuing.get(uid) !== 1 || !neverIssued(acct) || acct.auid === auidStr) return await auidPinned(res, uid);
      prevPin = { auid: acct.auid, linkKey: acct.linkKey ?? null }; acct.auid = null;
    }
    // 연결 열쇠(lib/mode3_link_key.js): 등록 때만 고정한다 — 그 뒤의 발급에 실린 값으로는 바꾸지 않는다(Google 계정과 auid 만으로 열쇠를 갈아 끼우지 못하게).
    const made = await registerAccount({ uid, provider: OIDC.provider, auid: auidStr, verified: true, fields: { linkKey: link_key ?? null } });
    if (made.error && prevPin && !state.accounts[uid]?.auid) Object.assign(state.accounts[uid], prevPin);   // 다시 고정하지 못했으면(남의 auid 등) 옛 고정을 그대로 둔다
    // 최종 검토 M-2: 같은 계정의 첫 발급이 다른 auid 로 동시에 오면 늦은 쪽은 위 검사를 지난 뒤 여기서 "already registered" 가 된다 — 위와 같은 사유로 답한다.
    if (made.error?.body?.error === 'already registered' && state.accounts[uid]?.auid !== auidStr) return await auidPinned(res, uid);
    if (made.error) return res.status(made.error.status).json(made.error.body);
    acct = state.accounts[uid];
  }
  // 아이디 = Google 이 확인한 이메일(있을 때만 — 관리자 화면에 보이는 값). 저장은 finishIssue 의 persist 가 함께 한다.
  if (!acct.loginId && au.loginUid === uid && verifiedEmail(au.o)) acct.loginId = au.o.email;
  const out = await finishIssue(res, { uid, acct, cupt, cspt, auidS: BigInt(auid_s), aridS: BigInt(arid_s), mh, chainStr, agent: BigInt(allowAgent),
    consume: () => consumeWrapperNonce(au.nonce), unconsume: () => releaseWrapperNonce(au.nonce), consumeFail: TOKEN_USED, wrapper: true, by: au.loginUid, vault: vault ?? null, extra: { uid, email: acct.loginId ?? null, logins: loginsPublic(uid) }, envelope: envelope ?? null });
  // 공격 ①(2026-12-23): 발급이 받아들여졌을 때만 한 줄 — 가려진 값(arid_s)은 남기지 않는다.
  // 2026-12-24 사용자 결정 D1: 그전에는 arid_s 를 승인된 서비스들의 날 arid 와 견준 수(candidates·matched)를 남겼다 — arid_s = Poseidon(T_ARIDS, arid, r_rp) 라 구조상 늘 0 인, 결과가 정해진 대조였다.
  // 줄은 zkIdP 가 실제로 받은 것만 말한다: 발급 본문(buildWrapperIssueBody)에는 r_rp 가 없다 — 그 값으로 arid_s 를 RP 로 되돌릴 수 없다
  if (res.statusCode === 200 && state.accounts[uid] === acct) noteVisit({ at: new Date().toISOString(), uid, kind: 'zkid' });
  return out;
}
/** 백업 봉투 추가·삭제(POST /cia/wrapper/envelope, 래퍼 방식만): { id_token, pk_e, sig, op:'add'|'remove', auid, envelope?, id? }. 본인 확인은 발급과 같다(요청 키에 묶인 Google 토큰 + envelopeDigest 서명).
 *  auid: 계정에 고정된 auid 와 같아야 한다. link_sig(2026-11-29): 패스키를 지금 갖고 있다는 증거 — 등록 때 고정한 연결 열쇠가 이 요청(무엇을·auid·이 요청 키)에 한 서명.
 *  Google 계정만으로는(auid 를 알아도) 백업을 지우거나 한도를 채우지 못한다.
 *  토큰은 검사(모양·계정·폐기·auid·한도·중복·없는 id)를 다 지난 뒤 상태를 바꾸기 바로 앞에서 동기로 소비한다[m1] — 거절된 요청의 토큰은 그대로 남아 같은 토큰으로 다시 할 수 있다.
 *  응답은 계정의 봉투 목록(암호문 빼고). auid 는 싣지 않는다. 목록만 읽는 op 는 두지 않는다 — 화면의 목록은 이 응답과 브라우저의 기록으로 만든다. */
async function envelopeWrapper(req, res) {
  const { op, envelope, id, auid, link_sig } = req.body ?? {};
  const shapeOk = op === 'add' ? isEnvelope(envelope) && isBackupEnv(envelope) : op === 'remove' && typeof id === 'string' && /^[0-9a-f]{32}$/.test(id);
  if (!shapeOk || !isDec(auid)) return res.status(400).json({ error: "op 'add' needs a passkey|code envelope, 'remove' needs id; both need auid", reason: 'envelope_bad' });
  const au = await wrapperAuth(req.body, (b) => envelopeDigest({ op: b.op, auid: b.auid, envelope: b.envelope, id: b.id }, PUBLIC_URL), { consume: false });
  if (au.error) return res.status(au.error.status).json(au.error.body);
  // 이 아래는 동기다 — 검사와 소비·변경 사이에 다른 요청이 끼지 못한다.
  const acct = state.accounts[au.uid];
  if (!acct?.auid) return res.status(404).json({ error: 'unknown account', reason: 'unknown_account' });
  if (acct.disabled) return res.status(403).json({ error: 'account disabled', reason: 'account_disabled' });
  // salt 를 아는가 — 봉투 id·한도를 보기 전에 본다(Google 계정만 가진 사람이 목록을 바꾸지 못하게). 응답에 계정의 auid 를 싣지 않는다.
  if (BigInt(auid).toString() !== acct.auid) return res.status(409).json({ error: 'auid does not match this account', reason: 'envelope_auid_mismatch' });
  // salt 를 **지금** 갖고 있는가(2026-11-29 — 로그인 계정 더하기·떼기와 같은 규칙: 붙이는 일은 Google + 패스키): auid 는 바뀌지 않는 공개값이라 한 번 읽히면 Google 계정만으로
  // 백업을 지우거나 끼울 수 있었다. 등록 때 고정한 연결 열쇠(패스키의 재료에서 유도)가 이 요청(무엇을·어느 계정에·이 1회용 요청 키로)에 한 서명을 본다. 토큰을 쓰기 전에 본다.
  if (!isLinkKey(acct.linkKey)) return res.status(409).json({ error: 'this account has no link key', reason: 'link_key_missing' });
  if (!linkProofOk(acct.linkKey, { op: 'envelope', what: op, auid: acct.auid, key: au.nonce.slice(WRAPPER_PREFIX.length) }, PUBLIC_URL, link_sig)) return res.status(409).json({ error: 'passkey proof does not match this account', reason: 'link_salt_proof' });
  const list = acct.envelopes ?? [];
  if (op === 'add') {
    if (list.some((e) => e.id === envelope.id || (envelope.credentialId !== null && e.credentialId === envelope.credentialId))) return res.status(409).json({ error: 'envelope already exists', reason: 'envelope_exists' });
    if (list.filter(isBackupEnv).length >= BACKUP_LIMIT) return res.status(409).json({ error: `at most ${BACKUP_LIMIT} backups`, reason: 'envelope_limit' });
  } else if (!list.some((e) => e.id === id)) return res.status(404).json({ error: 'unknown envelope', reason: 'envelope_unknown' });
  if (!consumeWrapperNonce(au.nonce)) return res.status(TOKEN_USED.status).json(TOKEN_USED.body);
  acct.envelopes = op === 'add' ? [...list, storedEnvelope(envelope, new Date().toISOString())] : list.filter((e) => e.id !== id);
  persist();
  res.json({ envelopes: acct.envelopes.map(({ id: i, kind, credentialId, createdAt }) => ({ id: i, kind, credentialId, createdAt })) });
}
/** 로그인 계정 연결·떼기(POST /cia/wrapper/link, 래퍼 방식만 — 스펙 2026-11-26 identity-multi-login M3~M5).
 *  begin  { op, auid, next, id_token, pk_e, sig }: 지금 계정(이 신원의 아무 계정)의 토큰 + auid + 다음 요청 키의 해시(next)에 대한 서명 + link_sig(패스키를 지금 갖고 있다는 증거 — 연결 열쇠가 next·이 요청 키에 한 서명). next → 주인 을 10분 기억한다.
 *  finish { op, id_token, pk_e, sig }: next 의 요청 키에 묶인 **더할 계정의 토큰**. 그 계정이 자기 계정을 갖고 있거나 다른 신원에 붙어 있으면 거절한다(합치지 않는다).
 *  remove { op, auid, uid, link_sig, id_token, pk_e, sig }: 이 신원의 아무 계정 토큰 + auid + 뗄 uid + link_sig(연결 열쇠가 뗄 uid·이 요청 키에 한 서명). 첫 계정은 떼지 못한다.
 *  토큰은 검사를 다 지난 뒤 상태를 바꾸기 바로 앞의 동기 구간에서 소비한다(봉투 경로와 같다). 응답의 logins 는 uid 와 이메일뿐이다. */
async function linkWrapper(req, res) {
  const { op, auid, next, uid: target, link_sig } = req.body ?? {};
  const bad = (status, reason, error) => res.status(status).json({ error, reason });
  if (op === 'finish') {
    const au = await wrapperAuth(req.body, () => linkDigest({ op: 'finish' }, PUBLIC_URL), { consume: false });
    if (au.error) return res.status(au.error.status).json(au.error.body);
    // 이 아래는 동기다
    const p = pendingLinks.get(au.nonce);
    if (!p || p.exp < Date.now()) return bad(409, 'link_not_started', 'no pending link for this request key');
    const acct = state.accounts[p.owner], uid2 = au.loginUid;
    if (!acct?.auid) return bad(404, 'unknown_account', 'unknown account');
    if (acct.disabled) return bad(403, 'account_disabled', 'account disabled');
    // begin 뒤에 신원이 달라졌으면 끝내지 않는다(보안 검토 I-3): begin 을 한 계정이 떼어졌거나, 계정이 지워진 뒤 다른 패스키로 다시 만들어졌다.
    if (ownerOf(p.by) !== p.owner || acct.auid !== p.auid) { pendingLinks.delete(au.nonce); return bad(409, 'link_not_started', 'the pending link is no longer valid'); }
    if (uid2 === p.owner || (acct.logins ?? []).some((l) => l.uid === uid2)) return bad(409, 'link_exists', 'already a login of this account');
    if (Object.hasOwn(state.accounts, uid2) || linkOwner(uid2) !== null) return bad(409, 'link_has_account', 'that Google account already has its own account');
    if ((acct.logins ?? []).length >= LOGIN_LIMIT) return bad(409, 'link_limit', `at most ${LOGIN_LIMIT} extra logins`);
    if (!consumeWrapperNonce(au.nonce)) return res.status(TOKEN_USED.status).json(TOKEN_USED.body);
    pendingLinks.delete(au.nonce);
    const email = verifiedEmail(au.o);
    acct.logins = [...(acct.logins ?? []), { uid: uid2, email, at: new Date().toISOString() }];
    persist();
    return res.json({ logins: loginsPublic(p.owner) });
  }
  if (op !== 'begin' && op !== 'remove') return bad(400, 'link_bad', "op must be 'begin', 'finish' or 'remove'");
  if (!isDec(auid) || (op === 'begin' ? typeof next !== 'string' || !/^[0-9a-f]{64}$/.test(next) : !isDec(target))) return bad(400, 'link_bad', "begin needs auid and next(hex64); remove needs auid and uid");
  const au = await wrapperAuth(req.body, (b) => linkDigest(op === 'begin' ? { op, auid: b.auid, next: b.next } : { op, auid: b.auid, uid: b.uid }, PUBLIC_URL), { consume: false });
  if (au.error) return res.status(au.error.status).json(au.error.body);
  // 이 아래는 동기다
  const acct = state.accounts[au.uid];
  if (!acct?.auid) return bad(404, 'unknown_account', 'unknown account');
  if (acct.disabled) return bad(403, 'account_disabled', 'account disabled');
  // salt 를 아는가 — Google 계정만 가진 사람이 로그인 수단을 붙이거나 떼지 못하게(봉투 경로의 I-1 과 같다). 응답에 계정의 auid 를 싣지 않는다.
  if (BigInt(auid).toString() !== acct.auid) return bad(409, 'link_auid_mismatch', 'auid does not match this account');
  // 패스키를 **지금** 갖고 있는가(보안 검토 I-1): auid 는 바뀌지 않는 값이라 한 번 읽히면 패스키 없이 되풀이해 낼 수 있다. 등록 때 고정한 연결 열쇠(패스키의 재료에서 유도)로
  // 이 요청의 내용(begin: next, remove: 뗄 uid — 둘 다 이 요청의 1회용 요청 키와 함께라 한 번 본 서명을 다른 요청에 다시 쓰지 못한다)에 한 서명을 본다 — lib/mode3_link_key.js. 열쇠가 없는 계정(이 기능 전에 등록)은 연결을 쓰지 못한다.
  if (!isLinkKey(acct.linkKey)) return bad(409, 'link_key_missing', 'this account has no link key');
  if (!linkProofOk(acct.linkKey, { op, ...(op === 'begin' ? { next } : { uid: target }), key: au.nonce.slice(WRAPPER_PREFIX.length) }, PUBLIC_URL, link_sig)) return bad(409, 'link_salt_proof', 'passkey proof does not match this account');
  if (op === 'begin') {
    if ((acct.logins ?? []).length >= LOGIN_LIMIT) return bad(409, 'link_limit', `at most ${LOGIN_LIMIT} extra logins`);
    const now = Date.now();
    for (const [k, v] of pendingLinks) if (v.exp < now) pendingLinks.delete(k);
    // 같은 next 의 대기분을 덮어쓰지 않는다(보안 검토 M-4 — 남의 next 를 알아낸 사람이 그 연결을 자기 신원으로 돌리지 못하게)
    if (pendingLinks.has(WRAPPER_PREFIX + next)) return bad(409, 'link_pending', 'a link is already pending for that request key');
    if (!consumeWrapperNonce(au.nonce)) return res.status(TOKEN_USED.status).json(TOKEN_USED.body);
    pendingLinks.set(WRAPPER_PREFIX + next, { owner: au.uid, by: au.loginUid, auid: acct.auid, exp: now + LINK_PENDING_MS });
    return res.json({ ok: true, expiresInMs: LINK_PENDING_MS });
  }
  if (target === au.uid) return bad(409, 'link_primary', 'the first login cannot be removed');
  if (!(acct.logins ?? []).some((l) => l.uid === target)) return bad(404, 'link_unknown', 'not a login of this account');
  if (!consumeWrapperNonce(au.nonce)) return res.status(TOKEN_USED.status).json(TOKEN_USED.body);
  acct.logins = acct.logins.filter((l) => l.uid !== target);
  for (const [k, v] of pendingLinks) if (v.by === target) pendingLinks.delete(k);   // 뗀 계정이 해 둔 begin 은 함께 없앤다(I-3)
  persist();
  return res.json({ logins: loginsPublic(au.uid) });
}
/** 계정이 있는가(POST /cia/wrapper/has_account, 래퍼 방식만 — 2026-12-19 사용자 지시 "패스키가 있다 없다 구분도 없으면 좋겠는데"): { id_token, pk_e, sig } → { exists, backup }.
 *  연결된 패스키가 없는 승인 창이 사용자에게 묻지 않고 패스키를 만들지(없다) 고를지(있다) 정한다. 본인 확인은 다른 래퍼 경로와 같다 — Google 토큰(서명·aud) + 요청 키에 묶인 nonce +
 *  그 키의 서명(accountDigest — 목적 칸이 달라 다른 요청의 서명과 바꿔 쓰지 못한다). 읽기만 한다: 토큰을 쓰지 않는다(바로 뒤의 발급이 같은 토큰으로 된다). 답은 이 두 가지뿐이다.
 *  있다 = 그 Google 계정(연결한 로그인 계정 포함 — wrapperAuth 의 uid 가 신원)에 auid 가 고정돼, 다른 패스키(다른 auid)의 발급이 auid_pinned 로 갈린다(issueWrapper 의 repin 과 같은 조건).
 *  폐기된 계정도 있다 — 그 뒤의 로그인이 account_disabled 로 끝난다. 한 번도 발급을 끝내지 못한 계정(C#14)은 없다 — 새 패스키의 발급이 다시 고정한다. */
async function hasAccountWrapper(req, res) {
  const au = await wrapperAuth(req.body, () => accountDigest(PUBLIC_URL), { consume: false });
  if (au.error) return res.status(au.error.status).json(au.error.body);
  const acct = state.accounts[au.uid] ?? null;
  const repinnable = neverIssued(acct) && !(wrapIssuing.get(au.uid) > 0);
  const exists = Boolean(acct?.auid) && !repinnable;
  // backup(2026-12-19 2차 K8): 다른 패스키의 발급이 받을 auid_pinned 답(auidPinned)에 복구 목록이 비지 않고 실리는가 — 승인 창은 그 목록이 있을 때만 복구 화면을 띄운다.
  // 폐기된 계정의 발급은 그보다 먼저 account_disabled 로 끝나므로 거짓이다. 봉투의 종류·내용은 싣지 않는다
  const backup = exists && !acct.disabled && (acct.envelopes ?? []).length > 0;
  // disabled(2026-12-20 판정 S23): 폐기된 계정이면 싣는다(Google·요청 키 서명으로 본인 확인을 한 답이라 새로 새는 정보가 아니다) — 승인 창은 걸음 순서를 바꾸지 않고(고르기 창이 먼저),
  // 고르기가 닫히거나 실패하면 패스키 문장 대신 계정 폐기 문장으로 끝낸다. 폐기되지 않은 계정의 답은 그대로다
  return res.json({ exists, backup, ...(exists && acct.disabled ? { disabled: true } : {}) });
}
// ---- zkLogin 방식의 세션 토큰(스펙 2026-12-13 zkl-style-login §5, 래퍼 방식만) ----
// 비교용 변형: 흐름은 우리 것 그대로인데 토큰의 aud 를 가리지 않는다 — zkIdP 가 어느 서비스의 로그인인지 안다(그것이 비교의 요점이다). 발급(/cia/issue)을 거치지 않는다(D8):
// 등록부·C_u·사본·봉투·세션 기록을 읽지도 바꾸지도 않고, 상태 파일에 새 칸을 두지 않는다. 바꾸는 상태는 Google 토큰의 1회 소비(wrapperNonces)뿐이다.
// 기록: 아래 발급 기록(visits — 공격 ①)에 한 줄. 이 경로만 "발급의 서비스 흔적을 남기지 않는다"(TRACE_ONLY)에서 물러난다 — 토큰의 aud 가 그 서비스다.
const ZKL_DEC = /^[0-9]{1,80}$/;
// ---- 발급 기록(공격 ① — 스펙 2026-12-23 attacks-counter-multinode §2.2) ----
// zkIdP 운영자가 발급 요청에서 본 것만으로 만든 기록 — 메모리에만, 가장 최근 VISITS_MAX 줄(재기동하면 비워진다). 한 줄:
//   zkLogin 방식 { at, uid, kind: 'zkl', arid, name } · zkIdP 로 로그인 { at, uid, kind: 'zkid' }(2026-12-24 D1 — 그전의 candidates·matched 대조는 걷었다).
// arid_s·auid_s·max_height 는 이 기록에 남기지 않는다(추적 기록 전용 규칙 — 위 TRACE_ONLY 주석). 남는 것은 발급 시각이다(zkIdP 가 어차피 보는 값 — 스펙 §2.2 [정함]).
const VISITS_MAX = (() => {
  const raw = envStr('CIA_VISITS_MAX', '500');
  if (!/^[1-9][0-9]{0,6}$/.test(raw)) { console.error(`[cia] CIA_VISITS_MAX(${raw}) 는 1 이상의 정수여야 한다`); process.exit(1); }
  return Number(raw);
})();
const visits = [];
function noteVisit(v) {
  visits.push(v);
  if (visits.length > VISITS_MAX) visits.splice(0, visits.length - VISITS_MAX);
}
const approvedArids = () => Object.entries(state.rps).filter(([, e]) => e.status === 'approved').map(([arid]) => arid);
/** POST /cia/wrapper/zkl_token { id_token, pk_e, sig, auid, link_sig, arid, nonce } → { ok: true, id_token, sub }. 본인 확인은 발급과 같은 부품이다:
 *  Google 토큰 + 요청 키의 서명(zklTokenMessage — 목적 칸 'zkl' 이라 발급의 서명과 서로 바꿔 쓰지 못한다) + 연결 열쇠의 서명({ op: 'zkl', auid, key }).
 *  토큰은 검사를 다 지난 뒤 동기 구간에서 소비한다 — 거절된 요청의 토큰은 남는다(봉투·연결 경로와 같다).
 *  세션 토큰: sub = zklSub(auid)(실제 auid 는 서비스에 가지 않는다 — D1), aud = arid(10진), nonce = 서비스의 챌린지 그대로, zkl_style: true(D10). */
async function zklTokenWrapper(req, res) {
  const { id_token, pk_e, auid, arid, nonce, link_sig } = req.body ?? {};
  const bad = (status, reason, error) => res.status(status).json({ error, reason });
  // 형식 오류는 이 길의 사유 zkl_bad_request(2026-12-15 미뤄 둔 Minor B3) — 토큰·요청 키가 없는 것도 여기서 본다(wrapperAuth 의 wrapper_bad_request 는 발급·폐기 요청의 문장이다)
  if (typeof id_token !== 'string' || !pk_e || typeof pk_e !== 'object' || ![auid, arid, nonce].every((v) => typeof v === 'string' && ZKL_DEC.test(v))) return bad(400, 'zkl_bad_request', 'id_token, pk_e, sig, link_sig and auid, arid, nonce (decimal, at most 80 digits) required');
  const au = await wrapperAuth(req.body, (b) => zklTokenDigest({ aud: PUBLIC_URL, auid: b.auid, arid: b.arid, nonce: b.nonce }), { consume: false });
  if (au.error) return res.status(au.error.status).json(au.error.body);
  // 이 아래 소비까지는 동기다 — 검사와 소비 사이에 다른 요청이 끼지 못한다
  const acct = state.accounts[au.uid];
  if (!acct?.auid) return bad(409, 'zkl_no_account', 'no zkIdP account for this Google account');   // 계정 만들기는 zkIdP 로 로그인하는 길에만 있다(D5)
  if (acct.disabled) return bad(403, 'account_disabled', 'account disabled');
  // 봉투는 싣지 않는다(D8 — 이 경로는 봉투를 읽지 않는다. 발급의 409 auid_pinned 는 복구용 봉투를 함께 준다)
  if (BigInt(auid).toString() !== acct.auid) return bad(409, 'auid_pinned', 'this account is bound to another passkey');
  if (!isLinkKey(acct.linkKey)) return bad(409, 'link_key_missing', 'this account has no link key');
  if (!linkProofOk(acct.linkKey, { op: 'zkl', auid: acct.auid, key: au.nonce.slice(WRAPPER_PREFIX.length) }, PUBLIC_URL, link_sig)) return bad(409, 'link_salt_proof', 'passkey proof does not match this account');
  const aridStr = BigInt(arid).toString(), rp = Object.hasOwn(state.rps, aridStr) ? state.rps[aridStr] : null;
  if (!rp || rp.status !== 'approved') return bad(400, 'zkl_unknown_service', 'arid is not an approved service');
  if (!consumeWrapperNonce(au.nonce)) return res.status(TOKEN_USED.status).json(TOKEN_USED.body);
  const sub = (await zklSub(acct.auid)).toString();
  const idToken = await signIdToken({ sub, aud: aridStr, claims: { nonce, [ZKL_CLAIM]: true } });
  // 위의 await 동안 관리자가 이 계정을 지웠으면(또는 같은 uid 로 새로 만들었으면) 기록하지 않는다 — 지운 계정의 기록이 되살아나지 않게(2026-12-15 미뤄 둔 Minor B2)
  if (state.accounts[au.uid] === acct) noteVisit({ at: new Date().toISOString(), uid: au.uid, kind: 'zkl', arid: aridStr, name: typeof rp.name === 'string' ? rp.name : null });
  return res.json({ ok: true, id_token: idToken, sub });
}
/** 보관 사본(POST /cia/wrapper/vault, 래퍼 방식만 — 스펙 2026-11-26 profile-vault, 2026-11-28 다시 씀): { op: 'get' | 'put' | 'clear' | 'retire', auid, ts, link_sig, ct(put·retire), prev(retire) }.
 *  **읽기·쓰기 모두 연결 열쇠(패스키의 재료에서 유도 — 등록 때 고정한 주소. 2026-12-04 부터 salt 에서 만들지 않는다: 스펙 zkwrapper-session-key-vault §11)의 서명으로 한다. Google 토큰이 없다** — 패스키가 속성의 열쇠다(/user 를 패스키로 열면 속성이 보이고, 저장도 패스키만).
 *  · get   사본(발급 때 올라온 것 — 속성·blind_u)과 임시 사본(저장만 한 속성)을 준다: { ct | null, slot, at, draft: { ct, at } | null }. 상태를 바꾸지 않는다.
 *  · put   임시 사본을 둔다(서명이 암호문의 해시까지 덮는다). 사본이 없는 계정에는 두지 않는다(브라우저가 쓰지 못한다).
 *  · clear 임시 사본을 지운다(저장한 값이 이미 반영된 값과 같다).
 *  · retire(2026-12-11 스펙 attr-save-retires-credential §4) 임시 사본을 두고 지금 자격증명(Cf_u = prev)을 등록부에서 내려 바로 게시한다(retireDraft). 서명 칸은 sig(link_sig 로 와도 받는다).
 *  계정은 **서명자로** 찾는다(auid 와 고정한 연결 열쇠가 모두 맞는 계정) — 없음·폐기·다른 열쇠는 모두 409 vault_refused 다(서명 없이는 계정이 있는지 알려 주지 않는다).
 *  ts(ms)는 서버 시각의 ±10분 안이어야 하고, put·clear·retire 는 그 계정이 받은 마지막 ts 보다 커야 한다(주운 요청으로 옛 값을 되살리지 못한다 — 기준 draftTs 는 지워도 남는다. 낡았으면 min_ts 와 서버 시각 now 를 알려 준다).
 *  암호문은 salt 의 키로만 열린다 — 서버는 열지 못한다. 발급이 받아들여지면 임시 사본은 지운다(finishIssueInner — 로그인은 가장 최근에 저장한 속성을 반영한다). get·put·clear 는 계정·세션·등록부를 건드리지 않는다. */
const VAULT_SKEW_MS = 10 * 60_000;
async function vaultWrapper(req, res) {
  const { op, auid, ct, ts, link_sig, prev } = req.body ?? {};
  const sig = op === 'retire' ? (req.body.sig ?? link_sig) : link_sig;
  if (op === 'retire') {
    if (!isDec(auid) || typeof ts !== 'string' || !/^[0-9]{13}$/.test(ts) || typeof sig !== 'string' || !isVaultCt(ct) || !isDec(prev)) return res.status(400).json({ error: 'auid, ct, prev, ts, sig required', reason: 'vault_bad' });
  } else if (!['get', 'put', 'clear'].includes(op) || !isDec(auid) || typeof ts !== 'string' || !/^[0-9]{13}$/.test(ts) || typeof link_sig !== 'string' || (op === 'put' ? !isVaultCt(ct) : ct !== undefined)) {
    return res.status(400).json({ error: 'op, auid, ts, link_sig (and ct for put) required', reason: 'vault_bad' });
  }
  const want = BigInt(auid).toString(), prevCf = op === 'retire' ? BigInt(prev).toString() : null;
  const proofReq = op === 'put' ? { op: 'vault-put', auid: want, hash: await draftHash(ct), ts }
    : op === 'retire' ? { op: 'vault-retire', auid: want, hash: await draftHash(ct), prev: prevCf, ts } : { op: `vault-${op}`, auid: want, ts };
  const signer = linkProofSigner(proofReq, PUBLIC_URL, sig);
  const go = async () => {
    const [uid, acct] = (signer === null ? null : Object.entries(state.accounts).find(([, a]) => a.auid === want && isLinkKey(a.linkKey) && a.linkKey.toLowerCase() === signer)) ?? [null, null];
    if (!acct || acct.disabled) return res.status(409).json({ error: 'vault request refused', reason: 'vault_refused' });
    // now: 서버 시각 — 시계가 어긋난 기기가 그 시각으로 한 번 다시 보낸다(읽기도 시계 때문에 막히면 로그인이 사본 없이 가게 된다 — 검토 2026-11-28 I-1). 서명이 맞는 요청에만 준다
    const stale = (min) => res.status(409).json({ error: 'stale vault request', reason: 'vault_stale', min_ts: String(min), now: String(Date.now()) });
    if (Math.abs(Date.now() - Number(ts)) > VAULT_SKEW_MS) return stale(acct.draftTs ?? 0);
    if (op === 'get') return res.set('Cache-Control', 'no-store').json({ ct: acct.vault?.ct ?? null, slot: acct.slot ?? null, at: acct.vault?.at ?? null, draft: acct.draft ? { ct: acct.draft.ct, at: acct.draft.at } : null });
    if (Number(ts) <= (acct.draftTs ?? 0)) return stale(acct.draftTs);
    if ((op === 'put' || op === 'retire') && !acct.vault?.ct) return res.status(409).json({ error: 'no vault for this account yet', reason: 'vault_empty' });
    if (op === 'retire') return retireDraft(res, uid, acct, { ct, ts: Number(ts), prev: prevCf });
    acct.draft = op === 'put' ? { ct, at: new Date().toISOString() } : null; acct.draftTs = Number(ts);
    persist();
    res.set('Cache-Control', 'no-store').json({ ok: true, at: acct.draft?.at ?? null });
  };
  // 은퇴는 계정(auid)마다 하나씩 — 두 번째는 앞의 은퇴가 게시(또는 되돌리기)를 마친 뒤 그 결과 위에서 위 검사부터 다시 한다. 서명 형식이 틀린 요청은 줄을 세우지 않는다
  // (형식이 맞는 아무 열쇠의 서명은 그 auid 의 줄에 선다 — 앞 은퇴를 기다린 뒤 vault_refused 로 끝난다, 리뷰 M-5)
  return op === 'retire' && signer !== null ? oneRetireAtATime(want, go) : go();
}
const retireRuns = new Map();
function oneRetireAtATime(key, fn) {
  const run = (retireRuns.get(key) ?? Promise.resolve()).then(fn);
  const tail = run.catch(() => {});
  retireRuns.set(key, tail);
  tail.then(() => { if (retireRuns.get(key) === tail) retireRuns.delete(key); });
  return run;
}
/** 속성 저장의 은퇴(op 'retire', 스펙 2026-12-11 attr-save-retires-credential §4) — 서명·폐기·ts·사본 검사를 지난 요청만 온다. 데모 IdP 의 retireForAttrChange 와 같은 일
 *  (은퇴 → 슬롯 0 → persist → 즉시 게시)을 발급의 교체와 같은 길(retireActiveCred·setSlot·publishSafely — 게시 잠금 하나)로 한다. 새 자격증명은 올리지 않는다(다음 로그인).
 *  · 살아 있는 자격증명이 prev 가 아니면 409 cred_changed(아무것도 바꾸지 않는다). 없으면(발급 전·이미 내려감) 임시 사본만 두고 retired:false.
 *  · 은퇴가 체인에 실린 뒤 { ok, at, retired: true, epoch, regRoot }(10진 글자열 — 은퇴가 반영된, 답하는 순간의 마지막 게시의 값: 은퇴를 실은 게시와 같거나 그 뒤). 거울 중계는 게시 뒤의 중계(scheduleRelayAfterPublish)가 건다.
 *  · 게시가 실패했고 체인에도 실리지 않았으면 이 요청이 바꾼 것(자격증명의 revoked·슬롯·백로그·임시 사본·draftTs)만 되돌리고 503 publish_failed — "저장했는데 반영 안 됨" 을 만들지 않는다.
 *    다만 게시 거래가 상한 안에 실리지 않고 풀에 남았으면(pendingTx) 실패가 아니다 — 되돌리지 않고 은퇴로 답한다(2026-12-15 후속 검토 I-1, 아래).
 *    게시가 오류를 냈어도 체인에 이미 실렸으면(tx 는 실렸는데 답·기다림만 실패, 또는 앞의 그런 실패 뒤 다시 보낸 요청) 성공이다 — 판정은 체인을 따른다(리뷰 I-1).
 *  · 게시 await 사이에 이 계정이 바뀌었으면(다른 기기의 로그인이 새 자격증명을 올림·관리자의 은퇴·계정 폐기) 그 변경이 이긴다 — 등록부를 되돌리지 않고 409 cred_changed(폐기면 vault_refused).
 *  죽는 자리마다 남는 것: persist 전 = 아무것도 바뀌지 않음. persist 뒤(게시 전·게시 실패 뒤 되돌리기 전) = 은퇴·빈 슬롯·백로그·임시 사본이 파일에 있어
 *  기동 게시가 마저 싣는다 — 저장이 끝난 것과 같은 상태다(다음 저장은 retired:false, 다음 로그인이 임시 사본의 속성으로 새 자격증명을 올린다).
 *  남는 틈: 게시가 오류를 낸 뒤 체인도 읽지 못해 되돌렸는데 그 tx 가 실려 있었으면 체인이 앞서 있다 — 다음 게시의 대조(reconcileWithChain — epoch 어긋남)가
 *  전 칸을 다시 실어 되돌린 값으로 맞추고, 그 전에 같은 요청을 다시 보내면 대조가 "체인 = 로컬" 을 보고 성공으로 답한다. */
async function retireDraft(res, uid, acct, { ct, ts, prev }) {
  const cur = activeCred(uid);
  if (cur && cur.Cf_u !== prev) return res.status(409).json({ error: 'the active user credential is not prev', reason: 'cred_changed' });
  const draft = { ct, at: new Date().toISOString() }, before = { draft: acct.draft ?? null, draftTs: acct.draftTs };
  acct.draft = draft; acct.draftTs = ts;
  if (!cur) { persist(); return res.set('Cache-Control', 'no-store').json({ ok: true, at: draft.at, retired: false }); }
  const slot = acct.slot, oldLeaf = registry.leafAt(slot), nCreds = acct.creds.length;
  // 이 뒤에 서명되는 게시(epoch > s0)는 아래 setSlot 의 백로그를 싣는다 — publishNow 는 epoch 를 고르는 동기 구간에서 백로그를 자른다
  const s0 = Math.max(state.epoch, state.signedEpochMax ?? 0);
  retireActiveCred(uid);
  setSlot(uid, 0n);
  const mine = state.registry.pendingSlots.at(-1);
  persist();
  const pub = await publishSafely();
  // 은퇴가 체인에 실렸는가 — 이 서버의 기록이 아니라 체인으로 판단한다(리뷰 I-1). 실린 것을 되돌려 503 을 내면 체인에서는 세션이 거절되는데
  // 사용자는 "아무것도 안 바뀜" 을 듣고, 다시 저장해도 대조가 "체인 = 로컬" 로 게시할 것이 없어 503 이 되풀이된다.
  //  · state.epoch > s0: s0 뒤에 서명된 게시가 블록에 실렸다 — 그 게시는 위 백로그를 실었다(내 게시든, 잠금을 먼저 잡은 다른 요청의 게시든).
  //  · 오류 없이 끝남: 실렸거나, 게시 직전 대조가 체인 root = 로컬 root(내 슬롯 0 포함)를 보고 백로그를 걷었다 — 이미 체인에 있다.
  //  · 오류(tx 는 실렸는데 답·기다림만 실패 등): 체인을 읽어 s0 보다 큰 epoch 가 있으면 실린 것이다. 못 읽으면 실리지 않은 것으로 보고 되돌린다.
  let chain = null, onChain = state.epoch > s0 || !pub.error;
  if (!onChain) { try { chain = await readChain(); onChain = chain.onchainEpoch > s0; } catch { /* 되돌린다 */ } }
  // 2026-12-15(후속 검토 I-1): 게시 거래가 상한 안에 실리지 않았지만 풀에 남아 있다(pendingTx) — 나중에 실릴 수 있으므로 되돌리지 않는다. 되돌리면 "아무것도 바뀌지 않았다" 고 답한 뒤
  // 그 거래가 실려 체인에서는 은퇴가 이뤄지고 zkIdP 는 자격증명이 살아 있다고 안다(정직한 세션을 잃는다). 백로그를 그대로 두면 그 거래가 실리든 버려지든 다음 게시가 같은 값을 싣는다 —
  // 은퇴한 것으로 답한다(그 거래의 epoch·로컬 root). 지갑은 거울을 기다리고, 시간 안에 따라오지 않으면 "응용 체인 반영이 늦습니다" 를 말한다(참)
  const pending = !onChain && Boolean(pub.pendingTx);
  const idx = state.registry.pendingSlots.indexOf(mine);
  const overtaken = acct.disabled || acct.slot !== slot || acct.creds.length !== nCreds || (idx >= 0 && state.registry.pendingSlots.slice(idx + 1).some((e) => e.index === slot));
  if ((onChain || pending) && !overtaken) {
    // 이 요청이 게시하지 않았으면(다른 게시가 실었음·대조로 걷음·답을 잃음) 게시 뒤 중계가 걸리지 않았다 — 거울이 이 은퇴를 따라오게 건다(뒤처진 거울만)
    if (!pub.published) scheduleRelayAfterPublish();
    // 답의 epoch·regRoot = 은퇴가 반영된, 답하는 순간의 마지막 게시(리뷰 M-3) — 은퇴를 실은 게시와 같거나 그 뒤다. 지갑은 "거울 epoch ≥ 이 값이고 내 슬롯의 리프가 없음" 을 기다린다.
    // 이 서버의 기록이 체인보다 뒤처졌으면(답을 잃은 게시는 다음 게시의 대조가 따라잡는다) 체인 값을 낸다. 체인을 못 읽어도 은퇴는 끝났으므로 로컬 값으로 답한다(리뷰 M-4).
    const lp = state.lastPublication;
    const v = pending ? { epoch: pub.pendingEpoch, regRoot: registry.root() }
      : chain ? { epoch: chain.onchainEpoch, regRoot: chain.onchainRegRoot }
      : lp && Number(lp.epoch) === state.epoch ? { epoch: state.epoch, regRoot: BigInt(lp.regRoot) }
        : await readChain().then((c) => ({ epoch: c.onchainEpoch, regRoot: c.onchainRegRoot }), () => ({ epoch: state.epoch, regRoot: registry.root() }));
    return res.set('Cache-Control', 'no-store').json({ ok: true, at: draft.at, retired: true, epoch: String(v.epoch), regRoot: v.regRoot.toString(), ...(pending ? { pending: true } : {}) });   // pending: 게시 거래가 아직 실리지 않았다(진단용 — 지갑은 거울로 판단한다)
  }
  if (!overtaken) {
    cur.revoked = false;
    registry.set(slot, oldLeaf);
    if (oldLeaf === 0n) delete state.registry.leaves[slot]; else state.registry.leaves[slot] = oldLeaf.toString();
    // 백로그의 내 항목을 뺀다. 대조가 백로그를 새로 썼으면(전 칸 다시 싣기) 내 항목이 없다 — 되돌린 값을 한 칸 더 실어 맞춘다(같은 칸의 중복은 무해하다)
    if (idx >= 0) state.registry.pendingSlots.splice(idx, 1); else state.registry.pendingSlots.push({ index: slot, leaf: oldLeaf.toString() });
  }
  if (acct.draft === draft) acct.draft = before.draft;
  if (acct.draftTs === ts) acct.draftTs = before.draftTs;
  persist();
  if (acct.disabled) return res.status(409).json({ error: 'vault request refused', reason: 'vault_refused' });
  if (overtaken) return res.status(409).json({ error: 'the user credential changed while publishing', reason: 'cred_changed' });
  console.warn(`[cia] 속성 저장의 은퇴: 게시하지 못해 되돌렸다(slot ${slot})`);
  return res.status(503).json({ error: 'could not publish the registry; nothing was changed', reason: 'publish_failed' });
}
// ---- 추적 기록의 개봉(스펙 2026-11-26 ppid-account-trace §5) — 래퍼 방식, MODE3_TRACE_REGISTRY 가 있을 때만 ----
// 개봉 요청은 체인의 거래다(서비스가 TraceRegistry.requestOpen). 감사자들이 그 요청을 본 뒤 낸 부분 복호를 여기서(조합자) 확인해 합쳐 auid 를 얻고, 계정 표에서 그 신원을 찾는다.
// 이 서버는 감사자의 조각을 갖지 않는다 — 조각 둘이 오기 전에는 암호문을 열 수 없다.
app.get('/cia/admin/trace/requests', requireAdmin, async (req, res) => {
  try {
    if (!TRACE_REGISTRY) return res.json({ enabled: false, requests: [] });
    const registry = traceRegistryAt(TRACE_REGISTRY, providerFor(TRACE_CHAIN));
    let ready = {}, rejected = {};   // rejected: 감사자가 거절한 번호(2026-12-21 T7 — 감사자 프로세스의 메모리에만 있다)
    try { const r = await auditorGet('/requests'); if (r.ok) { const l = (await r.json()).requests; ready = Object.fromEntries(l.map((q) => [q.id, q.ready ?? []])); rejected = Object.fromEntries(l.map((q) => [q.id, auditorNums(q.rejected)])); } } catch { ready = {}; rejected = {}; }
    const svc = (arid) => state.rps[arid]?.name ?? null;
    const out = [];
    for (const q of await listOpenRequests(registry)) {
      // 2026-12-04: 요청은 계정 주소로 온다 — PPID·arid 는 그 계정의 기록에 있다(화면은 둘 다 보인다)
      let arid = null, ppid = null; try { const rec = await registry.recordOf(q.account); arid = rec.arid.toString(); ppid = rec.ppid.toString(); } catch { arid = null; ppid = null; }
      out.push({ ...q, ppid, arid, service: arid ? svc(arid) : null, ready: ready[q.id] ?? [], rejected: rejected[q.id] ?? [], opened: traceOpeningFor(state.traceOpenings, q.id, q.account) });   // 번호 + 계정 주소(검토 M-1)
    }
    // delivery(2026-12-17): 열린 결과를 요청한 서비스가 받아 가는 길(/cia/trace/result)이 있는 구성인가 — 화면이 "받아 갔습니다/아직" 을 보일지 정한다
    // total(셀프 피드백 4차 O23): 체인의 요청 수 — 목록은 최근 200건뿐이라 화면이 "총 n건 중 최근 m건" 을 보이고 번호로 여는 칸을 둔다
    res.json({ enabled: true, registry: TRACE_REGISTRY, chainId: TRACE_CHAIN, delivery: TRACE_ONLY, total: Number(await registry.requestCount()), requests: out });
  } catch (err) { res.status(502).json({ error: err.message, reason: 'trace_unavailable' }); }
});
app.post('/cia/admin/trace/:id/open', requireAdmin, async (req, res) => {
  try {
    if (!TRACE_REGISTRY) return res.status(404).json({ error: 'trace registry not configured', reason: 'trace_disabled' });
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id < 0) return res.status(400).json({ error: 'bad id', reason: 'trace_bad_request' });
    const registry = traceRegistryAt(TRACE_REGISTRY, providerFor(TRACE_CHAIN));
    // 없는 번호(404)와 체인에 닿지 못한 것(502)을 가른다 — 결과 조회(/cia/trace/result/:id)와 같은 순서(2026-12-19 점검 C#3). 감사자 키(registryPk)도 여기서 읽는다
    let q, rec, pk;
    try {
      if (id >= Number(await registry.requestCount())) return res.status(404).json({ error: 'unknown request', reason: 'trace_unknown_request' });
      q = await registry.requestOf(id); rec = await registry.recordOf(q.account); pk = await registryPk(registry);
    } catch { return res.status(502).json({ error: 'could not read the trace registry', reason: 'trace_unavailable' }); }
    let pkj, sh;
    try {
      const a = await auditorGet('/pk'), b = await auditorGet(`/shares/${id}`);
      if (!a.ok) throw new Error(`auditors /pk HTTP ${a.status}`);
      pkj = await a.json(); sh = b.ok ? await b.json() : { parts: [] };
    } catch (e) { return res.status(502).json({ error: e.message, reason: 'trace_auditors_unavailable' }); }
    // 체인에 "냈다" 고 표시한 감사자의 조각만 쓴다(shareBits) — 체인의 응답 기록과 실제 조합이 어긋나지 않게. DLEQ 는 이 요청(체인·등록부·번호)에 묶여 있다(검토 M-3).
    // 감사자의 답(공개 조각·부분 복호)을 먼저 읽는다 — 모양이 틀려 읽지 못하면 500 internal 이 아니라 감사자에 닿지 못한 것과 같은 trace_auditors_unavailable(2026-12-20 판정 S19)
    let parts, shareXs;
    try {
      const noted = (p) => Number.isInteger(p?.index) && p.index >= 1 && p.index <= 3 && ((Number(q.shareBits) >> (p.index - 1)) & 1) === 1;
      parts = (sh.parts ?? []).filter(noted);
      shareXs = Object.fromEntries((pkj.shares ?? []).map((s) => [s.index, ptFromJson(s.X)]));
    } catch (e) { return res.status(502).json({ error: `auditor answer: ${e.message}`, reason: 'trace_auditors_unavailable' }); }
    // 체인에는 둘 넘게 응답했다고 남았는데 감사자 프로세스가 그 조각을 갖고 있지 않다(다시 떴다 — 조각은 메모리에만 있다, 2026-12-19 점검 C#12): "아직 응답하지 않았다" 가 아니다
    if ([1, 2, 3].filter((i) => (Number(q.shareBits) >> (i - 1)) & 1).length >= 2 && parts.length < 2) return res.status(409).json({ error: 'auditor partial decryptions are gone', reason: 'trace_shares_lost' });
    // 감사자 둘이 거절했다(2026-12-21 T7): 남은 감사자가 하나라 승인 둘을 채울 수 없다 — "아직 응답하지 않았다"(trace_shares_short)가 아니다.
    // 거절은 감사자 프로세스의 메모리에만 있다 — 프로세스가 다시 떠서 사라졌거나 읽지 못하면 지금처럼 아래의 미응답 사유로 간다
    if (parts.length < 2) {
      let nRej = 0;
      try { const r = await auditorGet('/requests'); if (r.ok) nRej = auditorNums(((await r.json()).requests ?? []).find((x) => x.id === id)?.rejected).length; } catch { nRej = 0; }
      if (nRej >= 2) return res.status(409).json({ error: 'two auditors rejected this request', reason: 'trace_auditors_rejected' });
    }
    let partVals;
    try { partVals = parts.map(partFromJson); } catch (e) { return res.status(502).json({ error: `auditor answer: ${e.message}`, reason: 'trace_auditors_unavailable' }); }
    let opened;
    try {
      opened = await openFromParts({ pk, shareXs, c1: { x: rec.c1x, y: rec.c1y }, c2: rec.c2, parts: partVals, ctx: traceCtx({ chainId: TRACE_CHAIN, registry: TRACE_REGISTRY, id }) });
    } catch (e) { if (e?.reason) return res.status(409).json({ error: e.reason, reason: e.reason }); throw e; }
    const auid = opened.auid.toString();
    const hit = Object.entries(state.accounts).find(([, a]) => a.auid === auid);
    const out = { id, account: q.account, ppid: rec.ppid.toString(), arid: rec.arid.toString(), requester: q.requester, used: opened.used, resolved: Boolean(hit), uid: hit ? hit[0] : null,
      logins: hit ? loginsPublic(hit[0]) : [], disabled: hit ? Boolean(hit[1].disabled) : null, openedAt: new Date().toISOString() };
    // 같은 요청을 다시 열어 결과가 같으면 처음 보낸 시각을 잇는다(검토 M-2) — 번호가 같아도 다른 계정의 옛 기록은 잇지 않는다(M-1)
    const kept = keepDelivered(traceOpeningFor(state.traceOpenings, id, q.account), out);
    (state.traceOpenings ??= {})[id] = kept;
    persist();
    res.json(kept);
  } catch (err) { res.status(500).json({ error: err.message, reason: 'internal' }); }
});
// ---- 감사자 페이지의 API(2026-12-18) — 비밀번호는 X-CIA-Auditor-Secret(관리자의 X-CIA-Admin-Secret 과 따로). 관리자 데모 설정(CIA_ADMIN_OPEN)과 상관없이 늘 묻는다 ----
// 감사자가 체인과 자기 응답 상태에서 알 수 있는 것만 낸다: 요청 번호·계정 주소·요청자·블록·체인의 응답 표시(shares)·감사자 프로세스가 낸 부분 복호(responded).
// 신원·개봉 결과·PPID·서비스 이름(이 서버의 등록표에서 붙이는 값)은 싣지 않는다 — 감사자는 혼자서는 결과를 모른다.
// 래퍼 방식에서만 있다(다른 방식의 경로는 그대로 — 추적 기록 등록부도 래퍼 방식의 것이다).
function requireAuditorPage(req, res, next) {
  if (!AUDITOR_PAGE_SECRET) return res.status(503).json({ error: 'auditor endpoints disabled: MODE3_AUDITOR_PAGE_SECRET is not configured', reason: 'auditor_page_disabled' });
  const p = req.get('X-CIA-Auditor-Secret');
  if (typeof p !== 'string' || !secretMatches(p, AUDITOR_PAGE_SECRET)) return res.status(401).json({ error: 'unauthorized', reason: 'auditor_unauthorized' });
  next();
}
// 감사자 프로세스(mode3_auditors.js POST /respond/:id/:i)가 내는 거절 사유 — 이 이름들만 화면까지 옮긴다
const AUDITOR_REASONS = ['trace_bad_request', 'trace_bad_auditor', 'trace_auditor_inactive', 'trace_unknown_request', 'trace_not_final', 'trace_respond_failed', 'trace_unavailable', 'trace_already_rejected', 'trace_already_approved',   // 뒤의 둘: 2026-12-21 T7(결정은 요청마다 한 번)
  'trace_respond_pending', 'trace_respond_reverted'];   // 셀프 피드백 4차 O22: 승인 표시 거래의 시간 초과·되돌림
const txHashOr = (v) => (typeof v === 'string' && /^0x[0-9a-fA-F]{64}$/.test(v) ? v : null);
const nameOr = (v) => (typeof v === 'string' && /^[A-Za-z0-9_]{1,64}$/.test(v) ? v : null);
const auditorNums = (a) => (Array.isArray(a) ? [...new Set(a.map(Number).filter((i) => [1, 2, 3].includes(i)))].sort() : []);
// 요청 시각(2026-12-28 사용성 점검 — 감사자 표에 그 요청이 언제 왔는지가 없었다): 요청이 실린 블록의 시각(초). 블록의 시각은 바뀌지 않으므로 번호별로 기억해 둔다 — 못 읽은 블록은 null 로 두고 다음 조회 때 다시 읽는다
const traceBlockAt = new Map();
async function readTraceBlockTimes(blocks) {
  const need = [...new Set(blocks)].filter((n) => Number.isInteger(n) && n >= 0 && !traceBlockAt.has(n));
  if (!need.length) return;
  const provider = providerFor(TRACE_CHAIN);
  await Promise.all(need.map(async (n) => { try { const b = await provider.getBlock(n); const at = Number(b?.timestamp); if (Number.isInteger(at) && at > 0) traceBlockAt.set(n, at); } catch { /* 다음 조회 때 다시 */ } }));
}
if (WRAPPER) app.get('/cia/auditor/requests', requireAuditorPage, async (req, res) => {
  if (!TRACE_REGISTRY) return res.status(404).json({ error: 'trace registry not configured', reason: 'trace_disabled' });
  let health, list;
  try {
    const h = await auditorGet('/health'), r = await auditorGet('/requests');
    if (!h.ok || !r.ok) throw new Error(`auditors HTTP ${h.status}/${r.status}`);
    health = await h.json(); list = (await r.json()).requests;
    if (!Array.isArray(list)) throw new Error('auditors: no request list');
  } catch { return res.status(502).json({ error: 'auditors unavailable', reason: 'trace_auditors_unavailable' }); }
  let total = null;   // O23: 체인의 요청 수(못 읽으면 null — 목록은 그대로)
  try { total = Number(await traceRegistryAt(TRACE_REGISTRY, providerFor(TRACE_CHAIN)).requestCount()); } catch { total = null; }
  await readTraceBlockTimes(list.map((q) => Number(q.requestedAt))).catch(() => {});
  res.set('Cache-Control', 'no-store').json({ enabled: true, auto: health.auto === true, active: auditorNums(health.active), total, explorer: EXPLORERS.app,   // explorer(O20): 승인 표시 거래(응용 체인)의 링크
    requests: list.map((q) => ({ id: q.id, account: q.account, requester: q.requester, block: q.requestedAt, at: traceBlockAt.get(Number(q.requestedAt)) ?? null, shares: auditorNums(q.shares), responded: auditorNums(q.ready), rejected: auditorNums(q.rejected) })) });
});
// 감사자 한 명의 승인(respond)·거절(reject — 2026-12-21 T7)을 감사자 프로세스로 이어 준다 — 같은 검사·같은 답 모양
const auditorDecision = (act) => async (req, res) => {
  if (!TRACE_REGISTRY) return res.status(404).json({ error: 'trace registry not configured', reason: 'trace_disabled' });
  if (!/^[0-9]{1,9}$/.test(req.params.id)) return res.status(400).json({ error: 'bad id', reason: 'trace_bad_request' });
  if (!/^[1-3]$/.test(req.params.i)) return res.status(400).json({ error: 'bad auditor index', reason: 'trace_bad_auditor' });
  let r, b;
  try { r = await auditorPost(`/${act}/${req.params.id}/${req.params.i}`); b = await r.json().catch(() => null); }
  catch { return res.status(502).json({ error: 'auditors unavailable', reason: 'trace_auditors_unavailable' }); }
  // 감사자 프로세스의 답에서 정한 칸만 옮긴다 — 거절이면 그 사유(정한 사유 이름만), 사유가 없으면(토큰 불일치 등) 닿지 못한 것으로 본다
  // O20·O22: 승인 표시 거래의 해시(성공·시간 초과·되돌림)와 되돌림 이름도 옮긴다 — 모양을 확인한 값만
  if (!r.ok) { const known = AUDITOR_REASONS.includes(b?.reason); return res.status(known ? r.status : 502).json({ error: 'auditor refused', reason: known ? b.reason : 'trace_auditors_unavailable', ...(known && txHashOr(b?.txHash) ? { txHash: b.txHash } : {}), ...(known && nameOr(b?.revertName) ? { revertName: b.revertName } : {}) }); }
  res.set('Cache-Control', 'no-store').json({ id: Number(req.params.id), i: Number(req.params.i), responded: auditorNums(b?.ready), rejected: auditorNums(b?.rejected), noteTx: txHashOr(b?.noteTx) });
};
if (WRAPPER) app.post('/cia/auditor/respond/:id/:i', requireAuditorPage, auditorDecision('respond'));
if (WRAPPER) app.post('/cia/auditor/reject/:id/:i', requireAuditorPage, auditorDecision('reject'));
// 2026-12-17(스펙 ppid-account-trace §12, 사용자 승인 "추천대로 해줘"): 서비스가 자기 계정에 대한 개봉 요청의 상태·결과를 묻는다 — 래퍼 방식의 추적 기록 전용 구성(TRACE_ONLY)에서만.
// 인증: 서비스 지갑(pk_service)의 서명. 메시지(traceResultMessage)는 체인·등록부·요청 번호·ts 에 묶이고 옛 결과 조회(mode3-open-result)와 접두어가 다르다.
// 권한: 요청의 계정 기록이 가리키는 서비스(기록의 arid)의 pk_service 만 — 다른 등록 서비스의 서명에는 상태도 싣지 않는다(403). 체인의 요청자는 서비스의 릴레이어(노드의 개발 계정)라 서비스 키와 대조할 수 없다.
// 결과(로그인 계정의 email·uid)는 zkIdP 관리자가 연 뒤에만 싣고, 그 서비스가 처음 받아 간 시각을 deliveredAt 에 남긴다(관리자 목록에 보인다).
app.get('/cia/trace/result/:id', async (req, res) => {
  try {
    if (!TRACE_ONLY) return res.status(404).json({ error: 'trace registry not configured', reason: 'trace_disabled' });
    const { ts, sig } = req.query ?? {};
    if (!/^[0-9]{1,9}$/.test(req.params.id) || !isDec(ts) || ts.length > 12 || typeof sig !== 'string' || sig.length > 200) return res.status(400).json({ error: 'id, ts, sig required', reason: 'trace_bad_request' });
    if (!isFreshTs(ts)) return res.status(401).json({ error: 'stale', reason: 'trace_stale' });
    const id = Number(req.params.id);
    const signer = recoverSigner(traceResultMessage({ chainId: TRACE_CHAIN, registry: TRACE_REGISTRY, id, ts }), sig);
    // 체인을 읽기 전에 서명부터 본다 — 등록·승인된 서비스가 아니면 아무것도 읽지 않고 답한다
    if (!signer || !Object.values(state.rps).some((e) => e.status === 'approved' && e.pk_service === signer)) return res.status(401).json({ error: 'bad_signature', reason: 'trace_bad_signature' });
    const registry = traceRegistryAt(TRACE_REGISTRY, providerFor(TRACE_CHAIN));
    let q, rec;
    try {
      if (id >= Number(await registry.requestCount())) return res.status(404).json({ error: 'unknown request', reason: 'trace_unknown_request' });
      q = await registry.requestOf(id); rec = await registry.recordOf(q.account);
    } catch { return res.status(502).json({ error: 'could not read the trace registry', reason: 'trace_unavailable' }); }
    const owner = state.rps[rec.arid.toString()];
    if (!owner || owner.status !== 'approved' || owner.pk_service !== signer) return res.status(403).json({ error: 'not this service', reason: 'trace_result_not_mine' });
    const shares = [1, 2, 3].filter((i) => (Number(q.shareBits) >> (i - 1)) & 1);
    // 열림 기록은 번호로 찾는다 — 계정 주소까지 같아야 이 요청의 것이다(등록부를 다시 올리면 번호가 0 부터 다시 시작한다)
    const opened = traceOpeningFor(state.traceOpenings, id, q.account);
    const out = { id, account: q.account, status: opened ? 'opened' : shares.length >= 2 ? 'ready' : 'requested', shares };
    if (opened) {
      out.result = { resolved: Boolean(opened.resolved), logins: (opened.logins ?? []).map((l) => ({ email: l.email ?? null, uid: l.uid })), openedAt: opened.openedAt };
      // 보낸 시각은 응답을 다 내보낸 뒤에 남긴다(검토 M-4) — 그사이 다시 열렸으면(기록이 바뀌었으면) 남기지 않는다
      if (!opened.deliveredAt) res.once('finish', () => {
        if (traceOpeningFor(state.traceOpenings, id, q.account) !== opened || opened.deliveredAt) return;
        opened.deliveredAt = new Date().toISOString();
        try { persist(); } catch (e) { console.warn(`[cia] 추적 기록 결과를 보낸 시각을 저장하지 못했다: ${e.message}`); }
      });
    }
    res.json(out);
  } catch (err) { console.warn(`[cia] 추적 기록 결과 조회 실패: ${err.message}`); res.status(500).json({ error: 'internal', reason: 'internal' }); }
});
if (WRAPPER) app.post('/cia/wrapper/vault', async (req, res) => {
  try { return await vaultWrapper(req, res); } catch (err) { res.status(500).json({ error: err.message, reason: 'internal' }); }
});
if (WRAPPER) app.post('/cia/wrapper/link', async (req, res) => {
  try { return await linkWrapper(req, res); } catch (err) { res.status(500).json({ error: err.message, reason: 'internal' }); }
});
if (WRAPPER) app.post('/cia/wrapper/envelope', async (req, res) => {
  try { return await envelopeWrapper(req, res); } catch (err) { res.status(500).json({ error: err.message, reason: 'internal' }); }
});
if (WRAPPER) app.post('/cia/wrapper/zkl_token', async (req, res) => {
  try { return await zklTokenWrapper(req, res); } catch (err) { res.status(500).json({ error: err.message, reason: 'internal' }); }
});
if (WRAPPER) app.post('/cia/wrapper/has_account', async (req, res) => {
  try { return await hasAccountWrapper(req, res); } catch (err) { res.status(500).json({ error: err.message, reason: 'internal' }); }
});
app.post('/cia/issue', userCors, async (req, res) => {
  try {
    if (WRAPPER) return await issueWrapper(req, res);   // 래퍼 방식(2026-11-20) — 아래의 기존 발급과 섞이지 않는다
    const { uid, auid_s, arid_s, C_u_pt, C_s_pt, chainid, allowAgent, max_height, proof_idp, tag, n, id_token, registration, auth_code } = req.body ?? {};
    if (!isDec(uid) || !isDec(auid_s) || !isDec(arid_s) || !isPt(C_u_pt) || !isPt(C_s_pt) || !isDec(chainid) || (allowAgent !== '0' && allowAgent !== '1') || !isDec(max_height) || !isDec(n) || !isDec(tag) || !proof_idp || typeof proof_idp !== 'object') {
      return res.status(400).json({ error: 'uid, auid_s, arid_s, C_u_pt{x,y}, C_s_pt{x,y}, chainid, allowAgent("0"|"1"), max_height, n, tag, proof_idp required' });
    }
    if (BigInt(n) >= F.p) return res.status(400).json({ error: 'n must be a field element (< p)' });
    const mh = BigInt(max_height);
    if (mh >= (1n << 64n)) return res.status(400).json({ error: 'max_height must be < 2^64' });
    // 리뷰 L5(2026-10-13): auid_s·arid_s 도 /cia/register 의 auid 처럼 필드 원소(< p)여야 한다 — arid_s = A + p 는 Poseidon 안에서 A 와 같아져
    // 토큰 서명은 그대로 통과하지만 정규형이 아닌 별칭이다(auid_s 는 snarkjs 가 거절하지만 같은 자리에서 먼저 막는다).
    if (BigInt(auid_s) >= F.p || BigInt(arid_s) >= F.p) return res.status(400).json({ error: 'auid_s and arid_s must be field elements (< p)' });
    // OIDC 래퍼 — RP 로그인 흐름(2026-10-16): Google 로 로그인한 사용자는 발급마다 ID 토큰을 함께 낸다. 래퍼가 토큰을 검증해 계정(uid=H(provider|sub))을
    // 정하고, 계정이 아직 없으면 요청에 실린 registration{auid} 로 — 발급 증명을 그 auid 로 검증한 뒤 — 등록하고 발급한다. 사용자에게 보이는 등록 단계가 없다.
    // 토큰은 이 발급 요청의 tag(이 지갑의 s_u + 이 로그인의 arid_s)에 nonce 로 묶여 있어 가로채도 다른 지갑·다른 로그인에 못 쓴다. 데모 계정(uid/pwd 등록)은 id_token 없이 지금처럼.
    let oidcClaims = null, implicitAuid = null;
    if (id_token !== undefined) {
      if (typeof id_token !== 'string') return res.status(400).json({ error: 'id_token 은 문자열' });
      const o = await oidcUid(id_token, ISSUE_PREFIX); if (o.error) return res.status(o.error.status).json(o.error.body);
      if (o.uid !== uid) {
        // 2026-11-09(연결 로그인 L5): 아이디(demo) 계정은 Google 토큰을 여기로 들고 오지 않는다 — 연결은 /user 에서만 하고, RP 의 Google 로그인은
        // 인증 창(method=google)이 낸 1회용 코드로 발급한다(2026-11-06 의 "발급 중 첫 번에 자동 연결" 은 없앴다). 래퍼 계정·없는 계정은 지금처럼 uid_mismatch.
        const a0 = state.accounts[uid];
        if (a0 && (a0.provider ?? 'demo') === 'demo') return res.status(400).json({ error: 'use_auth_window', reason: 'use_auth_window', detail: '아이디 계정은 zkIdP 인증 창으로 로그인한다' });
        return res.status(403).json({ error: 'uid_mismatch', reason: 'uid_mismatch', detail: '토큰의 계정이 요청의 uid 와 다르다' });
      }
      oidcClaims = o;
      if (!state.accounts[uid]) {
        // 첫 로그인의 암묵 등록(스펙 2026-11-12 no-pk-u §3.2): registration 은 { auid } 뿐이다. 등록용 증명을 따로 받지 않는다 — 아래에서 이 발급 증명을
        // auid = registration.auid 로 검증하고 토큰 nonce 를 그 tag 에 대조한 **뒤에** 등록한다(리뷰 C1: 검증 전에 등록하면 가로챈 토큰 + 공격자의
        // auid 로 피해자 uid 가 선점된다). 여기서는 형식만 본다 — 상태 변경 없음.
        if (!registration || typeof registration !== 'object') return res.status(404).json({ error: 'unknown account', reason: 'not_registered', detail: '첫 로그인이면 registration{auid} 을 함께 보낸다' });
        if (!isDec(registration.auid) || BigInt(registration.auid) >= F.p) return res.status(400).json({ error: 'registration.auid required (field element)' });
        implicitAuid = BigInt(registration.auid).toString();
      }
    }
    let acct = state.accounts[uid];
    if (implicitAuid === null) {
      // 가입만 하고 등록 전인 계정(auid:null)도 404.
      if (!acct?.auid) return res.status(404).json({ error: 'unknown account' });
      if (acct.disabled) return res.status(403).json({ error: 'account disabled', reason: 'account_disabled' });
      // 래퍼 계정(provider 가 demo 가 아님)은 발급마다 토큰이 있어야 한다 — Google 이 매 로그인을 확인한다는 의미다.
      if (acct.provider && acct.provider !== 'demo' && !oidcClaims) return res.status(401).json({ error: 'oidc_required', reason: 'oidc_required' });
    }
    // 발급 인증 정책(CIA_ISSUE_AUTH=code, Task 10 B1, 2026-10-22): demo 계정은 §4 의 인증 창이 낸 1회용 코드가 있어야 발급한다.
    // 수정 라운드 1(스펙 "성공 시 소진")·F-7: 여기서는 조회만(peek) — π_IdP 검증과 headOf(503)·cred_revoked 사전 검사까지
    // 모두 거친 뒤, 실제 상태 변경(발급 기록 또는 signPoseidon) 바로 앞에서만 consumeCode 로 태운다(아래 두 지점). 그 전에
    // 실패하면(증명·체인·폐기 충돌 무엇이든) 코드는 그대로 남는다.
    // 래퍼 계정(oidcClaims)은 발급마다 Google 토큰이 본인 확인이다. 아이디 계정은 위에서 id_token 이 막히므로 늘 코드가 필요하다(2026-11-09 L5).
    const needsAuthCode = ISSUE_AUTH === 'code' && implicitAuid === null && acct.provider === 'demo' && !oidcClaims;
    if (needsAuthCode) {
      if (typeof auth_code !== 'string') return res.status(401).json({ error: 'auth_code required', reason: 'auth_code_required' });
      if (!peekCode(auth_code, { uid, purpose: 'issue', auid: acct.auid })) return res.status(401).json({ error: 'bad_code', reason: 'bad_code' });
    }
    const chainStr = BigInt(chainid).toString();
    if (CHAIN_RPCS.size === 0) return res.status(503).json({ error: 'chain id unknown: CIA_CHAIN_RPCS not configured and RPC unreachable at startup' });
    if (!CHAIN_RPCS.has(chainStr)) return res.status(400).json({ error: `bad chainid ${chainStr}: allowed ${[...CHAIN_RPCS.keys()].join(',')}` });
    const agent = BigInt(allowAgent);
    const aridS = BigInt(arid_s);
    // 요청 인증(스펙 2026-11-12 no-pk-u §3.2): ctx 는 IdP 가 요청 필드에서 스스로 계산한다 — arid_s·chainid·allowAgent·n 중 하나라도 바뀌면 tag 가 어긋난다.
    // n 은 지갑이 요청마다 뽑는 난수다(2026-11-13) — r_rp 는 RP 가 정하므로, n 이 없으면 RP 가 r_rp 를 되풀이해 같은 s_u 의 두 계정이 같은 tag 를 내게 만들 수 있다.
    // 나머지(auid_s·C_u·C_s·max_height)는 π_IdP 공개 입력이 덮는다. auid 는 DB 값(암묵 등록만 요청의 registration.auid) — 지갑이 보낸 공개 입력을
    // 그대로 넣으면 아무 auid 에 대한 증명이 통과한다.
    const au = await checkIdpAuth({ uid, auid: implicitAuid ?? acct.auid, ctx: await issueCtx({ arid_s: aridS, chainid: BigInt(chainStr), allowAgent: agent, n: BigInt(n) }), body: req.body });
    if (au.error) return res.status(au.error.status).json(au.error.body);
    const { cupt, cspt, auidS } = au;
    // Google: 토큰은 검증된 tag(이 지갑의 s_u + 이 로그인의 arid_s)에 묶여 있어야 한다 — 가로채도 다른 지갑·다른 로그인에 못 쓴다.
    if (oidcClaims && oidcClaims.nonce !== issueNonce(au.tag)) return res.status(400).json({ error: 'oidc_nonce_mismatch', reason: 'oidc_nonce_mismatch', detail: 'nonce 가 이 지갑·이 로그인의 tag 와 다르다' });
    if (implicitAuid !== null) {
      const made = await registerAccount({ uid, provider: OIDC.provider, auid: implicitAuid, verified: true });
      if (made.error) return res.status(made.error.status).json(made.error.body);
      acct = state.accounts[uid];
    }
    // 인증을 지난 뒤의 처리(등록부 갱신·서명·발급 기록)는 래퍼 방식과 함께 쓴다 — finishIssue(2026-11-20).
    return await finishIssue(res, { uid, acct, cupt, cspt, auidS, aridS, mh, chainStr, agent,
      consume: needsAuthCode ? () => consumeCode(auth_code, { uid, purpose: 'issue', auid: acct.auid }) : null, consumeFail: { status: 401, body: { error: 'bad_code', reason: 'bad_code' } } });
  } catch (e) { res.status(e.status || 500).json({ error: e.message, ...(WRAPPER ? { reason: failReason(e) } : {}) }); }   // 래퍼 방식의 실패에는 늘 사유(2026-12-19 점검 C#2)
});

// §6.5 계정 전체 폐기: 활성 사용자 자격증명의 슬롯을 0 으로 비우고 즉시 게시 + disabled. 관리자 폐기(/cia/revoke scope=account)와
// 사용자 자기 폐기(/cia/account/self_revoke, §6.5.1)가 같은 처리를 탄다 — 다른 것은 "누가 개시하느냐"뿐이다.
// 슬롯은 Cf_u 하나에서 나오므로(2026-09-21 §3.6) 체인 헤드를 읽지 않고, setSlot(uid, 0n) 은 멱등(이미 0 이면 값이 그대로)이다.
async function revokeAccount(uid) {
  const acct = state.accounts[uid];
  if (!acct) throw Object.assign(new Error('unknown account'), { status: 404 });
  acct.disabled = true;
  const retired = retireActiveCred(uid);
  if (retired) setSlot(uid, 0n);   // 물린 게 없으면 슬롯은 건드리지 않는다 — disabled 는 그대로 건다
  // V10(2026-10-02 수정): 계정 폐기는 슬롯을 로컬에서도 영구 은퇴시킨다 — 관리자가 되살린 뒤의 재발급은 새 슬롯을 받는다.
  // 그래야 이 폐기의 접수증이 가리키는 슬롯은 영원히 0 이고, 누가 나중에 올려도 다시 채운 슬롯을 강제 은퇴시키지 못한다.
  acct.slotRetired = true;
  persist();   // disabled·(물렸다면) 슬롯 변경을 게시 시도 전에 먼저 저장한다 — 게시 중 죽어도 다음 기동이 백로그를 본다
  // V10 접수증(§4.1): 계정 폐기에만 낸다. 물린 게 없어도(retired 0) 낸다 — 약속은 "이 슬롯은 비어 있어야 한다" 이다. 체인 조회가 끼므로 위 저장 뒤에 만든다.
  const receipt = await receiptFor(uid);
  if (receipt) persist();
  const pub = retired ? await publishSafely() : { published: false };
  return { retired, disabled: true, slot: acct.slot, regRoot: registry.root().toString(), ...publishInfo(pub, Boolean(retired)), receipt };   // O21: 게시 거래·게시할 것 없음·실패 사유
}

// §4.3(2026-09-21) 폐기 — 관리자 전용. account = 활성 사용자 자격증명의 슬롯을 0 으로 비움 + disabled. credential = 슬롯만 비움(계정은 살아 있어 새 C_u 로 /cia/issue 를 다시 받아야 한다).
// 슬롯은 사용자당 하나라 leaf/C 인자를 받지 않는다(있어도 무시). setSlot(uid, 0n) 은 멱등(이미 0 이면 값이 그대로)이다.
// 2026-12-07(스펙 no-rcl-session-counter §6, RCL 제거): scope=session(V8 — 세션 하나, 사용자 π_IdP·래퍼 Google 토큰·관리자)은 없앴다 — 세션은 PPID 계정의
// endSession 이 끝내고 zkIdP 는 세션을 모른다. 남은 것은 관리자 경로뿐이다.
// scope 는 인증보다 먼저 본다 — 옛 세션 폐기 요청(관리자 헤더 없이 사용자 오리진에서 오던 경로)이 401 이 아니라 "없는 범위" 400 을 받게(userCors 는 그 답을
// 사용자 오리진이 읽을 수 있게 남겨 둔다 — 관리자 헤더는 여전히 프리플라이트가 막는다).
app.post('/cia/revoke', userCors, async (req, res) => {
  try {
    const { scope, uid } = req.body ?? {};
    if (scope !== 'account' && scope !== 'credential') return res.status(400).json({ error: "scope must be 'account' or 'credential'", reason: 'malformed' });
    // requireAdmin 과 같은 응답을 그대로 유지한다(시크릿 미설정 503, 틀린 시크릿 401). CIA_ADMIN_OPEN 이면 헤더가 있는 요청(관리자 페이지)만 관리자로 본다.
    const hdr = req.get('X-CIA-Admin-Secret');
    const isAdmin = ADMIN_OPEN ? typeof hdr === 'string' : Boolean(ADMIN_SECRET) && typeof hdr === 'string' && secretMatches(hdr, ADMIN_SECRET);
    if (!ADMIN_OPEN && !ADMIN_SECRET) return res.status(503).json({ error: 'admin endpoints disabled: CIA_ADMIN_SECRET is not configured', reason: 'admin_secret_required' });
    if (!isAdmin) return res.status(401).json({ error: 'unauthorized', reason: 'admin_unauthorized' });
    if (!isDec(uid) || !state.accounts[uid]) return res.status(404).json({ error: 'unknown account', reason: 'unknown_account' });
    // 수정 라운드 1: scope=account 는 가입만 하고 등록 전인 계정(auid:null)도 404 — 아니면 등록된 적 없는 자리에 disabled·
    // slotRetired 플래그를 박아 버린다(self_revoke 와 같은 기준). credential 은 그대로(등록 전 계정엔 자격증명이 없어 retired:0).
    if (scope === 'account') {
      if (!state.accounts[uid]?.auid) return res.status(404).json({ error: 'unknown account', reason: 'unknown_account' });
      return res.json(await revokeAccount(uid));
    }
    const retired = retireActiveCred(uid);
    if (retired) { setSlot(uid, 0n); persist(); }   // 물린 게 없으면 슬롯·게시·persist 모두 건드리지 않는다
    // V10(2026-10-02 수정): 접수증을 내지 않는다(응답에 receipt 필드 없음). 자격증명 은퇴는 IdP 가 개시한 것이라(속성 변경 등)
    // 사용자가 강제할 요청이 없고, 접수증이 있으면 같은 슬롯을 다시 채운 뒤에도 누구든 그 슬롯을 강제 은퇴시킬 수 있다.
    const pub = retired ? await publishSafely() : { published: false };
    res.json({ retired, slot: state.accounts[uid].slot, regRoot: registry.root().toString(), ...publishInfo(pub, Boolean(retired)) });   // O21: 게시 거래·게시할 것 없음·실패 사유
  } catch (e) { res.status(e.status || 500).json({ error: e.message, reason: failReason(e) }); }
});

// §6.5 게시. 서명이 슬롯 배열까지 덮는다 — 릴레이어의 calldata 오염 방지. 로그 주소도 덮는다 —
// 같은 IdP 키로 재배포한 다른 로그에 옛 게시를 재생하지 못하게(재생되면 root 가 옛 트리로 바뀐다).
// digest 계산은 lib/mode3_log.js 하나다(컨트랙트의 digestFor 와 바이트 단위로 같다). 2026-12-07(RCL 제거)부터 등록부 root·슬롯만 싣는다(도메인 V5).
//
// 게시는 한 번에 하나만 돈다. 둘이 겹치면 각자 pendingSlots 를 자기 개수만큼 앞에서 잘라, 그 사이 들어온
// 슬롯 변경이 pendingSlots 에서만 사라진다 — 로컬 등록부·서명 root 에는 남아 지갑 재구성이 어긋난다.
// 관리자 페이지의 게시 버튼을 두 번 누르는 것이 그 경로다.
// publishing 은 "진행 중 여부"가 아니라 **진행 중인 게시의 promise** 다(2026-10-01 최종 리뷰 A2). publishNow 를
// 그대로 다시 부르면(관리자의 /cia/publish 이중 클릭 등) 여전히 409 로 막지만, publishSafely·heartbeatTick 같은
// 내부 호출자는 이 promise 를 기다렸다가 끝난 뒤 자기 몫을 다시 시도한다 — 예전에는 409 를 캐치하고 그냥
// { published: false } 를 돌려줘, 그 사이 들어온 슬롯 변경이 다음 하트비트(또는 그 다음 변경)까지, 하트비트가
// 꺼져 있으면 사실상 영영 게시되지 않을 수 있었다(조용한 로컬 체인에서 폐기된 자격증명이 계속 유효하게 남는다).
let publishing = null;
/** 게시 잠금 획득(2026-10-02 Task 6 리뷰 C1). 잠금을 잡는 곳은 여기 하나다 — publishNow 와 같은 체인 거울 tx(sendMirrorTx).
 *  - 원자성: 마지막 `publishing === null` 확인과 `publishing = mine` 대입 사이에 await 가 없다(같은 동기 구간). 예전처럼
 *    `await waitPublishing()` 뒤 호출자가 대입하면, 같은 promise 를 기다리던 대기자들이 같은 마이크로태스크 회차에 깨어나
 *    둘 다 null 을 보고 둘 다 잡았다 — 게시 tx 와 거울 tx 가 같은 키로 동시에 나가(nonce 경합) 게시 둘이 겹칠 수 있었다.
 *  - 소유자 해제: 내 promise 일 때만 null 로 되돌린다. 무조건 null 로 두면 내가 끝난 뒤 이미 잡은 남의 잠금을 풀어 버린다.
 *  - wait=false 는 진행 중이면 즉시 409(관리자 /cia/publish 이중 클릭), wait=true 는 끝날 때까지 기다려 잡는다
 *    (publishSafely·heartbeatTick·릴레이 — 409 를 맞고 { published:false } 로 끝나면 A2 리뷰의 유실이 되살아난다).
 *  - factory 는 동기 구간 안에서 불려 promise 를 돌려줘야 한다(async 함수 호출이면 된다). 먼저 가던 쪽의 실패는 그쪽 책임 — 삼킨다. */
async function withPublishLock(factory, { wait }) {
  if (publishing && !wait) throw Object.assign(new Error('publish already in progress'), { status: 409, reason: 'publish_busy' });
  while (publishing) { try { await publishing; } catch { /* 그쪽 catch 가 이미 경고를 냈다 */ } }
  const mine = factory();
  publishing = mine;
  try { return await mine; } finally { if (publishing === mine) publishing = null; }
}
/** 진행 중인 잠금이 풀릴 때까지 기다리기만 한다(잡지 않는다). **최적화 용도로만** 쓴다 — 기다린 뒤 "아직 필요한지" 다시 재서
 *  불필요한 하트비트를 줄이는 것. 이 뒤의 실제 게시는 반드시 publishNow({ wait: true }) 로 잡으므로 여기서 다른 대기자가 먼저
 *  잡아도 안전하다(겹치지 않고 그 뒤에 줄을 선다 — 최악은 하트비트 한 번 더). */
async function waitPublishing() {
  while (publishing) { try { await publishing; } catch { /* */ } }
}
/**
 * root 게시. heartbeat=true 면 pendingSlots 가 비어 있어도 같은 root 를 새 epoch 로 올린다(설계 §4.5) — 컨트랙트 조건은 epoch
 * 증가뿐이라 그대로다. 한 번에 하나만 돈다: 둘이 겹치면 각자 pendingSlots 를 자기 개수만큼 앞에서 잘라 그 사이 들어온 슬롯
 * 변경이 pendingSlots 에서만 사라진다. 진짜 동시 호출(수동 게시 버튼 이중
 * 클릭 등)은 여전히 409(wait=false 기본). 내부 호출자(publishSafely·heartbeatTick·릴레이)는 wait=true 로 불러 끝날 때까지
 * 기다렸다 잠금을 원자적으로 잡는다(withPublishLock, 2026-10-02 Task 6 리뷰 C1).
 * 2026-12-07(RCL 제거): 폐기 리프·거울 세션 상한은 없다 — 새로 게시할 것은 등록부 슬롯뿐이다.
 */
async function publishNow({ heartbeat = false, wait = false } = {}) {
  const r = await withPublishLock(async () => {
    if (!LOG_ADDRESS) throw Object.assign(new Error('CIA_LOG_ADDRESS not configured'), { status: 503 });
    // 게시 직전 대조(기동 시와 같은 함수). epoch 이 뒤처졌으면 체인 값으로 따라잡고, 등록부가 체인과 설명되지 않게 어긋나면
    // (epoch 어긋남 또는 pendingSlots 가 빈 채로 root 가 다름) 0..next-1 전 칸을 다시 싣는다 — 거부하지 않는다(reconcileWithChain).
    let chain;
    try { chain = await readChain(); }
    catch (e) { throw Object.assign(new Error(`chain unavailable: ${e.message}`), { status: 503, reason: 'chain_unavailable' }); }
    await reconcileWithChain(chain);
    const log = new ethers.Contract(LOG_ADDRESS, MODE3_LOG_ABI, ethWallet);
    // V10(§4.3·§4.4) 접수증 대기열 따르기. 로그는 pending 슬롯마다 이번 slotIdx 의 그 슬롯 항목이 **전부** 0 이고 하나 이상
    // 있어야 publish 를 받는다(아니면 PendingRevocationNotApplied — 하트비트까지 막혀 root 가 늙는다). 그래서 스냅샷 전에
    // 읽어 (a) 그 슬롯의 계정을 폐기·은퇴로 돌리고(재발급은 새 슬롯) (b) 백로그에서 그 슬롯의 항목을 걷어 (slot, 0) 하나로
    // 바꾼다 — 앞서 쌓인 0 아닌 항목이 섞여 있으면 거절되기 때문이다. 같은 칸의 중간값은 아직 게시 전이라 최종값 0 만
    // 내도 지갑의 재생 결과가 같다. 계정이 없는 슬롯(정직한 IdP 에선 안 생기지만 체인이 강제한다)도 로컬 트리를 0 으로 맞춰
    // 서명 regRoot 가 실린 항목과 어긋나지 않게 한다.
    const pendingOnChain = (await log.pendingSlots()).map(Number);
    for (const slot of pendingOnChain) {
      const entry = Object.entries(state.accounts).find(([, a]) => a.slot === slot);
      // 2026-10-02 V10 최종 리뷰 I-3: 계정이 이미 slotRetired 면 이 접수증은 지난 계정 폐기의 것이다 — 그 뒤 관리자가 되살렸어도
      // 재발급 전이라 acct.slot 이 아직 옛 슬롯이어서 여기서 찾힌다. 계정은 건드리지 않는다(복구를 조용히 뒤집지 않는다).
      // 로컬 트리 0·(slot, 0) 싣기는 아래에서 그대로 한다 — 체인이 요구하는 것은 그것뿐이고, 재발급은 어차피 새 슬롯이다.
      if (entry && !entry[1].slotRetired) {
        const [uid, a] = entry;
        a.disabled = true; retireActiveCred(uid); a.slotRetired = true;
      }
      registry.set(slot, 0n); delete state.registry.leaves[slot];
      state.registry.pendingSlots = state.registry.pendingSlots.filter((e) => e.index !== slot);
      state.registry.pendingSlots.push({ index: slot, leaf: '0' });
    }
    if (pendingOnChain.length) { console.warn(`[cia] 접수증 대기열 슬롯 ${pendingOnChain.join(',')} 을 0 으로 싣고 은퇴시킨다`); persist(); }
    // V10(2026-10-02 Task 6, Task 5 리뷰 이월) 은퇴 슬롯 방어. 로그는 isRetired 슬롯에 0 아닌 리프를 실으면 SlotIsRetired 로
    // 거절한다 — 그 항목이 백로그에 남아 있는 한 하트비트까지 매번 막혀 root 가 늙는다. 정직한 런타임에선 은퇴 슬롯을 다시
    // 쓰지 않지만(계정 폐기가 로컬에서도 슬롯을 은퇴시킨다) 옛 백업 복원은 은퇴 전의 0 아닌 리프를 되살리고, 기동 대조가 그것을
    // pendingSlots 로 다시 싣는다. 그래서 이번 묶음의 0 아닌 슬롯만(묶음은 작다 — 슬롯당 한 번) isRetired 를 읽어, 은퇴했으면
    // 대기열 따르기와 똑같이 처리한다: 계정 폐기·은퇴 표시, 로컬 트리 0, 그 슬롯 항목을 (slot, 0) 하나로. 은퇴는 접수증(계정
    // 폐기)에서만 생기므로 계정을 폐기 상태로 돌리는 것이 체인과 맞는다.
    const nonZeroSlots = [...new Set(state.registry.pendingSlots.filter((e) => BigInt(e.leaf) !== 0n).map((e) => e.index))];
    const retiredOnChain = [];
    for (const slot of nonZeroSlots) if (await log.isRetired(slot)) retiredOnChain.push(slot);
    for (const slot of retiredOnChain) {
      const entry = Object.entries(state.accounts).find(([, a]) => a.slot === slot);
      if (entry) { const [uid, a] = entry; a.disabled = true; retireActiveCred(uid); a.slotRetired = true; }
      registry.set(slot, 0n); delete state.registry.leaves[slot];
      state.registry.pendingSlots = state.registry.pendingSlots.filter((e) => e.index !== slot);
      state.registry.pendingSlots.push({ index: slot, leaf: '0' });
    }
    if (retiredOnChain.length) { console.warn(`[cia] 체인에서 이미 은퇴한 슬롯 ${retiredOnChain.join(',')} 에 0 아닌 리프가 실려 있어 0 으로 바꿔 싣는다(옛 백업 복원?)`); persist(); }
    // 새 일이 없으면(등록부 슬롯 변경 없음) 하트비트일 때만 같은 root 를 새 epoch 로 올린다.
    if (state.registry.pendingSlots.length === 0 && !heartbeat) return { published: false, heartbeat: false, epoch: state.epoch, regRoot: registry.root().toString() };
    const slots = state.registry.pendingSlots.slice();   // 이번 tx 에 실을 갱신(순서 유지 — 같은 칸의 set→0 도 순서대로 재생돼야 한다)
    const slotIdx = slots.map((s) => s.index), slotLeaves = slots.map((s) => rootToBytes32(s.leaf));
    const regRoot = rootToBytes32(registry.root());
    // 2026-10-02 V10 최종 리뷰 I-2(a): 서명한 epoch 는 다시 쓰지 않는다. 서명 뒤 게시가 실패하면(채굴 전에 접수증이 끼어
    // PendingRevocationNotApplied 로 revert 등) 그 calldata 의 epoch E 서명이 이미 공개돼 있다 — state.epoch 가 안 올랐다고 E 를
    // 다른 내용으로 다시 서명하면, 누군가 revert 된 쪽을 거울에 먼저 올려 같은 epoch 다른 root 가 된다. 그래서 서명 **전에**
    // signedEpochMax 를 저장하고 그보다 큰 epoch 를 고른다. 컨트랙트는 epoch 증가만 보므로 건너뜀은 허용된다.
    const epoch = Math.max(state.epoch, state.signedEpochMax ?? 0) + 1;
    state.signedEpochMax = epoch;
    persist();
    const sig = await signPublicationV3(ethWallet, { ...(await canonicalParams()), regRoot, epoch, slotIdx, slotLeaves });
    const tx = await log.publish(regRoot, epoch, slotIdx, slotLeaves, sig);
    // 영수증은 직접 묻는다(2026-12-23 스펙 attacks-counter-multinode §4.3 — tx.wait(1, 상한) 과 같은 모양). PUBLISH_TX_WAIT_MS 0(다른 방식)은 tx.wait 처럼 상한 없음
    try { await waitMined(ethWallet.provider, tx.hash, { timeoutMs: PUBLISH_TX_WAIT_MS || Infinity }); }   // 상한(zkIdP): 넘기면 TIMEOUT 으로 던져 잠금을 푼다 — 위 PUBLISH_TX_WAIT_MS
    catch (e) {
      // 2026-12-15(후속 검토 I-1): 상한을 넘긴 거래는 아직 풀에 있어 나중에 실릴 수 있다 — 해시·nonce·epoch 를 붙여, 호출자가 "실리지 않았다" 로 보고 되돌리지 않게 한다
      if (e?.code === 'TIMEOUT') {
        // 재검토 M-c: 그 거래가 나중에 실리면 그때 거울을 따라오게 건다(behindOnly 중계 — 다음 게시가 대조로 epoch 를 따라잡고 백로그를 실어 옮긴다). 그러지 않으면 주기 틱(50블록)까지
        // 거울이 뒤처져 서비스가 모든 입금·구매를 기다린 뒤 registry_mirror_lag 로 거절했다. 잠금 밖에서·10분 상한·실패는 무시(버려졌으면 다음 게시가 싣는다)
        waitMined(ethWallet.provider, tx.hash, { timeoutMs: 10 * 60_000, pollMs: 1000, retryErrors: true }).then(() => scheduleRelayAfterPublish(), () => {});
        throw Object.assign(e, { pendingTx: tx.hash, pendingNonce: tx.nonce, pendingEpoch: epoch });
      }
      throw e;
    }
    state.epoch = epoch;
    // V10: 거울 릴레이(Task 6)가 같은 서명을 그대로 올린다 — 거울은 배열 대신 해시 둘(hIdx·hSlots)을 받는다.
    state.lastPublication = { regRoot, epoch: String(epoch), ...entryHashes({ slotIdx, slotLeaves }), sig, txHash: tx.hash };
    state.registry.pendingSlots = state.registry.pendingSlots.slice(slots.length);
    persist();
    lastPublishError = null;   // O21: 마지막 실패는 성공한 게시로 지운다
    return { published: true, heartbeat: slots.length === 0, epoch, regRoot: registry.root().toString(), txHash: tx.hash, slots: slots.length };
  }, { wait });
  if (r.published) scheduleRelayAfterPublish();
  return r;
}
/** 2026-10-05 전체 코드 리뷰 3번: 게시 직후 거울 중계. 게시 잠금 **밖에서**(같은 체인 거울 tx 가 그 잠금을 빌리므로 안에서 부르면
 *  교착) 다음 틱에 돌리고 기다리지 않는다 — 발급·폐기 응답을 거울 체인 tx 만큼 늦추지 않게. 뒤처진 거울만 보낸다(behindOnly —
 *  따라잡은 거울을 위해 캐노니컬 하트비트를 새로 만들지 않는다, 9번). 실패는 경고만 — 주기 틱이 다시 본다. */
function scheduleRelayAfterPublish() {
  if (!MIRROR_RELAY_ON_PUBLISH || MIRROR_HEARTBEAT_BLOCKS === 0n || MIRRORS.length === 0) return;
  setImmediate(() => { relayAll({ behindOnly: true }).catch((e) => console.warn(`[cia] 게시 직후 거울 중계 실패(주기 틱이 다시 본다): ${e.message}`)); });
}
// 관리자 게시는 기다리지 않는다(진행 중이면 409 publish_busy — 2026-12-19 판정 P12). 상한 안에 실리지 않은 거래는 publish_pending(나중에 실릴 수 있다), 체인에 닿지 못하면 chain_unavailable.
app.post('/cia/publish', requireAdmin, async (req, res) => {
  try { res.json(await publishNow()); }
  catch (e) {
    // O22: 되돌려질 게시(가스 추정)는 internal 이 아니라 publish_reverted + 되돌림 이름. 게시 중(409 publish_busy)은 실패로 남기지 않는다
    const f = publishFailOf(e);
    if (e?.status !== 409) notePublishError(e);
    res.status(e.status || (f.reason === 'publish_reverted' ? 502 : 500)).json({ error: e.message, ...f, ...(e?.pendingTx ? { txHash: e.pendingTx } : {}) });
  }
});
/** 하트비트 틱(설계 §4.5): 마지막 게시에서 HEARTBEAT_BLOCKS 이상 지났으면 재게시. pendingSlots 가 있으면 그것도 같이 나간다.
 *  (2026-12-07 RCL 제거: 앞에서 돌던 만료 세션 기록 정리는 세션 기록과 함께 없어졌다.) */
async function heartbeatTick() {
  if (!LOG_ADDRESS) return;
  // 게시 중이면(publishing) 그냥 return 하지 않는다(2026-10-01 최종 리뷰 A2) — 끝날 때까지 기다린 뒤 아래에서
  // head-last 를 다시 재서 하트비트가 여전히 필요한지 다시 판단한다. 예전에는 여기서 바로 돌아가, 그 사이 끝난
  // 게시가 이미 비운 pending 을 모르고 다음 HEARTBEAT_POLL_MS 를 통째로 날렸다(틱 자체가 막힌 건 아니지만, 한
  // 틱만큼 재게시가 늦어질 수 있었다 — publishSafely 쪽의 진짜 유실과는 결이 다르지만 같은 변수를 쓰므로 함께 고친다).
  await waitPublishing();
  try {
    const log = new ethers.Contract(LOG_ADDRESS, MODE3_LOG_ABI, ethWallet);
    const [head, last] = await Promise.all([ethWallet.provider.getBlockNumber(), log.lastPublishedBlock()]);
    if (BigInt(head) - BigInt(last) < HEARTBEAT_BLOCKS) return;
    const r = await publishNow({ heartbeat: true, wait: true });
    console.log(`[cia] 하트비트 게시: epoch ${r.epoch}, 슬롯 ${r.slots ?? 0}개, head ${head}`);
  } catch (e) { console.warn(`[cia] 하트비트 실패: ${e.message}`); notePublishError(e); }
}

// ---- V10 거울 릴레이(2026-10-02 설계 §5 결정 3) ----
// 거울은 캐노니컬의 마지막 게시(서명 포함)를 그대로 받는다 — 서명이 V3 다이제스트라 같은 서명이 거울에도 유효하다.
// 2026-10-05(전체 코드 리뷰 3·9번): 캐노니컬 게시 직후 뒤처진 거울에 바로 옮기고(scheduleRelayAfterPublish), 주기 틱(H_X 블록,
// 거울 체인 X 기준)은 안전망이다. 거울이 따라잡은 상태면 아무것도 하지 않는다 — 예전에는 H 가 지나면 캐노니컬 하트비트를 새로
// 만들어 옮겨, 캐노니컬 게시가 거울 수·짧은 H 에 비례해 늘었다(데모에서 15초마다 epoch +1). 거울의 신선도는 이제 캐노니컬 정규
// 하트비트(CIA_HEARTBEAT_BLOCKS)가 정한다 — 그 주기(등록부 체인 시간)가 각 응용 체인 MAX_ROOT_AGE(시간)보다 짧아야 한다(스펙 §5).
// 거울은 epoch 단조 증가만 받으므로 새 epoch 가 꼭 필요한 경우(불일치 복구·관리자 강제·게시 기록 없음)에만 하트비트를 만든다.
let MIRRORS = [];   // [{ chainStr, address, provider, contract, sameChain }]
/** 키를 읽고 loadState 가 selfChainId 를 정한 뒤에 부른다. 서명자는 ethWallet 과 같은 키를 거울 체인 provider 에 붙인 것이다.
 *  거울 체인이 캐노니컬 체인과 같으면(데모·테스트의 :8545) provider·서명자를 그대로 쓰고 sameChain 으로 표시한다 —
 *  같은 키·같은 체인이라 게시 tx 와 nonce 가 겹치지 않게 sendMirrorTx 가 publishing 잠금을 빌린다. */
function initMirrors() {
  MIRRORS = MIRROR_SPECS.map(({ chainStr, address }) => {
    const sameChain = chainStr === selfChainId || CHAIN_RPCS.get(chainStr) === RPC_URL;
    const signer = sameChain ? ethWallet : new ethers.Wallet(ethWallet.privateKey, providerFor(chainStr));
    return { chainStr, address, provider: signer.provider, contract: new ethers.Contract(address, MODE3_MIRROR_ABI, signer), sameChain };
  });
}
/** 거울 publish 의 revert 가 EpochNotIncreasing(누군가 이미 같은·더 새 epoch 를 올렸다)인지. ethers v6 가 붙이는 위치가 경우마다
 *  달라(e.revert, e.data, 메시지) 셋 다 본다. */
function isEpochNotIncreasing(m, e) {
  if (e?.revert?.name === 'EpochNotIncreasing') return true;
  try { if (e?.data && m.contract.interface.parseError(e.data)?.name === 'EpochNotIncreasing') return true; } catch { /* 다른 에러 데이터 */ }
  return /EpochNotIncreasing/.test(String(e?.shortMessage ?? '') + ' ' + String(e?.message ?? e));
}
async function sendMirrorTx(m, lp) {
  const send = async () => {
    const tx = await m.contract.publish(lp.regRoot, lp.epoch, lp.hIdx, lp.hSlots, lp.sig);
    await waitMined(m.provider, tx.hash, { timeoutMs: PUBLISH_TX_WAIT_MS || Infinity });   // 게시와 같은 상한(zkIdP) — 같은 체인이면 게시 잠금 안이다. 영수증은 직접 묻는다(§4.3)
    return tx.hash;
  };
  if (!m.sameChain) return send();
  // 같은 체인·같은 키: 동시에 나간 게시 tx 와 같은 nonce 를 집지 않게 게시 잠금을 잠깐 빌린다(원자 획득·소유자 해제는 withPublishLock).
  return withPublishLock(send, { wait: true });
}
/** 2026-10-02 V10 최종 리뷰 I-2(b): 거울의 (epoch, regRoot) 가 IdP 의 게시 기록과 어긋나는가. 거울은 캐노니컬을 앞설 수
 *  없고(IdP 는 서명한 epoch 를 재사용하지 않는다), 같은 epoch 면 root 가 같아야 한다(2026-12-07 RCL 제거 전에는 폐기 root 도 함께 봤다). 캐노니컬(체인에서 직접 읽은 값)과
 *  state.lastPublication 둘 다와 대조한다. 거울이 캐노니컬보다 **뒤**인데 root 가 다른 경우(건너뛴 epoch 의 서명)는 기록이 없어
 *  여기서 잡지 못한다 — 그 경우는 '뒤처짐'으로 behindSince 트리거가 H 안에 덮는다. */
function mirrorMismatch(mv, canon) {
  if (mv.epoch > canon.epoch) return true;
  if (mv.epoch === canon.epoch && mv.regRoot !== canon.regRoot) return true;
  const lp = state.lastPublication;
  return Boolean(lp && BigInt(lp.epoch) === mv.epoch && BigInt(lp.regRoot) !== mv.regRoot);
}
/** 거울 하나와 캐노니컬을 같이 읽는다(릴레이·건강 정보 공용). 값은 전부 bigint. 캐노니컬을 못 읽으면(LOG_ADDRESS 없음·RPC 실패)
 *  canon·mismatch 가 null 이다 — 건강 정보는 거울 값만이라도 내고, 릴레이는 그때 던진다. */
async function readMirrorView(m) {
  const [head, epoch, last, regRoot, chain] = await Promise.all([m.provider.getBlockNumber(), m.contract.epoch(), m.contract.lastPublishedBlock(),
    m.contract.regRoot(), LOG_ADDRESS ? readChain().catch(() => null) : null]);
  const mv = { head: BigInt(head), epoch: BigInt(epoch), last: BigInt(last), regRoot: BigInt(regRoot) };
  const canon = chain && { epoch: BigInt(chain.onchainEpoch), regRoot: chain.onchainRegRoot };
  return { mv, canon, mismatch: canon ? mirrorMismatch(mv, canon) : null };
}
async function relayMirror(m, { force = false, behindOnly = false } = {}) {
  const { mv, canon, mismatch } = await readMirrorView(m);
  if (!canon) throw new Error('캐노니컬 로그를 읽지 못했다 — 거울 대조 없이 릴레이하지 않는다');
  const out = (epoch, txHash, skipped) => ({ chainId: m.chainStr, epoch: String(epoch), txHash, skipped });
  // 2026-10-02 V10 최종 리뷰 I-1: mv.last(lastPublishedBlock)는 누구나 캐노니컬에 공개된 중간 epoch 서명을 올려 갱신할 수 있다 —
  // 그것만 보면 IdP 릴레이 직전마다 중간 epoch 를 하나씩 올려 폐기 반영을 (중간 epoch 수 + 1)·H 로 늘릴 수 있었다. 그래서 거울마다
  // behindSince(거울이 캐노니컬보다 뒤처진 것을 처음 관측한 거울 체인 블록, 메모리)를 두고, 뒤처져 있으면 그 블록부터 H 가 지나면
  // 갱신한다. 따라잡으면 null. 뒤처지지 않았으면 기존대로 head − last ≥ H 일 때 하트비트(§5 '변화 없어도 주기마다'). 기동 직후처럼
  // 오래 뒤처져 있던 거울은 head − last 쪽이 먼저 걸린다(OR — 그쪽을 리셋해도 behindSince 쪽 상한은 그대로다).
  // I-2(b): 어긋남(mismatch)이면 주기와 무관하게 즉시 덮는다.
  const behind = mv.epoch < canon.epoch;
  if (!behind) m.behindSince = null;
  else m.behindSince ??= mv.head;
  // 2026-10-05(9번): 따라잡은 거울(behind=false)은 주기가 지나도 건드리지 않는다 — 옮길 새 epoch 가 없고, 그것을 만들려고 캐노니컬
  // 하트비트를 올리는 것이 증폭의 원인이었다. 뒤처진 거울은 게시 직후 중계(behindOnly)면 즉시, 주기 틱이면 위 두 상한 중 먼저 오는 쪽.
  const due = force || mismatch || (behind && (behindOnly || mv.head - mv.last >= MIRROR_HEARTBEAT_BLOCKS || mv.head - m.behindSince >= MIRROR_HEARTBEAT_BLOCKS));
  if (!due) return out(mv.epoch, null, true);
  // 거울 epoch 는 IdP 키 서명으로만 오른다 — 거울이 앞서 있으면 그 epoch 는 이미 서명된(소비된) 것이다. 다음 하트비트가 그보다 커야
  // 거울이 받으므로 signedEpochMax 를 끌어올린다(상태 파일이 옛 백업이라 그 서명을 기억하지 못하는 경우까지 덮는다).
  if (mismatch && mv.epoch > BigInt(state.signedEpochMax ?? 0)) { state.signedEpochMax = Number(mv.epoch); persist(); }
  // 올릴 새 epoch 가 없으면(첫 기동·크래시로 lastPublication 이 없음, 거울이 이미 따라잡음, 옛 백업이라 마지막 게시 기록이
  // 체인 epoch 보다 뒤처짐, 거울이 어긋난 서명으로 같거나 앞선 epoch 에 있음) 캐노니컬 하트비트를 먼저 올린다. 진행 중인 게시가
  // 끝나면 다시 판단한다 — 그 게시가 새 epoch 를 줬을 수 있다.
  const stale = () => !state.lastPublication || BigInt(state.lastPublication.epoch) <= mv.epoch || Number(state.lastPublication.epoch) !== state.epoch;
  if (stale()) {
    await waitPublishing();   // 최적화: 진행 중인 게시가 새 epoch 를 줬으면 하트비트를 건너뛴다(획득은 아래 wait:true 가 원자적으로)
    if (stale()) await publishNow({ heartbeat: true, wait: true });
  }
  const lp = state.lastPublication;
  try {
    const txHash = await sendMirrorTx(m, lp);
    m.behindSince = null;
    return out(lp.epoch, txHash, false);
  } catch (e) {
    if (isEpochNotIncreasing(m, e)) return out(lp.epoch, null, true);   // 다른 릴레이어가 먼저 올렸다 — 이미 갱신됨(§5). 어긋났다면 다음 틱이 다시 본다
    throw e;
  }
}
// 릴레이는 한 번에 하나(틱끼리, 틱과 관리자 relay 사이) — 같은 거울에 같은 epoch 를 두 번 보내지 않게.
let relaying = null;
async function relayAll({ force = false, behindOnly = false } = {}) {
  while (relaying) { try { await relaying; } catch { /* */ } }
  relaying = (async () => {
    const res = [];
    for (const m of MIRRORS) {
      try { res.push(await relayMirror(m, { force, behindOnly })); }
      catch (e) {
        console.warn(`[cia] 거울 ${m.chainStr}(${m.address}) 릴레이 실패: ${e.message}`);
        // O22: 가스 추정(또는 블록)에서 되돌려졌으면 그 이름을 싣는다 — 닿지 못함과 가른다
        res.push({ chainId: m.chainStr, epoch: null, txHash: e?.pendingTx ?? null, skipped: false, error: e.message, ...(e?.code === 'CALL_EXCEPTION' ? { revertName: revertNameOf(e) } : {}) });
      }
    }
    return res;
  })();
  try { return await relaying; } finally { relaying = null; }
}
/** 주기 틱 — setInterval 콜백이라 절대 던지지 않는다. 앞 틱(또는 관리자 relay)이 아직 돌면 이번 틱은 건너뛴다. */
async function relayTick() {
  if (!LOG_ADDRESS || MIRRORS.length === 0 || relaying) return;
  try { await relayAll(); } catch (e) { console.warn(`[cia] 거울 릴레이 틱 실패: ${e.message}`); }
}
// 테스트·데모용: 주기를 무시하고 모든 거울을 지금 갱신한다. 거울 하나라도 실패하면 502(나머지 결과는 그대로 싣는다).
// 주의: 거울이 이미 캐노니컬 epoch 를 따라잡았으면 force 는 캐노니컬 하트비트를 하나 더 올린다 — 캐노니컬 체인의 블록·epoch
// 하나와 가스를 쓴다(거울은 같은 epoch 를 두 번 받지 않으므로). 운영 경로가 아니라 데모·관리자용이다.
app.post('/cia/admin/relay', requireAdmin, async (req, res) => {
  if (!LOG_ADDRESS) return res.status(503).json({ error: 'CIA_LOG_ADDRESS not configured', reason: 'chain_unavailable' });
  try {
    const mirrors = await relayAll({ force: true });
    const bad = mirrors.some((m) => m.error);
    const reverted = mirrors.find((m) => m.error && m.revertName);
    res.status(bad ? 502 : 200).json({ mirrors, ...(bad ? { reason: reverted ? 'mirror_reverted' : 'mirror_relay_failed', ...(reverted ? { revertName: reverted.revertName } : {}) } : {}) });   // 사유(2026-12-19 점검 C#6): 화면이 "HTTP 502" 를 사유로 보였다
  } catch (e) { res.status(e.status || 500).json({ error: e.message, reason: failReason(e) }); }
});
/** 건강 정보용 거울 읽기. 실패한 거울은 빼지 않고 null 로 낸다 — "거울이 안 보인다" 자체가 알려야 할 상태다. */
async function readMirrorsHealth() {
  return Promise.all(MIRRORS.map(async (m) => {
    try {
      const { mv, mismatch } = await bounded(readMirrorView(m), 1200);   // mismatch: 2026-10-02 V10 최종 리뷰 I-2(b)
      return { chainId: m.chainStr, address: m.address, epoch: mv.epoch.toString(), lastPublishedBlock: mv.last.toString(), rootAge: Number(mv.head - mv.last), behind: state.epoch - Number(mv.epoch), mismatch };
    } catch {
      return { chainId: m.chainStr, address: m.address, epoch: null, lastPublishedBlock: null, rootAge: null, behind: null, mismatch: null };
    }
  }));
}

app.post('/cia/account/set_disabled', requireAdmin, (req, res) => {
  const { uid, disabled } = req.body ?? {};
  if (!isDec(uid) || !state.accounts[uid]) return res.status(404).json({ error: 'unknown account', reason: 'unknown_account' });
  // 되살리기: 같은 스냅(auid)을 다른 계정이 쥐고 있으면 되살리지 않는다(R11). 2026-11-21 부터는 폐기된 계정도 auid 를 쥐어 새로 생길 수 없지만, 그 전의 상태 파일에는 있을 수 있다.
  const acct = state.accounts[uid];
  if (!disabled && acct.disabled && acct.auid && auidHeldByOther(uid, acct.auid)) return res.status(409).json({ error: 'auid taken', reason: 'auid_taken' });
  state.accounts[uid].disabled = Boolean(disabled);
  persist();
  res.json({ uid, disabled: state.accounts[uid].disabled });
});

// 2026-11-06(사용자 요청): 계정 삭제 — 등록된 계정이면 먼저 계정 폐기(revokeAccount: 자격증명 은퇴·슬롯 0·게시·접수증)를 태워 이미 발급된
// 자격증명이 체인에서도 막히게 한 뒤, 레코드·아이디 색인(같은 아이디로 재가입 가능)·그 uid 의 1회용 코드를 지운다. 슬롯 번호는 재사용하지
// 않는다(등록부 규칙 — 등록부 관리 화면에서 그 슬롯은 uid 없는 빈 칸이 된다). 세션은 계정이 없어져 재검증이 실패한다(의도). 개봉 기록(openings)은
// 감사용으로 남긴다. 발급 기록(auidSLog)은 계정과 함께 지워진다 — 삭제 뒤에 그 계정의 지난 로그인·거래를 개봉하면 resolved:false 다(스펙 trace-without-tag T6: 삭제는 관리자의 행위다).
// 지갑(Snap) 안의 등록 비밀은 서버가 지울 수 없다 — 사용자가 지갑 설정 탭 "Snap 초기화" 를 눌러야 새로 등록할 수 있다.
// 시드 계정(CIA_DEMO_ACCOUNTS=1)은 다음 기동 때 다시 생긴다.
app.post('/cia/account/delete', requireAdmin, async (req, res) => {
  try {
    const { uid } = req.body ?? {};
    const acct = isDec(uid) ? state.accounts[uid] : null;
    if (!acct) return res.status(404).json({ error: 'unknown account', reason: 'unknown_account' });
    const revoked = acct.auid ? await revokeAccount(uid) : null;
    if (!state.accounts[uid]) return res.status(409).json({ error: 'account vanished during revocation', reason: 'unknown_account' });   // await 사이에 다른 삭제가 끼었다(다른 탭의 삭제가 먼저 끝났다)
    const loginId = acct.loginId ?? null;
    delete state.accounts[uid];
    for (let i = visits.length - 1; i >= 0; i--) if (visits[i].uid === uid) visits.splice(i, 1);   // 발급 기록(메모리) — 같은 uid 로 다시 만든 계정에 옛 줄이 보이지 않게
    if (loginId && state.loginIds[loginIdKey(loginId)] === uid) delete state.loginIds[loginIdKey(loginId)];
    for (const [k, v] of Object.entries(state.codes)) if (v.uid === uid) delete state.codes[k];
    persist();
    res.json({ uid, id: loginId, deleted: true, revoked });
  } catch (err) { res.status(err.status ?? 500).json({ error: err.message, reason: failReason(err) }); }
});

// 관리자 계정 목록(관리 페이지의 계정 목록용). activeCred 는 위의 기존 헬퍼(사용자당 활성 자격증명 하나).
app.get('/cia/accounts', requireAdmin, (req, res) => res.json({
  accounts: Object.entries(state.accounts).map(([uid, a]) => ({ uid, id: a.loginId ?? null, auid: a.auid ?? null, disabled: a.disabled, activeCf_u: activeCfU(a), slot: a.slot, tampered: Boolean(a.tampered), registryLeaf: state.registry.leaves[a.slot] ?? '0', provider: a.provider ?? 'demo', logins: (a.logins ?? []).map((l) => ({ uid: l.uid, email: l.email ?? null, at: l.at ?? null })), lastAuidS: a.lastAuidS ?? null, lastAridS: a.lastAridS ?? null, lastOidc: a.lastOidc ?? null, lastIssue: a.lastIssue ?? null })),   // lastAuidS: 최신 auid_s 하나(2026-11-12), lastAridS·lastOidc: zkIdP 가 본 서비스(2026-11-19). zkLogin 방식에서 본 서비스는 발급 기록(/cia/admin/attack/visits)에 있다(2026-12-23)
}));
// ---- 공격 ①·③(스펙 2026-12-23 attacks-counter-multinode §2.2·§2.4·§2.5) — 관리자 화면의 두 카드 ----
// 발급 기록: 줄마다 그 계정의 이메일(아이디)을 붙인다. services = 승인된 서비스(이름·arid) — 화면이 "등록된 RP n개" 의 n 과 이름을 맞춰 본다.
app.get('/cia/admin/attack/visits', requireAdmin, (req, res) => res.json({
  visits: visits.map((v) => ({ ...v, email: state.accounts[v.uid]?.loginId ?? null })),
  max: VISITS_MAX,   // 남기는 줄 수(CIA_VISITS_MAX) — 화면 설명의 "가장 최근 n줄"(2026-12-24 셀프 피드백 고치기 G12)
  services: approvedArids().map((arid) => ({ arid, name: typeof state.rps[arid]?.name === 'string' ? state.rps[arid].name : null })),
}));
// 건네받은 식별자로 사용자 찾기: { value } — 계정마다 zkLogin 방식의 sub(zklSub(auid))·auid·uid(연결한 로그인 계정의 uid 포함)와 견준다. 값은 맞추는 식과 같은 규칙으로 정규화한다
// (10진·0x16진·앞자리 0·대소문자). 발급 기록에 auid_s 를 남기는 구성(TRACE=0 — auidSLog·lastAuidS)이면 그 기록과도 견준다 — "남기는 zkIdP 라면 답할 수 있다"(스펙 §2.5)를 그 구성에서 그대로 보인다.
// 답은 { found: true, matched, uid, email, visits } 또는 { found: false, accounts, compared } — 견준 것만 말한다.
// 2026-12-24 사용자 결정 D1("실제 공모까지 돌려 보이기"): { value, r_rp? } — RP 가 그 로그인에 정한 r_rp 를 함께 건네면, 같음 대조에 더해 계정마다(auid) × 승인된 RP 마다(arid)
// auid_s = Poseidon(T_AUIDS, auid, arid, r_rp) 를 다시 계산해 견준다(기록을 남기지 않는 zkIdP 도 된다 — 사용자의 10-10 자료 "IdP + RP 공모: 같은 auid_s 로 uid ↔ PPID 연결(의도된 추적성)").
// 같으면 { found: true, matched: 'auid_s_recomputed', uid, email, service: { arid, name }, visits }, 없으면 compared 에 'auid_s_recomputed' 와 recomputed: { accounts, rps }. 빈 r_rp 는 없는 것과 같다
const WHOIS_ORDER = ['zkl_sub', 'auid', 'uid', 'auid_s'];
app.post('/cia/admin/attack/whois', requireAdmin, async (req, res) => {
  try {
    const v = globalThis.AttackLink.norm(req.body?.value);
    if (v === null) return res.status(400).json({ error: 'value must be a decimal or 0x-hex integer (at most 200 characters)', reason: 'whois_bad_value' });
    const rawRrp = req.body?.r_rp;
    const hasRrp = rawRrp !== undefined && rawRrp !== null && !(typeof rawRrp === 'string' && rawRrp.trim() === '');
    const rrp = hasRrp ? globalThis.AttackLink.norm(rawRrp) : null;
    if (hasRrp && (rrp === null || BigInt(rrp) >= SCALAR_MAX)) return res.status(400).json({ error: 'r_rp must be a decimal or 0x-hex integer below 2^250', reason: 'whois_bad_r_rp' });
    const list = Object.entries(state.accounts);
    const visitsOf = (uid, a) => visits.filter((x) => x.uid === uid).map((x) => ({ ...x, email: a.loginId ?? null }));
    for (const [uid, a] of list) {
      const cands = { zkl_sub: [], auid: [], uid: [uid, ...(a.logins ?? []).map((l) => l.uid)], auid_s: TRACE_ONLY ? [] : [a.lastAuidS?.value, ...(a.auidSLog ?? []).map((r) => r.value)] };
      if (a.auid) { cands.auid.push(a.auid); cands.zkl_sub.push((await zklSub(a.auid)).toString()); }
      const matched = WHOIS_ORDER.find((k) => cands[k].some((x) => globalThis.AttackLink.norm(typeof x === 'string' ? x : null) === v));
      if (matched) return res.json({ found: true, matched, uid, email: a.loginId ?? null, visits: visitsOf(uid, a) });
    }
    const compared = TRACE_ONLY ? WHOIS_ORDER.slice(0, 3) : WHOIS_ORDER;
    if (rrp === null) return res.json({ found: false, accounts: list.length, compared });
    const arids = approvedArids();
    for (const [uid, a] of list) {
      if (!a.auid) continue;
      for (const arid of arids) {
        if ((await auidSOf({ auid: BigInt(a.auid), arid: BigInt(arid), r_rp: BigInt(rrp) })).toString() !== v) continue;
        return res.json({ found: true, matched: 'auid_s_recomputed', uid, email: a.loginId ?? null, service: { arid, name: typeof state.rps[arid]?.name === 'string' ? state.rps[arid].name : null }, visits: visitsOf(uid, a) });
      }
    }
    res.json({ found: false, accounts: list.length, compared: [...compared, 'auid_s_recomputed'], recomputed: { accounts: list.filter(([, a]) => a.auid).length, rps: arids.length } });
  } catch (err) { res.status(500).json({ error: err.message, reason: 'internal' }); }
});

// ---- V9 등록부 관리(설계 2026-10-01 §9) ----
app.get('/cia/admin/registry', requireAdmin, (req, res) => {
  const byIndex = new Map(Object.entries(state.accounts).map(([uid, a]) => [a.slot, { uid, a }]));
  const pendingIdx = new Set(state.registry.pendingSlots.map((e) => e.index));
  // 2026-11-15(화면의 폐기 목록 점검): 비운 슬롯(계정 폐기·스냅 연결 해제)도 리프 0 으로 싣는다 — entries() 는 채워진 칸만 주므로 전에는 목록에서
  // 빠져, 관리자 화면에서 폐기의 효과(그 슬롯이 0 이 됐다)가 보이지 않았다. 등록만 하고 발급 전인 슬롯은 지금처럼 싣지 않는다.
  const filled = new Map(registry.entries());
  for (const a of Object.values(state.accounts)) if (Number.isInteger(a.slot) && (a.disabled || a.slotRetired) && !filled.has(a.slot)) filled.set(a.slot, 0n);
  const slots = [...filled.entries()].sort((x, y) => x[0] - y[0]).map(([index, leaf]) => {
    const e = byIndex.get(index);
    const cred = e ? activeCred(e.uid) : null;
    // 관리자 화면 "사용자 자격증명 활성 목록"(2026-10-14): 활성 C_u 의 Cf_u·발급 시각·disabled·게시 대기 여부를 함께 준다. 값은 모두 공개 부분이다.
    // 관리자 화면 "등록부 DB"·"uid ↔ auid 대응"(2026-11-11, 사용자 요청): 리프 = Poseidon(auid, Cf_u) 를 대조할 수 있게 auid·아이디도 싣는다(관리자 전용, RP 에는 나가지 않는다).
    return { index, uid: e?.uid ?? null, id: e?.a.loginId ?? null, auid: e?.a.auid ?? null, leaf: leaf.toString(), tampered: Boolean(e?.a.tampered), active: Boolean(cred),
      Cf_u: cred?.Cf_u ?? null, issuedAt: cred?.issuedAt ?? null, disabled: Boolean(e?.a.disabled), pending: pendingIdx.has(index) };
  });
  res.json({ depth: registry.depth, next: state.registry.next, regRoot: registry.root().toString(), epoch: state.epoch, pendingSlots: state.registry.pendingSlots.length, slots });
});
/** 시연: "장부를 속이는 AA" — 활성 자격증명은 그대로 두고 슬롯에 가짜 리프를 게시한다. 지갑의 등록부 확인이 ✗ 가 되고 로그인이 막힌다. */
app.post('/cia/admin/registry/tamper', requireAdmin, async (req, res) => {
  try {
    const { uid } = req.body ?? {};
    const acct = state.accounts[uid];
    if (!isDec(uid) || !acct) return res.status(404).json({ error: 'unknown account', reason: 'unknown_account' });
    if (!activeCred(uid)) return res.status(409).json({ error: 'no_active_credential', reason: 'no_active_credential' });
    const fake = (await registryLeaf(BigInt(acct.auid), randomScalar())).toString();
    setSlot(uid, fake); acct.tampered = true; persist();
    const pub = await publishSafely();
    res.json({ slot: acct.slot, leaf: fake, regRoot: registry.root().toString(), ...publishInfo(pub) });   // O21
  } catch (e) { res.status(500).json({ error: e.message, reason: failReason(e) }); }
});
app.post('/cia/admin/registry/restore', requireAdmin, async (req, res) => {
  try {
    const { uid } = req.body ?? {};
    const acct = state.accounts[uid];
    if (!isDec(uid) || !acct) return res.status(404).json({ error: 'unknown account', reason: 'unknown_account' });
    const cur = activeCred(uid);
    const leaf = cur ? (await registryLeaf(BigInt(acct.auid), BigInt(cur.Cf_u))).toString() : '0';
    setSlot(uid, leaf); acct.tampered = false; persist();
    const pub = await publishSafely();
    res.json({ slot: acct.slot, leaf, regRoot: registry.root().toString(), ...publishInfo(pub) });   // O21
  } catch (e) { res.status(500).json({ error: e.message, reason: failReason(e) }); }
});

// §6.5.1 사용자 개시 폐기. 인증은 계정 비밀번호다 — 지갑 키가 아니다. 장치를 잃은 사용자에게 지갑 비밀(s_u)은 없고
// 공격자에게는 있으므로, 인증 수단은 장치 밖에 있어야 한다. 처리는 관리자의 계정 폐기와 같다.
// 형식 → 비밀번호 → 등록 상태 순으로 검사한다. 비밀번호가 틀리면 등록 여부를 알려주지 않는다.
// Google 계정은 비밀번호 대신 폐기용 nonce("revoke:…")의 id_token 으로 인증한다(OIDC 래퍼 2026-10-16) — 검증된 토큰 보유자에게는 미등록이면 404 로 알린다.
app.post('/cia/account/self_revoke', userCors, async (req, res) => {
  try {
    const { uid: uidIn, id, pwd, id_token } = req.body ?? {};
    let uid;
    if (WRAPPER) {
      // 래퍼 방식(스펙 zkwrapper §10 I3): 계정 폐기도 요청 키에 묶인 토큰 + "계정 폐기" 에 대한 서명 — 발급·세션 폐기용 토큰과 서명은 여기에 쓰지 못한다.
      // owner(보안 검토 2026-11-26 M-3): 브라우저가 폐기하려는 신원(자기 등록의 uid) — 싣고 왔으면 토큰의 신원과 같아야 한다. 브라우저의 로그인 계정 목록이 낡아
      // 이미 떼어져 다른 신원이 된 Google 계정을 고른 경우, 그 다른 신원을 폐기하지 않는다. 토큰을 쓰기 전에 본다.
      const a = await wrapperAuth(req.body, () => revokeDigest({ scope: 'account' }, PUBLIC_URL), { consume: false });
      if (a.error) return res.status(a.error.status).json(a.error.body);
      const want = req.body?.owner;
      if (want !== undefined && (!isDec(want) || ownerOf(BigInt(want).toString()) !== a.uid)) return res.status(409).json({ error: 'identity mismatch', reason: 'wrapper_account_mismatch' });
      if (!consumeWrapperNonce(a.nonce)) return res.status(TOKEN_USED.status).json(TOKEN_USED.body);
      uid = a.uid;
    } else if (id_token !== undefined) {
      if (typeof id_token !== 'string') return res.status(400).json({ error: 'id_token 은 문자열' });
      const o = await oidcUid(id_token, REVOKE_PREFIX); if (o.error) return res.status(o.error.status).json(o.error.body);
      if (!isRevokeNonce(o.nonce)) return res.status(400).json({ error: 'oidc_nonce_mismatch', reason: 'oidc_nonce_mismatch', detail: 'nonce 가 폐기용이 아니다' });
      uid = o.uid;
    } else {
      // 2026-11-05(7차): 내 계정 페이지가 uid 대신 아이디(id)를 보낸다 — 둘 다 받는다. 모르는 아이디도 401(아이디 존재를 가르지 않는다).
      if (typeof pwd !== 'string' || (!isDec(uidIn) && typeof id !== 'string')) return res.status(400).json({ error: 'uid or id, pwd required' });
      const resolved = isDec(uidIn) ? uidIn : uidByLoginId(id);
      if (!resolved || !pwOk(state.accounts[resolved], pwd)) return res.status(401).json({ error: 'invalid credentials' });
      uid = resolved;
    }
    // Task 10(B1): 가입만 하고 등록 전인 계정(auid:null)도 "미등록" — self_revoke 는 등록된 자격증명이 있어야 뜻이 있다
    // (registerAccount 의 "이미 등록됨" 판정과 같은 기준).
    if (!state.accounts[uid]?.auid) return res.status(404).json({ error: 'unknown account', reason: 'unknown_account' });
    // revokeAccount 안에서 disabled 가 동기적으로(await 전에) 걸린다(설계 §6.5.1) — 재발급 차단은 트리·게시와 분리된
    // 별개의 효력이다. 슬롯은 체인을 읽지 않고 활성 사용자 자격증명 하나에서 나오므로(2026-09-21 §3.6) 체인이 죽어 있어도 걸린다.
    const r = await revokeAccount(uid);
    res.json(r);
  } catch (e) { res.status(e.status || 500).json({ error: e.message, ...(WRAPPER ? { reason: failReason(e) } : {}) }); }   // 래퍼 방식의 실패에는 늘 사유(2026-12-19 L23 — 발급과 같은 모양)
});

// ---- §6(2026-09-16) 승인된 개봉 ----
// 요청: RP 가 트랜스크립트(공개 입력 14개 + π)와 자기 부분 복호 D_svc 를 RP 서명키로 서명해 낸다. IdP 는 서명·신선도·
// arid·pk_trace·Groth16 을 검증하고 pending 으로 둔다 — 트랜스크립트 검증이 없으면 RP 가 임의 암호문을 내 IdP 를 복호
// 오라클로 쓸 수 있고, arid 대조가 없으면 유출된 남의 로그로 연다. 승인 시점에야 IdP 조각을 더해 uid 를 계산한다.
let vkeyP = null;
function loadVkey() {
  return (vkeyP ??= (async () => JSON.parse(fs.readFileSync(VKEY_PATH, 'utf8')))().catch((e) => { vkeyP = null; throw e; }));
}
const findOpening = (id) => state.openings.find((o) => o.id === id);
// 계정마다 남기는 auid_s 기록 수(스펙 trace-without-tag T6). 차면 그 계정의 발급을 거절한다(auid_log_full) — 기록을 밀어내 개봉을 피하지 못하게. 상태 파일의 크기도 이 값으로 묶인다.
const AUID_S_LOG_MAX = Math.max(1, Number(process.env.CIA_AUID_S_LOG_MAX) || 5000);
/** 발급 기록에서 그 auid_s 를 낸 계정의 uid — 없으면 null(이 IdP 가 낸 값이 아니거나, 그 계정이 삭제됐다). 최신 하나(lastAuidS)도 함께 본다(기록이 생기기 전의 발급). */
function uidOfAuidS(auidS) {
  // 2026-11-20(스펙 zkwrapper §10 C1): 같은 auid_s 가 두 계정의 기록에 있으면 답하지 않는다 — 처음 맞는 계정을 돌려주면 기록을 심어 개봉을 엉뚱한 계정으로 돌릴 수 있다.
  const owners = auidSOwners(auidS);
  return owners.length === 1 ? owners[0] : null;
}
// ---- 개봉(2026-11-19 스펙 trace-without-tag T7·T8) ----
// 트레이스 태그는 없다. 서비스가 그 PPID 의 가장 최신 로그인(또는 그 거래)의 증명 한 벌을 내면 — 공개 입력 안에 PPID·arid·auid_s 가 함께 있다 — zkIdP 는 증명·서명을 확인해
// 대기 목록에 두고, 관리자가 승인하면 발급 때 남긴 기록(auidSLog)에서 그 auid_s 의 uid 를 찾는다. 복호·조각(D_svc·x_AA)·전수 대입이 없다.
/** 같은 요청인지 가르는 키 — (arid, PPID, auid_s). auid_s 는 로그인마다 다르므로 같은 로그인의 두 번째 요청만 겹친다. */
const openingKey = (arid, PPID, auidS) => createHash('sha256').update([arid, PPID, auidS].join('|')).digest('hex');
// 추적 기록 전용이면 이 길(발급 기록으로 찾기)은 닫혀 있다 — 요청·승인·조회 모두 opening_disabled.
const openingOff = (res) => res.status(409).json({ error: 'issuance-record opening is disabled (trace registry is on)', reason: 'opening_disabled' });
app.post('/cia/open/request', async (req, res) => {
  try {
    if (TRACE_ONLY) return openingOff(res);
    const { arid, publicSignals, proof, ts, sig, account } = req.body ?? {};
    // 2026-11-09: account(선택, 0x) — RP 가 PPID 로 계산한 스마트 계정 주소. 관리자 화면 표시용일 뿐 검증·개봉에는 쓰지 않는다(서명에도 안 들어간다).
    // 사유(2026-12-19 L23): error 글자·상태 코드는 그대로 두고 reason 을 더한다 — 증명 내용의 거절 다섯(wrong_arid·untrusted_cia·wrong_chain·bad_allow_agent·bad_proof)은
    // 서비스 로그인의 같은 이름(그 문장은 "다시 로그인하세요" 다)이 아니라 open_proof_rejected 하나로 말한다
    if (account !== undefined && !isAddr(account)) return res.status(400).json({ error: 'account 는 0x 주소', reason: 'malformed' });
    if (!isDec(arid) || !Array.isArray(publicSignals) || publicSignals.length !== PUB_INDEX.COUNT || !publicSignals.every(isDec) || !proof || !isDec(ts) || typeof sig !== 'string') {
      return res.status(400).json({ error: `arid, publicSignals[${PUB_INDEX.COUNT}], proof, ts, sig required`, reason: 'malformed' });
    }
    const e = state.rps[arid];
    if (!e) return res.status(404).json({ error: 'unknown_service', reason: 'unknown_service' });
    if (e.status !== 'approved' || !e.pk_service) return res.status(403).json({ error: 'not_approved', reason: 'service_not_approved' });
    if (!isFreshTs(ts)) return res.status(401).json({ error: 'stale', reason: 'service_ts_stale' });
    // 정규 10진으로 맞춘다(앞자리 0 허용 입력 대비 — 서명 메시지·문자열 비교·저장 전부 정규형 위에서, 2026-09-18 점검 1).
    const ps = publicSignals.map((v) => BigInt(v).toString());
    const PPID = ps[PUB_INDEX.PPID], aridIn = ps[PUB_INDEX.ARID], max_height = ps[PUB_INDEX.MAX_HEIGHT], chainIn = ps[PUB_INDEX.CHAINID], allowAgent = ps[PUB_INDEX.ALLOW_AGENT];
    const auidS = ps[PUB_INDEX.AUID_S];
    if (recoverSigner(openRequestMessage({ arid, PPID, auid_s: auidS, ts }), sig) !== e.pk_service) return res.status(401).json({ error: 'bad_signature', reason: 'service_bad_signature' });
    if (aridIn !== arid) return res.status(403).json({ error: 'wrong_arid', reason: 'open_proof_rejected' });   // 남의 서비스에 온 증명으로는 열지 못한다
    const pk = S(ciaPub);
    if (ps[PUB_INDEX.PK_CIA_X] !== pk.x || ps[PUB_INDEX.PK_CIA_Y] !== pk.y) return res.status(403).json({ error: 'untrusted_cia', reason: 'open_proof_rejected' });
    if (!CHAIN_RPCS.has(BigInt(chainIn).toString())) return res.status(403).json({ error: 'wrong_chain', reason: 'open_proof_rejected' });
    if (BigInt(allowAgent) > 1n) return res.status(403).json({ error: 'bad_allow_agent', reason: 'open_proof_rejected' });
    let vkey;
    try { vkey = await loadVkey(); } catch (err) { console.error(`[cia] pi_cred vkey 를 읽지 못했다: ${err.message}`); return res.status(503).json({ error: 'vkey unavailable', reason: 'vkey_unavailable' }); }   // 경로·errno 는 로그에만
    let ok = false;
    try { ok = await snarkjs.groth16.verify(vkey, ps, proof); }
    catch (err) { console.warn('[cia] 개봉 요청의 증명 검증 예외 — vkey/회로 불일치일 수 있다: ' + err.message); ok = false; }
    if (!ok) return res.status(403).json({ error: 'bad_proof', reason: 'open_proof_rejected' });
    // pending 이거나 uid 를 찾은(approved + resolved) 같은 요청은 그 id 를 돌려준다. denied 와 "기록에 없음"(resolved:false)은 새 요청을 허용한다.
    const key = openingKey(arid, PPID, auidS);
    const dup = state.openings.find((o) => o.key === key && (o.status === 'pending' || (o.status === 'approved' && o.resolved !== false)));
    if (dup) return res.status(200).json({ id: dup.id, status: dup.status });
    const id = randomBytes(32).toString('hex');
    state.openings.push({ id, arid, PPID, account: account ?? null, key, auid_s: auidS, allowAgent, max_height, chainid: chainIn, status: 'pending', requestedAt: new Date().toISOString(), decidedAt: null, uid: null, resolved: null });
    persist();
    res.status(202).json({ id, status: 'pending' });
  } catch (err) { res.status(500).json({ error: err.message, reason: 'internal' }); }
});
app.get('/cia/openings', requireAdmin, (req, res) => res.json(TRACE_ONLY ? { openings: [], disabled: true } : { openings: state.openings }));
app.post('/cia/openings/:id/approve', requireAdmin, async (req, res) => {
  try {
    if (TRACE_ONLY) return openingOff(res);
    const o = findOpening(req.params.id);
    if (!o) return res.status(404).json({ error: 'unknown opening', reason: 'unknown_opening' });
    if (o.status !== 'pending') return res.status(409).json({ error: `already ${o.status}`, reason: 'opening_already_decided' });   // 다른 탭에서 먼저 승인·거절했다(2026-12-19 판정 P12)
    // T8: 발급 기록에서 그 auid_s 의 uid 를 찾는다. 못 찾으면 approved 로 기록하되 resolved=false(기록에 없음). 태그 시절의 옛 항목(auid_s 없음)은 열 수 없다.
    const owner = typeof o.auid_s === 'string' ? uidOfAuidS(o.auid_s) : null;
    // M6: 그 로그인에 쓴 계정(연결한 계정이면 by), 아니면 주인 — 같은 신원의 다른 계정은 싣지 않는다.
    const uid = owner === null ? null : (state.accounts[owner].auidSLog ?? []).find((r) => r.value === o.auid_s)?.by ?? owner;
    o.decidedAt = new Date().toISOString();
    // identity(보안 검토 I-2): 그 PPID 를 쓰는 신원의 계정 uid — 관리자가 폐기할 대상이다. uid(그 로그인의 계정)와 다를 수 있고, 서비스에 돌려주는 응답에는 싣지 않는다.
    // (o.account 는 이미 PPID 계정의 주소다 — 다른 값이다.)
    o.status = 'approved'; o.uid = uid; o.identity = owner; o.resolved = uid !== null;
    if (uid === null && typeof o.auid_s === 'string' && auidSOwners(o.auid_s).length > 1) o.ambiguous = true;   // 기록이 둘 이상의 계정에 있다 — 답하지 않은 까닭
    persist();
    res.json({ id: o.id, status: o.status, resolved: o.resolved });
  } catch (err) { res.status(500).json({ error: err.message, reason: 'internal' }); }
});
app.post('/cia/openings/:id/deny', requireAdmin, (req, res) => {
  if (TRACE_ONLY) return openingOff(res);   // 이 묶음(요청·승인·거절·조회)은 추적 기록 전용에서 모두 닫힌다
  const o = findOpening(req.params.id);
  if (!o) return res.status(404).json({ error: 'unknown opening', reason: 'unknown_opening' });
  if (o.status !== 'pending') return res.status(409).json({ error: `already ${o.status}`, reason: 'opening_already_decided' });
  o.status = 'denied'; o.decidedAt = new Date().toISOString(); persist();
  res.json({ id: o.id, status: o.status });
});
app.get('/cia/open/:id', (req, res) => {
  if (TRACE_ONLY) return openingOff(res);
  const { ts, sig } = req.query ?? {};
  const o = findOpening(req.params.id);
  if (!o) return res.status(404).json({ error: 'unknown opening', reason: 'unknown_opening' });
  if (!isDec(ts) || typeof sig !== 'string') return res.status(400).json({ error: 'ts, sig required', reason: 'malformed' });
  if (!isFreshTs(ts)) return res.status(401).json({ error: 'stale', reason: 'service_ts_stale' });
  const e = state.rps[o.arid];
  if (recoverSigner(openResultMessage(o.id, ts), sig) !== e.pk_service) return res.status(401).json({ error: 'bad_signature', reason: 'service_bad_signature' });
  if (o.status === 'pending') return res.status(202).json({ id: o.id, status: o.status });
  if (o.status !== 'approved') return res.status(403).json({ id: o.id, status: o.status, reason: 'opening_denied' });
  res.json({ id: o.id, status: o.status, uid: o.uid, resolved: o.resolved, PPID: o.PPID, allowAgent: o.allowAgent, max_height: o.max_height, chainid: o.chainid, decidedAt: o.decidedAt });
});

app.get('/cia/state', async (req, res) => {
  let head = null;
  try { head = (await headHeight()).toString(); } catch { /* 체인 없음 */ }
  const credCount = Object.values(state.accounts).reduce((n, a) => n + (a.creds ?? []).filter((c) => !c.revoked).length, 0);
  // 2026-12-07(RCL 제거): 폐기 root(root)·리프 수(leafCount)·게시 대기 리프 수(pendingCount)는 없다 — 게시하는 root 는 등록부 root(regRoot) 하나다.
  res.json({ epoch: state.epoch, credCount, head,
    regRoot: registry.root().toString(), registrySlots: registry.entries().length, pendingSlots: state.registry.pendingSlots.length,
    // 셀프 피드백 4차 O20·O21: 마지막 게시 거래·마지막 게시 실패(시각·사유·풀에 남은 거래)와 두 체인의 탐색기 주소(없으면 null — 화면은 해시만)
    lastPublishTx: state.lastPublication?.txHash ?? null, lastPublishError, explorers: EXPLORERS });
});

// ---- 기동 ----
eddsa = await buildEddsa();
poseidon = await buildPoseidon();
F = poseidon.F;
loadOrCreateKeys();
await loadState();
initMirrors();
if (HEARTBEAT_BLOCKS > 0n) {
  const hb = setInterval(heartbeatTick, HEARTBEAT_POLL_MS);
  hb.unref();
}
if (MIRRORS.length && MIRROR_HEARTBEAT_BLOCKS > 0n) setInterval(relayTick, MIRROR_POLL_MS).unref();
scheduleRelayAfterPublish();   // 기동 게시(loadState 의 대조·자동 게시)는 initMirrors 전이라 중계되지 않았다 — 뒤처졌으면 지금 옮긴다
// RP·지갑 에이전트와 같이 루프백에만 묶는다 — 관리자·사용자 페이지와 발급 경로를 LAN 에 노출하지 않는다.
// 라우트 밖으로 샌 오류의 마지막 그물(2026-10-11): 본문 JSON 파싱 실패는 400, 그 밖은 500 — HTML 기본 페이지 대신 다른 라우트와 같은
// { error } 봉투. 처리되지 않은 rejection(백그라운드 루프 등)은 기록만 하고 프로세스를 살려 둔다 — 하트비트·중계가 멈추는 쪽이 더 나쁘다.
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  if (err?.type === 'entity.parse.failed') return res.status(400).json({ error: 'malformed', reason: 'malformed' });
  // 본문 파서의 다른 4xx(256kb 를 넘는 본문 413·모르는 문자 집합 415 등, 2026-12-19 점검 C#10) — 500 이 아니라 그 상태와 사유로. 서비스 서버(mode3_rp.js)와 같은 이름이다
  if (err?.type === 'entity.too.large') return res.status(413).json({ error: 'payload too large', reason: 'payload_too_large' });
  if (Number.isInteger(err?.status) && err.status >= 400 && err.status < 500) return res.status(err.status).json({ error: 'malformed', reason: 'malformed' });
  console.error(`[cia] 처리되지 않은 라우트 오류 ${req.method} ${req.path}: ${err?.stack ?? err}`);
  res.status(500).json({ error: 'internal', reason: 'internal' });
});
process.on('unhandledRejection', (e) => console.error(`[cia] unhandledRejection: ${e?.stack ?? e}`));
listenMaybeTls(app, { port: PORT, host: BIND_HOST, onListening: (scheme) => {
  if (ADMIN_OPEN) console.warn('[cia] CIA_ADMIN_OPEN=1 — 관리자 인증이 꺼져 있다(데모 전용). 이 IdP 에 닿는 누구나 RP 승인·폐기·개봉 승인을 할 수 있다.');
  console.log(`Mode 3 IdP running at ${scheme}://${BIND_HOST}:${PORT} (log=${LOG_ADDRESS ?? 'none'}, heartbeat=${HEARTBEAT_BLOCKS}, mirrors=${MIRRORS.map((m) => m.chainStr).join(',') || 'none'}(H=${MIRROR_HEARTBEAT_BLOCKS}, relayOnPublish=${MIRROR_RELAY_ON_PUBLISH && MIRROR_HEARTBEAT_BLOCKS > 0n}), chains=${[...CHAIN_RPCS.keys()].join(',') || 'none'}, vkey=${fs.existsSync(VKEY_PATH) ? 'ok' : 'missing'}, idpVkey=${fs.existsSync(IDP_VKEY) ? 'ok' : 'missing'}, registry=${registry.entries().length})`);
} });
