// tests/test_cia_wrapper.mjs — 발급 서버의 래퍼 방식(CIA_WRAPPER=1, 스펙 2026-11-20 zkwrapper §2.2·§3·§10). 격리 IdP + Google 대역 발급자. :8545·build/mode3 필요. (chain)
// 본인 확인은 Google ID 토큰이다(π_IdP 없음). 토큰은 1회용 요청 키에 묶인다 — nonce = wrapperNonce(pk_e), 본문에 pk_e 의 서명. 받은 세션 토큰으로 π_RP 를 만들어 서비스 검증까지 간다.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { startIsolatedCia } from './helpers/isolated_cia.mjs';
import { getProvider } from './helpers/mode3_chain.mjs';
import { createRegistration, createSessionKey, buildWrapperIssueBody, signChallenge, VKEY_PATH } from '../lib/mode3_wallet.js';
import { uidOf } from '../lib/mode3_oidc_nonce.js';
import { randomScalar, auidSOf } from '../lib/mode3_credential.js';
import { createRpVerifier } from '../lib/mode3_rp.js';
import { PUB_INDEX } from '../lib/mode3_onchain.js';
import { signOpenRequest, signTraceResult } from '../lib/mode3_opening.js';
import { WRAPPER_PREFIX, generateRequestKey, wrapperNonce, signIssue, signDigest, revokeDigest, issueDigest, envelopeDigest, linkDigest, zklTokenDigest, accountDigest } from '../lib/mode3_wrapper_auth.js';
import { zklSub } from '../lib/mode3_zkl.js';
import { jwtVerify, createLocalJWKSet } from 'jose';
import { auidCheckOf, BACKUP_LIMIT, DEVICE_LIMIT } from '../lib/mode3_salt_envelope.js';
import { signLinkProof, linkWalletFromMat } from '../lib/mode3_link_key.js';
import { zklTokenCall } from './helpers/mode3_zkl_flow.mjs';
// 연결 열쇠(2026-12-04 스펙 zkwrapper-session-key-vault §11): salt 가 아니라 패스키의 재료(copyMat)에서 나온다 — 서버 시험은 사람(salt)마다 고정된 재료로 흉내 낸다.
// 약속을 그대로 돌려준다(signLinkProof 가 기다린다) — await 를 쓸 수 없는 자리에서도 부를 수 있게.
const LKS = new Map();
const lk = (s_u) => { const k = BigInt(s_u).toString(); if (!LKS.has(k)) LKS.set(k, (async () => linkWalletFromMat(Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`lk|${k}`))), (b) => b.toString(16).padStart(2, '0')).join('')))()); return LKS.get(k); };
import { sealVault, openVault, sealDraft, openDraft, draftHash, copyKeyFromMat } from '../lib/mode3_profile_vault.js';
// 사본 열쇠(2026-12-03): 패스키의 둘째 PRF 출력에서 온다 — 서버 시험은 사람마다 고정된 재료로 흉내 낸다(서버는 암호문을 열지 않는다)
const ck = async (s_u) => copyKeyFromMat(Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`ck|${s_u}`))), (b) => b.toString(16).padStart(2, '0')).join(''));
import { randomBytes } from 'node:crypto';
import { proveV11, TESTUSER_ATTRS } from './helpers/mode3_flow.mjs';
import { ethers } from 'ethers';
import { MODE3_LOG_ABI, signPublicationV3 } from '../lib/mode3_log.js';
import { syncRegistryTree } from '../lib/mode3_registry_sync.js';
import { canonOf } from './helpers/mode3_chain.mjs';
import http from 'node:http';

const j = (o) => JSON.stringify(o, (k, v) => (typeof v === 'bigint' ? v.toString() : v));
let fails = 0; async function t(n, f) { try { await f(); console.log('ok   -', n); } catch (e) { fails++; console.log('FAIL -', n, '\n      ', e.stack ?? e.message); } }
const vkey = JSON.parse(fs.readFileSync(VKEY_PATH, 'utf8'));
const provider = getProvider();
// 이 IdP 와 체인 사이의 RPC 중계(2026-12-11 retire 리뷰 I-1) — 평소에는 그대로 넘기고, dropNextSend 를 켜 두면 다음 eth_sendRawTransaction 을
// 체인에 넘긴 뒤(자동 채굴로 블록에 실린다) 그 답만 오류로 바꾼다: "게시 tx 는 실렸는데 서버는 실패로 안다" 를 서버의 스위치 없이 만든다.
const UPSTREAM_RPC = process.env.CIA_RPC_URL || 'http://127.0.0.1:8545';
// neverMineTo(2026-12-15 간헐 실패 조사): 그 주소로 가는 다음 거래 하나를 자동 채굴을 잠깐 끄고 풀에 넣었다가 버린다(hardhat_dropTransaction) — 서버는 해시를 받지만
// 그 거래는 영영 블록에 실리지 않는다(풀에서 사라진 거래). 게시 잠금 안의 tx.wait() 상한을 시험한다.
// lateMineTo(2026-12-15 후속 검토 I-1): 그 주소로 가는 다음 거래 하나를 자동 채굴을 끈 채 풀에 넣고, lateMineMs 뒤에 자동 채굴을 켜고 한 블록 만든다 — 상한(4초)을 넘겼다가 늦게 실리는 거래.
const rpcRelay = { dropNextSend: false, dropped: 0, neverMineTo: null, neverMined: [], lateMineTo: null, lateMineMs: 0, lateMined: [] };
const upRpc = (method, params = []) => fetch(UPSTREAM_RPC, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) }).then((r) => r.json());
const sendTo = (q) => { if (q?.method !== 'eth_sendRawTransaction') return null; try { return ethers.Transaction.from(q.params[0]).to?.toLowerCase() ?? null; } catch { return null; } };
const relaySrv = http.createServer(async (req, res) => {
  let body = ''; for await (const c of req) body += c;
  try {
    const lost = rpcRelay.neverMineTo ? [JSON.parse(body)].flat().find((q) => sendTo(q) === rpcRelay.neverMineTo) : null;
    if (lost) { rpcRelay.neverMineTo = null; await upRpc('evm_setAutomine', [false]); }
    const later = rpcRelay.lateMineTo ? [JSON.parse(body)].flat().find((q) => sendTo(q) === rpcRelay.lateMineTo) : null;
    if (later) {
      rpcRelay.lateMineTo = null; await upRpc('evm_setAutomine', [false]);
      const tm = setTimeout(async () => { await upRpc('evm_setAutomine', [true]); await upRpc('evm_mine'); rpcRelay.lateMined.push(Date.now()); }, rpcRelay.lateMineMs); tm.unref?.();
    }
    const up = await fetch(UPSTREAM_RPC, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body });
    let out = await up.text();
    if (lost) {
      const ans = [JSON.parse(out)].flat().find((a) => a.id === lost.id);
      if (ans?.result) { await upRpc('hardhat_dropTransaction', [ans.result]); rpcRelay.neverMined.push(ans.result); }
      await upRpc('evm_setAutomine', [true]);
    }
    const asked = [JSON.parse(body)].flat(), hit = rpcRelay.dropNextSend && asked.find((q) => q.method === 'eth_sendRawTransaction');
    if (hit) {
      rpcRelay.dropNextSend = false; rpcRelay.dropped++;
      const fix = (a) => (a.id === hit.id ? { jsonrpc: '2.0', id: a.id, error: { code: -32000, message: 'test relay: answer dropped' } } : a);
      const ans = JSON.parse(out); out = JSON.stringify(Array.isArray(ans) ? ans.map(fix) : fix(ans));
    }
    res.writeHead(up.status, { 'Content-Type': 'application/json' }).end(out);
  } catch (e) { res.writeHead(502).end(String(e.message)); }
});
await new Promise((r) => relaySrv.listen(0, '127.0.0.1', r));
// CIA_PUBLISH_TX_WAIT_MS(2026-12-15): 게시·거울 거래를 기다리는 상한을 4초로 — 자동 채굴이라 정상 거래는 바로 실린다(실리지 않는 거래 사례만 이 값을 넘긴다)
// MODE3_AUDITOR_PAGE_SECRET(2026-12-18 감사자 페이지): 등록부 없는 구성에서 감사자 API 가 닫혀 있는지 본다 — 시험 고정값
const AUDITOR_PAGE_SECRET = 'test-auditor-page-secret';
const cia = await startIsolatedCia({ wrapper: true, env: { CIA_RPC_URL: `http://127.0.0.1:${relaySrv.address().port}`, CIA_PUBLISH_TX_WAIT_MS: '4000', MODE3_AUDITOR_PAGE_SECRET: AUDITOR_PAGE_SECRET } });
const stub = cia.oidc, AUD = cia.base;
const accounts = async () => { const a = (await cia.adminGet('/cia/accounts')).body; return a.accounts ?? a; };
const acctOf = async (uid) => (await accounts()).find((a) => String(a.uid) === String(uid)) ?? null;
// salt 봉투(2026-11-24 Task 2): 서버는 암호문을 열지 않는다 — 모양만 맞는 무작위 값으로 시험한다.
const b64 = (n) => randomBytes(n).toString('base64url');
const mkEnv = (kind, over = {}) => ({ id: randomBytes(16).toString('hex'), kind, credentialId: kind === 'code' ? null : b64(16), ct: b64(60), ...over });
/** 한 사람 = Google 계정(sub) + 패스키(seed → s_u). uid 는 래퍼가 sub 에서 정한다. */
async function person(sub, seed = null) {
  const uid = uidOf(stub.provider, sub);
  const reg = seed === null ? await createRegistration(BigInt(uid)) : await createRegistration(BigInt(uid), Buffer.from(seed, 'hex'));
  return { sub, uid: BigInt(uid), s_u: reg.s_u, auid: reg.auid, seed: reg.seed, attrs: [...TESTUSER_ATTRS], blind_u: randomScalar(), slot: null };
}
/** 발급의 link_sig(2026-11-29): 그 salt 의 연결 열쇠가 (auid, 이 요청 키)에 한 서명 — 본문을 손으로 만드는 사례가 쓴다. */
const issueLink = async (s_u, auid, k) => signLinkProof(lk(s_u), { op: 'issue', auid, key: (await wrapperNonce(k.pkE)).slice(WRAPPER_PREFIX.length) }, AUD);
/** 브라우저가 하는 일: 요청 키 → 그 키의 nonce 로 Google 토큰 → 본문 → 서명 → /cia/issue. opts 로 한 부분씩 어긋나게 만든다. */
// envelope(2026-11-24 salt 봉투 Task 2): 발급 본문에 실을 기기 봉투 — 서명하는 글(issueDigest)에 들어간다.
async function wrapIssue(who, svc, { key = null, tokenKey = null, token = null, mutate = null, sign = true, blind_u = who.blind_u, email = `${who.sub}@example.com`, r_s = randomScalar(), r_rp = randomScalar(), envelope = null, vault = null, linkS = who.s_u, noLink = false } = {}) {
  const k = key ?? await generateRequestKey();
  const id_token = token ?? await stub.mint({ sub: who.sub, nonce: await wrapperNonce((tokenKey ?? k).pkE), extra: { email, email_verified: true } });
  const session = createSessionKey();
  const max_height = BigInt(await provider.getBlockNumber()) + 300n;
  const built = await buildWrapperIssueBody({ uid: who.uid, s_u: who.s_u, linkKey: (await lk(who.s_u)).address, blind_u, attrs: who.attrs, arid: BigInt(svc.arid), r_rp, r_s, session, chainid: 31337n, allowAgent: 0n, max_height });
  const signed = { ...built.body, ...(vault ? { vault } : {}), ...(envelope ? { envelope } : {}) };   // vault(2026-11-26 보관 사본): 서명하는 글에 들어간다
  const sig = sign ? await signIssue(k.privateKey, signed, AUD) : undefined;
  // link_sig(2026-11-29): 그 사람의 salt 에서 유도한 연결 열쇠가 이 발급(auid·이 요청 키)에 한 서명 — linkS 로 다른 salt 를, noLink 로 빼고 보낸다
  const link_sig = noLink ? undefined : await signLinkProof(lk(linkS), { op: 'issue', auid: built.body.auid, key: (await wrapperNonce(k.pkE)).slice(WRAPPER_PREFIX.length) }, AUD);
  const body = { id_token, pk_e: k.pkE, ...(sig ? { sig } : {}), ...(link_sig ? { link_sig } : {}), ...signed };
  if (mutate) mutate(body);
  const r = await cia.post('/cia/issue', body);
  return { r, cred: r.body, req: built, session, r_s, r_rp, blind_u, user: who, key: k, id_token };
}
/** 계정이 있는가(2026-12-19 — 승인 창이 패스키를 만들지 고를지 정한다): 요청 키 → 그 키의 nonce 로 Google 토큰 → accountDigest 서명 → /cia/wrapper/has_account. digest 로 다른 목적의 글에 서명한다. */
async function hasAcct(sub, { key = null, tokenKey = null, token = null, sign = true, digest = null } = {}) {
  const k = key ?? await generateRequestKey();
  const id_token = token ?? await stub.mint({ sub, nonce: await wrapperNonce((tokenKey ?? k).pkE), extra: { email: `${sub}@example.com`, email_verified: true } });
  const sig = sign ? await signDigest(k.privateKey, digest ?? accountDigest(AUD)) : undefined;
  const r = await cia.post('/cia/wrapper/has_account', { id_token, pk_e: k.pkE, ...(sig ? { sig } : {}) });
  return { r, key: k, id_token };
}
try {
  const keys = (await cia.get('/cia/public_keys')).body;
  const pk_CIA = { x: BigInt(keys.pk_CIA.x), y: BigInt(keys.pk_CIA.y) };
  const S1 = await cia.registerRp('http://127.0.0.1:3101', 's1'), S2 = await cia.registerRp('http://127.0.0.1:3102', 's2');
  const rp1 = createRpVerifier({ provider, logAddress: cia.logAddress, vkey, pkCIA: pk_CIA, arid: BigInt(S1.arid), chainId: 31337n, pkTrace: S1.pk_trace });
  const login = async (iss, svc = S1, verifier = rp1) => {
    const out = await proveV11(iss, { arid: svc.arid, pk_CIA, provider, logAddress: cia.logAddress });
    const v = await verifier.verifyLogin({ proof: out.proof, publicSignals: out.publicSignals, sig: await signChallenge(iss.session.wallet, iss.r_s.toString()), r_s: iss.r_s, r_rp: iss.r_rp });
    return { ...out, v };
  };
  const alice = await person('g-alice');
  let first;

  await t('public_keys: wrapper 표시와 Google 로 갈 주소·돌아올 주소', async () => {
    assert.equal(keys.wrapper, true); assert.equal(keys.oidc.enabled, true);
    assert.equal(typeof keys.oidc.authorizeUrl, 'string'); assert.equal(keys.oidc.redirectUri, 'https://127.0.0.1:5100/google-relay');
  });
  await t('첫 발급: 계정이 생기고(auid 고정·슬롯 배정) 세션 토큰이 나온다 — 본문에 uid·n·tag·proof_idp 가 없다', async () => {
    assert.equal(await acctOf(alice.uid), null);
    first = await wrapIssue(alice, S1);
    assert.equal(first.r.status, 200, j(first.r.body));
    for (const k of ['uid', 'n', 'tag', 'proof_idp', 'registration']) assert.equal(k in first.req.body, false, `본문에 ${k} 가 있다`);
    assert.equal(first.cred.uid, alice.uid.toString()); assert.equal(typeof first.cred.slot, 'number'); assert.equal(first.cred.email, 'g-alice@example.com');
    assert.equal(first.cred.Cf_u, first.req.Cf_u.toString()); assert.equal(first.cred.Cf_s, first.req.Cf_s.toString()); assert.ok(first.cred.sigma?.S);
    const a = await acctOf(alice.uid);
    assert.equal(a.auid, alice.auid.toString()); assert.equal(a.id, 'g-alice@example.com'); assert.equal(a.lastAuidS.value, first.req.auid_s.toString());
    alice.slot = first.cred.slot;
  });
  await t('그 토큰으로 π_RP 가 만들어지고 서비스 검증을 통과한다 — π_IdP 없이 끝까지', async () => {
    const out = await login(first);
    assert.equal(out.v.ok, true, j(out.v)); assert.equal(out.publicSignals[PUB_INDEX.AUID_S], first.req.auid_s.toString());
  });
  await t('두 번째 발급: 같은 auid·같은 C_u 면 200, 같은 PPID 로 로그인된다', async () => {
    const second = await wrapIssue(alice, S1);
    assert.equal(second.r.status, 200, j(second.r.body)); assert.equal(second.cred.slot, alice.slot);
    const a = await login(first), b = await login(second);
    assert.equal(b.v.ok, true, j(b.v)); assert.equal(b.publicSignals[PUB_INDEX.PPID], a.publicSignals[PUB_INDEX.PPID]);
  });
  await t('같은 Google 계정이 다른 패스키(다른 auid)로 오면 409 auid_pinned — 계정의 auid·등록부는 그대로', async () => {
    const other = await person('g-alice');   // 같은 sub, 다른 salt
    const before = await acctOf(alice.uid), state0 = (await cia.get('/cia/state')).body;
    const r = (await wrapIssue(other, S1)).r;
    assert.equal(r.status, 409, j(r.body)); assert.equal(r.body.reason, 'auid_pinned');
    const after = await acctOf(alice.uid);
    assert.equal(after.auid, before.auid); assert.equal(after.activeCf_u, before.activeCf_u); assert.equal((await cia.get('/cia/state')).body.regRoot, state0.regRoot);
  });
  await t('has_account(2026-12-19 — 승인 창이 패스키를 만들지 고를지 정한다): 없는 계정 false·있는 계정 true, 답은 exists 하나 — 물은 토큰·요청 키로 바로 발급 200(쓰지 않는다)', async () => {
    const hal = await person('g-has-hal');
    const q = await hasAcct(hal.sub);
    // backup(2026-12-19 2차 K8): 다른 패스키의 발급이 받을 auid_pinned 답에 복구 목록이 실리는가 — 없는 계정은 늘 거짓
    assert.equal(q.r.status, 200, j(q.r.body)); assert.deepEqual(q.r.body, { exists: false, backup: false });
    assert.equal(await acctOf(hal.uid), null, '묻기만 했는데 계정이 생겼다');
    const again = await hasAcct(hal.sub, { key: q.key, token: q.id_token }); assert.deepEqual(again.r.body, { exists: false, backup: false }, '같은 토큰으로 두 번 물어도 된다');
    const iss = await wrapIssue(hal, S1, { key: q.key, token: q.id_token }); assert.equal(iss.r.status, 200, `물은 뒤 같은 토큰의 발급: ${j(iss.r.body)}`);
    assert.deepEqual((await hasAcct(hal.sub)).r.body, { exists: true, backup: false }, '백업 없는 계정');
    assert.deepEqual((await hasAcct(alice.sub)).r.body, { exists: true, backup: false });
    // 발급에 쓴 토큰은 묻는 데에도 쓰지 못한다(다른 래퍼 경로와 같다)
    const used = await hasAcct(hal.sub, { key: q.key, token: q.id_token }); assert.equal(used.r.status, 409, j(used.r.body)); assert.equal(used.r.body.reason, 'wrapper_token_used');
  });
  await t('has_account 거절: 다른 요청 키의 토큰 400 wrapper_nonce_mismatch, 서명 없음·다른 목적(발급)·다른 서버 주소의 서명 400 wrapper_bad_signature, 토큰 없음 400 wrapper_bad_request, 틀린 토큰 4xx — 모두 reason 이 있고 exists 를 싣지 않는다', async () => {
    const k1 = await generateRequestKey(), k2 = await generateRequestKey();
    const cases = [
      ['다른 요청 키', await hasAcct(alice.sub, { key: k1, tokenKey: k2 }), 400, 'wrapper_nonce_mismatch'],
      ['서명 없음', await hasAcct(alice.sub, { sign: false }), 400, 'wrapper_bad_signature'],
      ['발급용 서명', await hasAcct(alice.sub, { digest: issueDigest(first.req.body, AUD) }), 400, 'wrapper_bad_signature'],
      ['다른 서버 주소', await hasAcct(alice.sub, { digest: accountDigest('https://other.example') }), 400, 'wrapper_bad_signature'],
      ['틀린 토큰', await hasAcct(alice.sub, { token: 'x.y.z' }), null, null],
    ];
    for (const [name, { r }, status, reason] of cases) {
      if (status !== null) assert.equal(r.status, status, `${name}: ${j(r.body)}`); else assert.ok(r.status >= 400 && r.status < 500, `${name}: ${r.status} ${j(r.body)}`);
      if (reason !== null) assert.equal(r.body.reason, reason, `${name}: ${j(r.body)}`); else assert.equal(typeof r.body.reason, 'string', `${name}: ${j(r.body)}`);
      assert.equal('exists' in r.body, false, `${name}: ${j(r.body)}`);
    }
    const none = await cia.post('/cia/wrapper/has_account', {}); assert.equal(none.status, 400, j(none.body)); assert.equal(none.body.reason, 'wrapper_bad_request');
  });
  await t('토큰이 다른 요청 키의 것이면 400 wrapper_nonce_mismatch, 서명이 없거나 다른 키의 것이면 400 wrapper_bad_signature — 계정이 생기지 않는다', async () => {
    const bob = await person('g-bob'); const k1 = await generateRequestKey(), k2 = await generateRequestKey();
    let r = (await wrapIssue(bob, S1, { key: k1, tokenKey: k2 })).r;
    assert.equal(r.status, 400, j(r.body)); assert.equal(r.body.reason, 'wrapper_nonce_mismatch');
    r = (await wrapIssue(bob, S1, { sign: false })).r; assert.equal(r.status, 400, j(r.body)); assert.equal(r.body.reason, 'wrapper_bad_signature');
    const stolen = await signIssue(k2.privateKey, { ...first.req.body }, AUD);
    r = (await wrapIssue(bob, S1, { key: k1, mutate: (b) => { b.sig = stolen; } })).r; assert.equal(r.status, 400, j(r.body)); assert.equal(r.body.reason, 'wrapper_bad_signature');
    assert.equal(await acctOf(bob.uid), null);
  });
  await t('서명한 뒤 본문을 바꾸면(auid_s·C_s·max_height) 거절한다', async () => {
    const bob = await person('g-bob2');
    for (const mutate of [(b) => { b.auid_s = (BigInt(b.auid_s) + 1n).toString(); }, (b) => { b.max_height = (BigInt(b.max_height) + 1n).toString(); }, (b) => { b.C_s_pt = { ...first.req.body.C_s_pt }; }]) {
      const r = (await wrapIssue(bob, S1, { mutate })).r; assert.equal(r.status, 400, j(r.body)); assert.equal(r.body.reason, 'wrapper_bad_signature');
    }
    assert.equal(await acctOf(bob.uid), null);
  });
  await t('같은 토큰을 두 번 쓰지 못한다 — 두 번째는 409 wrapper_token_used', async () => {
    const carol = await person('g-carol'); const k = await generateRequestKey();
    const a = await wrapIssue(carol, S1, { key: k }); assert.equal(a.r.status, 200, j(a.r.body));
    const b = await wrapIssue(carol, S1, { key: k, token: a.id_token }); assert.equal(b.r.status, 409, j(b.r.body)); assert.equal(b.r.body.reason, 'wrapper_token_used');
  });
  await t('남의 auid_s 로는 발급받지 못한다(409 auid_s_taken) — 그 계정의 기록에 남지 않고, 같은 계정의 같은 auid_s 는 받는다', async () => {
    const mallory = await person('g-mallory');
    const m0 = await wrapIssue(mallory, S1); assert.equal(m0.r.status, 200, j(m0.r.body));
    const X = first.req.auid_s.toString();
    const r = (await wrapIssue(mallory, S1, { mutate: null, r_rp: first.r_rp, r_s: randomScalar(), blind_u: mallory.blind_u, key: null, ...{ } })).r;   // 정상 요청(자기 가명) — 통과해야 한다
    assert.equal(r.status, 200, j(r.body));
    const k = await generateRequestKey(); const session = createSessionKey();
    const built = await buildWrapperIssueBody({ uid: mallory.uid, s_u: mallory.s_u, linkKey: (await lk(mallory.s_u)).address, blind_u: mallory.blind_u, attrs: mallory.attrs, arid: BigInt(S1.arid), r_rp: randomScalar(), r_s: randomScalar(), session, chainid: 31337n, allowAgent: 0n, max_height: BigInt(await provider.getBlockNumber()) + 300n });
    const forged = { ...built.body, auid_s: X };   // 주운 남의 세션 가명을 자기 요청에 넣는다
    const bad = await cia.post('/cia/issue', { id_token: await stub.mint({ sub: mallory.sub, nonce: await wrapperNonce(k.pkE), extra: { email: 'm@example.com', email_verified: true } }), pk_e: k.pkE, sig: await signIssue(k.privateKey, forged, AUD), link_sig: await issueLink(mallory.s_u, forged.auid, k), ...forged });
    assert.equal(bad.status, 409, j(bad.body)); assert.equal(bad.body.reason, 'auid_s_taken');
    assert.notEqual((await acctOf(mallory.uid)).lastAuidS.value, X, '공격자의 기록에 남의 auid_s 가 남으면 안 된다');
  });
  await t('개봉: 서비스가 낸 로그인 증명의 auid_s 로 그 Google 계정의 uid 를 찾는다', async () => {
    const out = await login(first);
    const ts = String(Math.floor(Date.now() / 1000)), auid_s = out.publicSignals[PUB_INDEX.AUID_S], PPID = out.publicSignals[PUB_INDEX.PPID];
    const rq = await cia.post('/cia/open/request', { arid: S1.arid, publicSignals: out.publicSignals, proof: out.proof, ts, sig: await signOpenRequest(S1.serviceWallet, { arid: S1.arid, PPID, auid_s, ts }) });
    assert.ok(rq.status === 200 || rq.status === 202, j(rq.body));
    const ap = await cia.adminPost(`/cia/openings/${rq.body.id}/approve`); assert.equal(ap.status, 200, j(ap.body)); assert.equal(ap.body.resolved, true, j(ap.body));
    // 2026-12-19(판정 P12): 다른 탭에서 이미 처리한 요청·없는 요청의 승인·거절은 사유가 있다
    for (const act of ['approve', 'deny']) { const again = await cia.adminPost(`/cia/openings/${rq.body.id}/${act}`); assert.equal(again.status, 409, j(again.body)); assert.equal(again.body.reason, 'opening_already_decided', j(again.body)); }
    for (const act of ['approve', 'deny']) { const none = await cia.adminPost(`/cia/openings/no-such-id/${act}`); assert.equal(none.status, 404, j(none.body)); assert.equal(none.body.reason, 'unknown_opening', j(none.body)); }
    const o = (await cia.adminGet('/cia/openings')).body.openings.find((x) => x.id === rq.body.id);
    assert.equal(String(o.uid), alice.uid.toString(), j(o));
  });
  // 2026-12-17(스펙 ppid-account-trace §12): 추적 기록 등록부가 없으면 서비스의 결과 조회 길은 닫혀 있다(404 trace_disabled) — 옛 발급 기록 방식의 결과 조회는 위처럼 그대로다
  await t('등록부 없는 구성: 추적 기록 결과 조회(/cia/trace/result)는 서비스의 서명이 맞아도 404 trace_disabled', async () => {
    const ts = String(Math.floor(Date.now() / 1000));
    const sig = await signTraceResult(S1.serviceWallet, { chainId: 31337n, registry: '0x' + '1'.repeat(40), id: 0, ts });
    const r = await cia.get(`/cia/trace/result/0?ts=${ts}&sig=${encodeURIComponent(sig)}`);
    assert.deepEqual([r.status, r.body?.reason], [404, 'trace_disabled'], j(r.body));
  });
  // 2026-12-18(감사자 페이지): 감사자 API 는 자기 비밀번호로만 열린다(관리자 비밀번호로는 401, 그 반대도) — 등록부가 없으면 404 trace_disabled
  await t('감사자 API: 비밀번호 없음·틀림·관리자 비밀번호 401(reason), 감사자 비밀번호로는 관리자 API 가 401 — 등록부 없는 구성은 404 trace_disabled', async () => {
    const get = (h) => fetch(`${cia.base}/cia/auditor/requests`, { headers: h }).then(async (r) => ({ status: r.status, body: await r.json().catch(() => null) }));
    const post = (h) => fetch(`${cia.base}/cia/auditor/respond/0/1`, { method: 'POST', headers: { 'Content-Type': 'application/json', ...h }, body: '{}' }).then(async (r) => ({ status: r.status, body: await r.json().catch(() => null) }));
    for (const h of [{}, { 'X-CIA-Auditor-Secret': 'wrong' }, { 'X-CIA-Auditor-Secret': cia.adminSecret }, { 'X-CIA-Admin-Secret': AUDITOR_PAGE_SECRET }, { 'X-CIA-Admin-Secret': cia.adminSecret }]) {
      for (const r of [await get(h), await post(h)]) assert.deepEqual([r.status, r.body?.reason], [401, 'auditor_unauthorized'], `${Object.keys(h)}: ${j(r.body)}`);
    }
    const a = await fetch(`${cia.base}/cia/admin/trace/requests`, { headers: { 'X-CIA-Admin-Secret': AUDITOR_PAGE_SECRET } }); assert.equal(a.status, 401, '감사자 비밀번호로 관리자 API 가 열렸다');
    const ok = { 'X-CIA-Auditor-Secret': AUDITOR_PAGE_SECRET };
    for (const r of [await get(ok), await post(ok)]) assert.deepEqual([r.status, r.body?.reason], [404, 'trace_disabled'], j(r.body));
  });
  await t('한 패스키는 한 계정에만(R11 유지): 다른 Google 계정이 같은 auid 를 내면 409 auid_taken', async () => {
    const twin = await person('g-alice-second', alice.seed);
    const r = (await wrapIssue(twin, S1)).r; assert.equal(r.status, 409, j(r.body)); assert.equal(r.body.reason, 'auid_taken');
    assert.equal(await acctOf(twin.uid), null);
  });
  await t('폐기된 계정의 패스키도 그 계정의 것이다(2026-11-21 사용자 결정): 계정이 폐기된 뒤 다른 Google 계정이 같은 auid 를 내면 409 auid_taken — 관리자가 지우면 풀린다', async () => {
    const owner = await person('g-stolen-owner');
    assert.equal((await wrapIssue(owner, S1)).r.status, 200);
    assert.equal((await cia.adminPost('/cia/revoke', { uid: owner.uid.toString(), scope: 'account' })).status, 200);
    const thief = await person('g-stolen-thief', owner.seed);
    const r = (await wrapIssue(thief, S1)).r;
    assert.equal(r.status, 409, j(r.body) + ' — 장치를 훔친 사람이 새 Google 계정으로 같은 PPID 에 돌아오면 안 된다'); assert.equal(r.body.reason, 'auid_taken');
    assert.equal(await acctOf(thief.uid), null);
    assert.equal((await cia.adminPost('/cia/account/delete', { uid: owner.uid.toString() })).status, 200);
    assert.equal((await wrapIssue(thief, S1)).r.status, 200, '관리자가 지운 계정의 패스키는 다른 계정이 쓸 수 있다');
  });
  await t('다른 계정이 이미 낸 C_u 로는 발급받지 못한다(409 cf_u_taken) — 등록부는 그대로', async () => {
    const mallory = await person('g-mallory2');
    const regRoot0 = (await cia.get('/cia/state')).body.regRoot;
    const k = await generateRequestKey(); const session = createSessionKey();
    const built = await buildWrapperIssueBody({ uid: mallory.uid, s_u: mallory.s_u, linkKey: (await lk(mallory.s_u)).address, blind_u: mallory.blind_u, attrs: mallory.attrs, arid: BigInt(S1.arid), r_rp: randomScalar(), r_s: randomScalar(), session, chainid: 31337n, allowAgent: 0n, max_height: BigInt(await provider.getBlockNumber()) + 300n });
    const body = { ...built.body, C_u_pt: { ...first.req.body.C_u_pt } };   // 남(alice)의 사용자 커밋먼트를 자기 요청에 넣는다
    const r = await cia.post('/cia/issue', { id_token: await stub.mint({ sub: mallory.sub, nonce: await wrapperNonce(k.pkE), extra: {} }), pk_e: k.pkE, sig: await signIssue(k.privateKey, body, AUD), link_sig: await issueLink(mallory.s_u, body.auid, k), ...body });
    assert.equal(r.status, 409, j(r.body)); assert.equal(r.body.reason, 'cf_u_taken');
    assert.equal((await cia.get('/cia/state')).body.regRoot, regRoot0);
  });
  // 2026-11-25(사용자 결정): C_u 교체의 최소 간격(§10 I1, 10분)을 없앴다 — 두 번째 교체도 바로 된다. 물린 C_u 로 되돌아가는 것(cred_revoked)은 그대로 막는다.
  await t('C_u 를 바꾸는 발급(속성 변경): 첫 교체도 두 번째 교체도 바로 되고, 같은 C_u 의 재발급은 되며, 물린 C_u 로는 돌아가지 못한다', async () => {
    const dave = await person('g-dave');
    assert.equal((await wrapIssue(dave, S1)).r.status, 200);
    const blind2 = randomScalar();
    const first = await wrapIssue(dave, S1, { blind_u: blind2 });   // 새 blind → 새 C_u(첫 교체)
    assert.equal(first.r.status, 200, j(first.r.body));
    const blind3 = randomScalar();
    const changed = await wrapIssue(dave, S1, { blind_u: blind3 });   // 두 번째 교체 — 바로 된다
    assert.equal(changed.r.status, 200, j(changed.r.body));
    assert.equal((await wrapIssue(dave, S1, { blind_u: blind3 })).r.status, 200, '지금의 C_u 는 된다');
    const back = await wrapIssue(dave, S1, { blind_u: blind2 });   // 물린(은퇴한) C_u 로 되돌리기
    assert.equal(back.r.status, 409, j(back.r.body)); assert.equal(back.r.body.reason, 'cred_revoked');
  });
  await t('틀린 auid(그 salt 의 것이 아님)로 등록하면 토큰은 나오지만 π_RP 를 만들 수 없다', async () => {
    const erin = await person('g-erin');
    const bogus = { ...erin, auid: erin.auid + 1n };
    const k = await generateRequestKey(); const session = createSessionKey(); const r_s = randomScalar(), r_rp = randomScalar();
    const built = await buildWrapperIssueBody({ uid: erin.uid, s_u: erin.s_u, linkKey: (await lk(erin.s_u)).address, blind_u: erin.blind_u, attrs: erin.attrs, arid: BigInt(S1.arid), r_rp, r_s, session, chainid: 31337n, allowAgent: 0n, max_height: BigInt(await provider.getBlockNumber()) + 300n });
    const body = { ...built.body, auid: bogus.auid.toString() };
    const r = await cia.post('/cia/issue', { id_token: await stub.mint({ sub: erin.sub, nonce: await wrapperNonce(k.pkE), extra: { email: 'e@example.com', email_verified: true } }), pk_e: k.pkE, sig: await signIssue(k.privateKey, body, AUD), link_sig: await issueLink(erin.s_u, body.auid, k), ...body });
    assert.equal(r.status, 200, j(r.body));
    await assert.rejects(proveV11({ cred: r.body, user: { ...erin, slot: r.body.slot }, blind_u: erin.blind_u, r_rp, r_s, session }, { arid: S1.arid, pk_CIA, provider, logAddress: cia.logAddress }));
  });
  await t('부분군에 없는 점(C_u)은 400', async () => {
    const frank = await person('g-frank');
    const r = (await wrapIssue(frank, S1, { sign: true, mutate: null, blind_u: frank.blind_u, key: null })).r; assert.equal(r.status, 200, j(r.body));
    const k = await generateRequestKey(); const built = first.req.body; const bad = { ...built, auid: frank.auid.toString(), C_u_pt: { x: '1', y: '1' } };
    const x = await cia.post('/cia/issue', { id_token: await stub.mint({ sub: frank.sub, nonce: await wrapperNonce(k.pkE), extra: {} }), pk_e: k.pkE, sig: await signIssue(k.privateKey, bad, AUD), link_sig: await issueLink(frank.s_u, bad.auid, k), ...bad });
    assert.equal(x.status, 400, j(x.body));
  });
  await t('발급도 패스키의 서명이 있어야 한다(로그인 = Google + 패스키): 등록된 계정에 link_sig 가 없거나 다른 salt 의 것이면 409 link_salt_proof — 자격증명·사본은 그대로이고 토큰은 남아 같은 토큰으로 제대로 다시 하면 된다; 첫 발급도 본문의 link_key 로 서명을 본다', async () => {
    const gina = await person('g-issue-sig'); const f = await wrapIssue(gina, S1, { vault: 'QUJD' + 'A'.repeat(60) }); assert.equal(f.r.status, 200, j(f.r.body));
    const vaultOf = async (who) => { const auid = who.auid.toString(), ts = String(Date.now()); return (await cia.post('/cia/wrapper/vault', { op: 'get', auid, ts, link_sig: await signLinkProof(lk(who.s_u), { op: 'vault-get', auid, ts }, AUD) })).body.ct; };
    const before = await acctOf(gina.uid), ct0 = await vaultOf(gina); assert.equal(ct0, 'QUJD' + 'A'.repeat(60));
    // Google 계정과 auid(공개값)만 가진 사람: 새 C_u·새 사본을 실은 발급 — 서명이 없다 / 다른 salt 의 열쇠로 했다
    const no = await wrapIssue(gina, S1, { blind_u: randomScalar(), vault: 'WFla' + 'B'.repeat(60), noLink: true });
    assert.equal(no.r.status, 409, j(no.r.body)); assert.equal(no.r.body.reason, 'link_salt_proof');
    const other = await wrapIssue(gina, S1, { blind_u: randomScalar(), vault: 'WFla' + 'B'.repeat(60), linkS: gina.s_u + 1n });
    assert.equal(other.r.body.reason, 'link_salt_proof', j(other.r.body));
    const after = await acctOf(gina.uid);
    assert.equal(after.activeCf_u, before.activeCf_u, '거절된 발급이 자격증명을 바꿨다'); assert.equal(await vaultOf(gina), ct0, '거절된 발급이 사본을 바꿨다');
    // 거절은 토큰을 쓰지 않는다 — 같은 요청 키·토큰으로 서명을 붙이면 된다(같은 C_u)
    const ok = await wrapIssue(gina, S1, { key: no.key, token: no.id_token }); assert.equal(ok.r.status, 200, j(ok.r.body));
    // 다른 요청 키의 발급에 한 서명은 통하지 않는다
    { const k1 = await generateRequestKey(); const stolen = await issueLink(gina.s_u, gina.auid.toString(), k1);
      const x = await wrapIssue(gina, S1, { mutate: (b) => { b.link_sig = stolen; } }); assert.equal(x.r.body.reason, 'link_salt_proof', j(x.r.body)); }
    // 첫 발급: 본문의 link_key 와 다른 열쇠의 서명이면 등록하지 않는다
    const hal = await person('g-issue-first'); const bad = await wrapIssue(hal, S1, { linkS: hal.s_u + 1n });
    assert.equal(bad.r.status, 409, j(bad.r.body)); assert.equal(bad.r.body.reason, 'link_salt_proof'); assert.equal(await acctOf(hal.uid), null, '거절된 첫 발급이 계정을 만들었다');
  });
  // 2026-12-07(스펙 no-rcl-session-counter §6): zkIdP 는 세션을 끝내지 않는다 — 세션은 PPID 계정의 endSession 이 끝낸다. 세션 기록도 남기지 않는다.
  await t('세션 폐기는 없다: 래퍼 토큰 + 요청 키 서명으로 scope=session 을 보내도 400 이고 토큰은 쓰이지 않는다 — 관리자도 400, 세션 목록 라우트는 없다', async () => {
    const gina = await person('g-gina'); const iss = await wrapIssue(gina, S1); assert.equal(iss.r.status, 200, j(iss.r.body));
    const Cf_s = iss.cred.Cf_s;
    const st0 = (await cia.get('/cia/state')).body;
    const k = await generateRequestKey(); const id_token = await stub.mint({ sub: gina.sub, nonce: await wrapperNonce(k.pkE), extra: {} });
    let r = await cia.post('/cia/revoke', { scope: 'session', Cf_s, bound: '0', id_token, pk_e: k.pkE, sig: await signDigest(k.privateKey, revokeDigest({ scope: 'account' }, AUD)), owner: gina.uid.toString() });
    assert.equal(r.status, 400, j(r.body)); assert.equal(r.body.error, "scope must be 'account' or 'credential'");
    r = await cia.adminPost('/cia/revoke', { uid: gina.uid.toString(), scope: 'session', Cf_s, bound: '0' });
    assert.equal(r.status, 400, j(r.body)); assert.equal(r.body.error, "scope must be 'account' or 'credential'");
    for (const p of [`/cia/admin/sessions?uid=${gina.uid}`, '/cia/admin/revoked_sessions']) assert.equal((await cia.adminGet(p)).status, 404, p);
    const st1 = (await cia.get('/cia/state')).body;
    assert.equal(st1.regRoot, st0.regRoot, '거절된 요청이 등록부를 바꿨다'); assert.equal(st1.epoch, st0.epoch, '거절된 요청이 게시했다');
    assert.equal((await acctOf(gina.uid)).disabled, false);
    // 거절은 토큰을 쓰지 않는다 — 같은 요청 키·토큰으로 발급이 된다
    const again = await wrapIssue(gina, S1, { key: k, token: id_token }); assert.equal(again.r.status, 200, j(again.r.body));
  });
  await t('상태 15: 발급 뒤에도 계정에 세션 기록(sessions)이 없고, 폐기 트리 칸(revoked·pending·pendingBounds)이 없다 — 마지막 게시 기록은 등록부 root 만, /cia/state 에 폐기 root·리프 수가 없다', async () => {
    const ivo = await person('g-no-sessions'); const iss = await wrapIssue(ivo, S1); assert.equal(iss.r.status, 200, j(iss.r.body));
    const saved = JSON.parse(fs.readFileSync(path.join(cia.dir, 'cia_state.json'), 'utf8'));
    assert.equal(saved.version, 15);
    for (const k of ['revoked', 'pending', 'pendingBounds']) assert.equal(k in saved, false, `상태에 ${k} 가 있다`);
    for (const [uid, a] of Object.entries(saved.accounts)) assert.equal('sessions' in a, false, `계정 ${uid} 에 세션 기록이 있다`);
    assert.deepEqual(Object.keys(saved.lastPublication).sort(), ['epoch', 'hIdx', 'hSlots', 'regRoot', 'sig', 'txHash']);
    const st = (await cia.get('/cia/state')).body;
    for (const k of ['root', 'leafCount', 'pendingCount']) assert.equal(k in st, false, `/cia/state 에 ${k} 가 있다`);
    assert.equal(st.regRoot, iss.cred.regRoot); assert.equal(typeof st.epoch, 'number');
  });
  await t('동시 요청: 두 계정이 같은 auid_s 로 동시에 발급받으면(둘 다 새 C_u) 하나만 200, 다른 하나는 409 auid_s_taken — 두 기록에 함께 남지 않는다(최종 검토 C-1)', async () => {
    const p1 = await person('g-race-1'), p2 = await person('g-race-2');
    const r_rp = randomScalar(), session = createSessionKey(), mh = BigInt(await provider.getBlockNumber()) + 300n;
    const make = async (who, auid_s = null) => {
      const k = await generateRequestKey();
      const built = await buildWrapperIssueBody({ uid: who.uid, s_u: who.s_u, linkKey: (await lk(who.s_u)).address, blind_u: who.blind_u, attrs: who.attrs, arid: BigInt(S1.arid), r_rp, r_s: randomScalar(), session, chainid: 31337n, allowAgent: 0n, max_height: mh });
      const body = { ...built.body, ...(auid_s ? { auid_s } : {}) };
      return { body: { id_token: await stub.mint({ sub: who.sub, nonce: await wrapperNonce(k.pkE), extra: {} }), pk_e: k.pkE, sig: await signIssue(k.privateKey, body, AUD), link_sig: await issueLink(who.s_u, body.auid, k), ...body }, auid_s: body.auid_s };
    };
    const a = await make(p1); const b = await make(p2, a.auid_s);
    const [ra, rb] = await Promise.all([cia.post('/cia/issue', a.body), cia.post('/cia/issue', b.body)]);
    const codes = [ra.status, rb.status].sort();
    assert.deepEqual(codes, [200, 409], `${ra.status} ${j(ra.body).slice(0, 120)} / ${rb.status} ${j(rb.body).slice(0, 120)}`);
    assert.equal((ra.status === 409 ? ra : rb).body.reason, 'auid_s_taken');
    const owners = (await accounts()).filter((x) => x.lastAuidS?.value === a.auid_s); assert.equal(owners.length, 1, '기록이 한 계정에만 있어야 한다');
  });
  await t('계정 자기 폐기(래퍼 방식): 그 계정의 토큰 + "계정 폐기" 서명이면 폐기된다 — 다른 서버 주소의 서명·발급용 서명, 같은 토큰 두 번은 거절(최종 검토 I-1)', async () => {
    const hana = await person('g-hana'); const iss = await wrapIssue(hana, S1); assert.equal(iss.r.status, 200, j(iss.r.body));
    const call = async ({ digestOf = () => revokeDigest({ scope: 'account' }, AUD), key = null, token = null } = {}) => {
      const k = key ?? await generateRequestKey();
      const id_token = token ?? await stub.mint({ sub: hana.sub, nonce: await wrapperNonce(k.pkE), extra: {} });
      return { r: await cia.post('/cia/account/self_revoke', { id_token, pk_e: k.pkE, sig: await signDigest(k.privateKey, digestOf()) }), k, id_token };
    };
    let x = await call({ digestOf: () => revokeDigest({ scope: 'account' }, 'https://other.example') }); assert.equal(x.r.status, 400, j(x.r.body)); assert.equal(x.r.body.reason, 'wrapper_bad_signature');
    x = await call({ digestOf: () => issueDigest(iss.req.body, AUD) }); assert.equal(x.r.status, 400, j(x.r.body)); assert.equal(x.r.body.reason, 'wrapper_bad_signature');
    assert.equal((await acctOf(hana.uid)).disabled, false, '거절된 요청이 계정을 바꾸면 안 된다');
    const ok = await call(); assert.equal(ok.r.status, 200, j(ok.r.body)); assert.equal((await acctOf(hana.uid)).disabled, true);
    const again = await call({ key: ok.k, token: ok.id_token }); assert.equal(again.r.status, 409, j(again.r.body)); assert.equal(again.r.body.reason, 'wrapper_token_used');
    // has_account(2026-12-19): 폐기된 계정도 "있다" — 승인 창은 고르기로 가고 그 뒤 로그인이 account_disabled 로 끝난다
    // backup 은 거짓이다: 폐기된 계정의 발급은 auid_pinned(복구 목록) 전에 account_disabled 로 끝난다
    // disabled(2026-12-20 요구 반영 점검 3차 판정 S23): 폐기된 계정이면 실린다 — 고르기 창이 닫혀도 승인 창이 계정 폐기 문장으로 끝낸다
    assert.deepEqual((await hasAcct(hana.sub)).r.body, { exists: true, backup: false, disabled: true });
  });
  // ---- salt 봉투(계획 2026-11-24 zkwrapper salt-envelope Task 2) ----
  /** POST /cia/wrapper/envelope — 요청 키·그 키에 묶인 토큰·envelopeDigest 서명. key·token 을 주면 같은 요청 키·토큰을 다시 쓴다.
   *  auid(최종 검토 I-1): 기본은 그 사람의 auid(salt 를 안다). 다른 값을 주면 그 값을 서명해 보낸다, null 이면 싣지 않는다(서명 없이 — 모양 검사가 먼저다). */
  // link_sig(2026-11-29): 그 사람의 salt 에서 유도한 연결 열쇠가 이 요청(무엇을·auid·이 요청 키)에 한 서명 — linkS 로 다른 salt 를, noLink 로 빼고 보낼 수 있다
  const envCall = async (who, req0, { key = null, token = null, signFor = null, auid = who.auid.toString(), linkS = who.s_u, noLink = false } = {}) => {
    const req = auid === null ? req0 : { ...req0, auid };
    const k = key ?? await generateRequestKey();
    const id_token = token ?? await stub.mint({ sub: who.sub, nonce: await wrapperNonce(k.pkE), extra: {} });
    const sig = auid === null ? 'A'.repeat(86) : await signDigest(k.privateKey, envelopeDigest(signFor ? { auid, ...signFor } : req, AUD));
    const link_sig = noLink || auid === null ? undefined : await signLinkProof(lk(linkS), { op: 'envelope', what: req.op, auid, key: (await wrapperNonce(k.pkE)).slice(WRAPPER_PREFIX.length) }, AUD);
    return { r: await cia.post('/cia/wrapper/envelope', { id_token, pk_e: k.pkE, sig, ...(link_sig ? { link_sig } : {}), ...req }), k, id_token };
  };
  /** 계정의 봉투(암호문 포함) — 같은 Google 계정의 다른 패스키로 발급을 청해 409 auid_pinned 본문에서 읽는다(상태를 바꾸지 않는다). */
  const envelopesOf = async (who) => { const r = (await wrapIssue(await person(who.sub), S1)).r; assert.equal(r.status, 409, j(r.body)); assert.equal(r.body.reason, 'auid_pinned'); return r.body.envelopes; };
  await t('봉투 추가: 등록된 계정의 add(passkey) 는 200 이고 목록에 암호문이 없다 — 같은 토큰 두 번째는 409 wrapper_token_used', async () => {
    const ivy = await person('g-env-ivy'); assert.equal((await wrapIssue(ivy, S1)).r.status, 200);
    const P1 = mkEnv('passkey');
    const a = await envCall(ivy, { op: 'add', envelope: P1 });
    assert.equal(a.r.status, 200, j(a.r.body)); assert.equal(a.r.body.envelopes.length, 1);
    const [e] = a.r.body.envelopes; assert.deepEqual(Object.keys(e).sort(), ['createdAt', 'credentialId', 'id', 'kind']); assert.equal(e.id, P1.id); assert.equal(e.credentialId, P1.credentialId); assert.equal('ct' in e, false);
    const again = await envCall(ivy, { op: 'add', envelope: mkEnv('code') }, { key: a.k, token: a.id_token });
    assert.equal(again.r.status, 409, j(again.r.body)); assert.equal(again.r.body.reason, 'wrapper_token_used');
    const notReg = await envCall(await person('g-env-nobody'), { op: 'add', envelope: mkEnv('passkey') }); assert.equal(notReg.r.status, 404, j(notReg.r.body));
    // has_account 의 backup(2026-12-19 2차 K8): 봉투가 있는 계정은 참 — 다른 패스키의 발급이 받는 auid_pinned 에 복구 목록이 실린다(같은 조건)
    assert.deepEqual((await hasAcct(ivy.sub)).r.body, { exists: true, backup: true });
    assert.ok((await envelopesOf(ivy)).length > 0, '시험 전제: auid_pinned 에 복구 목록이 있다');
  });
  // 2026-11-24 최종 검토 I-1: Google 계정만 가진 사람은 409 auid_pinned 로 봉투 id 를 알아도 백업을 지우거나 한도를 채우지 못한다 — 추가·삭제는 계정의 auid(salt 를 아는 사람만 안다)를 서명해 싣는다.
  await t('봉투 추가·삭제는 패스키의 서명이 있어야 한다(붙이는 일 = Google + 패스키): 연결 열쇠의 서명이 없거나 다른 salt 의 것이면 409 link_salt_proof — 토큰을 쓰지 않아 같은 토큰으로 제대로 다시 하면 된다; 다른 요청 키에 한 서명은 통하지 않는다', async () => {
    const kim = await person('g-env-sig'); assert.equal((await wrapIssue(kim, S1)).r.status, 200);   // 다른 사례의 계정과 겹치지 않는 이름(같은 이름이면 그 사례의 새 salt 가 auid_pinned 로 막힌다)
    const before = (await envelopesOf(kim)).length;
    const no = await envCall(kim, { op: 'add', envelope: mkEnv('passkey') }, { noLink: true });
    assert.equal(no.r.status, 409, j(no.r.body)); assert.equal(no.r.body.reason, 'link_salt_proof');
    const other = await envCall(kim, { op: 'add', envelope: mkEnv('passkey') }, { linkS: kim.s_u + 1n });
    assert.equal(other.r.body.reason, 'link_salt_proof', j(other.r.body));
    assert.equal((await envelopesOf(kim)).length, before, '거절된 요청이 백업을 바꿨다');
    // 거절은 토큰을 쓰지 않는다 — 같은 요청 키·토큰으로 서명을 붙여 다시 하면 된다
    const ok = await envCall(kim, { op: 'add', envelope: mkEnv('passkey') }, { key: no.k, token: no.id_token });
    assert.equal(ok.r.status, 200, j(ok.r.body)); const idNew = ok.r.body.envelopes.at(-1).id;
    // 그 요청에 한 서명을 다른 요청 키의 요청에 붙이면 통하지 않는다(요청 키의 해시가 서명에 들어 있다)
    { const k2 = await generateRequestKey(); const t2 = await stub.mint({ sub: kim.sub, nonce: await wrapperNonce(k2.pkE), extra: {} }), auid = kim.auid.toString();
      const stolen = await signLinkProof(lk(kim.s_u), { op: 'envelope', what: 'remove', auid, key: (await wrapperNonce(no.k.pkE)).slice(WRAPPER_PREFIX.length) }, AUD);
      const x = await cia.post('/cia/wrapper/envelope', { id_token: t2, pk_e: k2.pkE, sig: await signDigest(k2.privateKey, envelopeDigest({ op: 'remove', auid, id: idNew }, AUD)), link_sig: stolen, op: 'remove', auid, id: idNew });
      assert.equal(x.status, 409, j(x.body)); assert.equal(x.body.reason, 'link_salt_proof'); }
    // 더하기의 서명으로 지우지 못한다
    { const k3 = await generateRequestKey(); const t3 = await stub.mint({ sub: kim.sub, nonce: await wrapperNonce(k3.pkE), extra: {} }), auid = kim.auid.toString(), key = (await wrapperNonce(k3.pkE)).slice(WRAPPER_PREFIX.length);
      const x = await cia.post('/cia/wrapper/envelope', { id_token: t3, pk_e: k3.pkE, sig: await signDigest(k3.privateKey, envelopeDigest({ op: 'remove', auid, id: idNew }, AUD)), link_sig: await signLinkProof(lk(kim.s_u), { op: 'envelope', what: 'add', auid, key }, AUD), op: 'remove', auid, id: idNew });
      assert.equal(x.body.reason, 'link_salt_proof', j(x.body)); }
    assert.equal((await envCall(kim, { op: 'remove', id: idNew })).r.status, 200);
  });
  await t('봉투 추가·삭제의 auid 증명(I-1): auid 가 없으면 400 envelope_bad, 다른 auid 면 409 envelope_auid_mismatch — 둘 다 토큰을 쓰지 않아 같은 토큰으로 맞는 auid 면 된다; 응답에 auid 가 없다', async () => {
    const ola = await person('g-env-ola'); assert.equal((await wrapIssue(ola, S1)).r.status, 200);
    const thief = await person(ola.sub);   // 같은 Google 계정, 다른 패스키(다른 salt) — 봉투 id 는 409 에서 안다
    const P1 = mkEnv('passkey');
    const missing = await envCall(ola, { op: 'add', envelope: P1 }, { auid: null });
    assert.equal(missing.r.status, 400, j(missing.r.body)); assert.equal(missing.r.body.reason, 'envelope_bad');
    const wrong = await envCall(ola, { op: 'add', envelope: P1 }, { key: missing.k, token: missing.id_token, auid: thief.auid.toString() });
    assert.equal(wrong.r.status, 409, j(wrong.r.body)); assert.equal(wrong.r.body.reason, 'envelope_auid_mismatch');
    assert.equal(JSON.stringify(wrong.r.body).includes(ola.auid.toString()), false, '응답에 계정 auid 가 있다');
    const ok = await envCall(ola, { op: 'add', envelope: P1 }, { key: missing.k, token: missing.id_token });
    assert.equal(ok.r.status, 200, j(ok.r.body) + ' — 거절된 두 요청은 토큰을 쓰지 않는다'); assert.equal(ok.r.body.envelopes.length, 1);
    assert.equal(JSON.stringify(ok.r.body).includes(ola.auid.toString()), false, '응답에 auid 가 있다');
    // 서명은 auid 를 덮는다 — 맞는 auid 로 서명하고 본문의 auid 만 바꾸면 서명이 맞지 않는다
    const k2 = await generateRequestKey(); const t2 = await stub.mint({ sub: ola.sub, nonce: await wrapperNonce(k2.pkE), extra: {} });
    const sig2 = await signDigest(k2.privateKey, envelopeDigest({ op: 'remove', auid: ola.auid.toString(), id: P1.id }, AUD));
    const swapped = await cia.post('/cia/wrapper/envelope', { id_token: t2, pk_e: k2.pkE, sig: sig2, op: 'remove', auid: thief.auid.toString(), id: P1.id });
    assert.equal(swapped.status, 400, j(swapped.body)); assert.equal(swapped.body.reason, 'wrapper_bad_signature');
    // 삭제도 같다: 409 로 본 봉투 id 를 다른 salt 의 auid 로 지우려 하면 거절, 토큰은 남아 맞는 auid 로 지운다
    assert.equal((await envelopesOf(ola)).length, 1);
    const rmMissing = await envCall(thief, { op: 'remove', id: P1.id }, { auid: null }); assert.equal(rmMissing.r.status, 400, j(rmMissing.r.body)); assert.equal(rmMissing.r.body.reason, 'envelope_bad');
    const rmWrong = await envCall(thief, { op: 'remove', id: P1.id }, { key: rmMissing.k, token: rmMissing.id_token });
    assert.equal(rmWrong.r.status, 409, j(rmWrong.r.body)); assert.equal(rmWrong.r.body.reason, 'envelope_auid_mismatch');
    assert.equal((await envelopesOf(ola)).length, 1, '봉투가 그대로다');
    const rmOk = await envCall(ola, { op: 'remove', id: P1.id }, { key: rmMissing.k, token: rmMissing.id_token });
    assert.equal(rmOk.r.status, 200, j(rmOk.r.body)); assert.equal(rmOk.r.body.envelopes.length, 0);
    // 한도 채우기도 막힌다: 다른 auid 로는 백업 하나도 더하지 못한다
    assert.equal((await envCall(thief, { op: 'add', envelope: mkEnv('code') })).r.body.reason, 'envelope_auid_mismatch');
    assert.deepEqual(await envelopesOf(ola), []);
  });
  await t('auid_pinned(복구): 본문에 auid 가 없고 auidCheck = auidCheckOf(uid, 계정 auid)·봉투 암호문이 있다 — 같은 토큰·요청 키로 맞는 auid + 기기 봉투면 200, 봉투 +1; 봉투만 바꾸면 wrapper_bad_signature', async () => {
    const kim = await person('g-env-kim'); assert.equal((await wrapIssue(kim, S1)).r.status, 200);
    const P1 = mkEnv('passkey'); assert.equal((await envCall(kim, { op: 'add', envelope: P1 })).r.status, 200);
    const k = await generateRequestKey(); const T = await stub.mint({ sub: kim.sub, nonce: await wrapperNonce(k.pkE), extra: {} });
    const pinned = (await wrapIssue(await person(kim.sub), S1, { key: k, token: T })).r;   // 새 기기 — 다른 패스키(다른 salt)
    assert.equal(pinned.status, 409, j(pinned.body)); assert.equal(pinned.body.reason, 'auid_pinned');
    assert.equal('auid' in pinned.body, false, 'auid 는 싣지 않는다 [I1]'); assert.equal(JSON.stringify(pinned.body).includes(kim.auid.toString()), false, '본문 어디에도 auid 가 없다');
    assert.equal(pinned.body.auidCheck, await auidCheckOf(kim.uid.toString(), kim.auid.toString()));
    assert.deepEqual(pinned.body.envelopes, [{ id: P1.id, kind: 'passkey', credentialId: P1.credentialId, ct: P1.ct }]);
    const D = mkEnv('device');
    const tampered = (await wrapIssue(kim, S1, { key: k, token: T, envelope: D, mutate: (b) => { b.envelope = { ...D, ct: b64(60) }; } })).r;
    assert.equal(tampered.status, 400, j(tampered.body)); assert.equal(tampered.body.reason, 'wrapper_bad_signature');
    for (const bad of [mkEnv('passkey'), { ...D, ct: 'a|b' }, { ...D, credentialId: null }, 'x']) {
      // 서명 없이 보낸다 — 모양 검사가 서명보다 먼저라 wrapper_bad_signature 가 아니라 envelope_bad 여야 한다
      const r = (await wrapIssue(kim, S1, { key: k, token: T, envelope: bad, sign: false })).r;
      assert.equal(r.status, 400, j(r.body)); assert.equal(r.body.reason, 'envelope_bad', JSON.stringify(bad));
    }
    const ok = (await wrapIssue(kim, S1, { key: k, token: T, envelope: D })).r;   // 봉투를 열어 salt 를 되찾은 뒤 — 같은 토큰(아직 쓰지 않았다)
    assert.equal(ok.status, 200, j(ok.body));
    let envs = await envelopesOf(kim); assert.equal(envs.length, 2); assert.deepEqual(envs.find((e) => e.id === D.id), { id: D.id, kind: 'device', credentialId: D.credentialId, ct: D.ct });
    // 멱등 [I2]: 같은 토큰으로 다시 오면 토큰에서 막히고, 새 토큰으로 같은 봉투가 다시 오면(cred_revoked 재시도 등) 봉투는 그대로 하나다.
    const sameTok = (await wrapIssue(kim, S1, { key: k, token: T, envelope: D })).r; assert.equal(sameTok.status, 409, j(sameTok.body)); assert.equal(sameTok.body.reason, 'wrapper_token_used');
    assert.equal((await wrapIssue(kim, S1, { envelope: D })).r.status, 200);
    envs = await envelopesOf(kim); assert.equal(envs.length, 2, '같은 봉투는 한 번만'); assert.equal(envs.filter((e) => e.id === D.id).length, 1);
    // 같은 credentialId 의 다른 봉투(그 기기의 패스키로 다시 복구)는 바꿔 넣는다.
    const D2 = mkEnv('device', { credentialId: D.credentialId });
    assert.equal((await wrapIssue(kim, S1, { envelope: D2 })).r.status, 200);
    envs = await envelopesOf(kim); assert.equal(envs.length, 2); assert.equal(envs.some((e) => e.id === D.id), false); assert.equal(envs.find((e) => e.id === D2.id)?.ct, D2.ct);
  });
  await t(`봉투 한도·중복: 백업 ${BACKUP_LIMIT}개 뒤 6번째는 409 envelope_limit(토큰은 그대로 — 같은 토큰으로 remove 가 된다), 같은 credentialId·같은 id 는 envelope_exists, device add 는 envelope_bad, 없는 id 삭제는 envelope_unknown`, async () => {
    const lee = await person('g-env-lee'); assert.equal((await wrapIssue(lee, S1)).r.status, 200);
    const backups = [mkEnv('passkey'), mkEnv('code'), mkEnv('passkey'), mkEnv('passkey'), mkEnv('code')];
    for (const e of backups) { const x = await envCall(lee, { op: 'add', envelope: e }); assert.equal(x.r.status, 200, j(x.r.body)); }
    const sixth = await envCall(lee, { op: 'add', envelope: mkEnv('passkey') });
    assert.equal(sixth.r.status, 409, j(sixth.r.body)); assert.equal(sixth.r.body.reason, 'envelope_limit');
    const rm = await envCall(lee, { op: 'remove', id: backups[0].id }, { key: sixth.k, token: sixth.id_token });
    assert.equal(rm.r.status, 200, j(rm.r.body) + ' — 한도에 걸린 요청은 토큰을 쓰지 않는다 [m1]'); assert.equal(rm.r.body.envelopes.length, BACKUP_LIMIT - 1); assert.equal(rm.r.body.envelopes.some((e) => e.id === backups[0].id), false);
    for (const [req, reason, status] of [
      [{ op: 'add', envelope: mkEnv('passkey', { credentialId: backups[2].credentialId }) }, 'envelope_exists', 409],
      [{ op: 'add', envelope: mkEnv('code', { id: backups[1].id }) }, 'envelope_exists', 409],
      [{ op: 'add', envelope: mkEnv('device') }, 'envelope_bad', 400],
      [{ op: 'remove', id: 'f'.repeat(32) }, 'envelope_unknown', 404],
    ]) { const x = await envCall(lee, req); assert.equal(x.r.status, status, j(x.r.body)); assert.equal(x.r.body.reason, reason, JSON.stringify(req)); }
    for (const req of [{ op: 'add', envelope: { ...mkEnv('passkey'), ct: '' } }, { op: 'remove', id: 'xyz' }, { op: 'list' }]) {
      const k = await generateRequestKey(); const id_token = await stub.mint({ sub: lee.sub, nonce: await wrapperNonce(k.pkE), extra: {} });
      const x = await cia.post('/cia/wrapper/envelope', { id_token, pk_e: k.pkE, sig: 'A'.repeat(86), ...req }); assert.equal(x.status, 400, j(x.body)); assert.equal(x.body.reason, 'envelope_bad', JSON.stringify(req));
    }
    const P = mkEnv('passkey');
    const forged = await envCall(lee, { op: 'add', envelope: P }, { signFor: { op: 'add', envelope: { ...P, ct: b64(60) } } });
    assert.equal(forged.r.status, 400, j(forged.r.body)); assert.equal(forged.r.body.reason, 'wrapper_bad_signature');
    assert.equal((await envCall(lee, { op: 'add', envelope: P })).r.status, 200, '다시 다섯');
    // 한도 [I3]: 백업이 찬 계정에서도 기기 봉투를 실은 복구 발급은 된다. 기기 봉투가 DEVICE_LIMIT 를 넘으면 가장 오래된 것이 밀린다.
    const devices = [];
    for (let i = 0; i <= DEVICE_LIMIT; i++) { const D = mkEnv('device'); devices.push(D); const r = (await wrapIssue(lee, S1, { envelope: D })).r; assert.equal(r.status, 200, `${i}: ${j(r.body)}`); }
    const envs = await envelopesOf(lee);
    assert.equal(envs.filter((e) => e.kind === 'device').length, DEVICE_LIMIT); assert.equal(envs.filter((e) => e.kind !== 'device').length, BACKUP_LIMIT, '백업은 그대로');
    assert.equal(envs.some((e) => e.id === devices[0].id), false, '가장 오래된 기기 봉투가 밀렸다'); assert.equal(envs.some((e) => e.id === devices.at(-1).id), true);
  });
  await t('폐기된 계정에는 봉투를 더하지 못한다(403 account_disabled) — 관리자 삭제 뒤 새로 등록한 계정에는 봉투가 없다', async () => {
    const max = await person('g-env-max'); assert.equal((await wrapIssue(max, S1)).r.status, 200);
    assert.equal((await cia.adminPost('/cia/revoke', { uid: max.uid.toString(), scope: 'account' })).status, 200);
    const x = await envCall(max, { op: 'add', envelope: mkEnv('passkey') }); assert.equal(x.r.status, 403, j(x.r.body)); assert.equal(x.r.body.reason, 'account_disabled');
    const nina = await person('g-env-nina'); assert.equal((await wrapIssue(nina, S1)).r.status, 200);
    assert.equal((await envCall(nina, { op: 'add', envelope: mkEnv('passkey') })).r.status, 200);
    assert.equal((await envelopesOf(nina)).length, 1);
    assert.equal((await cia.adminPost('/cia/account/delete', { uid: nina.uid.toString() })).status, 200);
    assert.equal((await wrapIssue(nina, S1)).r.status, 200, '지운 뒤 같은 Google 계정의 새 등록');
    assert.deepEqual(await envelopesOf(nina), [], '봉투는 계정과 함께 사라졌다');
  });
  // ---- 한 신원에 Google 계정 여럿(스펙 2026-11-26 identity-multi-login) ----
  /** POST /cia/wrapper/link — 요청 키·그 키에 묶인 토큰(sub)·linkDigest 서명. key·token 을 주면 다시 쓰고, digest 를 주면 그 글에 서명한다(목적 바꿔 쓰기). */
  // _sign(2026-11-29): begin 의 link_sig 는 이 요청의 요청 키(해시)에도 묶인다 — 요청 키를 여기서 만들므로 서명도 여기서 붙인다
  const linkCall = async (sub, req0, { key = null, token = null, digest = null } = {}) => {
    const k = key ?? await generateRequestKey();
    const { _sign, ...req } = req0; if (_sign) req.link_sig = await _sign(await nextOf(k));
    const id_token = token ?? await stub.mint({ sub, nonce: await wrapperNonce(k.pkE), extra: { email: `${sub}@example.com`, email_verified: true } });
    return { r: await cia.post('/cia/wrapper/link', { id_token, pk_e: k.pkE, sig: await signDigest(k.privateKey, digest ?? linkDigest(req, AUD)), ...req }), k, id_token };
  };
  const nextOf = async (k) => (await wrapperNonce(k.pkE)).slice('wrap:'.length);
  /** begin(owner 의 계정 bySub·auid) → finish(sub2). begin 이 실패하면 그 응답을 돌려준다. */
  // salt: 연결 열쇠(salt 에서 유도)로 next 에 서명한다 — 기본은 그 신원의 salt. null 이면 서명을 싣지 않는다.
  const beginReq = async (owner, next, { auid = owner.auid.toString(), salt = owner.s_u } = {}) => ({ op: 'begin', auid, next, ...(salt === null ? {} : { _sign: (key) => signLinkProof(lk(salt), { op: 'begin', next, key }, AUD) }) });
  const link = async (owner, sub2, { bySub = owner.sub, auid = owner.auid.toString(), salt = owner.s_u } = {}) => {
    const k2 = await generateRequestKey();
    const b = await linkCall(bySub, await beginReq(owner, await nextOf(k2), { auid, salt }));
    return b.r.status === 200 ? linkCall(sub2, { op: 'finish' }, { key: k2 }) : b;
  };
  const openUid = async (iss) => {
    const out = await login(iss);
    const ts = String(Math.floor(Date.now() / 1000)), auid_s = out.publicSignals[PUB_INDEX.AUID_S], PPID = out.publicSignals[PUB_INDEX.PPID];
    const rq = await cia.post('/cia/open/request', { arid: S1.arid, publicSignals: out.publicSignals, proof: out.proof, ts, sig: await signOpenRequest(S1.serviceWallet, { arid: S1.arid, PPID, auid_s, ts }) });
    assert.ok(rq.status === 200 || rq.status === 202, j(rq.body));
    assert.equal((await cia.adminPost(`/cia/openings/${rq.body.id}/approve`)).body.resolved, true);
    const o = (await cia.adminGet('/cia/openings')).body.openings.find((x) => x.id === rq.body.id);
    return { uid: String(o.uid), identity: String(o.identity), PPID };
  };
  const oscar = await person('g-oscar'), oscar2 = { ...oscar, sub: 'g-oscar-2' }, uid2 = uidOf(stub.provider, 'g-oscar-2');
  let oscarFirst;
  await t('계정 연결: begin(지금 계정 토큰 + auid + 다음 요청 키) → finish(더할 계정 토큰) — 목록에 둘, 더한 계정의 레코드는 생기지 않는다', async () => {
    oscarFirst = await wrapIssue(oscar, S1); assert.equal(oscarFirst.r.status, 200, j(oscarFirst.r.body));
    const x = await link(oscar, 'g-oscar-2'); assert.equal(x.r.status, 200, j(x.r.body));
    assert.deepEqual(x.r.body.logins.map((l) => [l.uid, l.email, l.primary === true]), [[oscar.uid.toString(), 'g-oscar@example.com', true], [uid2, 'g-oscar-2@example.com', false]]);
    assert.equal(await acctOf(uid2), null, '더한 계정의 레코드가 생겼다');
    assert.deepEqual((await acctOf(oscar.uid)).logins.map((l) => l.uid), [uid2]);
    assert.ok(!j(x.r.body).includes(oscar.auid.toString()), '응답에 auid 가 있다');
    assert.equal(oscarFirst.req.body.link_key, (await lk(oscar.s_u)).address, '발급 본문에 연결 열쇠의 주소');
    assert.equal('linkKey' in (await acctOf(oscar.uid)), false, '관리자 계정 표에 연결 열쇠를 싣지 않는다');
  });
  await t('연결한 계정으로 발급: 같은 계정·같은 슬롯·같은 C_u 로 200 이고 같은 PPID 로 로그인된다 — 응답의 logins 는 둘', async () => {
    const before = await acctOf(oscar.uid);
    const iss = await wrapIssue(oscar2, S1); assert.equal(iss.r.status, 200, j(iss.r.body));
    assert.deepEqual((await hasAcct(oscar2.sub)).r.body, { exists: true, backup: false }, 'has_account(2026-12-19): 연결한 로그인 계정도 그 신원의 계정이 있다');
    assert.equal(iss.cred.uid, oscar.uid.toString()); assert.equal(iss.cred.slot, oscarFirst.cred.slot); assert.equal(iss.cred.Cf_u, oscarFirst.cred.Cf_u);
    assert.deepEqual(iss.cred.logins.map((l) => l.uid), [oscar.uid.toString(), uid2]);
    const after = await acctOf(oscar.uid); assert.equal(after.activeCf_u, before.activeCf_u, 'C_u 가 바뀌었다'); assert.equal(after.id, 'g-oscar@example.com', '아이디(첫 계정의 이메일)가 바뀌었다');
    assert.equal(await acctOf(uid2), null);
    const a = await openUid(oscarFirst), b = await openUid(iss);
    assert.equal(a.PPID, b.PPID, '두 Google 계정의 PPID 가 다르다');
    // 개봉(M6): 그 로그인에 쓴 계정 하나 — 첫 계정의 로그인은 첫 uid, 더한 계정의 로그인은 그 uid
    assert.equal(a.uid, oscar.uid.toString()); assert.equal(b.uid, uid2);
    // 보안 검토 I-2: 관리자 기록에는 그 PPID 를 쓰는 신원(계정 표의 uid)이 따로 남는다 — 폐기는 그 값으로 한다
    assert.equal(b.identity, oscar.uid.toString()); assert.equal(a.identity, oscar.uid.toString());
  });
  await t('연결 거절: auid 가 틀리면 409 link_auid_mismatch, begin 없는 finish 는 409 link_not_started, 서명 목적을 바꿔 쓰면 400, 모양이 틀리면 400 link_bad', async () => {
    const pat = await person('g-pat'); assert.equal((await wrapIssue(pat, S1)).r.status, 200);
    // Google 계정만 가진 사람(다른 salt): 자기 계정에 붙이려 해도 auid 를 모르면 안 된다 — 남의 auid 로 자기 계정에 begin 해도 자기 계정의 auid 와 달라 거절
    let x = await link(oscar, 'g-new-1', { auid: pat.auid.toString() }); assert.equal(x.r.status, 409, j(x.r.body)); assert.equal(x.r.body.reason, 'link_auid_mismatch');
    x = await link(oscar, 'g-new-1', { bySub: 'g-pat' }); assert.equal(x.r.status, 409, j(x.r.body)); assert.equal(x.r.body.reason, 'link_auid_mismatch');
    x = await linkCall('g-new-1', { op: 'finish' }); assert.equal(x.r.status, 409, j(x.r.body)); assert.equal(x.r.body.reason, 'link_not_started');
    const k2 = await generateRequestKey(), next = await nextOf(k2);
    x = await linkCall('g-oscar', await beginReq(oscar, next), { digest: linkDigest({ op: 'finish' }, AUD) }); assert.equal(x.r.body.reason, 'wrapper_bad_signature', j(x.r.body));
    x = await linkCall('g-oscar', await beginReq(oscar, next), { digest: linkDigest({ op: 'begin', auid: oscar.auid.toString(), next: 'ab'.repeat(32) }, AUD) }); assert.equal(x.r.body.reason, 'wrapper_bad_signature', j(x.r.body));
    // 보안 검토 I-1: auid 를 알아도(브라우저 저장소·서버에 있는 값) 패스키(salt)가 없으면 안 된다 — 연결 열쇠의 서명이 없거나, 다른 salt 의 것이거나, 다른 next 에 한 것이면 409 link_salt_proof
    x = await linkCall('g-oscar', await beginReq(oscar, next, { salt: null })); assert.equal(x.r.status, 409, j(x.r.body)); assert.equal(x.r.body.reason, 'link_salt_proof');
    x = await linkCall('g-oscar', await beginReq(oscar, next, { salt: pat.s_u })); assert.equal(x.r.body.reason, 'link_salt_proof', j(x.r.body));
    x = await linkCall('g-oscar', { op: 'begin', auid: oscar.auid.toString(), next, _sign: (key) => signLinkProof(lk(oscar.s_u), { op: 'begin', next: 'cd'.repeat(32), key }, AUD) }); assert.equal(x.r.body.reason, 'link_salt_proof', j(x.r.body));
    // 다른 요청 키의 begin 에 한 서명은 통하지 않는다(서명은 그 요청에만 쓴다)
    x = await linkCall('g-oscar', { op: 'begin', auid: oscar.auid.toString(), next, _sign: async () => signLinkProof(lk(oscar.s_u), { op: 'begin', next, key: await nextOf(await generateRequestKey()) }, AUD) }); assert.equal(x.r.body.reason, 'link_salt_proof', j(x.r.body));
    x = await linkCall('g-oscar', { op: 'begin', auid: oscar.auid.toString(), next, _sign: (key) => signLinkProof(lk(oscar.s_u), { op: 'begin', next, key }, 'https://other.example') }); assert.equal(x.r.body.reason, 'link_salt_proof', j(x.r.body));
    x = await linkCall('g-new-1', { op: 'finish' }, { key: k2 }); assert.equal(x.r.body.reason, 'link_not_started', 'begin 이 거절됐는데 finish 가 됐다');
    for (const req of [{ op: 'begin', auid: oscar.auid.toString(), next: 'xyz' }, { op: 'begin', next }, { op: 'remove', auid: oscar.auid.toString() }, { op: 'merge' }]) {
      const r = await cia.post('/cia/wrapper/link', { id_token: 'x', pk_e: k2.pkE, sig: 'A'.repeat(86), ...req }); assert.equal(r.status, 400, j(req)); assert.equal(r.body.reason, 'link_bad', j(r.body));
    }
    // begin 의 토큰·요청 키로 finish 를 하지 못한다(다음 요청 키의 토큰이어야 한다), 같은 begin 토큰은 두 번 못 쓴다
    const b = await linkCall('g-oscar', await beginReq(oscar, next));
    assert.equal(b.r.status, 200, j(b.r.body));
    // 같은 next 의 대기분은 덮어쓰지 못한다(M-4) — 다른 신원이 같은 next 로 begin 해도 409 link_pending, 같은 토큰을 다시 써도 거절
    x = await linkCall('g-pat', await beginReq(pat, next)); assert.equal(x.r.status, 409, j(x.r.body)); assert.equal(x.r.body.reason, 'link_pending');
    x = await linkCall('g-oscar', await beginReq(oscar, await nextOf(await generateRequestKey())), { key: b.k, token: b.id_token }); assert.equal(x.r.body.reason, 'wrapper_token_used', j(x.r.body));
    x = await linkCall('g-new-1', { op: 'finish' }, { key: b.k }); assert.equal(x.r.body.reason, 'wrapper_token_used', j(x.r.body));   // begin 의 요청 키는 이미 썼다
    assert.deepEqual((await acctOf(oscar.uid)).logins.map((l) => l.uid), [uid2], '거절된 요청이 목록을 바꿨다');
  });
  await t('연결 거절: 자기 계정이 있는 Google 계정·다른 신원에 붙은 계정은 409 link_has_account, 이미 이 신원의 계정은 409 link_exists — 합치지 않는다', async () => {
    const pat = await person('g-pat');   // 앞 사례에서 계정을 만들었다(같은 sub → 같은 uid). salt 는 다르지만 이 사례는 pat 의 salt 를 쓰지 않는다
    let x = await link(oscar, 'g-pat'); assert.equal(x.r.status, 409, j(x.r.body)); assert.equal(x.r.body.reason, 'link_has_account');
    x = await link(oscar, 'g-oscar-2'); assert.equal(x.r.body.reason, 'link_exists', j(x.r.body));
    x = await link(oscar, 'g-oscar', { bySub: 'g-oscar-2' }); assert.equal(x.r.body.reason, 'link_exists', j(x.r.body));
    const rita = await person('g-rita'); assert.equal((await wrapIssue(rita, S1)).r.status, 200);
    x = await link(rita, 'g-oscar-2'); assert.equal(x.r.body.reason, 'link_has_account', j(x.r.body));
    assert.deepEqual((await acctOf(rita.uid)).logins, []); assert.ok((await acctOf(pat.uid)) !== null);
  });
  await t('떼기: 첫 계정은 409 link_primary, 모르는 uid 는 404, auid 가 틀리면 409 — 뗀 계정은 그 패스키로 다시 발급받지 못한다(409 auid_taken)', async () => {
    // 떼기의 link_sig 는 뗄 uid 와 그 요청의 요청 키(해시)에 묶인다(2026-11-29 M3)
    const rm = async (sub, uid, auid = oscar.auid.toString(), salt = oscar.s_u) => { const k = await generateRequestKey(); return linkCall(sub, { op: 'remove', auid, uid, ...(salt === null ? {} : { link_sig: await signLinkProof(lk(salt), { op: 'remove', uid, key: await nextOf(k) }, AUD) }) }, { key: k }); };
    let x = await rm('g-oscar-2', oscar.uid.toString()); assert.equal(x.r.status, 409, j(x.r.body)); assert.equal(x.r.body.reason, 'link_primary');
    x = await rm('g-oscar', '12345'); assert.equal(x.r.status, 404, j(x.r.body)); assert.equal(x.r.body.reason, 'link_unknown');
    x = await rm('g-oscar', uid2, (oscar.auid + 1n).toString()); assert.equal(x.r.body.reason, 'link_auid_mismatch', j(x.r.body));
    x = await linkCall('g-oscar', { op: 'remove', auid: oscar.auid.toString(), uid: uid2 }, { digest: linkDigest({ op: 'remove', auid: oscar.auid.toString(), uid: '12345' }, AUD) }); assert.equal(x.r.body.reason, 'wrapper_bad_signature', j(x.r.body));
    x = await rm('g-oscar', uid2, oscar.auid.toString(), null); assert.equal(x.r.body.reason, 'link_salt_proof', j(x.r.body));
    { const k = await generateRequestKey(); x = await linkCall('g-oscar', { op: 'remove', auid: oscar.auid.toString(), uid: uid2, link_sig: await signLinkProof(lk(oscar.s_u), { op: 'remove', uid: '12345', key: await nextOf(k) }, AUD) }, { key: k }); assert.equal(x.r.body.reason, 'link_salt_proof', '다른 uid 에 한 서명'); }
    // 다른 요청(다른 요청 키)에 한 서명은 통하지 않는다 — 한 번 본 떼기 서명을 Google 토큰만으로 다시 쓰지 못한다
    { const k1 = await generateRequestKey(), k2 = await generateRequestKey(); x = await linkCall('g-oscar', { op: 'remove', auid: oscar.auid.toString(), uid: uid2, link_sig: await signLinkProof(lk(oscar.s_u), { op: 'remove', uid: uid2, key: await nextOf(k1) }, AUD) }, { key: k2 }); assert.equal(x.r.body.reason, 'link_salt_proof', '다른 요청 키에 한 서명'); }
    // I-3: 뗄 계정(g-oscar-2)이 해 둔 begin 은 떼는 순간 없어진다 — 그 뒤의 finish 는 409 link_not_started
    const kPend = await generateRequestKey(); { const b = await linkCall('g-oscar-2', await beginReq(oscar, await nextOf(kPend))); assert.equal(b.r.status, 200, j(b.r.body)); }
    assert.deepEqual((await acctOf(oscar.uid)).logins.map((l) => l.uid), [uid2]);
    x = await rm('g-oscar-2', uid2); assert.equal(x.r.status, 200, j(x.r.body)); assert.deepEqual(x.r.body.logins.map((l) => l.uid), [oscar.uid.toString()]);
    { const f = await linkCall('g-late', { op: 'finish' }, { key: kPend }); assert.equal(f.r.status, 409, j(f.r.body)); assert.equal(f.r.body.reason, 'link_not_started'); assert.deepEqual((await acctOf(oscar.uid)).logins, []); }
    const iss = await wrapIssue(oscar2, S1); assert.equal(iss.r.status, 409, j(iss.r.body)); assert.equal(iss.r.body.reason, 'auid_taken');
    assert.equal(await acctOf(uid2), null);
    // 뗀 뒤에도 지난 로그인의 기록은 남는다 — 첫 계정은 계속 된다
    assert.equal((await wrapIssue(oscar, S1)).r.status, 200);
  });
  await t('계정 폐기는 신원 전체다(M7): 연결한 계정의 토큰으로 "내 계정 폐기" → 첫 계정도 연결한 계정도 발급 거절(403 account_disabled)', async () => {
    const x = await link(oscar, 'g-oscar-3'); assert.equal(x.r.status, 200, j(x.r.body));
    const k = await generateRequestKey();
    const id_token = await stub.mint({ sub: 'g-oscar-3', nonce: await wrapperNonce(k.pkE), extra: {} });
    // 보안 검토 M-3: 브라우저가 폐기하려는 신원(owner)을 실으면 토큰의 신원과 같아야 한다 — 다르면 409 이고 토큰은 남는다(같은 토큰으로 맞는 owner 를 다시 낼 수 있다)
    const rita = uidOf(stub.provider, 'g-rita');
    const sigR = await signDigest(k.privateKey, revokeDigest({ scope: 'account' }, AUD));
    const wrong = await cia.post('/cia/account/self_revoke', { id_token, pk_e: k.pkE, sig: sigR, owner: rita }); assert.equal(wrong.status, 409, j(wrong.body)); assert.equal(wrong.body.reason, 'wrapper_account_mismatch');
    assert.equal((await acctOf(oscar.uid)).disabled, false); assert.equal((await acctOf(rita)).disabled, false);
    const r = await cia.post('/cia/account/self_revoke', { id_token, pk_e: k.pkE, sig: sigR, owner: oscar.uid.toString() });
    assert.equal(r.status, 200, j(r.body)); assert.equal((await acctOf(oscar.uid)).disabled, true);
    for (const who of [oscar, { ...oscar, sub: 'g-oscar-3' }]) { const iss = await wrapIssue(who, S1); assert.equal(iss.r.status, 403, j(iss.r.body)); assert.equal(iss.r.body.reason, 'account_disabled'); }
    const y = await link(oscar, 'g-oscar-4'); assert.equal(y.r.status, 403, j(y.r.body)); assert.equal(y.r.body.reason, 'account_disabled');
  });
  await t('한도: 첫 계정 말고 4개까지 — 다섯 번째 begin 은 409 link_limit', async () => {
    const quinn = await person('g-quinn'); assert.equal((await wrapIssue(quinn, S1)).r.status, 200);
    for (let i = 1; i <= 4; i++) assert.equal((await link(quinn, `g-quinn-${i}`)).r.status, 200, `연결 ${i}`);
    const x = await link(quinn, 'g-quinn-5'); assert.equal(x.r.status, 409, j(x.r.body)); assert.equal(x.r.body.reason, 'link_limit');
    assert.equal((await acctOf(quinn.uid)).logins.length, 4);
  });
  // ---- 보관 사본(스펙 2026-11-26 profile-vault) ----
  // 보관 사본(스펙 profile-vault, 2026-11-28): 읽기·쓰기 모두 연결 열쇠(salt 에서 유도)의 서명 — Google 토큰이 없다. 한 경로(POST /cia/wrapper/vault)의 op get·put·clear.
  const VAULT = '/cia/wrapper/vault';
  /** 그 사람의 패스키(salt)로 서명한 사본 요청. s_u 를 바꾸면 다른 열쇠로 서명한다. put 은 임시 사본 { profile, attrs, t } 를 잠가 싣는다. */
  const vreq = async (who, op, { ts = String(Date.now()), s_u = who.s_u, profile = null, mut = null } = {}) => {
    const auid = who.auid.toString();
    const ct = op === 'put' ? await sealDraft({ key: await ck(who.s_u), auid, data: { v: 1, profile, attrs: who.attrs.map(String), t: Number(ts) } }) : undefined;
    const body = { op, auid, ts, ...(ct ? { ct } : {}), link_sig: await signLinkProof(lk(s_u), op === 'put' ? { op: 'vault-put', auid, hash: await draftHash(ct), ts } : { op: `vault-${op}`, auid, ts }, AUD) };
    if (mut) mut(body);
    return { body, ct };
  };
  const vget = async (who) => cia.post(VAULT, (await vreq(who, 'get')).body);
  const vrefuse = async (body, status, reason) => { const x = await cia.post(VAULT, body); assert.equal(x.status, status, j(x.body)); assert.equal(x.body.reason, reason, j(x.body)); return x.body; };
  await t('보관 사본 — 읽기: 발급에 실은 암호문을 계정에 두고, 그 패스키의 서명에만 돌려준다(Google 토큰 없음) — 서버는 열지 못한다; 없는 계정·다른 salt·다른 auid·10분 넘게 어긋난 시각·다른 목적의 서명·폐기된 계정은 받지 못한다', async () => {
    const sam = await person('g-sam'), auid = sam.auid.toString();
    const data = { v: 1, uid: sam.uid.toString(), profile: { birthYear: '1990', country: 'KR' }, attrs: sam.attrs.map(String), blind_u: sam.blind_u.toString(), t: Date.now() };
    const ct = await sealVault({ key: await ck(sam.s_u), auid, data });
    // 계정이 없으면 거절(폐기·다른 열쇠와 같은 답 — 서명 없이는 계정이 있는지 알려 주지 않는다). 모양이 틀린 사본은 400, 서명한 뒤 사본을 바꾼 발급은 거절
    await vrefuse((await vreq(sam, 'get')).body, 409, 'vault_refused');
    { const x = await wrapIssue(sam, S1, { mutate: (b) => { b.vault = 'short'; } }); assert.equal(x.r.status, 400, j(x.r.body)); assert.equal(x.r.body.reason, 'vault_bad'); }
    { const x = await wrapIssue(sam, S1, { vault: ct, mutate: (b) => { b.vault = `${ct.slice(0, -2)}AA`; } }); assert.equal(x.r.body.reason, 'wrapper_bad_signature', j(x.r.body)); }
    assert.equal(await acctOf(sam.uid), null, '거절된 발급이 계정을 만들었다');
    const iss = await wrapIssue(sam, S1, { vault: ct }); assert.equal(iss.r.status, 200, j(iss.r.body));
    assert.ok(!j(await acctOf(sam.uid)).includes(ct), '관리자 계정 표에 사본이 보인다'); assert.ok(!j(iss.r.body).includes(ct), '발급 응답에 사본이 있다');
    // 읽기: 요청에 토큰이 없다. 같은 요청을 다시 보내도 같은 답이다(상태를 바꾸지 않는다)
    const q = await vreq(sam, 'get'); assert.deepEqual(Object.keys(q.body).sort(), ['auid', 'link_sig', 'op', 'ts']);
    const g = await cia.post(VAULT, q.body); assert.equal(g.status, 200, j(g.body)); assert.equal(g.body.ct, ct); assert.equal(g.body.slot, iss.cred.slot); assert.equal(g.body.draft, null);
    assert.deepEqual((await cia.post(VAULT, q.body)).body, g.body);
    assert.deepEqual(await openVault({ key: await ck(sam.s_u), auid, ct: g.body.ct }), data);
    assert.equal(await openVault({ key: await ck(sam.s_u + 1n), auid, ct }), null, '다른 salt 로 열렸다');
    // 거절: 다른 salt 의 열쇠 · 서명한 뒤 auid·시각을 바꿈 · 다른 목적(지우기·계정 연결)의 서명 — 모두 같은 답. 시각이 10분 넘게 어긋나면 낡았다. 모양이 틀리면 400
    for (const body of [(await vreq(sam, 'get', { s_u: sam.s_u + 1n })).body, (await vreq(sam, 'get', { mut: (b) => { b.auid = (sam.auid + 1n).toString(); } })).body,
      (await vreq(sam, 'get', { mut: (b) => { b.ts = String(Number(b.ts) + 1); } })).body, { ...(await vreq(sam, 'clear')).body, op: 'get' },
      { ...(await vreq(sam, 'get')).body, link_sig: await signLinkProof(lk(sam.s_u), { op: 'remove', uid: '1', key: 'a'.repeat(64) }, AUD) }]) assert.ok(!j(await vrefuse(body, 409, 'vault_refused')).includes(ct));
    for (const off of [-11 * 60_000, 11 * 60_000]) await vrefuse((await vreq(sam, 'get', { ts: String(Date.now() + off) })).body, 409, 'vault_stale');
    for (const mut of [(b) => { b.op = 'read'; }, (b) => { delete b.op; }, (b) => { b.ts = 'soon'; }, (b) => { b.ts = Number(b.ts); }, (b) => { delete b.link_sig; }, (b) => { b.auid = 'x'; }, (b) => { b.ct = ct; }]) await vrefuse((await vreq(sam, 'get', { mut })).body, 400, 'vault_bad');
    // 사본 없이 발급하면 앞의 사본이 남고, 새 사본을 실으면 바뀐다
    assert.equal((await wrapIssue(sam, S1)).r.status, 200); assert.equal((await vget(sam)).body.ct, ct);
    const ct2 = await sealVault({ key: await ck(sam.s_u), auid, data: { ...data, profile: { birthYear: '1990', country: 'JP' } } });
    assert.equal((await wrapIssue(sam, S1, { vault: ct2 })).r.status, 200); assert.equal((await vget(sam)).body.ct, ct2);
    // 폐기된 계정의 사본은 내주지 않는다
    assert.equal((await cia.adminPost('/cia/revoke', { uid: sam.uid.toString(), scope: 'account' })).status, 200);
    await vrefuse((await vreq(sam, 'get')).body, 409, 'vault_refused');
  });
  await t('보관 사본 — 임시 사본(저장만 한 속성): put 으로 올리면 읽기에 draft 로 함께 온다 — 다른 열쇠·서명 뒤 바꾼 암호문은 거절, 다시 보낸 요청·어긋난 시각은 낡았다고 거절(min_ts); clear·발급 뒤에는 없고 옛 요청은 되살지 않는다; 사본이 없는 계정에는 두지 않는다', async () => {
    const dana = await person('g-dana'), auid = dana.auid.toString(), P = { birthYear: '1990', country: 'US' };
    await vrefuse((await vreq(dana, 'put', { profile: P })).body, 409, 'vault_refused'); assert.equal(await acctOf(dana.uid), null);
    const vct = await sealVault({ key: await ck(dana.s_u), auid, data: { v: 1, uid: dana.uid.toString(), profile: { birthYear: '1990', country: 'KR' }, attrs: dana.attrs.map(String), blind_u: dana.blind_u.toString(), t: Date.now() } });
    assert.equal((await wrapIssue(dana, S1, { vault: vct })).r.status, 200);
    assert.equal((await vget(dana)).body.draft, null, '올리기 전에 임시 사본이 있다');
    // 시각: 서버 시각에서 10분 넘게 어긋나면 낡았다(아직 받은 요청이 없어 기준은 0 이다 — 이 거절은 시각 차 때문이다)
    for (const off of [-11 * 60_000, 11 * 60_000]) assert.equal((await vrefuse((await vreq(dana, 'put', { profile: P, ts: String(Date.now() + off) })).body, 409, 'vault_stale')).min_ts, '0');
    // 올리기 → 읽기에 draft 로 온다(사본은 그대로). 서버 시각이 붙는다
    const d1 = await vreq(dana, 'put', { profile: { birthYear: '1990', country: 'JP' } });
    { const x = await cia.post(VAULT, d1.body); assert.equal(x.status, 200, j(x.body)); assert.equal(x.body.ok, true); assert.ok(!Number.isNaN(Date.parse(x.body.at))); }
    { const g = (await vget(dana)).body; assert.equal(g.ct, vct); assert.equal(g.draft.ct, d1.ct); assert.ok(Date.parse(g.draft.at) >= Date.parse(g.at), j([g.at, g.draft.at])); }
    { const o = await openDraft({ key: await ck(dana.s_u), auid, ct: d1.ct }); assert.deepEqual(o.profile, { birthYear: '1990', country: 'JP' }); assert.equal(o.t, Number(d1.body.ts)); }
    // 사본과 임시 사본은 서로의 자리에서 열리지 않고, 다른 salt·다른 auid 로도 열리지 않는다
    assert.equal(await openVault({ key: await ck(dana.s_u), auid, ct: d1.ct }), null); assert.equal(await openDraft({ key: await ck(dana.s_u), auid, ct: vct }), null);
    assert.equal(await openDraft({ key: await ck(dana.s_u + 1n), auid, ct: d1.ct }), null); assert.equal(await openDraft({ key: await ck(dana.s_u), auid: (dana.auid + 1n).toString(), ct: d1.ct }), null);
    assert.ok(!j(await acctOf(dana.uid)).includes(d1.ct), '관리자 계정 표에 임시 사본이 보인다');
    // 같은 요청 다시: 낡았다 — 다시 보낼 기준(min_ts)을 알려 준다(서명이 맞는 요청에만)
    assert.equal((await vrefuse(d1.body, 409, 'vault_stale')).min_ts, d1.body.ts);
    // 서명자가 그 계정의 열쇠가 아니다: 다른 salt 의 열쇠 · 서명한 뒤 암호문·시각을 바꿈 · 읽기·지우기 서명을 올리기에 씀 — 모두 같은 답이고 min_ts 를 주지 않는다
    for (const body of [(await vreq(dana, 'put', { profile: P, s_u: dana.s_u + 1n })).body, { ...(await vreq(dana, 'put', { profile: P })).body, ct: (await vreq(dana, 'put', { profile: { birthYear: '1991', country: 'US' } })).ct },
      (await vreq(dana, 'put', { profile: P, mut: (b) => { b.ts = String(Number(b.ts) + 1); } })).body, { ...(await vreq(dana, 'put', { profile: P })).body, link_sig: (await vreq(dana, 'clear')).body.link_sig },
      { ...(await vreq(dana, 'clear')).body, link_sig: (await vreq(dana, 'get')).body.link_sig }]) assert.equal((await vrefuse(body, 409, 'vault_refused')).min_ts, undefined);
    for (const mut of [(b) => { b.ct = 'short'; }, (b) => { delete b.ct; }]) await vrefuse((await vreq(dana, 'put', { profile: P, mut })).body, 400, 'vault_bad');
    assert.equal((await vget(dana)).body.draft.ct, d1.ct, '거절된 요청이 임시 사본을 바꿨다');
    // 더 새 요청이 덮는다
    await new Promise((r) => setTimeout(r, 5));
    const d2 = await vreq(dana, 'put', { profile: { birthYear: '1991', country: 'JP' } });
    assert.equal((await cia.post(VAULT, d2.body)).status, 200); assert.equal((await vget(dana)).body.draft.ct, d2.ct);
    // 지우기(저장한 값이 등록된 값과 같을 때 브라우저가 보낸다): 없어지고, 그 앞의 올리기(d2)를 다시 보내도 되살지 않는다
    await new Promise((r) => setTimeout(r, 5));
    { const x = await cia.post(VAULT, (await vreq(dana, 'clear')).body); assert.equal(x.status, 200, j(x.body)); assert.equal(x.body.at, null); }
    assert.equal((await vget(dana)).body.draft, null, '지웠는데 남았다'); await vrefuse(d2.body, 409, 'vault_stale'); assert.equal((await vget(dana)).body.draft, null);
    // 발급이 받아들여지면 지워진다 — 그 뒤 옛 요청을 다시 보내도 되살지 않는다
    await new Promise((r) => setTimeout(r, 5));
    const d3 = await vreq(dana, 'put', { profile: { birthYear: '1992', country: 'JP' } });
    assert.equal((await cia.post(VAULT, d3.body)).status, 200); assert.equal((await vget(dana)).body.draft.ct, d3.ct);
    assert.equal((await wrapIssue(dana, S1, { vault: vct })).r.status, 200);
    assert.equal((await vget(dana)).body.draft, null, '발급 뒤에도 임시 사본이 남았다');
    await vrefuse(d3.body, 409, 'vault_stale'); assert.equal((await vget(dana)).body.draft, null);
    // 사본이 없는 계정(사본 없이 발급만 한 계정)에는 두지 않는다 — 브라우저가 쓰지 못할 값을 "올렸다" 고 하지 않게. 읽기·지우기는 받는다
    const noel = await person('g-noel'); assert.equal((await wrapIssue(noel, S1)).r.status, 200);
    await vrefuse((await vreq(noel, 'put', { profile: P })).body, 409, 'vault_empty');
    { const g = await vget(noel); assert.equal(g.status, 200); assert.equal(g.body.ct, null); assert.equal(g.body.draft, null); }
    assert.equal((await cia.post(VAULT, (await vreq(noel, 'clear')).body)).status, 200);
    // 폐기된 계정에는 올리지도 지우지도 못한다(없는 계정과 같은 답)
    assert.equal((await cia.adminPost('/cia/revoke', { uid: dana.uid.toString(), scope: 'account' })).status, 200);
    await new Promise((r) => setTimeout(r, 5));
    await vrefuse((await vreq(dana, 'put', { profile: { birthYear: '1992', country: 'KR' } })).body, 409, 'vault_refused'); await vrefuse((await vreq(dana, 'clear')).body, 409, 'vault_refused');
  });
  // ---- 속성 저장의 은퇴(스펙 2026-12-11 attr-save-retires-credential §4): 사본 경로의 op 'retire' — 임시 사본 + 지금 자격증명을 내려 슬롯을 비우고 바로 게시 ----
  /** 그 사람의 패스키로 서명한 은퇴 요청. prev = 내릴 자격증명의 Cf_u(10진). 서명은 { op: 'vault-retire', auid, hash, prev, ts } — 몸의 서명 칸은 sig. */
  const vretire = async (who, { prev, ts = String(Date.now()), s_u = who.s_u, profile = { birthYear: '1991', country: 'JP' }, mut = null } = {}) => {
    const auid = who.auid.toString(), p = String(prev);
    const ct = await sealDraft({ key: await ck(who.s_u), auid, data: { v: 1, profile, attrs: who.attrs.map(String), t: Number(ts) } });
    const body = { op: 'retire', auid, ct, prev: p, ts, sig: await signLinkProof(lk(s_u), { op: 'vault-retire', auid, hash: await draftHash(ct), prev: p, ts }, AUD) };
    if (mut) mut(body);
    return { body, ct };
  };
  const logC = new ethers.Contract(cia.logAddress, MODE3_LOG_ABI, provider);
  const chainNow = async () => ({ root: BigInt(await logC.regRoot()).toString(), epoch: Number(await logC.epoch()) });
  /** 그 슬롯을 0 으로 실은 가장 마지막 epoch(체인의 SlotUpdated) — 답의 epoch 는 이것 이상이다(리뷰 M-3: 답하는 순간의 마지막 게시, 은퇴를 실은 게시보다 늦을 수 있다) */
  const zeroedAt = async (slot) => Math.max(-1, ...(await logC.queryFilter(logC.filters.SlotUpdated(), 0, 'latest')).filter((e) => Number(e.args.index) === slot && BigInt(e.args.leaf) === 0n).map((e) => Number(e.args.epoch)));
  const regNow = async () => { const s = (await cia.get('/cia/state')).body; return { epoch: s.epoch, regRoot: s.regRoot, pendingSlots: s.pendingSlots }; };
  const tick = () => new Promise((r) => setTimeout(r, 5));
  /** 사본을 실어 로그인한 사람 — { who, cf(지금 자격증명의 Cf_u), vct } */
  const vaultUser = async (sub) => {
    const who = await person(sub), auid = who.auid.toString();
    const vct = await sealVault({ key: await ck(who.s_u), auid, data: { v: 1, uid: who.uid.toString(), profile: { birthYear: '1990', country: 'KR' }, attrs: who.attrs.map(String), blind_u: who.blind_u.toString(), t: Date.now() } });
    const iss = await wrapIssue(who, S1, { vault: vct }); assert.equal(iss.r.status, 200, j(iss.r.body));
    return { who, cf: iss.cred.Cf_u, vct, slot: iss.cred.slot };
  };
  await t('속성 저장의 은퇴(retire): prev 가 지금 자격증명이 아니면 409 cred_changed(아무것도 안 바뀜) — 맞으면 임시 사본을 두고 자격증명을 내려 슬롯을 비우고 게시가 블록에 실린 뒤 답한다(epoch +1·root 바뀜·체인과 같음); 같은 요청 다시는 낡았다; 내려간 계정은 retired:false(게시 없음); 그 뒤 로그인이 새 자격증명을 올리고 임시 사본을 지운다', async () => {
    const { who: rita, cf, vct, slot } = await vaultUser('g-retire-rita');
    const s0 = await regNow(), c0 = await chainNow();
    assert.equal(c0.root, s0.regRoot, '전제: 체인과 로컬 등록부가 같다'); assert.equal(s0.pendingSlots, 0);
    // prev 가 다르다(다른 기기가 먼저 바꿨다): 임시 사본·draftTs·등록부 모두 그대로
    const wrong = await vretire(rita, { prev: BigInt(cf) + 1n });
    await vrefuse(wrong.body, 409, 'cred_changed');
    assert.deepEqual(await regNow(), s0); assert.deepEqual(await chainNow(), c0);
    { const a = await acctOf(rita.uid); assert.equal(a.activeCf_u, cf); assert.notEqual(a.registryLeaf, '0'); }
    assert.equal((await vget(rita)).body.draft, null, '거절된 은퇴가 임시 사본을 남겼다');
    // 맞는 은퇴 — 거절된 요청보다 이른 ts 로도 받아진다(거절이 draftTs 를 올리지 않았다)
    const good = await vretire(rita, { prev: cf, ts: String(Number(wrong.body.ts) - 1) });
    const r = await cia.post(VAULT, good.body);
    assert.equal(r.status, 200, j(r.body));
    assert.deepEqual(Object.keys(r.body).sort(), ['at', 'epoch', 'ok', 'regRoot', 'retired']);
    assert.equal(r.body.ok, true); assert.equal(r.body.retired, true); assert.ok(!Number.isNaN(Date.parse(r.body.at)));
    assert.equal(r.body.epoch, String(s0.epoch + 1)); assert.match(r.body.regRoot, /^[0-9]+$/); assert.notEqual(r.body.regRoot, s0.regRoot);
    // 답한 값 = 게시된 값(체인) = 로컬 등록부, 백로그 없음
    assert.deepEqual(await chainNow(), { root: r.body.regRoot, epoch: s0.epoch + 1 });
    assert.deepEqual(await regNow(), { epoch: s0.epoch + 1, regRoot: r.body.regRoot, pendingSlots: 0 });
    assert.deepEqual((await logC.queryFilter(logC.filters.SlotUpdated(BigInt(s0.epoch + 1)), 0, 'latest')).map((e) => [Number(e.args.index), BigInt(e.args.leaf)]), [[slot, 0n]], '이번 게시 = 그 슬롯을 0 으로');
    { const a = await acctOf(rita.uid); assert.equal(a.activeCf_u, null); assert.equal(a.registryLeaf, '0'); assert.equal(a.slot, slot); assert.equal(a.disabled, false); }
    { const g = (await vget(rita)).body; assert.equal(g.ct, vct, '사본이 바뀌었다'); assert.equal(g.draft.ct, good.ct); }
    // 같은 요청 다시: put 과 같은 재생 거절, 게시 없음
    assert.equal((await vrefuse(good.body, 409, 'vault_stale')).min_ts, good.body.ts);
    assert.equal((await regNow()).epoch, s0.epoch + 1);
    // 이미 내려간 계정: 임시 사본만 바꾸고 retired:false — epoch·root 그대로
    await tick();
    const late = await vretire(rita, { prev: cf, profile: { birthYear: '1991', country: 'US' } });
    const r2 = await cia.post(VAULT, late.body);
    assert.equal(r2.status, 200, j(r2.body)); assert.deepEqual(Object.keys(r2.body).sort(), ['at', 'ok', 'retired']); assert.equal(r2.body.retired, false);
    assert.deepEqual(await regNow(), { epoch: s0.epoch + 1, regRoot: r.body.regRoot, pendingSlots: 0 });
    assert.equal((await vget(rita)).body.draft.ct, late.ct);
    // 내린 자격증명으로는 다시 로그인하지 못한다(지금 규칙) — 새 자격증명(새 blind_u)의 로그인이 슬롯을 채워 게시하고 임시 사본을 지운다
    { const old = await wrapIssue(rita, S1, { vault: vct }); assert.equal(old.r.status, 409, j(old.r.body)); assert.equal(old.r.body.reason, 'cred_revoked'); }
    const re = await wrapIssue(rita, S1, { blind_u: randomScalar(), vault: vct });
    assert.equal(re.r.status, 200, j(re.r.body)); assert.equal(re.cred.published, true); assert.notEqual(re.cred.Cf_u, cf); assert.equal(re.cred.slot, slot);
    { const a = await acctOf(rita.uid); assert.equal(a.activeCf_u, re.cred.Cf_u); assert.notEqual(a.registryLeaf, '0'); }
    { const n = await regNow(); assert.equal(n.epoch, s0.epoch + 2); assert.equal(n.pendingSlots, 0); assert.deepEqual(await chainNow(), { root: n.regRoot, epoch: n.epoch }); }
    assert.equal((await vget(rita)).body.draft, null, '로그인 뒤에도 임시 사본이 남았다');
  });
  await t('속성 저장의 은퇴 — 거절은 put 과 같다: 다른 열쇠·다른 계정의 연결 열쇠·서명 뒤 바꾼 prev·put 의 서명은 vault_refused, 어긋난 시각은 vault_stale, 큰 ct·prev 없음은 vault_bad, 사본 없는 계정은 vault_empty, 폐기된 계정은 vault_refused — 등록부·자격증명은 그대로', async () => {
    const { who: tom, cf } = await vaultUser('g-retire-tom'), { who: uma } = await vaultUser('g-retire-uma');
    const s0 = await regNow();
    for (const body of [(await vretire(tom, { prev: cf, s_u: tom.s_u + 1n })).body, (await vretire(tom, { prev: cf, s_u: uma.s_u })).body,
      (await vretire(tom, { prev: cf, mut: (b) => { b.prev = (BigInt(cf) + 1n).toString(); } })).body,
      (await vretire(tom, { prev: cf, mut: (b) => { b.ts = String(Number(b.ts) + 1); } })).body,
      { ...(await vretire(tom, { prev: cf })).body, sig: (await vreq(tom, 'put', { profile: { birthYear: '1991', country: 'JP' } })).body.link_sig }]) assert.equal((await vrefuse(body, 409, 'vault_refused')).min_ts, undefined);
    for (const off of [-11 * 60_000, 11 * 60_000]) await vrefuse((await vretire(tom, { prev: cf, ts: String(Date.now() + off) })).body, 409, 'vault_stale');
    for (const mut of [(b) => { b.ct = 'A'.repeat(4097); }, (b) => { delete b.ct; }, (b) => { delete b.prev; }, (b) => { b.prev = '0x1'; }, (b) => { b.prev = Number(b.prev); }, (b) => { delete b.sig; }, (b) => { b.ts = Number(b.ts); }]) await vrefuse((await vretire(tom, { prev: cf, mut })).body, 400, 'vault_bad');
    assert.deepEqual(await regNow(), s0); assert.equal((await acctOf(tom.uid)).activeCf_u, cf); assert.equal((await vget(tom)).body.draft, null);
    // 사본 없이 로그인한 계정: put 처럼 vault_empty(살아 있는 자격증명이 있어도 내리지 않는다)
    const noah = await person('g-retire-noah'), ni = await wrapIssue(noah, S1); assert.equal(ni.r.status, 200, j(ni.r.body));
    const sn = await regNow();
    await vrefuse((await vretire(noah, { prev: ni.cred.Cf_u })).body, 409, 'vault_empty');
    assert.equal((await acctOf(noah.uid)).activeCf_u, ni.cred.Cf_u); assert.deepEqual(await regNow(), sn);
    // 폐기된 계정: vault_refused
    assert.equal((await cia.adminPost('/cia/revoke', { uid: tom.uid.toString(), scope: 'account' })).status, 200);
    const s1 = await regNow(); await tick();
    await vrefuse((await vretire(tom, { prev: cf })).body, 409, 'vault_refused');
    assert.deepEqual(await regNow(), s1);
  });
  await t('속성 저장의 은퇴 — 동시에: 같은 계정의 은퇴 둘은 차례로(내리는 것은 하나, 게시 하나) · 은퇴와 새 자격증명의 로그인이 겹치면 로그인이 이기고(은퇴는 200 이거나 409 cred_changed) 끝에는 살아 있는 자격증명이 하나·등록부가 체인과 같다', async () => {
    const { who: wes, cf, slot: wslot } = await vaultUser('g-retire-wes');
    const s0 = await regNow(), t0 = Date.now();
    const [a, b] = await Promise.all([vretire(wes, { prev: cf, ts: String(t0) }), vretire(wes, { prev: cf, ts: String(t0 + 1) })].map(async (p) => cia.post(VAULT, (await p).body)));
    const got = [a, b].map((x) => (x.status === 200 ? `200:${x.body.retired}` : `${x.status}:${x.body.reason}`)).sort();
    assert.ok(j(got) === j(['200:false', '200:true']) || j(got) === j(['200:true', '409:vault_stale']), j(got));
    assert.deepEqual(await regNow(), { epoch: s0.epoch + 1, regRoot: (await chainNow()).root, pendingSlots: 0 });
    // 답의 epoch·regRoot = 은퇴가 반영된, 답하는 순간의 마지막 게시(리뷰 M-3) — 은퇴를 실은 게시 이상, 체인 이하
    { const ok = [a, b].find((x) => x.body?.retired === true).body; assert.ok(Number(ok.epoch) >= await zeroedAt(wslot) && Number(ok.epoch) <= (await chainNow()).epoch, j(ok)); }
    const { who: xia, cf: cx } = await vaultUser('g-retire-xia');
    const [rr, li] = await Promise.all([(async () => cia.post(VAULT, (await vretire(xia, { prev: cx })).body))(), wrapIssue(xia, S1, { blind_u: randomScalar() })]);
    assert.equal(li.r.status, 200, j(li.r.body));
    assert.ok(rr.status === 200 ? rr.body.retired === true : rr.status === 409 && rr.body.reason === 'cred_changed', j(rr.body));
    const ax = await acctOf(xia.uid); assert.equal(ax.activeCf_u, li.cred.Cf_u); assert.notEqual(ax.registryLeaf, '0');
    const n = await regNow(); assert.equal(n.pendingSlots, 0); assert.deepEqual(await chainNow(), { root: n.regRoot, epoch: n.epoch });
  });
  await t('속성 저장의 은퇴 — 게시가 실패하면(이 IdP 의 게시 키에 가스가 없다) 503 publish_failed: 자격증명·슬롯·백로그·체인·임시 사본·draftTs 가 요청 전과 같다; 가스를 돌려주면 같은 요청이 받아진다', async () => {
    const { who: vera, cf } = await vaultUser('g-retire-vera');
    const d0 = await vreq(vera, 'put', { profile: { birthYear: '1990', country: 'US' } }); assert.equal((await cia.post(VAULT, d0.body)).status, 200);
    await tick();
    const s0 = await regNow(), c0 = await chainNow(), a0 = await acctOf(vera.uid);
    const req = await vretire(vera, { prev: cf });
    const bal = await provider.getBalance(cia.ethAddress);
    let r;
    await provider.send('hardhat_setBalance', [cia.ethAddress, '0x0']);
    try { r = await cia.post(VAULT, req.body); } finally { await provider.send('hardhat_setBalance', [cia.ethAddress, `0x${bal.toString(16)}`]); }
    assert.equal(r.status, 503, j(r.body)); assert.equal(r.body.reason, 'publish_failed');
    assert.deepEqual(await regNow(), s0); assert.deepEqual(await chainNow(), c0);
    { const a = await acctOf(vera.uid); assert.equal(a.activeCf_u, cf); assert.equal(a.registryLeaf, a0.registryLeaf); assert.equal(a.slot, a0.slot); }
    assert.equal((await vget(vera)).body.draft.ct, d0.ct, '실패한 은퇴가 임시 사본을 바꿨다');
    // draftTs 도 되돌렸다 — 같은 요청(같은 ts)이 이번에는 받아진다. 실패한 게시가 서명한 epoch 는 다시 쓰지 않는다(건너뛴다)
    const r2 = await cia.post(VAULT, req.body);
    assert.equal(r2.status, 200, j(r2.body)); assert.equal(r2.body.retired, true);
    assert.ok(Number(r2.body.epoch) > s0.epoch, j(r2.body)); assert.deepEqual(await chainNow(), { root: r2.body.regRoot, epoch: Number(r2.body.epoch) });
    assert.equal((await acctOf(vera.uid)).activeCf_u, null); assert.equal((await vget(vera)).body.draft.ct, req.ct);
  });
  // 2026-12-15(후속 검토 I-1): 게시 거래가 상한(여기서는 4초) 안에 실리지 않았지만 풀에 남아 나중에 실린다 — 그전에는 "실리지 않았다" 로 보고 은퇴를 되돌려 503 publish_failed("아무것도 바뀌지 않았다")를
  // 답한 뒤 그 거래가 실려, 체인의 슬롯은 0 인데 zkIdP 는 자격증명이 살아 있다고 알았다. 이제 되돌리지 않고 은퇴로 답한다(그 거래의 epoch) — 실리면 체인 = zkIdP
  await t('속성 저장의 은퇴 — 게시 거래가 상한을 넘겨 풀에 있다가 늦게 실리면: 되돌리지 않고 200 retired:true(pending, 그 거래의 epoch) — 실린 뒤 체인의 슬롯 0 = zkIdP 의 계정(자격증명 없음·리프 0), 다음 게시가 맞춘다', async () => {
    const { who: lia, cf, slot } = await vaultUser('g-retire-late');
    const s0 = await regNow(), c0 = await chainNow();
    const req = await vretire(lia, { prev: cf });
    const m0 = rpcRelay.lateMined.length;
    rpcRelay.lateMineTo = cia.logAddress.toLowerCase(); rpcRelay.lateMineMs = 7000;
    const r = await cia.post(VAULT, req.body);
    assert.equal(rpcRelay.lateMineTo, null, '전제: 게시 거래를 늦게 실리게 했다'); assert.equal(rpcRelay.lateMined.length, m0, '전제: 답할 때 그 거래는 아직 실리지 않았다');
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.retired, true, j(r.body)); assert.equal(r.body.pending, true, j(r.body));
    assert.ok(Number(r.body.epoch) > Math.max(c0.epoch, s0.epoch), j(r.body));
    { const a = await acctOf(lia.uid); assert.equal(a.activeCf_u, null, '아직 실리지 않은 게시의 은퇴를 되돌렸다'); assert.equal(a.registryLeaf, '0'); }
    for (let i = 0; i < 100 && rpcRelay.lateMined.length === m0; i++) await new Promise((ok) => setTimeout(ok, 100));
    assert.equal(rpcRelay.lateMined.length, m0 + 1, '전제: 그 거래가 늦게 실렸다');
    const c1 = await chainNow(); assert.equal(c1.epoch, Number(r.body.epoch), '늦게 실린 거래의 epoch 가 답과 다르다'); assert.equal(c1.root, r.body.regRoot, '늦게 실린 root 가 답과 다르다');
    assert.deepEqual((await logC.queryFilter(logC.filters.SlotUpdated(BigInt(c1.epoch)), 0, 'latest')).map((e) => [Number(e.args.index), BigInt(e.args.leaf)]), [[slot, 0n]]);
    { const a = await acctOf(lia.uid); assert.equal(a.activeCf_u, null); assert.equal(a.registryLeaf, '0', '체인의 슬롯은 0 인데 zkIdP 는 리프가 있다고 안다'); }
    // 다음 게시의 대조가 epoch 를 따라잡는다 — 체인 = zkIdP, 백로그 없음
    const p = await cia.adminPost('/cia/publish'); assert.equal(p.status, 200, j(p.body));
    const n = await regNow(); assert.equal(n.pendingSlots, 0); assert.deepEqual(await chainNow(), { root: n.regRoot, epoch: n.epoch });
    assert.equal((await vget(lia)).body.draft.ct, req.ct);
  });
  // 리뷰 I-1: 성공 판정은 서버의 기록(state.epoch)이 아니라 체인이다 — 체인에 이미 실린 은퇴를 503 으로 되돌리지 않는다
  const b32 = (n) => ethers.zeroPadValue(ethers.toBeHex(BigInt(n)), 32);
  await t('속성 저장의 은퇴 — 게시 tx 는 실렸는데 서버가 그 답을 잃으면(RPC 끊김): 체인을 읽어 은퇴가 실린 것을 보고 200 retired:true(체인의 epoch·regRoot) — 되돌리지 않는다; 다음 게시가 로컬 기록을 체인에 맞춘다', async () => {
    const { who: zed, cf, slot } = await vaultUser('g-retire-zed');
    const s0 = await regNow(), c0 = await chainNow();
    assert.equal(c0.root, s0.regRoot); assert.equal(s0.pendingSlots, 0);
    const req = await vretire(zed, { prev: cf });
    rpcRelay.dropNextSend = true;
    const r = await cia.post(VAULT, req.body);
    assert.equal(rpcRelay.dropped, 1, '전제: 게시 tx 의 답을 잃게 했다'); assert.equal(rpcRelay.dropNextSend, false);
    const c1 = await chainNow();
    assert.equal(c1.epoch, c0.epoch + 1, '전제: 게시 tx 는 체인에 실렸다');
    assert.deepEqual((await logC.queryFilter(logC.filters.SlotUpdated(BigInt(c1.epoch)), 0, 'latest')).map((e) => [Number(e.args.index), BigInt(e.args.leaf)]), [[slot, 0n]]);
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.retired, true);
    assert.deepEqual(Object.keys(r.body).sort(), ['at', 'epoch', 'ok', 'regRoot', 'retired']);
    assert.deepEqual({ root: r.body.regRoot, epoch: Number(r.body.epoch) }, c1, '답 = 체인');
    assert.ok(Number(r.body.epoch) >= await zeroedAt(slot));
    { const a = await acctOf(zed.uid); assert.equal(a.activeCf_u, null, '체인에 실린 은퇴를 되돌렸다'); assert.equal(a.registryLeaf, '0'); }
    assert.equal((await vget(zed)).body.draft.ct, req.ct);
    // 다음 게시(여기서는 관리자 게시)의 대조가 epoch 를 따라잡고 백로그를 걷는다 — 새로 실을 것은 없다
    const p = await cia.adminPost('/cia/publish'); assert.equal(p.status, 200, j(p.body)); assert.equal(p.body.published, false);
    assert.deepEqual(await regNow(), { epoch: c1.epoch, regRoot: c1.root, pendingSlots: 0 }); assert.deepEqual(await chainNow(), c1);
    assert.equal((await vrefuse(req.body, 409, 'vault_stale')).min_ts, req.body.ts);
  });
  await t('속성 저장의 은퇴 — 앞의 503 뒤 체인에는 이미 슬롯 0 이 실려 있으면(게시는 됐는데 기다림만 실패한 상태) 다시 보낸 같은 요청은 200 retired:true — 503 을 되풀이하지 않는다', async () => {
    const { who: yuri, cf, slot } = await vaultUser('g-retire-yuri');
    const s0 = await regNow(), c0 = await chainNow();
    const req = await vretire(yuri, { prev: cf });
    // 1) 가스가 없어 게시가 실패한다 — 서버는 epoch c0+1 에 서명했고(다시 쓰지 않는다) 은퇴를 되돌린다
    const bal = await provider.getBalance(cia.ethAddress);
    let r0;
    await provider.send('hardhat_setBalance', [cia.ethAddress, '0x0']);
    try { r0 = await cia.post(VAULT, req.body); } finally { await provider.send('hardhat_setBalance', [cia.ethAddress, `0x${bal.toString(16)}`]); }
    assert.equal(r0.status, 503, j(r0.body)); assert.equal(r0.body.reason, 'publish_failed');
    assert.deepEqual(await regNow(), s0); assert.deepEqual(await chainNow(), c0);
    // 2) 그 서명의 tx 가 실제로는 실린 것처럼: 같은 내용(그 슬롯 = 0)을 이 IdP 의 키로 epoch c0+1 에 체인에 싣는다
    const { tree } = await syncRegistryTree(provider, cia.logAddress);
    tree.set(slot, 0n);
    const pubArgs = { regRoot: b32(tree.root()), epoch: c0.epoch + 1, slotIdx: [slot], slotLeaves: [b32(0)] };
    const sig = await signPublicationV3(cia.ciaEthWallet, { ...(await canonOf(logC, provider)), ...pubArgs });
    await (await logC.connect(cia.ciaEthWallet).publish(pubArgs.regRoot, pubArgs.epoch, pubArgs.slotIdx, pubArgs.slotLeaves, sig)).wait();
    const c1 = await chainNow();
    assert.deepEqual(c1, { root: tree.root().toString(), epoch: c0.epoch + 1 });
    assert.equal((await acctOf(yuri.uid)).activeCf_u, cf, '전제: 서버는 아직 은퇴를 모른다');
    // 3) 사용자가 다시 저장한다(같은 요청 — 되돌린 draftTs 라 받아진다): 체인이 이미 은퇴를 담고 있으므로 성공이다
    const r = await cia.post(VAULT, req.body);
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.retired, true);
    assert.deepEqual({ root: r.body.regRoot, epoch: Number(r.body.epoch) }, c1, '답 = 체인');
    assert.ok(Number(r.body.epoch) >= await zeroedAt(slot));
    assert.deepEqual(await chainNow(), c1, '새로 실을 것이 없는데 게시했다');
    assert.deepEqual(await regNow(), { epoch: c1.epoch, regRoot: c1.root, pendingSlots: 0 });
    { const a = await acctOf(yuri.uid); assert.equal(a.activeCf_u, null); assert.equal(a.registryLeaf, '0'); }
    assert.equal((await vget(yuri)).body.draft.ct, req.ct);
  });
  // 2026-12-15(간헐 실패 조사 — 승인 창이 "로그인하는 중" 에 120초 넘게 머묾): 게시 잠금 안의 거래가 블록에 실리지 않으면 그전에는 tx.wait() 가 돌아오지 않아 잠금이 영영 풀리지 않았고,
  // 그 뒤의 발급(새 자격증명의 게시)이 모두 그 잠금 뒤에서 멈췄다. 이제 상한(CIA_PUBLISH_TX_WAIT_MS — 여기서는 4초) 뒤 그 릴레이·게시만 실패로 끝나고 잠금을 푼다.
  await t('게시 잠금 안의 거래가 실리지 않으면(풀에서 사라짐) 상한 뒤 그 릴레이·게시만 실패하고 잠금을 푼다 — 뒤에 줄 선 발급은 답하고, 실리지 않은 게시의 백로그는 다음 게시가 싣는다', async () => {
    const guard = (p, what, ms = 20_000) => { let tm; return Promise.race([p, new Promise((_, x) => { tm = setTimeout(() => x(new Error(`${what} 가 ${ms}ms 안에 끝나지 않았다 — 게시 잠금이 풀리지 않았다`)), ms); tm.unref?.(); })]).finally(() => clearTimeout(tm)); };
    const sam = await person('g-stuck-sam');
    const i0 = await wrapIssue(sam, S1); assert.equal(i0.r.status, 200, j(i0.r.body));
    // ① 거울 릴레이의 거래가 실리지 않는다 — 그 릴레이가 잠금을 쥔 동안 온 새 자격증명의 발급(게시가 잠금을 기다린다)
    const n0 = rpcRelay.neverMined.length;
    rpcRelay.neverMineTo = cia.mirrorAddress.toLowerCase();
    const t0 = Date.now();
    const relayP = guard(cia.adminPost('/cia/admin/relay', {}), '거울 릴레이');
    for (let i = 0; i < 200 && rpcRelay.neverMined.length === n0; i++) await new Promise((r) => setTimeout(r, 50));
    assert.equal(rpcRelay.neverMined.length, n0 + 1, '전제: 거울 거래 하나를 풀에서 버렸다');
    const i1P = guard(wrapIssue(sam, S1, { blind_u: randomScalar() }), '잠금 뒤의 발급');
    const [rl, i1] = await Promise.all([relayP, i1P]);
    assert.equal(rl.status, 502, j(rl.body)); assert.match(String(rl.body.mirrors?.[0]?.error), /timeout/i, j(rl.body));
    assert.equal(i1.r.status, 200, j(i1.r.body)); assert.equal(i1.r.body.published, true, '잠금이 풀린 뒤 발급의 게시가 실리지 않았다');
    assert.ok(Date.now() - t0 < 15_000, `${Date.now() - t0}ms`);
    assert.deepEqual(await chainNow(), { root: (await regNow()).regRoot, epoch: (await regNow()).epoch });
    assert.equal((await cia.adminPost('/cia/admin/relay', {})).status, 200, '거울이 다시 따라오지 못한다');
    // ② 발급 자신의 게시 거래가 실리지 않는다 — 그 발급은 상한 뒤 published:false 로 답하고(토큰은 낸다 — 지갑은 거울을 기다려 registry_unpublished 로 말한다) 백로그가 남는다
    rpcRelay.neverMineTo = cia.logAddress.toLowerCase();
    const t1 = Date.now();
    const i2 = await guard(wrapIssue(sam, S1, { blind_u: randomScalar() }), '자기 게시가 실리지 않은 발급');
    assert.equal(rpcRelay.neverMined.length, n0 + 2, '전제: 게시 거래 하나를 풀에서 버렸다');
    assert.equal(i2.r.status, 200, j(i2.r.body)); assert.equal(i2.r.body.published, false, j(i2.r.body)); assert.ok(Date.now() - t1 < 15_000, `${Date.now() - t1}ms`);
    assert.ok((await regNow()).pendingSlots >= 1, '실리지 않은 게시의 백로그가 없다');
    const p = await cia.adminPost('/cia/publish'); assert.equal(p.status, 200, j(p.body)); assert.equal(p.body.published, true, j(p.body));
    const s2 = await regNow(); assert.equal(s2.pendingSlots, 0); assert.deepEqual(await chainNow(), { root: s2.regRoot, epoch: s2.epoch });
    assert.equal((await acctOf(sam.uid)).registryLeaf !== '0', true);
    assert.equal((await cia.adminPost('/cia/admin/relay', {})).status, 200);
  });
  // ---- zkLogin 방식의 세션 토큰(스펙 2026-12-13 zkl-style-login §5) ----
  // POST /cia/wrapper/zkl_token { id_token, pk_e, sig, auid, link_sig, arid, nonce } — 본인 확인은 발급과 같은 부품(Google 토큰 + 요청 키 서명 + 연결 열쇠 서명),
  // 등록부·C_u·사본·봉투·세션 기록은 건드리지 않는다(D8). 서명 글 zkwrapper|zkl|<aud>|<auid>|<arid>|<nonce>, 연결 열쇠 서명 { op:'zkl', auid, key }.
  /** signFor: 요청 키가 서명할 글의 칸을 바꾼다(다른 arid·nonce 의 서명). linkOp: 연결 열쇠 서명의 op('zkl' 이 맞다). 요청 하나의 꼴은 tests/helpers/mode3_zkl_flow.mjs(서비스 시험과 같이 쓴다). */
  const zklCall = (who, svc, { key = null, token = null, arid = svc.arid, nonce = randomScalar().toString(), auid = who.auid.toString(), signFor = null, linkS = who.s_u, noLink = false, linkOp = 'zkl', mutate = null } = {}) =>
    zklTokenCall({ post: (p, b) => cia.post(p, b), mint: (n) => stub.mint({ sub: who.sub, nonce: n, extra: {} }), aud: AUD, auid, arid, nonce, link: lk(linkS), key, token, signFor, linkOp, noLink, mutate });
  const zklRefuse = (x, status, reason) => { assert.equal(x.r.status, status, j(x.r.body)); assert.equal(x.r.body.reason, reason, j(x.r.body)); };
  /** 등록부·그 계정의 자격증명·사본 — zkl 경로 앞뒤로 같아야 한다(D8). */
  const zklSnap = async (who) => {
    const st = (await cia.get('/cia/state')).body, a = await acctOf(who.uid), v = (await vget(who)).body;
    // logins(2026-12-15 미뤄 둔 Minor — Task 1 검토 M-4): 로그인 계정 목록도 같아야 한다(봉투 목록은 읽는 경로가 없다)
    return { regRoot: st.regRoot, epoch: st.epoch, activeCf_u: a.activeCf_u, slot: a.slot, registryLeaf: a.registryLeaf, lastAuidS: a.lastAuidS, lastIssue: a.lastIssue, disabled: a.disabled, logins: a.logins, ct: v.ct ?? null, draft: v.draft ?? null };
  };
  const zoe = await person('g-zoe');
  await t('zkl_token: 등록된 계정이 받는다 — 클레임은 iss·sub·aud(arid 10진)·nonce·iat·exp(iat+600)·zkl_style 뿐이고 sub = zklSub(auid), JWKS(ES256)로 검증된다', async () => {
    const ct = await sealVault({ key: await ck(zoe.s_u), auid: zoe.auid.toString(), data: { v: 1, uid: zoe.uid.toString(), profile: null, attrs: zoe.attrs.map(String), blind_u: zoe.blind_u.toString(), t: Date.now() } });
    assert.equal((await wrapIssue(zoe, S1, { vault: ct })).r.status, 200);
    const x = await zklCall(zoe, S1);
    assert.equal(x.r.status, 200, j(x.r.body)); assert.equal(x.r.body.ok, true);
    assert.deepEqual(Object.keys(x.r.body).sort(), ['id_token', 'ok', 'sub']);
    const { payload, protectedHeader } = await jwtVerify(x.r.body.id_token, createLocalJWKSet((await cia.get('/.well-known/jwks.json')).body), { issuer: AUD, audience: S1.arid });
    assert.equal(protectedHeader.alg, 'ES256');
    assert.deepEqual(Object.keys(payload).sort(), ['aud', 'exp', 'iat', 'iss', 'nonce', 'sub', 'zkl_style']);
    assert.equal(payload.aud, BigInt(S1.arid).toString()); assert.equal(payload.nonce, x.nonce); assert.equal(payload.zkl_style, true);
    assert.equal(payload.exp - payload.iat, 600);
    const sub = (await zklSub(zoe.auid)).toString();
    assert.equal(payload.sub, sub); assert.equal(x.r.body.sub, sub);
    assert.notEqual(payload.sub, zoe.auid.toString(), '실제 auid 가 서비스에 간다');
    // 다른 서비스의 토큰: aud 만 다르고 sub 는 같다(모든 서비스에서 같은 값)
    const y = await zklCall(zoe, S2); assert.equal(y.r.status, 200, j(y.r.body));
    const p2 = (await jwtVerify(y.r.body.id_token, createLocalJWKSet((await cia.get('/.well-known/jwks.json')).body), { issuer: AUD, audience: S2.arid })).payload;
    assert.equal(p2.sub, sub); assert.equal(p2.aud, BigInt(S2.arid).toString());
  });
  // ---- 공격 시연(스펙 2026-12-23 attacks-counter-multinode §2.2·§2.4): zkIdP 운영자가 발급 요청에서 본 것만으로 만든 기록과, 건네받은 식별자로 사용자 찾기 ----
  const visitsOf = async () => { const r = await cia.adminGet('/cia/admin/attack/visits'); assert.equal(r.status, 200, j(r.body)); return r.body; };
  const whois = (value) => cia.adminPost('/cia/admin/attack/whois', { value });
  await t('공격 ①: zkl_token 이 낼 때마다 발급 기록에 { at, uid, email, kind:"zkl", arid, name } 한 줄 — /cia/accounts 에는 lastZkl 이 없다', async () => {
    const n0 = (await visitsOf()).visits.length;
    const x = await zklCall(zoe, S1); assert.equal(x.r.status, 200, j(x.r.body));
    const y = await zklCall(zoe, S2); assert.equal(y.r.status, 200, j(y.r.body));
    const { visits, services } = await visitsOf();
    assert.equal(visits.length, n0 + 2, j(visits.slice(-3)));
    const [v1, v2] = visits.slice(-2);
    assert.deepEqual(Object.keys(v1).sort(), ['arid', 'at', 'email', 'kind', 'name', 'uid']);
    assert.deepEqual([v1.kind, v1.uid, v1.email, v1.arid, v1.name], ['zkl', zoe.uid.toString(), `${zoe.sub}@example.com`, BigInt(S1.arid).toString(), 's1']);
    assert.deepEqual([v2.kind, v2.arid, v2.name], ['zkl', BigInt(S2.arid).toString(), 's2']);
    assert.ok(Math.abs(Date.parse(v1.at) - Date.now()) < 60_000, v1.at);
    // services: 등록되어 승인된 서비스(이름·arid) — 화면이 zkIdP 줄의 "등록된 서비스 n개" 를 그 수로 말한다
    for (const s of [S1, S2]) assert.ok(services.some((e) => e.arid === BigInt(s.arid).toString() && typeof e.name === 'string'), j(services));
    for (const a of await accounts()) assert.equal('lastZkl' in a, false, j(Object.keys(a)));
  });
  // 2026-12-24 사용자 결정 D1("실제 공모까지 돌려 보이기"): 결과가 정해진 대조(candidates·matched — arid_s 를 날 arid 와 견줘 늘 0)를 걷었다. 줄은 zkIdP 가 실제로 받은 것만 — { at, uid, email, kind }
  await t('공격 ①: zkIdP 로 로그인의 발급(/cia/issue)마다 { at, uid, email, kind:"zkid" } — 정해진 대조(candidates·matched)가 없고, 가려진 값(arid_s)·auid_s·max_height 는 답과 상태 파일 어디에도 없다; 발급 본문에 r_rp 가 없다', async () => {
    const iss = await wrapIssue(zoe, S1); assert.equal(iss.r.status, 200, j(iss.r.body));
    assert.equal('r_rp' in iss.req.body, false, '발급 본문에 r_rp 가 있다 — "r_rp 는 zkIdP 에 오지 않습니다" 가 거짓이 된다');
    const { visits } = await visitsOf(), v = visits.at(-1);
    assert.deepEqual(Object.keys(v).sort(), ['at', 'email', 'kind', 'uid']);
    assert.deepEqual([v.kind, v.uid, v.email], ['zkid', zoe.uid.toString(), `${zoe.sub}@example.com`]);
    // max_height 는 작은 수라 글자 찾기로 보지 않는다 — 줄의 칸 이름이 위와 정확히 같다는 것으로 본다.
    // 상태 파일: 이 격리 서버는 등록부 없는 구성(TRACE=0)이라 2026-11-19 의 발급 기록(auidSLog 등)이 auid_s 를 원래 남긴다 — 이 기록이 상태 파일에 새로 남기는 것이 없다는 것만 본다
    const { auid_s, arid_s } = iss.req.body;
    for (const [k, val] of [['arid_s', arid_s], ['auid_s', auid_s]]) assert.equal(j(visits).includes(String(val)), false, `${k} 가 기록에 남았다`);
    // 2026-12-24 고치기 F2(검토 I2): 이 구성의 zkIdP 는 계정에 최신 arid_s(lastAridS)를 남긴다 — 카드 설명은 "이 기록에는 남기지 않습니다" 까지만 말한다(계정의 그 값도 visits 줄에는 없다)
    const za = (await accounts()).find((a) => String(a.uid) === zoe.uid.toString());
    assert.equal(za?.lastAridS?.value, BigInt(arid_s).toString(), `TRACE=0 의 계정에 최신 arid_s 가 남는다: ${j(za?.lastAridS ?? null)}`);
    assert.equal(j(visits).includes(za.lastAridS.value), false, '계정의 lastAridS 값이 visits 줄에 있다');
    const saved = fs.readFileSync(path.join(cia.dir, 'cia_state.json'), 'utf8');
    for (const k of ['"visits"', '"candidates"', '"matched"']) assert.equal(saved.includes(k), false, `상태 파일에 ${k}`);
    // 거절된 발급은 줄을 남기지 않는다
    const n = visits.length;
    assert.equal((await wrapIssue(zoe, S1, { noLink: true })).r.status, 409);
    assert.equal((await visitsOf()).visits.length, n, '거절된 발급이 기록에 남았다');
  });
  await t('공격 ①·③: 관리자 인증이 없거나 틀리면 401 — 기록도 찾기도 답하지 않는다', async () => {
    for (const r of [await cia.get('/cia/admin/attack/visits'), await cia.post('/cia/admin/attack/whois', { value: '1' }),
      { status: (await fetch(`${cia.base}/cia/admin/attack/visits`, { headers: { 'X-CIA-Admin-Secret': 'wrong' } })).status, body: {} }]) assert.equal(r.status, 401, j(r.body));
  });
  await t('공격 ③: 서비스가 건넨 zkLogin 방식의 sub 로 찾는다 — { found:true, matched:"zkl_sub", uid, email, visits(그 계정의 줄만) }; 16진·앞자리 0 으로 적어도 같다, auid·uid 로도 찾는다', async () => {
    const sub = (await zklSub(zoe.auid)).toString();
    for (const value of [sub, ` ${sub} `, `0x${BigInt(sub).toString(16).toUpperCase()}`, `00${sub}`]) {
      const r = await whois(value); assert.equal(r.status, 200, j(r.body));
      assert.deepEqual([r.body.found, r.body.matched, r.body.uid, r.body.email], [true, 'zkl_sub', zoe.uid.toString(), `${zoe.sub}@example.com`], value);
      assert.ok(r.body.visits.length >= 3 && r.body.visits.every((v) => v.uid === zoe.uid.toString()), j(r.body.visits.slice(0, 2)));
    }
    assert.equal((await whois(zoe.auid.toString())).body.matched, 'auid');
    assert.equal((await whois(zoe.uid.toString())).body.matched, 'uid');
  });
  // 2026-12-23(정한 것 — 스펙 §2.5 "남기는 zkIdP 라면 답할 수 있다"): 이 격리 서버는 등록부 없는 구성(TRACE=0)이라 발급 기록(auidSLog)에 auid_s 를 남긴다 — 그 기록과도 견준다.
  // 그래서 auid_s 로는 찾고(matched:"auid_s"), PPID 로는 찾지 못한다. 추적 기록 전용(라이브 기본)에서는 그 기록이 없어 compared 에 auid_s 가 없다(tests/test_mode3_trace_flow.mjs 가 아니라 이 파일의 TRACE=0 구성만 본다)
  await t('공격 ③: zkIdP 로 로그인의 PPID 로는 { found:false, accounts, compared } — 견준 것만 말한다; 발급 기록을 남기는 구성(TRACE=0)에서는 auid_s 로 찾는다(matched:"auid_s"); 형식이 틀리면 400 whois_bad_value', async () => {
    const iss = await wrapIssue(zoe, S1); assert.equal(iss.r.status, 200, j(iss.r.body));
    const out = await proveV11(iss, { arid: S1.arid, pk_CIA, provider, logAddress: cia.logAddress });
    const PPID = out.publicSignals[PUB_INDEX.PPID], auid_s = iss.req.body.auid_s;
    const r = await whois(String(PPID)); assert.equal(r.status, 200, j(r.body));
    assert.deepEqual(r.body, { found: false, accounts: (await cia.adminGet('/cia/accounts')).body.accounts.length, compared: ['zkl_sub', 'auid', 'uid', 'auid_s'] });
    const s = await whois(String(auid_s)); assert.equal(s.status, 200, j(s.body));
    assert.deepEqual([s.body.found, s.body.matched, s.body.uid], [true, 'auid_s', zoe.uid.toString()], j(s.body));
    for (const value of [undefined, '', 'abc', 'g-zoe@example.com', '1'.repeat(201), 12, null]) {
      const r = await whois(value); assert.deepEqual([r.status, r.body.reason], [400, 'whois_bad_value'], j(value));
    }
  });
  // 2026-12-24 사용자 결정 D1: 공격 ③ 의 공모 — 서비스가 그 로그인에 정한 r_rp 를 auid_s 와 함께 건네면 zkIdP 는 계정마다(auid) × 승인된 RP 마다(arid) auid_s 를 다시 계산해 찾는다.
  // 이 서버(TRACE=0)는 발급 기록에 auid_s 를 남기므로, 기록에 없는 값(발급하지 않고 직접 계산한 S2 의 auid_s)으로 본다 — 다시 계산해야만 찾는다
  await t('공격 ③(D1): (auid_s, r_rp) 짝으로 찾는다 — matched "auid_s_recomputed"·그 RP(이름·arid); r_rp 없이·틀린 r_rp 로는 못 찾고(견준 것에 다시 계산한 것까지), r_rp 형식이 틀리면 400 whois_bad_r_rp', async () => {
    const r_rp = randomScalar();
    const auid_s = (await auidSOf({ auid: zoe.auid, arid: BigInt(S2.arid), r_rp })).toString();
    const accs = (await cia.adminGet('/cia/accounts')).body.accounts, nAcc = accs.length, nAuid = accs.filter((x) => x.auid).length, nRp = (await visitsOf()).services.length;   // 다시 계산은 auid 가 있는 계정만
    const hit = await cia.adminPost('/cia/admin/attack/whois', { value: auid_s, r_rp: r_rp.toString() }); assert.equal(hit.status, 200, j(hit.body));
    assert.deepEqual([hit.body.found, hit.body.matched, hit.body.uid, hit.body.email], [true, 'auid_s_recomputed', zoe.uid.toString(), `${zoe.sub}@example.com`], j(hit.body));
    assert.deepEqual(hit.body.service, { arid: BigInt(S2.arid).toString(), name: 's2' }, '다른 RP 의 arid 로 계산된 값이면 그 RP 이름');
    assert.ok(Array.isArray(hit.body.visits), j(hit.body));
    // 16진으로 적은 r_rp 도 같은 값
    assert.equal((await cia.adminPost('/cia/admin/attack/whois', { value: auid_s, r_rp: `0x${r_rp.toString(16)}` })).body.matched, 'auid_s_recomputed');
    const none = await whois(auid_s); assert.equal(none.status, 200, j(none.body));
    assert.deepEqual(none.body, { found: false, accounts: nAcc, compared: ['zkl_sub', 'auid', 'uid', 'auid_s'] }, 'r_rp 없이는 못 찾는다');
    const wrong = await cia.adminPost('/cia/admin/attack/whois', { value: auid_s, r_rp: (r_rp + 1n).toString() }); assert.equal(wrong.status, 200, j(wrong.body));
    assert.deepEqual(wrong.body, { found: false, accounts: nAcc, compared: ['zkl_sub', 'auid', 'uid', 'auid_s', 'auid_s_recomputed'], recomputed: { accounts: nAuid, rps: nRp } }, '틀린 r_rp 로는 못 찾는다 — 다시 계산해 견준 것까지 밝힌다');
    for (const bad of ['abc', 12, '1'.repeat(201)]) { const r = await cia.adminPost('/cia/admin/attack/whois', { value: auid_s, r_rp: bad }); assert.deepEqual([r.status, r.body.reason], [400, 'whois_bad_r_rp'], j(bad)); }
    // 빈 r_rp 는 비운 것과 같다(관리자 화면의 둘째 칸을 비우면 지금과 같다)
    assert.deepEqual((await cia.adminPost('/cia/admin/attack/whois', { value: auid_s, r_rp: '' })).body, none.body);
  });
  await t('zkl_token: 등록부 root·epoch·그 계정의 자격증명·슬롯·최근 발급·사본이 호출 앞뒤로 같다(D8)', async () => {
    const before = await zklSnap(zoe);
    assert.ok(before.ct, '전제: 사본이 있다'); assert.ok(before.activeCf_u, '전제: 자격증명이 있다');
    for (const svc of [S1, S2, S1]) assert.equal((await zklCall(zoe, svc)).r.status, 200);
    assert.deepEqual(await zklSnap(zoe), before);
  });
  await t('zkl_token: 같은 Google 토큰은 한 번만(409 wrapper_token_used) — 발급에 쓴 토큰도, 거절된 요청의 토큰은 남는다', async () => {
    const x = await zklCall(zoe, S1); assert.equal(x.r.status, 200, j(x.r.body));
    zklRefuse(await zklCall(zoe, S1, { key: x.k, token: x.id_token }), 409, 'wrapper_token_used');
    const iss = await wrapIssue(zoe, S1); assert.equal(iss.r.status, 200, j(iss.r.body));
    zklRefuse(await zklCall(zoe, S1, { key: iss.key, token: iss.id_token }), 409, 'wrapper_token_used');
    // 거절(연결 열쇠 서명 없음)은 토큰을 쓰지 않는다 — 같은 토큰·요청 키로 맞게 다시 보내면 받는다
    const bad = await zklCall(zoe, S1, { noLink: true }); zklRefuse(bad, 409, 'link_salt_proof');
    assert.equal((await zklCall(zoe, S1, { key: bad.k, token: bad.id_token })).r.status, 200);
  });
  await t('zkl_token: 요청 키의 서명이 다른 arid·nonce·auid 의 것이거나 발급용 서명이면 400 wrapper_bad_signature — 거꾸로 zkl 서명으로는 발급받지 못한다', async () => {
    zklRefuse(await zklCall(zoe, S1, { signFor: { arid: S2.arid } }), 400, 'wrapper_bad_signature');
    zklRefuse(await zklCall(zoe, S1, { signFor: { nonce: '12345' } }), 400, 'wrapper_bad_signature');
    zklRefuse(await zklCall(zoe, S1, { signFor: { aud: 'https://other.example' } }), 400, 'wrapper_bad_signature');
    const k = await generateRequestKey();
    const built = await buildWrapperIssueBody({ uid: zoe.uid, s_u: zoe.s_u, linkKey: (await lk(zoe.s_u)).address, blind_u: zoe.blind_u, attrs: zoe.attrs, arid: BigInt(S1.arid), r_rp: randomScalar(), r_s: randomScalar(), session: createSessionKey(), chainid: 31337n, allowAgent: 0n, max_height: 10n ** 9n });
    const issueSig = await signIssue(k.privateKey, built.body, AUD);
    zklRefuse(await zklCall(zoe, S1, { key: k, mutate: (b) => { b.sig = issueSig; } }), 400, 'wrapper_bad_signature');
    // 거꾸로: zkl 글에 한 서명을 발급 본문에 붙인다
    const k2 = await generateRequestKey(), n2 = randomScalar().toString();
    const zSig = await signDigest(k2.privateKey, zklTokenDigest({ aud: AUD, auid: zoe.auid.toString(), arid: S1.arid, nonce: n2 }));
    const r = (await wrapIssue(zoe, S1, { key: k2, mutate: (b) => { b.sig = zSig; } })).r; assert.equal(r.status, 400, j(r.body)); assert.equal(r.body.reason, 'wrapper_bad_signature');
    // 본문의 arid 를 서명 뒤에 바꿔도 같다
    zklRefuse(await zklCall(zoe, S1, { mutate: (b) => { b.arid = S2.arid; } }), 400, 'wrapper_bad_signature');
  });
  await t('zkl_token: 연결 열쇠 서명이 없거나·다른 salt 의 것이거나·발급용(op issue)이면 409 link_salt_proof', async () => {
    zklRefuse(await zklCall(zoe, S1, { noLink: true }), 409, 'link_salt_proof');
    zklRefuse(await zklCall(zoe, S1, { linkS: zoe.s_u + 1n }), 409, 'link_salt_proof');
    zklRefuse(await zklCall(zoe, S1, { linkOp: 'issue' }), 409, 'link_salt_proof');
    zklRefuse(await zklCall(zoe, S1, { mutate: (b) => { b.link_sig = '0x1234'; } }), 409, 'link_salt_proof');
    // 거꾸로(2026-12-15 미뤄 둔 Minor — Task 1 검토 M-3): zkl 경로의 연결 열쇠 서명(op zkl)을 같은 요청 키의 발급에 붙여도 발급받지 못한다
    { const k3 = await generateRequestKey(), zLink = await signLinkProof(lk(zoe.s_u), { op: 'zkl', auid: zoe.auid.toString(), key: (await wrapperNonce(k3.pkE)).slice(WRAPPER_PREFIX.length) }, AUD);
      const r = (await wrapIssue(zoe, S1, { key: k3, mutate: (b) => { b.link_sig = zLink; } })).r; assert.equal(r.status, 409, j(r.body)); assert.equal(r.body.reason, 'link_salt_proof', j(r.body)); }
  });
  await t('zkl_token: 계정 없는 Google 계정은 409 zkl_no_account(계정이 생기지 않는다), auid 가 계정의 것과 다르면 409 auid_pinned(봉투를 싣지 않는다)', async () => {
    const nobody = await person('g-zkl-nobody');
    zklRefuse(await zklCall(nobody, S1), 409, 'zkl_no_account');
    assert.equal(await acctOf(nobody.uid), null);
    const other = await person('g-zoe');   // 같은 Google 계정, 다른 패스키
    const x = await zklCall(other, S1); zklRefuse(x, 409, 'auid_pinned');
    assert.deepEqual(Object.keys(x.r.body).sort(), ['error', 'reason']);
  });
  await t('zkl_token: 폐기된 계정은 403 account_disabled', async () => {
    const vic = await person('g-zkl-vic'); assert.equal((await wrapIssue(vic, S1)).r.status, 200);
    assert.equal((await zklCall(vic, S1)).r.status, 200);
    assert.equal((await cia.adminPost('/cia/revoke', { uid: vic.uid.toString(), scope: 'account' })).status, 200);
    zklRefuse(await zklCall(vic, S1), 403, 'account_disabled');
  });
  // 2026-12-15(미뤄 둔 Minor B3 — Task 1 검토 M-2): 형식 오류의 사유는 이 길의 zkl_bad_request 다 — wrapper_bad_request 의 문장("발급·폐기 요청에는 …")은 이 길에서 참이 아니다
  await t('zkl_token: 승인되지 않은 arid(모르는 값·인증서를 회수해 대기 중인 서비스)는 400 zkl_unknown_service, 형식이 틀리면(Google 토큰·요청 키가 없는 것 포함) 400 zkl_bad_request — 토큰은 쓰지 않는다', async () => {
    zklRefuse(await zklCall(zoe, S1, { arid: '12345' }), 400, 'zkl_unknown_service');
    const S3 = await cia.registerRp('http://127.0.0.1:3103', 's3');
    assert.equal((await zklCall(zoe, S3)).r.status, 200);
    assert.equal((await cia.adminPost(`/cia/rps/${S3.arid}/revoke_cert`, {})).status, 200);
    zklRefuse(await zklCall(zoe, S3), 400, 'zkl_unknown_service');
    for (const mutate of [(b) => { b.nonce = 'abc'; }, (b) => { b.nonce = '1'.repeat(81); }, (b) => { delete b.arid; }, (b) => { b.auid = 'x'; }, (b) => { delete b.id_token; }, (b) => { delete b.pk_e; }, (b) => { b.pk_e = 'x'; }])
      zklRefuse(await zklCall(zoe, S1, { mutate }), 400, 'zkl_bad_request');
    // 형식 오류는 토큰을 쓰지 않는다 — 같은 Google 토큰으로 고친 요청은 받는다
    { const bad = await zklCall(zoe, S1, { mutate: (b) => { b.nonce = 'abc'; } }); zklRefuse(bad, 400, 'zkl_bad_request');
      assert.equal((await zklCall(zoe, S1, { key: bad.k, token: bad.id_token })).r.status, 200, '형식 오류가 토큰을 썼다'); }
  });
  await t('공격 ①: 발급 기록은 메모리에만 — 재기동하면 비고(상태 파일에 없다), 계정·등록부는 그대로다; 계정을 지우면 그 계정의 줄도 지운다', async () => {
    assert.ok((await visitsOf()).visits.some((v) => v.uid === zoe.uid.toString()), '전제: 기록이 있다');
    const before = await zklSnap(zoe);
    await cia.restart();
    assert.deepEqual((await visitsOf()).visits, []);
    assert.deepEqual(await zklSnap(zoe), before);
    const gone = await person('g-zkl-gone'); assert.equal((await wrapIssue(gone, S1)).r.status, 200); assert.equal((await zklCall(gone, S1)).r.status, 200);
    assert.ok((await visitsOf()).visits.some((v) => v.uid === gone.uid.toString()));
    assert.equal((await cia.adminPost('/cia/account/delete', { uid: gone.uid.toString() })).status, 200);
    assert.equal((await visitsOf()).visits.some((v) => v.uid === gone.uid.toString()), false, '지운 계정의 줄이 남았다');
  });
  await t('공격 ①: 기록은 가장 최근 CIA_VISITS_MAX 줄(기본 500)만 — 넘으면 오래된 것부터 버린다', async () => {
    await cia.restart({ CIA_VISITS_MAX: '3' });
    for (const svc of [S1, S2, S1, S2]) assert.equal((await zklCall(zoe, svc)).r.status, 200);
    const { visits, max } = await visitsOf();
    assert.deepEqual(visits.map((v) => v.name), ['s2', 's1', 's2'], j(visits));
    assert.equal(max, 3, `답에 서버가 쓰는 상한(CIA_VISITS_MAX)이 없다 — 화면의 "가장 최근 n줄"(셀프 피드백 고치기 G12): ${max}`);
  });
  await t('래퍼 방식에서 막힌 경로: 가입·비밀번호 로그인·등록·슬롯·증명 로그인·일반 OIDC 는 403 wrapper_mode', async () => {
    for (const [m, p, body] of [['post', '/cia/signup', { id: 'abc', pwd: 'password123' }], ['post', '/cia/user/login', { id: 'abc', pwd: 'x' }], ['post', '/cia/register', { uid: '1', pwd: 'x', auid: '1' }], ['post', '/cia/slot', { uid: '1', nonce: '1' }], ['post', '/cia/signup/reserve', {}], ['post', '/cia/user/login_challenge', {}], ['get', '/oidc/authorize?client_id=x', undefined]]) {
      const r = await cia[m](p, body); assert.equal(r.status, 403, `${p}: ${j(r.body)}`); assert.equal(r.body.reason, 'wrapper_mode', p);
    }
  });
  await t('막힌 경로는 대소문자·끝 슬래시를 바꿔도 막힌다(Express 는 그런 주소도 같은 경로로 받는다)', async () => {
    for (const [m, p, body] of [['post', '/CIA/Register', { uid: '1', pwd: 'x', auid: '1' }], ['post', '/cia/register/', { uid: '1', pwd: 'x', auid: '1' }], ['post', '/cia/Slot', { uid: '1', nonce: '1' }], ['post', '/cia/signup/', { id: 'abc', pwd: 'password123' }],
      ['post', '/Cia/User/Login', { id: 'abc', pwd: 'x' }], ['get', '/User', undefined], ['get', '/LOGIN/', undefined], ['get', '/OIDC/authorize?client_id=x', undefined]]) {
      const r = await cia[m](p, body); assert.equal(r.status, 403, `${p}: ${r.status} ${j(r.body).slice(0, 120)}`); assert.equal(r.body.reason, 'wrapper_mode', p);
    }
  });
  // 2026-12-15(재검토 M-c): 상한을 넘겨 늦게 실린 게시는 실린 뒤 곧바로 거울로 옮긴다 — 그전에는 주기 틱(50블록)까지 거울이 뒤처져, 서비스(후속 G1)가 모든 입금·구매를 기다린 뒤 거절했다.
  // 게시 뒤 중계를 켠 채(거울 주기는 아주 길게 — 틱이 끼어들지 않게) 다시 띄운다. 관리자 게시·릴레이 없이 본다. 이 파일의 마지막 사례다(설정이 남는다)
  await t('늦게 실린 게시(재검토 M-c): 상한을 넘겨 늦게 실린 은퇴 게시는 관리자 게시·릴레이 없이 몇 초 안에 거울로 옮겨진다 — 거울 root = 캐노니컬 root', async () => {
    await cia.restart({ CIA_MIRROR_HEARTBEAT_BLOCKS: '100000' });
    const mirC = new ethers.Contract(cia.mirrorAddress, MODE3_LOG_ABI, provider);
    const caught = async () => BigInt(await mirC.regRoot()) === BigInt(await logC.regRoot());
    const { who: mia, cf } = await vaultUser('g-retire-late-relay');
    for (let i = 0; i < 50 && !(await caught()); i++) await new Promise((ok) => setTimeout(ok, 200));
    assert.equal(await caught(), true, '전제: 첫 발급 뒤 거울이 따라왔다(게시 뒤 중계가 켜져 있다)');
    const m0 = rpcRelay.lateMined.length;
    rpcRelay.lateMineTo = cia.logAddress.toLowerCase(); rpcRelay.lateMineMs = 7000;
    const r = await cia.post(VAULT, (await vretire(mia, { prev: cf })).body);
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.pending, true, j(r.body));
    for (let i = 0; i < 100 && rpcRelay.lateMined.length === m0; i++) await new Promise((ok) => setTimeout(ok, 100));
    assert.equal(rpcRelay.lateMined.length, m0 + 1, '전제: 그 거래가 늦게 실렸다');
    for (let i = 0; i < 75 && !(await caught()); i++) await new Promise((ok) => setTimeout(ok, 200));
    assert.equal(await caught(), true, '늦게 실린 게시가 15초 안에 거울로 옮겨지지 않았다');
    { const a = await acctOf(mia.uid); assert.equal(a.activeCf_u, null); assert.equal(a.registryLeaf, '0'); }
  });
} finally { await cia.stop(); relaySrv.closeAllConnections(); relaySrv.close(); }
await t('래퍼가 아닌 서버에는 /cia/wrapper/envelope·link·zkl_token·/cia/auditor/* 가 없다(404)', async () => {
  const plain = await startIsolatedCia();
  try {
    const r = await plain.post('/cia/wrapper/envelope', { op: 'add' }); assert.equal(r.status, 404, `${r.status}`); assert.equal((await plain.post('/cia/wrapper/link', { op: 'begin' })).status, 404, '연결 경로');
    assert.equal((await plain.post('/cia/wrapper/zkl_token', { arid: '1', nonce: '1', auid: '1' })).status, 404, 'zkLogin 방식 경로');   // 2026-12-13
    assert.equal((await plain.post('/cia/wrapper/has_account', {})).status, 404, '계정이 있는지 묻는 경로');   // 2026-12-19
    assert.equal((await plain.get('/cia/auditor/requests')).status, 404, '감사자 API');   // 2026-12-18 — 감사자 페이지는 래퍼 방식에만 있다
    assert.equal((await fetch(`${plain.base}/cia/auditor/respond/0/1`, { method: 'POST', headers: { 'X-CIA-Auditor-Secret': 'x' } })).status, 404, '감사자 응답 API');
    assert.equal(((await plain.adminGet('/cia/accounts')).body.accounts ?? []).some((a) => 'lastZkl' in a), false);
  } finally { await plain.stop(); }
});
// 기동 검사: 래퍼의 Google 클라이언트 ID 가 서비스의 것과 같으면 뜨지 않는다(스펙 §10 C2)
await t('기동 검사: 서비스와 같은 Google 클라이언트 ID 면 뜨지 않는다', async () => {
  let started = null;
  try { started = await startIsolatedCia({ wrapper: true, readyTimeoutMs: 8000, env: { MODE3_RP_GOOGLE_CLIENT_ID_DENY: 'other-id, mode3-test-client' } }); }
  catch (e) { assert.match(e.message, /래퍼는 전용 클라이언트 ID 가 필요하다/); return; }
  await started.stop();   // 떠 버렸으면 남기지 않는다
  assert.fail('서비스와 같은 클라이언트 ID 인데 떴다');
});
await t('기동 검사: 래퍼 방식은 MODE3_OIDC_CLIENT_ID 를 직접 줘야 한다 — Mode 1 공유 ID(GOOGLE_CLIENT_ID)로 떨어지지 않는다(최종 검토 I-2 a)', async () => {
  let started = null;
  try { started = await startIsolatedCia({ wrapper: true, readyTimeoutMs: 8000, env: { MODE3_OIDC_CLIENT_ID: '', GOOGLE_CLIENT_ID: 'mode3-test-client' } }); }
  catch (e) { assert.match(e.message, /MODE3_OIDC_CLIENT_ID 가 없다/); return; }
  await started.stop(); assert.fail('공유 ID 로 떴다');
});
await t('기동 검사: MODE3_OIDC_CLIENT_ID 가 GOOGLE_CLIENT_ID(Mode 1 공유 ID)와 같으면 뜨지 않는다(재검토 Minor)', async () => {
  let started = null;
  try { started = await startIsolatedCia({ wrapper: true, readyTimeoutMs: 8000, env: { GOOGLE_CLIENT_ID: 'mode3-test-client' } }); }
  catch (e) { assert.match(e.message, /GOOGLE_CLIENT_ID\(Mode 1 공유 ID\)와 같다/); return; }
  await started.stop(); assert.fail('공유 ID 와 같은 ID 로 떴다');
});
console.log(fails ? `\n${fails} 실패` : '\n모두 통과');
process.exit(fails ? 1 : 0);
