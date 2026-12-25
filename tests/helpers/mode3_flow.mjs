// V11 흐름 헬퍼(chain 테스트 공용) — 등록된 사용자로 (1) C_u 를 고르고 (2) /cia/issue(π_IdP 포함)를 부르고 (3) π_RP(로그인용)와 π_tx(거래용 — 2026-12-25)를 만든다.
// 테스트마다 같은 코드를 적지 않게 한다. 속성은 사용자(테스트)가 정한다(D15) — IdP 는 값을 보지 않으므로 어떤 벡터든 발급된다.
import { randomScalar, registerCtx, slotCtx } from '../../lib/mode3_credential.js';
import { createSessionKey, buildIssueRequest, buildAuthProof, buildCredentialProof, buildTxProof, syncRegistryTree, signChallenge } from '../../lib/mode3_wallet.js';
import { TX_PUB_INDEX, factoryAt, walletAt, signPayload, statementDigestFields, proofToCalldata, walletInterface } from '../../lib/mode3_onchain.js';

export const TESTUSER_ATTRS = Object.freeze([1990n, 410n, 0n, 0n, 0n, 0n]);   // testuser(12345) — 지갑 기본 profile { birthYear 1990, country KR } 의 인코딩
export const ALICE_ATTRS = Object.freeze([2005n, 840n, 0n, 0n, 0n, 0n]);      // alice(67890) — { birthYear 2005, country US }

/** registerUser 결과 + attrs → 사용자 묶음 { uid(bigint), s_u, auid, slot, attrs(bigint[]) }. 등록 키는 없다(2026-11-13) — 계정의 비밀은 s_u 하나. */
export function userOf(reg, uid, attrs = TESTUSER_ATTRS) {
  return { uid: BigInt(uid), s_u: reg.s_u, auid: reg.auid, slot: reg.slot, attrs: [...attrs] };
}

// ---- 요청 인증(스펙 2026-11-12 no-pk-u §3.2): 발급이 아닌 요청의 본문. 증명 하나(≈0.3초)씩 든다. ----
/** /cia/register 본문의 지갑 쪽 부분 { auid, n, …π_IdP } — 호출자가 { uid, pwd|code } 또는 { id_token } 을 더한다. reg = { s_u, auid }. */
export async function regBody(reg, uid, { n = randomScalar() } = {}) {
  return { auid: reg.auid.toString(), n: n.toString(), ...(await buildAuthProof({ uid: BigInt(uid), s_u: reg.s_u, ctx: await registerCtx({ n }) })) };
}
/** /cia/slot 본문. user = { uid(bigint), s_u }. */
export async function slotBody(user, nonce = randomScalar()) {
  return { uid: user.uid.toString(), nonce: nonce.toString(), ...(await buildAuthProof({ uid: user.uid, s_u: user.s_u, ctx: await slotCtx({ nonce }) })) };
}
// (/cia/revoke scope=session 본문 revokeSessionBody 는 2026-12-07 RCL 제거로 없앴다 — zkIdP 는 세션을 끝내지 않는다.)

/**
 * 세션 발급 한 번. 돌려주는 값 { r, req, session, r_s, r_rp, blind_u, cred } — r 은 CIA 응답, cred = r.body(토큰 묶음).
 * blind_u 를 같은 값으로 다시 주면 같은 C_u(재사용), 새 값이면 새 C_u(CIA 가 슬롯을 갱신·게시). max_height 가 없으면 provider 로 head+300.
 * uidInBody 는 본문의 uid 만 바꾼다(C_u 안의 uid 는 user.uid) — 시연 덮어쓰기 재현용. overrides 는 본문 필드를 덮는다(음성 케이스용).
 * n 은 발급 ctx 의 지갑 난수(2026-11-13) — 안 주면 buildIssueRequest 가 뽑는다. Google 토큰 nonce 를 미리 만든 테스트는 그때 쓴 n 을 준다.
 */
export async function issueV11(cia, user, { arid, chainid = 31337n, allowAgent = 0n, max_height, provider = null, blind_u = randomScalar(), r_s = randomScalar(), r_rp = randomScalar(), session = createSessionKey(), uidInBody = null, overrides = {}, n, post = (p, b) => cia.post(p, b) } = {}) {
  if (max_height === undefined) {
    if (!provider) throw new Error('issueV11: max_height 또는 provider 가 필요하다');
    max_height = BigInt(await provider.getBlockNumber()) + 300n;
  }
  const req = await buildIssueRequest({ uid: user.uid, s_u: user.s_u, blind_u, attrs: user.attrs, arid: BigInt(arid), r_rp, r_s, session, chainid, allowAgent, max_height, ...(n !== undefined ? { n } : {}) });
  if (uidInBody !== null) req.body.uid = String(uidInBody);
  const r = await post('/cia/issue', { ...req.body, ...overrides });
  return { r, req, session, r_s, r_rp, blind_u, cred: r.body, user };
}

/** 발급 결과로 π_RP 를 만든다. registry 를 안 주면 (provider, logAddress) 에서 동기화한다. slot 은 CIA 응답의 슬롯(재발급으로 바뀔 수 있다).
 *  2026-12-07(스펙 no-rcl §4): 폐기 트리·counter 가 증명에서 빠졌다. 2026-12-25: 이 증명은 서비스에만 낸다 — execute() 에 싣는 것은 proveTxV11 의 거래 증명이다. */
export async function proveV11(issued, { arid, pk_CIA, provider, logAddress, registry, slot = issued.cred?.slot ?? issued.user.slot, disclosure = null, ...removed } = {}) {
  for (const k of ['tree', 'counter', 'revokedSessions']) {
    if (Object.hasOwn(removed, k)) throw new Error(`proveV11: ${k} 는 없어졌다(2026-12-07 RCL 제거)`);
  }
  const u = issued.user;
  if (!registry) ({ tree: registry } = await syncRegistryTree(provider, logAddress));
  return buildCredentialProof({ uid: u.uid, arid: BigInt(arid), s_u: u.s_u, auid: u.auid, blind_u: issued.blind_u, r_rp: issued.r_rp, r_s: issued.r_s, pk_i: issued.session.pk_i, attrs: u.attrs, credential: issued.cred, pk_CIA, registry, slot, disclosure });
}

/** 발급 결과로 거래 증명 π_tx 를 만든다(2026-12-25 — circuits/pi_tx.circom, 공개 입력 9). 계정의 execute 가 받는 증명이다 — nonce 를 묶지 않아 어느 nonce 의 거래에도 쓴다. */
export async function proveTxV11(issued, { arid, pk_CIA, provider, logAddress, registry, slot = issued.cred?.slot ?? issued.user.slot } = {}) {
  const u = issued.user;
  if (!registry) ({ tree: registry } = await syncRegistryTree(provider, logAddress));
  return buildTxProof({ arid: BigInt(arid), s_u: u.s_u, auid: u.auid, r_rp: issued.r_rp, r_s: issued.r_s, pk_i: issued.session.pk_i, credential: issued.cred, pk_CIA, registry, slot });
}

// ---- 서비스(mode3_rp.js)까지(2026-12-07 스펙 no-rcl §7): 에이전트·브라우저 없이 라이브러리로 로그인하고 거래 calldata 를 만든다. ----
// stack 은 startIsolatedMode3Stack 의 결과({ cia, rp, relayIfBehind }). user 는 userOf(...) — user.blind_u 가 없으면 여기서 하나 정해 둔다
// (같은 사용자가 다시 로그인해도 C_u 가 바뀌지 않게 — 바뀌면 zkIdP 가 슬롯을 갈아 끼워 등록부 root 가 움직인다).
/** 챌린지 → 발급(issueV11) → 거울 맞추기 → π_RP·π_tx → POST /api/mode3/login. session 을 주면 그 세션 키로(같은 키로 다시 로그인하는 사례).
 *  돌려주는 proof·publicSignals 는 서비스에 낸 로그인 증명이고, tx = { proof, publicSignals } 는 같은 등록부로 만든 거래 증명이다(지갑이 로그인 때 만들어 두는 것과 같다 — executeCalldata 에 이것을 넘긴다).
 *  submit:false 면 로그인 요청을 보내지 않는다(r = null) — 호출자가 본문을 바꿔 보내는 사례. maxHeight 를 주면 그 유효 블록으로(없으면 head + 300 — 만료 사례가 짧은 수명을 준다). */
export async function loginAtService(stack, user, { provider, session = createSessionKey(), body = {}, submit = true, maxHeight } = {}) {
  const { cia, rp } = stack;
  if (user.blind_u === undefined) user.blind_u = randomScalar();
  const info = (await rp.get('/api/mode3/rp_info')).body;
  const keys = (await cia.get('/cia/public_keys')).body;
  const pk_CIA = { x: BigInt(keys.pk_CIA.x), y: BigInt(keys.pk_CIA.y) };
  const ch = (await rp.post('/api/mode3/challenge')).body;
  // chainid 는 그 체인의 값(2026-12-23 — cluster 시험이 chainId 31339 노드 셋에 띄운다; hardhat :8545 면 그대로 31337)
  const iss = await issueV11(cia, user, { arid: info.arid, provider, chainid: (await provider.getNetwork()).chainId, r_s: BigInt(ch.r_s), r_rp: BigInt(ch.r_rp), blind_u: user.blind_u, session, ...(maxHeight !== undefined ? { max_height: BigInt(maxHeight) } : {}) });
  if (iss.r.status !== 200) throw new Error(`발급 실패(${iss.r.status}): ${JSON.stringify(iss.r.body)}`);
  await stack.relayIfBehind();   // 서비스와 계정은 거울을 읽는다 — 캐노니컬 최신으로 증명하므로 거울을 먼저 맞춘다
  const { tree: registry } = await syncRegistryTree(provider, cia.logAddress);
  const { proof, publicSignals } = await proveV11(iss, { arid: info.arid, pk_CIA, registry });
  const txp = await proveTxV11(iss, { arid: info.arid, pk_CIA, registry });
  const sig = await signChallenge(session.wallet, ch.r_s);
  const r = submit ? await rp.post('/api/mode3/login', { proof, publicSignals, sig, r_s: ch.r_s, ...body }) : null;
  return { r, iss, session, r_s: ch.r_s, r_rp: ch.r_rp, proof, publicSignals, sig, info, tx: { proof: txp.proof, publicSignals: txp.publicSignals } };
}

/** 이 거래 증명(π_tx — loginAtService 결과의 tx, nonce 를 묶지 않는다)과 세션 키로 execute calldata 를 만든다. nonce 를 안 주면 계정의 지금 값(미배포면 0).
 *  { walletAddr, calldata, deployNeeded, nonce } — 에이전트의 /wallet/tx/prepare 와 같은 모양. 로그인 증명(공개 입력 27)을 넘기면 던진다 — 체인에 내는 증명이 아니다. */
export async function executeCalldata({ provider, factoryAddress, proof, publicSignals, session, to = '0x000000000000000000000000000000000000dEaD', value = 0n, data = '0x', nonce = null }) {
  if (!Array.isArray(publicSignals) || publicSignals.length !== TX_PUB_INDEX.COUNT) throw new Error(`executeCalldata: 거래 증명(pi_tx)의 공개 입력 ${TX_PUB_INDEX.COUNT}칸이 필요하다 — 받은 것 ${publicSignals?.length}칸(로그인 증명은 체인에 내지 않는다. loginAtService 결과의 tx 를 넘긴다)`);
  const PPID = BigInt(publicSignals[TX_PUB_INDEX.PPID]);
  const walletAddr = await factoryAt(factoryAddress, provider).computeAddress(PPID);
  const deployed = (await provider.getCode(walletAddr)) !== '0x';
  const n = nonce ?? (deployed ? await walletAt(walletAddr, provider).nonce() : 0n);
  const payload = { to, value, data, nonce: n };
  const sig = signPayload(session.wallet, { chainId: (await provider.getNetwork()).chainId, wallet: walletAddr, ...payload, ...statementDigestFields(publicSignals) });
  const { a, b, c, pub } = await proofToCalldata(proof, publicSignals);
  return { walletAddr, calldata: walletInterface.encodeFunctionData('execute', [payload, sig, a, b, c, pub]), deployNeeded: !deployed, nonce: n };
}
