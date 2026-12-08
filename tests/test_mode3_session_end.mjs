// tests/test_mode3_session_end.mjs — 서비스의 세션 끝내기 중계(스펙 2026-12-07 no-rcl §3.1·§7): POST /api/mode3/session/end 와
// 계정의 세션 키별 counter(sessionBound)로 끝난 세션의 로그인·재검증·세션 요청·중계를 거절하는지. 격리 zkIdP + 서비스 하나, 라이브러리로 로그인한다
// (에이전트·브라우저 없음). 등록부(TRACE) 없는 구성이라 계정은 첫 로그인에 배포되지 않는다 — 미배포 계정의 끝내기 가지를 본다. :8545·build/mode3 필요. (chain)
// 서비스는 지갑 종류 zkwrapper 로 띄운다 — 쿠키 세션의 장부 요청(/api/mode3/ledger)이 그 종류에서만 열린다(2026-12-08 최종 검토 I-3). 그 밖의 동작은 종류와 무관하다.
import assert from 'node:assert/strict';
import { ethers } from 'ethers';
import { startIsolatedMode3Stack } from './helpers/isolated_mode3_stack.mjs';
import { getProvider } from './helpers/mode3_chain.mjs';
import { userOf, loginAtService, executeCalldata } from './helpers/mode3_flow.mjs';
import { factoryAt, walletAt, signSessionEnd, walletInterface } from '../lib/mode3_onchain.js';
import { createSessionKey, signSessionRequest } from '../lib/mode3_wallet.js';

const stack = await startIsolatedMode3Stack({ userMode: 'web', rpEnv: { MODE3_WALLET_KIND: 'zkwrapper' } });
const { cia, rp, wallet } = stack;
const provider = getProvider();
const chainId = (await provider.getNetwork()).chainId;
const j = (o) => JSON.stringify(o, (k, v) => (typeof v === 'bigint' ? v.toString() : v));
let fails = 0; async function t(n, f) { try { await f(); console.log('ok   -', n); } catch (e) { fails++; console.log('FAIL -', n, '\n      ', e.stack ?? e.message); } }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const end = (body, origin = wallet.origin) => rp.post('/api/mode3/session/end', body, { Origin: origin });
const relay = (body) => rp.post('/api/mode3/relay', body, { Origin: wallet.origin });
const alive = async (r_s) => (await rp.post('/api/mode3/sessions/check', { r_s: [r_s] }, { Origin: wallet.origin })).body.alive[r_s];
// 서비스의 중계 계정(MODE3_RELAYER_INDEX 기본 0). 테스트 중에 이 계정으로 거래를 내는 것은 서비스뿐이다 — "거래가 없었다" 를 nonce 로 본다.
const relayerAddr = await (await provider.getSigner(0)).getAddress();
const sentByRelayer = () => provider.getTransactionCount(relayerAddr);
try {
  const info = (await rp.get('/api/mode3/rp_info')).body;
  const factory = factoryAt(info.factoryAddress, provider);
  /** 그 세션 키로 (PPID 의 계정, pk_i) 끝내기에 서명한 본문. account 를 주면 그 주소에 묶는다(다른 계정에 묶인 서명 사례). */
  const endBody = async (PPID, session, { account = null, pk_i = session.pk_i } = {}) => {
    const w = account ?? await factory.computeAddress(BigInt(PPID));
    return { PPID: String(PPID), pk_i: pk_i.toString(), sig: signSessionEnd(session.wallet, { chainId, wallet: w, pk_i }) };
  };
  const u = userOf(await cia.registerUser('12345', 'password123'), '12345');
  let A, B, PPID, account;

  await t('준비: 서비스에 로그인한다 — 응답의 root 칸은 regRoot 하나, 등록부 없는 구성이라 계정은 아직 배포되지 않았다', async () => {
    A = await loginAtService(stack, u, { provider });
    assert.equal(A.r.status, 200, j(A.r.body)); assert.equal(A.r.body.ok, true, j(A.r.body));
    assert.match(A.r.body.regRoot, /^[0-9]+$/); assert.equal('root' in A.r.body, false);
    PPID = A.r.body.PPID; account = await factory.computeAddress(BigInt(PPID));
    assert.equal(await provider.getCode(account), '0x');
    assert.equal(await alive(A.r_s), true);
    const listed = (await rp.get('/api/mode3/sessions')).body.sessions.find((s) => s.PPID === PPID);
    assert.equal(listed.regRoot, A.r.body.regRoot); assert.equal('root' in listed, false);
  });

  await t('모르는 키(미배포 계정): 서명이 맞아도 409 session_end_unknown — 배포도 거래도 없다', async () => {
    const n0 = await sentByRelayer();
    let r = await end(await endBody(PPID, createSessionKey()));
    assert.equal(r.status, 409, j(r.body)); assert.equal(r.body.reason, 'session_end_unknown');
    const otherPPID = (BigInt(PPID) + 1n).toString(), other = await factory.computeAddress(BigInt(otherPPID));
    r = await end(await endBody(otherPPID, createSessionKey()));
    assert.equal(r.status, 409, j(r.body)); assert.equal(r.body.reason, 'session_end_unknown');
    assert.equal(await provider.getCode(account), '0x'); assert.equal(await provider.getCode(other), '0x');
    assert.equal(await sentByRelayer(), n0, '중계 계정이 거래를 냈다');
  });

  await t('형식·서명: 400 malformed, 남의 키·다른 계정에 묶인 서명·high-s·v ∉ {27,28}·pk_i 0 은 400 session_end_bad_sig — 거래 없음', async () => {
    const n0 = await sentByRelayer();
    const good = await endBody(PPID, A.session);
    for (const b of [{ ...good, sig: undefined }, { ...good, pk_i: '0x12' }, { ...good, PPID: 'abc' }, { ...good, sig: '0x1234' }, { ...good, sig: good.sig.slice(2) }, { ...good, pk_i: ' 1' }]) {
      const r = await end(b); assert.equal(r.status, 400, j(b)); assert.equal(r.body.reason, 'malformed', j(b));
    }
    const s = ethers.Signature.from(good.sig);
    const N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
    // high-s: (r, n − s, v 뒤집기)는 같은 주소로 복원된다 — 계약의 _recover 는 거절하므로 서비스도 거래 전에 거절해야 한다
    const highS = ethers.concat([s.r, ethers.toBeHex(N - BigInt(s.s), 32), ethers.toBeHex(s.v === 27 ? 28 : 27, 1)]);
    const v29 = ethers.concat([s.r, s.s, ethers.toBeHex(29, 1)]);
    const bads = [
      ['남의 키', { ...good, sig: (await endBody(PPID, createSessionKey(), { pk_i: A.session.pk_i })).sig }],
      ['다른 계정에 묶인 서명', await endBody(PPID, A.session, { account: await factory.computeAddress(BigInt(PPID) + 1n) })],
      ['high-s', { ...good, sig: highS }],
      ['v=29', { ...good, sig: v29 }],
      ['pk_i 0', { ...good, pk_i: '0' }],
    ];
    for (const [name, b] of bads) { const r = await end(b); assert.equal(r.status, 400, `${name} ${j(r.body)}`); assert.equal(r.body.reason, 'session_end_bad_sig', name); }
    assert.equal(await provider.getCode(account), '0x'); assert.equal(await sentByRelayer(), n0);
    assert.equal(await alive(A.r_s), true, '거절된 끝내기가 세션을 지우면 안 된다');
  });

  let first;
  await t('끝내기: 서비스가 아는 세션이면 계정을 배포하고 endSession 을 보낸다 — 200, sessionBound = atNonce + 1, 서비스 세션이 사라진다', async () => {
    first = await end(await endBody(PPID, A.session));
    assert.equal(first.status, 200, j(first.body));
    assert.equal(first.body.ok, true); assert.equal(first.body.already, false); assert.match(first.body.txHash, /^0x[0-9a-f]{64}$/); assert.equal(first.body.atNonce, '0');
    assert.notEqual(await provider.getCode(account), '0x');
    assert.equal(await walletAt(account, provider).sessionBound(A.session.pk_i), 1n);
    const rc = await provider.getTransactionReceipt(first.body.txHash);
    assert.equal(rc.status, 1); assert.equal(rc.to.toLowerCase(), account.toLowerCase());
    const ev = rc.logs.map((l) => { try { return walletInterface.parseLog(l); } catch { return null; } }).find((x) => x?.name === 'SessionEnded');
    assert.equal(ev.args.pk_i, A.session.pk_i); assert.equal(ev.args.atNonce, 0n);
    assert.equal(await alive(A.r_s), false, '서비스 세션이 남아 있다');
  });

  await t('같은 요청을 다시 보내면 거래 없이 200 already:true — txHash null, 같은 atNonce', async () => {
    const n0 = await sentByRelayer();
    const again = await end(await endBody(PPID, A.session));
    assert.equal(again.status, 200, j(again.body));
    assert.deepEqual(again.body, { ok: true, txHash: null, atNonce: '0', already: true });
    assert.equal(await sentByRelayer(), n0, '다시 보낸 요청이 거래를 냈다');
  });

  await t('끝난 세션의 옛 증명: 그 세션 키로 낸 거래의 중계는 400 relay_gas(SessionBounded), 같은 세션 키로 다시 로그인하면 revoked_session', async () => {
    const x = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: A.proof, publicSignals: A.publicSignals, session: A.session });
    assert.equal(x.nonce, 0n);
    const r = await relay({ to: x.walletAddr, data: x.calldata });
    assert.equal(r.status, 400, j(r.body)); assert.equal(r.body.reason, 'relay_gas'); assert.match(String(r.body.detail), /SessionBounded/);
    const L = await loginAtService(stack, u, { provider, session: A.session });
    assert.deepEqual(L.r.body, { ok: false, reason: 'revoked_session' }, j(L.r.body));
    assert.notEqual(await alive(L.r_s), true, '끝난 세션 키로 서비스 세션이 생겼다');
  });

  await t('다른 세션 키로 새로 로그인하면 정상 — 그 세션의 거래도 중계된다', async () => {
    B = await loginAtService(stack, u, { provider });
    assert.equal(B.r.body.ok, true, j(B.r.body)); assert.equal(B.r.body.PPID, PPID);
    const x = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: B.proof, publicSignals: B.publicSignals, session: B.session });
    const r = await relay({ to: x.walletAddr, data: x.calldata });
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.deployed, false);
    assert.equal((await (await provider.getTransaction(r.body.txHash)).wait()).status, 1);
    assert.equal(await walletAt(account, provider).nonce(), 1n);
  });

  await t('서비스를 거치지 않고 체인에서 끝낸 세션: 재검증은 revoked_session 이고 서비스가 그 세션을 잊는다; 끝내기를 다시 보내면 already:true(atNonce 1)', async () => {
    const outsider = await provider.getSigner(7);
    const sig = (await endBody(PPID, B.session)).sig;
    await (await walletAt(account, outsider).endSession(B.session.pk_i, sig)).wait();
    assert.equal(await walletAt(account, provider).sessionBound(B.session.pk_i), 2n);
    const r = await rp.post('/api/mode3/revalidate', { r_s: B.r_s, proof: B.proof, publicSignals: B.publicSignals, sig: B.sig });
    assert.deepEqual(r.body, { ok: false, reason: 'revoked_session' }, j(r.body));
    assert.equal(await alive(B.r_s), false);
    const n0 = await sentByRelayer();
    const e = await end({ PPID, pk_i: B.session.pk_i.toString(), sig });
    assert.deepEqual(e.body, { ok: true, txHash: null, atNonce: '1', already: true }, j(e.body));
    assert.equal(await sentByRelayer(), n0);
  });

  await t('세션 요청(/api/mode3/request)도 끝난 세션이면 401 revoked_session 이고 그 세션을 잊는다', async () => {
    const C = await loginAtService(stack, u, { provider });
    assert.equal(C.r.body.ok, true, j(C.r.body));
    const ok = await rp.post('/api/mode3/request', { r_s: C.r_s, body: 'balance', sig: await signSessionRequest(C.session.wallet, C.r_s, 'balance') });
    assert.equal(ok.status, 200, j(ok.body));
    await (await walletAt(account, await provider.getSigner(7)).endSession(C.session.pk_i, (await endBody(PPID, C.session)).sig)).wait();
    const r = await rp.post('/api/mode3/request', { r_s: C.r_s, body: 'balance', sig: await signSessionRequest(C.session.wallet, C.r_s, 'balance') });
    assert.equal(r.status, 401, j(r.body)); assert.equal(r.body.reason, 'revoked_session');
    assert.equal(await alive(C.r_s), false);
  });

  // 2026-12-08(최종 검토 I-3): zkIdP 로그인의 쿠키 세션도 계정에서 끝난 세션을 받지 않는다(스펙 §14-5) — 쿠키 확인(zkidCookieAlive)과 장부 요청의 게이트(sessionGate)를 따로 본다.
  // 끝내기는 서비스를 거치지 않고 체인에서 한다 — 서비스의 끝내기 경로는 그 세션을 바로 잊어, sessionBound 를 읽지 않아도 거절되므로 그 확인을 시험하지 못한다.
  // 세션마다 먼저 부른 쪽이 그 세션을 잊으므로 세션 둘로 나눈다: F 는 장부 요청 먼저, G 는 /api/rp/me 먼저.
  const cookieLogin = async () => {
    const L = await loginAtService(stack, u, { provider, submit: false });
    const r = await rp.raw('/api/mode3/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ proof: L.proof, publicSignals: L.publicSignals, sig: L.sig, r_s: L.r_s }) });
    assert.equal(r.status, 200, await r.text());
    const cookie = r.headers.get('set-cookie')?.split(';')[0]; assert.ok(cookie, 'zkIdP 로그인이 쿠키를 주지 않았다');
    const me = () => rp.get('/api/rp/me', { Cookie: cookie });
    const ledger = () => rp.post('/api/mode3/ledger', { body: 'balance' }, { Cookie: cookie });
    let m = await me(); assert.equal(m.status, 200, j(m.body)); assert.equal(m.body.via, 'zkid');
    m = await ledger(); assert.equal(m.status, 200, j(m.body)); assert.equal(m.body.PPID, PPID);
    await (await walletAt(account, await provider.getSigner(7)).endSession(L.session.pk_i, (await endBody(PPID, L.session)).sig)).wait();
    assert.notEqual(await walletAt(account, provider).sessionBound(L.session.pk_i), 0n);
    return { ...L, me, ledger };
  };
  await t('쿠키 세션: 체인에서 끝낸 세션의 쿠키로 낸 장부 요청(/api/mode3/ledger)은 401 revoked_session 이고 서비스가 그 세션을 잊는다', async () => {
    const F = await cookieLogin();
    const l = await F.ledger(); assert.equal(l.status, 401, j(l.body)); assert.equal(l.body.reason, 'revoked_session');
    assert.equal(await alive(F.r_s), false);
    const m = await F.me(); assert.equal(m.status, 401, j(m.body)); assert.equal(m.body.reason, 'no_rp_session');
  });
  await t('쿠키 세션: 체인에서 끝낸 세션의 쿠키로 /api/rp/me 는 401 no_rp_session(로그인 안 됨)이고 서비스가 그 세션을 잊는다 — 그 뒤 장부 요청은 401 no_session', async () => {
    const G = await cookieLogin();
    const m = await G.me(); assert.equal(m.status, 401, j(m.body)); assert.equal(m.body.reason, 'no_rp_session');
    assert.equal(await alive(G.r_s), false);
    const l = await G.ledger(); assert.equal(l.status, 401, j(l.body)); assert.equal(l.body.reason, 'no_session');
  });

  await t('CORS: 지갑 오리진에만 ACAO(프리플라이트·실제), 다른 오리진은 없음', async () => {
    const pre = await rp.raw('/api/mode3/session/end', { method: 'OPTIONS', headers: { Origin: wallet.origin, 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'content-type' } });
    assert.equal(pre.headers.get('access-control-allow-origin'), wallet.origin);
    const post = (origin) => rp.raw('/api/mode3/session/end', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: origin }, body: '{}' });
    assert.equal((await post(wallet.origin)).headers.get('access-control-allow-origin'), wallet.origin);
    assert.equal((await post('http://evil.example')).headers.get('access-control-allow-origin'), null);
  });

  // 2026-12-07 검토 반영: 세션 끝내기 중계는 이 서비스에 로그인한 적 있는 (PPID, pk_i) 만 받는다 — 메모리의 세션 또는 로그인 로그의 색인.
  // PPID 는 체인에 공개돼 있어(execute 의 공개 입력) 배포된 계정에 아무 키나 받으면 누구나 그 계정의 중계 한도와 중계 계정의 가스를 쓰게 할 수 있다.
  let D, E;
  await t('로그인 로그의 색인: 같은 PPID 의 새 로그인이 옛 세션을 대체하고 서비스가 재기동해도, 로그인한 적 있는 옛 세션 키는 끝낼 수 있다(미배포 계정이면 배포까지)', async () => {
    D = await loginAtService(stack, u, { provider }); assert.equal(D.r.body.ok, true, j(D.r.body));
    E = await loginAtService(stack, u, { provider }); assert.equal(E.r.body.ok, true, j(E.r.body));
    assert.equal(await alive(D.r_s), false, '전제: 새 로그인이 옛 세션을 대체했다');
    const al = userOf(await cia.registerUser('67890', 'alicepw'), '67890');
    const S2 = await loginAtService(stack, al, { provider }); assert.equal(S2.r.body.ok, true, j(S2.r.body));
    const S2b = await loginAtService(stack, al, { provider }); assert.equal(S2b.r.body.ok, true, j(S2b.r.body));
    const acct2 = await factory.computeAddress(BigInt(S2.r.body.PPID));
    assert.equal(await provider.getCode(acct2), '0x', '전제: 등록부 없는 구성이라 계정이 아직 없다');
    await stack.restartRp({ MODE3_RELAY_RATE: '1' });   // 메모리의 세션이 모두 사라진다 — 남는 것은 로그인 로그뿐
    const r = await end(await endBody(S2.r.body.PPID, S2.session));
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.already, false); assert.equal(r.body.atNonce, '0');
    assert.notEqual(await provider.getCode(acct2), '0x');
    assert.equal(await walletAt(acct2, provider).sessionBound(S2.session.pk_i), 1n);
  });

  await t('배포된 계정에 로그인한 적 없는 키: 서명이 맞아도 409 session_end_unknown — sessionBound·중계 nonce·그 계정의 중계 한도(MODE3_RELAY_RATE=1)가 그대로다', async () => {
    assert.notEqual(await provider.getCode(account), '0x', '전제: 배포된 계정');
    const n0 = await sentByRelayer();
    for (let i = 0; i < 3; i++) {
      const k = createSessionKey();
      const r = await end(await endBody(PPID, k));
      assert.equal(r.status, 409, j(r.body)); assert.equal(r.body.reason, 'session_end_unknown');
      assert.equal(await walletAt(account, provider).sessionBound(k.pk_i), 0n);
    }
    assert.equal(await sentByRelayer(), n0, '모르는 키의 요청이 거래를 냈다');
    // 한도가 그대로다: 분당 1 인데 그 계정의 실제 끝내기(로그인한 적 있는 옛 키 D — 대체됐고 재기동도 지났다)가 통과한다
    const r = await end(await endBody(PPID, D.session));
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.already, false); assert.equal(r.body.atNonce, '1');
    assert.equal(await walletAt(account, provider).sessionBound(D.session.pk_i), 2n);
    // 그 한 자리를 쓴 뒤 같은 계정의 다음 요청(로그인한 키 E)은 429 — 중계와 같은 계정별 창
    const r2 = await end(await endBody(PPID, E.session));
    assert.equal(r2.status, 429, j(r2.body)); assert.equal(r2.body.reason, 'relay_rate_limited');
    assert.equal(await walletAt(account, provider).sessionBound(E.session.pk_i), 0n);
  });

  await t('검증기가 없으면(팩토리 상수 조회 실패) 503 relay_inactive — 마지막 사례(env 누적)', async () => {
    await stack.restartRp({ MODE3_RELAY_RATE: '', MODE3_RP_FACTORY_ADDRESS: cia.logAddress }, { waitActive: false });
    await sleep(1500);
    const r = await end(await endBody(PPID, createSessionKey()));
    assert.equal(r.status, 503, j(r.body)); assert.equal(r.body.reason, 'relay_inactive');
  });
} finally { await stack.stop(); provider.destroy(); }
console.log(fails ? `\n${fails} FAILED` : '\nall ok');
process.exit(fails ? 1 : 0);
