// tests/test_mode3_user_core.mjs — 브라우저 사용자 코어를 Node 에서(메모리 kv·진짜 snarkjs) 격리 IdP·RP 에 대고 돌린다. 등록 → 로그인(RP 검증) → 재검증 →
// 세션 요청 → 트랜잭션(RP 릴레이 — 거래 증명 π_tx, 2026-12-25) → 조건을 실은 거래의 거절 → 세션 끝내기(서비스 중계, 2026-12-07 RCL 제거) → 잠금·해제 → 시연 가짜 증명·서명.
// :8545·build/mode3 필요. (chain)
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { startIsolatedMode3Stack } from './helpers/isolated_mode3_stack.mjs';
import { getProvider } from './helpers/mode3_chain.mjs';
import { createMemKv } from '../mode3/user/core/kv_mem.js';
import { createUserCore } from '../mode3/user/core/user_core.js';
import { walletAt, PUB_INDEX, TX_PUB_INDEX, decodeExecuteCalldata } from '../lib/mode3_onchain.js';
import * as snarkjs from 'snarkjs';

// 정적 서버는 dist 가 없으면 기동을 거부한다 — 단독 실행도 되게 여기서 만든다.
execFileSync('node', ['scripts/build_user_app.mjs'], { stdio: 'inherit' });
const stack = await startIsolatedMode3Stack({ userMode: 'web', autoRelay: true });
const { wallet, rp, cia } = stack;
const provider = getProvider();
let fails = 0; async function t(n, f) { try { await f(); console.log('ok   -', n); } catch (e) { fails++; console.log('FAIL -', n, '\n      ', e.stack ?? e.message); } }
const j = (o) => JSON.stringify(o, (k, v) => (typeof v === 'bigint' ? v.toString() : v));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
try {
  const config = (await wallet.get('/user/config')).body;
  const kv = createMemKv();
  const fullProve = { idp: (input, w, z) => snarkjs.groth16.fullProve(input, w, z), cred: (input, w, z) => snarkjs.groth16.fullProve(input, w, z), tx: (input, w, z) => snarkjs.groth16.fullProve(input, w, z) };
  const core = createUserCore({ kv, config, provider, canonProvider: provider, fullProve });
  // RP 가 팩토리를 배포하고 검증기를 켤 때까지 기다린다(2026-12-25 전에는 맨 끝에 배포되던 AttrGate 주소를 기다렸다 — 없앴다)
  let info = (await rp.get('/api/mode3/rp_info')).body;
  for (let i = 0; i < 50 && !(info.active && info.factoryAddress); i++) { await sleep(200); info = (await rp.get('/api/mode3/rp_info')).body; }
  const PW = 'vault-pw-1';
  const loginBody = (ch, extra = {}) => ({ arid: info.arid, origin: info.origin, cert_s: info.cert_s, pk_trace: info.pk_trace, r_s: ch.r_s, r_rp: ch.r_rp, allowAgent: '0', factoryAddress: info.factoryAddress, ...extra });
  const challenge = async () => (await rp.post('/api/mode3/challenge')).body;
  async function relayAndRecord(r_s, p) {
    const r = await rp.post(config.relayPath, { to: p.walletAddr, data: p.calldata }, { Origin: wallet.origin });
    assert.equal(r.status, 200, j(r.body));
    for (let i = 0; i < 60; i++) { const rec = await core.recordTx({ r_s, txHash: r.body.txHash }); if (rec.status !== 202) return { relay: r.body, rec }; await sleep(300); }
    throw new Error('영수증 없음');
  }
  let rs1;

  await t('미등록: status.registered=false, 금고 없음, login 은 409 not_registered', async () => {
    const s = await core.status(); assert.equal(s.status, 200); assert.equal(s.body.registered, false); assert.equal(core.vault.hasVault(), false);
    assert.equal((await core.login(loginBody(await challenge()), { verifiedOrigin: info.origin })).body.reason, 'not_registered');
    assert.deepEqual(await core.health(), { registered: false, hasCred: false, sessions: 0, rpCount: 0, txs: 0, disclosedTxs: 0 });
  });
  await t('등록 재시도: 첫 시도가 IdP 401 로 실패해도 금고는 남는다 — 다른 금고 비밀번호로 재시도하면 400 bad_password, 같은 비밀번호면 다음 케이스가 201', async () => {
    const r1 = await core.register({ uid: '12345', pwd: 'wrong-idp-pw', profile: { birthYear: '1990', country: 'KR' }, vaultPassword: PW });
    assert.ok(r1.status === 401 || r1.status === 502, j(r1)); assert.equal(r1.body.reason, 'register_failed');
    await core.vault.refresh(); assert.equal(core.vault.hasVault(), true);
    const r2 = await core.register({ uid: '12345', pwd: 'password123', profile: { birthYear: '1990', country: 'KR' }, vaultPassword: 'other-pw' });
    assert.equal(r2.status, 400, j(r2.body)); assert.equal(r2.body.reason, 'bad_password');
    assert.equal((await core.status()).body.registered, false);
  });
  await t('등록: 금고를 만들고 IdP 에 등록 — registration 은 평문(공개 부분), secrets 는 암호문, 비밀은 kv 어디에도 평문으로 없다', async () => {
    const r = await core.register({ uid: '12345', pwd: 'password123', profile: { birthYear: '1990', country: 'KR' }, vaultPassword: PW });
    assert.equal(r.status, 201, j(r.body)); assert.equal(r.body.uid, '12345'); assert.deepEqual(r.body.attrs, ['1990', '410', '0', '0', '0', '0']);
    const reg = await kv.get('registration'); assert.equal(reg.uid, '12345'); assert.ok(!('s_u' in reg) && !('sk_u' in reg) && !('pk_u' in reg));
    const sec = await kv.get('secrets'); assert.ok(sec.iv && sec.ct);
    const secrets = await core.vault.readSecrets(); assert.equal('sk_u' in secrets, false); assert.match(secrets.s_u, /^[0-9]+$/);
    const all = {}; for (const k of await kv.keys()) all[k] = await kv.get(k);
    const dump = j(all); assert.ok(!dump.includes(secrets.s_u), '비밀 평문이 kv 어디에도 없다');
    assert.equal((await core.register({ uid: '12345', pwd: 'password123', vaultPassword: PW })).body.reason, 'already_registered');
    assert.equal((await core.health()).registered, true);
  });
  await t('잠금: lock() 뒤 login 은 423 locked, 틀린 비밀번호 unlock false, 맞으면 true', async () => {
    await core.vault.lock(); assert.equal(core.vault.isUnlocked(), false);
    assert.equal((await core.login(loginBody(await challenge()), { verifiedOrigin: info.origin })).status, 423);
    assert.equal(await core.vault.unlock('wrong'), false); assert.equal(await core.vault.unlock(PW), true);
  });
  await t('로그인: π_IdP 발급 → π_RP → RP /api/mode3/login ok; 응답에 비밀·uid 없음; 세션 저장·증명 캐시(proofCaches) 저장·세션키는 secrets 에만', async () => {
    const ch = await challenge(); rs1 = ch.r_s;
    const r = await core.login(loginBody(ch), { verifiedOrigin: info.origin, serviceName: 'zkONE', policy: { minAge: 19, allowedCountries: ['KR', 'JP'] } });   // serviceName·policy 는 표기용(2026-10-16)
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.issued, true); assert.ok(r.body.timings.proveMs > 0);
    for (const k of ['s_u', 'sk_u', 'blind_u', 'uid', 'sessionPrivKey', 'witness']) assert.ok(!j(r.body).includes(`"${k}"`), k);
    const v = await rp.post('/api/mode3/login', { proof: r.body.proof, publicSignals: r.body.publicSignals, sig: r.body.sig, r_s: ch.r_s });
    assert.equal(v.body.ok, true, j(v.body));
    const sessions = await kv.get('sessions'); const s = sessions[ch.r_s];
    assert.equal(s.origin, info.origin); assert.ok(s.proofCaches?.['0']?.proof); assert.ok(!('sessionPrivKey' in s)); assert.match(s.account, /^0x[0-9a-fA-F]{40}$/);
    assert.ok((await core.vault.readSecrets()).sessionKeys[ch.r_s]);
    assert.equal((await core.status()).body.sessions[ch.r_s].serviceName, 'zkONE'); assert.deepEqual((await core.status()).body.sessions[ch.r_s].allowedCountries, ['KR', 'JP']); assert.equal((await core.status()).body.sessions[ch.r_s].minAge, 19); assert.equal((await core.status()).body.sessions[ch.r_s].origin, info.origin);
    assert.deepEqual(await core.health(), { registered: true, hasCred: true, sessions: 1, rpCount: 1, txs: 0, disclosedTxs: 0 });
  });
  // 2026-11-18(사용자 요청 "각 zkp 를 확인할 수 있게"): 만든 증명과 공개 입력을 kv `proofs` 에 남긴다 — 화면의 "영지식 증명" 카드가 읽는다.
  await t('증명 기록: 등록(π_IdP)·발급(π_IdP)·로그인(π_cred)이 용도·대상과 함께 남는다 — 최신이 앞, 비밀 없음', async () => {
    const r = await core.proofs(); assert.equal(r.status, 200, j(r.body));
    const ps = r.body.proofs;
    const reg = ps.find((x) => x.purpose === 'register'), iss = ps.find((x) => x.purpose === 'issue'), lg = ps.find((x) => x.purpose === 'login');
    assert.ok(reg && iss && lg, `용도: ${j(ps.map((x) => [x.kind, x.purpose]))}`);
    assert.equal(reg.kind, 'pi_idp'); assert.equal(reg.publicSignals.length, 10);
    assert.equal(iss.kind, 'pi_idp'); assert.equal(iss.publicSignals.length, 10); assert.equal(iss.arid, info.arid); assert.equal(iss.serviceName, 'zkONE');
    // 2026-11-19: pk_trace·tag 다섯 칸이, 2026-12-07(RCL 제거): 폐기 root·counter 가 빠졌다 — 27개
    assert.equal(lg.kind, 'pi_cred'); assert.equal(lg.publicSignals.length, PUB_INDEX.COUNT);
    assert.equal(lg.publicSignals[PUB_INDEX.ARID], info.arid); assert.equal(lg.origin, info.origin); assert.equal(lg.serviceName, 'zkONE'); assert.equal(lg.r_s, rs1);
    for (const x of ps) { assert.match(x.id, /^[0-9a-z-]+$/); assert.ok(Number.isFinite(x.at) && x.ms >= 0); assert.ok(x.proof?.pi_a && x.proof?.pi_b && x.proof?.pi_c, 'Groth16 증명 본체'); }
    assert.ok(ps.indexOf(lg) < ps.indexOf(iss) && ps.indexOf(iss) < ps.indexOf(reg), '최신이 앞');
    assert.deepEqual(new Set(ps.map((x) => x.id)).size, ps.length, 'id 는 서로 다르다');
    const sec = await core.vault.readSecrets();
    for (const secret of [sec.s_u, sec.blind_u, ...Object.values(sec.sessionKeys ?? {})].filter(Boolean)) assert.ok(!j(ps).includes(String(secret)), '증명 기록에 비밀이 있다');
  });
  // 2026-11-17(passkey-web 미뤄 둔 Minor C): web 모드는 passkey-web 이전과 같다 — IdP 401(auth_code_required·bad_code)은 502 issue_failed 로 뭉치고,
  // passkey_ 로 시작하는 태그 오류도 409 가 아니라 500 internal 이다(둘 다 passkey-web 에서만 그대로 넘긴다). 같은 kv(열린 금고·등록)를 쓰는 코어에 IdP 응답·증명기만 바꿔 끼운다.
  await t('web 모드: IdP 401 auth_code_required·bad_code 는 502 issue_failed, passkey_ 태그 오류는 500 internal(세션은 늘지 않는다)', async () => {
    const before = Object.keys((await kv.get('sessions')) ?? {}).length;
    let issueHits = 0;
    const issue401 = (reason) => async (url, init) => (String(url).endsWith('/cia/issue') ? (issueHits++, new Response(JSON.stringify({ error: reason, reason }), { status: 401, headers: { 'Content-Type': 'application/json' } })) : fetch(url, init));
    for (const reason of ['auth_code_required', 'bad_code']) {
      const w = createUserCore({ kv, config, provider, canonProvider: provider, fullProve, fetch: issue401(reason) });
      const h0 = issueHits;
      const r = await w.login(loginBody(await challenge()), { verifiedOrigin: info.origin });
      assert.equal(issueHits - h0, 1, `${reason}: 바꿔 끼운 /cia/issue 401 이 한 번 쓰였다`);
      assert.equal(r.status, 502, `${reason}: ${j(r.body)}`); assert.equal(r.body.reason, 'issue_failed'); assert.equal(r.body.cia?.reason, reason);
    }
    // 태그 오류를 던지는 증명기가 정말 불렸는지 센다 — 다른 이유의 500(예: 증명 전 단계의 오류)으로 통과하지 않게, detail 도 그 오류의 메시지여야 한다.
    let idpCalls = 0;
    const tagged = { idp: async () => { idpCalls++; throw Object.assign(new Error('시험: 태그 오류'), { reason: 'passkey_cancelled' }); }, cred: fullProve.cred, tx: fullProve.tx };
    const w2 = createUserCore({ kv, config, provider, canonProvider: provider, fullProve: tagged, log: () => {} });
    const r2 = await w2.login(loginBody(await challenge()), { verifiedOrigin: info.origin });
    assert.equal(idpCalls, 1, '태그 오류를 던지는 증명기가 한 번 불렸다');
    assert.equal(r2.status, 500, j(r2.body)); assert.equal(r2.body.reason, 'internal'); assert.equal(r2.body.detail, '시험: 태그 오류');
    assert.equal(Object.keys((await kv.get('sessions')) ?? {}).length, before);
  });
  await t('로그아웃·대체(2026-10-16): RP /api/mode3/logout 뒤 status() 가 세션을 정리한다; 다시 로그인하면 같은 PPID 의 이전 세션을 RP 가 대체하고 지갑 목록도 하나만 남는다', async () => {
    const before = Object.keys((await core.status()).body.sessions); assert.equal(before.length, 1);
    assert.equal((await rp.post('/api/mode3/logout', { r_s: rs1 })).body.removed, true);
    assert.deepEqual((await rp.post('/api/mode3/sessions/check', { r_s: [rs1] }, { Origin: wallet.origin })).body.alive, { [rs1]: false });
    assert.equal(Object.keys((await core.status()).body.sessions).length, 0, '로그아웃된 세션은 목록에서 빠진다');
    // 2026-10-21: RP 가 모르는 세션(재시작 뒤 등)의 로그아웃도 묘비를 남긴다 — removed:false 지만 check 는 false
    const unknown = '123456789012345678901234567890';
    assert.equal((await rp.post('/api/mode3/logout', { r_s: unknown })).body.removed, false);
    assert.deepEqual((await rp.post('/api/mode3/sessions/check', { r_s: [unknown] }, { Origin: wallet.origin })).body.alive, { [unknown]: false });
    // 다시 로그인 두 번 → RP 에는 최신 하나만(같은 PPID 대체), 지갑도 정리 뒤 하나만
    const chA = await challenge(); const a = await core.login(loginBody(chA), { verifiedOrigin: info.origin, serviceName: 'zkONE' }); assert.equal(a.status, 200, j(a.body));
    assert.equal((await rp.post('/api/mode3/login', { proof: a.body.proof, publicSignals: a.body.publicSignals, sig: a.body.sig, r_s: chA.r_s })).body.ok, true);
    const chB = await challenge(); const b = await core.login(loginBody(chB), { verifiedOrigin: info.origin, serviceName: 'zkONE' }); assert.equal(b.status, 200, j(b.body));
    assert.equal((await rp.post('/api/mode3/login', { proof: b.body.proof, publicSignals: b.body.publicSignals, sig: b.body.sig, r_s: chB.r_s })).body.ok, true);
    const alive = (await rp.post('/api/mode3/sessions/check', { r_s: [chA.r_s, chB.r_s] }, { Origin: wallet.origin })).body.alive;
    assert.deepEqual(alive, { [chA.r_s]: false, [chB.r_s]: true });
    const after = Object.keys((await core.status()).body.sessions); assert.deepEqual(after, [BigInt(chB.r_s).toString()]);
    rs1 = chB.r_s;   // 이후 케이스는 이 세션으로
  });
  await t('로그인 거절: verifiedOrigin 이 인증서 오리진과 다르면 403 bad_rp_cert, 같은 r_s 재사용은 409 duplicate_session', async () => {
    assert.equal((await core.login(loginBody(await challenge()), { verifiedOrigin: 'http://evil.example' })).body.reason, 'bad_rp_cert');
    assert.equal((await core.login(loginBody({ r_s: rs1, r_rp: '1' }), { verifiedOrigin: info.origin })).body.reason, 'duplicate_session');
  });
  await t('재검증: 캐시 히트(cacheHit:true) → RP ok; 다른 오리진·다른 arid 로는 404 no_session', async () => {
    const r = await core.revalidate({ r_s: rs1, origin: info.origin }); assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.cacheHit, true);
    assert.equal((await rp.post('/api/mode3/revalidate', { proof: r.body.proof, publicSignals: r.body.publicSignals, sig: r.body.sig, r_s: rs1 })).body.ok, true);
    assert.equal((await core.revalidate({ r_s: rs1, origin: 'http://other.example' })).status, 404);
    assert.equal((await core.revalidate({ r_s: rs1, origin: info.origin, arid: String(BigInt(info.arid) + 1n) })).status, 404);
  });
  await t('skipSync 재검증: 새로 연 페이지(팝업 — lastSync 없음)도 저장된 증명 캐시의 π 를 동기화 없이 그대로 → RP ok; 증명 캐시가 없으면 409 no_cached_proof', async () => {
    const fresh = await core.revalidate({ r_s: rs1, origin: info.origin }); assert.equal(fresh.status, 200, j(fresh.body));
    const popup = createUserCore({ kv, config, provider, canonProvider: provider, fullProve });   // 같은 kv 위의 새 코어 = 새 페이지
    const r = await popup.revalidate({ r_s: rs1, origin: info.origin, skipSync: true });
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.cacheHit, true); assert.equal(r.body.root, fresh.body.root); assert.equal(r.body.regRoot, fresh.body.regRoot);
    assert.equal((await rp.post('/api/mode3/revalidate', { proof: r.body.proof, publicSignals: r.body.publicSignals, sig: r.body.sig, r_s: rs1 })).body.ok, true);
    const sessions = await kv.get('sessions'); const s = sessions[rs1];
    await kv.set('sessions', { ...sessions, [rs1]: { ...s, proofCaches: {} } });
    try { const n = await popup.revalidate({ r_s: rs1, origin: info.origin, skipSync: true }); assert.equal(n.status, 409, j(n.body)); assert.equal(n.body.reason, 'no_cached_proof'); }
    finally { await kv.set('sessions', { ...(await kv.get('sessions')), [rs1]: s }); }   // 뒤 케이스를 위해 그대로 되돌린다
  });
  await t('세션 요청: 세션키 서명 → RP /api/mode3/request ok', async () => {
    const r = await core.request({ r_s: rs1, body: 'hello', origin: info.origin }); assert.equal(r.status, 200);
    assert.equal((await rp.post('/api/mode3/request', { r_s: rs1, body: 'hello', sig: r.body.sig })).body.ok, true);
    // 2026-11-05(B안): 'balance' 는 KRW 장부(처음 0)와 세션 계정의 실제 ETH 잔액(ethWei)을 돌려준다 — 거래 없는 RP 상호작용
    const b = await core.request({ r_s: rs1, body: 'balance', origin: info.origin }); assert.equal(b.status, 200);
    const q = (await rp.post('/api/mode3/request', { r_s: rs1, body: 'balance', sig: b.body.sig })).body; assert.equal(q.ok, true, j(q));
    assert.equal(q.balance.ledger.KRW, '0'); assert.equal(q.balance.ledger.ETH, '0'); assert.equal(q.balance.ethWei, '0'); assert.match(String(q.balance.account), /^0x[0-9a-fA-F]{40}$/);
    // 입금(시연) → 구매: KRW 가 깎이고 세션 계정에 실제 ETH 가 들어온다. 같은 서명 본문 재전송은 request_replayed.
    const dep = `deposit:${Date.now()}`; const ds = await core.request({ r_s: rs1, body: dep, origin: info.origin });
    const d = (await rp.post('/api/mode3/request', { r_s: rs1, body: dep, sig: ds.body.sig })).body; assert.equal(d.ok, true, j(d)); assert.equal(d.balance.ledger.KRW, '1,000,000');
    assert.equal((await rp.post('/api/mode3/request', { r_s: rs1, body: dep, sig: ds.body.sig })).body.reason, 'request_replayed');
    const buy = `buy:0.2:${Date.now()}`; const bs = await core.request({ r_s: rs1, body: buy, origin: info.origin });   // 0.2 × 4,210,000 = 842,000 KRW
    const y = (await rp.post('/api/mode3/request', { r_s: rs1, body: buy, sig: bs.body.sig })).body; assert.equal(y.ok, true, j(y));
    assert.equal(y.balance.ledger.KRW, '158,000'); assert.equal(y.balance.ledger.ETH, '0.2'); assert.equal(y.balance.ethWei, '200000000000000000'); assert.match(y.txHash, /^0x[0-9a-f]{64}$/);
    const over = `buy:0.1:${Date.now()}`; const os = await core.request({ r_s: rs1, body: over, origin: info.origin });
    assert.equal((await rp.post('/api/mode3/request', { r_s: rs1, body: over, sig: os.body.sig })).body.reason, 'insufficient_krw');
  });
  await t('트랜잭션: prepareTx → RP 릴레이(배포 포함) → recordTx 영수증 파싱 ok, txs 기록·health 카운터', async () => {
    // 체크섬(EIP-55)이 틀린 대소문자 입력도 받는다(2026-10-16) — 바이트가 같은 주소다
    const bad = await core.prepareTx({ r_s: rs1, to: '0x000000000000000000000000000000000000DEAD', value: '0', data: '0x' }); assert.equal(bad.status, 200, j(bad.body));
    const p = await core.prepareTx({ r_s: rs1, to: '0x000000000000000000000000000000000000dEaD', value: '0', data: '0x' });
    assert.equal(p.status, 200, j(p.body)); assert.equal(p.body.deployNeeded, true);
    const { relay, rec } = await relayAndRecord(rs1, p.body);
    assert.equal(relay.deployed, true); assert.equal(rec.status, 200, j(rec.body)); assert.equal(rec.body.ok, true); assert.equal(rec.body.executed.success, true);
    assert.equal((await kv.get('txs')).length, 1); assert.equal((await core.health()).txs, 1);
    const tx = (await core.status()).body.txs[0]; assert.equal(tx.txHash, relay.txHash); assert.equal(tx.to.toLowerCase(), '0x000000000000000000000000000000000000dead'); assert.equal(tx.value, '0'); assert.equal(tx.serviceName, 'zkONE'); assert.equal(tx.ok, true);   // 보낸 트랜잭션 목록(2026-10-16)
  });
  // 2026-12-25(거래용 회로): 거래에는 로그인 증명(π_RP)이 아니라 거래 증명 π_tx 가 실린다 — 이 방식(web)은 첫 거래 준비가 만들고(용도 tx 기록 하나), 등록부 root 가 같은 동안 다시 쓴다.
  // recordTx 는 그 기록에 거래 해시를 txHashes(여럿)로 단다. 로그인 증명의 기록에는 붙지 않는다.
  await t('증명 기록: 거래는 거래 증명(pi_tx, 공개 입력 아홉 칸 — auid_s·arid_s 없음)을 싣는다 — 앞 사례의 두 번의 준비가 기록 하나를 만들었고, recordTx 뒤 그 기록의 txHashes 에 거래 해시가 붙는다', async () => {
    const ps = (await core.proofs()).body.proofs;
    const tx = (await core.status()).body.txs[0];
    const hit = ps.filter((x) => (x.txHashes ?? []).includes(tx.txHash));
    assert.equal(hit.length, 1, `거래 해시가 붙은 증명: ${j(ps.map((x) => [x.kind, x.purpose, x.txHashes ?? null]))}`);
    assert.equal(hit[0].kind, 'pi_tx'); assert.equal(hit[0].purpose, 'tx'); assert.equal(hit[0].r_s, rs1);
    assert.equal(hit[0].publicSignals.length, TX_PUB_INDEX.COUNT); assert.equal('txHash' in hit[0], false, '옛 칸(txHash 하나)은 쓰지 않는다');
    assert.equal(ps.filter((x) => x.kind === 'pi_tx').length, 1, '같은 root 의 두 번째 준비가 거래 증명을 새로 만들었다');
    const lg = ps.find((x) => x.kind === 'pi_cred' && x.purpose === 'login' && x.r_s === rs1);
    assert.deepEqual(hit[0].publicSignals, lg.publicSignals.slice(0, TX_PUB_INDEX.COUNT), '같은 세션의 두 증명은 앞 아홉 칸이 같다');
    for (const k of ['AUID_S', 'ARID_S', 'R_S']) assert.equal(hit[0].publicSignals.includes(lg.publicSignals[PUB_INDEX[k]]), false, `${k} 가 거래 증명의 공개 입력에 있다`);
    assert.deepEqual(ps.filter((x) => x.kind === 'pi_cred' && (x.txHashes ?? []).length), [], '로그인 증명의 기록에 거래 해시가 붙었다');
    const onChain = decodeExecuteCalldata((await provider.getTransaction(tx.txHash)).data).pub.map(String);
    assert.deepEqual(onChain, hit[0].publicSignals, '체인에 실린 공개 입력이 거래 증명의 것이 아니다');
  });
  // 2026-12-25: 체인 위 속성 공개를 뺐다(사용자 결정) — 거래에 조건을 실은 요청은 증명·거래 없이 사유로 끝난다. 그전에는 AttrGate.claim 으로 조건 증명을 보냈다
  await t('조건을 실은 거래 요청: 400 tx_disclosure_removed — 만족하는 조건이든 아니든·범위든 집합이든 같다, 증명 기록·보낸 거래가 늘지 않고 disclosedTxs 는 0; 모르는 세션은 404', async () => {
    const year = new Date().getUTCFullYear(), to = '0x000000000000000000000000000000000000dEaD';
    const n0 = (await core.proofs()).body.proofs.length, t0 = (await core.health()).txs;
    for (const extra of [{ disclose: [{ lo: '1900', hi: String(year - Number(info.predicates.minAge)) }] }, { disclose: [{ lo: '2000', hi: '2001' }] }, { set: { slot: 1, members: info.predicates.allowedCountries } }]) {
      const p = await core.prepareTx({ r_s: rs1, to, value: '0', ...extra });
      assert.equal(p.status, 400, j(p.body)); assert.equal(p.body.reason, 'tx_disclosure_removed', j(p.body)); assert.equal('calldata' in p.body, false);
    }
    assert.equal((await core.proofs()).body.proofs.length, n0); assert.equal((await core.health()).txs, t0); assert.equal((await core.health()).disclosedTxs, 0);
    assert.equal('attrGateAddress' in info, false); assert.equal('attrGateAddress' in ((await core.status()).body.sessions[rs1] ?? {}), false);
    assert.equal((await core.prepareTx({ r_s: '7', to })).status, 404);
  });
  await t('시연 fake_proof: 다음 로그인의 증명만 바꿔친다 → RP bad_proof, demo 플래그; 그 다음 로그인은 정상', async () => {
    assert.equal((await core.demoOverride({ scope: 'fake_proof' })).status, 200);
    const ch = await challenge(); const r = await core.login(loginBody(ch), { verifiedOrigin: info.origin });
    assert.equal(r.status, 200); assert.equal(r.body.demo, 'override:fake_proof');
    assert.equal((await rp.post('/api/mode3/login', { proof: r.body.proof, publicSignals: r.body.publicSignals, sig: r.body.sig, r_s: ch.r_s })).body.reason, 'bad_proof');
    const ch2 = await challenge(); const r2 = await core.login(loginBody(ch2), { verifiedOrigin: info.origin });
    assert.equal((await rp.post('/api/mode3/login', { proof: r2.body.proof, publicSignals: r2.body.publicSignals, sig: r2.body.sig, r_s: ch2.r_s })).body.ok, true);
  });
  // 2026-12-20(9부 M1): 중계는 로그인한 세션 키의 거래를 미리 자르지 않는다 — 실제 거래로 나가 계정이 BadSignature 로 거절한다
  await t('시연 fake_sig: 다음 트랜잭션 서명만 가짜 → 중계가 실제 거래로 보내 계정이 BadSignature 로 거절(200 rejected, 영수증 status 0)', async () => {
    assert.equal((await core.demoOverride({ scope: 'fake_sig' })).status, 200);
    const p = await core.prepareTx({ r_s: rs1, to: '0x000000000000000000000000000000000000dEaD' }); assert.equal(p.body.demo, 'override:fake_sig');
    const r = await rp.post(config.relayPath, { to: p.body.walletAddr, data: p.body.calldata }, { Origin: wallet.origin });
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.rejected, 'BadSignature', JSON.stringify(r.body));
    assert.equal((await provider.waitForTransaction(r.body.txHash)).status, 0);
  });
  await t('증명 기록: 상한 준비 — 기록 40개를 채워 둔다(세션 끝내기는 증명을 만들지 않는다 — 그 뒤 로그인이 둘을 더한다)', async () => {
    const old = await kv.get('proofs'); assert.ok(Array.isArray(old) && old.length > 0);
    await kv.set('proofs', Array.from({ length: 40 }, (_, i) => ({ ...old[0], id: `filler-${i}`, purpose: 'filler' })));
  });
  // 2026-12-07(RCL 제거): 옛 세션 폐기(core.revokeSession — π_IdP 로 zkIdP 에)는 없다. 이 방식(web)도 core.endSession 이 세션 키 서명을 그 서비스의
  // /api/mode3/session/end 로 보내고, 서비스가 계정의 endSession 을 중계한다. 지갑은 서비스의 200 뒤 체인의 sessionBound 를 직접 읽어 확인한 뒤에만 ended 를 적는다.
  // 2026-12-10(스펙 §15.2): 끝내도 세션·세션 키·캐시를 지우지 않는다 — 그 세션의 거래가 체인에서 거절된 뒤에 지운다. 재검증은 지금처럼 닫힌다(revoked_session, 그때 지운다).
  await t('세션 끝내기: 세션 키 서명을 서비스로 → 계정의 sessionBound 가 적히고 지갑은 ended 만 적는다(세션·세션키·캐시와 서비스 세션이 남는다), 재검증은 revoked_session; 지갑이 체인을 못 읽으면 503 chain_unavailable·ended 없음', async () => {
    const s0 = (await kv.get('sessions'))[rs1]; assert.ok(s0?.account, '전제: 세션에 계정 주소가 있다');
    // 서비스는 끝냈지만 지갑이 확인 읽기(provider.getCode)를 못 하면 지우지 않는다 — 다시 하면 서비스가 끝내기를 거래로 보내 계정이 거절하고(9부 M6) 그때 확인된다.
    const realGetCode = provider.getCode.bind(provider);
    provider.getCode = async () => { throw new Error('rpc down(test)'); };
    try {
      const bad = await core.endSession({ r_s: rs1 });
      assert.equal(bad.status, 503, j(bad.body)); assert.equal(bad.body.reason, 'chain_unavailable');
      assert.ok((await kv.get('sessions'))[rs1], '503 이면 세션이 지워지지 않는다');
      assert.equal((await kv.get('sessions'))[rs1].ended, undefined, '확인하지 못했는데 ended 를 적었다');
    } finally { provider.getCode = realGetCode; }
    assert.notEqual(await walletAt(s0.account, provider).sessionBound(BigInt(s0.pk_i)), 0n, '서비스는 첫 요청에서 이미 끝냈다');
    // 2026-12-20(9부 M6): 서비스는 이미 끝난 세션에 거래 없이 already 로 답하지 않는다 — 끝내기 거래가 나가 계정이 SessionAlreadyEnded 로 거절하고, 지갑은 counter 로 끝난 것을 확인해 ended 를 적는다
    const r = await core.endSession({ r_s: rs1 }); assert.equal(r.status, 409, j(r.body));
    assert.equal(r.body.reason, 'session_end_rejected'); assert.equal(r.body.rejected, 'SessionAlreadyEnded'); assert.match(String(r.body.txHash), /^0x[0-9a-fA-F]{64}$/);
    const bound1 = await walletAt(s0.account, provider).sessionBound(BigInt(s0.pk_i));
    assert.equal((await kv.get('sessions'))[rs1]?.ended?.atNonce, (bound1 - 1n).toString(), '세션에 ended 가 적히지 않았다');
    assert.ok((await kv.get('sessions'))[rs1].proofCaches, '끝내기가 증명 캐시를 지웠다'); assert.notEqual((await core.vault.readSecrets()).sessionKeys[rs1], undefined, '끝내기가 세션 키를 지웠다');
    const rv = await core.revalidate({ r_s: rs1, origin: info.origin });
    assert.equal(rv.status, 403, j(rv.body)); assert.equal(rv.body.reason, 'revoked_session', '끝낸 세션의 재검증은 닫힌다');
    assert.equal((await kv.get('sessions'))[rs1], undefined); assert.equal((await core.vault.readSecrets()).sessionKeys[rs1], undefined);
    assert.equal((await core.proofs()).body.proofs.length, 40, '세션 끝내기가 증명 기록을 늘렸다');
    // 보통의 성공 모양: 새 세션으로 다시 로그인하고(서비스에도) 끝낸다 — 서비스가 거래를 보내고, 지갑은 그 영수증에서 이 계정·이 세션 키의
    // SessionEnded 를 확인한 해시만 돌려준다(2026-12-08 남긴 지적 B4).
    const ch = await challenge();
    const lg = await core.login(loginBody(ch), { verifiedOrigin: info.origin }); assert.equal(lg.status, 200, j(lg.body));
    assert.equal((await rp.post('/api/mode3/login', { proof: lg.body.proof, publicSignals: lg.body.publicSignals, sig: lg.body.sig, r_s: ch.r_s })).body.ok, true);
    const rs2 = BigInt(ch.r_s).toString();
    const s2 = (await kv.get('sessions'))[rs2]; assert.ok(s2?.account, '새 세션에 계정 주소가 있다');
    const e = await core.endSession({ r_s: rs2 }); assert.equal(e.status, 200, j(e.body));
    assert.equal(e.body.ended, true); assert.equal(e.body.already, false);
    assert.match(String(e.body.txHash), /^0x[0-9a-fA-F]{64}$/, '지갑이 확인한 거래 해시가 없다');
    assert.equal((await provider.getTransactionReceipt(e.body.txHash)).status, 1);
    assert.notEqual(await walletAt(s2.account, provider).sessionBound(BigInt(s2.pk_i)), 0n);
    assert.equal((await kv.get('sessions'))[rs2]?.ended?.txHash, e.body.txHash); assert.notEqual((await core.vault.readSecrets()).sessionKeys[rs2], undefined);
    assert.ok((await rp.get('/api/mode3/sessions')).body.sessions.some((x) => x.r_s === `${rs2.slice(0, 8)}…`), '끝내기가 서비스 세션을 잊었다(스펙 §15.4)');
    assert.deepEqual((await core.status()).body.sessions[rs2]?.ended, (await kv.get('sessions'))[rs2].ended, 'status 의 세션 항목에 ended 가 없다');
  });
  await t('증명 기록: 세션 끝내기는 증명을 만들지 않는다 — 앞 사례의 로그인이 남긴 두 증명이 맨 앞이고(그 뒤의 끝내기가 아무것도 더하지 않았다) 최근 30개만 남는다', async () => {
    const ps = (await core.proofs()).body.proofs;
    assert.equal(ps.length, 30);
    assert.deepEqual(ps.slice(0, 2).map((x) => [x.kind, x.purpose]), [['pi_cred', 'login'], ['pi_idp', 'issue']], j(ps.slice(0, 3).map((x) => [x.kind, x.purpose])));
    assert.ok(ps.slice(2).every((x) => x.purpose === 'filler'));
    assert.equal(ps[0].publicSignals.length, PUB_INDEX.COUNT); assert.equal(ps[1].publicSignals.length, 10);
  });
  await t('속성 변경: 바뀌면 userCred·세션·캐시를 버린다(다음 로그인이 새 C_u), 같으면 changed:false', async () => {
    const same = await core.saveProfile({ birthYear: '1990', country: 'KR' }); assert.equal(same.body.changed, false);
    const diff = await core.saveProfile({ birthYear: '1991', country: 'KR' }); assert.equal(diff.body.changed, true);
    assert.equal((await kv.get('registration')).userCred, null); assert.deepEqual(await kv.get('sessions'), {});
    const ch = await challenge(); const r = await core.login(loginBody(ch), { verifiedOrigin: info.origin }); assert.equal(r.status, 200, j(r.body)); assert.ok(r.body.timings.userCredMs > 0, '새 C_u');
  });
  await t('비밀번호 변경·자동 잠금: changePassword 뒤 옛 비밀번호는 false, 새 것은 true; ttl 이 지나면 key() 가 null', async () => {
    assert.equal(await core.vault.changePassword(PW, 'pw-2'), true); await core.vault.lock();
    assert.equal(await core.vault.unlock(PW), false); assert.equal(await core.vault.unlock('pw-2'), true);
    const u = await kv.get('unlock'); await kv.set('unlock', { ...u, expiresAt: Date.now() - 1 });
    assert.equal(await core.vault.key(), null); assert.equal(await kv.get('unlock'), undefined);
  });
  await t('wipe(): 전부 지운다 — 금고 없음·미등록', async () => { await core.wipe(); assert.equal(core.vault.hasVault(), false); assert.equal((await core.status()).body.registered, false); });
  await t('증명 기록: wipe 가 함께 지운다', async () => { assert.deepEqual((await core.proofs()).body.proofs, []); });
  await t('자동 금고(2026-10-16): vaultPassword 없이 등록하면 비밀번호 없는 금고가 생기고 늘 열려 있다 — lock() 은 거절, changePassword 는 false, 로그인은 된다', async () => {
    // IdP 쪽 12345 는 위에서 이미 등록됐다 → 다른 데모 계정(alice/67890)으로.
    const r = await core.register({ uid: '67890', pwd: 'alicepw', profile: { birthYear: '1992', country: 'KR' } });
    assert.equal(r.status, 201, j(r.body));
    assert.equal(core.vault.hasVault(), true); assert.equal(core.vault.isAuto(), true); assert.equal(core.vault.isUnlocked(), true);
    assert.equal(await core.vault.lock(), false); assert.ok(await core.vault.key(), '잠그기 뒤에도 키가 있다');
    assert.equal(await core.vault.changePassword('x', 'yyyyyyyy'), false);
    const u = await kv.get('unlock'); assert.equal(u.expiresAt, null); assert.equal((await kv.get('meta')).mode, 'auto');
    const lg = await core.login(loginBody(await challenge()), { verifiedOrigin: info.origin }); assert.equal(lg.status, 200, j(lg.body));
  });
  await t('복구 코드(2026-10-21): recoveryCode() 는 zkd1.시드; wipe 뒤 recover(uid, code) 로 같은 auid·슬롯이 돌아오고 로그인 PPID 가 같다; zkd0(옛 형식)은 뒤 32바이트를 무시하고 0 으로 채운다; 틀린 코드 401, 모르는 uid 404, 형식 오류 400, 등록된 채로는 409', async () => {
    const before = await kv.get('registration'); const uid = before.uid;
    const c = await core.recoveryCode(); assert.equal(c.status, 200, j(c.body)); assert.match(c.body.code, /^zkd1\.[A-Za-z0-9_-]{43}$/); assert.equal(c.body.format, 'seed');
    const l0 = await core.login(loginBody(await challenge()), { verifiedOrigin: info.origin }); assert.equal(l0.status, 200, j(l0.body)); const ppid0 = l0.body.publicSignals[PUB_INDEX.PPID];
    assert.equal((await core.recover({ uid, code: c.body.code })).status, 409, '등록된 채로는 복구 불가');
    await core.wipe();
    assert.equal((await core.recover({ uid, code: 'nope' })).body.reason, 'bad_recovery_code');
    assert.equal((await core.recover({ uid, code: 'zkd1.' + 'A'.repeat(43) })).body.reason, 'recover_bad_code');
    assert.equal((await core.recover({ uid: '999999999', code: c.body.code })).body.reason, 'unknown_account');
    const r = await core.recover({ uid, code: c.body.code }); assert.equal(r.status, 200, j(r.body));
    const after = await kv.get('registration'); assert.equal(after.auid, before.auid); assert.equal('pk_u' in after, false); assert.equal(after.slot, before.slot);
    assert.equal((await core.recoveryCode()).body.code, c.body.code, '복구 뒤 같은 코드');
    const l1 = await core.login(loginBody(await challenge()), { verifiedOrigin: info.origin }); assert.equal(l1.status, 200, j(l1.body)); assert.equal(l1.body.publicSignals[PUB_INDEX.PPID], ppid0, '같은 PPID');
    // zkd0(시드 없는 옛 등록): 형식은 그대로 64바이트 — 뒤 32바이트(옛 sk_u 자리)는 읽을 때 무시하고 쓸 때 0 으로 채운다(스펙 no-pk-u §4.5).
    const sec = await core.vault.readSecrets();
    const raw = new Uint8Array(64); let v = BigInt(sec.s_u); for (let i = 31; i >= 0; i--) { raw[i] = Number(v & 0xffn); v >>= 8n; }
    raw.fill(0xab, 32);                                           // 옛 코드가 넣었을 임의의 sk_u
    const zkd0 = 'zkd0.' + Buffer.from(raw).toString('base64url');
    await core.wipe();
    const rec0 = await core.recover({ uid, code: zkd0 });
    assert.equal(rec0.status, 200, j(rec0.body)); assert.equal(rec0.body.format, 'raw'); assert.equal(rec0.body.auid, before.auid);
    const code0 = await core.recoveryCode();
    assert.equal(code0.body.format, 'raw');
    const back = Buffer.from(code0.body.code.slice(5), 'base64url');
    assert.equal(back.length, 64); assert.ok(back.subarray(32).every((b) => b === 0), '쓸 때 뒤 32바이트는 0');
    assert.deepEqual([...back.subarray(0, 32)], [...raw.subarray(0, 32)]);
    // 다음 테스트를 위해 시드 코드로 되돌려 둔다(같은 auid·같은 PPID)
    await core.wipe();
    assert.equal((await core.recover({ uid, code: c.body.code })).status, 200);
    const l2 = await core.login(loginBody(await challenge()), { verifiedOrigin: info.origin }); assert.equal(l2.status, 200, j(l2.body)); assert.equal(l2.body.publicSignals[PUB_INDEX.PPID], ppid0, 'zkd0 복구를 거쳐도 같은 PPID');
  });
  await t('로그인 조건 강제(2026-10-21): MODE3_REQUIRE_DISCLOSURE=1 로 재기동한 RP 는 술어 없는 로그인을 predicate_unmet 으로 거절하고, 국가·나이 술어가 있는 로그인은 받는다', async () => {
    await stack.restartRp({ MODE3_REQUIRE_DISCLOSURE: '1' });
    const info2 = (await rp.get('/api/mode3/rp_info')).body; assert.equal(info2.requireDisclosure, true);
    const ch = await challenge(); const a = await core.login(loginBody(ch), { verifiedOrigin: info.origin }); assert.equal(a.status, 200, j(a.body));
    const bad = (await rp.post('/api/mode3/login', { proof: a.body.proof, publicSignals: a.body.publicSignals, sig: a.body.sig, r_s: ch.r_s })).body;
    assert.equal(bad.ok, false); assert.equal(bad.reason, 'predicate_unmet');
    const year = new Date().getUTCFullYear();
    const ch2 = await challenge();
    const b = await core.login(loginBody(ch2, { disclose: [{ lo: String(info2.predicates.birthYearMin ?? '1900'), hi: String(year - Number(info2.predicates.minAge)) }, null, null, null], set: { slot: 1, members: info2.predicates.allowedCountries } }), { verifiedOrigin: info.origin });
    assert.equal(b.status, 200, j(b.body));
    const ok = (await rp.post('/api/mode3/login', { proof: b.body.proof, publicSignals: b.body.publicSignals, sig: b.body.sig, r_s: ch2.r_s })).body;
    assert.equal(ok.ok, true, j(ok)); assert.ok(ok.disclosure?.set, '세션에 국가 집합 공개가 실린다');
    // 리뷰 C-I1(2026-11-03): 재검증에도 같은 정책 게이트 — web 코어의 재검증 π 는 술어가 없으므로 predicate_unmet(세션 유지 불가, 다시 로그인).
    const rv = await core.revalidate({ r_s: ch2.r_s, origin: info.origin }); assert.equal(rv.status, 200, j(rv.body));
    const gate = (await rp.post('/api/mode3/revalidate', { proof: rv.body.proof, publicSignals: rv.body.publicSignals, sig: rv.body.sig, r_s: ch2.r_s })).body;
    assert.equal(gate.ok, false, j(gate)); assert.equal(gate.reason, 'predicate_unmet');
  });
} finally { await stack.stop(); }
process.exit(fails ? 1 : 0);
