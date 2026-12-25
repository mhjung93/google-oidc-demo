// tests/test_mode3_session_end.mjs — 서비스의 세션 끝내기 중계(스펙 2026-12-07 no-rcl §3.1·§7): POST /api/mode3/session/end 와
// 계정의 세션 키별 counter(sessionBound)로 끝난 세션의 로그인·재검증·세션 요청·중계를 거절하는지. 격리 zkIdP + 서비스 하나, 라이브러리로 로그인한다
// (에이전트·브라우저 없음). 등록부(TRACE) 없는 구성이라 계정은 첫 로그인에 배포되지 않는다 — 미배포 계정의 끝내기 가지를 본다. :8545·build/mode3 필요. (chain)
// 서비스는 지갑 종류 zkwrapper 로 띄운다 — 쿠키 세션의 장부 요청(/api/mode3/ledger)이 그 종류에서만 열린다(2026-12-08 최종 검토 I-3). 그 밖의 동작은 종류와 무관하다.
// 2026-12-10(스펙 §15): 끝냈거나 유효 블록이 지난 세션을 서비스가 미리 거르지 않는다 — 끝내기 뒤에도 서비스 세션이 남고, 그 세션의 거래는 중계가 그대로 보내
// 계정이 거절한다(SessionBounded·Expired — 실패한 거래가 체인에 남는다). 체인에 가지 않는 동작(세션 요청·장부)과 로그인·재검증은 지금처럼 거절한다.
// 2026-12-11(스펙 attr-save-retires-credential §6): 내려간 자격증명의 옛 증명 거래(StaleRegistryRoot)는 지갑의 표시(expectReject)가 있을 때만 같은 길로 보낸다.
// 쿠키 세션의 읽기는 등록부 root 가 바뀌어도 답한다(D5) — 움직이는 동작은 지금처럼 revalidate_required.
import assert from 'node:assert/strict';
import http from 'node:http';
import { ethers } from 'ethers';
import { startIsolatedMode3Stack } from './helpers/isolated_mode3_stack.mjs';
import { getProvider, mineBlocks } from './helpers/mode3_chain.mjs';
import { userOf, loginAtService, executeCalldata } from './helpers/mode3_flow.mjs';
import { factoryAt, walletAt, signSessionEnd, walletInterface, PUB_INDEX } from '../lib/mode3_onchain.js';
import { createSessionKey, signSessionRequest } from '../lib/mode3_wallet.js';
import { randomScalar } from '../lib/mode3_credential.js';
import { createConsoleHelpers } from '../lib/mode3_console.mjs';

// rootWindow 0(2026-12-11 스펙 attr-save-retires-credential §6 — 라이브 zkIdP 데모와 같다): 대체된 등록부 root 를 다음 블록부터 받지 않는다 — 옛 root 의 증명이 체인에서 StaleRegistryRoot 로 거절된다
// 분당 한도 50(2026-12-20 9부): 거절될 거래도 한 칸을 써서(속도 제한이 유일한 상한) 한 계정에 몰린 사례들이 한 분 안에 기본값 10 을 넘는다 — 한도 자체는 RATE=1 사례가 본다
const stack = await startIsolatedMode3Stack({ userMode: 'web', rpEnv: { MODE3_WALLET_KIND: 'zkwrapper', MODE3_ROOT_WINDOW: '0', MODE3_RELAY_RATE: '50' } });
const { cia, rp, wallet } = stack;
const provider = getProvider();
const chainId = (await provider.getNetwork()).chainId;
const j = (o) => JSON.stringify(o, (k, v) => (typeof v === 'bigint' ? v.toString() : v));
let fails = 0; async function t(n, f) { try { await f(); console.log('ok   -', n); } catch (e) { fails++; console.log('FAIL -', n, '\n      ', e.stack ?? e.message); } }
const until = async (what, cond, ms = 20_000) => {
  const deadline = Date.now() + ms;
  while (!(await cond())) { assert.ok(Date.now() < deadline, `${what} — ${ms / 1000}초 안에 오지 않았다`); await new Promise((r) => setTimeout(r, 200)); }
};
/**
 * 끄고 켤 수 있는 RPC 중계(2026-12-07 RCL 제거 뒤 남긴 지적) — 서비스의 CIA_RPC_URL 로 주고 메서드 단위로 끊는다. 평소에는 그대로 :8545 로 중계한다.
 * block(methods): 그 메서드만 JSON-RPC 오류로 돌려준다(배치 안의 다른 요청은 그대로 중계). failFrom(method): 그 메서드를 처음 본 요청부터 전부 오류.
 * stall(method, { after }): 답하지 않고 쥔다(아래). open(): 다시 그대로(쥔 것도 답한다). 테스트 도우미에 서비스의 RPC 를 끊는 수단이 없어 여기 둔다.
 */
async function startRpcProxy(upstream) {
  let blocked = new Set(), failFrom = null, failing = false, stalled = null, stallAfter = null, held = [];
  const server = http.createServer(async (req, res) => {
    try {
      const chunks = []; for await (const c of req) chunks.push(c);
      const raw = Buffer.concat(chunks).toString('utf8');
      const msg = JSON.parse(raw);
      const list = Array.isArray(msg) ? msg : [msg];
      // stall(method, { after }): 그 메서드가 든 요청은 답하지 않고 쥐고 있다(2026-12-20 판정 N2 — 답 없이 멈춘 RPC). open() 이 쥔 것을 위로 보내 답한다.
      // after 를 주면 그 메서드가 든 요청이 한 번 지나간 뒤부터 쥔다(판정 Q5 — 영수증은 주고 그 뒤의 읽기를 붙잡는다)
      if (stalled && stallAfter && list.some((m) => m.method === stallAfter)) stallAfter = null;
      else if (stalled && !stallAfter && list.some((m) => m.method === stalled)) { held.push({ raw, res }); return; }
      if (failFrom && list.some((m) => m.method === failFrom)) failing = true;
      const isBlocked = (m) => failing || blocked.has(m.method);
      const pass = list.filter((m) => !isBlocked(m));
      let answers = [];
      if (pass.length) {
        const up = await fetch(upstream, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(pass) });
        answers = await up.json();
      }
      const byId = new Map(answers.map((a) => [a.id, a]));
      const out = list.map((m) => (isBlocked(m) ? { jsonrpc: '2.0', id: m.id, error: { code: -32000, message: 'rpc proxy: blocked' } } : byId.get(m.id)));
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(Array.isArray(msg) ? out : out[0]));
    } catch (e) { res.writeHead(502); res.end(String(e.message)); }
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return {
    url: `http://127.0.0.1:${server.address().port}`,
    block(methods) { blocked = new Set(methods); },
    failFrom(method) { failFrom = method; failing = false; },
    stall(method, { after = null } = {}) { stalled = method; stallAfter = after; },
    open() {
      blocked = new Set(); failFrom = null; failing = false; stalled = null; stallAfter = null;
      for (const { raw, res } of held.splice(0)) {
        fetch(upstream, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: raw }).then((up) => up.text())
          .then((txt) => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(txt); }, (e) => { res.writeHead(502); res.end(String(e.message)); });
      }
    },
    close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(r); }),
  };
}
let proxy = null;
const end = (body, origin = wallet.origin) => rp.post('/api/mode3/session/end', body, { Origin: origin });
const relay = (body) => rp.post('/api/mode3/relay', body, { Origin: wallet.origin });
const alive = async (r_s) => (await rp.post('/api/mode3/sessions/check', { r_s: [r_s] }, { Origin: wallet.origin })).body.alive[r_s];
// 서비스의 중계 계정(MODE3_RELAYER_INDEX 기본 0). 테스트 중에 이 계정으로 거래를 내는 것은 서비스뿐이다 — "거래가 없었다" 를 nonce 로 본다.
const relayerAddr = await (await provider.getSigner(0)).getAddress();
const sentByRelayer = () => provider.getTransactionCount(relayerAddr);
/** 관리자 거래 목록(/api/mode3/txs)의 그 거래 — 영수증이 와 상태가 채워질 때까지 기다린다. */
const adminTx = async (txHash) => {
  let rec = null;
  await until('관리자 거래 목록의 상태', async () => { rec = (await rp.get('/api/mode3/txs', rp.adminHeaders)).body.txs.find((x) => x.txHash === txHash); return Boolean(rec) && rec.status !== 'pending'; });
  return rec;
};
const rejectedGas = {};   // 거절된 거래의 gasUsed(보고용) — 사유별
/** 거절될 중계 거래의 가스 한도(2026-12-20 판정 N1) — 실행에 넘길 600000 + 거래의 기본 가스(21000 + 호출 데이터 0 바이트 4·그 밖 16), 다만 EIP-7623 바닥값 21000 + 10 × (0 바이트 + 4 × 그 밖) 이상. */
const rejectLimitOf = (data) => {
  let z = 0n, nz = 0n;
  for (let i = 2; i < data.length; i += 2) { if (data.slice(i, i + 2) === '00') z++; else nz++; }
  const std = 21000n + 4n * z + 16n * nz + 600_000n, floor = 21000n + 10n * (z + 4n * nz);
  return std > floor ? std : floor;
};
/** 영수증의 블록 상태에 같은 호출을 같은 가스 한도로 다시 걸어 읽은 되돌림 이름(되돌려지지 않으면 null). */
const revertOf = async (rc) => {
  const tx = await provider.getTransaction(rc.hash);
  try { await provider.call({ from: tx.from, to: tx.to, data: tx.data, gasLimit: tx.gasLimit, blockTag: rc.blockNumber }); return null; }
  catch (e) { try { return walletInterface.parseError(e.data)?.name ?? null; } catch { return null; } }
};
try {
  const info = (await rp.get('/api/mode3/rp_info')).body;
  const factory = factoryAt(info.factoryAddress, provider);
  /** 그 세션 키로 (PPID 의 계정, pk_i, c) 끝내기에 서명한 본문. account 를 주면 그 주소에 묶는다(다른 계정에 묶인 서명 사례).
   *  c(2026-12-23 스펙 attacks-counter-multinode §3.1 — 세션 키가 서명한 값)를 주지 않으면 지갑과 같이 계정의 지금 nonce(미배포면 0). */
  const nonceOf = async (addr) => ((await provider.getCode(addr)) === '0x' ? 0n : await walletAt(addr, provider).nonce());
  const endBody = async (PPID, session, { account = null, pk_i = session.pk_i, c = null } = {}) => {
    const w = account ?? await factory.computeAddress(BigInt(PPID));
    const cc = c ?? await nonceOf(await factory.computeAddress(BigInt(PPID)));
    return { PPID: String(PPID), pk_i: pk_i.toString(), c: cc.toString(), sig: signSessionEnd(session.wallet, { chainId, wallet: w, pk_i, c: cc }) };
  };
  /** 계정에 직접 내는 끝내기(시험이 서비스를 거치지 않고) — endBody 의 c·서명 그대로. */
  const endDirect = async (acct, session, b) => walletAt(acct, await provider.getSigner(7)).endSession(session.pk_i, BigInt(b.c), b.sig);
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

  // 2026-12-20(9부 M6): 틀린 서명은 서비스가 자르지 않는다 — 로그인한 키면 실제 거래로 나가 계정이 BadSignature 로 거절한다(아래 끝내기 뒤의 사례). 형식은 그대로 400 malformed
  await t('형식: 400 malformed — 거래 없음', async () => {
    const n0 = await sentByRelayer();
    const good = await endBody(PPID, A.session);
    // 2026-12-23(스펙 attacks-counter-multinode §3.2): c 는 10진 글자열 필수, race 는 불리언만
    for (const b of [{ ...good, sig: undefined }, { ...good, pk_i: '0x12' }, { ...good, PPID: 'abc' }, { ...good, sig: '0x1234' }, { ...good, sig: good.sig.slice(2) }, { ...good, pk_i: ' 1' },
      { ...good, c: undefined }, { ...good, c: 0 }, { ...good, c: '-1' }, { ...good, c: '0x1' }, { ...good, c: ' 0' }, { ...good, c: '01' }, { ...good, c: (2n ** 256n).toString() },
      { ...good, race: 'yes' }, { ...good, race: 1 }, { ...good, race: null }]) {
      const r = await end(b); assert.equal(r.status, 400, j(b)); assert.equal(r.body.reason, 'malformed', j(b));
    }
    assert.equal(await provider.getCode(account), '0x'); assert.equal(await sentByRelayer(), n0);
  });
  /** 끝내기 거절 거래(M6): 200 { ok, txHash, rejected } 이고 영수증 status 0, 같은 호출을 그 블록에 다시 걸면 같은 이름. */
  const endRejected = async (r, name) => {
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.ok, true, j(r.body)); assert.equal(r.body.rejected, name, j(r.body)); assert.match(r.body.txHash, /^0x[0-9a-f]{64}$/);
    assert.equal('already' in r.body, false, 'already 는 없앴다');
    const rc = await provider.waitForTransaction(r.body.txHash);
    assert.equal(rc.status, 0, `${name}: 계정이 거절하지 않았다`); assert.equal(rc.to.toLowerCase(), account.toLowerCase());
    assert.equal(await revertOf(rc), name, '영수증의 되돌림 사유가 응답과 다르다');
    return rc;
  };

  let first;
  await t('끝내기: 서비스가 아는 세션이면 계정을 배포하고 endSession 을 보낸다 — 200, sessionBound = atNonce + 1, 서비스 세션은 남는다(화면이 먼저 알리지 않게 — 스펙 §15.4)', async () => {
    first = await end(await endBody(PPID, A.session));
    assert.equal(first.status, 200, j(first.body));
    assert.deepEqual(Object.keys(first.body).sort(), ['atNonce', 'ok', 'txHash'], j(first.body));
    assert.equal(first.body.ok, true); assert.match(first.body.txHash, /^0x[0-9a-f]{64}$/); assert.equal(first.body.atNonce, '0');
    assert.notEqual(await provider.getCode(account), '0x');
    assert.equal(await walletAt(account, provider).sessionBound(A.session.pk_i), 1n);
    const rc = await provider.getTransactionReceipt(first.body.txHash);
    assert.equal(rc.status, 1); assert.equal(rc.to.toLowerCase(), account.toLowerCase());
    const ev = rc.logs.map((l) => { try { return walletInterface.parseLog(l); } catch { return null; } }).find((x) => x?.name === 'SessionEnded');
    assert.equal(ev.args.pk_i, A.session.pk_i); assert.equal(ev.args.c, 0n);
    assert.equal(await alive(A.r_s), true, '끝내기가 서비스 세션을 잊었다');
    assert.ok((await rp.get('/api/mode3/sessions')).body.sessions.some((x) => x.PPID === PPID && x.pk_i === A.session.pk_i.toString()), '서비스의 세션 목록에서 빠졌다');
    // 관리자 거래 목록(/api/mode3/txs)에 그 거래가 session_end 로 남는다 — 그것이 부른 계정 배포의 거래 해시도 함께
    const txs = await rp.get('/api/mode3/txs', rp.adminHeaders);
    assert.equal(txs.status, 200, j(txs.body));
    const rec = txs.body.txs.find((x) => x.txHash === first.body.txHash);
    assert.ok(rec, `관리자 거래 목록에 끝내기 거래가 없다: ${j(txs.body.txs)}`);
    assert.equal(rec.kind, 'session_end'); assert.equal(rec.account.toLowerCase(), account.toLowerCase()); assert.equal(rec.PPID, PPID);
    assert.equal(rec.status, 'success'); assert.equal(rec.blockNumber, rc.blockNumber); assert.equal(rec.value, '0');
    assert.match(String(rec.deployTxHash), /^0x[0-9a-f]{64}$/, '미배포 계정이었으니 배포 거래 해시가 있어야 한다');
    assert.equal((await provider.getTransactionReceipt(rec.deployTxHash)).status, 1);
  });

  // 2026-12-20(9부 M6): 이미 끝낸 세션의 끝내기도 서비스가 거래 없이 답하지 않는다 — 실제 거래로 나가 계정이 SessionAlreadyEnded 로 거절한다. 누를 때마다 새 거래(M3)
  await t('M6: 같은 요청을 다시 보내면 실제 거래로 나가 200 rejected SessionAlreadyEnded(atNonce 0, 영수증 status 0) — 두 번 내면 서로 다른 거래 둘', async () => {
    const n0 = await sentByRelayer();
    const a = await end(await endBody(PPID, A.session)); await endRejected(a, 'SessionAlreadyEnded'); assert.equal(a.body.atNonce, '0');
    const b = await end(await endBody(PPID, A.session)); await endRejected(b, 'SessionAlreadyEnded');
    assert.notEqual(a.body.txHash, b.body.txHash);
    assert.equal(await sentByRelayer(), n0 + 2);
    assert.equal(await walletAt(account, provider).sessionBound(A.session.pk_i), 1n, '거절된 끝내기가 counter 를 바꿨다');
    assert.equal(await alive(A.r_s), true, '다시 보낸 끝내기가 서비스 세션을 잊었다');
    assert.equal((await adminTx(a.body.txHash)).rejected, 'SessionAlreadyEnded');
  });
  await t('M6: 틀린 서명(남의 키·다른 계정에 묶인 서명·high-s·v ∉ {27,28})도 서비스가 자르지 않는다 — 실제 거래로 나가 계정이 BadSignature 로 거절한다; 로그인한 적 없는 pk_i 0 은 409 session_end_unknown(서명보다 먼저)', async () => {
    const good = await endBody(PPID, A.session);
    const s = ethers.Signature.from(good.sig);
    const N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
    // high-s: (r, n − s, v 뒤집기)는 같은 주소로 복원된다 — 계약의 _recover 가 거절한다
    const highS = ethers.concat([s.r, ethers.toBeHex(N - BigInt(s.s), 32), ethers.toBeHex(s.v === 27 ? 28 : 27, 1)]);
    const v29 = ethers.concat([s.r, s.s, ethers.toBeHex(29, 1)]);
    const bads = [
      ['남의 키', { ...good, sig: (await endBody(PPID, createSessionKey(), { pk_i: A.session.pk_i })).sig }],
      ['다른 계정에 묶인 서명', await endBody(PPID, A.session, { account: await factory.computeAddress(BigInt(PPID) + 1n) })],
      ['high-s', { ...good, sig: highS }],
      ['v=29', { ...good, sig: v29 }],
      ['c 만 바꿈(서명이 c 를 덮는다 — 2026-12-23)', { ...good, c: (BigInt(good.c) + 5n).toString() }],
    ];
    const n0 = await sentByRelayer();
    for (const [name, b] of bads) { const r = await end(b); try { await endRejected(r, 'BadSignature'); } catch (e) { throw new Error(`${name}: ${e.message}`); } }
    assert.equal(await sentByRelayer(), n0 + bads.length);
    const z = await end({ ...good, pk_i: '0' }); assert.equal(z.status, 409, j(z.body)); assert.equal(z.body.reason, 'session_end_unknown');
    assert.equal(await sentByRelayer(), n0 + bads.length, '로그인한 적 없는 키의 끝내기가 거래를 냈다');
    assert.equal(await alive(A.r_s), true, '거절된 끝내기가 세션을 지우면 안 된다');
  });

  // (c 규칙 사례는 아래 "체인을 읽지 못할 때" 앞으로 옮겼다 — 같은 사용자의 새 로그인이 앞 사례들의 세션 A 를 바꾸지 않게)
  const cRuleCase = async () => {
    const G = await loginAtService(stack, u, { provider }); assert.equal(G.r.body.ok, true, j(G.r.body));
    const r1 = await end({ ...(await endBody(PPID, G.session, { c: 5n })), race: true });
    assert.equal(r1.status, 200, j(r1.body)); assert.equal(r1.body.ok, true); assert.equal(r1.body.atNonce, '5'); assert.equal(r1.body.lane, 'main');
    const rc1 = await provider.getTransactionReceipt(r1.body.txHash);
    assert.equal(r1.body.blockNumber, rc1.blockNumber); assert.equal(r1.body.txIndex, rc1.index);
    assert.equal(await walletAt(account, provider).sessionBound(G.session.pk_i), 6n);
    for (const c of [5n, 9n]) { const r = await end(await endBody(PPID, G.session, { c })); await endRejected(r, 'SessionAlreadyEnded'); assert.equal(r.body.atNonce, '5', `c ${c}: ${j(r.body)}`); }
    const r2 = await end(await endBody(PPID, G.session, { c: 2n }));
    assert.equal(r2.status, 200, j(r2.body)); assert.deepEqual(Object.keys(r2.body).sort(), ['atNonce', 'ok', 'txHash'], j(r2.body)); assert.equal(r2.body.atNonce, '2');
    assert.equal(await walletAt(account, provider).sessionBound(G.session.pk_i), 3n);
    // 거절된 끝내기에도 race 칸이 붙는다(채굴된 거래다)
    const r3 = await end({ ...(await endBody(PPID, G.session, { c: 2n })), race: true });
    await endRejected(r3, 'SessionAlreadyEnded'); assert.equal(r3.body.lane, 'main');
    const rc3 = await provider.getTransactionReceipt(r3.body.txHash); assert.equal(r3.body.blockNumber, rc3.blockNumber); assert.equal(r3.body.txIndex, rc3.index);
    const ss = await createConsoleHelpers({ provider }).session({ account, pk_i: G.session.pk_i.toString() });
    assert.equal(ss.ended, true, j(ss)); assert.equal(ss.c, '2', j(ss)); assert.equal(ss.bound, '3'); assert.equal('endedAtNonce' in ss, false, j(ss));
    const live = await createConsoleHelpers({ provider }).session({ account, pk_i: createSessionKey().pk_i.toString() });
    assert.equal(live.ended, false); assert.equal(live.c, null);
  };

  await t('끝난 세션의 거래: 중계가 미리 거르지 않고 보낸다 — 200 rejected SessionBounded, 영수증 status 0(실패한 거래가 체인에 남는다), 계정 nonce 그대로, 관리자 목록에 rejected', async () => {
    const x = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: A.tx.proof, publicSignals: A.tx.publicSignals, session: A.session });
    assert.equal(x.nonce, 0n); assert.equal(x.deployNeeded, false);
    const n0 = await sentByRelayer();
    const r = await relay({ to: x.walletAddr, data: x.calldata });
    assert.equal(r.status, 200, j(r.body));
    assert.equal(r.body.ok, true); assert.equal(r.body.rejected, 'SessionBounded'); assert.equal(r.body.deployed, false); assert.equal(r.body.deployTxHash, null); assert.match(r.body.txHash, /^0x[0-9a-f]{64}$/);
    const rc = await provider.waitForTransaction(r.body.txHash);
    assert.equal(rc.status, 0, '계정이 거절하지 않았다'); assert.equal(rc.to.toLowerCase(), account.toLowerCase());
    rejectedGas.SessionBounded = rc.gasUsed;
    assert.equal(await sentByRelayer(), n0 + 1, '중계 계정이 거래 하나를 냈어야 한다');
    assert.equal(await walletAt(account, provider).nonce(), 0n, '거절된 거래가 계정 nonce 를 올렸다');
    assert.equal(await walletAt(account, provider).sessionBound(A.session.pk_i), 1n);
    const rec = await adminTx(r.body.txHash);
    assert.equal(rec.rejected, 'SessionBounded'); assert.equal(rec.status, 'failed'); assert.equal(rec.blockNumber, rc.blockNumber); assert.equal(rec.account.toLowerCase(), account.toLowerCase());
  });

  // 2026-12-20(9부 M3): "(계정, 세션 키)마다 한 번만"(repeat) 을 없앴다 — 같은 호출 데이터를 다시 내면 새 거래가 나가고 계정이 다시 거절한다(속도 제한이 유일한 상한)
  await t('M3: 거절된 거래의 재전송 — 같은 호출 데이터를 차례로 두 번 더 내면 새 거래 둘(중계 계정 nonce +2), 모두 rejected SessionBounded·영수증 status 0', async () => {
    const x = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: A.tx.proof, publicSignals: A.tx.publicSignals, session: A.session });
    const n0 = await sentByRelayer();
    const hashes = [];
    for (let i = 0; i < 2; i++) {
      const r = await relay({ to: x.walletAddr, data: x.calldata });
      assert.equal(r.status, 200, `${i}: ${j(r.body)}`); assert.equal(r.body.rejected, 'SessionBounded'); assert.equal('repeat' in r.body, false, j(r.body));
      assert.equal((await provider.waitForTransaction(r.body.txHash)).status, 0);
      hashes.push(r.body.txHash);
    }
    assert.equal(new Set(hashes).size, 2, '다시 낸 거절이 같은 거래를 돌려줬다');
    assert.equal(await sentByRelayer(), n0 + 2);
  });

  // 로그인한 적 없는 세션 키: 증명은 만들 수 있어도(발급만 받고 이 서비스에 로그인하지 않음) 거절될 거래를 보내는 길에 들지 않는다 — 2026-12-20(9부 M2) 부터 사유 이름 relay_unknown_session
  await t('이 서비스에 로그인한 적 없는 세션 키의 끝난 세션 거래: 400 relay_unknown_session(SessionBounded) — 거래 없음(한도를 쓰지 않는 것은 아래 낮은 한도(2) 사례 N16 이 본다)', async () => {
    const k = createSessionKey();
    const L = await loginAtService(stack, u, { provider, session: k, submit: false });
    await (await endDirect(account, k, await endBody(PPID, k))).wait();
    const x = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: L.tx.proof, publicSignals: L.tx.publicSignals, session: k });
    const n0 = await sentByRelayer();
    for (let i = 0; i < 12; i++) {
      const r = await relay({ to: x.walletAddr, data: x.calldata });
      assert.equal(r.status, 400, `${i}: ${j(r.body)}`); assert.equal(r.body.reason, 'relay_unknown_session'); assert.equal(r.body.detail, 'SessionBounded');
    }
    assert.equal(await sentByRelayer(), n0, '모르는 세션 키의 거래를 보냈다');
  });

  // 2026-12-20(9부 M1): 서명 확인으로 자르던 것(relay_bad_sig)을 없앴다 — 계정이 서명보다 counter 를 먼저 보므로 끝난 세션 키의 증명을 베낀 거래는 SessionBounded 로 거절된다.
  // 공개된 거래를 베끼는 쪽이 쓰게 할 수 있는 것은 그 계정의 분당 한도만큼의 거절 거래다(사용자가 받아들인 상한 — 한도는 test_mode3_rp_relay 의 (아) 사례가 본다)
  await t('M1: 같은 증명에 서명이 틀린 payload(증명만 베낀 쪽) — 실제 거래로 나가 계정이 SessionBounded 로 거절한다(서명보다 counter 가 먼저), 계정 nonce 그대로', async () => {
    const thief = createSessionKey();   // 증명은 끝난 세션 A 의 것(체인에 공개돼 있다), payload 는 아무거나, 서명은 다른 키
    const bad = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: A.tx.proof, publicSignals: A.tx.publicSignals, session: thief, to: thief.wallet.address });
    // 서명만 A 의 키로 하고 payload 를 바꿔치기한 것(서명이 덮은 값과 다름)도 같다
    const good = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: A.tx.proof, publicSignals: A.tx.publicSignals, session: A.session });
    const dGood = walletInterface.decodeFunctionData('execute', good.calldata);
    const swapped = walletInterface.encodeFunctionData('execute', [{ ...dGood[0].toObject(), to: thief.wallet.address }, dGood[1], dGood[2], dGood[3], dGood[4], dGood[5]]);
    const n0 = await sentByRelayer();
    for (const data of [bad.calldata, swapped]) {
      const r = await relay({ to: bad.walletAddr, data });
      assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.rejected, 'SessionBounded', j(r.body));
      const rc = await provider.waitForTransaction(r.body.txHash); assert.equal(rc.status, 0); assert.equal(await revertOf(rc), 'SessionBounded');
    }
    assert.equal(await sentByRelayer(), n0 + 2);
    assert.equal(await walletAt(account, provider).nonce(), 0n);
  });

  // 2026-12-18(사용자 지시 "멋대로 로그아웃하지 말고 로그아웃 버튼 누르기 전에는 항상 로그인 상태 유지"): 서비스는 끝난·만료된 세션을 잊지 않는다 — 같은 사유로 계속 거절한다
  await t('끝난 세션 키의 재검증·로그인은 여전히 revoked_session — 서비스는 그 세션을 잊지 않는다(다시 해도 같은 사유)', async () => {
    assert.equal(await alive(A.r_s), true, '시험 전제: 끝내기 뒤에도 서비스 세션이 남아 있다');
    const rv = await rp.post('/api/mode3/revalidate', { r_s: A.r_s, proof: A.proof, publicSignals: A.publicSignals, sig: A.sig });
    assert.deepEqual(rv.body, { ok: false, reason: 'revoked_session' }, j(rv.body));
    assert.equal(await alive(A.r_s), true, '거절한 재검증이 서비스 세션을 잊었다');
    const rv2 = await rp.post('/api/mode3/revalidate', { r_s: A.r_s, proof: A.proof, publicSignals: A.publicSignals, sig: A.sig });
    assert.deepEqual(rv2.body, { ok: false, reason: 'revoked_session' }, j(rv2.body));
    const L = await loginAtService(stack, u, { provider, session: A.session });
    assert.deepEqual(L.r.body, { ok: false, reason: 'revoked_session' }, j(L.r.body));
    assert.notEqual(await alive(L.r_s), true, '끝난 세션 키로 서비스 세션이 생겼다');
    assert.equal(await alive(A.r_s), true, '거절한 로그인이 그 키의 서비스 세션을 잊었다');
  });

  // 2026-12-10 검토(F2)·2026-12-20(9부 M3): 같은 본문의 요청이 보내는 중에 겹쳐 오면 하나만 보낸다(보낸 뒤에는 자리를 비운다)
  await t('동시에 온 같은 거절 거래 요청 다섯: 거래는 하나(중계 계정 nonce +1), 답은 모두 같은 txHash', async () => {
    const Z = await loginAtService(stack, u, { provider }); assert.equal(Z.r.body.ok, true, j(Z.r.body));
    await (await endDirect(account, Z.session, await endBody(PPID, Z.session))).wait();
    const x = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: Z.tx.proof, publicSignals: Z.tx.publicSignals, session: Z.session });
    const n0 = await sentByRelayer();
    const rs = await Promise.all(Array.from({ length: 5 }, () => relay({ to: x.walletAddr, data: x.calldata })));
    for (const r of rs) { assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.rejected, 'SessionBounded', j(r.body)); }
    assert.equal(new Set(rs.map((r) => r.body.txHash)).size, 1, `답의 거래 해시가 여럿이다: ${j(rs.map((r) => r.body))}`);
    assert.equal(rs.filter((r) => 'repeat' in r.body).length, 0, j(rs.map((r) => r.body)));
    assert.equal(await sentByRelayer(), n0 + 1, '동시 요청이 거래를 여럿 냈다');
    assert.equal((await provider.waitForTransaction(rs[0].body.txHash)).status, 0);
  });

  // ---- 2026-12-11(스펙 attr-save-retires-credential §6·D6): 내려간 자격증명의 옛 증명 거래. 계정은 서명 검사 뒤에 root 를 보므로 StaleRegistryRoot 는 서명·nonce 가 맞은 거래다.
  //      중계는 "자격증명이 내려감" 과 "정직한 경합(남의 변경으로 root 만 바뀜)" 을 가를 수 없어 지갑의 표시(expectReject: 'StaleRegistryRoot')가 있을 때만 거절 거래 길로 보낸다 —
  //      같은 세 문턱(로그인한 적 있는 세션 키 · 세션 키 서명 · (계정, 세션 키)마다 한 번 — 그 자리는 사유와 무관하게 하나)과 같은 고정 가스. 표시가 없으면 지금처럼 relay_gas.
  //      자격증명은 다음 로그인의 교체(새 C_u — 옛 리프가 등록부에서 빠진다)로 내린다. 서비스에는 속성 저장의 은퇴·계정 폐기와 같은 되돌림이다(창 0 스택).
  //      사용자는 따로 가입시킨다(앞 사례들의 계정 nonce·배포 전제를 건드리지 않게). 계정은 먼저 정상 거래로 배포한다 — 중계는 미배포 계정을 가스 추정 전에 배포하므로.
  const STALE = 'StaleRegistryRoot';
  let RT = null;
  await t('준비(옛 증명): 가입 → 로그인 K·Z(옛 root) + 로그인하지 않은 키 N의 증명 → 다음 로그인이 자격증명을 바꾼다(root 바뀜) — 표시를 붙인 정상 거래(새 세션)는 지금처럼 실행된다(배포 포함, rejected 없음)', async () => {
    const su = await cia.post('/cia/signup', { id: 'retire-rt', pwd: 'retire-rt-pw' }); assert.equal(su.status, 201, j(su.body));
    const ru = userOf(await cia.registerUser(su.body.uid, 'retire-rt-pw'), su.body.uid);
    const K = await loginAtService(stack, ru, { provider }); assert.equal(K.r.body.ok, true, j(K.r.body));
    const Z = await loginAtService(stack, ru, { provider }); assert.equal(Z.r.body.ok, true, j(Z.r.body));
    const N = await loginAtService(stack, ru, { provider, submit: false });
    assert.equal(Z.r.body.regRoot, K.r.body.regRoot, '시험 전제: 같은 자격증명의 로그인은 root 를 바꾸지 않는다');
    assert.equal(String(N.publicSignals[PUB_INDEX.REG_ROOT]), K.r.body.regRoot);
    ru.blind_u = randomScalar();   // 다음 로그인이 새 C_u 를 올린다 — 옛 리프가 등록부에서 빠진다
    const M = await loginAtService(stack, ru, { provider }); assert.equal(M.r.body.ok, true, j(M.r.body));
    assert.notEqual(M.r.body.regRoot, K.r.body.regRoot, '시험 전제: 교체가 등록부 root 를 바꿨다');
    const acct = await factory.computeAddress(BigInt(K.r.body.PPID));
    assert.equal(await provider.getCode(acct), '0x', '시험 전제: 아직 배포되지 않은 계정');
    const x = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: M.tx.proof, publicSignals: M.tx.publicSignals, session: M.session });
    const r = await relay({ to: x.walletAddr, data: x.calldata, expectReject: STALE });
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.ok, true); assert.equal('rejected' in r.body, false, j(r.body)); assert.equal(r.body.deployed, true);
    assert.equal((await provider.waitForTransaction(r.body.txHash)).status, 1, '표시를 붙인 정상 거래가 실행되지 않았다');
    assert.equal(await walletAt(acct, provider).nonce(), 1n);
    RT = { ru, K, Z, N, M, acct };
  });
  const staleTx = (L, extra = {}) => executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: L.tx.proof, publicSignals: L.tx.publicSignals, session: L.session, ...extra });

  // 중계 한도(계정당 분당 10)는 relay_gas 답도 한 칸을 쓴다(표시 없는 StaleRegistryRoot 만 빼고 — 2026-12-12 최종 검토 M-5) — 같은 계정의 사례들이 한 분 안에 몰리므로 동시 요청(한꺼번에 다섯 칸)을 먼저 둔다.
  await t('동시에 온 같은 옛 증명 거래 요청 다섯(표시 있음): 거래는 하나(중계 계정 nonce +1), 답은 모두 같은 txHash·rejected StaleRegistryRoot', async () => {
    const x = await staleTx(RT.Z);
    const n0 = await sentByRelayer();
    const rs = await Promise.all(Array.from({ length: 5 }, () => relay({ to: x.walletAddr, data: x.calldata, expectReject: STALE })));
    for (const r of rs) { assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.rejected, STALE, j(r.body)); }
    assert.equal(new Set(rs.map((r) => r.body.txHash)).size, 1, `답의 거래 해시가 여럿이다: ${j(rs.map((r) => r.body))}`);
    assert.equal(rs.filter((r) => 'repeat' in r.body).length, 0, j(rs.map((r) => r.body)));
    assert.equal(await sentByRelayer(), n0 + 1, '동시 요청이 거래를 여럿 냈다');
    const rc = await provider.waitForTransaction(rs[0].body.txHash);
    assert.equal(rc.status, 0); assert.equal(await revertOf(rc), STALE);
    RT.zFirst = rs[0].body.txHash;
  });

  // 2026-12-12(최종 검토 M-5): 그 답은 속도 제한의 자리를 돌려준다 — 정직한 경합이면 지갑이 한 번 자동으로 다시 보내므로(D10) 한 번의 출금이 두 칸을 쓰지 않게.
  //   (이 파일의 분당 한도는 50 이라 여기서는 한도를 보지 않는다 — 낮은 한도(2)에서 그 뒤 정상 요청이 200 인지를 아래 N16 사례가 본다.)
  await t('옛 증명 거래 + 표시 없음: 지금처럼 400 relay_gas(detail StaleRegistryRoot) — 거래 없음(정직한 경합이 체인에 실패 거래를 남기지 않게; 한도를 쓰지 않는 것은 아래 낮은 한도(2) 사례 N16 이 본다)', async () => {
    assert.ok(RT, '시험 전제: 준비 사례');
    const x = await staleTx(RT.K);
    assert.equal(await (async () => { try { await provider.call({ to: x.walletAddr, data: x.calldata }); return null; } catch (e) { return walletInterface.parseError(e.data)?.name; } })(), STALE, '시험 전제: 지금 상태에서 StaleRegistryRoot 로 되돌려진다');
    const n0 = await sentByRelayer();
    for (let i = 0; i < 12; i++) {
      const r = await relay(i % 2 ? { to: x.walletAddr, data: x.calldata, expectReject: null } : { to: x.walletAddr, data: x.calldata });
      assert.equal(r.status, 400, `${i}: ${j(r.body)}`); assert.deepEqual(r.body, { ok: false, reason: 'relay_gas', detail: STALE }, `${i}`);
    }
    assert.equal(await sentByRelayer(), n0, '표시 없는 옛 증명 거래를 보냈다');
  });

  await t('표시의 값이 StaleRegistryRoot 가 아니면 400 relay_bad_calldata(detail expectReject) — 거래 없음', async () => {
    const x = await staleTx(RT.K);
    const n0 = await sentByRelayer();
    for (const v of ['SessionBounded', 'stale', 1, true, {}]) {
      const r = await relay({ to: x.walletAddr, data: x.calldata, expectReject: v });
      assert.equal(r.status, 400, `${j(v)}: ${j(r.body)}`); assert.deepEqual(r.body, { ok: false, reason: 'relay_bad_calldata', detail: 'expectReject' }, j(v));
    }
    assert.equal(await sentByRelayer(), n0);
  });

  await t('표시가 있지만 이 서비스에 로그인한 적 없는 세션 키(증명은 있다): 400 relay_unknown_session(StaleRegistryRoot) — 거래 없음', async () => {
    const x = await staleTx(RT.N);
    const n0 = await sentByRelayer();
    for (let i = 0; i < 3; i++) {
      const r = await relay({ to: x.walletAddr, data: x.calldata, expectReject: STALE });
      assert.equal(r.status, 400, `${i}: ${j(r.body)}`); assert.deepEqual(r.body, { ok: false, reason: 'relay_unknown_session', detail: STALE });
    }
    assert.equal(await sentByRelayer(), n0, '로그인한 적 없는 키의 옛 증명 거래를 보냈다');
  });

  // 2026-12-20(9부 M1): 표시와 다른 이름의 되돌림도 자르지 않는다 — 그 이름으로 실제 거래가 나가 계정이 거절한다
  await t('표시가 있지만 세션 키 서명이 틀림(다른 키의 서명·서명 뒤 payload 바꿔치기): 계정이 root 보다 서명을 먼저 보므로 실제 거래가 BadSignature 로 거절된다', async () => {
    const thief = createSessionKey();
    const bad = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: RT.K.tx.proof, publicSignals: RT.K.tx.publicSignals, session: thief, to: thief.wallet.address });
    const good = await staleTx(RT.K);
    const d = walletInterface.decodeFunctionData('execute', good.calldata);
    const swapped = walletInterface.encodeFunctionData('execute', [{ ...d[0].toObject(), to: thief.wallet.address }, d[1], d[2], d[3], d[4], d[5]]);
    const n0 = await sentByRelayer();
    for (const data of [bad.calldata, swapped]) {
      const r = await relay({ to: bad.walletAddr, data, expectReject: STALE });
      assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.rejected, 'BadSignature', j(r.body));
      const rc = await provider.waitForTransaction(r.body.txHash); assert.equal(rc.status, 0); assert.equal(await revertOf(rc), 'BadSignature');
    }
    assert.equal(await sentByRelayer(), n0 + 2);
  });

  await t('표시가 있지만 NonceMismatch 로 되돌려지는 옛 증명 거래: 그 이름으로 실제 거래가 나가 거절된다(200 rejected NonceMismatch)', async () => {
    const x = await staleTx(RT.K, { nonce: 7n });
    const n0 = await sentByRelayer();
    const r = await relay({ to: x.walletAddr, data: x.calldata, expectReject: STALE });
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.rejected, 'NonceMismatch', j(r.body));
    const rc = await provider.waitForTransaction(r.body.txHash); assert.equal(rc.status, 0); assert.equal(await revertOf(rc), 'NonceMismatch');
    assert.equal(await sentByRelayer(), n0 + 1);
  });

  let staleFirst = null;
  await t('옛 증명 거래 + 표시: 200 rejected StaleRegistryRoot — 실패한 거래가 블록에 실리고(영수증 status 0, 되돌림 StaleRegistryRoot, 고정 가스 한도), 계정 nonce 그대로, 관리자 목록에 rejected', async () => {
    const x = await staleTx(RT.K);
    const n0 = await sentByRelayer();
    const r = await relay({ to: x.walletAddr, data: x.calldata, expectReject: STALE });
    assert.equal(r.status, 200, j(r.body));
    assert.deepEqual(Object.keys(r.body).sort(), ['deployTxHash', 'deployed', 'ok', 'rejected', 'txHash']);
    assert.equal(r.body.ok, true); assert.equal(r.body.rejected, STALE); assert.equal(r.body.deployed, false); assert.equal(r.body.deployTxHash, null);
    const rc = await provider.waitForTransaction(r.body.txHash);
    assert.equal(rc.status, 0, '내려간 자격증명의 거래가 실행됐다'); assert.equal(await revertOf(rc), STALE);
    assert.equal((await provider.getTransaction(r.body.txHash)).gasLimit, rejectLimitOf(x.calldata), '거절될 거래의 가스 한도(2026-12-20 판정 N1 부터 실행 가스 600000 + 그 거래의 기본 가스)가 아니다');
    rejectedGas.StaleRegistryRoot = rc.gasUsed;
    assert.equal(await sentByRelayer(), n0 + 1, '중계 계정이 거래 하나를 냈어야 한다');
    assert.equal(await walletAt(RT.acct, provider).nonce(), 1n, '거절된 거래가 계정 nonce 를 올렸다');
    const rec = await adminTx(r.body.txHash);
    assert.equal(rec.rejected, STALE); assert.equal(rec.status, 'failed'); assert.equal(rec.blockNumber, rc.blockNumber);
    staleFirst = r.body.txHash;
  });

  await t('M3: 같은 옛 증명 거래를 다시(표시 있음) — 새 거래로 나가 다시 거절된다(처음 거래와 다른 해시)', async () => {
    assert.ok(staleFirst, '시험 전제: 앞 사례');
    const x = await staleTx(RT.K);
    const n0 = await sentByRelayer();
    const r = await relay({ to: x.walletAddr, data: x.calldata, expectReject: STALE });
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.rejected, STALE); assert.equal('repeat' in r.body, false, j(r.body)); assert.notEqual(r.body.txHash, staleFirst);
    assert.equal((await provider.waitForTransaction(r.body.txHash)).status, 0);
    assert.equal(await sentByRelayer(), n0 + 1);
  });

  await t('옛 증명 거래를 보낸 세션 키를 체인에서 끝낸 뒤 같은 거래는 새 거래로 나가 이제 SessionBounded 로 거절된다(표시 없이 — 계정이 root 보다 counter 를 먼저 본다)', async () => {
    await (await endDirect(RT.acct, RT.K.session, await endBody(RT.K.r.body.PPID, RT.K.session))).wait();
    const x = await staleTx(RT.K);
    const n0 = await sentByRelayer();
    const r = await relay({ to: x.walletAddr, data: x.calldata });
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.rejected, 'SessionBounded', j(r.body)); assert.notEqual(r.body.txHash, staleFirst);
    assert.equal((await provider.waitForTransaction(r.body.txHash)).status, 0);
    assert.equal(await sentByRelayer(), n0 + 1);
  });

  await t('다른 세션 키로 새로 로그인하면 정상 — 그 세션의 거래도 중계된다', async () => {
    B = await loginAtService(stack, u, { provider });
    assert.equal(B.r.body.ok, true, j(B.r.body)); assert.equal(B.r.body.PPID, PPID);
    const x = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: B.tx.proof, publicSignals: B.tx.publicSignals, session: B.session });
    const r = await relay({ to: x.walletAddr, data: x.calldata });
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.deployed, false);
    assert.equal((await (await provider.getTransaction(r.body.txHash)).wait()).status, 1);
    assert.equal(await walletAt(account, provider).nonce(), 1n);
  });

  await t('서비스를 거치지 않고 체인에서 끝낸 세션: 재검증은 revoked_session 이고 서비스는 그 세션을 잊지 않는다(2026-12-18); 끝내기를 다시 보내면 실제 거래가 SessionAlreadyEnded 로 거절된다(atNonce 1 — 2026-12-20 9부 M6)', async () => {
    const outsider = await provider.getSigner(7);
    const eb = await endBody(PPID, B.session);
    await (await walletAt(account, outsider).endSession(B.session.pk_i, BigInt(eb.c), eb.sig)).wait();
    assert.equal(await walletAt(account, provider).sessionBound(B.session.pk_i), 2n);
    const r = await rp.post('/api/mode3/revalidate', { r_s: B.r_s, proof: B.proof, publicSignals: B.publicSignals, sig: B.sig });
    assert.deepEqual(r.body, { ok: false, reason: 'revoked_session' }, j(r.body));
    assert.equal(await alive(B.r_s), true, '거절한 재검증이 서비스 세션을 잊었다');
    const n0 = await sentByRelayer();
    const e = await end(eb);
    await endRejected(e, 'SessionAlreadyEnded'); assert.equal(e.body.atNonce, '1', j(e.body));
    assert.equal(await sentByRelayer(), n0 + 1);
  });

  await t('세션 요청(/api/mode3/request)도 끝난 세션이면 401 revoked_session 이고 그 세션을 잊지 않는다(2026-12-18 — 다시 보내도 같은 사유)', async () => {
    const C = await loginAtService(stack, u, { provider });
    assert.equal(C.r.body.ok, true, j(C.r.body));
    const ok = await rp.post('/api/mode3/request', { r_s: C.r_s, body: 'balance', sig: await signSessionRequest(C.session.wallet, C.r_s, 'balance') });
    assert.equal(ok.status, 200, j(ok.body));
    await (await endDirect(account, C.session, await endBody(PPID, C.session))).wait();
    const r = await rp.post('/api/mode3/request', { r_s: C.r_s, body: 'balance', sig: await signSessionRequest(C.session.wallet, C.r_s, 'balance') });
    assert.equal(r.status, 401, j(r.body)); assert.equal(r.body.reason, 'revoked_session');
    assert.equal(await alive(C.r_s), true, '거절한 세션 요청이 서비스 세션을 잊었다');
    const r2 = await rp.post('/api/mode3/request', { r_s: C.r_s, body: 'balance', sig: await signSessionRequest(C.session.wallet, C.r_s, 'balance') });
    assert.equal(r2.status, 401, j(r2.body)); assert.equal(r2.body.reason, 'revoked_session');
  });

  // zkIdP 로그인으로 만든 쿠키 세션(쿠키 장부 /api/mode3/ledger·/api/rp/ledger 가 쓴다). maxHeight 를 주면 그 유효 블록으로 로그인한다.
  const cookieLogin = async ({ maxHeight } = {}) => {
    const L = await loginAtService(stack, u, { provider, submit: false, maxHeight });
    const r = await rp.raw('/api/mode3/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ proof: L.proof, publicSignals: L.publicSignals, sig: L.sig, r_s: L.r_s }) });
    assert.equal(r.status, 200, await r.text());
    const cookie = r.headers.get('set-cookie')?.split(';')[0]; assert.ok(cookie, 'zkIdP 로그인이 쿠키를 주지 않았다');
    const me = () => rp.get('/api/rp/me', { Cookie: cookie });
    const ledger = () => rp.post('/api/mode3/ledger', { body: 'balance' }, { Cookie: cookie });   // 장부 읽기
    const ledgerMove = () => rp.post('/api/mode3/ledger', { body: `deposit:${Date.now()}` }, { Cookie: cookie });   // 장부를 바꾸는 동작
    const rpRead = () => rp.post('/api/rp/ledger', { body: 'balance' }, { Cookie: cookie });
    const rpLedger = () => rp.post('/api/rp/ledger', { body: `deposit:${Date.now()}` }, { Cookie: cookie });
    let m = await me(); assert.equal(m.status, 200, j(m.body)); assert.equal(m.body.via, 'zkid');
    m = await ledger(); assert.equal(m.status, 200, j(m.body)); assert.equal(m.body.PPID, PPID);
    return { ...L, cookie, me, ledger, ledgerMove, rpRead, rpLedger };
  };
  const listed = async (L) => (await rp.get('/api/mode3/sessions')).body.sessions.some((x) => x.PPID === PPID && x.pk_i === L.session.pk_i.toString());
  /** 끝났거나 만료된 세션의 읽기: 장부 읽기(두 경로)가 200 이고 서비스가 그 세션을 잊지 않는다(목록·sessions/check 모두 살아 있다). */
  const readsStayOpen = async (L) => {
    const a = await L.ledger(); assert.equal(a.status, 200, `장부 읽기(/api/mode3/ledger balance)가 닫혔다: ${j(a.body)}`); assert.equal(a.body.PPID, PPID);
    const b = await L.rpRead(); assert.equal(b.status, 200, `장부 읽기(/api/rp/ledger balance)가 닫혔다: ${j(b.body)}`); assert.ok(b.body.balance);
    assert.equal(await alive(L.r_s), true, '읽기가 서비스 세션을 잊었다(지갑의 sessions/check 가 지운다)'); assert.ok(await listed(L), '서비스의 세션 목록에서 빠졌다');
  };
  const endOnChain = async (L) => {
    await (await endDirect(account, L.session, await endBody(PPID, L.session))).wait();
    assert.notEqual(await walletAt(account, provider).sessionBound(L.session.pk_i), 0n);
  };

  // 2026-12-10(스펙 §15.4): 유효 블록이 지난 세션도 서비스가 미리 거르지 않는다 — 그 거래는 계정이 Expired 로 거절한다. 읽기(/api/rp/me)는 열려 있고,
  // 재검증은 expired, 체인에 가지 않는 장부 요청은 401 expired 이고 그때 서비스가 그 세션을 잊는다. 2026-12-18(사용자 지시 — 로그아웃 버튼 전에는 로그인 유지): 잊지 않는다 — 다시 보내도 expired
  await t('유효 블록이 지난 세션: 중계가 보낸 거래를 계정이 Expired 로 거절한다(200 rejected Expired, 영수증 status 0) — 그 쿠키로 /api/rp/me·장부 읽기는 200(세션을 잊지 않는다), 재검증은 expired, 장부를 바꾸는 입금은 401 expired 이고 잊지 않는다(다시 보내도 expired, 읽기는 그대로 200)', async () => {
    const head = BigInt(await provider.getBlockNumber());
    const X = await cookieLogin({ maxHeight: head + 12n });
    const mh = BigInt(X.publicSignals[PUB_INDEX.MAX_HEIGHT]); assert.equal(mh, head + 12n);
    const now = BigInt(await provider.getBlockNumber());
    await mineBlocks(Number(mh - now) + 1, provider);
    assert.ok(BigInt(await provider.getBlockNumber()) > mh, '시험 전제: head > max_height');
    const x = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: X.tx.proof, publicSignals: X.tx.publicSignals, session: X.session });
    const n0 = await walletAt(account, provider).nonce();
    const r = await relay({ to: x.walletAddr, data: x.calldata });
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.ok, true); assert.equal(r.body.rejected, 'Expired');
    const rc = await provider.waitForTransaction(r.body.txHash);
    assert.equal(rc.status, 0, '계정이 거절하지 않았다'); assert.ok(BigInt(rc.blockNumber) > mh);
    rejectedGas.Expired = rc.gasUsed;
    assert.equal(await walletAt(account, provider).nonce(), n0, '거절된 거래가 계정 nonce 를 올렸다');
    assert.equal((await adminTx(r.body.txHash)).rejected, 'Expired');
    const n1 = await sentByRelayer();
    const again = await relay({ to: x.walletAddr, data: x.calldata });   // 2026-12-20(9부 M3): 다시 내면 새 거래 — 계정이 다시 Expired 로 거절한다
    assert.equal(again.status, 200, j(again.body)); assert.equal(again.body.rejected, 'Expired', j(again.body)); assert.notEqual(again.body.txHash, r.body.txHash);
    assert.equal((await provider.waitForTransaction(again.body.txHash)).status, 0);
    assert.equal(await sentByRelayer(), n1 + 1);
    const m = await X.me(); assert.equal(m.status, 200, `만료된 세션의 쿠키로 읽기가 닫혔다: ${j(m.body)}`); assert.equal(m.body.via, 'zkid');
    assert.equal(await alive(X.r_s), true, '읽기가 서비스 세션을 잊었다');
    const rv = await rp.post('/api/mode3/revalidate', { r_s: X.r_s, proof: X.proof, publicSignals: X.publicSignals, sig: X.sig });
    assert.deepEqual(rv.body, { ok: false, reason: 'expired' }, j(rv.body));
    await readsStayOpen(X);
    const l = await X.ledgerMove(); assert.equal(l.status, 401, j(l.body)); assert.equal(l.body.reason, 'expired');
    assert.equal(await alive(X.r_s), true, '거절한 입금이 서비스 세션을 잊었다');
    const m2 = await X.me(); assert.equal(m2.status, 200, `거절한 입금 뒤 로그인이 풀렸다: ${j(m2.body)}`);
    const l2 = await X.ledgerMove(); assert.equal(l2.status, 401, j(l2.body)); assert.equal(l2.body.reason, 'expired');
    // 2026-12-19(점검 A#4 — 판정 P4): 래퍼 방식의 zkIdP 쿠키 세션은 쿠키 장부의 움직이는 요청을 쓰지 못한다(409 use_zk_session — 만료 검사보다 먼저). 아무것도 반영되지 않는다
    const l3 = await X.rpLedger(); assert.equal(l3.status, 409, j(l3.body)); assert.equal(l3.body.reason, 'use_zk_session');
    await readsStayOpen(X);
  });

  // 2026-12-08(최종 검토 I-3)·2026-12-10(스펙 §15.4): 체인에서 끝낸 세션의 쿠키 — 읽기(/api/rp/me)는 열려 있고, 자산을 움직이는 장부 요청은 쿠키 확인(zkidCookieAlive)·
  // 게이트(sessionGate)가 거절한다(§14-5 의 방어 그대로). 끝내기는 서비스를 거치지 않고 체인에서 한다. 세션마다 먼저 거절한 쪽이 그 세션을 잊으므로 세션 둘로 나눈다.
  // 2026-12-18(사용자 지시 — 로그아웃 버튼 전에는 로그인 유지): 거절해도 잊지 않는다 — 읽기는 그대로 200, 움직이는 요청은 같은 사유로 계속 거절
  await t('쿠키 세션: 체인에서 끝낸 세션의 쿠키로 /api/rp/me·장부 읽기(balance)는 200 이고 세션을 잊지 않는다 — 장부를 바꾸는 입금(/api/mode3/ledger)은 401 revoked_session 이고 잊지 않는다(그 뒤 읽기도 200, 다시 보내도 revoked_session)', async () => {
    const F = await cookieLogin(); await endOnChain(F);
    const m = await F.me(); assert.equal(m.status, 200, `끝난 세션의 쿠키로 읽기가 닫혔다: ${j(m.body)}`); assert.equal(m.body.via, 'zkid');
    await readsStayOpen(F);
    const l = await F.ledgerMove(); assert.equal(l.status, 401, j(l.body)); assert.equal(l.body.reason, 'revoked_session');
    assert.equal(await alive(F.r_s), true, '거절한 입금이 서비스 세션을 잊었다');
    const m2 = await F.me(); assert.equal(m2.status, 200, `거절한 입금 뒤 로그인이 풀렸다: ${j(m2.body)}`);
    const l2 = await F.ledgerMove(); assert.equal(l2.status, 401, j(l2.body)); assert.equal(l2.body.reason, 'revoked_session');
  });
  // 2026-12-18(사용자 지시 — 로그아웃 버튼 전에는 로그인 유지): 쿠키 장부도 잊지 않고 참인 사유(revoked_session — 그전에는 잊고 no_rp_session)로 답한다
  // 2026-12-19(점검 A#4 — 판정 P4): 래퍼 방식의 zkIdP 쿠키 세션의 쿠키 장부 입금은 세션 상태와 관계없이 409 use_zk_session(그전에는 revoked_session) — 잊지 않는 것은 그대로
  await t('쿠키 세션: 체인에서 끝낸 세션의 쿠키로 쿠키 장부(/api/rp/ledger) 입금은 409 use_zk_session 이고 서비스는 그 세션을 잊지 않는다 — 그 뒤 /api/mode3/ledger 읽기는 200', async () => {
    const G = await cookieLogin(); await endOnChain(G);
    const m = await G.me(); assert.equal(m.status, 200, j(m.body));
    const l = await G.rpLedger(); assert.equal(l.status, 409, j(l.body)); assert.equal(l.body.reason, 'use_zk_session');
    assert.equal(await alive(G.r_s), true, '거절한 쿠키 장부가 서비스 세션을 잊었다');
    const l2 = await G.ledger(); assert.equal(l2.status, 200, j(l2.body));
  });

  // 2026-12-11(스펙 attr-save-retires-credential D5): 쿠키 세션의 읽기는 등록부 root 가 바뀌어도 답한다 — 누구의 첫 로그인·속성 저장이든 root 가 바뀔 때마다 모든 로그인 사용자의
  // 서비스 화면이 닫히지 않게. 끝난 세션이어도 같다(§15.4). 움직이는 동작(장부의 입금·쿠키 장부)은 지금처럼 root 가 다르면 거절한다(재로그인).
  // (2026-12-10 검토 F6 의 "root 가 바뀌면 읽기도 닫힌다" 를 이 결정이 바꿨다.)
  let al = null;
  await t('쿠키 세션의 읽기는 등록부 root 가 바뀌어도 답한다: 다른 사용자의 가입·로그인 뒤 /api/rp/me·장부 읽기(두 경로) 200 — 움직이는 장부 요청·세션 요청은 401 revalidate_required, 쿠키 장부는 409 use_zk_session 이고 세션을 잊지 않는다; 그 세션을 체인에서 끝내도 읽기는 200', async () => {
    const W = await cookieLogin();   // 같은 사용자의 새 로그인은 옛 서비스 세션을 대체하므로 세션 하나로 본다
    const before = (await rp.get('/api/mode3/sessions')).body.sessions.find((x) => x.pk_i === W.session.pk_i.toString()).regRoot;
    al = userOf(await cia.registerUser('67890', 'alicepw'), '67890');
    const S = await loginAtService(stack, al, { provider }); assert.equal(S.r.body.ok, true, j(S.r.body));
    assert.notEqual(S.r.body.regRoot, before, '시험 전제: 가입이 등록부 root 를 바꿨다');
    const m = await W.me(); assert.equal(m.status, 200, `root 가 바뀐 뒤 /api/rp/me 가 닫혔다: ${j(m.body)}`); assert.equal(m.body.via, 'zkid');
    await readsStayOpen(W);
    // 움직이는 동작: root 가 다르니 재검증(다시 로그인)이 필요하다 — 세션은 잊지 않는다(root 불일치는 잊는 까닭이 아니다)
    const l = await W.ledgerMove(); assert.equal(l.status, 401, j(l.body)); assert.equal(l.body.reason, 'revalidate_required');
    const c = await W.rpLedger(); assert.equal(c.status, 409, j(c.body)); assert.equal(c.body.reason, 'use_zk_session');   // 2026-12-19(점검 A#4): 쿠키 장부의 움직이는 요청은 zkIdP 쿠키 세션이 쓰지 못한다(그전에는 401 no_rp_session)
    const q = await rp.post('/api/mode3/request', { r_s: W.r_s, body: 'balance', sig: await signSessionRequest(W.session.wallet, W.r_s, 'balance') });
    assert.equal(q.status, 401, j(q.body)); assert.equal(q.body.reason, 'revalidate_required');
    assert.equal(await alive(W.r_s), true, 'root 불일치가 서비스 세션을 잊게 했다');
    assert.equal((await W.me()).status, 200, '거절된 움직이는 동작 뒤 읽기가 닫혔다');
    // 끝낸 세션 + 바뀐 root 도 읽기는 열려 있다(§15.4 + D5)
    await endOnChain(W);
    assert.equal((await W.me()).status, 200, '끝낸 세션의 읽기가 root 변경 뒤 닫혔다');
    await readsStayOpen(W);
  });

  await t('CORS: 지갑 오리진에만 ACAO(프리플라이트·실제), 다른 오리진은 없음', async () => {
    const pre = await rp.raw('/api/mode3/session/end', { method: 'OPTIONS', headers: { Origin: wallet.origin, 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'content-type' } });
    assert.equal(pre.headers.get('access-control-allow-origin'), wallet.origin);
    const post = (origin) => rp.raw('/api/mode3/session/end', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: origin }, body: '{}' });
    assert.equal((await post(wallet.origin)).headers.get('access-control-allow-origin'), wallet.origin);
    assert.equal((await post('http://evil.example')).headers.get('access-control-allow-origin'), null);
  });

  // ---- 2026-12-20(9부 검토 A m-2·B M12 → 판정 N3): 관리자 거래 목록의 rejected 는 영수증을 따른다 — 자동 채굴을 잠시 끄고 블록 안의 거래 순서(수수료 순)로
  //      "추정은 통과했는데 블록에서 되돌려짐"·"추정은 거절이었는데 실려 성공" 을 만든다. 사용자는 따로 가입시킨다(앞 사례의 계정 nonce 를 건드리지 않게)
  const GWEI = 10n ** 9n;
  let N3U = null;
  const mineWith = async (run) => { await provider.send('evm_setAutomine', [false]); try { return await run(); } finally { await provider.send('evm_mine', []); await provider.send('evm_setAutomine', [true]); } };
  // 서비스의 영수증 기다림(ethers waitForTransaction)은 새 블록 소식에 걸려 있다 — 자동 채굴을 끈 동안 등록됐으면 그 뒤 블록이 하나 더 나야 깨어난다(실제 체인에서는 블록이 계속 난다).
  // 그래서 목록의 기록이 정해질 때까지 빈 블록을 하나씩 낸다
  const adminTxMining = async (txHash) => {
    const deadline = Date.now() + 20_000;
    for (;;) {
      const rec = (await rp.get('/api/mode3/txs', rp.adminHeaders)).body.txs.find((x) => x.txHash === txHash);
      if (rec && rec.status !== 'pending') return rec;
      assert.ok(Date.now() < deadline, `관리자 거래 목록의 상태 — 20초 안에 오지 않았다: ${j(rec ?? null)}`);
      await provider.send('evm_mine', []); await new Promise((r) => setTimeout(r, 500));
    }
  };
  await t('N3(가): 가스 추정은 통과했는데 블록에서 되돌려진 중계 거래(그 앞에 끝내기가 실림) — 관리자 목록의 rejected 를 그 블록 상태에 다시 걸어 읽은 이름(SessionBounded)으로 채운다', async () => {
    const su = await cia.post('/cia/signup', { id: 'n3-mine', pwd: 'n3-mine-pw' }); assert.equal(su.status, 201, j(su.body));
    N3U = userOf(await cia.registerUser(su.body.uid, 'n3-mine-pw'), su.body.uid);
    const K = await loginAtService(stack, N3U, { provider }); assert.equal(K.r.body.ok, true, j(K.r.body));
    const x0 = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: K.tx.proof, publicSignals: K.tx.publicSignals, session: K.session });
    const r0 = await relay({ to: x0.walletAddr, data: x0.calldata }); assert.equal(r0.status, 200, j(r0.body)); assert.equal((await provider.waitForTransaction(r0.body.txHash)).status, 1);   // 배포를 먼저(자동 채굴을 끈 동안 기다리지 않게)
    const x = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: K.tx.proof, publicSignals: K.tx.publicSignals, session: K.session });
    const eb = await endBody(K.r.body.PPID, K.session), sig = eb.sig;   // c = 지금 nonce — 끝내기가 먼저 실리면 이 nonce 의 거래가 막힌다
    const r = await mineWith(async () => {
      const rr = await relay({ to: x.walletAddr, data: x.calldata });
      // 같은 블록에서 중계 거래보다 앞에 실리도록 높은 우선 수수료로 끝낸다
      await walletAt(x.walletAddr, await provider.getSigner(7)).endSession(K.session.pk_i, BigInt(eb.c), sig, { gasLimit: 200_000n, maxPriorityFeePerGas: 50n * GWEI, maxFeePerGas: 500n * GWEI });
      return rr;
    });
    assert.equal(r.status, 200, j(r.body)); assert.equal('rejected' in r.body, false, `시험 전제: 가스 추정은 통과했다 — ${j(r.body)}`);
    const rc = await provider.waitForTransaction(r.body.txHash);
    assert.equal(rc.status, 0, '시험 전제: 끝내기가 먼저 실려 중계 거래가 되돌려졌다'); assert.equal(await revertOf(rc), 'SessionBounded');
    const rec = await adminTxMining(r.body.txHash);
    assert.equal(rec.status, 'failed', j(rec)); assert.equal(rec.rejected, 'SessionBounded', j(rec));
  });
  await t('N3(나): 가스 추정은 거절이었는데(대기 중인 끝내기) 실려 성공한 중계 거래 — 관리자 목록의 rejected 는 null, 상태 success', async () => {
    assert.ok(N3U, '시험 전제: 앞 사례');
    const K = await loginAtService(stack, N3U, { provider }); assert.equal(K.r.body.ok, true, j(K.r.body));
    const x = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: K.tx.proof, publicSignals: K.tx.publicSignals, session: K.session });
    const eb = await endBody(K.r.body.PPID, K.session), sig = eb.sig;
    const r = await mineWith(async () => {
      // 우선 수수료 0 의 끝내기를 먼저 대기열에 둔다 — 가스 추정(대기 중 상태)은 SessionBounded 로 되돌려지고, 블록에서는 중계 거래가 앞에 실린다
      await walletAt(x.walletAddr, await provider.getSigner(7)).endSession(K.session.pk_i, BigInt(eb.c), sig, { gasLimit: 200_000n, maxPriorityFeePerGas: 0n, maxFeePerGas: 500n * GWEI });
      return relay({ to: x.walletAddr, data: x.calldata });
    });
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.rejected, 'SessionBounded', `시험 전제(재현): 가스 추정이 대기 중인 끝내기를 봤다 — ${j(r.body)}`);
    const rc = await provider.waitForTransaction(r.body.txHash);
    assert.equal(rc.status, 1, '시험 전제: 중계 거래가 끝내기보다 먼저 실려 실행됐다');
    const rec = await adminTxMining(r.body.txHash);
    assert.equal(rec.status, 'success', j(rec)); assert.equal(rec.rejected, null, `실려 성공한 거래가 거절로 남았다: ${j(rec)}`);
  });
  // 2026-12-20(판정 N5 (가)): 서로 다른 본문(다른 세션 키) 두 끝내기가 같은 미배포 계정에 동시에 — 둘 다 배포를 보내도 팩토리의 deploy 가 멱등이라 500 이 아니다
  await t('N5(가): 서로 다른 세션 키의 끝내기 둘이 같은 미배포 계정에 동시에 — 500 internal 이 없고 둘 다 200·둘 다 끝난다', async () => {
    const su = await cia.post('/cia/signup', { id: 'n5-end', pwd: 'n5-end-pw' }); assert.equal(su.status, 201, j(su.body));
    const nu = userOf(await cia.registerUser(su.body.uid, 'n5-end-pw'), su.body.uid);
    const P = await loginAtService(stack, nu, { provider }); assert.equal(P.r.body.ok, true, j(P.r.body));
    const Q = await loginAtService(stack, nu, { provider }); assert.equal(Q.r.body.ok, true, j(Q.r.body));
    const acct = await factory.computeAddress(BigInt(P.r.body.PPID));
    assert.equal(await provider.getCode(acct), '0x', '시험 전제: 계정이 아직 없다');
    const [bp, bq] = [await endBody(P.r.body.PPID, P.session), await endBody(Q.r.body.PPID, Q.session)];
    const rs = await Promise.all([end(bp), end(bq)]);
    for (const r of rs) { assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.ok, true, j(r.body)); assert.equal('rejected' in r.body, false, j(r.body)); }
    for (const k of [P.session, Q.session]) assert.notEqual(await walletAt(acct, provider).sessionBound(k.pk_i), 0n);
  });

  // 2026-12-07 검토 반영: 세션 끝내기 중계는 이 서비스에 로그인한 적 있는 (PPID, pk_i) 만 받는다 — 메모리의 세션 또는 로그인 로그의 색인.
  // PPID 는 체인에 공개돼 있어(execute 의 공개 입력) 배포된 계정에 아무 키나 받으면 누구나 그 계정의 중계 한도와 중계 계정의 가스를 쓰게 할 수 있다.
  let D, E;
  await t('로그인 로그의 색인: 같은 PPID 의 새 로그인이 옛 세션을 대체하고 서비스가 재기동해도, 로그인한 적 있는 옛 세션 키는 끝낼 수 있다(미배포 계정이면 배포까지)', async () => {
    D = await loginAtService(stack, u, { provider }); assert.equal(D.r.body.ok, true, j(D.r.body));
    E = await loginAtService(stack, u, { provider }); assert.equal(E.r.body.ok, true, j(E.r.body));
    assert.equal(await alive(D.r_s), false, '전제: 새 로그인이 옛 세션을 대체했다');
    assert.ok(al, '시험 전제: 앞 사례가 alice 를 가입시켰다');
    const S2 = await loginAtService(stack, al, { provider }); assert.equal(S2.r.body.ok, true, j(S2.r.body));
    const S2b = await loginAtService(stack, al, { provider }); assert.equal(S2b.r.body.ok, true, j(S2b.r.body));
    const acct2 = await factory.computeAddress(BigInt(S2.r.body.PPID));
    assert.equal(await provider.getCode(acct2), '0x', '전제: 등록부 없는 구성이라 계정이 아직 없다');
    await stack.restartRp({ MODE3_RELAY_RATE: '1' });   // 메모리의 세션이 모두 사라진다 — 남는 것은 로그인 로그뿐
    const r = await end(await endBody(S2.r.body.PPID, S2.session));
    assert.equal(r.status, 200, j(r.body)); assert.equal('rejected' in r.body, false, j(r.body)); assert.equal(r.body.atNonce, '0');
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
    assert.equal(r.status, 200, j(r.body)); assert.equal('rejected' in r.body, false, j(r.body)); assert.equal(r.body.atNonce, '1');
    assert.equal(await walletAt(account, provider).sessionBound(D.session.pk_i), 2n);
    // 그 한 자리를 쓴 뒤 같은 계정의 다음 요청(로그인한 키 E)은 429 — 중계와 같은 계정별 창
    const r2 = await end(await endBody(PPID, E.session));
    assert.equal(r2.status, 429, j(r2.body)); assert.equal(r2.body.reason, 'relay_rate_limited');
    assert.equal(await walletAt(account, provider).sessionBound(E.session.pk_i), 0n);
  });

  // ---- 2026-12-20(9부 검토 A I-2 → 판정 N16): "한도를 쓰지 않는다" 를 낮은 한도(2)에서 다시 — 그 뒤 같은 계정의 정상 요청이 200 이어야 자리를 돌려준 것이다
  //      (재기동이 메모리의 세션과 한도 창을 비운다 — 로그인한 적 있는지는 로그인 로그의 색인으로 안다)
  await t('N16: 낮은 한도(MODE3_RELAY_RATE=2) — 로그인한 적 없는 세션 키의 끝난 세션 거래 넷(400 relay_unknown_session) 뒤에도 같은 계정의 정상 거래 둘이 200', async () => {
    await stack.restartRp({ MODE3_RELAY_RATE: '2' });
    const k = createSessionKey();
    const L = await loginAtService(stack, u, { provider, session: k, submit: false });
    await (await endDirect(account, k, await endBody(PPID, k))).wait();
    const x = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: L.tx.proof, publicSignals: L.tx.publicSignals, session: k });
    const n0 = await sentByRelayer();
    for (let i = 0; i < 4; i++) { const r = await relay({ to: x.walletAddr, data: x.calldata }); assert.equal(r.status, 400, `${i}: ${j(r.body)}`); assert.deepEqual(r.body, { ok: false, reason: 'relay_unknown_session', detail: 'SessionBounded' }); }
    assert.equal(await sentByRelayer(), n0, '모르는 세션 키의 거래를 보냈다');
    const G = await loginAtService(stack, u, { provider }); assert.equal(G.r.body.ok, true, j(G.r.body));
    for (let i = 0; i < 2; i++) {
      const y = await executeCalldata({ provider, factoryAddress: info.factoryAddress, proof: G.tx.proof, publicSignals: G.tx.publicSignals, session: G.session });
      const r = await relay({ to: y.walletAddr, data: y.calldata });
      assert.equal(r.status, 200, `정상 거래 #${i} — 모르는 키의 요청이 자리를 썼다: ${j(r.body)}`); assert.equal((await provider.waitForTransaction(r.body.txHash)).status, 1);
    }
  });
  await t('N16: 낮은 한도(2) — 표시 없는 옛 증명 거래 넷(400 relay_gas StaleRegistryRoot) 뒤에도 그 계정의 표시 있는 같은 거래 둘이 200 rejected StaleRegistryRoot(지갑의 한 번 다시 — D10)', async () => {
    assert.ok(RT, '시험 전제: 옛 증명 준비 사례');
    await stack.restartRp({ MODE3_RELAY_RATE: '2' });
    const x = await staleTx(RT.Z);
    const n0 = await sentByRelayer();
    for (let i = 0; i < 4; i++) { const r = await relay({ to: x.walletAddr, data: x.calldata }); assert.equal(r.status, 400, `${i}: ${j(r.body)}`); assert.deepEqual(r.body, { ok: false, reason: 'relay_gas', detail: STALE }); }
    assert.equal(await sentByRelayer(), n0, '표시 없는 옛 증명 거래를 보냈다');
    for (let i = 0; i < 2; i++) {
      const r = await relay({ to: x.walletAddr, data: x.calldata, expectReject: STALE });
      assert.equal(r.status, 200, `표시 있는 거래 #${i} — 표시 없는 요청이 자리를 썼다: ${j(r.body)}`); assert.equal(r.body.rejected, STALE, j(r.body));
      assert.equal((await provider.waitForTransaction(r.body.txHash)).status, 0);
    }
  });

  // 2026-12-20(9부 셀프 피드백 2차 — 검토 A m-1 → 판정 Q1): 세션 끝내기의 거절 거래도 중계와 같은 한도(rejectGasLimit — 실행 가스 + 기본 가스, EIP-7623 바닥값 이상)다.
  //   기동 검사가 받는 낮은 값(25000 — 끝내기 본문 196바이트의 바닥값 25990 보다 작다)으로 띄워도 노드가 거래를 받지 않아 500 이 되지 않는다
  await t('Q1: MODE3_RELAY_REJECT_GAS=25000 으로 띄운 서비스에서도 거절될 끝내기(이미 끝난 세션)는 실제 거래 — 200 rejected SessionAlreadyEnded, 한도 = 실행 가스 + 기본 가스, 같은 한도로 다시 건 이름이 같다(500 이 아니다)', async () => {
    await stack.restartRp({ MODE3_RELAY_RATE: '', MODE3_RELAY_REJECT_GAS: '25000' });
    try {
      const r = await end(await endBody(PPID, A.session));
      const rc = await endRejected(r, 'SessionAlreadyEnded');
      const tx = await provider.getTransaction(rc.hash);
      let z = 0n, nz = 0n;
      for (let i = 2; i < tx.data.length; i += 2) { if (tx.data.slice(i, i + 2) === '00') z++; else nz++; }
      const std = 21000n + 4n * z + 16n * nz + 25_000n, floor = 21000n + 10n * (z + 4n * nz);
      assert.equal(tx.gasLimit, std > floor ? std : floor, `끝내기 거절 거래의 한도가 실행 가스 + 기본 가스가 아니다: ${tx.gasLimit}`);
    } finally { await stack.restartRp({ MODE3_RELAY_REJECT_GAS: '' }); }
  });

  // 2026-12-23(스펙 attacks-counter-multinode §3.1·§3.2): c 는 세션 키가 서명한 값 — 계정은 낮추기만 받는다. 서비스는 미리 자르지 않는다(이미 끝났으면 거래로 나가 계정이 거절한다)
  await t('c 규칙: 서명한 c 로 끝낸다(atNonce = c) — 같거나 높은 c 는 SessionAlreadyEnded(atNonce 는 체인의 값), 더 낮은 c 는 다시 끝난다; race: true 면 blockNumber·txIndex·lane(main)이 영수증과 같다; 콘솔 session(x) 가 c 를 보인다', cRuleCase);

  // ---- 체인을 읽지 못할 때(2026-12-07 RCL 제거 뒤 남긴 지적): 서비스를 RPC 중계 뒤로 다시 띄워(한도는 기본값으로 되돌린다 — 재기동이 메모리의 한도 창도 비운다)
  // 메서드 단위로 끊는다. eth_getCode 는 sessionEnded 만 쓴다(검증기의 root 읽기는 eth_blockNumber·eth_call) — 그것만 끊으면 sessionEnded 가 null 인 자리를 본다.
  await t('체인을 못 읽으면(sessionEnded → null) 로그인은 503 chain_unavailable — 세션을 만들지 않는다; 다시 읽히면 같은 세션 키로 로그인된다', async () => {
    proxy = await startRpcProxy(process.env.CIA_RPC_URL || 'http://127.0.0.1:8545');
    await stack.restartRp({ MODE3_RELAY_RATE: '', CIA_RPC_URL: proxy.url });
    const k = createSessionKey();
    proxy.block(['eth_getCode']);
    let L;
    try { L = await loginAtService(stack, u, { provider, session: k }); } finally { proxy.open(); }
    assert.equal(L.r.status, 503, j(L.r.body)); assert.equal(L.r.body.reason, 'chain_unavailable');
    assert.notEqual(await alive(L.r_s), true, '체인을 못 읽었는데 서비스 세션이 생겼다');
    const L2 = await loginAtService(stack, u, { provider, session: k });
    assert.equal(L2.r.status, 200, j(L2.r.body)); assert.equal(L2.r.body.ok, true, j(L2.r.body));
  });

  // 서비스 재기동 뒤(바로 앞 사례가 서비스를 RPC 중계 뒤로 다시 띄웠다 — 한도는 기본값): 로그인한 적 있는지는 로그인 로그의 색인으로 안다. 2026-12-20(9부 M3) 부터 누를 때마다 새 거래다
  await t('서비스 재기동 뒤 같은 옛 증명 거래(표시 있음): 로그인 로그의 색인으로 보낸다(새 거래·rejected StaleRegistryRoot) — 다시 내도 또 새 거래', async () => {
    assert.ok(RT?.zFirst, '시험 전제: 동시 요청 사례');
    const x = await staleTx(RT.Z);
    const n0 = await sentByRelayer();
    const r = await relay({ to: x.walletAddr, data: x.calldata, expectReject: STALE });
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.rejected, STALE); assert.equal('repeat' in r.body, false, j(r.body)); assert.notEqual(r.body.txHash, RT.zFirst);
    assert.equal((await provider.waitForTransaction(r.body.txHash)).status, 0);
    assert.equal(await sentByRelayer(), n0 + 1);
    const again = await relay({ to: x.walletAddr, data: x.calldata, expectReject: STALE });
    assert.equal(again.status, 200, j(again.body)); assert.equal(again.body.rejected, STALE); assert.notEqual(again.body.txHash, r.body.txHash);
    assert.equal(await sentByRelayer(), n0 + 2);
  });

  await t('체인을 못 읽으면(sessionEnded → null) 세션 요청(/api/mode3/request)은 503 chain_unavailable — 세션은 잊지 않는다; 다시 읽히면 200', async () => {
    const C = await loginAtService(stack, u, { provider });
    assert.equal(C.r.body.ok, true, j(C.r.body));
    const request = async () => rp.post('/api/mode3/request', { r_s: C.r_s, body: 'balance', sig: await signSessionRequest(C.session.wallet, C.r_s, 'balance') });
    proxy.block(['eth_getCode']);
    let r;
    try { r = await request(); } finally { proxy.open(); }
    assert.equal(r.status, 503, j(r.body)); assert.equal(r.body.reason, 'chain_unavailable');
    assert.equal(await alive(C.r_s), true, '체인을 못 읽었다고 세션을 잊으면 안 된다');
    const ok = await request();
    assert.equal(ok.status, 200, j(ok.body));
  });

  await t('세션 끝내기: 가스 추정이 실패한 뒤 sessionBound 를 다시 읽지 못하면(RPC 불통) 503 chain_unavailable — 되돌림(502 session_end_failed)이라 말하지 않는다, 거래 없음', async () => {
    const H = await loginAtService(stack, u, { provider });
    assert.equal(H.r.body.ok, true, j(H.r.body));
    const n0 = await sentByRelayer();
    proxy.failFrom('eth_estimateGas');
    let r;
    try { r = await end(await endBody(PPID, H.session)); } finally { proxy.open(); }
    assert.equal(r.status, 503, j(r.body)); assert.equal(r.body.reason, 'chain_unavailable');
    assert.equal('txHash' in r.body, false, '보내기 전의 실패에는 거래 해시가 없다');
    assert.equal(await sentByRelayer(), n0, '중계 계정이 거래를 냈다');
    assert.equal(await walletAt(account, provider).sessionBound(H.session.pk_i), 0n);
    const ok = await end(await endBody(PPID, H.session));
    assert.equal(ok.status, 200, j(ok.body)); assert.equal('rejected' in ok.body, false, j(ok.body));
  });

  await t('세션 끝내기: 거래를 보낸 뒤 영수증 대기가 실패하면(RPC 불통) 503 chain_unavailable 에 그 거래 해시를 싣는다 — 다시 보내면 실제 거래가 SessionAlreadyEnded 로 거절된다', async () => {
    const H2 = await loginAtService(stack, u, { provider });
    assert.equal(H2.r.body.ok, true, j(H2.r.body));
    // 보내기(eth_sendTransaction)와 그 거래 조회(eth_getTransactionByHash)는 지나가고, 영수증 조회부터 끊는다
    proxy.failFrom('eth_getTransactionReceipt');
    let r;
    try { r = await end(await endBody(PPID, H2.session)); } finally { proxy.open(); }
    assert.equal(r.status, 503, j(r.body)); assert.equal(r.body.reason, 'chain_unavailable');
    assert.match(String(r.body.txHash), /^0x[0-9a-f]{64}$/, '보낸 거래의 해시가 없다');
    assert.equal((await provider.getTransactionReceipt(r.body.txHash)).status, 1, '그 해시는 실제로 들어간 끝내기 거래다');
    assert.notEqual(await walletAt(account, provider).sessionBound(H2.session.pk_i), 0n);
    const again = await end(await endBody(PPID, H2.session));
    await endRejected(again, 'SessionAlreadyEnded');
  });

  // 2026-12-20(9부 검토 A m-1 → 판정 N2): 영수증 읽기 하나가 답 없이 멈춰도 끝내기는 SESSION_END_WAIT_MS(30초) 안에 504 갈래로 끝난다(그 거래 해시를 싣는다)
  await t('N2: 세션 끝내기의 영수증 읽기가 답 없이 멈춰도 30초 상한 안에 504 session_end_timeout(그 거래 해시) — 다시 보내면 실제 거래가 SessionAlreadyEnded 로 거절된다', async () => {
    const H3 = await loginAtService(stack, u, { provider }); assert.equal(H3.r.body.ok, true, j(H3.r.body));
    const body = await endBody(PPID, H3.session);
    proxy.stall('eth_getTransactionReceipt');
    const t0 = Date.now();
    let r;
    try { r = await Promise.race([end(body), new Promise((_, rej) => setTimeout(() => rej(new Error('60초 안에 답이 없다 — 영수증 읽기 하나가 멈추면 끝내기가 상한을 잃는다')), 60_000))]); }
    finally { proxy.open(); }
    const ms = Date.now() - t0;
    assert.equal(r.status, 504, j(r.body)); assert.equal(r.body.reason, 'session_end_timeout'); assert.match(String(r.body.detail), /^0x[0-9a-f]{64}$/);
    assert.ok(ms < 45_000, `상한(30초)보다 오래 걸렸다: ${ms} ms`);
    assert.equal((await provider.waitForTransaction(r.body.detail)).status, 1, '그 해시는 실제로 들어간 끝내기 거래다');
    await endRejected(await end(body), 'SessionAlreadyEnded');
  });

  // 2026-12-20(9부 셀프 피드백 2차 — 검토 A m-3 → 판정 Q3): 504 로 끝난 끝내기의 기록도 영수증이 나중에 오면 이름을 채운다(중계의 영수증 콜백과 같은 규칙).
  //   장면: 영수증 읽기를 붙잡은 채 자동 채굴을 끄고, 서비스의 끝내기(가스 추정은 통과 — 아직 끝나지 않았다)가 대기열에 들어간 뒤 같은 끝내기를 높은 우선 수수료로 먼저 실어
  //   서비스의 거래가 블록에서 SessionAlreadyEnded 로 되돌려지게 한다. 30초 뒤 504, 그 뒤 영수증을 풀면 관리자 목록의 그 줄에 이름이 채워진다
  await t('Q3: 504 session_end_timeout 으로 끝난 끝내기가 블록에서 되돌려졌으면(앞에 같은 끝내기가 실림) 나중에 온 영수증으로 관리자 목록의 그 줄이 failed·rejected SessionAlreadyEnded 가 된다', async () => {
    const H4 = await loginAtService(stack, u, { provider }); assert.equal(H4.r.body.ok, true, j(H4.r.body));
    const body = await endBody(PPID, H4.session);
    const pendingOfRelayer = async () => Number(await provider.send('eth_getTransactionCount', [relayerAddr, 'pending']));
    const n0 = await pendingOfRelayer();
    proxy.stall('eth_getTransactionReceipt');
    let r;
    try {
      await provider.send('evm_setAutomine', [false]);
      let p;
      try {
        p = end(body);
        const deadline = Date.now() + 20_000;
        while (await pendingOfRelayer() === n0) { assert.ok(Date.now() < deadline, '서비스의 끝내기 거래가 대기열에 들어오지 않았다'); await new Promise((ok) => setTimeout(ok, 200)); }
        await walletAt(account, await provider.getSigner(7)).endSession(H4.session.pk_i, BigInt(body.c), body.sig, { gasLimit: 200_000n, maxPriorityFeePerGas: 50n * GWEI, maxFeePerGas: 500n * GWEI });
        await provider.send('evm_mine', []);
      } finally { await provider.send('evm_setAutomine', [true]); }
      r = await Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error('60초 안에 답이 없다')), 60_000))]);
      assert.equal(r.status, 504, j(r.body)); assert.equal(r.body.reason, 'session_end_timeout');
      const rec0 = (await rp.get('/api/mode3/txs', rp.adminHeaders)).body.txs.find((x) => x.txHash === r.body.detail);
      assert.equal(rec0?.status, 'pending', `시험 전제: 영수증을 붙잡은 동안 목록의 줄은 pending — ${j(rec0 ?? null)}`);
    } finally { proxy.open(); }
    const rc = await provider.waitForTransaction(r.body.detail);
    assert.equal(rc.status, 0, '시험 전제: 앞에 실린 끝내기 때문에 서비스의 끝내기가 블록에서 되돌려졌다'); assert.equal(await revertOf(rc), 'SessionAlreadyEnded');
    const rec = await adminTx(r.body.detail);
    assert.equal(rec.status, 'failed', j(rec)); assert.equal(rec.rejected, 'SessionAlreadyEnded', `나중에 온 영수증의 이름을 채우지 않았다: ${j(rec)}`);
  });
  // 2026-12-20(판정 Q5): 영수증 뒤의 읽기(이름 다시 읽기·endedAt)도 상한(3초) 안 — 영수증은 주고 그 뒤 eth_call 을 붙잡으면 이름은 그대로(추정의 이름), atNonce 는 없다
  await t('Q5: 영수증 뒤의 eth_call 이 답 없이 멈춰도 거절된 끝내기가 상한 안에 200 rejected SessionAlreadyEnded 로 끝난다(atNonce 는 읽지 못해 없다)', async () => {
    const H5 = await loginAtService(stack, u, { provider }); assert.equal(H5.r.body.ok, true, j(H5.r.body));
    const body = await endBody(PPID, H5.session);
    const ok = await end(body); assert.equal(ok.status, 200, j(ok.body)); assert.equal('rejected' in ok.body, false, j(ok.body));
    proxy.stall('eth_call', { after: 'eth_getTransactionReceipt' });
    const t0 = Date.now();
    let r;
    try { r = await Promise.race([end(body), new Promise((_, rej) => setTimeout(() => rej(new Error('60초 안에 답이 없다 — 영수증 뒤 읽기 하나가 멈추면 끝내기가 상한을 잃는다')), 60_000))]); }
    finally { proxy.open(); }
    const ms = Date.now() - t0;
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.rejected, 'SessionAlreadyEnded', j(r.body)); assert.match(r.body.txHash, /^0x[0-9a-f]{64}$/);
    assert.equal('atNonce' in r.body, false, `붙잡힌 읽기의 atNonce 를 실었다: ${j(r.body)}`);
    assert.ok(ms < 20_000, `영수증 뒤 읽기의 상한(3초)보다 훨씬 오래 걸렸다: ${ms} ms`);
    assert.equal((await provider.waitForTransaction(r.body.txHash)).status, 0);
  });

  await t('검증기가 없으면(팩토리 상수 조회 실패) 503 relay_inactive — 마지막 사례(env 누적)', async () => {
    await stack.restartRp({ MODE3_RELAY_RATE: '', MODE3_RP_FACTORY_ADDRESS: cia.logAddress }, { waitActive: false });
    await until('서비스가 팩토리 상수 조회 실패를 health 에 싣는다', async () => (await rp.get('/mode3/health')).body?.inactiveReason === 'factory_constants_unavailable');
    const r = await end(await endBody(PPID, createSessionKey()));
    assert.equal(r.status, 503, j(r.body)); assert.equal(r.body.reason, 'relay_inactive');
  });
  // 2026-12-10 검토(F4): 거절될 거래의 가스 한도는 기동 때 검사한다 — 21000 미만·중계 상한 초과·정수가 아니면 기동하지 않는다(맨 끝 — 서비스가 내려간 채 끝난다)
  await t('MODE3_RELAY_REJECT_GAS 가 범위 밖이면 서비스가 기동하지 않는다(정수, 21000 ≤ 값 ≤ 중계 상한)', async () => {
    for (const v of ['100', '1.5', '99999999']) {
      await assert.rejects(stack.restartRp({ MODE3_RELAY_REJECT_GAS: v, MODE3_RP_FACTORY_ADDRESS: '' }), (e) => /MODE3_RELAY_REJECT_GAS/.test(String(e.message)), v);
    }
  });
} finally { await stack.stop(); if (proxy) await proxy.close(); provider.destroy(); }
console.log(`거절된 거래의 gasUsed — SessionBounded: ${rejectedGas.SessionBounded ?? '-'}, Expired: ${rejectedGas.Expired ?? '-'}, StaleRegistryRoot: ${rejectedGas.StaleRegistryRoot ?? '-'}`);
console.log(fails ? `\n${fails} FAILED` : '\nall ok');
process.exit(fails ? 1 : 0);
