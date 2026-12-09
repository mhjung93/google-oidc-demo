// IdP 등록부(V9) — 등록 키·슬롯·즉시 게시·은퇴·마이그레이션. 격리 IdP + :8545 Mode3Log. (chain)  node tests/test_cia_registry.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ethers } from 'ethers';
import { startIsolatedCia } from './helpers/isolated_cia.mjs';
import { getProvider } from './helpers/mode3_chain.mjs';
import { createRegistration } from '../lib/mode3_wallet.js';
import { userCommit, randomScalar } from '../lib/mode3_credential.js';
import { registryLeaf, createRegistryTree } from '../lib/mode3_registry.js';
import { MODE3_LOG_ABI, verifyReceipt } from '../lib/mode3_log.js';
import { issueV11, userOf, regBody, TESTUSER_ATTRS, ALICE_ATTRS } from './helpers/mode3_flow.mjs';

const j = (o) => JSON.stringify(o, (k, v) => (typeof v === 'bigint' ? v.toString() : v));
let failed = 0;
async function t(name, fn) { try { await fn(); console.log(`ok   ${name}`); } catch (e) { failed++; console.error(`FAIL ${name}\n     ${e.message}`); } }
const provider = getProvider();
const cia = await startIsolatedCia();
const log = new ethers.Contract(cia.logAddress, MODE3_LOG_ABI, provider);
const arid = 22222222222222222222n;
const b32 = (n) => ethers.zeroPadValue(ethers.toBeHex(BigInt(n)), 32);
let u;       // userOf(registerUser('12345')) 결과
let alice;   // userOf(registerUser('67890')) 결과 — 관리자 바꿔치기 케이스(Task 9)가 쓴다
let iss;     // u 의 최근 발급 결과(issueV11) — 다음 케이스가 blind_u·Cf_s 를 이어 쓴다
try {
  await t('등록: 증명 필수, 다른 s_u 의 증명 400, 정상 201 { slot, schemaHash }, 두 번째 계정은 슬롯 1', async () => {
    const reg = await createRegistration(12345n);
    const base = { uid: '12345', pwd: 'password123' };
    assert.equal((await cia.post('/cia/register', { ...base, ...(await regBody(reg, '12345')), proof_idp: undefined })).status, 400);
    const other = await createRegistration(12345n);
    const bad = await cia.post('/cia/register', { ...base, ...(await regBody(other, '12345')), auid: reg.auid.toString() });
    assert.equal(bad.status, 400); assert.equal(bad.body.reason, 'bad_idp_proof');
    u = userOf(await cia.registerUser('12345', 'password123'), '12345', TESTUSER_ATTRS);
    assert.equal(u.slot, 0);
    alice = userOf(await cia.registerUser('67890', 'alicepw'), '67890', ALICE_ATTRS);
    assert.equal(alice.slot, 1);
  });
  await t('발급: 200 { Cf_u, slot, regRoot, epoch, published:true } — 체인 regRoot·SlotUpdated(0, L_reg) 가 같이 간다', async () => {
    iss = await issueV11(cia, u, { arid, provider });
    assert.equal(iss.r.status, 200, j(iss.r.body));
    assert.equal(iss.cred.slot, 0); assert.equal(iss.cred.published, true);
    assert.equal(b32(iss.cred.regRoot), await log.regRoot());
    const ev = await log.queryFilter(log.filters.SlotUpdated(), 0, 'latest');
    assert.equal(ev.length, 1); assert.equal(Number(ev[0].args.index), 0);
    assert.equal(BigInt(ev[0].args.leaf), await registryLeaf(u.auid, iss.req.Cf_u));
    const same = await issueV11(cia, u, { arid, provider, blind_u: iss.blind_u });   // 같은 C_u(멱등) — 새 세션일 뿐
    assert.equal(same.r.status, 200); assert.equal(same.cred.published, false);
  });
  await t('교체: 새 C_u 를 받으면 슬롯 리프가 바뀌고 게시된다; 옛 blind_u(C_u)로 다시 발급하면 409 cred_revoked', async () => {
    const iss2 = await issueV11(cia, u, { arid, provider, blind_u: randomScalar() });
    assert.equal(iss2.r.status, 200, j(iss2.r.body)); assert.equal(iss2.cred.published, true);
    const ev = await log.queryFilter(log.filters.SlotUpdated(), 0, 'latest');
    assert.equal(BigInt(ev.at(-1).args.leaf), await registryLeaf(u.auid, iss2.req.Cf_u));
    const rs = await issueV11(cia, u, { arid, provider, blind_u: iss.blind_u });
    assert.equal(rs.r.status, 409); assert.equal(rs.r.body.reason, 'cred_revoked');
    iss = iss2;
  });
  await t('은퇴(scope=credential): 슬롯 0 게시 — 응답의 regRoot 가 체인 regRoot', async () => {
    const r = await cia.adminPost('/cia/revoke', { uid: '12345', scope: 'credential' });
    assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.retired, 1); assert.equal(r.body.published, true);
    const ev = await log.queryFilter(log.filters.SlotUpdated(), 0, 'latest');
    assert.equal(BigInt(ev.at(-1).args.leaf), 0n);
    assert.equal(b32(r.body.regRoot), await log.regRoot());
    const again = await cia.adminPost('/cia/revoke', { uid: '12345', scope: 'credential' });
    assert.equal(again.body.retired, 0);
  });
  // 2026-12-07(RCL 제거): 세션 폐기(폐기 트리 리프)는 없다 — 계정 폐기는 등록부 슬롯만 비우고 바로 게시한다(게시마다 Published(epoch, regRoot)).
  await t('계정 폐기(scope=account): disabled + 슬롯 0 을 바로 게시 — Published(epoch, regRoot) 가 체인 regRoot 와 같다, 세션 폐기(scope=session)는 400', async () => {
    iss = await issueV11(cia, u, { arid, provider, blind_u: randomScalar() });   // 새 C_u — 은퇴한 계정은 활성 자격증명이 없어야 하므로
    assert.equal(iss.r.status, 200, j(iss.r.body));
    const rs = await cia.adminPost('/cia/revoke', { uid: '12345', scope: 'session', Cf_s: iss.cred.Cf_s });
    assert.equal(rs.status, 400, j(rs.body)); assert.equal(rs.body.error, "scope must be 'account' or 'credential'");
    const ra = await cia.adminPost('/cia/revoke', { uid: '12345', scope: 'account' });
    assert.equal(ra.status, 200, j(ra.body)); assert.equal(ra.body.disabled, true); assert.equal(ra.body.published, true);
    assert.equal(b32(ra.body.regRoot), await log.regRoot());
    const st = (await cia.get('/cia/state')).body;
    assert.equal(st.pendingSlots, 0, '계정 폐기가 슬롯을 바로 게시했어야 한다');
    // 2026-11-15(화면의 폐기 목록 점검): 비운 슬롯도 등록부 목록에 남는다(리프 0) — 전에는 목록에서 빠져 관리자 화면의 "활성 목록"·"등록부 DB" 가
    // "등록된 슬롯이 없습니다" 가 됐다(설명은 "은퇴한 슬롯도 함께 보입니다(폐기 효과를 보기 위함)").
    const gone = (await cia.adminGet('/cia/admin/registry')).body.slots.find((x) => x.uid === '12345');
    assert.ok(gone, '폐기된 계정의 슬롯이 목록에 남는다'); assert.equal(gone.leaf, '0'); assert.equal(gone.active, false); assert.equal(gone.disabled, true); assert.equal(gone.Cf_u, null);
    const pubs = await log.queryFilter(log.filters.Published(), 0, 'latest');
    assert.equal(Number(pubs.at(-1).args.epoch), st.epoch); assert.equal(pubs.at(-1).args.regRoot, await log.regRoot());
  });
  await t('/cia/state·/cia/accounts: regRoot·슬롯 정보', async () => {
    const s = (await cia.get('/cia/state')).body;
    assert.equal(b32(s.regRoot), await log.regRoot()); assert.equal(s.pendingSlots, 0);
    const a = (await cia.adminGet('/cia/accounts')).body.accounts.find((x) => x.uid === '12345');
    assert.equal(a.slot, 0); assert.equal(a.tampered, false); assert.equal(a.registryLeaf, '0');
  });
  await t('관리자 바꿔치기: 슬롯에 가짜 리프를 게시하면 regRoot 가 바뀌고 tampered:true; 되돌리기로 진짜 리프·false', async () => {
    const issA = await issueV11(cia, alice, { arid, provider, blind_u: randomScalar() });
    assert.equal(issA.r.status, 200, j(issA.r.body));
    const real = await registryLeaf(alice.auid, issA.req.Cf_u);
    const before = await log.regRoot();
    const tp = await cia.adminPost('/cia/admin/registry/tamper', { uid: '67890' });
    assert.equal(tp.status, 200, j(tp.body)); assert.equal(tp.body.slot, 1); assert.notEqual(BigInt(tp.body.leaf), real); assert.equal(tp.body.published, true);
    assert.notEqual(await log.regRoot(), before);
    const reg = (await cia.adminGet('/cia/admin/registry')).body;
    const s = reg.slots.find((x) => x.index === 1);
    assert.equal(s.uid, '67890'); assert.equal(s.tampered, true); assert.equal(s.leaf, tp.body.leaf);
    // 관리자 "등록부 DB" 카드(2026-11-11): 슬롯마다 auid·아이디도 싣는다(리프 = Poseidon(auid, Cf_u) 를 화면에서 대조할 수 있게)
    assert.equal(s.auid, alice.auid.toString()); assert.ok('id' in s, j(s));
    // "uid ↔ auid 대응" 카드(2026-11-11)는 계정 목록에서 auid 를 읽는다
    assert.equal((await cia.adminGet('/cia/accounts')).body.accounts.find((x) => x.uid === '67890').auid, alice.auid.toString());
    const rs = await cia.adminPost('/cia/admin/registry/restore', { uid: '67890' });
    assert.equal(rs.status, 200, j(rs.body)); assert.equal(BigInt(rs.body.leaf), real);
    assert.equal((await cia.adminGet('/cia/admin/registry')).body.slots.find((x) => x.index === 1).tampered, false);
    assert.equal((await cia.adminPost('/cia/admin/registry/tamper', { uid: '12345' })).status, 409, '활성 자격증명 없음(폐기된 계정)');
  });
  // V10(2026-10-02 §4) 폐기 접수증·대기열 강제. alice(67890, 슬롯 1)는 위 바꿔치기 케이스 뒤 활성 자격증명을 가진 채로 남아 있다.
  const slotOf = async (uid) => (await cia.adminGet('/cia/accounts')).body.accounts.find((a) => a.uid === uid).slot;
  await t('자기 폐기 응답에 IdP 서명 접수증이 실리고, 접수증은 캐노니컬 로그가 받아들인다', async () => {
    const r = await cia.post('/cia/account/self_revoke', { uid: '67890', pwd: 'alicepw' });
    assert.equal(r.status, 200, j(r.body));
    const rc = r.body.receipt;
    assert.ok(rc && typeof rc.sig === 'string' && rc.slot === await slotOf('67890'), j(rc));
    assert.equal(verifyReceipt(cia.ethAddress, rc, rc.sig), true);
    const again = await cia.post('/cia/account/self_revoke', { uid: '67890', pwd: 'alicepw' });   // 멱등 재요청은 같은 접수증
    assert.deepEqual(again.body.receipt, rc);
    const logW = new ethers.Contract(cia.logAddress, MODE3_LOG_ABI, await provider.getSigner(0));
    // 이미 즉시 게시로 0 이 됐어도 접수증 제출은 유효하고, 다음 게시가 (slot, 0) 을 실어 통과한다
    await (await logW.requestRevocation(rc.slot, rc.epochAtRequest, rc.requestedAt, rc.sig)).wait();
    assert.deepEqual((await log.pendingSlots()).map(Number), [rc.slot]);
    const pub = await cia.adminPost('/cia/publish', {});   // heartbeat 가 꺼져 있어 수동 게시
    assert.equal(pub.status, 200, j(pub.body)); assert.equal(pub.body.published, true);
    assert.deepEqual((await log.pendingSlots()).map(Number), []);
    assert.equal(await log.isRetired(rc.slot), true);
    assert.equal(b32((await cia.get('/cia/state')).body.regRoot), await log.regRoot());
  });
  await t('은퇴된 슬롯의 계정을 되살려 재발급하면 새 슬롯을 받는다', async () => {
    const en = await cia.adminPost('/cia/account/set_disabled', { uid: '67890', disabled: false });
    assert.equal(en.status, 200, j(en.body));
    const before = await slotOf('67890');
    const issA2 = await issueV11(cia, alice, { arid, provider, blind_u: randomScalar() });
    assert.equal(issA2.r.status, 200, j(issA2.r.body)); assert.equal(issA2.cred.published, true, '새 슬롯 쓰기는 SlotIsRetired 에 걸리지 않는다');
    const after = await slotOf('67890');
    assert.notEqual(after, before); assert.equal(issA2.cred.slot, after);
    assert.equal(b32(issA2.cred.regRoot), await log.regRoot());
  });
  await t('scope=credential 폐기는 접수증을 내지 않는다', async () => {
    const r = await cia.adminPost('/cia/revoke', { uid: '12345', scope: 'credential' });
    assert.equal(r.status, 200, j(r.body));
    assert.equal(r.body.receipt, undefined, '자격증명 은퇴는 IdP 개시라 접수증 필드 자체가 없다');
  });
  await t('계정 폐기 → 관리자 복구 → 재발급은 새 슬롯, 옛 접수증을 나중에 올려도 다음 게시가 통과하고 옛 슬롯은 0 그대로', async () => {
    const rv = await cia.post('/cia/account/self_revoke', { uid: '67890', pwd: 'alicepw' });   // alice 는 앞 케이스에서 새 슬롯의 활성 자격증명을 가진다
    assert.equal(rv.status, 200, j(rv.body));
    const rc = rv.body.receipt, s0 = await slotOf('67890');
    assert.ok(rc && rc.slot === s0, j(rc));
    assert.equal((await cia.adminPost('/cia/account/set_disabled', { uid: '67890', disabled: false })).status, 200);
    const issA3 = await issueV11(cia, alice, { arid, provider, blind_u: randomScalar() });
    assert.equal(issA3.r.status, 200, j(issA3.r.body)); assert.equal(issA3.cred.published, true);
    const s1 = await slotOf('67890');
    assert.notEqual(s1, s0, '계정 폐기는 슬롯을 로컬에서 영구 은퇴시켜 재발급이 새 슬롯을 받는다');
    const logW = new ethers.Contract(cia.logAddress, MODE3_LOG_ABI, await provider.getSigner(0));
    await (await logW.requestRevocation(rc.slot, rc.epochAtRequest, rc.requestedAt, rc.sig)).wait();   // 옛 접수증을 뒤늦게 제출
    assert.deepEqual((await log.pendingSlots()).map(Number), [s0]);
    const pub = await cia.adminPost('/cia/publish', {});
    assert.equal(pub.status, 200, j(pub.body)); assert.equal(pub.body.published, true);
    assert.deepEqual((await log.pendingSlots()).map(Number), []);
    assert.equal(await log.isRetired(s0), true);
    const ev = await log.queryFilter(log.filters.SlotUpdated(), 0, 'latest');
    assert.equal(BigInt(ev.filter((e) => Number(e.args.index) === s0).at(-1).args.leaf), 0n, '옛 슬롯은 0 그대로');
    const acct = (await cia.adminGet('/cia/accounts')).body.accounts.find((a) => a.uid === '67890');
    assert.equal(acct.slot, s1); assert.equal(acct.disabled, false, '옛 슬롯의 접수증은 새 슬롯의 계정을 다시 막지 않는다');
    assert.equal(BigInt(acct.registryLeaf), await registryLeaf(alice.auid, issA3.req.Cf_u), '새 슬롯의 리프는 그대로');
    assert.equal(b32((await cia.get('/cia/state')).body.regRoot), await log.regRoot());
  });
  // 2026-10-02 V10 최종 리뷰 I-3: 복구 직후(재발급 전)에는 acct.slot 이 아직 옛(은퇴) 슬롯이라, 그때 옛 접수증이 올라오면
  // 게시의 대기열 따르기가 a.slot === slot 으로 이 계정을 찾아 disabled 를 다시 걸었다 — 관리자 복구가 조용히 뒤집힌다.
  await t('계정 폐기 → 관리자 복구(재발급 전) → 옛 접수증 제출 → 게시: 복구된 계정은 다시 막히지 않고, 재발급은 새 슬롯', async () => {
    const rv = await cia.post('/cia/account/self_revoke', { uid: '67890', pwd: 'alicepw' });
    assert.equal(rv.status, 200, j(rv.body));
    const rc = rv.body.receipt, s0 = await slotOf('67890');
    assert.ok(rc && rc.slot === s0, j(rc));
    assert.equal((await cia.adminPost('/cia/account/set_disabled', { uid: '67890', disabled: false })).status, 200);
    const logW = new ethers.Contract(cia.logAddress, MODE3_LOG_ABI, await provider.getSigner(0));
    await (await logW.requestRevocation(rc.slot, rc.epochAtRequest, rc.requestedAt, rc.sig)).wait();
    assert.deepEqual((await log.pendingSlots()).map(Number), [s0]);
    const pub = await cia.adminPost('/cia/publish', {});
    assert.equal(pub.status, 200, j(pub.body)); assert.equal(pub.body.published, true);
    assert.deepEqual((await log.pendingSlots()).map(Number), []);
    assert.equal(await log.isRetired(s0), true);
    const acct = (await cia.adminGet('/cia/accounts')).body.accounts.find((a) => a.uid === '67890');
    assert.equal(acct.disabled, false, '이미 은퇴한 슬롯의 접수증이 복구된 계정을 다시 막았다');
    const issA4 = await issueV11(cia, alice, { arid, provider, blind_u: randomScalar() });
    assert.equal(issA4.r.status, 200, j(issA4.r.body)); assert.equal(issA4.cred.published, true);
    assert.notEqual(issA4.cred.slot, s0, '재발급은 새 슬롯');
    assert.equal(b32(issA4.cred.regRoot), await log.regRoot());
  });
} finally { await cia.stop(); }

// ---- 마이그레이션: v12 상태 파일(리프가 비어 있는 슬롯)로 기동하면 활성 자격증명 리프를 채워 게시한다 ----
// V11(2026-10-12)은 v11 이하 상태를 이행하지 않는다(lib/mode3_cia_state.js) — "마이그레이션"은 이제 손으로 적은(또는 크래시로
// 리프가 비어 있는) v12 상태 파일을 기동이 채워 게시하는 경로만 남는다.
await t('상태 파일(리프가 비어 있는 슬롯) → 기동이 활성 자격증명의 리프를 채워 게시', async () => {
  const reg = await createRegistration(12345n);
  const blind_u = randomScalar();
  const { Cx, Cy, Cf } = await userCommit({ uid: 12345n, s_u: reg.s_u, blind_u, attrs: TESTUSER_ATTRS });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mode3-v12-empty-'));
  const stateFile = path.join(dir, 'cia_state.json');
  fs.writeFileSync(stateFile, JSON.stringify({
    version: 15,
    accounts: { '12345': { auid: reg.auid.toString(), slot: 0, tampered: false, disabled: false,
      creds: [{ Cf_u: Cf.toString(), C_u_pt: { x: Cx.toString(), y: Cy.toString() }, issuedAt: 'x', revoked: false }], receipt: null, slotRetired: false } },
    rps: {}, openings: [], epoch: 0, registry: { depth: 20, next: 1, leaves: {}, pendingSlots: [] }, lastPublication: null, signedEpochMax: 0, attrSchemaHash: null,
  }));
  const cia2 = await startIsolatedCia({ env: { CIA_STATE_FILE: stateFile } });
  try {
    const log2 = new ethers.Contract(cia2.logAddress, MODE3_LOG_ABI, provider);
    const expected = await registryLeaf(reg.auid, Cf);
    const tree = await createRegistryTree(); tree.set(0, expected);
    assert.equal(await log2.regRoot(), b32(tree.root()), '기동 자동 게시로 체인 regRoot 가 슬롯 0 하나짜리 트리');
    const ev = await log2.queryFilter(log2.filters.SlotUpdated(), 0, 'latest');
    assert.equal(ev.length, 1); assert.equal(BigInt(ev[0].args.leaf), expected);
    const a = (await cia2.adminGet('/cia/accounts')).body.accounts[0];
    assert.equal(a.slot, 0);
    assert.equal(a.registryLeaf, expected.toString());
  } finally { await cia2.stop(); fs.rmSync(dir, { recursive: true, force: true }); }
});

// ---- 재기동 백로그(리뷰 Important 1): setSlot+persist 뒤 게시 전에 죽으면 migrated.notes·filled 둘 다 0 이라
// 옛 게이트가 pendingSlots 를 영영 못 봤다. 상태 파일을 그 시점 그대로 손으로 적어 기동만으로 재현한다. ----
await t('재기동 백로그 자동 게시: 리프는 이미 저장됐지만 게시 전에 죽은 상태 — 기동이 pendingSlots 를 비운다', async () => {
  const reg = await createRegistration(12345n);
  const blind_u = randomScalar();
  const { Cx, Cy, Cf } = await userCommit({ uid: 12345n, s_u: reg.s_u, blind_u, attrs: TESTUSER_ATTRS });
  const expected = await registryLeaf(reg.auid, Cf);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mode3-backlog-'));
  const stateFile = path.join(dir, 'cia_state.json');
  fs.writeFileSync(stateFile, JSON.stringify({
    version: 15,
    accounts: { '12345': { auid: reg.auid.toString(), disabled: false, slot: 0, tampered: false,
      creds: [{ Cf_u: Cf.toString(), C_u_pt: { x: Cx.toString(), y: Cy.toString() }, issuedAt: 'x', revoked: false }], receipt: null, slotRetired: false } },
    rps: {}, openings: [], epoch: 0,
    registry: { depth: 20, next: 1, leaves: { '0': expected.toString() }, pendingSlots: [{ index: 0, leaf: expected.toString() }] },
    lastPublication: null, signedEpochMax: 0, attrSchemaHash: null,
  }));
  const cia3 = await startIsolatedCia({ env: { CIA_STATE_FILE: stateFile } });
  try {
    const log3 = new ethers.Contract(cia3.logAddress, MODE3_LOG_ABI, provider);
    const s = (await cia3.get('/cia/state')).body;
    assert.equal(s.pendingSlots, 0, '기동이 리프가 이미 채워진 백로그를 자동 게시했어야 한다 — migrated.notes·filled 가 둘 다 0 이어도');
    assert.equal(await log3.regRoot(), b32(s.regRoot));
    const ev = await log3.queryFilter(log3.filters.SlotUpdated(), 0, 'latest');
    assert.ok(ev.some((e) => Number(e.args.index) === 0 && BigInt(e.args.leaf) === expected), '슬롯 0 을 새 리프로 올리는 SlotUpdated 가 없다');
  } finally { await cia3.stop(); fs.rmSync(dir, { recursive: true, force: true }); }
});

// ---- 대조 때 체인이 앞섬(리뷰 Important 3): 옛 백업으로 되돌아가 로컬 슬롯 0 이 0 인데 체인 이벤트 역사에는
// 0 이 아닌 값이 남아 있으면, 지금 비어 있는 칸도 다시 게시해야 지갑이 수렴한다. ciaEthWallet(= CIA_ETH_PRIVATE_KEY)
// 을 그대로 재사용해 같은 로그 컨트랙트에 이어서 게시할 수 있게 한다 — 그래야 재기동한 IdP 의 서명이 컨트랙트의
// 불변 cia 주소와 맞는다. ----
await t('대조(체인이 앞섬): 로컬에서 비워진 칸도 다시 게시해야 지갑이 수렴한다', async () => {
  const cia4 = await startIsolatedCia();
  let savedState, ciaKey, logAddr;
  try {
    const u1 = userOf(await cia4.registerUser('12345', 'password123'), '12345', TESTUSER_ATTRS);
    userOf(await cia4.registerUser('67890', 'alicepw'), '67890', ALICE_ATTRS);
    const iss1 = await issueV11(cia4, u1, { arid, provider, blind_u: randomScalar() });
    assert.equal(iss1.r.status, 200, j(iss1.r.body));
    savedState = JSON.parse(fs.readFileSync(path.join(cia4.dir, 'cia_state.json'), 'utf8'));
    ciaKey = cia4.ciaEthWallet.privateKey;
    logAddr = cia4.logAddress;
  } finally { await cia4.stop(); }
  // 체인은 그대로 둔다(슬롯 0 = 방금 게시한 리프). 로컬만 옛 백업으로 되돌린 것처럼 슬롯 0 을 지운다.
  delete savedState.registry.leaves['0'];
  savedState.accounts['12345'].creds = [];
  savedState.registry.pendingSlots = [];
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mode3-ahead-'));
  const stateFile = path.join(dir, 'cia_state.json');
  fs.writeFileSync(stateFile, JSON.stringify(savedState));
  const cia5 = await startIsolatedCia({ env: { CIA_STATE_FILE: stateFile, CIA_LOG_ADDRESS: logAddr, CIA_ETH_PRIVATE_KEY: ciaKey } });
  try {
    const log5 = new ethers.Contract(logAddr, MODE3_LOG_ABI, provider);
    const s = (await cia5.get('/cia/state')).body;
    assert.equal(s.pendingSlots, 0, '대조가 로컬에서 비워진 칸(슬롯 0)도 다시 게시했어야 한다');
    assert.equal(await log5.regRoot(), b32(s.regRoot));
    const ev = await log5.queryFilter(log5.filters.SlotUpdated(), 0, 'latest');
    assert.ok(ev.some((e) => Number(e.args.index) === 0 && BigInt(e.args.leaf) === 0n), '슬롯 0 을 0 으로 되돌리는 SlotUpdated 가 없다');
  } finally { await cia5.stop(); fs.rmSync(dir, { recursive: true, force: true }); }
});

// ---- 게시 직전 대조는 pendingSlots 만 싣는다(리뷰 2차): 사용자가 N 명이면 교체 게시가 N 칸을 전부 다시
// 실으면 가스·SlotUpdated 양이 가입자 수에 비례해 버린다 — 바뀐 슬롯 하나만 실려야 한다. ----
await t('게시 직전 대조: 두 사용자가 있어도 교체 게시는 바뀐 슬롯 하나만 싣는다(N 명분 전체 재발행 금지)', async () => {
  const cia6 = await startIsolatedCia();
  try {
    const v1 = userOf(await cia6.registerUser('12345', 'password123'), '12345', TESTUSER_ATTRS);
    const v2 = userOf(await cia6.registerUser('67890', 'alicepw'), '67890', ALICE_ATTRS);
    const first = await issueV11(cia6, v1, { arid, provider, blind_u: randomScalar() });   // 첫 게시 — 슬롯 0
    assert.equal(first.r.status, 200, j(first.r.body));
    const second = await issueV11(cia6, v2, { arid, provider, blind_u: randomScalar() });   // 둘째 게시 — 슬롯 1
    assert.equal(second.r.status, 200, j(second.r.body));
    const third = await issueV11(cia6, v1, { arid, provider, blind_u: randomScalar() });   // 교체 — 슬롯 0 만 바뀐다
    assert.equal(third.r.status, 200, j(third.r.body)); assert.equal(third.cred.published, true);
    const log6 = new ethers.Contract(cia6.logAddress, MODE3_LOG_ABI, provider);
    const ev = await log6.queryFilter(log6.filters.SlotUpdated(BigInt(third.cred.epoch)), 0, 'latest');
    assert.equal(ev.length, 1, `세 번째 게시가 SlotUpdated 를 ${ev.length}개 냈다 — pendingSlots 대신 non-zero 인 칸 전부를 실었는지 의심`);
    assert.equal(Number(ev[0].args.index), 0);
    assert.equal(BigInt(ev[0].args.leaf), await registryLeaf(v1.auid, third.req.Cf_u));
    assert.equal(b32(third.cred.regRoot), await log6.regRoot());
  } finally { await cia6.stop(); }
});

// ---- 게시 경합(최종 리뷰 A2): publishSafely/heartbeatTick 이 진행 중인 게시를 기다렸다 재시도해야, 그 사이 들어온
// 슬롯 변경이 조용한 로컬 체인에서 하트비트 없이 영영 묻히지 않는다. 두 사용자를 동시에 credential 폐기해 본다 —
// 이 레이스는 타이밍에 따라 한쪽 게시가 상대방의 트랜잭션에 자연히 묻어갈 수도 있어(둘 다 setSlot 은 동기라 pending
// 스냅샷 시점에 이미 같이 들어 있을 수 있다) 옛 코드에서도 항상 관찰되지는 않는다 — 그래도 고친 코드에서 두 슬롯이
// 모두 수렴해 게시됨을 보장하는 회귀 방지 시험으로 남긴다. ----
await t('게시 경합: 두 사용자를 동시에 credential 폐기해도 두 슬롯 모두 결국 게시된다(pendingSlots 0, regRoot 일치)', async () => {
  const cia7 = await startIsolatedCia();
  try {
    const v1 = userOf(await cia7.registerUser('12345', 'password123'), '12345', TESTUSER_ATTRS);
    const v2 = userOf(await cia7.registerUser('67890', 'alicepw'), '67890', ALICE_ATTRS);
    const i1 = await issueV11(cia7, v1, { arid, provider, blind_u: randomScalar() });
    assert.equal(i1.r.status, 200, j(i1.r.body));
    const i2 = await issueV11(cia7, v2, { arid, provider, blind_u: randomScalar() });
    assert.equal(i2.r.status, 200, j(i2.r.body));
    const log7 = new ethers.Contract(cia7.logAddress, MODE3_LOG_ABI, provider);
    const [r1, r2] = await Promise.all([
      cia7.adminPost('/cia/revoke', { uid: '12345', scope: 'credential' }),
      cia7.adminPost('/cia/revoke', { uid: '67890', scope: 'credential' }),
    ]);
    assert.equal(r1.status, 200, j(r1.body)); assert.equal(r2.status, 200, j(r2.body));
    assert.equal(r1.body.retired, 1); assert.equal(r2.body.retired, 1);
    const s = (await cia7.get('/cia/state')).body;
    assert.equal(s.pendingSlots, 0, '동시 폐기 중 한쪽이 publishing 중(409)이어도 그 몫이 다음 하트비트까지 묻히면 안 된다');
    assert.equal(b32(s.regRoot), await log7.regRoot());
    const ev = await log7.queryFilter(log7.filters.SlotUpdated(), 0, 'latest');
    assert.ok(ev.some((e) => Number(e.args.index) === 0 && BigInt(e.args.leaf) === 0n), '슬롯 0(uid 12345) 이 0 으로 게시돼야 한다');
    assert.ok(ev.some((e) => Number(e.args.index) === 1 && BigInt(e.args.leaf) === 0n), '슬롯 1(uid 67890) 이 0 으로 게시돼야 한다');
  } finally { await cia7.stop(); }
});

// ---- 게시 도중 들어온 슬롯 변경(2026-12-07 RCL 제거 뒤 남긴 지적): 게시 tx 가 mempool 에 있는 동안(tx.wait() 중) 다른 사용자의 슬롯이
// 바뀌면 그 변경은 이번 게시가 아니라 **다음** 게시로 나가야 한다. publishNow 가 pendingSlots 를 자기가 실은 개수만큼이 아니라 통째로
// 비우면, 그 슬롯은 로컬 등록부·서명 root 에만 남고 SlotUpdated 로는 영영 안 나가 지갑의 재구성이 어긋난다. 옛 폐기 리프 판 테스트
// (test_cia_register_issue.mjs, b1f5f0a 까지)를 슬롯으로 옮겼다 — automine 을 꺼서 첫 게시의 tx.wait() 를 붙잡아 둔다.
// 슬롯 변경은 모두 즉시 게시를 부르므로 /cia/publish 에 실을 슬롯 하나는 체인 접수증(requestRevocation)으로 만든다 — 다음 게시가 (slot, 0) 을 싣는다. ----
await t('게시 도중 들어온 슬롯 변경은 다음 게시로 나간다: 첫 게시는 슬롯 하나만 싣고, 둘째 슬롯은 그 뒤 게시로 — regRoot 가 로컬과 같아진다', async () => {
  const cia10 = await startIsolatedCia();
  const log10 = new ethers.Contract(cia10.logAddress, MODE3_LOG_ABI, provider);
  let automineOff = false, epoch0;
  const until = async (what, cond) => {
    const deadline = Date.now() + 15_000;
    while (!(await cond())) {
      assert.ok(Date.now() < deadline, `${what} — 15초 안에 오지 않았다`);
      await new Promise((r) => setTimeout(r, 100));
    }
  };
  const mempoolHasTx = async () => (await provider.send('eth_pendingTransactions', [])).length > 0;
  try {
    try {
      const v1 = userOf(await cia10.registerUser('12345', 'password123'), '12345', TESTUSER_ATTRS);
      const v2 = userOf(await cia10.registerUser('67890', 'alicepw'), '67890', ALICE_ATTRS);
      const i1 = await issueV11(cia10, v1, { arid, provider, blind_u: randomScalar() });
      assert.equal(i1.r.status, 200, j(i1.r.body));
      const i2 = await issueV11(cia10, v2, { arid, provider, blind_u: randomScalar() });
      assert.equal(i2.r.status, 200, j(i2.r.body));
      // /cia/publish 몫의 슬롯 하나: alice 자기 폐기(즉시 게시로 슬롯 1 = 0) → 접수증 제출 → 다음 게시가 (슬롯 1, 0) 을 실어야 한다.
      const rv = await cia10.post('/cia/account/self_revoke', { uid: '67890', pwd: 'alicepw' });
      assert.equal(rv.status, 200, j(rv.body));
      const rc = rv.body.receipt;
      const logW = new ethers.Contract(cia10.logAddress, MODE3_LOG_ABI, await provider.getSigner(0));
      await (await logW.requestRevocation(rc.slot, rc.epochAtRequest, rc.requestedAt, rc.sig)).wait();
      assert.equal((await cia10.get('/cia/state')).body.pendingSlots, 0, '전제: IdP 쪽 백로그는 비어 있다(접수증 슬롯은 게시 때 체인에서 읽는다)');
      epoch0 = Number(await log10.epoch());

      await provider.send('evm_setAutomine', [false]); automineOff = true;
      const publishing = cia10.adminPost('/cia/publish', {});
      await until('첫 게시 tx 가 mempool 에', mempoolHasTx);
      // 첫 게시가 tx.wait() 에 걸린 사이 testuser 의 자격증명을 은퇴시킨다 — 슬롯 0 이 바뀌고, 폐기의 즉시 게시는 게시 잠금을 기다린다.
      const revoking = cia10.adminPost('/cia/revoke', { uid: '12345', scope: 'credential' });
      await until('폐기의 슬롯 변경이 백로그에(첫 게시가 아직 안 끝나 2칸)', async () => (await cia10.get('/cia/state')).body.pendingSlots === 2);
      await provider.send('evm_mine', []);
      const pub = await publishing;
      assert.equal(pub.status, 200, j(pub.body)); assert.equal(pub.body.published, true, j(pub.body));
      assert.equal(pub.body.slots, 1, '첫 게시는 접수증 슬롯 하나만 실었어야 한다');
      await until('둘째 게시 tx(폐기의 즉시 게시가 잠금을 이어받아 보낸 것)가 mempool 에', mempoolHasTx);
      await provider.send('evm_mine', []);
      const r = await revoking;
      assert.equal(r.status, 200, j(r.body)); assert.equal(r.body.retired, 1); assert.equal(r.body.published, true, j(r.body));
    } finally {
      // 중간에 단언이 실패하면 mempool 에 거래가 남는다 — 한 번 채굴해 같은 노드의 뒤 사례가 물려받지 않게 한다.
      if (automineOff) { await provider.send('evm_setAutomine', [true]); await provider.send('evm_mine', []); }
    }
    const s = (await cia10.get('/cia/state')).body;
    assert.equal(s.pendingSlots, 0);
    assert.equal(b32(s.regRoot), await log10.regRoot(), '체인 regRoot 가 로컬 등록부와 같아야 한다');
    assert.equal(s.epoch, epoch0 + 2, '게시는 둘이어야 한다');
    const slotsAt = async (ep) => (await log10.queryFilter(log10.filters.SlotUpdated(BigInt(ep)), 0, 'latest')).map((e) => [Number(e.args.index), BigInt(e.args.leaf)]);
    assert.deepEqual(await slotsAt(epoch0 + 1), [[1, 0n]], '첫 게시 = 접수증 슬롯(1, 0) 하나');
    assert.deepEqual(await slotsAt(epoch0 + 2), [[0, 0n]], '그 뒤 게시 = 도중에 바뀐 슬롯(0, 0) 하나');
  } finally { await cia10.stop(); }
});

// ---- 은퇴 슬롯 방어(V10 Task 6, Task 5 리뷰 이월): 옛 백업을 복원하면 체인에선 이미 은퇴한 슬롯(isRetired)의 0 아닌 리프가
// 되살아나고, 기동 대조(epoch 어긋남)가 그것을 pendingSlots 로 다시 싣는다. 그대로 올리면 SlotIsRetired 로 매번 거절돼 root 가
// 늙는다 — 게시 직전에 그 슬롯을 0 으로 바꿔 실어야 한다. 이 상태는 어느 관리자 엔드포인트로도 만들 수 없어(tamper 는 활성
// 자격증명이 필요하고 계정 폐기 뒤 재발급은 새 슬롯을 받는다) 상태 파일을 은퇴 전 시점으로 되돌려 재현한다. ----
await t('은퇴 슬롯 방어: 은퇴 전 백업으로 재기동해도 은퇴 슬롯은 0 으로 실려 게시가 통과하고 계정은 폐기 상태가 된다', async () => {
  const cia8 = await startIsolatedCia();
  let backup, ciaKey, logAddr, slot;
  try {
    const v = userOf(await cia8.registerUser('12345', 'password123'), '12345', TESTUSER_ATTRS);
    const iss8 = await issueV11(cia8, v, { arid, provider, blind_u: randomScalar() });
    assert.equal(iss8.r.status, 200, j(iss8.r.body));
    backup = JSON.parse(fs.readFileSync(path.join(cia8.dir, 'cia_state.json'), 'utf8'));   // 은퇴 전: 슬롯 0 = 0 아닌 리프
    const rv = await cia8.post('/cia/account/self_revoke', { uid: '12345', pwd: 'password123' });
    assert.equal(rv.status, 200, j(rv.body));
    const rc = rv.body.receipt; slot = rc.slot;
    const logW = new ethers.Contract(cia8.logAddress, MODE3_LOG_ABI, await provider.getSigner(0));
    await (await logW.requestRevocation(rc.slot, rc.epochAtRequest, rc.requestedAt, rc.sig)).wait();
    assert.equal((await cia8.adminPost('/cia/publish', {})).status, 200);
    const log8 = new ethers.Contract(cia8.logAddress, MODE3_LOG_ABI, provider);
    assert.equal(await log8.isRetired(slot), true);
    ciaKey = cia8.ciaEthWallet.privateKey; logAddr = cia8.logAddress;
  } finally { await cia8.stop(); }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mode3-retired-'));
  const stateFile = path.join(dir, 'cia_state.json');
  fs.writeFileSync(stateFile, JSON.stringify(backup));
  const cia9 = await startIsolatedCia({ env: { CIA_STATE_FILE: stateFile, CIA_LOG_ADDRESS: logAddr, CIA_ETH_PRIVATE_KEY: ciaKey } });
  try {
    const log9 = new ethers.Contract(logAddr, MODE3_LOG_ABI, provider);
    const s = (await cia9.get('/cia/state')).body;
    assert.equal(s.pendingSlots, 0, `기동 자동 게시가 SlotIsRetired 에 막혀 백로그가 남았다\n${cia9.log().split('\n').filter((l) => /cia\]/.test(l)).join('\n')}`);
    assert.equal(await log9.regRoot(), b32(s.regRoot));
    const acct = (await cia9.adminGet('/cia/accounts')).body.accounts.find((a) => a.uid === '12345');
    assert.equal(acct.registryLeaf, '0'); assert.equal(acct.disabled, true); assert.equal(acct.activeCf_u, null);
  } finally { await cia9.stop(); fs.rmSync(dir, { recursive: true, force: true }); }
});

provider.destroy();
process.exit(failed === 0 ? 0 : 1);
