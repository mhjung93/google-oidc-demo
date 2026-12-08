// IdP 기동 시 로컬 등록부·epoch 와 온체인 (regRoot, epoch) 대조 — 격리 인스턴스 + :8545. (chain 그룹)
//   node tests/test_cia_startup.mjs
//
// 배경: /cia/publish 가 tx 를 보낸 뒤 persist() 전에 죽으면 상태 파일이 체인보다 뒤처진다(크래시 복구) — 기동이 epoch 를 따라잡고
// 이미 실린 pendingSlots 를 걷어내야 한다(다시 싣지 않는다). 반대로 로그를 재배포했으면(빈 새 로그) 등록부 전 칸을 다시 싣는다.
// 2026-12-07(스펙 no-rcl-session-counter §6, RCL 제거): 전에는 폐기 트리의 "게시된 접두사" 를 온체인 폐기 root 와 맞춰 보고, 맞는 것이
// 없으면 기동을 거부했다(로그 재배포·상태 파일 유실). 폐기 트리가 없어져 로그 재배포는 등록부 전 칸 재발행으로 복구하고, 상태 파일 유실(빈 상태
// + 게시 기록이 있는 로그)만 등록부 규칙으로 따로 거부한다.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ethers } from 'ethers';
import { startIsolatedCia } from './helpers/isolated_cia.mjs';
import { getProvider, rootToBytes32, publishV3 } from './helpers/mode3_chain.mjs';
import { MODE3_LOG_ABI } from '../lib/mode3_log.js';
import { randomScalar } from '../lib/mode3_credential.js';
import { DEFAULT_ATTR_SCHEMA, loadSchema } from '../lib/mode3_attr_schema.js';
import { issueV11, userOf } from './helpers/mode3_flow.mjs';

let failed = 0;
async function t(name, fn) {
  try { await fn(); console.log(`ok   ${name}`); }
  catch (e) { failed++; console.error(`FAIL ${name}\n     ${e.message}`); }
}

const provider = getProvider();
const uid = 12345n, arid = 22222222222222222222n;
const keep = fs.mkdtempSync(path.join(os.tmpdir(), 'mode3-cia-startup-'));   // 첫 인스턴스의 상태·키 파일 사본
const keptState = path.join(keep, 'cia_state.json');
const keptKeys = path.join(keep, 'cia_keys.json');

/** 기동이 거부돼야 한다. 거부되지 않고 떠 버리면 잔존 프로세스를 남기지 않도록 멈춘 뒤 실패시킨다.
 *  cia.js 의 기동 거부 로그는 모두 `[cia] 기동 거부:` 로 시작한다(옛 상태 버전·속성 스키마 오류 등).
 *  거부 메시지(기동 로그 포함)를 돌려준다 — 거부 사유가 여럿일 수 있는 케이스가 사유를 따로 대조한다. */
async function expectStartupRefused(opts) {
  let cia;
  try { cia = await startIsolatedCia(opts); }
  catch (e) { assert.match(e.message, /기동 거부:/); return e.message; }
  await cia.stop();
  assert.fail('기동이 거부돼야 하는데 떠 버렸다');
}

let first = await startIsolatedCia();
const firstLog = first.logAddress;
const firstEthPrv = first.ciaEthWallet.privateKey;
const b32 = (v) => rootToBytes32(BigInt(v));

try {
  // 상황 만들기: 등록·발급으로 슬롯 0 이 게시된다(epoch e1). 그 다음 "슬롯 0 을 실은 게시 tx 는 성공했는데 IdP 가 persist() 전에
  // 죽었다" 를 흉내낸다 — 체인에 직접 게시(epoch e1+1, 같은 regRoot, 슬롯 0)하고 상태 파일은 그 게시 전의 모양(pendingSlots 에
  // 슬롯 0, epoch e1, 서명한 epoch 은 e1+1)으로 둔다.
  const user = userOf(await first.registerUser(uid.toString(), 'password123'), uid);
  const iss = await issueV11(first, user, { arid, provider, blind_u: randomScalar() });
  assert.equal(iss.r.status, 200, JSON.stringify(iss.r.body)); assert.equal(iss.cred.published, true);
  const st0 = (await first.get('/cia/state')).body;
  const e1 = st0.epoch, leaf0 = (await first.adminGet('/cia/admin/registry')).body.slots.find((x) => x.index === 0).leaf;
  const log = new ethers.Contract(firstLog, MODE3_LOG_ABI, first.ciaEthWallet);
  const directEpoch = e1 + 1;
  await publishV3(log, first.ciaEthWallet, { regRoot: BigInt(st0.regRoot), epoch: directEpoch, slotIdx: [0], slotLeaves: [BigInt(leaf0)] });
  assert.equal(await log.epoch(), BigInt(directEpoch));

  const saved = JSON.parse(fs.readFileSync(path.join(first.dir, 'cia_state.json'), 'utf8'));   // 테스트가 띄운 격리 IdP 의 임시 상태 파일
  saved.registry.pendingSlots = [{ index: 0, leaf: leaf0 }];
  saved.signedEpochMax = directEpoch;
  fs.writeFileSync(keptState, JSON.stringify(saved), { mode: 0o600 });
  fs.copyFileSync(path.join(first.dir, 'cia_keys.json'), keptKeys);
  await first.stop();
  first = null;

  await t('크래시 복구: 이미 게시된 백로그(슬롯 0)는 걷어내고 epoch 을 따라잡는다 — 다시 싣지 않는다', async () => {
    const cia = await startIsolatedCia({ env: { CIA_STATE_FILE: keptState, CIA_KEYS_FILE: keptKeys, CIA_LOG_ADDRESS: firstLog, CIA_ETH_PRIVATE_KEY: firstEthPrv } });
    try {
      const st = (await cia.get('/cia/state')).body;
      assert.equal(st.epoch, directEpoch, '대조로 체인 epoch 를 따라잡아야 한다');
      assert.equal(st.pendingSlots, 0, '체인에 이미 실린 백로그는 걷어내야 한다');
      assert.equal(st.regRoot, st0.regRoot);
      const log2 = new ethers.Contract(firstLog, MODE3_LOG_ABI, provider);
      assert.equal(await log2.epoch(), BigInt(directEpoch), '기동이 같은 슬롯을 다시 게시했다');
      assert.equal((await log2.queryFilter(log2.filters.SlotUpdated(directEpoch + 1), 0, 'latest')).length, 0);
      // 명시적 publish 를 불러도 더 실을 것이 없다
      const pub = await cia.adminPost('/cia/publish');
      assert.equal(pub.status, 200, JSON.stringify(pub.body)); assert.equal(pub.body.published, false, JSON.stringify(pub.body));
      assert.equal(await log2.regRoot(), b32(st.regRoot));
    } finally { await cia.stop(); }
  });

  await t('로그 재배포(빈 새 로그): 기동을 거부하지 않고 등록부 전 칸을 다시 실어 새 로그의 regRoot 가 로컬과 같아진다', async () => {
    // 기본 하네스는 빈 로그를 새로 배포한다 — 상태 파일은 슬롯 0 이 게시됐다고 믿고 있다(epoch 도 앞서 있다).
    const cia = await startIsolatedCia({ env: { CIA_STATE_FILE: keptState, CIA_KEYS_FILE: keptKeys } });
    try {
      const st = (await cia.get('/cia/state')).body;
      assert.equal(st.pendingSlots, 0, '기동 자동 게시가 전 칸을 실었어야 한다');
      const log3 = new ethers.Contract(cia.logAddress, MODE3_LOG_ABI, provider);
      assert.equal(await log3.regRoot(), b32(st.regRoot)); assert.equal(st.regRoot, st0.regRoot);
      assert.equal(await log3.epoch(), BigInt(st.epoch)); assert.ok(st.epoch > directEpoch, '서명한 적 있는 epoch 는 다시 쓰지 않는다');
      const ev = await log3.queryFilter(log3.filters.SlotUpdated(), 0, 'latest');
      assert.ok(ev.some((e) => Number(e.args.index) === 0 && e.args.leaf === b32(leaf0)), '슬롯 0 을 다시 싣는 SlotUpdated 가 없다');
    } finally { await cia.stop(); }
  });

  // 2026-12-07(RCL 제거 뒤 검토 결정): 폐기 트리 대조가 하던 "상태 파일 유실" 거부를 등록부 규칙으로 다시 둔다 — 한 번도 게시하지 않았고 등록부도 빈
  // 상태 파일인데 체인 로그에는 게시 기록이 있으면(epoch > 0) 기동하지 않는다. 빈 상태 + 새 로그(epoch 0)는 그대로 뜬다(아래 다른 사례들이 그렇게 뜬다).
  await t('불일치 거부: 빈 상태 파일로 게시 기록이 있는 로그를 가리키면 기동하지 않는다(상태 파일 유실)', async () => {
    // 거부된 기동은 그 자리에 새 상태 파일을 쓰지 않는다 — 운영자가 백업을 그 경로로 되돌려 놓을 때 빈 파일이 덮여 있지 않게.
    const lostState = path.join(keep, 'lost_cia_state.json');
    const msg = await expectStartupRefused({ env: { CIA_STATE_FILE: lostState, CIA_LOG_ADDRESS: firstLog, CIA_ETH_PRIVATE_KEY: firstEthPrv } });
    assert.match(msg, /상태 파일이 비어 있는데 로그/); assert.match(msg, new RegExp(`온체인 epoch ${directEpoch}`));
    assert.equal(fs.existsSync(lostState), false, '거부된 기동이 새 상태 파일을 써 두었다');
  });

  await t('V11: v11 이하 상태 파일(v4·v11)은 기동 거부 — 사유 한 줄에 "재시연 세트"', async () => {
    for (const v of [4, 11]) {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), `mode3-old-v${v}-`));
      const stateFile = path.join(dir, 'cia_state.json');
      fs.writeFileSync(stateFile, JSON.stringify({ version: v, accounts: {}, rps: {}, openings: [], epoch: 0 }), { mode: 0o600 });
      const msg = await expectStartupRefused({ env: { CIA_STATE_FILE: stateFile } });
      assert.match(msg, /unsupported IdP state version/); assert.match(msg, /재시연 세트/);
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
  await t('V11: 백로그(pendingSlots)가 남은 상태 파일은 기동이 자동 게시한다 — 그 계정은 재등록 없이 발급된다; 자동 게시가 RPC 를 못 읽으면 경고만 남기고 기동은 계속한다', async () => {
    const { createRegistration } = await import('../lib/mode3_wallet.js');
    const { userCommit } = await import('../lib/mode3_credential.js');
    const { registryLeaf } = await import('../lib/mode3_registry.js');
    const reg = await createRegistration(12345n);
    const { Cx, Cy, Cf } = await userCommit({ uid: 12345n, s_u: reg.s_u, blind_u: randomScalar(), attrs: [1990n, 410n, 0n, 0n, 0n, 0n] });
    const leaf = (await registryLeaf(reg.auid, Cf)).toString();
    // 2026-11-13(스펙 random-salt R14)·2026-12-07(RCL 제거): 옛 버전 이행은 없다 — v15 파일이다(pk_u 가 손으로 남아 있어도 로더가 지운다).
    const mk = () => ({ version: 15, accounts: { '12345': { pk_u: { x: '1', y: '2' }, auid: reg.auid.toString(), slot: 0, tampered: false, disabled: false, creds: [{ Cf_u: Cf.toString(), C_u_pt: { x: Cx.toString(), y: Cy.toString() }, issuedAt: 'x', revoked: false }], receipt: null, slotRetired: false } },
      rps: {}, openings: [], epoch: 0, registry: { depth: 20, next: 1, leaves: { '0': leaf }, pendingSlots: [{ index: 0, leaf }] }, lastPublication: null, signedEpochMax: 0, attrSchemaHash: null });
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mode3-v12-backlog-'));
    const stateFile = path.join(dir, 'cia_state.json');
    fs.writeFileSync(stateFile, JSON.stringify(mk()), { mode: 0o600 });
    const cia = await startIsolatedCia({ env: { CIA_STATE_FILE: stateFile } });
    try {
      const st = (await cia.get('/cia/state')).body;
      assert.equal(st.pendingSlots, 0, '기동이 백로그를 게시했어야 한다'); assert.equal(st.epoch, 1);
      const saved = JSON.parse(fs.readFileSync(stateFile, 'utf8'));   // 테스트가 만든 임시 상태 파일
      assert.equal(saved.version, 15); assert.equal('pk_u' in saved.accounts['12345'], false, '저장된 파일에서 pk_u 가 사라졌다');
      const iss = await issueV11(cia, { uid: 12345n, s_u: reg.s_u, auid: reg.auid, attrs: [1990n, 410n, 0n, 0n, 0n, 0n] }, { arid, provider: getProvider() });
      assert.equal(iss.r.status, 200, `상태 파일에서 온 계정은 재등록 없이 발급된다: ${JSON.stringify(iss.r.body)}`);
    } finally { await cia.stop(); }
    fs.writeFileSync(stateFile, JSON.stringify(mk()), { mode: 0o600 });
    const dead = await startIsolatedCia({ env: { CIA_STATE_FILE: stateFile, CIA_RPC_URL: 'http://127.0.0.1:1' } });
    try {
      assert.match(dead.log(), /\/cia\/publish/, '수동 게시 안내');
      assert.equal((await dead.get('/cia/state')).body.pendingSlots, 1, '게시가 실패했으므로 백로그는 그대로');
    } finally { await dead.stop(); fs.rmSync(dir, { recursive: true, force: true }); }
  });

  await t('RCL 제거(2026-12-07)·R14(2026-11-13): 상태 버전 14·13·12 파일은 기동을 거부한다(이행 없음) — 사유에 "RCL 제거(2026-12-07)", 파일은 그대로 둔다', async () => {
    for (const v of [14, 13, 12]) {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), `mode3-old-state-${v}-`));
      const stateFile = path.join(dir, 'cia_state.json');
      const body = JSON.stringify({ version: v, accounts: { '12345': { auid: '77', slot: 0 } }, rps: {}, openings: [], revoked: [], pending: [], epoch: 0, registry: { depth: 20, next: 1, leaves: {}, pendingSlots: [] } });
      fs.writeFileSync(stateFile, body, { mode: 0o600 });
      const msg = await expectStartupRefused({ env: { CIA_STATE_FILE: stateFile } });
      assert.match(msg, /RCL 제거\(2026-12-07\)/);
      assert.equal(fs.readFileSync(stateFile, 'utf8'), body, '거부된 기동은 상태 파일을 건드리지 않는다');
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  await t('CIA_ATTR_SCHEMA_FILE 이 검증에 실패하면 기동하지 않는다', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mode3-badschema-'));
    const schemaFile = path.join(dir, 'schema.json');
    fs.writeFileSync(schemaFile, JSON.stringify({ id: 'x', version: 1, slots: [{ type: 'unused' }] }));
    await expectStartupRefused({ env: { CIA_ATTR_SCHEMA_FILE: schemaFile } });
    fs.rmSync(dir, { recursive: true, force: true });
  });

  // 최종 리뷰 I4(2026-10-07): 계정 attrs 는 저장 당시 스키마로 인코딩돼 있다 — 상태 파일이 해시를 기억하고, 다른 스키마로 뜨면 거부한다.
  await t('스키마 해시: 해시가 없던 상태 파일은 지금 스키마의 해시를 기록하고, 해시가 다른 상태 파일은 기동 거부', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mode3-schemahash-'));
    const stateFile = path.join(dir, 'cia_state.json');
    const schemaFile = path.join(dir, 'schema.json');
    try {
      fs.writeFileSync(stateFile, JSON.stringify({ version: 15, accounts: {}, rps: {}, openings: [], epoch: 0, registry: { depth: 20, next: 0, leaves: {}, pendingSlots: [] }, lastPublication: null, signedEpochMax: 0 }), { mode: 0o600 });
      const cia = await startIsolatedCia({ env: { CIA_STATE_FILE: stateFile } });
      try {
        const sch = (await cia.get('/cia/attr_schema')).body;
        assert.equal(JSON.parse(fs.readFileSync(stateFile, 'utf8')).attrSchemaHash, sch.hash, '기동이 지금 스키마의 해시를 기록했다');
      } finally { await cia.stop(); }
      // 기본 스키마와 다르지만 유효한 스키마
      const other = { ...DEFAULT_ATTR_SCHEMA, id: 'zkd-attrs-alt', slots: DEFAULT_ATTR_SCHEMA.slots.map((sl, i) => (i === 3 ? { name: 'note', label: '메모', type: 'string' } : sl)) };
      fs.writeFileSync(schemaFile, JSON.stringify(other));
      assert.notEqual(loadSchema(other).hash, loadSchema(DEFAULT_ATTR_SCHEMA).hash);
      const msg = await expectStartupRefused({ env: { CIA_STATE_FILE: stateFile, CIA_ATTR_SCHEMA_FILE: schemaFile } });
      assert.match(msg, /속성 스키마가 바뀌었다/, msg);
      assert.ok(msg.includes(loadSchema(DEFAULT_ATTR_SCHEMA).hash) && msg.includes(loadSchema(other).hash), '저장 해시와 현재 해시를 둘 다 보여 준다');
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

} finally {
  if (first) await first.stop();
  fs.rmSync(keep, { recursive: true, force: true });
  provider.destroy();
}
process.exit(failed === 0 ? 0 : 1);
