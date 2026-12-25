// pi_tx 회로(거래용, 2026-12-25)의 witness 계산 — 양성·음성. (circuit 그룹)
//   node tests/test_pi_tx_witness.mjs
// 사용자 지시(2026-12-25): "거래용 회로를 하나 더 만들어서 해결하자. 필요없는 시그널들 다 빼고, 최대한 간결하게." — 체인에 나가는 거래 증명의 공개 입력에서
// 로그인용 회로(pi_cred)의 auid_s·arid_s·r_s·조건 칸을 뺀다(논문 정의 3: 거래의 공개 입력 가운데 AA 가 발급 때 본 값은 chainid·allowAgent·max_height 뿐이어야 한다).
// 회로는 사용자 커밋 C_u 를 열지 않는다 — s_u 는 auid = H(T, s_u) → auid_s = H(T, auid, arid, r_rp)(토큰이 서명한 값)와 등록부 잎 H(auid, Cf_u) 로 묶인다. 그 묶음이 실제로 막는지를 음성 사례로 본다.
// 컴파일은 build/mode3/witness_test/ 에만 한다(배포용 산출물은 건드리지 않는다).
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { buildPoseidon, buildEddsa } from 'circomlibjs';
import { buildValidTxInput, buildValidInput, txInputOf } from './helpers/mode3_fixture.mjs';
import { ppid, auidOf, auidSOf, aridSOf, sessionCommit, credMessageV11 } from '../lib/mode3_credential.js';
import { createRegistryTree, registryLeaf } from '../lib/mode3_registry.js';

const ROOT_DIR = fileURLToPath(new URL('..', import.meta.url));
const OUT_DIR = path.join(ROOT_DIR, 'build', 'mode3', 'witness_test');
const NAME = 'pi_tx';
const PUBLIC = ['PPID', 'arid', 'pk_i', 'max_height', 'chainid', 'allowAgent', 'regRoot', 'pk_CIA_x', 'pk_CIA_y'];

function compile() {
  fs.mkdirSync(OUT_DIR, { recursive: true });
  const out = execFileSync('circom', [path.join(ROOT_DIR, 'circuits', `${NAME}.circom`), '--r1cs', '--wasm', '--sym', '-o', OUT_DIR,
    '-l', path.join(ROOT_DIR, 'circuits'), '-l', path.join(ROOT_DIR, 'circuits', 'lib'), '-l', path.join(ROOT_DIR, 'node_modules', 'circomlib', 'circuits')],
  { cwd: ROOT_DIR, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  const n = (re) => { const m = re.exec(out); return m ? Number(m[1]) : null; };
  return { constraints: n(/non-linear constraints:\s*(\d+)/), nPublic: n(/public inputs:\s*(\d+)/), nPrivate: n(/private inputs:\s*(\d+)/) };
}
let calc = null;
async function witness(input) {
  if (!calc) {
    const jsDir = path.join(OUT_DIR, `${NAME}_js`), cjsPath = path.join(jsDir, 'witness_calculator.cjs');
    fs.copyFileSync(path.join(jsDir, 'witness_calculator.js'), cjsPath);   // 저장소가 "type": "module" 이라 .cjs 로 옮겨 읽는다(test_pi_cred_witness.mjs 와 같다)
    const wc = await import(cjsPath).then((m) => m.default);
    calc = await wc(fs.readFileSync(path.join(jsDir, `${NAME}.wasm`)));
  }
  return calc.calculateWitness(input, true);
}
let failed = 0;
async function t(name, fn) { try { await fn(); console.log(`ok   ${name}`); } catch (e) { failed++; console.error(`FAIL ${name}\n     ${e.message}`); } }
const rejects = (input) => assert.rejects(() => witness(input), /Assert Failed/);
const plus1 = (v) => (BigInt(v) + 1n).toString();

let info;
try { info = compile(); }
catch (e) { console.error(`FAIL pi_tx 가 컴파일된다\n     ${String(e.stderr ?? e.message).split('\n').slice(0, 6).join('\n     ')}`); process.exit(1); }
console.log(`OK: 컴파일됨 — 비선형 제약 ${info.constraints?.toLocaleString()}개 · 공개 입력 ${info.nPublic}개 · 비공개 입력 ${info.nPrivate}개`);

const { input: valid, fx } = await buildValidTxInput();
const arid = BigInt(valid.arid), chainid = BigInt(valid.chainid), s_u = BigInt(valid.s_u), r_rp = BigInt(valid.r_rp), r_s = BigInt(valid.r_s);

await t('양성: 정상 세션의 witness 가 계산되고, 공개 입력은 아홉 개가 이 순서다(PPID·arid·pk_i·max_height·chainid·allowAgent·regRoot·pk_CIA_x·pk_CIA_y)', async () => {
  const w = await witness(valid);
  assert.equal(info.nPublic, PUBLIC.length);
  assert.deepEqual(PUBLIC.map((_, i) => w[i + 1].toString()), PUBLIC.map((k) => valid[k]));
});
await t('공개 입력 어디에도 zkIdP 가 발급 때 본 값(auid·auid_s·arid_s·Cf_u·Cf_s)과 서비스의 r_s·r_rp 가 없다 — 논문 정의 3', async () => {
  const w = await witness(valid);
  const pub = new Set(PUBLIC.map((_, i) => w[i + 1].toString()));
  const hidden = { auid: fx.auid, auid_s: fx.auid_s, arid_s: fx.arid_s, Cf_u: fx.Cf_u, Cf_s: fx.Cf_s, r_s, r_rp, s_u };
  for (const [k, v] of Object.entries(hidden)) assert.ok(!pub.has(BigInt(v).toString()), `${k} 가 공개 입력에 있다`);
});
await t('간결함: 제약은 2^14 안이다(작은 ptau 로 셋업된다) — 로그인용 pi_cred(20,529)보다 작다', async () => {
  assert.ok(info.constraints > 0 && info.constraints < 16384, `제약 ${info.constraints}개`);
  assert.equal(info.nPrivate, 7 + 20 + 20, 's_u·r_rp·r_s·Cf_u·S·R8x·R8y + 등록부 경로(원소 20·방향 20)');
});
await t('양성: allowAgent = 1 로 서명한 세션도 통과한다', async () => { await witness((await buildValidTxInput({ allowAgent: 1n })).input); });

await t('음성: PPID 가 다르면 거부', async () => { await rejects({ ...valid, PPID: plus1(valid.PPID) }); });
await t('음성(남의 토큰 + 내 비밀): s_u 를 바꾸고 PPID·등록부 잎을 그 s_u 로 맞춰도 거부 — 토큰이 서명한 auid_s 가 안 맞는다(C_u 를 열지 않아도 s_u 가 묶인다)', async () => {
  const mine = s_u + 7n, auid2 = await auidOf({ s_u: mine });
  const reg = await createRegistryTree();
  reg.set(5, await registryLeaf(auid2, fx.Cf_u));
  const p = reg.path(5);
  const forged = { ...valid, s_u: mine.toString(), PPID: (await ppid({ s_u: mine, arid, chainid })).toString(), regRoot: reg.root().toString(), reg_pathElements: p.pathElements.map(String), reg_pathIndices: p.pathIndices.map(String) };
  await rejects(forged);
  // 대조: 같은 조작에서 s_u 만 원래 값으로 돌리면(등록부 잎도 원래 auid) 통과한다 — 거부의 까닭이 s_u 다
  const reg2 = await createRegistryTree(); reg2.set(5, await registryLeaf(fx.auid, fx.Cf_u)); const p2 = reg2.path(5);
  await witness({ ...valid, regRoot: reg2.root().toString(), reg_pathElements: p2.pathElements.map(String), reg_pathIndices: p2.pathIndices.map(String) });
});
await t('음성(다른 서비스의 계정): arid 를 바꾸고 PPID 를 그 arid 로 맞춰도 거부 — 토큰의 auid_s·arid_s 는 발급받은 서비스의 것이다', async () => {
  const other = arid + 1n;
  await rejects({ ...valid, arid: other.toString(), PPID: (await ppid({ s_u, arid: other, chainid })).toString() });
});
await t('음성(다른 체인): chainid 를 바꾸고 PPID 를 맞춰도 거부(서명이 chainid 를 덮는다)', async () => {
  await rejects({ ...valid, chainid: '1', PPID: (await ppid({ s_u, arid, chainid: 1n })).toString() });
});
await t('음성: 세션 키 pk_i·만료 max_height 를 바꾸면 거부(토큰이 서명한 세션 커밋 Cf_s 가 달라진다) — 범위 밖(2^160·2^64)도 거부', async () => {
  await rejects({ ...valid, pk_i: plus1(valid.pk_i) });
  await rejects({ ...valid, max_height: plus1(valid.max_height) });
  await rejects({ ...valid, pk_i: (1n << 160n).toString() });
  await rejects({ ...valid, max_height: (1n << 64n).toString() });
});
await t('음성: 비공개 r_rp·r_s·Cf_u 를 하나씩 바꾸면 거부', async () => {
  await rejects({ ...valid, r_rp: plus1(valid.r_rp) });
  await rejects({ ...valid, r_s: plus1(valid.r_s) });
  await rejects({ ...valid, Cf_u: plus1(valid.Cf_u) });
});
await t('음성: allowAgent 를 뒤집으면 거부(서명이 덮는다), 2 는 불리언 제약에서 거부', async () => {
  await rejects({ ...valid, allowAgent: '1' });
  await rejects({ ...valid, allowAgent: '2' });
});
await t('음성: 서명(S·R8x)과 zkIdP 공개키를 바꾸면 거부', async () => {
  await rejects({ ...valid, S: plus1(valid.S) });
  await rejects({ ...valid, R8x: plus1(valid.R8x) });
  await rejects({ ...valid, pk_CIA_x: plus1(valid.pk_CIA_x) });
});
await t('음성(등록부): 다른 root·경로 원소 하나 바뀜·방향이 0/1 이 아님 — 거부', async () => {
  await rejects({ ...valid, regRoot: plus1(valid.regRoot) });
  const el = [...valid.reg_pathElements]; el[3] = plus1(el[3]);
  await rejects({ ...valid, reg_pathElements: el });
  const ix = [...valid.reg_pathIndices]; ix[0] = '2';
  await rejects({ ...valid, reg_pathIndices: ix });
});
await t('음성(내려간 자격증명): 내 슬롯이 비워진 등록부의 root 로는 witness 가 없다 — 옛 경로를 그대로 내도 거부', async () => {
  fx.registry.set(fx.slot, 0n);
  const p = fx.registry.path(fx.slot);
  await rejects({ ...valid, regRoot: fx.registry.root().toString() });
  await rejects({ ...valid, regRoot: fx.registry.root().toString(), reg_pathElements: p.pathElements.map(String), reg_pathIndices: p.pathIndices.map(String) });
});
await t('음성(스스로 만든 토큰 조각): 같은 사용자·같은 서비스라도 다른 r_rp 로 다시 계산한 값들은 그 r_rp 로 서명된 토큰이 없으면 거부', async () => {
  const r2 = r_rp + 5n;
  const { Cf: Cf_s2 } = await sessionCommit({ pk_i: BigInt(valid.pk_i), max_height: BigInt(valid.max_height), r_s, r_rp: r2 });
  assert.notEqual(Cf_s2, fx.Cf_s);
  await rejects({ ...valid, r_rp: r2.toString() });
});
await t('양성(같은 r_rp 로 새로 서명): zkIdP 가 그 값들에 서명하면 통과 — 회로가 묶는 것은 서명된 (auid_s, arid_s, Cf_u, Cf_s, chainid, allowAgent) 이다', async () => {
  const eddsa = await buildEddsa(), F = (await buildPoseidon()).F;
  const prv = Buffer.from('0001020304050607080900010203040506070809000102030405060708090001', 'hex');
  const r2 = r_rp + 5n;
  const { Cf: Cf_s2 } = await sessionCommit({ pk_i: BigInt(valid.pk_i), max_height: BigInt(valid.max_height), r_s, r_rp: r2 });
  const msg = await credMessageV11(await auidSOf({ auid: fx.auid, arid, r_rp: r2 }), await aridSOf({ arid, r_rp: r2 }), fx.Cf_u, Cf_s2, chainid, 0n);
  const sig = eddsa.signPoseidon(prv, F.e(msg));
  const fresh = await buildValidInput();   // 위 사례가 fx 의 등록부를 비웠다 — 같은 값의 새 등록부
  await witness({ ...txInputOf(fresh), r_rp: r2.toString(), S: sig.S.toString(), R8x: F.toObject(sig.R8[0]).toString(), R8y: F.toObject(sig.R8[1]).toString() });
});
await t('같은 세션의 로그인용 입력(pi_cred)과 거래용 입력(pi_tx)은 PPID·pk_i·max_height·regRoot·pk_CIA 가 같다', async () => {
  const f = await buildValidInput({ r_s: 99n, r_rp: 77n });
  const tx = txInputOf(f);
  for (const k of PUBLIC) assert.equal(tx[k], f.input[k], k);
  await witness(tx);
});

// 배포용 키(build/mode3/pi_tx_*)가 있으면 제품의 증명 함수(lib/mode3_wallet.js buildTxProof)로 증명을 만들어 검증 키로 본다 — 없으면 건너뛴다고 적는다(witness 사례는 위에서 이미 봤다).
{
  const { buildTxProof, TX_ZKEY_PATH, TX_WASM_PATH, TX_VKEY_PATH } = await import('../lib/mode3_wallet.js');
  const { TX_PUB_INDEX } = await import('../lib/mode3_onchain.js');
  if (![TX_ZKEY_PATH, TX_WASM_PATH, TX_VKEY_PATH].every((f) => fs.existsSync(f))) console.log('SKIP 증명 사례 — build/mode3/pi_tx_* 가 없다(bash scripts/build_mode3_circuit.sh pi_tx)');
  else {
    const snarkjs = await import('snarkjs');
    const f = await buildValidInput();
    const credential = { chainid: f.input.chainid, Cf_u: f.Cf_u.toString(), max_height: f.input.max_height, allowAgent: f.input.allowAgent, sigma: { S: f.input.S, R8x: f.input.R8x, R8y: f.input.R8y } };
    const args = { arid: f.arid, s_u: BigInt(f.input.s_u), auid: f.auid, r_rp: f.r_rp, r_s: f.r_s, pk_i: BigInt(f.input.pk_i), credential, pk_CIA: f.ciaPub, registry: f.registry, slot: f.slot };
    await t('증명: buildTxProof 가 만든 증명이 배포용 검증 키로 통과하고, 공개 입력은 TX_PUB_INDEX 의 아홉 칸이다', async () => {
      const t0 = Date.now();
      const { proof, publicSignals, regRoot } = await buildTxProof(args);
      console.log(`     (증명 ${Date.now() - t0} ms)`);
      const vkey = JSON.parse(fs.readFileSync(TX_VKEY_PATH, 'utf8'));
      assert.equal(await snarkjs.groth16.verify(vkey, publicSignals, proof), true);
      assert.equal(publicSignals.length, TX_PUB_INDEX.COUNT);
      assert.deepEqual(PUBLIC.map((k) => f.input[k]), publicSignals.map(String));
      assert.equal(publicSignals[TX_PUB_INDEX.REG_ROOT], regRoot.toString());
      // 공개 입력 하나를 바꾸면 검증이 깨진다(세션 키를 남의 것으로)
      const forged = [...publicSignals]; forged[TX_PUB_INDEX.PK_I] = (BigInt(forged[TX_PUB_INDEX.PK_I]) + 1n).toString();
      assert.equal(await snarkjs.groth16.verify(vkey, forged, proof), false);
    });
    await t('증명: 내 슬롯이 내 자격증명이 아니면 증명 전에 멈춘다 — 빈 슬롯 registry_empty · 다른 잎 registry_mismatch', async () => {
      f.registry.set(f.slot, 0n);
      await assert.rejects(() => buildTxProof(args), (e) => e.reason === 'registry_empty');
      f.registry.set(f.slot, 4242n);
      await assert.rejects(() => buildTxProof(args), (e) => e.reason === 'registry_mismatch');
    });
    await t('증명: 로그인용 증명 함수와 달리 uid·blind_u·attrs 를 받지 않는다 — 빠진 값이 있으면 이름을 말하고 멈춘다', async () => {
      await assert.rejects(() => buildTxProof({ ...args, s_u: undefined }), /s_u\(bigint\)/);
      await assert.rejects(() => buildTxProof({ ...args, registry: null }), /registry·slot/);
    });
  }
}

console.log(failed === 0 ? '\nall ok' : `\n${failed} FAIL`);
process.exit(failed === 0 ? 0 : 1);
