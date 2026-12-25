// pi_cred 회로용 공유 입력 픽스처 (V11 — 스펙 2026-10-12 §5.3). 거래용 회로 pi_tx 의 입력은 같은 세션에서 고른다(txInputOf — 2026-12-25).
// tests/test_pi_cred_witness.mjs, scripts/bench_pi_cred.mjs, test/Mode3Wallet.test.mjs 가 같은 입력 생성기를 쓴다.
import { buildPoseidon, buildEddsa, buildBabyjub } from 'circomlibjs';
import { userCommit, sessionCommit, credMessageV11, ppid as computePpid, auidOf, auidSOf, aridSOf } from '../../lib/mode3_credential.js';
import { createRegistryTree, registryLeaf } from '../../lib/mode3_registry.js';
import { combinePublicKey } from '../../lib/mode3_trace.js';
import { setPath, NO_SET } from '../../lib/mode3_set_tree.js';

export const ZERO6 = Object.freeze([0n, 0n, 0n, 0n, 0n, 0n]);
export const FIXTURE_ATTRS = Object.freeze([1990n, 410n, 2n, 0n, 0n, 0n]);   // 회로 입력 벡터(스키마와 무관 — 스펙 2 §9). 값 2 는 옛 데모 등급이지만 회로·벤치 입력은 바꾸지 않는다(재현성).

/** 정상 입력 하나. 옵션: pk_i(실제 세션키 주소), maxHeight, allowAgent, chainid, disclosure{mask, lo[6], hi[6]}, set{slot 0..5, members},
 *  registrySlot(기본 7), registryLeafOverride(음성용), r_s·r_rp(V11 세션 난수 — 기본은 고정값).
 *  2026-12-07(스펙 no-rcl §4): 폐기 트리·counter 가 회로에서 빠져 revokedSessions·counter 옵션과 돌려주는 tree 가 없다. */
export async function buildValidInput({ uid: uidOpt, pk_i: pkIOpt, maxHeight = 1789000000n, allowAgent = 0n, chainid = 31337n, disclosure = null, set = null, registrySlot = 7, registryLeafOverride = null, r_s = 13131313131313131313n, r_rp = 12121212121212121212n, ...removed } = {}) {
  for (const k of ['tree', 'counter', 'revokedSessions']) {
    if (Object.hasOwn(removed, k)) throw new Error(`buildValidInput: ${k} 는 없어졌다(2026-12-07 RCL 제거)`);
  }
  const poseidon = await buildPoseidon();
  const F = poseidon.F;
  const eddsa = await buildEddsa();

  const uid     = uidOpt ?? 11111111111111111111n;   // uid 옵션(2026-11-13): PPID·auid 가 uid 와 무관함을 보는 테스트용
  const arid    = 22222222222222222222n;
  const s_u     = 33333333333333333333n;
  const blind_u = 44444444444444444444n;
  const pk_i    = pkIOpt ?? 0x1234567890123456789012345678901234567890n;
  const attrs   = [...FIXTURE_ATTRS];
  const max_height = maxHeight;

  const bj = await buildBabyjub();
  const shareOf = (x) => ({ x, X: { x: bj.F.toObject(bj.mulPointEscalar(bj.Base8, x)[0]), y: bj.F.toObject(bj.mulPointEscalar(bj.Base8, x)[1]) } });
  const shares = { svc: shareOf(66666666666666666666n), aa: shareOf(77777777777777777777n) };
  const pk_trace = await combinePublicKey(shares.svc.X, shares.aa.X);
  // 2026-11-19(스펙 trace-without-tag): 회로에 트레이스 태그·pk_trace 입력이 없다 — pk_trace·shares 는 지갑 생성자 인자(값만 남아 있다)로 쓰는 테스트를 위해 돌려준다.

  const { Cf: Cf_u } = await userCommit({ uid, s_u, blind_u, attrs });
  const { Cf: Cf_s } = await sessionCommit({ pk_i, max_height, r_s, r_rp });
  const auid = await auidOf({ s_u });
  const auid_s = await auidSOf({ auid, arid, r_rp });
  const arid_s = await aridSOf({ arid, r_rp });
  const PPID = await computePpid({ s_u, arid, chainid });
  const msg = await credMessageV11(auid_s, arid_s, Cf_u, Cf_s, chainid, allowAgent);

  const prv = Buffer.from('0001020304050607080900010203040506070809000102030405060708090001', 'hex');
  const pub = eddsa.prv2pub(prv);
  const sig = eddsa.signPoseidon(prv, F.e(msg));
  const ciaPub = { x: F.toObject(pub[0]), y: F.toObject(pub[1]) };

  // 등록부: 남의 슬롯 둘 + 내 슬롯(registrySlot). 리프 = Poseidon(auid, Cf_u).
  const registry = await createRegistryTree();
  if (registrySlot === 0 || registrySlot === 3) throw new Error('registrySlot 은 남의 슬롯(0, 3)과 겹칠 수 없다');
  registry.set(0, 12345n);
  registry.set(3, 67890n);
  const myLeaf = registryLeafOverride ?? await registryLeaf(auid, Cf_u);
  registry.set(registrySlot, myLeaf);
  const rp = registry.path(registrySlot);

  const disc = disclosure ?? { mask: 0n, lo: [...ZERO6], hi: [...ZERO6] };
  let st = NO_SET;
  if (set) {
    const { index, path, root } = await setPath(set.members, attrs[set.slot]);
    st = { sel: BigInt(set.slot) + 1n, root, index, path };
  }

  const input = {
    uid: uid.toString(), s_u: s_u.toString(), blind_u: blind_u.toString(), r_rp: r_rp.toString(), attrs: attrs.map(String),
    S: sig.S.toString(), R8x: F.toObject(sig.R8[0]).toString(), R8y: F.toObject(sig.R8[1]).toString(),
    reg_pathElements: rp.pathElements.map(String), reg_pathIndices: rp.pathIndices.map(String),
    PPID: PPID.toString(), arid: arid.toString(), pk_i: pk_i.toString(),
    max_height: max_height.toString(), chainid: chainid.toString(), allowAgent: allowAgent.toString(),
    regRoot: registry.root().toString(),
    pk_CIA_x: ciaPub.x.toString(), pk_CIA_y: ciaPub.y.toString(),
    disc_mask: disc.mask.toString(), disc_lo: disc.lo.map(String), disc_hi: disc.hi.map(String),
    set_sel: st.sel.toString(), set_root: st.root.toString(), set_index: String(st.index), set_path: st.path.map(String),
    auid_s: auid_s.toString(), arid_s: arid_s.toString(), r_s: r_s.toString(),
  };

  return { input, Cf_u, Cf_s, pk_trace, shares, ciaPub, arid, uid, registry, slot: registrySlot, auid, auid_s, arid_s, r_rp, r_s, attrs, disclosure: disc, set: st };
}

/** 거래용 회로 pi_tx 의 입력(2026-12-25) — 같은 세션의 pi_cred 입력에서 고른다. 공개 9: PPID·arid·pk_i·max_height·chainid·allowAgent·regRoot·pk_CIA_x·pk_CIA_y,
 *  비공개: s_u·r_rp·r_s·Cf_u·서명(S·R8x·R8y)·등록부 경로. uid·blind_u·attrs·조건 칸과 auid_s·arid_s 는 입력이 아니다(회로가 안에서 계산하거나 쓰지 않는다). */
export const TX_INPUT_KEYS = Object.freeze(['s_u', 'r_rp', 'r_s', 'S', 'R8x', 'R8y', 'reg_pathElements', 'reg_pathIndices', 'PPID', 'arid', 'pk_i', 'max_height', 'chainid', 'allowAgent', 'regRoot', 'pk_CIA_x', 'pk_CIA_y']);
export function txInputOf(fx) {
  return { ...Object.fromEntries(TX_INPUT_KEYS.map((k) => [k, fx.input[k]])), Cf_u: fx.Cf_u.toString() };
}
/** buildValidInput 과 같은 옵션 — { input(pi_tx 용), fx(그 세션의 pi_cred 픽스처 전부) }. */
export async function buildValidTxInput(opts = {}) {
  const fx = await buildValidInput(opts);
  return { input: txInputOf(fx), fx };
}
