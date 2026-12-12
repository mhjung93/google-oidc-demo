// lib/mode3_zkl.js — "zkLogin 방식" 비교 로그인의 식(스펙 2026-12-13 zkl-style-login §4). zkIdP 서버(cia.js — sub)와 지갑 번들(salt·PPID)이 같이 쓴다.
// 우리 프로토콜에서 두 가지만 zkLogin 처럼 둔다: 토큰의 aud 를 가리지 않고, PPID = Poseidon(H(iss), aud, sub, salt). 회로가 없다 — 계산해 보일 뿐 증명하지 않는다(U2).
// 브라우저 번들과 Node 가 같이 쓴다 — fs·Buffer·node:crypto 를 쓰지 않는다(circomlibjs 와 lib/mode3_zklogin.js 만).
import { buildPoseidon } from 'circomlibjs';
import { hashAsciiStrToField, ZK_MAX } from './mode3_zklogin.js';

// 태그(lib/mode3_credential.js 의 DOMAIN_MODE3_* 와 같은 규칙 — 글자의 ASCII 빅엔디언). 기존 태그와 겹치지 않는다(tests/test_mode3_zkl_lib.mjs 가 본다).
export const T_ZKL_SUB  = 93461614427498652552615234n;      // "MODE3ZKLSUB"  — sub  = Poseidon(T, auid)  (D1: 실제 auid 를 서비스에 주지 않는다)
export const T_ZKL_SALT = 23926173293439655053468191828n;   // "MODE3ZKLSALT" — salt = Poseidon(T, s_u)   (D11: 본래 PPID 식의 s_u 와 입력을 가른다)
/** zkIdP 가 이 방식의 세션 토큰에 싣는 표시 클레임(D10) — 값은 true. */
export const ZKL_CLAIM = 'zkl_style';

const FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
let psP = null;
const getPs = () => (psP ??= buildPoseidon());
/** 필드 값 — bigint 또는 10진 글자열. 아니거나 필드 밖이면 던진다. */
function fieldOf(v, what) {
  const x = typeof v === 'bigint' ? v : typeof v === 'string' && /^[0-9]{1,80}$/.test(v) ? BigInt(v) : null;
  if (x === null || x < 0n || x >= FIELD) throw new Error(`${what}: 필드 안의 정수(bigint 또는 10진 글자열)가 아니다`);
  return x;
}
async function poseidon(xs) { const P = await getPs(); return P.F.toObject(P(xs)); }

/** 세션 토큰의 sub — 계정마다 고정이고 모든 서비스에서 같다. */
export async function zklSub(auid) { return poseidon([T_ZKL_SUB, fieldOf(auid, 'auid')]); }
/** 사용자만 쥐는 salt — 패스키의 s_u 에서. */
export async function zklSalt(s_u) {
  if (typeof s_u !== 'bigint') throw new Error('s_u: bigint 가 아니다');
  return poseidon([T_ZKL_SALT, fieldOf(s_u, 's_u')]);
}
/** PPID' = Poseidon(hashAsciiStrToField(iss, 62), aud, sub, salt). iss 가 ASCII 가 아니거나 62바이트를 넘으면 던진다. */
export async function zklPpid({ iss, aud, sub, salt }) {
  const issF = await hashAsciiStrToField(iss, ZK_MAX.iss);
  if (typeof salt !== 'bigint') throw new Error('salt: bigint 가 아니다');
  return poseidon([issF, fieldOf(aud, 'aud'), fieldOf(sub, 'sub'), fieldOf(salt, 'salt')]);
}
