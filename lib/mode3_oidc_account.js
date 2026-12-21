// lib/mode3_oidc_account.js — 서비스의 "Google 로 로그인"(일반 OIDC, 비교용)이 쓰는 체인 계정(2026-12-21 사용자 결정, 5차 G2 — 스펙 zkl-style-login §14).
// 키는 ID 토큰의 iss·aud·sub 만으로 정해진다 — 비밀이 없다(사용자가 고른 시연용 식: zkLogin 주소 식에서 salt 를 뺀 꼴). 그 셋을 아는 누구나 같은 키를 계산한다.
//   privateKey = keccak256(utf8("zkd-oidc-account-v1|" + iss + "|" + aud + "|" + sub)), 주소는 그 키의 주소(일반 계정 — EOA).
// 공개값으로 만든 개인 키다(자동 보안 점검이 짚은 그대로) — 사용자가 그 약점을 알고 고른 결정(2026-12-21)이라 서비스 시드를 섞지 않는다. 시연용이다: 이 계정에 실제 자산을 넣지 않는다
// (서비스 기동 기록·비교 카드·문서가 같은 말을 한다). 이 식은 Google 로그인의 계정에만 쓴다 — zkLogin 방식·다른 쿠키 로그인·zkIdP(PPID) 계정의 키는 이 식으로 가지 않는다(tests/test_mode3_rp_google.mjs ⑤).
// 키는 어디에도 저장하지 않는다 — 계정 기록에는 iss·aud·sub(와 주소)만 두고 쓸 때마다 이 함수로 다시 계산한다. 키를 로그·응답·오류 문구에 싣지 않는다.
import { Wallet, keccak256, toUtf8Bytes } from 'ethers';

export const OIDC_ACCOUNT_DOMAIN = 'zkd-oidc-account-v1';
// secp256k1 의 곡선 차수 n — 개인 키는 1 ≤ k < n 이어야 한다
const CURVE_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

export class OidcAccountError extends Error { constructor(message) { super(message); this.name = 'OidcAccountError'; } }

const part = (name, v) => { if (typeof v !== 'string' || !v || v.length > 512) throw new OidcAccountError(`OIDC 계정: ${name} 가 없거나 너무 길다`); return v; };

/** 키의 재료(공개값) → 32바이트 개인 키(0x hex). 0 이거나 곡선 차수 이상이면(사실상 일어나지 않는다) 오류. digestOf 는 시험이 경계를 보려고 바꿔 끼운다. */
export function oidcAccountKey({ iss, aud, sub }, { digestOf = keccak256 } = {}) {
  const key = digestOf(toUtf8Bytes(`${OIDC_ACCOUNT_DOMAIN}|${part('iss', iss)}|${part('aud', aud)}|${part('sub', sub)}`));
  const k = BigInt(key);
  if (k === 0n || k >= CURVE_N) throw new OidcAccountError('OIDC 계정: 키가 곡선의 범위 밖이다');
  return key;
}
/** 보내기용 서명자 — 쓸 때마다 계산하고 어디에도 두지 않는다. */
export const oidcAccountSigner = (ref, provider = null) => new Wallet(oidcAccountKey(ref), provider);
export const oidcAccountAddress = (ref) => oidcAccountSigner(ref).address;
