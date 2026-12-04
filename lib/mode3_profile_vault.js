// lib/mode3_profile_vault.js — zkWrapper 의 "보관 사본"(스펙 2026-11-26 profile-vault). 발급 서버(cia.js)와 브라우저 코어가 같이 쓴다.
// WebCrypto(globalThis.crypto.subtle)만 쓴다 — Node 22 와 브라우저에서 같은 코드가 돈다.
//
// 같은 패스키(같은 salt)로 다른 브라우저·기기에서 로그인하면 계정 주소(PPID)는 같지만, 속성과 사용자 자격증명의 재료(blind_u)는 그 브라우저에만 있었다 —
// 새 브라우저는 빈 속성으로 새 C_u 를 받아 조건을 거는 서비스에 못 들어가고, 다른 기기의 세션은 폐기됐다. 그래서 그 재료를 패스키에서 나온 열쇠로 잠가 서버에 둔다:
//   · 키 = AES-256-GCM 의 사본 열쇠(아래 "사본 열쇠" — 2026-12-03 부터 salt 에서 오지 않는다). 저장하지 않는다 — 패스키를 확인한 자리에서만 생긴다.
//     (그전의 v1: 키 재료 SHA-256("zkwrapper-vault-v1|" + salt). 읽기만 남겼다.)
//   · 평문 = { v:1, uid(C_u 안의 uid), profile, attrs[6], blind_u, t(만든 시각 — 임시 사본과 어느 것이 새것인지 견준다) }. 암호문은 계정의 auid 에 묶인다(추가 인증 데이터).
//   · 브라우저는 발급 요청마다 지금의 사본을 싣고(vault), 서버는 발급이 받아들여지면 그 계정의 것으로 덮어쓴다. 서버는 열지 못한다(속성 값은 서버가 모른다는 D15 그대로).
//   · 읽기·쓰기는 연결 열쇠(lib/mode3_link_key.js — 패스키의 재료에서 유도한 서명 키. 2026-12-04 부터 salt 에서 만들지 않는다)의 서명으로 한다(2026-11-28). Google 토큰이 없다: 패스키가 속성의 열쇠다.
// 세션키·거래 기록·증명 기록은 싣지 않는다(세션은 브라우저마다 따로 만든다).
//
// 임시 사본(2026-11-27 V10): /user 에서 속성을 저장만 하고 아직 로그인하지 않은 값 — { v:1, profile, attrs[6], t(저장한 시각 ms) }. 자격증명 재료(blind_u·uid)는 없다(그 값의 C_u 는 아직 발급되지 않았다).
// 키·추가 인증 데이터의 머리말이 다르다("zkwrapper-vault-draft-v1|") — 사본을 임시 사본 자리에, 임시 사본을 사본 자리에 끼워도 열리지 않는다.
//
// 사본 열쇠(2026-12-03 스펙 zkwrapper-session-key-vault §9 — 사용자 지적 "salt 는 샐 수 있다"): **잠그는 열쇠는 이제 salt 에서 오지 않는다.**
//   · 사본 열쇠 = HKDF-SHA256(패스키 PRF 의 둘째 출력, info 'zkd-copy-key-v1') 의 32바이트(재료, copyMat)로 만든 AES-256-GCM 키(copyKeyFromMat). salt 만으로는 사본을 풀 수 없다.
//   · 같은 패스키면 어느 기기에서나 같은 열쇠다. 다른 패스키의 기기(복구한 기기)는 복구 봉투에 실린 재료로 같은 열쇠를 만든다(lib/mode3_salt_envelope.js).
//   · 추가 인증 데이터의 머리말은 "…-v2|" 다 — 사본과 임시 사본은 같은 열쇠를 쓰고 머리말로 갈린다(서로의 자리에 끼우면 열리지 않는다). 쓰는 것은 v2 뿐이다.
//   · 옛 보관 사본(v1: salt 에서 유도한 키)은 **읽기만** 한다 — openVault 에 s_u 를 함께 주면 v2 로 열리지 않을 때 v1 로 한 번 더 본다. 다음 발급이 v2 로 덮는다.
//     보관 사본을 쓰려면 Google 토큰이 필요하다(발급) — salt 만 가진 사람은 v1 사본을 새로 올리지 못한다.
//   · **임시 사본은 v1 을 읽지 않는다**(리뷰 2026-12-03 I-1): 임시 사본은 연결 열쇠의 서명만으로 올릴 수 있고 그 열쇠가 그때는 salt 에서 나왔다 — v1 을 읽으면 salt 를 가진 사람이
//     속성을 꾸며 올리고 다음 로그인이 그것을 받아들인다. 옛 임시 사본은 버려진다 — 다시 저장하면 된다.
//     (2026-12-04 부터는 연결 열쇠도 salt 에서 오지 않아 salt 만으로는 올리지도 못한다 — 그래도 v1 은 읽지 않는다.)
const DOMAIN = 'zkwrapper-vault-v1|', DRAFT_DOMAIN = 'zkwrapper-vault-draft-v1|';
const DOMAIN2 = 'zkwrapper-vault-v2|', DRAFT_DOMAIN2 = 'zkwrapper-vault-draft-v2|';
export const VAULT_MAX = 4096;   // base64url 글자 수 상한 — 평문은 1KB 안팎이다
const enc = (s) => new TextEncoder().encode(s);
const b64url = (buf) => { let s = ''; for (const b of new Uint8Array(buf)) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
const fromB64url = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4)), (c) => c.charCodeAt(0));
const DEC = /^[0-9]{1,80}$/;

export const isVaultCt = (v) => typeof v === 'string' && v.length >= 40 && v.length <= VAULT_MAX && /^[A-Za-z0-9_-]+$/.test(v);
/** 사본 열쇠의 재료(16진 64자) → 추출 불가 AES-GCM 키. 식은 mode3/common/passkey_store.js keysFromPrf2 와 같다. 모양이 틀리면 던진다. */
export const isCopyMat = (v) => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v);
export async function copyKeyFromMat(mat) {
  if (!isCopyMat(mat)) throw new Error('copyMat');
  return crypto.subtle.importKey('raw', Uint8Array.from(mat.match(/../g), (h) => parseInt(h, 16)), 'AES-GCM', false, ['encrypt', 'decrypt']);
}
/** 패스키 PRF 의 둘째 출력(32바이트) → { vaultKey, copyKey, copyMat } — mode3/common/passkey_store.js keysFromPrf2 의 기준 구현(전역 스크립트라 그쪽은 복제다. 테스트가 두 식을 맞춰 본다).
 *  vaultKey = HKDF-SHA256(prf2, info 'zkd-vault-key-v1') → 이 기기의 세션 키·blind_u 암호문의 키. copyMat = HKDF-SHA256(prf2, info 'zkd-copy-key-v1') 32바이트의 16진. */
export async function keysFromPrf2(prfSecond) {
  const prf = prfSecond instanceof Uint8Array ? prfSecond : new Uint8Array(prfSecond);
  if (prf.byteLength !== 32) throw new Error('prf2');
  const base = await crypto.subtle.importKey('raw', prf, 'HKDF', false, ['deriveKey', 'deriveBits']);
  const hk = (info) => ({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc(info) });
  const vaultKey = await crypto.subtle.deriveKey(hk('zkd-vault-key-v1'), base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const copyMat = Array.from(new Uint8Array(await crypto.subtle.deriveBits(hk('zkd-copy-key-v1'), base, 256)), (b) => b.toString(16).padStart(2, '0')).join('');
  return { vaultKey, copyKey: await copyKeyFromMat(copyMat), copyMat };
}
/** 무작위 재료(32바이트) — 테스트가 쓴다. 코어는 쓰지 않는다: 한 신원의 기기들은 같은 사본 열쇠를 써야 하므로 재료는 늘 원래 패스키에서 온다(봉투로 옮겨진다). */
export const newCopyMat = () => Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) => b.toString(16).padStart(2, '0')).join('');
const seal = async (key, domain, auid, data) => {
  if (!key || key.algorithm?.name !== 'AES-GCM') throw new Error('copyKey');
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aadOf(auid, domain) }, key, enc(JSON.stringify(data))));
  const out = new Uint8Array(12 + ct.length); out.set(iv, 0); out.set(ct, 12);
  return b64url(out);
};
/** 암호문을 연다 → 평문(JSON 값) 또는 null. v2(key) 먼저, 안 열리고 s_u 가 있으면 v1(salt 에서 유도한 옛 키)로 한 번 더. */
const open = async ({ key = null, s_u = null, auid, ct }, domain2, domain1) => {
  if (!isVaultCt(ct)) return null;
  const raw = fromB64url(ct);
  for (const [k, dom] of [[key, domain2], [s_u !== null && s_u !== undefined ? () => keyOf(s_u, domain1) : null, domain1]]) {
    if (!k) continue;
    try { return JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.slice(0, 12), additionalData: aadOf(auid, dom) }, typeof k === 'function' ? await k() : k, raw.slice(12)))); }
    catch { /* 다음 열쇠 */ }
  }
  return null;
};
async function keyOf(s_u, domain = DOMAIN) {
  const s = BigInt(s_u); if (s <= 0n) throw new Error('salt');
  return crypto.subtle.importKey('raw', await crypto.subtle.digest('SHA-256', enc(domain + s.toString())), 'AES-GCM', false, ['encrypt', 'decrypt']);
}
const aadOf = (auid, domain = DOMAIN) => { if (!DEC.test(String(auid))) throw new Error('auid'); return enc(domain + String(auid)); };

/** 사본을 잠근다 → base64url(iv(12) || 암호문). key = 사본 열쇠(copyKeyFromMat). data 는 JSON 으로 옮길 수 있는 값. */
export async function sealVault({ key, auid, data }) {
  const s = await seal(key, DOMAIN2, auid, data);
  if (!isVaultCt(s)) throw new Error('vault too large');
  return s;
}
/** 사본을 연다 — 모양이 맞는 { v:1, uid, profile, attrs[6], blind_u } 또는 null(다른 열쇠·다른 auid·손상·모양 오류. 던지지 않는다). s_u 를 주면 옛 사본(v1)도 읽는다. */
export async function openVault({ key = null, s_u = null, auid, ct }) {
  try {
    const d = await open({ key, s_u, auid, ct }, DOMAIN2, DOMAIN);
    if (d?.v !== 1 || !DEC.test(String(d.uid)) || !DEC.test(String(d.blind_u)) || !Array.isArray(d.attrs) || d.attrs.length !== 6 || !d.attrs.every((a) => DEC.test(String(a)))) return null;
    if (d.profile !== null && (typeof d.profile !== 'object' || Array.isArray(d.profile))) return null;
    // t(2026-11-27 V10): 이 사본을 만든 브라우저의 시각(ms) — 임시 사본과 어느 쪽이 나중인지 평문 안의 값으로도 본다(서버가 붙인 시각만 믿지 않는다). 옛 사본에는 없다.
    return { v: 1, uid: String(d.uid), profile: d.profile, attrs: d.attrs.map(String), blind_u: String(d.blind_u), ...(Number.isSafeInteger(d.t) && d.t > 0 ? { t: d.t } : {}) };
  } catch { return null; }
}
/** 임시 사본을 잠근다 → base64url(iv(12) || 암호문). key = 사본 열쇠. data = { v:1, profile, attrs[6] }. */
export async function sealDraft({ key, auid, data }) {
  const s = await seal(key, DRAFT_DOMAIN2, auid, data);
  if (!isVaultCt(s)) throw new Error('draft too large');
  return s;
}
/** 임시 사본을 연다 — 모양이 맞는 { v:1, profile, attrs[6] } 또는 null(다른 열쇠·다른 auid·손상·모양 오류·사본을 끼운 것·옛 v1. 던지지 않는다). 사본 열쇠로만 연다. */
export async function openDraft({ key = null, auid, ct }) {
  try {
    const d = await open({ key, auid, ct }, DRAFT_DOMAIN2, DRAFT_DOMAIN);
    if (d?.v !== 1 || !Array.isArray(d.attrs) || d.attrs.length !== 6 || !d.attrs.every((a) => DEC.test(String(a)))) return null;
    if (!d.profile || typeof d.profile !== 'object' || Array.isArray(d.profile)) return null;
    return { v: 1, profile: d.profile, attrs: d.attrs.map(String), ...(Number.isSafeInteger(d.t) && d.t > 0 ? { t: d.t } : {}) };
  } catch { return null; }
}
/** 암호문의 해시(16진 64자) — 올리는 요청의 서명(연결 열쇠)이 이 값을 덮는다. */
export async function draftHash(ct) {
  if (!isVaultCt(ct)) throw new Error('draft');
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', enc(ct))), (b) => b.toString(16).padStart(2, '0')).join('');
}
