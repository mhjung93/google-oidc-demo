// lib/mode3_link_key.js — zkWrapper 의 "연결 열쇠"(스펙 2026-11-26 identity-multi-login M3, 보안 검토 I-1). 발급 서버(cia.js)와 브라우저 코어가 같이 쓴다.
//
// 쓰는 곳(2026-11-29): 로그인(발급 /cia/issue), 로그인 계정 더하기·떼기(/cia/wrapper/link), 백업 더하기·지우기(/cia/wrapper/envelope), 속성 사본 읽기·쓰기(/cia/wrapper/vault) — "패스키" 를 서버가 확인하는 방법은 이것 하나다.
// 로그인 계정을 붙이거나 떼는 요청은 "패스키(salt)를 지금 갖고 있다" 를 보여야 한다. auid 는 그 증거로 약하다 — 바뀌지 않는 값이고 브라우저의 등록 기록과 서버에
// 그대로 있어, 한 번 읽히면 패스키 없이 되풀이해 낼 수 있다. 그래서 패스키에서 서명 키를 유도한다:
//   · 연결 열쇠 = secp256k1 개인키 HKDF-SHA256(copyMat 32바이트, info 'zkd-link-key-v2'). copyMat 은 패스키 PRF 의 둘째 출력에서 온 재료다
//     (lib/mode3_profile_vault.js keysFromPrf2 — 복구한 기기는 봉투에서 얻는다). 저장하지 않는다 — 패스키를 확인한 그 자리에서만 생긴다.
//     **2026-12-04 까지는 salt 에서 만들었다**(SHA-256("zkwrapper-link-key-v1|" + salt)): salt 를 아는 것이 곧 이 열쇠였고, salt 와 Google 계정을 함께 쥔 사람이 발급까지 받을 수 있었다
//     (스펙 2026-12-03 zkwrapper-session-key-vault §11). 지금은 salt 만으로는 이 열쇠를 만들 수 없다. v1 식은 남기지 않았다 — 서버는 고정한 주소의 서명만 받는다.
//   · 서버는 등록(첫 발급) 때 그 주소(link_key)를 계정에 고정한다. 그 뒤에는 바꾸지 않는다.
//   · 요청마다 이 열쇠로 그 요청의 내용에 서명한다 — 발급·백업은 auid 와 그 요청의 1회용 요청 키의 해시, 사본은 auid·시각. 로그인 계정 begin·떼기는 (begin 은 다음 요청 키의 해시, 떼기는 뗄 uid — 둘 다 이 요청의 1회용 요청 키의 해시와 함께)과 서버 주소에 서명한다. 서버는 고정한 주소로 확인한다.
// 서명은 요청 내용에 묶여 있어 다른 next·다른 uid·다른 요청·다른 서버에 다시 쓸 수 없다. begin 의 next 는 요청자가 방금 만든 키의 해시라, 옛 서명을 주워도 그 키가 없으면 finish 를 못 한다.
import { ethers } from 'ethers';

const KEY_INFO = 'zkd-link-key-v2';
const PLAIN = /^[^|\u0000-\u001f\u007f]+$/;
const bad = (msg) => Object.assign(new Error(msg), { reason: 'malformed' });

/** 재료(copyMat — 16진 64자)의 연결 열쇠 — ethers.Wallet. 값은 호출한 자리의 메모리에만 둔다. 계정에 고정할 주소는 그 .address(체크섬 표기).
 *  재료가 곡선의 차수 이상이거나 0 이면(확률 약 2^-128) ethers 가 던진다 — 그대로 올린다. WebCrypto 만 쓴다(Node 22 와 브라우저에서 같은 코드). */
export async function linkWalletFromMat(copyMat) {
  if (typeof copyMat !== 'string' || !/^[0-9a-f]{64}$/.test(copyMat)) throw bad('copyMat');
  const base = await globalThis.crypto.subtle.importKey('raw', Uint8Array.from(copyMat.match(/../g), (h) => parseInt(h, 16)), 'HKDF', false, ['deriveBits']);
  const bits = new Uint8Array(await globalThis.crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: new TextEncoder().encode(KEY_INFO) }, base, 256));
  return new ethers.Wallet(`0x${Array.from(bits, (b) => b.toString(16).padStart(2, '0')).join('')}`);
}
export const isLinkKey = (v) => typeof v === 'string' && /^0x[0-9a-fA-F]{40}$/.test(v);

/** 서명하는 글 — op 'begin' 은 next(16진 64자), 'remove' 는 uid(10진). 보관 사본(2026-11-28 — 읽기·쓰기 모두 이 열쇠로): 'vault-get'·'vault-clear' 는 계정의 auid·시각 ts(ms, 10진 13자),
 *  'issue'(로그인 발급)·'zkl'(zkLogin 방식의 세션 토큰, 2026-12-13)은 auid·요청 키의 해시 key. 'vault-put' 은 auid·암호문의 해시(16진 64자)·ts. 'envelope'(백업 더하기·지우기)는 what('add'|'remove')·auid·요청 키의 해시 key. */
export function linkProofMessage(req, aud) {
  if (typeof aud !== 'string' || !PLAIN.test(aud)) throw bad('aud');
  if (req?.op === 'begin' && typeof req.next === 'string' && /^[0-9a-f]{64}$/.test(req.next) && typeof req.key === 'string' && /^[0-9a-f]{64}$/.test(req.key)) return ['zkwrapper', 'link-proof', aud, 'begin', req.next, req.key].join('|');
  // 로그인(발급, 2026-11-29 점검 M2 — R1 "로그인 = Google + 패스키" 의 패스키를 서버도 본다): 계정의 auid 와 이 요청의 1회용 요청 키의 해시. 요청 키의 서명(issueDigest)이 본문 전체를 덮으므로 이 서명은 그 발급 하나에만 쓰인다
  if (req?.op === 'issue' && typeof req.auid === 'string' && /^[0-9]{1,80}$/.test(req.auid) && typeof req.key === 'string' && /^[0-9a-f]{64}$/.test(req.key)) return ['zkwrapper', 'link-proof', aud, 'issue', req.auid, req.key].join('|');
  // zkLogin 방식의 세션 토큰(2026-12-13 스펙 zkl-style-login §5): 발급과 같은 모양(auid·요청 키의 해시)이고 op 칸만 'zkl' — 발급의 서명을 여기에, 이 서명을 발급에 쓰지 못한다
  if (req?.op === 'zkl' && typeof req.auid === 'string' && /^[0-9]{1,80}$/.test(req.auid) && typeof req.key === 'string' && /^[0-9a-f]{64}$/.test(req.key)) return ['zkwrapper', 'link-proof', aud, 'zkl', req.auid, req.key].join('|');
  // 떼기: 뗄 uid 와 이 요청의 1회용 요청 키의 해시(key, 2026-11-29 점검 M3 — uid 만 묶으면 한 번 본 서명으로 그 계정을 다시 붙인 뒤에도 Google 토큰만으로 다시 뗄 수 있었다)
  if (req?.op === 'remove' && typeof req.uid === 'string' && /^[0-9]{1,80}$/.test(req.uid) && typeof req.key === 'string' && /^[0-9a-f]{64}$/.test(req.key)) return ['zkwrapper', 'link-proof', aud, 'remove', req.uid, req.key].join('|');
  // 백업(salt 봉투) 더하기·지우기(2026-11-29 — 붙이는 일은 모두 이 열쇠의 서명을 요구한다): 무엇을 하는가(what)·계정의 auid·이 요청의 1회용 요청 키의 해시(key — 다른 요청에 다시 쓸 수 없다)
  if (req?.op === 'envelope' && (req.what === 'add' || req.what === 'remove') && typeof req.auid === 'string' && /^[0-9]{1,80}$/.test(req.auid) && typeof req.key === 'string' && /^[0-9a-f]{64}$/.test(req.key)) return ['zkwrapper', 'link-proof', aud, 'envelope', req.what, req.auid, req.key].join('|');
  // 속성 저장의 은퇴(2026-12-11 스펙 attr-save-retires-credential §4): put 의 글에 지금 자격증명의 Cf_u(prev)를 더한다 — 다른 자격증명을 내리는 데 다시 쓰지 못한다
  if (req?.op === 'vault-retire') return vaultRetireMessage({ aud, auid: req.auid, ctHash: req.hash, prev: req.prev, ts: req.ts });
  const vault = typeof req?.op === 'string' && /^vault-(get|put|clear)$/.test(req.op) && typeof req.auid === 'string' && /^[0-9]{1,80}$/.test(req.auid) && typeof req.ts === 'string' && /^[0-9]{13}$/.test(req.ts);
  if (vault && req.op === 'vault-put' && typeof req.hash === 'string' && /^[0-9a-f]{64}$/.test(req.hash)) return ['zkwrapper', 'link-proof', aud, 'vault-put', req.auid, req.hash, req.ts].join('|');
  if (vault && req.op !== 'vault-put') return ['zkwrapper', 'link-proof', aud, req.op, req.auid, req.ts].join('|');
  throw bad('link proof request');
}
/** 속성 저장의 은퇴 요청(POST /cia/wrapper/vault op 'retire')에 서명하는 글 — 임시 사본의 해시(ctHash, 16진 64자 — put 과 같은 draftHash)·내릴 자격증명의 Cf_u(prev, 10진)·ts(ms, 10진 13자).
 *  서명·확인은 다른 사본 요청과 같은 도우미(signLinkProof·linkProofSigner 에 { op: 'vault-retire', auid, hash, prev, ts })로 한다. 형식이 틀리면 던진다. */
export function vaultRetireMessage({ aud, auid, ctHash, prev, ts }) {
  if (typeof aud !== 'string' || !PLAIN.test(aud)) throw bad('aud');
  if (typeof auid !== 'string' || !/^[0-9]{1,80}$/.test(auid) || typeof ctHash !== 'string' || !/^[0-9a-f]{64}$/.test(ctHash)
    || typeof prev !== 'string' || !/^[0-9]{1,80}$/.test(prev) || typeof ts !== 'string' || !/^[0-9]{13}$/.test(ts)) throw bad('vault retire request');
  return `zkwrapper|vault-retire|${aud}|${auid}|${ctHash}|${prev}|${ts}`;
}
/** 브라우저: 연결 열쇠(linkWalletFromMat 의 결과 — 그 약속을 줘도 된다)로 그 요청에 서명한다(EIP-191 personal_sign 형식의 65바이트 16진). */
export async function signLinkProof(link, req, aud) {
  const w = await link;
  if (!w || typeof w.signMessage !== 'function') throw bad('link key');
  return w.signMessage(linkProofMessage(req, aud));
}
/** 서버: 그 요청에 서명한 주소(소문자) — 형식이 틀리면 null(던지지 않는다). 계정을 서명자로 찾을 때 쓴다(보관 사본 — 서명 없이 계정의 유무를 알려 주지 않으려고). */
export function linkProofSigner(req, aud, sig) {
  try { return typeof sig === 'string' ? ethers.verifyMessage(linkProofMessage(req, aud), sig).toLowerCase() : null; }
  catch { return null; }
}
/** 서버: 그 서명이 계정에 고정한 주소의 것인가. 형식이 틀리면 false(던지지 않는다). */
export function linkProofOk(address, req, aud, sig) {
  try { return isLinkKey(address) && typeof sig === 'string' && ethers.verifyMessage(linkProofMessage(req, aud), sig).toLowerCase() === address.toLowerCase(); }
  catch { return false; }
}
