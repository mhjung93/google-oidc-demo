// tests/helpers/mode3_zkl_flow.mjs — zkLogin 방식(스펙 2026-12-13 zkl-style-login §5)의 시험 도우미: zkIdP 의 POST /cia/wrapper/zkl_token 을 지갑처럼 부른다.
// tests/test_cia_wrapper.mjs(zkIdP 경로)와 tests/test_mode3_rp_zkl.mjs(서비스 경로)가 같이 쓴다.
import { WRAPPER_PREFIX, generateRequestKey, wrapperNonce, signDigest, zklTokenDigest } from '../../lib/mode3_wrapper_auth.js';
import { signLinkProof, linkWalletFromMat } from '../../lib/mode3_link_key.js';

// 연결 열쇠(2026-12-04): 패스키의 재료(copyMat)에서 나온다 — 서버 시험은 사람(salt)마다 고정된 재료로 흉내 낸다(tests/test_cia_wrapper.mjs 의 lk 와 같은 식이라 같은 열쇠다).
// 약속을 그대로 돌려준다(signLinkProof 가 기다린다).
const LKS = new Map();
export const linkKeyOf = (s_u) => {
  const k = BigInt(s_u).toString();
  if (!LKS.has(k)) LKS.set(k, (async () => linkWalletFromMat(Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`lk|${k}`))), (b) => b.toString(16).padStart(2, '0')).join('')))());
  return LKS.get(k);
};

/**
 * POST /cia/wrapper/zkl_token 한 번 — 요청 키 → 그 키의 nonce 로 Google 토큰(mint) → 요청 키의 서명 → 연결 열쇠의 서명 → 본문.
 * post(path, body) → { status, body } · mint(googleNonce) → Google 토큰 · aud = zkIdP 의 공개 주소(서명 글의 셋째 칸) · link = 연결 열쇠(약속도 된다).
 * signFor: 요청 키가 서명할 글의 칸을 바꾼다(다른 arid·nonce 의 서명). linkOp: 연결 열쇠 서명의 op('zkl' 이 맞다). noLink 면 link_sig 를 뺀다. mutate(body) 로 본문을 고친다.
 */
export async function zklTokenCall({ post, mint, aud, auid, arid, nonce, link, key = null, token = null, signFor = null, linkOp = 'zkl', noLink = false, mutate = null }) {
  const k = key ?? await generateRequestKey();
  const id_token = token ?? await mint(await wrapperNonce(k.pkE));
  const sig = await signDigest(k.privateKey, zklTokenDigest({ aud, auid, arid, nonce, ...(signFor ?? {}) }));
  const keyHex = (await wrapperNonce(k.pkE)).slice(WRAPPER_PREFIX.length);
  const link_sig = noLink ? undefined : await signLinkProof(link, { op: linkOp, auid, key: keyHex }, aud);
  const body = { id_token, pk_e: k.pkE, sig, auid, arid, nonce, ...(link_sig ? { link_sig } : {}) };
  if (mutate) mutate(body);
  return { r: await post('/cia/wrapper/zkl_token', body), k, id_token, nonce };
}
