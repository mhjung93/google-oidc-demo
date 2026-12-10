// tests/helpers/zklogin_token.mjs — zkLogin 비교 로그인 테스트의 대역 발급자(스펙 2026-12-10 zklogin-comparison-login §9).
// RSA-2048(e=65537) 키로 RS256 토큰을 직접 서명한다 — 헤더·본문 글자열을 바이트까지 정할 수 있게(회로의 길이 경계·모양 거절 사례).
import { generateKeyPairSync, createSign, randomBytes } from 'node:crypto';

const b64u = (s) => Buffer.from(s).toString('base64url');

/** 새 발급자: { n, kid, jwk, sign(header, payload) → jwt }. header·payload 는 객체(JSON.stringify)나 글자열(그대로). header 를 빼면 { alg:'RS256', kid, typ:'JWT' }. */
export function makeIssuer({ kid = randomBytes(20).toString('hex') } = {}) {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048, publicExponent: 65537 });
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid, alg: 'RS256', use: 'sig' };
  const n = BigInt('0x' + Buffer.from(jwk.n, 'base64url').toString('hex'));
  function sign(header, payload) {
    const h = header ?? { alg: 'RS256', kid, typ: 'JWT' };
    const hs = typeof h === 'string' ? h : JSON.stringify(h);
    const ps = typeof payload === 'string' ? payload : JSON.stringify(payload);
    const signingInput = `${b64u(hs)}.${b64u(ps)}`;
    const sig = createSign('RSA-SHA256').update(signingInput).sign(privateKey);
    return `${signingInput}.${sig.toString('base64url')}`;
  }
  return { n, kid, jwk, sign };
}

/** Google 과 같은 키 순서(iss, azp, aud, sub, nonce, nbf, iat, exp, jti)의 한 줄 JSON. extra 는 그 뒤에 붙는다. */
export function googleLikePayload({ sub, aud, nonce, iss = 'https://accounts.google.com', azp = aud, now = 1765350000, jti = randomBytes(20).toString('hex'), extra = {} }) {
  return JSON.stringify({ iss, azp, aud, sub, nonce, nbf: now - 10, iat: now, exp: now + 3600, jti, ...extra });
}

/** Google 클라이언트 ID 모양(12자리-32자.apps.googleusercontent.com = 72자)의 가짜 값. */
export function fakeGoogleClientId() {
  const digits = Array.from(randomBytes(12), (b) => String(b % 10)).join('');
  const alnum = Array.from(randomBytes(32), (b) => 'abcdefghijklmnopqrstuvwxyz0123456789'[b % 36]).join('');
  return `${digits}-${alnum}.apps.googleusercontent.com`;
}
