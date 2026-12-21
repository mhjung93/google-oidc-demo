// lib/mode3_rp_social.js — RP 의 Google·네이버 로그인과 RP 계정 연결(스펙 2026-11-10-mode3-rp-social-logins §3). mode3_rp.js 가 mountRpSocial(app, …) 로 붙인다.
// 이 로그인은 zk-Delegation 을 거치지 않는다(§6) — RP 가 공급자의 OIDC 클라이언트다. 쿠키 세션은 { rpAccount, via } 만 든다. sub·비밀은 응답에 싣지 않는다.
import { createOidcVerifier, GOOGLE_DEFAULTS } from './mode3_oidc.js';
import { NAVER_DEFAULTS, createOnceStore, pkcePair, naverAuthorizeUrl, exchangeNaverCode, randomHex } from './mode3_oidc_link.js';
import { AccountError } from './mode3_rp_accounts.js';

export const RP_LOGIN_PREFIX = 'rplogin:';
export const RP_LINK_PREFIX = 'rplink:';
const prefixOf = (purpose) => (purpose === 'link' ? RP_LINK_PREFIX : RP_LOGIN_PREFIX);

/** env → 공급자 설정. Google 은 클라이언트 ID 만 있으면, 네이버는 ID·Secret 둘 다 있어야 켜진다. 콜백 기본값은 이 RP 의 공개 주소. */
export function socialConfigFromEnv(env, { publicOrigin }) {
  const gId = env.MODE3_RP_GOOGLE_CLIENT_ID || null, nId = env.MODE3_RP_NAVER_CLIENT_ID || null, nSec = env.MODE3_RP_NAVER_CLIENT_SECRET || null;
  return {
    // redirectUri(2026-11-19): 있으면 페이지가 GIS 버튼 대신 **리디렉션식**(암묵 흐름, response_type=id_token)으로 Google 에 다녀온다 — Google 은 공개 도메인이나 localhost 만
    // 승인하므로(`*.zkd.test` 불가), 지갑 정적 서버의 https://127.0.0.1:<포트>/google-relay 를 돌아올 주소로 등록하고 그 화면이 이 서비스로 넘겨준다. 토큰 검증은 지금과 같다.
    google: { enabled: Boolean(gId), clientId: gId, issuer: env.MODE3_RP_GOOGLE_ISSUER || GOOGLE_DEFAULTS.issuer, jwksUrl: env.MODE3_RP_GOOGLE_JWKS_URL || GOOGLE_DEFAULTS.jwksUrl,
      authorizeUrl: env.MODE3_RP_GOOGLE_AUTHORIZE_URL || 'https://accounts.google.com/o/oauth2/v2/auth', redirectUri: env.MODE3_RP_GOOGLE_REDIRECT_URI || null },
    naver: {
      enabled: Boolean(nId && nSec), clientId: nId, clientSecret: nSec,
      issuer: env.MODE3_RP_NAVER_ISSUER || NAVER_DEFAULTS.issuer, jwksUrl: env.MODE3_RP_NAVER_JWKS_URL || NAVER_DEFAULTS.jwksUrl,
      authorizeUrl: env.MODE3_RP_NAVER_AUTHORIZE_URL || NAVER_DEFAULTS.authorizeUrl, tokenUrl: env.MODE3_RP_NAVER_TOKEN_URL || NAVER_DEFAULTS.tokenUrl,
      redirectUri: env.MODE3_RP_NAVER_REDIRECT_URI || `${publicOrigin}/api/rp/naver/callback`,
    },
  };
}

/** 검증을 마친 ID 토큰의 머리·본문(화면 표시용) — 서명은 뺀다. 형식이 아니면 null. */
export function jwtPublicView(token) {
  try { const [h, p] = String(token).split('.'); const dec = (x) => JSON.parse(Buffer.from(x, 'base64url').toString('utf8')); return { header: dec(h), payload: dec(p) }; } catch { return null; }
}

/** 쿠키 세션을 계정에 묶는다 — 계정이 정해지는 로그인은 세션 id 를 새로 받는다(고정 공격 방지). extra 는 세션에 함께 둘 값(zkIdP 로그인의 rs). */
export function setRpSession(req, account, via, extra = {}) {
  return new Promise((resolve, reject) => req.session.regenerate((e) => {
    if (e) return reject(e);
    Object.assign(req.session, extra, { rpAccount: account, via });
    req.session.save((e2) => (e2 ? reject(e2) : resolve()));
  }));
}

/** 네이버에서 돌아갈 곳 — 로그인은 첫 화면, 연결은 "내 계정" 패널. */
const backTo = (purpose, params) => `/?${new URLSearchParams(params)}${purpose === 'link' ? '#account' : ''}`;

// sessionAlive(req, { read }) → boolean | Promise<boolean>: 쿠키 세션이 아직 유효한지 — mode3_rp.js 는 zkIdP 로그인으로 만든 세션을 그 r_s 세션에 묶는다(r_s 가
// 로그아웃·대체되거나, IdP 폐기로 root 가 바뀌어 재검증이 필요하거나, 만료되면 쿠키 세션도 막힌다 — 리뷰 I1). 읽기 경로(/api/rp/me)만 { read: true } 로 부른다
// (2026-12-10 스펙 §15.4 — 끝났거나 만료된 세션도 읽기는 된다; 2026-12-11 attr-save-retires-credential D5 — root 가 바뀌어도 된다) — 장부의 읽기(ledgerRead)도 같다.
// 그 밖의 경로(연결·떼기·움직이는 장부 요청)는 read 없이 부른다.
// zkoidc(2026-11-19 스펙 oidc-comparison C7·C8): zkIdP 의 일반 OIDC(비교용) — { enabled, clientId(): 이 RP 의 arid(승인 전이면 null), authorizeUrl, redirectUri,
//   exchange({ code, verifier }) → id_token, verify(id_token, { nonce }) → { sub } }. 네이버와 같은 방어(state 를 쿠키 세션에도·nonce 대조·PKCE)를 쓴다.
// seenOf(req, account) → 이 로그인에서 zkIdP 가 이 서비스에 알려 준 사용자 식별자({ protocol: 'oidc', uid } | { protocol: 'zk', auid_s, PPID } | null) — /api/rp/me 가 싣는다.
// ledgerRead(body) → boolean: 그 장부 요청이 읽기(아무것도 움직이지 않는 것)인가 — 읽기면 /api/rp/me 처럼 { read: true } 로 쿠키 세션을 본다(2026-12-10 스펙 §15.4).
// meExtra(req) → 객체: /api/rp/me 에 더할 칸(2026-12-19 — 래퍼 방식의 zkIdP 쿠키 세션이 그 r_s 를 준다). 기본은 없음.
// googleAccount(sub) → { iss, aud, address } | null: Google 로그인 계정의 칸에 둘 체인 계정의 재료와 주소(2026-12-21 5차 G2 — 래퍼 방식만, 키는 iss·aud·sub 로만 정해진다). 기본은 없음(칸은 { sub } 만).
export function mountRpSocial(app, { store, cfg, ledgerOp, ledgerRead = () => false, onLogin = () => {}, sessionAlive = () => true, zkoidc = { enabled: false }, seenOf = () => null, meExtra = () => ({}), googleAccount = () => null }) {
  const google = cfg.google.enabled ? createOidcVerifier({ issuer: cfg.google.issuer, jwksUrl: cfg.google.jwksUrl, clientId: cfg.google.clientId }) : null;
  const naver = cfg.naver.enabled ? createOidcVerifier({ issuer: cfg.naver.issuer, jwksUrl: cfg.naver.jwksUrl, clientId: cfg.naver.clientId }) : null;
  const once = createOnceStore({ max: 2000, ttlMs: 10 * 60_000 });   // 10분: 서비스 화면의 Google 대기 시간(GOOGLE_PENDING_MS)과 같다 — 계정 선택·2단계 인증이 5분을 넘어도 bad_nonce 가 되지 않게
  const jsonOnly = (req, res, next) => (req.is('application/json') ? next() : res.status(415).json({ ok: false, reason: 'json_only' }));
  const me = async (req, { read = false } = {}) => (req.session?.rpAccount && store.get(req.session.rpAccount) && (await sessionAlive(req, { read })) ? req.session.rpAccount : null);
  const fail = (res, e) => {
    if (e instanceof AccountError) return res.status(e.status).json({ ok: false, reason: e.reason });
    if (e?.reason === 'oidc_unavailable') return res.status(502).json({ ok: false, reason: e.reason });
    if (e?.reason) return res.status(401).json({ ok: false, reason: e.reason });
    return res.status(500).json({ ok: false, reason: 'internal', detail: e?.message });
  };
  /** login: 그 수단의 계정(없으면 새로)으로 세션. link: 시작 때의 계정과 지금 세션 계정이 같을 때 그 계정에 붙인다. */
  async function finish(req, { method, sub, purpose, account, extra = {} }) {   // extra: 쿠키 세션에 함께 둘 값(zkoidc 가 받은 토큰의 공개 내용 — 화면 표시용)
    if (purpose === 'link') {
      if (!account || (await me(req)) !== account) throw new AccountError(401, 'no_rp_session');
      store.link(account, method, { sub });
      return { ok: true, linked: method, via: req.session.via, ...store.view(account) };
    }
    const { id, created } = store.loginOrCreate(method, { sub, ...(method === 'google' ? googleAccount(sub) ?? {} : {}) });
    await setRpSession(req, id, method, extra);
    onLogin({ account: id, via: method, created });
    return { ok: true, created, via: method, ...store.view(id) };
  }

  app.get('/api/rp/me', async (req, res) => {
    const id = await me(req, { read: true });
    if (!id) return res.status(401).json({ ok: false, reason: 'no_rp_session' });
    res.json({ ok: true, via: req.session.via, ...meExtra(req), ...store.view(id), seen: (await seenOf(req, id)) ?? null });
  });
  app.post('/api/rp/oidc/nonce', jsonOnly, async (req, res) => {
    const purpose = req.body?.purpose;
    if (purpose !== 'login' && purpose !== 'link') return res.status(400).json({ ok: false, reason: 'bad_purpose' });
    const account = purpose === 'link' ? await me(req) : null;
    if (purpose === 'link' && !account) return res.status(401).json({ ok: false, reason: 'no_rp_session' });
    const nonce = prefixOf(purpose) + randomHex();
    once.put(`nonce:${nonce}`, { purpose, account });
    // 리뷰 2026-11-19(OIDC I-1): nonce 를 이 브라우저의 쿠키 세션에도 둔다(네이버·zkoidc 의 state 와 같은 방어) — 토큰은 nonce 를 받아 간 그 브라우저만 낼 수 있다.
    // 클라이언트 ID 를 함께 쓰는 다른 서비스가 여기서 nonce 를 받아 가 자기 사용자의 Google 토큰에 심어도, 그 토큰을 이 서비스에 낼 수 없다(탭 하나에 하나 — 새로 받으면 앞의 것은 버린다).
    req.session.oidcNonce = nonce;
    req.session.save(() => res.json({ ok: true, nonce }));
  });
  app.post('/api/rp/google', jsonOnly, async (req, res) => {
    try {
      if (!google) return res.status(503).json({ ok: false, reason: 'provider_disabled' });
      const { id_token, purpose } = req.body ?? {};
      if (purpose !== 'login' && purpose !== 'link') return res.status(400).json({ ok: false, reason: 'bad_purpose' });
      if (typeof id_token !== 'string' || id_token.length > 8192) return res.status(400).json({ ok: false, reason: 'malformed' });
      const v = await google.verify(id_token, { noncePrefix: prefixOf(purpose) });
      const n = once.take(`nonce:${v.nonce}`);
      const mine = req.session?.oidcNonce === v.nonce;
      if (req.session) delete req.session.oidcNonce;
      if (!n || !mine || n.purpose !== purpose) return res.status(401).json({ ok: false, reason: 'bad_nonce' });
      // googleJwt: 검증을 마친 토큰의 머리·본문(화면 표시용 — 2026-11-19 시나리오 "JWT 에 uid·rid 가 드러난다"). 서명은 싣지 않는다.
      res.json(await finish(req, { method: 'google', sub: v.sub, purpose, account: n.account, extra: purpose === 'login' ? { googleJwt: jwtPublicView(id_token) } : {} }));
    } catch (e) { fail(res, e); }
  });
  app.get('/api/rp/naver/start', async (req, res) => {
    const purpose = req.query.purpose === 'link' ? 'link' : 'login';
    if (!naver) return res.redirect(backTo(purpose, { social_error: 'provider_disabled' }));
    const account = purpose === 'link' ? await me(req) : null;
    if (purpose === 'link' && !account) return res.redirect(backTo(purpose, { social_error: 'no_rp_session' }));
    const st = randomHex(), nonce = prefixOf(purpose) + randomHex(), { verifier, challenge } = pkcePair();
    once.put(`naver-state:${st}`, { purpose, nonce, verifier, account });
    // 리뷰 I2(로그인 CSRF, RFC 6749 §10.12): state 를 이 브라우저의 쿠키 세션에도 둔다 — 콜백은 같은 브라우저에서만 받는다(남이 만든 콜백 URL 을 열게 해
    // 피해자를 공격자 계정에 로그인시키지 못하게). 콜백은 최상위 GET 이라 sameSite:lax 쿠키가 실린다.
    req.session.naverState = st;
    req.session.save(() => res.redirect(naverAuthorizeUrl(cfg.naver, { state: st, nonce, challenge })));
  });
  app.get('/api/rp/naver/callback', async (req, res) => {
    const st = typeof req.query.state === 'string' ? req.query.state : '';
    const rec = st ? once.take(`naver-state:${st}`) : null;
    const mine = Boolean(st) && req.session?.naverState === st;
    if (req.session) delete req.session.naverState;
    if (!rec || !mine) return res.redirect(backTo('login', { social_error: 'naver_state_invalid' }));
    if (typeof req.query.error === 'string') return res.redirect(backTo(rec.purpose, { social_error: 'naver_denied' }));
    try {
      const idToken = await exchangeNaverCode(cfg.naver, { code: String(req.query.code ?? ''), state: st, verifier: rec.verifier });
      const v = await naver.verify(idToken, { noncePrefix: prefixOf(rec.purpose) });
      if (v.nonce !== rec.nonce) return res.redirect(backTo(rec.purpose, { social_error: 'bad_nonce' }));
      await finish(req, { method: 'naver', sub: v.sub, purpose: rec.purpose, account: rec.account });
      res.redirect(backTo(rec.purpose, rec.purpose === 'link' ? { linked: 'naver' } : { social: 'ok', via: 'naver' }));
    } catch (e) {
      res.redirect(backTo(rec.purpose, { social_error: e?.reason ?? 'internal' }));
    }
  });
  // zkIdP 일반 OIDC(비교용): 로그인만 받는다(계정 패널의 연결·해제는 화면에 없다 — 2026-11-16). 흐름·방어는 네이버와 같다.
  app.get('/api/rp/zkoidc/start', async (req, res) => {
    const clientId = zkoidc.enabled ? zkoidc.clientId() : null;
    if (!clientId) return res.redirect(backTo('login', { social_error: 'provider_disabled' }));
    const st = randomHex(), nonce = RP_LOGIN_PREFIX + randomHex(), { verifier, challenge } = pkcePair();
    once.put(`zkoidc-state:${st}`, { nonce, verifier });
    req.session.zkoidcState = st;   // 콜백은 같은 브라우저에서만(로그인 CSRF) — 네이버의 리뷰 I2 와 같다
    const u = new URL(zkoidc.authorizeUrl);
    for (const [k, v] of Object.entries({ response_type: 'code', client_id: clientId, redirect_uri: zkoidc.redirectUri, scope: 'openid', state: st, nonce, code_challenge: challenge, code_challenge_method: 'S256' })) u.searchParams.set(k, v);
    req.session.save(() => res.redirect(u.toString()));
  });
  app.get('/api/rp/zkoidc/callback', async (req, res) => {
    const st = typeof req.query.state === 'string' ? req.query.state : '';
    const rec = st ? once.take(`zkoidc-state:${st}`) : null;
    const mine = Boolean(st) && req.session?.zkoidcState === st;
    if (req.session) delete req.session.zkoidcState;
    if (!rec || !mine || !zkoidc.enabled) return res.redirect(backTo('login', { social_error: 'zkoidc_state_invalid' }));
    if (typeof req.query.error === 'string') return res.redirect(backTo('login', { social_error: 'zkoidc_denied' }));
    try {
      const idToken = await zkoidc.exchange({ code: String(req.query.code ?? ''), verifier: rec.verifier });
      const v = await zkoidc.verify(idToken, { nonce: rec.nonce });
      await finish(req, { method: 'zkoidc', sub: v.sub, purpose: 'login', account: null, extra: { zkoidcJwt: v.jwt ?? null } });
      res.redirect(backTo('login', { social: 'ok', via: 'zkoidc' }));
    } catch (e) {
      res.redirect(backTo('login', { social_error: e?.reason ?? 'internal' }));
    }
  });
  app.post('/api/rp/unlink', jsonOnly, async (req, res) => {
    const id = await me(req);
    if (!id) return res.status(401).json({ ok: false, reason: 'no_rp_session' });
    try { store.unlink(id, req.body?.method); res.json({ ok: true, via: req.session.via, ...store.view(id) }); } catch (e) { fail(res, e); }
  });
  app.post('/api/rp/logout', (req, res) => { if (!req.session) return res.json({ ok: true }); req.session.destroy(() => res.json({ ok: true })); });
  app.post('/api/rp/ledger', jsonOnly, async (req, res) => {
    const id = await me(req, { read: ledgerRead(req.body?.body) });
    // sessionAlive 가 까닭을 남겼으면(req.rpRefusal — 2026-12-15 재검토 I-A: 등록부를 따라오지 못한 거울·등록부를 못 읽음) 그 사유로 답한다. 아니면 지금처럼 no_rp_session
    if (!id) { const why = req.rpRefusal; return res.status(why?.status ?? 401).json({ ok: false, reason: why?.reason ?? 'no_rp_session' }); }
    // guard(req.rpGuard): 계정 잠금 안에서 반영 직전에 한 번 더 보는 검사(재검토 M-a) — sessionAlive 가 주면 넘긴다
    try { const r = await ledgerOp({ account: id, body: req.body?.body, channel: 'cookie', guard: req.rpGuard ?? null }); res.status(r.status ?? 200).json(r.body); } catch (e) { fail(res, e); }
  });
}
