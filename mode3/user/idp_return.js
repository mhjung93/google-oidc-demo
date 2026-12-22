// mode3/user/idp_return.js — passkey-web 승인 팝업의 zkIdP 인증 창 왕복(스펙 2026-11-17-mode3-passkey-web W5·W6, 계획 Task 6).
// mode3/wallet.html 의 goIdpAuth·takeIdpReturn·readAttrRecord 와 같은 규칙이다. DOM 전역(sessionStorage·localStorage·fetch·location)은 인자로 받는다 —
// 그래서 Node 단위 테스트(tests/test_mode3_user_idp_return.mjs)에서 돈다. 대기 저장분에는 RP 요청(공개값)·발신 오리진·nonce·시각만 둔다 — salt 는 없다.
export const PENDING_KEY = 'mode3.authorize.pending';
export const PENDING_MAX_AGE_MS = 600_000;
export const RECOVER_RESULT_KEY = 'mode3_recover_result';
/** /user 에서 Google 을 다녀온 동작(계정 폐기·백업·로그인 계정)의 귀로가 남기는 결과 — { trip: 'account' | 'backup' | 'link', ok, … }(2026-12-07: 세션 끝내기는 Google 에 가지 않는다). 공개값·사유뿐이다(토큰 없음).
 *  /user 가 한 번 보이고 지운다(ui.js showWrapResult). 동작마다 키를 따로 두던 것을 하나로 합쳤다(2026-11-28). */
export const WRAP_RESULT_KEY = 'mode3_wrap_result';

/** zkIdP 인증 창 주소. 성공하면 zkIdP 가 `${walletOrigin}/?authorize=1&idp_nonce=…&idp_code=…` 로 돌려보낸다. purpose 'register' 는 첫 등록·계정 복구. */
export function idpAuthUrl({ ciaUrl, walletOrigin, nonce, purpose = 'issue' }) {
  const u = new URL(`${ciaUrl}/login`);
  u.searchParams.set('nonce', nonce); u.searchParams.set('wallet', walletOrigin); u.searchParams.set('return', '1');
  if (purpose === 'register') u.searchParams.set('purpose', 'register');
  return u.toString();
}

/** zkIdP 로 가기 전에 이어받을 요청을 남긴다(이 오리진·이 창의 sessionStorage). purpose('issue'|'register')를 주면 함께 남겨 돌아온 목적과 대조한다. */
export function savePending(storage, { req, origin, nonce, at, purpose = null }) {
  storage.setItem(PENDING_KEY, JSON.stringify({ req, origin, nonce, at, ...(purpose ? { purpose } : {}) }));
}

const DEC = /^[0-9]+$/;
/** zkIdP 에서 돌아온 길인지 본다. 돌아온 길이 아니면 null, 저장분과 nonce·나이(·남겼으면 목적)가 맞으면 { req, origin, code, purpose, uid, auid }, 어긋나면 { req: null }.
 *  돌아온 길이면 저장분은 늘 지운다. 주소창 정리(history.replaceState)는 호출자가 한다. */
export function takeIdpReturn({ search, storage, now }) {
  const q = new URLSearchParams(search);
  const code = q.get('idp_code'), nonce = q.get('idp_nonce');
  if (!code && !nonce) return null;
  const purpose = q.get('idp_purpose') === 'register' ? 'register' : 'issue', uid = q.get('idp_uid'), auid = q.get('idp_auid');
  let pend = null;
  try { pend = JSON.parse(storage.getItem(PENDING_KEY) ?? 'null'); } catch { pend = null; }
  storage.removeItem(PENDING_KEY);
  if (!pend || !code || !nonce || pend.nonce !== nonce || typeof pend.at !== 'number' || now - pend.at > PENDING_MAX_AGE_MS) return { req: null };
  if (typeof pend.purpose === 'string' && pend.purpose !== purpose) return { req: null };   // 갈 때의 목적과 돌아온 목적이 다르다(목적을 남기지 않은 옛 대기분은 그대로)
  if (purpose === 'register' && !DEC.test(uid ?? '')) return { req: null };
  return { req: pend.req, origin: pend.origin, code, purpose, uid: purpose === 'register' ? uid : null, auid: purpose === 'register' && DEC.test(auid ?? '') ? auid : null };
}

/** 같은 오리진 속성 도구(attr.html)의 기록 { auid, s_u, profile } 또는 null. 데모 리셋 표시(/attr/dist/reset.json)의 epoch 가 바뀌었으면 기록을 지우고 null(attr.html 과 같은 규칙).
 *  version 6(2026-11-20 — salt 없음): auid(10진 — 그 salt 의 공개 가명)만 있고 s_u 는 null 이다. 옛 version 4·5(속성 도구를 다시 열기 전의 기록): s_u 가 있고 auid 는 null —
 *  s_u 는 0 < s_u < 2^250 인 10진 문자열이어야 한다. 호출자는 둘 중 있는 쪽으로 "이 기록이 내 salt 의 것인가" 를 대조한다. */
export const ATTR_RECORD_KEY = 'mode3_attr_tool_v1';
/** 속성 기록의 값이 서버에도 있는가 — 'applied'(로그인에 반영된 값) | 'stored'(저장만 한 값을 임시 사본으로 올렸다) | 'failed'(못 올렸다) | 'unknown'(등록 없는 브라우저의 저장을 서버가 받지 않았다).
 *  "모두 지우기" 가 잃을 값이 있는지 알리는 데만 쓴다(공개값). */
export const ATTR_COPY_KEY = 'mode3_attr_copy_v1';
/** 속성 기록 version 6 — 속성 도구(attr_page.js)와 같은 칸이다. salt 는 없다. body 는 코어 wrapperAttrRecord 의 응답. */
export const attrRecordOf = (body, at) => ({ version: 6, schema: body.schema, auid: body.auid, profile: body.profile, attrs: body.attrs, commit: body.commit, createdAt: at });
/** 발급 서버의 래퍼용 Google 설정(public_keys 의 oidc: clientId·authorizeUrl·redirectUri) — 없거나 3초 안에 답이 없으면 null. Google 로 떠나는 곳이 모두 이것을 쓴다(2026-11-29: 세 벌이던 것). */
export async function wrapperOidc(core) {
  try {
    const k = await Promise.race([core.idp.publicKeys(), new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), 3000))]);
    const o = k?.status === 200 && k.body?.wrapper === true ? k.body.oidc : null;
    return o?.enabled && typeof o.clientId === 'string' && typeof o.authorizeUrl === 'string' && typeof o.redirectUri === 'string' ? o : null;
  } catch { return null; }
}
/** 속성 기록을 쓴다 — 쓰는 곳은 이 함수 하나다(저장·/user 열기·로그인이 맞춘 값, 2026-11-29). at: 그 값의 시각(ms — 서버에 올렸으면 서버가 붙인 시각), 없으면 지금.
 *  copy: 그 값이 서버에도 있는가(ATTR_COPY_KEY). body 가 null 이면 기록과 표시를 지운다. 저장소 오류는 던진다(호출자가 화면에 말한다). */
export function writeAttrRecord(storage, body, at, copy) {
  if (!body) { storage.removeItem(ATTR_RECORD_KEY); storage.removeItem(ATTR_COPY_KEY); return; }
  storage.setItem(ATTR_RECORD_KEY, JSON.stringify(attrRecordOf(body, new Date(Number.isFinite(at) ? at : Date.now()).toISOString())));
  storage.setItem(ATTR_COPY_KEY, copy);
}
/** 로그인이 이 브라우저의 속성 기록을 반영했다(그 값이 서버의 사본에도 실렸다) — 표시만 applied 로 바꾼다. 기록이 없으면 아무것도 하지 않는다. */
export function markAttrApplied(storage) { if (storage.getItem(ATTR_RECORD_KEY) !== null) storage.setItem(ATTR_COPY_KEY, 'applied'); }
export async function readAttrRecord({ fetch, localStorage }) {
  try {
    const r = await fetch('/attr/dist/reset.json', { cache: 'no-store' });
    if (r.ok) {
      const epoch = String((await r.json()).epoch ?? '');
      if (epoch && localStorage.getItem('mode3_attr_tool_reset') !== epoch) { localStorage.removeItem(ATTR_RECORD_KEY); localStorage.setItem('mode3_attr_tool_reset', epoch); }
    }
  } catch { /* 파일이 없으면(한 머신 데모·테스트) 그대로 */ }
  let v = null;
  try { v = JSON.parse(localStorage.getItem(ATTR_RECORD_KEY) ?? 'null'); } catch { v = null; }
  const profile = v?.profile && typeof v.profile === 'object' && !Array.isArray(v.profile) ? v.profile : null;
  // at(2026-11-28): 그 값의 시각(ms) — 서버에 올렸으면 서버가 붙인 시각이다(기기들의 시계가 달라도 한 시계로 견준다). 서버의 더 새 저장값과 견준다(없으면 null)
  const at = typeof v?.createdAt === 'string' && Number.isFinite(Date.parse(v.createdAt)) ? Date.parse(v.createdAt) : null;
  if (v && v.version === 6 && typeof v.auid === 'string' && DEC.test(v.auid) && !('s_u' in v)) return { auid: BigInt(v.auid).toString(), s_u: null, profile, at };
  const ok = v && (v.version === 5 || v.version === 4) && typeof v.s_u === 'string' && DEC.test(v.s_u) && BigInt(v.s_u) > 0n && BigInt(v.s_u) < (1n << 250n);
  return ok ? { auid: null, s_u: v.s_u, profile } : null;
}

// ---- 패스키 가입의 Google 왕복(스펙 2026-11-20 passkey-google-signup §2) ----
// zkIdP 페이지의 "패스키로 로그인" 이 미등록 브라우저에서 계정을 만들 때, 승인 창이 Google 로 가서 이메일을 확인받고 돌아온다. 가기 전에 남기는 것은
// 공개값뿐이다(uid·등록 증명·로그인 증명·state·시각) — salt 는 없다. 돌아오는 길은 지갑 정적 서버의 /google-relay 가 `/?authorize=1#google_back=1&state=…&id_token=…` 로 넘긴다.
export const SIGNUP_PENDING_KEY = 'mode3.signup.pending';
const b64url = (str) => btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
/** Google 인가 주소와 state. state = "지갑 오리진(base64url).난수" — 중계 화면이 앞부분으로 돌아갈 곳을 고르고, 승인 창이 전체를 저장분과 대조한다. rand 는 테스트용(없으면 16바이트 난수). */
// prompt·loginHint(2026-11-30): 기본은 예전처럼 계정 고르기(select_account). 래퍼 방식은 googleAuthUrl 이 prompt 를 빼고 아는 계정을 login_hint 로 넘긴다.
export function googleSignupUrl({ authorizeUrl, clientId, redirectUri, nonce, walletOrigin, rand = null, prompt = 'select_account', loginHint = null }) {
  const r = rand ?? Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');
  const state = `${b64url(walletOrigin)}.${r}`;
  const u = new URL(authorizeUrl);
  for (const [k, v] of Object.entries({ client_id: clientId, response_type: 'id_token', scope: 'openid email', redirect_uri: redirectUri, nonce, state, ...(prompt ? { prompt } : {}), ...(typeof loginHint === 'string' && loginHint ? { login_hint: loginHint } : {}) })) u.searchParams.set(k, v);
  return { url: u.toString(), state };
}
/** Google 로 가기 전에 이어받을 가입을 남긴다(이 오리진·이 창의 sessionStorage). pend 는 { state, at, idpOrigin, loginNonce, uid, reg, login } — 공개값뿐. */
export function saveSignupPending(storage, pend) { storage.setItem(SIGNUP_PENDING_KEY, JSON.stringify(pend)); }
/** Google 에서 돌아온 길인지 본다(주소의 조각). 아니면 null. 돌아온 길이면 저장분을 늘 지우고, state·나이가 맞으면 { pend, idToken, error }, 어긋나면 { pend: null, idToken: null, error: null }
 *  — 어긋난 길의 토큰은 쓰지 않는다(남이 만든 링크로 남의 Google 계정을 이 패스키에 붙이지 못하게). 주소창 정리는 호출자가 한다. */
export function takeGoogleReturn({ hash, storage, now }) { return takeBack(SIGNUP_PENDING_KEY, { hash, storage, now }); }
/** 두 Google 왕복(가입·래퍼 로그인)이 같이 쓰는 귀환 처리 — key 의 저장분을 꺼내 지우고 state·나이를 대조한다. ok(pend) 는 저장분의 모양 검사(없으면 통과). */
function takeBack(key, { hash, storage, now }, ok = () => true) {
  const f = new URLSearchParams(String(hash ?? '').replace(/^#/, ''));
  if (f.get('google_back') !== '1') return null;
  let pend = null;
  try { pend = JSON.parse(storage.getItem(key) ?? 'null'); } catch { pend = null; }
  storage.removeItem(key);
  const none = { pend: null, idToken: null, error: null };
  if (!pend || typeof pend !== 'object' || typeof pend.state !== 'string' || pend.state !== f.get('state') || typeof pend.at !== 'number' || now - pend.at > PENDING_MAX_AGE_MS || !ok(pend)) return none;
  const idToken = f.get('id_token');
  return { pend, idToken: idToken || null, error: idToken ? null : (f.get('error') || 'no_token') };
}

// ---- 래퍼 로그인의 Google 왕복(스펙 2026-11-20 zkwrapper §2.2, 계획 Task 4) ----
// 서비스의 "zk 로그인" 이 연 승인 창이 Google 로 가서 그 로그인의 ID 토큰(nonce = 요청 키의 해시)을 받아 돌아온다. 가기 전에 남기는 것은 서비스 요청(공개값)·발신 오리진·state·시각뿐이다.
// 요청 키의 개인키는 IndexedDB 에 CryptoKey 로(꺼낼 수 없다), salt 는 어디에도 두지 않는다 — 로그인의 패스키는 돌아온 뒤에 한 번 묻는다(/user 의 로그인 계정 더하기·떼기는 떠나기 전에 묻고 서명만 남긴다 — user_core wrapperPresign).
export const WRAPPER_PENDING_KEY = 'mode3.wrapper.pending';
/** Google 인가 주소(래퍼 방식). 2026-11-30(사용자 결정 — "중간에 Google 계정을 고르는 화면은 모두 빠져야 한다"): prompt 를 보내지 않는다 — Google 이 로그인된 계정 하나를 알면 화면 없이
 *  돌아온다. 이 브라우저가 아는 계정(loginHint — 등록의 로그인 계정 이메일)이 있으면 login_hint 로 넘겨, 여러 계정이 로그인돼 있어도 고르기 화면이 뜨지 않게 한다.
 *  select:true 는 "Google 계정 더하기" 의 두 번째 왕복(더할 계정을 **골라야** 하는 자리)만 쓴다 — 거기서는 고르기가 곧 하는 일이다.
 *  그전(스펙 zkwrapper §10 C2)에는 늘 select_account 였다 — 같은 클라이언트 ID 로 사용자 모르게 토큰이 나오는 길을 좁히려던 것이다. 토큰은 여전히 이 창이 만든 1회용 요청 키(nonce)에
 *  묶이고 등록된 리디렉션 주소(중계 화면)로만 돌아오므로 남의 페이지가 가로채 쓸 수는 없다. prompt=none 은 여전히 쓰지 않는다(로그인이 안 돼 있으면 Google 화면이 떠야 한다). */
export function googleAuthUrl({ authorizeUrl, clientId, redirectUri, nonce, walletOrigin, rand = null, select = false, loginHint = null }) { return googleSignupUrl({ authorizeUrl, clientId, redirectUri, nonce, walletOrigin, rand, prompt: select ? 'select_account' : null, loginHint: select ? null : loginHint }); }
/** 이 브라우저가 아는 Google 계정(등록의 첫 로그인 계정 이메일) — Google 에 login_hint 로 넘길 값. 등록이 없으면 데모 리셋이 남긴 이메일(코어의 hint — 2026-12-22: 리셋 뒤 첫 로그인에도
 *  Google 의 계정 고르기 화면이 뜨지 않게). 등록은 있는데 이메일을 모르면 남긴 값을 쓰지 않는다(다른 계정의 것일 수 있다). 아는 것이 없으면 null. */
export async function wrapperLoginHint(core) {
  try {
    const r = await core.wrapperLogins(); if (r?.status !== 200) return null;
    const l = r.body?.registered ? r.body.logins : [], e = r.body?.registered ? (l.find((x) => x?.primary) ?? l[0])?.email : r.body?.hint;
    return typeof e === 'string' && e ? e : null;
  } catch { return null; }
}
/** Google 로 가기 전에 이어받을 로그인을 남긴다(이 오리진·이 창의 sessionStorage). 정해진 칸만 남긴다. */
// 저장소가 막혔으면(사생활 모드·용량) storage_unavailable 로 태그해 던진다(셀프 피드백 4차 O19 — 부르는 쪽이 internal 이 아니라 그 사유로 말한다)
export function saveWrapperPending(storage, { state, at, req, origin }) {
  try { storage.setItem(WRAPPER_PENDING_KEY, JSON.stringify({ state, at, req, origin })); }
  catch (e) { throw Object.assign(new Error(e?.message ?? 'storage'), { reason: 'storage_unavailable' }); }
}
/** Google 에서 돌아온 길인지 본다 — takeGoogleReturn 과 같은 규칙(state·10분·1회용). 맞으면 { pend: { state, at, req, origin }, idToken, error }. */
export function takeWrapperReturn({ hash, storage, now }) {
  return takeBack(WRAPPER_PENDING_KEY, { hash, storage, now }, (pend) => Boolean(pend.req) && typeof pend.req === 'object' && typeof pend.origin === 'string');
}
