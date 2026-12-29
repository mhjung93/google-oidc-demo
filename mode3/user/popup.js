// mode3/user/popup.js — 사용자 페이지의 승인 팝업(?authorize=1, 스펙 2026-10-15 §4.2). mode3/wallet.html 의 runAuthorize 를 옮기고
// 메시지 종류(req.type)로 가른다: mode3-config·mode3-precheck·mode3-authorize·mode3-revalidate·mode3-request·mode3-zkl(zkLogin 방식 — 래퍼만, 스펙 2026-12-13 zkl-style-login §6).
// 요청은 주소창이 아니라 postMessage 로 받고, 결과는 말을 건 오리진에만 돌려준다. 결과에는 비밀이 없다 — 코어의 성공 본문은
// 증명·공개 입력·세션 서명·pk_i 뿐이고(에이전트 /wallet/login 과 같은 모양), userCredIssued·attrsChanged 같은 이름은 혹시 몰라 뺀다.
// passkey-web(2026-11-17 계획 Task 6): 로그인은 승인 뒤 이 창이 zkIdP 인증 창(CIA_ISSUE_AUTH=code)을 다녀오고(idp_return.js — zk 스냅 화면의 goIdpAuth 와 같다),
// 돌아와서 첫 등록(등록 코드)·발급(발급 코드)을 한다. 요청 하나 전체를 core.withSalt 로 감싸 패스키는 한 번만 묻는다(R-8).
// 증명 로그인(2026-11-19 스펙 passkey-proof-login): zkIdP 의 발급 정책이 key 면(public_keys.issueAuth) 등록된 지갑은 인증 창 없이 패스키 증명만으로 발급받고(L1·L2),
// 로그인마다 패스키를 한 번 묻는다(L4). mode3-idp-login 은 zkIdP 페이지의 로그인 증명 요청이다 — zkIdP 오리진이 연 창에만 답한다(L8).
import { $, textKit, createUnlocker, postPresence, errText, RELAY_MS } from './ui.js';
import { RECOVER_RESULT_KEY, WRAP_RESULT_KEY, idpAuthUrl, savePending, takeIdpReturn, readAttrRecord, writeAttrRecord, markAttrApplied, wrapperOidc, wrapperLoginHint, googleSignupUrl, saveSignupPending, takeGoogleReturn, googleAuthUrl, saveWrapperPending, takeWrapperReturn } from './idp_return.js';
import { newRecoveryCode } from '../../lib/mode3_salt_envelope.js';
import { prepareAndRelay, relayAnswer } from './tx_relay.js';
import { conditionLines } from './cond_set.js';

const TYPES = ['mode3-config', 'mode3-precheck', 'mode3-authorize', 'mode3-revalidate', 'mode3-request', 'mode3-tx', 'mode3-idp-login', 'mode3-zkl'];
/** 동의 창에 보이는 서비스 이름 위생(2026-09-25 리뷰 D-2, wallet.html 과 같다) — 인증서가 덮는 것은 origin 뿐이고 이름은 임의 문자열이다. */
const MAX_SERVICE_NAME = 48;
function cleanServiceName(v) {
  if (typeof v !== 'string') return '';
  const one = v.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim();
  const cp = [...one];
  return cp.length > MAX_SERVICE_NAME ? `${cp.slice(0, MAX_SERVICE_NAME - 1).join('')}…` : one;
}

/** 저장소·설정을 못 열어 코어 없이 끝나는 팝업 — 첫 요청에 실패만 돌려주고 닫는다(RP 가 120초를 기다리지 않게). */
export function failPopup({ reason, detail }) {
  if (!window.opener) return;
  const onMessage = (ev) => {
    const req = ev.data;
    if (ev.source !== window.opener || !req || !TYPES.includes(req.type)) return;
    window.removeEventListener('message', onMessage);
    try { window.opener.postMessage({ type: `${req.type}-result`, r_s: req.r_s ?? null, result: { ok: false, reason, detail } }, ev.origin); } catch { /* 이미 닫혔다 */ }
    setTimeout(() => window.close(), 3000);
  };
  window.addEventListener('message', onMessage);
  window.opener.postMessage({ type: 'mode3-authorize-ready' }, '*');
}

/** oidc: zkIdP 의 public_keys.oidc(user.js 가 읽어 넘긴다) — 미등록 안내를 Google 용으로 고를지에만 쓴다.
 *  passkey: passkey-web 의 { derive, create }(user.js) — 코어가 이미 받아 salt 를 만든다. 팝업은 직접 부르지 않는다. */
export function runPopup({ core, config, Demo, meta, oidc = { enabled: false }, passkey = null }) {
  const PK = config.secrets === 'passkey-web';
  const WRAP = PK && config.wrapper === true;   // 래퍼 방식(스펙 2026-11-20 zkwrapper): 서비스 로그인이 zkIdP 인증 창 대신 Google 을 다녀온다
  const { tte, tt } = textKit(Demo);
  const { withUnlock } = createUnlocker({ core, Demo });
  let lastReq = null;        // 받은 요청(언어 전환 때 제목·요약을 다시 그린다)
  let lastIdentity = null;   // 신원 줄의 provider(언어 전환 때 요약과 함께 다시 그린다)
  let idpLoginOk = false;    // mode3-idp-login 이 zkIdP 오리진 대조를 통과했는가 — 그 뒤에만 제목·요약을 그린다(리뷰 M5)
  let signupMode = false;    // 패스키 가입 중인가(2026-11-20) — 제목이 "zkIdP 계정 만들기" 가 된다
  let fixedTitle = null;     // 백업 더하기 귀로(salt 봉투, 2026-11-24)의 제목 [키, 기본 문구] — 서비스 요청이 아니라 언어 전환 때도 이 제목을 그린다
  // 속성 스키마(2026-12-25, 논문 G5): 집합 조건의 원소를 이름으로 보이려고 받는다. 서비스 로그인 요청이 오면 **조건이 있든 없든 한 번** 받는다(loadAttrSchema) —
  // 조건이 있는 요청에서만 받으면 zkIdP 가 그 요청(/cia/attr_schema)의 유무로 조건 서비스의 로그인을 가려낸다. 못 받으면 원소는 #코드 로 보인다.
  // (로그인 안의 스키마 읽기 — 조건 검사·보관 사본 — 는 같은 보관값을 쓴다. 창이 먼저 받아 두므로 두 서비스의 요청 순서도 같아진다.)
  let attrSchema = null, attrSchemaAsked = false;
  const step = (s) => { $('authStep').textContent = s; };
  const log = (s) => { $('authLog').textContent += `${s}\n`; };

  /** 요청이 무엇을 공개하라는지 사람 말로. 서비스가 보낸 값이므로 전부 textContent 로만 들어간다. */
  function requestConditions(req) {
    if (req.reauth === true) return [tt('wallet_auth_reauth')];
    // 범위는 숫자로, 집합은 원소와 개수로(2026-12-25, G5 — 원소가 하나면 정확한 값을 묻는 요청이다). 줄을 만드는 곳은 cond_set.js 의 conditionLines 하나다(2026-12-26) —
    // 사용자 페이지의 세션 상자가 그 로그인의 조건을 같은 문장으로 남긴다.
    const out = conditionLines({ disclose: req.disclose, set: req.set }, { schema: attrSchema, tt, term: (n) => Demo.term(n) });
    if (req.allowAgent === '1' || req.allowAgent === true) out.push(tt('wallet_cond_agent'));
    return out.filter(Boolean);
  }
  /** 속성 스키마를 한 번 받아 요약을 다시 그린다(집합 조건의 원소 이름). 서비스 로그인 요청마다 똑같이 부른다 — 위 attrSchema 머리말. 실패는 조용히(원소는 #코드). */
  function loadAttrSchema() {
    if (attrSchemaAsked) return;
    attrSchemaAsked = true;
    Promise.resolve().then(() => core.attrSchema()).then((r) => {
      // zkIdP 에서 받은 스키마만 쓴다 — 못 받았을 때 코어가 돌려주는 기본 스키마(source 'default')의 이름은 zkIdP 의 실제 스키마와 다를 수 있다(그때는 #코드 로 둔다)
      if (r?.status !== 200 || !r.body?.schema || r.body.source !== 'cia') return;
      attrSchema = r.body.schema;
      if (lastReq && lastReq.origin && lastReq.type === 'mode3-authorize') { renderAuthSummary(lastReq); if (lastIdentity) renderAuthIdentity(lastIdentity); }
    }).catch(() => {});
  }
  /** 요약 표(#authSummary)에 한 줄을 더한다. 값은 서비스가 보낸 것일 수 있어 textContent 로만 들어간다. */
  function row(labelKey, value) {
    const dt = document.createElement('dt');
    dt.textContent = tt(labelKey) || labelKey;
    const dd = document.createElement('dd');
    dd.textContent = value;
    $('authSummary').append(dt, dd);
  }
  /** 승인 요청을 문장으로 — 서비스·주소, 로그인이면 요청한 조건, 세션 요청이면 서명할 본문. */
  function renderAuthSummary(req) {
    $('authSummary').textContent = '';
    if (req.type === 'mode3-idp-login') { if (idpLoginOk) row('user_auth_idp_origin', req.origin); return; }   // zkIdP 로그인(2026-11-19): 서비스가 아니라 zkIdP 주소 한 줄 — 대조 통과 뒤에만
    row('wallet_auth_service', cleanServiceName(req.serviceName) || req.origin);
    row('wallet_auth_origin', req.origin);
    if (req.type === 'mode3-authorize') {
      loadAttrSchema();
      const conds = requestConditions(req);
      row('wallet_auth_conditions', conds.length ? conds.join(' · ') : tt('wallet_cond_none'));
    }
    // zkLogin 방식(스펙 2026-12-13 §6): 조건 줄이 없다(이 방식은 조건을 증명하지 않는다) — 무엇이 드러나는지 한 줄
    // 2026-12-21(T6): 조건 서비스도 같은 문장 — 그전(셀프 피드백 S3)에는 요청의 표시용 칸 session: false 로 "비교" 라 불렀다(두 서비스가 같게 하려고 없앴다)
    if (req.type === 'mode3-zkl') row('user_auth_zkl_label', tt('user_auth_zkl_line'));
    if (req.type === 'mode3-request') row('user_auth_request_title', req.body === 'balance' ? (tt('user_auth_sign_balance') || '현재 잔액 확인 요청에 세션키로 서명합니다') : (tt('user_auth_sign_body', { body: String(req.body) }) || String(req.body)));   // 2026-10-21: RP 의 잔액 확인
  }
  /** 신원 줄(스펙 2026-10-16 §3.2): 어느 계정으로 로그인하는지 — provider 만, 이메일·이름은 없다(범위 밖). */
  function renderAuthIdentity(provider) {
    lastIdentity = provider;
    row('user_auth_identity', provider === 'demo' ? (tt('user_auth_identity_demo') || '데모 계정') : (tt('user_auth_identity_provider', { provider }) || provider));
  }
  /** GIS 버튼을 승인 창 안에 그리고 ID 토큰 하나를 받는다(2026-10-16). { ok, idToken } 또는 { ok:false, reason, detail }. 토큰은 변수로 돌려줄 뿐 저장하지 않는다. */
  function googleToken(cfg, nonce) {
    const gsi = window.Mode3Gsi ?? null;
    if (!gsi) return Promise.resolve({ ok: false, reason: 'gsi_unavailable', detail: '/common/gsi.js' });
    if (!gsi.originOk()) return Promise.resolve({ ok: false, reason: 'gsi_origin', detail: `http://localhost${location.port ? `:${location.port}` : ''}/` });
    const row = $('authGoogle'), slot = $('authGoogleSlot');
    row.hidden = false; slot.replaceChildren();
    return new Promise((resolve) => {
      gsi.render({ el: slot, clientId: cfg.clientId, nonce, text: 'continue_with', onToken: (t) => { row.hidden = true; slot.replaceChildren(); resolve(t ? { ok: true, idToken: t } : { ok: false, reason: 'oidc_invalid', detail: '토큰 없음' }); } })
        .catch((e) => { row.hidden = true; resolve({ ok: false, reason: e?.reason ?? 'gsi_unavailable', detail: e?.message ?? String(e) }); });
    });
  }
  /** 팝업 제목 — 아직 요청이 없으면 대기 문구, 있으면 어느 서비스의 무슨 요청인지. */
  function renderAuthTitle() {
    if (fixedTitle) { $('authTitle').textContent = tt(fixedTitle[0]) || fixedTitle[1]; return; }
    if (!window.opener) { tte($('authTitle'), 'wallet_auth_no_opener'); return; }
    if (!lastReq || lastReq.type === 'mode3-config' || lastReq.type === 'mode3-precheck') { tte($('authTitle'), 'wallet_auth_waiting'); return; }
    // zkIdP 로그인(2026-11-19): 제목은 zkIdP 오리진 대조를 통과한 뒤에만 그린다(리뷰 M5 — 남의 사이트가 이 창을 zkIdP 로그인 화면처럼 보이게 하지 못한다)
    if (lastReq.type === 'mode3-idp-login') { if (idpLoginOk) $('authTitle').textContent = signupMode ? (tt('user_auth_signup_title') || 'zkIdP 계정 만들기') : (tt('user_auth_idp_login_title') || 'zkIdP 로그인'); else tte($('authTitle'), 'wallet_auth_waiting'); return; }
    const service = cleanServiceName(lastReq.serviceName) || lastReq.origin;
    // 2026-12-29(사용자 지시 — zkTWO 는 특수 암 검진 센터): 이 창은 한 서비스의 요청 하나를 다룬다 — 그 서비스의 말로 적는다(zkTWO 의 거래는 "결제", zkONE 은 "출금"). 이름은 서비스가 보낸 것이라 글만 고른다
    Demo.setServiceTheme?.(cleanServiceName(lastReq.serviceName), WRAP);   // zkIdP 방식에서만
    const key = lastReq.type === 'mode3-request' ? null : lastReq.type === 'mode3-tx' ? 'user_auth_tx_title' : lastReq.type === 'mode3-revalidate' ? 'user_auth_revalidate_title' : 'wallet_auth_approving';
    $('authTitle').textContent = key ? (tt(key, { service }) || service) : [service, tt('user_auth_request_title')].filter(Boolean).join(' — ');
  }
  // 언어·전문가 전환 — 제목·요약은 스크립트가 만든 텍스트라 여기서 다시 그린다.
  for (const k of ['setLang', 'setExpert']) {
    const orig = Demo[k];
    Demo[k] = (v) => { orig(v); renderAuthTitle(); if (lastReq && lastReq.origin && lastReq.type !== 'mode3-config') { renderAuthSummary(lastReq); if (lastIdentity) renderAuthIdentity(lastIdentity); } };
  }
  /** 승인·거절 버튼(요약 뒤에 보인다). 창을 닫으면 RP 쪽이 popup_closed 로 끝낸다.
   *  설정의 popupConsent 가 false 면(passkey-web 기본, 2026-11-18 사용자 요청) 버튼 없이 바로 진행한다 — 요약은 그대로 보인다. */
  function waitDecision() {
    if (config.popupConsent === false) return Promise.resolve(true);
    return new Promise((resolve) => {
      const a = $('authApproveBtn'), d = $('authDenyBtn');
      const done = (v) => { a.hidden = true; d.hidden = true; a.removeEventListener('click', onA); d.removeEventListener('click', onD); resolve(v); };
      const onA = () => done(true), onD = () => done(false);
      a.addEventListener('click', onA); d.addEventListener('click', onD);
      a.hidden = false; d.hidden = false;
    });
  }
  const fail = (r, fallback) => ({ ok: false, reason: r.body?.reason ?? fallback, detail: r.body?.detail ?? r.body?.error ?? null, status: r.status, ...(r.body?.demo ? { demo: r.body.demo } : {}), ...(r.body?.race ? { race: r.body.race } : {}) });
  // 등록 실패(코어 registerWith): zkIdP 가 거절하면 reason 은 register_failed 이고 zkIdP 의 사유는 cia 에 있다 — 그쪽을 먼저 본다(zk 스냅 화면 codeRegister 와 같다).
  const regFail = (r) => ({ ok: false, reason: r.body?.cia?.reason ?? r.body?.reason ?? 'register_failed', detail: r.body?.detail ?? r.body?.cia?.detail ?? r.body?.error ?? null, status: r.status });
  /** 실패로 끝난 창을 닫는 길(2026-12-28 사용성 점검 — 실패 3초 뒤 스스로 닫혀 긴 사유를 읽기 어려웠고 닫을 단추가 없었다): "닫기" 단추를 보이고 ms 뒤에 스스로 닫되,
   *  창 안에서 누르거나 굴리거나 글자를 치면(읽는 중이다) 그 시계를 멈춘다 — 그 뒤에는 "닫기" 로 닫는다. 서비스에는 이미 결과를 보냈다(닫는 때는 결과와 상관없다). */
  function closeAfterReading(ms) {
    showCloseBtn();
    const evs = ['pointerdown', 'keydown', 'wheel'];
    const stay = () => { clearTimeout(timer); for (const e of evs) window.removeEventListener(e, stay, true); };
    const timer = setTimeout(() => { for (const e of evs) window.removeEventListener(e, stay, true); window.close(); }, ms);
    for (const e of evs) window.addEventListener(e, stay, true);
  }
  /** "닫기" 단추 — 여는 창이 있는 창에서만(스크립트가 연 창만 스스로 닫을 수 있다. 주소로 직접 연 탭에는 사용자 페이지 링크가 있다). */
  function showCloseBtn() {
    const b = $('authCloseBtn'); if (!b || !window.opener) return;
    if (!b.dataset.wired) { b.dataset.wired = '1'; b.addEventListener('click', () => window.close()); }
    b.hidden = false;
  }
  /** 승인 창의 안내 한 줄 + 링크(같은 오리진의 사용자 페이지·속성 도구). */
  function showHint(key, fallback, href) {
    const hint = $('authHint');
    hint.textContent = (key ? tt(key) : null) || fallback;
    // 링크는 이름으로 보이고 주소는 title 에(홈의 링크와 같은 규칙) — 사용자 페이지로 가는 링크만 이름을 안다
    if (href) { const a = document.createElement('a'); a.href = href; a.target = '_blank'; a.rel = 'noopener'; a.title = href; a.textContent = WRAP && href.startsWith(`${location.origin}/user`) ? (tt('home_user_link') || '사용자 페이지') : href; hint.append(' ', a); }
    hint.hidden = false;
  }
  /** Google ID 토큰에 적힌 이메일(화면에 보이기만 한다 — 검증은 서버가 한다). 없거나 읽지 못하면 null. */
  const tokenEmail = (t) => { try { const p = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(String(t).split('.')[1].replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0)))); return typeof p.email === 'string' && p.email ? p.email : null; } catch { return null; } };
  /** Google 에서 토큰 없이 돌아왔다(래퍼): 사용자가 Google 화면에서 그만둔 것(error=access_denied)과 그 밖(설정 문제 등)을 나눠 말한다 —
   *  그만둔 사람에게 "Google 콘솔의 리디렉션 URI 를 확인하세요" 를 보이지 않는다(2026-12-02). */
  const googleFail = (error) => ({ reason: error === 'access_denied' ? 'google_cancelled' : 'google_denied', detail: error ?? null });
  const attrRecord = () => readAttrRecord({ fetch: window.fetch.bind(window), localStorage: window.localStorage });
  /** 계정 복구의 귀로(R-11, zk 스냅 화면 finishRecover 와 같다): 사용자 페이지 탭이 인증 창(등록 모드)을 다녀왔다 — 패스키로 salt → 등록 코드로
   *  등록(같은 계정·같은 auid 면 zkIdP 가 기존 슬롯을 돌려준다 — restored) → 결과를 남기고 사용자 화면으로. 결과·주소에 salt 는 없다. */
  async function finishRecover(back) {
    let out;
    // 복구는 등록 코드로만 한다 — 발급 코드로 돌아왔으면 코어·zkIdP 를 부르지 않고 멈춘다(대기분의 목적 대조가 먼저 거르지만, 목적을 남기지 않은 대기분 대비).
    if (back.purpose !== 'register') {
      out = { ok: false, restored: false, reason: 'recover_purpose_mismatch', detail: `돌아온 목적: ${back.purpose}` };
      try { sessionStorage.setItem(RECOVER_RESULT_KEY, JSON.stringify(out)); } catch { /* 결과를 못 남기면 화면이 상태로만 보인다 */ }
      location.replace('/');
      return;
    }
    step('계정 복구 중… (등록 증명에 수 초 걸린다)');
    try {
      const r = await core.withSalt(() => core.registerWithCode({ uid: back.uid, code: back.code, auid: back.auid, profile: back.req.profile ?? null, recordSalt: null }));
      if (r.status === 201) out = { ok: true, restored: r.body.restored === true, reason: null, detail: null };
      else { const f = regFail(r); out = { ok: false, restored: false, reason: f.reason, detail: f.detail }; }
    } catch (e) { out = { ok: false, restored: false, reason: e?.reason ?? 'internal', detail: e?.message ?? null }; }
    try { sessionStorage.setItem(RECOVER_RESULT_KEY, JSON.stringify(out)); } catch { /* 결과를 못 남기면 화면이 상태로만 보인다 */ }
    location.replace('/');
  }
  /** zkIdP 의 발급 정책(스펙 2026-11-19 passkey-proof-login L2) — 'key' 면 패스키 증명만으로 발급한다. 못 읽으면 'code' 로 본다(인증 창을 거치는 쪽이 안전하다). 창 하나에 한 번만 읽는다. */
  let issueAuthP = null;
  const issueAuthPolicy = () => (issueAuthP ??= (async () => {
    try { const k = await Promise.race([core.idp.publicKeys(), new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), 3000))]); return k?.status === 200 && k.body?.issueAuth === 'key' ? 'key' : 'code'; }
    catch { return 'code'; }
  })());
  /** 속성 변경(W5): 속성 도구 기록의 속성으로 맞춘다 — 이번 로그인이 새 속성의 C_u 를 받는다. 기록의 salt 가 이 등록과 다르면 실패(로그인하지 않는다). 기록이 없으면 그대로 통과. */
  async function syncAttrs(rec) {
    if (!rec?.profile) return null;
    const s = await core.syncProfileFromRecord({ recordSalt: rec.s_u ?? null, recordAuid: rec.auid ?? null, profile: rec.profile });   // 기록에는 salt 가 없다(2026-11-20) — auid 로 대조한다(옛 기록만 salt)
    if (s.status === 200) return null;
    step('속성 맞추기 실패 — 로그인하지 않는다.'); log(errText(s.status, s.body));
    return fail(s, 'login_failed');
  }
  /** passkey-web 의 로그인(mode3-authorize, 재승인 제외 — 스펙 W5, 계획 R-10). 처음 온 요청: (Google 이면 승인 전에 passkey_mode) → 승인 → 패스키 연결이 없으면
   *  passkey_setup_required → 미등록인데 속성 도구 기록이 없으면 attr_record_missing — 여기까지는 zkIdP 로 가지 않는다 → 대기 저장분을 두고 이 창이 zkIdP 인증 창
   *  (미등록이면 등록 모드)으로 간다. 돌아온 길(back): 등록 코드면 속성 도구 기록의 salt·속성으로 등록하고 함께 받은 발급 코드로, 발급 코드면 기록의 속성을
   *  맞춘 뒤 그 코드로 로그인한다(loginWith). salt 는 코어가 패스키에서 받는다 — 이 함수는 만지지 않는다. */
  async function authorizePasskey(req, evOrigin, back, { reply, loginWith }) {
    const attrMissing = () => {
      showHint('user_pk_attr_missing_hint', '이 브라우저의 속성 커밋먼트 도구에 기록이 없어 등록할 수 없습니다. 먼저 커밋먼트를 만드세요:', `${location.origin}/attr.html`);
      return reply({ ok: false, reason: 'attr_record_missing' }, { closeMs: 15_000 });
    };
    if (!back) {
      // Google 경로는 이 모드에 없다 — 승인 버튼을 띄우기 전에 거절한다(승인 뒤에 막으면 헛클릭 한 번, 2026-11-17 미뤄 둔 Minor).
      if (req.provider === 'google') { step('설치 없는 패스키 모드에서는 Google 로 로그인하지 않는다.'); return reply({ ok: false, reason: 'passkey_mode' }); }
      const st = await core.status();
      const registered = st.status === 200 ? Boolean(st.body?.registered) : true;   // 상태를 못 읽으면 등록된 것으로 보고 발급 창으로(zkIdP·코어가 다시 거른다)
      if (st.status === 200 && registered) renderAuthIdentity(st.body.provider ?? 'demo');
      if (config.popupConsent !== false) step('요청을 확인하고 승인하세요.');
      if (!(await waitDecision())) { step('동의 거절'); return reply({ ok: false, reason: 'user_denied' }); }
      const ps = await core.passkeyState();
      if (ps.status !== 200 || !ps.body?.credentialId) {
        showHint('user_pk_setup_hint', '이 브라우저에 연결된 패스키가 없습니다. 사용자 페이지에서 먼저 패스키를 설정하세요:', `${location.origin}/`);
        step('패스키 연결 없음 — zkIdP 로 가지 않는다.');
        return reply({ ok: false, reason: 'passkey_setup_required' }, { closeMs: 15_000 });
      }
      if (!registered && !(await attrRecord())) { step('속성 도구 기록 없음 — zkIdP 로 가지 않는다.'); return attrMissing(); }
      // 증명 로그인(스펙 2026-11-19 L1·L2): 등록된 지갑이고 zkIdP 정책이 key 면 인증 창(아이디·비밀번호)으로 가지 않는다 — 패스키 → π_IdP 가 본인 확인이다.
      if (st.status === 200 && registered && (await issueAuthPolicy()) === 'key') {
        const bad = await syncAttrs(await attrRecord());
        if (bad) return reply(bad);
        return loginWith({ authCode: null });
      }
      const nonce = Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');
      savePending(window.sessionStorage, { req, origin: evOrigin, nonce, at: Date.now(), purpose: registered ? 'issue' : 'register' });
      step(registered ? (tt('wallet_auth_to_idp') || 'zkIdP 로그인 페이지로 이동합니다…') : (tt('wallet_auth_to_idp_register') || 'zkIdP 에 처음 등록합니다 — zkIdP 로그인 페이지로 이동합니다…'));
      location.assign(idpAuthUrl({ ciaUrl: config.ciaUrl, walletOrigin: location.origin, nonce, purpose: registered ? 'issue' : 'register' }));
      return;
    }
    renderAuthIdentity('demo');
    const rec = await attrRecord();
    let authCode = back.code;
    if (back.purpose === 'register') {
      if (!rec) { step('속성 도구 기록 없음 — 등록하지 않는다.'); return attrMissing(); }
      step('zkIdP 에 등록하는 중… (등록 증명에 수 초 걸린다)');
      const r = await core.registerWithCode({ uid: back.uid, code: back.code, auid: back.auid, profile: rec.profile, recordSalt: rec.s_u ?? null, recordAuid: rec.auid ?? null });
      if (r.status !== 201) { step('등록 실패'); log(errText(r.status, r.body)); return reply(regFail(r)); }
      authCode = r.body.issue_code;   // CIA_ISSUE_AUTH=key 인 zkIdP 는 발급 코드를 주지 않는다(null) — 그러면 코드 없이 발급된다
      step('zkIdP 에 등록됨 — 이어서 로그인합니다.');
    } else {
      const bad = await syncAttrs(rec);
      if (bad) return reply(bad);
    }
    return loginWith({ authCode });
  }

  // ---- 패스키 가입(스펙 2026-11-20 passkey-google-signup §2): zkIdP 페이지의 "패스키로 로그인" 이 미등록 브라우저에서 Google 로 확인한 이메일로 계정을 만든다 ----
  /** zkIdP 가 패스키 가입을 열어 두었으면 그 OIDC 설정(clientId·signup.authorizeUrl·signup.redirectUri), 아니면 null. */
  async function signupConfig() {
    try {
      const k = await Promise.race([core.idp.publicKeys(), new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), 3000))]);
      const o = k?.status === 200 ? k.body?.oidc : null;
      return o?.enabled && typeof o.clientId === 'string' && typeof o.signup?.authorizeUrl === 'string' && typeof o.signup?.redirectUri === 'string' ? o : null;
    } catch { return null; }
  }
  /** 가입 창의 진행 줄(2026-11-20 화면 셀프 피드백 3·4): 보통 화면에도 보이는 한 줄 — 지금 무엇을 하는지 적는다. 경고 색의 안내(#authHint)와 다른 자리다. */
  const statusEl = () => { let e = $('authStatus'); if (!e) { e = document.createElement('p'); e.id = 'authStatus'; e.className = 'desc'; $('authHint').before(e); } return e; };
  // 증명 키 내려받기 진행(2026-11-29): 첫 로그인·"모두 지우기" 뒤에는 증명 키를 새로 받는다(수 초~수십 초) — 그동안 창이 멈춘 것처럼 보이지 않게 진행 줄 아래에 보인다
  window.addEventListener('mode3-zk-progress', ({ detail: p }) => {
    const el = $('authZk'); if (!el || !p) return;
    const pct = p.total ? Math.min(100, Math.floor((p.loaded * 100) / p.total)) : null;
    if (pct === 100) { el.hidden = true; return; }
    const text = tt('user_zk_loading', { name: p.name, pct: pct ?? '…' }) || `증명 키 받는 중 ${p.name} ${pct ?? '…'}%`;
    if (el.textContent !== text) el.textContent = text;
    el.hidden = false;
  });
  if (WRAP) document.title = tt('wrap_title_popup') || 'zkIdP — 승인 창';
  const say = (key, fallback) => { const e = statusEl(); e.replaceChildren(document.createTextNode(tt(key) || fallback)); e.hidden = false; step(fallback); };
  /** 진행 줄에 설명과 버튼 하나를 그리고 눌릴 때까지 기다린다(패스키 만들기는 사람이 누른 뒤에 한다). */
  // stop(2026-12-20 판정 S5): 참이면 "그만두기" 를 함께 둔다 — 누르면 false 로 끝난다(다시 하는 버튼은 true)
  const waitClick = (id, label, key, fallback, { stop = false } = {}) => new Promise((resolve) => {
    const e = statusEl(), b = document.createElement('button');
    b.type = 'button'; b.id = id; b.textContent = label;
    const s = stop ? (() => { const x = mkBtn('authWrapStopBtn', tt('user_wrap_stop_btn') || '그만두기', true); x.addEventListener('click', () => resolve(false), { once: true }); return x; })() : null;
    e.replaceChildren(document.createTextNode(tt(key) || fallback), document.createElement('br'), b, ...(s ? [' ', s] : [])); e.hidden = false;
    b.addEventListener('click', () => resolve(true), { once: true });
  });
  /** 1단계: (패스키가 없으면 만들고) 패스키 → uid 예약 → 등록·로그인 증명 → 공개값을 남기고 Google 로 간다. 실패는 zkIdP 페이지에 사유로 돌려준다. */
  async function startSignup(req, evOrigin, oidcCfg, reply) {
    let salt = null;
    signupMode = true; renderAuthTitle();
    const ps = await core.passkeyState();
    if (ps.status !== 200 || !ps.body?.credentialId) {
      if (typeof passkey?.create !== 'function') { step('패스키 연결 없음'); return reply({ ok: false, reason: 'passkey_setup_required' }); }
      await waitClick('authSignupPasskeyBtn', tt('user_signup_make_passkey') || '패스키 만들고 계정 만들기', 'user_signup_intro_new', '이 브라우저는 아직 zkIdP 계정에 연결돼 있지 않습니다. 패스키를 만들고, Google 로 이메일을 한 번 확인해 계정을 만듭니다.');
      say('user_signup_making_passkey', '패스키를 만드는 중입니다 — 브라우저의 패스키 창을 확인하세요.');
      let made;
      try { made = await passkey.create({}); } catch (e) { step('패스키 만들기 실패'); log(e?.message ?? String(e)); return reply({ ok: false, reason: e?.reason ?? 'passkey_cancelled', detail: e?.message ?? null }); }
      const c = await core.passkeyConnect({ credentialId: made.credentialId, s_u: made.s_u, info: made.info ?? null });
      if (c.status !== 200) { step('패스키 연결 실패'); log(errText(c.status, c.body)); return reply(fail(c, 'passkey_setup_failed')); }
      salt = made.s_u;   // 방금 만든 패스키의 값 — 바로 아래에서 다시 묻지 않는다(창의 메모리에만 있다)
    }
    say('user_signup_preparing', '계정을 만들 준비 중입니다 — 패스키를 확인하고 증명을 만듭니다(수 초 걸립니다).');
    const p = await withUnlock(() => core.signupPrepare({ loginNonce: req.nonce, salt }));
    if (p.cancelled) { step('잠금 해제 취소'); return reply({ ok: false, reason: 'user_denied' }); }
    if (p.status !== 200) { step('가입 준비 실패'); log(errText(p.status, p.body)); return reply(fail(p, 'signup_failed')); }
    const { url, state } = googleSignupUrl({ authorizeUrl: oidcCfg.signup.authorizeUrl, clientId: oidcCfg.clientId, redirectUri: oidcCfg.signup.redirectUri, nonce: p.body.googleNonce, walletOrigin: location.origin });
    // 남기는 것은 공개값뿐이다(uid·증명·state·시각) — salt 는 없다. Google 에서 돌아온 이 창만 읽는다(이 오리진·이 창의 sessionStorage).
    saveSignupPending(window.sessionStorage, { state, at: Date.now(), idpOrigin: evOrigin, loginNonce: req.nonce, uid: p.body.uid, reg: p.body.reg, login: p.body.login });
    say('user_signup_to_google', 'Google 로 이동합니다 — 계정을 고르면 그 이메일로 zkIdP 계정을 만듭니다.');
    location.assign(url);
  }
  /** 2단계(Google 에서 돌아온 길): 토큰과 남겨 둔 증명으로 가입+등록 → 미리 만든 zkIdP 로그인 증명을 zkIdP 페이지에 돌려준다. 그 Google 계정의 계정이 이미 있으면
   *  같은 패스키로 복구한다(패스키 한 번 더). zkIdP 페이지와의 연결(opener)이 끊겼으면 가입만 끝내고 다시 누르라고 안내한다. */
  async function finishSignup({ pend, idToken, error }) {
    lastReq = { type: 'mode3-idp-login' }; idpLoginOk = true; signupMode = true; renderAuthTitle();
    let idpOrigin = null;
    try { idpOrigin = new URL(config.ciaUrl).origin; } catch { /* 설정이 망가졌으면 아무에게도 답하지 않는다 */ }
    // 결과는 가기 전에 대조를 통과한 zkIdP 오리진에만 돌려준다
    const canReply = Boolean(window.opener) && Boolean(pend) && idpOrigin !== null && pend.idpOrigin === idpOrigin;
    const done = (result, fallbackKey, fallbackText) => {
      if (canReply) {
        try { window.opener.postMessage({ type: 'mode3-idp-login-result', r_s: null, result }, idpOrigin); } catch (e) { log(`결과 전송 실패: ${e.message}`); }
        if (result.ok) setTimeout(() => window.close(), 200); else closeAfterReading(3000);
      } else showHint(fallbackKey, fallbackText, null);
    };
    if (!pend) { step('Google 확인 결과를 이어받지 못했다.'); return showHint('user_signup_resume_failed', 'Google 확인 결과를 이어받지 못했습니다 — zkIdP 페이지에서 "패스키로 로그인" 을 다시 누르세요.', null); }
    if (!idToken) { step('Google 확인이 끝나지 않았다.'); log(String(error ?? '')); return done({ ok: false, reason: 'google_denied', detail: error ?? null }, 'user_signup_google_denied', 'Google 확인이 끝나지 않았습니다 — zkIdP 페이지에서 다시 시도하세요.'); }
    try {
      say('user_signup_creating', 'Google 확인이 끝났습니다 — zkIdP 에 계정을 만드는 중입니다.');
      let r = await core.signupFinish({ idToken, uid: pend.uid, reg: pend.reg });
      let login = pend.login ?? null;
      if (r.status === 409 && r.body?.reason === 'signup_exists' && /^[0-9]+$/.test(String(r.body?.cia?.uid ?? ''))) {
        // 이 Google 계정의 zkIdP 계정이 이미 있다 — 같은 패스키면 그 계정으로 잇는다. 그 uid 로 증명을 다시 만들어야 해서 패스키를 한 번 더 묻는다(G7).
        say('user_signup_restore', '이 Google 계정의 zkIdP 계정이 이미 있습니다 — 같은 패스키인지 확인합니다(패스키를 한 번 더 묻습니다).');
        const uid0 = String(r.body.cia.uid);
        const x = await withUnlock(() => core.withSalt(async () => {
          const rr = await core.signupRestore({ idToken, uid: uid0, n: pend.reg.n });
          if (rr.status !== 201) return rr;
          if (!pend.loginNonce) return { status: 201, body: { ...rr.body, login: null } };
          const lp = await core.idpLoginProof({ nonce: pend.loginNonce });
          return lp.status === 200 ? { status: 201, body: { ...rr.body, login: lp.body } } : lp;
        }));
        if (x.cancelled) { step('잠금 해제 취소'); return done({ ok: false, reason: 'user_denied' }, null, '가입을 끝내지 못했습니다.'); }
        r = x; login = x.status === 201 ? x.body.login : null;
      }
      if (r.status !== 201) { step('가입 실패'); log(errText(r.status, r.body)); return done(regFail(r), null, `가입을 끝내지 못했습니다 — ${Demo.reason(r.body?.cia?.reason ?? r.body?.reason)?.title ?? (r.body?.cia?.reason ?? r.body?.reason ?? `HTTP ${r.status}`)}`); }
      say('user_signup_done', `계정을 만들었습니다${r.body?.email ? ` (${r.body.email})` : ''} — 로그인합니다.`);
      if (canReply && login) return done({ ok: true, ...login });   // uid·nonce·π_IdP 필드뿐 — 비밀은 없다
      showHint('user_signup_done_retry', '계정을 만들었습니다 — zkIdP 페이지에서 "패스키로 로그인" 을 다시 누르세요.', null);
      if (canReply) done({ ok: false, reason: 'login_challenge_expired' });
    } catch (e) { step('오류'); log(e?.message ?? String(e)); done({ ok: false, reason: e?.reason ?? 'internal', detail: e?.message ?? null }, null, '가입을 끝내지 못했습니다.'); }
  }
  // Google 에서 돌아온 길(/?authorize=1#google_back=1&state=…&id_token=…) — 중계 화면이 이 창으로 넘겼다. 토큰이 주소창·히스토리에 남지 않게 조각부터 지운다.
  // 준비 신호(ready)를 다시 보내지 않는다 — 보내면 zkIdP 페이지가 같은 요청을 한 번 더 보낸다.
  // ---- 래퍼 로그인(스펙 2026-11-20 zkwrapper §2.2): 서비스 확인 → 요청 키 → Google(계정 선택) → 돌아옴 → 패스키 한 번 → 발급·π_RP → 서비스에 결과 ----
  const wrapperConfig = () => wrapperOidc(core);   // 발급 서버의 래퍼용 Google 설정, 없으면 null(idp_return.js — /user 의 출발도 같은 것을 쓴다)
  /** 로그인·복구 로그인의 성공 본문에서 서비스로 갈 것만 남긴다 — 창 안에서만 쓰는 값(userCredIssued·attrsChanged·restoredAttr)은 뺀다.
   *  보관 사본으로 속성을 맞췄으면(스펙 profile-vault R4) 이 브라우저의 속성 기록(/user "내 속성" 카드가 읽는다)도 그 값으로 — 속성이 빈 사본이면 기록을 지운다. */
  const toService = (body) => {
    const { userCredIssued, attrsChanged, restoredAttr, attrApplied, ...toRp } = body;
    // attrApplied: 이 로그인이 이 브라우저의 속성 기록대로 갔고 그 값이 서버의 사본에 실렸다 — "내 속성" 의 상태 줄이 "반영됨" 이 된다
    try { if (restoredAttr) writeAttrRecord(localStorage, restoredAttr.record ?? null, restoredAttr.at, 'applied'); else if (attrApplied) markAttrApplied(localStorage); } catch { /* 기록을 못 써도 로그인은 끝났다 */ }
    return toRp;
  };
  const loginBodyOf = (req) => ({
    arid: req.arid, origin: req.origin, cert_s: req.cert_s, pk_trace: req.pk_trace, r_s: req.r_s, r_rp: req.r_rp,
    allowAgent: req.allowAgent === '1' || req.allowAgent === true ? '1' : '0',
    factoryAddress: req.factoryAddress ?? null, disclose: req.disclose ?? null, set: req.set ?? null,   // 2026-12-25: attrGateAddress 는 싣지 않는다(AttrGate 를 없앴다) — disclose·set 은 로그인 조건이다
  });
  /** zkLogin 방식의 요청에서 코어로 가는 칸(스펙 2026-12-13 §6) — pk_trace 는 서비스 인증서가 덮는 값이라 그 확인에 필요하다. */
  const zklBodyOf = (req) => ({ arid: req.arid, origin: req.origin, cert_s: req.cert_s, pk_trace: req.pk_trace, r_s: req.r_s });
  /** 1단계(서비스가 연 창): 서비스 인증서를 먼저 확인하고(틀린 서비스 때문에 Google 을 다녀오지 않게) 요청 키를 만든 뒤 Google 로 간다. 패스키·속성 조건은 아직 보지 않는다.
   *  zkLogin 방식(mode3-zkl)도 같은 걸음이다 — 확인은 core.zklPrecheck(형식·이 브라우저의 zkIdP 계정·인증서)이고, 계정이 없으면 Google·패스키 없이 안내만 한다(D5). 속성 조건은 없다. */
  async function authorizeWrapper(req, evOrigin, { reply }) {
    const zkl = req.type === 'mode3-zkl';
    const cfg = await wrapperConfig();
    if (!cfg) { step('zkIdP 설정을 읽지 못했다.'); return reply({ ok: false, reason: 'wrapper_disabled' }); }
    say('user_wrap_checking', '서비스를 확인하는 중입니다…');
    const pre = zkl ? await core.zklPrecheck(zklBodyOf(req), { verifiedOrigin: evOrigin })
      : await core.precheck({ arid: req.arid, origin: req.origin, cert_s: req.cert_s, pk_trace: req.pk_trace, factoryAddress: req.factoryAddress ?? null });
    // 2026-12-13(Task 4 화면 확인): 안내가 15초 보이는 동안 위의 "서비스를 확인하는 중입니다…" 가 남아 아직 확인 중처럼 읽혔다 — 진행 줄을 내리고 안내만
    if (zkl && pre.body?.reason === 'zkl_no_account') { step('zkIdP 계정 없음 — Google 로 가지 않는다.'); statusEl().hidden = true; showHint(null, whyOf(pre), null); return reply(fail(pre, 'zkl_no_account'), { closeMs: 15_000 }); }
    if (pre.status !== 200) { step('서비스 확인 실패'); log(errText(pre.status, pre.body)); return reply(fail(pre, 'precheck_failed')); }
    // 속성 조건은 여기서 보지 않는다(2026-12-18 사용자 결정 — zkONE·zkTWO 가 같은 순서: Google → 패스키 → 조건 증명). 그전(2026-11-24~12-17)에는 여기서 Google·패스키보다 먼저 멈추고
    // "내 속성" 저장을 기다렸다. 이제 조건을 증명할 수 없으면(속성이 비어 있든 맞지 않든) 돌아온 창의 로그인이 한 가지 실패로 끝난다(finishWrapper).
    if (config.popupConsent !== false) step('요청을 확인하고 승인하세요.');
    if (!(await waitDecision())) { step('동의 거절'); return reply({ ok: false, reason: 'user_denied' }); }
    const b = await core.wrapperBegin();
    if (b.status !== 200) { step('로그인 준비 실패'); log(errText(b.status, b.body)); return reply(fail(b, 'login_failed')); }
    const { url, state } = googleAuthUrl({ authorizeUrl: cfg.authorizeUrl, clientId: cfg.clientId, redirectUri: cfg.redirectUri, nonce: b.body.googleNonce, walletOrigin: location.origin, loginHint: await wrapperLoginHint(core) });   // 아는 계정이면 Google 이 고르기 화면 없이 돌아온다
    // 남기는 것은 서비스 요청(공개값)·발신 오리진·state·시각뿐이다. Google 에서 돌아온 이 창만 읽는다(이 오리진·이 창의 sessionStorage).
    saveWrapperPending(window.sessionStorage, { state, at: Date.now(), req, origin: evOrigin });
    say('user_wrap_to_google', 'Google 로 이동합니다 — 확인이 끝나면 돌아와 패스키로 로그인합니다.');
    location.assign(url);
  }
  // ---- /user 에서 Google 을 다녀온 동작의 귀로(래퍼 방식) — 종류마다 일을 끝내고 결과를 한 키에 { trip, … } 로 남긴 뒤 /user 로 돌아간다(2026-11-28 한 벌로 합침). ----
  // 규칙: 계정 폐기는 패스키를 묻지 않고, 붙이는 일(백업·로그인 계정)은 돌아온 화면의 버튼으로 패스키를 한 번 확인한다. 결과·주소에 토큰은 남지 않는다.
  // 2026-12-07(스펙 no-rcl §8): 세션 끝내기는 이 왕복을 쓰지 않는다 — /user 가 패스키로 세션 키를 꺼내 서명하고 서비스가 PPID 계정에 기록한다(ui.js endSession).
  // 종류는 trip 칸에 싣는다(백업의 결과에는 kind — passkey·code — 가 따로 있다)
  const finishTrip = (trip, out) => { try { sessionStorage.setItem(WRAP_RESULT_KEY, JSON.stringify({ ...out, trip })); } catch { /* 결과를 못 남기면 /user 가 지금 상태로만 보인다 */ } location.replace('/user'); };
  /** /user 의 "내 계정 폐기" 귀로(2026-11-24 스펙 home-and-account-recovery 2부): 그 토큰으로 계정 폐기를 요청하고 결과를 남긴 뒤 /user 로 돌아간다.
   *  패스키는 묻지 않는다. 결과·주소에 토큰은 남지 않는다. */
  async function finishWrapperAccount({ idToken, error }) {
    let out;
    fixedTitle = ['user_trip_account_title', '내 계정 폐기']; renderAuthTitle(); say('user_trip_working', 'Google 확인을 마쳤습니다 — 처리하는 중입니다…');   // 돌아와 처리하는 동안 보이는 화면 — 기본 글자("요청을 기다리는 중")가 남지 않게
    step('계정 폐기 요청 중…');
    try {
      if (!idToken) out = { ok: false, ...googleFail(error) };
      else {
        const r = await core.wrapperRevokeAccount({ idToken });
        out = r.status === 200 ? { ok: true, sessions: r.body.sessions ?? 0, rpNotified: r.body.rpNotified ?? 0, ...(r.body.unpublished ? { unpublished: true } : {}) }
          : failOut(r);
      }
    } catch (e) { out = { ok: false, reason: e?.reason ?? 'internal', detail: e?.message ?? null }; }
    finishTrip('account', out);
  }
  /** /user 잠금 카드의 "Google 로 확인하고 패스키 연결" 귀로(2026-12-21 사용자 결정 ①): zkIdP 에 이 Google 계정의 계정이 있는지만 묻고(토큰·요청 키를 쓰지 않는다 — 승인 창의
   *  connectPasskey 앞의 물음과 같다) 답(공개값 exists·backup·disabled)을 남긴 뒤 /user 로 돌아간다. 패스키는 /user 가 묻는다(그 화면을 그 패스키로 열어야 해서). 토큰은 남기지 않는다. */
  async function finishWrapperPkConnect({ idToken, error }) {
    let out;
    fixedTitle = ['user_trip_pk_title', '패스키 연결']; renderAuthTitle(); say('user_trip_working', 'Google 확인을 마쳤습니다 — 처리하는 중입니다…');
    step('계정 확인 중…');
    try {
      if (!idToken) out = { ok: false, ...googleFail(error) };
      else {
        const r = await core.wrapperHasAccount({ idToken });
        // 묻기만 하는 읽기다 — 상한을 넘겨도(cia_unconfirmed) "처리됐을 수 있다" 가 아니라 닿지 못한 것으로 말한다
        out = r.status === 200 ? { ok: true, exists: r.body.exists === true, backup: r.body.backup === true, disabled: r.body.disabled === true, email: tokenEmail(idToken) }   // email: 잠금 카드가 "어느 계정으로 확인됐는지" 를 보인다(T1 보완 — 토큰은 남기지 않는다)
          : r.body?.reason === 'cia_unconfirmed' ? { ok: false, reason: 'cia_unavailable', detail: r.body?.detail ?? null } : failOut(r);
      }
    } catch (e) { out = { ok: false, reason: e?.reason ?? 'internal', detail: e?.message ?? null }; }
    finishTrip('pk', out);
  }
  // ---- salt 봉투(계획 2026-11-24 salt-envelope Task 5): /user 의 백업 더하기·지우기 귀로, 승인 창의 패스키 분실 복구 화면 ----
  // 패스키는 클릭 한 번에 한 번만 묻는다 — 사용자 동작이 있어야 WebAuthn 을 여는 브라우저 대비 [m11]. salt·PRF·복구 코드는 화면 메모리에만 있고 끝나면 지운다.
  /** 진행 줄(#authStatus)을 nodes 로 다시 그린다 — 문자열은 글자, null 은 건너뛴다. */
  const drawStatus = (...nodes) => { const e = statusEl(); e.replaceChildren(...nodes.filter((n) => n !== null && n !== undefined).map((n) => (typeof n === 'string' ? document.createTextNode(n) : n))); e.hidden = false; return e; };
  /** 앞 시도가 왜 안 됐는지 한 줄(굵게) — 없으면 null. */
  const noteEl = (note) => { if (!note) return null; const p = document.createElement('span'); const b = document.createElement('strong'); b.textContent = note; p.append(document.createElement('br'), b); return p; };
  const mkBtn = (id, label, ghost = false) => { const b = document.createElement('button'); b.type = 'button'; if (id) b.id = id; b.textContent = label; if (ghost) b.className = 'btn-ghost'; return b; };
  /** 설명·앞 시도의 실패·버튼 하나를 그리고 눌릴 때까지 기다린다. */
  // 그만두는 길(2026-11-29): 이 화면은 /user 탭이 바뀐 것이라 상단 바가 없다 — 버튼 옆에 /user 로 돌아가는 링크를 둔다(아무것도 바뀌지 않는다, 요청 키는 10분 뒤 사라진다)
  const backLink = () => { const a = document.createElement('a'); a.href = '/user'; a.id = 'authBackLink'; a.textContent = tt('user_trip_back') || '그만두고 사용자 페이지로'; return a; };
  const clickOnce = (btn, intro, note = null) => new Promise((resolve) => { drawStatus(intro, noteEl(note), document.createElement('br'), btn, backLink()); btn.addEventListener('click', () => resolve(), { once: true }); });
  /** 사유 한 줄(제목 — 조치). */
  const whyOf = (r) => { const x = Demo.reason(r.body?.reason); return x?.title ? [x.title, x.action].filter(Boolean).join(' — ') : (r.body?.reason ?? `HTTP ${r.status}`); };
  /** 보내기 전에 멈춘 실패(패스키 창 취소·같은 인증기·코드 오타) — 코어가 요청 키를 남겼으니 같은 화면에서 다시 한다. */
  const keptKey = (r) => typeof r.body?.reason === 'string' && (r.body.reason.startsWith('passkey_') || r.body.reason.startsWith('recovery_code_'));
  const backupCountOf = (list) => (Array.isArray(list) ? list.filter((e) => e?.kind === 'passkey' || e?.kind === 'code').length : 0);
  const failOut = (r) => ({ ok: false, reason: r.body?.reason ?? (r.status === 404 ? 'unknown_account' : 'internal'), detail: r.body?.detail ?? r.body?.error ?? null });
  /** 백업 더하기 귀로(/user 의 "백업 패스키 더하기"·"복구 코드 만들기"): /user 탭이 Google 을 다녀왔다(1회용 요청 키에 묶인 토큰).
   *  백업 패스키: ① 지금 패스키로 확인(salt — withSalt 범위의 메모) → ② 백업 패스키 만들기(코어가 지금 패스키·아는 백업을 빼고 만든다 [I7]).
   *  복구 코드: 여기서 만들어 한 번 보이고(Google 로 가기 전에 만들지 않는다 — sessionStorage 에 남지 않게), 적었다고 하면 지우고 다시 입력받는다. 저장을 누를 때 지금 패스키로 확인한다.
   *  보내기 전의 실패는 이 자리에서 다시, 보낸 뒤에는 결과(공개값)를 남기고 /user 로 간다. */
  async function finishWrapperBackupAdd({ pend, idToken, error }) {
    const kind = pend.req.kind === 'code' ? 'code' : 'passkey';
    fixedTitle = kind === 'code' ? ['user_backup_code_title', '복구 코드 만들기'] : ['user_backup_passkey_title', '백업 패스키 더하기'];
    renderAuthTitle();
    const finish = (out) => finishTrip('backup', { op: 'add', kind, ...out });
    const done = (r) => finish(r.status === 200 ? { ok: true, n: backupCountOf(r.body?.envelopes) } : failOut(r));
    if (!idToken) return finish({ ok: false, ...googleFail(error) });
    try {
      if (kind === 'passkey') {
        let note = null;
        for (;;) {
          await clickOnce(mkBtn('authBackupConfirmBtn', tt('user_backup_confirm_btn') || '① 지금 패스키로 확인'), tt('user_backup_passkey_intro') || 'Google 확인이 끝났습니다. 두 번 누릅니다 — ① 지금 패스키로 본인 확인, ② 백업 패스키 만들기.', note);
          say('user_backup_confirming', '지금 패스키를 확인하는 중입니다 — 브라우저의 패스키 창을 확인하세요.');
          const r = await core.withSalt(async () => {
            const a = await core.passkeyAuid();
            if (a.status !== 200) return a;
            let n2 = null;
            for (;;) {
              await clickOnce(mkBtn('authBackupCreateBtn', tt('user_backup_create_btn') || '② 백업 패스키 만들기'), tt('user_backup_create_intro') || '확인했습니다. 이제 백업 패스키를 만드세요 — 다른 기기나 보안 키를 고릅니다.', n2);
              say('user_backup_creating', '백업 패스키를 만드는 중입니다 — 브라우저의 패스키 창에서 다른 기기나 보안 키를 고르세요.');
              const x = await core.wrapperEnvelopeAdd({ idToken, kind: 'passkey' });
              if (x.status === 200 || !keptKey(x)) return x;
              n2 = whyOf(x);
            }
          });
          if (r.status === 200 || !keptKey(r)) return done(r);
          note = whyOf(r);
        }
      }
      const code = newRecoveryCode();
      const canon = (v) => String(v ?? '').toUpperCase().replace(/[-\s]/g, '').replace(/[IL]/g, '1').replace(/O/g, '0');
      const input = document.createElement('input'); input.id = 'authBackupCodeInput'; input.autocomplete = 'off'; input.spellcheck = false; input.size = 36;
      let show = true, note = null;
      for (;;) {
        if (show) {
          const c = document.createElement('code'); c.id = 'authBackupCode'; c.style.cssText = 'font-size:1.15em;user-select:all;word-break:break-all'; c.textContent = code;
          const ok = mkBtn('authBackupCodeWrittenBtn', tt('user_backup_code_written_btn') || '적었습니다');
          await new Promise((resolve) => { drawStatus(tt('user_backup_code_intro') || '아래 복구 코드를 안전한 곳에 적으세요.', document.createElement('br'), c, document.createElement('br'), ok); ok.addEventListener('click', () => resolve(), { once: true }); });
          c.textContent = '';
          show = false;
        }
        const save = mkBtn('authBackupCodeSaveBtn', tt('user_backup_code_save_btn') || '확인하고 저장'), again = mkBtn('authBackupCodeAgainBtn', tt('user_backup_code_again_btn') || '코드 다시 보기', true);
        const act = await new Promise((resolve) => {
          drawStatus(tt('user_backup_code_retype') || '적은 코드를 그대로 다시 입력하세요.', noteEl(note), document.createElement('br'), input, ' ', save, ' ', again);
          save.addEventListener('click', () => resolve('save'), { once: true });
          again.addEventListener('click', () => resolve('again'), { once: true });
          input.focus();
        });
        if (act === 'again') { show = true; note = null; continue; }
        if (canon(input.value) !== canon(code)) { note = tt('user_backup_code_mismatch') || '입력한 코드가 보여 드린 코드와 다릅니다 — 다시 확인하세요.'; continue; }
        say('user_backup_saving', '백업을 저장하는 중입니다 — 지금 패스키로 한 번 확인합니다.');
        const r = await core.wrapperEnvelopeAdd({ idToken, kind: 'code', code });
        if (r.status === 200 || !keptKey(r)) { input.value = ''; return done(r); }
        note = whyOf(r);
      }
    } catch (e) { finish({ ok: false, reason: e?.reason ?? 'internal', detail: e?.message ?? null }); }
  }
  /** 백업 지우기 귀로: 그 토큰과 지금 패스키로 봉투 하나를 지우고 결과를 남긴 뒤 /user 로. 지우기도 붙이는 일의 규칙(R1 — Google + 패스키)을 따른다: 그 salt 의 연결 열쇠로 요청에 서명해야 해서(Google 계정만으로는
   *  지우지 못하게) 지금 패스키를 한 번 묻는다 — 버튼을 누를 때(클릭 한 번에 WebAuthn 한 번). 창을 취소하면 그 자리에서 다시. 이미 그 백업으로 복구한 기기는 자기 사본으로 계속 된다 [m6]. */
  async function finishWrapperBackupRemove({ pend, idToken, error }) {
    const kind = pend.req.kind === 'passkey' || pend.req.kind === 'code' ? pend.req.kind : null;
    fixedTitle = ['user_backup_remove_title', '백업 지우기'];
    renderAuthTitle();
    const finish = (out) => finishTrip('backup', { op: 'remove', kind, ...out });
    if (!idToken) return finish({ ok: false, ...googleFail(error) });
    try {
      let note = null;
      for (;;) {
        await clickOnce(mkBtn('authBackupRemoveBtn', tt('user_backup_remove_confirm_btn') || '지금 패스키로 확인하고 지우기'), tt('user_backup_remove_intro') || 'Google 확인이 끝났습니다. 지금 패스키로 한 번 확인하면 이 백업을 지웁니다.', note);
        say('user_backup_removing', '백업을 지우는 중입니다 — 브라우저의 패스키 창을 확인하세요.');
        const r = await core.wrapperEnvelopeRemove({ idToken, id: pend.req.id });
        if (r.status === 200) return finish({ ok: true, n: backupCountOf(r.body?.envelopes) });
        if (!keptKey(r)) return finish(failOut(r));
        note = whyOf(r);
      }
    } catch (e) { finish({ ok: false, reason: e?.reason ?? 'internal', detail: e?.message ?? null }); }
  }
  // ---- 한 신원에 Google 계정 여럿(스펙 2026-11-26 identity-multi-login M3·M5): /user "로그인 계정" 의 더하기(Google 두 번)·떼기 귀로 ----
  const finishLink = (out) => finishTrip('link', out);
  /** 더하기 1/2 의 귀로: 지금 계정 확인이 끝났다 — 서버에 알리고(패스키 몫은 /user 에서 누른 자리에서 미리 서명해 뒀다. 그것을 못 쓰면 버튼·패스키 한 번), 더할 계정을 고르러 Google 에 다시 간다. */
  async function finishWrapperLinkBegin({ pend, idToken, error }) {
    fixedTitle = ['user_logins_add_title', 'Google 계정 더하기'];
    renderAuthTitle();
    if (!idToken) return finishLink({ op: 'add', ok: false, ...googleFail(error) });
    try {
      // 패스키 몫은 /user 에서 누른 자리에서 끝났다(pend.req.pre — 코어가 그 서명을 들고 있다): 버튼 없이 이어 간다. 그 서명을 못 쓰게 됐을 때만 여기서 버튼과 패스키로 다시 한다.
      let note = null, direct = pend?.req?.pre === true;
      for (;;) {
        if (!direct) await clickOnce(mkBtn('authLinkBeginBtn', tt('user_logins_add_confirm_btn') || '패스키로 확인하고 계속'), tt('user_logins_add_intro') || '지금 계정의 Google 확인이 끝났습니다. 패스키로 한 번 확인하면, 이어서 더할 Google 계정을 고릅니다.', note);
        say(direct ? 'user_trip_working' : 'user_logins_adding', direct ? '처리하는 중입니다…' : '확인 중입니다 — 브라우저의 패스키 창을 확인하세요.');
        const first = direct; direct = false;
        const r = await core.wrapperLinkBegin({ idToken, ...(first ? { preOnly: true } : {}) });
        if (first && r.body?.reason === 'presign_missing') continue;   // 미리 한 서명을 쓸 수 없다 — 버튼으로(패스키는 그 클릭에서 묻는다)
        if (r.status === 200) {
          const o = await wrapperConfig();
          if (!o) return finishLink({ op: 'add', ok: false, reason: 'wrapper_disabled' });
          const { url, state } = googleAuthUrl({ authorizeUrl: o.authorizeUrl, clientId: o.clientId, redirectUri: o.redirectUri, nonce: r.body.googleNonce, walletOrigin: location.origin, select: true });   // 더할 계정을 골라야 하는 자리 — 여기만 고르기 화면을 띄운다
          saveWrapperPending(window.sessionStorage, { state, at: Date.now(), req: { type: 'mode3-link-finish' }, origin: location.origin });
          say('user_logins_add_next', '이제 더할 Google 계정을 고릅니다 — Google 로 이동합니다.');
          location.assign(url);
          return;
        }
        if (!keptKey(r)) return finishLink({ op: 'add', ...failOut(r) });
        note = whyOf(r);
      }
    } catch (e) { finishLink({ op: 'add', ok: false, reason: e?.reason ?? 'internal', detail: e?.message ?? null }); }
  }
  /** 더하기 2/2 의 귀로: 더할 계정의 토큰으로 연결을 끝낸다. 패스키는 묻지 않는다. */
  async function finishWrapperLinkFinish({ idToken, error }) {
    fixedTitle = ['user_logins_add_title', 'Google 계정 더하기'];
    renderAuthTitle();
    if (!idToken) return finishLink({ op: 'add', ok: false, ...googleFail(error) });
    say('user_logins_add_finishing', '계정을 연결하는 중입니다…');
    try {
      const r = await core.wrapperLinkFinish({ idToken });
      finishLink(r.status === 200 ? { op: 'add', ok: true, n: r.body.logins.length, email: r.body.logins.at(-1)?.email ?? null } : { op: 'add', ...failOut(r) });
    } catch (e) { finishLink({ op: 'add', ok: false, reason: e?.reason ?? 'internal', detail: e?.message ?? null }); }
  }
  /** 떼기의 귀로: Google 확인이 끝났다 — 패스키 한 번(버튼) 뒤 그 계정을 뗀다. */
  async function finishWrapperLinkRemove({ pend, idToken, error }) {
    fixedTitle = ['user_logins_remove_title', 'Google 계정 떼기'];
    renderAuthTitle();
    if (!idToken) return finishLink({ op: 'remove', ok: false, ...googleFail(error) });
    try {
      let note = null, direct = pend?.req?.pre === true;
      for (;;) {
        if (!direct) await clickOnce(mkBtn('authLinkRemoveBtn', tt('user_logins_remove_confirm_btn') || '패스키로 확인하고 떼기'), tt('user_logins_remove_intro') || 'Google 확인이 끝났습니다. 패스키로 한 번 확인하면 그 계정을 뗍니다.', note);
        say(direct ? 'user_trip_working' : 'user_logins_removing', direct ? '처리하는 중입니다…' : '떼는 중입니다 — 브라우저의 패스키 창을 확인하세요.');
        const first = direct; direct = false;
        const r = await core.wrapperLinkRemove({ idToken, uid: pend.req.uid, ...(first ? { preOnly: true } : {}) });
        if (first && r.body?.reason === 'presign_missing') continue;
        if (r.status === 200) return finishLink({ op: 'remove', ok: true, n: r.body.logins.length });
        if (!keptKey(r)) return finishLink({ op: 'remove', ...failOut(r) });
        note = whyOf(r);
      }
    } catch (e) { finishLink({ op: 'remove', ok: false, reason: e?.reason ?? 'internal', detail: e?.message ?? null }); }
  }
  // 복구 화면에서 다시 해 볼 수 있는 실패 — 코어가 요청 키를 남긴다(그 밖은 서비스에서 처음부터: 발급이 받아들여진 뒤의 실패·토큰을 썼다·계정 폐기·10분이 지났다).
  const RECOVER_AGAIN = new Set(['recovery_code_typo', 'recovery_code_format', 'envelope_open_failed', 'envelope_credential_mismatch', 'recover_auid_mismatch', 'envelope_unknown']);
  /** 패스키 분실 복구 화면: 발급이 409 auid_pinned(이 Google 계정은 다른 salt 에 묶였다)이고 이 계정에 백업이 있다. 봉투마다 버튼 —
   *  백업 패스키(그 credential 로 좁힌 확인 한 번)·복구 코드(입력칸 #authRecoverCode — 코드 봉투가 여럿이면 차례로 열어 본다). 실패하면 이 자리에서 다시
   *  (요청 키는 Google 확인 뒤 10분 동안 남는다 [m2]). 코드는 입력칸에서만 읽고 끝나면 지운다. 돌려주는 값은 wrapperLoginRecover 의 마지막 응답. */
  async function recoverWrapper({ req, pend, idToken, envelopes }) {
    const opts = { idToken, verifiedOrigin: pend.origin, serviceName: cleanServiceName(req.serviceName) || null, policy: req.policy ?? null };
    const keys = envelopes.filter((e) => e.kind === 'passkey' || e.kind === 'device');
    const codes = envelopes.filter((e) => e.kind === 'code');
    const input = document.createElement('input'); input.id = 'authRecoverCode'; input.autocomplete = 'off'; input.spellcheck = false; input.size = 36;
    const go = mkBtn('authRecoverCodeBtn', tt('user_recover_code_go') || '복구');
    const row = document.createElement('p'); row.id = 'authRecoverCodeRow'; row.hidden = true;
    const lab = document.createElement('label'); lab.append(document.createTextNode(`${tt('user_recover_code_label') || '복구 코드'} `), input);
    // 이 카드의 결과 칸(2026-12-19 L4 — 점검 B#6 나머지): 빈 칸으로 "복구" 를 누르면 여기에 까닭 — 그전에는 아무 일도 없었다. 칸에서 엔터는 "복구" 와 같다
    const codeNote = document.createElement('span'); codeNote.id = 'authRecoverCodeNote'; codeNote.setAttribute('role', 'status');
    row.append(lab, ' ', go, document.createElement('br'), codeNote);
    input.addEventListener('keydown', (ev) => { if (ev.key === 'Enter' && !ev.isComposing) { ev.preventDefault(); go.click(); } });
    input.addEventListener('input', () => { codeNote.textContent = ''; });
    let note = null, failures = 0;   // failures: 다시 할 수 있는 실패의 횟수 — 두 번째부터 "그만두기"(2026-12-20 판정 S5, 주 로그인 길과 같은 규칙)
    for (;;) {
      const list = document.createElement('p'); list.id = 'authRecoverList'; list.className = 'auth-actions';
      const choice = await new Promise((resolve) => {
        const many = { passkey: keys.filter((e) => e.kind === 'passkey').length > 1, device: keys.filter((e) => e.kind === 'device').length > 1 }, nth = { passkey: 0, device: 0 };
        for (const e of keys) {
          const n = String(++nth[e.kind]);
          const label = e.kind === 'passkey' ? (tt(many.passkey ? 'user_recover_passkey_n_btn' : 'user_recover_passkey_btn', { n }) || '백업 패스키로 복구') : (tt(many.device ? 'user_recover_device_n_btn' : 'user_recover_device_btn', { n }) || '복구한 다른 기기의 패스키로 복구');
          const b = mkBtn(null, label, e.kind === 'device'); b.dataset.kind = e.kind; b.dataset.id = e.id;
          b.addEventListener('click', () => resolve({ ids: [e.id], code: null }), { once: true });
          list.append(b, ' ');
        }
        if (codes.length) {
          const b = mkBtn(null, tt('user_recover_code_btn') || '복구 코드로 복구', keys.length > 0); b.dataset.kind = 'code';
          b.addEventListener('click', () => { row.hidden = false; input.focus(); });
          list.append(b);
          go.onclick = () => { if (input.value.trim()) { codeNote.textContent = ''; resolve({ ids: codes.map((e) => e.id), code: input.value }); } else { codeNote.textContent = tt('user_recover_code_empty') || '복구 코드를 넣으세요 — 적어 둔 코드를 칸에 넣고 "복구" 를 누르세요.'; input.focus(); } };
        }
        if (failures >= 2) { const x = mkBtn('authWrapStopBtn', tt('user_wrap_stop_btn') || '그만두기', true); x.addEventListener('click', () => resolve({ stop: true }), { once: true }); list.append(' ', x); }
        drawStatus(tt('user_recover_intro') || '이 Google 계정에는 백업이 있습니다 — 백업으로 같은 계정을 되찾습니다.', noteEl(note), list, row);
      });
      if (choice.stop) { input.value = ''; return { stopped: true }; }
      say('user_recover_working', '백업을 열고 로그인하는 중입니다 — 세션 토큰을 받고 증명을 만듭니다(수 초 걸립니다).');
      let r = null;
      for (const id of choice.ids) {
        r = await core.wrapperLoginRecover(loginBodyOf(req), { ...opts, envelopeId: id, code: choice.code });
        // 코드 봉투가 여럿이면 이 봉투의 코드가 아닐 때(열리지 않는다) 다음 봉투로 — 형식·오타는 어느 봉투에도 같다
        if (choice.code === null || r.body?.reason !== 'envelope_open_failed') break;
      }
      const reason = r.body?.reason ?? null;
      if (r.status !== 200 && typeof reason === 'string' && (reason.startsWith('passkey_') || RECOVER_AGAIN.has(reason))) {
        failures++;
        note = choice.code !== null && reason === 'envelope_open_failed' ? (tt('user_recover_code_wrong') || '코드가 맞지 않습니다 — 적어 둔 코드를 다시 확인하세요.') : whyOf(r);
        if (choice.code !== null) row.hidden = false;
        continue;
      }
      input.value = '';
      return r;
    }
  }
  /** zkLogin 방식의 2단계(finishWrapper 가 Google 토큰을 받은 뒤 넘긴다): 패스키 한 번 → zkIdP 의 zkl 세션 토큰 → PPID' 계산 → 서비스에 { id_token, ppid, sub, timings }.
   *  패스키를 만들거나 고르지 않는다(계정은 "zkIdP 로 로그인" 에서만 생긴다 — D5). 지갑에 세션이 생기지 않으므로 존재 신호(postPresence)·속성 기록도 건드리지 않는다(D13).
   *  패스키를 취소하면 같은 자리에서 다시 묻는다(토큰·요청 키는 아직 쓰지 않았다). 그 밖의 거절은 사유 그대로 — auid_pinned 도 복구·연결 끊기로 잇지 않는다. */
  async function finishZkl({ req, pend, idToken, googleMs, reply, serviceGone, stopGone }) {
    // 계정·폐기·패스키 연결은 코어(zklFront)가 Google 가기 전과 여기서 한 번 더 본다 — 이 창은 패스키를 만들거나 고르지 않는다
    let cancels = 0;   // 패스키 취소 횟수 — 두 번째부터 "그만두기"(2026-12-20 판정 S5, 주 로그인 길과 같은 규칙)
    for (;;) {
      if (serviceGone()) return stopGone();
      say('user_zkl_working', '패스키를 확인하고 zkIdP 의 세션 토큰을 받는 중입니다…');
      const r = await withUnlock(() => core.zklLogin(zklBodyOf(req), { idToken, verifiedOrigin: pend.origin, googleMs }));
      if (r.cancelled) { step('잠금 해제 취소'); return reply({ ok: false, reason: 'user_denied' }); }
      if (r.status === 200) {
        step('세션 토큰을 받았다 — 창을 닫는다.');
        const { id_token, ppid, sub, timings } = r.body;
        return reply({ ok: true, id_token, ppid, sub, timings });
      }
      if (r.body?.reason === 'passkey_cancelled') {
        const [k, fb] = ['user_wrap_passkey_cancelled', '패스키 확인이 취소됐습니다 — 다시 확인하면 이어서 로그인합니다.'];
        cancels++;
        if (!(await waitClick('authWrapRetryBtn', tt('user_wrap_retry_passkey') || '패스키 다시 확인', k, fb, { stop: cancels >= 2 }))) { step('패스키 확인을 그만뒀다.'); return reply({ ok: false, reason: 'user_denied' }); }
        continue;
      }
      step('zkLogin 방식 로그인 실패'); log(errText(r.status, r.body));
      if (r.body?.reason === 'zkl_no_account') { statusEl().hidden = true; showHint(null, whyOf(r), null); return reply(fail(r, 'login_failed'), { closeMs: 15_000 }); }
      return reply(fail(r, 'login_failed'));
    }
  }
  /** 2단계(Google 에서 돌아온 길): (연결된 패스키가 없으면 zkIdP 에 계정이 있는지 묻고 곧바로 만들거나 고르고) 패스키 → 발급 → π_RP → 서비스에 결과. 결과는 가기 전에 대조를 통과한 서비스 오리진(pend.origin)에만 돌려준다. */
  async function finishWrapper({ pend, idToken, error }) {
    // 저장분이 없다(10분이 지났거나 돌아온 주소를 새로 고쳤다): 서비스 로그인이었는지 /user 의 동작이었는지 알 수 없다 — 둘 다 말하고 /user 로 가는 길을 준다
    // 이어받지 못한 화면의 제목은 그 사실을 말한다 — 여는 창이 없을 때의 기본 제목("이 창은 서비스 페이지가 열어야 합니다")은 /user 에서 뒤로 온 탭에 맞지 않는다(2026-12-02)
    // 2026-12-19(점검 B#7): 요청 종류·r_s 를 몰라 서비스에 답은 못 보낸다 — 서비스 창이 열어 둔 창이면 안내를 읽을 시간(15초) 뒤 닫아, 서비스가 자기 상한까지 기다리지 않고 "창이 닫혔다" 로 끝내게 한다
    if (!pend && window.opener && !window.opener.closed) { showCloseBtn(); setTimeout(() => window.close(), 15_000); }
    if (!pend) { fixedTitle = ['user_wrap_resume_lost_title', '이어서 할 수 없습니다']; renderAuthTitle(); step('Google 확인 결과를 이어받지 못했다.'); return showHint('user_wrap_resume_lost', 'Google 확인 결과를 이어받지 못했습니다(10분이 지났거나 이 화면을 새로 고쳤습니다) — 처음 누른 화면에서 다시 해 보세요. 서비스 로그인이면 서비스 페이지에서, 사용자 페이지의 동작이면:', `${location.origin}/user`); }
    const req = pend.req, t0 = pend.at;
    lastReq = req; renderAuthTitle(); renderAuthSummary(req);
    // 결과를 보낼 서비스 창(2026-12-19 점검 B#1·B#7 — 판정 P8): 답을 보내는 통로(window.opener)와 같은 조건으로 본다. 창이 없으면 패스키를 묻기 전에 멈추고(세션을 만들지 않는다),
    // 일을 마친 뒤에 없어졌으면 실제 결과를 이 창에 보인다 — 그전에는 성공이면 "로그인하는 중" 에 멈췄고 실패면 사유와 관계없이 한 문장이었다
    const serviceGone = () => !window.opener || window.opener.closed;
    const stopGone = () => { step('서비스 창이 닫혔다 — 로그인하지 않는다.'); statusEl().hidden = true; showHint('user_wrap_service_gone', '서비스 창이 닫혀 로그인을 마치지 않았습니다 — 이 창을 닫고 서비스에서 다시 로그인하세요.', null); };
    const reply = (result, { closeMs } = {}) => {
      if (serviceGone()) {
        statusEl().hidden = true;
        if (result.ok) showHint('user_wrap_service_gone_done', '로그인은 끝났지만 서비스 창이 닫혀 결과를 넘기지 못했습니다 — 이 창을 닫고 서비스에서 다시 로그인하세요.', null);
        else showHint(null, `${tt('user_wrap_service_gone_failed') || '서비스 창이 닫혀 이 결과를 서비스에 전하지 못했습니다:'} ${whyOf({ body: result, status: result.status ?? null })}`, null);
        showCloseBtn();   // 이 안내는 스스로 닫히지 않는다 — 닫을 단추를 둔다
        return;
      }
      try { window.opener.postMessage({ type: `${req.type}-result`, r_s: req.r_s ?? null, result }, pend.origin); } catch (e) { log(`결과 전송 실패: ${e.message}`); }
      if (result.ok) setTimeout(() => window.close(), closeMs ?? 200); else closeAfterReading(closeMs ?? 3000);
    };
    if (serviceGone()) return stopGone();
    // 서비스 탭이 다른 주소로 옮겨 갔다(2026-12-19 L6 — 점검 B#1 나머지): 창(opener)은 살아 있어 위 검사로는 가릴 수 없다. 요청을 건넨 서비스 화면이 "살아 있음 확인을 할 줄 안다"(req.liveCheck)고
    // 했으면 이미 있는 신호(준비됨 → 요청 다시 받기)를 그대로 쓴다: 준비됨을 그 오리진에만 보내 5초 안에 같은 요청(종류·r_s)이 다시 오는지 본다. 오지 않으면 패스키를 묻지 않고 세션을 만들지 않는다.
    // 표시가 없으면(옛 서비스 화면이 캐시에 남은 브라우저) 확인을 건너뛴다 — 옛 화면과 이 창의 조합이 로그인을 막지 않게
    const serviceListening = () => new Promise((resolve) => {
      let timer = null;
      const off = (v) => { clearTimeout(timer); window.removeEventListener('message', on); resolve(v); };
      const on = (ev) => { if (ev.source === window.opener && ev.origin === pend.origin && ev.data?.type === req.type && String(ev.data?.r_s ?? '') === String(req.r_s ?? '')) off(true); };
      window.addEventListener('message', on);
      timer = setTimeout(() => off(false), 5000);
      try { window.opener.postMessage({ type: 'mode3-authorize-ready' }, pend.origin); } catch { off(false); }
    });
    try {
      if (!idToken) { step('Google 확인이 끝나지 않았다.'); log(String(error ?? '')); return reply({ ok: false, ...googleFail(error) }); }
      if (req.liveCheck === true && !(await serviceListening())) {
        step('서비스 페이지가 답하지 않는다 — 로그인하지 않는다.'); statusEl().hidden = true;
        return showHint('user_wrap_service_silent', '서비스 페이지가 답하지 않아 로그인을 마치지 않았습니다(그 탭이 다른 페이지로 옮겨 갔을 수 있습니다) — 이 창을 닫고 서비스 페이지에서 다시 로그인하세요.', null);
      }
      const googleMs = Date.now() - t0;
      if (req.type === 'mode3-zkl') return await finishZkl({ req, pend, idToken, googleMs, reply, serviceGone, stopGone });
      let salt = null, envKey = null, keys = null;
      /** 이 브라우저에 연결된 패스키가 없을 때: 만들기(mode 'new') 또는 고르기(mode 'existing') → 연결. 길은 사용자에게 묻지 않는다 — 부르는 쪽이 zkIdP 에 그 Google 계정의 계정이 있는지
       *  물어 정한다(2026-12-19 사용자 지시 "패스키가 있다 없다 구분도 없으면 좋겠는데"). 고르기 창은 브라우저의 것이다(다른 기기·휴대폰은 그 창에서 QR 로 잇는다 — 2026-11-26).
       *  패스키 창을 취소하면 같은 자리에서 같은 길을 다시 하는 버튼 하나와 "다른 계정으로" 링크(Google 을 다시 다녀오지 않는다 — 토큰·요청 키는 아직 쓰지 않았다).
       *  note: 있으면 패스키 창을 열기 전에 그 말과 버튼 하나로 기다린다(auid_pinned 뒤 다시 고르기 — 까닭을 읽고 누른다). 없으면 곧바로 연다. 실패면 { fail: 서비스로 갈 응답 }. */
      // backup(2026-12-19 2차 K8): 계정이 있다고 들은 뒤 곧바로 연 고르기 창(note 없음)이 닫혔을 때만 쓴다 — 참이면 "패스키를 잃었나요" 링크(새 패스키를 만들어
      // 만들기 길을 탄다 → 발급 auid_pinned + 복구 목록 → 복구 화면), 거짓이면 둘째 취소부터 안내와 "그만두기"(B#9 와 같은 모양)
      const whoNow = () => { const w = document.createElement('span'); w.id = 'authWrapGoogleWhoNow'; w.className = 'muted'; w.style.overflowWrap = 'anywhere'; w.textContent = tt('user_wrap_google_who_now', { who: tokenEmail(idToken) ?? (tt('user_logins_no_email') || 'Google 계정') }) || `Google 이 확인한 계정: ${tokenEmail(idToken) ?? ''}`; return w; };
      /** 패스키 창이 떠 있는 동안의 진행 줄 + 그 아래 어느 Google 계정인지(K9 — 글로만: 링크를 누르면 패스키 창이 뜬 채 화면을 떠난다). */
      const sayWho = (key, fallback) => { say(key, fallback); statusEl().append(document.createElement('br'), whoNow()); };
      // disabled(2026-12-20 판정 S23): 계정 묻기가 "폐기된 계정" 이라고 답했다 — 고르기 창은 그대로 먼저 열고(걸음 순서를 바꾸지 않는다), 닫히거나 실패하면 패스키 문장이 아니라 계정 폐기 문장으로 끝낸다
      const connectPasskey = async (mode, note = null, { backup = false, disabled = false } = {}) => {
        // 만들었지만 둘째 확인에서 멈춘 패스키(2026-12-19 L2 — 점검 B#8): { credentialId, info }. 있으면 다시 하는 버튼이 새로 만들지 않고 그 패스키로 확인만 한다
        let madeLeft = null, tried = false, picksClosed = 0;
        const directPick = mode === 'existing' && note === null;   // 계정이 있다고 들은 뒤 곧바로 여는 고르기 창(auid_pinned 뒤의 다시 고르기가 아니다)
        for (;;) {
          const choice = !tried && note === null ? 'go' : await new Promise((resolve) => {
            const e = statusEl();
            const label = mode === 'existing' ? (tried ? (tt('user_wrap_retry_passkey') || '패스키 다시 확인') : (tt('user_wrap_existing_passkey') || '이미 있는 패스키로 로그인'))
              : madeLeft ? (tt('user_wrap_verify_made_passkey') || '방금 만든 패스키로 확인하고 로그인') : (tt('user_wrap_make_passkey') || '패스키 만들고 로그인');
            const btn = mkBtn('authWrapPasskeyBtn', label);
            btn.addEventListener('click', () => resolve('go'), { once: true });
            const lost = directPick && mode === 'existing' && backup ? (() => { const a = document.createElement('a'); a.href = '#'; a.id = 'authWrapLostPasskeyBtn'; a.textContent = tt('user_wrap_lost_passkey') || '이 계정의 패스키를 잃었나요? 새 패스키를 만들어 백업으로 되찾기'; a.addEventListener('click', (ev) => { ev.preventDefault(); resolve('lost'); }, { once: true }); return a; })() : null;
            // 그만두기: 곧바로 연 고르기 창(백업 없음)과 계정을 만드는 길(2026-12-20 판정 S5)은 두 번째 취소부터
            const stop = picksClosed >= 2 && ((directPick && mode === 'existing' && !backup) || mode === 'new') ? (() => { const b = mkBtn('authWrapStopBtn', tt('user_wrap_stop_btn') || '그만두기', true); b.addEventListener('click', () => resolve('stop'), { once: true }); return b; })() : null;
            // 어느 Google 계정으로 확인됐는지 보이고, 바꿀 길을 둔다(2026-11-30) — 계정 고르기 화면을 요청하지 않게 된 뒤로는 Google 에 로그인돼 있던 계정이 묻지 않고 온다
            const who = document.createElement('span'); who.id = 'authWrapGoogleWho'; who.className = 'muted'; who.style.overflowWrap = 'anywhere';   // 긴 이메일이 창을 옆으로 밀지 않게(2026-12-02)
            who.append(document.createTextNode(`${tt('user_wrap_google_who', { who: tokenEmail(idToken) ?? (tt('user_logins_no_email') || 'Google 계정') }) || `Google 계정: ${tokenEmail(idToken) ?? ''}`} `), (() => { const a = document.createElement('a'); a.href = '#'; a.id = 'authWrapOtherGoogleBtn'; a.textContent = tt('user_wrap_other_google') || '다른 계정으로'; a.addEventListener('click', (ev) => { ev.preventDefault(); resolve('google'); }, { once: true }); return a; })());   // 덜 쓰는 길이라 버튼이 아니라 링크로(그만두기 링크와 같은 무게)
            const n = stop && mode === 'existing' ? (tt('user_wrap_pick_cancelled_again') || '패스키 창이 또 닫혔습니다. 이 Google 계정의 패스키가 이 기기에 없으면 패스키 창에서 휴대폰 같은 다른 기기를 골라(QR 코드) 그 기기의 패스키를 쓸 수 있습니다. 그 패스키를 모두 잃었다면 이 계정에는 백업이 없어 되찾을 수 없습니다.') : note;
            e.replaceChildren(document.createTextNode(n ?? ''), document.createElement('br'), btn, ...(stop ? [' ', stop] : []), document.createElement('br'), ...(lost ? [lost, document.createElement('br')] : []), who);
            e.hidden = false;
          });
          tried = true;
          if (choice === 'stop') { step('패스키 고르기를 그만뒀다.'); return { fail: { ok: false, reason: 'user_denied' } }; }
          // 패스키를 잃었다(K8): 만들기 길로 바꿔 탄다 — 새 패스키 → 발급이 auid_pinned + 복구 목록 → 아래 로그인의 복구 화면(recoverWrapper)
          if (choice === 'lost') { step('패스키를 잃었다 — 새 패스키를 만들어 백업으로 되찾는다.'); mode = 'new'; }
          if (choice === 'google') {
            // 같은 서비스 요청으로 Google 만 다시 다녀온다 — 새 요청 키, 이번에는 고르기 화면(select_account)
            const o = await wrapperConfig(), b = o ? await core.wrapperBegin() : null;
            if (!o || b.status !== 200) { step('로그인 준비 실패'); return { fail: o ? fail(b, 'login_failed') : { ok: false, reason: 'wrapper_disabled' } }; }
            const { url, state } = googleAuthUrl({ authorizeUrl: o.authorizeUrl, clientId: o.clientId, redirectUri: o.redirectUri, nonce: b.body.googleNonce, walletOrigin: location.origin, select: true });
            saveWrapperPending(window.sessionStorage, { state, at: Date.now(), req, origin: pend.origin });
            say('user_wrap_to_google_pick', 'Google 로 이동합니다 — 쓸 계정을 고르세요.');
            location.assign(url);
            return new Promise(() => {});   // 이 화면은 떠난다
          }
          const useExisting = mode === 'existing' && typeof passkey.derive === 'function';
          const useMade = !useExisting && madeLeft !== null && typeof passkey.derive === 'function';
          if (useExisting) sayWho('user_wrap_using_passkey', '이 Google 계정의 패스키를 확인하는 중입니다 — 브라우저의 패스키 창에서 고르세요. 휴대폰 같은 다른 기기에 있는 패스키는 그 창에서 QR 코드로 이을 수 있습니다.');
          else if (useMade) sayWho('user_wrap_verifying_made', '방금 만든 패스키로 확인하는 중입니다 — 브라우저의 패스키 창을 확인하세요.');
          else sayWho('user_signup_making_passkey', '패스키를 만드는 중입니다 — 브라우저의 패스키 창을 확인하세요.');
          let made;
          try {
            if (useExisting) made = await passkey.derive({});
            // 만든 패스키로 확인만(L2): 새로 만들지 않는다 — 연결의 공개 정보(붙는 방식·transports)는 만들 때 받은 것
            else if (useMade) { const d = await passkey.derive({ credentialId: madeLeft.credentialId, transports: madeLeft.info?.transports ?? null }); made = { ...d, info: madeLeft.info ?? d.info ?? null }; }
            else made = await passkey.create({ beforeVerify: () => { sayWho('user_wrap_passkey_verify', '패스키를 만들었습니다 — 이 인증기는 만들 때 값을 주지 않아, 방금 만든 패스키로 한 번 더 확인합니다.'); } });
          } catch (e) {
            step(useExisting ? '패스키 확인 실패' : '패스키 만들기 실패'); log(e?.message ?? String(e));
            if (useExisting && directPick && disabled) { statusEl().hidden = true; showHint(null, whyOf({ status: 403, body: { reason: 'account_disabled' } }), null); return { fail: { ok: false, reason: 'account_disabled' }, closeMs: 15_000 }; }
            if ((useExisting && directPick) || mode === 'new') picksClosed++;
            // 만든 뒤의 확인에서 멈췄다(2026-12-19 L2 — 점검 B#8): 그 패스키는 인증기에 있다 — 오류에 실린 credentialId 를 들고, 다시 누르면 그것으로 확인만 한다(하나 더 만들지 않는다)
            if (!useExisting && !useMade && typeof e?.credentialId === 'string') madeLeft = { credentialId: e.credentialId, info: e.info ?? null };
            if ((e?.reason ?? 'passkey_cancelled') === 'passkey_cancelled') { note = madeLeft ? (tt('user_wrap_pick_cancelled_made') || '패스키 창이 닫혔습니다. 방금 만든 패스키는 인증기에 남아 있습니다 — 아래의 "방금 만든 패스키로 확인하고 로그인" 을 누르면 새로 만들지 않고 그 패스키로 확인합니다.') : (tt('user_wrap_pick_cancelled') || '패스키 창이 닫혔습니다 — 아래에서 다시 누르면 이어서 로그인합니다.'); continue; }
            return { fail: { ok: false, reason: e.reason, detail: e?.message ?? null } };
          }
          const c = await core.passkeyConnect({ credentialId: made.credentialId, s_u: made.s_u, info: made.info ?? null });
          if (c.status !== 200) { step('패스키 연결 실패'); log(errText(c.status, c.body)); return { fail: fail(c, 'passkey_setup_failed') }; }
          salt = made.s_u;   // 방금 만든·고른 패스키의 값 — 이 로그인에 바로 쓴다(창의 메모리에만 있다)
          keys = { vaultKey: made.vaultKey ?? null, copyKey: made.copyKey ?? null, copyMat: made.copyMat ?? null };   // 같은 확인에서 온 금고 키·사본 열쇠(2026-12-03) — 코어가 이 로그인의 메모로만 쓴다
          envKey = made.envKey ?? null;   // 그 패스키의 봉투 열쇠(추출 불가 CryptoKey) — auid_pinned 뒤 복구가 이 기기 봉투를 만든다(다시 묻지 않는다 [I5])
          return {};
        }
      };
      const ps = await core.passkeyState();
      if (ps.status !== 200 || !ps.body?.credentialId) {
        if (typeof passkey?.create !== 'function') { step('패스키 연결 없음'); return reply({ ok: false, reason: 'passkey_setup_required' }); }
        // 만들지 고를지 묻지 않는다(2026-12-19 사용자 지시): zkIdP 에 이 Google 계정의 계정이 있는지 묻고 — 없으면 곧바로 만들고, 있으면 곧바로 고르기 창을 연다.
        // 묻는 요청은 토큰·요청 키를 쓰지 않는다(이 뒤의 로그인이 같은 것으로 발급받는다). 닿지 못하면 로그인 실패(발급도 못 한다) — 사유는 코어가 붙인다(cia_unavailable 등)
        say('user_wrap_checking_account', '이 Google 계정의 zkIdP 계정이 있는지 확인하는 중입니다…');
        const ha = await core.wrapperHasAccount({ idToken });
        if (ha.status !== 200) { step('계정 확인 실패'); log(errText(ha.status, ha.body)); return reply(fail(ha, 'login_failed')); }
        if (serviceGone()) return stopGone();   // 묻는 동안 서비스 창이 닫혔다 — 패스키를 묻지 않는다
        const cp = await connectPasskey(ha.body.exists ? 'existing' : 'new', null, { backup: ha.body.backup === true, disabled: ha.body.disabled === true }); if (cp.fail) return reply(cp.fail, cp.closeMs ? { closeMs: cp.closeMs } : {});
      }
      const rec = await attrRecord();
      let cancels = 0;   // 로그인 패스키 확인이 취소된 횟수(B#9)
      for (;;) {
        if (serviceGone()) return stopGone();   // 패스키를 고르는 동안 서비스 창이 닫혔다 — 로그인의 패스키를 묻지 않는다
        say('user_wrap_logging_in', '패스키를 확인하고 로그인하는 중입니다 — 세션 토큰을 받고 증명을 만듭니다(수 초 걸립니다).');
        const lg = await withUnlock(() => core.wrapperLogin(loginBodyOf(req), { idToken, verifiedOrigin: pend.origin, serviceName: cleanServiceName(req.serviceName) || null, policy: req.policy ?? null, googleMs, salt, envKey, keys, profile: rec?.profile ?? null, recordAuid: rec?.auid ?? null, recordAt: rec?.at ?? null }));
        if (lg.cancelled) { step('잠금 해제 취소'); return reply({ ok: false, reason: 'user_denied' }); }
        if (lg.status === 200) {
          const toRp = toService(lg.body);
          await postPresence(core);
          step('로그인 성공 — 창을 닫는다.');
          return reply({ ok: true, ...toRp });
        }
        // 패스키를 취소했으면 Google 을 다시 다녀오지 않고 이 자리에서 한 번 더 물을 수 있다(토큰·요청 키는 아직 쓰지 않았다).
        // 두 번째부터(2026-12-19 점검 B#9): 인증기에서 지운 패스키도 브라우저는 "취소" 와 같은 오류로 준다 — 다시 확인만 되풀이하지 않게, 사용자 페이지의 "패스키로 열 수 없나요?" 안내와 그만두는 버튼을 함께 둔다
        if (lg.body?.reason === 'passkey_cancelled') {
          cancels++;
          if (cancels < 2) { await waitClick('authWrapRetryBtn', tt('user_wrap_retry_passkey') || '패스키 다시 확인', 'user_wrap_passkey_cancelled', '패스키 확인이 취소됐습니다 — 다시 확인하면 이어서 로그인합니다.'); continue; }
          const again = await new Promise((resolve) => {
            const a = document.createElement('a'); a.href = `${location.origin}/user`; a.target = '_blank'; a.rel = 'noopener'; a.title = a.href; a.textContent = tt('home_user_link') || '사용자 페이지';
            drawStatus(tt('user_wrap_passkey_cancelled_again') || '패스키 확인이 또 취소됐습니다. 이 계정의 패스키를 인증기에서 지웠거나 다른 기기에 있다면 다시 확인해도 되지 않습니다 — 사용자 페이지의 "패스키로 열 수 없나요?" 를 보세요:', ' ', a, document.createElement('br'),
              (() => { const b = mkBtn('authWrapRetryBtn', tt('user_wrap_retry_passkey') || '패스키 다시 확인'); b.addEventListener('click', () => resolve(true), { once: true }); return b; })(), ' ',
              (() => { const b = mkBtn('authWrapStopBtn', tt('user_wrap_stop_btn') || '그만두기', true); b.addEventListener('click', () => resolve(false), { once: true }); return b; })());
          });
          if (!again) { step('패스키 확인을 그만뒀다.'); return reply({ ok: false, reason: 'user_denied' }); }
          continue;
        }
        // salt 봉투(2026-11-24 Task 5): 이 Google 계정은 다른 패스키(salt)에 묶였고 서버에 백업이 있다 — 복구 화면. 백업이 없으면 아래의 지금 안내 그대로.
        const envs = lg.status === 409 && lg.body?.reason === 'auid_pinned' && Array.isArray(lg.body.recover?.envelopes) ? lg.body.recover.envelopes : [];
        if (envs.length) {
          const rr = await recoverWrapper({ req, pend, idToken, envelopes: envs });
          if (rr.stopped) { step('복구를 그만뒀다.'); return reply({ ok: false, reason: 'user_denied' }); }
          if (rr.status === 200) {
            const toRp = toService(rr.body);
            await postPresence(core);
            step('복구·로그인 성공 — 창을 닫는다.');
            return reply({ ok: true, ...toRp });
          }
          step('복구 실패'); log(errText(rr.status, rr.body));
          showHint('user_recover_restart', '복구를 끝내지 못했습니다 — 서비스 페이지에서 다시 "zkIdP 로 로그인" 을 누르세요.', null);
          return reply(fail(rr, 'login_failed'), { closeMs: 15_000 });
        }
        // 이 Google 계정은 다른 패스키에 묶여 있고(백업 없음), 이 브라우저에는 등록이 없다 = 연결된 패스키가 그 계정의 것이 아니다(잘못 만들었거나 잘못 골랐다).
        // 그대로 두면 다음에도 이 패스키로만 물어 같은 거절이 되풀이된다 — 그 연결을 끊고 같은 창에서 그 계정의 패스키를 다시 고르게 한다(발급이 거절돼 토큰·요청 키는 쓰이지 않았다).
        if (lg.status === 409 && lg.body?.reason === 'auid_pinned' && !lg.body.demo && typeof passkey?.derive === 'function' && (await core.passkeyDisconnect()).status === 200) {
          step('다른 패스키에 묶인 계정 — 패스키 연결을 끊고 다시 고른다.');
          const cp = await connectPasskey('existing', tt('user_wrap_pinned_pick') || '이 Google 계정은 이미 다른 패스키와 쓰고 있습니다 — 방금 패스키는 그 패스키가 아니어서 연결을 끊었습니다. 그 계정의 패스키(다른 기기·휴대폰·동기화된 패스키)를 고르세요.');
          if (cp.fail) return reply(cp.fail);
          continue;
        }
        step('로그인 실패'); log(errText(lg.status, lg.body));
        // 조건을 증명할 수 없다(2026-12-18 사용자 결정 — "구분하지 말고 속성 증명 만들기 실패로 그냥 실패 처리해줘"): 속성이 비어 있든 조건에 맞지 않든 같은 사유 하나다.
        // 서비스 화면과 같은 문장(제목·할 일)을 이 창에도 보이고 읽을 시간을 준다 — 진행 줄("…증명을 만듭니다")은 내린다
        if (lg.body?.reason === 'disclosure_unsatisfiable') { statusEl().hidden = true; showHint(null, whyOf(lg), null); return reply(fail(lg, 'login_failed'), { closeMs: 15_000 }); }
        return reply(fail(lg, 'login_failed'));
      }
    } catch (e) { step('오류'); log(e?.message ?? String(e)); reply({ ok: false, reason: e?.reason ?? 'internal', detail: e?.message ?? null }); }
  }
  // 래퍼 로그인의 귀환 — 가입 귀환과 같은 조각(#google_back=1…)이라 방식에 따라 한쪽만 본다. 준비 신호(ready)를 다시 보내지 않는다.
  const wback = WRAP ? takeWrapperReturn({ hash: location.hash, storage: window.sessionStorage, now: Date.now() }) : null;
  if (wback) {
    history.replaceState(null, '', `${location.pathname}?authorize=1`);
    // 요청의 종류(req.type — /user 가 떠나기 전에 남긴 것)마다 귀로 하나. 서비스의 로그인(mode3-authorize)과 이어받을 저장분이 없는 귀환은 finishWrapper 가 잇는다.
    const WRAP_RETURN = { 'mode3-revoke-account': finishWrapperAccount, 'mode3-envelope-add': finishWrapperBackupAdd, 'mode3-envelope-remove': finishWrapperBackupRemove,
      'mode3-link-begin': finishWrapperLinkBegin, 'mode3-link-finish': finishWrapperLinkFinish, 'mode3-link-remove': finishWrapperLinkRemove, 'mode3-pk-connect': finishWrapperPkConnect };
    const wtype = wback.pend?.req?.type;
    // 모르는 종류(2026-12-08): 이 빌드에 귀로가 없는 /user 의 동작 — 예: 옛 빌드가 남긴 'mode3-end-session'(세션 끝내기가 Google 을 다녀오던 때, 10분 창).
    // 서비스 로그인의 귀로로 떨어뜨리지 않는다 — 아무것도 하지 않고(저장분은 takeWrapperReturn 이 이미 지웠다) /user 로 돌아간다.
    const finishUnknown = () => location.replace('/user');
    (typeof wtype === 'string' && Object.hasOwn(WRAP_RETURN, wtype) ? WRAP_RETURN[wtype] : !wback.pend || wtype === 'mode3-authorize' || wtype === 'mode3-zkl' ? finishWrapper : finishUnknown)(wback);
    return;
  }
  const gback = PK && !WRAP ? takeGoogleReturn({ hash: location.hash, storage: window.sessionStorage, now: Date.now() }) : null;
  if (gback) { history.replaceState(null, '', `${location.pathname}?authorize=1`); finishSignup(gback); return; }

  // passkey-web: zkIdP 인증 창에서 돌아온 길(?authorize=1&idp_…). 계정 복구는 팝업이 아니라 사용자 페이지 탭이 다녀온 길이라 opener 가 없다 — opener 검사보다 먼저 본다(R-11).
  // 대기 저장분은 이 오리진·이 창의 sessionStorage 라 그 창이 남긴 것만 있다(takeIdpReturn 이 nonce·나이를 본다).
  const back = PK ? takeIdpReturn({ search: location.search, storage: window.sessionStorage, now: Date.now() }) : null;
  if (back) history.replaceState(null, '', `${location.pathname}?authorize=1`);   // 1회용 코드가 주소창·히스토리에 남지 않게
  if (back?.req?.type === 'mode3-recover') { finishRecover(back); return; }
  // 이어받지 못한 돌아온 길은 안내만 하고 멈춘다 — ready 를 다시 보내면 RP 가 같은 요청을 한 번 더 보낸다(그 요청은 승인을 다시 받아야 한다).
  if (back && back.req?.type !== 'mode3-authorize') {
    renderAuthTitle();
    const msg = tt('wallet_auth_resume_failed') || 'zkIdP 인증 결과를 이어받지 못했습니다 — 서비스 페이지에서 다시 로그인하세요.';
    step(msg); showHint('wallet_auth_resume_failed', msg, null);
    return;
  }
  if (!window.opener) { renderAuthTitle(); step('이 창은 RP 페이지가 열어야 한다(window.opener 가 없다).'); return; }

  /** 요청 한 건의 처리. evOrigin = 그 요청을 보낸 창의 오리진(postMessage 의 ev.origin — zkIdP 에서 돌아온 길이면 가기 전에 대조를 통과한 그 값).
   *  back = zkIdP 에서 돌아온 길(takeIdpReturn) — 있으면 승인은 이미 받았다(R-10). */
  async function handle(req, evOrigin, back = null) {
    // 결과는 요청을 보낸 창에만 돌려준다. 오리진이 어긋나면 진행하지 않고 실제로 말을 건 오리진에 실패만 알린다.
    const target = evOrigin === req.origin ? req.origin : evOrigin;
    // closeMs: 창을 닫기까지의 지연 — 기본은 성공 200ms·실패 3초(이유를 잠시 보이게), 미등록 안내처럼 읽을 것이 있으면 호출부가 늘린다.
    const reply = (result, { closeMs } = {}) => {
      try { window.opener.postMessage({ type: `${req.type}-result`, r_s: req.r_s ?? null, result }, target); }
      catch (e) { log(`결과 전송 실패: ${e.message}`); }
      if (result.ok) setTimeout(() => window.close(), closeMs ?? 200); else closeAfterReading(closeMs ?? 3000);
    };
    lastReq = req;
    renderAuthTitle();
    let sentTx = null;   // 중계가 돌려준 거래 해시 — 이 뒤의 예외는 "보냈다" 로 끝낸다(2026-12-19 B#2)
    try {
      // 설정 조회(R5): 사용자 페이지가 아는 RP 오리진에만, uid 없이 등록 여부·세션 수만.
      if (req.type === 'mode3-config') {
        if (!(config.rpOrigins ?? []).includes(evOrigin)) { step('모르는 RP — 설정을 알려 주지 않는다.'); log(`메시지 오리진=${evOrigin}`); return reply({ ok: false, reason: 'origin_mismatch' }); }
        const h = await core.health();
        step('설정을 알렸다 — 창을 닫는다.');
        return reply({ ok: true, secrets: config.secrets ?? 'web', registered: h.registered, rpCount: h.rpCount, sessions: h.sessions });
      }
      if (evOrigin !== req.origin) {
        step('오리진 불일치 — 이 요청은 진행하지 않는다.');
        log(`메시지 오리진=${evOrigin}\n인증서 오리진=${req.origin}`);
        return reply({ ok: false, reason: 'origin_mismatch' });
      }
      if (req.type === 'mode3-idp-login') {
        // zkIdP 페이지의 증명 로그인(스펙 2026-11-19 L8): **zkIdP 오리진이 연 창에만** 답한다. 다른 사이트가 자기 nonce 로 이 증명을 받아 가면 그 사이트가 이 사용자로 zkIdP 에
        // 들어간다 — 이 대조가 피싱 방어의 전부다. 위의 evOrigin === req.origin 은 이미 통과했으므로 여기서는 설정의 zkIdP 오리진과 견준다. RP 인증서 검사는 없다(zkIdP 는 RP 가 아니다).
        let idpOrigin = null;
        try { idpOrigin = new URL(config.ciaUrl).origin; } catch { /* 설정이 망가졌으면 아무에게도 답하지 않는다 */ }
        if (!idpOrigin || evOrigin !== idpOrigin) { step('zkIdP 가 아닌 페이지의 로그인 요청 — 진행하지 않는다.'); log(`메시지 오리진=${evOrigin}`); return reply({ ok: false, reason: 'origin_mismatch' }); }
        // 증명 로그인은 passkey-web 의 것이다(리뷰 M10) — web 모드의 동작은 건드리지 않는다(코어도 같은 사유로 거절한다)
        if (!PK) { step('이 모드에서는 zkIdP 로그인 증명을 내지 않는다.'); return reply({ ok: false, reason: 'not_passkey_mode' }); }
        idpLoginOk = true; renderAuthTitle(); renderAuthSummary(req);
        const st = await core.status();
        if (st.status === 200 && !st.body?.registered) {
          // 패스키 가입(스펙 2026-11-20 passkey-google-signup): zkIdP 가 그 길을 열어 두었으면 여기서 계정을 만든다 — 아니면 지금까지처럼 등록 없음.
          const su = await signupConfig();
          if (!su) { step('등록 없음 — 이 브라우저는 zkIdP 계정에 연결돼 있지 않다.'); return reply({ ok: false, reason: 'not_registered' }); }
          return await startSignup(req, evOrigin, su, reply);
        }
        if (config.popupConsent !== false) step('zkIdP 로그인 요청을 확인하고 승인하세요.');
        if (!(await waitDecision())) { step('동의 거절'); return reply({ ok: false, reason: 'user_denied' }); }
        step('zkIdP 로그인 증명 생성 중… (수 초 걸린다)');
        const r = await withUnlock(() => core.idpLoginProof({ nonce: req.nonce }));
        if (r.cancelled) { step('잠금 해제 취소'); return reply({ ok: false, reason: 'user_denied' }); }
        if (r.status !== 200) { step('증명 실패'); log(errText(r.status, r.body)); return reply(fail(r, 'login_failed')); }
        step('zkIdP 로그인 증명 완료 — 창을 닫는다.');
        return reply({ ok: true, ...r.body });   // uid·nonce·π_IdP 필드뿐 — 비밀은 없다
      }
      // 요약은 오리진 대조를 통과한 뒤에만 그린다 — 남이 보낸 서비스 이름을 승인 화면에 먼저 띄우지 않는다.
      renderAuthSummary(req);
      // zkLogin 방식(스펙 2026-12-13 §6): 로그인과 같은 걸음(authorizeWrapper → Google → finishWrapper)이고, 확인은 그 안의 zklPrecheck 가 한다(팩토리·체인은 보지 않는다 — PPID 계정이 없다).
      // 래퍼가 아닌 방식에는 이 요청이 없다(코어도 not_wrapper_mode).
      if (req.type === 'mode3-zkl') return WRAP ? await authorizeWrapper(req, evOrigin, { reply }) : reply({ ok: false, reason: 'not_wrapper_mode' });
      const certOf = (extra = {}) => ({ arid: req.arid, origin: req.origin, cert_s: req.cert_s, pk_trace: req.pk_trace, factoryAddress: req.factoryAddress ?? null, ...extra });

      if (req.type === 'mode3-precheck') {
        step('RP 인증서·팩토리 검사 중…');
        const pre = await core.precheck(certOf({ r_s: req.r_s ?? null }));
        if (pre.status !== 200) { step('RP 검증 실패'); log(errText(pre.status, pre.body)); return reply(fail(pre, 'precheck_failed')); }
        step('RP 검증 통과 — 창을 닫는다.');
        return reply({ ok: true });
      }

      if (req.type === 'mode3-revalidate') {
        // 동의 화면 없음(스펙): 캐시 히트면 바로 끝나고, 재증명이면 진행 문구만 보인다. 세션·오리진 대조는 코어가 한다.
        // 래퍼(2026-12-12 후속 — 등록부가 바뀌어 서비스가 거절한 입금·구매를 다시 확인): 지금 하는 일을 보이는 줄로 말한다(세션이 끝났다·끝난다는 말은 없다 — D11). 패스키 확인이 곧 승인이다.
        // 술어는 요청에서 받지 않는다 — 지갑이 로그인 때 승인한 술어를 다시 싣는다(core.revalidate). 거울이 아직 따라오지 않았으면(503 registry_unpublished) 거래처럼 2초 간격으로
        // 최대 15번 다시 한다(한 withSalt 범위 — 패스키는 다시 묻지 않는다). 끝내 따라오지 않으면 사유 mirror_lag(아무것도 보내지 않았다 — 서비스 화면은 로그인 그대로).
        // 2026-12-14(셀프 피드백 3 F4·F5): 지갑은 자격증명이 내려간 세션을 패스키 없이 알아 끝낸다 — 그래서 처음 줄은 패스키를 말하지 않고, 패스키를 묻기 직전에(코어의 onStep 'passkey')
        // 패스키 줄로 바꾼다. 그 줄도 "증명을 다시 만듭니다" 라 하지 않는다 — 같은 root 의 증명이 이미 있으면(앞 출금이 새 root 로 만들었다) 그것을 그대로 쓴다
        if (WRAP) say('user_revalidate_checking', '등록부가 바뀌어 다시 확인하는 중…');
        step('세션 재검증 중… (증명을 다시 만들어야 하면 수 초 걸린다)');
        let passkeyLineShown = false;
        const onRevalidateStep = (k) => { if (WRAP && k === 'passkey' && !passkeyLineShown) { passkeyLineShown = true; say('user_revalidating', '등록부가 바뀌어 다시 확인하는 중… 패스키로 확인하면 증명을 서비스에 넘깁니다(증명을 새로 만들면 수 초 걸립니다).'); } };
        // skipSync(시연 — 동기화 없이 캐시 증명을 그대로)는 래퍼에서 받지 않는다(2026-12-12 fix round 1 M-1): 그 길은 등록부를 확인하지 않아, 은퇴 뒤 거울이 따라오기 전이면
        // 내려간 자격증명의 세션을 서비스가 다시 묶을 수 있었다. 래퍼에서 그것을 쓰는 화면은 없다(시험은 코어를 직접 부른다)
        const revalidateOnce = () => withUnlock(() => core.revalidate({ r_s: req.r_s, skipSync: !WRAP && req.skipSync === true, arid: req.arid ?? null, origin: evOrigin, onStep: onRevalidateStep }));
        let r = await revalidateOnce();
        for (let i = 0; WRAP && i < 15 && r.status === 503 && r.body?.reason === 'registry_unpublished'; i++) {
          step(`등록부 반영을 기다리는 중 (${i + 1}/15)`); say('user_tx_registry_wait', '등록부 반영을 기다리는 중…');
          await new Promise((res) => setTimeout(res, 2000));
          r = await revalidateOnce();
        }
        if (WRAP && r.status === 503 && r.body?.reason === 'registry_unpublished') r = { ...r, body: { ...r.body, reason: 'mirror_lag' } };
        if (r.cancelled) { step('잠금 해제 취소'); return reply({ ok: false, reason: 'user_denied' }); }
        if (r.status !== 200) {
          step('재검증 실패'); log(errText(r.status, r.body));
          if (WRAP) { if (r.body?.reason === 'passkey_cancelled') say('user_tx_passkey_cancelled', '패스키 확인이 취소됐습니다 — 아직 아무것도 보내지 않았습니다.'); else say('user_revalidate_failed', '다시 확인하지 못했습니다 — 까닭은 서비스 화면에 보입니다. 창을 닫습니다.'); }
          return reply(fail(r, 'revalidate_failed'));
        }
        await postPresence(core);
        // 캐시한 증명을 그대로 썼으면(cacheHit) "다시 만들었습니다" 가 거짓이다(재검토 N-1) — 그때는 이미 만든 증명을 넘긴다고 말한다
        step('재검증 증명 완료 — 서비스에 넘기고 창을 닫는다.');
        if (WRAP) { if (r.body?.cacheHit === true) say('user_revalidate_done_cached', '이미 만든 증명을 그대로 씁니다 — 서비스에 넘기고 창을 닫습니다.'); else say('user_revalidate_done', '증명을 다시 만들었습니다 — 서비스에 넘기고 창을 닫습니다.'); }
        return reply({ ok: true, ...r.body });
      }

      // 로그인·세션 요청은 인증서 검사를 통과해야 승인 버튼을 띄운다(2026-09-22 최종 리뷰 Important 1 — 임의 페이지가 자기 오리진·
      // 자기가 쓴 서비스 이름으로 동의 화면을 띄우지 못하게). 세션 요청·재승인은 r_s 를 함께 보내 그 RP 의 세션인지도 본다.
      step('RP 인증서·팩토리 검사 중…');
      const withSession = req.type === 'mode3-request' || req.type === 'mode3-tx' || req.reauth === true;
      const pre = await core.precheck(certOf({ r_s: withSession ? req.r_s : null }));
      if (pre.status !== 200) { step('RP 검증 실패'); log(errText(pre.status, pre.body)); return reply(fail(pre, 'precheck_failed')); }

      if (req.type === 'mode3-tx') {
        // 온체인 출금(2026-10-16): RP 페이지가 이 세션의 계정으로 보내 달라고 한다. 받는 주소·금액을 보여 주고 승인 뒤 코어가 증명·세션키 서명으로
        // execute calldata 를 만들고, 그 RP 의 릴레이(evOrigin — 세션의 오리진과 같아야 한다)가 보낸다. 사용자 페이지의 "트랜잭션 보내기"와 같은 경로.
        const s = await meta.session(req.r_s);
        if (!s || (s.origin && s.origin !== evOrigin)) { step('이 RP 의 세션이 아니다.'); return reply({ ok: false, reason: 'no_session' }); }
        const value = String(req.value ?? '0');
        if (typeof req.to !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(req.to) || !/^[0-9]+$/.test(value) || (req.data !== undefined && !/^0x([0-9a-fA-F]{2})*$/.test(String(req.data)))) { step('요청 형식 오류'); return reply({ ok: false, reason: 'malformed' }); }
        // 금액은 서비스 화면에 넣은 단위(ETH)로 보인다(2026-11-29 — wei 로 보이면 0.01 ETH 가 10000000000000000 이었다). 이 줄이 사용자가 확인할 수 있는 전부다
        const eth = Demo.weiToEth(value);   // 공용(demo.js)
        row('wallet_auth_tx_to', req.to); row('wallet_auth_tx_value', `${eth} ETH`);
        if (config.popupConsent !== false) step('보낼 트랜잭션을 확인하고 승인하세요.');
        if (!(await waitDecision())) { step('거절'); return reply({ ok: false, reason: 'user_denied' }); }
        // 래퍼(2026-11-30 사용자 결정 — 승인 버튼은 두지 않는다): 패스키 확인이 곧 승인이다. 그 사실과 지금 하는 일을 보이는 줄로 말하고(step 은 전문가 칸에만 쓴다),
        // 패스키 창을 닫았으면 창을 닫아 버리지 않고 같은 자리에서 다시 확인하거나 그만둘 수 있게 한다(그전에는 3초 뒤 닫혀 서비스 화면에서 처음부터 다시 눌러야 했다).
        // 2026-12-25: 거래에는 속성 조건을 싣지 않는다(거래용 회로 pi_tx). 서비스 화면이 disclose·set 을 실어 보냈으면 자르지 않고 코어에 넘긴다 —
        // 코어가 tx_disclosure_removed 로 답하고, 그 사유가 이 창과 서비스 화면에 문장으로 보인다
        const txReq = { r_s: req.r_s, to: req.to, value, data: req.data ?? '0x', ...(req.disclose != null ? { disclose: req.disclose } : {}), ...(req.set != null ? { set: req.set } : {}) };
        /** 거래 준비 한 번(패스키 취소면 같은 자리에서 다시 묻는다). 사용자가 그만두면 null. confirm: 처음 한 번만 "패스키로 확인하면 보냅니다" 를 말한다. */
        const prepareOnce = async (confirm) => {
          for (;;) {
            if (WRAP && confirm) say('user_tx_confirm_passkey', '받는 주소와 금액을 확인하세요 — 패스키로 확인하면 보냅니다(증명을 만드는 데 수 초 걸립니다).');
            else if (!WRAP) step('증명·세션키 서명 중… (수 초 걸린다)');
            const q = await withUnlock(() => core.prepareTx(txReq));
            if (!WRAP || q.body?.reason !== 'passkey_cancelled') return q;
            const again = await new Promise((resolve) => {
              const e = statusEl(), mk = (id, label, v, ghost) => { const b = document.createElement('button'); b.type = 'button'; b.id = id; b.textContent = label; if (ghost) b.className = 'btn-ghost'; b.addEventListener('click', () => resolve(v), { once: true }); return b; };
              e.replaceChildren(document.createTextNode(tt('user_tx_passkey_cancelled') || '패스키 확인이 취소됐습니다 — 아직 아무것도 보내지 않았습니다.'), document.createElement('br'),
                mk('authTxRetryBtn', tt('user_tx_retry_btn') || '패스키로 확인하고 보내기', true, false), ' ', mk('authTxCancelBtn', tt('user_tx_cancel_btn') || '보내지 않기', false, true));
              e.hidden = false;
            });
            if (!again) return null;
            confirm = true;
          }
        };
        /** 서비스의 중계로 보낸다. 지갑이 옛 증명 거래에 붙인 표시(expectReject — 내려간 자격증명의 세션)는 그대로 싣는다(스펙 §6: 중계는 표시가 있을 때만 그 거절 거래를 체인에 보낸다). */
        // 기다림 상한(2026-12-19 남긴 것 L15, 래퍼만): /user 의 보내기와 같은 RELAY_MS(60초 — 중계는 계정 배포 확인·거래 제출까지만 기다린다). 넘기면 거래가 나갔는지 모른다(relayTimedOut — 판정 P1)
        let relayTimedOut = false;
        const sendRelay = async (q) => {
          let r;
          try {
            r = await fetch(`${evOrigin}${config.relayPath ?? '/api/mode3/relay'}`, { method: 'POST', headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ to: q.body.walletAddr, data: q.body.calldata, ...(q.body.expectReject ? { expectReject: q.body.expectReject } : {}) }), ...(WRAP ? { signal: Demo.stack?.budget?.(RELAY_MS)?.signal } : {}) });
          } catch (e) { if (e?.name === 'TimeoutError' || e?.name === 'AbortError') relayTimedOut = true; throw e; }
          return WRAP ? relayAnswer(r) : r.json().catch(() => ({ ok: false, reason: 'internal', detail: `HTTP ${r.status}` }));   // 래퍼: JSON 아닌 답은 relay_unavailable(B#5)
        };
        // 준비·전송 한 벌(mode3/user/tx_relay.js — /user "트랜잭션 보내기" 와 같은 것, 2026-12-12 최종 검토 M-4): 등록부 반영 대기(지갑이 503 registry_unpublished — 캐노니컬 등록부는
        // 바뀌었는데 응용 체인의 거울이 아직 옛 root 라 옛 증명을 보내면 실행돼 버린다 — 면 2초 간격으로 최대 15번 다시 준비, 끝내 따라오지 않으면 래퍼는 사유 mirror_lag(M-1 — 세션은 남아 있다)),
        // 정직한 경합의 한 번 자동 다시(D10 — 표시 없이 보낸 거래의 relay_gas + StaleRegistryRoot), 한 번의 승인(패스키 확인) 안에서 다시 준비하는 동안 패스키를 다시 묻지 않는 withSalt 범위(R-8).
        // 범위는 준비·전송까지다 — 영수증을 기다리는 동안에는 열쇠를 들고 있지 않다.
        // 진행 알림(2026-12-19 점검 A#3·A#5 — 판정 P1, 1부 서비스 화면): 중계에 보내기 직전 'sending', 중계가 해시를 돌려준 뒤 'sent'(txHash) 를 서비스 화면에 알린다 —
        // 이 창이 결과를 알리기 전에 닫히거나 새로 고쳐져도 서비스 화면이 "보내지 않았다" 와 "이미 보냈을 수 있다" 를 가른다. 결과(-result)와 같은 통로·같은 대상 오리진
        const txProgress = (stage, txHash = null) => { try { window.opener?.postMessage({ type: 'mode3-tx-progress', r_s: req.r_s ?? null, stage, ...(txHash ? { txHash } : {}) }, target); } catch { /* 서비스 창이 닫혔다 */ } };
        const { outcome, p, relay } = await prepareAndRelay(core, {
          prepareOnce, send: sendRelay, retry: true, lagReason: WRAP ? 'mirror_lag' : null,
          onWait: (i) => { step(`등록부 반영을 기다리는 중 (${i + 1}/15)`); if (WRAP) say('user_tx_registry_wait', '등록부 반영을 기다리는 중…'); },
          onSending: () => { txProgress('sending'); step('RP 릴레이로 보내는 중…'); if (WRAP) say('user_tx_sending', '증명을 만들었습니다 — 서비스가 거래를 보내는 중입니다…'); },
          onReprove: () => { step('등록부가 그사이 바뀌었다 — 한 번 다시 준비한다'); if (WRAP) say('user_tx_reproving', '등록부가 그사이 바뀌었습니다 — 증명을 다시 만드는 중…'); },
        });
        if (relay?.txHash) { txProgress('sent', relay.txHash); sentTx = relay.txHash; }
        // 2026-12-19(L7): 해시를 받은 그 순간 지갑의 "보낸 트랜잭션" 에 확인 전 항목을 남긴다 — 이 창이 영수증 전에 닫혀도 /user 에 남고 나중에 결과로 바뀐다
        if (WRAP && relay?.txHash) await core.noteSentTx({ r_s: req.r_s, txHash: relay.txHash, wallet: p?.body?.walletAddr ?? null, to: req.to, value, nonce: p?.body?.nonce ?? null });   // nonce: 끝내기가 보낸 거래까지 센다(2026-12-24 D3)
        if (outcome === 'denied') { step('출금 그만둠'); return reply({ ok: false, reason: 'user_denied' }, { closeMs: 200 }); }
        if (p.cancelled) { step('잠금 해제 취소'); return reply({ ok: false, reason: 'user_denied' }); }
        if (p.status !== 200) {
          step('준비 실패'); log(errText(p.status, p.body));
          // 조건을 실은 거래(tx_disclosure_removed, 2026-12-25): 이 창에도 사유 문장을 보이고 읽을 시간을 준다 — 아무것도 보내지 않았다
          if (p.body?.reason === 'tx_disclosure_removed') { statusEl().hidden = true; showHint(null, whyOf(p), null); return reply(fail(p, 'tx_prepare_failed'), { closeMs: 15_000 }); }
          return reply(fail(p, 'tx_prepare_failed'));
        }
        // unconfirmed(L15): 상한을 넘겨 끊었다 — 서비스가 그사이 거래를 냈을 수 있다. 서비스 화면이 "전송 실패" 가 아니라 "보냈을 수 있습니다" 로 끝낸다(이 표시를 모르는 옛 화면은 지금처럼 실패로 읽는다)
        if (relay.thrown) { step(relayTimedOut ? '릴레이가 제한 시간 안에 답하지 않았다' : '릴레이 호출 실패'); return reply({ ok: false, reason: 'relay_unavailable', detail: relay.detail, ...(relayTimedOut ? { unconfirmed: true } : {}) }); }
        // 셀프 피드백 4차 O12(래퍼): 중계가 실은 배포·거래 해시(chain_unavailable — 이미 낸 거래)를 서비스 화면까지 넘긴다(그전에는 사유·detail 만)
        if (!relay.ok) { step('릴레이 거절'); log(`${relay.reason ?? ''} ${relay.detail ?? ''}`); return reply({ ok: false, reason: relay.reason ?? 'internal', detail: relay.detail ?? null, ...(WRAP && relay.txHash ? { txHash: relay.txHash } : {}), ...(WRAP && relay.deployTxHash ? { deployTxHash: relay.deployTxHash } : {}) }); }
        step('영수증 대기…'); if (WRAP) say('user_tx_waiting', '거래를 보냈습니다 — 블록에 실리기를 기다리는 중입니다…');
        let rec = { status: 202, body: { pending: true, txHash: relay.txHash } };
        for (let i = 0; i < 30 && rec.status === 202; i++) { rec = await core.recordTx({ r_s: req.r_s, txHash: relay.txHash }); if (rec.status === 202) await new Promise((res) => setTimeout(res, 700)); }
        // 계정이 거절한 거래(2026-12-10 스펙 §15.5 — 끝낸 세션 SessionBounded·지난 유효 블록 Expired): 체인에 실패한 거래로 남았다. 서비스 화면이 거절 문장과 거래 링크를 보인다
        // (그 화면의 결과 칸이 정본). 2026-12-18(사용자 지시 "로그아웃 버튼 누르기 전에는 항상 로그인 상태 유지"): 서비스 화면은 로그인 그대로이고 지갑도 그 세션을 지우지 않는다 —
        // 다시 누르면 중계가 새 거래로 보내고(2026-12-20 9부 M3) recordTx 가 그 영수증으로 같은 사유를 가린다. 사유는 지갑이 체인에서 가린 것(recordTx 의 영수증 status 0)이다.
        // 서비스의 답(relay.rejected)은 recordTx 가 404 no_session 일 때만 쓴다 — 중계가 거절 거래를 보냈는데 그 사이 그 세션이 이 브라우저에서 지워졌다(다른 탭의 로그아웃 등).
        // 영수증이 아직 없거나(202) 기록이 실패하면 거절이라 하지 않는다(지갑이 체인에서 확인하지 않았다 — 2026-12-10 검토) — 아래의 tx_pending·기록 실패로 간다.
        // reason 은 같은 뜻의 세션 사유(revoked_session·expired)다 — 서비스 화면이 rejected 를 모르는 옛 빌드여도 끝난 세션으로 읽는다.
        // 2026-12-11(스펙 attr-save-retires-credential §7): 셋째 사유 StaleRegistryRoot — 이 세션을 만든 자격증명이 등록부에서 내려갔다(속성 저장·계정 폐기). reason 은 stale_credential.
        // 표시를 실었어도 SessionBounded·Expired 일 수 있고, 각자 제 사유로 답한다.
        // 셀프 피드백 4차 O4(래퍼, B M5): 이 브라우저에 그 세션이 없어(404) 영수증을 보지 못했으면 서비스가 가스 추정 때 본 이름을 체인의 거절로 단정하지 않는다 —
        // 서비스 화면이 "서비스는 … 이라고 답했지만 이 브라우저는 체인에서 확인하지 못했습니다" 와 거래 링크를 그린다
        if (WRAP && rec.status === 404 && relay.rejected) {
          step(`서비스는 ${relay.rejected} 로 거절된다고 답했지만 이 브라우저에 그 세션이 없어 확인하지 못했다 — 창을 닫는다.`); say('user_tx_sent_unrecorded', '거래는 보냈지만 결과를 확인하지 못했습니다 — 서비스 화면의 거래 링크로 확인하세요. 창을 닫습니다.');
          return reply({ ok: false, reason: 'tx_record_failed', serviceRejected: relay.rejected, txHash: relay.txHash });
        }
        const rejected = rec.status === 200 && rec.body?.status === 0 ? rec.body.rejected ?? null : rec.status === 404 ? relay.rejected ?? null : null;
        if (rejected === 'SessionBounded' || rejected === 'Expired' || rejected === 'StaleRegistryRoot') {
          step(`계정이 거래를 거절했다(${rejected}) — 창을 닫는다.`); if (WRAP) say('user_tx_rejected', '거래가 거절됐습니다 — 까닭은 서비스 화면에 보입니다. 창을 닫습니다.');
          const base = { ok: false, rejected, txHash: relay.txHash, wallet: rec.body?.wallet ?? null, blockNumber: rec.body?.blockNumber ?? null };
          // 경합으로 거절된 StaleRegistryRoot(2026-12-22 D3 — 지갑이 다시 보낸 둘째 시도, 이 세션의 자격증명은 등록부에 그대로): staleRaced 를 넘긴다 — 서비스 화면이 "증명을 만든 뒤 등록부가
          // 바뀌었다" 로 그린다. reason 은 stale_credential(내려간 자격증명)이 아니라 tx_reverted(그 표시를 모르는 화면도 "되돌려졌습니다" 로 읽는다)
          if (rejected === 'StaleRegistryRoot' && rec.status === 200 && rec.body?.staleRaced === true) return reply({ ...base, reason: 'tx_reverted', staleRaced: true });
          if (rejected === 'StaleRegistryRoot') return reply({ ...base, reason: 'stale_credential' });
          const known = rec.status === 200 && rec.body?.rejected === rejected;
          return reply({ ...base, reason: rejected === 'Expired' ? 'expired' : 'revoked_session', atNonce: known ? rec.body.atNonce ?? null : null, maxHeight: known ? rec.body.maxHeight ?? null : null });
        }
        // 그 밖의 되돌림(2026-12-20 9부 M7, 래퍼만): 중계가 컨트랙트의 어떤 거절이든 체인에 낸다 — InvalidProof·BadSignature·NonceMismatch … 또는 이름을 읽지 못한 'unknown'.
        // 서비스 화면이 "체인(계정 컨트랙트)이 거절했습니다 — <까닭>" 과 거래 링크를 그린다. reason 은 tx_reverted(rejected 를 모르는 옛 화면도 "되돌려졌습니다" 로 읽는다)
        if (WRAP && typeof rejected === 'string' && rejected) {
          step(`계정이 거래를 거절했다(${rejected}) — 창을 닫는다.`); say('user_tx_rejected', '거래가 거절됐습니다 — 까닭은 서비스 화면에 보입니다. 창을 닫습니다.');
          return reply({ ok: false, reason: 'tx_reverted', rejected, txHash: relay.txHash, wallet: rec.body?.wallet ?? null, blockNumber: rec.body?.blockNumber ?? null });
        }
        // 영수증 단계의 실패(2026-12-19 점검 B#2 — 판정 P1): 거래는 이미 나갔다. 래퍼는 코어의 사유(no_session — 다른 탭이 세션을 지웠다, internal·chain_unavailable — 영수증을 못 읽었다)를
        // 그대로 넘기지 않고 "보냈다" 의 두 사유로 모은다 — 서비스 화면이 보냈다고 말하고 링크를 보인다(그전에는 "그 세션이 없습니다"·"예상치 못한 오류 — 다시 해 보세요" 로 읽혔다)
        if (rec.status !== 200) {
          step('영수증 기록 실패'); log(errText(rec.status, rec.body));
          const why = rec.status === 202 ? 'tx_pending' : 'tx_record_failed';
          if (WRAP) say('user_tx_sent_unrecorded', '거래는 보냈지만 결과를 확인하지 못했습니다 — 서비스 화면의 거래 링크로 확인하세요. 창을 닫습니다.');
          return reply({ ok: false, reason: WRAP ? why : rec.body?.reason ?? why, detail: rec.body, txHash: relay.txHash });
        }
        const pub = rec.body;   // 2026-12-25: 영수증 기록에 조건 공개(disclosure·onchainDisclosure)가 없다
        // 블록에 실렸지만 되돌려진 거래(status 0, 2026-11-23)는 실패다 — 그전에는 Executed 가 없어 ok 가 null 이라 성공으로 넘어갔다(가스 추정이 막아 보통은 오지 않았다).
        if (rec.body.status === 0) {
          step('거래가 블록에서 되돌려졌다 — 창을 닫는다.');
          // 셀프 피드백 4차 O4(래퍼): 이름을 체인 상태로 가리지 못한 되돌림 — 읽은 이름이 있으면 그것(rejectedUnconfirmed), 없으면 이름 모름('unknown')으로 서비스 화면이 거절 문장과 링크를 그린다
          if (WRAP) return reply({ ok: false, reason: 'tx_reverted', ...(rec.body.rejectedUnconfirmed ? { rejectedUnconfirmed: rec.body.rejectedUnconfirmed } : { rejected: 'unknown' }), txHash: relay.txHash, wallet: pub.wallet ?? null, blockNumber: rec.body.blockNumber ?? null });
          return reply({ ok: false, reason: 'tx_reverted', detail: relay.expectRevert ?? null, txHash: relay.txHash, wallet: pub.wallet ?? null, blockNumber: rec.body.blockNumber ?? null, ...(p.body.race ? { race: p.body.race } : {}) });
        }
        await postPresence(core);
        // 2026-12-18(사용자 지시 "출금을 초과해서 하면 … 실제로 내고 거절당하는 걸로"): 블록에 실렸지만 계정 안 송금이 실패한 거래(잔액보다 큰 금액 등 — 영수증 status 1·Executed(success=false))는
        // 사유 transfer_failed 로 돌려준다(그전에는 사유 없이 ok:false 라 서비스 화면이 "예상치 못한 오류" 였다). 이 창도 "보냈습니다" 라 하지 않는다
        const xferFailed = rec.body.ok === false;
        if (xferFailed) { step('계정 안 송금 실패 — 창을 닫는다.'); if (WRAP) say('user_tx_transfer_failed', '거래는 블록에 실렸지만 계정 안 송금이 실패했습니다 — 까닭은 서비스 화면에 보입니다. 창을 닫습니다.'); }
        else { step('전송 완료 — 창을 닫는다.'); if (WRAP) say('user_tx_done', '보냈습니다 — 창을 닫습니다.'); }
        // RP 에는 영수증 사실만(지갑·nonce·gas·ok·txHash). 거래에는 선택 공개가 없다(2026-12-25).
        // 셀프 피드백 4차 O2(래퍼): 사유는 코어가 영수증에서 계정이 남긴 까닭 이벤트로 읽은 것(rec.body.inner — 잔액보다 큰 금액이면 transfer_failed, 받는 쪽의 되돌림이면 그 글자)
        return reply({ ok: !xferFailed, ...(xferFailed ? { reason: WRAP ? rec.body.inner ?? 'inner_unread' : 'transfer_failed' } : {}), ...pub, txHash: relay.txHash, deployTxHash: relay.deployTxHash ?? null });
      }

      if (req.type === 'mode3-request') {
        if (config.popupConsent !== false) step('서명할 요청을 확인하고 승인하세요.');
        if (!(await waitDecision())) { step('거절'); return reply({ ok: false, reason: 'user_denied' }); }
        step('세션키로 서명 중…');
        const r = await withUnlock(() => core.request({ r_s: req.r_s, body: req.body, arid: req.arid ?? null, origin: evOrigin }));
        if (r.cancelled) { step('잠금 해제 취소'); return reply({ ok: false, reason: 'user_denied' }); }
        if (r.status !== 200) { step('서명 실패'); log(errText(r.status, r.body)); return reply(fail(r, 'request_failed')); }
        step('서명 완료 — 창을 닫는다.');
        return reply({ ok: true, ...r.body });
      }

      // mode3-authorize
      if (req.reauth === true) {
        // 재승인(R12): web 모드의 세션은 IndexedDB 에 그대로 있어 다시 채울 증인이 없다. 세션이 있고(precheck 이 arid 로 확인) 그 RP 오리진의
        // 것인지만 확인하고 끝낸다 — RP 는 needs_consent 를 web 모드에서 받지 않으므로 보통은 오지 않는 요청이다.
        const s = await meta.session(req.r_s);
        if (!s || (s.origin && s.origin !== evOrigin)) { step('세션 정보를 받지 못했다 — 재승인하지 않는다.'); return reply({ ok: false, reason: 'no_session' }); }
        step('재승인 완료 — 창을 닫는다.');
        return reply({ ok: true, reauth: true });
      }
      /** 로그인·증명(공통 끝부분). idToken·issueN 은 Google 래퍼 경로, authCode 는 passkey-web 의 zkIdP 발급 코드(인증 창에서 받았거나 등록이 함께 준 것). */
      const loginWith = async ({ idToken = null, issueN = null, authCode = null } = {}) => {
        step('로그인·증명 생성 중… (수 초 걸린다)');
        const body = {
          arid: req.arid, origin: req.origin, cert_s: req.cert_s, pk_trace: req.pk_trace, r_s: req.r_s, r_rp: req.r_rp,
          allowAgent: req.allowAgent === '1' || req.allowAgent === true ? '1' : '0',
          factoryAddress: req.factoryAddress ?? null,   // 2026-12-25: attrGateAddress 는 싣지 않는다(AttrGate 를 없앴다)
          disclose: req.disclose ?? null, set: req.set ?? null,
        };
        // verifiedOrigin: Origin 헤더 대신 이 창이 확인한 postMessage 의 오리진(스펙 §3.3). 금고가 잠겨 있으면 잠금 해제 창 → 한 번 다시.
        const lg = await withUnlock(() => core.login(body, { verifiedOrigin: evOrigin, serviceName: cleanServiceName(req.serviceName) || null, policy: req.policy ?? null, idToken, n: issueN, authCode }));   // 이름·정책은 표기용, idToken 은 래퍼 경로(2026-10-16), authCode 는 passkey-web
        if (lg.cancelled) { step('잠금 해제 취소'); return reply({ ok: false, reason: 'user_denied' }); }
        if (lg.status !== 200) { step('로그인 실패'); log(errText(lg.status, lg.body)); return reply(fail(lg, 'login_failed')); }
        // 지갑 안 정보(userCredIssued·attrsChanged)는 RP 에 넘기지 않는다 — 코어 응답에는 원래 없다(에이전트 snap 모드와 같은 경계).
        const { userCredIssued, attrsChanged, ...toRp } = lg.body;
        await postPresence(core);
        step('로그인 성공 — 창을 닫는다.');
        return reply({ ok: true, ...toRp });
      };
      if (WRAP) return await authorizeWrapper(req, evOrigin, { reply });   // 래퍼 방식: Google 을 다녀와 finishWrapper 가 잇는다
      if (PK) return await authorizePasskey(req, evOrigin, back, { reply, loginWith });
      // Google 로 로그인(RP 로그인 흐름, 2026-10-16): zkIdP 의 OIDC 설정을 읽는다 — 꺼져 있으면 Google 경로는 없다.
      const google = req.provider === 'google';
      let oidcCfg = null;
      if (google) {
        try { const k = await Promise.race([core.idp.publicKeys(), new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), 3000))]); if (k?.status === 200 && k.body?.oidc?.enabled) oidcCfg = k.body.oidc; } catch { /* 아래에서 꺼진 것으로 */ }
        if (!oidcCfg) { step('zkIdP 에 Google(OIDC) 설정이 없다.'); return reply({ ok: false, reason: 'oidc_disabled' }); }
      }
      const st = await core.status();
      if (st.status === 200 && !st.body?.registered && !google) {
        // 미등록(스펙 §3.2): Google 로 들어온 요청이면 Google 등록 안내 + 사용자 페이지 링크(이 창에서는 등록하지 않는다). 회신은 지금과 같은
        // not_registered(RP 쪽 표기는 불변). 안내를 읽을 수 있게 창은 15초 뒤에 닫는다(실패 기본 3초).
        const google = req.provider === 'google' && oidc?.enabled;
        const hint = $('authHint');
        hint.textContent = tt(google ? 'user_register_hint_google' : 'user_register_hint') || '먼저 사용자 페이지에서 등록하세요.';
        const a = document.createElement('a'); a.href = `${location.origin}/`; a.target = '_blank'; a.rel = 'noopener'; a.textContent = `${location.origin}/`;
        hint.append(' ', a); hint.hidden = false;
        step('등록 없음');
        return reply({ ok: false, reason: 'not_registered' }, { closeMs: 15_000 });
      }
      // 신원 줄(스펙 §3.2) — provider 가 없는 옛 등록은 데모 계정이다. 상태를 못 읽었으면 줄 없이 진행한다(로그인이 제 사유로 끝난다).
      if (st.status === 200 && st.body?.registered) renderAuthIdentity(st.body.provider ?? 'demo');
      else if (google) renderAuthIdentity(oidcCfg.provider);
      if (config.popupConsent !== false) step('요청을 확인하고 승인하세요.');
      if (!(await waitDecision())) { step('동의 거절'); return reply({ ok: false, reason: 'user_denied' }); }
      // Google 본인 확인(래퍼): 미등록이거나 Google 계정으로 등록된 브라우저면 이 로그인에 묶인 nonce 로 GIS 버튼을 그리고 토큰을 받는다.
      // 데모 계정으로 등록된 브라우저에서는 토큰이 그 계정과 맞지 않으므로 Google 단계 없이 데모 경로로 간다.
      let idToken = null, issueN = null;
      if (google && (!st.body?.registered || (st.body?.provider && st.body.provider !== 'demo'))) {
        // nonce 는 이 로그인의 tag 에 묶인다(2026-11-13) — allowAgent 는 아래 core.login 에 넘기는 값과 같은 식이어야 한다(다르면 oidc_nonce_mismatch).
        const prep = await core.loginPrepare({ arid: req.arid, r_rp: req.r_rp, allowAgent: req.allowAgent === '1' || req.allowAgent === true ? '1' : '0' });
        if (prep.status !== 200) { step('Google 로그인 준비 실패'); log(errText(prep.status, prep.body)); return reply(fail(prep, 'login_failed')); }
        step('Google 로 본인 확인 — 아래 Google 버튼을 누르세요.');
        const got = await googleToken(oidcCfg, prep.body.nonce);
        if (!got.ok) { step('Google 본인 확인 실패'); return reply({ ok: false, reason: got.reason, detail: got.detail ?? null }); }
        idToken = got.idToken; issueN = prep.body.n;
        step('로그인·증명 생성 중… (수 초 걸린다)');
      }
      return await loginWith({ idToken, issueN });
    } catch (e) {
      step('오류');
      log(e.message);
      if (WRAP && sentTx) reply({ ok: false, reason: 'tx_record_failed', detail: e.message, txHash: sentTx });
      else reply({ ok: false, reason: e?.reason ?? 'internal', detail: e.message });
    }
  }
  // passkey-web: 요청 하나 전체를 withSalt 로 감싼다 — 그 안에서 salt 는 처음 한 번만 얻는다(패스키 최대 한 번, R-8). 그 밖의 모드는 지금 그대로.
  // 로그인은 패스키를 새로 묻는다(스펙 2026-11-19 L4) — 비밀번호 창이 빠진 자리의 사람 손이다. 2026-11-20 부터 salt 를 저장하지 않으므로(10분 보관 제거) 어느 요청이든
  // 이 창에서 salt 가 처음 필요할 때 패스키를 묻는다 — fresh 는 코어가 호환으로 받는 표시일 뿐이다(서비스 로그인은 zkIdP 정책이 key 일 때, zkIdP 로그인은 언제나 — 리뷰 M4).
  const isServiceLogin = (req) => (req?.type === 'mode3-authorize' && req.reauth !== true) || req?.type === 'mode3-zkl';   // zkLogin 방식도 서비스 로그인과 같은 패스키 정책
  const run = async (req, evOrigin, back = null) => {
    if (!PK) return handle(req, evOrigin, back);
    const fresh = req?.type === 'mode3-idp-login' || (isServiceLogin(req) && (await issueAuthPolicy()) === 'key');
    return core.withSalt(() => handle(req, evOrigin, back), { fresh });
  };
  // zkIdP 에서 돌아온 길(passkey-web) — ready 를 다시 보내지 않고 저장해 둔 요청을 이어 처리한다. 결과는 가기 전의 발신 오리진(back.origin)으로.
  if (back) { run(back.req, back.origin, back); return; }
  let handled = false;
  const onMessage = (ev) => {
    const req = ev.data;
    // 우리를 연 창이 보낸 것만 본다 — 같은 이름으로 창 참조를 얻은 다른 페이지가 끼어들지 못하게(심층 방어).
    if (handled || ev.source !== window.opener || !req || !TYPES.includes(req.type)) return;
    handled = true;
    window.removeEventListener('message', onMessage);
    return run(req, ev.origin);
  };
  window.addEventListener('message', onMessage);
  renderAuthTitle();
  // 준비 신호는 오리진을 모르는 상태에서 보낸다('*'). 비밀은 실리지 않는다 — 요청을 받고 나서야 오리진을 대조한다.
  window.opener.postMessage({ type: 'mode3-authorize-ready' }, '*');
  step('RP 페이지의 요청을 기다리는 중…');
}
