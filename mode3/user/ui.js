// mode3/user/ui.js — 브라우저 전용 사용자 페이지의 화면(스펙 2026-10-15 §4.2). mode3/wallet.html(에이전트 페이지)의 화면 로직을 옮겼다.
// 치환 규칙(계획 Task 9): 에이전트 HTTP 호출 → user_core 의 같은 이름 함수(같은 { status, body }), 트랜잭션은 RP 의 릴레이로(sendTxViaRelay),
// MetaMask·Snap 코드는 없다. 비밀(s_u·blind_u·세션 개인키·금고 비밀번호·secrets 암호문)은 DOM·localStorage·로그·postMessage 에
// 넣지 않는다 — 코어 응답은 에이전트와 같은 모양이라 비밀이 실리지 않고, safeDetail 이 한 번 더 거른다. 비밀번호 입력칸은 읽자마자 비운다.
import { ZK_CACHE_NAME } from '../../lib/browser/zk_assets.js';
import { PUB_INDEX } from '../../lib/mode3_onchain.js';
import { RECOVER_RESULT_KEY, WRAP_RESULT_KEY, idpAuthUrl, savePending, googleAuthUrl, saveWrapperPending, readAttrRecord, writeAttrRecord, wrapperOidc, wrapperLoginHint, ATTR_COPY_KEY } from './idp_return.js';
import { prepareAndRelay, relayAnswer } from './tx_relay.js';
import { raceLines, raceSummary } from './race_result.js';
import { allowedPredicates } from '../../lib/mode3_attr_schema.js';
export const $ = (id) => document.getElementById(id);
// "트랜잭션 보내기" 의 중계 요청 상한(2026-12-19 남긴 것 L10, 래퍼만) — 서비스의 중계는 계정 배포 확인·거래 제출까지만 기다린다(영수증은 기다리지 않는다). 거래 확인 상한(60초)과 같은 값.
// 승인 창의 출금 중계(popup.js sendRelay)도 같은 값을 쓴다(L15)
export const RELAY_MS = 60_000;

/** 사전 도우미(wallet.html 의 tte·tt·setVerdict·pendingVerdict 와 같다). */
export function textKit(Demo) {
  /** 사전 텍스트를 요소에 쓴다. 사전에 없는 키(= /common 미로딩)면 아무것도 쓰지 않아 HTML 의 기본 텍스트가 남는다. */
  const tte = (el, k, vars) => { const s = Demo.t(k, vars); if (s !== k) el.textContent = s; };
  /** 스크립트가 값과 엮어 만드는 문구 — 사전이 없으면 키를 화면에 흘리지 않고 빈 문자열로 둔다. */
  const tt = (k, vars) => { const s = Demo.t(k, vars); return s === k ? '' : s; };
  /** 결과 카드. title 은 판정 키(사전 verdicts) 또는 ui 키. extra 는 객체이거나 그것을 돌려주는 함수(언어·전문가 전환 때 다시 그린다). */
  function setVerdict(el, ok, title, extra = {}) {
    Demo.verdict(el, () => ({ ok, title: window.DemoStrings?.verdicts?.[title] ? title : Demo.t(title), ...(typeof extra === 'function' ? extra() : extra) }));
  }
  const pendingVerdict = (el, key) => setVerdict(el, null, key, { pending: true });
  return { tte, tt, setVerdict, pendingVerdict };
}

/** '자세히'에 실을 응답 본문. 코어 응답에는 비밀이 없지만(에이전트 snap 모드와 같은 경계) 지갑 밖으로 내면 안 되는 이름은 한 번 더 거른다. */
export const safeDetail = (b) => { const { sk_u, s_u, blind_u, pwd, witness, userCredIssued, attrsChanged, sessionPrivKey, vaultPassword, ...rest } = b ?? {}; return rest; };
export const errText = (status, b) => `${status}: ${b.reason ?? b.error ?? ''}${b.detail ? ` (${b.detail})` : ''}${b.cia ? ` ${JSON.stringify(b.cia)}` : ''}`;

/** 존재 신호(계획 R4) — 정적 서버(같은 오리진)에 core.health() 의 6개 값만 알린다. 실패는 조용히 넘긴다(상태 패널이 늦을 뿐). */
// 래퍼 방식(스펙 2026-11-20 zkwrapper §5): 지갑 서버가 발급 서버와 같다 — "이 브라우저가 서비스 몇 곳에 로그인해 있는가" 같은 신호를 보내지 않는다(user.js 가 끈다).
let presenceOn = true;
export const setPresence = (on) => { presenceOn = Boolean(on); };
export async function postPresence(core) {
  if (!presenceOn) return;
  try { await fetch('/wallet/presence', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(await core.health()) }); }
  catch { /* 정적 서버가 없다 */ }
}

/** kv 의 공개 레코드만 읽는 창구 — 세션의 RP 오리진·arid, 잠금 해제 만료 시각. 비밀(secrets, unlock 의 CryptoKey)은 돌려주지 않는다.
 *  user_core.status() 의 세션 요약에는 origin 이 없다 — 릴레이 주소(그 세션의 RP)와 승인 창의 재승인 대조에 쓴다. */
export function publicMeta(kv) {
  return {
    async session(r_s) {
      try { const s = (await kv.get('sessions'))?.[BigInt(r_s).toString()]; return s ? { origin: s.origin ?? null, arid: String(s.arid) } : null; }
      catch { return null; }
    },
    async unlockedUntil() {
      try { const u = await kv.get('unlock'); return Number.isFinite(u?.expiresAt) ? u.expiresAt : null; }
      catch { return null; }
    },
  };
}

/**
 * 잠금 해제 창(#unlockModal). withUnlock(fn): fn 의 결과가 423(locked)이면 창을 띄우고, 금고가 열리면 fn 을 한 번만 다시 부른다.
 * 취소하면 423 결과에 cancelled:true 를 붙여 돌려준다 — 화면은 그 동작의 결과 카드에 locked 로, 승인 창은 user_denied 로 보인다.
 * 비밀번호는 읽자마자 입력칸에서 지운다. 해제 상태는 IndexedDB 로 공유된다(계획 R3) — 다른 탭은 다음 status() 에서 본다.
 */
/** 2026-10-16: 금고 비밀번호·잠금 해제 창을 없앴다(자동 금고). 호환을 위해 같은 모양을 돌려준다 — withUnlock 은 그냥 fn 을 부른다.
 *  옛 비밀번호 금고가 잠겨 있으면(423) 그 결과가 그대로 화면에 간다("모두 지우기" 뒤 다시 등록하면 자동 금고가 된다). */
export function createUnlocker() {
  return { withUnlock: (fn) => fn(), ask: async () => false };
}

/** 입력칸 하나짜리 비밀번호 창(자기 폐기). 값을 돌려주고 입력칸은 비운다. 취소면 null. */
function askSecret({ modalId, inputId, goId, cancelId }) {
  return new Promise((resolve) => {
    const modal = $(modalId), pw = $(inputId), go = $(goId), cancel = $(cancelId);
    pw.value = ''; modal.hidden = false; pw.focus();
    const done = (v) => {
      modal.hidden = true; pw.value = '';
      go.removeEventListener('click', onGo); cancel.removeEventListener('click', onCancel); pw.removeEventListener('keydown', onKey);
      resolve(v);
    };
    const onGo = () => { const v = pw.value; if (v) done(v); };
    const onCancel = () => done(null);
    const onKey = (ev) => { if (ev.key === 'Enter') onGo(); else if (ev.key === 'Escape') onCancel(); };
    go.addEventListener('click', onGo); cancel.addEventListener('click', onCancel); pw.addEventListener('keydown', onKey);
  });
}

/** oidc: zkIdP 의 public_keys.oidc({ enabled, provider, clientId, issuer }) — user.js 가 읽어 넘긴다. 못 읽으면 기본값(꺼짐)이라 Google 버튼만 숨는다.
 *  passkey: passkey-web 의 { derive, create }(user.js — RP ID 는 설정의 사용자 오리진 호스트). 설정 카드의 두 버튼만 직접 부른다. */
export function mountUi({ core, prover, config, Demo, meta, demoReset = false, passkey = null }) {
  const { tte, tt, setVerdict, pendingVerdict } = textKit(Demo);
  // zkWrapper 홈(2026-11-20 스펙 zkwrapper §6): 래퍼 방식에서만 안내 카드를 보인다. 운영자·관리자 화면은 발급 서버(ciaUrl)에 있다.
  if (config.wrapper === true) {
    const home = document.getElementById('homeGuide');
    if (home) {
      // 홈의 링크는 이름으로 부르고 주소는 title 에(2026-11-30 — 하나는 전체 주소, 하나는 /user, 하나는 이름이었다)
      const op = document.getElementById('homeOpLink'); if (op) { op.href = `${config.ciaUrl}/rp`; op.title = op.href; }   // 2026-11-27: 운영자 화면 링크
      const adm = document.getElementById('homeAdminLink'); if (adm) { adm.href = `${config.ciaUrl}/admin`; adm.title = adm.href; }
      { const fl = document.getElementById('homeFlowLink'); if (fl) fl.title = fl.href; const ul = document.getElementById('homeUserLink'); if (ul) ul.title = ul.href; }   // 2026-11-26: 따로 둔 버튼 — 글자는 문구(home_admin_btn)
      home.hidden = false;
    }
    // π_IdP 가 없다 — "zkIdP 에 낸 π_IdP 도 보기" 를 두지 않는다
    const pk = document.getElementById('proofsKindBtn'); if (pk) pk.hidden = true;
    // 계정 자기 폐기는 비밀번호를 묻는다 — 래퍼 방식에는 비밀번호가 없다(최종 검토 I-1). 버튼 대신 안내를 둔다.
    const sr = document.getElementById('selfRevokeBtn');
    // 2026-11-24(스펙 home-and-account-recovery 2부): 그 자리에 Google 확인으로 하는 "내 계정 폐기"(패스키 없음 — Google 왕복). 등록돼 있을 때만 보인다(renderIdentity).
    if (sr) {
      sr.hidden = true;
      const b = document.createElement('button'); b.type = 'button'; b.id = 'wrapRevokeAccountBtn'; b.className = 'danger'; b.hidden = true;
      b.dataset.i18n = 'wallet_wrap_revoke_account_btn'; b.textContent = tt('wallet_wrap_revoke_account_btn') || '내 계정 폐기';
      sr.after(b);
    }
    // H2(같은 스펙 1.2a): 사용자 1단계 뒤에 가 볼 서비스 — 설정의 rpServices(승인된 서비스의 이름·주소)
    const svcHost = document.getElementById('homeSvcLinks');
    const svcs = Array.isArray(config.rpServices) ? config.rpServices.filter((x) => x && typeof x.origin === 'string' && /^https?:\/\//.test(x.origin)) : [];
    if (svcHost && svcs.length) {
      const label = document.createElement('span'); label.className = 'muted'; label.dataset.i18n = 'home_svc_label'; label.textContent = tt('home_svc_label') || '가 볼 서비스:';
      svcHost.append(' ', label);
      svcs.forEach((x, i) => { const a = document.createElement('a'); a.href = `${x.origin}/`; a.target = '_blank'; a.rel = 'noopener'; a.textContent = typeof x.name === 'string' && x.name ? x.name : new URL(x.origin).host; svcHost.append(i ? ' · ' : ' ', a); });
    }
    // 2026-11-24(화면 점검 5번): 홈이 길다 — 영지식 증명 표·시연 버튼·공개할 속성 조건은 처음에 접어 두고, 편 상태만 이 브라우저에 기억한다(로그인 전체 플로우 카드와 같은 방식).
    // 카드 제목·설명은 그대로 보이고, 설명 아래 내용만 <details> 로 옮긴다(id·이벤트는 그대로 따라간다).
    const remember = (d, key) => {
      try { d.open = localStorage.getItem(key) === '1'; } catch { d.open = false; }
      d.addEventListener('toggle', () => { try { localStorage.setItem(key, d.open ? '1' : '0'); } catch { /* 기억하지 못할 뿐 */ } });
    };
    for (const [cardId, foldId, key, labelKey, fb] of [['proofsCard', 'proofsFold', 'mode3_proofs_open', 'user_proofs_fold', '증명 보기'], ['demoCard', 'demoFold', 'mode3_demo_open', 'wallet_demo_fold', '시연 버튼 보기']]) {
      const desc = document.getElementById(cardId)?.querySelector('.desc');
      if (!desc) continue;
      const d = document.createElement('details'); d.id = foldId;
      const sum = document.createElement('summary');
      if (foldId === 'demoFold') sum.dataset.i18n = labelKey;
      sum.textContent = tt(labelKey, { n: '0' }) || fb;
      d.appendChild(sum);
      while (desc.nextSibling) d.appendChild(desc.nextSibling);
      desc.after(d);
      remember(d, key);
    }
    const disc = document.getElementById('discloseBox');
    if (disc) remember(disc, 'mode3_disclose_open');
  }
  const WRAP = config.wrapper === true;
  const { withUnlock } = createUnlocker({ core, Demo });
  // /wallet/config 대신 /user/config(같은 오리진). minAge·allowedCountries 는 없다 — claim 버튼이 기본값으로 대신한다(에이전트와 같다).
  const cfg = { ...config, secrets: config.secrets ?? 'web' };
  // passkey-web(2026-11-17 계획 Task 7): salt 는 패스키 — 설정 카드·salt 보기·연결 끊기·계정 복구 카드를 보이고, 등록 폼·복구 코드는 숨긴다.
  const PK = cfg.secrets === 'passkey-web';
  // 패스키는 설정의 사용자 오리진 호스트(RP ID)에서만 쓸 수 있다 — 다른 호스트(127.0.0.1 등)로 열면 WebAuthn 을 부르지 않고 안내만 한다.
  const pkOriginOk = PK && (() => { try { return location.hostname === new URL(cfg.walletOrigin).hostname; } catch { return false; } })();
  let pkState = null;        // core.passkeyState() 본문 { credentialId, createdAt, info } — 공개값만(salt 없음)
  let lastAttrs = null;      // core.status() 가 준 값 — "정확히 공개" 버튼이 쓴다
  let lastSessions = {};     // core.status() 의 sessions — 선택된 세션의 attrGateAddress 로 claim 버튼이 폼을 채운다(스펙 §6.1)
  let lastStatus = null;     // 마지막 core.status() 본문(언어·전문가 전환 때 다시 그린다)
  let lastProof = null;      // 마지막 트랜잭션 증명 시간·캐시 히트(전문가 줄)
  let statusError = null;    // 상태를 못 읽었을 때의 원문
  let serverAttrSeen = false;   // 이 화면이 서버의 저장값(R3)을 맞춰 봤는가 — 패스키로 열거나 저장한 뒤 참(새로 고침으로 열린 화면은 거짓 — 2026-12-19 점검 B#4)
  const progress = { txOk: false, disclosed: false, revoked: false };   // 이 페이지가 아는 완료 신호(세션 중 메모리)
  let attrSchema = null;     // core.attrSchema() — 이름 ↔ 코드, 슬롯 타입(스펙 2)
  // U2: #discCountry 의 기본값은 내 국가다. 한 번이라도 사용자가 손대면 5초 주기 refresh() 가 다시 되돌리지 않는다.
  let countryTouched = false;
  // 등록 전·"속성 저장" 전에 입력 중인 attrN 값을 5초 주기 refresh() 가 지우지 않게 막는 플래그(wallet.html 과 같다).
  let profileDirty = false;
  let zk = { kind: 'idle' };  // 증명 키 내려받기 상태(#zkProgress): idle | loading{name,pct} | ready | fail{detail}

  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  /** 2026-10-15 W5: 예비 1·예비 2(extra1·extra2) 슬롯은 화면에서 미사용 슬롯처럼 숨긴다(wallet.html 과 같다). */
  const isSpareSlot = (slot) => slot?.name === 'extra1' || slot?.name === 'extra2';
  /** 신원 카드의 속성 입력을 스키마 타입대로 그린다 — int 는 숫자, enum 은 선택 목록(이름), string 은 글자 입력. */
  function renderAttrsForm() {
    attrSchema.slots.forEach((slot, k) => {
      if (slot.type === 'unused' || isSpareSlot(slot)) return;
      const dd = $('attr' + k).closest('dd');
      let input;
      if (slot.type === 'enum') {
        input = document.createElement('select');
        const none = document.createElement('option'); none.value = ''; none.textContent = '—'; input.appendChild(none);
        for (const name of Object.keys(slot.values)) { const o = document.createElement('option'); o.value = name; o.textContent = name; input.appendChild(o); }
      } else {
        input = document.createElement('input');
        input.size = slot.type === 'int' ? 6 : 10;
      }
      input.id = 'attr' + k;
      input.addEventListener(slot.type === 'enum' ? 'change' : 'input', () => { profileDirty = true; });
      dd.replaceChildren(input);
    });
    if (PK) lockAttrInputs();
  }
  /** passkey-web: 속성은 속성 커밋먼트 도구에서만 바꾸고 이 화면에는 저장 버튼이 없다 — 신원 카드의 속성 칸을 읽기 전용으로(선택 목록은 끔). */
  function lockAttrInputs() {
    for (let k = 0; k < 6; k++) { const el = $('attr' + k); if (!el) continue; if (el.tagName === 'SELECT') el.disabled = true; else el.readOnly = true; }
  }
  /** 신원 카드의 { slot.name: 입력값 } — unused 아닌 슬롯만. 등록·속성 저장의 profile 이 된다. */
  function readProfileForm() {
    const out = {};
    (attrSchema?.slots ?? []).forEach((slot, k) => { if (slot.type !== 'unused') out[slot.name] = $('attr' + k).value.trim(); });
    return out;
  }
  /** 국가 선택(#discCountry)의 옵션을 스키마의 이름→코드로 채운다(U2). */
  function populateCountrySelect() {
    const sel = $('discCountry');
    sel.textContent = '';
    const none = document.createElement('option'); none.value = '';
    tte(none, 'wallet_disc_country_none'); if (!none.textContent) none.textContent = '공개 안 함';
    sel.appendChild(none);
    const slot1 = attrSchema?.slots?.[1];
    if (slot1?.type === 'enum') {
      for (const [name, code] of Object.entries(slot1.values)) { const o = document.createElement('option'); o.value = String(code); o.textContent = name; sel.appendChild(o); }
    }
  }
  /** zkIdP 의 속성 스키마(코어가 받아 둔다). unused 행과 예비 슬롯(W5)은 숨긴다. */
  async function loadAttrSchema() {
    try { const r = await core.attrSchema(); attrSchema = r.status === 200 ? r.body.schema : null; } catch { attrSchema = null; }
    if (!attrSchema) return;
    attrSchema.slots.forEach((slot, k) => {
      // 래퍼(2026-12-21 사용자 결정 ④): 범위 조건을 받지 않는 슬롯(국가 enum·예비 string)의 범위 줄은 늘 predicate_type 으로 끝났다 — 그 줄만 없앤다(국가는 "집합 소속 조건" 으로 건다)
      if (WRAP && slot.type !== 'unused' && !allowedPredicates(attrSchema, k).range) { const r = $('dk' + k)?.closest('div'); if (r) { r.hidden = true; $('dk' + k).checked = false; } }
      if (slot.type !== 'unused' && !isSpareSlot(slot)) return;
      const row = $('dk' + k).closest('div');
      row.hidden = true; $('attr' + k).closest('dd').previousElementSibling.hidden = true; $('attr' + k).closest('dd').hidden = true; $('setSlot').querySelector(`option[value="${k}"]`).hidden = true;
    });
    populateCountrySelect();
    renderAttrsForm();
    if (WRAP) { drawAttrCard(); await loadAttrRec(); }
  }
  // ---- 내 속성(스펙 2026-11-25 user-attr-card, 래퍼 방식의 /user) — 속성 도구와 같은 기록(localStorage)을 쓴다. salt 는 코어 밖으로 나오지 않는다 ----
  let attrRec = null, attrCardDirty = false, attrSaving = false;   // attrSaving: 저장 요청이 진행 중이다(버튼을 잠가 둔다)   // attrRec: 이 브라우저의 기록 { auid, profile } 또는 null. dirty: 고치는 중인 칸을 새로고침이 덮지 않게
  const ATTR_LABEL = { birthYear: 'attr_birth_year', country: 'attr_country' };
  const attrCardSlots = () => (attrSchema?.slots ?? []).filter((s) => s.type !== 'unused' && !isSpareSlot(s));
  async function loadAttrRec() { try { attrRec = await readAttrRecord({ fetch: window.fetch.bind(window), localStorage: window.localStorage }); } catch { attrRec = null; } renderAttrCard(); }
  /** 칸을 스키마대로 만든다(renderAttrsForm 과 같은 규칙 — int 입력, enum 선택, 미사용·예비 칸은 없다). 신원 카드의 칸은 2초마다 등록된 값으로 덮이므로 따로 둔다. */
  function drawAttrCard() {
    const dl = $('attrCardFields'); dl.replaceChildren();
    for (const slot of attrCardSlots()) {
      const dt = document.createElement('dt'), dd = document.createElement('dd'); dt.dataset.slot = slot.name;
      let el;
      if (slot.type === 'enum') { el = document.createElement('select'); el.append(new Option('—', '')); for (const name of Object.keys(slot.values)) el.append(new Option(name, name)); }
      else { el = document.createElement('input'); el.size = slot.type === 'int' ? 6 : 10; if (slot.type === 'int') el.inputMode = 'numeric'; }
      el.id = `wa_${slot.name}`; el.addEventListener(slot.type === 'enum' ? 'change' : 'input', () => { attrCardDirty = true; });
      dd.append(el); dl.append(dt, dd);
    }
  }
  const sameProfile = (a, b) => attrCardSlots().every((s) => String(a?.[s.name] ?? '') === String(b?.[s.name] ?? ''));
  /** 보이는 값: 저장한 기록이 있으면 그것(다음 로그인에 반영될 값), 없으면 등록된 값. */
  function renderAttrCard() {
    if (!WRAP || !attrSchema) return;
    for (const dt of $('attrCardFields').querySelectorAll('dt')) dt.textContent = tt(ATTR_LABEL[dt.dataset.slot] ?? '') || dt.dataset.slot;
    const s = lastStatus, reg = s?.registered ? s.profile ?? {} : null, shown = attrRec?.profile ?? reg ?? {};
    if (!attrCardDirty) for (const slot of attrCardSlots()) { const el = $(`wa_${slot.name}`); if (el && document.activeElement !== el) el.value = shown[slot.name] ?? ''; }
    const filled = (p) => attrCardSlots().some((x) => String(p?.[x.name] ?? '') !== '');
    // 상태 줄은 결과 문구와 같은 기준으로 말한다(2026-11-29 — 따로 정하면 "같은 자격증명으로 들어갑니다" 옆에 "다음 로그인부터 반영됩니다" 가 나왔다):
    // 그 값이 서버의 어디에 있는가(ATTR_COPY_KEY — 저장 때 서버의 지금 값과 견준 결과이고, 로그인이 반영하면 applied 가 된다)를 먼저 본다. 이 브라우저의 등록은 낡았을 수 있어(다른 기기가 그 뒤 속성을
    // 바꿨다) 그것과 같다고 "반영됨" 이라 하지 않는다(2026-11-29 3차 점검 M1) — applied: 마지막 로그인의 값 · stored: 저장만 한 값 · failed: 이 브라우저에만 있다(올리지 못했다) · unknown: 서버에 계정이 아직 없다.
    const flag = (() => { try { return localStorage.getItem(ATTR_COPY_KEY); } catch { return null; } })();
    const key = WRAP && s?.accountRevoked ? 'user_attr_state_revoked'
      // 새로 고침으로 열린 화면(B#4): 다른 기기가 그 뒤 저장했을 수 있어 이 브라우저의 표시만으로 "반영됨"·"다음 로그인" 이라 하지 않는다
      : WRAP && document.body.dataset.wrapView === 'open' && !serverAttrSeen ? 'user_attr_state_unchecked'
      : attrRec && s?.registered && s.auid && String(s.auid) !== String(attrRec.auid) ? 'user_attr_state_mismatch'
      : !attrRec ? (filled(reg) ? 'user_attr_state_applied' : 'user_attr_state_none')
      // retired(2026-12-11 스펙 attr-save-retires-credential): 임시 사본을 올리고 옛 자격증명을 등록부에서 내렸다 — stored 와 같이 다음 로그인이 반영한다("저장됨 — 다음 로그인부터 새 속성으로")
      : flag === 'applied' ? 'user_attr_state_applied' : flag === 'failed' ? 'user_attr_state_local' : flag === 'retired' || flag === 'stored' || flag === 'unknown' ? 'user_attr_state_pending'   // unknown(등록 없는 브라우저의 첫 저장 — 서버에 계정이 아직 없다)도 다음(첫) 로그인이 반영한다
      // next(2026-12-14 셀프 피드백 3 F7): 마지막 로그인의 값과 같지만 그 자격증명은 앞 저장이 이미 내렸다(바꿨다가 되돌린 값) — "로그인에 반영됐습니다" 가 아니라 다음 로그인이 올린다
      : flag === 'next' ? 'user_attr_state_next'
      : reg && sameProfile(attrRec.profile, reg) ? 'user_attr_state_applied' : 'user_attr_state_pending';   // 표시가 없는 옛 기록만 이 브라우저의 등록과 견준다
    $('attrState').textContent = tt(key) || '';
  }
  /** 저장 결과의 덧붙임 문장(2026-12-11 스펙 attr-save-retires-credential §7·D11 — 세션 이야기는 하지 않는다). 제목은 늘 "저장했습니다" 다.
   *  copy: retired(임시 사본을 올리고 옛 자격증명을 등록부에서 내렸다) | applied(서버의 반영된 값과 같다) | stored(임시 사본만 — 내릴 자격증명이 없었다) | failed(서버에 못 올렸다) | unknown(서버에 계정이 없다).
   *  mirrorLag: 내렸지만 응용 체인의 거울이 30초 안에 따라오지 않았다. notRetired: 내려야 했는데 못 내렸다(까닭 — chain_unavailable·cred_unknown·publish_failed·cred_changed·server_no_cred 등). */
  function attrSavedSummary(body, copy) {
    const parts = [];
    if (copy === 'applied' || (body.registered && body.same)) parts.push(tt('user_attr_saved_same'));
    if (copy === 'failed') parts.push(tt('user_attr_saved_no_copy') || '서버에 임시 사본을 올리지 못했습니다 — 로그인하기 전에 이 브라우저를 지우면 이 값은 되찾을 수 없습니다.');
    if (copy === 'retired' && body.mirrorLag === true) parts.push(tt('user_attr_saved_mirror_lag') || '응용 체인 반영이 늦습니다 — 잠시 뒤부터 적용됩니다.');
    // vault_empty(재검토 N4): 사본이 없는 계정은 다시 저장해도 같다 — "다시 저장하면 다시 시도" 를 말하지 않는다(서버에 임시 사본도 둘 수 없어 copy 는 대개 failed 다)
    if (typeof body.notRetired === 'string' && body.notRetired) parts.push(tt(body.notRetired === 'vault_empty' ? 'user_attr_saved_not_applied_no_copy' : copy === 'failed' ? 'user_attr_saved_not_applied_local' : 'user_attr_saved_not_applied') || '등록부에는 아직 반영하지 못했습니다.');
    return parts.filter(Boolean).join(' ');
  }
  $('attrSaveBtn').addEventListener('click', async () => {
    const btn = $('attrSaveBtn'), outEl = $('attrCardVerdict'); if (!WRAP || attrSaving) return;   // 저장 중 재클릭은 무시한다(버튼은 활성 — data-busy 표시)
    // 2026-12-18(사용자 지시 "다른 버튼들도 항상 활성화하되 동작할 수 없을 땐 오류 메시지 출력"): 폐기된 계정이면 버튼을 잠그지 않고 누를 때 까닭을 말한다(서버가 답하는 사유와 같은 account_disabled)
    // 2026-12-22(D4): 이 브라우저의 폐기 표시로 멈춘다 — 사유는 account_disabled_local("이 브라우저가 아는 바로는 …", 표시를 지우는 길을 말한다)
    if (lastStatus?.accountRevoked) { setVerdict(outEl, false, 'user_attr_save_failed', { reason: 'account_disabled_local' }); return; }
    attrSaving = true; btn.dataset.busy = '1'; btn.setAttribute('aria-busy', 'true');
    // 진행 줄(2026-12-11 §7): 저장은 게시 거래와 응용 체인의 거울을 기다린다(보통 수 초, 길게는 2분) — 그동안 이 줄이 남고 다시 눌러도 저장하지 않는다. 이 브라우저에 등록이 없으면 등록부를 말하지 않는다
    // (등록 없는 브라우저도 계정에 자격증명이 살아 있으면 내리지만, 그때도 "저장하는 중…" 은 참이다)
    pendingVerdict(outEl, lastStatus?.registered ? 'user_attr_saving' : 'user_attr_saving_plain');
    try {
      const profile = Object.fromEntries(attrCardSlots().map((s) => [s.name, $(`wa_${s.name}`).value.trim()]));
      // 앞날의 출생연도는 스키마(1900~2100)는 받지만 값으로는 말이 안 된다 — 저장 전에 말한다(2026-12-02)
      if (/^[0-9]{4}$/.test(profile.birthYear ?? '') && Number(profile.birthYear) > new Date().getFullYear()) { setVerdict(outEl, false, 'user_attr_save_failed', { reason: 'attr_future_year' }); return; }
      // 새로 고침으로 열린 화면의 첫 저장(2026-12-19 L8 — 점검 B#4 나머지): 서버의 저장값과 아직 맞춰 보지 않았다. 패스키를 물은 뒤(그 salt 를 이 화면이 든다 — 저장은 다시 묻지 않는다)
      // 서버 사본을 먼저 읽어, 이 화면이 바탕으로 삼은 값보다 더 새 값(R3 과 같은 기준 — 저장만 해 둔 더 새 값)이 있으면 저장하지 않고 그 값을 칸에 불러온다. 사본을 못 읽으면 저장하지 않는다
      if (document.body.dataset.wrapView === 'open' && !serverAttrSeen) {
        const o = await core.wrapperOpen({});
        if (o.status !== 200) { setVerdict(outEl, false, 'user_attr_save_failed', { reason: o.body?.reason ?? `HTTP ${o.status}`, detail: safeDetail(o.body ?? {}) }); return; }
        if (o.body.attrError) { setVerdict(outEl, false, 'user_attr_save_failed', { reason: o.body.attrError }); return; }
        serverAttrSeen = true;
        await loadAttrRec();
        const attr = o.body.attr ?? null;
        const mine = attrRec && String(attrRec.auid ?? '') === String(o.body.auid ?? '') ? attrRec : null;
        const base = mine?.profile ?? (lastStatus?.registered ? lastStatus.profile ?? {} : {});
        const newer = Boolean(attr?.record) && (!mine || (attr.pending && Number.isFinite(attr.at) && Number.isFinite(mine.at) && attr.at > mine.at));
        if (newer && !sameProfile(base, attr.record.profile)) {
          writeAttrRecord(localStorage, attr.record, attr.at, attr.pending ? 'stored' : 'applied');
          await loadAttrRec(); attrCardDirty = false;
          for (const slot of attrCardSlots()) { const el = $(`wa_${slot.name}`); if (el) el.value = attr.record.profile?.[slot.name] ?? ''; }   // 엔터로 저장했으면 칸에 초점이 있다 — renderAttrCard 는 그 칸을 건너뛰므로 여기서 채운다
          renderAttrCard();
          setVerdict(outEl, false, 'user_attr_save_failed', { reason: 'attr_newer_elsewhere' });
          return;
        }
        renderAttrCard();
      }
      const r = await core.wrapperAttrRecord({ profile });
      if (r.status !== 200) { setVerdict(outEl, false, 'user_attr_save_failed', { reason: r.body?.reason ?? `HTTP ${r.status}`, detail: safeDetail(r.body) }); return; }
      await loadAttrRec();   // 데모 리셋 표시를 먼저 맞춘다 — 처음 보는 리셋이면 readAttrRecord 가 기록을 비우므로, 쓴 뒤에 맞추면 방금 쓴 기록이 지워진다
      // V10: 이 값이 서버에도 있는가 — 'retired'(임시 사본을 올리고 옛 자격증명을 내렸다, 2026-12-11) | 'applied'(등록된 값과 같다) | 'stored'(임시 사본으로 올렸다) | 'failed'(못 올렸다 — 그렇다고 말한다) | 'unknown'(등록 없는 브라우저의 저장을 서버가 받지 않았다 — 첫 저장이면 정상이라 말하지 않는다)
      const copy = typeof r.body.copy === 'string' ? r.body.copy : 'failed';
      // 서버의 반영된 값과 같아도(applied) 살아 있는 자격증명이 없으면(credLive false — 앞 저장이 내렸다) 표시는 next(다음 로그인이 올린다, 2026-12-14 F7)
      writeAttrRecord(localStorage, r.body, r.body.at, copy === 'applied' && r.body.credLive === false ? 'next' : copy);   // 기록의 시각: 서버에 올렸으면 서버가 붙인 시각(다른 기기의 저장과 한 시계로 견준다), 아니면 이 기기의 시각
      attrCardDirty = false; serverAttrSeen = true; await loadAttrRec();   // 저장이 서버의 지금 값과 견줬다(B#4)
      // 2026-12-04(사용자 지시)·2026-12-11(스펙 §7): 저장 뒤에는 "저장했습니다" 만 — 세션·다음 로그인 이야기를 붙이지 않는다. 덧붙이는 것은 사실이 그와 다를 때뿐이다:
      // 바뀐 것이 없을 때, 서버에 올리지 못했을 때, 응용 체인이 늦을 때, 등록부에 반영하지 못했을 때(attrSavedSummary)
      setVerdict(outEl, true, 'user_attr_saved', () => ({ summary: attrSavedSummary(r.body, copy) }));
    } catch (e) { setVerdict(outEl, false, 'user_attr_save_failed', { reason: e?.name === 'QuotaExceededError' || e?.name === 'SecurityError' ? 'storage_unavailable' : 'internal', detail: e?.message }); }
    finally { attrSaving = false; delete btn.dataset.busy; btn.removeAttribute('aria-busy'); }
  });
  /** 집합 원소를 이름으로 적었으면 코드로(enum 슬롯). 그 밖은 그대로 — 코어가 형식을 검사한다. */
  function encodeMember(slot, token) {
    const s = attrSchema?.slots?.[slot];
    if (s?.type === 'enum' && Object.prototype.hasOwnProperty.call(s.values, token)) return String(s.values[token]);
    return token;
  }
  const profileText = (profile) => Object.entries(profile ?? {}).filter(([k, v]) => v !== '' && !isSpareSlot({ name: k })).map(([k, v]) => `${k}=${v}`).join(', ');

  // ---- 안내 바·작은 그리기 도우미 ----
  function renderGuide() {
    const s = lastStatus;
    const sessions = s ? Object.keys(s.sessions ?? {}).length : 0;
    // 안내 바 링크(2026-10-16 복원): 에이전트 페이지처럼 RP1·RP2 도 넣는다 — 설정의 rpOrigins(첫 RP, 두 번째 RP).
    const links = { rp: cfg.rpOrigins?.[0] ?? null, rp2: cfg.rpOrigins?.[1] ?? null, admin: s?.ciaUrl ? `${s.ciaUrl}/admin` : null, account: s?.ciaUrl ? `${s.ciaUrl}/account` : null };
    if (Demo.tour?.enabled) { Demo.tour.evaluate({ progress: { registered: !!s?.registered, login: sessions > 0, used: progress.txOk, disclosed: progress.disclosed, revoked: progress.revoked }, links }); return; }
    const done = [];
    if (s?.registered) done.push('register');
    if (sessions) done.push('login');
    if (progress.txOk) done.push('use');
    if (progress.disclosed) done.push('disclose');
    if (progress.revoked) done.push('revoke');
    const current = !s?.registered ? 'register' : !sessions ? 'login' : !progress.txOk ? 'use' : 'disclose';
    Demo.guide({ done, current, links });
  }
  /** 짧게 줄인 값 + 전체 값은 title 로(둘 다 공개 값이다 — 비밀은 status 에 실리지 않는다). */
  function shortCode(full, n = 12) {
    const c = document.createElement('code');
    const s = String(full ?? '');
    c.textContent = n === 12 ? Demo.short(s) : s.length > n ? `${s.slice(0, n)}…` : s;   // 기본은 공용 규칙(주소 6…4, 그 밖 10…8) — 길이를 따로 준 곳만 앞부분
    c.title = s;
    return c;
  }
  function kvRow(dl, label, value, expert = false) {
    const dt = document.createElement('dt');
    const dd = document.createElement('dd');
    if (label instanceof Node) dt.appendChild(label); else dt.textContent = label;
    if (value instanceof Node) dd.appendChild(value); else dd.textContent = value;
    if (expert) { dt.className = 'expert'; dd.className = 'expert'; }
    dl.append(dt, dd);
  }
  const termEl = (name) => { const s = document.createElement('span'); s.dataset.term = name; s.textContent = Demo.term(name); return s; };

  // ---- 신원 카드 ----
  /** 국가 선택 기본값(내 국가) + 슬롯 2·3 체크박스의 "값 없음" 비활성화(U2). */
  function updateDiscloseForAttrs() {
    if (!countryTouched) {
      const sel = $('discCountry');
      const mine = lastAttrs ? String(lastAttrs[1]) : '';
      sel.value = mine !== '' && mine !== '0' && sel.querySelector(`option[value="${mine}"]`) ? mine : '';
    }
    for (const k of [2, 3]) {
      if (attrSchema?.slots?.[k]?.type === 'unused') continue;
      const noValue = !lastAttrs || String(lastAttrs[k]) === '0';
      $('dk' + k).disabled = noValue;
      if (noValue) $('dk' + k).checked = false;
      const note = $('discNoValue' + k);
      if (note) note.hidden = !noValue;
    }
  }
  function renderIdentity() {
    const s = lastStatus;
    lastAttrs = s?.attrs ?? null;
    updateDiscloseForAttrs();
    if (!profileDirty) {
      if (attrSchema) attrSchema.slots.forEach((slot, k) => { if (slot.type !== 'unused') $('attr' + k).value = s?.profile?.[slot.name] ?? ''; });
      else for (let k = 0; k < 6; k++) $('attr' + k).value = s?.attrsView?.[k]?.display ?? (lastAttrs ? lastAttrs[k] : '');
    }
    // 래퍼 방식(2026-11-24, 스펙 home-and-account-recovery H4): "미사용" 칸은 숨기고, 속성이 하나도 없으면 한 줄로 알린다. "내 계정 폐기" 는 등록돼 있을 때만.
    if (WRAP) {
      if (attrSchema) attrSchema.slots.forEach((slot, k) => { if (slot.type !== 'unused') return; const dd = $('attr' + k)?.closest('dd'); if (dd) { dd.hidden = true; if (dd.previousElementSibling?.tagName === 'DT') dd.previousElementSibling.hidden = true; } });
      $('attrEmptyNote').hidden = !(s?.registered && Array.isArray(lastAttrs) && lastAttrs.every((a) => String(a) === '0'));
      // 2026-12-20(판정 S7): "내 계정 폐기" 는 늘 보인다 — 등록이 없거나 이미 폐기된 계정이면 누를 때 까닭을 말한다(그전에는 숨었다)
      const rb = $('wrapRevokeAccountBtn'); if (rb) rb.hidden = false;
      // 폐기된 계정: 맨 위에서 그렇게 말한다. 해도 거절될 동작(속성 저장·Google 계정 더하기)은 2026-12-18 부터 잠그지 않고 누를 때 까닭을 말한다(그전에는 disabled)
      $('accountRevokedCard').hidden = !s?.accountRevoked;
      // 할 수 없는 일의 안내도 바꾼다 — 버튼 옆에 까닭을 말한다(2026-12-01). 보내기 카드는 폐기된 계정에서도 감추지 않는다(2026-12-20 판정 S2 — 남은 세션의 거래는 사유 문장이나 체인의 거절로 끝난다)
      { const h = document.querySelector('[data-i18n="user_logins_add_hint"], [data-i18n="user_logins_add_hint_revoked"]'); if (h) { const k = s?.accountRevoked ? 'user_logins_add_hint_revoked' : 'user_logins_add_hint'; if (h.dataset.i18n !== k) { h.dataset.i18n = k; h.textContent = tt(k) || h.textContent; } } }
      { const n = document.querySelector('[data-i18n="wallet_sessions_note"]'); if (n) n.hidden = Boolean(s?.accountRevoked); }   // "로그인은 서비스 페이지에서 시작합니다" 가 "로그인할 수 없습니다" 바로 아래에 있었다
    }
    // 래퍼 방식(2026-11-24): 속성 기본값이 없다 — 빈 칸은 "넣지 않음" 으로 보인다
    if (WRAP && attrSchema) attrSchema.slots.forEach((slot, k) => {
      const el = $('attr' + k); if (!el || slot.type === 'unused') return;
      const label = tt('user_attr_unset') || '넣지 않음';
      if (el.tagName === 'INPUT') el.placeholder = label; else { const o = el.querySelector('option[value=""]'); if (o) o.textContent = label; }
    });
    const badge = $('regBadge');
    badge.className = `badge ${s?.registered ? 'ok' : 'muted'}`;
    tte(badge, s?.registered ? 'wallet_reg_yes' : 'wallet_reg_no');
    const uc = s?.userCred ?? null;
    const credKey = !uc ? 'wallet_cred_none' : uc.revoked === true ? 'wallet_cred_revoked' : uc.revoked === false ? 'wallet_cred_yes' : 'wallet_cred_unknown';
    // Google 등으로 등록한 계정이면 어느 발급자의 계정인지 덧붙인다(데모 계정·provider 없는 옛 등록은 uid 만).
    const providerNote = s?.registered && s.provider && s.provider !== 'demo' ? tt('user_identity_provider', { provider: s.provider }) : '';
    $('regInfo').textContent = s?.registered ? [tt('wallet_uid', { uid: s.uid }), providerNote].filter(Boolean).join(' · ') : '';
    $('credInfo').textContent = tt(credKey) || '-';
    $('aaInfo').textContent = s?.ciaUrl || tt('wallet_aa_none') || '-';
    // 등록 폼은 미등록일 때만 펼친다(설계 §4.1).
    $('fileRegFields').hidden = PK || Boolean(s?.registered);   // passkey-web 은 첫 서비스 로그인이 등록이다(zkIdP 인증 창)
    // 등록부 확인 줄(V9 §8.2).
    const rg = s?.registry ?? null;
    const rb = $('registryBadge');
    const key = !rg ? 'wallet_registry_unknown' : rg.match === true ? 'wallet_registry_ok' : rg.leaf === '0' ? 'wallet_registry_empty' : 'wallet_registry_mismatch';
    rb.className = `badge ${!rg ? 'muted' : rg.match === true ? 'ok' : rg.leaf === '0' ? 'warn' : 'bad'}`;
    tte(rb, key);
    const slotInfo = rg ? (tt('wallet_registry_info', { slot: rg.slot, epoch: rg.epoch }) || `슬롯 ${rg.slot} · epoch ${rg.epoch}`) : '';
    $('registryInfo').textContent = rg ? [tt(key), slotInfo].filter(Boolean).join(' · ') : '';
  }

  // ---- 로그인 세션 카드 + 트랜잭션 세션 선택 ----
  /** 세션의 서비스 표기 — "zkONE(8674…)"(2026-10-16): 로그인 때 RP 가 보낸 이름(팝업이 오리진 대조 뒤 저장) + arid 앞 4자리. 이름이 없으면 오리진 host, 그것도 없으면 arid. */
  function rpLabel(c) {   // 늘 글자를 돌려준다 — 부르는 쪽이 textContent·join 에 쓴다(2026-11-25: 전에는 마지막 줄이 요소라 "[object HTMLElement]" 로 보였다)
    // 래퍼(2026-12-01): 이름 뒤의 번호(arid 앞 4자)는 처음 쓰는 사람에게 뜻이 없다 — 이름만(이름이 없을 때만 번호로 가린다)
    const a4 = WRAP ? '' : `(${String(c.arid ?? '').slice(0, 4)}…)`;
    const name = c.serviceName || (c.origin ? null : knownServiceName(c.arid));
    if (name) return `${name}${a4}`;
    try { if (c.origin) return `${new URL(c.origin).host}${a4}`; } catch { /* 오리진이 이상하면 arid 로 */ }
    const a = String(c.arid ?? ''); return !a ? '-' : a.length > 8 ? `${a.slice(0, 8)}…` : a;
  }
  /** 이름·오리진이 없는 기록(옛 거래 등)의 서비스 이름 — 같은 arid 의 세션, 없으면 증명·거래 기록에 남은 이름. */
  function knownServiceName(arid) {
    const a = String(arid ?? ''); if (!a) return null;
    for (const pool of [Object.values(lastStatus?.sessions ?? {}), lastProofs ?? [], lastStatus?.txs ?? []]) { const hit = pool.find((x) => x?.serviceName && String(x.arid ?? '') === a); if (hit) return String(hit.serviceName); }
    return null;
  }
  /** 보낸 트랜잭션 목록(2026-10-16) — 코어 status().txs(최신순). 해시는 앞부분만 보이고 title 에 전체. */
  // 거래 해시 복사(2026-10-21). 이 페이지는 localhost(보안 컨텍스트)라 보통 클립보드 API 가 되지만, 막히면 선택 복사로 대신한다.
  const copyText = (text, btn) => Demo.copyText(text, btn);   // 공용(demo.js) — 화면마다 따로 있던 같은 함수
  let lastTxsKey = null;
  function renderTxs() {
    const host = $('txsList'); if (!host) return;
    const txs = lastStatus?.txs ?? [];
    // 2초 새로고침마다 같은 표를 다시 그리면 복사 버튼의 "복사됨" 표시가 바로 지워진다 — 바뀐 게 있을 때만 그린다.
    const key = JSON.stringify([txs, txs.map(rpLabel), Demo.lang, Demo.expert]);   // 이름은 세션·증명 기록에서 뒤늦게 찾기도 한다
    if (key === lastTxsKey) return;
    lastTxsKey = key;
    host.textContent = '';
    if (!txs.length) { const p = document.createElement('p'); p.className = 'muted'; p.textContent = tt('wallet_txs_none') || '보낸 트랜잭션이 없습니다.'; host.appendChild(p); return; }
    const table = document.createElement('table'); table.className = 'list';
    const head = table.createTHead().insertRow();
    for (const [k, fb] of [['wallet_col_time', '시각'], ['wallet_col_rp', '서비스'], ['wallet_col_account', '내 주소'], ['wallet_col_to', '받는 주소'], ['wallet_col_value', '금액(wei)'], ['wallet_col_tx', '트랜잭션'], ['wallet_col_result', '결과']]) {
      const th = document.createElement('th'); th.textContent = tt(k) || fb; head.appendChild(th);
    }
    const body = table.createTBody();
    for (const x of txs) {
      const row = body.insertRow();
      const t = new Date(x.at); row.insertCell().textContent = Number.isNaN(t.getTime()) ? String(x.at ?? '') : t.toLocaleString(locale());
      const svc = row.insertCell(); svc.textContent = rpLabel(x); svc.title = String(x.arid ?? '');
      const acct = row.insertCell(); acct.textContent = x.wallet ? Demo.short(x.wallet) : '-'; acct.title = x.wallet ?? '';
      const to = row.insertCell(); to.textContent = x.to ? Demo.short(x.to) : '-'; to.title = x.to ?? '';
      { const v = row.insertCell(); v.textContent = x.value === undefined || x.value === null ? '-' : Demo.weiToEth(x.value); v.title = x.value === undefined || x.value === null ? '' : `${x.value} wei`; }   // 금액은 어디서나 ETH(보내는 칸과 같은 단위)
      const hx = row.insertCell(); const code = document.createElement('code'); code.textContent = Demo.short(x.txHash); code.title = x.txHash; hx.appendChild(code);
      const cb = document.createElement('button'); cb.type = 'button'; cb.className = 'copy-btn'; cb.textContent = '⧉'; cb.title = tt('copy_txhash_title') || '트랜잭션 해시 복사'; cb.setAttribute('aria-label', cb.title);
      cb.addEventListener('click', () => copyText(x.txHash, cb)); hx.append(' ', cb);
      const res = row.insertCell(); const b = document.createElement('span'); b.className = `badge ${x.ok === false ? 'bad' : 'ok'}`; b.textContent = x.ok === false ? (tt('wallet_tx_result_fail') || '실패(revert)') : (tt('wallet_tx_result_ok') || '성공');
      let why = null;   // 셀프 피드백 4차 O2·O3: 배지 아래 한 줄 — 결과 칸과 같은 까닭 문장
      // 2026-12-10(스펙 §15.5): 계정이 거절한 거래(끝낸 세션·지난 유효 블록)는 그 사유를 상태 칸에 보인다
      if (x.rejected) { const nm = x.rejected === 'unknown' ? (tt('tx_status_rejected_unnamed') || '이름 모름') : x.rejected; b.textContent = tt('tx_status_rejected', { why: nm }) || `거절됨(${nm})`; why = WRAP ? rejectedWhy(x.rejected, x) : null; }   // 이름을 읽지 못한 거절은 날 것의 unknown 이 아니라 "이름 모름"(9부 검토 판정 N11)
      // 이름을 체인 상태로 확인하지 못한 되돌림(O4) — 읽은 이름을 버리지 않는다
      else if (WRAP && x.rejectedUnconfirmed) { b.textContent = tt('tx_status_rejected_unconfirmed', { name: x.rejectedUnconfirmed }); why = tt('tx_rejected_name_unconfirmed', { name: x.rejectedUnconfirmed }); }
      // 블록에 실렸지만 계정 안 호출만 실패(O2·O3 — 되돌려지지 않았다): "실패(되돌려짐)" 이 아니라 그 일을 말하는 배지와 결과 칸과 같은 까닭
      else if (WRAP && x.ok === false && x.status !== 0 && x.inner) { b.textContent = tt('wallet_tx_result_inner'); why = innerWhy(x.inner, x.innerText); }
      // 실행 결과를 읽지 못한 줄(O4 — ok null): "성공" 이 아니다
      else if (WRAP && x.ok !== true && x.ok !== false && x.pending !== true) { b.className = 'badge muted'; b.textContent = tt('wallet_tx_result_unknown'); }
      // 확인 전(2026-12-19 L7): 보냈지만 영수증을 아직 읽지 못한 거래 — 결과 대신 "확인 전" 과 탐색기 링크(다시 읽을 때 영수증이 나오면 결과로 바뀐다)
      if (x.pending === true) { b.className = 'badge muted'; b.textContent = tt('wallet_tx_result_pending') || '확인 전'; }
      res.appendChild(b);
      if (why) { b.title = why; const w = document.createElement('div'); w.className = 'muted tx-why'; w.textContent = why; res.appendChild(w); }
      // 탐색기 링크는 결과가 나온 줄에도(O3 — 그전에는 확인 전 줄에만). 다른 방식은 지금처럼 확인 전 줄에만
      if ((x.pending === true || WRAP) && cfg.explorerUrl) { const a = document.createElement('a'); a.href = `${cfg.explorerUrl}/tx/${x.txHash}`; a.target = '_blank'; a.rel = 'noopener'; a.title = x.txHash; a.textContent = tt('user_proof_tx_link') || 'Blockscout 에서 열기'; res.append(' ', a); }
      if (x.disclosed) { const d = document.createElement('span'); d.className = 'badge muted'; d.textContent = tt('wallet_tx_disclosed') || '조건 공개'; res.append(' ', d); }
    }
    host.appendChild(table);
  }
  // ---- 영지식 증명 카드(2026-11-18 사용자 요청): 이 브라우저가 만든 증명(코어 proofs())의 목록·공개 입력·검증·값 바꿔 보기 ----
  // 공개 입력의 묶음 [첫 색인, 개수, 이름] — 회로의 공개 신호 순서 그대로다(circuits/pi_cred.circom·pi_idp.circom).
  // 설명은 사전의 user_pub_s_<이름>·user_pub_idp_<이름>. 화면에서 회로 pi_cred 의 증명은 π_RP 로 적는다(사용자 결정).
  // π_RP 의 색인은 lib/mode3_onchain.js PUB_INDEX 에서 만든다(숫자를 따로 적지 않는다) — 2026-12-07(스펙 no-rcl): 27개, 폐기 root·counter 가 없다.
  // [PUB_INDEX 의 이름, 화면의 이름] — 개수는 다음 묶음의 시작까지(PK_CIA_Y 는 pk_CIA 묶음 안).
  const PUB_CRED = [['PPID', 'PPID'], ['ARID', 'arid'], ['PK_I', 'pk_i'], ['MAX_HEIGHT', 'max_height'], ['CHAINID', 'chainid'], ['ALLOW_AGENT', 'allowAgent'], ['REG_ROOT', 'regRoot'], ['PK_CIA_X', 'pk_CIA'],
    ['DISC_MASK', 'disc_mask'], ['DISC_LO', 'disc_lo'], ['DISC_HI', 'disc_hi'], ['SET_SEL', 'set_sel'], ['SET_ROOT', 'set_root'], ['AUID_S', 'auid_s'], ['ARID_S', 'arid_s'], ['R_S', 'r_s']];
  const PUB_ROWS = {
    pi_cred: PUB_CRED.map(([k, name], i) => [PUB_INDEX[k], (i + 1 < PUB_CRED.length ? PUB_INDEX[PUB_CRED[i + 1][0]] : PUB_INDEX.COUNT) - PUB_INDEX[k], name]),
    pi_idp: [[0, 1, 'uid'], [1, 1, 'auid'], [2, 1, 'auid_s'], [3, 2, 'C_u'], [5, 2, 'C_s'], [7, 1, 'max_height'], [8, 1, 'ctx'], [9, 1, 'tag']],
  };
  /** 버튼을 누르지 않아도 보이는 줄(사용자 결정): π_RP 은 arid … regRoot 만. π_IdP 는 목록에서 이미 버튼 뒤에 있으므로 전부. */
  const pubDefault = (kind, first) => kind !== 'pi_cred' || (first >= PUB_INDEX.ARID && first <= PUB_INDEX.REG_ROOT);
  const pubDescKey = (kind, name) => `user_pub_${kind === 'pi_cred' ? 's' : 'idp'}_${name}`;
  const locale = () => (Demo.lang === 'en' ? 'en-US' : 'ko-KR');
  let lastProofs = [], proofsShowIdp = false, lastProofsKey = null;
  let proofOpen = null;   // 보기 창의 상태 { rec, all(전체 보기), edit(값 바꿔 보기), values(검증에 넣을 공개 입력 — 고친 값 포함) }
  const proofKindLabel = (kind) => tt(`user_proof_kind_${kind}`) || kind;
  const proofPurposeLabel = (x) => tt(`user_proof_purpose_${x.purpose}`) || x.purpose || '-';
  const proofTarget = (x) => (x.kind === 'pi_idp' ? [tt('user_proof_target_idp') || 'zkIdP', x.arid ? rpLabel(x) : null].filter(Boolean).join(' · ') : rpLabel(x));
  /** 그 증명이 실린 거래들(2026-12-07 — 한 증명이 등록부 root 가 같은 동안 여러 거래에 실린다). 옛 기록은 txHash 하나다. */
  const proofTxs = (x) => (Array.isArray(x?.txHashes) ? x.txHashes : x?.txHash ? [x.txHash] : []);
  function renderProofs() {
    const host = $('proofsList'); if (!host) return;
    const list = lastProofs.filter((x) => proofsShowIdp || x.kind === 'pi_cred');
    const fs = document.querySelector('#proofsFold > summary');
    if (fs) fs.textContent = tt('user_proofs_fold', { n: String(list.length) }) || fs.textContent;
    // 0개면 "증명 0개 보기" 라는 빈 접기 대신 "아직 없습니다" 를 바로 보인다 — 생기면 다시 접어 둔다(2026-12-01)
    if (WRAP && fs) { const fold = fs.parentElement, empty = !list.length; fs.hidden = empty; if (empty) { fold.open = true; fold.dataset.emptyOpen = '1'; } else if (fold.dataset.emptyOpen === '1') { fold.open = false; delete fold.dataset.emptyOpen; } }
    // 2초 새로고침마다 표를 다시 그리지 않는다(거래 목록과 같다) — 줄·거래 해시·언어·보기 범위가 바뀔 때만.
    const key = JSON.stringify([list.map((x) => [x.id, proofTxs(x), proofTarget(x)]), proofsShowIdp, Demo.lang]);
    if (key === lastProofsKey) return;
    lastProofsKey = key;
    const kb = $('proofsKindBtn'); kb.dataset.i18n = proofsShowIdp ? 'user_proofs_hide_idp' : 'user_proofs_show_idp'; kb.textContent = tt(kb.dataset.i18n) || kb.textContent;
    host.textContent = '';
    if (!list.length) { const p = document.createElement('p'); p.className = 'muted'; p.textContent = tt('user_proofs_none') || '아직 만든 증명이 없습니다.'; host.appendChild(p); return; }
    const table = document.createElement('table'); table.className = 'list';
    const head = table.createTHead().insertRow();
    for (const [k, fb] of [['wallet_col_time', '시각'], ['user_proof_col_kind', '증명'], ['user_proof_col_purpose', '용도'], ['user_proof_col_target', '대상'], ['user_proof_col_ms', '생성 시간'], [null, '']]) {
      const th = document.createElement('th'); th.textContent = k ? (tt(k) || fb) : fb; head.appendChild(th);
    }
    const body = table.createTBody();
    for (const x of list) {
      const row = body.insertRow(); row.dataset.proofKind = x.kind; row.dataset.proofPurpose = x.purpose ?? '';
      row.insertCell().textContent = new Date(x.at).toLocaleString(locale());   // 보낸 트랜잭션 표와 같은 형식(날짜+시각)
      row.insertCell().textContent = proofKindLabel(x.kind);
      row.insertCell().textContent = proofPurposeLabel(x);
      const tg = row.insertCell(); tg.textContent = proofTarget(x); tg.title = String(x.arid ?? '');
      row.insertCell().textContent = fmtMs(Number(x.ms));   // 걸린 시간 표기는 한 가지(플로우 카드·전체 플로우 화면과 같다)
      const b = document.createElement('button'); b.type = 'button'; b.className = 'btn-ghost proof-view'; b.textContent = tt('user_proof_view_btn') || '보기';
      b.addEventListener('click', () => openProof(x.id)); row.insertCell().appendChild(b);
    }
    host.appendChild(table);
  }
  // ---- 로그인 전체 플로우 카드(스펙 2026-11-19 login-flow-and-phone-passkey F6) — 코어 loginFlow() 의 가장 최근 로그인을 순서도로. 로그인 전에는 의미만 그린다. ----
  let lastFlow = null, lastFlowKey = null;
  async function loadFlow() { try { const r = await core.loginFlow(); lastFlow = r.status === 200 ? r.body.flow : null; } catch { lastFlow = null; } }
  const fmtMs = (ms) => (ms >= 1000 ? `${(ms / 1000).toFixed(2)}s` : ms >= 10 ? `${Math.round(ms)}ms` : ms < 0.005 ? '<0.01ms' : `${Number(ms).toFixed(2)}ms`);   // 0.00ms 는 재지 못한 것처럼 보인다
  // [단계, 보내는 쪽, 받는 쪽, 왕복] — 받는 쪽이 같으면 혼자 하는 계산. request·respond 는 코어 밖(서비스와 승인 창 사이)이라 시간이 없다.
  const FLOW_STEPS = [['request', 'rp', 'user'], ['check_service', 'user', 'user'], ['google', 'user', 'user'], ['passkey', 'user', 'user'], ['vault', 'user', 'idp', true], ['sync', 'user', 'user'], ['random', 'user', 'user'], ['session_key', 'user', 'user'],
    ['commit', 'user', 'user'], ['pseudonym', 'user', 'user'], ['prove_idp', 'user', 'user'], ['issue', 'user', 'idp', true], ['publish_wait', 'user', 'user'], ['trace', 'user', 'user'], ['prove_session', 'user', 'user'], ['sign', 'user', 'user'], ['respond', 'user', 'rp']];
  /** 플로우 카드의 π_IdP 줄 → 그 로그인의 증명(공개 입력에 그 auid_s 가 있는 π_IdP 기록)을 "영지식 증명" 카드의 창으로 연다. 기록이 밀려났으면 그 카드에 π_IdP 목록을 펴고 그리로 간다. */
  async function openFlowProof(auidS) {
    await loadProofs();
    const rec = lastProofs.find((x) => x.kind === 'pi_idp' && x.publicSignals.includes(String(auidS)));
    if (rec) { await openProof(rec.id); return; }
    proofsShowIdp = true; renderProofs();
    const pf = $('proofsFold'); if (pf) pf.open = true;
    $('proofsCard').scrollIntoView();
  }
  // 카드는 기본으로 접혀 있다 — 펴 둔 상태만 이 브라우저에 기억한다(저장소가 막혀 있으면 그냥 접힌 채로).
  { const d = $('flowDetails'); if (d) { try { d.open = localStorage.getItem('mode3_flow_open') === '1'; } catch { /* 그대로 */ } d.addEventListener('toggle', () => { try { localStorage.setItem('mode3_flow_open', d.open ? '1' : '0'); } catch { /* 기억하지 못할 뿐 */ } }); } }
  function renderFlow() {
    const host = $('flowFigure'); if (!host || !window.FlowFigure?.renderSequence) return;
    const f = lastFlow;
    const key = JSON.stringify([f?.at ?? null, f?.values?.r_s ?? null, Demo.lang]);
    if (key === lastFlowKey) return;
    lastFlowKey = key;
    const v = f?.values ?? {}, ms = Object.fromEntries((f?.steps ?? []).map((x) => [x.key, x]));
    const it = (name, value) => (value === null || value === undefined ? null : { name, value, key: name });
    const ITEMS = {
      request: [it('arid', f?.arid), it('r_s', v.r_s), it('r_rp', v.r_rp)],
      check_service: [it(tt('user_flow_item_origin') || 'origin', f?.origin)],
      passkey: [{ name: 's_u', value: tt('user_flow_secret') || '(secret)' }],
      sync: [it('regRoot', v.regRoot)],
      session_key: [it('pk_i', v.pk_i)],
      commit: [it('C_u', v.Cf_u), it('C_s', v.Cf_s), it('max_height', v.max_height)],
      pseudonym: [it('auid_s', v.auid_s), it('arid_s', v.arid_s)],
      prove_session: [it('PPID', v.PPID), it('auid_s', v.auid_s), it('arid_s', v.arid_s), it('pk_i', v.pk_i)],
      respond: [it('PPID', v.PPID), it('auid_s', v.auid_s), it('arid_s', v.arid_s)],
    };
    // 왕복 단계(발급)는 보낸 것과 돌려받은 것을 나눠 적는다. 서명·증명은 값 대신 무엇인지만 적는다(값은 '영지식 증명' 카드에 있다).
    const GROUPS = {
      issue: [
        // 래퍼: uid·π_IdP 대신 Google ID 토큰(이 요청 하나에 묶인 1회용)이 간다 — 누구인지는 그 토큰이 말한다
        { title: tt('user_flow_sent_idp') || 'zkIdP 에 보낸 것 →', items: WRAP
          ? [{ name: tt('user_flow_item_google') || 'Google ID 토큰', value: tt('user_flow_google_value') || '이 요청에 묶인 1회용' }, it('auid_s', v.auid_s), it('arid_s', v.arid_s), it('C_u', v.Cf_u), it('C_s', v.Cf_s), it('max_height', v.max_height)]
          : [it('uid', v.uid), it('auid_s', v.auid_s), it('arid_s', v.arid_s), it('C_u', v.Cf_u), it('C_s', v.Cf_s), it('max_height', v.max_height), { name: 'π_IdP', action: { key: 'pi_idp', label: tt('user_flow_proof_open') || '증명 보기', run: () => openFlowProof(v.auid_s) } }] },
        { title: tt('user_flow_back_idp') || '← zkIdP 가 돌려준 것', items: [{ name: tt('user_flow_item_sig') || '자격증명', value: tt('user_flow_sig_value') || '서명' }, { name: tt('user_flow_item_token') || 'ID token', value: tt(v.hasIdToken ? 'user_flow_token_yes' : 'user_flow_token_no') || String(v.hasIdToken) }] },
      ],
    };
    // 래퍼 방식(2026-11-24 사용자 요청): 패스키 시간을 사용자 대기(인증기 창)와 salt 계산으로 나눠 적는다 — 둘 다 잰 기록일 때만
    const pkRec = ms.passkey ?? null;
    // 나눈 두 몫의 합이 그 단계 시간과 다르면 나머지도 보인다(2026-12-01: 0.90 + 0.20 인데 단계는 1.50ms 라 맞지 않아 보였다)
    const pkSplit = WRAP && pkRec && Number.isFinite(pkRec.waitMs) && Number.isFinite(pkRec.calcMs) ? (tt('user_flow_passkey_split', { wait: fmtMs(pkRec.waitMs), calc: fmtMs(pkRec.calcMs) }) || null) : null;
    const pkRest = pkSplit && Number.isFinite(pkRec.ms) ? Math.max(0, pkRec.ms - pkRec.waitMs - pkRec.calcMs) : 0;
    // trace(추적 기록 만들기, 2026-11-26)는 등록부가 켜진 래퍼 방식에서만 — 이미 기록이 있는 로그인에서는 "건너뜀" 으로 보인다
    // 래퍼 방식의 로그인에는 π_IdP·난수 n 이 없고(발급에 Google 토큰이 간다) Google 확인·사본 읽기가 있다 — 한 장 그림(/common/flow.html)과 같은 단계만 그린다(2026-11-29)
    const WRAP_ONLY = ['google', 'vault'], NOT_WRAP = ['prove_idp', 'random'];
    const steps = FLOW_STEPS.filter(([k]) => (PK || k !== 'passkey') && (k !== 'trace' || (WRAP && Boolean(config.trace?.registry))) && (WRAP ? !NOT_WRAP.includes(k) : !WRAP_ONLY.includes(k))).map(([k, from, to, both]) => {
      const rec = ms[k] ?? null, timed = k !== 'request' && k !== 'respond';
      const note = !f ? null : !timed ? (k === 'respond' ? tt('user_flow_no_time') : null) : !rec ? tt('user_flow_skipped') : (k === 'google' && rec.before) ? tt('user_flow_before_google') : (k === 'passkey' && rec.before) ? tt('user_flow_before') : (k === 'passkey' && pkSplit) ? pkSplit : null;
      return { key: k, from, to, both: Boolean(both), title: tt(`user_flow_s_${k}_t`) || k, meaning: tt(`user_flow_s_${k}_m`), time: rec ? fmtMs(rec.ms) : null,
        share: rec && !rec.before && f.totalMs > 0 ? rec.ms / f.totalMs : 0, note: note || null, dim: Boolean(f && timed && !rec), items: f ? (ITEMS[k] ?? []).filter(Boolean) : [],
        groups: f ? (GROUPS[k] ?? []).map((g) => ({ title: g.title, items: g.items.filter(Boolean) })) : [] };
    });
    const svc = f ? (f.serviceName || (() => { try { return new URL(f.origin).host; } catch { return f.origin ?? '-'; } })()) : null;
    window.FlowFigure.renderSequence(host, { lanes: [
      { key: 'rp', name: svc ?? (tt('user_flow_lane_rp') || '서비스'), sub: tt('user_flow_lane_rp_sub') },
      { key: 'user', name: tt('user_flow_lane_user') || 'zk 클라이언트', sub: tt('user_flow_lane_user_sub') },
      { key: 'idp', name: tt('user_flow_lane_idp') || 'zkIdP', sub: tt('user_flow_lane_idp_sub') }], steps });
    const sum = $('flowSummary');
    sum.dataset.flowAt = f ? String(f.at) : '';
    sum.textContent = f ? (tt(ms.passkey?.before ? 'user_flow_last_before' : 'user_flow_last', { service: svc, time: Demo.fmtAt(f.at), total: fmtMs(f.totalMs), prove: fmtMs((ms.prove_idp?.ms ?? 0) + (ms.prove_session?.ms ?? 0)), passkey: pkSplit ? `${pkSplit}${pkRest >= 0.01 ? ` · ${tt('user_flow_passkey_rest', { ms: fmtMs(pkRest) }) || `그 밖 ${fmtMs(pkRest)}`}` : ''}` : fmtMs(ms.passkey?.ms ?? 0),
      // 잰 나머지 단계(서비스 확인·체인 읽기 등)의 합 — 증명·패스키와 "재지 않은 나머지" 만 보이면 합이 전체와 맞지 않았다(2026-12-01)
      steps: fmtMs(Math.max(0, (f.steps ?? []).reduce((a, x) => a + (x.before ? 0 : x.ms), 0) - (ms.prove_idp?.ms ?? 0) - (ms.prove_session?.ms ?? 0) - (ms.passkey?.before ? 0 : (ms.passkey?.ms ?? 0)))),
      other: fmtMs(Math.max(0, f.totalMs - (f.steps ?? []).reduce((a, x) => a + (x.before ? 0 : x.ms), 0))) }) || '')
      : (tt('user_flow_none') || '');
  }
  /** 기록을 다시 읽는다 — 목록을 그린 뒤에 붙은 것(승인 창의 recordTx 가 단 거래 해시)도 보이게. */
  async function loadProofs() { try { const r = await core.proofs(); lastProofs = r.status === 200 ? r.body.proofs : []; } catch { lastProofs = []; } }
  async function openProof(id) {
    await loadProofs();
    const rec = lastProofs.find((x) => x.id === id); if (!rec) { renderProofs(); return; }   // 그 사이 지워졌다(모두 지우기·상한)
    proofOpen = { rec, all: false, edit: false, values: rec.publicSignals.map(String) };
    clearVerdict($('proofVerdict')); renderProofModal(); $('proofModal').hidden = false;
  }
  /** 창이 열린 동안 그 기록에 거래 해시가 붙으면 창도 따라간다(공개 입력·고친 값은 그대로 둔다). */
  function syncOpenProof() {
    if (!proofOpen) return;
    const cur = lastProofs.find((x) => x.id === proofOpen.rec.id);
    if (cur && proofTxs(cur).join() !== proofTxs(proofOpen.rec).join()) { proofOpen.rec = cur; renderProofModal(); }
  }
  const proofChanged = () => (proofOpen ? proofOpen.values.filter((v, i) => v !== proofOpen.rec.publicSignals[i]).length : 0);
  function renderProofModal() {
    if (!proofOpen) return;
    const { rec, all, edit, values } = proofOpen;
    $('proofTitle').textContent = `${proofKindLabel(rec.kind)} · ${proofPurposeLabel(rec)}`;
    $('proofMeta').textContent = [proofTarget(rec), new Date(rec.at).toLocaleString(locale()), fmtMs(Number(rec.ms))].join(' · ');
    // 그 증명이 실린 거래들(코어 recordTx 가 붙인 해시) — 한 증명이 여러 거래에 실린다(2026-12-07). 해시는 줄여 보이고 전체는 title, 탐색기 주소(설정 explorerUrl)가 있으면 링크도.
    const hashes = proofTxs(rec), txList = $('proofTxList');
    $('proofTxRow').hidden = !hashes.length; txList.replaceChildren();
    hashes.forEach((h, i) => {
      if (i) txList.append(' · ');
      const c = document.createElement('code'); c.className = 'proof-tx-hash'; c.textContent = Demo.short(h); c.title = h; txList.append(c);
      if (cfg.explorerUrl) { const a = document.createElement('a'); a.className = 'proof-tx-link'; a.href = `${cfg.explorerUrl}/tx/${h}`; a.target = '_blank'; a.rel = 'noopener'; a.textContent = tt('user_proof_tx_link') || 'Blockscout 에서 열기'; txList.append(' ', a); }
    });
    // 옛 형식(2026-12-08): 이 브라우저가 RCL 제거 전의 빌드로 만든 π_RP 기록은 공개 입력이 29개다 — 지금 회로의 칸 이름을 붙이면 틀린 이름이 된다.
    // 이름을 옮겨 맞추지 않는다: 번호와 값만, 모두 보이고 위에 한 줄 안내.
    const old = rec.kind === 'pi_cred' && values.length !== PUB_INDEX.COUNT;
    const oldNote = $('proofOldNote');
    oldNote.hidden = !old; oldNote.textContent = old ? (tt('user_proof_old_format', { n: String(values.length) }) || '') : '';
    const rows = old ? values.map((_, i) => [i, 1, null]) : (PUB_ROWS[rec.kind] ?? []);
    const shown = rows.filter(([first]) => all || old || pubDefault(rec.kind, first));
    $('proofInputsTitle').textContent = tt('user_proof_inputs_title', { shown: shown.reduce((n, r) => n + r[1], 0), total: values.length }) || '공개 입력';
    const table = $('proofInputs'); table.textContent = '';
    const head = table.createTHead().insertRow();
    const cols = old ? [['user_proof_col_no', '번호'], ['user_proof_col_value', '값']] : [['user_proof_col_no', '번호'], ['user_proof_col_name', '이름'], ['user_proof_col_value', '값']];
    for (const [k, fb] of cols) { const th = document.createElement('th'); th.textContent = tt(k) || fb; head.appendChild(th); }
    const body = table.createTBody();
    for (const [first, count, name] of shown) {
      const row = body.insertRow(); if (name) row.dataset.pub = name;
      const no = row.insertCell(); no.className = 'pn'; no.textContent = count === 1 ? `[${first}]` : `[${first}–${first + count - 1}]`;
      if (!old) {
        const d = row.insertCell(); d.className = 'pd';
        const nm = document.createElement('strong'); nm.textContent = name; const ds = document.createElement('div'); ds.className = 'muted'; ds.textContent = tt(pubDescKey(rec.kind, name)) || '';
        d.append(nm, ds);
      }
      const v = row.insertCell(); v.className = 'pv';
      for (let i = first; i < first + count; i++) {
        if (!edit) { const c = document.createElement('code'); c.textContent = values[i]; v.appendChild(c); continue; }
        // 값 바꿔 보기: 보이는 칸만 고친다 — 검증은 숨긴 칸까지 포함한 전체 공개 입력으로 돈다.
        const inp = document.createElement('input'); inp.value = values[i]; inp.spellcheck = false; inp.autocomplete = 'off'; inp.dataset.pubIndex = String(i);
        inp.classList.toggle('changed', values[i] !== rec.publicSignals[i]);
        inp.addEventListener('input', () => { values[i] = inp.value.trim(); inp.classList.toggle('changed', values[i] !== rec.publicSignals[i]); $('proofResetBtn').hidden = false; clearVerdict($('proofVerdict')); });
        v.appendChild(inp);
      }
    }
    const more = $('proofMoreBtn'); more.hidden = old || rows.every(([first]) => pubDefault(rec.kind, first));
    more.dataset.i18n = all ? 'user_proof_less_btn' : 'user_proof_more_btn'; more.textContent = tt(more.dataset.i18n) || more.textContent;
    $('proofEditBtn').hidden = edit; $('proofResetBtn').hidden = !edit;
    $('proofBody').textContent = JSON.stringify({ pi_a: rec.proof.pi_a, pi_b: rec.proof.pi_b, pi_c: rec.proof.pi_c }, null, 1);
  }
  $('proofsKindBtn').addEventListener('click', () => { proofsShowIdp = !proofsShowIdp; renderProofs(); });
  $('proofMoreBtn').addEventListener('click', () => { if (!proofOpen) return; proofOpen.all = !proofOpen.all; renderProofModal(); });
  $('proofEditBtn').addEventListener('click', () => { if (!proofOpen) return; proofOpen.edit = true; renderProofModal(); });
  $('proofResetBtn').addEventListener('click', () => { if (!proofOpen) return; proofOpen.edit = false; proofOpen.values = proofOpen.rec.publicSignals.map(String); clearVerdict($('proofVerdict')); renderProofModal(); });
  $('proofCloseBtn').addEventListener('click', () => { $('proofModal').hidden = true; proofOpen = null; clearVerdict($('proofVerdict')); });
  $('proofCopyBtn').addEventListener('click', () => copyText($('proofBody').textContent, $('proofCopyBtn')));
  // 검증: 증명 워커가 그 종류의 검증키(/zk/*_vkey.json)로 Groth16 검증을 다시 돌린다 — 값을 고쳤으면 고친 공개 입력으로.
  $('proofVerifyBtn').addEventListener('click', async () => {
    if (!proofOpen) return;
    const { rec, values } = proofOpen, changed = proofChanged(), el = $('proofVerdict');
    pendingVerdict(el, 'user_proof_verifying');
    try {
      const { ok, ms } = await prover.verify(rec.kind, rec.proof, values.slice());
      setVerdict(el, ok, ok ? 'user_proof_valid' : 'user_proof_invalid', () => ({ summary: tt(ok ? 'user_proof_valid_note' : changed ? 'user_proof_invalid_note_edited' : 'user_proof_invalid_note', { ms: WRAP && ok ? fmtMs(Number(ms)) : ms, n: changed }) }));   // 래퍼 문구는 단위까지 받는다(걸린 시간 표기는 fmtMs 하나)
    } catch (e) { setVerdict(el, false, 'user_proof_verify_failed', { reason: e?.reason ?? 'internal', detail: e?.message }); }
  });
  function renderSessions() {
    const s = lastStatus;
    const entries = s ? Object.entries(s.sessions ?? {}) : [];
    lastSessions = s?.sessions ?? {};
    if (s) $('status').textContent = JSON.stringify(s, null, 2);
    else if (statusError) $('status').textContent = tt('wallet_status_failed', { err: statusError }) || `상태 조회 실패: ${statusError}`;
    $('mirrorInfo').textContent = s ? tt('wallet_mirror_line', { mirror: s.mirror?.epoch ?? '-', canonical: s.canonical?.epoch ?? '-' }) : '';
    $('chainInfo').textContent = s ? tt('wallet_chain_info', { head: s.head ?? '-', log: s.logAddress ?? '-', regRoot: s.lastRegRoot ?? '-' }) : '';

    const sel = $('txSession');
    const prev = sel.value;
    sel.textContent = '';
    let anyFactory = false;
    for (const [r_s, c] of entries) {
      const opt = document.createElement('option');
      opt.value = r_s;
      const factory = tt(c.factoryAddress ? 'wallet_factory_yes' : 'wallet_factory_no');
      const acct = c.account ? Demo.short(c.account) : `PPID ${Demo.short(c.PPID)}`;
      opt.textContent = `${rpLabel(c)} · ${acct}${factory ? ` · ${factory}` : ''}`;   // 2026-10-16: 서비스 이름(zkONE(8674…))으로
      opt.title = c.account ? `${c.account}  (PPID ${c.PPID})` : `PPID ${c.PPID}`;
      if (c.factoryAddress) anyFactory = true;
      sel.appendChild(opt);
    }
    if (WRAP && !entries.length) { const opt = document.createElement('option'); opt.value = ''; opt.disabled = true; opt.selected = true; opt.textContent = tt(lastStatus?.accountRevoked ? 'user_revoked_no_sessions' : 'user_tx_no_session') || '로그인한 서비스가 없습니다'; sel.appendChild(opt); }   // 빈 드롭다운은 고장처럼 보였다(2026-12-01)
    if (entries.some(([r_s]) => r_s === prev)) sel.value = prev;
    // txBtn 은 늘 활성(2026-10-16) — 팩토리가 없으면 눌렀을 때 결과 카드가 사유를 말한다.

    const acts = $('sessionActions');
    // 2초마다 상자를 새로 그리면 그 안에 옮겨 붙이는 함께 보내기 칸(race.box — 세션마다 한 벌)이 잠깐 문서에서 떨어져 입력의 포커스가 body 로 갔다 — 치던 글자가 사라졌다
    // (2026-12-24 셀프 피드백 고치기 G6, 브라우저에서 재현). 다시 그린 뒤 그 칸에 있던 포커스와 선택 범위를 되돌린다
    const had = document.activeElement && acts.contains(document.activeElement) && document.activeElement.closest('.race-panel') ? document.activeElement : null;
    const sel0 = had && typeof had.selectionStart === 'number' ? [had.selectionStart, had.selectionEnd, had.selectionDirection ?? 'none'] : null;
    acts.textContent = '';
    if (!entries.length) {
      const p = document.createElement('p');
      p.className = 'muted';
      p.textContent = '로그인 세션이 없습니다. RP 에서 로그인하세요.';
      // 상태를 못 읽었으면(B#10) "세션이 없다" 고 하지 않는다 — 읽지 못했다고 말한다
      tte(p, WRAP && !s && statusError ? 'user_status_unread' : WRAP && lastStatus?.accountRevoked ? 'user_revoked_no_sessions' : 'wallet_no_sessions');   // 폐기된 계정에 "서비스에서 로그인하세요" 를 권하지 않는다(2026-12-01)
      acts.appendChild(p);
      // 상태를 못 읽어 목록이 비어 보일 때(s 없음)는 함께 보내기 칸을 버리지 않는다(2026-12-24 셀프 피드백 고치기 G5 — 처리 중인 판의 결과가 사라지고, 새 칸이 busy 가 아니라 같은 판을
      // 한 번 더 보낼 수 있었다). 세션이 실제로 없어진 칸만 지우고, 처리 중(busy)인 칸은 남긴다 — 다음에 그 세션이 다시 보이면 같은 칸(결과 포함)이 붙는다
      if (s) dropRacePanels();
      return;
    }
    for (const [r_s, c] of entries) {
      const box = document.createElement('div');
      const dl = document.createElement('dl');
      dl.className = 'kv';
      // 2026-11-24(화면 점검 3번): 래퍼 방식은 세션마다 테두리 상자에 서비스 이름을 제목으로 둔다 — "서비스" 줄은 제목과 겹쳐 뺀다.
      if (WRAP) {
        box.className = 'session-box';
        const head = document.createElement('div'); head.className = 'session-head'; head.textContent = rpLabel(c); head.title = String(c.arid ?? '');
        box.appendChild(head);
      } else kvRow(dl, tt('wallet_session_service') || 'RP', rpLabel(c));   // 2026-10-16: zkONE(8674…) 꼴
      // 2026-11-23(사용자 요청): PPID 숫자와 스마트 계정 주소를 따로 보인다 — 용어 사전의 'PPID' 이름표는 "PPID 스마트 계정 주소" 라 숫자에 붙이면 서비스 화면의 0x 주소와 달라 보였다.
      kvRow(dl, tt('wallet_session_ppid') || 'PPID', shortCode(c.PPID, 12));
      if (c.account) { const ac = shortCode(c.account); ac.textContent = Demo.short(c.account); kvRow(dl, termEl('PPID'), ac); }
      // 래퍼(2026-12-11 스펙 attr-save-retires-credential D11): 유효 블록 줄("블록 h까지 · n블록 남음")을 두지 않는다 — 세션이 끝나는 때를 미리 말하지 않는다(끝난 것은 거절된 거래로 안다)
      if (!WRAP) kvRow(dl, tt('wallet_session_expiry') || '만료', tt('wallet_session_expires', { h: c.max_height }) || String(c.max_height));
      const agent = document.createElement('span');
      agent.className = `badge ${c.allowAgent === '1' ? 'ok' : 'muted'}`;
      agent.textContent = tt(c.allowAgent === '1' ? 'rp_agent_yes' : 'rp_agent_no') || c.allowAgent;
      if (!PK) kvRow(dl, termEl('allowAgent'), agent);   // 2026-11-18(사용자 요청): passkey-web 에는 대리 전송할 에이전트가 없다 — 줄을 내지 않는다
      kvRow(dl, termEl('session'), shortCode(r_s, 16), true);
      kvRow(dl, tt('wallet_session_addr') || '세션 주소', shortCode(c.sessionAddress, 20), true);
      kvRow(dl, tt('wallet_session_factory') || '팩토리', shortCode(c.factoryAddress ?? '-', 20), true);
      kvRow(dl, tt('wallet_session_issued') || '발급 시각', String(c.issuedAt), true);
      // 끝낸 세션(2026-12-10 스펙 §15.5): 목록에 남고 끝낸 사실(끝낸 nonce·그 거래)을 보인다. 다른 방식은 끝내기 버튼이 없다.
      // 래퍼(2026-12-20 9부 M6 — 버튼을 미리 막지 않는다): 버튼이 그대로 있고, 누르면 서비스가 끝내기 거래를 보내 계정이 SessionAlreadyEnded 로 거절한다(결과 칸에 그 거래와 까닭)
      let endedLine = null;
      if (c.ended) {
        const p = document.createElement('p'); p.className = 'session-ended muted';
        p.textContent = tt('wallet_session_ended_state', { n: String(c.ended.atNonce ?? '-') }) || `끝냄 — 체인에 기록됨(c = ${c.ended.atNonce ?? '-'})`;
        const hash = /^0x[0-9a-fA-F]{64}$/.test(c.ended.txHash ?? '') ? c.ended.txHash : null;
        if (hash) {
          const a = document.createElement(cfg.explorerUrl ? 'a' : 'code'); a.textContent = Demo.short(hash); a.title = hash;
          if (cfg.explorerUrl) { a.href = `${cfg.explorerUrl}/tx/${hash}`; a.target = '_blank'; a.rel = 'noopener'; }
          p.append(` · ${tt('wallet_session_end_tx') || '거래:'} `, a);
        }
        if (!WRAP) {
          box.append(dl, p);
          acts.appendChild(box);
          continue;
        }
        endedLine = p;
      }
      const btn = document.createElement('button');
      btn.type = 'button';
      // 빨간 버튼은 되돌릴 수 없는 동작(확인 창이 뜬다)이다. 이미 끝낸 세션의 끝내기도 빨강이다(2026-12-24 셀프 피드백 — 지시문 3 H4 부터 확인 창이 뜬다: 더 낮은 c 로 열린 자리를 닫을 수 있다.
      // 그전 9부 검토 판정 N9 의 보조(테두리) 모양은 "아무것도 바꾸지 않는 동작" 이던 때의 것이다)
      btn.className = 'danger';
      btn.textContent = tt('wallet_end_session') || '이 세션 끝내기';
      // 2026-12-07(스펙 no-rcl §8): 세션 끝내기는 그 세션 키의 서명으로 PPID 계정에 기록한다(서비스가 중계) — Google 에 가지 않는다. 래퍼는 세션 키를 꺼내려고 패스키를 한 번 묻는다.
      btn.addEventListener('click', () => endSession(r_s, c, btn));
      if (endingSessions.has(r_s)) markEnding(btn);   // 끝내는 중인 세션 — 2초마다 다시 그려도 잠긴 채로 둔다
      // 셀프 피드백 4차 O14(래퍼): 끝내기의 마지막 실패(거절·확인 못 함)는 새로 고친 뒤에도 남는다 — 시각·까닭(이름)·거래 링크
      let tryLine = null;
      if (WRAP && c.lastEndTry) {
        const e = c.lastEndTry, p = document.createElement('p'); p.className = 'session-end-try muted';
        const why = e.rejected ? (tt('tx_status_rejected', { why: e.rejected === 'unknown' ? tt('tx_status_rejected_unnamed') : e.rejected }) + ' — ' + rejectedWhy(e.rejected)) : (Demo.reason(e.reason)?.title ?? e.reason);
        const t = new Date(e.at); p.textContent = tt('wallet_session_last_end_try', { at: Number.isNaN(t.getTime()) ? String(e.at ?? '') : t.toLocaleString(locale()), why });
        const hash = /^0x[0-9a-fA-F]{64}$/.test(e.txHash ?? '') ? e.txHash : null;
        if (hash) { const a = document.createElement(cfg.explorerUrl ? 'a' : 'code'); a.textContent = Demo.short(hash); a.title = hash; if (cfg.explorerUrl) { a.href = `${cfg.explorerUrl}/tx/${hash}`; a.target = '_blank'; a.rel = 'noopener'; } p.append(` · ${tt('wallet_session_end_tx') || '거래:'} `, a); }
        tryLine = p;
      }
      // 2026-12-23(스펙 attacks-counter-multinode §3.3, 래퍼만): "거래와 끝내기를 함께 보내기" — 칸은 세션마다 한 벌을 들고 있다(2초마다 다시 그려도 입력·결과가 남게)
      const race = WRAP ? racePanelOf(r_s) : null;
      if (race) {
        race.c = c; race.box.hidden = !race.open; renderRaceTexts(race);
        if (race.last && race.drawnLang !== Demo.lang) renderRaceResult(race);
        const rb = document.createElement('button'); rb.type = 'button'; rb.className = 'btn-ghost race-open';
        rb.textContent = tt('wallet_race_open') || '거래와 끝내기를 함께 보내기';
        rb.addEventListener('click', () => { race.open = !race.open; race.box.hidden = !race.open; });
        box.append(dl, ...[endedLine, tryLine].filter(Boolean), btn, ' ', rb, race.box);
      } else box.append(dl, ...[endedLine, tryLine].filter(Boolean), btn);
      acts.appendChild(box);
    }
    dropRacePanels();
    if (had && had.isConnected && document.activeElement !== had) { had.focus({ preventScroll: true }); if (sel0) { try { had.setSelectionRange(...sel0); } catch { /* 선택 범위가 없는 입력(radio) */ } } }
  }
  /** 함께 보내기의 판 기록(2026-12-24 사용자 결정 D2): "연결된 서비스" 카드 수준의 표 — 코어 status().raceLog(가장 최근 20판, 저장소). 위에 고른 c 마다 요약 한 줄, 기록이 없으면 그리지 않는다.
   *  이미 끝나 있던 세션에서 낸 판(기록의 prior)은 요약의 판 수·통과·거절에 넣지 않고 따로 세며, 표의 c 칸이 그때 적혀 있던 c 를 말한다(셀프 피드백 — 그 판의 거래 결과는 그 c 에 먼저 달려 있다: race_result.js raceRecordOf). */
  function renderRaceLog() {
    const host = $('raceLog'); if (!host) return;
    const log = WRAP && Array.isArray(lastStatus?.raceLog) ? lastStatus.raceLog : null;
    if (!log) { if (lastStatus) host.replaceChildren(); return; }   // 상태를 못 읽었으면 보이던 표를 그대로 둔다
    if (!log.length) { host.replaceChildren(); return; }
    const sum = raceSummary(log), mk = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; };
    const h = mk('h4', 'race-log-title', tt('wallet_race_log_title'));
    const line = (k, g, which) => { const p = mk('p', 'race-log-sum', [tt(k, { k: g.total, a: g.passed, b: g.rejected }), g.unsent ? tt('wallet_race_log_unsent', { u: g.unsent }) : '', g.unknown ? tt('wallet_race_log_unknown', { x: g.unknown }) : '', g.prior ? tt('wallet_race_log_prior_sum', { p: g.prior }) : ''].join('')); p.dataset.sum = which; return p; };
    const table = mk('table', 'list race-log-table'), head = table.createTHead().insertRow();
    for (const k of ['wallet_race_log_col_round', 'wallet_race_log_col_svc', 'wallet_race_log_col_c', 'wallet_race_log_col_first', 'wallet_race_log_col_tx', 'wallet_race_log_col_end']) head.appendChild(mk('th', '', tt(k)));
    const body = table.createTBody();
    const link = (hash) => { if (!/^0x[0-9a-fA-F]{64}$/.test(hash ?? '')) return null; const a = mk(cfg.explorerUrl ? 'a' : 'code', '', Demo.short(hash)); a.title = hash; if (cfg.explorerUrl) { a.href = `${cfg.explorerUrl}/tx/${hash}`; a.target = '_blank'; a.rel = 'noopener'; } return a; };
    const cell = (row, text, hash = null) => { const c = row.insertCell(); c.append(text); const a = link(hash); if (a) c.append(' ', a); return c; };
    const txText = (x) => (x.outcome === 'passed' ? tt('wallet_race_log_tx_passed') : x.outcome === 'inner' ? tt('wallet_race_log_tx_inner') : x.outcome === 'rejected' ? (x.name ? tt('wallet_race_log_rejected', { name: x.name }) : tt('wallet_race_log_rejected_unnamed')) : x.outcome === 'unsent' ? tt('wallet_race_log_unsent_cell') : tt('wallet_race_log_unknown_cell'));
    const endText = (x) => (x.outcome === 'recorded' ? tt('wallet_race_log_end_recorded', { c: x.c ?? '-' }) : x.outcome === 'rejected' ? (x.name ? tt('wallet_race_log_rejected', { name: x.name }) : tt('wallet_race_log_rejected_unnamed')) : x.outcome === 'unsent' ? tt('wallet_race_log_unsent_cell') : tt('wallet_race_log_unknown_cell'));
    log.forEach((r, i) => {
      const row = body.insertRow(); row.dataset.cMode = r.cMode ?? ''; row.dataset.tx = r.tx?.outcome ?? ''; const prior = typeof r.prior === 'string' ? r.prior : null; row.dataset.prior = prior === null ? '' : '1';
      const at = new Date(r.at); cell(row, String(i + 1)).title = Number.isNaN(at.getTime()) ? String(r.at ?? '') : at.toLocaleString(locale());
      cell(row, r.svc ?? `arid ${Demo.short(String(r.arid ?? '-'))}`);
      cell(row, tt(r.cMode === 'now' ? 'wallet_race_log_c_now' : 'wallet_race_log_c_next', { c: r.c ?? '-' }) + (prior === null ? '' : tt('wallet_race_log_prior', { c0: prior })));
      cell(row, r.first === 'tx' || r.first === 'end' ? tt(r.first === 'tx' ? 'wallet_race_tx_word' : 'wallet_race_end_word') : '-').title = r.met === true ? tt('wallet_race_log_met') : r.met === false ? tt('wallet_race_log_not_met') : '';
      cell(row, txText(r.tx ?? {}), r.tx?.hash); cell(row, endText(r.end ?? {}), r.end?.hash);
    });
    host.replaceChildren(h, line('wallet_race_log_sum_now', sum.now, 'now'), line('wallet_race_log_sum_next', sum.next, 'next'), table);
  }
  /** 세션이 없어진 함께 보내기 칸을 지운다 — 처리 중(busy)인 칸은 남긴다(G5). 상태를 읽었을 때만 부른다(lastSessions 가 믿을 만할 때). */
  function dropRacePanels() { for (const [k, q] of [...racePanels]) if (!lastSessions[k] && !q.busy) racePanels.delete(k); }
  /** 마지막 트랜잭션의 증명 시간(전문가 줄). */
  function renderProofInfo() {
    $('txProofInfo').textContent = lastProof
      ? (tt('wallet_proof_info', { ms: lastProof.ms ?? '-', cache: String(lastProof.cache) }) || `${lastProof.ms} ms`)
      : (tt('wallet_proof_none') || '');
  }
  /** 모드 안내 문구(언어 전환 때 다시 부른다). */
  function renderModeTexts() {
    tte($('intro'), 'user_intro_web');
    tte($('txNote'), 'user_tx_note_web');
  }
  /** 보관 상태 카드 — 금고 없음/잠김/해제(만료 시각) 배지와 버튼 활성. 동기 getter 는 core.status()·vault.refresh() 뒤에만 읽는다. */
  /** 보관 상태 — 2026-10-16: 금고 비밀번호·잠금 UI 를 뺐다(자동 금고). 옛 비밀번호 금고가 잠겨 있으면 비밀이 필요한 동작이 잠금 해제 창을 띄운다. */
  async function renderVault() { /* 보여 줄 금고 상태가 없다 — 자리만 남긴다(언어 전환·refresh 호출 호환) */ }
  /** 결과 카드를 비운다(언어 전환 때 다시 그려지지 않게 인자도 지운다). */
  const clearVerdict = (el) => { el.__verdictArgs = null; el.className = ''; el.textContent = ''; };

  // ---- passkey-web: 설정 카드·패스키 줄·계정 복구 카드 ----
  /** 연결이 없으면 설정 카드, 있으면 보관 상태의 패스키 줄(credential ID 앞부분·어디에 있는 패스키인가). 연결 끊기는 등록이 없을 때만. */
  function renderPasskey() {
    if (!PK) return;
    const cid = pkState?.credentialId ?? null;
    $('pkSetupCard').hidden = WRAP || Boolean(cid);   // 래퍼(2026-12-21 결정 ①): 만들기·고르기 두 버튼 카드는 없다 — 연결은 잠금 카드의 버튼 하나(패스키 연결이 없으면 화면이 늘 잠긴다)
    $('pkPanel').hidden = !cid;
    if (cid) {
      // 어디에 있는 패스키인가(스펙 2026-11-19 P3) — 연결할 때 인증기가 알려 준 공개 정보. 정보가 없으면(옛 연결) 줄에 넣지 않는다.
      const pi = pkState.info ?? null;
      // 다른 기기(cross-platform): QR 연동(hybrid)으로 쓴 것과 USB·NFC 보안 키를 나눠 적는다(리뷰 M-10). 2026-11-20: 화면에서 "휴대폰" 이라는 말은 뺐다.
      const hybrid = pi?.hint === 'hybrid' || Boolean(pi?.transports?.includes('hybrid'));
      const where = pi?.attachment === 'platform' ? tt('user_pk_where_platform') : hybrid ? tt('user_pk_where_cross') : pi?.attachment === 'cross-platform' ? tt('user_pk_where_key') : null;
      const sync = !pi || pi.backupEligible === null ? null : pi.backedUp ? tt('user_pk_synced') : pi.backupEligible ? tt('user_pk_syncable') : tt('user_pk_device_bound');
      $('pkInfo').dataset.pkWhere = pi?.attachment ?? '';
      // 래퍼(2026-12-01): 패스키 ID 원문 대신 이 브라우저에 연결한 시각 — 패스키 이름도 만든 시각이라(zkIdP 12-01 11:23) 패스키 창에서 같은 것을 찾을 수 있다
      const pkName = WRAP && pkState.createdAt ? (tt('user_pk_connected_at', { at: Demo.fmtAt(pkState.createdAt) }) || null) : null;
      $('pkInfo').textContent = [pkName ?? (tt('user_pk_credential', { id: `${cid.slice(0, 12)}…` }) || `${cid.slice(0, 12)}…`), where, sync].filter(Boolean).join(' · ');
      $('pkInfo').title = cid;
      // 등록이 있으면 끊을 수 없다 — 안내 줄로 말하고, 버튼은 잠그지 않는다(2026-12-18 — 누르면 코어의 409 registered 사유)
      $('pkDisconnectHint').hidden = !lastStatus?.registered;
    }
    renderRecover();
  }
  const RECOVER_DEFAULTS = { birthYear: '1990', country: 'KR' };   // 코어 기본값(DEFAULT_PROFILE)과 같다 — 사용자가 고친다(zk 스냅 화면과 같다)
  let recoverDrawn = false;
  /** 계정 복구 카드(스펙 W6): 연결 있음 ∧ 상태를 읽었고 미등록. 속성 칸은 처음 한 번만 그린다(입력 중인 값을 지우지 않게). */
  function renderRecover() {
    const show = PK && !WRAP && Boolean(pkState?.credentialId) && Boolean(lastStatus) && !lastStatus.registered;   // 래퍼에는 zkIdP 인증 창이 없다 — 복구는 서비스 로그인의 승인 창이 한다
    $('pkRecoverCard').hidden = !show;
    if (!show || recoverDrawn || !attrSchema) return;
    recoverDrawn = true;
    const dl = $('pkRecoverAttrs'); dl.replaceChildren();
    attrSchema.slots.forEach((slot) => {
      if (slot.type === 'unused' || isSpareSlot(slot)) return;
      const dt = document.createElement('dt'); dt.textContent = slot.label ?? slot.name;
      let input;
      if (slot.type === 'enum') {
        input = document.createElement('select');
        for (const name of Object.keys(slot.values)) { const o = document.createElement('option'); o.value = name; o.textContent = name; input.appendChild(o); }
      } else { input = document.createElement('input'); input.size = slot.type === 'int' ? 6 : 10; }
      input.dataset.slot = slot.name;
      if (RECOVER_DEFAULTS[slot.name] !== undefined) input.value = RECOVER_DEFAULTS[slot.name];
      const dd = document.createElement('dd'); dd.appendChild(input);
      dl.append(dt, dd);
    });
  }
  /** 복구 카드의 { 슬롯 이름: 값 } — 예비 슬롯은 빈 값(readProfileForm 과 같은 모양). */
  function readRecoverProfile() {
    const out = {};
    for (const slot of attrSchema?.slots ?? []) if (slot.type !== 'unused') out[slot.name] = '';
    for (const el of document.querySelectorAll('#pkRecoverAttrs [data-slot]')) out[el.dataset.slot] = el.value.trim();
    return out;
  }
  /** 증명 키 내려받기(#zkProgress). 워커의 진행률은 user.js 가 'mode3-zk-progress' 이벤트로 넘긴다. */
  function renderZk() {
    const el = $('zkProgress');
    if (zk.kind === 'loading') el.textContent = tt('user_zk_loading', { name: zk.name, pct: zk.pct }) || `${zk.name} ${zk.pct}%`;
    else if (zk.kind === 'ready') el.textContent = WRAP ? '' : (tt('user_zk_ready') || '증명 키 준비됨');   // 래퍼: 준비되면 말할 것이 없다(카드 끝의 맥락 없는 한 줄이었다)
    else if (zk.kind === 'fail') el.textContent = `${Demo.reason('zk_assets_unavailable')?.title ?? 'zk_assets_unavailable'} — ${zk.detail}`;
    else el.textContent = '';
  }
  window.addEventListener('mode3-zk-progress', ({ detail: p }) => {
    if (zk.kind === 'ready' || !p) return;
    const pct = p.total ? Math.min(100, Math.floor((p.loaded * 100) / p.total)) : '…';
    if (zk.kind === 'loading' && zk.name === p.name && zk.pct === pct) return;   // 같은 숫자면 다시 그리지 않는다(청크마다 온다)
    zk = { kind: 'loading', name: p.name, pct };
    renderZk();
  });

  async function refresh(sync = false) {
    // "새로고침" 버튼(sync)은 "내 편집 버리고 저장된 값으로" — 주기적 refresh(false) 는 타이핑 중인 값을 건드리지 않는다.
    if (sync) profileDirty = false;
    try {
      const r = await core.status({ sync });
      if (r.status !== 200) throw new Error(r.body?.detail ?? r.body?.reason ?? `status ${r.status}`);
      lastStatus = r.body;
      statusError = null;
    } catch (e) {
      // 상태를 못 읽었으면 세션 목록도 믿을 수 없다 — 지워진 세션의 폐기 버튼이 남지 않게 함께 비운다.
      lastStatus = null;
      statusError = e.message;
    }
    if (PK) { try { const r = await core.passkeyState(); pkState = r.status === 200 ? r.body : null; } catch { pkState = null; } }
    if (WRAP) { try { const r = await core.wrapperEnvelopes(); lastEnvelopes = r.status === 200 ? r.body.envelopes : null; } catch { lastEnvelopes = null; } }
    if (WRAP) { try { const r = await core.wrapperLogins(); lastLogins = r.status === 200 && r.body.registered ? r.body.logins : null; } catch { lastLogins = null; } }
    // 개봉 알림: 체인을 읽는 일이라 10초에 한 번만(2초 주기 새로고침마다 읽지 않는다)
    if (WRAP && config.trace?.registry && !traceReading && Date.now() - traceAt > 10_000) {
      traceAt = Date.now(); traceReading = true;
      // 기다리지 않는다 — 체인을 읽는 동안 화면의 다른 갱신이 멈추지 않게(검토 M-2). 다 읽으면 카드만 다시 그린다. 앞의 읽기가 끝나기 전에는 새로 읽지 않는다(2026-12-20 판정 S3 — 코어의 읽기에는 상한이 있다)
      core.traceAlerts().then((r) => { lastTrace = r.status === 200 ? r.body : { enabled: true, error: r.body?.reason ?? 'chain_unavailable', alerts: [] }; }, () => { lastTrace = { enabled: true, error: 'chain_unavailable', alerts: [] }; }).then(() => { traceReading = false; renderTrace(); });
    }
    // 그리기가 던져도(망가진 저장값 — 2026-12-19 점검 B#10) 래퍼 화면이 "불러오는 중" 에 머물지 않게 finally 에서 첫 그리기를 끝낸 것으로 친다
    try {
      await loadProofs(); syncOpenProof();
      await loadFlow(); renderFlow();
      renderIdentity();
      renderSessions(); renderRaceLog();
      renderTxs();
      renderProofs();
      renderPasskey();
      renderBackups(); renderLogins(); renderTrace(); renderAttrCard();
      renderGuide();
      await renderVault();
      await postPresence(core);
    } finally {
      // 첫 상태를 다 그렸다(래퍼의 /user): 그전에는 카드를 보이지 않는다 — 빈 목록·"아직 넣지 않았습니다" 가 잠깐 비쳤다(Google 을 다녀온 직후 특히, 2026-12-01)
      if (WRAP && !wrapLoaded) { wrapLoaded = true; applyWrapView(); if (wrapResultEl) { const el = wrapResultEl; wrapResultEl = null; requestAnimationFrame(() => el.scrollIntoView({ block: 'center' })); } }
    }
  }
  // 언어·전문가 전환은 사전이 채우는 요소와 결과 카드만 바꾼다(Demo) — 스크립트가 만든 텍스트는 여기서 다시 그린다.
  for (const k of ['setLang', 'setExpert']) {
    const orig = Demo[k];
    Demo[k] = (v) => { orig(v); renderModeTexts(); renderProofInfo(); renderZk(); renderIdentity(); renderAttrCard(); renderSessions(); renderRaceLog(); renderTxs(); renderProofs(); renderFlow(); renderProofModal(); renderPasskey(); renderBackups(true); renderVault(); };
  }

  // 세션 끝내기(2026-12-07 스펙 no-rcl §8): 확인 창(되돌릴 수 없다 — R5) → 패스키(래퍼: 세션 키를 꺼낸다) → 서비스가 PPID 계정의 endSession 을 중계 → 결과.
  // Google 에 가지 않는다. 진행 줄과 결과는 세션 카드의 결과 칸(#sessionVerdict)에 — 패스키 확인 중 → 체인 기록 중 → 끝냄(거래 해시·탐색기 링크).
  // 실패하면 코어가 세션을 지우지 않는다 — 같은 버튼으로 다시 하면 된다.
  // 끝내는 중인 세션(r_s): 버튼의 표시가 아니라 여기서 본다 — 세션 목록은 2초마다 새 버튼으로 다시 그려져 버튼에 단 표시는 곧 사라진다(검토 2026-12-07).
  // 끝내기는 패스키와 체인 기록(최대 60초)을 기다리므로, 그 사이 다시 누르면 확인 창·패스키·끝내기가 한 번 더 돌아 성공 결과를 no_session 실패로 덮었다.
  const endingSessions = new Set();
  // 끝내는 중 표시(2026-12-18 — 그전에는 disabled 로 잠갔다): 버튼은 활성, 재클릭은 endingSessions 가 무시한다
  const markEnding = (b) => { b.dataset.busy = '1'; b.setAttribute('aria-busy', 'true'); };
  async function endSession(r_s, c, btn) {
    if (endingSessions.has(r_s)) return;   // 처리 중 재클릭은 무시한다
    const svc = serviceNameOf(c);
    const el = $('sessionVerdict'), fail = 'wallet_session_revoke_failed';
    // 서비스 주소가 없는(또는 알아볼 수 없는) 세션은 끝낼 곳이 없다 — 확인 창을 띄우기 전에 코어와 같은 사유로 멈춘다(2026-12-08 최종 검토). 그래서 확인 창에는 늘 서비스 이름이 있다.
    if (!svc || typeof c?.origin !== 'string' || !/^https?:\/\//.test(c.origin)) { setVerdict(el, false, fail, { reason: 'session_no_origin' }); return; }
    // 계정 주소도 팩토리 주소도 없는 세션도 끝낼 수 없다 — 코어와 같은 사유로 확인 창 전에 멈춘다(2026-12-09 검토. 다시 눌러도 소용없으니 "다시 누르면 된다" 문장을 보이지 않는다)
    if (!c?.account && !c?.factoryAddress) { setVerdict(el, false, fail, { reason: 'session_no_account' }); return; }
    // 확인 창은 되돌릴 수 없는 동작에만(R5) — 이미 끝낸 세션(래퍼, 9부 M6)의 끝내기는 아무것도 바꾸지 않으므로(계정이 거절한다) 묻지 않는다
    // 2026-12-24 지시문 3 H4: 끝낸 세션에도 확인 창 — 보낸 거래까지 세어(D3) 더 낮은 c 로 열린 자리를 닫을 수 있는 되돌릴 수 없는 동작이다(그전에는 "아무것도 바꾸지 않는다" 로 묻지 않았다)
    if (!window.confirm(tt(c?.ended ? 'confirm_end_session_prior' : 'confirm_end_session', { svc }) || '되돌릴 수 없습니다. 이 세션을 끝낼까요?')) return;
    if (endingSessions.has(r_s)) return;   // 확인 창이 떠 있는 동안 다른 클릭이 시작했다 — 이 줄은 try 밖이어야 한다(finally 가 그 클릭의 표시를 지우지 않게)
    const stepKey = (k) => (k === 'passkey' ? 'wallet_session_end_passkey' : 'wallet_session_end_chain');
    try {
      // 표시·첫 진행 줄도 try 안에서 — 여기서 던져도 finally 가 버튼을 푼다(2026-12-08)
      endingSessions.add(r_s); markEnding(btn);
      pendingVerdict(el, stepKey(WRAP ? 'passkey' : 'chain'));
      const { status, body: b } = await withUnlock(() => core.endSession({ r_s, onStep: (k) => pendingVerdict(el, stepKey(k)) }));
      if (status === 200) {
        progress.revoked = true;
        $('sessionLog').textContent = `세션 끝냄 (r_s=${r_s.slice(0, 12)}…): txHash=${b.txHash ?? '-'} atNonce=${b.atNonce} already=${b.already}`;
        await refresh();   // 끝낸 세션의 상자를 먼저 "끝냄" 으로 바꾼다 — 결과가 뜬 뒤에도 끝내기 버튼이 잠깐 남아 끝나지 않은 것처럼 보였다
        const hash = b.txHash;
        // 제목이 어느 서비스의 세션인지 말하고, 요약은 그 뒤에 일어난 일만 말한다(2026-11-30). 이미 끝나 있었으면(already — 앞 시도의 응답을 잃었다) 거래 해시가 없다
        // 2026-12-10(스펙 §15.5): 세션은 목록에 남는다 — 언제 사라지는지 한 문장 덧붙인다(서비스 화면은 이때 아무 말도 하지 않는다)
        // 보낸 거래를 세어 c 가 체인의 nonce 보다 커졌으면 그것을 말한다(2026-12-24 사용자 결정 D3 — 코어의 countedNonce)
        const counted = typeof b.countedNonce === 'string' ? tt('wallet_session_end_counted', { n: b.countedNonce, c: String(b.atNonce ?? '-') }) : '';
        setVerdict(el, true, 'wallet_session_ended', () => ({ ...(svc ? { title: tt('wallet_session_ended_svc', { svc }) || `${svc} 세션을 끝냈습니다` } : {}), summary: [tt('wallet_session_end_summary') || '계정이 이 세션 키의 거래를 더 받지 않습니다.', counted, tt('wallet_session_end_stays')].filter(Boolean).join(' '),
          ...(hash ? { link: { label: tt('wallet_session_end_tx') || '거래:', text: Demo.short(hash), title: hash, href: cfg.explorerUrl ? `${cfg.explorerUrl}/tx/${hash}` : null } } : {}) }));
      } else if (b?.reason === 'session_end_rejected') {
        // 체인이 거절한 끝내기(2026-12-20 9부 M6): 서비스가 거래를 보냈고 계정이 되돌렸다 — 결과 칸에 거절 문장(까닭)과 그 거래 링크. 이미 끝난 세션이면 상자를 "끝냄" 으로 다시 그린다
        $('sessionLog').textContent = `세션 끝내기 거절 (r_s=${r_s.slice(0, 12)}…): rejected=${b.rejected} txHash=${b.txHash ?? '-'} atNonce=${b.atNonce ?? '-'}`;
        await refresh();
        const name = String(b.rejected ?? 'unknown'), hash = /^0x[0-9a-fA-F]{64}$/.test(b.txHash ?? '') ? b.txHash : null;
        // 다시 읽은 세션 상태(코어의 ended — true·false, 못 읽으면 null): 살아 있으면 "끝나지 않았습니다 — 다시 할 수 있습니다", 못 읽었으면 그렇다고(9부 검토 판정 N12). 끝났으면 덧붙이지 않는다
        const stateLine = () => (b.ended === false ? tt('wallet_session_end_rejected_alive') : b.ended === null || b.ended === undefined ? tt('wallet_session_end_rejected_unread') : '');
        setVerdict(el, false, 'tx_rejected', () => {
          // 이 세션 키의 끝내기로 체인에서 확인하지 못했다(코어가 해시를 싣지 않았다 — 판정 N6): "체인이 거절했습니다" 라고 단정하지 않고 서비스의 답이라고 말한다
          if (!hash) {
            const state = b.ended === true ? (b.atNonce != null ? tt('tx_revert_SessionAlreadyEnded', { n: String(b.atNonce) }) : tt('tx_revert_SessionAlreadyEnded_plain')) : stateLine();
            // 이름이 없는 답(unknown)은 날 것의 unknown 을 넣지 않고 이름 없는 문장으로(9부 2차 판정 Q10)
            const unseen = name === 'unknown' ? tt('wallet_session_end_rejected_unseen_unnamed') : tt('wallet_session_end_rejected_unseen', { name });
            return { ...(svc ? { title: tt('wallet_session_end_rejected_unseen_svc', { svc }) || `${svc} 세션 끝내기를 체인에서 확인하지 못했습니다` } : {}), summary: [unseen, state].filter(Boolean).join(' ') };
          }
          // "이 세션은 이미 … 끝났습니다" 는 다시 읽은 세션이 끝나 있을 때만(9부 2차 판정 Q9): 이름이 SessionAlreadyEnded 여도 살아 있거나 못 읽었으면 그 이름을 까닭으로 단정하지 않고
          // 이름만 보이고 상태 줄을 붙인다(코어가 그 블록의 이름을 다시 읽지 못하면 서비스가 댄 이름이 온다 — Q8)
          const why = name === 'SessionAlreadyEnded' ? (b.ended !== true ? tt('tx_revert_named', { name }) : b.atNonce != null ? tt('tx_revert_SessionAlreadyEnded', { n: String(b.atNonce) }) : tt('tx_revert_SessionAlreadyEnded_plain'))
            : tt(`tx_revert_${name}`) || (name === 'unknown' ? tt('tx_revert_unknown') : tt('tx_revert_named', { name }));
          return { ...(svc ? { title: tt('wallet_session_end_rejected_svc', { svc }) || `${svc} 세션 끝내기가 체인에서 거절됐습니다` } : {}), summary: [tt('tx_rejected_chain', { why }), tt('wallet_session_end_rejected_unchanged'), b.ended === true ? '' : stateLine()].filter(Boolean).join(' '),
            link: { label: tt('wallet_session_end_tx') || '거래:', text: Demo.short(hash), title: hash, href: cfg.explorerUrl ? `${cfg.explorerUrl}/tx/${hash}` : null } };
        });
      } else if (b?.reason === 'rp_unreachable') setVerdict(el, false, fail, () => ({ summary: tt('wallet_session_end_unreachable') || '서비스에 닿지 않아 끝내지 못했습니다 — 세션은 그대로입니다.' }));
      else if (b?.reason === 'session_end_failed' && b?.detail === 'unconfirmed') setVerdict(el, false, fail, () => ({ summary: tt('wallet_session_end_unconfirmed') || '체인에서 아직 확인되지 않았습니다 — 세션은 그대로입니다.' }));
      // 체인을 못 읽었다(2026-12-08): 서비스가 거래를 보낸 뒤일 수도 있어 끝났는지 모른다 — 다시 눌러도 된다는 것까지 말한다(일반 chain_unavailable 문구는 설정을 말한다)
      else if (b?.reason === 'chain_unavailable') setVerdict(el, false, fail, () => ({ summary: tt('wallet_session_end_chain_unavailable') || '체인을 읽지 못해 세션이 끝났는지 확인하지 못했습니다 — 이 브라우저의 세션은 그대로입니다.' }));
      else {
        $('sessionLog').textContent = `세션 끝내기 실패 — ${errText(status, b ?? {})}`;
        setVerdict(el, false, fail, { reason: b?.reason ?? `HTTP ${status}`, detail: safeDetail(b) });
      }
    } catch (e) {
      setVerdict(el, false, fail, { reason: 'internal', detail: e.message });
    } finally { endingSessions.delete(r_s); refresh(); }
  }
  /** 사람이 알아보는 서비스 이름 — 세션 끝내기 확인 창·결과 문구에 쓴다(2026-11-23 화면 점검). */
  function serviceNameOf(c) {
    if (c?.serviceName) return String(c.serviceName);
    try { return new URL(c.origin).host; } catch { return ''; }
  }

  // ---- 거래와 끝내기를 함께 보내기(2026-12-23 스펙 attacks-counter-multinode §3.3, 래퍼만) ----
  // 세션 상자 안의 칸: 받는 주소 · 금액(ETH) · c 고르기(c = n + 1 기본 / c = n) · "함께 보내기". 누르면 확인 창(끝내기는 되돌릴 수 없다) → 패스키 → 코어 sendWithEnd(두 요청을 동시에) →
  // 결과 칸: c 와 거래의 nonce · 먼저 채굴된 것(블록·순번) · 거래의 결과 · 끝내기의 결과 · 낸 길 · 두 거래의 탐색기 링크. 버튼은 늘 켜져 있다 — 할 수 없으면 그 칸에 사유.
  // 칸은 세션(r_s)마다 한 벌을 들고 있다 — 세션 목록은 2초마다 다시 그려진다(끝내기의 endingSessions 와 같은 까닭).
  const racePanels = new Map();
  function racePanelOf(r_s) {
    let q = racePanels.get(r_s);
    if (q) return q;
    const mk = (tag, cls) => { const e = document.createElement(tag); if (cls) e.className = cls; return e; };
    const box = mk('div', 'race-panel'); box.dataset.rs = r_s; box.hidden = true;
    // dl·dd 를 쓰지 않는다 — 세션 상자의 dl(세션 정보)·dd code(PPID)를 세는 곳(시험·화면)과 섞이지 않게
    const desc = mk('p', 'muted race-desc'), dl = mk('div', 'race-fields');
    const toDt = mk('span', 'race-label'), toEl = mk('input', 'race-to'), valDt = mk('span', 'race-label'), valEl = mk('input', 'race-value');
    toEl.size = 44; toEl.value = '0x000000000000000000000000000000000000dEaD'; valEl.size = 10; valEl.value = '0'; valEl.inputMode = 'decimal';
    const ddTo = mk('label'), ddVal = mk('label'); ddTo.append(toDt, ' ', toEl); ddVal.append(valDt, ' ', valEl); dl.append(ddTo, mk('br'), ddVal);
    const choice = mk('div', 'race-choice'), labels = {};
    for (const v of ['next', 'now']) {
      const lab = mk('label'), r = mk('input', 'race-c'), sp = mk('span');
      r.type = 'radio'; r.name = `race-c-${r_s}`; r.value = v; r.checked = v === 'next';
      lab.append(r, ' ', sp); labels[v] = sp; choice.append(lab, mk('br'));
    }
    const send = mk('button', 'race-send'); send.type = 'button';
    const res = mk('div', 'race-result');
    box.append(desc, dl, choice, send, res);
    q = { r_s, box, desc, toDt, valDt, toEl, valEl, labels, send, res, open: false, busy: false, c: null, last: null, drawnLang: null };
    send.addEventListener('click', () => sendRace(q));
    for (const e of [toEl, valEl]) e.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); send.click(); } });
    racePanels.set(r_s, q);
    return q;
  }
  function renderRaceTexts(q) {
    q.desc.textContent = tt('wallet_race_both_desc'); q.toDt.textContent = tt('wallet_tx_to') || '받는 주소'; q.valDt.textContent = tt('wallet_tx_value') || '보낼 금액(ETH)';
    q.labels.next.textContent = tt('wallet_race_c_next'); q.labels.now.textContent = tt('wallet_race_c_now'); q.send.textContent = tt('wallet_race_send') || '함께 보내기';
  }
  async function sendRace(q) {
    const el = q.res, c = q.c, r_s = q.r_s;
    if (q.busy) { busyNote(el); return; }
    const fail = (extra) => { q.last = null; setVerdict(el, false, 'wallet_race_failed', extra); };
    const svc = serviceNameOf(c);
    // 할 수 없을 때는 확인 창·패스키 전에 그 칸에 사유(끝내기 버튼과 같은 사유 이름)
    if (!svc || typeof c?.origin !== 'string' || !/^https?:\/\//.test(c.origin)) { fail({ reason: 'session_no_origin' }); return; }
    if (!c?.account && !c?.factoryAddress) { fail({ reason: 'session_no_account' }); return; }
    // 끝난 세션도 미리 자르지 않는다(2026-12-24 고치기 F8 — 같은 상자의 "이 세션 끝내기"·"트랜잭션 보내기" 처럼): 두 거래가 체인에 가서 계정이 가린다
    const to = q.toEl.value.trim(), wei = ethToWei(q.valEl.value.trim() || '0');
    if (!/^0x[0-9a-fA-F]{40}$/.test(to)) { fail({ reason: 'bad_address' }); return; }
    if (!/^[0-9]+$/.test(wei) || BigInt(wei) >= 2n ** 256n) { fail({ reason: 'bad_amount' }); return; }
    const cMode = q.box.querySelector('input.race-c:checked')?.value === 'now' ? 'now' : 'next';
    if (!window.confirm(tt(c.ended ? 'confirm_race_end_prior' : 'confirm_race_end', { svc }) || '되돌릴 수 없습니다. 이 세션을 끝낼까요?')) return;   // 끝난 세션은 다른 문장(고치기 F14)
    if (q.busy) return;
    try {
      q.busy = true; q.last = null; q.send.dataset.busy = '1'; q.send.setAttribute('aria-busy', 'true');
      pendingVerdict(el, 'wallet_session_end_passkey');
      const { status, body: b } = await withUnlock(() => core.sendWithEnd({ r_s, to, value: wei, cMode, onStep: (k) => pendingVerdict(el, k === 'passkey' ? 'wallet_session_end_passkey' : 'wallet_race_sending') }));
      if (status !== 200) { fail({ reason: b?.reason ?? `HTTP ${status}`, detail: safeDetail(b ?? {}) }); return; }
      $('sessionLog').textContent = `거래와 끝내기 (r_s=${r_s.slice(0, 12)}…): n=${b.n} c=${b.c} first=${b.first ?? '-'} tx=${b.tx.txHash ?? '-'}(${b.tx.rejected ?? b.tx.ok}) end=${b.end.txHash ?? '-'}(${b.end.rejected ?? b.end.ok})`;
      q.last = { b, svc };
      renderRaceResult(q);
    } catch (e) { fail({ reason: 'internal', detail: e.message }); }
    finally { q.busy = false; delete q.send.dataset.busy; q.send.removeAttribute('aria-busy'); refresh(); }
  }
  /** 결과 칸(링크가 둘이라 결과 카드 틀을 직접 그린다 — 언어가 바뀌면 renderSessions 가 다시 부른다). 문장은 갈래마다 따로 — 어느 갈래에서도 글자 그대로 참. */
  function renderRaceResult(q) {
    const el = q.res, { b, svc } = q.last, { tx, end } = b;
    // 줄 고르기는 race_result.js(raceLines — 순수 함수, 2026-12-24 셀프 피드백 고치기 G2·G3·G11). 여기서는 그 조각을 글자로 푼다
    const word = (k) => tt(k === 'tx' ? 'wallet_race_tx_word' : 'wallet_race_end_word');
    const lane = (l) => (l === 'main' ? tt('wallet_race_lane_main') : l === 'n2' || l === 'n3' ? tt(`wallet_race_lane_${l}`) : l ?? '-');
    const piece = (v) => {
      if (v === null || typeof v !== 'object') return v ?? '';
      if ('word' in v) return word(v.word);
      if ('lane' in v) return lane(v.lane);
      if ('t' in v) return tt(v.t, vars(v.vars));
      if ('rejectedWhy' in v) return rejectedWhy(v.rejectedWhy);
      if ('relayGas' in v) return Demo.relayGasSummary(v.relayGas);
      if ('inner' in v) return innerWhy(v.inner, v.text);
      if ('reason' in v) return Demo.reason(v.reason)?.title ?? v.reason ?? '';
      return '';
    };
    const vars = (o) => Object.fromEntries(Object.entries(o ?? {}).map(([k, v]) => [k, piece(v)]));
    el.__verdictArgs = null; el.innerHTML = ''; el.classList.add('verdict'); el.classList.remove('ok', 'bad', 'pending');
    const good = tx.ok === true && end.ok === true; el.classList.add(good ? 'ok' : 'bad'); el.dataset.first = b.first ?? '';
    const badge = document.createElement('span'); badge.className = 'badge'; badge.textContent = good ? '✓' : '✕';
    const h = document.createElement('strong'); h.textContent = tt('wallet_race_title', { svc });
    el.append(badge, h);
    const lines = raceLines(b).map((d) => [tt(d.key, vars(d.vars)), ...(d.tail ?? []).map(piece)].filter(Boolean).join(' '));
    for (const s of lines) { const p = document.createElement('p'); p.className = 'summary'; p.textContent = s; el.appendChild(p); }
    for (const [x, label, cls] of [[tx, 'wallet_race_tx_link', 'race-tx-link'], [end, 'wallet_race_end_link', 'race-end-link']]) {
      const hash = /^0x[0-9a-fA-F]{64}$/.test(x.txHash ?? '') ? x.txHash : null;
      if (!hash) continue;
      const p = document.createElement('p'); p.className = 'summary verdict-link'; p.append(`${tt(label)} `);
      const a = document.createElement(cfg.explorerUrl ? 'a' : 'code'); a.className = cls; a.textContent = Demo.short(hash); a.title = hash;
      if (cfg.explorerUrl) { a.href = `${cfg.explorerUrl}/tx/${hash}`; a.target = '_blank'; a.rel = 'noopener'; }
      p.append(a); el.appendChild(p);
    }
    q.drawnLang = Demo.lang;
  }
  // ---- /user 에서 Google 을 다녀오는 동작(래퍼 방식) — 한 벌(2026-11-28: 동작마다 따로 있던 출발·결과 표시를 합쳤다) ----
  // 규칙 1: 계정 폐기는 Google 만(패스키를 잃어도 끊을 수 있어야 한다), 세션 끝내기는 패스키(세션 키의 서명 — Google 에 가지 않는다, 위 endSession, 2026-12-07 스펙 no-rcl),
  // 붙이는 일(로그인 계정·백업)은 Google + 패스키. 보기와 내 속성은 패스키만(Google 에 가지 않는다).
  // R5(스펙 profile-vault): 떠나기 전 확인 창은 되돌릴 수 없는 동작(폐기·떼기·지우기)에만 둔다 — 더하는 동작은 바로 떠난다(설명은 카드에 있다).
  // 출발은 googleTrip 하나: 요청 키 → Google(로그인돼 있으면 화면 없이). 돌아오면 popup.js 의 귀로(WRAP_RETURN[req.type])가 일을 끝내고 결과를 { trip, … } 로 남긴 뒤 /user 로 돌려보낸다.
  // 결과는 showWrapResult 가 한 번 보이고 지운다 — 종류마다 보일 자리(TRIPS)와 성공 문구(TRIP_OK)만 다르다.
  const TRIPS = {
    account: { el: () => storageVerdict(), fail: 'wallet_wrap_account_revoke_failed' },
    backup: { el: () => $('backupVerdict'), fail: 'user_backup_failed' },
    link: { el: () => $('loginsVerdict'), fail: 'user_logins_failed' },
    pk: { el: () => $('userLockVerdict'), fail: 'wallet_setup_passkey_failed' },   // 잠금 카드의 패스키 연결(2026-12-21 결정 ①)
  };
  const PRESIGN = { 'mode3-link-begin': 'begin', 'mode3-link-remove': 'remove' };
  /** 그 종류의 결과를 보일 자리 — 화면이 잠겨 있으면(그 카드가 안 보인다) 잠금 카드의 결과 칸. */
  const tripEl = (kind) => (WRAP && document.body.dataset.wrapView === 'locked' ? $('userLockVerdict') : TRIPS[kind].el());
  /** req 는 공개값뿐이다({ type, … }). confirmText 를 주면 떠나기 전에 묻는다. 떠나지 못했으면 그 종류의 자리에 사유를 보인다. */
  async function googleTrip(btn, kind, req, confirmText = null, { select = false } = {}) {   // select: Google 의 계정 고르기 화면(다른 계정으로 — T1 보완)
    if (btn.dataset.busy === '1') return;
    if (confirmText !== null && !window.confirm(confirmText)) return;
    btn.dataset.busy = '1';
    const el = tripEl(kind), fail = TRIPS[kind].fail;
    pendingVerdict(el, 'working');
    try {
      const o = await wrapperOidc(core);
      if (!o) { setVerdict(el, false, fail, { reason: 'wrapper_disabled' }); return; }
      const b = await core.wrapperBegin();
      if (b.status !== 200) { setVerdict(el, false, fail, { reason: b.body?.reason ?? `HTTP ${b.status}`, detail: safeDetail(b.body) }); return; }
      // 붙이는 일(로그인 계정 더하기·떼기)의 패스키 몫은 누른 이 자리에서 끝낸다 — 방금 패스키로 연 화면이면 묻지 않고, 아니면 여기서 한 번. 돌아온 화면은 버튼 없이 이어 간다(2026-11-30)
      const pre = PRESIGN[req.type] ?? null;
      if (pre) {
        const q = await core.wrapperPresign({ kind: pre, pkE: b.body.pkE, ...(req.uid ? { uid: req.uid } : {}) });
        if (q.status !== 200) { setVerdict(el, false, fail, { reason: q.body?.reason ?? `HTTP ${q.status}`, detail: safeDetail(q.body) }); return; }
        req = { ...req, pre: true };
      }
      const { url, state } = googleAuthUrl({ authorizeUrl: o.authorizeUrl, clientId: o.clientId, redirectUri: o.redirectUri, nonce: b.body.googleNonce, walletOrigin: location.origin, select, loginHint: select ? null : await wrapperLoginHint(core) });   // 아는 계정이면 Google 이 고르기 화면 없이 돌아온다
      saveWrapperPending(window.sessionStorage, { state, at: Date.now(), req, origin: location.origin });
      location.assign(url);
    } catch (e) {
      // 저장소가 막혀 대기분을 쓰지 못했다(셀프 피드백 4차 O19 — saveWrapperPending 이 storage_unavailable 로 태그한다): internal 이 아니라 그 사유
      setVerdict(el, false, fail, { reason: e?.reason === 'storage_unavailable' ? 'storage_unavailable' : 'internal', detail: e.message });
    } finally { delete btn.dataset.busy; }
  }
  const TRIP_OK = {
    // O21: zkIdP 가 등록부에 아직 게시하지 못했으면 그 사실을 덧붙인다(r.unpublished)
    account: (el, r) => setVerdict(el, true, 'wallet_wrap_account_revoked', () => ({ ...(r.unpublished ? { note: tt('wallet_wrap_account_revoked_unpublished') } : {}), summary: tt('wallet_wrap_account_revoked_summary', { n: String(r.sessions ?? 0) }) || '"zkIdP 로 로그인" 한 모든 서비스의 로그인이 끝났습니다. zkLogin 방식으로 만든 세션은 서비스가 쿠키만으로 이어 가는 세션이라 폐기가 닿지 않습니다 — 로그아웃하거나, 그 서비스에 다른 방식으로 로그인하거나, 서비스가 다시 시작할 때 끝납니다.' })),
    backup: (el, r) => setVerdict(el, true, r.op === 'remove' ? 'user_backup_removed' : 'user_backup_added', () => ({ summary: tt(r.op === 'remove' ? 'user_backup_removed_summary' : 'user_backup_added_summary', { n: String(r.n ?? 0) }) })),
    // 패스키 연결(결정 ①·T1 보완): 계정 유무의 답을 이 탭에 기억하고 곧바로 — 계정이 있으면 고르기 창, 없으면 만드는 창(승인 창과 같은 걸음 — 더 누를 것이 없다)
    pk: (el, r) => { savePkAnswer(r); lockPkPress(); },
    link: (el, r) => setVerdict(el, true, r.op === 'remove' ? 'user_logins_removed' : 'user_logins_added', () => ({ summary: r.op === 'remove' ? (tt('user_logins_removed_summary') || '그 Google 계정을 뗐습니다.') : (tt('user_logins_added_summary', { who: r.email ?? (tt('user_logins_no_email') || 'Google 계정') }) || 'Google 계정을 더했습니다.') })),
  };
  /** 귀로가 남긴 결과(공개값·사유뿐)를 한 번 보이고 지운다. */
  function showWrapResult() {
    let r = null;
    try { r = JSON.parse(sessionStorage.getItem(WRAP_RESULT_KEY) ?? 'null'); sessionStorage.removeItem(WRAP_RESULT_KEY); } catch { r = null; }
    const trip = r ? TRIPS[r.trip] : null;
    if (!trip) return;
    const el = tripEl(r.trip);
    if (r.ok) TRIP_OK[r.trip](el, r);
    // 상한을 넘긴 요청(2026-12-19 남긴 것 L14 — 판정 P1): zkIdP 가 그사이 처리했을 수 있다 — "하지 못했습니다" 가 아니라 확인하지 못했다고 말한다(이 화면은 돌아오며 상태를 새로 읽었다)
    else if (r.reason === 'cia_unconfirmed') setVerdict(el, null, 'request_unconfirmed', { pending: true, reason: r.reason, ...(r.detail ? { detail: r.detail } : {}) });
    else setVerdict(el, false, trip.fail, { reason: r.reason ?? 'internal', ...(r.detail ? { detail: r.detail } : {}) });
    // 돌아온 화면은 맨 위다 — 결과가 뜬 카드(로그인 계정은 세 번째, 계정 폐기는 맨 아래)로 간다
    if (WRAP && !wrapLoaded && document.body.dataset.wrapView !== 'locked') wrapResultEl = el;   // 카드가 아직 안 보인다 — 첫 상태를 그린 뒤에 간다
    else requestAnimationFrame(() => el.scrollIntoView({ block: 'center' }));
  }
  // ---- 백업(salt 봉투, 계획 2026-11-24 salt-envelope Task 5 — 래퍼 방식의 /user): 백업 패스키·복구 코드 목록과 더하기·지우기 ----
  // 더하기·지우기는 모두 Google 확인(1회용 요청 키) 왕복이다 — popup.js finishWrapperBackupAdd·finishWrapperBackupRemove 가 잇고 결과를 남긴 뒤 /user 로 돌아온다.
  // 목록은 이 브라우저가 아는 것(코어 kv envelopes — 더하기·지우기·복구의 응답)이고 암호문은 없다. 복구한 기기의 봉투(device)는 백업이 아니라 보이지 않는다.
  const BACKUP_LIMIT = 5;   // 서버의 계정당 백업 수(lib/mode3_salt_envelope.js) — 화면은 찬 것을 미리 알릴 뿐이고 서버가 다시 본다
  /** 화면이 아는 백업(봉투) 목록 — 카드 그리기와 "가득 참" 판정이 같이 쓴다. */
  const backupList = () => (lastEnvelopes ?? []).filter((e) => e && (e.kind === 'passkey' || e.kind === 'code') && /^[0-9a-f]{32}$/.test(String(e.id)));
  let lastEnvelopes = null, backupDrawn = null;
  const backupKindLabel = (k) => (k === 'code' ? (tt('user_backup_kind_code') || '복구 코드') : (tt('user_backup_kind_passkey') || '백업 패스키'));
  /** 백업 카드 — 2026-11-25(사용자 결정): 화면에 보이지 않는다(새 백업을 만들지 못한다). 이미 만든 백업으로의 복구(승인 창)와 이 카드의 코드는 남긴다. 목록이 바뀌지 않았으면 다시 그리지 않는다(2초 주기 새로고침이 누르는 중인 버튼을 바꾸지 않게). */
  function renderBackups(force = false) {
    const card = $('backupCard'); if (!card) return;
    card.hidden = true;
    if (!(WRAP && Boolean(lastStatus?.registered))) return;
    const backups = backupList();
    const sig = JSON.stringify(backups);
    if (!force && sig === backupDrawn) return;
    backupDrawn = sig;
    const ul = $('backupList'); ul.replaceChildren();
    for (const e of backups) {
      const li = document.createElement('li'); li.dataset.kind = e.kind; li.dataset.id = e.id;
      const t = e.createdAt ? new Date(e.createdAt) : null;
      const when = t && !Number.isNaN(t.getTime()) ? t.toLocaleString(locale()) : (tt('user_backup_when_unknown') || '만든 시각 모름');
      li.append(document.createTextNode(`${backupKindLabel(e.kind)} · ${when} `));
      const b = document.createElement('button'); b.type = 'button'; b.className = 'danger'; b.textContent = tt('user_backup_remove_btn') || '지우기';   // 되돌릴 수 없는 동작(확인 창이 뜬다) = 빨간 버튼
      b.addEventListener('click', () => googleTrip(b, 'backup', { type: 'mode3-envelope-remove', id: e.id, kind: e.kind }, tt('confirm_backup_remove', { kind: backupKindLabel(e.kind) }) || '이 백업을 지울까요?'));
      li.append(b); ul.append(li);
    }
    $('backupEmpty').hidden = backups.length > 0;
    const full = backups.length >= BACKUP_LIMIT;
    $('backupLimitNote').hidden = !full;   // 2026-12-18: 가득 차도 버튼은 잠그지 않는다 — 누르면 서버와 같은 사유(envelope_limit)를 말한다
  }
  // ---- 로그인 계정(2026-11-26 스펙 identity-multi-login M9 — 래퍼 방식의 /user): 이 신원에 붙은 Google 계정 목록과 더하기·떼기 ----
  // 더하기는 Google 을 두 번 다녀온다(지금 계정 → 패스키 → 더할 계정) — popup.js finishWrapperLinkBegin·Finish 가 잇는다. 떼기는 한 번(finishWrapperLinkRemove).
  // 목록은 이 브라우저가 서버 응답으로 아는 것이다(발급·연결) — 다른 기기에서 바꾼 것은 다음 로그인 때 맞춰진다.
  const LOGIN_MAX = 5;   // 첫 계정 포함(서버의 LOGIN_LIMIT + 1) — 화면은 찬 것을 미리 알릴 뿐이고 서버가 다시 본다
  let lastLogins = null, loginsDrawn = null;
  const loginLabel = (l) => l.email ?? `${tt('user_logins_no_email') || 'Google 계정'} (uid ${String(l.uid).slice(0, 10)}…)`;
  function renderLogins(force = false) {
    const card = $('loginsCard'); if (!card) return;
    const on = WRAP && Boolean(lastStatus?.registered) && Array.isArray(lastLogins);
    card.hidden = !on; if (!on) return;
    const sig = JSON.stringify(lastLogins);
    if (!force && sig === loginsDrawn) return;
    loginsDrawn = sig;
    const ul = $('loginsList'); ul.replaceChildren();
    for (const l of lastLogins) {
      const li = document.createElement('li'); li.dataset.uid = l.uid; li.title = `uid ${l.uid}`;
      li.append(document.createTextNode(`${loginLabel(l)} `));
      if (l.primary) { const s = document.createElement('span'); s.className = 'badge muted'; s.textContent = tt('user_logins_primary') || '첫 계정'; li.append(s); }
      else {
        const b = document.createElement('button'); b.type = 'button'; b.className = 'danger'; b.textContent = tt('user_logins_remove_btn') || '떼기';   // 되돌릴 수 없는 동작(확인 창이 뜬다) = 빨간 버튼
        b.addEventListener('click', () => googleTrip(b, 'link', { type: 'mode3-link-remove', uid: l.uid }, tt('confirm_logins_remove', { who: loginLabel(l) }) || '이 Google 계정을 뗄까요?'));
        li.append(b);
      }
      ul.append(li);
    }
    const full = lastLogins.length >= LOGIN_MAX;
    $('loginsLimitNote').hidden = !full;   // 2026-12-18: 가득 찼거나 폐기된 계정이어도 버튼은 잠그지 않는다 — 누르면 서버와 같은 사유(link_limit·account_disabled)를 말한다
  }
  // ---- 개봉 알림(2026-11-26 스펙 ppid-account-trace §5): 이 브라우저의 PPID 에 온 개봉 요청 — 코어가 체인에서 읽어 거른 것 ----
  let lastTrace = null, traceAt = 0, traceDrawn = null, traceReading = false;
  /** 잠금 카드의 한 줄(2026-12-21 사용자 결정): 내 계정 주소에 온 개봉 요청의 수만 — 1건 이상이고 체인을 읽었을 때만(못 읽었으면 거짓 "0건" 을 말하지 않고 줄을 숨긴다). 추적 기록이 꺼진 설정·지켜볼 계정이 없는 브라우저에는 없다. */
  function renderLockTrace() {
    const el = $('userLockTrace'); if (!el) return;
    const n = WRAP && Boolean(config.trace?.registry) && lastTrace?.enabled === true && !lastTrace.error && Array.isArray(lastTrace.alerts) ? lastTrace.alerts.length : 0;
    el.hidden = n < 1;
    el.textContent = n < 1 ? '' : (tt('user_lock_trace', { n: String(n) }) || `내 계정 주소에 온 개봉 요청이 ${n}건 있습니다 — 패스키로 열면 내용이 보입니다.`);
  }
  function renderTrace() {
    renderLockTrace();
    const card = $('traceCard'); if (!card) return;
    const on = WRAP && Boolean(config.trace?.registry) && Boolean(lastStatus?.registered) && lastTrace?.enabled === true;
    card.hidden = !on; if (!on) return;
    const sig = JSON.stringify(lastTrace);
    if (sig === traceDrawn) return;
    traceDrawn = sig;
    const ul = $('traceList'); ul.replaceChildren();
    for (const q of lastTrace.alerts ?? []) {
      const li = document.createElement('li'); li.dataset.id = String(q.id); li.title = `${q.account}${q.ppid ? ` · PPID ${q.ppid}` : ''}`;   // 2026-12-04: 요청은 계정 주소로 온다
      const b = document.createElement('b'); b.textContent = q.service ?? q.origin ?? Demo.short(q.account);
      li.append(b, document.createTextNode(` — ${tt('user_trace_item', { id: String(q.id), block: String(q.requestedAt), who: Demo.short(q.requester) }) || `요청 #${q.id} · 블록 ${q.requestedAt} · 요청자 ${String(q.requester).slice(0, 10)}…`}`));
      // 체인에서 확인할 링크(셀프 피드백 4차 O15): 요청 거래, 해시를 모르면 등록부 컨트랙트
      if (cfg.explorerUrl) {
        const h = /^0x[0-9a-fA-F]{64}$/.test(q.txHash ?? '') ? q.txHash : null, reg = /^0x[0-9a-fA-F]{40}$/.test(lastTrace.registry ?? '') ? lastTrace.registry : null;
        if (h || reg) { const a = document.createElement('a'); a.href = h ? `${cfg.explorerUrl}/tx/${h}` : `${cfg.explorerUrl}/address/${reg}`; a.target = '_blank'; a.rel = 'noopener'; a.title = h ?? reg; a.textContent = tt(h ? 'user_trace_tx_link' : 'user_trace_registry_link'); li.append(' · ', a); }
      }
      ul.append(li);
    }
    $('traceEmpty').hidden = (lastTrace.alerts ?? []).length > 0 || Boolean(lastTrace.error);
    // 2026-12-18(사용자 지시): 지켜보는 계정 수 문장·줄의 감사자 응답 수는 보이지 않는다 — 이 줄은 체인을 못 읽었을 때만 쓴다
    $('traceState').hidden = !lastTrace.error;
    $('traceState').textContent = lastTrace.error ? (tt('user_trace_unavailable') || '체인을 읽지 못했습니다 — 잠시 뒤 다시 읽습니다.') : '';
  }
  /** /user 를 패스키로 연 자리에서 코어가 서버에서 읽어 온 속성(wrapperOpen 의 attr)을 이 브라우저의 기록으로 삼는다(스펙 profile-vault R3).
   *  이 브라우저에 (이 패스키의) 기록이 없으면 그 값, 있으면 서버의 값이 "저장만 해 둔 더 새 값" 일 때만 바꾼다(마지막으로 저장한 값이 이긴다 — 시각은 서버가 붙인 것이다). 같은 값이면 건드리지 않는다.
   *  고치는 중인 칸이 있으면(저장하지 않은 입력) 덮지 않는다 — 다음에 열 때 다시 본다. */
  async function adoptServerAttr(attr, err, auid) {
    await loadAttrRec();   // 데모 리셋 표시를 먼저 맞춘다(쓴 뒤에 맞추면 방금 쓴 기록이 지워진다)
    const el = $('attrCardVerdict');
    if (!attr?.record) { if (err) setVerdict(el, false, 'user_attr_load_failed', { reason: err }); return; }
    if (attrCardDirty) return;
    const mine = attrRec && String(attrRec.auid ?? '') === String(auid ?? '') ? attrRec : null;   // 다른 패스키의 기록은 없는 것으로 친다
    const newer = !mine || (attr.pending && Number.isFinite(attr.at) && Number.isFinite(mine.at) && attr.at > mine.at);
    const same = Boolean(mine) && sameProfile(mine.profile, attr.record.profile);
    if (!newer && !same) return;   // 이 브라우저의 값이 더 새것이고 다르다 — 그대로 둔다(불러온 것이 아니다)
    if (!same) {
      try { writeAttrRecord(localStorage, attr.record, attr.at, attr.pending ? 'stored' : 'applied'); }
      catch (e) { setVerdict(el, false, 'user_attr_load_failed', { reason: 'storage_unavailable', detail: e?.message }); return; }
      await loadAttrRec();
    }
    // 2026-12-04(사용자 지시): 패스키로 열어 서버의 값을 읽어 왔으면 "저장해 둔 속성을 불러왔습니다" 만 말한다("저장되었습니다" 와 짝) — 이 브라우저에 같은 값이 이미 있어도
    // (패스키 연결만 끊었다 다시 고른 경우) 말한다: 그전에는 값은 보이는데 아무 말이 없었다. 다음 로그인에 무엇이 바뀌는지의 설명은 붙이지 않는다(카드의 상태 줄이 말한다).
    setVerdict(el, true, 'user_attr_loaded');
  }
  $('refreshBtn').addEventListener('click', () => refresh(true));
  if (WRAP) $('refreshBtn').closest('p').hidden = true;   // 이 카드는 2초마다 스스로 다시 읽는다 — 누를 일이 없는 버튼(2026-12-01)

  // 폼을 하나도 안 건드렸으면(전부 빈 값) profile 을 보내지 않는다 — 코어의 DEFAULT_PROFILE(데모 기본값)이 적용된다.
  const typedProfile = () => { const f = readProfileForm(); return Object.values(f).some((v) => v !== '') ? f : null; };
  /** 등록 결과 카드(두 경로 공통). 성공(201)이면 true. */
  function showRegisterResult({ status, body: b }) {
    if (status !== 201) {
      setVerdict($('registerResult'), false, 'wallet_register_failed', () => ({ reason: b.reason ?? `HTTP ${status}`, detail: safeDetail(b) }));
      return false;
    }
    // 카드에 쓸 값은 여기서 먼저 꺼내 둔다 — 인자 생성기가 응답 본문을 붙잡지 않게(wallet.html 과 같은 규칙).
    const uid = b.uid;
    const detail = safeDetail(b);
    profileDirty = false;
    setVerdict($('registerResult'), true, 'registered', () => ({ summary: tt('wallet_registered_summary', { uid, attrs: profileText(b.profile) }) || `uid ${uid} · ${profileText(b.profile)}`, detail }));
    return true;
  }

  // 등록: 폼의 uid·pwd(zkIdP 계정). s_u 는 코어가 만들어 금고에만 넣는다 — 금고 비밀번호는 없다(자동 금고, 2026-10-16).
  // zkIdP 비밀번호는 zkIdP 로 한 번 지날 뿐이다.
  $('registerBtn').addEventListener('click', async () => {
    pendingVerdict($('registerResult'), 'working');
    try {
      const req = { uid: $('uid').value.trim(), pwd: $('pwd').value, profile: typedProfile(), vaultPassword: null };
      const res = await withUnlock(() => core.register(req));
      req.pwd = null;
      showRegisterResult(res);
    } catch (e) {
      setVerdict($('registerResult'), false, 'wallet_register_failed', { reason: 'internal', detail: e.message });
    } finally { refresh(); }
  });

  // V11 §3.3 — 속성은 사용자가 넣는다. 바뀌면 옛 자격증명·세션이 지워지고 다음 로그인이 새 C_u 를 받는다(금고의 blind_u·세션키도 지우므로 잠겨 있으면 잠금 해제).
  $('profileSaveBtn').addEventListener('click', async () => {
    pendingVerdict($('registerResult'), 'working');
    try {
      const profile = readProfileForm();
      const { status, body: b } = await withUnlock(() => core.saveProfile(profile));
      if (status !== 200) { setVerdict($('registerResult'), false, 'wallet_profile_failed', { reason: b.reason ?? `HTTP ${status}`, detail: safeDetail(b) }); return; }
      profileDirty = false;
      setVerdict($('registerResult'), true, 'wallet_profile_saved', () => ({ summary: tt(b.changed ? 'wallet_profile_changed' : 'wallet_profile_same', { attrs: profileText(b.profile) }) || profileText(b.profile), detail: safeDetail(b) }));
    } catch (e) { setVerdict($('registerResult'), false, 'wallet_profile_failed', { reason: 'internal', detail: e.message }); }
    refresh();
  });

  // "출생연도를 내 값으로"(U2): 슬롯0 이 체크돼 있으면 lo=hi=내 출생연도.
  $('discExactBtn').addEventListener('click', () => {
    // 래퍼(2026-12-19 점검 B#6): 채울 수 없으면 조용히 끝내지 않고 그 줄 옆에 까닭을 말한다 — 체크하지 않았다 / 넣어 둔 출생연도가 없다
    if (WRAP && !$('dk0').checked) { $('discNote0').textContent = tt('wallet_disc_exact_need_check') || '먼저 출생연도 칸을 체크하세요.'; return; }
    if (WRAP && (!lastAttrs || String(lastAttrs[0] ?? '0') === '0')) { $('discNote0').textContent = tt('wallet_disc_exact_no_value') || '넣어 둔 출생연도가 없습니다 — "내 속성" 에서 먼저 저장하세요.'; return; }
    if (!lastAttrs || !$('dk0').checked) return;
    $('discLo0').value = lastAttrs[0]; $('discHi0').value = lastAttrs[0];
  });
  // "나이 ≥ N": 슬롯0 을 체크하고 hi = 올해 − N. lo 는 스키마의 min(기본 1900) — 서비스는 lo ≥ min 도 요구한다(최종 리뷰 I1).
  $('ageBtn').addEventListener('click', () => {
    $('dk0').checked = true; $('discLo0').value = String(attrSchema?.slots?.[0]?.min ?? 0); $('discHi0').value = String(new Date().getUTCFullYear() - Number($('minAgeIn').value || 19));
  });
  $('discCountry').addEventListener('change', () => { countryTouched = true; });

  // U3: 보내기 전에 체크된 조건을 lastAttrs 와 다시 대조한다 — 안 맞으면 체크 해제 + 행 옆에 안내(코어의 disclosure_unsatisfiable 이 페이지 경로에서는 안 나오게).
  // 래퍼(2026-12-20 판정 S1 — 사용자 결정 "구분하지 말고 속성 증명 만들기 실패로 그냥 실패 처리"): 조건을 풀어 보내지 않는다 — 맞지 않는 조건(빈 속성·범위 밖·국가 불일치)은
  // 코어가 거래를 만들기 전에 disclosure_unsatisfiable 한 사유로 끝낸다. 다른 방식은 그대로
  function sanitizeDisclose() {
    $('discNote0').textContent = ''; $('discNote1').textContent = '';
    if (WRAP) return;
    // 래퍼 방식(2026-11-24): 넣지 않은 출생연도(0)는 어떤 범위도 만족시키지 않는다 — 코어가 disclosure_unsatisfiable(2026-12-18 전에는 attrs_unset)로 멈추기 전에 화면에서 뺀다
    if (WRAP && $('dk0').checked && lastAttrs && String(lastAttrs[0] ?? '0') === '0') {
      $('dk0').checked = false; $('discNote0').textContent = tt('wallet_disc_unset') || '속성을 넣지 않아 제외했습니다.';
    }
    if ($('dk0').checked && lastAttrs) {
      try {
        const lo = BigInt($('discLo0').value.trim() || '0'), hi = BigInt($('discHi0').value.trim() || '0'), mine = BigInt(lastAttrs[0] ?? 0);
        if (mine < lo || mine > hi) {
          $('dk0').checked = false;
          $('discNote0').textContent = tt('wallet_disc_excluded', { v: lastAttrs[0] }) || `내 값 ${lastAttrs[0]} 은 범위 밖이라 제외했습니다.`;
        }
      } catch { /* 형식이 틀렸으면 그대로 보낸다 — 코어의 bad_disclosure 가 걸러낸다 */ }
    }
    if ($('dk1').checked && lastAttrs) {
      const v = $('discCountry').value;
      if (v !== '' && v !== String(lastAttrs[1])) {
        $('dk1').checked = false;
        $('discNote1').textContent = tt('wallet_disc_excluded', { v: lastAttrs[1] }) || `내 값 ${lastAttrs[1]} 은 범위 밖이라 제외했습니다.`;
      }
    }
  }
  // 체크된 슬롯만 {lo, hi}, 나머지는 null — normalizeDisclosure(lib/mode3_wallet.js) 가 회로 입력으로 바꾼다.
  // 래퍼(결정 ④): 범위 조건을 받지 않는 슬롯은 숨은 체크가 남아 있어도 싣지 않는다(스키마를 아직 못 읽었으면 국가·예비 줄 — 기본 스키마와 같다)
  const rangeOk = (k) => (!WRAP ? true : attrSchema ? allowedPredicates(attrSchema, k).range : k === 0);
  const readDisclose = () => [0, 1, 2, 3, 4, 5].map((k) => {
    if (!$('dk' + k).checked || !rangeOk(k)) return null;
    if (k === 0) return { lo: $('discLo0').value.trim(), hi: $('discHi0').value.trim() };
    if (k === 1) { const v = $('discCountry').value; return v === '' ? null : { lo: v, hi: v }; }
    if (k === 2 || k === 3) { const v = lastAttrs ? String(lastAttrs[k]) : '0'; return v === '0' ? null : { lo: v, hi: v }; }
    return null;
  });
  // 집합 소속(V7): 슬롯이 "없음" 이면 null — 코어가 members 로 root 를 계산해 증명에 넣는다(normalizeSet).
  const readSet = () => { const s = $('setSlot').value; if (s === '') return null; return { slot: Number(s), members: $('setMembers').value.split(',').map((x) => x.trim()).filter(Boolean).map((x) => encodeMember(Number(s), x)) }; };
  // 금액 단위는 ETH 다(칸 이름·서비스 화면과 같다 — 2026-11-29: 그전에는 칸 이름은 ETH 인데 값을 wei 로 보냈다). 형식이 아니면 그대로 넘겨 코어가 거절한다
  const ethToWei = (str) => { const m = /^([0-9]+)(?:\.([0-9]{1,18}))?$/.exec(str); return m ? (BigInt(m[1]) * 10n ** 18n + BigInt(((m[2] ?? '') + '0'.repeat(18)).slice(0, 18))).toString() : str; };
  const txForm = () => { sanitizeDisclose(); return { r_s: $('txSession').value, to: $('txTo').value.trim(), value: ethToWei($('txValue').value.trim() || '0'), data: $('txData').value.trim() || '0x', disclose: readDisclose(), set: readSet() }; };
  const txLog = (s) => { $('txLog').textContent += `${s}\n`; };
  let txSentHash = null;   // 이번 누름에서 중계가 돌려준 거래 해시(보낸 뒤인지 가른다 — B#2)
  // demo(시연 덮어쓰기)가 실린 실패는 "[시연 모드]" 를 앞에 붙인다(wallet.html 과 같은 규칙).
  const txFailed = (summaryKey, reason, detail) => setVerdict($('txVerdict'), false, 'tx_failed', () => ({ summary: detail?.demo ? `[시연 모드] ${Demo.reason(reason)?.title ?? ''}` : (summaryKey ? (tt(summaryKey) || undefined) : undefined), reason, detail }));
  /** 진행 중에 누른 동작의 한 줄(셀프 피드백 4차 O16): 결과 칸(el) 바로 아래에 "진행 중입니다 — 끝난 뒤 다시 누르세요"(8초 뒤 지운다). 결과 칸의 진행 표시는 그대로 둔다. */
  function busyNote(el) {
    if (!el) return;
    let n = el.nextElementSibling?.classList?.contains('busy-note') ? el.nextElementSibling : null;
    if (!n) { n = document.createElement('p'); n.className = 'busy-note muted'; el.after(n); }
    n.textContent = tt('wallet_busy_note'); clearTimeout(n.__t); n.__t = setTimeout(() => n.remove(), 8000);
  }
  /** 거래의 탐색기 링크 한 줄(판정 인자의 link) — 해시가 32바이트 hex 일 때만. 탐색기 주소가 없으면 글자만. */
  const txLinkOf = (txHashIn) => { const h = /^0x[0-9a-fA-F]{64}$/.test(txHashIn ?? '') ? txHashIn : null; return h ? { link: { label: tt('wallet_session_end_tx') || '거래:', text: Demo.short(h), title: h, href: cfg.explorerUrl ? `${cfg.explorerUrl}/tx/${h}` : null } } : {}; };
  /** 거절된 거래의 까닭 한 문장(셀프 피드백 4차 O3 — "보낸 트랜잭션" 표): 결과 칸과 같은 이름별 문장. */
  // rec: 그 줄(있으면) — 경합으로 거절된 StaleRegistryRoot(staleRaced, 2026-12-22 D3)는 "자격증명이 내려갔다" 가 아니라 "증명을 만든 뒤 등록부가 바뀌었다"
  function rejectedWhy(name, rec = null) {
    if (name === 'SessionBounded') return tt('tx_rejected_bounded_plain');
    if (name === 'Expired') return tt('tx_rejected_expired_plain');
    if (name === 'StaleRegistryRoot') return tt(rec?.staleRaced === true ? 'tx_rejected_stale_raced' : 'tx_rejected_stale');
    return tt(`tx_revert_${name}`) || (name === 'unknown' ? tt('tx_revert_unknown') : tt('tx_revert_named', { name }));
  }
  /** 계정 안 호출 실패의 까닭 한 줄(O2 — 표·결과 칸이 같은 말): 사유의 제목, 모르는 되돌림 글자면 그 글자를 덧붙인다. */
  function innerWhy(reason, text) {
    const r = Demo.reason(reason);
    return [r?.title ?? reason, reason === 'inner_reverted' && text ? tt('tx_inner_text', { text }) : ''].filter(Boolean).join(' — ');
  }
  function showTxResult(b, extra, deployed) {
    txLog(`${extra}PPID 계정=${b.wallet}  nonce=${b.nonce}  ok(실행 성공)=${b.ok}  gasUsed=${b.gasUsed}\n공개=${JSON.stringify(b.disclosure)}\n온체인 공개(Disclosure 이벤트)=${JSON.stringify(b.onchainDisclosure)}\n실행=${JSON.stringify(b.executed)}`);
    // 영수증은 받았지만 계정 안의 호출이 revert 된 경우에는 성공으로 보이면 안 된다 — 안내 바의 '이용' 완료 신호도 이 값에 달려 있다.
    const okx = b.ok !== false;
    const hash = b.txHash;
    const detail = safeDetail(b);
    if (!okx) {
      // 셀프 피드백 4차 O2(래퍼): 코어가 영수증에서 계정이 남긴 까닭 이벤트로 읽은 까닭 — 사유 문장·거래 링크·탐색기 안내 한 줄(서비스 화면·표·관리자 목록과 같은 사유)
      if (WRAP) { const reason = b.inner ?? 'inner_unread'; setVerdict($('txVerdict'), false, 'tx_failed', () => ({ reason, ...(reason === 'inner_reverted' && b.innerText ? { summary: innerWhy(reason, b.innerText) } : {}), ...txLinkOf(hash), note: tt('tx_inner_explorer_note'), detail })); return; }
      setVerdict($('txVerdict'), false, 'tx_failed', () => ({ summary: tt('wallet_tx_inner_failed', { hash: hash ?? '-' }) || '트랜잭션은 보냈지만 내부 호출이 실패했습니다.', detail }));
      return;
    }
    progress.txOk = true;
    if (!config.trace?.registry) $('txHashHint').hidden = false;   // "이 해시를 …" 는 해시가 나온 뒤에만(2026-12-01)
    const d = b.disclosure;
    if (d && (String(d.mask ?? '0') !== '0' || d.set)) progress.disclosed = true;
    lastProof = { ms: b.timings?.proveMs ?? null, cache: b.cacheHit };
    renderProofInfo();
    // 성공에도 거래 링크(O6 — 래퍼, 그전에는 해시 글자만)
    setVerdict($('txVerdict'), true, 'tx_ok', () => ({
      summary: [tt(deployed ? 'wallet_tx_deployed' : 'wallet_tx_sent'), hash && !WRAP ? tt('wallet_tx_hash', { hash }) : ''].filter(Boolean).join(' '),
      ...(WRAP ? txLinkOf(hash) : {}), detail,
    }));
  }
  /** 계정이 거절한 거래(2026-12-10 스펙 §15.5 — 끝낸 세션 SessionBounded·지난 유효 블록 Expired, 2026-12-11 — 내려간 자격증명 StaleRegistryRoot): 서비스 화면의 출금과 같은 문장·거래 링크. 목록을 다시 읽는다(2026-12-18 부터 코어는 그 세션을 지우지 않는다 — 목록에 남고, 다시 보내면 같은 거절).
   *  해시는 서비스 화면과 같은 규칙(32바이트 hex)일 때만 링크로 — 아니면 글자도 링크도 없이 문장만(2026-12-10 검토). */
  function showTxRejected(rejected, rec, txHashIn) {
    const known = rec?.rejected === rejected, txHash = /^0x[0-9a-fA-F]{64}$/.test(txHashIn ?? '') ? txHashIn : null;
    const n = known ? rec.atNonce ?? null : null, h = known ? rec.maxHeight ?? null : null;
    setVerdict($('txVerdict'), false, 'tx_rejected', () => {
      const link = txHash ? { link: { label: tt('wallet_session_end_tx') || '거래:', text: Demo.short(txHash), title: txHash, href: cfg.explorerUrl ? `${cfg.explorerUrl}/tx/${txHash}` : null } } : {};
      // 셋째 사유(2026-12-11 스펙 attr-save-retires-credential §7): 내려간 자격증명 — 서비스 화면과 같은 제목·문장
      // 경합(2026-12-22 D3 — 이 세션의 자격증명은 등록부에 그대로): 다시 보내면 된다(로그아웃할 필요 없음)
      if (rejected === 'StaleRegistryRoot' && known && rec?.staleRaced === true) return { title: tt('tx_rejected_stale_title') || '계정이 거래를 받지 않았습니다', summary: [tt('tx_rejected_stale_raced'), tt('tx_rejected_unchanged'), tt('tx_rejected_stale_raced_action')].filter(Boolean).join(' '), ...link, detail: safeDetail(rec ?? {}) };
      if (rejected === 'StaleRegistryRoot') return { title: tt('tx_rejected_stale_title') || '계정이 거래를 받지 않았습니다', summary: [tt('tx_rejected_stale'), tt('tx_rejected_unchanged'), tt('tx_rejected_stale_action')].filter(Boolean).join(' '), ...link, detail: safeDetail(rec ?? {}) };
      // 세 사유 밖의 되돌림(2026-12-20 9부 M7 — 서비스 화면과 같은 문장): "체인(계정 컨트랙트)이 거절했습니다 — <까닭>", 세션이 끝났다고 말하지 않는다
      if (rejected !== 'SessionBounded' && rejected !== 'Expired') {
        const name = String(rejected ?? 'unknown');
        const why = tt(`tx_revert_${name}`) || (name === 'unknown' ? tt('tx_revert_unknown') : tt('tx_revert_named', { name }));
        // 할 일은 이름마다(9부 검토 판정 N10 — 서비스 화면과 같다): tx_revert_<이름>_action 이 있으면 그것(RootTooOld·UntrustedKeys — 다시 로그인이 고치지 못한다), 없으면 일반 문장
        return { summary: [tt('tx_rejected_chain', { why }), tt('tx_rejected_unchanged'), tt(`tx_revert_${name}_action`) || tt('tx_rejected_chain_action')].filter(Boolean).join(' '), ...link, detail: safeDetail(rec ?? {}) };
      }
      const why = rejected === 'SessionBounded' ? (n !== null ? tt('tx_rejected_bounded', { n }) : tt('tx_rejected_bounded_plain')) : (h !== null ? tt('tx_rejected_expired', { h }) : tt('tx_rejected_expired_plain'));
      // 2026-12-18: 세션이 남으므로 할 일(그 서비스에서 로그아웃 → 다시 로그인)을 붙인다 — 서비스 화면과 같은 문장
      return { summary: [why, tt('tx_rejected_unchanged'), tt('tx_rejected_relogin')].filter(Boolean).join(' '), ...link, detail: safeDetail(rec ?? {}) };
    });
    refresh();
  }
  /** 중계가 해시를 준 뒤의 실패(2026-12-19 점검 B#2 — 판정 P1): 거래는 이미 나갔다 — "보내지 못함"·"예상치 못한 오류" 가 아니라 보냈다고 말하고 거래 링크를 보인다(서비스 화면의 출금과 같은 판정).
   *  reason: tx_pending(영수증이 제한 시간 안에 오지 않았다) | tx_record_failed(영수증을 읽거나 기록하지 못했다). */
  function showTxSentUnconfirmed(reason, txHashIn, detail) {
    const txHash = /^0x[0-9a-fA-F]{64}$/.test(txHashIn ?? '') ? txHashIn : null;
    setVerdict($('txVerdict'), null, 'tx_sent_unconfirmed', () => ({ pending: true, reason, ...(txHash ? { link: { label: tt('wallet_session_end_tx') || '거래:', text: Demo.short(txHash), title: txHash, href: cfg.explorerUrl ? `${cfg.explorerUrl}/tx/${txHash}` : null } } : {}), detail }));
  }
  /** 202 pending 이면 몇 번 다시 묻는다(영수증이 아직 없다). */
  async function recordTx(r_s, txHash, tries = 30) {
    for (let i = 0; i < tries; i++) {
      const r = await core.recordTx({ r_s, txHash });
      if (r.status !== 202) return r;
      await sleep(700);
    }
    return { status: 202, body: { pending: true, txHash } };
  }
  /** web 모드(계획 R6): 코어가 증명·세션키 서명으로 execute calldata 를 만들고, 그 세션의 RP 릴레이가 (필요하면 계정을 배포한 뒤) 보낸다. */
  async function sendTxViaRelay() {
    const f = txForm();
    // 칸의 모양은 패스키를 묻기 전에 본다(래퍼, 2026-12-02) — 그전에는 코어의 400 이 사유 없이 "HTTP 400" 으로 보였다
    if (WRAP) {
      const bad = !f.r_s ? 'tx_no_session' : !/^0x[0-9a-fA-F]{40}$/.test(f.to) ? 'bad_address' : !/^[0-9]+$/.test(String(f.value ?? '')) ? 'bad_amount' : !/^0x([0-9a-fA-F]{2})*$/.test(f.data) ? 'bad_tx_data' : null;
      if (bad) { txFailed(null, bad, null); return; }   // 요약 없이 — 사유의 제목("받는 주소 형식이 틀렸습니다")이 그대로 보인다
    }
    txLog('증명·서명 준비 중…');
    // 릴레이는 그 세션을 만든 RP 의 것이다(세션 레코드의 origin). 옛 세션에 origin 이 없으면 첫 RP 로 본다.
    const rpOrigin = (await meta.session(f.r_s))?.origin ?? cfg.rpOrigins?.[0] ?? null;
    const relayUrl = `${rpOrigin}${cfg.relayPath ?? '/api/mode3/relay'}`;
    // 준비·전송 한 벌(mode3/user/tx_relay.js — 승인 창의 출금과 같은 것, 2026-12-12 최종 검토 M-4): 래퍼면 등록부 반영 대기(503 registry_unpublished — 2초 간격 최대 15번, 끝내 따라오지 않으면
    // 사유 mirror_lag)와 정직한 경합의 한 번 자동 다시(D10)를 한다 — 그동안 결과 칸이 진행을 말한다. 다른 방식은 지금처럼 한 번 준비·한 번 전송(retry false)
    let moved = false, relayTimedOut = false;
    const { p, relay } = await prepareAndRelay(core, {
      prepareOnce: () => withUnlock(() => core.prepareTx(f)),
      send: async (q) => {
        const b = q.body;
        txLog(`PPID 계정 주소=${b.walletAddr}  nonce=${b.nonce}  배포 필요=${b.deployNeeded}  캐시 히트=${b.cacheHit}  regRoot=${b.regRoot}\ntimings=${JSON.stringify(b.timings)}`);
        txLog(`POST ${relayUrl} — RP 의 릴레이가 ${b.deployNeeded ? '계정을 배포하고 ' : ''}보낸다`);
        // 옛 증명 거래의 표시(expectReject, 2026-12-11 스펙 attr-save-retires-credential §6)는 그대로 싣는다 — 서비스 화면의 승인 창과 같다
        // 기다림 상한(2026-12-19 남긴 것 L10, 래퍼만): 중계는 계정 배포의 확인과 거래 제출까지만 기다린다(영수증은 기다리지 않는다) — 60초. 넘기면 거래가 나갔는지 모른다(아래 relayTimedOut — 판정 P1)
        let r;
        try { r = await fetch(relayUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ to: b.walletAddr, data: b.calldata, ...(b.expectReject ? { expectReject: b.expectReject } : {}) }), ...(WRAP ? { signal: Demo.stack?.budget?.(RELAY_MS)?.signal } : {}) }); }
        catch (e) { if (e?.name === 'TimeoutError' || e?.name === 'AbortError') relayTimedOut = true; throw e; }
        return WRAP ? relayAnswer(r) : r.json().catch(() => ({ ok: false, reason: null, detail: `HTTP ${r.status}` }));   // 래퍼: JSON 아닌 답은 relay_unavailable(B#5 — 승인 창과 같은 사유)
      },
      retry: WRAP, lagReason: 'mirror_lag',
      onWait: (i) => { moved = true; txLog(`등록부 반영을 기다리는 중 (${i + 1}/15)`); pendingVerdict($('txVerdict'), 'user_tx_registry_wait'); },
      onReprove: () => { moved = true; txLog('등록부가 그사이 바뀌었다 — 한 번 다시 준비한다'); pendingVerdict($('txVerdict'), 'user_tx_reproving'); },
      onSending: () => { if (moved) pendingVerdict($('txVerdict'), 'user_tx_sending'); },
    });
    if (p.status !== 200) {
      txLog(errText(p.status, p.body));
      txFailed('wallet_tx_prepare_failed', p.body.reason ?? `HTTP ${p.status}`, safeDetail(p.body));
      return;
    }
    const b = p.body;
    if (relay.thrown) {
      txLog(`릴레이 호출 실패: ${relay.detail}`);
      // 상한을 넘긴 중계(L10 — 판정 P1): 중계가 그사이 거래를 냈을 수 있다 — "전송 실패" 가 아니라 보냈을 수 있다고 말하고 상태(잔액·보낸 트랜잭션)를 다시 읽는다
      if (relayTimedOut) { setVerdict($('txVerdict'), null, 'tx_unconfirmed', { pending: true, reason: 'relay_unavailable', detail: `${relayUrl}: ${relay.detail}` }); refresh(); return; }
      txFailed(null, WRAP ? 'relay_unavailable' : null, `${relayUrl}: ${relay.detail}`);   // 래퍼(B#5): 사유 없는 "전송 실패" 한 줄이 아니라 승인 창과 같은 relay_unavailable
      return;
    }
    if (!relay.ok) {
      txLog(`릴레이 거절 — ${relay.reason ?? ''} ${relay.detail ?? ''}`);
      // 셀프 피드백 4차 O11(래퍼): relay_gas 의 세 까닭(등록부가 또 바뀜·가스 상한·체인이 추정에 답하지 못함)을 서비스의 detail 로 가른 한 줄
      if (WRAP && relay.reason === 'relay_gas') { setVerdict($('txVerdict'), false, 'tx_failed', () => ({ summary: Demo.relayGasSummary(relay.detail), reason: 'relay_gas', detail: relay })); return; }
      txFailed(null, relay.reason ?? 'internal', b.demo ? { ...relay, demo: b.demo } : relay);
      return;
    }
    txLog(`txHash=${relay.txHash}${relay.deployTxHash ? `  배포 txHash=${relay.deployTxHash}` : ''} — 영수증 대기…`);
    txSentHash = relay.txHash;   // 이 뒤의 예외도 "보냈다" 로 끝낸다(B#2)
    // 2026-12-19(L7): 해시를 받은 그 순간 "보낸 트랜잭션" 에 확인 전 항목을 남긴다 — 영수증을 못 읽고 끝나도 목록에 남고, 다시 읽을 때 결과로 바뀐다
    if (WRAP) { await core.noteSentTx({ r_s: f.r_s, txHash: relay.txHash, wallet: b.walletAddr ?? null, to: f.to, value: f.value, nonce: b.nonce ?? null }); refresh(); }   // nonce: 끝내기가 보낸 거래까지 센다(2026-12-24 D3)
    const rec = await recordTx(f.r_s, relay.txHash);
    // 거절된 거래(2026-12-10 스펙 §15.5): 사유는 코어가 체인에서 가린 것(영수증 status 0) — 서비스의 답(relay.rejected)은 recordTx 가 404(중계가 거절 거래를 보냈는데
    // 그 사이 세션이 이 브라우저에서 지워졌다)일 때만 쓴다. 영수증이 아직 없거나(202) 기록이 실패하면 거절이라 하지 않고 아래의 기다림·실패로 둔다(지갑이 체인에서 확인하지 않은 거절 — 2026-12-10 검토)
    // 2026-12-20(9부 M7, 래퍼): 세 사유 밖의 이름(InvalidProof·BadSignature·NonceMismatch·'unknown' …)도 체인이 거절한 거래다 — 같은 결과 칸(일반 문장 + 이름의 까닭)
    // 2026-12-18(사용자 지시 "멋대로 로그아웃하지 말고 로그아웃 버튼 누르기 전에는 항상 로그인 상태 유지"): 래퍼 방식은 거절 뒤 서비스에 그 세션을 잊으라고 알리던 것(/api/mode3/logout)을 뺐다 —
    // 서비스 화면은 로그인 그대로이고 지갑도 세션을 남긴다
    { const rejected = rec.status === 200 && rec.body?.status === 0 ? rec.body.rejected ?? null : rec.status === 404 ? relay.rejected ?? null : null;
      // O4(래퍼, B M5): 이 브라우저에 그 세션이 없어(404) 영수증을 보지 못했다 — 서비스가 가스 추정 때 본 이름을 체인의 거절로 단정하지 않는다(블록에서는 실행됐을 수 있다)
      if (WRAP && rec.status === 404 && relay.rejected) {
        txLog(`서비스는 ${relay.rejected} 로 거절된다고 답했다 — 이 브라우저는 체인에서 확인하지 못했다`);
        setVerdict($('txVerdict'), null, 'tx_sent_unconfirmed', () => ({ pending: true, summary: tt('tx_service_rejected_unseen', { name: relay.rejected }), ...txLinkOf(relay.txHash), detail: safeDetail(rec.body ?? {}) }));
        refresh(); return;
      }
      // 셀프 피드백 4차 O4(래퍼): 체인이 되돌렸는데 이름을 상태로 가리지 못했다 — 읽은 이름이 있으면 "이름은 … 이지만 확인하지 못했다", 없으면 이름 모름(그전에는 "계정 안의 호출이 실패" 라는 사실과 다른 문장)
      if (WRAP && rec.status === 200 && rec.body?.status === 0 && !rejected) {
        const name = rec.body.rejectedUnconfirmed ?? null;
        txLog(`체인이 거래를 되돌렸다 — 이름 ${name ?? '모름'}(체인 상태로 확인하지 못함)`);
        if (name) setVerdict($('txVerdict'), false, 'tx_rejected', () => ({ summary: [tt('tx_rejected_name_unconfirmed', { name }), tt('tx_rejected_unchanged'), tt('tx_rejected_chain_action')].filter(Boolean).join(' '), ...txLinkOf(relay.txHash), detail: safeDetail(rec.body) }));
        else showTxRejected('unknown', rec.body, relay.txHash);
        refresh(); return;
      }
      if (rejected === 'SessionBounded' || rejected === 'Expired' || rejected === 'StaleRegistryRoot' || (WRAP && typeof rejected === 'string' && rejected)) {
        txLog(`계정이 거래를 거절했다 — ${rejected}`);
        showTxRejected(rejected, rec.status === 200 ? rec.body : null, relay.txHash);
        // 다른 방식은 지금처럼 서비스에도 그 세션을 잊으라고 알린다(그 방식의 지갑은 거절을 보고 세션을 지웠다 — 흐름을 바꾸지 않는다)
        if (!WRAP && rpOrigin) fetch(`${rpOrigin}/api/mode3/logout`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ r_s: String(f.r_s) }) }).catch(() => { /* 서비스가 받지 못해도 지갑은 이미 지웠다 */ });
        return;
      } }
    if (rec.status !== 200) {
      txLog(errText(rec.status, rec.body));
      // 래퍼(B#2): 영수증 단계의 실패는 코어의 사유(no_session·internal·chain_unavailable)가 아니라 "보냈다" 의 두 사유로 — 30번 기다려도 없으면 tx_pending(그전에는 글자 'HTTP 202')
      if (WRAP) { showTxSentUnconfirmed(rec.status === 202 ? 'tx_pending' : 'tx_record_failed', relay.txHash, safeDetail(rec.body ?? {})); return; }
      txFailed('wallet_tx_record_failed', rec.body.reason ?? `HTTP ${rec.status}`, safeDetail(rec.body));
      return;
    }
    // 존재 신호(txs·disclosedTxs)를 결과 카드보다 먼저 맞춘다 — RP·상태 패널이 성공을 보자마자 health 를 읽을 수 있다.
    await postPresence(core);
    showTxResult({ ...rec.body, timings: b.timings, cacheHit: b.cacheHit }, `txHash=${rec.body.txHash}${relay.deployTxHash ? `\n배포 txHash=${relay.deployTxHash}` : ''}\n캐시 히트=${b.cacheHit}  regRoot=${b.regRoot}\n`, Boolean(relay.deployed));
  }

  // "Selective disclosure proof 보내기"(U4): to/data 를 이 세션의 AttrGate 로 채우고, 조건이 비어 있으면 내 속성으로 늘 만족되는 값으로 채운다.
  $('claimBtn').addEventListener('click', () => {
    // 보내는 중이면 칸을 바꾸지 않고 "진행 중" 한 줄(셀프 피드백 4차 O16 — 그전에는 칸만 덮고 조용히 끝났다)
    if (WRAP && $('txBtn').dataset.busy === '1') { busyNote($('txVerdict')); return; }
    const c = lastSessions[$('txSession').value];
    // 래퍼(2026-12-19 점검 B#6): 보낼 세션이 없거나 그 서비스에 조건 증명을 받는 곳(AttrGate)이 없으면 결과 칸에 까닭 — 그전에는 아무 일도 없었다
    if (WRAP && !c) { txFailed(null, 'tx_no_session', null); return; }
    if (WRAP && !c.attrGateAddress) { txFailed(null, 'claim_no_gate', null); return; }
    if (!c || !c.attrGateAddress) return;
    $('txTo').value = c.attrGateAddress;
    $('txData').value = '0x4e71d92d';
    if (!$('dk0').checked) {
      const minAge = Number(c.minAge ?? cfg.minAge ?? 19);
      $('dk0').checked = true;
      $('discLo0').value = String(attrSchema?.slots?.[0]?.min ?? 0);
      $('discHi0').value = String(new Date().getUTCFullYear() - minAge);
    }
    $('setSlot').value = '1';
    const known = Array.isArray(c.allowedCountries) && c.allowedCountries.length ? c.allowedCountries
      : Array.isArray(cfg.allowedCountries) && cfg.allowedCountries.length ? cfg.allowedCountries : null;
    let guessed = false;   // 서비스의 허용 집합을 몰라 내 값 하나로 채웠다 — 그대로 보내면 "국가 ∈ {내 국가}" 로 국가를 그대로 알린다
    if (known) $('setMembers').value = known.join(',');
    else if (!$('setMembers').value.trim()) {
      const mine = lastAttrs && String(lastAttrs[1]) !== '0' ? String(lastAttrs[1]) : '';
      if (mine) { $('setMembers').value = mine; guessed = true; }
    }
    // 래퍼 방식(2026-11-30): 이름이 "보내기" 인 버튼이 칸만 채우고 "트랜잭션 보내기" 를 한 번 더 누르게 하지 않는다 — 채우고 바로 보낸다(패스키 확인이 승인이다).
    // 단 허용 집합을 짐작으로 채웠을 때는 보내지 않는다 — 사용자가 칸을 보고 "보내기" 를 누른다(리뷰 2026-12-01 M-3)
    if (WRAP && !guessed) $('txBtn').click();
    // 보내지 않을 때는 결과 칸에 무엇을 채웠고 무엇을 누르면 되는지 한 줄(2026-12-20 판정 S4 — 그전에는 칸만 채우고 아무 말이 없었다)
    else if (WRAP) setVerdict($('txVerdict'), null, 'wallet_claim_guessed_title', () => ({ summary: tt('wallet_claim_guessed', { m: $('setMembers').value }) }));
  });

  // 주 동작이 먼저(2026-12-01 — 다른 카드는 채운 버튼이 앞이다: [ETH 구매] [잔액 새로고침]). 래퍼만 — 다른 방식의 화면 순서는 그대로
  if (WRAP) $('txBtn').after(' ', $('claimBtn'));
  // 엔터 키(래퍼, 2026-12-02): 속성 칸에서 엔터는 저장 — 칸을 채우고 엔터를 눌러도 아무 일이 없었다
  if (WRAP) $('attrCardFields')?.addEventListener('keydown', (ev) => { if (ev.key === 'Enter' && ev.target.tagName === 'INPUT') { ev.preventDefault(); $('attrSaveBtn').click(); } });
  // 트랜잭션 칸(받는 주소·금액·데이터)에서 엔터는 보내기(2026-12-19 점검 B#6 — 그전에는 아무 일도 없었다)
  if (WRAP) for (const id of ['txTo', 'txValue', 'txData']) $(id)?.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); $('txBtn').click(); } });
  $('txBtn').addEventListener('click', async () => {
    if ($('txBtn').dataset.busy === '1') { if (WRAP) busyNote($('txVerdict')); return; }   // 처리 중 재클릭(2026-10-16) — 래퍼는 "진행 중" 한 줄(셀프 피드백 4차 O16 — 엔터 키도 이 길)
    $('txBtn').dataset.busy = '1'; $('txLog').textContent = '';
    pendingVerdict($('txVerdict'), 'proving');
    txSentHash = null;
    try { await sendTxViaRelay(); }
    catch (e) {
      txLog(`오류: ${e.message}`);
      if (WRAP && txSentHash) showTxSentUnconfirmed('tx_record_failed', txSentHash, e.message);   // 이미 보낸 거래(B#2) — "다시 해 보세요" 로 끝내지 않는다
      else txFailed(null, e?.reason ?? 'internal', e.message);
    } finally { delete $('txBtn').dataset.busy; refresh(); }
  });

  // ---- 시연 카드(V9 §8.3, 전문가 보기 전용): 다음 발급/증명의 salt·uid 를 한 번만 덮어쓴다(코어의 kv `demo`) ----
  $('demoNewSalt').addEventListener('click', () => { const b = new Uint8Array(32); crypto.getRandomValues(b); b[0] &= 0x03; $('demoSalt').value = BigInt('0x' + [...b].map((x) => x.toString(16).padStart(2, '0')).join('')).toString(); });   // 2^250 미만
  // 래퍼: "다음 발급" 에서는 salt 만 바꿀 수 있다(서버가 C_u 안의 uid 를 보지 않는다 — 코어가 거절한다). 쓸 수 없는 칸은 보이지 않게
  if (WRAP) { const sync = () => { const off = $('demoScope').value === 'issue'; $('demoUid').parentElement.hidden = off; if (off) $('demoUid').value = ''; }; $('demoScope').addEventListener('change', sync); sync(); }
  $('demoApplyBtn').addEventListener('click', async () => {
    try {
      const body = { scope: $('demoScope').value };
      if ($('demoSalt').value.trim()) body.s_u = $('demoSalt').value.trim();
      if ($('demoUid').value.trim()) body.uid = $('demoUid').value.trim();
      const { status, body: b } = await core.demoOverride(body);
      if (status !== 200) { setVerdict($('demoVerdict'), false, 'wallet_demo_failed', { reason: b.error ?? b.reason ?? `HTTP ${status}` }); return; }
      // 내부 값(issue·prove·s_u)이 아니라 화면의 이름(다음 발급·다음 증명, salt·uid)으로 말한다
      const scopeName = { issue: tt('wallet_demo_scope_issue') || '다음 발급', prove: tt('wallet_demo_scope_prove') || '다음 증명' }[b.override.scope] ?? b.override.scope, fieldNames = b.override.fields.map((f) => (f === 's_u' ? 'salt' : f)).join(' · ');
      setVerdict($('demoVerdict'), true, 'wallet_demo_set', () => ({ summary: tt('wallet_demo_set_summary', { scope: scopeName, fields: fieldNames }) || `적용: ${scopeName} (${fieldNames})` }));
    } catch (e) {
      setVerdict($('demoVerdict'), false, 'wallet_demo_failed', { reason: 'internal', detail: e.message });
    }
    refresh();
  });
  $('demoClearBtn').addEventListener('click', async () => {
    try {
      await core.demoOverride({ clear: true });
      setVerdict($('demoVerdict'), true, 'wallet_demo_cleared', () => ({ summary: tt('wallet_demo_cleared') || '원래대로' }));
    } catch (e) {
      setVerdict($('demoVerdict'), false, 'wallet_demo_failed', { reason: 'internal', detail: e.message });
    }
    refresh();
  });
  // 가짜 증명·가짜 서명(2026-10-14): s_u·uid 는 그대로다 — scope 만 보낸다. 다음 1회 로그인(또는 트랜잭션)의 보내는 복사본만 코어가 바꿔친다.
  async function armFakeDemo(scope, whatKey, whatFallback) {
    try {
      const { status, body: b } = await core.demoOverride({ scope });
      if (status !== 200) { setVerdict($('demoVerdict'), false, 'wallet_demo_failed', { reason: b.error ?? b.reason ?? `HTTP ${status}` }); return; }
      const what = tt(whatKey) || whatFallback;
      setVerdict($('demoVerdict'), true, 'wallet_demo_set', () => ({ summary: tt('wallet_demo_fake_armed', { what }) || `다음 1회: ${what}` }));
    } catch (e) {
      setVerdict($('demoVerdict'), false, 'wallet_demo_failed', { reason: 'internal', detail: e.message });
    }
    refresh();
  }
  $('demoFakeProofBtn').addEventListener('click', () => armFakeDemo('fake_proof', 'wallet_demo_fake_proof', '가짜 증명'));
  $('demoFakeSigBtn').addEventListener('click', () => armFakeDemo('fake_sig', 'wallet_demo_fake_sig', '가짜 서명'));

  // ---- 보관 상태 카드 ----
  const storageVerdict = () => $('storageVerdict');
  // 자기 폐기(스펙 §4.5): zkIdP 계정 비밀번호를 창에서 받아 코어가 zkIdP 로 바로 보낸다(cia.js CORS). 비밀번호는 보관하지 않는다.
  $('selfRevokeBtn').addEventListener('click', async () => {
    if (!Demo.confirmDanger('confirm_revoke')) return;
    const uid = lastStatus?.uid ?? null;
    if (!uid) return;
    const pwd = await askSecret({ modalId: 'selfRevokeModal', inputId: 'selfRevokePw', goId: 'selfRevokeGo', cancelId: 'selfRevokeCancel' });
    if (pwd === null) { setVerdict(storageVerdict(), false, 'wallet_self_revoke_failed', () => ({ summary: tt('wallet_cancelled') || '창에서 취소했습니다.' })); return; }
    pendingVerdict(storageVerdict(), 'working');
    try {
      const res = await core.selfRevoke({ uid, pwd });
      if (res.status === 200) {
        progress.revoked = true;
        setVerdict(storageVerdict(), true, 'revoked_ok', () => ({ summary: tt('wallet_self_revoke_ok', { uid }) || `uid ${uid} 계정의 폐기를 요청했습니다.`, detail: safeDetail(res.body) }));
      } else setVerdict(storageVerdict(), false, 'wallet_self_revoke_failed', { reason: res.body.reason ?? `HTTP ${res.status}`, detail: safeDetail(res.body) });
    } catch (e) {
      setVerdict(storageVerdict(), false, 'wallet_self_revoke_failed', { reason: 'internal', detail: e.message });
    }
    refresh();
  });
  // 복구 코드(2026-10-21): 보기(모달에 코드·복사 버튼)와 복구(uid + 코드 → core.recover). 코드는 모달을 닫으면 화면에서 지운다.
  $('recoveryCodeBtn').addEventListener('click', async () => {
    try {
      const r = await core.recoveryCode();
      if (r.status !== 200) { setVerdict(storageVerdict(), false, 'user_recovery_code_title', { reason: r.body.reason ?? `HTTP ${r.status}`, detail: safeDetail(r.body) }); return; }
      $('recoveryCodeText').textContent = r.body.code; $('recoveryCodeModal').hidden = false;
    } catch (e) { setVerdict(storageVerdict(), false, 'user_recovery_code_title', { reason: 'internal', detail: e.message }); }
  });
  $('recoveryCodeClose').addEventListener('click', () => { $('recoveryCodeModal').hidden = true; $('recoveryCodeText').textContent = ''; });
  $('recoveryCodeCopy').addEventListener('click', () => copyText($('recoveryCodeText').textContent, $('recoveryCodeCopy')));
  $('recoverBtn').addEventListener('click', () => { $('recoverUid').value = ''; $('recoverCode').value = ''; $('recoverModal').hidden = false; $('recoverUid').focus(); });
  $('recoverCancel').addEventListener('click', () => { $('recoverModal').hidden = true; });
  $('recoverGo').addEventListener('click', async () => {
    const uid = $('recoverUid').value.trim(), code = $('recoverCode').value.trim();
    if (!uid || !code) return;
    $('recoverModal').hidden = true; $('recoverCode').value = '';
    pendingVerdict(storageVerdict(), 'working');
    try {
      const r = await core.recover({ uid, code });
      if (r.status === 200) setVerdict(storageVerdict(), true, 'user_recover_ok_title', () => ({ summary: tt('user_recover_ok', { uid: r.body.uid, slot: r.body.slot }) || `복구됨 — uid ${r.body.uid}, 등록부 슬롯 #${r.body.slot}. 같은 주소로 로그인할 수 있습니다.` }));
      else setVerdict(storageVerdict(), false, 'user_recover_failed', { reason: r.body.reason ?? `HTTP ${r.status}`, detail: safeDetail(r.body) });
    } catch (e) { setVerdict(storageVerdict(), false, 'user_recover_failed', { reason: 'internal', detail: e.message }); }
    refresh(true);
  });
  $('wipeBtn').addEventListener('click', async () => {
    // 서버에 올라가지 않은 속성이 있을 때만 그것을 잃는다고 알린다(스펙 profile-vault): 저장한 값은 서버의 임시 사본에도 있고('stored'·'retired'), 로그인한 값은 사본에 있다('applied') —
    // 다시 패스키로 열면 돌아온다. 못 올렸거나('failed') 서버가 받지 않은('unknown' — 한 번도 로그인하지 않았다) 값, 표시가 없는 옛 기록만 여기서 사라진다.
    const unapplied = WRAP && attrRec && !(lastStatus?.registered && sameProfile(attrRec.profile, lastStatus.profile ?? {}));
    const flag = (() => { try { return localStorage.getItem(ATTR_COPY_KEY); } catch { return null; } })();
    const warn = unapplied && flag !== 'stored' && flag !== 'retired' && flag !== 'applied' && flag !== 'next' ? (tt('confirm_wipe_attr_lost') || '저장만 하고 아직 로그인하지 않은 속성이 서버에 올라가 있지 않습니다 — 지우면 그 값은 되찾을 수 없습니다.') : '';
    if (!window.confirm([Demo.t('confirm_wipe'), warn].filter(Boolean).join('\n\n'))) return;
    pendingVerdict(storageVerdict(), 'working');
    try {
      const r = await core.wipe();
      if (r.status === 200) {
        // 스펙 §10 — "모두 지우기" 는 Snap 초기화의 등가물이라 증명 키 캐시까지 비운다(산출물 재생성 뒤 옛 zkey 가 남지 않게).
        if (typeof caches !== 'undefined') { try { await caches.delete(ZK_CACHE_NAME); } catch { /* 캐시 삭제 실패는 무시 — 다음 로드가 다시 받는다 */ } }
        Object.assign(progress, { txOk: false, disclosed: false, revoked: false });
        // 래퍼(2026-11-25): 속성 기록도 지운다 — 남기면 이름과 다르고, 다른 패스키로 바꿨을 때 attr_record_salt_mismatch 로 로그인이 막힌다
        if (WRAP) { try { writeAttrRecord(localStorage, null); } catch { /* 저장소 없음 */ } attrCardDirty = false; await loadAttrRec(); clearVerdict($('attrCardVerdict')); }
        setVerdict(storageVerdict(), true, WRAP ? 'user_wipe_done_title' : 'user_wipe_btn', () => ({ summary: tt('user_wipe_done') || '이 브라우저의 등록·비밀·세션을 지웠습니다.' }));
        // 래퍼: 지운 뒤에는 다시 잠근다 — 패스키로 열면 서버에 저장해 둔 속성을 그 자리에서 불러온다(R3). 결과는 잠금 화면에도 보인다.
        if (WRAP) lockWrapView(() => ({ summary: tt('user_wipe_done') || '이 브라우저의 등록·비밀·세션을 지웠습니다.' }));
      } else setVerdict(storageVerdict(), false, 'error_title', { reason: r.body.reason ?? `HTTP ${r.status}`, detail: safeDetail(r.body) });
    } catch (e) { setVerdict(storageVerdict(), false, 'error_title', { reason: 'storage_unavailable', detail: e.message }); }
    refresh(true);
  });

  // ---- passkey-web 동작: 패스키 연결(만들기·이미 있는 것)·salt 보기·연결 끊기·계정 복구 ----
  /** get() → { credentialId, s_u }(passkey_store — PRF 로 만든 salt). 코어가 금고를 만들고 credential 을 둔다(salt 는 저장하지 않는다 — 등록이 있으면 대조에만 쓴다). s_u 는 코어에만 넘긴다. */
  let lockWrapView = () => {};    // 래퍼의 /user 를 잠그고 잠금 카드에 한 줄을 보인다(setupWrapView 가 채운다)
  let openWrapView = null;        // 래퍼의 /user 를 연다(setupWrapView 가 채운다) — salt 를 주면 방금 얻은 그 값으로(패스키를 다시 묻지 않는다)
  let wrapLoaded = false, wrapResultEl = null;   // 첫 상태를 그렸는가 · 그때 스크롤해 갈 결과 칸(카드가 보인 뒤에야 스크롤이 된다)
  let applyWrapView = () => {};   // 래퍼의 /user 잠금 화면을 다시 그린다(setupWrapView 가 채운다)
  // 만들었지만 둘째 확인에서 멈춘 패스키(2026-12-19 L2 — 점검 B#8, 래퍼만): { credentialId, info }. 있으면 "패스키 만들기" 두 버튼이 새로 만들지 않고 그 패스키로 확인만 한다(버튼 이름도 그렇게)
  let madeLeft = null;
  const setLabel = (b, k) => { if (b && b.dataset.i18n !== k) { b.dataset.i18n = k; b.textContent = tt(k) || b.textContent; } };
  const labelMade = () => { setLabel($('pkNewBtn'), madeLeft ? 'user_pk_verify_made_btn' : 'user_pk_new_btn'); labelLockPk(); };
  // ---- /user 잠금 카드의 패스키 연결(2026-12-21 사용자 결정 ① — 만들지 고를지 묻지 않는다, 래퍼만): 버튼 하나(#lockPkBtn). 승인 창(popup.js connectPasskey)과 같은 규칙 —
  // Google 확인(googleTrip 'pk' — 귀로 popup.js finishWrapperPkConnect 가 zkIdP 에 계정 유무를 묻고 결과만 남긴다) → 계정이 있으면 고르기 창, 없으면 만드는 창을 곧바로(T1 보완 — 승인 창과 같다).
  // 계정 유무의 답은 이 탭에 10분 기억한다(토큰은 남기지 않는다 — 공개값과 확인된 이메일뿐) — 패스키 창을 닫았거나 실패해 다시 누를 때 Google 을 또 다녀오지 않는다. 연결되거나 연결을 끊으면 지운다.
  // 그동안 잠금 카드에 어느 Google 계정으로 확인됐는지와 "다른 계정으로"(답을 지우고 Google 의 계정 고르기 화면으로 — 승인 창의 그 링크와 같다)를 보인다.
  const PK_ANSWER_KEY = 'mode3_user_pk_account', PK_ANSWER_MS = 10 * 60_000;
  let pkAnswerMem = null;   // 저장소가 막혀 있으면 이 화면 동안만
  const readPkAnswer = () => {
    let a = pkAnswerMem; try { a = JSON.parse(sessionStorage.getItem(PK_ANSWER_KEY) ?? 'null') ?? pkAnswerMem; } catch { /* 메모리 */ }
    return a && typeof a.exists === 'boolean' && Date.now() - Number(a.at) < PK_ANSWER_MS ? a : null;
  };
  const savePkAnswer = (a) => {
    pkAnswerMem = a ? { exists: a.exists === true, backup: a.backup === true, disabled: a.disabled === true, email: typeof a.email === 'string' && a.email ? a.email : null, at: Date.now() } : null;
    try { if (pkAnswerMem) sessionStorage.setItem(PK_ANSWER_KEY, JSON.stringify(pkAnswerMem)); else sessionStorage.removeItem(PK_ANSWER_KEY); } catch { /* 메모리로만 */ }
    labelLockPk();
  };
  /** 잠금 카드 버튼의 이름 — 답이 없으면 Google 로 확인, 계정이 있으면 그 계정의 패스키 고르기, 없으면 만들기(만든 뒤 확인에서 멈춘 패스키가 있으면 그것으로 확인). 답이 있으면 확인된 계정 줄도. */
  function labelLockPk() {
    const a = readPkAnswer();
    setLabel($('lockPkBtn'), !a ? 'user_lock_pk_btn' : a.exists ? 'user_lock_pk_pick_btn' : madeLeft ? 'user_pk_verify_made_btn' : 'user_pk_new_btn');
    const row = $('lockPkWhoRow'); if (!row) return;
    row.hidden = !a;
    $('lockPkWho').textContent = a ? (tt('user_wrap_google_who', { who: a.email ?? (tt('user_logins_no_email') || 'Google 계정') }) || `Google 이 확인한 계정: ${a.email ?? ''}`) : '';
  }
  /** "패스키 만들기" 의 get — 만든 패스키가 확인 전에 남아 있으면 그것으로 확인만(derive), 아니면 만든다. */
  const makeOrVerify = (extra = {}) => (o) => (WRAP && madeLeft
    ? passkey.derive({ ...o, credentialId: madeLeft.credentialId, transports: madeLeft.info?.transports ?? null }).then((d) => ({ ...d, info: madeLeft?.info ?? d.info ?? null }))
    : passkey.create({ ...o, ...extra }));
  async function linkPasskey(get, out = WRAP ? storageVerdict() : $('pkSetupVerdict'), { failAs = null } = {}) {   // failAs: 패스키 창이 닫히거나 실패했을 때의 사유(폐기된 계정 — account_disabled)   // out: 결과 카드 — 잠금 화면에서는 #userLockVerdict(패스키 설정 카드·신원 카드가 안 보인다)
    // 패스키를 쓸 수 없는 주소(2026-12-18 — 그전에는 버튼을 잠갔다): 누르면 그 까닭(passkey_wrong_origin)을 이 결과 칸에 말한다
    if (!pkOriginOk) { setVerdict(out, false, 'wallet_setup_passkey_failed', { reason: 'passkey_wrong_origin' }); return; }
    const btns = [$('pkNewBtn'), $('pkExistingBtn'), $('lockPkBtn')];
    if (btns.some((b) => b.dataset.busy === '1')) return;   // 패스키 창이 떠 있는 동안의 재클릭만 무시
    btns.forEach((b) => { b.dataset.busy = '1'; });
    pendingVerdict(out, 'working');
    try {
      // 2026-11-20(사용자 결정): "휴대폰 (QR)" 선택지를 화면에서 뺐다 — 힌트 없이 Chrome 의 기본 창으로 만든다(hint 는 늘 null). 인증기가 알려 준 공개 정보(붙는 방식·transports·동기화)는 그대로 연결에 둔다.
      const { credentialId, s_u, info = null, vaultKey = null, copyKey = null, copyMat = null } = await get({});
      const r = await core.passkeyConnect({ credentialId, s_u, info: { ...(info ?? {}), hint: null } });
      if (r.status === 200) { madeLeft = null; if (WRAP) savePkAnswer(null); labelMade(); }
      // 잠금 화면에서 만들거나 고른 패스키면 그 값으로 바로 연다(2026-11-30 — "패스키로 열기" 를 다시 누르고 패스키를 또 확인하게 하지 않는다)
      if (r.status === 200 && openWrapView && document.body.dataset.wrapView === 'locked') { await refresh(); await openWrapView(s_u, { vaultKey, copyKey, copyMat }); }
      else if (r.status === 200) setVerdict(out, true, 'user_pk_connected');
      else setVerdict(out, false, 'wallet_setup_passkey_failed', { reason: r.body?.reason ?? `HTTP ${r.status}` });
    } catch (e) {
      // 브라우저(WebAuthn) 오류는 passkey_store 가 이미 사유를 붙인다 — 사유 없는 오류는 예상하지 못한 것이다(passkey_unsupported 로 뭉뚱그리지 않는다).
      // 만든 뒤의 확인에서 멈췄다(L2): 그 패스키는 인증기에 있다 — 오류에 실린 credentialId 를 들고, 다시 누르면 새로 만들지 않고 그것으로 확인한다(결과 칸이 그렇게 말한다)
      if (WRAP && typeof e?.credentialId === 'string') { madeLeft = { credentialId: e.credentialId, info: e.info ?? null }; labelMade(); }
      // failAs(폐기된 계정의 account_disabled)는 창이 닫힌 때(passkey_cancelled)만 — 다른 실패(PRF 미지원·인증기 오류 …)는 그 사유 그대로(셀프 피드백 4차 O17)
      setVerdict(out, false, 'wallet_setup_passkey_failed', { reason: (failAs && e?.reason === 'passkey_cancelled' ? failAs : null) ?? e?.reason ?? 'internal', detail: e?.message, ...(WRAP && madeLeft ? { summary: tt('user_pk_made_unverified') || '방금 만든 패스키는 인증기에 남아 있습니다 — "방금 만든 패스키로 확인" 을 누르면 새로 만들지 않고 그 패스키로 확인합니다.' } : {}) });
    } finally { btns.forEach((b) => { delete b.dataset.busy; }); refresh().finally(() => applyWrapView()); }
  }
  /** 잠금 카드의 버튼(결정 ①): 답이 없으면 Google 로 확인하러 떠난다. 계정이 있으면 고르기 창(폐기된 계정이면 창이 닫히거나 실패할 때 account_disabled — 승인 창의 S23 과 같다),
   *  없으면 만든다(만들 때 값을 주지 않는 인증기는 한 번 더 묻는다 — 그 까닭을 잠금 카드에 말한다). 연결되면 그 패스키로 바로 연다(linkPasskey). */
  function lockPkPress() {
    const out = $('userLockVerdict'), btn = $('lockPkBtn');
    if (!pkOriginOk) { setVerdict(out, false, 'wallet_setup_passkey_failed', { reason: 'passkey_wrong_origin' }); return; }
    if (btn.dataset.busy === '1') return;   // 패스키 창이 떠 있거나 Google 로 떠나는 중
    const a = readPkAnswer();
    if (!a) return googleTrip(btn, 'pk', { type: 'mode3-pk-connect' });
    if (a.exists) return linkPasskey((o) => passkey.derive(o), out, a.disabled ? { failAs: 'account_disabled' } : {});
    return linkPasskey(makeOrVerify({ beforeVerify: () => pendingVerdict(out, 'user_wrap_passkey_verify') }), out);
  }
  if (PK) {
    $('pkNewBtn').addEventListener('click', () => linkPasskey(makeOrVerify()));
    $('pkExistingBtn').addEventListener('click', () => linkPasskey((o) => passkey.derive(o)));
    if (WRAP) $('lockPkBtn').addEventListener('click', () => lockPkPress());
    // "다른 계정으로"(T1 보완): 남은 답을 지우고 Google 의 계정 고르기 화면으로 다시(승인 창의 authWrapOtherGoogleBtn 과 같다 — select_account)
    // 진행 중에 누르면(셀프 피드백 4차 O16) 답을 지우지 않고 "진행 중" 한 줄 — 그전에는 답만 지우고 조용히 끝났다
    if (WRAP) $('lockPkOtherGoogle').addEventListener('click', (ev) => { ev.preventDefault(); if ($('lockPkBtn').dataset.busy === '1') { busyNote($('userLockVerdict')); return; } savePkAnswer(null); googleTrip($('lockPkBtn'), 'pk', { type: 'mode3-pk-connect' }, null, { select: true }); });
    // salt 보기(스펙 §2 4단계): 누를 때마다 패스키에서 얻는다. 창에만 보이고 닫으면 지운다 — 저장·전송하지 않는다.
    $('pkShowSaltBtn').addEventListener('click', async () => {
      clearVerdict(storageVerdict());
      try {
        const r = await core.showSalt();
        if (r.status !== 200) { setVerdict(storageVerdict(), false, 'wallet_passkey_salt_failed', { reason: r.body?.reason ?? `HTTP ${r.status}` }); return; }
        $('pkSaltText').textContent = r.body.s_u; $('pkSaltModal').hidden = false;
      } catch (e) { setVerdict(storageVerdict(), false, 'wallet_passkey_salt_failed', { reason: e?.reason ?? 'internal', detail: e?.message }); }
      finally { refresh(); }
    });
    $('pkSaltClose').addEventListener('click', () => { $('pkSaltModal').hidden = true; $('pkSaltText').textContent = ''; });
    $('pkSaltCopy').addEventListener('click', () => copyText($('pkSaltText').textContent, $('pkSaltCopy')));
    $('pkDisconnectBtn').addEventListener('click', async () => {
      if ($('pkDisconnectBtn').dataset.busy === '1') return;
      $('pkDisconnectBtn').dataset.busy = '1';
      clearVerdict(storageVerdict());
      try {
        const r = await core.passkeyDisconnect();
        if (r.status !== 200) setVerdict(storageVerdict(), false, 'wallet_passkey_disconnect_failed', { reason: r.body?.reason ?? `HTTP ${r.status}` });
        else clearVerdict($('pkSetupVerdict'));   // "연결했습니다" 가 다시 뜬 설정 카드 옆에 남지 않게
      } catch (e) { setVerdict(storageVerdict(), false, 'wallet_passkey_disconnect_failed', { reason: e?.reason ?? 'internal', detail: e?.message }); }
      finally { delete $('pkDisconnectBtn').dataset.busy; refresh(); }
    });
    // 계정 복구(스펙 W6): auid 보기(인증 창에 넣는 값 — salt 는 코어 밖으로 나오지 않는다) → 인증 창(등록 모드). 돌아오면 /?authorize=1 의
    // runPopup 이 mode3-recover 를 보고 finishRecover(등록 코드로 등록 → 결과를 sessionStorage 에 남기고 '/')로 이어 간다. 대기 저장분에 salt 는 없다.
    $('pkRecoverAuidBtn').addEventListener('click', async () => {
      clearVerdict($('pkRecoverVerdict')); $('pkRecoverAuid').textContent = '';
      try {
        const r = await core.passkeyAuid();
        if (r.status !== 200) { setVerdict($('pkRecoverVerdict'), false, 'user_pk_recover_failed', { reason: r.body?.reason ?? `HTTP ${r.status}` }); return; }
        $('pkRecoverAuid').textContent = r.body.auid;
      } catch (e) { setVerdict($('pkRecoverVerdict'), false, 'user_pk_recover_failed', { reason: e?.reason ?? 'internal', detail: e?.message }); }
      finally { refresh(); }
    });
    $('pkRecoverGoBtn').addEventListener('click', () => {
      clearVerdict($('pkRecoverVerdict'));
      const nonce = Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');
      savePending(window.sessionStorage, { req: { type: 'mode3-recover', profile: readRecoverProfile() }, origin: location.origin, nonce, at: Date.now(), purpose: 'register' });
      location.assign(idpAuthUrl({ ciaUrl: cfg.ciaUrl, walletOrigin: location.origin, nonce, purpose: 'register' }));
    });
  }
  /** 복구 귀로(popup.js finishRecover)가 남긴 결과를 한 번 보이고 지운다. */
  function showRecoverResult() {
    let r = null;
    try { r = JSON.parse(sessionStorage.getItem(RECOVER_RESULT_KEY) ?? 'null'); sessionStorage.removeItem(RECOVER_RESULT_KEY); } catch { r = null; }
    if (!r) return;
    if (r.ok) setVerdict($('pkRecoverVerdict'), true, r.restored ? 'user_pk_recover_done_restored' : 'user_pk_recover_done_new');
    else setVerdict($('pkRecoverVerdict'), false, 'user_pk_recover_failed', { reason: r.reason ?? 'internal', ...(r.detail ? { detail: r.detail } : {}) });
  }
  /** passkey-web 화면 준비(한 번): 등록 폼·속성 저장·복구 코드 버튼을 숨기고 속성 칸을 읽기 전용으로, 속성 도구 링크를 보인다. 오리진이 맞지 않으면 두 버튼을 끄고 안내한다. */
  function preparePasskeyUi() {
    for (const id of ['registerBtn', 'profileSaveBtn', 'recoveryCodeBtn', 'recoverBtn']) $(id).hidden = true;
    $('fileRegFields').hidden = true;
    const link = $('pkAttrLink'); link.href = `${location.origin}/attr.html`; link.textContent = link.href;
    $('pkAttrNote').hidden = false;
    lockAttrInputs();   // 스키마가 없으면 index.html 의 기본 칸 그대로 — 스키마로 다시 그리면 renderAttrsForm 이 다시 잠근다
    if (!pkOriginOk) {
      const a = $('pkOriginLink'); a.href = `${cfg.walletOrigin}/`; a.textContent = a.href;
      $('pkOriginRow').hidden = false;
      setVerdict($('pkSetupVerdict'), false, 'user_pk_setup_title', { reason: 'passkey_wrong_origin' });
    }
    showRecoverResult();
    showWrapResult();   // /user 에서 Google 을 다녀온 동작의 결과(계정 폐기·백업·로그인 계정) — 한 번 보이고 지운다
    // 처음 쓰는 사람 안내(2026-11-20): zkIdP 가 패스키 가입을 열어 두었으면 그 페이지로 가는 줄을 보인다 — 못 읽으면 숨긴 채.
    core.idp.publicKeys().then((k) => { if (k?.status !== 200 || !k.body?.oidc?.signup) return; const a = $('pkFirstLink'); a.href = `${cfg.ciaUrl}/user`; a.textContent = a.href; $('pkFirstRow').hidden = false; }).catch(() => {});
  }

  /** 래퍼 방식의 화면 나누기(2026-11-24 사용자 요청): 홈(/)은 "zk-Delegation 쓰는 법" 만, 세션 관리는 /user. /user 는 처음에 잠겨 있고 패스키로 연다 —
   *  등록의 auid 와 맞는 패스키여야 열린다(core.passkeyAuid 가 대조한다). 열린 것은 이 탭(sessionStorage)에 기억한다 — 새로 고쳐도 열린 채, 탭을 닫으면 다시 잠긴다.
   *  2026-12-18(사용자 동의 — /user 의 10분 무동작 잠금을 없앤다): 시간으로는 잠기지 않는다(그전에는 이 탭에서 10분 동안 아무 동작이 없으면 잠겼다). 잠기는 것은 "잠그기" 와
   *  저장소 지우기·데모 초기화·패스키 연결이 사라진 때(lockWrapView·apply)뿐이다.
   *  화면을 가리는 잠금이다 — 저장소 암호화는 그대로이고, 같은 브라우저를 쓰는 다른 사람이 화면을 보지 않게 하는 것이 목적이다. */
  const UNLOCK_KEY = 'mode3_user_unlock_until';   // 이름은 그대로(옛 값은 만료 시각이었다 — 0 보다 큰 값이면 열림으로 읽는다)
  function setupWrapView() {
    if (!WRAP) return;
    $('pkShowSaltBtn').remove(); $('pkSaltModal').remove();   // 2026-11-25: 래퍼에서는 salt 를 보이지 않는다(코어 showSalt 도 거절한다)
    $('wrapNav').hidden = false;   // 홈·/user 의 머리(이름 줄) — 운영자·관리자 화면과 같다
    if (location.pathname.replace(/\/+$/, '') !== '/user') { document.body.dataset.wrapView = 'home'; document.title = tt('wrap_title_home') || 'zkIdP — 홈'; return; }
    document.title = tt('wrap_title_user') || 'zkIdP — 사용자 페이지';   // H5
    // H3: "시연: 비밀 바꾸기" 는 시연자의 장면이다 — /user?demo=1 일 때만(전문가 보기 토글은 2026-11-05 에 없어졌다)
    if (new URLSearchParams(location.search).get('demo') !== '1') $('demoCard').hidden = true;
    // 폐기할 계정이 없으면(이 브라우저에 등록이 없다·이미 폐기된 계정) Google 로 떠나지 않고 묻지도 않고 그 자리에 까닭(2026-12-20 판정 S7)
    const revokeRefused = () => (!lastStatus ? null : !lastStatus.registered ? 'revoke_not_registered' : lastStatus.accountRevoked ? 'account_already_revoked' : null);   // 상태를 아직 못 읽었으면 떠난다(코어·서버가 정한다)
    const revokeTrip = (b) => { const why = revokeRefused(); if (why) { setVerdict(tripEl('account'), false, TRIPS.account.fail, { reason: why }); return; } googleTrip(b, 'account', { type: 'mode3-revoke-account' }, tt('confirm_wrap_revoke_account') || '되돌릴 수 없습니다. 내 계정을 폐기할까요?'); };
    const rb = $('wrapRevokeAccountBtn'); if (rb) rb.addEventListener('click', () => revokeTrip(rb));
    // 백업 카드(salt 봉투, 2026-11-24 Task 5): 더하는 동작이라 묻지 않고 바로 떠난다(R5 — 설명은 카드에 있다). 돌아온 화면에서 패스키(클릭마다 한 번)
    // 2026-12-18: 가득 찼거나(백업 5개·로그인 계정 5개) 폐기된 계정이면 Google 로 떠나지 않고 서버와 같은 사유를 그 자리에 말한다(그전에는 버튼을 잠갔다)
    const tripRefused = (kind, reason) => { setVerdict(tripEl(kind), false, TRIPS[kind].fail, { reason }); };
    for (const [id, kind] of [['backupPasskeyBtn', 'passkey'], ['backupCodeBtn', 'code']]) { const b = $(id); b.addEventListener('click', () => { if (backupList().length >= BACKUP_LIMIT) { tripRefused('backup', 'envelope_limit'); return; } googleTrip(b, 'backup', { type: 'mode3-envelope-add', kind }); }); }
    { const b = $('loginsAddBtn'); if (b) b.addEventListener('click', () => {   // 더하는 동작 — 묻지 않는다(순서는 버튼 옆 안내에 있다)
      // 2026-12-22(D4): 이 브라우저의 기록(폐기 표시·로그인 계정 목록)으로 멈춘 갈래는 _local 사유 — 서버가 같은 까닭으로 답한 갈래(account_disabled·link_limit)와 문장이 다르다
      if (lastStatus?.accountRevoked) { tripRefused('link', 'account_disabled_local'); return; }
      if (Array.isArray(lastLogins) && lastLogins.length >= LOGIN_MAX) { tripRefused('link', 'link_limit_local'); return; }
      googleTrip(b, 'link', { type: 'mode3-link-begin' });
    }); }
    $('userLockCard').hidden = false; $('userBar').hidden = false;
    // 2026-11-25(사용자 요청): 내 신원 카드는 보이지 않는다(코드는 다른 방식이 쓴다). 속성은 "내 속성" 카드에서 넣는다.
    $('identityCard').hidden = true; $('attrCard').hidden = false;
    document.addEventListener('visibilitychange', () => { if (!document.hidden) loadAttrRec(); });   // 다른 탭에서 저장했거나 데모가 리셋됐으면
    for (const id of ['sessionsCard', 'storagePanel']) $(id).classList.add('span2');   // 짝이던 카드(내 신원·백업)가 빠져 반 폭이면 오른쪽이 빈다
    // 카드 순서(2026-11-29 — 래퍼의 /user 만, 다른 방식의 화면은 문서 순서 그대로): 내 것(세션·속성·로그인 계정·개봉 알림) → 하는 일(보내기 → 보낸 것) → 들여다보기(플로우·증명) → 지우는 일(보관 상태).
    // 기능을 더할 때마다 끝에 붙어, 계정에 관한 카드가 "모두 지우기" 아래에 가 있었고 "보낸 트랜잭션" 이 "트랜잭션 보내기" 위에 있었다. 문서의 순서를 옮긴다(탭 순서도 함께 간다).
    { const main = $('mainView'); for (const id of ['sessionsCard', 'attrCard', 'loginsCard', 'traceCard', 'txCard', 'txsCard', 'flowCard', 'proofsCard', 'demoCard', 'storagePanel', 'backupCard']) { const el = $(id); if (el?.parentElement === main) main.append(el); } }
    // 서비스의 "해시로 요청"(발급 기록으로 찾는 옛 개봉)은 추적 기록이 켜지면 없다 — 그 버튼을 가리키는 안내를 감춘다
    { const h = $('txHashHint'); if (h) h.hidden = true; }   // 해시가 나온 뒤에만 보인다(보내기 성공 — 추적 기록이 켜져 있으면 늘 감춘다, 2026-12-01)
    $('mirrorInfo')?.classList.add('expert');   // "거울 epoch / 캐노니컬 epoch" — 체인 내부 값이라 일반 화면에는 보이지 않게(2026-11-30)
    let memOpen = false;   // sessionStorage 가 막혀 있으면 이 화면을 연 동안만 기억한다
    const isOpen = () => { try { return (Number(sessionStorage.getItem(UNLOCK_KEY) ?? 0) || 0) > 0; } catch { return memOpen; } };
    const setOpen = (on) => { memOpen = on; try { if (on) sessionStorage.setItem(UNLOCK_KEY, '1'); else sessionStorage.removeItem(UNLOCK_KEY); } catch { /* 메모리로만 */ } };
    let wasOpen = false;
    const apply = () => {
      // 열려 있는데 이 브라우저의 패스키 연결이 사라졌다(다른 탭에서 "모두 지우기"·연결 끊기): 열어 둘 것이 없다 — 잠근다(2026-12-02: 빈 화면이 "열림" 으로 남았다)
      if (isOpen() && wrapLoaded && pkState && !pkState.credentialId) setOpen(false);
      const open = isOpen();
      // 열린 동안만 코어가 패스키에서 얻은 salt 를 메모리에 든다(연 뒤의 속성 저장·로그인 계정 더하기/떼기가 패스키를 또 묻지 않게). 잠기면("잠그기"·모두 지우기 — 2026-12-18 부터 시간으로는 잠기지 않는다) 버린다
      if (wasOpen !== open) core.wrapperHold({ on: open }).catch(() => {});
      wasOpen = open;
      document.body.dataset.wrapView = !open ? 'locked' : wrapLoaded ? 'open' : 'loading';
      // 2026-11-25(사용자 요청): 패스키가 없으면 여기서 만든다. 등록이 없어도 패스키가 있으면 연다(빈 신원·세션이 보인다). 상태를 못 읽었으면(pkState null) 버튼을 둔다.
      const noPk = Boolean(pkState) && !pkState.credentialId;
      $('userUnlockBtn').hidden = noPk; $('userNoPk').hidden = !noPk; if (noPk) labelLockPk();
      // 패스키로 열 수 없을 때(R1 — 끊는 일은 Google 만): 등록이 있으면 계정 폐기, 없으면 패스키 연결 끊기. 상태를 아직 못 읽었으면 보이지 않는다
      const reg = Boolean(lastStatus?.registered), revoked = Boolean(lastStatus?.accountRevoked);
      $('userLockLost').hidden = noPk || !pkState || !lastStatus || (reg && revoked);
      $('lockRevokeBtn').hidden = false; $('lockPkDisconnectBtn').hidden = reg;   // "내 계정 폐기" 는 늘 둔다 — 등록이 없으면 누를 때 까닭(2026-12-20 판정 S7)
      const key = reg ? 'user_lock_lost_reg' : 'user_lock_lost_noreg', note = $('userLockLostNote');
      if (note.dataset.i18n !== key) { note.dataset.i18n = key; note.textContent = tt(key) || ''; }
    };
    applyWrapView = apply;
    lockWrapView = (body) => { setOpen(false); apply(); if (body) setVerdict($('userLockVerdict'), true, 'user_wipe_done_title', body); };   // 제목은 결과를 말한다(버튼 이름이 아니라)
    if (!pkOriginOk) {
      const a = $('lockPkOriginLink'); a.href = `${cfg.walletOrigin}/user`; a.textContent = a.href; $('lockPkOriginRow').hidden = false;
      setVerdict($('userLockVerdict'), false, 'user_open_failed', { reason: 'passkey_wrong_origin' });   // 제목은 결과("열지 못했습니다") — 카드 이름이 아니라
    }
    // 2026-12-18(사용자 동의 — /user 의 10분 무동작 잠금을 없앤다): 누를 때마다 잠금 시계를 미루던 것(pointerdown·keydown)과 Google 을 다녀올 때 미루던 것(keepWrapOpen)을 없앴다 — 시계가 없다.
    // 1초마다 다시 그리는 것은 남긴다 — 다른 탭에서 잠그거나(같은 탭 저장소) 패스키 연결이 사라진 것을 이 화면에 옮긴다
    setInterval(apply, 1000);
    openWrapView = async (salt = null, keys = null) => {
      const btn = $('userUnlockBtn'); if (btn.dataset.busy === '1') return;   // 여는 중 재클릭은 무시(2026-12-18 — 그전에는 disabled)
      // 진행 줄(2026-12-19 점검 B#6): 패스키 뒤 서버의 사본을 읽는 동안(최대 4초) 보이는 표시가 없어, 다시 눌러도 아무 일이 없는 것처럼 보였다
      pendingVerdict($('userLockVerdict'), 'user_opening'); btn.dataset.busy = '1';
      try {
        // 여는 패스키 한 번으로 서버에 저장된 속성도 읽어 온다(R3 — Google 에 가지 않는다). 읽지 못해도 열린다.
        const r = await core.wrapperOpen(salt === null ? {} : { salt, keys });
        if (r.status !== 200) { setVerdict($('userLockVerdict'), false, 'user_open_failed', { reason: r.body?.reason ?? `HTTP ${r.status}` }); return; }
        clearVerdict($('userLockVerdict')); setOpen(true); apply();
        await adoptServerAttr(r.body.attr ?? null, r.body.attrError ?? null, r.body.auid ?? null);
        serverAttrSeen = true; renderAttrCard();
        if (location.hash === '#attr') { $('attrCard').scrollIntoView({ block: 'start' }); $('attrCard').querySelector('input, select')?.focus(); }
      } catch (e) { setVerdict($('userLockVerdict'), false, 'user_open_failed', { reason: e?.reason ?? 'internal', detail: e?.message }); }
      finally { delete btn.dataset.busy; }
    };
    $('userUnlockBtn').addEventListener('click', () => openWrapView());
    $('userLockBtn').addEventListener('click', () => { setOpen(false); apply(); });
    $('lockRevokeBtn').addEventListener('click', () => revokeTrip($('lockRevokeBtn')));
    $('lockPkDisconnectBtn').addEventListener('click', async () => {
      const btn = $('lockPkDisconnectBtn'); if (btn.dataset.busy === '1') return;   // 끊는 중 재클릭은 무시(2026-12-18)
      clearVerdict($('userLockVerdict')); btn.dataset.busy = '1';
      try {
        const r = await core.passkeyDisconnect();
        if (r.status === 200) savePkAnswer(null);   // 끊은 뒤에는 Google 로 다시 확인한다(다른 계정의 패스키였을 수 있다)
        if (r.status !== 200) setVerdict($('userLockVerdict'), false, 'wallet_passkey_disconnect_failed', { reason: r.body?.reason ?? `HTTP ${r.status}` });
        else setVerdict($('userLockVerdict'), true, 'user_pk_disconnected_title', () => ({ summary: tt('user_lock_disconnected') || '패스키 연결을 끊었습니다 — 아래에서 다른 패스키를 고르거나 새로 만드세요.' }));
      } catch (e) { setVerdict($('userLockVerdict'), false, 'wallet_passkey_disconnect_failed', { reason: e?.reason ?? 'internal', detail: e?.message }); }
      finally { delete btn.dataset.busy; await refresh(); apply(); }
    });
    apply();
  }

  async function init() {
    setupWrapView();
    // 화면을 정한 뒤에 보인다(2026-12-14 fix round 1 M3): 래퍼는 잠김·불러오는 중(body[data-wrap-view])을 정했다 — 그전에 보이면 옛 틀의 카드가 잠깐 비쳤다. "불러오지 못했습니다" 줄은 지운다
    $('mainView').hidden = false; document.getElementById('bootFail')?.remove();
    // 체험 모드의 잠금(설계 §3.3). #registerBtn 은 지금까지 늘 활성이었다 — 그 규칙을 otherwise 로 그대로 옮긴다.
    Demo.tour?.lock({ id: 'registerBtn', cond: 'rp_approved', otherwise: () => true });
    Demo.tour?.onToggle(renderGuide);
    if (PK) preparePasskeyUi();
    renderModeTexts();
    renderProofInfo();
    renderZk();
    await loadAttrSchema();
    await refresh();
    // 데모 세대가 바뀌어 user.js 가 옛 등록·세션을 지웠으면(2026-10-21) 그 사실을 저장소 카드에 알린다.
    if (demoReset) setVerdict(WRAP ? $('userLockVerdict') : storageVerdict(), true, 'user_demo_reset_title', () => ({ summary: tt('user_demo_reset') || '데모 스택이 새로 시작되어 이 브라우저의 이전 등록·세션을 지웠습니다. 다시 등록하세요.' }));
    // 등록부 확인 줄(V9 §8.2)은 다른 창(RP 로그인·승인 창·관리자)이 바꾼 상태를 반영해야 한다 — 탭이 보일 때 5초마다 다시 읽는다.
    // 2026-10-16: 5초 → 2초(사용자 요청). 앞 새로고침이 끝나기 전에는 다시 시작하지 않는다(체인·RP 응답이 느릴 때 겹치지 않게).
    let refreshing = false;
    setInterval(() => { if (document.hidden || refreshing) return; refreshing = true; refresh().finally(() => { refreshing = false; }); }, 2000);
    // 증명 키는 등록 전에도 받아 둔다(첫 로그인이 빨라진다). Cache API 에 있으면 진행률 없이 바로 준비된다.
    prover.warm().then(() => { zk = { kind: 'ready' }; renderZk(); }, (e) => { zk = { kind: 'fail', detail: e.message }; renderZk(); });
  }
  return init();
}
