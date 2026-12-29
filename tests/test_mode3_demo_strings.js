// 문구 사전(mode3/common/strings.js)의 완전성. 전역 스크립트라 vm 으로 window 를 흉내 내 읽는다. node tests/test_mode3_demo_strings.js
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const src = fs.readFileSync(new URL('../mode3/common/strings.js', import.meta.url), 'utf8');
// 같은 realm 에서 돌린다 — runInNewContext 는 사전의 배열이 다른 realm 의 Array.prototype 을 갖게 해
// assert.deepEqual(=deepStrictEqual)의 프로토타입 검사에서 실패한다.
globalThis.window = {};
vm.runInThisContext(src);
const S = globalThis.window.DemoStrings;

let fails = 0;
function t(name, fn) { try { fn(); console.log('ok   -', name); } catch (e) { fails++; console.log('FAIL -', name, '\n      ', e.message); } }

// browser 테스트(tests/test_mode3_browser.mjs)가 잡는 한국어 판정 문구 — 사전의 ko 값이 이것과 글자 그대로 같아야 한다.
const NEEDLES = { login_ok: '로그인 성공', registered: '등록됨', tx_ok: '전송 성공', reval_ok: '재검증 성공', reauth_denied: '재승인 불가', popup_blocked: '팝업이 차단됐다',
  // tests/test_mode3_user_web.mjs(web 모드 각본)가 더 잡는 문구.
  request_ok: '세션 요청 성공', revoked_ok: '폐기 요청 접수' };
// 문서(docs/MODE3_DEMO.md)에 있는 사유 코드 — 전부 ko·en 세 줄(title·cause·action)이 있어야 한다.
const REASONS = ['stale_root', 'stale_registry_root', 'root_too_old', 'revalidate_required', 'predicate_unmet', 'predicate_unavailable', 'factory_constants_unavailable', 'registration_pending', 'bad_signature', 'bad_rp_cert', 'bad_proof', 'expired', 'malformed',
  'bad_r_s', 'bad_arid_s',
  'revoked', 'revoked_session', 'account_disabled', 'needs_consent', 'bad_factory', 'no_code', 'factory_code_mismatch', 'verifier_code_mismatch', 'allow_agent_mismatch', 'no_session', 'not_registered', 'cia_unavailable', 'witness_required', 'internal',
  'user_denied', 'snap_unavailable', 'wallet_error', 'unknown_session',
  'registry_mismatch', 'registry_unpublished', 'registry_slot_unknown', 'user_cred_failed', 'issue_failed', 'bad_idp_proof', 'cred_revoked', 'demo_proof_failed', 'slot_failed',
  'admin_secret_required', 'admin_unauthorized', 'unknown_account', 'invalid_credentials',
  // 2026-10-11 데모 UI 도달 코드(런북 "실패 각본")
  'bad_disclosure', 'disclosure_unsatisfiable', 'predicate_type', 'duplicate_session', 'already_registered', 'register_failed',
  // 2026-10-15 브라우저 전용 사용자 페이지(web 모드) — 금고·증명 워커·RP 릴레이·승인 창
  'locked', 'bad_password', 'zk_assets_unavailable', 'storage_unavailable', 'relay_inactive', 'relay_bad_target', 'relay_bad_calldata', 'relay_gas', 'relay_rate_limited', 'origin_mismatch',
  // 2026-12-20(스펙 §15.3 9부) — 로그인한 적 없는 세션 키의 거절될 거래, 체인이 거절한 세션 끝내기(2026-12-10 의 relay_bad_sig·relay_send_failed 는 없앴다)
  'relay_unknown_session', 'session_end_rejected',
  // 2026-12-24 셀프 피드백 고치기 G3 — 경합 시연(race: true)의 길 하나(n2·n3)에 닿지 못해 내지 않았다(그전에는 chain_unavailable)
  'race_lane_unavailable',
  'chain_unavailable', 'rpc_method_blocked', 'no_factory', 'execute_reverted', 'schema_invalid', 'bad_attr',
  // 2026-10-16 Google(OIDC 래퍼) — IdP 의 토큰 검증 코드와 페이지의 GIS 코드
  'oidc_disabled', 'oidc_invalid', 'oidc_nonce_mismatch', 'oidc_unavailable', 'oidc_required', 'gsi_unavailable', 'gsi_origin',
  // 2026-10-16 최종 리뷰 M5 — 사용자 코어가 IdP 를 부르기 전에 내는 코드
  'uid_mismatch', 'no_pending_registration',
  // Task 12(2026-10-22, 46445df) — IdP 사용자·RP·인증 창 페이지(cia.js 의 가입·세션·1회용 코드·RP 운영자 라우트).
  'login_required', 'signup_failed', 'operator_login_failed', 'bad_code', 'auth_code_required', 'auid_mismatch', 'idp_auth_cancelled', 'idp_auth_bad_wallet', 'bad_rp_key',
  // F-9·M9(2026-10-23) — RP 운영자 라우트(id_taken·bad_name·name_taken), 등록 팝업 수명(timeout·popup_closed·popup_blocked),
  // RP 의 counter 검사(bad_counter), 체인 반영 대기(bound_not_applied·no_pending_bound·bound_wrong_account).
  'id_taken', 'bad_name', 'name_taken', 'timeout', 'popup_closed', 'popup_blocked', 'bad_counter', 'bound_not_applied', 'no_pending_bound', 'bound_wrong_account',
  // 2026-11-06 — /rp 서비스 주소·운영자 인증서 발급(/cia/rp/create·/cia/rp/issue).
  'bad_origin', 'origin_taken', 'origin_name_mismatch', 'unknown_rp', 'rp_not_registered', 'already_issued', 'rp_denied', 'unknown_rp_account', 'oidc_account_mismatch',
  // 2026-11-17 패스키 모드(스펙 2026-11-17-mode3-passkey-mode §5)
  'passkey_wrong_origin', 'passkey_unsupported', 'passkey_prf_unsupported', 'passkey_unstable', 'passkey_cancelled', 'passkey_mismatch', 'passkey_setup_required', 'passkey_already_set', 'passkey_bad_salt', 'session_restore_required',
  // 2026-11-17 설치 없는 패스키 모드(스펙 2026-11-17-mode3-passkey-web, 계획 R-6)
  'passkey_mode',
  // 2026-11-17 설치 없는 패스키 모드 — 정적 서버 RPC 프록시의 형식 사유(docs/MODE3_DEMO.md passkey-web 절)
  'rpc_batch_too_large', 'payload_too_large', 'method_not_allowed', 'not_found',
  // 계정 복구 귀로가 등록 코드가 아닌 결과로 돌아옴(mode3/user/popup.js — 서버 소스 훑기 밖이라 여기 둔다)
  'recover_purpose_mismatch'];

t('langs 는 ko, en', () => assert.deepEqual(S.langs, ['ko', 'en']));
// U6(2026-10-14): login2(두 번째 RP 로그인, unlinkability 시연) 추가 — login 과 use 사이, 7단계→8단계.
// Task 17(B8, 2026-10-23): rp_create(RP 운영자가 IdP 에서 RP 를 만드는 단계) 추가 — approve 앞, 8단계→9단계.
t('steps 는 9개, 키 고유, 순서 rp_create→approve→register→login→login2→use→disclose→revoke→open, 각 언어에 title·hint', () => {
  assert.deepEqual(S.steps.map((s) => s.key), ['rp_create', 'approve', 'register', 'login', 'login2', 'use', 'disclose', 'revoke', 'open']);
  for (const s of S.steps) for (const l of S.langs) { assert.ok(s[l]?.title, `${s.key}.${l}.title`); assert.ok(s[l]?.hint, `${s.key}.${l}.hint`); }
  for (const s of S.steps) assert.ok(Array.isArray(s.where) && s.where.length > 0, `${s.key}.where`);
});
t('판정 문구 ko 는 browser 테스트 needle 과 같다', () => { for (const [k, v] of Object.entries(NEEDLES)) assert.equal(S.verdicts[k]?.ko, v, k); });
t('판정 문구는 전부 en 도 있다', () => { for (const [k, v] of Object.entries(S.verdicts)) assert.ok(v.en, k); });
t('사유 사전은 문서의 코드를 전부 덮고 ko·en 에 title·cause·action 이 있다', () => {
  for (const c of REASONS) {
    const r = S.reasons[c]; assert.ok(r, `reasons.${c} 없음`);
    assert.ok(['rp', 'wallet', 'page', 'aa'].includes(r.where), `${c}.where`);
    for (const l of S.langs) for (const f of ['title', 'cause', 'action']) assert.ok(r[l]?.[f], `${c}.${l}.${f}`);
  }
});
t('지갑 페이지가 RP 로 돌려보내는 사유 리터럴은 전부 reasons 에 있다(리뷰 E-M9, 2026-11-03)', () => {
  const src = fs.readFileSync(new URL('../mode3/wallet.html', import.meta.url), 'utf8');
  const codes = new Set();
  for (const seg of src.matchAll(/reason:[^;\n]*/g)) for (const m of seg[0].matchAll(/'([a-z_]+)'/g)) codes.add(m[1]);
  assert.ok(codes.size >= 10, `리터럴 ${codes.size}개`);
  for (const c of codes) assert.ok(S.reasons[c], `reasons.${c} 없음`);
});
t('ui·terms 항목은 전부 ko·en 이 있고 빈 문자열이 없다', () => {
  for (const [k, v] of Object.entries(S.ui)) for (const l of S.langs) assert.ok(typeof v[l] === 'string' && v[l].length, `ui.${k}.${l}`);
  for (const [k, v] of Object.entries(S.terms)) { for (const l of S.langs) assert.ok(v[l], `terms.${k}.${l}`); assert.ok(v.expert, `terms.${k}.expert`); }
  for (const n of ['PPID', 'AA', 'session', 'root', 'proof', 'disclosure', 'cred', 'tag', 'attr0', 'attr1', 'attr2', 'attr3', 'auid', 'auid_s', 'r_rp']) assert.ok(S.terms[n], `terms.${n}`);
});
t('ui 에 안내 바·토글·공통 버튼 키가 있다', () => {
  for (const k of ['bar_next', 'bar_other_window', 'toggle_lang', 'toggle_expert', 'details', 'working', 'proving', 'confirm_revoke', 'confirm_publish', 'confirm_reset', 'go_wallet', 'go_rp', 'go_rp2', 'go_admin', 'go_account', 'wallet_profile_save_btn', 'wallet_profile_saved', 'wallet_profile_failed', 'wallet_profile_saved_snap_pending']) assert.ok(S.ui[k], k);
});
// 상태 패널(설계 2026-09-25 §2) — 점 라벨·판정 문구. Demo.stack.judge 가 돌려주는 key 는 전부 여기 있어야 한다.
t('ui 에 상태 패널 키가 있다', () => {
  for (const k of ['stack_aa', 'stack_rp', 'stack_wallet', 'stack_chain', 'stack_unknown', 'stack_no_response', 'stack_chain_none', 'stack_root_stale', 'stack_root_warn', 'stack_pending_slots', 'stack_rp_pending', 'stack_rp_inactive', 'stack_wallet_unregistered', 'stack_wallet_cia_down', 'stack_ok', 'stack_panel_title', 'stack_head']) assert.ok(S.ui[k], k);
});
// V10(2026-10-02) 상태 카드의 거울 줄 — 관리자·RP·지갑 페이지가 쓴다.
t('ui 에 거울 상태 줄 키가 있다', () => {
  for (const k of ['admin_mirror_line', 'admin_mirror_unreadable', 'rp_mirror_line', 'wallet_mirror_line']) assert.ok(S.ui[k], k);
});
// 체험 모드(설계 2026-09-25 §3) — 단계마다 말풍선 문구와 대상 요소 id, 그리고 스위치·잠금·완료 문구.
// Task 17(B8, 2026-10-23): account(/account, 302→/user) 제거, idp_user(/user)·idp_rp(/rp, IdP 의 RP 운영자 페이지) 추가.
// rp_admin: RP 관리자 페이지(2026-10-16, 승인 개봉 이동).
const TOUR_PAGES = ['rp', 'rp_admin', 'wallet', 'admin', 'idp_user', 'idp_rp'];
t('steps 에 체험 모드 말풍선 문구(tour)와 대상 요소(target)가 있다', () => {
  for (const s of S.steps) {
    for (const l of S.langs) { assert.ok(s.tour?.[l]?.title, `${s.key}.tour.${l}.title`); assert.ok(s.tour?.[l]?.body, `${s.key}.tour.${l}.body`); }
    assert.ok(s.target && typeof s.target === 'object' && !Array.isArray(s.target), `${s.key}.target 은 객체`);
    const pages = Object.keys(s.target);
    assert.ok(pages.length > 0, `${s.key}.target 이 비었다`);
    for (const p of pages) {
      assert.ok(TOUR_PAGES.includes(p), `${s.key}.target.${p} 는 알 수 없는 페이지`);
      assert.ok(typeof s.target[p] === 'string' && s.target[p].length, `${s.key}.target.${p} 값`);
      // 대상은 그 단계가 일어나는 당사자의 페이지여야 한다 — 없는 곳을 가리키면 말풍선이 뜨지 않는다.
      assert.ok(s.where.includes(p), `${s.key}.target.${p} 가 where 밖`);
    }
  }
});
t('ui 에 체험 모드 키가 있다', () => {
  for (const k of ['tour_on', 'tour_off', 'tour_lock_login', 'tour_lock_register', 'tour_elsewhere', 'tour_done_title', 'tour_done_body', 'tour_next']) assert.ok(S.ui[k], k);
});
// 관리자 "사용자 자격증명 — 활성 목록" 표(2026-10-14 U1). 2026-12-07(스펙 no-rcl): "세션 — 폐기 목록" 표와 세션 표는 없다 — zkIdP 는 세션을 끝내지 않는다(PPID 계정의 endSession).
t('ui 에 관리자 자격증명 키가 있고, 없어진 세션 표(세션 폐기 목록·세션 열)의 키는 없다', () => {
  for (const k of ['admin_creds_title', 'admin_creds_desc', 'admin_creds_empty',
    'admin_col_uid', 'admin_col_slot', 'admin_col_cfu', 'admin_col_issued', 'admin_col_state', 'admin_col_published',
    'admin_state_active', 'admin_state_retired', 'admin_state_disabled', 'admin_state_tampered',
    'admin_pub_yes', 'admin_pub_pending']) assert.ok(S.ui[k], k);
  for (const k of ['admin_revoked_sessions_title', 'admin_revoked_sessions_desc', 'admin_revoked_sessions_empty', 'admin_col_cfs', 'admin_col_chain', 'admin_col_maxh', 'admin_col_revoked_at',
    'admin_col_session', 'admin_col_expiry', 'admin_col_bound']) assert.equal(k in S.ui, false, k);
});
// 2026-12-08(남긴 지적 B13): 영어 문구에 아포스트로피(' ’)를 쓰지 않는다 — 이 브랜치(RCL 제거)가 쓰거나 고친 문구에만 건다.
// 그전부터 있던 영어 문구(스냅·passkey-web 화면 것 포함)에는 아직 아포스트로피가 남아 있어 파일 전체에는 걸지 않는다(규칙이 생기기 전의 문구다).
t('이 브랜치가 쓰거나 고친 영어 문구에 아포스트로피가 없다', () => {
  const en = (o) => Object.entries(o ?? {}).filter(([l]) => /^en(_|$)/.test(l)).flatMap(([l, v]) => (typeof v === 'string' ? [[l, v]] : Object.entries(v).map(([f, x]) => [`${l}.${f}`, x])));
  for (const k of ['relay_gas', 'relay_inactive', 'sync_unstable', 'session_end_rejected', 'session_end_unknown', 'session_end_failed', 'session_end_timeout', 'session_no_origin', 'session_no_account', 'relay_unknown_session', 'relay_bad_calldata', 'stale_credential', 'cred_changed', 'revalidate_required', 'mirror_lag']) {
    assert.ok(S.reasons[k], k);
    for (const [where, v] of en(S.reasons[k])) assert.equal(/['’]/.test(v), false, `reasons.${k}.${where} 에 아포스트로피: ${v}`);
  }
  for (const k of ['wallet_session_end_chain_unavailable', 'wallet_session_end_unconfirmed', 'wallet_session_end_unreachable', 'user_proof_old_format', 'rp_tx_content_session_end',
    'tx_rejected_bounded', 'tx_rejected_bounded_plain', 'tx_rejected_expired', 'tx_rejected_expired_plain', 'tx_rejected_unchanged', 'tx_status_rejected', 'user_tx_rejected',
    // 2026-12-20(9부 M6·M7): 세 사유 밖의 체인 거절 문장·끝내기 거절
    'tx_rejected_chain', 'tx_rejected_chain_action', 'tx_revert_InvalidProof', 'tx_revert_BadSignature', 'tx_revert_NonceMismatch', 'tx_revert_WrongWallet', 'tx_revert_UntrustedKeys', 'tx_revert_BadAllowAgent',
    'tx_revert_RootTooOld', 'tx_revert_TooFarExpiry', 'tx_revert_SessionAlreadyEnded', 'tx_revert_SessionAlreadyEnded_plain', 'tx_revert_named', 'tx_revert_unknown',
    'wallet_session_end_rejected_svc', 'wallet_session_end_rejected_unchanged',
    'wallet_session_end_stays', 'wallet_session_ended_state', 'wallet_session_expiry', 'tx_rejected_stale_title', 'tx_rejected_stale', 'tx_rejected_stale_action', 'user_tx_registry_wait', 'user_tx_reproving',
    'user_attr_saving', 'user_attr_saving_plain', 'user_attr_saved_mirror_lag', 'user_attr_saved_not_applied', 'user_attr_saved_not_applied_local', 'user_attr_state_pending']) {
    assert.ok(S.ui[k], k);
    for (const [where, v] of en(S.ui[k])) assert.equal(/['’]/.test(v), false, `ui.${k}.${where} 에 아포스트로피: ${v}`);
  }
});
// 2026-12-20(9부 검토 B M13 → 판정 N13·N17): 9부와 그 검토가 쓰거나 고친 키는 ko·en 이 모두 비어 있지 않다(en 이 빠지면 위의 아포스트로피 사례가 빈 값을 그냥 지나간다).
// 그리고 계정 컨트랙트(Mode3Wallet.sol)의 오류 이름마다 문장이 있다 — 세 사유(SessionBounded·Expired·StaleRegistryRoot)는 그 사유 문장, 나머지는 tx_revert_<이름>.
// 나중에 오류가 늘면 이름만 보이는 tx_revert_named 로 조용히 떨어지지 않게 여기서 실패한다
t('9부·그 검토의 문구 키에 ko·en 이 있고(영어에 아포스트로피 없음), 계정 컨트랙트의 오류 이름마다 문장이 있다', () => {
  const uiKeys = ['tx_rejected_chain', 'tx_rejected_chain_action', 'tx_revert_named', 'tx_revert_unknown', 'tx_status_rejected', 'tx_status_rejected_unnamed', 'tx_revert_RootTooOld_action', 'tx_revert_UntrustedKeys_action',
    'wallet_session_end_rejected_svc', 'wallet_session_end_rejected_unchanged', 'wallet_session_end_rejected_alive', 'wallet_session_end_rejected_unread', 'wallet_session_end_rejected_unseen_svc', 'wallet_session_end_rejected_unseen',
    'wallet_session_end_chain_unavailable', 'wallet_session_end_unconfirmed'];
  for (const k of Object.keys(S.ui).filter((x) => x.startsWith('tx_revert_'))) if (!uiKeys.includes(k)) uiKeys.push(k);
  for (const k of uiKeys) {
    const o = S.ui[k]; assert.ok(o, k);
    for (const l of ['ko', 'en']) assert.ok(typeof o[l] === 'string' && o[l].trim() !== '', `ui.${k}.${l} 가 비었다`);
    for (const [l, v] of Object.entries(o)) if (/^en(_|$)/.test(l)) assert.equal(/['’]/.test(v), false, `ui.${k}.${l} 에 아포스트로피: ${v}`);
  }
  // 판정 Q15(2026-12-20): 래퍼 변형을 더하거나 고친 사유 — 래퍼 변형이 비지 않고 그 영어에 아포스트로피가 없다(래퍼가 아닌 화면의 원문은 이번에 손대지 않았다)
  for (const k of ['relay_bad_target', 'relay_inactive', 'relay_unavailable', 'session_end_unknown']) {
    const R = S.reasons[k]; assert.ok(R?.ko_wr && R?.en_wr, `${k} 에 래퍼 변형이 없다`);
    for (const l of ['ko_wr', 'en_wr']) for (const f of ['title', 'cause', 'action']) assert.ok(typeof R[l][f] === 'string' && R[l][f].trim() !== '', `reasons.${k}.${l}.${f} 가 비었다`);
    for (const v of Object.values(R.en_wr)) assert.equal(/['’]/.test(v), false, `reasons.${k}.en_wr 에 아포스트로피: ${v}`);
  }
  for (const k of ['relay_unknown_session', 'relay_bad_calldata', 'relay_rate_limited', 'relay_gas', 'session_end_rejected', 'session_end_timeout']) {
    const R = S.reasons[k]; assert.ok(R, k);
    for (const l of ['ko', 'en']) for (const f of ['title', 'cause', 'action']) assert.ok(typeof R[l]?.[f] === 'string' && R[l][f].trim() !== '', `reasons.${k}.${l}.${f} 가 비었다`);
    for (const l of ['ko_wr', 'en_wr']) if (R[l]) for (const f of ['title', 'cause', 'action']) assert.ok(typeof R[l][f] === 'string' && R[l][f].trim() !== '', `reasons.${k}.${l}.${f} 가 비었다`);
    for (const l of ['en', 'en_wr']) for (const v of Object.values(R[l] ?? {})) assert.equal(/['’]/.test(v), false, `reasons.${k}.${l} 에 아포스트로피: ${v}`);
  }
  // 사용자 화면(래퍼 변형)에 "RP"·"릴레이" 가 보이지 않는다(판정 N13 — B M5): 승인 창이 이 사유를 서비스 화면에 그대로 넘긴다
  for (const k of ['relay_bad_calldata', 'relay_rate_limited']) {
    assert.ok(S.reasons[k].ko_wr && S.reasons[k].en_wr, `${k} 에 래퍼 변형이 없다`);
    assert.equal(/RP|릴레이/.test(Object.values(S.reasons[k].ko_wr).join(' ')), false, `${k}.ko_wr 에 RP·릴레이`);
    assert.equal(/\bRP\b|relay\b/i.test(Object.values(S.reasons[k].en_wr).join(' ').replace(/relays/g, '')), false, `${k}.en_wr 에 RP·relay`);
  }
  // 2026-12-20(9부 셀프 피드백 2차 — 검토 B M-10 → 판정 Q15): 같은 검사를 중계·세션 끝내기의 사유 전부(relay_*·session_end_*·session_no_*)로 — 화면이 실제로 내는 문장(reasonText,
  // 래퍼·사용자 화면 rp·wallet)으로 본다. 원문의 RP 는 사용자 화면에서 "서비스" 로 바뀌므로 남는 것은 "릴레이"·relay 다
  {
    const save = { w: S.wrapper, p: S.page }, hits = [];
    try {
      S.wrapper = true;
      for (const page of ['rp', 'wallet']) {
        S.page = page;
        for (const k of Object.keys(S.reasons).filter((x) => /^(relay_|session_end_|session_no_)/.test(x))) {
          const ko = Object.values(S.reasonText(S.reasons[k], 'ko')).join(' '), en = Object.values(S.reasonText(S.reasons[k], 'en')).join(' ');
          if (/\bRP\b|릴레이/.test(ko)) hits.push(`${k}.ko(${page}): ${ko}`);
          if (/\bRP\b|relay\b/i.test(en.replace(/relays/g, ''))) hits.push(`${k}.en(${page}): ${en}`);
        }
      }
    } finally { S.wrapper = save.w; S.page = save.p; }
    assert.deepEqual(hits, [], `사용자 화면의 중계·끝내기 사유에 RP·릴레이:\n${hits.join('\n')}`);
  }
  const sol = fs.readFileSync(new URL('../contracts/Mode3Wallet.sol', import.meta.url), 'utf8');
  const errors = [...sol.matchAll(/^\s*error\s+([A-Za-z0-9_]+)\s*\(/gm)].map((m) => m[1]);
  assert.ok(errors.length >= 13, `오류 이름을 읽지 못했다: ${errors.join(',')}`);
  const reasonSentence = { SessionBounded: ['tx_rejected_bounded', 'tx_rejected_bounded_plain'], Expired: ['tx_rejected_expired', 'tx_rejected_expired_plain'], StaleRegistryRoot: ['tx_rejected_stale'] };
  for (const name of errors) {
    const keys = reasonSentence[name] ?? [`tx_revert_${name}`];
    for (const k of keys) for (const l of ['ko', 'en']) assert.ok(typeof S.ui[k]?.[l] === 'string' && S.ui[k][l].trim() !== '', `계정의 오류 ${name} 에 문장 ${k}.${l} 이 없다`);
  }
  // 2026-12-20(판정 Q19 — 검토 B M-11): 반대쪽 — tx_revert_<X>·tx_revert_<X>_action 의 X 는 계정의 오류 이름이다(오타 키는 화면이 고르지 않아 조용히 안 쓰이는 문장이 된다).
  // 이름이 아닌 키: named(이름만 보이는 문장)·unknown(이름 모름)·SessionAlreadyEnded_plain(nonce 없는 끝남)
  const notNames = new Set(['named', 'unknown', 'SessionAlreadyEnded_plain']);
  const strays = Object.keys(S.ui).map((k) => /^tx_revert_(.+?)(_action)?$/.exec(k)).filter(Boolean).map((m) => m[1]).filter((x) => !notNames.has(x) && !errors.includes(x));
  assert.deepEqual(strays, [], `계정의 오류 이름이 아닌 tx_revert_ 키: ${strays.join(', ')}`);
});
// 2026-12-20(9부 셀프 피드백 2차 — 판정 Q10·Q13·Q14·Q16): 문장이 뜨는 모든 갈래에서 참인 꼴
t('9부 2차 문구: 다시 누르기 셋은 결과 칸이 끝났다고 알린다(추정 아님)·래퍼 할 일은 어느 화면에서든 참·서비스가 모르는 세션 키는 로그인돼 있든 아니든 참·이름 없는 확인 못 함', () => {
  const save = { w: S.wrapper, p: S.page };
  try {
    S.wrapper = true; S.page = 'wallet';
    const ui = (k, l) => S.text(S.ui[k], l), rs = (k, l) => S.reasonText(S.reasons[k], l);
    for (const [k, get] of [['wallet_session_end_chain_unavailable', (l) => ui('wallet_session_end_chain_unavailable', l)], ['wallet_session_end_unconfirmed', (l) => ui('wallet_session_end_unconfirmed', l)], ['session_end_timeout.action', (l) => rs('session_end_timeout', l).action]]) {
      assert.ok(get('ko').endsWith('계정이 그 끝내기 거래를 거절하고, 결과 칸이 이 세션이 이미 끝났다고 알립니다.') || get('ko').endsWith('계정이 다시 보낸 끝내기 거래를 거절하고, 결과 칸이 이 세션이 이미 끝났다고 알립니다.'), `${k}.ko: ${get('ko')}`);
      assert.ok(get('en').endsWith('and the result box says the session already ended.'), `${k}.en: ${get('en')}`);
      assert.equal(/보입니다|it shows/.test(get('ko') + get('en')), false, `${k}: 추정으로 읽히는 꼬리`);
    }
    assert.deepEqual([rs('relay_bad_calldata', 'ko').action, rs('relay_bad_calldata', 'en').action], ['같은 버튼으로 다시 보내세요.', 'Send again with the same button.'], 'relay_bad_calldata 래퍼 할 일(Q14) — /user 에서도 참');
    assert.ok(rs('relay_gas', 'ko').action.startsWith('잠시 뒤 다시 보내세요(보낼 데이터가 크면 줄여서).') && /with less data/.test(rs('relay_gas', 'en').action), `relay_gas 래퍼 할 일(Q14): ${JSON.stringify([rs('relay_gas', 'ko').action, rs('relay_gas', 'en').action])}`);
    assert.ok(ui('wallet_session_end_rejected_alive', 'ko').endsWith('되풀이되면 계정을 폐기해 막을 수 있습니다.') && ui('wallet_session_end_rejected_alive', 'en').endsWith('If it repeats, revoking the account blocks it.'), 'wallet_session_end_rejected_alive 꼬리(Q14)');
    // Q16: 서비스 화면이 로그인돼 있지 않은 갈래(새로 고친 탭 — 서비스가 그 세션을 모른다)에서도 참 — 로그아웃은 "로그인돼 있으면" 의 조건 아래에만
    const us = rs('relay_unknown_session', 'ko').action, use = rs('relay_unknown_session', 'en').action;
    assert.ok(/^서비스 화면에서 다시 로그인한 뒤 다시 보내세요/.test(us) && /로그인된 채이면 먼저 맨 위의 "로그아웃"/.test(us), `relay_unknown_session.ko_wr.action: ${us}`);
    assert.ok(/^Sign in on the service page again, then send again/.test(use) && /if the service page still shows you as signed in, press "Log out" at the top first/.test(use), `relay_unknown_session.en_wr.action: ${use}`);
    // Q10: 확인하지 못한 끝내기의 이름 자리에 날 것의 unknown 이 오지 않게 — 이름 없는 문장이 따로 있다
    assert.ok(ui('wallet_session_end_rejected_unseen_unnamed', 'ko') === '서비스는 끝내기 거래를 계정이 거절했다고 답했지만(되돌림 이름은 모름), 이 브라우저는 체인에서 그 거래를 확인하지 못했습니다.', 'unseen_unnamed.ko');
    assert.ok(ui('wallet_session_end_rejected_unseen_unnamed', 'en') === 'The service answered that the account rejected the session end transaction (revert name unknown), but this browser could not confirm that transaction on the chain.', 'unseen_unnamed.en');
    // Q15: relay_bad_target 의 래퍼 변형
    // 2026-12-21(사용자 결정 ③): 이 서비스의 배포된 남의 계정은 이 사유가 아니다(보내서 그 계정이 거절한다) — 문장은 "그 밖" 과 "거절되지 않을 거래" 만 말한다
    assert.deepEqual(Object.values(rs('relay_bad_target', 'ko')), ['서비스가 받는 주소를 받지 않았습니다', '보낼 주소가 이 세션의 계정 주소가 아니고, 보내면 거절될 이 서비스의 다른 계정도 아닙니다(일반 주소·다른 컨트랙트·아직 만들어지지 않은 계정 주소) — 보내지 않았습니다.', '이 서비스에 로그인한 세션으로 다시 보내세요 — 되풀이되면 서비스 화면 맨 위의 "로그아웃" 을 누른 뒤 다시 로그인하세요.']);
    for (const l of ['ko', 'en']) assert.equal(/calldata 의 PPID 로 이 서비스가 계산한 계정 주소와 다릅니다|differs from the account address this service computes/.test(Object.values(rs('relay_bad_target', l)).join(' ')), false, `relay_bad_target(${l}) 이 옛 뜻(PPID 의 주소와 다르면 모두)을 말한다`);
  } finally { S.wrapper = save.w; S.page = save.p; }
});
// 2026-12-07(스펙 no-rcl §8): 세션 끝내기는 확인 창 → 패스키 → 체인 기록이다 — Google 을 말하지 않고, 서비스의 사유와 결과 문구가 ko·en 에 있다(영어에 아포스트로피 없음).
t('세션 끝내기 문구: 확인 창은 되돌릴 수 없다고 말하고 Google 을 말하지 않는다; 진행·결과·사유가 ko·en 에 있다; 폐기 목록·Google 왕복 문구가 없다', () => {
  const ui = S.ui, R = S.reasons;
  assert.equal(ui.confirm_end_session.ko, '{svc} 세션을 끝냅니다. 되돌릴 수 없습니다 — 다시 쓰려면 새로 로그인합니다.');
  for (const l of ['ko', 'en']) assert.equal(/Google/.test(S.text(ui.confirm_end_session, l)), false, l);
  for (const k of ['wallet_session_end_passkey', 'wallet_session_end_chain', 'wallet_session_end_summary', 'wallet_session_end_tx', 'wallet_session_end_unreachable', 'wallet_session_end_unconfirmed', 'wallet_session_end_chain_unavailable', 'wallet_session_ended_svc']) { assert.ok(ui[k]?.ko, k); assert.ok(ui[k]?.en, k); assert.equal(/['’]/.test(ui[k].en), false, `${k}.en 에 아포스트로피`); }
  assert.equal(ui.wallet_session_end_passkey.ko, '패스키를 확인하는 중…'); assert.equal(ui.wallet_session_end_chain.ko, '체인에 기록하는 중…');
  assert.equal(ui.wallet_session_end_summary.ko, '계정이 이 세션 키의 거래를 더 받지 않습니다.');
  assert.equal(ui.wallet_session_end_unreachable.ko, '서비스에 닿지 않아 끝내지 못했습니다 — 세션은 그대로입니다. 다시 시도하거나, 급하면 계정을 폐기합니다.');
  for (const k of ['session_end_rejected', 'session_end_unknown', 'session_end_failed', 'session_end_timeout', 'session_no_origin', 'session_no_account']) for (const l of ['ko', 'en']) for (const f of ['title', 'cause', 'action']) { assert.ok(R[k]?.[l]?.[f], `${k}.${l}.${f}`); if (l === 'en') assert.equal(/['’]/.test(R[k].en[f]), false, `${k}.en.${f} 에 아포스트로피`); }
  assert.match(R.session_no_origin.ko.cause, /서비스 주소가 없어/); assert.match(R.session_no_origin.ko.action, /계정 폐기/);
  assert.match(R.session_no_account.ko.cause, /계정 주소를 알 수 없어/); assert.match(R.session_no_account.ko.action, /계정 폐기/);
  for (const k of ['wallet_session_revoked_now', 'user_trip_end_title', 'flow_rp_root', 'user_pub_s_revRoot', 'user_pub_s_counter']) assert.equal(k in ui, false, k);
  assert.equal('ko_wr' in ui.wallet_session_revoked, false, '래퍼 화면은 그 문구를 쓰지 않는다');
  // 래퍼 화면에 보이는 문구에는 폐기 목록·폐기 체인이 없다(남은 것은 스냅·에이전트 화면의 문구다)
  S.wrapper = true;
  try { for (const k of ['wallet_mirror_line', 'admin_mirror_line', 'admin_mirror_line_same', 'confirm_publish', 'confirm_relay', 'admin_rcl_title', 'admin_rcl_desc', 'flow_rp_c4', 'user_flow_s_sync_m', 'admin_state_title', 'account_note']) for (const l of ['ko', 'en']) assert.equal(/폐기 목록|폐기 체인|revocation (list|chain|root)/i.test(S.text(ui[k], l)), false, `${k}.${l}: ${S.text(ui[k], l)}`); }
  finally { S.wrapper = false; }
  assert.match(R.revoked_session.ko.title, /끝났습니다/); assert.equal(/폐기 목록/.test(JSON.stringify(R.revoked_session)), false);
});
// 2026-12-10(스펙 §15.5): 끝낸·만료된 세션은 화면이 먼저 알리지 않고 거래의 거절로 안다 — 거절 문장(사유 둘, nonce·블록을 모를 때의 문장), 띠의 문장, 세션 카드의 "끝냄",
// 중계의 새 사유가 ko·en 에 있고, 사용자 페이지의 세션 카드에 "만료" 가 없으며, 쓰지 않게 된 키가 없다.
t('거래 거절 문구(§15.5): 사유 문장·결과 제목·상태 칸·승인 창 줄·세션 카드 "끝냄"·띠가 ko·en 에 있고, 래퍼 세션 카드에 "만료" 가 없다', () => {
  const ui = S.ui, R = S.reasons;
  assert.equal(S.verdicts.tx_rejected?.ko, '거래가 거절됐습니다'); assert.ok(S.verdicts.tx_rejected?.en);
  assert.equal(ui.tx_rejected_bounded.ko, '계정이 이 세션 키의 거래를 받지 않았습니다 — 이 세션 키의 끝내기가 계정에 적혀 있습니다(c = {n}). 이 세션 키의 거래는 nonce {n} 부터 받지 않습니다.');   // 2026-12-24 고치기 F6: c 는 끝낸 순간의 nonce 가 아니다
  assert.equal(ui.tx_rejected_expired.ko, '계정이 거래를 받지 않았습니다 — 이 세션의 유효 블록({h})이 지났습니다.');
  for (const k of ['tx_rejected_bounded', 'tx_rejected_bounded_plain', 'tx_rejected_expired', 'tx_rejected_expired_plain', 'tx_rejected_unchanged', 'tx_status_rejected', 'user_tx_rejected', 'wallet_session_end_stays', 'wallet_session_ended_state']) for (const l of ['ko', 'en']) assert.ok(ui[k]?.[l], `${k}.${l}`);
  for (const k of ['tx_rejected_bounded_plain', 'tx_rejected_expired_plain']) assert.equal(/\{[nh]\}/.test(ui[k].ko + ui[k].en), false, k);
  assert.equal(ui.wallet_session_end_stays.ko, '이 세션은 목록에 남아 있다가, 거래가 거절되거나 같은 서비스에 새로 로그인하면 사라집니다.');
  assert.equal(ui.wallet_session_ended_state.ko, '끝냄 — 체인에 기록됨(c = {n})');   // 2026-12-24 고치기 F11: {n} 은 계정에 적힌 c 다
  assert.equal(ui.wallet_session_ended_state.en, 'Ended — recorded on the chain (c = {n})');
  assert.equal(S.text(ui.tx_status_rejected, 'ko').replace('{why}', 'SessionBounded'), '거절됨(SessionBounded)');
  for (const k of ['relay_unknown_session']) { assert.equal(R[k]?.where, 'rp', k); assert.match(R[k].ko.cause, /그대로/, `${k}: 무엇이 그대로인지`); }
  // 2026-12-20(9부): 없앤 사유는 사전에도 없다 — 중계가 더는 내지 않는다
  for (const k of ['relay_bad_sig', 'relay_send_failed', 'relay_bad_proof', 'session_end_bad_sig']) assert.equal(k in R, false, `없앤 사유 ${k} 가 사전에 남았다`);
  assert.equal('wallet_session_expired' in ui, false, '쓰지 않는 "만료됨" 문구가 남았다');
  const save = { w: S.wrapper, p: S.page };
  try {
    S.wrapper = true; S.page = 'wallet';
    for (const k of ['wallet_session_ended_state', 'wallet_session_end_stays']) for (const l of ['ko', 'en']) assert.equal(/만료|xpir/.test(S.text(ui[k], l)), false, `${k}.${l}: ${S.text(ui[k], l)}`);
  } finally { S.wrapper = save.w; S.page = save.p; }
});
// 2026-12-11(스펙 attr-save-retires-credential §7·D11): 속성 저장이 옛 자격증명을 등록부에서 내린다 — 거절 문장(셋째 사유)·저장 문장·승인 창 진행 줄의 글자 그대로(ko·en·래퍼 변형),
// 그리고 어느 화면도 세션이 끝났다·끝난다고 미리 말하지 않는다: 서비스 화면의 세션 띠 문구·/user 세션 상자의 유효 블록 줄 문구가 사전에 없다.
t('속성 저장·셋째 거절 사유 문구(§7)가 글자 그대로이고 래퍼 화면에서도 같다; 세션 띠·유효 블록 줄 문구가 없다(D11)', () => {
  const ui = S.ui, R = S.reasons;
  const want = {
    tx_rejected_stale_title: ['계정이 거래를 받지 않았습니다', 'The account did not accept the transaction'],
    tx_rejected_stale: ['이 세션을 만든 자격증명이 등록부에 없습니다 — 그 뒤 속성을 바꿔 저장했거나, 계정이 폐기됐거나, 다른 기기의 로그인이 자격증명을 바꿨습니다.', 'The credential this session was made with is no longer in the registry — the attributes were changed and saved after that, the account was revoked, or a sign-in on another device replaced the credential.'],
    // 2026-12-18(사용자 지시 — 로그아웃 버튼 전에는 로그인 유지): 거절된 뒤에도 서비스 화면은 로그인 그대로 — 할 일은 "로그아웃" → 다시 로그인
    tx_rejected_stale_action: ['서비스 화면 맨 위의 "로그아웃" 을 누른 뒤 다시 로그인하면 지금의 속성으로 새 세션을 만듭니다.', 'Press "Log out" at the top of the service page and sign in again to open a new session with the current attributes.'],
    tx_rejected_relogin: ['다시 하려면 서비스 화면 맨 위의 "로그아웃" 을 누른 뒤 다시 로그인하세요 — 새 세션을 만듭니다.', 'To try again, press "Log out" at the top of the service page and sign in again — a new session is opened.'],
    user_tx_registry_wait: ['등록부 반영을 기다리는 중…', 'Waiting for the registry update to arrive…'],
    user_attr_saving: ['저장하는 중… 등록부에 반영하는 중…', 'Saving… updating the registry…'],
    user_attr_saved: ['저장했습니다', 'Saved'],
    user_attr_saved_mirror_lag: ['응용 체인 반영이 늦습니다 — 잠시 뒤부터 적용됩니다.', 'The application chain is slow to pick it up — it takes effect shortly.'],
    user_attr_state_pending: ['저장됨 — 다음 로그인부터 새 속성으로', 'Saved — your next sign-in uses the new attributes'],
  };
  const save = { w: S.wrapper, p: S.page };
  try {
    for (const [wr, page] of [[false, null], [true, 'rp'], [true, 'wallet']]) {
      S.wrapper = wr; S.page = page;
      for (const [k, [ko, en]] of Object.entries(want)) { assert.equal(S.text(ui[k], 'ko'), ko, `${k}.ko (wrapper=${wr}, ${page})`); assert.equal(S.text(ui[k], 'en'), en, `${k}.en (wrapper=${wr}, ${page})`); }
      const rc = S.reasonText(R.stale_credential, 'ko'); assert.deepEqual([rc.title, rc.cause, rc.action], [want.tx_rejected_stale_title[0], want.tx_rejected_stale[0], want.tx_rejected_stale_action[0]]);
      // 저장 문장은 세션을 말하지 않는다(D11)
      for (const k of ['user_attr_saved', 'user_attr_saving', 'user_attr_saving_plain', 'user_attr_saved_mirror_lag', 'user_attr_saved_not_applied', 'user_attr_saved_not_applied_local', 'user_attr_state_pending', 'user_attr_saved_same']) for (const l of ['ko', 'en']) assert.equal(/세션|만료|session|expir/i.test(S.text(ui[k], l)), false, `${k}.${l}: ${S.text(ui[k], l)}`);
    }
  } finally { S.wrapper = save.w; S.page = save.p; }
  // 없어진 띠·안내 문구(서비스 화면의 #sessionBar, 닫힌 로그인 안내, /user 세션 상자의 남은 블록 줄)
  for (const k of ['rp_session_bar_title', 'rp_session_bar_ended', 'rp_session_bar_btn', 'rp_session_bar_title_recheck', 'rp_session_bar_btn_recheck', 'rp_session_bar_expired', 'rp_session_bar_user_ended',
    'rp_session_bar_revoked', 'rp_session_bar_gone', 'rp_session_stale', 'rp_stale_relogin_btn', 'rp_session_ended_title', 'rp_session_ended', 'wallet_session_expires_left', 'wallet_session_expires_until']) assert.equal(k in ui, false, `남은 띠·안내 문구: ${k}`);
  assert.equal('ko_wr' in ui.wallet_session_expiry, false, '래퍼 세션 상자에는 유효 블록 줄이 없다');
  assert.equal(R.stale_credential?.where, 'wallet');
});
// 2026-12-12(후속 — 등록부가 바뀌어 거절된 입금·구매를 승인 창으로 다시 확인): 서비스 화면의 진행·차단 안내, 승인 창의 제목·진행·결과 줄, 새 사유 둘(그사이 또 바뀜·옛 세션),
// 래퍼 화면의 revoked 문장(셋째 거절 사유와 같은 문장)이 글자 그대로이고 래퍼 화면(rp·wallet)에서도 같다. 세션이 끝났다·끝난다·만료를 말하지 않는다(D11). 영어에 아포스트로피 없음.
t('다시 확인(후속) 문구가 글자 그대로이고 래퍼 화면에서도 같다 — 세션·만료를 말하지 않는다', () => {
  const ui = S.ui, R = S.reasons;
  const want = {
    rp_recheck_in_popup: ['등록부가 바뀌어 승인 창에서 다시 확인하는 중입니다 — 패스키로 확인하면 이어서 처리합니다', 'The registry changed — confirming again in the approval window; confirm with your passkey and the request continues'],
    rp_recheck_blocked: ['등록부가 바뀌어 패스키로 한 번 다시 확인해야 하는데, 브라우저가 승인 창을 막았습니다. 버튼을 다시 누르면 승인 창부터 엽니다.', 'The registry changed, so one passkey confirmation is needed, but the browser blocked the approval window. Press the button again and the approval window opens first.'],
    // 2026-12-14(셀프 피드백 3 F4·F5): 처음 줄은 패스키를 말하지 않는다(내려간 자격증명은 패스키 없이 끝난다) — 패스키 줄은 묻기 직전에. 캐시한 증명을 쓰면 "다시 만들었습니다" 가 아니다
    user_revalidate_checking: ['등록부가 바뀌어 다시 확인하는 중…', 'The registry changed — confirming again…'],
    user_revalidating: ['등록부가 바뀌어 다시 확인하는 중… 패스키로 확인하면 증명을 서비스에 넘깁니다(증명을 새로 만들면 수 초 걸립니다).', 'The registry changed — confirming again… Confirm with your passkey and the proof goes to the service (making a new proof takes a few seconds).'],
    user_revalidate_done: ['증명을 다시 만들었습니다 — 서비스에 넘기고 창을 닫습니다.', 'The proof was made again — handing it to the service and closing this window.'],
    user_revalidate_done_cached: ['이미 만든 증명을 그대로 씁니다 — 서비스에 넘기고 창을 닫습니다.', 'Reusing the proof already made — handing it to the service and closing this window.'],
    // 다시 확인 길에서 승인 창을 닫았을 때(F5) — popup_closed 의 래퍼 문장은 Google 로그인을 말해 이 길에서는 거짓이었다
    rp_recheck_closed: ['승인 창이 닫혔습니다 — 다시 확인을 마치지 못해 요청은 보내지 않았습니다. 잔액은 그대로입니다. 다시 누르면 다시 확인합니다.', 'The approval window was closed — the confirmation did not finish, so the request was not sent. The balance is unchanged. Press again to confirm again.'],
    // fix round 1(M-4·M-3): 창부터 연 누름도 막혔을 때, 서비스가 다시 확인에 답하지 않을 때
    rp_recheck_blocked_site: ['등록부가 바뀌어 패스키로 한 번 다시 확인해야 하는데, 브라우저가 이 사이트의 팝업을 막고 있습니다. 이 사이트의 팝업을 허용한 뒤 버튼을 다시 누르세요.', 'The registry changed, so one passkey confirmation is needed, but the browser is blocking pop-ups for this site. Allow pop-ups for this site, then press the button again.'],
    rp_recheck_unreachable: ['서비스 서버에 닿지 못했습니다 — 다시 확인을 마치지 못해 요청은 보내지 않았습니다. 잔액은 그대로입니다. 잠시 뒤 다시 누르세요.', 'Could not reach the service — the confirmation did not finish, so the request was not sent. The balance is unchanged. Press again in a moment.'],
    user_revalidate_failed: ['다시 확인하지 못했습니다 — 까닭은 서비스 화면에 보입니다. 창을 닫습니다.', 'Could not confirm again — the service page shows why. Closing this window.'],
  };
  const reasons = {
    registry_changed_again: { ko: ['등록부가 그사이 다시 바뀌었습니다', '다시 확인하는 사이에 등록부가 또 바뀌어 요청을 처리하지 못했습니다 — 잔액은 그대로입니다.', '다시 누르세요.'], en: ['The registry changed again in the meantime', 'The registry changed again while confirming, so the request was not processed — the balance is unchanged.', 'Press again.'] },
    login_predicate_missing: { ko: ['다시 로그인해야 합니다', '이 세션은 로그인 때 증명한 조건을 기억하지 않는 예전 방식으로 만들어져, 같은 조건으로 다시 확인할 수 없습니다.', '다시 로그인하세요.'], en: ['Sign in again', 'This session was made the old way and does not keep the conditions proven at sign-in, so it cannot be confirmed again with the same conditions.', 'Sign in again.'] },
  };
  const revokedWr = { ko: ['자격증명을 더 쓸 수 없습니다', '이 세션을 만든 자격증명이 등록부에 없습니다 — 그 뒤 속성을 바꿔 저장했거나, 계정이 폐기됐거나, 다른 기기의 로그인이 자격증명을 바꿨습니다.', '서비스 화면 맨 위의 "로그아웃" 을 누른 뒤 다시 로그인하면 지금의 속성으로 새 세션을 만듭니다.'],
    en: ['The credential can no longer be used', 'The credential this session was made with is no longer in the registry — the attributes were changed and saved after that, the account was revoked, or a sign-in on another device replaced the credential.', 'Press "Log out" at the top of the service page and sign in again to open a new session with the current attributes.'] };
  assert.equal(R.registry_changed_again?.where, 'rp'); assert.equal(R.login_predicate_missing?.where, 'wallet');
  assert.equal(JSON.stringify(ui).includes('다시 확인했습니다 — 창을 닫습니다'), false, '서비스가 판정하기 전에 "다시 확인했습니다" 라고 말하던 줄이 남았다(fix round 1 M-7)');
  const save = { w: S.wrapper, p: S.page, n: S.noSnap };
  try {
    for (const [wr, page] of [[false, null], [true, 'rp'], [true, 'wallet']]) {
      S.wrapper = wr; S.page = page; S.noSnap = wr;
      for (const [k, [ko, en]] of Object.entries(want)) {
        assert.equal(S.text(ui[k], 'ko'), ko, `${k}.ko (wrapper=${wr}, ${page})`); assert.equal(S.text(ui[k], 'en'), en, `${k}.en (wrapper=${wr}, ${page})`);
        for (const l of ['ko', 'en']) assert.equal(/세션|만료|끝났|끝납|session|expir|ended/i.test(S.text(ui[k], l)), false, `${k}.${l}: ${S.text(ui[k], l)}`);
      }
      // 2026-12-18: 래퍼 화면의 login_predicate_missing 은 할 일이 "로그아웃" 부터(거절 뒤에도 로그인 그대로)
      for (const [k, v] of Object.entries(reasons)) for (const l of ['ko', 'en']) { const r = S.reasonText(R[k], l), want = wr && k === 'login_predicate_missing' ? [v[l][0], v[l][1], l === 'ko' ? '서비스 화면 맨 위의 "로그아웃" 을 누른 뒤 다시 로그인하세요.' : 'Press "Log out" at the top of the service page and sign in again.'] : v[l]; assert.deepEqual([r.title, r.cause, r.action], want, `${k}.${l} (wrapper=${wr}, ${page})`); }
      for (const l of ['ko', 'en']) { const r = S.reasonText(R.registry_changed_again, l); assert.equal(/세션|만료|로그인|session|expir|sign in|log in/i.test(Object.values(r).join(' ')), false, `registry_changed_again.${l}: ${JSON.stringify(r)}`); }
      if (wr) for (const l of ['ko', 'en']) { const r = S.reasonText(R.revoked, l); assert.deepEqual([r.title, r.cause, r.action], revokedWr[l], `revoked.${l} (래퍼 ${page})`); }
    }
    // 승인 창의 제목: 래퍼 화면은 "다시 확인"(세션 재검증이 아니다), 다른 방식은 그대로
    S.wrapper = true; S.page = 'wallet'; S.noSnap = true;
    assert.equal(S.text(ui.user_auth_revalidate_title, 'ko'), '{service} — 다시 확인'); assert.equal(S.text(ui.user_auth_revalidate_title, 'en'), '{service} — confirm again');
    S.wrapper = false; S.page = null; S.noSnap = false;
    assert.equal(S.text(ui.user_auth_revalidate_title, 'ko'), '{service} — 세션 재검증');
  } finally { S.wrapper = save.w; S.page = save.p; S.noSnap = save.n; }
  const en = (o) => Object.entries(o ?? {}).filter(([l]) => /^en(_|$)/.test(l)).flatMap(([l, v]) => (typeof v === 'string' ? [[l, v]] : Object.entries(v).map(([f, x]) => [`${l}.${f}`, x])));
  for (const o of [...Object.keys(want).map((k) => ui[k]), ui.user_auth_revalidate_title, R.registry_changed_again, R.login_predicate_missing, { en_wr: R.revoked.en_wr }]) for (const [where, v] of en(o)) assert.equal(/['’]/.test(v), false, `${where} 에 아포스트로피: ${v}`);
});
// 2026-12-12(최종 검토 M-1·M-2): 거래 준비가 거울을 30초 기다려도 따라오지 않은 사유(mirror_lag)는 거래의 문장이다 — 무엇이 일어났는지(아무것도 보내지 않았다)와 할 일(잠시 뒤 다시)만,
// 다시 로그인하라거나 세션을 말하지 않는다(D11). 되돌려 저장의 덧붙임은 등록부에 자격증명이 있든 없든 참인 문장이다. 래퍼 화면(rp·wallet)에서도 글자가 같다.
t('거울 대기 초과의 거래 사유(mirror_lag)와 되돌려 저장의 덧붙임(M-1·M-2)이 글자 그대로이고 래퍼 화면에서도 같다 — 로그인·세션을 말하지 않는다', () => {
  const R = S.reasons, ui = S.ui;
  const lag = { ko: ['응용 체인이 등록부를 아직 따라오지 못했습니다', '등록부의 마지막 변경이 아직 응용 체인에 실리지 않았습니다(30초 기다렸습니다) — 아무것도 보내지 않았습니다.', '잠시 뒤 다시 보내세요.'],
    en: ['The application chain has not caught up with the registry yet', 'The latest registry change is not on the application chain yet (waited 30 s) — nothing was sent.', 'Send again in a moment.'] };
  const same = { ko: '마지막으로 로그인한 속성과 같습니다.', en: 'Same as the attributes of your last sign-in.' };
  assert.equal(R.mirror_lag?.where, 'wallet');
  const save = { w: S.wrapper, p: S.page };
  try {
    for (const [wr, page] of [[false, null], [true, 'rp'], [true, 'wallet']]) {
      S.wrapper = wr; S.page = page;
      for (const l of ['ko', 'en']) {
        const r = S.reasonText(R.mirror_lag, l); assert.deepEqual([r.title, r.cause, r.action], lag[l], `mirror_lag.${l} (wrapper=${wr}, ${page})`);
        assert.equal(/로그인|세션|만료|게시|sign in|log in|session|expir/i.test(Object.values(r).join(' ')), false, `mirror_lag.${l}: ${JSON.stringify(r)}`);
        assert.equal(S.text(ui.user_attr_saved_same, l), same[l], `user_attr_saved_same.${l} (wrapper=${wr}, ${page})`);
      }
    }
  } finally { S.wrapper = save.w; S.page = save.p; }
  assert.equal(JSON.stringify(ui).includes('바뀌는 것이 없습니다'), false, '옛 덧붙임 문장이 남았다');
});
// 지갑 "공개할 속성 조건" 새 폼(국가 선택·예비 체크박스) + AttrGate claim 버튼(2026-10-14 U2~U4).
t('ui 에 지갑 공개 조건 폼·claim 버튼 키가 있다', () => {
  for (const k of ['wallet_disc_country_none', 'wallet_disc_no_value', 'wallet_disc_excluded',
    'wallet_tx_claim_btn', 'wallet_tx_claim_hint']) assert.ok(S.ui[k], k);
});
// RP 데모(zkONE 거래소 꾸밈, 2026-10-14 U5) — 상단 내비·KRW 시세표·내 자산 패널·컴플라이언스 묶음 문구.
t('ui 에 RP 거래소 꾸밈(내비·시세표·내 자산·컴플라이언스) 키가 있다', () => {
  for (const k of ['nav_market', 'nav_assets', 'rp_logout_btn', 'rp_pending_banner', 'rp_wallet_pill_ok', 'rp_wallet_pill_fail', 'rp_wallet_reg_yes', 'rp_wallet_reg_no',
    'market_title', 'market_demo_note', 'market_col_coin', 'market_col_price', 'market_col_change', 'market_col_volume',
    'assets_title', 'rp_login_policy',
    'rp_balance_title', 'rp_balance_desc', 'rp_balance_btn', 'compliance_title']) assert.ok(S.ui[k], k);
});
// 로그인 모달(2026-10-15) — mode3/rp.html 의 #loginModal(직접 로그인 장식·Google·Naver 미지원 안내·#idpLoginBtn 이 실제 zk 로그인).
t('ui 에 로그인 모달 키가 있다', () => {
  for (const k of ['rp_login_modal_title', 'rp_direct_id_ph', 'rp_direct_pw_ph', 'rp_direct_login_btn', 'rp_direct_login_note',
    'rp_or_social', 'rp_google_btn', 'rp_naver_btn', 'rp_idp_btn', 'rp_social_not_in_demo', 'rp_modal_close']) assert.ok(S.ui[k], k);
});
// 가짜 증명·가짜 서명 시연 버튼(2026-10-14) — mode3_wallet_agent.js 의 fake_proof·fake_sig 스코프, mode3/wallet.html 의 #demoFakeProofBtn·#demoFakeSigBtn.
t('ui 에 가짜 증명·가짜 서명 시연 버튼 키가 있다', () => {
  for (const k of ['wallet_demo_fake_proof_btn', 'wallet_demo_fake_sig_btn', 'wallet_demo_fake_armed', 'wallet_demo_fake_proof', 'wallet_demo_fake_sig']) assert.ok(S.ui[k], k);
});

// 브라우저 전용 사용자 페이지(web 모드, 2026-10-15) — mode3/user/index.html·ui.js·popup.js 와 mode3/rp.html 의 web 분기.
t('ui 에 사용자 페이지(web 모드) 키가 있다', () => {
  for (const k of ['user_storage_title', 'user_storage_desc', 'user_vault_none', 'user_vault_locked', 'user_vault_unlocked', 'user_lock_btn', 'user_unlock_btn', 'user_change_pw_btn', 'user_wipe_btn', 'user_wipe_done',
    'user_vault_pw_label', 'user_vault_pw2_label', 'user_vault_pw_mismatch', 'user_vault_pw_short', 'user_unlock_title', 'user_unlock_hint', 'user_unlock_cancel', 'user_zk_loading', 'user_zk_ready',
    'user_auth_approve', 'user_auth_deny', 'user_auth_request_title', 'user_auth_sign_body', 'user_intro_web', 'user_tx_note_web', 'user_self_revoke_pw', 'confirm_wipe',
    'rp_wallet_web', 'rp_wallet_web_note', 'rp_wallet_mode_web']) assert.ok(S.ui[k], k);
  // web 각본이 잡는 한국어 조각(사전 값이 바뀌면 그 테스트가 조용히 시간 초과로 실패한다).
  assert.ok(S.ui.rp_wallet_web.ko.includes('사용자 비밀=브라우저')); assert.ok(S.ui.rp_wallet_mode_web.ko.includes('브라우저'));
  assert.ok(S.ui.user_vault_unlocked.ko.includes('해제')); assert.ok(S.ui.user_vault_locked.ko.includes('잠김'));
  assert.ok(S.ui.user_vault_none.ko.includes('없음')); assert.ok(S.ui.user_zk_ready.ko.includes('준비'));
  assert.ok(S.ui.wallet_no_sessions.ko.includes('로그인한 서비스가 없습니다'));
});

// 2026-11-05 — 팝업 큰 제목은 요청 종류(로그인·등록·온체인 출금)를 따른다; IdP 인증은 팝업 창 자체가 IdP 로 갔다가 돌아오므로 "zkIdP 인증 창 열기" 버튼 키는 없어졌다.
t('ui 에 팝업 제목 키 셋이 있고 IdP 인증 창 열기 버튼 키는 없다', () => {
  for (const k of ['wallet_auth_heading_login', 'wallet_auth_heading_register', 'wallet_auth_heading_tx', 'wallet_auth_registering', 'wallet_auth_to_idp', 'wallet_auth_resume_failed', 'idp_auth_return']) assert.ok(S.ui[k], k);
  assert.equal(S.ui.idp_auth_open_btn, undefined, 'idp_auth_open_btn 은 없어졌다');
  assert.equal(S.ui.wallet_auth_note, undefined, 'postMessage 안내문(wallet_auth_note)은 없어졌다');
});
// F-0(2026-10-23) — /account(Google/OIDC 계정 관리) ↔ /user(비밀번호 계정)의 상호 링크 문구.
// 2026-11-11(사용자 결정): /user 의 "Google 로 등록한 계정 관리" 링크는 뺐다 — /account 는 주소로만 연다(→ /user 링크는 남는다).
t('ui 에 /account → /user 링크 키만 있고 /user → /account 링크 키는 없다', () => {
  assert.equal(S.ui.user_google_account_link, undefined, 'user_google_account_link 은 없어졌다');
  assert.ok(S.ui.account_idp_user_link, 'account_idp_user_link');
});


// 2026-11-13 리뷰 I-1(스펙 random-salt R8·R11): 스냅 초기화는 salt 를 남기고, 한 스냅은 같은 IdP 에서 계정 하나다 — 안내가 "스냅을 다시 설치하면 다른 계정을 쓸 수 있다" 로 이끌면 auid_taken 으로 끝난다.
t('리뷰 I-1: 스냅 안내가 R8·R11 과 맞는다 — 다른 계정을 쓰려고 스냅을 다시 설치하라고 하지 않고, 초기화가 salt 를 남긴다고 말한다', () => {
  const a = S.reasons.snap_other_account;
  assert.equal(/다시 설치하세요/.test(a.ko.action), false, a.ko.action); assert.match(a.ko.action, /계정 하나/);
  assert.equal(/reinstall the Snap in MetaMask to use/i.test(a.en.action), false, a.en.action); assert.match(a.en.action, /one account/i);
  for (const k of ['confirm_reset', 'wallet_snap_reset_summary']) {
    assert.match(S.ui[k].ko, /salt 는[^.]*남/, `${k}: ${S.ui[k].ko}`); assert.equal(/새 계정으로 등록할 수|등록 비밀/.test(S.ui[k].ko), false, `${k}: ${S.ui[k].ko}`);
    assert.match(S.ui[k].en, /salt (stays|is kept)/i, `${k}: ${S.ui[k].en}`); assert.equal(/register a new zkIdP account|registration secrets/i.test(S.ui[k].en), false);
  }
});

// 2026-11-13 리뷰 M-4: 스냅(0.5.0)이 내는 salt 사유 — 화면이 사유 낱말을 그대로 사전에서 찾는다(wallet.html snapReason). 없으면 "알 수 없는 오류" 로 보인다.
t('리뷰 M-4: 스냅의 salt 사유 셋(no_salt·backup_required·bad_salt)에 ko·en 문구(title·cause·action)가 있다 — salt_mismatch 는 register RPC 와 함께 없어졌다(2026-11-14)', () => {
  for (const k of ['no_salt', 'backup_required', 'bad_salt']) {
    const r = S.reasons[k]; assert.ok(r, k); assert.equal(r.where, 'wallet', k);
    for (const lang of ['ko', 'en']) for (const f of ['title', 'cause', 'action']) assert.ok(typeof r[lang]?.[f] === 'string' && r[lang][f].length > 0, `${k}.${lang}.${f}`);
  }
  assert.match(S.reasons.no_salt.ko.action, /localhost:5100/); assert.match(S.reasons.backup_required.ko.action, /백업 파일 저장/);
  assert.equal('salt_mismatch' in S.reasons, false, '스냅이 내지 않는 사유는 사전에 두지 않는다(다른 스냅의 기록은 화면이 attr_record_salt_mismatch 로 먼저 막는다)');
  assert.ok(S.reasons.attr_record_salt_mismatch);
});
// 2026-11-14(셀프 리뷰): 없는 버튼을 가리키지 않는다 — zkIdP /user 의 "스냅 연결해 등록"·"Google 로 등록" 은 없다(등록은 서비스 로그인 중에 일어나고, 멈춘 등록은 다음 로그인이 잇는다).
t('registration_incomplete 의 조치는 없는 버튼이 아니라 "다시 로그인" 과 스냅 초기화를 가리킨다', () => {
  const r = S.reasons.registration_incomplete;
  assert.equal(/스냅 연결해 등록|Google 로 등록/.test(r.ko.action), false, r.ko.action); assert.equal(/Connect the Snap and register/i.test(r.en.action), false, r.en.action);
  assert.match(r.ko.action, /다시 로그인/); assert.match(r.ko.action, /스냅 초기화|스냅을 초기화/);
  assert.match(r.en.action, /log in again/i); assert.match(r.en.action, /reset the snap/i);
});
// 2026-11-13 리뷰 M-6: 식에서 uid 가 빠졌다(auid = H(salt), PPID = H(salt, arid, chainid)) — 문구도 그렇게 말한다.
// 2026-11-21(사용자 결정 — 11-13 의 "폐기된 계정은 스냅을 쥐지 않는다" 를 되돌림): 폐기된 계정도 스냅을 쥔다. 풀리는 길은 연결 해제·관리자 삭제뿐이다.
t('리뷰 M-6: 식에 uid 가 남은 문구가 없고 죽은 키가 없다; auid_taken·관리자 설명은 ko·en 모두 "한 스냅은 계정 하나 — 폐기된 계정도 쥔다(관리자가 지우면 풀린다)" 를 말한다', () => {
  const all = JSON.stringify(S);
  assert.equal(/Poseidon\(uid, ?salt/.test(all), false, 'PPID·auid 식에 uid 가 없다');
  assert.equal(/uid·salt 로 계산|uid and salt/.test(all), false, 'auid 는 salt 만으로 계산한다');
  assert.equal(S.ui.wallet_me_f_nextIndex, undefined, '계정 번호(다음 가입 번호) 키는 없어졌다');
  const d = S.ui.admin_auidmap_desc;
  assert.match(d.ko, /폐기된 계정도/); assert.match(d.en, /auid_taken/); assert.match(d.en, /revoked account still holds/i); assert.match(d.en, /Poseidon\(T_AUID2, s_u\)/);
  const at = S.reasons.auid_taken;
  assert.equal(/활성/.test(at.ko.cause), false, '활성 계정만이 아니다 — 폐기된 계정도 쥔다'); assert.match(at.ko.cause, /폐기된 계정도/); assert.match(at.ko.action, /관리자/); assert.match(at.ko.action, /삭제/);
  assert.equal(/active/i.test(at.en.cause), false); assert.match(at.en.cause, /revoked/i); assert.match(at.en.action, /delete/i); assert.equal(/revoke that account/i.test(at.en.action), false, '폐기로는 스냅이 풀리지 않는다');
  // 폐기 화면·사유의 "새 계정을 만들어 같은 스냅으로 등록할 수 있다" 는 이제 틀린 말이다
  const old = /스냅을 쥐지 않|does not hold (the|its) Snap|no longer holds a Snap/;
  for (const [k, v] of [['idp_self_revoke_desc', S.ui.idp_self_revoke_desc], ['idp_myinfo_wallet_revoked', S.ui.idp_myinfo_wallet_revoked], ['account_disabled', S.reasons.account_disabled], ['admin_auidmap_desc', d]]) {
    assert.equal(old.test(JSON.stringify(v)), false, `${k}: ${JSON.stringify(v).slice(0, 160)}`);
  }
  assert.match(S.ui.idp_self_revoke_desc.ko, /관리자/); assert.match(S.reasons.account_disabled.ko.action, /삭제/);
});

// 2026-11-14(화면 리뷰 3차): 묵은 문구·용어 — 서비스는 속성 커밋먼트를 받지 않고(11-11), auid 는 로그인마다 직접 넣으며(11-09), 연결 해제·폐기는 비밀번호만 받는다.
t('화면 리뷰 3차: 속성 도구·auid 안내가 지금 동작과 맞고, 용어("서비스"·"스냅 에이전트")가 한 가지이며, 비밀번호만 받는 폼의 사유에 "아이디" 가 없다', () => {
  const ui = S.ui;
  assert.equal(/고정합니다|pins this commitment/.test(ui.attr_result_desc.ko + ui.attr_result_desc.en), false, '서비스는 커밋먼트를 고정하지 않는다');
  assert.match(ui.attr_result_desc.ko, /서비스에 전달하지 않습니다/); assert.match(ui.attr_result_desc.en, /does not pass it to services/);
  assert.equal(/자동으로|automatically/.test(ui.idp_auid_desc.ko + ui.idp_auid_desc.en), false, 'auid 는 스냅이 자동으로 넘기지 않는다');
  assert.match(ui.idp_auid_desc.ko, /로그인할 때마다/); assert.match(ui.attr_auid_hint.ko, /로그인할 때마다/);
  assert.equal(/RP|첫 /.test(ui.attr_auid_hint.ko), false, ui.attr_auid_hint.ko); assert.equal(/first|RP/.test(ui.attr_auid_hint.en), false, ui.attr_auid_hint.en);
  assert.equal(/localhost|등록 뒤/.test(ui.idp_auth_auid_hint.ko), false, ui.idp_auth_auid_hint.ko);
  assert.equal(/내 정보|My info/.test(ui.idp_auth_auid_hint_register.ko + ui.idp_auth_auid_hint_register.en), false, '등록 전에는 zkIdP "내 정보" 에 auid 가 없다');
  assert.equal(JSON.stringify(S).includes('스냅(에이전트)'), false, '"이 스냅(에이전트)" 대신 "스냅 에이전트"');
  const pw = S.reasons.password_wrong;
  for (const lang of ['ko', 'en']) for (const k of ['title', 'cause', 'action']) assert.ok(pw[lang][k], `password_wrong.${lang}.${k}`);
  assert.equal(/아이디/.test(JSON.stringify(pw.ko)), false); assert.equal(/\bid\b/i.test(JSON.stringify(pw.en)), false);
  for (const k of ['idp_disabled_title', 'idp_disabled_desc', 'idp_self_revoke_ok', 'idp_myinfo_state', 'idp_myinfo_state_ok', 'idp_myinfo_state_revoked', 'idp_myinfo_wallet_revoked', 'wallet_reg_gone',
    'wallet_me_g_registration_pending', 'wallet_me_f_registeredAt_pending', 'wallet_me_v_allowAgent_0', 'wallet_me_v_allowAgent_1', 'idp_auth_auid_ph_register']) { assert.ok(ui[k]?.ko, `${k}.ko`); assert.ok(ui[k]?.en, `${k}.en`); }
  assert.match(ui.idp_disabled_desc.ko, /스냅을 초기화/); assert.match(ui.wallet_reg_gone.ko, /스냅을 초기화/);
});

// 2026-11-14(일관성 점검): 서버(cia·rp·스냅 에이전트)와 화면이 내는 사유 코드는 전부 사전에 있어야 한다 — 없으면 화면에 제목만 뜨고 원인·조치가 빈다(21+2 개가 그랬다).
// 소스의 `reason: …` 식에 든 코드 리터럴을 모은다. 새 사유를 넣고 사전을 잊으면 여기서 걸린다.
// 2026-11-15(셀프 리뷰): `reason: '코드'` 꼴만 모았더니 `reason: ch.reason ?? 'challenge_failed'` 같은 기본값·삼항의 코드를 지나쳤다 — 식 전체(쉼표·닫는 괄호 앞까지)에서 모은다.
t('서버·화면 소스의 reason 리터럴이 전부 사전(reasons)에 있다; 없어진 "세션 재검증" 버튼을 가리키는 조치가 없다', () => {
  const root = new URL('../', import.meta.url);
  // 2026-11-17(passkey-web 미뤄 둔 Minor): 사용자 정적 서버·RPC 프록시도 본다 — 405 method_not_allowed·404 not_found 가 사전에 없던 것을 이 목록이 지나쳤다.
  // 2026-12-10: zkLogin 비교 로그인의 서비스 확인·지갑 서버 중계·증명 서버·서비스 화면 번들(그 사유는 서비스 화면이 보인다)
  // 2026-12-13: zkLogin 방식의 서비스 로그인(lib/mode3_rp_zkl.js)
  const files = ['cia.js', 'mode3_rp.js', 'mode3_wallet_agent.js', 'mode3_user_static.js', 'lib/mode3_rpc_proxy.js', 'lib/mode3_rp_zklogin.js', 'lib/mode3_rp_zkl.js', 'lib/mode3_user_app_routes.js', 'mode3_zklogin_prover.js', 'mode3/common/zklogin_page.js', 'mode3/common/zklogin_worker.js', ...fs.readdirSync(new URL('mode3/', root)).filter((f) => f.endsWith('.html')).map((f) => `mode3/${f}`)];
  const missing = new Set();
  for (const f of files) for (const m of fs.readFileSync(new URL(f, root), 'utf8').matchAll(/reason: ([^,}\n]{1,200})/g)) for (const q of m[1].matchAll(/'([a-z0-9_]+)'/g)) if (!S.reasons[q[1]]) missing.add(`${q[1]}@${f}`);
  assert.deepEqual([...missing], [], '사전에 없는 사유');
  // 계정 저장소(lib/mode3_rp_accounts.js)는 사유를 fail(상태, '코드') 로 던져 위 검사에 걸리지 않는다 — zkLogin 방식 계정 칸의 둘(2026-12-13)은 여기서 본다
  for (const k of ['zkl_ppid_mismatch', 'zkl_no_link']) { assert.ok(S.reasons[k], k); assert.ok(fs.readFileSync(new URL('lib/mode3_rp_accounts.js', root), 'utf8').includes(`'${k}'`), k); }
  for (const k of ['revalidate_required', 'needs_consent']) { assert.equal(/재검증"을|재검증해/.test(S.reasons[k].ko.action), false, S.reasons[k].ko.action); assert.match(S.reasons[k].ko.action, /다시 로그인/); assert.match(S.reasons[k].en.action, /log in again/i); }
});

// 2026-11-15(시연자 화면 리뷰): 폐기된 계정에서 새 계정으로 옮기는 길(새 계정 → 스냅 초기화 → 로그인)을 안내대로 따라가면 attr_record_uid_mismatch 로 막혔다 —
// 속성 도구 기록이 옛 계정의 uid 를 들고 있어서다. 그 길을 말하는 문구는 "속성 도구에서 커밋먼트를 다시 만든다" 를 함께 말한다. uid 는 사용자가 넣지 않는다(11-13).
t('새 계정으로 옮기는 안내가 속성 도구에서 커밋먼트를 다시 만드는 단계를 말한다; 로그인 뒤 증명한 조건·다른 계정 기록 문구가 있다', () => {
  const ui = S.ui, R = S.reasons;
  // 2026-11-17(사용자 결정): 속성 도구에 uid 칸이 없다 — 커밋먼트는 계정과 무관(salt·속성만)이라 새 계정으로 옮길 때 다시 만들 필요가 없다. 같은 커밋먼트를 새 계정 프로필에 붙여 넣는다.
  for (const [name, s] of [['idp_disabled_desc', ui.idp_disabled_desc.ko], ['account_disabled', R.account_disabled.ko.action]]) { assert.match(s, /새 zkIdP 계정/, name); assert.match(s, /스냅을 초기화/, name); assert.equal(/uid 칸|다시 만/.test(s), false, `${name}: ${s}`); }
  assert.equal('attr_record_uid_mismatch' in R, false, '속성 도구 기록에 uid 가 없어 uid 불일치 사유도 없다');
  assert.match(ui.wallet_snap_reset_summary.ko, /새 zkIdP 계정/, '스냅 초기화 완료 문구가 새 계정으로 옮기는 경우도 말한다');
  for (const k of ['rp_login_proof_none', 'rp_login_proof_cond', 'rp_login_proof_policy']) { assert.ok(ui[k]?.ko, k); assert.ok(ui[k]?.en, k); }
  assert.match(ui.rp_login_proof_policy.ko, /값은 받지 않/);
});

// 2026-11-15(화면의 폐기 목록 점검): 서비스는 폐기 목록(root)뿐 아니라 등록부(regRoot)가 바뀌어도 로그인을 닫는다 — 다른 사용자의 첫 발급만으로도.
// 화면은 "폐기 목록을 새로 게시하면" 이라고만 했다. 게시 카드도 폐기만 말했는데 같은 게시가 등록부를 함께 올리고 판(epoch)을 올린다.
t('닫힌 로그인·게시 문구가 폐기 목록과 등록부를 함께 말한다; 없어진 "동기화 생략" 을 가리키지 않는다; 스냅 화면의 폐기 목록 줄 문구가 있다', () => {
  const ui = S.ui, R = S.reasons;
  for (const [name, s] of [['revalidate_required.cause', R.revalidate_required.ko.cause], ['confirm_publish', ui.confirm_publish.ko], ['admin_rcl_desc', ui.admin_rcl_desc.ko]]) assert.match(s, /등록부/, name);
  // 2026-12-11(스펙 attr-save-retires-credential D11): 서비스 화면의 세션 띠와 "세션 복구" 버튼이 없어졌다 — 거절된 요청 뒤 화면은 로그아웃 상태이고 맨 위의 "로그인" 으로 다시 한다
  // 2026-12-18(사용자 지시 — 로그아웃 버튼 전에는 로그인 유지): 거절된 뒤에도 로그인 그대로 — 맨 위의 "로그아웃" 을 누른 뒤 다시 로그인한다
  assert.ok(R.revalidate_required.ko.action.includes('"로그아웃"') && !/세션 복구|Restore session/.test(R.revalidate_required.ko.action + R.revalidate_required.en.action), R.revalidate_required.ko.action); assert.ok(!/r_rp 는 서비스만/.test(ui.user_flow_desc.ko), 'r_rp 는 브라우저도 안다');
  assert.match(ui.admin_rcl_title.ko, /등록부/);
  assert.equal(/설계 §/.test(ui.admin_rcl_desc.ko), false, '화면 밖 문서 번호를 싣지 않는다');
  assert.equal(/동기화 생략/.test(R.stale_root.ko.action), false); assert.match(R.stale_root.ko.action, /다시 로그인/);
  for (const k of ['wallet_rcl_line', 'wallet_rcl_none']) { assert.ok(ui[k]?.ko, k); assert.ok(ui[k]?.en, k); }
  assert.match(ui.admin_creds_desc.ko, /리프 0/, '비운 슬롯이 어떻게 보이는지 말한다');
});

// 2026-11-16(사용자 결정): 속성 도구는 salt 를 입력받는다(스냅에서 읽지 않는다). "salt 는 스냅 안에(만) 있다" 는 문구는 보관 위치만 맞고 과장이었다 —
// salt 는 등록·로그인 때 이 PC 의 스냅 화면·스냅 에이전트로 나오고, zkIdP·서비스로는 가지 않는다.
t('salt 문구: "스냅 안에만" 이라고 하지 않고 어디로 가지 않는지를 말한다; 속성 도구의 salt 칸 문구·사유가 있다', () => {
  const ui = S.ui, R = S.reasons;
  assert.equal(/스냅 안에 있습니다/.test(ui.wallet_connect_desc.ko), false); assert.match(ui.wallet_connect_desc.ko, /스냅이 보관/); assert.match(ui.wallet_connect_desc.ko, /zkIdP 와 서비스로는 보내지 않/);
  assert.equal(/안에만/.test(ui.rp_wallet_snap_note.ko), false); assert.match(ui.rp_wallet_snap_note.ko, /이 서비스로 오지 않/);
  assert.equal(/스냅\(MetaMask\)이 필요/.test(ui.attr_desc.ko), false, '속성 도구는 스냅을 요구하지 않는다'); assert.match(ui.attr_desc.ko, /salt/);
  assert.ok(ui.attr_salt_input?.ko && ui.attr_salt_input?.en); assert.equal('attr_salt_hint' in ui, false, '입력 폼의 salt 안내 문장은 없다(2026-11-16 사용자 지시)');
  for (const k of ['attr_salt_required', 'attr_bad_salt']) { assert.ok(R[k]?.ko?.title && R[k]?.ko?.action, k); assert.ok(R[k]?.en?.title, k); }
  assert.match(R.attr_record_salt_mismatch.ko.action, /salt 칸/);
});

// 2026-11-16(사용자 결정 셋): (1) 속성 도구는 uid 도 입력받는다(zkIdP 에 묻지 않는다) (2) 상한(sessionBoundOf·허용 거래 수) 관련 문구는 화면에 일체 싣지 않는다
// (3) Race (2) 가 막히면 "RCL root 가 바뀌어" 로 말하고 root 의 생성 당시 값·현재 값을 보인다.
t('속성 도구 uid 입력 문구·사유가 없다(2026-11-17); 화면 문구에 상한(허용 거래 수·sessionBoundOf·SessionBounded)이 없다; Race 막힘은 RCL root 로 말한다', () => {
  const ui = S.ui, R = S.reasons;
  for (const k of ['attr_uid_input', 'attr_uid']) assert.equal(k in ui, false, k);
  for (const k of ['wallet_race_blocked_title', 'wallet_race_blocked_desc', 'wallet_race_root_built', 'wallet_race_root_now', 'wallet_race_close_btn', 'rp_race_root_built', 'rp_race_root_now', 'rp_race_roots_same', 'rp_race_roots_changed']) { assert.ok(ui[k]?.ko, k); assert.ok(ui[k]?.en, k); }
  for (const k of ['attr_uid_required', 'attr_bad_uid']) assert.equal(k in R, false, k);
  assert.equal('attr_uid_hint' in ui, false); assert.match(R.attr_salt_required.ko.action, /비밀 값 보기/);
  assert.equal(/uid 칸/.test(ui.idp_myinfo_uid_desc.ko), false, 'zkIdP 내 정보의 uid 설명이 속성 도구의 uid 칸을 말하지 않는다'); assert.equal(/uid/.test(ui.attr_clear_confirm.ko), false, '지우기 확인에 uid 가 없다');
  // auid 가 틀렸을 때(2026-11-16 사용자 결정 1번): zkIdP 쪽은 "등록된 auid 와 다르다"(계산하지 못한다), 스냅 창 쪽은 "커밋먼트를 만든 salt 의 auid 와 다르다"
  assert.match(R.auid_mismatch.ko.title, /등록된 auid 와 다릅니다/); assert.match(R.auid_mismatch.ko.cause, /계산하지 못하고/); assert.match(R.register_auid_mismatch.ko.title, /커밋먼트를 만든 salt 의 auid/);
  assert.equal(/로그인에서 이 값을 받아옵니다/.test(ui.idp_myinfo_uid_desc.ko), false, 'zkIdP 내 정보의 uid 설명이 옛 동작을 말하지 않는다');
  const bound = /상한|허용 거래 수|sessionBoundOf|SessionBounded/;
  for (const [name, t0] of [['session_bounded', JSON.stringify(R.session_bounded.ko)], ['wallet_race_desc', ui.wallet_race_desc.ko], ['wallet_race_progress', ui.wallet_race_progress.ko], ['wallet_race_blocked_desc', ui.wallet_race_blocked_desc.ko]]) assert.equal(bound.test(t0), false, `${name}: ${t0}`);
  assert.match(R.session_bounded.ko.cause, /RCL.*root/); assert.match(ui.wallet_race_blocked_title.ko, /RCL root 가 바뀌어/);
  assert.match(ui.rp_race_root_built.ko, /생성 당시 값/); assert.match(ui.rp_race_root_now.ko, /현재 값/);
  for (const [name, t0] of [['idp_disabled_desc', ui.idp_disabled_desc.ko], ['account_disabled', R.account_disabled.ko.action]]) assert.equal(/uid 칸/.test(t0), false, name);
});

// 2026-11-17(passkey-web 미뤄 둔 Minor): 패스키 사유 문구는 두 패스키 모드(zk 스냅 화면의 에이전트 패스키 모드·설치 없는 지갑) 어느 쪽에도 맞아야 한다 —
// 한쪽 주소만 말하거나(passkey_unsupported 의 조치가 localhost 만 말했다) 원인이 모드 설명으로 길어지지 않는다.
t('패스키 사유: passkey_unsupported 조치는 두 주소를 다 말한다; passkey_setup_required 원인은 짧고 모드를 가리지 않는다', () => {
  const R = S.reasons;
  for (const c of ['passkey_unsupported', 'passkey_wrong_origin']) for (const l of S.langs) {
    assert.match(R[c][l].action, /http:\/\/localhost:5100/, `${c}.${l}.action`); assert.match(R[c][l].action, /https:\/\/wallet\.zkd\.test:5100/, `${c}.${l}.action`);
  }
  for (const l of S.langs) {
    const cause = R.passkey_setup_required[l].cause;
    assert.ok(cause.length <= 80, `passkey_setup_required.${l}.cause 가 길다(${cause.length}자): ${cause}`);
    assert.equal(/설치 없는|스냅 에이전트|no-install|Snap agent/i.test(cause), false, `passkey_setup_required.${l}.cause 가 모드를 가린다: ${cause}`);
  }
  for (const c of ['method_not_allowed', 'not_found']) { const r = R[c]; assert.ok(r, c); for (const l of S.langs) for (const f of ['title', 'cause', 'action']) assert.ok(r[l]?.[f], `${c}.${l}.${f}`); }
});

// 2026-11-17(미뤄 둔 Minor C): passkey-web 은 코어가 브라우저에서 돌아 internal 이 서버 오류가 아닐 수 있다 — "서버" 를 말하지 않는다.
// 정적 서버의 1mb 초과 본문(413)·RPC 배치 상한(400)도 사전에 있다.
t('internal 은 서버를 단정하지 않는다; payload_too_large·rpc_batch_too_large 가 있다', () => {
  const R = S.reasons;
  // 이 사유는 화면 안의 예외에서도 난다 — 서버만 탓하지 않는다(서버를 말하면 "또는 이 화면" 과 함께). 2026-12-20(판정 S19): 제목은 "예상치 못한 오류" 가 아니다(아래 3차 사례가 문장을 본다)
  assert.equal(/서버/.test(R.internal.ko.title + R.internal.ko.cause) && !/서버\(또는 이 화면\)/.test(R.internal.ko.cause), false, R.internal.ko.title + ' / ' + R.internal.ko.cause);
  assert.equal(/server/i.test(R.internal.en.title + R.internal.en.cause) && !/server \(or this page\)/i.test(R.internal.en.cause), false, R.internal.en.title + ' / ' + R.internal.en.cause);
  assert.equal(/예상치 못한 오류/.test(R.internal.ko.title) || /unexpected/i.test(R.internal.en.title), false, `${R.internal.ko.title} / ${R.internal.en.title}`);
  for (const c of ['payload_too_large', 'rpc_batch_too_large']) { const r = R[c]; assert.ok(r, c); for (const l of S.langs) for (const f of ['title', 'cause', 'action']) assert.ok(r[l]?.[f], `${c}.${l}.${f}`); }
});

// passkey-web 표기(2026-11-18 사용자 요청): 그 모드에는 스냅이 없다 — noSnap 이 켜지면 화면 문구 어디에도 "스냅"·"Snap" 이 남지 않고 지갑 자리는 "zk 클라이언트" 다.
t('passkey-web 표기: noSnap 이 꺼져 있으면 문구가 그대로다', () => {
  assert.equal(S.noSnap, false);
  assert.equal(S.text(S.ui.wallet_brand, 'ko'), 'zk 스냅'); assert.equal(S.text(S.ui.wallet_brand, 'en'), 'zk Snap');
  assert.deepEqual(S.reasonText(S.reasons.already_registered, 'ko'), S.reasons.already_registered.ko);
});
t('passkey-web 표기: 낱말 바꾸기 — 이름·에이전트·조사(이·을·은·과·으로)', () => {
  for (const [a, b] of [['zk 스냅 화면에서', 'zk 클라이언트 화면에서'], ['스냅 에이전트가 재시작해', 'zk 클라이언트가 재시작해'], ['스냅이 준 값', 'zk 클라이언트가 준 값'], ['스냅을 초기화', 'zk 클라이언트를 초기화'],
    ['이 스냅은 이미', '이 zk 클라이언트는 이미'], ['스냅과 다른', 'zk 클라이언트와 다른'], ['스냅으로 돌아가', 'zk 클라이언트로 돌아가'], ['스냅으로는', 'zk 클라이언트로는'], ['이미 등록된 스냅입니다', '이미 등록된 zk 클라이언트입니다'],
    ['MetaMask 스냅이 보관', 'zk 클라이언트가 보관'], ['스냅에 옛 등록', 'zk 클라이언트에 옛 등록'], ['스냅이면', 'zk 클라이언트이면']]) assert.equal(S.noSnapText(a, 'ko'), b, a);
  for (const [a, b] of [['Open the zk Snap page', 'Open the zk client page'], ['the Snap agent restarted', 'the zk client restarted'], ['This snap is', 'This zk client is'], ['the MetaMask Snap holds', 'the zk client holds'], ['a snapshot', 'a snapshot']])
    assert.equal(S.noSnapText(a, 'en'), b, a);
});
t('passkey-web 표기: noSnap 이면 ui·reasons 전 항목에 "스냅"·"snap" 이 없고, 지갑 이름은 zk 클라이언트', () => {
  // 모드 이름 snap 을 글자 그대로 적는 두 항목은 스냅 모드에서만 나온다(passkey-web 화면에는 오지 않는다).
  const SNAP_MODE_ONLY = new Set(['ui.rp_wallet_snap', 'reasons.not_snap_mode']);
  const clean = (id, x) => SNAP_MODE_ONLY.has(id) ? !/스냅/.test(x) : !/스냅|\bsnaps?\b/i.test(x);
  S.noSnap = true;
  try {
    assert.equal(S.text(S.ui.wallet_brand, 'ko'), 'zk 클라이언트'); assert.equal(S.text(S.ui.wallet_brand, 'en'), 'zk client');
    for (const [k, v] of Object.entries(S.ui)) for (const l of S.langs) { const x = S.text(v, l); assert.ok(typeof x === 'string' && x.length, `ui.${k}.${l}`); assert.ok(clean(`ui.${k}`, x), `ui.${k}.${l}: ${x}`); }
    for (const [k, v] of Object.entries(S.reasons)) for (const l of S.langs) { const r = S.reasonText(v, l); for (const f of ['title', 'cause', 'action']) { assert.ok(r[f], `${k}.${l}.${f}`); assert.ok(clean(`reasons.${k}`, r[f]), `reasons.${k}.${l}.${f}: ${r[f]}`); } }
  } finally { S.noSnap = false; }
});
t('passkey-web 표기: 따로 쓴 문구(ko_pk·en_pk)는 짝으로 있고 스냅을 말하지 않는다', () => {
  for (const [k, v] of [...Object.entries(S.ui), ...Object.entries(S.reasons)]) {
    assert.equal('ko_pk' in v, 'en_pk' in v, `${k}: ko_pk·en_pk 는 함께`);
    for (const l of ['ko_pk', 'en_pk']) if (l in v) assert.ok(!/스냅|\bsnaps?\b|MetaMask/i.test(JSON.stringify(v[l])), `${k}.${l}`);
  }
});

// 2026-11-21(passkey-web 셀프 피드백): R11 을 고치며 ko 만 바꿔 passkey-web(ko_pk)·래퍼 화면에는 옛 안내("새 계정을 만들면 같은 패스키로 다시 등록")가 남았다.
// 화면이 실제로 내는 문장(reasonText)을 모드별로 본다.
t('R11 passkey-web·zkWrapper: account_disabled·auid_taken 이 "폐기된 계정도 패스키를 쥔다 — 관리자 삭제" 를 말하고, 그 모드에 없는 절차를 안내하지 않는다', () => {
  const render = (k, noSnap, wrapper, l) => { const p = [S.noSnap, S.wrapper]; S.noSnap = noSnap; S.wrapper = wrapper; try { return S.reasonText(S.reasons[k], l); } finally { [S.noSnap, S.wrapper] = p; } };
  for (const wr of [false, true]) {
    const tag = wr ? 'zkWrapper' : 'passkey-web';
    const dk = render('account_disabled', true, wr, 'ko'), de = render('account_disabled', true, wr, 'en');
    assert.match(dk.action, /폐기된 계정도/, `${tag} ko`); assert.match(dk.action, /관리자가 이 계정을 삭제/, `${tag} ko`);
    assert.match(de.action, /still holds/i, `${tag} en`); assert.match(de.action, /delete this account/i, `${tag} en`);
    const tk = render('auid_taken', true, wr, 'ko'), te = render('auid_taken', true, wr, 'en');
    for (const s of [dk, tk]) assert.equal(/클라이언트\([^)]*\)[은을이과]|salt 의 zk 클라이언트/.test(JSON.stringify(s)), false, `${tag}: 조사·대상이 틀린 자동 치환 문장`);
    assert.match(tk.title, /패스키/, `${tag}: passkey-web 의 salt 는 패스키에서 나온다`); assert.match(te.title, /passkey/i, tag);
    assert.match(tk.cause, /폐기된 계정도/, tag); assert.match(tk.action, /삭제/, tag); assert.match(te.action, /delete/i, tag);
    if (wr) {
      for (const s of [dk, de, tk, te]) assert.equal(/프로필|profile|속성 도구|attribute tool|새 zkIdP 계정|new zkIdP account|새 zkWrapper 계정|new zkWrapper account|연결을 해제|unlink/i.test(JSON.stringify(s)), false, 'zkWrapper 에는 계정 만들기·프로필·연결 해제가 없다(로그인이 곧 가입)');
      assert.match(tk.action, /Google 계정/); assert.match(te.action, /Google account/);
    }
  }
});

// 2026-11-24(스펙 home-and-account-recovery T1·T4): zkWrapper 의 사용자 화면(5100 홈·내 세션 관리·승인 창 = wallet, 서비스 페이지 = rp, 속성 도구 = attr)에서
// 렌더링한 ko 문구에 옛 이름이 다시 섞이지 않는다 — 로그인 = "zkWrapper 로 로그인", 5100 화면 = "zkWrapper 홈", 계산하는 주체 = "브라우저", RP = "서비스".
// 관리자·운영자 화면은 RP 를 그대로 둔다(T2). π_RP 처럼 기호에 붙은 RP 는 낱말이 아니다.
t('zkWrapper 방식의 사용자 화면 문구(T4): wallet·rp·attr 에서 옛 이름 zkWrapper·스냅·zk 클라이언트·zk 로그인·낱말 RP 가 나오지 않는다 — 관리자 화면은 RP 그대로', () => {
  const save = { w: S.wrapper, n: S.noSnap, p: S.page };
  try {
    S.wrapper = true; S.noSnap = true;
    // 2026-11-24: "RP 에서" 처럼 띄어 쓴 조사가 "서비스 에서" 로 남지 않는다(바꿀 때 공백도 뗀다)
    // 2026-11-30(사용자 결정): 화면의 이름은 "zkIdP" — 옛 이름 zkWrapper 가 나오지 않아야 한다
    const BAD = [/zkWrapper/, /zk-IdP/, /스냅/, /zk 클라이언트/, /zk 로그인/, /(^|[^A-Za-z0-9_])RP(?![A-Za-z0-9_])/, /서비스 (에서|에게|의|가|를|는|와|로|에|도|만)(?![가-힣])/];
    for (const page of ['wallet', 'rp', 'attr']) {
      S.page = page; const hits = [];
      for (const [k, e] of Object.entries(S.ui)) { const x = S.text(e, 'ko'); for (const w of BAD) if (w.test(x)) hits.push(`${k} ${w.source}`); }
      for (const [k, r] of Object.entries(S.reasons)) { const x = Object.values(S.reasonText(r, 'ko')).join(' '); for (const w of BAD) if (w.test(x)) hits.push(`reason:${k} ${w.source}`); }
      assert.deepEqual(hits, [], `${page}: ${hits.length}건 — ${hits.slice(0, 10).join(' / ')}`);
    }
    S.page = 'admin'; assert.match(S.text(S.ui.admin_rps_title, 'ko'), /RP/, '관리자 화면은 RP 그대로(T2)');
    // 2026-11-25: 래퍼의 주소 이름은 zkwrapper.zkd.test — ko·en 어디에도 wallet.zkd.test 가 남지 않는다. passkey-web 은 그대로다
    S.page = 'wallet'; const left = [];
    for (const l of ['ko', 'en']) { for (const [k, e] of Object.entries(S.ui)) if (/wallet\.zkd\.test/.test(S.text(e, l))) left.push(k); for (const [k, r] of Object.entries(S.reasons)) if (/wallet\.zkd\.test/.test(Object.values(S.reasonText(r, l)).join(' '))) left.push(`reason:${k}`); }
    assert.deepEqual(left, []);
    assert.ok(Object.values(S.reasonText(S.reasons.passkey_wrong_origin, 'ko')).join(' ').includes('https://zkwrapper.zkd.test:5100'));
    S.wrapper = false; assert.ok(Object.values(S.reasonText(S.reasons.passkey_wrong_origin, 'ko')).join(' ').includes('https://wallet.zkd.test:5100'));
  } finally { S.wrapper = save.w; S.noSnap = save.n; S.page = save.p; }
});


// zkLogin 비교 로그인(2026-12-10 스펙 zklogin-comparison-login §5): 서비스 화면(래퍼 방식)의 문구. 카드 안에서는 zkLogin 의 용어 "임시 키" 를 쓴다 —
// 래퍼 화면의 낱말 바꾸기(wrapperText: 임시 키 → 세션 키)가 그 문구를 바꾸지 않아야 한다(keepTerms). 사유는 서비스·지갑 서버·증명 서버·화면이 내는 것 전부.
t('zkLogin 비교 문구: 래퍼 변형에서도 "임시 키" 그대로·"세션 키" 없음, 버튼 글자 "로그인", 사유 ko·en 세 줄', () => {
  const ui = S.ui, save = { w: S.wrapper, p: S.page, n: S.noSnap };
  try {
    S.wrapper = true; S.noSnap = true; S.page = 'rp';
    assert.match(S.text(ui.rp_zklogin_c_nosig, 'ko'), /^임시 키로 서명하지 않습니다/);
    assert.match(S.text(ui.rp_zklogin_c_nosig, 'ko'), /임시 공개키/);
    for (const [k, v] of Object.entries(ui).filter(([k]) => k.startsWith('rp_zklogin_') || k === 'rp_choice_zkidp_desc')) for (const l of ['ko', 'en']) {
      assert.equal(/세션 키|세션 공개키|session key/i.test(S.text(v, l)), false, `${k}.${l}: ${S.text(v, l)}`);
    }
    assert.equal(S.text(ui.rp_login_btn, 'ko'), '로그인'); assert.equal(S.text(ui.rp_idp_btn, 'ko'), 'zkIdP 로 로그인'); assert.equal(S.text(ui.rp_zklogin_btn, 'ko'), 'zkLogin 으로 로그인');
    assert.equal(S.text(ui.rp_choice_zkidp_desc, 'ko'), 'Google 은 zkIdP 만 봅니다. 서비스는 누구인지 모릅니다.');
    assert.equal(S.text(ui.rp_zklogin_desc, 'ko'), '비교용 — Google 이 이 서비스를 봅니다. 이 브라우저에서 증명을 만드는 데 수십 초가 걸립니다.');   // 2026-12-11 셀프 피드백 H3
    for (const k of ['rp_zklogin_c_reimpl', 'rp_zklogin_c_same', 'rp_zklogin_c_server']) assert.ok(S.text(ui[k], 'ko').length > 20, k);
    // 2026-12-11 셀프 피드백 H3·M1·M2: 실제 zkLogin 은 증명 서버 — 논문 수치·문장은 출처(절)와 함께, "알려져 있다" 없이
    // 2026-12-11 둘째 차례 m-10: 논문의 전체 이름은 카드의 첫 인용(rp_zklogin_seen_paper) 한 번, 그 뒤는 "논문 §x" 한 꼴
    assert.equal(S.text(ui.rp_zklogin_c_server, 'ko'), '실제 zkLogin 은 증명을 증명 서버에 맡깁니다 — 논문 §5.2 에 따르면 전용 증명기(rapidsnark)로 16 vCPU·64GB 기계에서 끝에서 끝 약 2.8초입니다. 이 재구현을 브라우저에서 만들면 수십 초가 걸리고, 논문 §1.1 도 약 100만 제약의 Groth16 증명은 브라우저에서 멈추거나 오래 걸릴 수 있다고 적습니다. 그래서 zkLogin 은 증명 서버를 쓰고, 그 서버는 토큰과 salt 를 봅니다 — 논문 §4.3.2 도 그 서버가 JWT 와 salt 를 알게 되어 연결 불가능성을 깰 수 있다고 적습니다. 논문 §5.2 는 일부 사용자 기기에서는 증명 서비스를 직접 돌리는 것이 이미 실용적일 수 있다고도 적습니다.');
    assert.equal(S.text(ui.rp_zklogin_c_server, 'en'), 'Real zkLogin hands the proof to a proving server — according to the paper §5.2 a dedicated prover (rapidsnark) on a 16 vCPU, 64 GB machine takes about 2.8 s end to end. Making this re-implementation in a browser takes tens of seconds, and the paper §1.1 also notes that a Groth16 proof of around 1M constraints can lead to crashes or long delays on a browser. So zkLogin uses a proving server, and that server sees the token and the salt — the paper §4.3.2 also states that it can break unlinkability as it learns both the JWT and the salt. The paper §5.2 also says it may already be practical to run the proving service locally on certain user devices.');
    const fullCite = Object.keys(ui).filter((k) => k.startsWith('rp_zklogin_') && /arXiv:2401\.11735v2/.test(S.text(ui[k], 'ko') + S.text(ui[k], 'en')));
    assert.deepEqual(fullCite, ['rp_zklogin_seen_paper'], '논문의 전체 이름이 첫 인용 말고도 있다');
    for (const [k, v] of Object.entries(ui).filter(([k]) => k.startsWith('rp_zklogin_'))) assert.equal(/논문\(§|zkLogin 논문 §|paper \(§|zkLogin paper §/.test(S.text(v, 'ko') + S.text(v, 'en')), false, `${k}: 인용 꼴이 "논문 §x" 가 아니다`);
    assert.equal(/Sui 주소|Sui address/.test(Object.keys(ui).filter((k) => k.startsWith('rp_zklogin_')).map((k) => S.text(ui[k], 'ko') + S.text(ui[k], 'en')).join(' ')), false, 'zk_addr 를 "Sui 주소" 라 부른다');
    for (const k of ['zklogin_origin_not_allowed', 'zklogin_json_only', 'zklogin_prover_unavailable', 'zklogin_prover_unreachable', 'zklogin_bad_signature', 'zklogin_keys_unavailable', 'zklogin_prove_failed', 'zklogin_prover_busy',
      'zklogin_token_expired', 'zklogin_payload_too_large', 'zklogin_not_found', 'zklogin_token_too_long', 'zklogin_token_shape', 'zklogin_nonce_mismatch', 'zklogin_bad_request', 'zklogin_wrong_key', 'zklogin_internal', 'zklogin_assets_unavailable',
      'zklogin_browser_prove_failed', 'zklogin_bundle_missing', 'zklogin_state_invalid', 'zklogin_google_error', 'zklogin_disabled', 'zklogin_wrong_aud', 'zklogin_wrong_iss', 'zklogin_expired', 'zklogin_bad_proof', 'zklogin_token_reuse_limit',
      'zklogin_prover_unavailable_chosen', 'zklogin_prover_unavailable_once', 'zklogin_prover_busy_chosen', 'zklogin_prover_busy_once', 'zklogin_token_wrong_key']) {
      const r = S.reasons[k]; assert.ok(r, k);
      for (const l of ['ko', 'en']) { const x = S.reasonText(r, l); for (const f of ['title', 'cause', 'action']) assert.ok(x[f], `${k}.${l}.${f}`); assert.equal(/세션 키/.test(Object.values(x).join(' ')), false, `${k}.${l}`); }
    }
    assert.match(S.reasons.zklogin_wrong_key.ko.action, /다시 눌러/);
    // 증명 서버의 만료 거절(Task 4 검토 M-1) — 래퍼 화면에서도 "zkLogin 으로 로그인" 을 다시 누르라고 말한다
    for (const l of ['ko', 'en']) assert.match(S.reasonText(S.reasons.zklogin_token_expired, l).action, l === 'ko' ? /"zkLogin 으로 로그인" 을 다시 눌러/ : /"Sign in with zkLogin" again/);
    assert.match(S.reasons.zklogin_assets_unavailable.ko.action, /증명 서버로 만들기/);
    // Task 5 검토 고침(2026-12-10)
    // I1: 증명 서버로 채운 카드의 조건 문장 — "같은 브라우저" 라고 하지 않고, 증명 서버가 만들었고 같은 조건이 아니라고 말한다
    const sameServer = S.text(ui.rp_zklogin_c_same_server, 'ko');
    assert.match(sameServer, /증명 서버/); assert.match(sameServer, /같은 조건이 아닙니다/); assert.equal(/같은 브라우저로 잰/.test(sameServer), false, sameServer);
    // m7: 기본 스레드 수가 4 이하인 기계 — "메모리를 줄이려고" 를 말하지 않는 문장
    assert.equal(/메모리를 줄이려고/.test(S.text(ui.rp_zklogin_c_same_default, 'ko')), false); assert.match(S.text(ui.rp_zklogin_c_same_default, 'ko'), /\{n\}개/);
    // m2: 마지막 zkIdP 증명은 서비스(오리진)마다 따로 — 서비스 이름을 넣고, 없을 때는 "이 서비스에서"
    // 2026-12-11 셀프 피드백 M4: zkIdP 시간은 걸린 시간 표 안의 줄(이 서비스·이 브라우저) — 굵은 안내 문장(zk-last)을 없앴다
    assert.equal(S.text(ui.rp_zklogin_t_zkidp, 'ko'), 'zkIdP 로그인 증명(이 서비스·이 브라우저)');
    assert.equal(S.text(ui.rp_zklogin_zkidp_none, 'ko'), '— 여기서 zkIdP 로 로그인하면 나옵니다');
    assert.equal(ui.rp_zklogin_zkidp_last, undefined, '표 밖의 "마지막 zkIdP 로그인 증명" 문장이 남았다');
    assert.match(S.text(ui.rp_zklogin_c_zkidp_time, 'ko'), /^표의 zkIdP 증명 시간은 이 서비스에서 마지막으로 한 zkIdP 로그인의 승인 창이 증명 단계에서 잰 값입니다/);
    assert.match(S.text(ui.rp_zklogin_c_zkidp_time, 'ko'), /드물게 증명을 한 번 더 만들면 그 시간까지/);   // L14
    // m4: 브라우저 증명의 메모리는 잰 값(렌더러 약 5.1GB)대로, m3: 5분 상한
    for (const l of ['ko', 'en']) { const c = S.reasonText(S.reasons.zklogin_browser_prove_failed, l).cause; assert.match(c, l === 'ko' ? /약 5GB/ : /about 5 GB/); assert.match(c, l === 'ko' ? /5분/ : /5 minutes/); }
    // m1: 화면 쪽 실패는 서비스 서버의 오류라 하지 않는다 · 진행 중 서비스에 닿지 못함은 zkLogin 의 말로
    for (const k of ['zklogin_page_error', 'zklogin_rp_unreachable', 'zklogin_token_wrong_aud']) for (const l of ['ko', 'en']) {
      const x = S.reasonText(S.reasons[k] ?? {}, l); for (const f of ['title', 'cause', 'action']) assert.ok(x?.[f], `${k}.${l}.${f}`);
      assert.equal(/세션 키|로그인을 시작하지 못했습니다/.test(Object.values(x).join(' ')), false, `${k}.${l}`);
    }
    assert.match(S.reasons.zklogin_page_error.ko.title, /이 브라우저에서 zkLogin 단계가 실패했습니다/);
    assert.equal(/서비스 서버 안에서/.test(Object.values(S.reasons.zklogin_page_error.ko).join(' ')), false);
    // 11: 증명 서버의 aud 거절은 서비스의 zklogin_wrong_aud("다른 서비스에서 만든 증명") 와 다른 문구 — 증명 서버는 이 데모의 서비스에 발급된 토큰만 받는다
    assert.match(S.reasons.zklogin_token_wrong_aud.ko.cause, /이 데모의 서비스/); assert.equal(/다른 서비스에서 만든 증명/.test(S.reasons.zklogin_token_wrong_aud.ko.cause), false);
    assert.match(S.reasons.zklogin_wrong_aud.ko.cause, /다른 서비스에서 만든 증명입니다/);
    // m6: 영어 문구가 가리키는 zkIdP 버튼 이름 = 래퍼 화면의 영어 버튼 글자
    assert.equal(S.text(ui.rp_idp_btn, 'en'), 'Sign in with zkIdP');
    for (const k of ['rp_zklogin_seen_contrast', 'rp_zklogin_zkidp_none', 'home_user_1']) assert.match(S.text(ui[k], 'en'), /Sign in with zkIdP/, k);
    // 최종 검토 m-5: 래퍼 화면의 영어 문구가 zkIdP 버튼을 버튼에 없는 이름("zkIdP sign-in")으로 따옴표 쳐 부르지 않는다 — 사용자 화면 셋 전부, ui·사유
    for (const page of ['wallet', 'rp', 'attr']) {
      S.page = page; const hits = [];
      for (const [k, e] of Object.entries(ui)) if (/"zkIdP sign-in"/.test(S.text(e, 'en'))) hits.push(k);
      for (const [k, r] of Object.entries(S.reasons)) if (/"zkIdP sign-in"/.test(Object.values(S.reasonText(r, 'en')).join(' '))) hits.push(`reason:${k}`);
      assert.deepEqual(hits, [], `${page}: 버튼에 없는 이름 "zkIdP sign-in"`);
    }
    S.page = 'rp';
    assert.match(S.text(ui.home_op_3, 'en'), /"Sign in with zkIdP" button/);
    // 최종 검토 m-4: 잰 값(이 회로의 RSA 536,212 제약)은 잰 값으로, zkLogin 수치에서 나온 배수는 조건을 달아(알려진 값으로 치면 약 3.4배)
    // 2026-12-11 셀프 피드백 M1·L6: 논문 원문으로 확인한 값(self-feedback-rulings §0) — §5.1 의 110만·66%·14%(약 15.5만)·20%, 배수는 그 15.5만으로 약 3.5배(앞의 "7분의 1 로 치면 3.4배" 는 어림값). SDK 의 30블록은 SDK 소스
    const circ = { ko: S.text(ui.rp_zklogin_c_circuit, 'ko'), en: S.text(ui.rp_zklogin_c_circuit, 'en') };
    // 둘째 차례 m-1: 두 길이는 같은 기준(패딩 포함)으로 — SDK 1,920바이트(30블록) 대 이 재구현 {padded}바이트({blocks}블록 — 서명 대상으로는 {max}바이트)
    assert.equal(circ.ko, '회로 구성이 다릅니다. 논문 §5.1 에 따르면 zkLogin 회로는 약 110만 제약(2^20 조금 넘음)이고 SHA-2 가 약 66%, RSA 가 약 14%(약 15.5만), JWT 해석이 약 20% 입니다. 이 재구현의 RSA 확인은 536,212 제약입니다(같은 RSA 부품만 따로 컴파일해 잰 값) — 논문의 약 15.5만의 약 3.5배입니다. 토큰 길이는 Sui SDK 가 패딩을 포함해 1,920바이트(30블록)까지 받고(SDK 소스에서 확인), 이 재구현은 패딩을 포함해 {padded}바이트({blocks}블록 — 서명 대상으로는 {max}바이트)까지 받습니다.');
    assert.equal(circ.en, 'The circuits are built differently. According to the paper §5.1 the zkLogin circuit has around 1.1 million constraints (slightly above 2^20): SHA-2 about 66%, RSA about 14% (about 155k), JWT parsing about 20%. The RSA check of this re-implementation is 536,212 constraints (measured by compiling the same RSA component on its own) — about 3.5× the paper’s ~155k. As for token length, the Sui SDK accepts up to 1,920 bytes including padding (30 blocks; read in the SDK source), and this re-implementation up to {padded} bytes including padding ({blocks} blocks — {max} bytes of signed part).');
    for (const l of ['ko', 'en']) assert.equal(/3\.4|7분의 1|one seventh/.test(circ[l]), false, `${l}: 어림값 3.4배가 남았다`);
    // 논문이 확인한 수치에는 "알려져 있다" 를 쓰지 않는다 — zkLogin 카드의 모든 문구
    for (const [k, v] of Object.entries(ui).filter(([k]) => k.startsWith('rp_zklogin_'))) { assert.equal(/알려져 있|알려진 값/.test(S.text(v, 'ko')), false, k); assert.equal(/is known to|known figure/.test(S.text(v, 'en')), false, k); }
    // 최종 검토 I-1·m-1: 떠나기 전 확인이 실패해도 같은 사유 — 원인 셋을 한 문장씩, 할 일(로컬 네트워크 허용·다시), 돌아온 뒤면 "증명 서버로 만들기"
    const au = S.reasonText(S.reasons.zklogin_assets_unavailable, 'ko'), aue = S.reasonText(S.reasons.zklogin_assets_unavailable, 'en');
    for (const s of ['zkIdP 서버가 꺼져 있을 수 있습니다.', '그 서버에 증명 자료가 없을 수 있습니다.', '브라우저가 이 서비스 화면에서 그 서버로 가는 요청을 막았을 수 있습니다']) assert.ok(au.cause.includes(s), `원인 "${s}"`);
    assert.match(au.action, /로컬 네트워크/); assert.match(au.action, /"로그인" → "zkLogin 으로 로그인" 을 다시/); assert.match(au.action, /증명 서버로 만들기/);
    assert.match(aue.cause, /may be down/); assert.match(aue.cause, /may not have the proving files/); assert.match(aue.cause, /may have blocked the request/); assert.match(aue.action, /local network/);
    // 최종 검토 m-3: 같은 토큰의 재증명 제한
    for (const l of ['ko', 'en']) { const x = S.reasonText(S.reasons.zklogin_token_reuse_limit ?? {}, l); for (const f of ['title', 'cause', 'action']) assert.ok(x?.[f], `zklogin_token_reuse_limit.${l}.${f}`); }
    assert.match(S.reasons.zklogin_token_reuse_limit.ko.cause, /3번까지만/); assert.match(S.reasons.zklogin_token_reuse_limit.ko.action, /"zkLogin 으로 로그인" 을 다시 누르세요/);
    // 최종 검토 m-7: 끝나지 않은 지난 증명(탭이 죽었다) — 한 줄
    assert.equal(S.text(ui.rp_zklogin_interrupted, 'ko'), '지난 zkLogin 증명이 끝나지 않았습니다 — 탭이 닫혔거나 메모리가 모자랐을 수 있습니다(약 5GB 필요). 다시 하려면 "로그인" → "zkLogin 으로 로그인" 을 누르세요. 메모리가 모자란 기기라면 "증명 서버로 다시 하기" 를 누르세요 — 토큰과 salt 를 증명 서버에 보냅니다.');
    assert.match(S.text(ui.rp_zklogin_interrupted, 'en'), /about 5 GB[\s\S]*"Sign in" → "Sign in with zkLogin"[\s\S]*"Retry on the proving server"/);
    // 둘째 차례 m-6: 그 버튼이 보이지 않을 때의 꼴 — 버튼을 가리키는 문장이 없다
    assert.equal(S.text(ui.rp_zklogin_interrupted_plain, 'ko'), '지난 zkLogin 증명이 끝나지 않았습니다 — 탭이 닫혔거나 메모리가 모자랐을 수 있습니다(약 5GB 필요).');
    assert.equal(S.text(ui.rp_zklogin_interrupted_plain, 'en'), 'The last zkLogin proof did not finish — the tab may have been closed or run out of memory (it needs about 5 GB).');
    // 둘째 차례 m-8: 증명 서버를 고른 길의 진행 줄
    assert.equal(S.text(ui.rp_zklogin_p_server, 'ko'), '증명 서버에 맡겼습니다'); assert.equal(S.text(ui.rp_zklogin_p_server, 'en'), 'Handed to the proving server');
    // 둘째 차례 I-1: 증명 서버를 미리 고른 길에서 증명 서버가 없거나 바쁘면 — 브라우저 결과를 보라고 하지 않고, 고르기를 끄거나(켜져 있을 때) 다시 누르면(그 한 번만이었을 때) 이 브라우저에서 만든다고
    const pu = (k, l) => S.reasonText(S.reasons[k], l);
    assert.equal(pu('zklogin_prover_unavailable', 'ko').action, '브라우저에서 만든 결과가 있으면 그것을 보세요. 증명 서버가 필요하면 build/zklogin 의 증명 키를 두고 데모를 다시 띄우세요.');
    assert.equal(pu('zklogin_prover_unavailable_chosen', 'ko').action, '"로그인" 에서 "브라우저 대신 증명 서버로 만들기" 를 끄고 다시 하면 이 브라우저에서 만듭니다(메모리 약 5GB). 증명 서버가 필요하면 build/zklogin 의 증명 키를 두고 데모를 다시 띄우세요.');
    assert.equal(pu('zklogin_prover_unavailable_chosen', 'en').action, 'In "Sign in", untick "Make the proof on the proving server instead of the browser" and try again — the proof is then made in this browser (about 5 GB of memory). If you need the proving server, put the proving key in build/zklogin and restart the demo.');
    assert.equal(pu('zklogin_prover_unavailable_once', 'ko').action, '"로그인" → "zkLogin 으로 로그인" 을 다시 누르면 이 브라우저에서 만듭니다(메모리 약 5GB — 모자란 기기라면 증명 서버가 돌아온 뒤에 하세요). 증명 서버가 필요하면 build/zklogin 의 증명 키를 두고 데모를 다시 띄우세요.');
    assert.equal(pu('zklogin_prover_unavailable_once', 'en').action, 'Press "Sign in" → "Sign in with zkLogin" again — the proof is then made in this browser (about 5 GB of memory; on a device short of memory, wait until the proving server is back). If you need the proving server, put the proving key in build/zklogin and restart the demo.');
    assert.equal(pu('zklogin_prover_busy_chosen', 'ko').action, '30~60초 뒤에 "증명 서버로 만들기" 를 누르세요. 기다리지 않으려면 "로그인" 에서 "브라우저 대신 증명 서버로 만들기" 를 끄고 다시 하세요 — 이 브라우저에서 만듭니다(메모리 약 5GB).');
    assert.equal(pu('zklogin_prover_busy_once', 'ko').action, '30~60초 뒤에 "증명 서버로 만들기" 를 누르세요. 기다리지 않으려면 "로그인" → "zkLogin 으로 로그인" 을 다시 누르세요 — 이 브라우저에서 만듭니다(메모리 약 5GB).');
    for (const k of ['zklogin_prover_unavailable_chosen', 'zklogin_prover_unavailable_once', 'zklogin_prover_busy_chosen', 'zklogin_prover_busy_once']) for (const l of ['ko', 'en']) {
      const base = pu(k.replace(/_(chosen|once)$/, ''), l), x = pu(k, l);
      assert.equal(x.title, base.title, `${k}.${l}.title`); assert.equal(x.cause, base.cause, `${k}.${l}.cause`);
      assert.equal(/결과를 보세요|result made in the browser/.test(x.action), false, `${k}.${l}: 브라우저 결과를 보라고 한다`);
    }
    // 따옴표 속 이름 = 실제 글자(고르기 줄의 앞부분·버튼)
    assert.ok(S.text(ui.rp_zklogin_server_pick, 'ko').startsWith('브라우저 대신 증명 서버로 만들기')); assert.ok(S.text(ui.rp_zklogin_server_pick, 'en').startsWith('Make the proof on the proving server instead of the browser'));
    assert.equal(S.text(ui.rp_zklogin_server_btn, 'ko'), '증명 서버로 만들기'); assert.equal(S.text(ui.rp_zklogin_server_btn, 'en'), 'Make the proof on the proving server');
    // 2026-12-11 셀프 피드백 H4: 증명 서버 고르기·다시 하기 버튼 — 따옴표 속 버튼 이름 = 버튼 글자
    assert.equal(S.text(ui.rp_zklogin_retry_server_btn, 'ko'), '증명 서버로 다시 하기'); assert.equal(S.text(ui.rp_zklogin_retry_server_btn, 'en'), 'Retry on the proving server');
    assert.equal(S.text(ui.rp_zklogin_server_pick, 'ko'), '브라우저 대신 증명 서버로 만들기(메모리 약 5GB 가 없는 기기) — 토큰과 salt 를 증명 서버에 보냅니다');
    assert.equal(S.text(ui.rp_zklogin_c_same_server_chosen, 'ko'), '이 zkLogin 증명은 고른 대로 증명 서버(같은 snarkjs, zkIdP 서버와 같은 기계의 Node)가 만들었습니다 — 브라우저에서 잰 zkIdP 증명 시간과 같은 조건이 아닙니다.');
    assert.equal(/브라우저에서 만들지 못해/.test(S.text(ui.rp_zklogin_c_same_server_chosen, 'ko')), false);
    assert.equal(S.text(ui.rp_zklogin_v_not_downloaded, 'ko'), '— (받지 않았습니다)'); assert.equal(S.text(ui.rp_zklogin_v_server, 'ko'), '— (증명 서버가 만들었습니다)');
    // M9: 5분 상한은 받기까지 포함 — 원인에 "받는 데 오래 걸렸을 수도"
    assert.match(S.reasons.zklogin_browser_prove_failed.ko.cause, /5분\(증명 자료 받기 포함\)[\s\S]*증명 자료를 받는 데 오래 걸렸을 수도 있습니다\.$/);
    assert.match(S.reasons.zklogin_browser_prove_failed.en.cause, /including the download of the proving files[\s\S]*may also have taken long/);
    // M3: 카드 제목 — "로그인됨" 이라 하지 않는다
    assert.equal(S.text(ui.rp_zklogin_done_title, 'ko'), 'zkLogin 증명 확인됨(비교 시연)'); assert.equal(S.text(ui.rp_zklogin_done_title, 'en'), 'zkLogin proof verified (comparison demo)');
    // M5: 무엇의 비율인지
    assert.equal(S.text(ui.rp_zklogin_size2, 'ko'), '회로 크기: 이 zkLogin 재구현 {zl} 제약 · zkIdP 로그인 증명 {zi} 제약(제약 수로 약 {x}배).');
    // H1: 공유 ID 의 첫 문장 · "가르지 못합니다" 문장은 없다 · 논문 §4.4 · state 와 중계 화면(M6)
    assert.equal(S.text(ui.rp_zklogin_seen_shared, 'ko'), 'Google 은 누가(sub) 이 로그인을 클라이언트 ID {cid} 로 하는지 압니다 — 이 데모에서는 두 서비스가 그 ID 를 함께 써서 aud 만으로는 둘이 같아 보입니다(실제 배포에서는 서비스마다 ID 가 다릅니다).');
    assert.equal(ui.rp_zklogin_shared, undefined);
    for (const [k, v] of Object.entries(ui).filter(([k]) => k.startsWith('rp_zklogin_'))) assert.equal(/가르지 못합니다|cannot tell the two services apart/.test(S.text(v, 'ko') + S.text(v, 'en')), false, k);
    assert.equal(S.text(ui.rp_zklogin_seen, 'ko'), 'Google 은 누가(sub) 이 로그인을 {service}(클라이언트 ID {cid})에서 하는지 압니다 — 토큰의 aud 가 그 ID 입니다.');
    assert.equal(S.text(ui.rp_zklogin_seen_contrast, 'ko'), 'zkIdP 로 로그인하면 Google 은 누가 zkIdP 에 로그인하는지 알 뿐, 어느 서비스인지는 모릅니다.');   // L10
    assert.equal(S.text(ui.rp_zklogin_seen_shared, 'en'), 'Google knows who (sub) signs in with client ID {cid} — in this demo the two services share that ID, so by aud alone the two look the same (in a real deployment each service has its own ID).');
    // 둘째 차례 §4.4 의 맥락: 원문의 무게(OAuth 에서 오는 작은 누출) 그대로
    assert.equal(S.text(ui.rp_zklogin_seen_paper, 'ko'), 'zkLogin 논문(arXiv:2401.11735v2)도 §4.4 에서 OP(여기서는 Google)는 한 앱을 쓰는 사용자 전체를 안다고 적고, 이것을 OAuth 에서 오는 작은 누출이라 부릅니다.');
    assert.equal(S.text(ui.rp_zklogin_seen_paper, 'en'), 'The zkLogin paper (arXiv:2401.11735v2) also states in §4.4 that the OP (here Google) knows the set of all users of a given app, and calls this a small privacy leak stemming from the way OAuth works.');
    assert.equal(S.text(ui.rp_zklogin_c_relay, 'en'), 'In this demo the request carries the service address in the state sent to Google (to find the way back), and the return address is this demo’s relay page (/google-relay, served by the zkIdP server) — so in this demo Google sees the service through state as well as aud. The token comes back after the # of the address and the relay page hands it on to this service page; it does not go to a server.');
    assert.equal(S.text(ui.rp_zklogin_c_relay, 'ko'), '이 데모의 요청은 Google 로 가는 state 에 서비스 주소를 싣고(돌아올 길을 찾으려고), 돌아올 주소는 이 데모의 중계 화면(zkIdP 서버가 내는 /google-relay)입니다 — 그래서 이 데모의 Google 은 aud 말고 state 로도 서비스를 봅니다. 토큰은 주소의 # 뒤에 실려 와 중계 화면이 이 서비스 화면으로 넘기며, 서버로는 가지 않습니다.');
    // H2: 왜 zkIdP 의 증명이 작은가(옛 비교 문서 2부의 낱말 — "중간 발급자")
    // 둘째 차례 m-9: 옛 비교 문서의 세 부분(SHA-2 해시·RSA 서명·본문 해석), "자격증명과 등록부"(전체 플로우 표의 "증명이 확인하는 것" 안에서)
    assert.equal(S.text(ui.rp_zklogin_why_small, 'ko'), 'zkIdP 의 증명이 작은 까닭: zkIdP 는 Google 토큰의 검증을 증명 밖에서(zkIdP 서버가) 하고, 증명은 zkIdP 가 서명한 자격증명과 등록부를 확인합니다. zkLogin 은 Google 토큰의 검증(SHA-2 해시·RSA 서명·본문 해석)을 증명 안에서 합니다 — 그만큼 회로가 크고, 그 대신 중간 발급자를 믿지 않아도 됩니다.');
    assert.equal(S.text(ui.rp_zklogin_why_small, 'en'), 'Why the zkIdP proof is small: zkIdP verifies the Google token outside the proof (on the zkIdP server), and the proof checks the credential zkIdP signed and the registry. zkLogin verifies the Google token (SHA-2 hash, RSA signature and payload parsing) inside the proof — so its circuit is larger, and in exchange no intermediate issuer has to be trusted.');
    // H3: 스레드 문장 — 같은 틀에서 잰 값(rulings §9)
    // 둘째 차례 m-3: 잰 그대로 — 쓸 수 있는 메모리, 측정을 멈춤, 8개 약 26초 대 4개 약 28~33초
    assert.equal(S.text(ui.rp_zklogin_c_same, 'ko'), '두 증명 시간은 같은 증명기(snarkjs)·같은 브라우저로 잰 값입니다. 이 zkLogin 증명은 메모리를 줄이려고 스레드 {n}개로 만들었고(이 브라우저의 기본은 {hc}개), zkIdP 증명은 기본 수를 씁니다. 이 데모를 만든 PC(논리 코어 16개, 쓸 수 있는 메모리 약 12GB)에서 재 보니 기본 16개로는 10GB 를 넘겨 측정을 멈췄고, 증명 단계만 보면(witness 제외) 8개로는 약 26초, 4개로는 약 28~33초였습니다. zkIdP 증명도 그 PC 에서 스레드 4개로 재면 증명 단계가 약 1.1초입니다(따로 잰 값 — 표의 zkIdP 시간은 승인 창이 기본 스레드로 잰 값입니다).');
    assert.equal(S.text(ui.rp_zklogin_c_same, 'en'), 'Both proof times were measured with the same prover (snarkjs) in the same browser. This zkLogin proof used {n} threads to save memory (this browser’s default is {hc}); the zkIdP proof uses the default. Measured on the PC this demo was built on (16 logical cores, about 12 GB of memory available): with the default 16 threads it went over 10 GB and the measurement was stopped; for the proving step alone (witness excluded) it took about 26 s with 8 threads and about 28–33 s with 4. The zkIdP proof with 4 threads on that PC takes about 1.1 s for the proving step (measured separately — the zkIdP time in the table is what the approval window measured with the default threads).');
    assert.equal(/거의 같|about the same|끝나지 않았/.test(S.text(ui.rp_zklogin_c_same, 'ko') + S.text(ui.rp_zklogin_c_same, 'en')), false);
    // M7: 공개 값·식·해석 수준
    // 둘째 차례 m-2: "해시 하나로 묶는다" 의 출처는 Sui 의 문서(식은 확인하지 못함) — 논문이 아니다
    // 셋째 차례 §2(2026-12-11 원문 확인): 문서는 "public input hash" 를 말할 뿐 무엇을 어떻게 묶는지는 적지 않는다
    assert.equal(S.text(ui.rp_zklogin_c_impl, 'ko'), 'Sui 의 문서는 \'공개 입력 해시(public input hash)\' 를 말합니다(무엇을 어떻게 묶는지는 적지 않습니다) — 이 재구현은 묶지 않고 7개를 그대로 냅니다. 발급자(iss)·공개키를 줄이는 식(iss_F·modulus_F)은 이 재구현이 스스로 정했습니다. 토큰 본문의 해석은 시연용 수준입니다 — Google 이 내는 모양만 읽고, zkLogin 의 회로처럼 다듬어 검증된 것이 아닙니다.');
    assert.equal(S.text(ui.rp_zklogin_c_impl, 'en'), 'Sui’s documentation speaks of a ‘public input hash’ (it does not say what is bound or how) — this re-implementation does not hash its public inputs and outputs all 7. The formulas that reduce the issuer (iss) and the public key (iss_F, modulus_F) are its own choice. Its parsing of the token payload is demonstration-grade — it reads only the shape Google issues and is not refined and verified like the zkLogin circuit.');
    // M2: 증명 서버 결과 — 이 데모의 증명 서버와 논문의 증명 서버
    for (const k of ['rp_zklogin_server_sent', 'rp_zklogin_server_sent_addr', 'rp_zklogin_server_sent_only']) assert.match(S.text(ui[k], 'ko'), / 이 데모의 증명 서버는 같은 snarkjs\(Node\)입니다 — 논문의 증명 서버는 전용 증명기\(rapidsnark\)로 약 2\.8초입니다\(논문 §5\.2\)\.$/, k);
    // 둘째 차례 m-4: 브라우저 증명이 없는 카드 — "도" 없이, zk_addr 는 다시 보이지 않는다
    assert.equal(S.text(ui.rp_zklogin_server_sent_only, 'ko'), '토큰과 salt 를 증명 서버에 보냈습니다 — 서버가 잰 증명 {s}초(witness {w}초 + 증명 {p}초), 오간 시간 {rt}초. 서비스가 이 증명을 확인했습니다. 이 데모의 증명 서버는 같은 snarkjs(Node)입니다 — 논문의 증명 서버는 전용 증명기(rapidsnark)로 약 2.8초입니다(논문 §5.2).');
    assert.equal(S.text(ui.rp_zklogin_server_sent_only, 'en'), 'Sent the token and the salt to the proving server — proof measured by the server {s} s (witness {w} s + proof {p} s), round trip {rt} s. The service verified this proof. This demo’s proving server is the same snarkjs (Node) — the paper’s proving server uses a dedicated prover (rapidsnark), about 2.8 s (paper §5.2).');
    assert.equal(/\{addr\}/.test(S.text(ui.rp_zklogin_server_sent_only, 'ko') + S.text(ui.rp_zklogin_server_sent_only, 'en')), false);
    // 둘째 차례 m-11: 값이 0 이거나 없는 칸
    assert.equal(S.text(ui.rp_zklogin_v_missing, 'ko'), '—'); assert.equal(S.text(ui.rp_zklogin_v_missing, 'en'), '—');
    // L1·L2·L4·L5·L13: 단위는 붙여 쓰고(한글), 0.1초 미만, "시연용이라", 바이트는 분수 꼴이 아니다, 기능 이름 하나
    for (const k of ['rp_zklogin_p_assets', 'rp_zklogin_p_assets_of', 'rp_zklogin_p_assets_done', 'rp_zklogin_v_assets']) assert.equal(/\d\} MB|\d MB/.test(S.text(ui[k], 'ko')), false, k);
    assert.equal(S.text(ui.rp_zklogin_v_lt, 'ko'), '0.1초 미만');
    assert.equal(S.text(ui.rp_zklogin_no_session, 'ko'), '이 서비스의 계정·세션은 만들지 않았습니다 — 시연용이라 새로 고치면 이 카드는 사라집니다.');
    for (const k of ['rp_zklogin_too_long_summary', 'rp_zklogin_c_len']) { assert.equal(/\{n\}\/\{max\}/.test(S.text(ui[k], 'ko') + S.text(ui[k], 'en')), false, k); assert.match(S.text(ui[k], 'ko'), /\{n\}바이트[\s\S]*\(이 회로의 최대 \{max\}바이트\)/, k); }
    for (const k of ['rp_zklogin_off_no_google_id', 'rp_zklogin_off_no_redirect', 'rp_zklogin_off_no_vkey', 'rp_zklogin_off']) assert.match(S.text(ui[k], 'ko'), /zkLogin 비교 로그인을/, k);
    // 최종 검토 m-8: 키를 다시 만든 뒤 SYNC 없이 띄우면 서비스가 옛 검증 키를 쓴다 — 짧은 한 마디
    assert.match(S.reasons.zklogin_bad_proof.ko.cause, /옛 검증 키/); assert.match(S.reasons.zklogin_bad_proof.ko.action, /SYNC=1/);
    // 조정자 결정(최종 검토 "판단하지 않은 것" 1): 이 데모에서는 zkIdP 서버가 zkLogin 을 쓴 서비스를 본다 — "자세히" 의 한 문장
    assert.equal(S.text(ui.rp_zklogin_c_where_seen, 'ko'), '그래서 이 데모에서는 zkIdP 서버가 어느 서비스의 화면에서 zkLogin 을 시도했는지 봅니다 — Google 로 떠나기 전의 확인, 증명 자료 받기, 증명 서버 요청이 그 서버로 갑니다(Google 에서 그만둔 시도도 보입니다). "zkIdP 로 로그인" 에서는 서비스 화면이 승인 창을 여는 것 말고 zkIdP 서버에 요청을 보내지 않습니다.');
    assert.match(S.text(ui.rp_zklogin_c_where_seen, 'en'), /zkIdP server sees which service’s page attempted zkLogin[\s\S]*abandoned at Google[\s\S]*"Sign in with zkIdP"/);
  } finally { S.wrapper = save.w; S.page = save.p; S.noSnap = save.n; }
  // 화면·번들·증명 서버가 쓰는 zklogin_ 사유 리터럴(기본값·fail(…) 포함 — 위 reason: 훑기가 못 보는 꼴, 회로 파일 이름 zklogin_like* 는 빼고)이 전부 사전에 있다; 화면의 꼬리표 없는 오류 기본값은 zklogin_page_error
  const root = new URL('../', import.meta.url), missing = [];
  for (const f of ['mode3/rp.html', 'mode3/common/zklogin_page.js', 'mode3/common/zklogin_worker.js', 'mode3_zklogin_prover.js', 'lib/mode3_rp_zklogin.js', 'lib/mode3_user_app_routes.js']) {
    for (const m of fs.readFileSync(new URL(f, root), 'utf8').matchAll(/'(zklogin_[a-z0-9_]+)'/g)) if (!m[1].startsWith('zklogin_like') && !S.reasons[m[1]]) missing.push(`${m[1]}@${f}`);
  }
  assert.deepEqual(missing, [], '사전에 없는 zklogin_ 사유');
  const rpHtml = fs.readFileSync(new URL('mode3/rp.html', root), 'utf8');
  assert.match(rpHtml, /const reason = e\?\.reason \?\? 'zklogin_page_error';/);
  assert.equal(/fail\('rp_unreachable'\)/.test(fs.readFileSync(new URL('mode3/common/zklogin_page.js', root), 'utf8')), false, 'zkLogin 진행 중의 fetch 실패가 "로그인을 시작하지 못했습니다" 문구(rp_unreachable)로 간다');
  assert.equal(/'zklogin_wrong_aud'/.test(fs.readFileSync(new URL('mode3_zklogin_prover.js', root), 'utf8')), false, '증명 서버가 서비스의 사유 zklogin_wrong_aud 를 낸다');
  // 2026-12-11 셀프 피드백 M8: 전체 플로우의 zkLogin 그림은 크기·시간을 서비스 화면의 카드로 가리킨다(옛 "측정 조건이 달라 싣지 않았습니다" 는 지금과 맞지 않는다)
  const flowHtml = fs.readFileSync(new URL('mode3/common/flow.html', root), 'utf8');
  // 2026-12-13(zkLogin 방식 최종 검토 I-3): 무거운 증명 버튼은 ZKLOGIN_PROOF=1 일 때만 있다 — 문장은 늘 있는 "zkLogin 방식 비교" 카드를 가리키고 그 조건을 말한다
  assert.ok(flowHtml.includes('크기·시간은 서비스 화면의 "zkLogin 방식 비교" 카드에 있습니다(브라우저에서 실제로 증명하는 "zkLogin 으로 로그인" 은 <code>ZKLOGIN_PROOF=1</code> 로 띄웠을 때만 보입니다).'), 'flow.html 의 zkLogin 비교 문장');
  assert.equal(flowHtml.includes('결과 카드가 조건과 함께 보입니다'), false, '숨은 버튼의 카드를 가리킨다');
  assert.equal(flowHtml.includes('측정 조건이 달라 싣지 않았습니다'), false);
  // 다른 문구는 그대로 바뀐다(keepTerms 는 그 항목에만)
  try { S.wrapper = true; assert.equal(S.wrapperText('임시 키', 'ko'), '세션 키'); } finally { S.wrapper = save.w; }
});

// 2026-12-13(스펙 zkl-style-login §8·§11): "zkLogin 방식" 의 선택 창 갈래. 2026-12-23(스펙 attacks-counter-multinode §2.1 — 사용자 지시 "사용자 창에 저렇게 띄우지 말고"):
// 서비스 화면의 비교 카드와 그 문구를 걷었다 — 남는 것은 버튼·설명 한 줄·로그인 성공 문장과, 받은 토큰의 본문 칸("zkIdP 가 이 서비스에 알려 준 것")의 머리 줄
t('zkLogin 방식 문구: 버튼·설명·로그인 성공·토큰 칸의 머리 줄만 — ko·en, 래퍼 변형에서도 그대로; 비교 카드의 문구는 사전에 없다', () => {
  const ui = S.ui, save = { w: S.wrapper, p: S.page, n: S.noSnap };
  const keys = Object.keys(ui).filter((k) => k.startsWith('rp_zkl_'));
  assert.deepEqual(keys.sort(), ['rp_zkl_btn', 'rp_zkl_desc', 'rp_zkl_login_ok']);
  try {
    S.wrapper = true; S.noSnap = true; S.page = 'rp';
    for (const k of [...keys, 'rp_seen_zkl']) for (const l of ['ko', 'en']) { assert.ok(typeof ui[k][l] === 'string' && ui[k][l], `${k}.${l}`); assert.equal(S.text(ui[k], l), ui[k][l], `${k}.${l}: 래퍼 변형에서 바뀌었다`); }
    assert.equal(S.text(ui.rp_zkl_btn, 'ko'), 'zkLogin 방식으로 로그인');
    assert.equal(S.text(ui.rp_zkl_desc, 'ko'), '비교용 — zkIdP 가 이 서비스를 알고, 서비스는 모든 서비스에서 같은 식별자(sub)를 받습니다. 증명은 만들지 않습니다.');
    assert.equal(S.text(ui.rp_seen_zkl, 'ko'), 'zkLogin 방식으로 로그인했습니다.');
    // 최종 검토 I-1: 홈 머리말은 수단을 밝힌다
    assert.match(S.text(ui.home_desc, 'ko'), /^"zkIdP 로 로그인" 하면 /); assert.match(S.text(ui.home_desc, 'en'), /^With "Sign in with zkIdP", /);
    // 무거운 zkLogin 과 이름이 섞이지 않는다
    assert.notEqual(S.text(ui.rp_zkl_btn, 'ko'), S.text(ui.rp_zklogin_btn, 'ko')); assert.notEqual(S.text(ui.rp_zkl_btn, 'en'), S.text(ui.rp_zklogin_btn, 'en'));
    // 걷은 키(카드·열·안내) — 사전에 없다. 세션 없는 갈래(2026-12-21 T6)의 키도 그대로 없다
    for (const k of ['rp_zkl_title', 'rp_zkl_first', 'rp_zkl_col_zkidp', 'rp_zkl_col_zkl', 'rp_zkl_col_zkl_note', 'rp_zkl_close_btn', 'rp_zkl_r_aud', 'rp_zkl_r_sub', 'rp_zkl_r_ppid', 'rp_zkl_r_proof', 'rp_zkl_r_eth',
      'rp_zkl_v_aud_zk', 'rp_zkl_v_aud_zkl', 'rp_zkl_v_sub_zk', 'rp_zkl_v_sub_zkl', 'rp_zkl_v_proof_zk', 'rp_zkl_v_proof_zk_typ', 'rp_zkl_v_proof_zkl', 'rp_zkl_v_eth_zk', 'rp_zkl_v_eth_zkl', 'rp_zkl_fact_proof', 'rp_zkl_fact_sub', 'rp_zkl_jwt', 'rp_zkl_fact_admin',
      'admin_col_seen_zkl', 'admin_zkl_note',
      'rp_zkl_btn_nosession', 'rp_zkl_desc_nosession', 'rp_zkl_no_session', 'rp_zkl_v_eth_zkl_none', 'user_auth_zkl_cmp_title', 'user_auth_zkl_cmp_label', 'user_auth_zkl_cmp_line', 'user_zkl_cmp_to_google', 'user_zkl_cmp_passkey_cancelled']) assert.equal(k in ui, false, `걷은 문구가 남았다: ${k}`);
    assert.equal('zkl_cmp_failed' in S.verdicts, false, '세션 없는 갈래의 실패 머리말이 남았다: zkl_cmp_failed');
  } finally { S.wrapper = save.w; S.page = save.p; S.noSnap = save.n; }
  // M1: 계정 폐기의 문장은 "zkIdP 로 로그인" 한 세션으로 좁히고, zkLogin 방식의 세션(서비스의 쿠키)에는 닿지 않는다고 말한다
  try {
    S.wrapper = true; S.noSnap = true; S.page = 'wallet';
    for (const k of ['confirm_wrap_revoke_account', 'wallet_wrap_account_revoked_summary', 'user_lock_lost_reg']) {
      const ko = S.text(ui[k], 'ko'), en = S.text(ui[k], 'en');
      assert.equal(/(^|[^"])모든 서비스의 로그인/.test(ko.replace(/"zkIdP 로 로그인" 한 모든 서비스의 로그인/g, '')), false, `${k}.ko: 범위 없는 "모든 서비스의 로그인" — ${ko}`);
      assert.ok(ko.includes('"zkIdP 로 로그인" 한 모든 서비스의 로그인') && ko.includes('zkLogin 방식으로 만든 세션은 서비스가 쿠키만으로 이어 가는 세션이라') && ko.includes('로그아웃하거나, 그 서비스에 다른 방식으로 로그인하거나, 서비스가 다시 시작할 때 끝납니다'), `${k}.ko: ${ko}`);
      assert.ok(en.includes('Sign in with zkIdP') && en.includes('zkLogin-style') && en.includes('on its cookie alone') && en.includes('sign in to that service another way') && en.includes('restarts'), `${k}.en: ${en}`);
    }
    const uiJs = fs.readFileSync(new URL('../mode3/user/ui.js', import.meta.url), 'utf8');
    assert.equal(/\|\| '모든 서비스의 로그인/.test(uiJs), false, 'ui.js 의 기본 글자에 범위 없는 문장이 남았다');
  } finally { S.wrapper = save.w; S.page = save.p; S.noSnap = save.n; }
  const rpHtml = fs.readFileSync(new URL('../mode3/rp.html', import.meta.url), 'utf8');
  for (const id of ['zklBtn', 'zklDesc']) assert.ok(rpHtml.includes(`id="${id}"`), id);
  for (const name of ['zklCard', 'renderZklCard', 'zklTable', 'rp.zklSeen', 'rp.zkidLast', 'closeZklCard']) assert.equal(rpHtml.includes(name), false, `rp.html 에 걷은 이름 ${name} 가 남았다`);
  assert.equal(fs.readFileSync(new URL('../mode3/common/rp.css', import.meta.url), 'utf8').includes('zkl-panel'), false, '카드만을 위한 CSS 가 남았다');
  assert.ok(/id="zkloginBtn" class="social-btn zk-choice" hidden/.test(rpHtml), '무거운 zkLogin 버튼이 처음부터 숨어 있지 않다(D7)');
  for (const k of new Set([...rpHtml.matchAll(/tt\('(rp_zkl_[a-z_]+)'/g)].map((m) => m[1]))) assert.ok(ui[k], `rp.html 이 없는 문구 ${k} 를 쓴다`);
});

// 2026-12-23(스펙 attacks-counter-multinode §2.2~§2.5): 공격 셋의 관리자 화면 문구 — ko·en, 관리자 화면의 낱말("RP"), 실패 쪽 문장은 한 일과 본 것만, 영어에 아포스트로피 없음
t('공격 시연 문구: zkIdP 관리자(발급 기록·사용자 찾기)·서비스 관리자(기록 합치기) — 문장이 참인 범위', () => {
  const ui = S.ui, save = { w: S.wrapper, p: S.page, n: S.noSnap };
  const keys = Object.keys(ui).filter((k) => k.startsWith('admin_attack_') || k.startsWith('rp_attack_'));
  for (const k of ['admin_attack_visits_title', 'admin_attack_visits_desc', 'admin_attack_visits_all', 'admin_attack_visits_empty', 'admin_attack_zkid_unknown', 'admin_attack_whois_rrp_label', 'admin_attack_whois_found_recomputed', 'admin_attack_whois_collusion', 'admin_attack_whois_rrp_hint', 'admin_attack_whois_recomputed_note', 'admin_attack_match_auid_s_recomputed',
    'admin_attack_whois_title', 'admin_attack_whois_desc', 'admin_attack_whois_btn', 'admin_attack_whois_found', 'admin_attack_whois_none', 'admin_attack_whois_failed',
    'rp_attack_title', 'rp_attack_desc', 'rp_attack_export_btn', 'rp_attack_link_btn', 'rp_attack_sum_zkl', 'rp_attack_sum_zkid', 'rp_attack_paste_empty', 'rp_attack_err_bad_json', 'rp_attack_err_bad_format', 'rp_attack_err_same_service', 'rp_attack_err_mine_bad', 'rp_attack_pairs_none']) assert.ok(keys.includes(k), k);
  try {
    S.wrapper = true; S.noSnap = true; S.page = 'admin';
    for (const k of keys) for (const l of ['ko', 'en']) {
      const s = S.text(ui[k], l); assert.ok(s, `${k}.${l}`);
      if (l === 'en') assert.equal(/['’]/.test(s), false, `${k}.en 에 아포스트로피: ${s}`);
      // 2026-12-24 고치기 F7(검토 m7)·F12: 두 관리자 화면 모두 "RP" — 서비스 관리자 화면의 카드(rp_attack_*)도 본다. 예외 없음(rp_attack_err_bad_format 의 service 는 JSON 칸 이름)
      assert.equal(/서비스/.test(l === 'ko' ? s : ''), false, `${k}: 관리자 화면은 "RP" 라고 쓴다 — ${s}`);
      if (l === 'en' && k !== 'rp_attack_err_bad_format') assert.equal(/\bservices?\b/i.test(s), false, `${k}.en: 관리자 화면은 "RP" 라고 쓴다 — ${s}`);
    }
    assert.equal(S.text(ui.admin_attack_visits_title, 'ko'), '발급 기록으로 본 사용자의 RP 이용');
    assert.equal(S.text(ui.admin_attack_visits_title, 'en'), 'RP use seen from the issuance record');
    { const h = fs.readFileSync(new URL('../mode3/cia_admin.html', import.meta.url), 'utf8');
      assert.ok(h.includes('<h3 data-i18n="admin_attack_visits_title">발급 기록으로 본 사용자의 RP 이용</h3>') && h.includes("'admin_attack_visits_title', '발급 기록으로 본 사용자의 RP 이용'"), 'cia_admin.html 의 발급 기록 카드 기본 글자');
      assert.equal(h.includes('사용자의 서비스 이용'), false, 'cia_admin.html 에 옛 제목이 남았다'); }
    assert.equal(S.text(ui.admin_attack_whois_title, 'ko'), 'RP 가 건넨 식별자로 사용자 찾기');
    assert.equal(S.text(ui.rp_attack_title, 'ko'), '다른 RP 와 기록 합치기');
    assert.equal(S.text(ui.admin_attack_whois_title, 'en'), 'Find a user from an identifier an RP handed over');
    assert.equal(S.text(ui.rp_attack_title, 'en'), 'Combine records with another RP');
    // 화면의 기본 글자(번역 전)와 절 메뉴의 기본 글자도 같은 제목이다
    const ciaHtml = fs.readFileSync(new URL('../mode3/cia_admin.html', import.meta.url), 'utf8'), rpHtml = fs.readFileSync(new URL('../mode3/rp_admin.html', import.meta.url), 'utf8');
    assert.ok(ciaHtml.includes('<h3 data-i18n="admin_attack_whois_title">RP 가 건넨 식별자로 사용자 찾기</h3>') && ciaHtml.includes("'admin_attack_whois_title', 'RP 가 건넨 식별자로 사용자 찾기'"), 'cia_admin.html 의 기본 글자');
    assert.ok(rpHtml.includes('<h3 data-i18n="rp_attack_title">다른 RP 와 기록 합치기</h3>'), 'rp_admin.html 의 기본 글자');
    for (const h of [ciaHtml, rpHtml]) assert.equal(/서비스가 건넨 식별자|다른 서비스와 기록/.test(h), false, '옛 제목이 화면에 남았다');
    // zkIdP 줄(2026-12-24 사용자 결정 D1): 결과가 정해진 대조(arid_s 를 날 arid 와 견줌)를 걷었다 — zkIdP 가 실제로 받은 것만(가려진 값뿐, r_rp 는 오지 않는다). 등록부 없는 구성의 zkIdP 는 계정에 arid_s 를 남기므로 "이 기록에는" 남기지 않는다고만 말한다
    assert.equal(Demo_t(ui.admin_attack_zkid_unknown, {}), '발급 요청만으로는 알 수 없음 — RP 를 가리키는 값은 r_rp 로 가려진 채(arid_s·auid_s)로만 오고, r_rp 는 zkIdP 에 오지 않습니다');
    assert.equal('admin_attack_zkid_matched' in ui, false, '결과가 정해진 대조의 문구가 남았다');
    { const dk = S.text(ui.admin_attack_visits_desc, 'ko'), de = S.text(ui.admin_attack_visits_desc, 'en');
      assert.ok(dk.includes('r_rp 는 zkIdP 에 오지 않고, 가려진 값도 이 기록에는 남기지 않습니다'), dk); assert.ok(de.includes('never reaches the zkIdP') && de.includes('not kept in this record'), de);
      assert.equal(/견주고|견줬으나/.test(dk), false, `정해진 대조를 말한다: ${dk}`);
      for (const k of ['admin_attack_visits_desc', 'admin_attack_zkid_unknown']) for (const l of ['ko', 'en']) assert.equal(/등록된|registered/.test(S.text(ui[k], l)), false, `${k}.${l}: ${S.text(ui[k], l)}`); }
    // 공모(D1): 짝으로 찾았을 때의 두 줄, 짝 없이 못 찾았을 때의 한 줄
    assert.equal(Demo_t(ui.admin_attack_whois_found_recomputed, { email: 'z@x', name: 'zkONE', uid: '12' }), 'z@x — RP zkONE 에 로그인한 사용자입니다. 같은 값: 이 계정의 auid 와 그 RP 의 arid, 건넨 r_rp 로 다시 계산한 auid_s (uid 12)');
    assert.ok(Demo_t(ui.admin_attack_whois_collusion, {}).includes('공모'));
    assert.equal(Demo_t(ui.admin_attack_whois_rrp_hint, {}), 'auid_s 는 RP 가 r_rp 를 함께 건네면 다시 계산해 견줄 수 있습니다.');
    // 사용자 찾기의 못 찾음: "기록에 없습니다 — 견준 것" 까지만, 단정하지 않는다
    const none = Demo_t(ui.admin_attack_whois_none, { n: 3 });
    assert.ok(none.startsWith('이 zkIdP 의 기록에 없습니다 — 견준 것: 계정 3개의 '), none);
    for (const k of keys) assert.equal(/찾을 수 없|알 수 없다|cannot be found|impossible/.test(S.text(ui[k], 'ko') + S.text(ui[k], 'en')), false, `${k}: 단정하는 문장`);
    // 맞춰 보기의 요약(스펙 §2.3 의 꼴)
    assert.equal(Demo_t(ui.rp_attack_sum_zkl, { a: 2, b: 3, k: 6 }), 'zkLogin 방식 기록 2 × 3 쌍 가운데 6쌍이 이어짐');
    assert.equal(Demo_t(ui.rp_attack_sum_zkid, { c: 1, d: 2, k: 0, names: 'ppid·r_s' }), 'zkIdP 로 로그인 기록 1 × 2 쌍 가운데 0쌍 — 견준 값: ppid·r_s');
  } finally { S.wrapper = save.w; S.page = save.p; S.noSnap = save.n; }
  for (const c of ['whois_bad_value', 'whois_bad_r_rp']) { const r = S.reasons[c]; assert.ok(r && r.where === 'aa', c); for (const l of S.langs) for (const f of ['title', 'cause', 'action']) assert.ok(r[l]?.[f], `${c}.${l}.${f}`); assert.equal(/['’]/.test(r.en.title + r.en.cause + r.en.action), false); }
  const adminHtml = fs.readFileSync(new URL('../mode3/cia_admin.html', import.meta.url), 'utf8'), rpAdminHtml = fs.readFileSync(new URL('../mode3/rp_admin.html', import.meta.url), 'utf8');
  for (const id of ['secAttackVisits', 'visitsAccount', 'visits', 'secAttackWhois', 'whoisValue', 'whoisRrp', 'whoisBtn', 'whoisResult']) assert.ok(adminHtml.includes(`id="${id}"`), id);
  for (const name of ['lastZkl', 'admin_col_seen_zkl', 'admin_zkl_note']) assert.equal(adminHtml.includes(name), false, `cia_admin.html 에 걷은 이름 ${name}`);
  for (const id of ['attackCard', 'attackExportBtn', 'attackExport', 'attackExportCopy', 'attackPaste', 'attackLinkBtn', 'attackResult']) assert.ok(rpAdminHtml.includes(`id="${id}"`), id);
  assert.ok(rpAdminHtml.includes('<script src="/common/attack_link.js"></script>'), 'rp_admin.html 이 맞추는 식을 읽지 않는다');
});
/** Demo.t 의 자리 채우기와 같은 식(사전의 ko 를 래퍼 변형까지 거쳐). */
function Demo_t(entry, vars, lang = 'ko') { let s = S.text(entry, lang); for (const [n, v] of Object.entries(vars)) s = s.split(`{${n}}`).join(String(v)); return s; }

// 2026-12-26 셀프 피드백(검토자 셋 — 공격 시연의 충실도·공격 카드의 상태×동작·뒤처진 문장): 거래용 회로(π_tx)·팩토리 묶기 뒤로 거짓이 된 래퍼 화면의 문장, 공격 카드의 단정·빈 기록 문장
t('2026-12-26 셀프 피드백: 래퍼 화면의 문장이 지금 구조에서 참이다 — 거래는 로그인 때 만든 증명을 싣는다 · bad_factory 는 하지 않는 대조를 말하지 않는다 · 발급 기록이 비었을 때 "아직" 이 없다', () => {
  const ui = S.ui, R = S.reasons, save = { w: S.wrapper, p: S.page, n: S.noSnap };
  try {
    S.wrapper = true; S.noSnap = true; S.page = 'wallet';
    // 거래 대기·승인 창의 문장: 로그인 때 만들어 둔 거래 증명을 쓴다(user_core.js proveSession 의 'tx' — 캐시가 있으면 다시 만들지 않는다)
    for (const l of ['ko', 'en']) {
      const pv = S.text(ui.proving, l), cf = S.text(ui.user_tx_confirm_passkey, l), sd = S.text(ui.user_tx_sending, l);
      assert.equal(/증명 생성 중|Generating zero-knowledge proof/.test(pv), false, `proving.${l}: ${pv}`);
      assert.ok(l === 'ko' ? /로그인 때 만들어 둔 거래 증명/.test(pv) : /proof made at sign-in/.test(pv), pv);
      assert.equal(/증명을 만드는 데 수 초|making the proof takes/.test(cf), false, `user_tx_confirm_passkey.${l}: ${cf}`);
      assert.ok(l === 'ko' ? /로그인 때 만든 거래 증명을 씁니다/.test(cf) : /proof made at sign-in is used/.test(cf), cf);
      assert.equal(/증명을 만들었습니다|Proof ready/.test(sd), false, `user_tx_sending.${l}: ${sd}`);
      if (l === 'en') assert.equal(/['’]/.test(pv + cf + sd), false, '영어에 아포스트로피');
    }
    // bad_factory: 래퍼의 지갑은 참조 빌드를 대조하지 않는다 — 그 말과 "컴파일하세요" 가 없고, 견주는 것(추적 기록 등록부 포함)을 말한다. 사용자 화면에서는 RP 가 "서비스" 로 보인다
    for (const l of ['ko', 'en']) {
      const r = S.reasonText(R.bad_factory, l), all = `${r.title} ${r.cause} ${r.action}`;
      assert.equal(/참조 빌드|컴파일|hardhat|reference build|compile|스냅|Snap/.test(all), false, `bad_factory.${l}: ${all}`);
      assert.ok(l === 'ko' ? /추적 기록 등록부/.test(r.cause) && /서비스가 준 계정 팩토리/.test(r.cause) && /서비스 운영자/.test(r.action) : /trace-record registry/.test(r.cause) && /service operator/.test(r.action), all);
      assert.equal(/(^|[^A-Za-z0-9_])RP(?![A-Za-z0-9_])/.test(all), false, `사용자 화면에 "RP": ${all}`);
      if (l === 'en') assert.equal(/['’]/.test(all), false, '영어에 아포스트로피');
    }
    // 증명 보기의 chainid 설명: 로그인 증명 π_RP 는 체인에 내지 않는다 — "이 증명이 쓰일 체인" 이 아니다
    assert.equal(/이 증명이 쓰일 체인/.test(S.text(ui.user_pub_s_chainid, 'ko')), false); assert.ok(/PPID 의 재료/.test(S.text(ui.user_pub_s_chainid, 'ko')));
    // 세션 상자의 "요청한 조건" 줄(2026-12-26 사용자 결정): 조건이 없던 요청의 문장은 요청을 말한다 — 서비스가 거절한 로그인의 세션도 목록에 남으므로 "로그인했습니다" 라고 하지 않는다(검토 지적)
    assert.equal(S.text(ui.user_session_cond_none, 'ko'), '없음 — 이 로그인 요청에는 조건이 없었습니다.'); assert.equal(S.text(ui.user_session_cond_none, 'en'), 'None — this sign-in request asked for no condition.');
    for (const l of ['ko', 'en']) assert.equal(/로그인했습니다|signed in/.test(S.text(ui.user_session_cond_none, l)), false, 'user_session_cond_none 이 로그인이 됐다고 말한다');
    assert.equal(S.text(ui.wallet_auth_conditions, 'ko'), '요청한 조건');
    // 추적 기록 단계: 계정도 그 거래 안에서 생긴다(2026-12-25 팩토리를 등록부에 묶음)
    assert.ok(/계정도 그 거래 안에서 생깁니다/.test(S.text(ui.user_flow_s_trace_m, 'ko')) && /created in that transaction/.test(S.text(ui.user_flow_s_trace_m, 'en')));
    S.page = 'admin';
    // 발급 기록이 비었을 때: 재기동·밀림 뒤에도 참인 말("아직" 없음) — 공격 ① 의 빈 표와 공격 ③ 의 "이 계정의 발급 기록" 이 함께 쓴다
    assert.equal(S.text(ui.admin_attack_visits_empty, 'ko'), '남아 있는 발급 기록이 없습니다.'); assert.equal(/yet/.test(S.text(ui.admin_attack_visits_empty, 'en')), false);
    // 찾기의 값 형식 사유: 200자를 넘는 값도 이 사유로 온다
    assert.ok(/200자를 넘어/.test(S.reasonText(R.whois_bad_value, 'ko').cause) && /longer than 200 characters/.test(S.reasonText(R.whois_bad_value, 'en').cause));
    assert.ok(S.reasonText(R.whois_bad_r_rp, 'en').action.includes(`"${S.text(ui.rp_auids_title, 'en')}" table`), '영어 할 일이 가리키는 표 이름이 실제 제목과 같다');
    // zkIdP 관리자 화면의 계정 표 열(등록부를 끈 구성에서만 보인다)도 "RP"
    for (const k of ['admin_col_seen_oidc', 'admin_col_seen_zk', 'admin_seen_zk_note']) { assert.equal(/서비스/.test(S.text(ui[k], 'ko')), false, `${k}: ${S.text(ui[k], 'ko')}`); assert.equal(/\bservices?\b/i.test(S.text(ui[k], 'en')), false, `${k}.en`); }
  } finally { S.wrapper = save.w; S.page = save.p; S.noSnap = save.n; }
  // 전체 플로우 화면: 거래의 공개 입력에 로그인의 가명(auid_s)이 있다고 말하지 않는다(2026-12-25 거래용 회로)
  const fp = fs.readFileSync(new URL('../mode3/common/flow_page.js', import.meta.url), 'utf8'), fh = fs.readFileSync(new URL('../mode3/common/flow.html', import.meta.url), 'utf8');
  assert.equal(/공개 입력으로 이어질 수 있다|auid_s 가 함께 남아 zkIdP 가 두 기록을 이을 수/.test(fp), false, 'flow_page.js 에 옛 구조의 문장');
  assert.ok(fh.includes('로그인 증명 π_RP 는 서비스(체인 밖), 거래 증명 π_tx 는 스마트 계정(EVM — 가스)'), 'flow.html 의 "검증하는 곳"');
  // 두 관리자 화면: 찾기·맞춰 보기가 답을 기다리는 동안 앞의 결과를 두지 않는다("처리 중…" 한 줄)
  const ciaHtml = fs.readFileSync(new URL('../mode3/cia_admin.html', import.meta.url), 'utf8'), rpAdminHtml = fs.readFileSync(new URL('../mode3/rp_admin.html', import.meta.url), 'utf8');
  assert.ok(/out\.replaceChildren\(v\); setVerdict\(v, null, 'working', \{ pending: true \}\);/.test(ciaHtml), 'cia_admin.html 의 찾기');
  assert.ok(/lastAttack = null; const v = document\.createElement\('div'\); \$\('attackResult'\)\.replaceChildren\(v\); pendingVerdict\(v, 'working'\);/.test(rpAdminHtml), 'rp_admin.html 의 맞춰 보기');
});

// 2026-12-11 셋째 차례(셀프 피드백 2 — self-feedback2-rulings.md): 실패의 갈래 한 곳(rp.html ZK_FAIL_KIND)과 그 길에서 참인 문구
t('zkLogin 실패의 갈래(rp.html ZK_FAIL_KIND, H1·M1): 판정의 목록 그대로·모든 사유가 한 번만 갈리고, 숨긴 버튼을 할 일이 가리키지 않는다 · H2 새 사유 · M2·M6·M7·M8 · 영어(L11)·버튼 부르는 꼴(L10)', () => {
  const ui = S.ui, save = { w: S.wrapper, p: S.page, n: S.noSnap };
  const rpHtml = fs.readFileSync(new URL('../mode3/rp.html', import.meta.url), 'utf8');
  const m = /const ZK_FAIL_KIND = (\{[\s\S]*?\n    \});/.exec(rpHtml);
  assert.ok(m, 'rp.html 에 ZK_FAIL_KIND 표가 없다');
  const kind = vm.runInNewContext(`(${m[1]})`);
  assert.deepEqual(Object.keys(kind), ['final', 'verify']);
  // H1: "다시 해도 같은 사유로 끝나는" 사유 — 판정 §3 의 목록 그대로(서비스 · 증명 서버 · 화면/lib)
  assert.deepEqual([...kind.final].sort(), ['zklogin_wrong_aud', 'zklogin_wrong_iss', 'zklogin_expired', 'zklogin_wrong_key', 'zklogin_bad_proof', 'zklogin_bad_request', 'zklogin_disabled',
    'zklogin_token_expired', 'zklogin_token_wrong_aud', 'zklogin_bad_signature', 'zklogin_token_wrong_key', 'zklogin_token_reuse_limit', 'zklogin_payload_too_large',
    'zklogin_token_too_long', 'zklogin_token_shape', 'zklogin_nonce_mismatch'].sort());
  // M1: 서비스 확인에 닿지 못함·서비스 오류 — 이미 만든 브라우저 증명을 "서비스 확인 다시"
  assert.deepEqual([...kind.verify].sort(), ['zklogin_internal', 'zklogin_keys_unavailable', 'zklogin_rp_unreachable']);
  // 나머지(다시 해 볼 만하거나 토큰이 없어 증명 서버 버튼과 무관한 것) — 새 zklogin_ 사유는 이 셋 중 하나로 갈라야 이 검사를 지난다
  const retry = ['zklogin_prover_unavailable', 'zklogin_prover_unavailable_chosen', 'zklogin_prover_unavailable_once', 'zklogin_prover_busy', 'zklogin_prover_busy_chosen', 'zklogin_prover_busy_once',
    'zklogin_prover_unreachable', 'zklogin_prove_failed', 'zklogin_browser_prove_failed', 'zklogin_assets_unavailable', 'zklogin_bundle_missing', 'zklogin_page_error', 'zklogin_state_invalid',
    'zklogin_google_error', 'zklogin_origin_not_allowed', 'zklogin_json_only', 'zklogin_not_found'];
  // 확인 I-3: verify 갈래의 표시 변형 — 브라우저 증명이 있어 "서비스 확인 다시" 가 보이는 카드에서 쓴다(제목·원인은 같고 할 일만 그 버튼을 가리킨다)
  const again = kind.verify.map((k) => `${k}_again`);
  for (const k of kind.verify) for (const l of ['ko', 'en']) { const b = S.reasonText(S.reasons[k], l), a = S.reasonText(S.reasons[`${k}_again`] ?? {}, l); assert.equal(a.title, b.title, `${k}_again.${l}.title`); assert.equal(a.cause, b.cause, `${k}_again.${l}.cause`); assert.match(a.action, l === 'ko' ? /^"서비스 확인 다시" 를 누르세요 — 이미 만든 증명을 다시 보냅니다\(새로 만들지 않습니다\)\./ : /^Press "Verify at the service again" — it re-sends the proof already made \(no new proof is made\)\./, `${k}_again.${l}.action`); }
  assert.equal(S.text(S.ui.rp_zklogin_verify_again_btn, 'ko'), '서비스 확인 다시'); assert.equal(S.text(S.ui.rp_zklogin_verify_again_btn, 'en'), 'Verify at the service again');
  assert.match(rpHtml, /const again = !alt && zkCtx\?\.browser && !zkCtx\.zkAddr && zkFailKind\(reason\) === 'verify'/, 'rp.html: _again 변형은 브라우저 증명이 있고 verify 갈래일 때만');
  // 확인 I-4: 래퍼 화면의 영어 버튼이 "Sign in" 이므로 그것을 가리키는 글과 로그인 카드의 제목도 "Sign in"
  try { S.wrapper = true; assert.equal(S.text(ui.rp_login_title, 'en'), 'Sign in'); assert.equal(S.text(ui.rp_login_title, 'ko'), '로그인'); assert.match(S.text(ui.home_user_1, 'en'), /press "Sign in" → "Sign in with zkIdP"/); assert.equal(/"Log in"/.test(S.text(ui.home_user_1, 'en')), false); } finally { S.wrapper = save.w; }
  const all = [...kind.final, ...kind.verify, ...retry, ...again];
  assert.equal(new Set(all).size, all.length, '한 사유가 두 갈래에 있다');
  assert.deepEqual(Object.keys(S.reasons).filter((k) => k.startsWith('zklogin_')).sort(), [...all].sort(), '갈래가 정해지지 않은 zklogin_ 사유가 있다(또는 사전에 없는 사유를 갈랐다)');
  assert.match(rpHtml, /const zkFailKind = \(reason\) => Object\.keys\(ZK_FAIL_KIND\)\.find\(\(k\) => ZK_FAIL_KIND\[k\]\.includes\(reason\)\) \?\? 'retry';/);
  try {
    S.wrapper = true; S.noSnap = true; S.page = 'rp';
    // 버튼을 숨기는 갈래의 할 일은 그 버튼을 가리키지 않는다 — final: "증명 서버로 만들기"·"서비스 확인 다시" 둘 다 없음
    for (const k of kind.final) for (const l of ['ko', 'en']) {
      const a = S.reasonText(S.reasons[k], l).action;
      assert.equal(/증명 서버로 만들기|서비스 확인 다시|Make the proof on the proving server|Verify at the service again/.test(a), false, `${k}.${l}: ${a}`);
    }
    // L10: zkLogin 버튼은 늘 '"로그인" → "zkLogin 으로 로그인"'(선택 창 안의 버튼이라 한 걸음이 앞에 있다), 영어는 '"Sign in" → "Sign in with zkLogin"'
    for (const [k, r] of Object.entries(S.reasons).filter(([k]) => k.startsWith('zklogin_'))) {
      const ko = S.reasonText(r, 'ko').action, en = S.reasonText(r, 'en').action;
      if (/zkLogin 으로 로그인/.test(ko)) assert.match(ko, /"로그인" → "zkLogin 으로 로그인"/, `${k}.ko: ${ko}`);
      if (/Sign in with zkLogin/.test(en)) assert.match(en, /"Sign in" → "Sign in with zkLogin"/, `${k}.en: ${en}`);
    }
    // L11: 래퍼 화면의 선택 창 — 한 창 안에서 "Log in" 과 "Sign in" 을 섞지 않는다, "Make it" 의 목적어
    assert.equal(S.text(ui.rp_login_btn, 'en'), 'Sign in'); assert.equal(S.text(ui.rp_login_modal_title, 'en'), 'Sign in'); assert.equal(S.text(ui.rp_zklogin_btn, 'en'), 'Sign in with zkLogin');
    const zkEn = [...Object.entries(ui).filter(([k]) => k.startsWith('rp_zklogin_')).map(([, v]) => S.text(v, 'en')), ...Object.entries(S.reasons).filter(([k]) => k.startsWith('zklogin_')).map(([, r]) => Object.values(S.reasonText(r, 'en')).join(' '))].join('\n');
    assert.equal(/"Log in"|Make it\b|make it on/.test(zkEn), false, 'zkLogin 영어 문구에 "Log in" 또는 목적어 없는 "Make it" 이 남았다');
    assert.equal(S.text(ui.rp_zklogin_server_failed, 'en'), 'Could not make the proof on the proving server');
    assert.equal(S.text(ui.rp_zklogin_v_none, 'en'), '— (could not be made in the browser)');
    assert.equal(S.reasonText(S.reasons.zklogin_wrong_aud, 'en').title, 'The token was not issued to this service’s client ID');
    assert.equal(S.reasonText(S.reasons.zklogin_prover_unreachable, 'ko').action, 'zkIdP 서버가 떠 있는지, 이 서비스가 승인됐는지 확인한 뒤 "증명 서버로 만들기" 를 다시 누르세요.');
    assert.equal(S.reasonText(S.reasons.zklogin_prover_unreachable, 'en').action, 'Check that the zkIdP server is up and that this service is approved, then press "Make the proof on the proving server" again.');
    // 다른 방식의 화면은 그대로 "Log in"
    S.wrapper = false; assert.equal(S.text(ui.rp_login_btn, 'en'), 'Log in'); assert.equal(S.text(ui.rp_login_modal_title, 'en'), 'Log in'); S.wrapper = true;
    // H2: 증명 전의 키 없음 — 증명을 말하지 않는다. 서비스 확인의 zklogin_wrong_key 는 증명이 가리키는 키 + M2 판이 다름
    const tk = { ko: S.reasonText(S.reasons.zklogin_token_wrong_key, 'ko'), en: S.reasonText(S.reasons.zklogin_token_wrong_key, 'en') };
    assert.deepEqual(tk.ko, { title: 'Google 의 지금 공개키 목록에 이 토큰의 키가 없습니다', cause: '토큰의 서명 키(kid)가 Google 이 지금 공개한 키 목록(JWKS — 서비스나 증명 서버가 받은 것)에 없습니다 — Google 이 방금 키를 바꿨거나 다른 발급자의 토큰일 수 있습니다. 증명을 만들지 않았습니다.', action: '잠시 뒤 "로그인" → "zkLogin 으로 로그인" 을 다시 누르세요.' });
    assert.deepEqual(tk.en, { title: 'The key of this token is not in Google’s current key list', cause: 'The signing key (kid) of the token is not in the key list (JWKS) Google publishes now, as fetched by the service or the proving server — Google may have just rotated its keys, or the token is from another issuer. No proof was made.', action: 'Press "Sign in" → "Sign in with zkLogin" again shortly.' });
    for (const l of ['ko', 'en']) assert.equal(/증명이 가리키|the proof points/.test(tk[l].cause), false, l);
    assert.equal(S.reasonText(S.reasons.zklogin_wrong_key, 'ko').cause, '증명이 가리키는 서명 키(modulus)가 Google 이 지금 공개한 키 목록(JWKS)에 없습니다 — Google 이 키를 바꿨거나, 다른 발급자의 키로 만든 증명입니다. 서비스 화면의 코드와 서비스 서버의 코드가 서로 다른 판일 수도 있습니다(SYNC=1 로 다시 반영).');
    assert.match(S.reasonText(S.reasons.zklogin_wrong_key, 'en').cause, /different versions \(re-sync with SYNC=1\)\.$/);
    // M7: 키 목록을 받는 쪽이 어디든 참
    assert.equal(S.reasonText(S.reasons.zklogin_keys_unavailable, 'ko').action, '잠시 뒤 다시 하세요. 계속되면 키 목록을 받는 쪽 — 서비스 서버 또는 증명 서버 — 의 네트워크를 확인하세요.');
    assert.equal(S.reasonText(S.reasons.zklogin_keys_unavailable, 'en').action, 'Try again shortly. If it persists, check the network of the side that fetches the key list — the service server or the proving server.');
    // M6: 진행·실패 카드의 제목과 실패 머리말 — 선택 창의 버튼 이름은 그대로
    assert.equal(S.text(ui.rp_zklogin_title, 'ko'), 'zkLogin 비교 시연'); assert.equal(S.text(ui.rp_zklogin_title, 'en'), 'zkLogin comparison demo');
    assert.equal(S.text(ui.rp_zklogin_failed, 'ko'), 'zkLogin 비교를 끝내지 못했습니다'); assert.equal(S.text(ui.rp_zklogin_failed, 'en'), 'The zkLogin comparison did not complete');
    assert.equal(S.text(ui.rp_zklogin_done_title, 'ko'), 'zkLogin 증명 확인됨(비교 시연)'); assert.equal(S.text(ui.rp_zklogin_btn, 'ko'), 'zkLogin 으로 로그인');
    // M8: 서비스 정보를 받지 못한 선택 창
    assert.equal(S.text(ui.rp_zklogin_no_info, 'ko'), '서비스 정보를 받지 못했습니다 — 새로 고친 뒤 다시 누르세요.');
    assert.equal(S.text(ui.rp_zklogin_no_info, 'en'), 'Could not get the service information — reload the page and try again.');
    // M1: 버튼 이름
    assert.equal(S.text(ui.rp_zklogin_verify_again_btn, 'ko'), '서비스 확인 다시'); assert.equal(S.text(ui.rp_zklogin_verify_again_btn, 'en'), 'Verify at the service again');
    // M5: 화면 읽기 프로그램에 알리는 단계 문구에는 매초·매 MB 바뀌는 숫자 자리가 없다
    for (const k of ['rp_zklogin_p_assets_now', 'rp_zklogin_p_prove_now', 'rp_zklogin_server_running_now']) for (const l of ['ko', 'en']) { const x = S.text(ui[k], l); assert.ok(x && !/\{[a-z]+\}/.test(x), `${k}.${l}: ${x}`); }
    // L22: 증명 서버를 쓸 수 없을 때의 원인 — 떠나기 전 확인이 증명 키를 방금 찾은 길에도 맞게(셋 모두 같은 원인)
    for (const k of ['zklogin_prover_unavailable', 'zklogin_prover_unavailable_chosen', 'zklogin_prover_unavailable_once']) {
      assert.equal(S.reasonText(S.reasons[k], 'ko').cause, '이 데모에 증명 서버가 떠 있지 않거나 응답하지 않습니다 — 증명 서버가 죽었거나, 시작할 때 증명 자료(증명 키·wasm·검증 키) 중 하나가 없어 시작 스크립트가 띄우지 않았습니다.', k);
    }
  } finally { S.wrapper = save.w; S.page = save.p; S.noSnap = save.n; }
});

// 2026-12-14(셀프 피드백 3): 속성 저장 뒤의 로그인이 다른 서비스의 세션을 지우지 않게 됐다(F1) — 래퍼 화면의 no_session 원인은 지갑이 세션을 지우는 실제 경우만 말하고 만료를 말하지 않는다(F6),
// 끝낸 세션이 목록에서 사라지는 때도 그렇다. 되돌려 저장한 값의 상태 줄(F7)은 "로그인에 반영됐습니다" 가 아니다. 다른 방식의 글자는 그대로다. 영어에 아포스트로피 없음
t('셀프 피드백 3 문구(F6·F7): 래퍼 화면의 no_session 원인·끝낸 세션의 사라지는 때·되돌린 값의 상태 줄이 글자 그대로 — 만료를 말하지 않는다; 다른 방식은 그대로', () => {
  const ui = S.ui, R = S.reasons;
  // fix round 1 M4: 같은 패스키의 다른 기기에서 그 서비스에 로그인했거나 zkLogin 방식으로 로그인해 서비스가 그 세션을 잊은 경우도 말한다
  // 2026-12-18(사용자 지시 — 로그아웃 버튼 전에는 로그인 유지): 거절된 거래·요청은 지갑의 세션을 지우지 않는다 — 원인에서 뺐고, 할 일은 "로그아웃" 부터
  const noSession = { ko: ['그 세션이 이 브라우저에 없습니다', '이 브라우저에서 지워진 세션입니다 — 그 서비스에서 로그아웃했거나, 그 서비스에 (이 기기나 같은 패스키의 다른 기기에서) 다시 로그인하거나 zkLogin 방식으로 로그인해 바뀌었거나, 이 브라우저의 저장소를 지웠거나("모두 지우기" 포함) 내 계정을 폐기했을 때 그렇습니다(다른 서비스의 세션일 때도 납니다).', '서비스 화면 맨 위의 "로그아웃" 을 누른 뒤 다시 로그인하세요.'],
    en: ['This browser does not have that session', 'The session was removed from this browser — you signed out of that service, it was replaced by signing in to that service again (on this or another device with the same passkey) or by signing in the zkLogin way, the storage of this browser was cleared (including "Erase everything"), or you revoked your account (also happens when it belongs to another service).', 'Press "Log out" at the top of the service page and sign in again.'] };
  // fix round 1 M1: 자격증명 기록이 바뀌었는데 그 세션의 자격증명은 등록부에 살아 있다 — 지금은 이 세션으로 증명할 수 없다(세션은 남는다). "등록부에 없습니다" 라 하지 않는다
  const credPending = { ko: ['지금은 이 세션으로 증명할 수 없습니다', '저장한 속성이 다음 로그인을 기다리는 동안 이 브라우저는 이 세션을 만든 자격증명으로 증명하지 못합니다 — 아무것도 보내지 않았고 잔액은 그대로입니다.', '그 서비스에서 로그아웃한 뒤 다시 로그인하세요 — 지금의 속성이 그 서비스의 조건에 맞으면 새 세션을 만듭니다.'],
    en: ['This session cannot make a proof right now', 'While the saved attributes wait for your next sign-in, this browser cannot prove with the credential this session was made with — nothing was sent and the balance is unchanged.', 'Log out of that service and sign in again — if the current attributes meet the conditions of that service, a new session is opened.'] };
  const stays = { ko: '이 세션은 목록에 남아 있다가, 그 서비스에서 로그아웃하거나 다시 로그인하면 사라집니다.', en: 'This session stays in the list until you sign out of that service or sign in to it again.' };   // 2026-12-18: 거절은 지우지 않는다
  const next = { ko: '마지막으로 로그인한 값과 같습니다 — 다음 로그인부터 씁니다.', en: 'Same as your last sign-in — your next sign-in uses it.' };
  const save = { w: S.wrapper, p: S.page, n: S.noSnap };
  try {
    for (const page of ['rp', 'wallet']) {
      S.wrapper = true; S.page = page; S.noSnap = true;
      for (const l of ['ko', 'en']) {
        const r = S.reasonText(R.no_session, l); assert.deepEqual([r.title, r.cause, r.action], noSession[l], `no_session.${l} (래퍼 ${page})`);
        const cp = S.reasonText(R.cred_pending, l); assert.deepEqual([cp.title, cp.cause, cp.action], credPending[l], `cred_pending.${l} (래퍼 ${page})`);
        assert.equal(/등록부에 없|폐기|만료|no longer in the registry|revoked|expir/.test(Object.values(cp).join(' ')), false, `cred_pending.${l} 이 내려갔다·만료를 말한다`);
        assert.equal(/만료|xpir/.test(Object.values(r).join(' ')), false, `no_session.${l} 이 만료를 말한다`);
        assert.equal(S.text(ui.wallet_session_end_stays, l), stays[l], `wallet_session_end_stays.${l} (래퍼 ${page})`);
        assert.equal(S.text(ui.user_attr_state_next, l), next[l], `user_attr_state_next.${l} (래퍼 ${page})`);
      }
    }
    // 다른 방식(스냅 화면)의 글자는 바꾸지 않는다
    S.wrapper = false; S.page = null; S.noSnap = false;
    assert.equal(S.reasonText(R.no_session, 'ko').cause, '이미 폐기했거나 만료돼 스냅에서 사라진 세션입니다(RP 가 지정한 RP 식별자와 다를 때도 납니다).');
    assert.equal(S.text(ui.wallet_session_end_stays, 'ko'), '이 세션은 목록에 남아 있다가, 거래가 거절되거나 같은 서비스에 새로 로그인하면 사라집니다.');
  } finally { S.wrapper = save.w; S.page = save.p; S.noSnap = save.n; }
  const en = (o) => Object.entries(o ?? {}).filter(([l]) => /^en(_|$)/.test(l)).flatMap(([l, v]) => (typeof v === 'string' ? [[l, v]] : Object.entries(v).map(([f, x]) => [`${l}.${f}`, x])));
  assert.equal(R.cred_pending?.where, 'wallet');
  for (const o of [{ en_wr: R.no_session.en_wr }, R.cred_pending, ui.wallet_session_end_stays, ui.user_attr_state_next, ui.user_boot_failed, ui.user_noscript]) for (const [where, v] of en(o)) assert.equal(/['’]/.test(v), false, `${where} 에 아포스트로피: ${v}`);
});


// 2026-12-15(미뤄 둔 Minor 정리): B1 세션을 만들지 않는 서비스의 "zkLogin 방식 비교 보기" 가 실패한 결과 칸의 머리말(그 동작의 실패 — "로그인 실패" 가 아니다),
// B3 zkl_bad_request 가 zkIdP 의 토큰 요청 형식 오류에도 참(Google 을 다녀온 뒤라 "Google 로 가지 않았습니다" 가 없다), A2 사본이 없는 계정(vault_empty)의 저장 덧붙임(다시 저장해도 같다).
// 래퍼 화면(서비스·/user)에서도 같은 글자, 영어에 아포스트로피 없음
t('미뤄 둔 Minor(B3·A2): zkl_bad_request 의 넓힌 문장·사본 없는 계정의 저장 덧붙임이 글자 그대로(래퍼 화면에서도) — B1 의 비교 보기 머리말은 2026-12-21(T6)에 없앴다', () => {
  const save = { w: S.wrapper, p: S.page, n: S.noSnap };
  const bad = {
    ko: { title: 'zkLogin 방식 요청의 형식이 잘못됐습니다', cause: '서비스 페이지가 승인 창에 보낸 요청, 또는 승인 창이 zkIdP 에 보낸 세션 토큰 요청에 형식이 맞지 않는 값(서비스 주소·서비스 식별자(arid)·1회용 값(r_s)·인증서·Google 토큰·요청 키·계정 식별자)이 있습니다. 세션 토큰을 받지 않았고 서비스에 넘기지 않았습니다.', action: '서비스 페이지를 새로고침하고 다시 누르세요. 되풀이되면 관리자에게 알리세요.' },
    en: { title: 'The zkLogin-style request is malformed', cause: 'The request the service page sent to the approval window, or the session-token request the approval window sent to zkIdP, has a malformed value (service address, service identifier (arid), one-time value (r_s), certificate, Google token, request key or account identifier). No session token was received, so none was passed to the service.', action: 'Reload the service page and try again. If it repeats, tell the administrator.' },
  };
  const noCopy = { ko: '등록부에는 아직 반영하지 못했습니다 — 이 계정은 서버에 사본이 없어 다시 저장해도 같고, 이 브라우저에서 다음에 로그인할 때 반영됩니다.', en: 'It could not be applied to the registry yet — this account has no copy on the server, so saving again gives the same result; your next sign-in in this browser applies it.' };
  try {
    for (const [w, page] of [[false, null], [true, 'rp'], [true, 'user']]) {
      S.wrapper = w; S.page = page; S.noSnap = w;
      for (const l of ['ko', 'en']) {
        assert.deepEqual(S.reasonText(S.reasons.zkl_bad_request, l), bad[l], `reasons.zkl_bad_request.${l}(${page})`);
        assert.equal(S.text(S.ui.user_attr_saved_not_applied_no_copy, l), noCopy[l], `ui.user_attr_saved_not_applied_no_copy.${l}(${page})`);
      }
    }
  } finally { S.wrapper = save.w; S.page = save.p; S.noSnap = save.n; }
  assert.equal(/Google 로 가지 않았/.test(S.reasons.zkl_bad_request.ko.cause), false, 'zkIdP 의 거절에도 쓰는 문장인데 Google 로 가지 않았다고 한다');
  for (const v of [...Object.values(bad.en), noCopy.en]) assert.equal(/['’]/.test(v), false, `아포스트로피: ${v}`);
});

// 2026-12-15(간헐 실패 조사): 래퍼 지갑의 발급 상한(60초)을 넘긴 사유 cia_timeout — 닿지 못함(cia_unavailable)과 다른 문장, 서비스 결과 칸(래퍼 화면)에 글자 그대로, 영어에 아포스트로피 없음
t('cia_timeout: 래퍼 화면은 "zkIdP 서버가 제한 시간 안에 답하지 않았습니다"·60초·세션을 만들지 않음·다음 로그인이 맞춤 — 닿지 못했다고 하지 않는다', () => {
  const R = S.reasons.cia_timeout; assert.ok(R, 'reasons.cia_timeout'); assert.equal(R.where, 'wallet');
  const want = {
    ko: { title: 'zkIdP 서버가 제한 시간 안에 답하지 않았습니다', cause: '세션 토큰을 요청했지만 zkIdP 서버가 60초 안에 답하지 않아 기다리기를 그만뒀습니다 — 이 로그인은 세션을 만들지 않았습니다.', action: '서비스에서 다시 로그인하세요 — 그 사이 zkIdP 가 발급을 마쳤어도 다음 로그인이 이어서 맞춥니다. 되풀이되면 데모 서버와 체인이 떠 있는지 확인하세요.' },
    en: { title: 'The zkIdP server did not answer in time', cause: 'The session token request got no answer from the zkIdP server within 60 s, so the wait was stopped — this login created no session.', action: 'Log in again from the service — even if the zkIdP finished the issuance meanwhile, the next login sets things right. If it repeats, check that the demo server and the chain are running.' },
  };
  const save = { w: S.wrapper, p: S.page, n: S.noSnap };
  try {
    S.wrapper = true; S.page = 'rp'; S.noSnap = true;
    for (const l of ['ko', 'en']) assert.deepEqual(S.reasonText(R, l), want[l], `reasons.cia_timeout.${l}(래퍼 서비스 화면)`);
  } finally { S.wrapper = save.w; S.page = save.p; S.noSnap = save.n; }
  for (const k of ['ko', 'ko_wr']) { assert.match(R[k].cause, /60초/); assert.ok(!/닿지 못/.test(R[k].title + R[k].cause), `${k}: 닿지 못했다고 한다`); }
  for (const o of [R.en, R.en_wr]) for (const v of Object.values(o)) assert.equal(/['’]/.test(v), false, `아포스트로피: ${v}`);
});

// 2026-12-17(스펙 ppid-account-trace §12): 개봉 결과를 계정의 서비스에 전달 — 새 문구·사유가 ko·en 에 있고 영어에 아포스트로피가 없다.
// "전달된다" 는 래퍼 방식(추적 기록 전용)에서만 참이다 — 확인 창·/user 설명은 래퍼 변형에만 그 문장을 더하고, 기본 문장은 그대로다.
// 2026-12-18(검토 I-1·M-5·M-6): 결과는 개봉을 "요청한" 서비스가 아니라 **그 계정의 서비스가 물으면** 간다(체인 콘솔 등이 낸 요청은 서비스가 묻지 않는다) — 그렇게 말한다.
// 전달되는 것은 그 신원에 연결된 Google 계정들이다(복수). 찾지 못한 개봉에는 이메일이 간다고 말하지 않는다. 받아 간 시각은 "보냈습니다"(응답을 보낸 뒤 남긴다).
t('개봉 결과 전달: 새 문구·사유가 있고, 확인 창·/user 설명의 래퍼 변형만 전달을 말한다 — 계정의 서비스가 물으면, 연결된 계정들', () => {
  const ui = S.ui, R = S.reasons;
  const keys = ['rp_trace_list_title', 'rp_trace_list_desc', 'rp_trace_list_none', 'rp_col_trace_id', 'rp_col_trace_block', 'rp_col_trace_progress', 'rp_col_trace_result',
    'rp_trace_state_requested', 'rp_trace_state_ready', 'rp_trace_state_opened', 'rp_trace_state_chain', 'rp_trace_result_user', 'rp_trace_result_unresolved',
    'admin_trace_delivered', 'admin_trace_not_delivered', 'admin_trace_open_delivery', 'admin_trace_open_delivery_none', 'confirm_trace_open', 'user_trace_desc'];
  const en = (o) => Object.entries(o ?? {}).filter(([l]) => /^en(_|$)/.test(l)).flatMap(([l, v]) => (typeof v === 'string' ? [[l, v]] : Object.entries(v).map(([f, x]) => [`${l}.${f}`, x])));
  for (const k of keys) { assert.ok(ui[k]?.ko && ui[k]?.en, k); if (!['confirm_trace_open', 'user_trace_desc'].includes(k)) for (const [w, v] of en(ui[k])) assert.equal(/['’]/.test(v), false, `ui.${k}.${w} 에 아포스트로피: ${v}`); }
  const delivery = [['confirm_trace_open.ko_wr', ui.confirm_trace_open.ko_wr], ['user_trace_desc.ko_wr', ui.user_trace_desc.ko_wr], ['admin_trace_open_delivery.ko', ui.admin_trace_open_delivery.ko], ['admin_trace_open_delivery_none.ko', ui.admin_trace_open_delivery_none.ko], ['admin_trace_not_delivered.ko', ui.admin_trace_not_delivered.ko]];
  for (const [k, v] of delivery) { assert.ok(v?.includes('서비스'), k); assert.equal(/요청한 서비스/.test(v), false, `${k}: 요청한 서비스라고 한다 — ${v}`); }
  for (const k of ['confirm_trace_open', 'user_trace_desc', 'admin_trace_open_delivery']) { const ko = k.endsWith('delivery') ? ui[k].ko : ui[k].ko_wr; assert.match(ko, /서비스가 물으면 그 서비스에 전달됩니다/, k); assert.match(ko, /Google 계정들/, `${k}: 연결된 계정들(복수)`); }
  for (const k of ['confirm_trace_open', 'user_trace_desc']) {
    const e = ui[k].en_wr; assert.match(e ?? '', /when that service asks/, `${k}.en_wr`); assert.match(e, /each linked Google account/, `${k}.en_wr 복수`);
    assert.equal(/service that requested|requesting service|['’]/.test(e), false, `${k}.en_wr: ${e}`);
    assert.equal(ui[k].ko.includes('전달'), false, `${k}.ko(래퍼가 아닌 방식)가 전달을 말한다`);
  }
  for (const k of ['admin_trace_open_delivery', 'admin_trace_not_delivered', 'admin_trace_open_delivery_none']) assert.equal(/requesting service|service that requested/.test(ui[k].en), false, `${k}.en`);
  assert.equal(/이메일/.test(ui.admin_trace_open_delivery_none.ko) || /email/.test(ui.admin_trace_open_delivery_none.en), false, '찾지 못한 개봉에 이메일이 간다고 한다');
  assert.match(ui.admin_trace_not_delivered.ko, /그 서비스가 체인에 낸 요청/, '서비스 화면은 자기가 낸 요청만 묻는다는 것');
  assert.match(ui.admin_trace_delivered.ko, /보냈습니다/); assert.match(ui.confirm_trace_open.ko_wr, /되돌릴 수 없습니다/);
  // 2026-12-18(재검토 N1·N4): zkIdP 관리자 목록은 체인의 모든 요청(누구나 낸다) — "서비스가 낸" 이라 하지 않는다; /user 설명의 "그" 는 기록을 가리킨다
  assert.match(ui.admin_trace_desc.ko, /누구나 낼 수 있/); assert.equal(/서비스가 체인에 낸/.test(ui.admin_trace_desc.ko), false); assert.match(ui.admin_trace_desc.en, /anyone can send one/); assert.equal(/services sent|['’]/.test(ui.admin_trace_desc.en), false);
  assert.match(ui.user_trace_desc.ko_wr, /그 기록을 남긴 서비스가 물으면/); assert.match(ui.user_trace_desc.en_wr, /the service the record belongs to/);
  for (const k of ['trace_stale', 'trace_bad_signature', 'trace_result_not_mine', 'trace_cia_unreachable']) {
    assert.ok(R[k], `reasons.${k}`);
    for (const l of ['ko', 'en']) for (const f of ['title', 'cause', 'action']) assert.ok(R[k][l]?.[f], `${k}.${l}.${f}`);
    for (const [w, v] of en(R[k])) assert.equal(/['’]/.test(v), false, `reasons.${k}.${w} 에 아포스트로피: ${v}`);
  }
});

// 2026-12-18(감사자 페이지 — 사용자 승인 "감사자별로 해줘"): 새 문구·사유가 ko·en 에 있고(영어에 아포스트로피 없음), 방식 문장은 수동·자동 각각 참이며,
// 확인 창은 무슨 일이 일어나는지(부분 복호·체인의 표시)와 이 화면에서 되돌릴 수 없음을 말한다. 화면 이름은 zkIdP.
t('감사자 페이지 문구: 키·사유가 ko·en 에 있고 아포스트로피가 없다; 수동·자동 문장이 각자 참이고 확인 창이 부분 복호·체인 표시·되돌릴 수 없음을 말한다', () => {
  const ui = S.ui, R = S.reasons, V = S.verdicts;
  const keys = ['auditor_page_title', 'auditor_gate_title', 'auditor_gate_desc', 'auditor_logout', 'auditor_title', 'auditor_desc', 'auditor_demo_note', 'auditor_mode_manual', 'auditor_mode_auto',
    'auditor_col_id', 'auditor_col_account', 'auditor_col_requester', 'auditor_col_block', 'auditor_col_auditors', 'auditor_col_state', 'auditor_btn', 'auditor_approve_btn', 'auditor_reject_btn', 'auditor_approve_title', 'auditor_reject_title', 'auditor_approved', 'auditor_rejected', 'auditor_state_rejected', 'confirm_auditor_reject', 'auditor_reject_done', 'auditor_reject_failed', 'admin_trace_rejected',
    'auditor_state_ready', 'auditor_state_waiting', 'confirm_auditor_respond', 'auditor_respond_done', 'auditor_respond_failed', 'auditor_load_failed', 'auditor_trace_off', 'admin_trace_auditor_link', 'auditor_copy_account', 'auditor_unreachable'];
  const en = (o) => Object.entries(o ?? {}).filter(([l]) => /^en(_|$)/.test(l)).flatMap(([l, v]) => (typeof v === 'string' ? [[l, v]] : Object.entries(v).map(([f, x]) => [`${l}.${f}`, x])));
  for (const k of keys) { assert.ok(ui[k]?.ko && ui[k]?.en, k); for (const [w, v] of en(ui[k])) assert.equal(/['’]/.test(v), false, `ui.${k}.${w} 에 아포스트로피: ${v}`); }
  assert.ok(V.auditor_gate_disabled?.ko && V.auditor_gate_disabled?.en, 'verdicts.auditor_gate_disabled');
  for (const k of ['auditor_page_disabled', 'auditor_unauthorized', 'trace_bad_auditor', 'trace_auditor_inactive', 'trace_not_final', 'trace_respond_failed', 'trace_already_rejected', 'trace_already_approved', 'trace_auditors_rejected']) {
    assert.ok(R[k], `reasons.${k}`);
    for (const l of ['ko', 'en']) for (const f of ['title', 'cause', 'action']) assert.ok(R[k][l]?.[f], `${k}.${l}.${f}`);
    for (const [w, v] of en(R[k])) assert.equal(/['’]/.test(v), false, `reasons.${k}.${w} 에 아포스트로피: ${v}`);
  }
  assert.match(ui.auditor_mode_manual.ko, /버튼을 눌러야/); assert.equal(/자동/.test(ui.auditor_mode_manual.ko), false, '수동 문장이 자동을 말한다');
  assert.match(ui.auditor_mode_auto.ko, /자동으로 승인하도록 띄워져 있습니다/); assert.equal(/눌러야/.test(ui.auditor_mode_auto.ko), false, '자동 문장이 누르라고 한다');
  assert.match(ui.auditor_mode_auto.en, /automatically/); assert.match(ui.auditor_mode_manual.en, /press/);
  for (const l of ['ko', 'en']) for (const k of ['auditor_title', 'auditor_desc', 'auditor_demo_note']) assert.equal(/zkWrapper|래퍼/.test(ui[k][l]), false, `${k}.${l}: 화면 이름은 zkIdP`);
  const c = ui.confirm_auditor_respond.ko; assert.match(c, /부분 복호/); assert.match(c, /체인/); assert.match(c, /되돌릴 수 없습니다/); assert.match(c, /\{i\}/); assert.match(c, /\{id\}/);
  assert.match(ui.confirm_auditor_respond.en, /partial decryption/); assert.match(ui.confirm_auditor_respond.en, /cannot be undone/);
  assert.match(ui.auditor_demo_note.ko, /한 프로세스/); assert.match(ui.auditor_demo_note.ko, /서로 다른 기관/);
  // 2026-12-21(T7): 승인·거절 — 옛 이름표("꺼져 있음"·"응답함"·"아직")의 키가 없고, 상태 칸의 세 갈래는 승인·거절 수를 말하며 거절은 체인에 표시가 없다고 말한다
  for (const k of ['auditor_inactive', 'auditor_responded', 'auditor_not_yet', 'auditor_btn_title']) assert.equal(k in ui, false, `옛 키가 남았다: ${k}`);
  for (const k of ['auditor_state_ready', 'auditor_state_waiting', 'auditor_state_rejected']) { assert.match(ui[k].ko, /^승인 \{a\} · 거절 \{r\} — /, k); assert.match(ui[k].en, /^Approved \{a\} · rejected \{r\} — /, k); }
  assert.match(ui.auditor_state_rejected.ko, /열 수 없습니다/); assert.match(ui.auditor_state_waiting.ko, /감사자 둘이 승인해야 열립니다/);
  for (const k of ['auditor_desc', 'confirm_auditor_reject']) { assert.match(ui[k].ko, /체인에는 표시가 남지 않/, k); assert.match(ui[k].ko, /다시 띄우면 사라집니다/, k); }
  assert.match(ui.confirm_auditor_reject.ko, /되돌릴 수 없습니다/); assert.match(ui.confirm_auditor_respond.ko, /승인/);
  for (const k of ['auditor_desc', 'auditor_mode_manual', 'auditor_state_waiting', 'auditor_respond_done', 'auditor_respond_failed']) assert.equal(/응답해야|응답을 냈|응답하지 못/.test(ui[k].ko), false, `${k}: 승인을 "응답" 이라 부른다 — ${ui[k].ko}`);
  assert.match(S.ui.admin_trace_rejected.ko, /열 수 없습니다/); assert.equal(/응답을 기다리/.test(S.ui.admin_trace_waiting.ko), false);
  assert.match(ui.auditor_desc.ko, /신원/); assert.match(ui.auditor_state_ready.ko, /zkIdP 관리자가 열 수 있습니다/); assert.equal(/열 수 있습니다/.test(ui.auditor_state_waiting.ko), false);
});
// 2026-12-18: 감사자가 "바로·자동으로" 응답한다는 문서 문장은 두 방식(수동이 분리 데모의 기본)에서 모두 참이어야 한다
t('문서: 감사자가 요청을 보면 바로 응답한다고 단정하지 않는다(시연 문서·추적 기록 스펙) — 감사자 페이지 단계가 시연 문서에 있다', () => {
  const root = new URL('../', import.meta.url);
  const demo = fs.readFileSync(new URL('docs/MODE3_DEMO_SCRIPT.md', root), 'utf8'), spec = fs.readFileSync(new URL('docs/superpowers/specs/2026-11-26-mode3-ppid-account-trace-design.md', root), 'utf8');
  for (const [name, src] of [['시연 문서', demo], ['스펙', spec]]) assert.equal(/감사자는 \*\*(?:한 프로세스가 셋을 흉내 내고 )?요청을 보면 바로 응답한다\*\*/.test(src), false, `${name}: 바로 응답한다고 단정한다`);
  assert.equal(/잠시 뒤 \[1, 2\]$/m.test(demo), false, '시연 문서의 콘솔 주석이 잠시 뒤 [1, 2] 라고 한다');
  assert.match(demo, /\/auditor/); assert.match(spec, /\/auditor/);
});
// 2026-12-18(사용자 지시 "멋대로 로그아웃하지 말고 로그아웃 버튼 누르기 전에는 항상 로그인 상태 유지 … 출금을 초과해서 하면 … 실제로 내고 거절당하는 걸로"):
// 거절된 뒤에도 서비스 화면은 로그인 그대로 — 서비스 화면에 뜨는 세션 사유(래퍼)의 할 일은 "로그아웃" 부터, 미리 막던 잔액 사유(insufficient_eth·insufficient_gas)는 없고,
// 보관 계정의 잔액 초과는 "냈지만 노드가 받지 않았다", PPID 계정의 잔액 초과는 "블록에 실렸지만 계정 안 송금이 실패, 잔액 그대로". 영어에 아포스트로피 없음
t('로그인 유지·실제 거래의 거절(2026-12-18): 래퍼 서비스 화면의 세션 사유는 "로그아웃" 부터, 잔액 사전 사유 없음, 노드 거절·송금 실패 문장이 참', () => {
  const ui = S.ui, R = S.reasons;
  for (const k of ['insufficient_eth', 'insufficient_gas']) assert.equal(k in R, false, `미리 막던 사유가 남았다: ${k}`);
  const save = { w: S.wrapper, p: S.page, n: S.noSnap };
  try {
    S.wrapper = true; S.page = 'rp'; S.noSnap = true;
    for (const k of ['expired', 'revoked_session', 'no_rp_session', 'revoked', 'stale_credential', 'login_predicate_missing', 'no_session']) for (const l of ['ko', 'en']) {
      const r = S.reasonText(R[k], l);
      assert.match(r.action, l === 'ko' ? /"로그아웃"/ : /"Log out"/, `${k}.${l}.action: ${r.action}`);
      assert.equal(/로그아웃(됐|된|되었)|(?<!you )(logged|signed) out/i.test(`${r.title} ${r.cause}`), false, `${k}.${l}: 화면이 로그아웃됐다고 말한다`);   // "you logged out"(사용자가 다른 탭에서 한 일)은 참이다
    }
    for (const l of ['ko', 'en']) assert.match(S.text(ui.tx_rejected_relogin, l), l === 'ko' ? /"로그아웃"/ : /"Log out"/);
    const ic = S.reasonText(R.insufficient_custody, 'ko'), ie = S.reasonText(R.insufficient_custody, 'en');
    assert.equal(ic.cause, '서비스가 거래를 체인에 냈지만 노드가 받지 않았습니다 — 서비스가 보관하는 내 계정의 잔액이 금액과 수수료를 합한 것보다 적습니다. 블록에 실린 거래는 없고 잔액은 그대로입니다.');
    assert.match(ie.cause, /did not accept/); assert.match(ie.cause, /No transaction was included in a block and the balance is unchanged/);
    const tf = S.reasonText(R.transfer_failed, 'ko'), tfe = S.reasonText(R.transfer_failed, 'en');
    assert.equal(tf.cause, '거래는 블록에 실렸지만 계정 안의 송금이 실패했습니다 — 보내려는 금액이 내 계정의 ETH 잔액보다 클 때 그렇습니다. 내 계정의 잔액은 그대로입니다(수수료는 서비스가 냈습니다).');
    assert.match(tfe.cause, /included in a block/); assert.match(tfe.cause, /balance is unchanged/);
    S.page = 'wallet';
    assert.equal(S.text(ui.user_tx_transfer_failed, 'ko'), '거래는 블록에 실렸지만 계정 안 송금이 실패했습니다 — 까닭은 서비스 화면에 보입니다. 창을 닫습니다.');
  } finally { S.wrapper = save.w; S.page = save.p; S.noSnap = save.n; }
  // 서비스 화면(rp.html)이 그 사유를 더 쓰지 않는다
  const rp = fs.readFileSync(new URL('../mode3/rp.html', import.meta.url), 'utf8');
  for (const w of ['insufficient_eth', 'endedByRefusal(', 'sessionOver(', 'RECHECK_ENDED.has']) assert.equal(rp.includes(w), false, `rp.html 에 ${w}`);
  const en = (o) => Object.entries(o ?? {}).filter(([l]) => /^en(_|$)/.test(l)).flatMap(([l, v]) => (typeof v === 'string' ? [[l, v]] : Object.entries(v).map(([f, x]) => [`${l}.${f}`, x])));
  for (const o of [{ en_wr: R.expired.en_wr }, { en_wr: R.revoked_session.en_wr }, { en_wr: R.no_rp_session.en_wr }, { en_wr: R.login_predicate_missing.en_wr }, { en_wr: R.transfer_failed.en_wr }, R.insufficient_custody, ui.tx_rejected_relogin, ui.user_tx_transfer_failed, ui.tx_rejected_stale_action])
    for (const [where, v] of en(o)) assert.equal(/['’]/.test(v), false, `${where} 에 아포스트로피: ${v}`);
});
// 2026-12-18(사용자 동의 — /user 의 10분 무동작 잠금을 없앤다): /user 의 안내는 시간으로 잠긴다고 말하지 않고 "잠그기"·탭 닫기를 말한다(래퍼 화면에서도)
t('/user 잠금 문구(2026-12-18): 10분 무동작 잠금을 말하지 않고 "잠그기"·탭 닫기를 말한다; salt 보관 문장도 10분이 아니다', () => {
  const ui = S.ui, save = { w: S.wrapper, p: S.page, n: S.noSnap };
  try {
    for (const [wr, page] of [[false, null], [true, 'wallet']]) {
      S.wrapper = wr; S.page = page; S.noSnap = wr;
      for (const k of ['user_bar_note', 'user_lock_desc']) for (const l of ['ko', 'en']) {
        const v = S.text(ui[k], l); assert.equal(/10분|10 minutes/.test(v), false, `${k}.${l}: ${v}`); assert.match(v, l === 'ko' ? /"잠그기"/ : /"Lock"/, `${k}.${l}: ${v}`); assert.equal(/['’]/.test(v), false, `${k}.${l} 에 아포스트로피: ${v}`);
      }
    }
    S.wrapper = true; S.page = 'wallet'; S.noSnap = true;
    const k = Object.keys(ui).find((x) => /10분 동안만 이 탭의 메모리/.test(JSON.stringify(ui[x]))); assert.equal(k, undefined, `salt 를 10분 든다는 문장이 남았다: ${k}`);
  } finally { S.wrapper = save.w; S.page = save.p; S.noSnap = save.n; }
  assert.equal(S.text(ui.user_lock_btn, 'ko'), '잠그기'); assert.equal(S.text(ui.user_lock_btn, 'en'), 'Lock');
});
// 2026-12-22(사용자 결정 "그냥 Google로 로그인은 역시 빼자"): 2026-12-21 에 넣은 서비스의 "Google 로 로그인 (일반 OIDC)" — 그 버튼·iss·aud·sub 키의 계정·비교 카드의 Google 열 — 의 문구가 남지 않는다
t('서비스의 Google 로그인(일반 OIDC)을 뺐다(2026-12-22): 그 설명·꺼짐 문장·계정 보기·비교 카드 Google 열의 문구와 사유가 없다', () => {
  const gone = Object.keys(S.ui).filter((k) => /^rp_(cmp_|oidc_|eth_oidc$|google_desc$|google_off_|seen_jwt_google$)/.test(k));
  assert.deepEqual(gone, [], '남은 문구 키');
  assert.equal(S.reasons.bad_oidc_account, undefined, '남은 사유 bad_oidc_account');
});
// 2026-12-19(이상행동 점검 A#19): 서비스 서버·검증기가 내는 사유 리터럴은 전부 사전에 있다 — 없으면 서비스 화면이 제목("로그인 실패")만 남기고 까닭을 말하지 않는다.
// 화면에 오지 않는 서버끼리의 사유(zkIdP·감사자에게 받은 답을 그대로 옮기는 것 등)는 여기서 다루지 않는다 — 문자열 리터럴 reason: '…' 만 본다
t('서비스 서버(mode3_rp.js·lib/mode3_rp*.js)가 내는 reason 리터럴은 전부 사전에 있다(점검 A#19)', () => {
  const codes = new Set();
  for (const f of ['../mode3_rp.js', '../lib/mode3_rp.js', '../lib/mode3_rp_social.js', '../lib/mode3_rp_zkl.js', '../lib/mode3_rp_zklogin.js']) {
    const text = fs.readFileSync(new URL(f, import.meta.url), 'utf8');
    for (const m of text.matchAll(/reason: '([a-z_]+)'/g)) codes.add(m[1]);
  }
  assert.ok(codes.size >= 40, `리터럴 ${codes.size}개`);
  const missing = [...codes].filter((c) => !S.reasons[c]);
  assert.deepEqual(missing, [], `사전에 없는 사유: ${missing.join(', ')}`);
  for (const c of ['bad_expiry', 'wrong_chain', 'untrusted_cia', 'wrong_arid', 'bad_allow_agent']) for (const l of ['ko', 'en']) for (const f of ['title', 'cause', 'action']) assert.ok(S.reasons[c]?.[l]?.[f], `${c}.${l}.${f}`);
});
// 2026-12-19(이상행동 점검 C#13): 연결 열쇠는 패스키의 PRF 재료(copyMat)에서 유도한다(2026-12-04 — lib/mode3_link_key.js) — "salt 에서 유도" 라는 문장이 전체 플로우·관리자 그림에 남지 않는다
t('연결 열쇠를 "salt 에서 유도" 라 하지 않는다 — 전체 플로우(flow_page.js)·문구 사전 전부(점검 C#13)', () => {
  const flow = fs.readFileSync(new URL('../mode3/common/flow_page.js', import.meta.url), 'utf8');
  assert.equal(/salt 에서 유도/.test(flow), false, 'flow_page.js 에 "salt 에서 유도"');
  const hits = [];
  for (const [k, e] of Object.entries(S.ui)) for (const [l, v] of Object.entries(e)) if (typeof v === 'string' && /salt 에서 유도|derived from the salt/i.test(v)) hits.push(`${k}.${l}`);
  assert.deepEqual(hits, []);
  assert.match(S.ui.flow_wr_link_note.ko, /패스키에서 유도한 연결 열쇠/); assert.match(S.ui.flow_wr_link_note.en, /derived from the passkey/);
  assert.match(flow, /패스키에서 유도한 연결 열쇠/);
});
// 2026-12-19(이상행동 점검 C#2·C#6·C#10·C#12): zkIdP 서버(cia.js)·감사자 프로세스가 내는 사유 리터럴은 전부 사전에 있고, 새로 더한 관리자 사유는 ko·en 세 칸이 다 있다
t('zkIdP 서버(cia.js)·감사자(mode3_auditors.js)의 reason 리터럴은 전부 사전에 있다 — 3부의 새 사유는 ko·en 이 다 있다(점검 C)', () => {
  const codes = new Set();
  for (const f of ['../cia.js', '../mode3_auditors.js']) for (const m of fs.readFileSync(new URL(f, import.meta.url), 'utf8').matchAll(/reason: '([a-z_]+)'/g)) codes.add(m[1]);
  const missing = [...codes].filter((c) => !S.reasons[c]);
  assert.deepEqual(missing, [], `사전에 없는 사유: ${missing.join(', ')}`);
  for (const c of ['rp_already_decided', 'unknown_service', 'no_active_credential', 'publish_busy', 'publish_pending', 'mirror_relay_failed', 'trace_shares_lost', 'payload_too_large', 'chain_unavailable']) {
    for (const l of ['ko', 'en']) for (const f of ['title', 'cause', 'action']) assert.ok(S.reasons[c]?.[l]?.[f], `${c}.${l}.${f}`);
    assert.equal(/['’]/.test(Object.values(S.reasons[c].en).join(' ')), false, `${c}.en 에 아포스트로피`);
  }
});

// 2026-12-19(L5): 승인 창이 설정을 못 읽은 순간에는 방식을 모른다 — 고른 사유는 어느 방식의 문장(기본·스냅 없음·래퍼)으로 뽑아도 참이어야 한다:
// 스냅·:4100 을 말하지 않고, 래퍼가 아닌 방식에서는 zkIdP 서버를 탓하지 않고, "예상치 못한" 이 아니다. 래퍼는 "zkIdP 서버에 닿지 못했습니다"(그 방식은 zkIdP 서버가 설정을 준다)
t('승인 창의 설정 실패 사유(authorize_config_unavailable)는 모든 방식 변형에서 참이다 — reasonText 로 뽑아 본다(L5)', () => {
  const R = S.reasons.authorize_config_unavailable; assert.ok(R, '사유가 없다');
  const keep = { wrapper: S.wrapper, noSnap: S.noSnap, page: S.page };
  try {
    for (const [wrapper, noSnap] of [[false, false], [false, true], [true, true]]) for (const page of ['rp', 'wallet']) for (const l of ['ko', 'en']) {
      Object.assign(S, { wrapper, noSnap, page });
      const r = S.reasonText(R, l), all = Object.values(r).join(' ');
      for (const f of ['title', 'cause', 'action']) assert.ok(r[f], `${f} 없음 (wrapper=${wrapper} noSnap=${noSnap} ${page} ${l})`);
      assert.equal(/스냅|snap|4100|예상치 못한|unexpected/i.test(all), false, `${all} (wrapper=${wrapper} noSnap=${noSnap} ${page} ${l})`);
      if (!wrapper) assert.equal(/zkIdP/.test(all), false, `래퍼가 아닌데 zkIdP 를 탓한다: ${all}`);
      else assert.ok(r.title === (l === 'ko' ? 'zkIdP 서버에 닿지 못했습니다' : 'Could not reach the zkIdP server'), r.title);
      if (l === 'en') assert.equal(/['’]/.test(all), false, `en 에 아포스트로피: ${all}`);
    }
  } finally { Object.assign(S, keep); }
});

// 2026-12-19(L14·L16): 상한을 넘긴 /user 요청의 사유(cia_unconfirmed)는 처리 여부를 모른다고 말하고 발급 전용 문장("세션을 만들지 않았습니다")이 아니다;
// 관리자 화면의 없는 uid(admin_unknown_uid)는 어느 방식 변형으로 뽑아도 uid 를 말하고 Google 계정을 말하지 않는다
t('cia_unconfirmed·admin_unknown_uid 는 모든 방식 변형에서 참이다(L14·L16)', () => {
  const keep = { wrapper: S.wrapper, noSnap: S.noSnap, page: S.page };
  try {
    assert.equal(S.reasons.cia_unconfirmed?.where, 'wallet'); assert.equal(S.reasons.admin_unknown_uid?.where, 'aa');
    for (const [wrapper, noSnap] of [[false, false], [false, true], [true, true]]) for (const l of ['ko', 'en']) {
      Object.assign(S, { wrapper, noSnap, page: 'wallet' });
      const u = S.reasonText(S.reasons.cia_unconfirmed, l), ua = Object.values(u).join(' ');
      for (const f of ['title', 'cause', 'action']) assert.ok(u[f], `cia_unconfirmed.${f} (${wrapper} ${l})`);
      assert.match(ua, l === 'ko' ? /처리(됐|했)는지는 알 수 없습니다/ : /not known whether/, ua);
      assert.equal(/세션을 만들지 않았습니다|created no session|60/.test(ua), false, ua);
      Object.assign(S, { wrapper, noSnap, page: null });
      const a = S.reasonText(S.reasons.admin_unknown_uid, l), aa = Object.values(a).join(' ');
      assert.match(a.title, /uid/); assert.equal(/Google|스냅|Snap/.test(aa), false, aa);
      if (l === 'en') for (const v of [ua, aa]) assert.equal(/['’]/.test(v), false, `en 에 아포스트로피: ${v}`);
    }
  } finally { Object.assign(S, keep); }
});

// 2026-12-20(요구 반영 점검 3차 S6·S7·S10·S12·S13·S19): 새 사유와 바꾼 문장 — zkIdP 방식 화면(래퍼 변형)에서 글자 그대로 참이고, 사용자 화면에 RP·릴레이가 없다
t('요구 반영 3차: 새 사유·바꾼 문장은 래퍼 화면에서 참이다(S6·S7·S10·S12·S13·S19)', () => {
  const keep = { wrapper: S.wrapper, noSnap: S.noSnap, page: S.page };
  try {
    const pages = { session_key_unreadable: ['wallet', 'rp'], revoke_not_registered: ['wallet'], account_already_revoked: ['wallet'], withdraw_reverted: ['rp'], predicate_unmet: ['rp'], no_rp_session: ['rp'], internal: ['wallet', 'rp'] };
    for (const [k, ps] of Object.entries(pages)) for (const page of ps) for (const l of ['ko', 'en']) {
      const R = S.reasons[k]; assert.ok(R, `${k} 가 없다`);
      assert.ok(R[`${l}_wr`], `${k}.${l}_wr 가 없다`);
      Object.assign(S, { wrapper: true, noSnap: true, page });
      const r = S.reasonText(R, l), all = Object.values(r).join(' ');
      for (const f of ['title', 'cause', 'action']) assert.ok(r[f], `${k}.${l}.${f} (${page})`);
      assert.equal(/\bRP\b|릴레이|relay/i.test(all), false, `${k} 사용자 화면에 RP·릴레이: ${all}`);
      if (l === 'en') assert.equal(/['’]/.test(all), false, `${k}.en 에 아포스트로피: ${all}`);
      if (k === 'predicate_unmet') { assert.match(all, l === 'ko' ? /속성 증명/ : /attribute proof/, all); assert.match(all, l === 'ko' ? /내 속성/ : /My attributes/, all); assert.equal(/요구 조건을 끄|turn the requirement off/i.test(all), false, all); }
      if (k === 'no_rp_session') {
        for (const w of (l === 'ko' ? ['다시 시작', '다른 탭', '다른 기기', '쿠키'] : ['restarted', 'another tab', 'another device', 'cookie'])) assert.ok(all.includes(w), `${k}.${l}: "${w}" 갈래가 없다 — ${all}`);
        assert.match(r.action, l === 'ko' ? /로그아웃/ : /Log out/, r.action);
      }
      if (k === 'withdraw_reverted') assert.match(all, l === 'ko' ? /되돌려/ : /reverted/, all);
    }
    // internal: 어느 방식 변형에서도 "예상치 못한" 이 아니다 — 끝내지 못했다·새로 읽어 확인·같은 버튼
    for (const [wrapper, noSnap] of [[false, false], [false, true], [true, true]]) for (const l of ['ko', 'en']) {
      Object.assign(S, { wrapper, noSnap, page: 'wallet' });
      const all = Object.values(S.reasonText(S.reasons.internal, l)).join(' ');
      assert.equal(/예상치 못한|예상하지 못한|unexpected/i.test(all), false, `internal (${wrapper} ${l}): ${all}`);
      assert.match(all, l === 'ko' ? /끝내지 못했습니다/ : /did not finish/, all); assert.match(all, l === 'ko' ? /새로/ : /reload|again/i, all); assert.match(all, l === 'ko' ? /같은 버튼/ : /same button/, all);
      if (l === 'en') assert.equal(/['’]/.test(all), false, `internal.en 에 아포스트로피: ${all}`);
    }
    for (const k of ['rp_zklogin_card_busy', 'admin_tamper_summary_unpublished', 'admin_restore_summary_unpublished', 'op_session_lost']) for (const l of ['ko', 'en']) assert.ok(S.ui[k]?.[l], `ui.${k}.${l}`);
    assert.equal(/게시했습니다/.test(S.ui.admin_tamper_summary_unpublished.ko + S.ui.admin_restore_summary_unpublished.ko), false, '게시하지 못한 문장이 "게시했습니다"');
  } finally { Object.assign(S, keep); }
});

// 2026-12-21(사용자 결정 4차 — T1·T2·T4·T5): 바꾼 문장이 새 동작과 글자 그대로 맞다
t('결정 4차: 잠금 카드의 패스키 연결(버튼 하나)·서비스 화면의 로그아웃 상태·조건 칸 설명·개봉 알림 문장', () => {
  const keep = { wrapper: S.wrapper, noSnap: S.noSnap, page: S.page };
  try {
    Object.assign(S, { wrapper: true, noSnap: true, page: 'wallet' });
    const ui = (k, l) => S.text(S.ui[k], l);
    // T1: 옛 두 버튼(만들기 / 이미 있는 패스키 쓰기)을 가리키는 말이 없다
    for (const k of ['user_lock_nopk', 'user_lock_disconnected', 'user_lock_lost_noreg']) for (const l of ['ko', 'en']) {
      const v = ui(k, l); assert.ok(v, `${k}.${l}`);
      assert.equal(/이미 있는 패스키 쓰기|다른 패스키를 고르거나 새로 만드세요|다른 패스키로 다시 시작|Use an existing passkey|pick another passkey or create one|start again with another/.test(v), false, `${k}.${l} 이 옛 두 버튼을 가리킨다: ${v}`);
      if (l === 'en') assert.equal(/['’]/.test(v), false, `${k}.en 에 아포스트로피`);
    }
    assert.match(ui('user_lock_nopk', 'ko'), /Google 로 계정을 확인합니다/); assert.match(ui('user_lock_disconnected', 'ko'), /Google 로 확인하고 패스키 연결/);
    for (const k of ['user_lock_pk_btn', 'user_lock_pk_pick_btn', 'user_trip_pk_title', 'user_lock_trace']) for (const l of ['ko', 'en']) { assert.ok(S.ui[k]?.[l], `${k}.${l}`); if (l === 'en') assert.equal(/['’]/.test(S.ui[k][l]), false, `${k}.en`); }
    assert.equal(ui('user_lock_pk_btn', 'ko'), 'Google 로 확인하고 패스키 연결');
    // T1 보완(2026-12-21): 계정이 없어도 돌아오자마자 만든다 — "패스키 만들기" 를 한 번 더 누르라는 문장·키가 없다
    for (const k of ['user_lock_pk_checked_title', 'user_lock_pk_new_note']) assert.equal(k in S.ui, false, `쓰이지 않는 키가 남았다: ${k}`);
    for (const k of ['user_lock_nopk', 'user_lock_disconnected', 'user_lock_lost_noreg']) for (const l of ['ko', 'en']) assert.equal(/"패스키 만들기" 를 눌러|press "Create passkey"/.test(ui(k, l)), false, `${k}.${l}: 한 번 더 누르라고 한다 — ${ui(k, l)}`);
    assert.match(ui('user_lock_nopk', 'ko'), /없으면 곧바로 새 패스키를 만드는 창이 뜹니다/);
    // T5: "감사자 셋 중 둘" 문장이 어느 변형에도 없고 나머지는 그대로, 잠금 카드의 한 줄은 수만
    for (const [w, v] of Object.entries(S.ui.user_trace_desc)) assert.equal(/셋 중 둘|two of the three/i.test(v), false, `user_trace_desc.${w}: ${v}`);
    assert.match(S.ui.user_trace_desc.ko, /여기에 보입니다\.$/); assert.match(S.ui.user_trace_desc.ko_wr, /그 기록을 남긴 서비스가 물으면 그 서비스에 전달됩니다/);
    assert.equal(S.ui.user_lock_trace.ko.replace('{n}', '2'), '내 계정 주소에 온 개봉 요청이 2건 있습니다 — 패스키로 열면 내용이 보입니다.');
    // T4(2026-12-25 바뀜): 래퍼 화면에는 조건 칸("공개할 속성 조건")이 없다 — 체인 위 속성 공개를 뺐다(거래용 회로 pi_tx). 그 칸의 설명은 스냅 방식 화면에만 남아 래퍼 변형이 없다
    for (const k of ['wallet_disclose_desc', 'wallet_tx_claim_hint', 'wallet_disc_excluded']) for (const w of ['ko_wr', 'en_wr']) assert.equal(w in S.ui[k], false, `${k}.${w}`);
    // T2: 로그아웃 상태의 사유 — 서비스 화면(래퍼)에서 참이고 무엇을 누르면 되는지 말한다. no_rp_session 문장을 쓰지 않는다
    Object.assign(S, { page: 'rp' });
    for (const l of ['ko', 'en']) {
      const r = S.reasonText(S.reasons.rp_logged_out, l); for (const f of ['title', 'cause', 'action']) assert.ok(r[f], `rp_logged_out.${l}.${f}`);
      const all = Object.values(r).join(' '); assert.equal(/모릅니다|does not know|RP|릴레이|relay|['’]/.test(all), false, `rp_logged_out(${l}): ${all}`);
      assert.match(r.action, l === 'ko' ? /"로그인"/ : /"Sign in"/, r.action);
    }
  } finally { Object.assign(S, keep); }
});

// 2026-12-21(사용자 지적 "rp 릴레이어 표현 이상한데 어떻게 바꾸지?" → "바꾸자"): zkIdP 방식의 사용자 화면에는 "릴레이(어)" 라는 낱말이 나오지 않는다 — 다른 문장들처럼
// "서비스가 대신 보낸다" 로 말하고, 사용자가 할 수 없는 일("서버 로그를 확인")을 시키지 않는다. 관리자 화면의 거래 목록은 RP 를 그대로 두고 "중계 계정" 이라 부른다.
t('사용자 지적 2026-12-21: 사용자 화면의 구매 실패·막힌 체인 요청 문장에 "릴레이" 가 없다("서비스가 대신 …"), 관리자 거래 목록은 "중계 계정"', () => {
  const keep = { wrapper: S.wrapper, noSnap: S.noSnap, page: S.page };
  try {
    Object.assign(S, { wrapper: true, noSnap: true });
    const ui = (k, l) => S.text(S.ui[k], l);
    for (const [page, key] of [['rp', 'buy_transfer_failed'], ['wallet', 'rpc_method_blocked']]) {
      S.page = page;
      for (const l of ['ko', 'en']) {
        const r = S.reasonText(S.reasons[key], l), all = Object.values(r).join(' ');
        for (const f of ['title', 'cause', 'action']) assert.ok(r[f], `${key}.${l}.${f}`);
        assert.equal(/릴레이|relay|\bRP\b|서버 로그|server log|자세히|['’]/i.test(all), false, `${key}(${l}): ${all}`);   // RPC 는 낱말 RP 가 아니다
      }
    }
    S.page = 'rp';
    const b = S.reasonText(S.reasons.buy_transfer_failed, 'ko');
    assert.equal(b.title, '구매한 ETH 를 보내지 못했습니다');
    assert.match(b.cause, /서비스가 내 계정으로 ETH 를 보내지 못했거나, 보낸 거래가 체인에서 되돌려졌습니다/); assert.match(b.cause, /결제한 KRW 는 돌려놓았습니다/);
    assert.match(b.action, /되풀이되면 서비스 운영자에게 알리세요/);
    S.page = 'wallet';
    assert.match(S.reasonText(S.reasons.rpc_method_blocked, 'ko').action, /거래는 서비스가 대신 보냅니다/);
    S.page = 'rp_admin';
    // 관리자 화면은 한국어의 "릴레이" 만 "중계 계정" 으로 — 영어의 relayer 는 그대로 둔다(지적은 한국어 표현이다)
    // 셀프 피드백 4차 O9: 목록에는 중계 계정이 보낸 것 말고도 보관 계정의 출금·추적 기록 거래가 있다 — 설명이 그것을 말하고, 다시 띄우면 비워진다고 말한다(래퍼 변형은 없앴다)
    { const v = S.ui.rp_txs_desc.ko; assert.equal(/릴레이/.test(v), false, `rp_txs_desc.ko: ${v}`); assert.match(v, /^이 RP 가 낸 트랜잭션입니다 — 중계 계정이 사용자 대신 보낸 거래/); assert.match(v, /다시 띄우면 비워집니다 — 지난 거래는 탐색기에서/); }
    // 2026-12-22(사용자 결정 — 서비스의 Google 로그인을 뺐다): 보관 계정의 출금만 있다 — 따로 키를 쓰던 "Google 계정" 은 없다
    for (const k of ['rp_txs_desc', 'rp_tx_content_custody_withdraw']) for (const l of ['ko', 'en']) assert.equal(/Google/.test(S.text(S.ui[k], l)), false, `${k}.${l}: ${S.text(S.ui[k], l)}`);
  } finally { Object.assign(S, keep); }
});

// 셀프 피드백 4차(2026-12-21): 거절 사유를 보이고 관찰할 수 있게 — 새 사유·문구가 모든 갈래에 있고 사용자 화면에 "RP"·"릴레이" 가 없다
t('셀프 피드백 4차: 계정 안 호출 실패(inner_*)·게시·거울·감사자 표시·로그인 값의 새 사유가 ko·en 세 줄을 갖고, 사용자 화면(래퍼)의 문장에 RP·릴레이·아포스트로피가 없다; 탐색기 안내·확인하지 못한 이름·relay_gas 의 세 까닭·관리자 목록 문구가 있다', () => {
  const keep = { wrapper: S.wrapper, noSnap: S.noSnap, page: S.page };
  try {
    const NEW = ['inner_reverted', 'inner_refused', 'inner_unread', 'bad_ppid', 'bad_sub', 'publish_reverted', 'mirror_reverted', 'trace_respond_pending', 'trace_respond_reverted'];
    for (const k of NEW) { const r = S.reasons[k]; assert.ok(r, `사유 ${k} 가 없다`); for (const l of ['ko', 'en']) for (const f of ['title', 'cause', 'action']) assert.ok(r[l]?.[f], `${k}.${l}.${f}`); assert.equal(/['’]/.test(Object.values(r.en).join(' ')), false, `${k}.en 에 아포스트로피`); }
    Object.assign(S, { wrapper: true, noSnap: true, page: 'wallet' });
    for (const k of NEW.filter((x) => x.startsWith('inner_')).concat(['transfer_failed'])) { const all = Object.values(S.reasonText(S.reasons[k], 'ko')).join(' '); assert.equal(/릴레이|\bRP\b/.test(all), false, `${k}(사용자 화면): ${all}`); }
    // 2026-12-25: AttrGate 의 되돌림 글자마다 있던 다섯(inner_already_claimed …)은 없다 — 그 글자는 inner_reverted + 글자로 나온다(lib/mode3_inner_call.js)
    for (const k of ['inner_already_claimed', 'inner_age', 'inner_country', 'inner_need_slot0', 'inner_not_wallet']) assert.equal(k in S.reasons, false, `없어진 사유가 남았다: ${k}`);
    for (const k of ['tx_inner_explorer_note', 'tx_inner_text', 'wallet_tx_result_inner', 'wallet_tx_result_unknown', 'tx_rejected_name_unconfirmed', 'tx_status_rejected_unconfirmed', 'tx_service_rejected_unseen', 'relay_gas_why_stale', 'relay_gas_why_cap', 'relay_gas_why_chain',
      'wallet_busy_note', 'wallet_session_last_end_try', 'user_trace_tx_link', 'user_trace_registry_link', 'wallet_wrap_account_revoked_unpublished', 'rp_refusals_title', 'rp_refusals_desc', 'rp_tx_content_custody_withdraw', 'rp_tx_content_trace_register', 'rp_tx_content_trace_request', 'rp_tx_content_sent_to',
      'admin_kv_last_publish', 'admin_kv_last_publish_error', 'admin_revoke_summary_none', 'admin_trace_total', 'console_help_why']) {
      assert.ok(S.ui[k]?.ko && S.ui[k]?.en, `문구 ${k} 가 없다`); assert.equal(/['’]/.test(S.ui[k].en), false, `${k}.en 에 아포스트로피`);
    }
    assert.match(S.text(S.ui.tx_inner_explorer_note, 'ko'), /탐색기에서는 이 거래가 성공으로 보입니다 — .*Executed 이벤트의 success 가 false/);
    for (const k of ['tx_service_rejected_unseen', 'relay_gas_why_cap']) { S.page = 'rp'; const v = S.text(S.ui[k], 'ko'); assert.equal(/\bRP\b|릴레이/.test(v), false, `${k}(서비스 화면): ${v}`); }
    S.page = 'rp_admin'; assert.match(S.text(S.ui.rp_refusals_desc, 'ko'), /^RP 가 거래를 내지 않고 거절한 요청입니다/);
    // O18: bad_amount 의 까닭이 실제 규칙(소수 18자리·2^256 wei 미만)과 맞다 — 0 의 규칙은 6차 D1 에서 하나가 됐다(아래 사례)
    { S.page = 'wallet'; const c = S.reasonText(S.reasons.bad_amount, 'ko').cause; assert.ok(c.includes('2^256 wei') && c.includes('소수 18자리') && c.includes('0 도 받') && !/0 보다 큰 10진수/.test(c), c); }
  } finally { Object.assign(S, keep); }
});

// 2026-12-22 사용자 결정(6차) D1·D3·D4
t('6차 D1: bad_amount 는 한 규칙 — 출금·보내기는 0 도 받고 구매는 0 보다 커야 한다(서비스 화면도 0 ETH 출금을 받는다)', () => {
  const keep = { wrapper: S.wrapper, noSnap: S.noSnap, page: S.page };
  try {
    Object.assign(S, { wrapper: true, noSnap: true });
    for (const page of ['wallet', 'rp']) for (const l of ['ko', 'en']) {
      S.page = page; const r = S.reasonText(S.reasons.bad_amount, l), all = [r.title, r.cause, r.action].join(' ');
      assert.equal(/RP 화면|RP page|\/user\) 의 보내기는 0 도|0 보다 커야 하고, 사용자/.test(all), false, `${page}.${l}: 두 화면의 다른 규칙을 말한다 — ${all}`);
      assert.ok(l === 'ko' ? r.cause.includes('출금·보내기는 0 도 받고') && r.cause.includes('구매는 0 보다 커야') : r.cause.includes('withdrawals and sends also accept 0') && r.cause.includes('purchases must be above 0'), `${page}.${l}: ${r.cause}`);
      assert.equal(/\bRP\b|릴레이/.test(all), false, `${page}.${l}(사용자 화면): ${all}`);
    }
  } finally { Object.assign(S, keep); }
});
t('6차 D3: 경합으로 거절된 StaleRegistryRoot 의 문장(자격증명이 내려갔다고 말하지 않는다)·할 일이 ko·en 에 있다', () => {
  for (const k of ['tx_rejected_stale_raced', 'tx_rejected_stale_raced_action']) { assert.ok(S.ui[k]?.ko && S.ui[k]?.en, `문구 ${k} 가 없다`); assert.equal(/['’]/.test(S.ui[k].en), false, `${k}.en 에 아포스트로피`); }
  const ko = S.text(S.ui.tx_rejected_stale_raced, 'ko');
  assert.ok(ko.includes('등록부') && ko.includes('그대로') && !/속성을 바꿔 저장|폐기됐/.test(ko), ko);
  assert.equal(/로그아웃/.test(S.text(S.ui.tx_rejected_stale_raced_action, 'ko')) && !/필요는 없습니다/.test(S.text(S.ui.tx_rejected_stale_raced_action, 'ko')), false, '경합의 할 일이 다시 로그인을 시킨다');
});
t('6차 D4: 이 브라우저의 기록으로 멈춘 갈래(_local)의 사유는 "이 브라우저가 아는 바로는" 으로 말하고 기록을 맞추는 길을 말한다; 서버 갈래 wrapper_account_mismatch 는 "새로 고치세요" 를 말하지 않는다', () => {
  const keep = { wrapper: S.wrapper, noSnap: S.noSnap, page: S.page };
  try {
    Object.assign(S, { wrapper: true, noSnap: true, page: 'wallet' });
    for (const k of ['account_disabled_local', 'link_limit_local', 'link_exists_local', 'wrapper_account_mismatch_local']) {
      const R = S.reasons[k]; assert.ok(R, `사유 ${k} 가 없다`); assert.equal(R.where, 'wallet', k);
      for (const l of ['ko', 'en']) for (const f of ['title', 'cause', 'action']) assert.ok(R[l]?.[f], `${k}.${l}.${f}`);
      assert.equal(/['’]/.test(Object.values(R.en).join(' ')), false, `${k}.en 에 아포스트로피`);
      const ko = S.reasonText(R, 'ko'), en = S.reasonText(R, 'en');
      assert.ok(ko.title.startsWith('이 브라우저가 아는 바로는'), `${k}: ${ko.title}`); assert.ok(/^As far as this browser knows/.test(en.title), `${k}: ${en.title}`);
      assert.ok(ko.action.includes('"zkIdP 로 로그인"'), `${k}: 기록을 맞추는 길 — ${ko.action}`);
      assert.equal(/새로 고치/.test(ko.action), false, `${k}: ${ko.action}`); assert.equal(/\bRP\b|릴레이/.test([ko.title, ko.cause, ko.action].join(' ')), false, k);
    }
    // 화면 시험이 찾는 원래 제목의 글자는 그대로 들어 있다
    assert.ok(S.reasonText(S.reasons.account_disabled_local, 'ko').title.includes('폐기된 계정입니다'));
    assert.ok(S.reasonText(S.reasons.link_exists_local, 'ko').title.includes('이미 연결된 계정입니다'));
    for (const l of ['ko', 'en']) { const a = S.reasonText(S.reasons.wrapper_account_mismatch, l).action; assert.equal(/새로 고치|reload/i.test(a), false, `wrapper_account_mismatch.${l}: ${a}`); }
  } finally { Object.assign(S, keep); }
});
t('2026-12-23(스펙 attacks-counter-multinode §3.3): "거래와 끝내기를 함께 보내기" 의 문구가 ko·en 에 있고, 사용자 화면이라 RP·릴레이·아포스트로피가 없다; c 고르기는 스펙의 글자 그대로; 콘솔의 c 문장', () => {
  const keys = ['wallet_race_open', 'wallet_race_both_desc', 'wallet_race_c_next', 'wallet_race_c_now', 'wallet_race_send', 'confirm_race_end', 'wallet_race_sending', 'wallet_race_failed', 'wallet_race_title',
    'wallet_race_line_c', 'wallet_race_line_first', 'wallet_race_first_unknown', 'wallet_race_tx_word', 'wallet_race_end_word', 'wallet_race_tx_ok_below', 'wallet_race_tx_ok_first', 'wallet_race_tx_ok',
    'wallet_race_tx_rejected', 'wallet_race_tx_bounded_first', 'wallet_race_tx_inner', 'wallet_race_tx_failed', 'wallet_race_end_ok', 'wallet_race_end_rejected', 'wallet_race_end_failed', 'wallet_race_lanes', 'wallet_race_lane_main',
    'wallet_race_tx_link', 'wallet_race_end_link', 'console_session_ended_open_note'];
  for (const k of keys) {
    assert.ok(S.ui[k]?.ko && S.ui[k]?.en, `문구 ${k} 가 없다`);
    assert.equal(/['’]/.test(S.ui[k].en), false, `${k}.en 에 아포스트로피`);
    assert.equal(/\bRP\b|릴레이|relay/i.test(`${S.ui[k].ko} ${S.ui[k].en}`), false, `${k}: 사용자 화면에 RP·릴레이`);
  }
  assert.equal(S.ui.wallet_race_open.ko, '거래와 끝내기를 함께 보내기'); assert.equal(S.ui.wallet_race_open.en, 'Send a transaction and end the session together');
  // 2026-12-24 사용자 결정 D2: 스펙의 이름 뒤에 뜻을 붙였다 — c = n 은 끝내기가 실행되는 순간의 nonce 로 끝내던 방식과 거래의 결과가 같다
  // 2026-12-24 지시문 3 H2: 사용자가 고른 낱말(counter)로 — 지나간 구현이 아니라 방식을 말한다
  assert.equal(S.ui.wallet_race_c_now.ko, 'c = n — 함께 보낸 거래를 세지 않음: counter 없이 끝내기가 실린 순간부터 막는 방식과 거래의 결과가 같습니다 — 먼저 채굴된 쪽이 정합니다');
  assert.equal(S.ui.wallet_race_c_next.ko, 'c = n + 1 — 함께 보낸 거래까지 셈(counter): 어느 쪽이 먼저 채굴돼도 이 세션의 거래입니다');
  for (const k of ['wallet_race_c_now', 'wallet_race_c_next']) assert.ok(/counter/.test(S.ui[k].en), `${k}.en: ${S.ui[k].en}`);
  // H3: 로그인 기록 설명은 "뿐"·only 없이(서비스는 세션 키·조건 증명의 결과·증명도 받는다)
  assert.equal(S.ui.rp_logins_desc_zkid.ko, 'zkIdP 로 로그인한 줄은 RP 가 누구인지 모릅니다 — 계정 주소와 그 로그인의 가려진 값(auid_s 등)을 받습니다.');
  assert.equal(/\bonly\b/i.test(S.ui.rp_logins_desc_zkid.en), false, S.ui.rp_logins_desc_zkid.en);
  // H4: 끝낸 세션의 "이 세션 끝내기" 확인 창
  assert.equal(S.ui.confirm_end_session_prior?.ko, '{svc} 세션은 이미 끝나 있습니다. 끝내기를 다시 보냅니다 — 계정에 적힌 c 보다 낮은 c 일 때만 적히고(아직 열려 있는 nonce 자리를 닫습니다), 적히면 되돌릴 수 없습니다.');
  assert.ok(S.ui.confirm_end_session_prior?.en && !/['’]/.test(S.ui.confirm_end_session_prior.en));
  { const uiSrc2 = fs.readFileSync(new URL('../mode3/user/ui.js', import.meta.url), 'utf8'); const line = uiSrc2.split('\n').find((l) => l.includes("'confirm_end_session_prior'")) ?? ''; assert.ok(line.includes('window.confirm(') && line.includes("'confirm_end_session'"), `끝내기 확인 창 줄: ${line}`); }
  // 끝낸 세션의 "이 세션 끝내기" 도 빨간 버튼이다(2026-12-24 셀프 피드백 — 확인 창이 뜨는 되돌릴 수 없는 동작은 빨강: 화면 규칙. 그전에는 끝낸 세션이면 테두리 버튼이었다)
  { const uiSrc3 = fs.readFileSync(new URL('../mode3/user/ui.js', import.meta.url), 'utf8'); const line = uiSrc3.split('\n').find((l) => l.includes('btn.className =') && l.includes("'danger'")) ?? ''; assert.ok(line && !line.includes('btn-ghost'), `끝내기 버튼의 모양 줄: ${line.trim()}`); }
  for (const k of ['wallet_race_met', 'wallet_race_not_met', 'wallet_race_log_title', 'wallet_race_log_sum_now', 'wallet_race_log_sum_next', 'wallet_session_end_counted', 'wallet_race_log_prior', 'wallet_race_log_prior_sum']) for (const l of ['ko', 'en']) { assert.ok(S.ui[k]?.[l], `${k}.${l}`); if (l === 'en') assert.equal(/['’]/.test(S.ui[k][l]), false, k); }
  assert.equal(S.ui.wallet_session_end_counted.ko, '아직 실리지 않은 거래(nonce {n})까지 이 세션의 것으로 셌습니다 — c = {c}.');
  // 끝난 세션에서 낸 판은 요약에 넣지 않고 따로 센다(2026-12-24 셀프 피드백 — 화면이 그 두 문구를 쓴다)
  assert.equal(S.ui.wallet_race_log_prior_sum.ko, ' · 이미 끝난 세션에서 낸 판 {p}(위 수에 넣지 않음)');
  assert.equal(S.ui.wallet_race_log_prior.ko, ' — 이미 끝난 세션(적힌 c = {c0})');
  { const uiSrc4 = fs.readFileSync(new URL('../mode3/user/ui.js', import.meta.url), 'utf8'); for (const k of ['wallet_race_log_prior', 'wallet_race_log_prior_sum']) assert.ok(uiSrc4.includes(`'${k}'`), `화면이 ${k} 를 쓰지 않는다`); }
  assert.equal(S.ui.wallet_race_send.ko, '함께 보내기');
  assert.ok(S.ui.confirm_race_end.ko.includes('{svc}') && S.ui.confirm_race_end.ko.includes('되돌릴 수 없습니다'), S.ui.confirm_race_end.ko);
  assert.equal(S.ui.console_session_at.ko, '끝내기의 c');
  // 2026-12-24 고치기 F8(검토 m9): 끝난 세션에서도 이 버튼은 두 거래를 체인에 보낸다 — 화면이 미리 자르던 문장(wallet_race_ended)과 그 갈래가 없다
  assert.equal('wallet_race_ended' in S.ui, false, 'wallet_race_ended 가 남았다');
  const uiSrc = fs.readFileSync(new URL('../mode3/user/ui.js', import.meta.url), 'utf8');
  assert.equal(uiSrc.includes('wallet_race_ended'), false, 'ui.js 가 끝난 세션을 미리 자른다');
});
t('2026-12-23(스펙 attacks-counter-multinode §4.4): 결과 칸의 "낸 길" — n2 → 노드 2, n3 → 노드 3(ko·en), main 은 평소 길 그대로; 화면(ui.js)이 그 키를 쓰고 모르는 이름은 그대로 보인다', () => {
  assert.equal(S.ui.wallet_race_lane_n2?.ko, '노드 2'); assert.equal(S.ui.wallet_race_lane_n2?.en, 'node 2');
  assert.equal(S.ui.wallet_race_lane_n3?.ko, '노드 3'); assert.equal(S.ui.wallet_race_lane_n3?.en, 'node 3');
  assert.equal(S.ui.wallet_race_lane_main.ko, '평소 길');
  const ui = fs.readFileSync(new URL('../mode3/user/ui.js', import.meta.url), 'utf8');
  const line = ui.split('\n').find((l) => /const lane = \(l\) =>/.test(l)) ?? '';
  assert.match(line, /wallet_race_lane_main/, line); assert.match(line, /'n2'/, line); assert.match(line, /'n3'/, line); assert.match(line, /: l \?\? '-'/, `모르는 이름은 그대로: ${line}`);
});

// 2026-12-24 고치기 F1(검토 I1): 안쪽 호출의 까닭은 영수증에서 계정이 남긴 이벤트로 읽는다 — 없어진 "다시 걸어 본 호출" 을 어느 언어·방식에서도 말하지 않는다
t('고치기 F1: inner_* 의 까닭(모든 언어·방식·화면)에 "다시 걸"·"run again"·"블록의 상태" 가 없고, inner_unread·inner_refused 는 영수증의 까닭 이벤트를 말한다; console_help_why 는 두 길(되돌림 이름·까닭 이벤트)을 나눠 말한다', () => {
  const keep = { wrapper: S.wrapper, noSnap: S.noSnap, page: S.page };
  try {
    const BAD = /다시 걸|run again|re-run|블록의 상태|state of that block/i;
    const inner = Object.keys(S.reasons).filter((k) => k.startsWith('inner_'));
    assert.deepEqual([...inner].sort(), ['inner_refused', 'inner_reverted', 'inner_unread'], inner.join(','));   // 2026-12-25: AttrGate 의 다섯을 뺐다(transfer_failed 는 inner_ 가 아니다)
    for (const wrapper of [false, true]) for (const noSnap of [false, true]) for (const page of ['wallet', 'rp', 'rp_admin', null]) {
      Object.assign(S, { wrapper, noSnap, page });
      for (const k of inner) for (const l of ['ko', 'en']) {
        const r = S.reasonText(S.reasons[k], l), all = [r.title, r.cause, r.action].join(' ');
        assert.equal(BAD.test(all), false, `${k}.${l}(wrapper=${wrapper} noSnap=${noSnap} page=${page}): ${all}`);
      }
      const ko = S.reasonText(S.reasons.inner_unread, 'ko').cause, en = S.reasonText(S.reasons.inner_unread, 'en').cause;
      assert.ok(ko.includes('영수증') && ko.includes('3초') && ko.includes('까닭 이벤트'), ko); assert.ok(/receipt/.test(en) && /3 seconds/.test(en) && /cause event/.test(en), en);
      const rk = S.reasonText(S.reasons.inner_refused, 'ko').cause, re = S.reasonText(S.reasons.inner_refused, 'en').cause;
      assert.ok(rk.includes('InnerCallReverted') && rk.includes('사용자 정의 오류'), rk); assert.ok(re.includes('InnerCallReverted') && /custom error/.test(re), re);
    }
    const wk = S.text(S.ui.console_help_why, 'ko'), we = S.text(S.ui.console_help_why, 'en');
    assert.ok(wk.includes('영수증') && wk.includes('까닭 이벤트') && wk.includes('되돌려진 거래는 그 블록 상태에 다시 걸어'), wk);
    assert.ok(/receipt/.test(we) && /cause event/.test(we) && /reverted transaction/.test(we), we);
  } finally { Object.assign(S, keep); }
});

// 2026-12-24 고치기 F6(검토 m8·m11): c 는 이제 "끝낸 순간의 nonce" 가 아니라 끝내기 요청에 실은 값이다 — "nonce {c} 에서 끝났습니다" 를 어느 문장·언어·변형에서도 쓰지 않고,
// wallet_race_end_ok 의 틀("계정에 적혔습니다(c = {c}) — 이 세션 키의 거래는 nonce {c} 부터 받지 않습니다")을 따른다; 경합의 "먼저 알 수 없음" 영어는 한글과 같은 뜻
t('고치기 F6: "에서 끝났"·"ended at nonce" 가 사전 어디에도 없고, 끝남 문장 넷이 c 의 새 뜻을 말한다; wallet_race_first_unknown.en 이 "둘 다 확인되지 않았다" 로 읽히지 않는다', () => {
  const BAD = /에서 끝났|ended at (?:account )?nonce/;
  const walk = (o, at) => { if (typeof o === 'string') { assert.equal(BAD.test(o), false, `${at}: ${o}`); return; } if (o && typeof o === 'object') for (const [k, v] of Object.entries(o)) walk(v, `${at}.${k}`); };
  walk(S.ui, 'ui'); walk(S.reasons, 'reasons'); walk(S.verdicts, 'verdicts');
  const ui = S.ui;
  assert.equal(ui.tx_revert_SessionAlreadyEnded.ko, '이 세션 키는 이미 끝나 계정에 적혀 있습니다(c = {n}) — 이 세션 키의 거래는 nonce {n} 부터 받지 않습니다.');
  assert.equal(ui.tx_revert_SessionAlreadyEnded.en, 'This session key has already ended and is recorded in the account (c = {n}) — the account accepts no transaction from this session key from nonce {n} on.');
  assert.equal(ui.tx_rejected_bounded.en, 'The account did not accept a transaction from this session key — the ending of this session key is recorded in the account (c = {n}). The account accepts no transaction from this session key from nonce {n} on.');
  assert.ok(ui.console_session_ended_note.ko.startsWith('이 세션 키의 끝내기가 계정에 적혀 있습니다(c = {c}) — 이 세션 키의 거래는 nonce {c} 부터 받지 않습니다.'), ui.console_session_ended_note.ko);
  assert.ok(ui.console_session_ended_open_note.ko.startsWith('이 세션 키의 끝내기가 계정에 적혀 있습니다(c = {c}) — 이 세션 키의 거래는 nonce {c} 부터 받지 않습니다.'), ui.console_session_ended_open_note.ko);
  for (const k of ['console_session_ended_note', 'console_session_ended_open_note']) assert.ok(ui[k].en.startsWith('The ending of this session key is recorded in the account (c = {c}). The account accepts no transaction from this key from nonce {c} on.'), `${k}.en: ${ui[k].en}`);
  assert.equal(ui.wallet_race_first_unknown.en, 'It could not be confirmed that both transactions are on the chain, so which came first is unknown.');
  for (const k of ['tx_revert_SessionAlreadyEnded', 'tx_rejected_bounded', 'console_session_ended_note', 'console_session_ended_open_note', 'wallet_race_first_unknown']) assert.equal(/['’]/.test(ui[k].en), false, `${k}.en 에 아포스트로피`);
});

// 2026-12-24 고치기 F10: ui 절 안에 같은 키가 둘이면 뒤의 것이 이긴다 — 함께 보내기 칸의 설명(wallet_race_desc)이 옛 Race (2) 문장(RCL)에 덮였었다
t('고치기 F10: strings.js 의 같은 절 안에 겹친 키가 없다; 함께 보내기 칸의 설명(wallet_race_both_desc)은 새 문장이고 RCL·폐기를 말하지 않는다', () => {
  const lines = src.split('\n'); let section = null; const seen = new Map(), dup = [];
  lines.forEach((l, i) => {
    const sm = /^  ([A-Za-z_$][\w$]*): \{/.exec(l); if (sm) { section = sm[1]; seen.set(section, seen.get(section) ?? new Map()); return; }
    const km = /^    ([A-Za-z_$][\w$]*): /.exec(l); if (!km || !section) return;
    const m = seen.get(section); if (m.has(km[1])) dup.push(`${section}.${km[1]}(${m.get(km[1])}·${i + 1}줄)`); else m.set(km[1], i + 1);
  });
  assert.deepEqual(dup, [], `겹친 키: ${dup.join(', ')}`);
  const d = S.ui.wallet_race_both_desc;
  assert.ok(d?.ko && d?.en, 'wallet_race_both_desc 가 없다');
  assert.ok(d.ko.startsWith('이 세션 키로 거래 하나(nonce n)와 세션 끝내기(c)에 함께 서명하고'), d.ko);
  for (const s of [d.ko, d.en]) assert.equal(/RCL|폐기|revo/i.test(s), false, s);
  const uiSrc = fs.readFileSync(new URL('../mode3/user/ui.js', import.meta.url), 'utf8');
  assert.ok(uiSrc.includes("q.desc.textContent = tt('wallet_race_both_desc')"), 'ui.js 의 함께 보내기 칸이 새 키를 쓰지 않는다');
});

// 2026-12-24 고치기 F13·F14(재검토 I-1·m-2): 끝난 세션에서 누른 "함께 보내기" — 거래가 통과한 줄과 확인 창의 문장
t('고치기 F13·F14: wallet_race_tx_ok_prior·confirm_race_end_prior 가 글자 그대로 있고, ui.js 가 끝난 세션의 확인 창과 거래 줄에 그것을 쓴다', () => {
  assert.equal(S.ui.wallet_race_tx_ok_prior?.ko, '거래: 계정이 받았습니다 — 이 세션 키의 끝내기가 이미 계정에 적혀 있었지만(c = {c0}), nonce {n} 은 그 c 보다 작아 이 세션의 거래입니다.');
  assert.equal(S.ui.wallet_race_tx_ok_prior?.en, 'Transaction: accepted by the account — the ending of this session key was already recorded in the account (c = {c0}), but nonce {n} is below that c, so it belongs to this session.');
  assert.equal(S.ui.confirm_race_end_prior?.ko, '{svc} 세션은 이미 끝나 있습니다. 거래 하나와 끝내기를 함께 보냅니다 — 끝내기는 고른 c 가 계정에 적힌 c 보다 낮을 때만 적히고, 적히면 되돌릴 수 없습니다.');
  assert.equal(S.ui.confirm_race_end_prior?.en, 'The {svc} session has already ended. This sends one transaction and an ending together — the ending is recorded only if the chosen c is lower than the c recorded in the account, and once recorded it cannot be undone.');
  for (const k of ['wallet_race_tx_ok_prior', 'confirm_race_end_prior']) assert.equal(/['’]|\bRP\b|릴레이|relay/i.test(`${S.ui[k].ko} ${S.ui[k].en}`), false, k);
  const uiSrc = fs.readFileSync(new URL('../mode3/user/ui.js', import.meta.url), 'utf8');
  const confirmLine = uiSrc.split('\n').find((l) => l.includes('window.confirm(') && l.includes('confirm_race_end')) ?? '';
  assert.ok(confirmLine.includes('c.ended') && confirmLine.includes("'confirm_race_end_prior'") && confirmLine.includes("'confirm_race_end'"), `확인 창 줄: ${confirmLine}`);
  // 2026-12-24 셀프 피드백 고치기 G2: 결과 칸 전체의 줄 고르기가 race_result.js 의 raceLines 로 옮겨 갔다 — 거래가 통과한 줄은 그 안에서 raceTxOkLine 이 고른다
  const rrSrc = fs.readFileSync(new URL('../mode3/user/race_result.js', import.meta.url), 'utf8');
  assert.ok(uiSrc.includes('raceLines(b)'), 'ui.js 의 결과 칸이 raceLines 를 쓰지 않는다');
  assert.ok(/if \(tx\.ok === true\) return raceTxOkLine\(b, end\);/.test(rrSrc), 'race_result.js 의 거래 줄이 raceTxOkLine 을 쓰지 않는다');
});

// 2026-12-25(사용자 결정): 체인 위 속성 공개를 뺐다 — 거래 증명은 회로 pi_tx(공개 입력 9, 속성 칸 없음)이고 AttrGate 는 없다. 거래에 조건을 실으면 코어가 tx_disclosure_removed 로 답한다:
// 그 사유가 세 방식(기본·passkey-web·래퍼)의 어느 화면(사용자·서비스)에서도 문장으로 풀리고, 조건은 로그인 때 증명한다고 말하며, 없앤 화면의 문구 키가 남지 않는다
t('거래의 조건 공개를 뺐다: tx_disclosure_removed 는 세 방식 모두에서 문장으로 풀리고, AttrGate·claim 문구 키가 없고, π_tx 의 이름·받는 쪽 문구가 있다', () => {
  const R = S.reasons.tx_disclosure_removed; assert.ok(R, '사유가 없다');
  const keep = { wrapper: S.wrapper, noSnap: S.noSnap, page: S.page };
  try {
    for (const [wrapper, noSnap] of [[false, false], [false, true], [true, true]]) for (const page of ['wallet', 'rp']) for (const l of ['ko', 'en']) {
      Object.assign(S, { wrapper, noSnap, page });
      const r = S.reasonText(R, l), all = Object.values(r).join(' '), at = `(wrapper=${wrapper} noSnap=${noSnap} ${page} ${l})`;
      for (const f of ['title', 'cause', 'action']) assert.ok(r[f], `${f} 없음 ${at}`);
      assert.match(r.cause, l === 'ko' ? /거래 증명에는 속성 칸이 없습니다/ : /transaction proof has no attribute fields/, `${r.cause} ${at}`);
      assert.match(all, l === 'ko' ? /로그인할 때 증명합니다/ : /proven when you sign in/, `${all} ${at}`);
      assert.equal(/AttrGate|스냅|snap|예상치 못한|unexpected/i.test(all), false, `${all} ${at}`);
      if (l === 'en') assert.equal(/['’]/.test(all), false, `en 에 아포스트로피: ${all}`);
    }
  } finally { Object.assign(S, keep); }
  for (const k of ['claim_no_gate']) assert.equal(k in S.reasons, false, `없앤 사유가 남았다: ${k}`);
  for (const k of ['wallet_claim_guessed', 'wallet_claim_guessed_title', 'wallet_tx_disclosed', 'wallet_disc_unset', 'wallet_disc_exact_need_check', 'wallet_disc_exact_no_value', 'rp_no_attrgate', 'rp_tx_content_claim', 'tx_revert_BadDisclosure']) assert.equal(k in S.ui, false, `없앤 문구가 남았다: ${k}`);
  for (const k of ['user_proof_kind_pi_tx', 'user_proof_target_chain', 'rp_policy', 'rp_policy_optional']) for (const l of ['ko', 'en']) assert.ok(S.ui[k]?.[l], `ui.${k}.${l}`);
  assert.equal(S.ui.user_proof_kind_pi_tx.ko, 'π_tx');
  for (const [w, v] of Object.entries(S.ui.wallet_tx_desc)) assert.equal(/속성 조건|attribute condition/i.test(v), false, `wallet_tx_desc.${w}: ${v}`);
  for (const [w, v] of Object.entries(S.ui.user_proofs_desc)) assert.match(v, /π_tx/, `user_proofs_desc.${w}`);
  // 안내 단계 "공개·조건" 은 서비스 로그인의 조건 증명만 — 사용자 화면의 claim 버튼(없앴다)을 가리키지 않는다
  const d = S.steps.find((x) => x.key === 'disclose');
  assert.deepEqual(d.where, ['rp']); assert.equal('wallet' in (d.target ?? {}), false); assert.equal(/claim|선택 공개|selective disclosure/i.test(JSON.stringify(d)), false, JSON.stringify(d));
  // AttrGate 는 스냅 방식 화면(mode3/wallet.html — 유지하지 않는다)만 쓰는 wallet_tx_claim_hint 에만 남는다
  for (const [k, e] of Object.entries(S.ui)) if (k !== 'wallet_tx_claim_hint') for (const v of Object.values(e)) if (typeof v === 'string') assert.equal(/AttrGate/.test(v), false, `AttrGate 가 남은 문구 ${k}: ${v.slice(0, 80)}`);
  for (const [k, r] of Object.entries(S.reasons)) assert.equal(/AttrGate/.test(JSON.stringify(r)), false, `AttrGate 가 남은 사유 ${k}`);
});

// 2026-12-25(논문 G5 "사용자가 고른 범위만"): 승인 창의 집합 조건 줄이 원소와 개수를 말한다 — 원소 하나짜리 집합은 "정확한 값" 이라고 말한다. 세 방식·두 언어에서 값이 그대로 들어가고 빈칸({…})이 남지 않는다
t('승인 창의 집합 조건 줄: 원소·개수(wallet_cond_set_list)·원소 하나(wallet_cond_set_one)·나머지 수(wallet_cond_set_rest)·가질 수 없는 값(wallet_cond_set_impossible)이 세 방식·두 언어에서 문장으로 풀린다', () => {
  const keep = { wrapper: S.wrapper, noSnap: S.noSnap, page: S.page };
  try {
    for (const [wrapper, noSnap] of [[false, false], [false, true], [true, true]]) for (const l of ['ko', 'en']) {
      Object.assign(S, { wrapper, noSnap, page: 'wallet' });
      const at = `(wrapper=${wrapper} noSnap=${noSnap} ${l})`;
      const list = Demo_t(S.ui.wallet_cond_set_list, { attr: '국가', values: 'KR, JP, US', n: 3 }, l);
      assert.ok(list.includes('국가') && list.includes('KR, JP, US') && list.includes('3'), `${list} ${at}`); assert.equal(/[{}]/.test(list), false, `${list} ${at}`);
      const one = Demo_t(S.ui.wallet_cond_set_one, { attr: '국가', values: 'KR' }, l);
      assert.ok(one.includes('국가') && one.includes('KR'), `${one} ${at}`); assert.equal(/[{}]/.test(one), false, `${one} ${at}`);
      assert.match(one, l === 'ko' ? /정확한 값/ : /exact value/, `${one} ${at}`);
      const rest = Demo_t(S.ui.wallet_cond_set_rest, { values: 'KR, JP', k: 5 }, l);
      assert.ok(rest.includes('KR, JP') && rest.includes('5'), `${rest} ${at}`); assert.equal(/[{}]/.test(rest), false, `${rest} ${at}`);
      // 가질 수 없는 값(스키마에 없는 코드 등)을 뺐다는 말이 앞 문장 뒤에 붙는다
      const imp = Demo_t(S.ui.wallet_cond_set_impossible, { text: one, k: 2 }, l);
      assert.ok(imp.startsWith(one) && imp.includes('2'), `${imp} ${at}`); assert.equal(/[{}]/.test(imp), false, `${imp} ${at}`);
      assert.match(imp, l === 'ko' ? /가질 수 없는 값 2개는 세지 않았습니다/ : /can never be this attribute and are not counted/, `${imp} ${at}`);
      // 원소 하나 문장은 "통과하면" 을 말한다(실패하면 그 값이 아님만 드러난다)
      assert.match(one, l === 'ko' ? /통과하면/ : /if the proof passes/, `${one} ${at}`);
      if (l === 'en') assert.equal(/['’]/.test(list + one + rest + imp), false, `en 에 아포스트로피 ${at}`);
      if (wrapper) assert.equal(/∈|집합|\bset\b/.test(list + one), false, `래퍼 화면의 문장에 기호·집합: ${list} / ${one}`);
    }
  } finally { Object.assign(S, keep); }
});

// ---- 서비스의 업종과 검진 센터의 말(2026-12-29 사용자 지시 — "zkTWO 를 특수 암 검진 관련 의료 서비스로 … 접근한 기록 자체가 그 사람의 약점이 될 수 있도록") ----
t('서비스의 업종: zkONE = 가상자산 거래소 · zkTWO = 특수 암 검진 센터(옷 clinic) — 기록에 적는 이름은 "이름(업종)", 모르는 이름은 그대로', () => {
  assert.equal(S.serviceLabel('zkTWO', 'ko'), 'zkTWO(특수 암 검진 센터)');
  assert.equal(S.serviceLabel('zkTWO', 'en'), 'zkTWO(specialized cancer screening clinic)');
  assert.equal(S.serviceLabel('zkONE', 'ko'), 'zkONE(가상자산 거래소)');
  assert.equal(S.serviceLabel('zkONE', 'en'), 'zkONE(crypto exchange)');
  assert.equal(S.themeOf('zkTWO'), 'clinic'); assert.equal(S.themeOf('zkONE'), null);
  // 모르는 이름·객체가 원래 가진 이름(constructor 등)·글자가 아닌 값은 업종이 없다 — 이름 그대로
  for (const n of ['shop', 'zktwo', 'constructor', '__proto__', 'toString', '', 'arid 123…456']) { assert.equal(S.serviceLabel(n, 'ko'), n, n); assert.equal(S.themeOf(n), null, n); assert.equal(S.kindOf(n), null, n); }
  for (const n of [undefined, null, 7]) { assert.equal(S.serviceLabel(n, 'ko'), n); assert.equal(S.themeOf(n), null); }
});

t('검진 센터의 말: 꺼져 있으면 문장이 그대로이고, 켜면 서비스 화면(/ · /admin)이 쓰는 문장에 거래소 낱말이 남지 않는다(ko·en) — 조사도 맞고, 받는 주소 줄은 그대로다', () => {
  const html = ['rp.html', 'rp_admin.html'].map((f) => fs.readFileSync(new URL(`../mode3/${f}`, import.meta.url), 'utf8')).join('\n');
  // 서비스 화면이 쓰는 ui 키: 두 화면의 소스에 글자로 나오는 것 + 키를 이어 붙여 만드는 것(거절 목록의 동작 이름) + zkIdP 화면이 서비스 이름으로 골라 쓰는 셋(승인 창 제목·증명의 쓰임)
  const used = Object.keys(S.ui).filter((k) => new RegExp(`['"\`]${k}['"\`]`).test(html) || /^rp_refusal_action_/.test(k) || ['user_auth_tx_title', 'user_proof_purpose_tx'].includes(k));
  assert.ok(used.length > 150, `서비스 화면의 키를 ${used.length}개만 찾았다`);
  const KO = /거래소|출금|구매|내 자산|마켓|코인|샀습니다|사면/, EN = /\b(?:withdraw\w*|purchas\w*|buy|bought)\b|\b(?:this|the|real) exchange\b|exchange (?:funded|operator)|My assets|\bCoin\b|KRW market/i;
  // 낱말을 바꾸면 받침이 달라진다(출금 → 결제, 구매 → 충전, 회원 → 이용자) — 조사와 "이다" 꼴(이나·이었·이라 …)이 옛 낱말의 것으로 남으면 잡는다
  const JOSA = /(?:결제|이용자|검진 센터)(?:이|을|은|과|으로)(?![가-힣])|(?:결제|이용자|검진 센터)이(?:나|었|라|며|고|든|면|지만)|충전(?:가|를|는|와|나|로|며|든|면|고|지만)(?![가-힣])|충전(?:였|라[고는서도면])/;
  for (const wrong of ['결제이 됩니다', '결제이나 충전', '결제이었다면', '결제이라면', '충전를 누르면', '충전나 결제', '충전였다면', '충전로 갑니다', '이용자이 누구', '검진 센터이 대신']) assert.equal(JOSA.test(wrong), true, `조사 검사가 놓친다: ${wrong}`);
  for (const right of ['결제가 됩니다', '결제나 충전', '결제였다면', '결제이력', '충전을 누르면', '충전이나 결제', '충전했습니다', '충전한 ETH', '충전으로 갑니다', '이용자가 누구', '검진 센터가 대신']) assert.equal(JOSA.test(right), false, `조사 검사가 맞는 글을 잡는다: ${right}`);
  const keep = { wrapper: S.wrapper, noSnap: S.noSnap, page: S.page, clinic: S.clinic };
  try {
    for (const page of ['rp', 'rp_admin']) for (const l of ['ko', 'en']) {
      Object.assign(S, { wrapper: true, noSnap: true, page });
      const at = `(${page} ${l})`, bad = l === 'ko' ? KO : EN;
      // 꺼짐: 변형이 새지 않는다 — zkONE 의 문장 그대로
      S.clinic = false;
      const plain = { ui: Object.fromEntries(used.map((k) => [k, S.text(S.ui[k], l)])), verdicts: Object.fromEntries(Object.entries(S.verdicts).map(([k, e]) => [k, S.text(e, l)])), reasons: Object.fromEntries(Object.entries(S.reasons).map(([k, r]) => [k, S.reasonText(r, l)])) };
      if (l === 'ko') { assert.equal(plain.ui.rp_tx_title, 'ETH 출금'); assert.equal(plain.ui.rp_tx_btn, '출금하기'); assert.equal(plain.ui.nav_market, '거래소'); assert.equal(plain.ui.assets_title, '내 자산'); assert.equal(plain.ui.market_title, 'KRW 마켓'); assert.equal(plain.verdicts.buy_ok, '구매 완료'); }
      for (const [k, v] of Object.entries(plain.ui)) assert.equal(/검진|결제|충전|clinic|screening|top.up/i.test(v), false, `꺼졌는데 검진 센터의 말: ui.${k} ${at} — ${v}`);
      // 켜짐
      S.clinic = true;
      for (const k of used) { const v = S.text(S.ui[k], l); assert.equal(bad.test(v), false, `ui.${k} ${at} — ${v}`); assert.equal(JOSA.test(v), false, `조사: ui.${k} ${at} — ${v}`); assert.equal(/_cl\b|undefined/.test(v), false, `ui.${k} ${at} — ${v}`); }
      for (const [k, e] of Object.entries(S.verdicts)) { const v = S.text(e, l); assert.equal(bad.test(v), false, `verdicts.${k} ${at} — ${v}`); assert.equal(JOSA.test(v), false, `조사: verdicts.${k} ${at} — ${v}`); }
      for (const [k, r] of Object.entries(S.reasons)) { const o = S.reasonText(r, l);
        assert.deepEqual(Object.keys(o), Object.keys(plain.reasons[k]), `reasons.${k} ${at} 의 칸`);
        for (const [f, v] of Object.entries(o)) { assert.equal(bad.test(v), false, `reasons.${k}.${f} ${at} — ${v}`); assert.equal(JOSA.test(v), false, `조사: reasons.${k}.${f} ${at} — ${v}`); } }
      // 받는 주소 줄·입금 단추·시세 줄은 두 서비스가 같다(받는 주소 기본값은 그대로 — 2026-12-28 사용자 결정)
      for (const k of ['rp_tx_to_label', 'rp_tx_value_label', 'rp_deposit_btn', 'rp_buy_price', 'rp_balance_btn', 'rp_login_policy_enforced', 'rp_idp_btn', 'rp_zkl_btn']) assert.equal(S.text(S.ui[k], l), plain.ui[k], `${k} ${at}`);
      if (l === 'ko') {
        const ui = (k) => S.text(S.ui[k], 'ko');
        assert.equal(ui('nav_market'), '검진 안내'); assert.equal(ui('nav_assets'), '내 검진 계정'); assert.equal(ui('assets_title'), '내 검진 계정');
        assert.equal(ui('market_title'), '검진 프로그램'); assert.deepEqual(['coin', 'price', 'change', 'volume'].map((c) => ui(`market_col_${c}`)), ['검진 프로그램', '검진비', '대상', '소요 시간']);
        assert.match(ui('market_demo_note'), /실제 의료 기관·검사 안내가 아닙니다/);
        assert.equal(ui('rp_balance_title'), '검진비 충전(시연)'); assert.equal(ui('rp_buy_btn'), 'ETH 충전'); assert.equal(ui('rp_buy_amount_label'), '충전 수량(ETH)');
        assert.equal(ui('rp_tx_title'), '검진비 결제'); assert.equal(ui('rp_tx_btn'), '결제하기'); assert.match(ui('rp_tx_desc'), /검진 센터가 대신 보냅니다\(수수료는 검진 센터 부담\)/);
        assert.match(ui('rp_login_desc'), /이 검진 센터는 이용자가 누구인지 모르고, zkIdP 는 이용자가 어디에 로그인하는지 모릅니다/);
        assert.equal(ui('user_auth_tx_title'), '{service} — 결제(받는 주소·금액)'); assert.equal(ui('user_proof_purpose_tx'), '결제(거래)');
        assert.equal(S.text(S.verdicts.buy_ok, 'ko'), '충전 완료');
        assert.match(S.reasonText(S.reasons.rp_unreachable_request, 'ko').action, /입금·충전·결제였다면/);
        assert.match(S.reasonText(S.reasons.rp_logged_out, 'ko').cause, /입금·충전·잔액 새로고침·결제는 이 서비스에 로그인한 계정으로만/);
        assert.match(ui('rp_admin_desc_trace'), /^검진 센터 운영자용 화면입니다/);
        // 결제 칸의 설명은 사실만 말한다 — 받는 주소의 기본값은 그대로 테스트용 소각 주소다(2026-12-28 사용자 결정). "검진비를 냅니다" 라고 단정하지 않는다
        assert.match(ui('rp_tx_desc'), /^검진비 결제를 본뜬 거래입니다/); assert.match(ui('rp_tx_desc'), /기본 받는 주소는 테스트용 소각 주소/); assert.equal(/검진비를 냅니다/.test(ui('rp_tx_desc')), false);
        // 이 화면에서 "결제" 는 ETH 로 내는 검진비뿐이다 — 충전에 쓴 KRW 를 "결제한 KRW" 라 부르지 않는다
        assert.match(S.reasonText(S.reasons.buy_transfer_failed, 'ko').cause, /충전에 쓴 KRW 는 돌려놓았습니다/);
        for (const [k, r] of Object.entries(S.reasons)) for (const [f, v] of Object.entries(S.reasonText(r, 'ko'))) assert.equal(/결제한 KRW/.test(v), false, `reasons.${k}.${f} — ${v}`);
      } else {
        const ui = (k) => S.text(S.ui[k], 'en');
        assert.equal(ui('rp_tx_title'), 'Screening fee payment'); assert.equal(ui('rp_tx_btn'), 'Pay'); assert.equal(ui('rp_buy_btn'), 'Top up ETH'); assert.equal(ui('assets_title'), 'My screening account');
        assert.equal(ui('market_title'), 'Screening programs'); assert.equal(S.text(S.verdicts.buy_ok, 'en'), 'Topped up');
        assert.equal(/['’]/.test(['rp_tx_desc', 'rp_balance_desc', 'market_demo_note', 'rp_login_desc'].map(ui).join(' ')), false, 'en 에 아포스트로피');
        assert.match(ui('rp_tx_desc'), /stands in for paying the screening fee/); assert.match(ui('rp_tx_desc'), /default recipient is a test burn address/);
        assert.match(S.reasonText(S.reasons.buy_transfer_failed, 'en').cause, /KRW you spent on the top-up was put back/);
        // 영어의 fee 는 이 화면에서 두 가지다(검진비 · 거래 수수료) — 어느 쪽인지 붙여 적는다(표의 머리 "Fee" 만 예외)
        const bare = (v) => /\bfees?\b/i.test(v.replace(/\b(?:screening|network|gas) fees?\b|\bfees? \(gas\)/gi, ''));
        for (const k of used) if (k !== 'market_col_price') assert.equal(bare(ui(k)), false, `ui.${k} — ${ui(k)}`);
        for (const [k, r] of Object.entries(S.reasons)) for (const [f, v] of Object.entries(S.reasonText(r, 'en'))) { assert.equal(bare(v), false, `reasons.${k}.${f} — ${v}`); assert.equal(/KRW you paid/.test(v), false, `reasons.${k}.${f} — ${v}`); }
      }
    }
    // 손으로 적은 변형은 두 언어 모두에 있거나(글) 영어에만 있다(한국어는 낱말 바꾸기가 맡는다) — 한국어만 있고 영어가 없는 항목은 없다
    for (const [sect, table] of [['ui', S.ui], ['verdicts', S.verdicts], ['reasons', S.reasons]]) for (const [k, e] of Object.entries(table)) if (e.ko_cl !== undefined) assert.ok(e.en_cl !== undefined, `${sect}.${k} 에 en_cl 이 없다`);
  } finally { Object.assign(S, keep); }
});

t('검진 센터의 말은 zkIdP 방식에서만 나온다 — 옷이 켜져 있어도 방식 표시(wrapper)가 없으면 문장이 그대로다; 다른 방식의 화면만 쓰는 문장에는 변형을 두지 않는다', () => {
  const keep = { wrapper: S.wrapper, noSnap: S.noSnap, page: S.page, clinic: S.clinic };
  try {
    for (const noSnap of [false, true]) for (const l of ['ko', 'en']) {
      Object.assign(S, { wrapper: false, noSnap, page: 'rp', clinic: false });
      const ui = Object.fromEntries(Object.entries(S.ui).map(([k, e]) => [k, S.text(e, l)])), verdicts = Object.fromEntries(Object.entries(S.verdicts).map(([k, e]) => [k, S.text(e, l)])), reasons = Object.fromEntries(Object.entries(S.reasons).map(([k, r]) => [k, S.reasonText(r, l)]));
      S.clinic = true;
      for (const [k, e] of Object.entries(S.ui)) assert.equal(S.text(e, l), ui[k], `ui.${k} (${l}, noSnap ${noSnap})`);
      for (const [k, e] of Object.entries(S.verdicts)) assert.equal(S.text(e, l), verdicts[k], `verdicts.${k} (${l}, noSnap ${noSnap})`);
      for (const [k, r] of Object.entries(S.reasons)) assert.deepEqual(S.reasonText(r, l), reasons[k], `reasons.${k} (${l}, noSnap ${noSnap})`);
    }
    // 스냅 방식의 지갑 화면(wallet.html)만 쓰는 제목 — 그 화면은 옷을 입지 않는다
    assert.equal(S.ui.wallet_auth_heading_tx.ko_cl, undefined); assert.equal(S.ui.wallet_auth_heading_tx.en_cl, undefined);
  } finally { Object.assign(S, keep); }
});

t('검진 센터의 말: 조사를 낱말과 함께 바꾼다(출금이 → 결제가, 구매를 → 충전을), 영어는 낱말 바꾸기를 하지 않는다', () => {
  const c = (s) => S.clinicText(s, 'ko');
  assert.equal(c('출금이 거절됐다'), '결제가 거절됐다'); assert.equal(c('출금을 한다'), '결제를 한다'); assert.equal(c('출금은 0 도 받는다'), '결제는 0 도 받는다'); assert.equal(c('출금과 구매'), '결제와 충전'); assert.equal(c('출금으로 보낸다'), '결제로 보낸다');
  assert.equal(c('구매가 끝났다'), '충전이 끝났다'); assert.equal(c('구매를 보냈다'), '충전을 보냈다'); assert.equal(c('구매는 0 보다 커야'), '충전은 0 보다 커야'); assert.equal(c('구매와 출금'), '충전과 결제');
  assert.equal(c('출금하기'), '결제하기'); assert.equal(c('구매하세요'), '충전하세요'); assert.equal(c('입금·구매·출금의 거절'), '입금·충전·결제의 거절'); assert.equal(c('거래소가 대신 보냅니다'), '검진 센터가 대신 보냅니다');
  assert.equal(c('내 자산의 ETH 잔액'), '내 검진 계정의 ETH 잔액'); assert.equal(c('남은 자산은 움직일 수 없습니다'), '남은 자산은 움직일 수 없습니다');
  assert.equal(S.clinicText('the exchange sends a withdrawal', 'en'), 'the exchange sends a withdrawal'); assert.equal(S.clinicText(null, 'ko'), null);
});

if (fails) { console.log(`\n${fails} FAIL`); process.exit(1); } else console.log('\nall ok');
