// lib/mode3_rp_accounts.js — RP 계정 저장소(스펙 2026-11-10-mode3-rp-social-logins §2). RP(mode3_rp.js)만 쓴다.
// 계정 하나에 로그인 수단 세 칸(zkid=PPID · google · naver) — 수단 하나는 계정 하나에만(색인 byPPID·byGoogle·byNaver). KRW 장부도
// 계정 번호 기준이다(어느 수단으로 로그인해도 같은 잔고). 보관 ETH 는 2026-11-25 부터 장부가 아니라 체인에 있다(lib/mode3_rp_custody.js) — 여기에는 그 시드의 지문(공개값)만 둔다. 파일 version 2. version 1(byPPID → { attrCommit, since, updatedAt, history }, 11-09 Phase 1)은
// 열 때 PPID 계정으로 옮긴다. 모르는 모양이면 기동을 막는다 — 조용히 비우면 장부를 잃는다.
import { randomBytes } from 'node:crypto';
import { readJson, writeJsonAtomic } from './mode3_state.js';

// 2026-11-19(스펙 oidc-comparison C7): 네 번째 칸 zkoidc — zkIdP 의 **일반 OIDC**(비교용) 로그인. 색인 키는 토큰의 sub(= uid). 옛 파일에는 칸·색인이 없다 — 빈 것으로 읽는다.
// 2026-12-13(스펙 zkl-style-login §7): 다섯 번째 칸 zkl — "zkLogin 방식" 로그인. 색인 키는 세션 토큰의 sub, 칸에는 지갑이 보낸 ppid 도 둔다(sub 마다 처음 본 값으로 고정 — D4).
// 그 ppid 는 zkid 칸(PPID 스마트 계정)과 따로다 — 증명이 없어 그 주소를 움직일 수 없으므로 computeAddress 로 가지 않는다(D2). 이 칸은 다른 수단과 잇지 않는다(D13).
export const METHODS = Object.freeze(['zkid', 'google', 'naver', 'zkoidc', 'zkl']);
const INDEX = Object.freeze({ zkid: 'byPPID', google: 'byGoogle', naver: 'byNaver', zkoidc: 'byZkOidc', zkl: 'byZkl' });
const isDec = (v) => typeof v === 'string' && /^[0-9]+$/.test(v);

export class AccountError extends Error {
  constructor(status, reason) { super(reason); this.status = status; this.reason = reason; }
}
const fail = (status, reason) => { throw new AccountError(status, reason); };
/** 수단의 색인 키 — zkid 는 PPID(10진), google·naver 는 sub. */
function keyOf(method, ref) {
  if (!METHODS.includes(method)) fail(400, 'bad_method');
  if (method === 'zkid') { if (!isDec(ref?.PPID) || ref.PPID.length > 80) fail(400, 'bad_ppid'); return ref.PPID; }
  if (typeof ref?.sub !== 'string' || !ref.sub || ref.sub.length > 256) fail(400, 'bad_sub');
  return ref.sub;
}
/** zkl 칸의 ppid(10진) — 색인 키는 아니지만 칸에 함께 둔다. */
const zklPpidOf = (ref) => { if (!isDec(ref?.ppid) || ref.ppid.length > 80) fail(400, 'bad_ppid'); return ref.ppid; };
// 2026-12-21(5차 G2): 래퍼 방식의 Google 로그인은 칸에 키의 재료(iss·aud — sub 는 색인 키)와 그 키의 주소를 둔다. 키는 두지 않는다(lib/mode3_oidc_account.js 가 쓸 때마다 계산한다).
// 재료를 주지 않으면(다른 방식) 칸은 지금처럼 { sub, linkedAt }
const oidcPartsOf = (method, ref) => {
  if (method !== 'google' || ref?.iss === undefined) return null;
  const ok = (v) => typeof v === 'string' && v.length > 0 && v.length <= 512;
  if (!ok(ref.iss) || !ok(ref.aud) || typeof ref.address !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(ref.address)) fail(400, 'bad_oidc_account');
  return { iss: ref.iss, aud: ref.aud, address: ref.address };
};
const slotOf = (method, k, at, ref) => (method === 'zkid' ? { PPID: k, linkedAt: at } : method === 'zkl' ? { sub: k, ppid: zklPpidOf(ref), linkedAt: at } : { sub: k, ...(oidcPartsOf(method, ref) ?? {}), linkedAt: at });
export const emptyAccountsState = () => ({ version: 2, accounts: {}, byPPID: {}, byGoogle: {}, byNaver: {}, byZkOidc: {}, byZkl: {}, krw: {}, custodyKey: null });
const blankAccount = (id, at) => ({ id, createdAt: at, zkid: null, google: null, naver: null, zkoidc: null, zkl: null });
// 2026-11-11(사용자 결정): RP 는 사용자 속성 커밋먼트(C_attr)를 갖지 않는다 — 11-09 Phase 1 이 계정에 고정하던 칸. 옛 파일에 남았으면 열 때 지운다.
const ATTR_FIELDS = ['attrCommit', 'attrSince', 'attrUpdatedAt', 'attrHistory'];
/** 계정들에서 attr 칸을 지운다. 지운 것이 있으면 true(호출자가 파일을 다시 쓴다). */
function dropAttrFields(accounts) {
  let dropped = false;
  for (const a of Object.values(accounts)) for (const k of ATTR_FIELDS) if (a && k in a) { delete a[k]; dropped = true; }
  return dropped;
}

/** 파일 내용 → version 2 상태. migrated 면 호출자가 곧바로 다시 쓴다. */
export function migrateAccounts(raw, { now, newId }) {
  if (raw === null || raw === undefined) return { state: emptyAccountsState(), migrated: false };
  if (raw.version === 2 && raw.accounts && typeof raw.accounts === 'object') {
    const state = { ...emptyAccountsState(), ...raw };
    const hadCustody = 'custodyEth' in state; delete state.custodyEth;   // 옛 보관 장부(2026-11-25 에 체인 잔고로 바뀌었다)
    return { state, migrated: dropAttrFields(state.accounts) || hadCustody };
  }
  if (raw.version === 1 && raw.byPPID && typeof raw.byPPID === 'object') {
    const s = emptyAccountsState();
    for (const [PPID, v] of Object.entries(raw.byPPID)) {
      if (!isDec(PPID)) continue;
      const id = newId(), at = v?.since ?? now;
      s.accounts[id] = { ...blankAccount(id, at), zkid: { PPID, linkedAt: at } };   // 옛 커밋먼트는 옮기지 않는다(2026-11-11)
      s.byPPID[PPID] = id;
    }
    return { state: s, migrated: true };
  }
  throw new Error('RP 계정 파일의 모양을 모른다(version 1·2 가 아니다) — 지우지 말고 확인할 것');
}

export function openAccountStore({ file, now = () => new Date().toISOString(), newId = () => `acct_${randomBytes(8).toString('hex')}` }) {
  const { state, migrated } = migrateAccounts(readJson(file, null), { now: now(), newId });
  const save = () => writeJsonAtomic(file, state, 0o600);
  if (migrated) save();
  const acct = (id) => state.accounts[id] ?? fail(404, 'no_account');
  const clone = (v) => JSON.parse(JSON.stringify(v));
  const store = {
    get: (id) => (state.accounts[id] ? clone(state.accounts[id]) : null),
    findBy: (method, ref) => state[INDEX[method] ?? fail(400, 'bad_method')][keyOf(method, ref)] ?? null,
    /** 그 수단의 계정으로 로그인 — 없으면 그 칸만 채운 새 계정을 만든다(R4). zkl 은 같은 sub 의 저장된 ppid 와 다르면 409 zkl_ppid_mismatch(아무것도 바꾸지 않는다). */
    loginOrCreate(method, ref) {
      const k = keyOf(method, ref);
      const found = state[INDEX[method]][k];
      if (method === 'zkl') { const p = zklPpidOf(ref); if (found && state.accounts[found]?.zkl?.ppid !== p) fail(409, 'zkl_ppid_mismatch'); }
      const parts = oidcPartsOf(method, ref);
      if (found) {
        // 재료 없이 만든 옛 google 칸(5차 전·연결로 붙인 칸)은 이 로그인이 채운다 — 있는 재료는 바꾸지 않는다(같은 계정은 같은 주소)
        const slot = state.accounts[found]?.google;
        if (parts && slot && slot.iss === undefined) { Object.assign(slot, parts); save(); }
        return { id: found, created: false };
      }
      const id = newId(), at = now();
      state.accounts[id] = { ...blankAccount(id, at), [method]: slotOf(method, k, at, ref) };
      state[INDEX[method]][k] = id;
      save();
      return { id, created: true };
    },
    /** 로그인한 계정의 빈 칸에 붙인다 — 병합은 하지 않는다. */
    link(id, method, ref) {
      const a = acct(id), k = keyOf(method, ref);
      if (method === 'zkl' || a.zkl) fail(409, 'zkl_no_link');   // zkLogin 방식의 계정은 따로 둔다(D13) — 붙이지도, 거기에 붙이지도 않는다
      const owner = state[INDEX[method]][k];
      if (owner === id) return clone(a);
      if (owner) fail(409, 'method_linked_elsewhere');
      if (a[method]) fail(409, 'method_already_linked');
      a[method] = slotOf(method, k, now(), ref);
      state[INDEX[method]][k] = id;
      save();
      return clone(a);
    },
    /** 수단이 하나 이상 남을 때만 푼다. */
    unlink(id, method) {
      const a = acct(id);
      if (!METHODS.includes(method)) fail(400, 'bad_method');
      if (!a[method]) fail(409, 'not_linked');
      if (METHODS.filter((m) => a[m]).length <= 1) fail(409, 'last_method');
      delete state[INDEX[method]][method === 'zkid' ? a.zkid.PPID : a[method].sub];
      a[method] = null;
      save();
      return clone(a);
    },
    /** 화면·API 용 — Google·네이버 sub 은 싣지 않는다. */
    view(id) {
      const a = acct(id);
      return { account: id, methods: { zkid: a.zkid ? { PPID: a.zkid.PPID, linkedAt: a.zkid.linkedAt } : null, google: a.google ? { linkedAt: a.google.linkedAt } : null, naver: a.naver ? { linkedAt: a.naver.linkedAt } : null, zkoidc: a.zkoidc ? { linkedAt: a.zkoidc.linkedAt } : null, zkl: a.zkl ? { linkedAt: a.zkl.linkedAt } : null } };
    },
    krw: (id) => BigInt(state.krw[id] ?? '0'),
    /** 보관 계정 시드의 지문(공개값) — 한 번 적으면 바꾸지 않는다. */
    custodyKey: () => state.custodyKey ?? null,
    setCustodyKey(v) { if (state.custodyKey && state.custodyKey !== v) fail(409, 'custody_key_set'); state.custodyKey = v; save(); },
    /** 장부 증감 — 결과가 음수면 400 이고 아무것도 바꾸지 않는다. */
    addKrw(id, delta) { acct(id); const v = store.krw(id) + BigInt(delta); if (v < 0n) fail(400, 'insufficient_krw'); state.krw[id] = v.toString(); save(); return v; },
  };
  return store;
}
