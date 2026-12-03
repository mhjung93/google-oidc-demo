// mode3/user/core/vault.js — 비밀 금고(스펙 D1·§3, 계획 R3). meta(공개)·secrets(암호문)·unlock(추출 불가 CryptoKey + 만료) 세 레코드.
// 2026-10-16: **자동 금고(mode:'auto')** — 비밀번호 없이 setup(null) 하면 추출 불가 AES-GCM 키를 만들어 unlock 레코드에 만료 없이 둔다.
// 비밀은 여전히 암호문으로만 저장되지만, 보호 경계는 비밀번호가 아니라 브라우저의 오리진 격리다(데모 단순화 — 사용자 요청). 잠그기·비밀번호 변경은 없다.
// 비밀번호 금고(옛 등록)는 그대로 동작한다.
import { createMeta, openMeta, deriveKey, randomSaltHex, makeCheck, encryptJson, decryptJson, KDF_ITERATIONS } from '../../../lib/browser/secret_box.js';
export const UNLOCK_TTL_MS = 30 * 60_000;
const EMPTY_SECRETS = () => ({ s_u: null, blind_u: null, sessionKeys: {} });
const locked = () => Object.assign(new Error('locked'), { reason: 'locked' });
export function createVault(kv, { now = Date.now, ttlMs = UNLOCK_TTL_MS } = {}) {
  // meta 는 kv 에서 읽어 메모리에 둔다(공개값). unlock 은 **매번 kv 에서** 읽는다 — 팝업·다른 탭이 지우거나 바꾼 것을 바로 보기 위해(R3).
  // hasVault()·isUnlocked() 는 동기다(화면 배지·테스트가 await 없이 읽는다) — 마지막으로 kv 에서 본 값의 메모리 사본으로 답한다.
  // 권위 있는 판정은 key()(async)이고, key()·refresh() 가 사본을 맞춘다. 다른 탭의 변화를 화면에 보이려면 refresh() 를 먼저 부른다
  // (user_core.status() 가 부른다).
  let meta = null;          // null = 아직 안 읽음, false = 금고 없음, 객체 = meta
  let unlockedUntil = 0;    // 마지막으로 본 unlock 레코드의 만료(ms). 0 = 잠김
  const load = async (force = false) => { if (meta === null || force) meta = (await kv.get('meta')) ?? false; return meta || null; };
  const v = {
    hasVault() { return Boolean(meta); },
    isUnlocked() { return unlockedUntil > now(); },
    /** kv 를 다시 읽어 동기 사본을 맞춘다 — 다른 탭(팝업)이 금고를 만들거나 잠그거나 지운 것을 반영한다. */
    async refresh() { await load(true); await v.key(); return { hasVault: v.hasVault(), isUnlocked: v.isUnlocked() }; },
    /** 자동 금고인가(비밀번호 없음). meta 를 읽은 뒤에만 답할 수 있다. */
    isAuto() { return Boolean(meta && meta.mode === 'auto'); },
    async key() {
      const u = (await kv.get('unlock')) ?? null;
      if (!u) { unlockedUntil = 0; return null; }
      if (u.expiresAt !== null && !(u.expiresAt > now())) { await kv.del('unlock'); unlockedUntil = 0; return null; }
      unlockedUntil = u.expiresAt === null ? Infinity : u.expiresAt;
      return u.key;
    },
    async setup(password) {
      if (await load(true)) throw new Error('이미 금고가 있다');
      if (password === null || password === undefined || password === '') {
        // 자동 금고: 키는 추출 불가로 만들어 IndexedDB 에만 둔다(비밀번호 유도 없음, 만료 없음).
        const key = await globalThis.crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
        const m = { v: 1, mode: 'auto', createdAt: now() };
        await kv.set('meta', m); meta = m;
        await kv.set('secrets', await encryptJson(key, EMPTY_SECRETS()));
        await kv.set('unlock', { key, expiresAt: null }); unlockedUntil = Infinity;
        return true;
      }
      const { meta: m, key } = await createMeta(password);
      await kv.set('meta', m); meta = m;
      await kv.set('secrets', await encryptJson(key, EMPTY_SECRETS()));
      await v._remember(key);
      return true;
    },
    async unlock(password) {
      // meta 는 다시 읽는다 — 다른 탭이 비밀번호를 바꿨으면 옛 meta 로는 새 비밀번호가 안 맞는다.
      const m = await load(true); if (!m) return false;
      if (m.mode === 'auto') return Boolean(await v.key());   // 자동 금고는 비밀번호가 없다 — 키가 있으면 늘 열려 있다
      const key = await openMeta(password, m); if (!key) return false;
      await v._remember(key); return true;
    },
    async _remember(key) { const expiresAt = now() + ttlMs; await kv.set('unlock', { key, expiresAt }); unlockedUntil = expiresAt; },
    async lock() { if ((await load())?.mode === 'auto') return false; await kv.del('unlock'); unlockedUntil = 0; return true; },   // 자동 금고는 잠그면 키를 잃으므로 잠그지 않는다
    async readSecrets() { const key = await v.key(); if (!key) throw locked(); const box = await kv.get('secrets'); return box ? await decryptJson(key, box) : EMPTY_SECRETS(); },
    async writeSecrets(obj) { const key = await v.key(); if (!key) throw locked(); await kv.set('secrets', await encryptJson(key, obj)); },
    async changePassword(oldPw, newPw) {
      const m = await load(true); if (!m || m.mode === 'auto') return false;   // 자동 금고에는 비밀번호가 없다
      const oldKey = await openMeta(oldPw, m); if (!oldKey) return false;
      const plain = await decryptJson(oldKey, (await kv.get('secrets')) ?? await encryptJson(oldKey, EMPTY_SECRETS()));
      const salt = randomSaltHex(); const key = await deriveKey(newPw, salt);
      const nm = { ...m, kdf: { salt, iterations: KDF_ITERATIONS }, check: await makeCheck(key) };
      await kv.set('secrets', await encryptJson(key, plain)); await kv.set('meta', nm); meta = nm;
      await v._remember(key); return true;
    },
    /** wipe 뒤 메모리도 비운다 — user_core.wipe() 가 부른다. */
    reset() { meta = null; unlockedUntil = 0; },
  };
  return v;
}

// ---- 래퍼 방식의 금고(2026-12-03 스펙 zkwrapper-session-key-vault 안 1a — zkLogin 분석 논문 권고 4) ----
// 저장소에는 암호문만 둔다: 세션 키는 레코드 하나씩(kv `sk:<r_s>`), blind_u 는 `blind`. 푸는 키(vaultKey — 패스키 PRF 의 둘째 출력에서 만든 추출 불가 AES-GCM 키)는
// **저장하지 않는다**(unlock 레코드가 없다) — 패스키를 확인한 그 동작의 메모리에만 있고, 읽기·쓰기 때 호출자가 건넨다.
// 지우는 것은 키가 필요 없다(레코드를 지운다) — 세션 끝내기·계정 폐기·만료 정리가 패스키 없이 돈다.
// 추가 인증 데이터에 레코드 이름을 넣는다 — 한 세션의 암호문을 다른 세션 자리에 옮겨도 열리지 않는다.
const SK = 'sk:', BLIND = 'blind';
const te = new TextEncoder();
const aad = (name) => te.encode(`zkd-vault-rec-v1|${name}`);
async function sealRec(vaultKey, name, text) {
  if (!vaultKey) throw locked();
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  return { v: 1, iv, ct: new Uint8Array(await globalThis.crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad(name) }, vaultKey, te.encode(String(text)))) };
}
/** 레코드를 연다 → 문자열 | null(레코드가 없다·다른 패스키의 것·손상 — 구분하지 않는다). */
async function openRec(vaultKey, name, box) {
  if (!vaultKey) throw locked();
  if (!box || box.v !== 1 || !(box.iv instanceof Uint8Array) || !(box.ct instanceof Uint8Array)) return null;
  try { return new TextDecoder().decode(await globalThis.crypto.subtle.decrypt({ name: 'AES-GCM', iv: box.iv, additionalData: aad(name) }, vaultKey, box.ct)); }
  catch { return null; }
}
export function createPrfVault(kv) {
  const v = {
    async putSessionKey(vaultKey, rsKey, priv) { await kv.set(SK + rsKey, await sealRec(vaultKey, SK + rsKey, priv)); },
    async sessionKey(vaultKey, rsKey) { return openRec(vaultKey, SK + rsKey, await kv.get(SK + rsKey)); },
    async delSessionKey(rsKey) { await kv.del(SK + rsKey); },
    /** 세션 키 레코드를 모두 지운다(레코드 없는 고아 암호문까지) — keep: 남길 r_s 들. */
    async clearSessionKeys(keep = []) { const ks = new Set(keep.map((k) => SK + k)); for (const k of await kv.keys()) if (typeof k === 'string' && k.startsWith(SK) && !ks.has(k)) await kv.del(k); },
    async putBlind(vaultKey, blind) { if (blind === null || blind === undefined) await kv.del(BLIND); else await kv.set(BLIND, await sealRec(vaultKey, BLIND, blind)); },
    async blind(vaultKey) { return openRec(vaultKey, BLIND, await kv.get(BLIND)); },
    async delBlind() { await kv.del(BLIND); },
    /** 옛 자동 금고(secrets 한 덩어리 + 만료 없는 unlock) → 레코드별 암호문(§3.7). 패스키를 확인한 자리에서 한 번 부른다. 옮긴 뒤 **마지막에** 옛 레코드를 지운다 —
     *  도중에 끊기면 다음 확인이 처음부터 다시 한다(새 레코드는 덮어쓴다). 옛 금고를 풀 수 없으면 세션만 잃는다(다음 로그인이 새 세션을 만들고 blind_u 는 서버의 사본에서 온다).
     *  sessions: 살아 있는 세션의 r_s 들 — 그 세션의 키만 옮긴다. 옮길 것이 없었으면 false. */
    async migrate(vaultKey, sessions = []) {
      const box = await kv.get('secrets'), u = await kv.get('unlock');
      if (!box && !u) return false;
      let old = null;
      try { if (box && u?.key) old = await decryptJson(u.key, box); } catch { old = null; }
      if (old) {
        if (old.blind_u && !(await kv.get(BLIND))) await v.putBlind(vaultKey, old.blind_u);
        for (const k of sessions) if (old.sessionKeys?.[k] && !(await kv.get(SK + k))) await v.putSessionKey(vaultKey, k, old.sessionKeys[k]);
      }
      await kv.del('secrets'); await kv.del('unlock'); await kv.del('meta');   // 래퍼의 금고에는 meta 가 없다(잠금 상태가 없다)
      return true;
    },
  };
  return v;
}
