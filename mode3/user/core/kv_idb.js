// mode3/user/core/kv_idb.js — IndexedDB `mode3-user`(v1) 의 객체 저장소 `kv` 하나에 { key, value } 를 둔다(스펙 2026-10-15 §3). CryptoKey(추출 불가)도 그대로 저장된다(계획 R3).
// kv 계약(kv_mem.js 와 같다): get/set/del/clear/keys/update.
const req = (r) => new Promise((res, rej) => { r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
export async function openIdbKv(name = 'mode3-user', version = 1) {
  if (typeof indexedDB === 'undefined') throw Object.assign(new Error('IndexedDB 없음'), { reason: 'storage_unavailable' });
  let db;
  try {
    const open = indexedDB.open(name, version);
    open.onupgradeneeded = () => { if (!open.result.objectStoreNames.contains('kv')) open.result.createObjectStore('kv'); };
    db = await req(open);
  } catch (e) { throw Object.assign(new Error(`IndexedDB 열기 실패: ${e?.message ?? e}`), { reason: 'storage_unavailable' }); }
  const tx = (mode) => db.transaction('kv', mode).objectStore('kv');
  return {
    get: (k) => req(tx('readonly').get(k)),
    set: (k, v) => req(tx('readwrite').put(v, k)).then(() => {}),
    del: (k) => req(tx('readwrite').delete(k)).then(() => {}),
    clear: () => req(tx('readwrite').clear()).then(() => {}),
    keys: () => req(tx('readonly').getAllKeys()),
    // 2026-12-19(L1 — 점검 B#15): 한 readwrite 트랜잭션 안에서 get → fn(지금 값)(동기 함수) → put(undefined 면 쓰지 않는다). 다른 탭의 쓰기가 그 사이에 끼지 않는다. fn 이 던지면 트랜잭션을 되돌리고 그 오류로 거절한다
    update: (k, fn) => new Promise((res, rej) => {
      const t = db.transaction('kv', 'readwrite'), st = t.objectStore('kv');
      let out, err = null;
      const g = st.get(k);
      g.onsuccess = () => { try { out = fn(g.result); if (out !== undefined) st.put(out, k); } catch (e) { err = e; t.abort(); } };
      t.oncomplete = () => res(out);
      t.onabort = () => rej(err ?? t.error);
      t.onerror = () => rej(err ?? t.error);
    }),
  };
}
