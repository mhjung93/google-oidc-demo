// mode3/user/core/kv_mem.js — 메모리 키-값(테스트·IndexedDB 없는 환경의 대체). kv 계약: get/set/del/clear/keys/update 전부 Promise.
// update(key, fn)(2026-12-19 L1): fn(지금 값)(동기 함수)이 돌려준 값을 쓰고 그 값을 돌려준다(undefined 를 돌려주면 쓰지 않는다) — 읽기와 쓰기 사이에 다른 쓰기가 끼지 않는다(IndexedDB 는 한 readwrite 트랜잭션).
export function createMemKv() {
  const m = new Map();
  return { async get(k) { return m.get(k); }, async set(k, v) { m.set(k, v); }, async del(k) { m.delete(k); }, async clear() { m.clear(); }, async keys() { return [...m.keys()]; },
    async update(k, fn) { const v = fn(m.get(k)); if (v !== undefined) m.set(k, v); return v; } };
}
