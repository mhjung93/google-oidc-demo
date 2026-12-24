// lib/mode3_idp_keys.js — 서비스(mode3_rp.js)가 zkIdP 의 발급자 정보(issuer)와 공개키 목록을 받아 두는 자리. zkIdP 가 낸 토큰(ES256)의 검증이 이것을 쓴다.
// 받는 때는 로그인과 무관하다(2026-12-25 셀프 피드백 — 논문 G4 "AA 는 그 성명이 어느 서비스의 것인지 모른다"): 기동 때와 고정 주기에만 받고, 검증(issuer·jwks)은 받아 둔 것만 쓴다.
// 그전에는 검증 중에 받았다(jose 의 원격 키 목록 — 재기동 뒤 첫 로그인이나 10분 캐시가 지난 뒤의 로그인). 받는 것을 전부 적는 zkIdP 가 발급 몇 초 뒤에 온 그 요청의 원 주소로
// "방금 발급한 로그인의 서비스" 를 알았다(잰 값: 재기동 뒤 첫 로그인에서 발급 3.4초 뒤 openid-configuration·jwks.json).
// 그래서 받아 둔 키에 없는 kid 의 토큰도 다시 받지 않고 거절한다(다음 주기에 받는다 — zkIdP 가 키를 바꾼 직후 한 주기 동안의 검증은 실패한다).
import { createLocalJWKSet } from 'jose';

/** baseUrl = zkIdP 주소 · refreshMs = 고정 주기 · retryMs = 처음 받을 때까지 다시 해 보는 주기 · timeoutMs = 요청 하나의 상한.
 *  → { start, stop, refresh, issuer, jwks, ready }. issuer()·jwks(…) 는 요청을 내지 않는다 — 받아 둔 것이 없으면 code 'IDP_KEYS_MISSING' 으로 던진다. */
export function createIdpKeyCache({ baseUrl, refreshMs, retryMs = 2000, timeoutMs = 5000, fetch: get = globalThis.fetch, log = console.error }) {
  let keys = null;    // { issuer, jwks } — 받아 둔 것. null 이면 아직 받지 못했다
  let busy = null;    // 받는 중이면 그 받기 — 겹쳐 받지 않는다(느린 zkIdP 에 요청이 쌓이지 않고, 늦게 온 옛 답이 새 키를 덮지 않는다)
  let first = null;   // 기동 때의 첫 받기 — 진행 중이면 검증이 그것을 기다린다(새 요청을 내지는 않는다)
  let down = false;   // 받지 못하는 중인가 — 까닭은 끊길 때 한 번, 다시 받았을 때 한 번만 적는다
  const timers = [];
  const missing = () => Object.assign(new Error('zkIdP 의 발급자 정보·공개키를 아직 받지 못했다'), { code: 'IDP_KEYS_MISSING' });
  async function fetchOnce() {
    const json = async (p) => { const r = await get(`${baseUrl}${p}`, { signal: AbortSignal.timeout(timeoutMs) }); if (!r.ok) throw new Error(`${p} HTTP ${r.status}`); return r.json(); };
    const [d, k] = await Promise.all([json('/.well-known/openid-configuration'), json('/.well-known/jwks.json')]);
    if (typeof d?.issuer !== 'string' || !d.issuer) throw new Error('discovery 에 issuer 가 없다');
    keys = { issuer: d.issuer, jwks: createLocalJWKSet(k) };   // 키 목록이 망가졌으면 여기서 던져 받아 둔 것이 그대로 남는다
  }
  /** 한 번 받는다(받는 중이면 그 받기를 함께 쓴다). 던지지 않는다. */
  function refresh() {
    busy ??= fetchOnce().then(
      () => { if (down) { down = false; log('[rp] zkIdP 의 발급자 정보·공개키를 다시 받았다'); } },
      (e) => { if (!down) { down = true; log(`[rp] zkIdP 의 발급자 정보·공개키를 받지 못했다(${keys ? '받아 둔 것을 계속 쓴다' : '받을 때까지 zkIdP 의 토큰을 실은 로그인은 거절된다'}): ${e?.message ?? e}`); } },
    ).finally(() => { busy = null; });
    return busy;
  }
  const have = async () => { if (!keys && first) await first; if (!keys) throw missing(); return keys; };
  /** 기동 때 한 번 받고, 처음 받을 때까지는 retryMs 마다, 그 뒤로는 refreshMs 마다 받는다 — 어느 것도 검증이 일으키지 않는다. */
  function start() {
    first = refresh();
    const retry = setInterval(() => { if (keys) clearInterval(retry); else refresh(); }, retryMs);
    const every = setInterval(refresh, refreshMs);
    for (const x of [retry, every]) { x.unref?.(); timers.push(x); }
  }
  const stop = () => { for (const x of timers.splice(0)) clearInterval(x); };
  return { start, stop, refresh, ready: () => keys !== null, issuer: async () => (await have()).issuer, jwks: async (protectedHeader, token) => (await have()).jwks(protectedHeader, token) };
}
