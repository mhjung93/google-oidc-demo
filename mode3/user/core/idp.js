// mode3/user/core/idp.js — IdP 호출(브라우저 fetch, CORS 는 cia.js 가 연다 — Task 6). pk_CIA 는 env 고정(config.pkCia)이 있으면 그것, 없으면 TOFU.
import { DEFAULT_ATTR_SCHEMA, loadSchema } from '../../../lib/mode3_attr_schema.js';
// 기본 스키마·검증 실패 상태의 재수신 간격 — 에이전트의 백그라운드 재시도(ATTR_SCHEMA_RETRY_MS) 자리. 페이지에는 타이머를 두지 않고
// schema() 호출 때 간격이 지났으면 다시 받는다.
export const ATTR_SCHEMA_RETRY_MS = 60_000;
// 공개 설정(/cia/public_keys) 읽기의 상한(2026-12-20 판정 S3): 연결은 받고 답하지 않는 zkIdP 에 래퍼 동작(계정 묻기·로그인·복구·폐기 등)이 끝없이 기다리지 않게. 넘기면 reason 'cia_unavailable' 로 던진다
export const PUBLIC_KEYS_TIMEOUT_MS = 10_000;
export function createIdp({ ciaUrl, fetch = globalThis.fetch, pinnedPk = null, timeoutMs = 2000, now = Date.now }) {
  let pkP = null;
  let schemaCache = null;     // { schema, hash, source: 'cia' | 'default' }
  let schemaInvalid = null;   // 마지막으로 받은 스키마의 검증 실패 메시지(받아서 통과하면 null)
  let schemaP = null, schemaTriedAt = 0;
  // 에이전트 fetchAttrSchema 와 같은 규칙: 못 받으면(HTTP 오류·네트워크·타임아웃) 기본 스키마, 받았는데 검증에 실패하면 보관 스키마를
  // 바꾸지 않고 schemaInvalid 에 기록한다(술어 요청은 schema_invalid — 연결 실패와 구분). 진행 중 요청은 하나로 합친다.
  const fetchSchema = () => (schemaP ??= (async () => {
    schemaTriedAt = now();
    const c = new AbortController(); const tm = setTimeout(() => c.abort(), timeoutMs);
    let b;
    try {
      const r = await fetch(`${ciaUrl}/cia/attr_schema`, { signal: c.signal }); if (!r.ok) throw new Error(`HTTP ${r.status}`);
      b = await r.json();
    } catch {
      if (!schemaCache && !schemaInvalid) schemaCache = { ...loadSchema(DEFAULT_ATTR_SCHEMA), source: 'default' };
      return schemaCache;
    } finally { clearTimeout(tm); }
    let loaded;
    try { loaded = loadSchema(b?.schema); } catch (e) { schemaInvalid = e.message; return schemaCache; }
    schemaCache = { schema: loaded.schema, hash: loaded.hash, source: 'cia' }; schemaInvalid = null;
    return schemaCache;
  })().finally(() => { schemaP = null; }));
  /** GET /cia/public_keys → { status, body } — 상한(PUBLIC_KEYS_TIMEOUT_MS) 안에 본문까지 오지 않거나 닿지 못하면 reason 'cia_unavailable' 로 던진다(fetchSchema 와 같은 AbortController 상한). */
  const keysGet = async () => {
    const c = new AbortController(); const tm = setTimeout(() => c.abort(), PUBLIC_KEYS_TIMEOUT_MS);
    try { const r = await fetch(`${ciaUrl}/cia/public_keys`, { signal: c.signal }); return { status: r.status, body: await r.json().catch((e) => { if (c.signal.aborted) throw e; return null; }) }; }
    catch (e) { throw Object.assign(new Error(c.signal.aborted ? `zkIdP 가 ${PUBLIC_KEYS_TIMEOUT_MS / 1000}초 안에 공개 설정에 답하지 않았다` : e?.message ?? String(e)), { reason: 'cia_unavailable' }); }
    finally { clearTimeout(tm); }
  };
  return {
    /** limitMs(2026-12-15, 래퍼 발급): 그 시간 안에 답(본문까지)이 없으면 요청을 끊고 reason 'cia_timeout' 으로 던진다. 0(기본)이면 예전처럼 끝까지 기다린다. */
    async post(p, body, { limitMs = 0 } = {}) {
      const c = limitMs > 0 ? new AbortController() : null;
      const tm = c ? setTimeout(() => c.abort(), limitMs) : null;
      try {
        const r = await fetch(`${ciaUrl}${p}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), ...(c ? { signal: c.signal } : {}) });
        const b = await r.json().catch((e) => { if (c?.signal.aborted) throw e; return null; });
        return { status: r.status, body: b };
      } catch (e) {
        if (c?.signal.aborted) throw Object.assign(new Error(`zkIdP 가 ${limitMs / 1000}초 안에 답하지 않았다(${p})`), { reason: 'cia_timeout' });
        throw e;
      } finally { if (tm) clearTimeout(tm); }
    },
    publicKeys: () => keysGet(),
    pkCia() {
      return (pkP ??= (async () => {
        if (pinnedPk) return { x: BigInt(pinnedPk.x), y: BigInt(pinnedPk.y) };
        const r = await keysGet();
        if (r.status !== 200 || !r.body?.pk_CIA) throw Object.assign(new Error(`IdP 에서 pk_CIA 를 받지 못했다 (${r.status})`), { reason: 'cia_unavailable' });
        const k = r.body; return { x: BigInt(k.pk_CIA.x), y: BigInt(k.pk_CIA.y) };
      })().catch((e) => { pkP = null; throw e; }));
    },
    /** { schema, hash, source:'cia'|'default' } — 첫 수신이 검증 실패면 null. force 면 지금 다시 받는다(응답의 schemaHash 가 다를 때).
     *  기본 스키마이거나 검증 실패 상태면 ATTR_SCHEMA_RETRY_MS 가 지난 뒤의 호출이 다시 받는다. 던지지 않는다. */
    async schema(force = false) {
      const unsettled = !schemaCache || schemaCache.source === 'default' || schemaInvalid !== null;
      if (force || (unsettled && now() - schemaTriedAt >= ATTR_SCHEMA_RETRY_MS) || schemaP) return fetchSchema();
      return schemaCache;
    },
    /** 마지막 수신의 검증 실패 메시지(없으면 null) — user_core 가 술어 요청을 503 schema_invalid 로 막는 데 쓴다. */
    schemaInvalid: () => schemaInvalid,
  };
}
