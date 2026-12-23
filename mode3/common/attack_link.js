// 공격 시연의 맞추는 식(스펙 2026-12-23 attacks-counter-multinode §2.3·§2.4) — 전역 AttackLink.
// 서비스 관리자 화면(rp_admin.html — "다른 서비스와 기록 합치기")·zkIdP 서버(cia.js — 건네받은 식별자로 사용자 찾기의 값 정규화)·단위 시험(tests/test_mode3_attack_link.mjs)이 이 파일 하나를 쓴다.
// strings.js 처럼 전역 스크립트다(빌드 없음). 화면은 <script src>, Node 는 import 한 번으로 globalThis.AttackLink 를 얻는다.
(function () {
  const VIAS = ['zkl', 'zkid'];
  const MAX_LEN = 200;
  /** 식별자 값 → 견줄 글자(10진). 10진 또는 0x16진 정수만 견준다(앞뒤 공백·앞자리 0·16진 대소문자는 같은 값). 그 밖(빈 값·글자·200자 넘음·글자열이 아님)은 null — 견주지 않는다. */
  function norm(v) {
    if (typeof v !== 'string') return null;
    const s = v.trim();
    if (!s || s.length > MAX_LEN) return null;
    if (/^[0-9]+$/.test(s) || /^0x[0-9a-f]+$/i.test(s)) return BigInt(s).toString();
    return null;
  }
  const isObj = (x) => x !== null && typeof x === 'object' && !Array.isArray(x);
  /** 내보낸 기록 { service: { name, arid, origin }, exportedAt, records: [{ via, at, ids: { 이름: 글자 | null } }] } 의 모양이 맞는가. */
  function wellFormed(e) {
    if (!isObj(e) || !isObj(e.service) || norm(e.service.arid) === null || typeof e.exportedAt !== 'string' || !Array.isArray(e.records)) return false;
    return e.records.every((r) => isObj(r) && VIAS.includes(r.via) && isObj(r.ids) && Object.values(r.ids).every((v) => v === null || typeof v === 'string'));
  }
  /**
   * 두 서비스의 기록을 맞춘다 — 두 기록의 모든 쌍에서 식별자 값이 같은 것을 찾는다(이름이 달라도 값이 같으면 잡는다).
   * mine·theirs: 객체 또는 JSON 글자열(붙여 넣은 글). 답 { pairs: [{ mine, theirs, same: [{ nameMine, nameTheirs, value }] }], summary: { zkl: { mine, theirs, linked }, zkid: { mine, theirs, linked, compared } }, error }.
   * linked 는 같은 방식끼리의 쌍 가운데 같은 값이 나온 쌍의 수, compared 는 두 기록의 zkIdP 로그인 줄에 나온 식별자 이름(정렬). value 는 내 기록의 글자 그대로.
   * error: 'bad_json'(상대 기록이 JSON 이 아니다) · 'bad_format'(모양이 틀리다) · 'same_service'(arid 가 같다) · 'mine_bad'(내 기록의 모양이 틀리다) — 그때 pairs 는 비고 summary 는 null.
   */
  function link(mine, theirs) {
    const fail = (error) => ({ pairs: [], summary: null, error });
    let a = mine, b = theirs;
    if (typeof a === 'string') { try { a = JSON.parse(a); } catch { return fail('mine_bad'); } }
    if (!wellFormed(a)) return fail('mine_bad');
    if (typeof b === 'string') { try { b = JSON.parse(b); } catch { return fail('bad_json'); } }
    if (!wellFormed(b)) return fail('bad_format');
    if (norm(a.service.arid) === norm(b.service.arid)) return fail('same_service');
    // 상대 기록의 값 → [줄 번호, 이름] 들(한 번 훑어 찾는다 — 줄이 많아도 쌍마다 다시 보지 않는다)
    const index = new Map();
    b.records.forEach((r, j) => { for (const [name, v] of Object.entries(r.ids)) { const k = norm(v); if (k === null) continue; if (!index.has(k)) index.set(k, []); index.get(k).push([j, name]); } });
    const byPair = new Map();
    a.records.forEach((r, i) => {
      for (const [nameMine, v] of Object.entries(r.ids)) {
        const k = norm(v); if (k === null) continue;
        for (const [j, nameTheirs] of index.get(k) ?? []) {
          const key = `${i}|${j}`;
          if (!byPair.has(key)) byPair.set(key, { i, j, same: [] });
          byPair.get(key).same.push({ nameMine, nameTheirs, value: v });
        }
      }
    });
    const pairs = [...byPair.values()].sort((x, y) => x.i - y.i || x.j - y.j).map(({ i, j, same }) => ({ mine: a.records[i], theirs: b.records[j], same }));
    const count = (e, via) => e.records.filter((r) => r.via === via).length;
    const linked = (via) => pairs.filter((p) => p.mine.via === via && p.theirs.via === via).length;
    const compared = [...new Set([...a.records, ...b.records].filter((r) => r.via === 'zkid').flatMap((r) => Object.keys(r.ids)))].sort();
    return { pairs, summary: { zkl: { mine: count(a, 'zkl'), theirs: count(b, 'zkl'), linked: linked('zkl') }, zkid: { mine: count(a, 'zkid'), theirs: count(b, 'zkid'), linked: linked('zkid'), compared } }, error: null };
  }
  (typeof window !== 'undefined' ? window : globalThis).AttackLink = { norm, link, VIAS };
})();
