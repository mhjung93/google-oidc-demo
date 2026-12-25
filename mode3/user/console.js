// mode3/user/console.js — 체인 콘솔 페이지(/common/console.html)의 번들 엔트리(2026-12-04). scripts/build_user_app.mjs 가 mode3/user/dist/console.js 로 낸다.
// 터미널의 scripts/mode3_console.mjs 와 같은 도우미(lib/mode3_console.mjs)를 브라우저에서 쓴다 — 체인은 이 브라우저가 직접 읽는다(지갑과 같은 RPC 주소, /user/config).
// 입력한 줄은 lib/mode3_console_lang.js 가 읽는다(eval 없음 — 지갑 오리진의 CSP 를 풀지 않는다). 사용자 키·지갑의 저장소는 건드리지 않는다.
// 화면: 왼쪽의 줄은 "입력 칸에 넣기" 만 한다(실행은 Enter). 결과는 값의 모양을 보고 읽기 좋게 그린다 — 출금 거래 카드, root 견주기 표, 참·거짓, 되돌림 사유, 세션 키의 counter 카드.
// 2026-12-07(스펙 no-rcl §9, RCL 제거): 증명이 묶인 root 는 등록부 root(REG_ROOT) 하나다. 세션 끝내기는 계정의 counter 로 보인다(session).
import { ethers } from 'ethers';
import { createConsoleHelpers } from '../../lib/mode3_console.mjs';
import { createConsoleLang, ConsoleSyntaxError, stripLine } from '../../lib/mode3_console_lang.js';
import { TX_PUB_INDEX } from '../../lib/mode3_onchain.js';

const D = window.Demo;
const $ = (id) => document.getElementById(id);
const T = (k, vars) => { const s = D?.t ? D.t(k, vars) : k; return s === k ? '' : s; };
const el = (tag, cls = '', text = null) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== null) e.textContent = text; return e; };
const short = (v) => (D?.short ? D.short(v) : String(v));
const SEND_SIGNER_INDEX = 19;   // 서비스 중계자는 노드의 0·1·2 번을 쓴다 — 겹치지 않게(터미널 콘솔과 같다)

// ---- 왼쪽의 순서 ----
const STEPS = [
  { id: 'tx', line: 'x = await last()', hash: true, done: /^(?:(?:const|let|var)\s+)?x\s*=\s*await\s+(?:last|tx)\(/ },
  { id: 'show', line: 'console.log(show(x))', done: /(^|\W)show\(x\)/ },
  { id: 'roots', line: 'await roots(x)', done: /^await\s+roots\(x\)/ },
  { id: 'verify', line: 'await verify(x)', done: /^await\s+verify\(x\)/ },
  { id: 'swap', line: 'y = withRoot(x, (await roots(x)).regRootNow)', done: /^(?:(?:const|let|var)\s+)?y\s*=\s*withRoot\(/ },
  { id: 'verify2', line: 'await verify(y)', done: /^await\s+verify\(y\)/ },
  { id: 'send', line: 'await send(x)', done: /^await\s+send\(/ },
];
const SESSION_STEPS = [
  { id: 'session', line: 'await session(x)', done: /(^|\W)session\(/ },
];
const TRACE_STEPS = [
  { id: 'trec', line: 'r = await traceRecord(x)', done: /traceRecord\(/ },
  { id: 'treq', line: "await traceRequest(x, '콘솔 시연')", done: /traceRequest\(/ },
  { id: 'treqs', line: 'await traceRequests()', done: /traceRequests\(/ },
];
const HELP = [
  ["x = await tx('0x…')", 'console_help_tx', null], ['x = await last()', 'console_help_last', 'x = await last()'], ['console.log(show(x))', 'console_help_show', 'console.log(show(x))'],
  ['await roots(x)', 'console_help_roots', 'await roots(x)'], ['await verify(x)', 'console_help_verify', 'await verify(x)'],
  ['y = withRoot(x, root)', 'console_help_withroot', 'y = withRoot(x, (await roots(x)).regRootNow)'], ['await send(x)', 'console_help_send', 'await send(x)'],
  ['await session(x)', 'console_help_session', 'await session(x)'],
  ["await why('0x…')", 'console_help_why', null],   // 셀프 피드백 4차 O24: 지난 거래가 왜 실패했는가
];
const HELP_TRACE = [
  ['r = await traceRecord(x)', 'console_help_trec', 'r = await traceRecord(x)'], ["await traceRequest(x, '사유')", 'console_help_treq', "await traceRequest(x, '콘솔 시연')"],
  ['await traceRequests()', 'console_help_treqs', 'await traceRequests()'],
];
const HELP_MARK = Object.freeze({ help: true });

// ---- 공개 입력의 이름: 시작 색인이 다음 이름까지 여러 칸이면 번호를 붙인다(거래 증명 π_tx 의 아홉 칸은 모두 한 칸씩이다 — 2026-12-25) ----
const PUB_STARTS = Object.entries(TX_PUB_INDEX).filter(([k]) => k !== 'COUNT').map(([k, v]) => [v, k]).sort((a, b) => a[0] - b[0]);
const pubName = (i) => { let hit = null; for (const [start, name] of PUB_STARTS) if (start <= i) hit = [start, name]; if (!hit) return ''; return hit[0] === i ? hit[1] : `${hit[1]}[${i - hit[0]}]`; };

// ---- 값 그리기 ----
const isTx = (v) => Boolean(v) && typeof v === 'object' && Array.isArray(v.pub) && Array.isArray(v.a) && v.payload && typeof v.account === 'string';
const isRoots = (v) => Boolean(v) && typeof v === 'object' && 'regRootNow' in v && 'regRootInProof' in v;
const isSession = (v) => Boolean(v) && typeof v === 'object' && 'pk_i' in v && 'bound' in v && 'ended' in v && 'c' in v;   // session(x) 의 결과
const isSent = (v) => Boolean(v) && typeof v === 'object' && typeof v.hash === 'string' && typeof v.status === 'string';
const isTraceRecord = (v) => Boolean(v) && typeof v === 'object' && 'c1x' in v && 'c2' in v && 'ppid' in v;   // 2026-12-04: 기록의 키는 계정 주소(account)이고 PPID 는 그 안의 값
const json = (v) => JSON.stringify(v, (k, x) => (typeof x === 'bigint' ? x.toString() : x), 2);

/** 긴 값 — 줄여 보이고 전체는 title 과 복사 버튼에. */
function val(full, { copy = false, keep = false } = {}) {
  const s = String(full), wrap = el('span');
  const code = el('span', '', keep ? s : short(s)); code.title = s; wrap.append(code);
  if (copy) {
    const b = el('button', 'copy-btn', '⧉'); b.type = 'button'; b.title = T('console_copy') || '복사'; b.setAttribute('aria-label', b.title);
    b.addEventListener('click', () => D?.copyText?.(s, b)); wrap.append(' ', b);
  }
  return wrap;
}
function kv(rows) {
  const dl = el('dl', 'con-kv');
  for (const [label, node, cls] of rows) { const dt = el('dt', '', label), dd = el('dd', cls ?? ''); dd.append(...(Array.isArray(node) ? node : [node])); dl.append(dt, dd); }
  return dl;
}
function pubTable(pub, changed = []) {
  const t = el('table', 'con-pub');
  pub.forEach((v, i) => {
    const tr = el('tr', i === TX_PUB_INDEX.REG_ROOT || changed.includes(i) ? 'hl' : String(v) === '0' ? 'zero' : '');
    const c = el('td'); c.append(val(v, { keep: String(v).length <= 22 }));
    tr.append(el('td', '', `[${i}]`), el('td', '', pubName(i)), c); t.append(tr);
  });
  return t;
}
/** changed: 같은 거래에서 나온 다른 변수와 견줘 달라진 공개 입력의 칸 번호들(withRoot 로 만든 사본) — 그 칸에 "바뀜" 을 붙인다. */
function txCard(x, ctx, changed = []) {
  const card = el('div', 'con-card'), h = el('h4', '', T('console_tx_card') || '출금 거래');
  if (ctx.explorer && x.hash) { const a = el('a', '', T('console_tx_open') || '탐색기에서 보기'); a.href = `${ctx.explorer}/tx/${x.hash}`; a.target = '_blank'; a.rel = 'noopener'; h.append(a); }
  const eth = D?.weiToEth ? D.weiToEth(String(x.payload.value)) : String(x.payload.value);
  const proof = [...x.a, ...x.b.flat(), ...x.c];
  card.append(h, kv([
    [T('console_tx_hash') || '거래 해시', val(x.hash, { copy: true })],
    [T('console_tx_account') || '계정 주소', val(x.account, { copy: true })],
    [T('console_tx_block') || '블록', document.createTextNode(String(x.block ?? '-'))],
    [T('console_tx_to') || '받는 곳', val(x.payload.to)],
    [T('console_tx_value') || '금액', document.createTextNode(`${eth} ETH`)],
    [T('console_tx_nonce') || 'nonce', document.createTextNode(String(x.payload.nonce))],
    [T('console_tx_sig') || '세션 키 서명', val(x.sig)],
    [T('console_tx_proof') || '증명 a·b·c', [val(proof[0]), el('span', 'sub', T('console_tx_proof_note') || '숫자 8개 — Groth16 증명 하나')]],
    [`[${TX_PUB_INDEX.REG_ROOT}] ${T('console_tx_regroot') || '등록부 root'}`, [val(x.pub[TX_PUB_INDEX.REG_ROOT], { copy: true }), ...(changed.includes(TX_PUB_INDEX.REG_ROOT) ? [el('span', 'con-tag warn', T('console_tx_changed') || '바뀜')] : [])], 'key'],
  ]));
  const dp = el('details'), sp = el('summary', '', T('console_tx_proof') || '증명 a·b·c'); dp.append(sp);
  const pre = el('pre', 'con-pre', [`a  ${x.a.join('\n   ')}`, `b  ${x.b.flat().join('\n   ')}`, `c  ${x.c.join('\n   ')}`].join('\n')); dp.append(pre);
  const du = el('details'), su = el('summary', '', T('console_tx_pub', { n: x.pub.length }) || `공개 입력 ${x.pub.length}개`); du.append(su, pubTable(x.pub, changed));
  card.append(dp, du);
  return card;
}
/** 같은 거래에서 나온 다른 변수와 견준다 — withRoot 로 만든 사본이 무엇이 다른지 한 줄로. */
function diffWith(name, x, scope) {
  for (const [other, o] of scope) {
    if (other === name || !isTx(o) || o.hash !== x.hash) continue;
    if (json([o.a, o.b, o.c]) !== json([x.a, x.b, x.c])) return null;
    const slots = x.pub.map((v, i) => (v !== o.pub[i] ? i : -1)).filter((i) => i >= 0);
    const p = el('p', 'con-note');
    if (slots.length === 0) p.textContent = T('console_diff_none', { name: other });
    else p.append(el('strong', '', T('console_diff_same', { name: other })), ' ', T('console_diff_pub', { slots: slots.map((i) => `[${i}] ${pubName(i)}`).join(', ') }));
    return { slots, note: p };
  }
  return null;
}
function rootsTable(r) {
  const t = el('table', 'con-roots'), head = el('tr');
  head.append(el('th'), el('th', '', T('console_roots_now') || '지금 체인'), el('th', '', T('console_roots_proof') || '증명 안'), el('th'));
  t.append(head);
  for (const [label, now, inProof] of [[T('console_roots_reg') || '등록부 root', r.regRootNow, r.regRootInProof]]) {
    if (now === undefined) continue;
    const tr = el('tr'), same = String(now) === String(inProof);
    const a = el('td'), b = el('td'), c = el('td'); a.append(val(now, { copy: true })); b.append(val(inProof)); c.append(el('span', `con-tag ${same ? 'same' : 'diff'}`, same ? (T('console_roots_same') || '같다') : (T('console_roots_diff') || '다르다')));
    tr.append(el('td', 'n', label), a, b, c); t.append(tr);
  }
  return t;
}
/** session(x) 의 결과 — 계정 nonce 와 그 세션 키의 counter 를 나란히(2026-12-07). 끝났으면 끝내기의 c 와 그 뜻을 한 줄로(2026-12-23 — c 는 세션 키가 서명한 값이라
 *  지금 nonce 가 c 보다 작으면 그 사이의 거래는 아직 받는다). */
function sessionCard(v) {
  const card = el('div', 'con-card'), h = el('h4', '', T('console_session_title') || '세션 키의 counter');
  h.append(el('span', `con-tag ${v.ended ? 'diff' : 'same'}`, v.ended ? (T('console_session_ended') || '끝남') : (T('console_session_live') || '살아 있음')));
  card.append(h, kv([
    [T('console_tx_account') || '계정 주소', val(v.account, { copy: true })],
    [T('console_session_pki') || '세션 키(pk_i)', val(v.pk_i, { copy: true })],
    [T('console_session_nonce') || '계정 nonce(지금)', document.createTextNode(String(v.nonce))],
    [T('console_session_bound') || 'counter(sessionBound)', document.createTextNode(String(v.bound)), 'key'],
    [T('console_session_at') || '끝내기의 c', document.createTextNode(v.c === null || v.c === undefined ? '-' : String(v.c))],
  ]));
  const open = v.ended && BigInt(v.nonce) < BigInt(v.c);
  const note = !v.ended ? T('console_session_live_note') : T(open ? 'console_session_ended_open_note' : 'console_session_ended_note', { c: v.c, n: v.nonce });
  return [card, el('p', 'con-note', note)];
}
function sentCard(v, ctx) {
  const card = el('div', 'con-card'), h = el('h4');
  const cls = v.status === 'success' ? 'ok' : v.status === 'reverted' ? 'bad' : 'warn';
  h.append(el('span', `con-tag ${cls}`, T(`console_send_${v.status}`) || v.status));
  const link = v.link ?? (ctx.explorer ? `${ctx.explorer}/tx/${v.hash}` : null);
  if (link) { const a = el('a', '', T('console_tx_open') || '탐색기에서 보기'); a.href = link; a.target = '_blank'; a.rel = 'noopener'; h.append(a); }
  const rows = [[T('console_tx_hash') || '거래 해시', val(v.hash, { copy: true })]];
  if ('block' in v) rows.push([T('console_tx_block') || '블록', document.createTextNode(String(v.block ?? '-'))]);
  if (v.reason) rows.push([T('console_send_reason') || '까닭', document.createTextNode(String(v.reason)), 'key']);
  if ('requester' in v) rows.push([T('console_status_sender') || '보내는 계정', val(v.requester)]);
  card.append(h, kv(rows));
  return card;
}
function helpTable(ctx) {
  const t = el('table', 'con-help');
  for (const [sig, key, fill] of [...HELP, ...(ctx.trace ? HELP_TRACE : []), ['help()', 'console_help_help', null]]) {
    const tr = el('tr'), a = el('td');
    if (fill) { const b = el('button', '', sig); b.type = 'button'; b.title = T('console_put') || '입력 칸에 넣기'; b.addEventListener('click', () => ctx.put(fill)); a.append(b); } else a.textContent = sig;
    tr.append(a, el('td', '', T(key))); t.append(tr);
  }
  return t;
}
function showPre(text) {
  const pre = el('pre', 'con-pre');
  const mark = `[${String(TX_PUB_INDEX.REG_ROOT).padStart(2)}] `;
  for (const line of String(text).split('\n')) { if (line.startsWith(mark)) pre.append(el('span', 'hl', line)); else pre.append(`${line}\n`); }
  return pre;
}
/** 결과 값 → 요소들. head: 그 줄이 부른 함수 이름(설명 한 줄을 고르는 데 쓴다). */
function renderValue(v, { head, assigned, ctx }) {
  const out = [];
  if (v === HELP_MARK) return [el('p', 'con-note', T('console_help_title') || '쓸 수 있는 명령'), helpTable(ctx)];
  if (typeof v === 'boolean') {
    const b = el('div', `con-bool ${v ? 't' : 'f'}`); b.append(el('span', 'v', String(v)));
    if (head === 'verify') b.append(el('p', 'con-note', v ? T('console_verify_true') : T('console_verify_false')));
    return [b];
  }
  if (v === null || v === undefined) {
    if (v === undefined && !assigned) return out;
    const key = head === 'last' ? 'console_null_last' : head === 'traceRecord' ? 'console_null_trace' : null;
    out.push(el('pre', 'con-pre', String(v)));
    out.push(el('p', 'con-note', key ? T(key) : (T('console_no_value') || '값 없음')));
    return out;
  }
  if (isTx(v)) { const d = assigned ? diffWith(assigned, v, ctx.scope) : null; out.push(txCard(v, ctx, d?.slots ?? [])); if (d) out.push(d.note); return out; }
  if (isRoots(v)) return [rootsTable(v), ...(v.epoch !== undefined ? [el('p', 'con-note', T('console_roots_epoch', { n: v.epoch }) || `epoch ${v.epoch}`)] : [])];
  if (isSession(v)) return sessionCard(v);
  if (isSent(v)) {
    out.push(sentCard(v, ctx));
    if (head === 'send') { const n = /NonceMismatch/.test(String(v.reason ?? '')) ? 'console_send_nonce' : v.status === 'success' ? 'console_send_ok_note' : null; if (n) out.push(el('p', 'con-note', T(n))); }
    if (head === 'traceRequest' && v.id !== null && v.id !== undefined) out.push(el('p', 'con-note', T('console_treq_note', { id: v.id })));
    return out;
  }
  if (isTraceRecord(v)) {
    const card = el('div', 'con-card'); card.append(el('h4', '', T('console_trace_title') || '추적 기록'), kv([
      ...(v.account ? [[T('console_tx_account') || '계정 주소', val(v.account, { copy: true }), 'key']] : []), ['PPID', val(v.ppid, { copy: true })], ['arid', val(v.arid)], ['c1', [val(v.c1x), val(v.c1y)]], ['c2', val(v.c2)],
      ...(v.registeredAt ? [[T('console_tx_block') || '블록', document.createTextNode(String(v.registeredAt))]] : []),
    ]));
    return [card, el('p', 'con-note', T('console_trace_locked'))];
  }
  if (Array.isArray(v) && v.length === 0 && head === 'traceRequests') return [el('p', 'con-note', T('console_treqs_none'))];
  if (typeof v === 'string') return [showPre(v)];
  if (typeof v === 'function') return [el('pre', 'con-pre', `[함수 ${v.name || ''}]`)];
  let text; try { text = json(v); } catch { text = String(v); }
  return [el('pre', 'con-pre', text)];
}
const isNetworkError = (e) => ['NETWORK_ERROR', 'SERVER_ERROR', 'TIMEOUT', 'UNKNOWN_ERROR'].includes(e?.code) && /fetch|network|connect|detect|timeout|ECONN/i.test(String(e?.message ?? '')) || e instanceof TypeError && /fetch/i.test(String(e.message));
function renderError(e, line) {
  const out = [el('p', 'con-err-title', T('console_err_title') || '실행하지 못했습니다')];
  if (e instanceof ConsoleSyntaxError) {
    const stepVar = e.reason === 'console_err_unknown' && /^[a-z]$/.test(String(e.vars?.name ?? ''));
    out.push(el('p', 'con-note', T(stepVar ? 'console_err_no_var' : e.reason, e.vars) || e.reason));
    if (Number.isInteger(e.at)) { const s = stripLine(line), p = el('p', 'con-caret'); p.append(`${s}\n${' '.repeat(Math.min(e.at, s.length))}`, el('b', '', '^')); out.push(p); }
    return out;
  }
  if (isNetworkError(e)) out.push(el('p', 'con-note', T('console_err_network')));
  out.push(el('pre', 'con-pre', String(e?.shortMessage ?? e?.message ?? e)));
  return out;
}
/** 그 줄이 부른 바깥 함수의 이름 — x = await last() → 'last', console.log(show(x)) → 'log'. */
const headOf = (line) => /^(?:(?:const|let|var)\s+)?(?:[A-Za-z_$][\w$]*\s*=\s*)?(?:await\s+)?(?:[A-Za-z_$][\w$]*\.)*([A-Za-z_$][\w$]*)\s*\(/.exec(stripLine(line))?.[1] ?? null;

// ---- 페이지 ----
async function main() {
  D?.init?.({ page: 'console', tour: false });
  document.querySelectorAll('[data-i18n-placeholder]').forEach((e) => { const v = T(e.dataset.i18nPlaceholder); if (v) e.placeholder = v; });
  document.querySelectorAll('[data-i18n-aria-label]').forEach((e) => { const v = T(e.dataset.i18nAriaLabel); if (v) e.setAttribute('aria-label', v); });
  const log = $('log'), cmd = $('cmd'), form = $('form'), runBtn = $('runBtn');
  const scrollDown = () => { log.scrollTop = log.scrollHeight; };
  /** 결과가 화면보다 길면 그 줄(명령)이 위에 보이게, 아니면 맨 아래로 — 긴 출력에서 무엇을 실행했는지가 밀려 올라가지 않게. */
  const showEntry = (out) => { const e = out.closest('.con-entry'); if (e && e.isConnected && e.offsetHeight > log.clientHeight - 24) log.scrollTop = e.offsetTop - log.offsetTop - 12; else scrollDown(); };
  const put = (text) => { cmd.value = text; cmd.focus(); cmd.setSelectionRange(text.length, text.length); form.classList.remove('flash'); void form.offsetWidth; form.classList.add('flash'); };
  const entry = (line) => {
    const e = el('div', 'con-entry'), c = el('div', 'con-cmd'); c.append(el('span', 'p', 'zkd›'), el('span', 'c', line));
    const o = el('div', 'con-out'); e.append(c, o); log.append(e); scrollDown(); return o;
  };
  const say = (...nodes) => { const e = el('div', 'con-entry con-welcome'); e.append(...nodes); log.append(e); scrollDown(); };
  const setStatus = (cls, ...nodes) => { const s = $('status'); s.className = `con-status ${cls}`; const t = $('statusText'); t.replaceChildren(...nodes); };

  let cfg = null;
  try { const r = await fetch('/user/config', { cache: 'no-store' }); cfg = r.ok ? await r.json() : null; } catch { cfg = null; }
  // 2026-12-18(사용자 지시 "다른 버튼들도 항상 활성화하되 동작할 수 없을 땐 오류 메시지 출력"): "실행" 은 잠그지 않는다 — 누르면 같은 까닭을 다시 말한다(입력 칸은 잠근 그대로)
  // 설정을 못 읽은 것(cfg null — 2026-12-19 점검 B#12)과 다른 방식의 데모(wrapper 가 아님)를 나눠 말한다 — 그전에는 둘 다 "zkIdP 방식의 데모에서만 씁니다" 였다
  if (cfg?.wrapper !== true) { const why = cfg === null ? ['console_config_failed', '설정(/user/config)을 서버에서 읽지 못했습니다 — 서버가 떠 있는지 확인하고 이 화면을 새로 고치세요.'] : ['console_not_wrapper', '이 화면은 zkIdP 방식의 데모에서만 씁니다.']; const notWrapper = () => setStatus('bad', T(why[0]) || why[1]); notWrapper(); cmd.disabled = true; form.addEventListener('submit', (ev) => { ev.preventDefault(); notWrapper(); }); return; }
  const rpc = cfg.chainRpcUrl || cfg.rpcUrl, explorer = typeof cfg.explorerUrl === 'string' ? cfg.explorerUrl.replace(/\/+$/, '') : null;
  const traceRegistry = /^0x[0-9a-fA-F]{40}$/.test(String(cfg.trace?.registry ?? '')) ? cfg.trace.registry : null;
  const chainId = /^[0-9]+$/.test(String(cfg.chainId ?? '')) ? Number(cfg.chainId) : null;
  const provider = chainId ? new ethers.JsonRpcProvider(rpc, chainId, { staticNetwork: true }) : new ethers.JsonRpcProvider(rpc);
  let signer = null, sender = null;
  try { signer = await provider.getSigner(SEND_SIGNER_INDEX); sender = await signer.getAddress(); } catch { signer = null; }
  const helpers = createConsoleHelpers({ provider, signer, explorer, traceRegistry });
  const lang = createConsoleLang({ globals: { ...helpers, help: () => HELP_MARK } });
  const ctx = { explorer, trace: Boolean(traceRegistry), scope: lang.scope, put };

  // 서비스 링크(먼저 해 둘 것)
  const svc = $('prepServices');
  for (const s of Array.isArray(cfg.rpServices) ? cfg.rpServices : []) {
    if (typeof s?.origin !== 'string' || !/^https?:\/\//.test(s.origin)) continue;
    const a = el('a', '', s.name || new URL(s.origin).host); a.href = s.origin; a.target = '_blank'; a.rel = 'noopener'; svc.append(a, ' ');
  }

  // 상태 줄 — 블록 높이는 4초마다
  const host = (() => { try { return new URL(rpc).host; } catch { return rpc; } })();
  const drawStatus = (block) => {
    const parts = [el('span', '', `${T('console_status_chain') || '앱 체인'} `), el('b', '', host)];
    const row = [el('span')]; row[0].append(...parts);
    row.push(el('b', '', T('console_status_block', { n: block }) || `블록 ${block}`));
    if (sender) { const s = el('span'); s.append(`${T('console_status_sender') || '보내는 계정'} `, el('b', '', short(sender))); s.title = sender; row.push(s); }
    row.push(el('span', 'grow'));
    if (explorer) { const a = el('a', '', T('console_status_explorer') || '탐색기'); a.href = explorer; a.target = '_blank'; a.rel = 'noopener'; row.push(a); }
    setStatus('ok', ...row);
  };
  let down = false;
  const tick = async () => {
    try { drawStatus(await provider.getBlockNumber()); down = false; }
    catch { if (!down) setStatus('bad', T('console_status_down') || '체인에 닿지 못했습니다'); down = true; }
  };
  await tick(); setInterval(tick, 4000);

  // 순서 목록
  const done = new Set();
  const stepEls = new Map();
  const drawSteps = () => {
    let nextSet = false;
    for (const [id, li] of stepEls) {
      const isDone = done.has(id), isNext = !isDone && !nextSet && STEPS.some((s) => s.id === id);
      if (isNext) nextSet = true;
      li.classList.toggle('done', isDone); li.classList.toggle('next', isNext);
    }
  };
  const addStep = (list, s) => {
    const li = el('li', 'con-step'); li.dataset.step = s.id;
    li.append(el('h3', '', T(`console_step_${s.id}_title`)), el('p', '', T(`console_step_${s.id}_desc`)));
    const row = el('div', 'con-line'), code = el('code', 'con-code', s.line), b = el('button', 'btn-ghost con-put', T('console_put') || '입력 칸에 넣기');
    b.type = 'button'; b.addEventListener('click', () => put(s.line)); row.append(code, b); li.append(row);
    if (s.hash) {
      const r2 = el('div', 'con-line'), inp = el('input', 'con-hash'), b2 = el('button', 'btn-ghost con-put', T('console_step_tx_hash_put') || '이 해시로 넣기');
      inp.type = 'text'; inp.spellcheck = false; inp.id = 'hashIn'; inp.placeholder = T('console_step_tx_hash') || '거래 해시'; inp.setAttribute('aria-label', inp.placeholder);
      const note = el('p', 'con-hash-note', T('console_step_tx_hash_bad') || '거래 해시는 0x 로 시작하는 16진 64자입니다.'); note.hidden = true; note.id = 'hashNote';
      const go = () => { const h = inp.value.trim(); const ok = /^0x[0-9a-fA-F]{64}$/.test(h); inp.setAttribute('aria-invalid', ok ? 'false' : 'true'); inp.style.borderColor = ok ? '' : 'var(--bad)'; note.hidden = ok; if (ok) put(`x = await tx('${h}')`); else inp.focus(); };
      inp.addEventListener('input', () => { inp.style.borderColor = ''; note.hidden = true; });
      b2.type = 'button'; b2.id = 'hashPut'; b2.addEventListener('click', go); inp.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); go(); } });
      r2.append(inp, b2); li.append(r2, note);
      try { const q = new URLSearchParams(location.search).get('tx'); if (q && /^0x[0-9a-fA-F]{64}$/.test(q)) inp.value = q; } catch { /* 주소 해석 실패 — 빈 칸 */ }
    }
    list.append(li); stepEls.set(s.id, li);
  };
  for (const s of STEPS) addStep($('steps'), s);
  for (const s of SESSION_STEPS) addStep($('sessionSteps'), s);
  if (traceRegistry) { $('traceGroup').hidden = false; for (const s of TRACE_STEPS) addStep($('traceSteps'), s); }
  drawSteps();

  // 변수 줄
  const drawVars = () => {
    const list = $('varList'); list.replaceChildren();
    if (lang.scope.size === 0) { list.append(el('span', 'con-vars-none', T('console_vars_none') || '아직 없습니다')); return; }
    for (const [name, v] of lang.scope) {
      const b = el('button', 'con-var'); b.type = 'button';
      const what = isTx(v) ? `${T('console_tx_card') || '출금 거래'} ${short(v.hash)}` : isTraceRecord(v) ? (T('console_trace_title') || '추적 기록') : isSession(v) ? (T('console_session_title') || '세션 키의 counter') : v === null ? 'null' : Array.isArray(v) ? `[${v.length}]` : typeof v === 'object' ? '{…}' : short(String(v));
      b.append(el('b', '', name), what); b.title = T('console_put') || '입력 칸에 넣기';
      b.addEventListener('click', () => { const at = cmd.selectionStart ?? cmd.value.length; cmd.value = cmd.value.slice(0, at) + name + cmd.value.slice(cmd.selectionEnd ?? at); cmd.focus(); cmd.setSelectionRange(at + name.length, at + name.length); });
      list.append(b);
    }
  };

  // 실행
  const history = []; let hi = 0, draft = '', busy = false;
  const run = async (line) => {
    if (busy) return;
    const clean = stripLine(line);
    // 빈 줄(주석만 있는 줄 포함)로 "실행"(2026-12-19 점검 B#6): 아무 일도 없던 것을 한 줄로 말한다
    if (!clean) { const o = entry(line.trim()); o.classList.add('bad'); o.append(el('span', '', T('console_empty') || '실행할 명령이 없습니다 — 입력 칸에 명령을 넣고 실행하세요.')); scrollDown(); cmd.focus(); return; }
    busy = true; cmd.disabled = true; runBtn.dataset.busy = '1'; runBtn.setAttribute('aria-busy', 'true'); runBtn.textContent = T('console_running') || '실행 중…';   // 실행 중 재클릭은 run 이 무시한다(2026-12-18 — 버튼은 활성)
    if (history.at(-1) !== line) history.push(line); hi = history.length; draft = '';
    const out = entry(line.trim()), wait = el('span', 'con-wait', T('console_running') || '실행 중…'); out.append(wait); scrollDown();
    try {
      const r = await lang.run(line);
      wait.remove();
      for (const args of r.logs ?? []) for (const a of args) out.append(...renderValue(a, { head: null, assigned: null, ctx }));
      out.append(...renderValue(r.value, { head: headOf(line), assigned: r.assigned, ctx }));
      if (r.assigned) { const s = el('span', 'con-saved'); const tpl = T('console_saved', { name: '\u0000' }) || '\u0000 에 담았습니다'; const [a, b] = tpl.split('\u0000'); s.append(a ?? '', el('code', '', r.assigned), b ?? ''); out.append(s); }
      if (!out.childNodes.length) out.remove();
      for (const s of [...STEPS, ...SESSION_STEPS, ...TRACE_STEPS]) if (s.done.test(clean)) done.add(s.id);
    } catch (e) {
      wait.remove(); out.classList.add('bad'); out.append(...renderError(e, line));
    } finally {
      busy = false; cmd.disabled = false; delete runBtn.dataset.busy; runBtn.removeAttribute('aria-busy'); runBtn.textContent = T('console_run') || '실행';
      if (done.has('tx')) $('prep').open = false;   // 첫 단계를 지나면 준비 안내는 접는다
      drawSteps(); drawVars(); showEntry(out); cmd.focus();
      stepEls.forEach((li) => { if (li.classList.contains('next')) li.scrollIntoView({ block: 'nearest' }); });
    }
  };
  form.addEventListener('submit', (ev) => { ev.preventDefault(); if (busy) return; const v = cmd.value; cmd.value = ''; run(v); });
  cmd.addEventListener('keydown', (ev) => {
    if (ev.key === 'ArrowUp' && history.length) { ev.preventDefault(); if (hi === history.length) draft = cmd.value; hi = Math.max(0, hi - 1); cmd.value = history[hi]; }
    else if (ev.key === 'ArrowDown' && history.length) { ev.preventDefault(); hi = Math.min(history.length, hi + 1); cmd.value = hi === history.length ? draft : history[hi]; }
    else if (ev.key === 'Escape') { cmd.value = ''; hi = history.length; }
  });
  $('clearBtn').addEventListener('click', () => { log.replaceChildren(); cmd.focus(); });

  say(el('h2', '', T('console_welcome_title') || '준비됐습니다'), el('p', '', T('console_welcome_body') || ''));
  if (!done.size && !new URLSearchParams(location.search).get('tx')) $('prep').open = true;
  cmd.focus();
  window.__zkdConsole = { ready: true };   // 테스트가 준비를 기다린다(값은 없다)
}
main().catch((e) => { const t = document.getElementById('statusText'); if (t) t.textContent = String(e?.message ?? e); document.getElementById('status')?.classList.add('bad'); });
