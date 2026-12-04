// lib/mode3_console_lang.js — 브라우저 체인 콘솔의 한 줄 해석기(2026-12-04).
// 터미널 콘솔(scripts/mode3_console.mjs)은 Node 의 REPL 이라 무엇이든 실행한다. 브라우저의 콘솔 페이지는 지갑과 같은 오리진이고 그 오리진의 정책(CSP)은
// eval 을 막는다 — 정책을 풀지 않고, 시연에 쓰는 줄들만 읽는 작은 해석기를 둔다. 실행하는 것은 넘겨받은 이름(도우미)의 호출뿐이다.
//
// 읽는 문법(시연 문서의 줄을 그대로 붙여 넣을 수 있게):
//   줄      := [const|let|var] 이름 '=' 식 | 식            끝의 ';' 와 '//' 뒤의 주석은 버린다
//   식      := 'await' 식 | 뒤붙임
//   뒤붙임  := 기본 { '.' 이름 | '(' 인자들 ')' | '[' 식 ']' }
//   기본    := 이름 | '문자열' | "문자열" | 숫자 | true | false | null | '(' 식 ')' | '{' 키: 식, … '}' | '[' 식, … ']'
// 없는 것: 연산자, 함수 만들기, 대입 말고의 문장. 속성 이름 __proto__·constructor·prototype 은 읽지 않는다.
// 숫자는 정수·소수(10진)와 0x 16진 — 안전한 정수 범위를 넘으면 BigInt 로 읽는다(root 같은 큰 값은 따옴표로 싸는 편이 낫다).

const FORBIDDEN = new Set(['__proto__', 'constructor', 'prototype']);
const KEYWORDS = new Set(['const', 'let', 'var']);

export class ConsoleSyntaxError extends Error {
  /** reason: 문구 사전의 키(console_err_*), vars: 그 문구에 넣을 값, at: 줄 안의 위치(0 부터). */
  constructor(reason, vars = {}, at = null) { super(reason); this.name = 'ConsoleSyntaxError'; this.reason = reason; this.vars = vars; this.at = at; }
}
const fail = (reason, vars, at) => { throw new ConsoleSyntaxError(reason, vars, at); };

/** 주석(따옴표 밖의 //)과 끝의 ';' 를 뗀다. */
export function stripLine(line) {
  const s = String(line ?? '');
  let q = null, out = '';
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) { out += c; if (c === '\\' && i + 1 < s.length) out += s[++i]; else if (c === q) q = null; continue; }
    if (c === '"' || c === "'") { q = c; out += c; continue; }
    if (c === '/' && s[i + 1] === '/') break;
    out += c;
  }
  return out.trim().replace(/;+\s*$/, '').trim();
}

function tokenize(src) {
  const toks = [];
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === '"' || c === "'") {
      let j = i + 1, v = '';
      for (; j < src.length && src[j] !== c; j++) {
        if (src[j] === '\\') { j++; if (j >= src.length) break; const e = src[j]; v += e === 'n' ? '\n' : e === 't' ? '\t' : e; } else v += src[j];
      }
      if (j >= src.length) fail('console_err_string', {}, i);
      toks.push({ t: 'str', v, at: i }); i = j + 1; continue;
    }
    if (/[0-9]/.test(c)) {
      const m = /^(0x[0-9a-fA-F]+|[0-9]+(\.[0-9]+)?)n?/.exec(src.slice(i));
      const raw = m[0].replace(/n$/, '');
      let v;
      if (raw.includes('.')) v = Number(raw);
      else { const b = BigInt(raw); v = m[0].endsWith('n') || b > BigInt(Number.MAX_SAFE_INTEGER) ? b : Number(b); }
      toks.push({ t: 'num', v, at: i }); i += m[0].length; continue;
    }
    if (/[A-Za-z_$]/.test(c)) {
      const m = /^[A-Za-z_$][A-Za-z0-9_$]*/.exec(src.slice(i));
      toks.push({ t: 'id', v: m[0], at: i }); i += m[0].length; continue;
    }
    if ('()[]{}.,:='.includes(c)) { toks.push({ t: c, at: i }); i++; continue; }
    fail('console_err_char', { char: c }, i);
  }
  return toks;
}

/** 한 줄 → { assign: 이름 | null, expr: 식 나무 }. 빈 줄이면 null. */
export function parseLine(line) {
  const src = stripLine(line);
  if (!src) return null;
  const toks = tokenize(src);
  let p = 0;
  const peek = (k = 0) => toks[p + k] ?? null;
  const eat = (t) => { const x = toks[p]; if (!x || x.t !== t) fail(x ? 'console_err_unexpected' : 'console_err_end', x ? { token: x.t === 'id' || x.t === 'str' || x.t === 'num' ? String(x.v) : x.t } : {}, x ? x.at : src.length); p++; return x; };
  const name = () => { const x = eat('id'); if (FORBIDDEN.has(x.v)) fail('console_err_forbidden', { name: x.v }, x.at); return x; };

  function primary() {
    const x = peek();
    if (!x) fail('console_err_end', {}, src.length);
    if (x.t === 'str' || x.t === 'num') { p++; return { k: 'lit', v: x.v }; }
    if (x.t === 'id') {
      p++;
      if (x.v === 'true') return { k: 'lit', v: true };
      if (x.v === 'false') return { k: 'lit', v: false };
      if (x.v === 'null') return { k: 'lit', v: null };
      if (x.v === 'undefined') return { k: 'lit', v: undefined };
      if (FORBIDDEN.has(x.v)) fail('console_err_forbidden', { name: x.v }, x.at);
      return { k: 'id', name: x.v, at: x.at };
    }
    if (x.t === '(') { p++; const e = expr(); eat(')'); return e; }
    if (x.t === '[') {
      p++; const items = [];
      while (peek() && peek().t !== ']') { items.push(expr()); if (peek()?.t === ',') p++; else break; }
      eat(']'); return { k: 'arr', items };
    }
    if (x.t === '{') {
      p++; const props = [];
      while (peek() && peek().t !== '}') {
        const kt = peek(); let key;
        if (kt.t === 'id') key = name().v; else if (kt.t === 'str') { p++; key = kt.v; if (FORBIDDEN.has(key)) fail('console_err_forbidden', { name: key }, kt.at); } else fail('console_err_unexpected', { token: kt.t }, kt.at);
        if (peek()?.t === ':') { p++; props.push([key, expr()]); } else props.push([key, { k: 'id', name: key, at: kt.at }]);   // { blocks } = { blocks: blocks }
        if (peek()?.t === ',') p++; else break;
      }
      eat('}'); return { k: 'obj', props };
    }
    return fail('console_err_unexpected', { token: x.t }, x.at);
  }
  function postfix() {
    let e = primary();
    for (;;) {
      const x = peek();
      if (!x) break;
      if (x.t === '.') { p++; const n = name(); e = { k: 'get', obj: e, key: n.v, at: n.at }; }
      else if (x.t === '(') {
        p++; const args = [];
        while (peek() && peek().t !== ')') { args.push(expr()); if (peek()?.t === ',') p++; else break; }
        eat(')'); e = { k: 'call', fn: e, args, at: x.at };
      } else if (x.t === '[') { p++; const key = expr(); eat(']'); e = { k: 'idx', obj: e, key, at: x.at }; }
      else break;
    }
    return e;
  }
  function expr() {
    const x = peek();
    if (x?.t === 'id' && x.v === 'await') { p++; return { k: 'await', e: expr() }; }
    return postfix();
  }

  let assign = null;
  if (peek()?.t === 'id' && KEYWORDS.has(peek().v) && peek(1)?.t === 'id') p++;
  if (peek()?.t === 'id' && peek(1)?.t === '=') {
    const n = name();
    if (KEYWORDS.has(n.v) || ['await', 'true', 'false', 'null', 'undefined'].includes(n.v)) fail('console_err_name', { name: n.v }, n.at);
    assign = n.v; p++;
  }
  const e = expr();
  if (p < toks.length) { const x = toks[p]; fail('console_err_unexpected', { token: x.t === 'id' || x.t === 'str' || x.t === 'num' ? String(x.v) : x.t }, x.at); }
  return { assign, expr: e };
}

const readable = (o, key) => o !== null && o !== undefined && !FORBIDDEN.has(String(key));

/**
 * globals: 처음부터 있는 이름들(도우미 — 읽기 전용, 덮어쓸 수 없다). 콘솔의 변수는 scope(Map)에 쌓인다.
 * run(줄) → { empty: true } | { assigned: 이름 | null, value, logs: [console.log 의 인자 배열, …] }. 문법·이름 오류는 ConsoleSyntaxError, 도우미가 던진 것은 그대로.
 */
export function createConsoleLang({ globals = {} } = {}) {
  const scope = new Map();
  const base = { ...globals };

  async function ev(n, logs) {
    switch (n.k) {
      case 'lit': return n.v;
      case 'id':
        if (scope.has(n.name)) return scope.get(n.name);
        if (Object.prototype.hasOwnProperty.call(base, n.name)) return base[n.name];
        if (n.name === 'console') return { log: (...a) => { logs.push(a); } };
        return fail('console_err_unknown', { name: n.name }, n.at);
      case 'arr': { const out = []; for (const x of n.items) out.push(await ev(x, logs)); return out; }
      case 'obj': { const out = {}; for (const [k, x] of n.props) out[k] = await ev(x, logs); return out; }
      case 'await': return await ev(n.e, logs);
      case 'get': { const o = await ev(n.obj, logs); if (!readable(o, n.key)) fail('console_err_member', { name: n.key }, n.at); return o[n.key]; }
      case 'idx': {
        const o = await ev(n.obj, logs), key = await ev(n.key, logs);
        if (!['string', 'number'].includes(typeof key) || !readable(o, key)) fail('console_err_member', { name: String(key) }, n.at);
        return o[key];
      }
      case 'call': {
        let self, fn;
        if (n.fn.k === 'get') { self = await ev(n.fn.obj, logs); if (!readable(self, n.fn.key)) fail('console_err_member', { name: n.fn.key }, n.fn.at); fn = self[n.fn.key]; }
        else fn = await ev(n.fn, logs);
        if (typeof fn !== 'function') fail('console_err_not_function', { name: n.fn.k === 'id' ? n.fn.name : n.fn.k === 'get' ? n.fn.key : '…' }, n.at);
        const args = []; for (const a of n.args) args.push(await ev(a, logs));
        return fn.apply(self, args);
      }
      default: return fail('console_err_unexpected', { token: n.k }, null);
    }
  }

  return {
    scope,
    names: () => ({ helpers: Object.keys(base), vars: [...scope.keys()] }),
    async run(line) {
      const parsed = parseLine(line);
      if (!parsed) return { empty: true };
      if (parsed.assign && Object.prototype.hasOwnProperty.call(base, parsed.assign)) fail('console_err_readonly', { name: parsed.assign }, 0);
      const logs = [];
      const value = await ev(parsed.expr, logs);
      if (parsed.assign) scope.set(parsed.assign, value);
      return { assigned: parsed.assign, value, logs };
    },
  };
}
