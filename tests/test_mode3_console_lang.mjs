// 브라우저 체인 콘솔의 한 줄 해석기(lib/mode3_console_lang.js) — 외부 의존 없음.
//   node tests/test_mode3_console_lang.mjs
// 시연 문서(docs/MODE3_DEMO_SCRIPT.md "체인 콘솔로 옛 증명 보이기")의 줄이 그대로 읽히는지, eval 없이 넘겨받은 이름만 부르는지 본다.
import assert from 'node:assert/strict';
import { createConsoleLang, parseLine, stripLine, ConsoleSyntaxError } from '../lib/mode3_console_lang.js';

let fails = 0;
async function t(name, fn) { try { await fn(); console.log('ok   -', name); } catch (e) { fails++; console.log('FAIL -', name, '\n      ', e.stack ?? e.message); } }
const bad = async (lang, line, reason) => { await assert.rejects(lang.run(line), (e) => e instanceof ConsoleSyntaxError && e.reason === reason, `${line} → ${reason}`); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const helpers = () => {
  const calls = [];
  const X = { hash: '0xabc', account: '0xdef', pub: ['1', '2', '3', '4', '5', '6', '7'], a: ['1', '2'] };
  return { calls, X, globals: {
    tx: async (h) => { calls.push(['tx', h]); await sleep(1); return { ...X, hash: h }; },
    last: async (o) => { calls.push(['last', o]); return X; },
    show: (x) => x.pub.map((v, i) => `[${i}] ${v}`).join('\n'),
    roots: async (x) => ({ regRootNow: '99', regRootInProof: x.pub[6], epoch: '3' }),   // 2026-12-07(스펙 no-rcl): 등록부 root 하나
    verify: async (x) => x.pub[6] === '7',
    withRoot: (x, root) => { const pub = [...x.pub]; pub[6] = BigInt(root).toString(); return { ...x, pub }; },
    send: async () => { throw Object.assign(new Error('RPC 꺼짐'), { code: 'NETWORK' }); },
    session: async (x) => { calls.push(['session', x.account ?? null]); return { account: x.account, pk_i: x.pub?.[2] ?? x.pk_i, nonce: '2', bound: '2', ended: true, c: '1' }; },   // 2026-12-23: 끝내기의 c(세션 키가 서명한 값)
    help: () => 'help!',
  } };
};

await t('시연 문서의 줄을 그대로 읽는다 — 대입, await, 끝의 주석과 세미콜론', async () => {
  const h = helpers(), lang = createConsoleLang({ globals: h.globals });
  const r1 = await lang.run("x = await tx('0x53ea')                         // 1 의 거래 — 증명 a·b·c");
  assert.equal(r1.assigned, 'x'); assert.equal(r1.value.hash, '0x53ea'); assert.deepEqual(h.calls, [['tx', '0x53ea']]);
  const r2 = await lang.run('console.log(show(x))                        // [6] REG_ROOT');
  assert.equal(r2.assigned, null); assert.equal(r2.value, undefined); assert.equal(r2.logs.length, 1); assert.match(r2.logs[0][0], /^\[0\] 1\n/);
  assert.deepEqual((await lang.run('await roots(x)')).value, { regRootNow: '99', regRootInProof: '7', epoch: '3' });
  assert.equal((await lang.run('await verify(x);')).value, true);
  const r5 = await lang.run('y = withRoot(x, (await roots(x)).regRootNow) // 증명은 그대로 복사, root 만 지금 값으로');
  assert.equal(r5.assigned, 'y'); assert.equal(r5.value.pub[6], '99'); assert.equal(lang.scope.get('x').pub[6], '7', '원본이 바뀌었다');
  assert.equal((await lang.run('await verify(y)')).value, false);
  assert.deepEqual(lang.names().vars, ['x', 'y']);
  // 2026-12-07(스펙 no-rcl §9): 세션 키의 counter — 거래 하나(x)나 { account, pk_i } 를 받는다
  assert.deepEqual((await lang.run('await session(x)              // 그 거래의 계정 nonce 와 counter')).value, { account: '0xdef', pk_i: '3', nonce: '2', bound: '2', ended: true, c: '1' });
  assert.equal((await lang.run("await session({ account: '0xdef', pk_i: '5' })")).value.pk_i, '5');
  assert.deepEqual(h.calls.slice(-2).map((c) => c[0]), ['session', 'session']);
});
await t('const·let 을 붙여도, 따옴표 종류가 달라도, 인자 객체·배열·색인도 읽는다', async () => {
  const h = helpers(), lang = createConsoleLang({ globals: h.globals });
  assert.equal((await lang.run('const x = await last({ blocks: 50, account: "0xdef" })')).assigned, 'x');
  assert.deepEqual(h.calls.at(-1), ['last', { blocks: 50, account: '0xdef' }]);
  assert.equal((await lang.run('let z = x.pub[6]')).value, '7');
  assert.equal((await lang.run("x['hash']")).value, '0xabc');
  assert.deepEqual((await lang.run('[x.pub.length, true, null, "a//b", 0x10]')).value, [7, true, null, 'a//b', 16]);
  assert.equal((await lang.run('withRoot(x, 0x1f).pub[6]')).value, '31');
  assert.equal(typeof (await lang.run('123456789012345678901234567890')).value, 'bigint');
  assert.equal((await lang.run('help()')).value, 'help!');
  const blocks = 5; void blocks;
  await lang.run('blocks = 7'); assert.deepEqual((await lang.run('({ blocks })')).value, { blocks: 7 });
});
await t('빈 줄·주석뿐인 줄은 아무것도 하지 않는다 — 문자열 안의 // 는 주석이 아니다', async () => {
  const lang = createConsoleLang({ globals: helpers().globals });
  assert.deepEqual(await lang.run('   '), { empty: true }); assert.deepEqual(await lang.run('// 설명만'), { empty: true }); assert.equal(parseLine(';'), null);
  assert.equal(stripLine("tx('http://x') // 주석"), "tx('http://x')");
  assert.equal((await lang.run("'a // b'")).value, 'a // b');
});
await t('문법·이름 오류는 사유와 위치를 준다 — 도우미가 던진 오류는 그대로 나온다', async () => {
  const lang = createConsoleLang({ globals: helpers().globals });
  await bad(lang, 'await nope(1)', 'console_err_unknown');
  await bad(lang, 'x = ', 'console_err_end');
  await bad(lang, "tx('0x1", 'console_err_string');
  await bad(lang, 'tx(1) 2', 'console_err_unexpected');
  await bad(lang, '1 + 2', 'console_err_char');
  await bad(lang, 'x => x', 'console_err_char');
  await bad(lang, 'show.nope()', 'console_err_not_function');
  await bad(lang, 'await = 3', 'console_err_name');
  await bad(lang, 'tx = 3', 'console_err_readonly');
  await bad(lang, 'null.x', 'console_err_member');
  try { await lang.run('  await nope(1)'); assert.fail('던지지 않았다'); } catch (e) { assert.equal(e.vars.name, 'nope'); assert.equal(e.at, 6); }
  await assert.rejects(lang.run('await send(1)'), (e) => !(e instanceof ConsoleSyntaxError) && e.code === 'NETWORK');
  assert.deepEqual(lang.names().vars, [], '실패한 줄이 변수를 남겼다');
});
await t('넘겨받은 이름 밖으로 나가지 못한다: constructor·__proto__·prototype 을 읽지 않고, 전역(globalThis·Function·process)은 모르는 이름이다', async () => {
  const lang = createConsoleLang({ globals: helpers().globals });
  for (const line of ['show.constructor', "show['constructor']", 'show.constructor("return 1")()', '({}).__proto__', "x = { 'prototype': 1 }", '[].constructor', 'constructor']) {
    await assert.rejects(lang.run(line), (e) => e instanceof ConsoleSyntaxError && ['console_err_forbidden', 'console_err_member'].includes(e.reason), line);
  }
  for (const n of ['globalThis', 'Function', 'process', 'eval', 'window', 'fetch', 'require']) await bad(lang, n, 'console_err_unknown');
  await bad(lang, 'show[tx]', 'console_err_member');
  assert.equal((await lang.run('console.log(1, "a")')).logs[0].length, 2);
});
await t('한 줄의 호출은 왼쪽부터 차례로 끝난 뒤 다음으로 간다(await 가 없어도 인자의 약속을 그대로 넘긴다)', async () => {
  const order = [];
  const lang = createConsoleLang({ globals: { a: async () => { await sleep(5); order.push('a'); return 1; }, b: async (v) => { order.push(`b${typeof v}`); return v; } } });
  assert.equal((await lang.run('await b(await a())')).value, 1); assert.deepEqual(order, ['a', 'bnumber']);
  const v = (await lang.run('b(a())')).value; assert.equal(await v, 1);
});

if (fails) { console.log(`\n${fails} failed`); process.exit(1); }
console.log('\nall passed');
