// lib/mode3_zkl.js — zkLogin 방식 비교 로그인의 식(스펙 2026-12-13 zkl-style-login §4). 체인·회로 없이 돈다. (unit)
//   node tests/test_mode3_zkl_lib.mjs
// 기대값은 circomlibjs 로 따로 계산한다 — 모듈이 쓰는 식을 테스트가 다시 적는다(태그는 ASCII 빅엔디언으로 글자에서 직접 만든다).
import assert from 'node:assert/strict';
import { buildPoseidon } from 'circomlibjs';
import { hashAsciiStrToField } from '../lib/mode3_zklogin.js';
import { zklSub, zklSalt, zklPpid, ZKL_CLAIM, T_ZKL_SUB, T_ZKL_SALT } from '../lib/mode3_zkl.js';
import * as cred from '../lib/mode3_credential.js';

let fails = 0; async function t(n, f) { try { await f(); console.log('ok   -', n); } catch (e) { fails++; console.log('FAIL -', n, '\n      ', e.stack ?? e.message); } }
const P = await buildPoseidon();
const H = (xs) => P.F.toObject(P(xs));
const ascii = (s) => BigInt(`0x${Buffer.from(s, 'ascii').toString('hex')}`);
const ISS = 'https://zkwrapper.zkd.test:5100';

await t('상수: 클레임 이름 zkl_style, 태그는 "MODE3ZKLSUB"·"MODE3ZKLSALT" 의 ASCII 빅엔디언이고 기존 태그와 겹치지 않는다', async () => {
  assert.equal(ZKL_CLAIM, 'zkl_style');
  assert.equal(T_ZKL_SUB, ascii('MODE3ZKLSUB')); assert.equal(T_ZKL_SALT, ascii('MODE3ZKLSALT'));
  const old = Object.entries(cred).filter(([k, v]) => k.startsWith('DOMAIN_') && typeof v === 'bigint').map(([, v]) => v);
  assert.ok(old.length >= 9, `기존 태그 ${old.length}개`);
  for (const v of [T_ZKL_SUB, T_ZKL_SALT]) assert.equal(old.includes(v), false, `겹친다: ${v}`);
  assert.notEqual(T_ZKL_SUB, T_ZKL_SALT);
});

await t('zklPpid = Poseidon(hashAsciiStrToField(iss, 62), aud, sub, salt) — circomlibjs 로 직접 계산한 값과 같다', async () => {
  const aud = 123456789012345678901234567890n, sub = 987654321n, salt = 55555n;
  const want = H([await hashAsciiStrToField(ISS, 62), aud, sub, salt]);
  assert.equal(await zklPpid({ iss: ISS, aud, sub, salt }), want);
  // aud·sub 는 10진 글자열로 줘도 같다(토큰의 aud·sub 는 글자열이다)
  assert.equal(await zklPpid({ iss: ISS, aud: aud.toString(), sub: sub.toString(), salt }), want);
});

await t('aud 가 다르면 PPID 가 다르다(서비스마다 다른 PPID), iss·sub·salt 가 다르면 다르다', async () => {
  const base = { iss: ISS, aud: 11n, sub: 22n, salt: 33n }, v0 = await zklPpid(base);
  for (const over of [{ aud: 12n }, { sub: 23n }, { salt: 34n }, { iss: 'https://other.example' }]) assert.notEqual(await zklPpid({ ...base, ...over }), v0, JSON.stringify(over, (k, v) => (typeof v === 'bigint' ? v.toString() : v)));
});

await t('zklSub·zklSalt: 서로 다른 태그를 쓰고 같은 입력에 결정적이다; zklSalt(s_u) !== s_u', async () => {
  const x = 424242424242n;
  assert.equal(await zklSub(x), H([ascii('MODE3ZKLSUB'), x]));
  assert.equal(await zklSalt(x), H([ascii('MODE3ZKLSALT'), x]));
  assert.notEqual(await zklSub(x), await zklSalt(x));
  assert.equal(await zklSub(x), await zklSub(x)); assert.equal(await zklSalt(x), await zklSalt(x));
  assert.equal(await zklSub(x.toString()), await zklSub(x), 'auid 는 10진 글자열로도 받는다');
  assert.notEqual(await zklSalt(x), x);
  // 본래 식의 auid = Poseidon(T_AUID2, s_u) 와도 다르다(입력이 갈린다 — 스펙 D11)
  assert.notEqual(await zklSalt(x), await cred.auidOf({ s_u: x }));
});

await t('던진다: ASCII 가 아닌 iss · 62바이트가 넘는 iss · 필드 밖 값 · 정수가 아닌 값', async () => {
  const ok = { iss: ISS, aud: 1n, sub: 2n, salt: 3n };
  await assert.rejects(zklPpid({ ...ok, iss: 'https://zk한글.test' }));
  await assert.rejects(zklPpid({ ...ok, iss: `https://${'a'.repeat(55)}` }));
  assert.equal(typeof await zklPpid({ ...ok, iss: 'a'.repeat(62) }), 'bigint', '62바이트는 받는다');
  const FIELD = P.F.p;
  await assert.rejects(zklPpid({ ...ok, aud: FIELD }));
  await assert.rejects(zklPpid({ ...ok, sub: 'x1' }));
  await assert.rejects(zklSub(-1n));
  await assert.rejects(zklSub('0x10'));
  await assert.rejects(zklSalt('5'));   // s_u 는 bigint 만
  await assert.rejects(zklSalt(FIELD));
});

console.log(fails ? `\n${fails} 실패` : '\n모두 통과');
process.exit(fails ? 1 : 0);
