// scripts/build_zklogin_app.mjs — 서비스 화면의 zkLogin 비교 로그인 번들(스펙 2026-12-10 zklogin-comparison-login §5·§8). 시작 스크립트(demo_split_start.sh)가 부른다.
//   mode3/common/dist/zklogin.js        — 화면(mode3/rp.html)이 필요할 때 <script> 로 읽는다(IIFE, window.ZkLogin)
//   mode3/common/dist/zklogin_worker.js — 증명 워커(ESM, new Worker(…, { type: 'module' }))
// build_user_app.mjs 와 같은 shim(lib/browser/)으로 node: 모듈을 바꿔 끼운다. 출력 폴더는 git 이 무시한다(빌드 산출물). 서비스 서버는 /common 을 정적으로 낸다.
import * as esbuild from 'esbuild';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const SHIMS = { crypto: 'lib/browser/node_crypto.js', fs: 'lib/browser/node_fs.js', path: 'lib/browser/node_path.js', url: 'lib/browser/node_url.js' };
const nodeShims = {
  name: 'node-shims',
  setup(build) {
    build.onResolve({ filter: /^(node:)?(crypto|fs|path|url)$/ }, (args) => ({ path: path.join(ROOT, SHIMS[args.path.replace(/^node:/, '')]) }));
  },
};
const outdir = path.join(ROOT, 'mode3', 'common', 'dist');
const common = {
  bundle: true, platform: 'browser', target: ['es2022'], outdir, sourcemap: true, logLevel: 'warning',
  plugins: [nodeShims],
  inject: [path.join(ROOT, 'lib/browser/globals_shim.js')],
  define: { 'process.env.NODE_ENV': '"production"', global: 'globalThis' },
};
await esbuild.build({ ...common, entryPoints: { zklogin: path.join(ROOT, 'mode3/common/zklogin_page.js') }, format: 'iife', globalName: 'ZkLogin' });
await esbuild.build({ ...common, entryPoints: { zklogin_worker: path.join(ROOT, 'mode3/common/zklogin_worker.js') }, format: 'esm' });
const kb = (f) => Math.round(fs.statSync(path.join(outdir, f)).size / 1024);
console.log(`built mode3/common/dist/zklogin.js (${kb('zklogin.js')} KB), zklogin_worker.js (${kb('zklogin_worker.js')} KB)`);
// 남아 있는 node: 참조는 번들이 브라우저에서 import 실패로 죽는다는 뜻이다 — 여기서 잡는다.
for (const f of ['zklogin.js', 'zklogin_worker.js']) {
  const src = fs.readFileSync(path.join(outdir, f), 'utf8');
  if (/from\s*["']node:/.test(src) || /require\(["']node:/.test(src)) { console.error(`${f}: node: 모듈 참조가 남아 있다`); process.exit(1); }
}
