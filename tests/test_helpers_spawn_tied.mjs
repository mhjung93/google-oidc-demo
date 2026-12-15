// tests/test_helpers_spawn_tied.mjs — 시험 도우미(spawnServer)가 띄운 서버가 시험 프로세스와 함께 끝나는가(2026-12-15 미뤄 둔 Minor C1). (unit)
// 그전에는 시험이 stop() 을 건너뛰고 끝나면(처리되지 않은 오류·process.exit·감시자의 SIGKILL) 자식 서버가 고아로 남았다 — 체인을 쓰는 서버는 hardhat 을 내리면 따라 죽었지만
// 정적 서버(mode3_user_static.js)는 남아 실행마다 손으로 내렸다. 외부 의존 없음: 정적 서버는 닫힌 포트를 체인으로 받고 .env 를 읽지 않는다(체인 없이 뜬다).
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
let fails = 0;
async function t(name, fn) { try { await fn(); console.log(`ok   ${name}`); } catch (e) { fails++; console.error(`FAIL ${name}\n     ${e.stack ?? e.message}`); } }

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'spawn-tied-'));
const emptyEnv = path.join(tmp, 'empty.env'); fs.writeFileSync(emptyEnv, '');
// 시험 프로세스 흉내: 정적 서버를 도우미로 띄우고 그 PID 를 알린 뒤, stop() 없이 끝난다 — exit(process.exit) · throw(처리되지 않은 오류) · reject(처리되지 않은 거절) · hang(밖에서 SIGKILL)
const fake = path.join(tmp, 'fake_test.mjs');
fs.writeFileSync(fake, `
import { spawnServer } from ${JSON.stringify(pathToFileURL(path.join(ROOT, 'tests/helpers/isolated_mode3_stack.mjs')).href)};
import { freePort } from ${JSON.stringify(pathToFileURL(path.join(ROOT, 'tests/helpers/isolated_cia.mjs')).href)};
const port = await freePort();
const child = await spawnServer('mode3_user_static.js', { env: { DOTENV_CONFIG_PATH: ${JSON.stringify(emptyEnv)}, MODE3_WALLET_PORT: String(port), CIA_RPC_URL: 'http://127.0.0.1:9', MODE3_RP_ORIGIN: 'http://127.0.0.1:3999', MODE3_ZKLOGIN_PROVER_URL: '' },
  readyUrl: 'http://127.0.0.1:' + port + '/wallet/config', logFile: ${JSON.stringify(path.join(tmp, 'server.log'))} });
console.log('SERVER_PID ' + child.pid);
const mode = process.argv[2];
if (mode === 'exit') process.exit(3);
else if (mode === 'throw') throw new Error('처리되지 않은 오류(시험)');
else if (mode === 'reject') Promise.reject(new Error('처리되지 않은 거절(시험)'));
else setInterval(() => {}, 1000);
`);
// 시험 프로세스 흉내 둘째(2026-12-15 후속 G4): 등록부 체인 노드 도우미(ensureRevChainNode — hardhat CLI 를 node 로 직접 띄운다)로 빈 포트에 노드를 띄우고 그 PID 를 알린 뒤 멈춰 있는다(밖에서 SIGKILL)
const fakeChain = path.join(tmp, 'fake_chain_test.mjs');
fs.writeFileSync(fakeChain, `
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path';
import { ensureRevChainNode } from ${JSON.stringify(pathToFileURL(path.join(ROOT, 'tests/helpers/mode3_chain.mjs')).href)};
import { freePort } from ${JSON.stringify(pathToFileURL(path.join(ROOT, 'tests/helpers/isolated_cia.mjs')).href)};
const port = await freePort();
const node = await ensureRevChainNode({ port, chainId: 31377 });
if (!node.started) throw new Error('시험 전제: 이 도우미가 띄운 노드여야 한다');
const pidFile = path.join(os.tmpdir(), 'mode3-revchain-' + port + '.pid');
console.log('CLEANUP ' + JSON.stringify({ pidFile, dir: JSON.parse(fs.readFileSync(pidFile, 'utf8')).dir }));
console.log('SERVER_PID ' + JSON.parse(fs.readFileSync(pidFile, 'utf8')).pid);
setInterval(() => {}, 1000);
`);
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };
/** 가짜 시험을 돌려 서버 PID 를 받고, 그 시험이 끝난 뒤(hang 이면 SIGKILL 로 끝낸 뒤) 서버가 5초 안에 끝나는지 본다. 남았으면 내리고 실패로 적는다.
 *  가짜 시험도 이 시험에 묶어 띄운다(2026-12-15 후속 G4) — 이 시험이 도중에 죽어도 멈춰 있는 가짜 시험(hang)이 남지 않게. */
async function serverOutlives(mode, script = fake, waitMs = 5_000) {
  const { spawnTied } = await import('./helpers/spawn_tied.mjs');
  const c = spawnTied(script, { cwd: ROOT, env: process.env, out: 'pipe', args: [mode] });
  let out = '', err = '';
  c.stdout.on('data', (d) => { out += d; }); c.stderr.on('data', (d) => { err += d; });
  const pid = await new Promise((resolve, reject) => {
    const end = Date.now() + 60_000;
    const tick = () => { const m = /SERVER_PID (\d+)/.exec(out); if (m) return resolve(Number(m[1])); if (c.exitCode !== null || Date.now() > end) return reject(new Error(`서버를 띄우지 못했다: ${out} ${err}`)); setTimeout(tick, 100); };
    tick();
  });
  if (mode === 'hang') c.kill('SIGKILL');
  await new Promise((r) => (c.exitCode !== null || c.signalCode !== null ? r() : c.once('exit', r)));
  const end = Date.now() + waitMs;
  while (Date.now() < end && alive(pid)) await new Promise((r) => setTimeout(r, 100));
  const left = alive(pid);
  if (left) { try { process.kill(pid, 'SIGKILL'); } catch { /* */ } }
  // 등록부 체인 노드의 pid 파일·로그 디렉터리(그 도우미가 만든 것) — 남았으면 치운다
  const cl = /CLEANUP (\{.*\})/.exec(out); if (cl) { const { pidFile, dir } = JSON.parse(cl[1]); fs.rmSync(pidFile, { force: true }); if (path.basename(dir).startsWith('mode3-revchain-')) fs.rmSync(dir, { recursive: true, force: true }); }
  return left;
}

// 묶는 장치가 서버의 일을 바꾸지 않는가: 워커 스레드를 쓰는 증명 라이브러리(snarkjs·ffjavascript — 서비스의 증명 검증)가 그대로 돌고, 일을 마친 프로세스는 스스로 끝난다.
// (처음에는 stdin 으로 묶었다가 워커가 멈춰 서비스의 로그인 검증이 끝나지 않았다 — 그래서 fd 3 이다)
const curveJob = path.join(tmp, 'curve_job.mjs');
fs.writeFileSync(curveJob, `
import { createRequire } from 'node:module';
const require = createRequire(${JSON.stringify(path.join(ROOT, 'package.json'))});
const snarkjs = await import(require.resolve('snarkjs'));
const curve = await snarkjs.curves.getCurveFromName('bn128');
const g = curve.G1.toAffine(curve.G1.timesScalar(curve.G1.g, 7));
console.log('CURVE_OK ' + curve.G1.isValid(g));
await curve.terminate();
`);

try {
  await t('묶인 자식에서도 워커 스레드(bn128 곡선)가 돌고, 일을 마치면 스스로 끝난다(fd 3 파이프가 프로세스를 붙잡지 않는다)', async () => {
    const { spawnTied } = await import('./helpers/isolated_cia.mjs');
    const outFile = path.join(tmp, 'curve.log'), out = fs.openSync(outFile, 'w');
    const c = spawnTied(curveJob, { env: process.env, out });
    const code = await new Promise((resolve) => { const tm = setTimeout(() => { c.kill('SIGKILL'); resolve('timeout'); }, 30_000); c.once('exit', (x) => { clearTimeout(tm); resolve(x); }); });
    const log = fs.readFileSync(outFile, 'utf8');
    assert.equal(code, 0, `끝 코드 ${code}: ${log}`); assert.match(log, /CURVE_OK true/, log);
  });
  for (const [mode, what] of [['exit', 'process.exit'], ['throw', '처리되지 않은 오류'], ['reject', '처리되지 않은 거절'], ['hang', '밖에서 SIGKILL(감시자)']]) {
    await t(`시험 프로세스가 stop() 없이 끝나도(${what}) 도우미가 띄운 정적 서버가 함께 끝난다`, async () => {
      assert.equal(await serverOutlives(mode), false, `${what}: 정적 서버(mode3_user_static.js)가 남았다`);
    });
  }
  await t('등록부 체인 노드 도우미(ensureRevChainNode — hardhat)가 띄운 노드도 시험이 밖에서 SIGKILL 로 끝나면 함께 끝난다(후속 G4)', async () => {
    assert.equal(await serverOutlives('hang', fakeChain, 8_000), false, 'hardhat 노드가 남았다');
  });
} finally { fs.rmSync(tmp, { recursive: true, force: true }); }
console.log(fails ? `\n${fails} 실패` : '\n모두 통과');
process.exit(fails ? 1 : 0);
