// mode3/common/zklogin_threads.js — zkLogin 증명 워커의 스레드 수 제한(스펙 2026-12-10 zklogin-comparison-login §4). zklogin_worker.js 가 snarkjs 보다 먼저 들인다.
// snarkjs(ffjavascript)는 첫 증명 때 navigator.hardwareConcurrency 만큼 워커를 띄운다 — 워커마다 수백 MB 라 16개면 렌더러가 7GB 를 넘었다(실험: 4개로 4GB, 시간은 거의 같다).
// 그래서 이 워커 안의 navigator 가 Math.min(4, 원래 값)을 말하게 한다. 실제로 몇 개가 떴는지는 Worker 생성자를 감싸 센다(결과에 실어 보고·시험한다).
export const MAX_THREADS = 4;
const nav = self.navigator;
export const original = Number(nav?.hardwareConcurrency) || 0;
export const limit = original > 0 ? Math.min(MAX_THREADS, original) : MAX_THREADS;
try { Object.defineProperty(nav, 'hardwareConcurrency', { configurable: true, get: () => limit }); }
catch { try { Object.defineProperty(Object.getPrototypeOf(nav), 'hardwareConcurrency', { configurable: true, get: () => limit }); } catch { /* 바꾸지 못하면 결과의 used 가 그 수를 말한다 */ } }
let spawned = 0;
const RealWorker = self.Worker;
if (typeof RealWorker === 'function') self.Worker = class extends RealWorker { constructor(...args) { super(...args); spawned++; } };
/** 이 워커 안에서 지금까지 만들어진 워커 수(= snarkjs 의 증명 스레드). */
export const spawnedWorkers = () => spawned;
