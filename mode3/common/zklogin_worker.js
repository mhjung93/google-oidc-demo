// mode3/common/zklogin_worker.js — zkLogin 비교 로그인의 브라우저 증명 워커(스펙 2026-12-10 zklogin-comparison-login §4·§5). scripts/build_zklogin_app.mjs 가 묶는다(ESM).
// 메시지 { input, wasmUrl, zkeyUrl } → 지갑 서버(다른 오리진 — 승인된 서비스에만 CORS)에서 wasm·증명 키를 받아 witness·Groth16 증명.
// 진행은 { kind: 'progress', phase } 로 알린다. 결과 { proof, publicSignals, timings, bytes, threads } 또는 { error, reason }. 페이지는 결과를 받으면 이 워커를 내린다.
import { original, limit, spawnedWorkers } from './zklogin_threads.js';   // snarkjs 보다 먼저 — 스레드 수를 4개로 묶는다
import * as snarkjs from 'snarkjs';

const fail = (reason, message) => Object.assign(new Error(message), { reason });
const post = (m) => self.postMessage(m);
/** 받으며 진행을 알린다. Content-Length 가 있으면 그 크기로 한 번에 잡아 사본을 만들지 않는다(증명 키 600MB 대). */
async function fetchBytes(url, base, onBytes) {
  let r;
  try { r = await fetch(url); } catch (e) { throw fail('zklogin_assets_unavailable', `${url}: ${e?.message ?? e}`); }
  if (!r.ok || !r.body) throw fail('zklogin_assets_unavailable', `${url}: HTTP ${r.status}`);
  const total = Number(r.headers.get('content-length')) || 0;
  const reader = r.body.getReader();
  let out = total ? new Uint8Array(total) : null; const chunks = []; let loaded = 0;
  for (;;) {
    const { done, value } = await reader.read(); if (done) break;
    if (out && loaded + value.length <= total) out.set(value, loaded); else { if (out) { chunks.push(out.subarray(0, loaded)); out = null; } chunks.push(value); }
    loaded += value.length; onBytes(base + loaded, total);
  }
  if (out) return loaded === total ? out : out.subarray(0, loaded);
  const all = new Uint8Array(loaded); let o = 0; for (const c of chunks) { all.set(c, o); o += c.length; }
  return all;
}
self.onmessage = async ({ data }) => {
  const { input, wasmUrl, zkeyUrl } = data ?? {};
  try {
    const t0 = performance.now();
    let last = 0, totals = 0;
    const onBytes = (loaded, total) => { const t = performance.now(); if (t - last > 150) { last = t; post({ kind: 'progress', phase: 'download', loaded, total: totals + total }); } };
    const wasm = await fetchBytes(wasmUrl, 0, (l, tot) => { totals = 0; onBytes(l, tot); });
    totals = wasm.length;
    const zkey = await fetchBytes(zkeyUrl, wasm.length, onBytes);
    post({ kind: 'progress', phase: 'download', loaded: wasm.length + zkey.length, total: wasm.length + zkey.length });
    const downloadMs = performance.now() - t0;
    post({ kind: 'progress', phase: 'witness' });
    const t1 = performance.now();
    const wtns = { type: 'mem' };
    await snarkjs.wtns.calculate(input, wasm, wtns);
    const witnessMs = performance.now() - t1;
    post({ kind: 'progress', phase: 'prove' });
    const t2 = performance.now();
    const { proof, publicSignals } = await snarkjs.groth16.prove(zkey, wtns);
    const proveMs = performance.now() - t2;
    post({ proof, publicSignals, timings: { downloadMs: Math.round(downloadMs), witnessMs: Math.round(witnessMs), proveMs: Math.round(proveMs) },
      bytes: { wasm: wasm.length, zkey: zkey.length }, threads: { hardwareConcurrency: original, limit, used: spawnedWorkers() } });
  } catch (e) {
    // 메모리 부족(RangeError: Array buffer allocation failed·WebAssembly.Memory)·wasm 실패는 브라우저 증명 실패로 — 화면이 "증명 서버로 만들기" 를 권한다
    post({ error: e?.message ?? String(e), reason: e?.reason ?? 'zklogin_browser_prove_failed' });
  }
};
