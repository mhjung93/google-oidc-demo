// mode3/user/prover_client.js — 메인 스레드의 워커 클라이언트. lib 가 넘기는 (input, wasmPath, zkeyPath) 중 input 만 보낸다(계획 R7).
// 요청 하나의 상한(2026-12-19 L3 — 점검 B#14 나머지): 이 워커가 만드는 것은 pi_idp·pi_cred·pi_tx(거래 증명, 2026-12-25)·pi_trace·verify·warm 뿐이다(무거운 zkLogin 증명은 mode3/common/zklogin_worker.js 로 따로 간다).
// 상한을 넘기면 기다리던 요청을 모두 proof_timeout 으로 거절하고 워커를 버린다 — 다음 요청이 새로 띄운다(답하지 않는 워커에 계속 보내지 않는다).
export const CALL_TIMEOUT_MS = 120_000;
export function createProver({ workerUrl = '/dist/prover_worker.js', onProgress = () => {}, callTimeoutMs = CALL_TIMEOUT_MS } = {}) {
  const pending = new Map(); let seq = 0;
  let worker = null;
  /** 지금 워커를 버리고 기다리던 요청을 모두 그 사유로 거절한다(다음 요청 때 새로 띄운다). */
  const drop = (err) => {
    for (const p of pending.values()) { clearTimeout(p.timer); p.reject(err()); }
    pending.clear();
    try { worker?.terminate?.(); } catch { /* 이미 끝났다 */ }
    worker = null;
  };
  // 워커가 죽으면(onerror — 스크립트를 못 받았다 등) 버리고 다음 요청 때 새로 띄운다(2026-12-19 점검 B#14) — 그전에는 죽은 워커에 메시지를 보내 그 뒤 증명 요청이 영영 끝나지 않았다
  const start = () => {
    worker = new Worker(workerUrl, { type: 'module' });
    worker.onmessage = ({ data }) => {
      if (data?.kind === 'progress') return onProgress(data);
      const p = pending.get(data?.id); if (!p) return; pending.delete(data.id); clearTimeout(p.timer);
      // 워커가 직접 태그한 사유(자산 로딩·vkey 불일치)만 따른다 — 그냥 witness 생성 실패는 사유 없이 와서 guard() 의 500 internal 로 남는다.
      if (data.error) p.reject(Object.assign(new Error(data.error), { reason: data.reason ?? null }));
      else p.resolve(data);
    };
    // 이건 메시지가 아니라 워커 자체가 뜨지 못한 경우(스크립트 로드 실패 등)다 — 그 자체가 자산 문제이므로 항상 zk_assets_unavailable.
    worker.onerror = (e) => drop(() => Object.assign(new Error(e?.message ?? 'worker error'), { reason: 'zk_assets_unavailable' }));
  };
  start();
  const call = (msg) => new Promise((resolve, reject) => {
    if (!worker) start();
    const id = ++seq, mine = worker;
    const timer = setTimeout(() => { if (worker === mine) drop(() => Object.assign(new Error(`증명 워커가 ${callTimeoutMs / 1000}초 안에 답하지 않았다(${msg.kind})`), { reason: 'proof_timeout' })); }, callTimeoutMs);
    pending.set(id, { resolve, reject, timer });
    worker.postMessage({ id, ...msg });
  });
  const prove = (kind) => async (input) => { const { proof, publicSignals } = await call({ kind, input }); return { proof, publicSignals }; };
  /** 기록된 증명을 검증키로 다시 본다 — { ok, ms }. which: 'pi_idp' | 'pi_cred' | 'pi_tx'. */
  const verify = async (which, proof, publicSignals) => { const { ok, ms } = await call({ kind: 'verify', which, proof, publicSignals }); return { ok, ms }; };
  return { fullProve: { idp: prove('pi_idp'), cred: prove('pi_cred'), tx: prove('pi_tx'), trace: prove('pi_trace') }, warm: (which) => call({ kind: 'warm', which }), verify };
}
