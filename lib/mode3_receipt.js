// 영수증을 직접 묻는 도우미(2026-12-23 스펙 attacks-counter-multinode §4.3).
// ethers 의 tx.wait()·waitForTransaction·waitForDeployment 는 첫 확인에서 영수증이 없으면 "다음 블록" 을 기다린다. 응용 체인 노드 셋(geth Clique, 블록 주기 0)은
// 다음 거래가 없으면 블록이 없어 그 기다림이 끝나지 않는다(실험에서 30초 시간 초과). 여기서는 eth_getTransactionReceipt 를 짧은 간격으로 직접 묻는다 — hardhat(자동 채굴)에서도 같은 값이다.
// 브라우저 번들(체인 콘솔)에서도 쓰므로 node 모듈·ethers 를 가져오지 않는다.

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const TIMED_OUT = Symbol('timeout');
/** p 를 ms 안에서 기다린다 — 넘기면 TIMED_OUT(Infinity 면 그냥 기다린다). */
const within = (p, ms) => {
  if (!Number.isFinite(ms)) return p;
  let timer;
  return Promise.race([p, new Promise((r) => { timer = setTimeout(() => r(TIMED_OUT), Math.max(0, ms)); })]).finally(() => clearTimeout(timer));
};

/**
 * 영수증을 상한 안에서 직접 묻는다 → 영수증, 상한 안에 없으면 null(던지지 않는다). 읽기 하나가 답 없이 멈춰도 상한 안에서 끝난다.
 * 읽기가 던지면 그 오류를 그대로 던진다(부른 쪽이 "체인에 닿지 못함" 으로 닫는다) — retryErrors 면 상한까지 다시 묻는다(뒤에서 기록을 채우는 자리).
 * timeoutMs 는 Infinity 일 수 있다(ethers 의 상한 없는 tx.wait() 자리).
 */
export async function waitReceipt(provider, txHash, { timeoutMs = 60_000, pollMs = 300, retryErrors = false } = {}) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const left = deadline - Date.now();
    if (left <= 0) return null;
    let rc;
    try { rc = await within(provider.getTransactionReceipt(txHash), left); }
    catch (e) { if (!retryErrors) throw e; rc = null; }
    if (rc === TIMED_OUT) return null;
    if (rc) return rc;
    if (deadline - Date.now() <= 0) return null;
    await sleep(Math.min(pollMs, Math.max(0, deadline - Date.now())));
  }
}

/** ethers 오류와 같은 모양(code·shortMessage) — 부르는 쪽이 e.code === 'CALL_EXCEPTION'·'TIMEOUT' 으로 가른다. */
const chainError = (message, code, extra = {}) => Object.assign(new Error(message), { code, shortMessage: message, ...extra });

/**
 * tx.wait(1, timeoutMs) 와 같은 모양: 영수증 status 1 이면 영수증, status 0 이면 CALL_EXCEPTION(receipt 를 싣는다 — ethers 와 같은 글자),
 * 상한 안에 없으면 TIMEOUT(ethers 와 같은 글자), 읽기 오류는 그대로 던진다(retryErrors 면 다시 묻는다). timeoutMs 를 주지 않으면 tx.wait() 처럼 상한이 없다.
 */
export async function waitMined(provider, txHash, { timeoutMs = Infinity, pollMs = 300, retryErrors = false } = {}) {
  const rc = await waitReceipt(provider, txHash, { timeoutMs, pollMs, retryErrors });
  if (!rc) throw chainError('wait for transaction timeout', 'TIMEOUT');
  if (rc.status === 0) throw chainError('transaction execution reverted', 'CALL_EXCEPTION', { action: 'sendTransaction', receipt: rc });
  return rc;
}

/** contract.waitForDeployment() 대신 — 배포 거래의 영수증을 직접 기다려 그 컨트랙트를 돌려준다(되돌린 배포는 CALL_EXCEPTION). provider 는 runner 에서(따로 줄 수 있다). */
export async function waitDeployed(contract, { provider = null, timeoutMs = Infinity, pollMs = 300 } = {}) {
  const p = provider ?? contract.runner?.provider ?? contract.runner;
  await waitMined(p, contract.deploymentTransaction().hash, { timeoutMs, pollMs });
  return contract;
}
