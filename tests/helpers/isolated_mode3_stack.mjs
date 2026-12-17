// 격리 Mode 3 스택: 격리 CIA(isolated_cia.mjs) + 지갑 에이전트 + RP 를 임시 포트·임시 상태 파일로.
// :4100/:5100/:3100 개발용 프로세스를 건드리지 않는다. stop() 이 세 프로세스와 임시 디렉터리를 정리한다.
// userMode:'web'(기본 'agent') 이면 지갑 자리에 mode3_wallet_agent.js 대신 mode3_user_static.js 를 띄운다(태스크 5).
// oidc(스펙 2026-10-16): 주면 startIsolatedCia({ oidc }) 로 넘겨 발급자 스텁을 띄우고 stack.oidc 로 돌려준다. walletHost(기본 '127.0.0.1'):
// 지갑 오리진의 호스트 — IdP·RP·지갑 자식에 같은 오리진을 넣는다(서버는 127.0.0.1 에 listen 하므로 'localhost' 로도 닿는다).
// ciaHost(기본 '127.0.0.1'): 지갑이 아는(=브라우저가 여는)
// IdP 주소의 호스트 — 'localhost' 면 인증 창·/user 가 localhost 오리진이라 GIS(스텁 포함)가 그려진다. 분리 데모의 SSH 터널(L8)과 같은 모양. stack.ciaUiBase.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ethers } from 'ethers';
import { startIsolatedCia, freePort, spawnTied } from './isolated_cia.mjs';
import { MODE3_ROOTS_ABI } from '../../lib/mode3_log.js';

const REPO_ROOT = fileURLToPath(new URL('../..', import.meta.url));

// 자식은 dotenv/config 로 .env 를 읽는다 — 개발용 pk_CIA 고정·arid·TTL 이 새어 들어오면 격리 스택의 로그인이
// untrusted_cia 로 깨진다. 테스트가 기대하는 값으로 고정한다(dotenv 는 이미 있는 키를 덮지 않으므로 빈 문자열이
// "기본값 사용"이다). 호출자의 env 가 우선한다.
export const PINNED_ENV = {
  CIA_RPC_URL: process.env.CIA_RPC_URL || 'http://127.0.0.1:8545',
  MODE3_PK_CIA_X: '', MODE3_PK_CIA_Y: '', MODE3_RP_REGISTRATION_FILE: '', MODE3_CHALLENGE_TTL_MS: '',
  MODE3_RP_REGISTRATION_POLL_MS: '300', MODE3_RP_LOGIN_LOG: '',
  MODE3_RP_ACCOUNTS_FILE: '', MODE3_RP_CUSTODY_SEED_FILE: '', MODE3_RP_GOOGLE_CLIENT_ID: '', MODE3_RP_NAVER_CLIENT_ID: '', MODE3_RP_NAVER_CLIENT_SECRET: '', MODE3_RP_NAVER_REDIRECT_URI: '', MODE3_RP_SESSION_SECRET: '',   // 2026-11-10 RP 소셜 — 셸에 남은 데모 값이 새지 않게
  MODE3_RP_FACTORY_ADDRESS: '', MODE3_VERIFIER_ADDRESS: '', MODE3_RELAYER_INDEX: '', MODE3_MAX_ROOT_AGE: '', MODE3_MAX_LIFETIME_BLOCKS: '',
  MODE3_TTL_BLOCKS: '', MODE3_HEIGHT_GRID: '', MODE3_ALLOWED_COUNTRIES: '', MODE3_MIN_AGE: '',
  MODE3_REQUIRE_DISCLOSURE: '', MODE3_DEMO_GENERATION: '',   // 2026-10-21 데모 설정 — 데모 스크립트가 내보낸 값이 셸에 남아 있어도 테스트는 끈다
  MODE3_REV_CHAIN_RPC: '',   // V10: 지갑의 캐노니컬 RPC — 비우면 CIA_RPC_URL(격리 스택은 체인 하나)
  // passkey-web(2026-11-17 미뤄 둔 Minor C): 셸·.env 의 TLS·모드 값이 새면 격리 서버가 https 로 떠 http 준비 확인에 실패하거나 다른 모드로 뜬다.
  // TLS 를 쓰는 테스트(test_mode3_tls_stack.mjs)는 MODE3_TLS_*·NODE_EXTRA_CA_CERTS 를 env 로 명시한다. 보관 시간은 '' 가 아니라 기본값 600 으로 고정한다 —
  // 에이전트(mode3_wallet_agent.js)는 '' 를 0(보관 끔)으로 읽는다. 정적 서버(passkey-web)는 2026-11-20 부터 이 값을 읽지 않는다(salt 를 보관하지 않는다).
  MODE3_TLS_CERT: '', MODE3_TLS_KEY: '', NODE_EXTRA_CA_CERTS: '', MODE3_WALLET_SECRETS: '', MODE3_PASSKEY_HOLD_SECONDS: '600',
  MODE3_RP_GOOGLE_REDIRECT_URI: '', MODE3_RP_ZKLOGIN_SHARED_ID: '', MODE3_ZKLOGIN_PROVER_URL: '', MODE3_RP_ZKLOGIN_PROOF: '',   // 2026-12-10 zkLogin 비교 로그인 — 셸에 남은 데모 값이 새지 않게(쓰는 테스트는 env 로 준다). PROOF(2026-12-13): 무거운 증명 버튼은 이 값이 1 일 때만
};

/** node <script> 를 env 로 띄우고 readyUrl 이 200 을 줄 때까지 기다린다. */
export async function spawnServer(script, { env, readyUrl, logFile, readyTimeoutMs = 60_000 }) {
  const out = fs.openSync(logFile, 'a');
  const child = spawnTied(script, { cwd: REPO_ROOT, env: { ...process.env, ...PINNED_ENV, ...env }, out });   // 시험이 어떻게 끝나든 함께 끝난다(2026-12-15 C1)
  let spawnError = null;
  child.on('error', (e) => { spawnError = e; });
  const deadline = Date.now() + readyTimeoutMs;
  let ready = false;
  while (Date.now() < deadline) {
    if (spawnError || child.exitCode !== null) break;
    try { if ((await fetch(readyUrl)).ok) { ready = true; break; } } catch { /* not yet */ }
    await new Promise((r) => setTimeout(r, 200));
  }
  if (!ready) {
    const log = fs.existsSync(logFile) ? fs.readFileSync(logFile, 'utf8') : '';
    try { child.kill('SIGKILL'); } catch { /* */ }
    throw new Error(`${script} 기동 실패.${spawnError ? ' spawn: ' + spawnError.message : ''}\n${log}`);
  }
  return child;
}

export async function stopChild(child) {
  if (child.exitCode !== null || child.signalCode !== null) return;
  child.kill('SIGTERM');
  await new Promise((resolve) => {
    const t = setTimeout(() => { try { child.kill('SIGKILL'); } catch { /* */ } resolve(); }, 3000);
    child.once('exit', () => { clearTimeout(t); resolve(); });
  });
}

const json = async (r) => ({ status: r.status, body: await r.json().catch(() => null) });
// RP 관리자 비밀번호(2026-11-05): 격리 RP 는 늘 이 값으로 띄우고, 관리자 API(logins·txs·open)를 부르는 테스트는 rp.adminHeaders 를 싣는다.
export const RP_ADMIN_SECRET = 'test-admin';
function client(base, logFile) {
  return {
    base, origin: base,
    adminHeaders: { 'X-RP-Admin-Secret': RP_ADMIN_SECRET },
    get: (p, headers = {}) => fetch(`${base}${p}`, { headers }).then(json),
    post: (p, body, headers = {}) => fetch(`${base}${p}`, { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body ?? {}) }).then(json),
    put: (p, body, headers = {}) => fetch(`${base}${p}`, { method: 'PUT', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body ?? {}) }).then(json),
    raw: (p, init) => fetch(`${base}${p}`, init),
    log: () => (fs.existsSync(logFile) ? fs.readFileSync(logFile, 'utf8') : ''),
  };
}

export async function startIsolatedMode3Stack(opts = {}) {
  const { rp: withRp = true, rpEnv = {}, walletEnv = {}, ciaEnv = {}, extraRpOrigins = [], autoRelay = false, userMode = 'agent' } = opts;   // autoRelay: 아래 relayIfBehind 를 뒤에서 계속 돌린다(브라우저 각본용, V10)   // extraRpOrigins: 지갑 CORS 허용 목록에 더할 서비스 오리진(두 번째 서비스 시험용)   // userMode: 'web' 이면 지갑 자리에 mode3_user_static.js(태스크 5)
  // 2026-10-03 두 체인 각본(test_mode3_demo_full.mjs):
  //   twoChains: true 면 캐노니컬 로그를 등록부 체인(revRpcUrl, 기본 :8546 — 호출자가 ensureRevChainNode 로 먼저 띄운다)에, 거울을
  //     응용 체인(appRpcUrl, 기본 CIA_RPC_URL 또는 :8545)에 둔다. 지갑은 MODE3_REV_CHAIN_RPC 로 캐노니컬을 읽고 RP 는 응용 체인만 본다.
  //   extraRps: [{ name, env }] — 두 번째 이후 서비스. 첫 RP 와 같은 방식으로 띄워 승인·활성화를 기다리고 rps[] 로 돌려준다.
  //     릴레이어 계정 인덱스는 RP 마다 다르게 준다(첫 RP 0, 다음 1, …) — 팩토리 배포 nonce 가 겹치지 않게(MODE3_DEMO.md 두 번째 서비스 절).
  const { twoChains = false, revRpcUrl = 'http://127.0.0.1:8546', appRpcUrl = process.env.CIA_RPC_URL || 'http://127.0.0.1:8545', extraRps = [] } = opts;
  const { oidc = null, wrapper = false, walletHost = '127.0.0.1', ciaHost = '127.0.0.1', rpHost = '127.0.0.1' } = opts;   // rpHost(2026-11-10): 첫 RP 의 공개 오리진 호스트 — 'localhost' 면 RP 페이지의 GIS·네이버 콜백 쿠키가 맞는다
  // 지갑 포트·오리진은 CIA 보다 **먼저** 잡는다 — CIA 의 /mode3/health CORS 허용 목록(설계 2026-09-25 §1.2)에
  // MODE3_WALLET_AGENT_ORIGIN 으로 넘겨야 한다. 호출자의 ciaEnv 가 우선한다.
  const walletPort = await freePort();
  // zkwrapper(2026-11-20): 지갑 자리가 발급 서버와 한 서버(mode3_zkwrapper.js)다 — 오리진은 그 서버가 뜬 뒤에 정해진다(http://localhost:<포트>).
  const ZW = userMode === 'zkwrapper';
  let walletOrigin = ZW ? 'http://localhost:{port}' : `http://${walletHost}:${walletPort}`;
  // ciaEnv 값 안의 "{walletOrigin}" 은 여기서 정해진 지갑 오리진으로 바꾼다(2026-11-20 — 패스키 가입의 MODE3_OIDC_REDIRECT_URI 는 지갑 정적 서버의 /google-relay 인데, 포트를 호출자가 미리 알 수 없다).
  const ciaEnvResolved = Object.fromEntries(Object.entries(ciaEnv).map(([k, v]) => [k, typeof v === 'string' ? v.replaceAll('{walletOrigin}', walletOrigin) : v]));
  const cia = await startIsolatedCia({ env: { MODE3_WALLET_AGENT_ORIGIN: walletOrigin, ...(ZW ? { CIA_PUBLIC_URL: walletOrigin, MODE3_OIDC_REDIRECT_URI: `${walletOrigin}/google-relay`, MODE3_CHAIN_RPC_BROWSER: appRpcUrl } : {}), ...ciaEnvResolved },
    oidc, wrapper: wrapper || ZW, ...(ZW ? { entry: 'mode3_zkwrapper.js' } : {}), ...(twoChains ? { revRpcUrl, appRpcUrl } : {}) });
  if (ZW) walletOrigin = `http://localhost:${cia.port}`;
  const ciaUiBase = `http://${ciaHost}:${cia.port}`;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mode3-stack-'));
  const rpPort = await freePort();
  const rpOrigin = `http://${rpHost}:${rpPort}`;
  const extraRpSpecs = [];
  for (const [i, spec] of extraRps.entries()) {
    const port = await freePort();
    extraRpSpecs.push({ ...spec, index: i + 1, port, origin: `http://127.0.0.1:${port}` });
  }
  // 두 체인이면 세 자식 모두 응용 체인 RPC 를 CIA_RPC_URL 로 받는다(PINNED_ENV 의 기본값을 덮는다). 지갑만 캐노니컬 RPC 를 더 받는다.
  const chainEnv = twoChains ? { CIA_RPC_URL: appRpcUrl } : {};
  const walletChainEnv = twoChains ? { ...chainEnv, MODE3_REV_CHAIN_RPC: revRpcUrl } : {};
  // 래퍼 방식의 서비스(2026-12-15 후속 G1 — 분리 데모의 서비스 VM 과 같게): 등록부 체인 RPC 를 받아 움직이는 요청 전에 거울이 캐노니컬을 따라오기를 기다린다.
  // 한 체인이면 같은 노드다. 호출자의 rpEnv·extraRps[].env 가 덮는다(빈 값이면 그 서비스는 지금처럼 거울만 본다)
  const rpRevEnv = wrapper || ZW ? { MODE3_REV_CHAIN_RPC: twoChains ? revRpcUrl : appRpcUrl } : {};
  const children = [];
  try {
    const walletLog = path.join(dir, 'wallet.log');
    const walletStateFile = path.join(dir, 'mode3_wallet_state.json');
    // 지갑 자식은 restartWallet() 이 같은 상태 파일·env 로 다시 띄운다(snap 모드의 "재시작 뒤 needs_consent" 시험용).
    const walletScript = userMode === 'web' ? 'mode3_user_static.js' : 'mode3_wallet_agent.js';
    const walletReady = userMode === 'web' ? `${walletOrigin}/wallet/config` : `${walletOrigin}/wallet/status`;
    let walletSpawn = { env: { MODE3_WALLET_PORT: String(walletPort), MODE3_WALLET_STATE_FILE: walletStateFile, MODE3_CIA_URL: ciaUiBase, MODE3_RP_ORIGIN: [rpOrigin, ...extraRpOrigins, ...extraRpSpecs.map((e) => e.origin)].join(','), CIA_LOG_ADDRESS: cia.logAddress, MODE3_MIRROR_ADDRESS: cia.mirrorAddress, MODE3_WALLET_PUBLIC_ORIGIN: walletOrigin, ...walletChainEnv, ...walletEnv }, readyUrl: walletReady, logFile: walletLog };
    let walletChild = ZW ? null : await spawnServer(walletScript, walletSpawn);
    if (walletChild) children.push(walletChild);
    const wallet = client(walletOrigin, walletLog);   // zkwrapper 면 발급 서버와 같은 서버다(주소만 localhost)

    /** RP 하나의 spawn 설정. name·relayerIndex 는 extraRps 용(첫 RP 는 지금처럼 이름 기본값·인덱스 0 — PINNED_ENV). */
    // rpEnv·extraRps[].env 값 안의 "{walletOrigin}" 도 지갑 오리진으로 바꾼다(2026-12-10 — zkLogin 비교 로그인의 서비스는 MODE3_RP_GOOGLE_REDIRECT_URI 가
    // 지갑(zkwrapper 면 zkIdP 서버)의 /google-relay 여야 하는데 그 포트는 여기서 정해진다). 예: rpEnv: { MODE3_RP_GOOGLE_REDIRECT_URI: '{walletOrigin}/google-relay' }
    const rpSpawnFor = ({ port, origin, tag, env: e0 = {} }) => { const e = Object.fromEntries(Object.entries(e0).map(([k, v]) => [k, typeof v === 'string' ? v.replaceAll('{walletOrigin}', walletOrigin) : v])); return {
      env: {
        MODE3_RP_PORT: String(port),
        MODE3_CIA_URL: cia.base,
        MODE3_WALLET_AGENT_ORIGIN: walletOrigin,
        CIA_LOG_ADDRESS: cia.logAddress,   // RP 가 /api/mode3/rp_info 에 캐노니컬로 보여줄 뿐, 검증기는 아래 거울만 읽는다(V10)
        MODE3_MIRROR_ADDRESS: cia.mirrorAddress,
        MODE3_RP_REGISTRATION_FILE: path.join(dir, `mode3_${tag}_registration.json`),
        MODE3_RP_PUBLIC_ORIGIN: origin,
        MODE3_RP_LOGIN_LOG: path.join(dir, `mode3_${tag}_logins.jsonl`),
        MODE3_RP_ACCOUNTS_FILE: path.join(dir, `mode3_${tag}_accounts.json`),   // 2026-11-10: 없으면 저장소 루트의 mode3_rp_accounts.json 에 썼다(테스트 누수)
        MODE3_RP_ADMIN_SECRET: RP_ADMIN_SECRET,
        ...chainEnv,
        ...rpRevEnv,
        ...e,
      },
      readyUrl: `${origin}/api/mode3/rp_info`, logFile: path.join(dir, `${tag}.log`),
    }; };
    // 등록 승인 대행(2026-09-16 §3): RP 는 pending 으로 떠 있다. 관리자 시크릿으로 승인하고 활성화를 기다린다.
    // status==='approved' 만 보면 안 된다 — 그 값은 registerOnce() 가 세팅하고 activate() 는 그 뒤에 돌아,
    // "approved 인데 verifier 는 아직 null" 창이 컨트랙트 2개 배포 시간만큼 열린다(2026-09-23 리뷰 I-2).
    // rp_info.active(= verifier 가 생겼는가)까지 기다려야 첫 /challenge 가 503 을 맞지 않는다.
    const approveAndWait = async (c, origin) => {
      const deadline = Date.now() + 60_000;
      while (Date.now() < deadline) {
        const list = (await cia.adminGet('/cia/rps')).body?.rps ?? [];
        const mine = list.find((e) => e.origin === origin);
        if (mine?.status === 'pending') await cia.adminPost(`/cia/rps/${mine.arid}/approve`);
        const info = (await c.get('/api/mode3/rp_info')).body;
        if (info?.status === 'approved' && info?.active) return;
        await new Promise((r) => setTimeout(r, 200));
      }
      throw new Error(`RP 등록 승인·활성화 실패(${origin})\n${c.log()}`);
    };

    let rp = null;
    let rpChild = null;
    // RP 자식은 restartRp() 가 같은 등록 파일·오리진으로 다시 띄운다(이미 배포된 팩토리를 물고 뜨는 경로 시험용).
    let rpSpawn = null;
    if (withRp) {
      // 첫 RP 의 파일 이름(mode3_rp_registration.json·mode3_rp_logins.jsonl·rp.log)은 지금과 같다(tag 'rp').
      rpSpawn = rpSpawnFor({ port: rpPort, origin: rpOrigin, tag: 'rp', env: rpEnv });
      rpChild = await spawnServer('mode3_rp.js', rpSpawn);
      children.push(rpChild);
      rp = client(rpOrigin, rpSpawn.logFile);
      await approveAndWait(rp, rpOrigin);
    }
    // extraRps: 첫 RP 다음에 하나씩(승인·팩토리 배포가 겹치지 않게) 띄운다.
    const rps = rp ? [rp] : [];
    for (const e of extraRpSpecs) {
      const sp = rpSpawnFor({ port: e.port, origin: e.origin, tag: `rp${e.index + 1}`, env: { MODE3_RELAYER_INDEX: String(e.index), ...(e.name ? { MODE3_RP_NAME: e.name } : {}), ...(e.env ?? {}) } });
      const ch = await spawnServer('mode3_rp.js', sp);
      children.push(ch);
      const c = client(e.origin, sp.logFile);
      c.name = e.name ?? null;
      await approveAndWait(c, e.origin);
      rps.push(c);
    }

    // 거울 릴레이(V10 Task 9): 격리 CIA 는 릴레이 주기가 꺼져 있어(CIA_MIRROR_HEARTBEAT_BLOCKS=0) 거울은 /cia/admin/relay 로만
    // 오른다. 지갑은 새 자격증명 뒤 거울이 내 리프를 실을 때까지 기다리므로(registry_unpublished 폴링), 그 사이 릴레이를 대신
    // 눌러 주는 펌프가 필요하다 — 거울이 캐노니컬보다 뒤처졌을 때만 누른다(따라잡은 거울에 force 릴레이를 하면 캐노니컬
    // 하트비트가 하나 더 오른다).
    // 캐노니컬은 등록부 체인, 거울은 응용 체인에서 각자 읽는다(2026-10-03 — 전에는 거울 provider 하나로 둘 다 읽어 두 체인에서 틀렸다).
    const canonC = new ethers.Contract(cia.logAddress, MODE3_ROOTS_ABI, cia.revProvider);
    const relay = async () => {
      const r = await cia.adminPost('/cia/admin/relay', {});
      if (r.status !== 200) throw new Error(`relay 실패(${r.status}): ${JSON.stringify(r.body)}`);
      return r.body;
    };
    const relayIfBehind = async () => { if ((await canonC.epoch()) > (await cia.mirrorContract.epoch())) await relay(); };
    /** p(진행 중인 요청의 promise)가 끝날 때까지 거울이 뒤처지면 릴레이한다. 시작 전에 한 번 맞춰 둔다. */
    const withRelay = async (fn) => {
      await relayIfBehind();
      let done = false;
      const pump = (async () => { while (!done) { try { await relayIfBehind(); } catch { /* 다음 바퀴 */ } await new Promise((r) => setTimeout(r, 400)); } })();
      try { return await fn(); } finally { done = true; await pump; }
    };
    // 브라우저 각본(tour·browser)은 로그인이 페이지 안에서 일어나 withRelay 로 감쌀 수 없다 — 운영의 거울 하트비트 자리를 대신해
    // 거울이 뒤처지면 0.5초 안에 릴레이한다. 뒤처졌을 때만 누르므로 블록을 스스로 계속 만들지는 않는다.
    let autoTimer = null, autoBusy = false, autoPaused = false;
    if (autoRelay) {
      autoTimer = setInterval(async () => {
        if (autoBusy || autoPaused) return;
        autoBusy = true;
        try { await relayIfBehind(); } catch { /* 다음 틱 */ } finally { autoBusy = false; }
      }, 500);
    }

    return {
      cia, wallet, rp, rps, dir, walletStateFile, userMode, relay, relayIfBehind, withRelay,
      /** 자동 릴레이를 멈추거나(true) 다시 돌린다(false) — 거울이 뒤처진 동안을 만든다(2026-12-15 후속 G1). */
      pauseAutoRelay(paused) { autoPaused = Boolean(paused); },
      oidc: cia.oidc,   // oidc 옵션으로 띄웠으면 발급자 스텁(mint·stop), 아니면 null
      ciaUiBase,   // 지갑이 쓰는 IdP 주소(ciaHost)
      rpOriginForWallet: rpOrigin,   // rp:false 여도 지갑에는 이 값을 CORS 오리진으로 넘겼다
      /** 지갑 자식만 죽이고 같은 상태 파일·env 로 다시 띄운다. 메모리(세션 witness·증명 캐시)만 사라진다. */
      async restartWallet(extraEnv = {}) {   // extraEnv 는 restartRp 처럼 누적된다(2026-10-21)
        await stopChild(walletChild);
        children.splice(children.indexOf(walletChild), 1);
        walletSpawn = { ...walletSpawn, env: { ...walletSpawn.env, ...extraEnv } };
        walletChild = await spawnServer(walletScript, walletSpawn);
        children.push(walletChild);
      },
      /**
       * RP 자식만 죽이고 같은 등록 파일·같은 공개 오리진으로 다시 띄운다(env 는 extraEnv 로 덮는다).
       * 메모리(챌린지·세션·logins 배열)만 사라진다 — 등록·팩토리·AttrGate 는 파일에 있어 그대로 물고 뜬다.
       * 팩토리 배포 뒤 env 만 바꿔 재기동하는 상황(2026-09-23 점검 D-I2)을 시험한다.
       * 기본으로 rp_info.active 까지 기다린다. 일부러 활성화에 실패시키는 시험(예: 팩토리가 아닌 주소를
       * MODE3_RP_FACTORY_ADDRESS 로 주기)에서는 waitActive:false 로 끈다.
       * **extraEnv 는 이전 재기동의 env 위에 누적된다** — 한 번 넣은 값은 뒤의 재기동에도 그대로 남는다.
       * 잘못된 팩토리 주소 등을 넣은 케이스 뒤에 정상 케이스를 두지 말 것(원인 불명의 503 factory_constants_unavailable
       * 로 깨진다). 꼭 필요하면 그 값을 되돌리는 extraEnv 를 명시적으로 다시 넘긴다(2026-09-23 최종 리뷰 M6).
       */
      async restartRp(extraEnv = {}, { waitActive = true } = {}) {
        if (!rpChild) throw new Error('restartRp: rp:false 로 띄운 스택이다');
        await stopChild(rpChild);
        children.splice(children.indexOf(rpChild), 1);
        rpSpawn = { ...rpSpawn, env: { ...rpSpawn.env, ...extraEnv } };
        rpChild = await spawnServer('mode3_rp.js', rpSpawn);
        children.push(rpChild);
        if (!waitActive) return;
        const deadline = Date.now() + 60_000;
        while (Date.now() < deadline) {
          if ((await rp.get('/api/mode3/rp_info')).body?.active) return;
          await new Promise((r) => setTimeout(r, 200));
        }
        throw new Error(`restartRp: 재기동한 RP 가 활성화되지 않았다\n${rp.log()}`);
      },
      async stop() {
        if (autoTimer) clearInterval(autoTimer);
        while (autoBusy) await new Promise((r) => setTimeout(r, 50));
        for (const c of children.reverse()) await stopChild(c);
        await cia.stop();
        fs.rmSync(dir, { recursive: true, force: true });
      },
    };
  } catch (e) {
    for (const c of children.reverse()) await stopChild(c);
    await cia.stop();
    fs.rmSync(dir, { recursive: true, force: true });
    throw e;
  }
}
