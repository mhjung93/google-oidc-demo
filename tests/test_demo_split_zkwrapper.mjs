// scripts/demo_split_start.sh 의 WALLET_MODE=zkwrapper 정적 검사(2026-11-20 계획 zkwrapper Task 7). 분리 데모는 실제 VM·ssh 로만 돌아서 스크립트를 실행하지 않고 줄을 읽어 확인한다.
// 실행은 "래퍼 사전 검사가 내림·ssh 보다 먼저" 단언이 통과했을 때만, 그 사전 검사에서 끝나는 경우로 한정한다(라이브 데모를 건드리지 않는다).
//   node tests/test_demo_split_zkwrapper.mjs   (unit)
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

const SCRIPT = new URL('../scripts/demo_split_start.sh', import.meta.url).pathname;
const src = fs.readFileSync(SCRIPT, 'utf8');
const lines = src.split('\n');
let fails = 0;
function t(name, fn) { try { fn(); console.log('ok   -', name); } catch (e) { fails++; console.log('FAIL -', name, '\n      ', e.message); } }
const idx = (re, from = 0) => lines.findIndex((l, i) => i >= from && re.test(l));
/** i 번째 줄을 감싼 가장 가까운 ZW 분기 — 'then'(ZW=1 쪽) / 'else'(ZW≠1 쪽) / null. 한 줄 짜리 "[ \"$ZW\" = 1 ] || …" 도 'else' 로 본다. */
function zwBranch(i) {
  if (/\[ "\$ZW" = 1 \] \|\|/.test(lines[i]) || /\[ "\$ZW" != 1 \] &&/.test(lines[i])) return 'else';
  if (/\[ "\$ZW" = 1 \] &&/.test(lines[i])) return 'then';
  let depth = 0;
  for (let k = i - 1; k >= 0; k--) {
    const l = lines[k].trim();
    if (/^fi\b/.test(l)) depth++;
    else if (/^if\b.*; then$/.test(l)) { if (depth === 0) return /^if \[ "\$ZW" = 1 \]; then$/.test(l) ? 'then' : /^if \[ "\$ZW" != 1 \]; then$/.test(l) ? 'else' : null; depth--; }
    // if [ "$ZW" = 1 ] … elif …: elif 갈래는 ZW 가 아닌 쪽이다(2026-11-21)
    else if (depth === 0 && /^elif\b.*; then$/.test(l)) { for (let m = k - 1, d = 0; m >= 0; m--) { const x = lines[m].trim(); if (/^fi\b/.test(x)) d++; else if (/^if\b.*; then$/.test(x)) { if (d === 0) return /^if \[ "\$ZW" = 1 \]; then$/.test(x) ? 'else' : null; d--; } } return null; }
    else if (depth === 0 && l === 'else') { for (let m = k - 1, d = 0; m >= 0; m--) { const x = lines[m].trim(); if (/^fi\b/.test(x)) d++; else if (/^if\b.*; then$/.test(x)) { if (d === 0) return /^if \[ "\$ZW" = 1 \]; then$/.test(x) ? 'else' : null; d--; } } return null; }
  }
  return null;
}
const sh = (script, env = {}) => spawnSync('bash', ['-c', script], { encoding: 'utf8', env: { PATH: process.env.PATH, ...env } }).stdout.trim();

t('bash -n 문법', () => { const r = spawnSync('bash', ['-n', SCRIPT], { encoding: 'utf8' }); assert.equal(r.status, 0, r.stderr); });
t('zkwrapper 는 passkey-web 의 화면·인증서·hosts 규칙에 ZW 표시를 더한 모드다 — case 줄보다 먼저 바꾼다', () => {
  const m = idx(/^ZW=0; \[ "\$WALLET_MODE" = zkwrapper \] && \{ ZW=1; WALLET_MODE=passkey-web; \}/), c = idx(/^case "\$WALLET_MODE" in/);
  assert.ok(m >= 0, '모드 바꾸기 줄 없음'); assert.ok(m < c, 'case 줄보다 먼저여야 한다');
  assert.equal(sh(`WALLET_MODE=zkwrapper; ${lines[m]}; echo "$ZW $WALLET_MODE"`), '1 passkey-web');
  assert.equal(sh(`WALLET_MODE=passkey-web; ${lines[m]}; echo "$ZW $WALLET_MODE"`), '0 passkey-web');
});
t('일반 OIDC(비교용)는 zkwrapper 에서 늘 끈다 — zkWrapper 에는 /oidc 가 없다', () => {
  const l = idx(/^\[ "\$ZW" = 1 \] && PLAIN_OIDC=0/), p = idx(/^PLAIN_OIDC="\$\{PLAIN_OIDC:-/); assert.ok(l > p, 'PLAIN_OIDC 기본값 뒤에 있어야 한다');
});
t('IdP VM 에 cia.js 를 띄우지 않는다(열쇠 확인·역할 파일·기동 모두 ZW≠1 쪽)', () => {
  const starts = lines.map((l, i) => [l, i]).filter(([l]) => /on "\$IDP" "cd ~\/zkd-demo && \{ CIA_STATE_FILE=|start_remote "\$IDP" cia\.js|put_env "\$IDP"/.test(l));
  assert.ok(starts.length >= 3, `IdP 기동 관련 줄 ${starts.length}개`);
  for (const [l, i] of starts) assert.equal(zwBranch(i), 'else', `${i + 1}: ${l.trim().slice(0, 90)}`);
});
t('zkWrapper 는 이 PC 에서 mode3_zkwrapper.js 로 뜬다 — 전용 클라이언트 ID·서비스 ID 거부 목록·브라우저용 체인 주소·전용 상태 폴더', () => {
  const i = idx(/node mode3_zkwrapper\.js/); assert.ok(i >= 0, '기동 줄 없음');
  const head = [...lines.slice(0, i)].reverse().find((l) => /^(if|elif) .*; then$/.test(l.trim()));
  assert.equal(head?.trim(), 'elif [ "$WALLET_MODE" = passkey-web ] && [ "$ZW" = 1 ]; then', '기동 줄은 zkwrapper 분기 안에 있어야 한다');
  const blk = lines.slice(Math.max(0, i - 8), i + 1).join('\n');
  for (const s of ['MODE3_OIDC_CLIENT_ID="$ZKWRAPPER_GOOGLE_CLIENT_ID"', 'MODE3_RP_GOOGLE_CLIENT_ID_DENY="$ZW_DENY"', 'MODE3_OIDC_REDIRECT_URI="$GOOGLE_RELAY"', 'CIA_PUBLIC_URL="$WALLET_ORIGIN"',
    'MODE3_CHAIN_RPC_BROWSER="http://127.0.0.1:$APP_PORT"', 'MODE3_REV_RPC_BROWSER="http://127.0.0.1:$REV_PORT"', 'CIA_STATE_FILE="$ZW_DIR/cia_state.json"', 'CIA_KEYS_FILE="$ZW_DIR/cia_keys.json"',
    'MODE3_ZKWRAPPER_PORT=$USER_PORT', 'MODE3_BIND_HOST=0.0.0.0', 'MODE3_TLS_CERT="$TLS_OUT/zkwrapper.crt"', 'DOTENV_CONFIG_PATH="$LOGS/empty.env"']) assert.ok(blk.includes(s), s);
  assert.equal(sh(`ZW=1; ${lines[idx(/^ZW_DIR=/)].replace(/\s#\s.*$/, '')}; echo "$ZW_DIR"`), '.local/zkwrapper', '라이브 IdP 의 cia_keys.json(저장소 루트)과 섞이지 않는 폴더');
});
t('서비스는 발급자를 zkWrapper 로 안다 — 서버끼리는 이 PC 의 IP, 브라우저는 지갑 오리진, 지갑 종류 zkwrapper', () => {
  const d = idx(/^CIA_SRV=/); assert.ok(d >= 0, 'CIA_SRV 정의 없음');
  assert.equal(sh(`SCHEME=https IDP=10.0.0.10 IDP_PORT=4100 HOST=10.0.0.128 USER_PORT=5100 ZW=1; ${lines[d]}; echo "$CIA_SRV"`), 'https://10.0.0.128:5100');
  assert.equal(sh(`SCHEME=https IDP=10.0.0.10 IDP_PORT=4100 HOST=10.0.0.128 USER_PORT=5100 ZW=0; ${lines[d]}; echo "$CIA_SRV"`), 'https://10.0.0.10:4100');
  assert.equal((src.match(/"MODE3_CIA_URL=\$CIA_SRV"/g) ?? []).length, 2, '두 서비스 모두');
  const u = idx(/^\[ "\$ZW" = 1 \] && IDP_UI="\$WALLET_ORIGIN"/); assert.ok(u > idx(/^  RP1_UI="https:\/\/zkone/), '이름 주소를 정한 뒤 IdP 화면 주소를 지갑 오리진으로');
  const k = idx(/^WALLET_KIND_OUT=/); assert.ok(k >= 0 && /MODE3_WALLET_KIND=\$WALLET_KIND_OUT/.test(src), '지갑 종류 전달 없음');
  assert.equal(sh(`WALLET_MODE=passkey-web ZW=1; ${lines[k].replace(/\s#\s.*$/, '')}; echo "$WALLET_KIND_OUT"`), 'zkwrapper'); assert.equal(sh(`WALLET_MODE=passkey-web ZW=0; ${lines[k].replace(/\s#\s.*$/, '')}; echo "$WALLET_KIND_OUT"`), 'passkey-web');
  for (const re of [/rps_json\(\) \{ curl[^\n]*"\$CIA_SRV\/cia\/rps"/, /-X POST -H "\$HDR" "\$CIA_SRV\/cia\/rps\/\$arid\/approve"/]) assert.match(src, re);
});
t('zkWrapper 인증서는 따로 — zkwrapper 이름·127.0.0.1·이 PC 의 IP(서비스 VM 이 부른다). 지갑 인증서 줄은 그대로', () => {
  const l = lines.find((x) => /zkd_issue_cert[^\n]* zkwrapper zkwrapper\.zkd\.test/.test(x)); assert.ok(l, '발급 줄 없음');
  assert.match(l, /zkwrapper zkwrapper\.zkd\.test 127\.0\.0\.1 "\$HOST"/);
  assert.match(src, /zkd_issue_cert "\$ZKD_CA_DIR" "\$TLS_OUT" wallet wallet\.zkd\.test 127\.0\.0\.1 \\\n/);
});
t('정지 — 5100 의 zkWrapper 도 passkey-web(·zkwrapper) 일 때 내린다', () => {
  assert.match(src, /passkey-web \] && STOP_EXTRA="5100:mode3_user_static\.js 5100:mode3_zkwrapper\.js"/);
});
const zwBlocked = lines.map((l, i) => [l, i]).filter(([l]) => /BLOCKED/.test(l) && /ZKWRAPPER_GOOGLE_CLIENT_ID/.test(l)).map(([, i]) => i);
// 맨 앞에서 실행되는 첫 내림·ssh — 함수 정의 안의 줄(들여 쓴 on …)은 부를 때만 돈다
const firstStop = lines.findIndex((l) => /^stop_remote; stop_local/.test(l)), firstOn = lines.findIndex((l) => /^on "\$/.test(l));
let orderOk = false;
t('사전 검사 — 래퍼 전용 클라이언트 ID 가 없거나 서비스의 것과 같으면 BLOCKED(값은 출력하지 않는다), 내림·ssh 보다 먼저', () => {
  assert.equal(zwBlocked.length, 2, `BLOCKED 줄 ${zwBlocked.length}개`);
  for (const i of zwBlocked) { assert.ok(i < firstStop && i < firstOn, `${i + 1} 이 내림(${firstStop + 1})·ssh(${firstOn + 1}) 보다 뒤`); assert.match(lines[i], /exit 1/); assert.doesNotMatch(lines[i], /echo[^;]*\$ZKWRAPPER_GOOGLE_CLIENT_ID/); }
  orderOk = true;
});
if (!orderOk) console.log('SKIP - 순서 단언이 실패해 스크립트를 실행하지 않는다(라이브 데모 보호)');
else {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dsz-'));
  // 방어용 env — 라이브 VM 에 닿지 않게 문서용 주소(192.0.2.0/24)와 없는 ssh 사용자. .env 를 읽지 않게 cwd 는 빈 폴더가 아니라 저장소지만 스크립트가 cd 한다 — 클라이언트 ID 는 env 로만 준다.
  const baseEnv = { PATH: process.env.PATH, HOME: process.env.HOME, DEMO_LOG_DIR: path.join(tmp, 'logs'), SPLIT_SSH_USER: 'nobody', WALLET_MODE: 'zkwrapper',
    SPLIT_HOST_IP: '192.0.2.1', SPLIT_IDP_IP: '192.0.2.10', SPLIT_RP1_IP: '192.0.2.11', SPLIT_RP2_IP: '192.0.2.12', ZKD_CA_DIR: path.join(tmp, 'noca'), SPLIT_DOTENV: path.join(tmp, 'none.env') };   // 2026-12-21: 래퍼의 ID 셋은 .env 에서도 읽는다 — 시험은 이 저장소의 .env 가 아니라 없는 파일을 가리킨다
  const run = (env) => spawnSync('bash', [SCRIPT], { encoding: 'utf8', env: { ...baseEnv, ...env }, timeout: 20000, cwd: tmp });
  t('실행 — ZKWRAPPER_GOOGLE_CLIENT_ID 가 없으면 BLOCKED, 종료 1, SPLIT_START 없음', () => {
    const r = run({}); assert.equal(r.status, 1, r.stdout + r.stderr); assert.match(r.stdout, /BLOCKED[^\n]*ZKWRAPPER_GOOGLE_CLIENT_ID/); assert.doesNotMatch(r.stdout, /SPLIT_START|stop /);
  });
  t('실행 — 서비스와 같은 클라이언트 ID 면 BLOCKED, 값은 출력하지 않는다', () => {
    const r = run({ ZKWRAPPER_GOOGLE_CLIENT_ID: 'same-client-123', RP2_GOOGLE_CLIENT_ID: 'same-client-123' });
    assert.equal(r.status, 1, r.stdout + r.stderr); assert.match(r.stdout, /BLOCKED[^\n]*ZKWRAPPER_GOOGLE_CLIENT_ID/); assert.doesNotMatch(r.stdout + r.stderr, /same-client-123/); assert.doesNotMatch(r.stdout, /SPLIT_START/);
  });
  t('실행 — 셸의 MODE3_OIDC_CLIENT_ID(서비스에 공유로 가는 ID)와 같아도 BLOCKED(최종 검토 I-2 b)', () => {
    const r = run({ ZKWRAPPER_GOOGLE_CLIENT_ID: 'shared-777', MODE3_OIDC_CLIENT_ID: 'shared-777' });
    assert.equal(r.status, 1, r.stdout + r.stderr); assert.match(r.stdout, /BLOCKED[^\n]*ZKWRAPPER_GOOGLE_CLIENT_ID/); assert.doesNotMatch(r.stdout + r.stderr, /shared-777/);
  });
  t('실행 — 전용 ID 가 있으면 래퍼 검사를 지나 다음 사전 검사(데모 CA)에서 멈춘다', () => {
    const r = run({ ZKWRAPPER_GOOGLE_CLIENT_ID: 'wrap-client-1', RP1_GOOGLE_CLIENT_ID: 'svc-1', RP2_GOOGLE_CLIENT_ID: 'svc-2' });
    assert.equal(r.status, 1, r.stdout + r.stderr); assert.match(r.stdout, /BLOCKED: 먼저 bash scripts\/zkd_tls_setup\.sh/); assert.doesNotMatch(r.stdout + r.stderr, /wrap-client-1|svc-1|svc-2/);
  });
  // 2026-12-21(사용자 요청 — 매번 입력하지 않게): 셸에 없는 ID 는 .env(여기서는 SPLIT_DOTENV 가 가리키는 임시 파일)의 같은 이름 줄에서 읽는다. 셸의 값이 먼저다
  const dot = (body) => { const f = path.join(tmp, `d${Math.random().toString(36).slice(2)}.env`); fs.writeFileSync(f, body); return f; };
  t('실행 — 셸에 ID 가 없어도 .env 에 셋이 있으면 래퍼 검사를 지나 다음 사전 검사(데모 CA)에서 멈춘다, 값은 출력하지 않는다', () => {
    const r = run({ SPLIT_DOTENV: dot('OTHER=1\nZKWRAPPER_GOOGLE_CLIENT_ID=env-wrap-1\nRP1_GOOGLE_CLIENT_ID="env-svc-1"\r\nRP2_GOOGLE_CLIENT_ID=env-svc-2\n') });
    assert.equal(r.status, 1, r.stdout + r.stderr); assert.match(r.stdout, /BLOCKED: 먼저 bash scripts\/zkd_tls_setup\.sh/); assert.doesNotMatch(r.stdout, /BLOCKED[^\n]*ZKWRAPPER_GOOGLE_CLIENT_ID/); assert.doesNotMatch(r.stdout + r.stderr, /env-wrap-1|env-svc-1|env-svc-2/);
  });
  t('실행 — .env 의 서비스 ID 도 래퍼 ID 와 대조한다: 같으면 BLOCKED', () => {
    const r = run({ SPLIT_DOTENV: dot('ZKWRAPPER_GOOGLE_CLIENT_ID=env-same-9\nRP1_GOOGLE_CLIENT_ID=env-svc-1\nRP2_GOOGLE_CLIENT_ID=env-same-9\n') });
    assert.equal(r.status, 1, r.stdout + r.stderr); assert.match(r.stdout, /BLOCKED[^\n]*ZKWRAPPER_GOOGLE_CLIENT_ID 가 서비스/); assert.doesNotMatch(r.stdout + r.stderr, /env-same-9|env-svc-1/);
  });
  t('실행 — 셸의 값이 .env 보다 먼저다', () => {
    const r = run({ ZKWRAPPER_GOOGLE_CLIENT_ID: 'shell-wrap-2', SPLIT_DOTENV: dot('ZKWRAPPER_GOOGLE_CLIENT_ID=env-same-9\nRP1_GOOGLE_CLIENT_ID=env-same-9\nRP2_GOOGLE_CLIENT_ID=env-svc-2\n') });
    assert.equal(r.status, 1, r.stdout + r.stderr); assert.match(r.stdout, /BLOCKED: 먼저 bash scripts\/zkd_tls_setup\.sh/); assert.doesNotMatch(r.stdout + r.stderr, /shell-wrap-2|env-same-9|env-svc-2/);
  });
  fs.rmSync(tmp, { recursive: true, force: true });
}
// 최종 검토 M-4(2026-11-21): zkwrapper 모드는 IdP VM 을 쓰지 않는다 — 그 VM 에 닿는 줄(ssh·인증서·상태 백업·동기화·주소 확인)은 모두 ZW 가 아닐 때만 돈다.
t('zkwrapper 모드는 IdP VM 에 닿지 않는다 — "$IDP" 를 부르는 줄은 모두 ZW 가 아닌 갈래(또는 같은 줄의 [ "$ZW" = 1 ] || )에 있다', () => {
  const touch = lines.map((l, i) => [l, i]).filter(([l]) => !/^\s*#/.test(l) && /(on|deploy_tls) "\$IDP"|"\$IDP" "\$RP1"|"\$IDP=idp\.zkd\.test"|idp idp\.zkd\.test|"\$U@\$IDP"/.test(l));
  assert.ok(touch.length >= 6, `찾은 줄이 너무 적다: ${touch.length}`);
  // IdP 터널(if [ "$SPLIT_IDP_TUNNEL" != 0 ])은 passkey-web 이 0 으로 끈다 — zkwrapper 는 passkey-web 으로 바뀐 뒤라 그 갈래에 들어가지 않는다
  const inTunnel = (i) => { for (let k = i - 1; k >= 0; k--) { const x = lines[k].trim(); if (/^fi\b/.test(x)) return false; if (/^if\b.*; then$/.test(x)) return x === 'if [ "$SPLIT_IDP_TUNNEL" != 0 ]; then'; } return false; };
  const off = idx(/SCHEME=https; SPLIT_IDP_TUNNEL=0;/), zw = idx(/^ZW=0; \[ "\$WALLET_MODE" = zkwrapper \]/); assert.ok(off > zw && zw >= 0, 'zkwrapper 를 passkey-web 으로 바꾼 뒤에 터널을 끈다');
  for (const [l, i] of touch) if (!inTunnel(i)) assert.equal(zwBranch(i), 'else', `${i + 1}: ${l.trim().slice(0, 100)}`);
});
t('zkwrapper 모드의 안내문은 /user(래퍼에서는 403)를 가리키지 않는다', () => {
  const bad = lines.map((l, i) => [l, i]).filter(([l]) => /^\s*echo .*\/user\b/.test(l) && !/\/user\/config/.test(l));
  for (const [l, i] of bad) assert.equal(zwBranch(i), 'else', `${i + 1}: ${l.trim().slice(0, 100)}`);
  const pend = idx(/echo "RP 등록 \$N 건 — 인증서 대기/); assert.ok(pend >= 0); assert.ok(lines[pend].includes('$IDP_PAGE/rp'), '운영자 화면은 사람이 여는 주소(IDP_PAGE — zkwrapper 면 zkWrapper 서버)로');
});
// 2026-12-07(스펙 no-rcl): 세션 폐기 게시가 없어져 cia.js 가 CIA_REVOKE_PUBLISH_AFTER_BLOCKS 를 읽지 않는다(주면 무시한다는 경고만) — 어느 방식에도 넘기지 않는다
t('폐기 게시 간격(CIA_REVOKE_PUBLISH_AFTER_BLOCKS)을 zkWrapper·IdP 어디에도 넘기지 않는다(2026-12-07 RCL 제거)', () => {
  const used = lines.map((l, i) => [l, i]).filter(([l]) => !/^\s*#/.test(l) && /REVOKE_PUBLISH_AFTER/.test(l));
  assert.deepEqual(used.map(([, i]) => i + 1), [], '주석이 아닌 줄에 남았다');
});
// 2026-12-07(스펙 no-rcl §11): 이 브랜치는 zkIdP(래퍼) 방식만 맞췄다 — 다른 방식은 막지 않고 맨 앞에서 한 줄 경고한다
t('zkwrapper 가 아닌 방식이면 내림·ssh 보다 먼저 한 줄 경고(막지는 않는다), zkwrapper 면 조용하다', () => {
  const w = idx(/^\[ "\$ZW" = 1 \] \|\| echo "경고: 이 브랜치\(RCL 제거\)/); assert.ok(w >= 0, '경고 줄 없음');
  assert.ok(w > idx(/^if \[ "\$\{1:-\}" = "stop" \]/) && w < firstStop && w < firstOn, `순서: ${w + 1}`); assert.doesNotMatch(lines[w], /exit/);
  assert.match(sh(`ZW=0 WALLET_MODE=web; ${lines[w]}`), /zkIdP 방식\(WALLET_MODE=zkwrapper\)만 맞춰져 있다 — 다른 방식\(web\)/);
  assert.equal(sh(`ZW=1 WALLET_MODE=passkey-web; ${lines[w]}`), '');
});
// 2026-11-21(실제 기동 셀프 피드백): zkwrapper 로 띄웠더니 "공유 ID 를 IdP 에 넘긴다"·"zkIdP 패스키 가입: on" 이 찍혔다 — IdP 가 없는 모드다.
// 공유 ID 는 전용 ID 가 없는 서비스로만 간다. 그 구간(oidc_client_id ~ 패스키 가입 줄)을 잘라 가짜 .env 가 있는 임시 폴더에서 돌린다.
t('zkwrapper 모드의 Google 안내 — IdP 를 말하지 않고, 공유 ID 경고는 그것을 받는 서비스 이름을 댄다', () => {
  const a = idx(/^oidc_client_id\(\) \{/), b = idx(/zkIdP 패스키 가입\(Google 이메일\)/);
  assert.ok(a >= 0 && b > a, '구간을 못 찾았다');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'zw-oidc-'));
  try {
    fs.writeFileSync(path.join(dir, '.env'), 'GOOGLE_CLIENT_ID=test-shared-id\n');
    const body = lines.slice(a, b + 1).join('\n');
    const run = (env) => spawnSync('bash', ['-c', body], { cwd: dir, encoding: 'utf8', env: { PATH: process.env.PATH, USER_PORT: '5100', WALLET_MODE: 'passkey-web', ...env } }).stdout;
    const zw = run({ ZW: '1', ZKLOGIN_PROOF: '1' });
    assert.equal(/IdP 에 넘긴다|zkIdP 패스키 가입|OIDC\(Google\)/.test(zw), false, zw);
    assert.match(zw, /서비스\(zkONE·zkTWO\)에 넘긴다/, zw);
    assert.match(run({ ZW: '1', RP2_GOOGLE_CLIENT_ID: 'rp2-id' }), /서비스\(zkONE\)에 넘긴다/);
    assert.equal(/공유 클라이언트 ID/.test(run({ ZW: '1', RP1_GOOGLE_CLIENT_ID: 'rp1-id', RP2_GOOGLE_CLIENT_ID: 'rp2-id' })), false, '두 서비스 모두 전용 ID 면 공유 ID 를 받는 곳이 없다');
    assert.equal(/test-shared-id/.test(zw), false, '값은 출력하지 않는다');
    assert.equal(/\.env 의 GOOGLE_CLIENT_ID/.test(run({ ZW: '1', MODE3_OIDC_CLIENT_ID: 'shell-id' })), false, '셸이 ID 를 주면 .env 를 쓰지 않는다');
    const plain = run({ ZW: '0' });
    assert.match(plain, /OIDC\(Google\): on/); assert.match(plain, /IdP 에 넘긴다/); assert.match(plain, /zkIdP 패스키 가입\(Google 이메일\): off/, '공유 ID 하나뿐이면 서비스와 같은 ID 라 패스키 가입은 꺼진다(C2, 2026-11-22)');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
// C2(2026-11-22): 보통 passkey-web 에서도 zkIdP 가 서비스와 같은 Google ID 로 패스키 가입을 열면 악의적 서비스가 피해자 Google 계정의 zkIdP 계정을 선점한다.
// 스크립트는 서비스가 받는 ID 목록을 zkIdP 에 넘기고(MODE3_RP_GOOGLE_CLIENT_ID_DENY — cia.js 가 그 ID 면 가입을 닫는다), 안내 줄도 그 판단과 같게 찍는다.
t('보통 passkey-web: 서비스 ID 목록을 zkIdP 에 넘기고, 같은 ID 면 패스키 가입 off 와 이유를 찍는다 — 값은 출력하지 않는다', () => {
  const a = idx(/^oidc_client_id\(\) \{/), b = idx(/zkIdP 패스키 가입\(Google 이메일\)/);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'zw-oidc-'));
  try {
    fs.writeFileSync(path.join(dir, '.env'), 'GOOGLE_CLIENT_ID=test-shared-id\n');
    const body = lines.slice(a, b + 1).join('\n');
    const run = (env) => { const r = spawnSync('bash', ['-c', `${body}\necho "@@DENY=$IDP_DENY_LINE"`], { cwd: dir, encoding: 'utf8', env: { PATH: process.env.PATH, USER_PORT: '5100', WALLET_MODE: 'passkey-web', ZW: '0', ...env } }).stdout; const [out, deny] = r.split('@@DENY='); return { out, deny: deny.trim() }; };
    let r = run({});
    assert.match(r.out, /zkIdP 패스키 가입\(Google 이메일\): off \(서비스와 같은 Google 클라이언트 ID/, r.out);
    assert.equal(r.deny, 'MODE3_RP_GOOGLE_CLIENT_ID_DENY=test-shared-id');
    assert.equal(/test-shared-id/.test(r.out), false, '값은 출력하지 않는다');
    r = run({ RP1_GOOGLE_CLIENT_ID: 'rp1-id', RP2_GOOGLE_CLIENT_ID: 'rp2-id' });
    assert.match(r.out, /zkIdP 패스키 가입\(Google 이메일\): on/, '두 서비스가 전용 ID 면 zkIdP 의 공유 ID 는 서비스와 겹치지 않는다');
    assert.equal(r.deny, 'MODE3_RP_GOOGLE_CLIENT_ID_DENY=rp1-id,rp2-id');
    r = run({ RP2_GOOGLE_CLIENT_ID: 'rp2-id' });
    assert.match(r.out, /: off \(서비스와 같은/, 'zkONE 이 zkIdP 와 같은 공유 ID 를 받는다');
    assert.equal(r.deny, 'MODE3_RP_GOOGLE_CLIENT_ID_DENY=rp2-id,test-shared-id');
    r = run({ ZW: '1', ZKLOGIN_PROOF: '1' });
    assert.equal(r.deny, '', 'zkwrapper 에는 IdP 가 없다 — 이 줄을 만들지 않는다');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

// 2026-11-22(11-18 리뷰 3번): 기동 때 VM 시계를 재서 30초(CLOCK_SKEW_WARN_SECONDS)를 넘게 어긋나면 경고한다 — ssh(on)는 가짜로 바꿔 돌린다.
t('VM 시계가 어긋나면 기동 때 경고한다 — 어긋나지 않으면 조용하고, zkwrapper 에는 IdP VM 이 없다', () => {
  const a = idx(/^CLOCK_VMS=\(/), b = idx(/^done; unset _vm_t _here_t _skew CLOCK_VMS/);
  assert.ok(a >= 0 && b > a, '구간을 못 찾았다');
  const body = lines.slice(a, b + 1).join('\n');
  const run = (offsets, env = {}) => spawnSync('bash', ['-c', `on() { case "$1" in ${Object.entries(offsets).map(([h, o]) => `${h}) echo $(( $(date +%s) + (${o}) ));;`).join(' ')} *) return 1;; esac; }\n${body}`],
    { encoding: 'utf8', env: { PATH: process.env.PATH, IDP: 'vm-idp', RP1: 'vm-rp1', RP2: 'vm-rp2', ZW: '0', ...env } }).stdout;
  let out = run({ 'vm-idp': 0, 'vm-rp1': 1, 'vm-rp2': -2 });
  assert.equal(out.trim(), '', out);
  out = run({ 'vm-idp': 0, 'vm-rp1': 400, 'vm-rp2': -90 });
  assert.match(out, /VM vm-rp1 의 시계가 이 PC 와 40[0-9]초 어긋난다/, out); assert.match(out, /VM vm-rp2 의 시계가 이 PC 와 9[0-9]초 어긋난다/, out);
  assert.equal(/vm-idp/.test(out), false, out);
  out = run({ 'vm-rp1': 0, 'vm-rp2': 0 }, { ZW: '1' });
  assert.equal(out.trim(), '', 'zkwrapper 는 IdP VM 을 재지 않는다: ' + out);
  out = run({ 'vm-rp1': 0, 'vm-rp2': 0 });
  assert.match(out, /VM vm-idp 의 시계를 읽지 못했다/, out);
});

// 2026-11-26(피드백 "버튼 딸깍 말고 콘솔에서"): 옛 증명 시연(MODE3_RELAY_DEMO_REVERT)은 없앴다 — 같은 장면은 체인 콘솔(scripts/mode3_console.mjs)로 보인다.
t('서비스 공통 환경변수에 옛 증명 시연 스위치가 없다(2026-11-26 제거)', () => {
  const common = src.match(/\nCOMMON="([^"]*)"/); assert.ok(common, 'COMMON 정의를 찾지 못했다');
  assert.ok(!/RELAY_DEMO_REVERT/.test(src), 'RELAY_DEMO_REVERT 가 남았다'); assert.match(common[1], /^MODE3_CIA_BROWSER_URL=\$IDP_UI$/m);
});
// 2026-11-26(스펙 ppid-account-trace): 추적 기록 등록부·감사자 프로세스 — zkwrapper 에서만, 거울 배포 뒤·서비스 설정 앞에서 올리고, 주소가 서비스(COMMON)와 zkWrapper 서버에 간다
t('추적 기록: 등록부를 올린 뒤 감사자를 띄우고(TRACE=0 이면 안 함·산출물이 없으면 건너뜀) 주소를 서비스·zkWrapper 에 넘긴다; 내릴 때 감사자도 내린다', () => {
  const setup = idx(/node scripts\/mode3_trace_setup\.mjs/), aud = idx(/setsid nohup node mode3_auditors\.js/), common0 = idx(/^COMMON="/), mirror = idx(/응용 체인 거울 배포 실패/);
  assert.ok(mirror >= 0 && setup > mirror && aud > setup && common0 > aud, `순서: ${mirror} ${setup} ${aud} ${common0}`);
  const block = lines.slice(setup - 3, aud + 1).join('\n');
  assert.match(block, /\[ "\$ZW" = 1 \] && \[ "\$\{TRACE:-1\}" != 0 \]/); assert.match(block, /pi_trace_final\.zkey/); assert.match(block, /\|\| true/, '배포 실패가 데모를 멈추면 안 된다');
  const common = src.match(/\nCOMMON="([^"]*)"/); assert.match(common[1], /^MODE3_TRACE_REGISTRY=\$TRACE_REG$/m);
  const zw = lines[idx(/setsid nohup node mode3_zkwrapper\.js/) - 1]; assert.match(zw, /MODE3_TRACE_REGISTRY="\$TRACE_REG" MODE3_AUDITOR_URL=/);
  // 감사자 토큰: 띄울 때 뽑아 감사자와 zkWrapper 두 프로세스의 환경으로만 간다 — 출력·파일·서비스 설정(COMMON)에는 없다
  assert.match(block, /AUDITOR_TOKEN=\$\(node -e "process\.stdout\.write\(require\('crypto'\)\.randomBytes\(32\)/); assert.match(block, /MODE3_AUDITOR_TOKEN="\$AUDITOR_TOKEN"/); assert.match(zw, /MODE3_AUDITOR_TOKEN="\$\{AUDITOR_TOKEN:-\}"/);
  assert.ok(!/AUDITOR_TOKEN/.test(common[1]), '토큰이 서비스 설정에 들어갔다'); assert.ok(!/echo[^\n]*AUDITOR_TOKEN/.test(src), '토큰을 출력한다');
  assert.match(src, /grep -qF -- "mode3_auditors\.js" && kill/); assert.ok(!/cat .*auditor[0-9]\.json/.test(src), '조각 파일을 출력한다');
});

// 2026-12-18(감사자 페이지, 사용자 승인 "감사자별로 해줘"): 감사자는 기본이 수동(AUDITOR_AUTO=1 이면 자동) — zkIdP 서버에 감사자 페이지 비밀번호(기본 auditor, 바꿀 수 있다)를 넘긴다
t('감사자 페이지: 감사자 프로세스는 MODE3_AUDITOR_AUTO="${AUDITOR_AUTO:-0}"(기본 수동), 5100 서버에 MODE3_AUDITOR_PAGE_SECRET(기본 auditor) — 머리말 사용법에 두 변수, 비밀번호를 출력하지 않는다', () => {
  const aud = idx(/setsid nohup node mode3_auditors\.js/);
  assert.match(lines[aud - 1], /MODE3_AUDITOR_AUTO="\$\{AUDITOR_AUTO:-0\}"/, '감사자 프로세스의 방식');
  const def = idx(/^AUDITOR_PAGE="\$\{MODE3_AUDITOR_PAGE_SECRET:-auditor\}"/), admin = idx(/^ADMIN="\$\{CIA_ADMIN_SECRET:-idp\}"/);
  assert.ok(def > admin && admin >= 0, `정의 순서: ADMIN ${admin + 1} < AUDITOR_PAGE ${def + 1}`);
  const defLine = lines[def].replace(/\s+#.*$/, '');   // 줄 끝 주석을 떼야 뒤에 붙인 echo 가 산다
  assert.equal(sh(`${defLine}; echo "$AUDITOR_PAGE"`), 'auditor'); assert.equal(sh(`MODE3_AUDITOR_PAGE_SECRET=x1; ${defLine}; echo "$AUDITOR_PAGE"`), 'x1');
  const zw = idx(/setsid nohup node mode3_zkwrapper\.js/), block = lines.slice(zw - 8, zw + 1).join('\n');
  assert.match(block, /CIA_ADMIN_SECRET="\$ADMIN"[^\n]*MODE3_AUDITOR_PAGE_SECRET="\$AUDITOR_PAGE"/, '5100 서버에 감사자 페이지 비밀번호');
  const common = src.match(/\nCOMMON="([^"]*)"/); assert.ok(!/AUDITOR_PAGE/.test(common[1]), '감사자 비밀번호가 서비스 설정에 들어갔다');
  assert.ok(!/(echo|printf)[^\n]*AUDITOR_PAGE/.test(src), '감사자 페이지 비밀번호를 출력한다');
  const head = lines.slice(0, idx(/^set -u$/)).join('\n');
  assert.match(head, /^#\s+AUDITOR_AUTO=1 [^\n]*bash scripts\/demo_split_start\.sh/m, '머리말에 AUDITOR_AUTO'); assert.match(head, /^#\s+MODE3_AUDITOR_PAGE_SECRET=[^\n]*bash scripts\/demo_split_start\.sh/m, '머리말에 MODE3_AUDITOR_PAGE_SECRET');
});
// 2026-12-21(사용자 결정 T7 — "감사자 3 꺼져있음 말고 그냥 감사자 3으로 두고"): 시작 스크립트가 감사자 셋을 모두 켠다(MODE3_AUDITOR_ACTIVE — 셸의 AUDITOR_ACTIVE 로 바꿀 수 있다, 기본 1,2,3).
// 감사자 프로세스 자신의 기본값(1,2)은 그대로다(시험들이 기댄다)
t('감사자 셋: 감사자 프로세스에 MODE3_AUDITOR_ACTIVE="${AUDITOR_ACTIVE:-1,2,3}" 를 넘긴다 — 머리말 사용법에 AUDITOR_ACTIVE', () => {
  const aud = idx(/setsid nohup node mode3_auditors\.js/);
  assert.match(lines[aud - 1], /MODE3_AUDITOR_ACTIVE="\$\{AUDITOR_ACTIVE:-1,2,3\}"/, '감사자 프로세스에 켜진 감사자 셋');
  assert.equal(sh('echo "${AUDITOR_ACTIVE:-1,2,3}"'), '1,2,3'); assert.equal(sh('AUDITOR_ACTIVE=1,2; echo "${AUDITOR_ACTIVE:-1,2,3}"'), '1,2');
  const head = lines.slice(0, idx(/^set -u$/)).join('\n');
  assert.match(head, /^#\s+AUDITOR_ACTIVE=[^\n]*bash scripts\/demo_split_start\.sh/m, '머리말에 AUDITOR_ACTIVE');
  assert.match(fs.readFileSync(new URL('../mode3_auditors.js', import.meta.url), 'utf8'), /MODE3_AUDITOR_ACTIVE \|\| '1,2'/, '감사자 프로세스의 기본값(1,2)이 바뀌었다');
});

t('zkwrapper 의 이름은 zkwrapper.zkd.test — 주소·hosts 확인·인증서. passkey-web 은 wallet.zkd.test 그대로(2026-11-25)', () => {
  const w = idx(/^\[ "\$ZW" = 1 \] && WALLET_ORIGIN=/), u = idx(/^\[ "\$ZW" = 1 \] && IDP_UI="\$WALLET_ORIGIN"/), b = idx(/^  WALLET_ORIGIN="https:\/\/wallet\.zkd\.test:/);
  assert.ok(b >= 0 && b < w && w < u, `순서: ${b} ${w} ${u}`);
  const origin = (zw) => sh(`USER_PORT=5100 ZW=${zw} WALLET_ORIGIN=https://wallet.zkd.test:5100; ${lines[w]}; echo "$WALLET_ORIGIN"`);
  assert.equal(origin(1), 'https://zkwrapper.zkd.test:5100'); assert.equal(origin(0), 'https://wallet.zkd.test:5100');
  const p = lines.find((l) => /PAIRS=\(/.test(l));
  const pairs = (zw) => sh(`ZW=${zw} IDP=10.0.0.10 RP1=10.0.0.11 RP2=10.0.0.12; ${p}; echo "\${PAIRS[*]}"`);
  assert.equal(pairs(1), '127.0.0.1=zkwrapper.zkd.test 10.0.0.11=zkone.zkd.test 10.0.0.12=zktwo.zkd.test'); assert.ok(pairs(0).startsWith('127.0.0.1=wallet.zkd.test 10.0.0.10=idp.zkd.test'));
  assert.ok(src.includes('"$TLS_OUT" zkwrapper zkwrapper.zkd.test 127.0.0.1 "$HOST"'), '인증서 이름');
  assert.ok(/zkd_hosts_render \/etc\/hosts .*"127\.0\.0\.1=zkwrapper\.zkd\.test"/.test(fs.readFileSync(new URL('../scripts/zkd_tls_setup.sh', import.meta.url), 'utf8')), 'setup 의 hosts 목록');
});
t('등록부 체인 Blockscout(:4001) — 체인을 새로 만든 뒤 초기화하고(BLOCKSCOUT_RCL=0 이면 안 함) 실패해도 계속한다; 덮어쓰기는 등록부 체인만 가리킨다(2026-11-25, 이름은 2026-12-07 폐기 체인에서)', () => {
  const i = idx(/bash scripts\/blockscout_rcl\.sh reset/), c = idx(/^start_chain \$REV_PORT/); assert.ok(c >= 0 && i > c, `순서: ${c} ${i}`);
  assert.ok(/BLOCKSCOUT_RCL:-1\}" != 0/.test(lines[i - 1]) && /BLOCKSCOUT_RESET:-1\}" != 0/.test(lines[i - 1]), lines[i - 1]); assert.ok(/WARN Blockscout\(등록부 체인\)/.test(lines[i]) && !/exit/.test(lines[i]), lines[i]);
  const o = fs.readFileSync(new URL('../scripts/blockscout_rcl.compose.yml', import.meta.url), 'utf8').split('\n').filter((l) => !l.trim().startsWith('#')).join('\n');
  assert.ok(!/8547|31339|:4000/.test(o), '응용 체인을 가리킨다'); assert.ok(o.includes('127.0.0.1:4001:80') && (o.match(/8548/g) ?? []).length >= 4 && o.includes('31340')); assert.ok(!/SECRET|PASSWORD|DATABASE_URL|external:|container_name/.test(o));
});
t('등록부 체인의 검증 감시자 — :4001·등록부 체인을 보고, 응용 체인 감시자와 pid 파일이 따로이며 함께 내린다(2026-11-25)', () => {
  const i = lines.findIndex((l) => /BS_URL="http:\/\/127\.0\.0\.1:4001" BS_RPC="http:\/\/127\.0\.0\.1:\$REV_PORT" setsid nohup node scripts\/blockscout_verify_watch\.mjs/.test(l)); assert.ok(i > 0); assert.match(lines[i + 1], /echo \$! > "\$BS_VERIFY_RCL_PID"/);
  assert.match(src, /stop_verify_watch; stop_verify_watch_rcl/);
  // pid 파일의 프로세스가 감시자일 때만, 그 파일의 것만 내린다
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'zkd-pid-')); const fn = `${src.match(/\nstop_verify_watch\(\) \{[\s\S]*?\n\}/)[0]}\n${lines.find((l) => l.startsWith('stop_verify_watch_rcl()'))}`;
  try {
    const out = spawnSync('bash', ['-c', `BS_VERIFY_PID=${d}/a.pid; BS_VERIFY_RCL_PID=${d}/b.pid
bash -c 'exec -a "node scripts/blockscout_verify_watch.mjs" sleep 30' & A=$!; bash -c 'exec -a "node scripts/blockscout_verify_watch.mjs" sleep 30' & B=$!; sleep 30 & X=$!; echo $A > ${d}/a.pid; echo $B > ${d}/b.pid; sleep 0.5
${fn}
stop_verify_watch_rcl >/dev/null; sleep 0.3; kill -0 $A 2>/dev/null && echo A-alive; kill -0 $B 2>/dev/null && echo B-alive; [ -f ${d}/a.pid ] && echo a-file; [ -f ${d}/b.pid ] && echo b-file; echo "var=$BS_VERIFY_PID"
echo $X > ${d}/b.pid; stop_verify_watch_rcl >/dev/null; sleep 0.2; kill -0 $X 2>/dev/null && echo X-alive; kill $A $X 2>/dev/null; true`], { encoding: 'utf8' }).stdout.trim().split('\n');
    assert.deepEqual(out, ['A-alive', 'a-file', `var=${d}/a.pid`, 'X-alive']);
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});
t('등록부 체인 Blockscout — 다른 스택과 볼륨·네트워크 이름을 나눠 쓰면 지우지도 띄우지도 않는다(가짜 docker)', () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'zkd-bs-')); fs.mkdirSync(path.join(d, 'scripts')); fs.mkdirSync(path.join(d, 'bin')); fs.mkdirSync(path.join(d, '.local/blockscout'), { recursive: true }); fs.writeFileSync(path.join(d, '.local/blockscout/compose.yml'), '');
  for (const f of ['blockscout_rcl.sh', 'blockscout_rcl.compose.yml']) fs.copyFileSync(new URL(`../scripts/${f}`, import.meta.url), path.join(d, 'scripts', f));
  fs.writeFileSync(path.join(d, 'bin/docker'), '#!/bin/bash\necho "$@" >> "$CALLS"\nfor a in "$@"; do [ "$a" = config ] && { cat "$CFG"; exit "${CFG_EXIT:-0}"; }; done\nexit 0\n', { mode: 0o755 });
  const run = (cmd, cfg, env = {}) => { const calls = path.join(d, 'calls'); fs.rmSync(calls, { force: true }); fs.writeFileSync(path.join(d, 'cfg'), cfg); const r = spawnSync('bash', [path.join(d, 'scripts/blockscout_rcl.sh'), cmd], { encoding: 'utf8', env: { PATH: `${path.join(d, 'bin')}:${process.env.PATH}`, CALLS: calls, CFG: path.join(d, 'cfg'), ...env } }); return { code: r.status, out: r.stdout + r.stderr, calls: fs.existsSync(calls) ? fs.readFileSync(calls, 'utf8') : '' }; };
  const good = 'services:\n  db: {}\nnetworks:\n  default:\n    name: zkid-blockscout-rcl_default\nvolumes:\n  db-data:\n    name: zkid-blockscout-rcl_db-data\n';
  try {
    const ok = run('reset', good); assert.equal(ok.code, 0, ok.out); assert.match(ok.calls, /-p zkid-blockscout-rcl .* down -v/); const up = ok.calls.split('\n').find((l) => / up -d /.test(l)); assert.ok(up.includes('proxy-rcl') && !/ proxy( |$)/.test(up), `바탕 proxy(:4000)를 띄운다: ${up}`);
    for (const [name, cfg, env] of [['응용 체인 볼륨', good.replace('zkid-blockscout-rcl_db-data', 'zkid-blockscout_db-data')], ['external', `${good}    external: true\n`], ['고정 컨테이너 이름', `${good}    container_name: x\n`], ['이름 없음', 'services: {}\n'], ['설정 풀기 실패', good, { CFG_EXIT: '1' }]])
      for (const cmd of ['reset', 'down', 'up']) { const r = run(cmd, cfg, env); assert.notEqual(r.code, 0, `${name} ${cmd}`); assert.ok(!/ down | up -d/.test(r.calls), `${name} ${cmd}: ${r.calls}`); }
    const same = run('reset', good, { BLOCKSCOUT_RCL_PROJECT: 'zkid-blockscout' }); assert.notEqual(same.code, 0); assert.equal(same.calls, '', '프로젝트 이름이 같은데 docker 를 불렀다');
    fs.rmSync(path.join(d, '.local'), { recursive: true }); const none = run('reset', good); assert.equal(none.code, 0); assert.equal(none.calls, '');
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});
t('속성 도구의 리셋 표시(reset.json)는 래퍼면 walletKind zkwrapper — 도구가 이 값으로 화면 모드를 다시 정한다(2026-11-25)', () => {
  const i = idx(/^if \[ "\$AGENT_MODE" = 1 \] \|\| \[ "\$WALLET_MODE" = passkey-web \]; then mkdir -p mode3\/attr\/dist/); assert.ok(i >= 0, 'reset.json 쓰는 줄 없음');
  const kind = lines[i].match(/"\$TS" ("\$\(.*?\)")/)?.[1]; assert.ok(kind, lines[i].slice(0, 200));
  assert.equal(sh(`WALLET_MODE=passkey-web ZW=1; echo ${kind}`), 'zkwrapper');
  assert.equal(sh(`WALLET_MODE=passkey-web ZW=0; echo ${kind}`), 'passkey-web');
});
// 2026-12-08(최종 검토 I-1): artifacts/ 는 git 이 무시한다 — 컴파일이 동기화보다 뒤(5단계 배포)면 새 커밋 직후의 SYNC 재기동이 옛 artifacts 를 VM 에 보낸다
t('컨트랙트 컴파일은 VM 동기화(rsync)보다 먼저, 모든 방식에서 — 출력은 $LOGS 의 파일로, 실패하면 BLOCKED', () => {
  const c = idx(/^npx hardhat compile\b/), r = idx(/rsync -aR /);
  assert.ok(c >= 0, '맨 바깥(들여 쓰지 않은) 컴파일 줄 없음'); assert.ok(r >= 0, '동기화 줄 없음');
  assert.ok(c < r, `컴파일(${c + 1})이 동기화(${r + 1})보다 뒤`);
  assert.ok(c < firstStop, `컴파일(${c + 1})이 내림(${firstStop + 1})보다 뒤 — 실패하면 라이브를 내리기 전에 멈춰야 한다`);
  assert.match(lines[c], />\s*"\$LOGS\/[^"]+\.log" 2>&1 \|\| \{ echo "BLOCKED: [^"]*\$LOGS\/[^"]+\.log"; exit 1; \}$/);
});

// 2026-12-25(거래용 회로 pi_tx): build/ 는 git 이 무시한다 — 새 커밋을 합친 직후의 재기동에 거래 증명의 산출물이 없거나 저장소의 검증기 소스와 짝이 아니면, 서비스가 기동에서 죽거나
// 체인의 검증이 전부 InvalidProof 가 된다. 아무것도 내리기 전에(컴파일보다도 먼저) 멈추고, 서비스 VM 에는 검증 키를 보낸다
t('거래 증명 pi_tx: 산출물 셋과 PiTxVerifier.sol 의 짝을 내리기 전에 검사한다(없거나 어긋나면 BLOCKED) — 컴파일·동기화보다 먼저, 동기화 목록에 pi_tx 검증 키·증명 키·wasm', () => {
  const f = idx(/^for f in build\/mode3\/pi_tx_final\.zkey build\/mode3\/pi_tx_vkey\.json build\/mode3\/pi_tx_js\/pi_tx\.wasm; do$/), n = idx(/^node -e '.*pi_tx_vkey\.json.*PiTxVerifier\.sol.*nPublic === 9.*vk_delta_2/);
  const c = idx(/^npx hardhat compile\b/), r = idx(/rsync -aR /);
  assert.ok(f >= 0, '산출물 셋을 보는 줄이 없다'); assert.ok(n >= 0, '검증기 소스와 검증 키의 짝을 보는 줄이 없다');
  assert.match(lines[f + 1], /\[ -f "\$f" \] \|\| \{ echo "BLOCKED: \$f 가 없다[^"]*"; exit 1; \}/);
  assert.match(lines[n + 1], /\|\| \{ echo "BLOCKED: contracts\/PiTxVerifier\.sol 이 build\/mode3\/pi_tx_vkey\.json 과 짝이 아니다[^"]*"; exit 1; \}/);
  assert.ok(f < n && n < c && c < r, `순서: 산출물(${f + 1}) → 짝(${n + 1}) → 컴파일(${c + 1}) → 동기화(${r + 1})`);
  assert.ok(n < firstStop, `짝 검사(${n + 1})가 내림(${firstStop + 1})보다 뒤 — 라이브를 내리기 전에 멈춰야 한다`);
  // 번들 빌드보다도 먼저(검토 지적): 라이브 지갑은 작업 트리의 번들을 내보낸다 — 번들을 바꾼 뒤에 멈추면 새 화면과 옛 서버가 섞인다
  const bundle = idx(/node scripts\/build_user_app\.mjs/);
  assert.ok(bundle >= 0 && n < bundle, `짝 검사(${n + 1})가 번들 빌드(${bundle + 1})보다 뒤`);
  const files = lines[idx(/^  FILES="package\.json /)];
  for (const x of ['build/mode3/pi_tx_vkey.json', 'build/mode3/pi_tx_final.zkey', 'build/mode3/pi_tx_js/pi_tx.wasm', 'build/mode3/pi_cred_vkey.json']) assert.ok(files.includes(x), `동기화 목록에 ${x} 가 없다`);
  assert.ok(!/AttrGate/.test(src), '시작 스크립트에 AttrGate 가 남아 있다');
});

// 2026-12-10(스펙 zklogin-comparison-login §7·§8): zkLogin 비교 로그인 — 서비스가 돌아올 주소를 받는다·증명 서버(감사자와 같은 방식)·검증 키만 VM 으로·같은 ID 표시·번들
t('zkLogin: zkwrapper 에서도 서비스의 role.env 에 돌아올 주소(https://127.0.0.1:$USER_PORT/google-relay)가 간다', () => {
  const m = idx(/^ZW=0; \[ "\$WALLET_MODE" = zkwrapper \]/), g = idx(/^GOOGLE_RELAY=""; /), f = idx(/^rp_google_lines\(\) \{/);
  assert.ok(m >= 0 && g > m && f > g, `순서: ${m} ${g} ${f}`);
  const run = (mode) => sh(`WALLET_MODE=${mode}; ${lines[m]}; USER_PORT=5100; RP_GOOGLE_LINE=""; ${lines[g]}; ${lines[f]}; rp_google_lines svc-1`);
  assert.equal(run('zkwrapper'), 'MODE3_RP_GOOGLE_CLIENT_ID=svc-1\nMODE3_RP_GOOGLE_REDIRECT_URI=https://127.0.0.1:5100/google-relay');
  assert.equal(run('web'), 'MODE3_RP_GOOGLE_CLIENT_ID=svc-1', 'web 방식은 그대로(돌아올 주소 없음)');
  for (const re of [/\{ printf '%s\\n' "\$COMMON" "MODE3_RP_PORT=\$RP1_PORT"[^\n]*\n[^\n]*rp_google_lines "\$\{RP1_GOOGLE_CLIENT_ID:-\}"[^\n]*put_env "\$RP1"/, /\{ printf '%s\\n' "\$COMMON" "MODE3_RP_PORT=\$RP2_PORT"[^\n]*\n[^\n]*rp_google_lines "\$\{RP2_GOOGLE_CLIENT_ID:-\}"[^\n]*put_env "\$RP2"/]) assert.match(src, re);
});
t('zkLogin 증명 서버(2026-12-13 D7 — ZKLOGIN_PROOF=1 일 때만, 기본은 띄우지 않는다): zkwrapper 이고 증명 키·wasm·검증 키가 모두 있으면 띄우고(최종 검토 m-2 — 하나라도 없으면 빠진 이름을 대고 건너뜀), 뜬 것을 확인한 뒤에만 주소를 zkWrapper 에 넘긴다(검토 M-2), 없으면 한 줄 건너뜀, 다른 방식은 아무것도 안 한다', () => {
  const a = idx(/^ZKLOGIN_PROVER_URL=""$/); assert.ok(a >= 0, '블록 없음');
  let b = a; while (b < lines.length && lines[b] !== 'fi') b++;
  const zw = idx(/setsid nohup node mode3_zkwrapper\.js/), common0 = idx(/^COMMON="/), aud = idx(/setsid nohup node mode3_auditors\.js/);
  assert.ok(a > aud && b < common0 && b < zw, `순서: 감사자 ${aud + 1} < 증명 서버 ${a + 1}..${b + 1} < COMMON ${common0 + 1}·zkWrapper ${zw + 1}`);
  assert.match(lines[zw - 1], /MODE3_ZKLOGIN_PROVER_URL="\$ZKLOGIN_PROVER_URL"/);
  const body = lines.slice(a, b + 1).join('\n');
  // aud 허용 목록(검토 M-1): 위 사전 검사의 ZW_DENY(두 서비스가 실제로 받는 Google 클라이언트 ID)를 환경으로만 넘긴다 — 출력하는 줄이 없다
  const deny = idx(/^  ZW_DENY="/); assert.ok(deny >= 0 && deny < a, 'ZW_DENY 가 증명 서버 블록보다 먼저 정해진다');
  assert.match(body, /MODE3_ZKLOGIN_AUD_ALLOW="\$\{ZW_DENY:-\}"[^\n]*setsid nohup node mode3_zklogin_prover\.js/);
  assert.equal(/(echo|printf)[^\n]*(ZW_DENY|AUD_ALLOW)/.test(body), false, '클라이언트 ID 를 출력하는 줄');
  // 기다림은 유한하다(seq)
  assert.match(body, /for i in \$\(seq 1 \d+\); do/);
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'zkp-'));
  try {
    // setsid·ss·curl·sleep 을 셸 함수로 바꿔 실제로 띄우지 않는다: setsid 는 무엇을 띄우려 했는지 적고 sleep 으로 남는다(DIE 면 바로 끝난다).
    // ss 는 SS_OWNER=self 면 그 포트의 주인으로 방금 띄운 것($!)을, other 면 다른 pid 를 댄다. curl 은 CURL_OK 면 답한다.
    const fakes = `setsid() { echo "SPAWN port=$MODE3_ZKLOGIN_PROVER_PORT aud=$MODE3_ZKLOGIN_AUD_ALLOW $*" >> spawn.txt; [ -n "\${DIE:-}" ] && return 1; exec sleep 5; }
ss() { [ -n "\${SS_OWNER:-}" ] && echo "LISTEN 0 511 127.0.0.1:\${ZKLOGIN_PROVER_PORT:-5400} 0.0.0.0:* users:((\\"node\\",pid=$([ "$SS_OWNER" = self ] && echo $! || echo 1),fd=20))"; true; }
curl() { [ -n "\${CURL_OK:-}" ]; }
sleep() { :; }`;
    const run = (env) => {
      const r = spawnSync('bash', ['-c', `set -u\n${fakes}\n${body}\necho "URL=$ZKLOGIN_PROVER_URL"; P=$!; command sleep 0.2; kill -0 $P 2>/dev/null && echo ALIVE; kill $P 2>/dev/null; wait 2>/dev/null; echo "@@"; cat spawn.txt 2>/dev/null; rm -f spawn.txt`], { cwd: d, encoding: 'utf8', env: { PATH: process.env.PATH, LOGS: d, ZW_DENY: 'svc-aaa,svc-bbb', ...env }, timeout: 20000 });
      const [out, spawned = ''] = r.stdout.split('@@\n');
      return { out: out.trim(), spawned: spawned.trim(), err: r.stderr };
    };
    let r = run({ ZW: '1', ZKLOGIN_PROOF: '1' });
    assert.match(r.out, /^zkLogin 증명 자료 없음\(zklogin_like_final\.zkey·zklogin_like\.wasm·zklogin_like_vkey\.json\) — 건너뜀/m); assert.match(r.out, /^URL=$/m); assert.equal(r.spawned, '');
    // 최종 검토 m-2: 증명 키만 있고 wasm·검증 키가 없으면 띄우지 않는다(띄우면 ready:false 로 떠 "up" 이라 말하고 누르면 503) — 빠진 것을 이름으로 댄다
    fs.mkdirSync(path.join(d, 'build/zklogin'), { recursive: true }); fs.writeFileSync(path.join(d, 'build/zklogin/zklogin_like_final.zkey'), '');
    r = run({ ZW: '1', ZKLOGIN_PROOF: '1', SS_OWNER: 'self', CURL_OK: '1' });
    assert.match(r.out, /^zkLogin 증명 자료 없음\(zklogin_like\.wasm·zklogin_like_vkey\.json\) — 건너뜀/m); assert.match(r.out, /^URL=$/m); assert.equal(r.spawned, '', '증명 키만으로 띄웠다');
    fs.mkdirSync(path.join(d, 'build/zklogin/zklogin_like_js'), { recursive: true }); fs.writeFileSync(path.join(d, 'build/zklogin/zklogin_like_js/zklogin_like.wasm'), '');
    r = run({ ZW: '1', ZKLOGIN_PROOF: '1', SS_OWNER: 'self', CURL_OK: '1' });
    assert.match(r.out, /^zkLogin 증명 자료 없음\(zklogin_like_vkey\.json\) — 건너뜀/m); assert.equal(r.spawned, '', '검증 키 없이 띄웠다');
    fs.writeFileSync(path.join(d, 'build/zklogin/zklogin_like_vkey.json'), '{}');
    r = run({ ZW: '1', ZKLOGIN_PROOF: '1', SS_OWNER: 'self', CURL_OK: '1' });
    assert.match(r.out, /^URL=http:\/\/127\.0\.0\.1:5400$/m, r.out + r.err); assert.match(r.out, /zkLogin 증명 서버 up\(:5400\)/);
    assert.equal(r.spawned, 'SPAWN port=5400 aud=svc-aaa,svc-bbb nohup node mode3_zklogin_prover.js');
    assert.equal(r.out.includes('svc-aaa') || r.out.includes('svc-bbb') || r.err.includes('svc-aaa'), false, '클라이언트 ID 를 출력한다');
    r = run({ ZW: '1', ZKLOGIN_PROOF: '1', SS_OWNER: 'self', CURL_OK: '1', ZKLOGIN_PROVER_PORT: '5999' });
    assert.match(r.out, /^URL=http:\/\/127\.0\.0\.1:5999$/m); assert.match(r.spawned, /^SPAWN port=5999 /m);
    // 포트의 주인이 다른 프로세스면(그 /health 가 답해도) 믿지 않는다 — 띄운 것을 내리고 주소 없이 계속한다
    r = run({ ZW: '1', ZKLOGIN_PROOF: '1', SS_OWNER: 'other', CURL_OK: '1' });
    assert.match(r.out, /^URL=$/m); assert.match(r.out, /^WARN zkLogin 증명 서버가 뜨지 않았다\(:5400\)/m); assert.doesNotMatch(r.out, /증명 서버 up/); assert.doesNotMatch(r.out, /ALIVE/, '띄운 것을 내리지 않았다');
    // 띄운 것이 곧 끝나면(포트가 차 있어 증명 서버가 0 이 아닌 코드로 끝난 것과 같다) 기다리지 않고 같은 한 줄
    r = run({ ZW: '1', ZKLOGIN_PROOF: '1', DIE: '1', CURL_OK: '1' });
    assert.match(r.out, /^URL=$/m); assert.match(r.out, /^WARN zkLogin 증명 서버가 뜨지 않았다\(:5400\)/m);
    r = run({ ZW: '1', ZKLOGIN_PROOF: '1' });
    assert.match(r.out, /^URL=$/m); assert.match(r.out, /^WARN zkLogin 증명 서버가 뜨지 않았다/m, '/health 가 답하지 않으면 주소를 넘기지 않는다');
    r = run({ ZW: '0', ZKLOGIN_PROOF: '1' });
    assert.equal(r.out, 'URL=', 'zkwrapper 가 아니면 조용하다');
    // 2026-12-13(스펙 zkl-style-login D7): 기본은 꺼짐 — 자료가 다 있어도 ZKLOGIN_PROOF=1 이 아니면 띄우지 않고 주소도 넘기지 않는다
    for (const v of [undefined, '0', '']) { r = run({ ZW: '1', SS_OWNER: 'self', CURL_OK: '1', ...(v === undefined ? {} : { ZKLOGIN_PROOF: v }) }); assert.equal(r.out, 'URL=', `ZKLOGIN_PROOF=${v}: ${r.out}`); assert.equal(r.spawned, '', `ZKLOGIN_PROOF=${v} 인데 띄웠다`); }
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});
t('zkLogin 증명 서버: stop_local 이 포트의 주인이 mode3_zklogin_prover.js 일 때만 내린다(감사자와 같은 방식)', () => {
  const fn = src.match(/\nstop_local\(\) \{[\s\S]*?\n\}/)?.[0]; assert.ok(fn, 'stop_local 없음');
  assert.match(fn, /":\$\{ZKLOGIN_PROVER_PORT:-5400\} "[\s\S]*grep -qF -- "mode3_zklogin_prover\.js" && kill "\$pid"/);
  // 가짜 ss 가 :5400 의 주인으로 두 프로세스를 댄다 — 명령줄이 증명 서버인 것만 죽는다
  const out = spawnSync('bash', ['-c', `bash -c 'exec -a "node mode3_zklogin_prover.js" sleep 30' & A=$!; sleep 30 & X=$!; sleep 0.3
ss() { echo "LISTEN 0 511 127.0.0.1:5400 0.0.0.0:* users:((\\"node\\",pid=$A,fd=20))"; echo "LISTEN 0 511 127.0.0.1:5400 0.0.0.0:* users:((\\"sleep\\",pid=$X,fd=3))"; }
stop_verify_watch() { :; }; stop_verify_watch_rcl() { :; }; appchain_down() { :; }
APP_PORT=1 REV_PORT=2 SNAP_PORT=3 IDP_PORT=4 RP1_PORT=6 RP2_PORT=7 TUNNEL_SPEC=x RP1_TUNNEL=y RP2_TUNNEL=z WALLET_MODE=passkey-web
${fn}
stop_local; sleep 0.3; kill -0 $A 2>/dev/null && echo A-alive; kill -0 $X 2>/dev/null && echo X-alive; kill $A $X 2>/dev/null; true`], { encoding: 'utf8' }).stdout.trim().split('\n');
  assert.deepEqual(out.filter((l) => !/^stop :5400 \(pid \d+\)$/.test(l)), ['X-alive'], out.join(' | '));
  assert.equal(out.filter((l) => /^stop :5400 /.test(l)).length, 1);
});
t('zkLogin: 서비스 VM 에는 검증 키·크기 정보만(있을 때만) 보내고 증명 키·wasm 은 보내지 않는다', () => {
  const f = idx(/^  FILES="package\.json /), g = idx(/^  for f in build\/zklogin\/zklogin_like_vkey\.json build\/zklogin\/zklogin_like_info\.json; do/);
  assert.ok(f >= 0 && g === f + 2, `순서: ${f} ${g}`);
  assert.ok(!/zklogin_like_final\.zkey|zklogin_like\.wasm|zklogin_like_js/.test(lines.slice(f, g + 1).join('\n')), '증명 키·wasm 을 보낸다');
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'zkf-'));
  try {
    const run = () => spawnSync('bash', ['-c', `${lines[f]}\n${lines[g]}\necho "$FILES"`], { cwd: d, encoding: 'utf8' }).stdout.trim();
    assert.ok(!/zklogin/.test(run()), '없으면 넣지 않는다');
    fs.mkdirSync(path.join(d, 'build/zklogin'), { recursive: true }); fs.writeFileSync(path.join(d, 'build/zklogin/zklogin_like_vkey.json'), '{}');
    assert.match(run(), / node_modules build\/zklogin\/zklogin_like_vkey\.json$/);
    fs.writeFileSync(path.join(d, 'build/zklogin/zklogin_like_info.json'), '{}');
    assert.match(run(), / node_modules build\/zklogin\/zklogin_like_vkey\.json build\/zklogin\/zklogin_like_info\.json$/);
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});
t('zkLogin: 두 서비스의 Google ID 가 같으면(zkwrapper) 두 서비스에 MODE3_RP_ZKLOGIN_SHARED_ID=1 — 값은 출력하지 않는다', () => {
  const a = idx(/^ZKLOGIN_SHARED_LINE=""$/), b = idx(/^  unset _g1 _g2$/); assert.ok(a >= 0 && b > a, '블록 없음');
  const body = lines.slice(a, b + 2).join('\n');
  const run = (env) => spawnSync('bash', ['-c', `${body}\necho "@@$ZKLOGIN_SHARED_LINE"`], { encoding: 'utf8', env: { PATH: process.env.PATH, GOOGLE_RELAY: 'https://127.0.0.1:5100/google-relay', RP_GOOGLE_LINE: '', ...env } }).stdout;
  let out = run({ ZW: '1', RP1_GOOGLE_CLIENT_ID: 'same-77', RP2_GOOGLE_CLIENT_ID: 'same-77' });
  assert.match(out, /@@MODE3_RP_ZKLOGIN_SHARED_ID=1\s*$/); assert.ok(!out.includes('same-77'), '값을 출력한다');
  // 2026-12-11 셀프 피드백 H1: zkLogin 비교의 "Google 이 본 것" 이 두 서비스에서 같은 ID 로 나온다는 경고 한 줄(zkwrapper 만)
  assert.ok(out.includes("경고(zkLogin 비교): 결과 카드의 'Google 이 본 것' 이 두 서비스에서 같은 ID 로 나온다"), out);
  assert.match(run({ ZW: '1', RP_GOOGLE_LINE: 'MODE3_RP_GOOGLE_CLIENT_ID=shared-9' }), /@@MODE3_RP_ZKLOGIN_SHARED_ID=1\s*$/, '공유 ID 하나면 같은 ID 다');
  assert.match(run({ ZW: '1', RP1_GOOGLE_CLIENT_ID: 'a-1', RP2_GOOGLE_CLIENT_ID: 'b-2' }), /@@\s*$/);
  const out0 = run({ ZW: '0', RP1_GOOGLE_CLIENT_ID: 'same-77', RP2_GOOGLE_CLIENT_ID: 'same-77' });
  assert.match(out0, /@@\s*$/, 'zkwrapper 가 아니면 주지 않는다'); assert.ok(!out0.includes('zkLogin 비교'), 'zkwrapper 가 아닌데 zkLogin 경고');
  for (const n of ['RP1', 'RP2']) assert.match(src, new RegExp(`"MODE3_RP_PORT=\\$${n}_PORT"[^\\n]*\\n[^\\n]*\\$\\{ZKLOGIN_SHARED_LINE:\\+"\\$ZKLOGIN_SHARED_LINE"\\}[^\\n]*put_env "\\$${n}"`), n);
});
t('zkLogin: 서비스 화면 번들(scripts/build_zklogin_app.mjs)은 zkwrapper 이고 스크립트가 있을 때만 다른 번들 뒤에 만든다', () => {
  const i = idx(/node scripts\/build_user_app\.mjs && node scripts\/build_attr_tool\.mjs/); assert.ok(i >= 0);
  const part = lines[i].match(/\{ \[ "\$ZW" != 1 \] \|\| \[ ! -f scripts\/build_zklogin_app\.mjs \] \|\| node scripts\/build_zklogin_app\.mjs; \}/)?.[0]; assert.ok(part, lines[i]);
  assert.ok(lines[i].indexOf('build_attr_tool.mjs') < lines[i].indexOf(part), '다른 번들 뒤');
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'zkb-'));
  try {
    const run = (zw) => spawnSync('bash', ['-c', `node() { echo "NODE $*"; }; ZW=${zw}; ${part} && echo ok`], { cwd: d, encoding: 'utf8' }).stdout.trim();
    assert.equal(run(1), 'ok', '스크립트가 없으면 건너뛴다');
    fs.mkdirSync(path.join(d, 'scripts')); fs.writeFileSync(path.join(d, 'scripts/build_zklogin_app.mjs'), '');
    assert.equal(run(1), 'NODE scripts/build_zklogin_app.mjs\nok'); assert.equal(run(0), 'ok');
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});
t('zkLogin: 머리말 사용법에 증명 서버 한 줄(ZKLOGIN_PROOF=1 로 켠다)', () => { assert.ok(lines.slice(0, 60).some((l) => /^#\s+ZKLOGIN_PROOF=1 ZKLOGIN_PROVER_PORT=5400 WALLET_MODE=zkwrapper bash scripts\/demo_split_start\.sh/.test(l))); });
// 2026-12-13(스펙 zkl-style-login D7): 서비스의 MODE3_RP_ZKLOGIN_PROOF=1 은 zkwrapper 이고 ZKLOGIN_PROOF=1 일 때만 — 두 서비스의 role.env 줄에
t('zkLogin: 서비스의 MODE3_RP_ZKLOGIN_PROOF=1 은 zkwrapper·ZKLOGIN_PROOF=1 일 때만(기본은 없다), 두 서비스에 같이', () => {
  const i = idx(/^ZKLOGIN_PROOF_LINE=""; /); assert.ok(i >= 0, '줄 없음');
  const run = (env) => spawnSync('bash', ['-c', `${lines[i]}\necho "@@$ZKLOGIN_PROOF_LINE"`], { encoding: 'utf8', env: { PATH: process.env.PATH, ...env } }).stdout.trim();
  assert.equal(run({ ZW: '1', ZKLOGIN_PROOF: '1' }), '@@MODE3_RP_ZKLOGIN_PROOF=1');
  for (const env of [{ ZW: '1' }, { ZW: '1', ZKLOGIN_PROOF: '0' }, { ZW: '0', ZKLOGIN_PROOF: '1' }]) assert.equal(run(env), '@@', JSON.stringify(env));
  for (const n of ['RP1', 'RP2']) assert.match(src, new RegExp(`"MODE3_RP_PORT=\\$${n}_PORT"[^\\n]*\\n[^\\n]*\\$\\{ZKLOGIN_PROOF_LINE:\\+"\\$ZKLOGIN_PROOF_LINE"\\}[^\\n]*put_env "\\$${n}"`), n);
  const p = idx(/^if \[ "\$ZW" = 1 \] && \[ "\$\{ZKLOGIN_PROOF:-0\}" = 1 \]; then$/), u = idx(/^ZKLOGIN_PROVER_URL=""$/); assert.ok(u >= 0 && p === u + 2, `증명 서버 블록이 ZKLOGIN_PROOF 를 보지 않는다: ${u} ${p}`);
});
// 2026-12-15(후속 G1, 사용자 승인): zkwrapper 방식의 두 서비스는 등록부 체인 RPC(이 PC 의 REV_PORT)를 받는다 — 입금·구매 전에 거울을 기다리고 판정한다. 다른 방식에는 주지 않는다
t('후속 G1: 서비스의 MODE3_REV_CHAIN_RPC=http://$HOST:$REV_PORT 는 zkwrapper 일 때만, 두 서비스에 같이', () => {
  const i = idx(/^REV_LINE=""; /); assert.ok(i >= 0, '줄 없음');
  const run = (env) => spawnSync('bash', ['-c', `${lines[i]}\necho "@@$REV_LINE"`], { encoding: 'utf8', env: { PATH: process.env.PATH, HOST: '10.0.0.5', REV_PORT: '8548', ...env } }).stdout.trim();
  assert.equal(run({ ZW: '1' }), '@@MODE3_REV_CHAIN_RPC=http://10.0.0.5:8548');
  assert.equal(run({ ZW: '0' }), '@@');
  for (const n of ['RP1', 'RP2']) assert.match(src, new RegExp(`"MODE3_RP_PORT=\\$${n}_PORT"[^\\n]*\\n[^\\n]*\\$\\{REV_LINE:\\+"\\$REV_LINE"\\}[^\\n]*put_env "\\$${n}"`), n);
});
// 최종 검토 m-8: 증명 키를 다시 만든 뒤 SYNC 없이 띄우면 서비스 VM 이 옛 검증 키를 쓴다 — 머리말에 한 줄
t('zkLogin: 머리말에 "증명 키를 다시 만들었으면 SYNC=1" 한 줄(아니면 모든 zkLogin 이 zklogin_bad_proof)', () => {
  assert.ok(lines.slice(0, 60).some((l) => /^#.*증명 키를 다시 만들었으면.*SYNC=1.*zklogin_bad_proof/.test(l)), '그 줄이 없다');
});

// 2026-12-23(스펙 attacks-counter-multinode §4.6, 작업 3b-1): 래퍼 방식의 응용 체인(:8547)은 기본으로 geth 노드 셋(scripts/app_chain_nodes.sh) — APP_NODES=1 이면 지금의 hardhat 하나.
// 등록부 체인(:8548)은 hardhat 그대로. 함수(appchain_*)는 잘라서 가짜 docker·ip·tailscale·scripts/app_chain_nodes.sh 로 돌린다 — 실제 노드·라이브 이름에 닿지 않는다.
const fnSrc = (name) => { const m = src.match(new RegExp(`\\n${name}\\(\\) \\{[\\s\\S]*?\\n\\}`)); assert.ok(m, `${name} 함수 없음`); return m[0]; };
/** 임시 폴더에 가짜 명령(이름 → 본문)을 둔 bin 과, PATH 를 그 bin + 지정한 실제 명령만으로 좁힌 bin(onlyBin)을 만든다 */
function fakeDir(fakes = {}, { only = null } = {}) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'zkd-an-')), bin = path.join(d, 'bin'); fs.mkdirSync(bin);
  for (const [n, body] of Object.entries(fakes)) fs.writeFileSync(path.join(bin, n), `#!/bin/bash\n${body}\n`, { mode: 0o755 });
  if (only) for (const n of only) { const p = spawnSync('bash', ['-c', `command -v ${n}`], { encoding: 'utf8' }).stdout.trim(); if (p && !fs.existsSync(path.join(bin, n))) fs.symlinkSync(p, path.join(bin, n)); }
  return { d, bin, PATH: only ? bin : `${bin}:${process.env.PATH}` };
}
const BASIC = ['bash', 'grep', 'awk', 'sed', 'head', 'paste', 'cut', 'tr', 'cat', 'sort', 'timeout', 'rm', 'mkdir', 'ls', 'sleep'];
t('APP_NODES: 래퍼 방식의 기본은 3, APP_NODES=1 이면 1, 다른 방식은 늘 1(3 을 주면 경고), 1·3 밖의 값은 멈춘다 — 내림보다 먼저, 머리말에 사용법', () => {
  const a = idx(/^APP_NODES="\$\{APP_NODES:-/), c = idx(/^case "\$APP_NODES" in 1\|3\)/, a), o = idx(/^\[ "\$ZW" = 1 \] \|\| \{ \[ "\$APP_NODES" = 3 \]/, a);
  assert.ok(a >= 0 && c === a + 1 && o === a + 2, `줄: ${a + 1} ${c + 1} ${o + 1}`);
  const zw = idx(/^ZW=0; \[ "\$WALLET_MODE" = zkwrapper \]/), stopArg = idx(/^if \[ "\$\{1:-\}" = "stop" \]/);
  assert.ok(zw < a && o < stopArg && o < firstStop, `순서: ZW ${zw + 1} < APP_NODES ${a + 1}..${o + 1} < stop 인자 ${stopArg + 1}·내림 ${firstStop + 1}`);
  const body = lines.slice(a, o + 1).join('\n');
  const run = (env) => { const r = spawnSync('bash', ['-c', `set -u\n${body}\necho "@@$APP_NODES"`], { encoding: 'utf8', env: { PATH: process.env.PATH, ...env } }); return { code: r.status, out: r.stdout.trim() }; };
  assert.equal(run({ ZW: '1' }).out, '@@3'); assert.equal(run({ ZW: '1', APP_NODES: '1' }).out, '@@1'); assert.equal(run({ ZW: '1', APP_NODES: '3' }).out, '@@3');
  assert.equal(run({ ZW: '0' }).out, '@@1');
  let r = run({ ZW: '0', APP_NODES: '3' }); assert.match(r.out, /^경고: [^\n]*APP_NODES=3[^\n]*zkIdP 방식[^\n]*\n@@1$/, r.out);
  for (const v of ['2', '0', 'x', ' 3']) { r = run({ ZW: '1', APP_NODES: v }); assert.equal(r.code, 1, `APP_NODES=${v}`); assert.match(r.out, /^APP_NODES 는 1 또는 3: /, r.out); assert.doesNotMatch(r.out, /@@/); }
  const head = lines.slice(0, idx(/^set -u$/)).join('\n');
  assert.match(head, /^#\s+APP_NODES=1 [^\n]*bash scripts\/demo_split_start\.sh[^\n]*hardhat[^\n]*기본은 3/m, '머리말에 APP_NODES'); assert.match(head, /scripts\/app_chain_nodes\.sh/);
});
t('응용 체인: APP_NODES=3 이면 노드 셋(appchain_up), 아니면 지금의 hardhat(start_chain $APP_PORT …) — 등록부 체인은 hardhat 그대로, 그 앞에서', () => {
  const i = idx(/^if \[ "\$APP_NODES" = 3 \]; then appchain_up; else start_chain \$APP_PORT \$APP_CHAIN app; fi$/), r = idx(/^start_chain \$REV_PORT \$REV_CHAIN rev$/);
  assert.ok(r >= 0 && i === r + 1, `줄: 등록부 ${r + 1} 응용 ${i + 1}`);
  assert.equal(lines.filter((l) => /^\s*start_chain \$APP_PORT/.test(l)).length, 0, '응용 체인을 갈래 밖에서 hardhat 으로 띄운다');
  const pl = lines.find((l) => /^APP_PORT=/.test(l)); assert.ok(pl, '포트 줄 없음');
  assert.equal(sh(`${pl}; echo "$APP_PORT $APP_CHAIN $APP_N2_PORT $APP_N3_PORT $REV_PORT $REV_CHAIN $IDP_PORT $RP1_PORT $RP2_PORT $SNAP_PORT"`), '8547 31339 8557 8567 8548 31340 4100 3100 3101 8082');
  assert.match(fnSrc('start_chain'), /--hostname 0\.0\.0\.0/, 'APP_NODES=1(과 등록부 체인)은 지금 그대로');
});
t('appchain_up: 데이터 폴더($LOGS/appchain)를 비우고 노드 셋을 띄운다 — 포트·chainId·바인딩·CORS(지갑 오리진)를 넘기고, 확인 줄 둘이 없거나 실패하면 까닭·로그·APP_NODES=1 을 대고 멈춘다', () => {
  const fake = `echo "$1 DIR=$APPCHAIN_DIR ID=$APPCHAIN_ID PORTS=$APPCHAIN_PORTS BIND=$APPCHAIN_BIND CORS=$APPCHAIN_CORS VH=\${APPCHAIN_VHOSTS-unset} LEFT=$(ls -A "$APPCHAIN_DIR" | wc -l)" >> "$CALLS"
case "\${MODE:-ok}" in ok) echo "OK chainId 31339 · peer 2·2·2"; echo "up: zkid-appchain-n1(서명) :8547";; blocked) echo "BLOCKED: 이미지 x 가 이 PC 에 없다" >&2; exit 2;; nook) echo "up: zkid-appchain-n1(서명) :8547";; esac`;
  const { d } = fakeDir(); fs.mkdirSync(path.join(d, 'scripts')); fs.writeFileSync(path.join(d, 'scripts/app_chain_nodes.sh'), fake);
  try {
    const run = (env) => { const logs = path.join(d, 'logs'); fs.mkdirSync(path.join(logs, 'appchain'), { recursive: true }); fs.writeFileSync(path.join(logs, 'appchain/genesis.json'), 'old');
      const calls = path.join(d, 'calls'); fs.rmSync(calls, { force: true });
      const r = spawnSync('bash', ['-c', `set -u\n${fnSrc('appchain_up')}\nappchain_up; echo "@@rc=$?"`], { cwd: d, encoding: 'utf8', env: { PATH: process.env.PATH, CALLS: calls, LOGS: logs, APP_PORT: '8547', APP_N2_PORT: '8557', APP_N3_PORT: '8567', APP_CHAIN: '31339', APP_BIND: '127.0.0.1,10.0.0.5,172.17.0.1', WALLET_ORIGIN: 'https://zkwrapper.zkd.test:5100', ...env } });
      return { code: r.status, out: r.stdout.trim(), calls: fs.existsSync(calls) ? fs.readFileSync(calls, 'utf8').trim() : '' }; };
    let r = run({});
    assert.equal(r.calls, `up DIR=${path.join(d, 'logs/appchain')} ID=31339 PORTS=8547,8557,8567 BIND=127.0.0.1,10.0.0.5,172.17.0.1 CORS=https://zkwrapper.zkd.test:5100 VH=unset LEFT=0`, '옛 체인 파일이 남은 채 띄웠다');
    assert.match(r.out, /^chain app :8547 up \(chainId 31339, geth 노드 셋[^\n]*n2 :8557[^\n]*n3 :8567[^\n]*\)\n@@rc=0$/, r.out);
    for (const [mode, why] of [['blocked', /BLOCKED: 이미지 x/], ['nook', /끝 값 0/]]) {
      r = run({ MODE: mode }); assert.equal(r.code, 1, `${mode}: ${r.out}`); assert.doesNotMatch(r.out, /@@rc/);
      assert.match(r.out, /^chain app\(노드 셋\) :8547 실패/, r.out); assert.match(r.out, why, r.out); assert.match(r.out, /appchain_up\.log[^\n]*APP_NODES=1/, r.out);
    }
    assert.equal(fs.statSync(path.join(d, 'logs/appchain')).mode & 0o777, 0o700, '데이터 폴더는 0700');
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
  assert.doesNotMatch(fnSrc('appchain_up'), /\*/, 'CORS·vhosts 에 * 를 쓴다');
  assert.equal(lines.filter((l) => /APPCHAIN_(CORS|VHOSTS)=[^ ]*\*/.test(l)).length, 0);
});
t('내리기: stop_local 이 APP_NODES 와 무관하게 hardhat(:8547, 명령줄이 우리 것일 때만)과 노드 셋(appchain_down)을 둘 다 정리한다', () => {
  const fn = fnSrc('stop_local');
  assert.match(fn, /for spec in "\$APP_PORT:chain\.config\.cjs"/, 'hardhat 항목'); assert.match(fn, /^\s*appchain_down$/m, 'appchain_down 을 조건 없이 부르지 않는다');
  assert.doesNotMatch(fn.split('\n').filter((l) => !/^\s*#/.test(l)).join('\n'), /APP_NODES/, 'stop_local 이 APP_NODES 를 본다');
  for (const n of ['1', '3']) {
    const out = spawnSync('bash', ['-c', `ss() { :; }; stop_verify_watch() { :; }; stop_verify_watch_rcl() { :; }; appchain_down() { echo DOWN-CALLED; }
APP_PORT=1 REV_PORT=2 SNAP_PORT=3 IDP_PORT=4 RP1_PORT=6 RP2_PORT=7 TUNNEL_SPEC=x RP1_TUNNEL=y RP2_TUNNEL=z WALLET_MODE=passkey-web APP_NODES=${n}
${fn}
stop_local`], { encoding: 'utf8' }).stdout.trim();
    assert.equal(out, 'DOWN-CALLED', `APP_NODES=${n}: ${out}`);
  }
  // 내린 뒤 포트 확인에 n2·n3 포트도(노드 셋일 때)
  const p = idx(/^for p in \$APP_PORT \$REV_PORT \$USER_PORT/); assert.ok(p > firstStop, '내린 뒤의 포트 확인');
  assert.match(lines[p], /\$\(\[ "\$APP_NODES" = 3 \] && echo "\$APP_N2_PORT \$APP_N3_PORT"\)/);
});
t('appchain_down: 도커가 있으면 scripts/app_chain_nodes.sh down(자기 이름만), 남은 것이 있었을 때만 "stop" 줄, 도커가 없으면 아무것도 안 한다', () => {
  const fn = fnSrc('appchain_down');
  const { d, bin } = fakeDir({ docker: 'echo "docker $*" >> "$CALLS"; [ "$1" = ps ] && [ -n "${HAD:-}" ] && echo abc123; exit 0' });
  fs.mkdirSync(path.join(d, 'scripts')); fs.writeFileSync(path.join(d, 'scripts/app_chain_nodes.sh'), 'echo "nodes $1 NAME=${APPCHAIN_NAME-unset}" >> "$CALLS"; exit "${DOWN_RC:-0}"');
  try {
    const run = (env, PATH = `${bin}:${process.env.PATH}`) => { const calls = path.join(d, 'calls'); fs.rmSync(calls, { force: true });
      const r = spawnSync('bash', ['-c', `${fn}\nappchain_down; echo "@@rc=$?"`], { cwd: d, encoding: 'utf8', env: { PATH, CALLS: calls, ...env } });
      return { out: r.stdout.trim(), calls: fs.existsSync(calls) ? fs.readFileSync(calls, 'utf8') : '' }; };
    let r = run({ HAD: '1' }); assert.match(r.calls, /docker ps -aq --filter name=\^zkid-appchain-n\[123\]\$/); assert.match(r.calls, /^nodes down NAME=unset$/m); assert.match(r.out, /^stop 응용 체인 노드 셋 \(zkid-appchain-n1\.\.3\)\n@@rc=0$/, r.out);
    r = run({}); assert.match(r.calls, /^nodes down/m, '컨테이너가 없어도 네트워크를 지우러 down 을 부른다'); assert.equal(r.out, '@@rc=0');
    r = run({ HAD: '1', DOWN_RC: '1' }); assert.match(r.out, /^WARN 응용 체인 노드 셋[^\n]*남았다/, r.out); assert.match(r.out, /@@rc=0$/, '내리기 실패가 stop 을 멈추지 않는다');
    const nod = fakeDir({}, { only: BASIC });
    try { r = run({}, nod.PATH); assert.equal(r.out, '@@rc=0'); assert.equal(r.calls, '', '도커가 없는데 무엇을 불렀다'); } finally { fs.rmSync(nod.d, { recursive: true, force: true }); }
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});
t('사전 검사(APP_NODES=3): 도커·이미지·$HOST 가 이 PC 의 주소인지 — 없으면 APP_NODES=1 을 대고 BLOCKED, 컴파일·내림보다 먼저(라이브를 건드리지 않는다)', () => {
  const call = idx(/^\[ "\$APP_NODES" = 3 \] && \{ appchain_precheck \|\| exit 1; \}$/), comp = idx(/^npx hardhat compile\b/), pk = idx(/^if \[ "\$WALLET_MODE" = passkey-web \]; then$/);
  assert.ok(call > pk && call < comp && call < firstStop && call < firstOn, `순서: passkey-web 사전 검사 ${pk + 1} < 노드 셋 검사 ${call + 1} < 컴파일 ${comp + 1}·내림 ${firstStop + 1}`);
  const img = src.match(/^APPCHAIN_IMG="([^"]+)"/m)?.[1]; assert.ok(img, 'APPCHAIN_IMG 없음');
  assert.equal(img, fs.readFileSync(new URL('../scripts/app_chain_nodes.sh', import.meta.url), 'utf8').match(/^IMG="([^"]+)"/m)?.[1], 'scripts/app_chain_nodes.sh 의 IMG 와 다르다');
  const fn = fnSrc('appchain_precheck');
  for (const l of fn.split('\n').filter((x) => /BLOCKED/.test(x))) { assert.match(l, /APP_NODES=1/, l.trim()); assert.match(l, /return 1/, l.trim()); }
  // 2026-12-23(작업 3b-2 P5): geth 버전도 사전 검사에서 — 그전에는 라이브를 내린 뒤 up 안에서야 봤다. 버전 글자는 scripts/app_chain_nodes.sh 의 WANT_VER 와 같다, 내려받지 않는다(--pull never)
  const ver = src.match(/^APPCHAIN_GETH_VER="([^"]+)"/m)?.[1]; assert.ok(ver, 'APPCHAIN_GETH_VER 없음');
  assert.equal(ver, fs.readFileSync(new URL('../scripts/app_chain_nodes.sh', import.meta.url), 'utf8').match(/WANT_VER="([^"]+)"/)?.[1], 'scripts/app_chain_nodes.sh 의 WANT_VER 와 다르다');
  assert.match(fn, /docker run --rm --pull never "\$APPCHAIN_IMG" version/, '사전 검사가 이미지의 geth 버전을 보지 않는다(내려받지 않게 --pull never)');
});
t('사전 검사(APP_NODES=3)의 바인딩: 127.0.0.1·$HOST·도커 다리(실행 때 도커에 묻는다)·Tailscale(있으면, APPCHAIN_TAILNET=0 이면 뺀다) — 0.0.0.0 은 없다, 다리를 못 구하면 경고하고 계속', () => {
  const fn = fnSrc('appchain_precheck');
  const IPOUT = '1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever\n2: ens33    inet 10.0.0.5/24 brd 10.0.0.255 scope global ens33\n9: tailscale0    inet 100.75.1.2/32 scope global tailscale0';
  const { d, bin } = fakeDir({
    docker: 'case "$1 $2" in "image inspect") exit "${IMG_RC:-0}";; "network inspect") [ "$3 $4" = "bridge -f" ] && printf "%s\\n" "${BR-172.17.0.1}"; exit 0;; "run --rm") [ "$3 $4 $6" = "--pull never version" ] && printf "Geth\\nVersion: %s\\n" "${GVER-1.10.21-stable}"; exit 0;; esac; exit 0',
    ip: `[ "$*" = "-4 -o addr show" ] && printf '%b\\n' "\${IPOUT}"`,
    tailscale: '[ "$*" = "ip -4" ] && printf "%s\\n" "${TS-100.75.1.2}"',
  });
  try {
    const gethVer = src.match(/^APPCHAIN_GETH_VER="([^"]+)"/m)?.[1] ?? '';
    const run = (env, PATH = `${bin}:${process.env.PATH}`) => { const r = spawnSync('bash', ['-c', `set -u\nAPPCHAIN_IMG=img:x\nAPPCHAIN_GETH_VER=${gethVer}\n${fn}\nappchain_precheck; echo "@@rc=$? BIND=$APP_BIND"`], { encoding: 'utf8', env: { PATH, IPOUT, HOST: '10.0.0.5', APP_BIND: '', ...env } }); return r.stdout.trim(); };
    assert.equal(run({}), '@@rc=0 BIND=127.0.0.1,10.0.0.5,172.17.0.1,100.75.1.2');
    assert.equal(run({ APPCHAIN_TAILNET: '0' }), '@@rc=0 BIND=127.0.0.1,10.0.0.5,172.17.0.1');
    assert.equal(run({ TS: '192.168.1.9' }), '@@rc=0 BIND=127.0.0.1,10.0.0.5,172.17.0.1', 'Tailscale 주소대가 아니면 넣지 않는다');
    assert.equal(run({ TS: '100.80.0.1' }), '@@rc=0 BIND=127.0.0.1,10.0.0.5,172.17.0.1', '이 PC 의 주소가 아니면 넣지 않는다');
    assert.equal(run({ HOST: '127.0.0.1' }), '@@rc=0 BIND=127.0.0.1,172.17.0.1,100.75.1.2', '겹친 주소는 한 번만');
    let out = run({ BR: '' }); assert.match(out, /^경고: 도커 기본 다리[^\n]*\n@@rc=0 BIND=127\.0\.0\.1,10\.0\.0\.5,100\.75\.1\.2$/, out);
    out = run({ BR: '<no value>' }); assert.match(out, /경고: 도커 기본 다리[^\n]*\n@@rc=0 BIND=127\.0\.0\.1,10\.0\.0\.5,100\.75\.1\.2$/, out);
    // geth 버전(작업 3b-2 P5): 기대한 1.10.21 이 아니거나 읽지 못하면 BLOCKED(라이브를 내리기 전)
    for (const [env, why] of [[{ HOST: '10.9.9.9' }, /SPLIT_HOST_IP\(10\.9\.9\.9\)/], [{ HOST: '0.0.0.0' }, /SPLIT_HOST_IP\(0\.0\.0\.0\)/], [{ IMG_RC: '1' }, /이미지 img:x/],
      [{ GVER: '1.13.0-stable' }, /geth 가 1\.13\.0-stable 이다\(기대 1\.10\.21\)/], [{ GVER: '' }, /geth 가 알 수 없음 이다\(기대 1\.10\.21\)/]]) {
      out = run(env); assert.match(out, /^BLOCKED: [^\n]*APP_NODES=1[^\n]*\n@@rc=1 BIND=/, out); assert.match(out, why, out);
    }
    const nod = fakeDir({ ip: `printf '%b\\n' "\${IPOUT}"` }, { only: BASIC });
    try { out = run({}, nod.PATH); assert.match(out, /^BLOCKED: [^\n]*docker[^\n]*APP_NODES=1[^\n]*\n@@rc=1/, out); } finally { fs.rmSync(nod.d, { recursive: true, force: true }); }
    for (const env of [{}, { HOST: '127.0.0.1' }, { BR: '' }]) assert.doesNotMatch(run(env), /0\.0\.0\.0/);
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});
t('경합의 두 길: 노드 셋일 때만 두 서비스의 설정 줄에 MODE3_RACE_RPC_A=http://$HOST:8557·MODE3_RACE_RPC_B=http://$HOST:8567', () => {
  const i = idx(/^RACE_A_LINE=""; RACE_B_LINE=""; /); assert.ok(i >= 0, '줄 없음');
  const run = (n) => spawnSync('bash', ['-c', `${lines[i]}\necho "@@$RACE_A_LINE|$RACE_B_LINE"`], { encoding: 'utf8', env: { PATH: process.env.PATH, HOST: '10.0.0.5', APP_N2_PORT: '8557', APP_N3_PORT: '8567', APP_NODES: n } }).stdout.trim();
  assert.equal(run('3'), '@@MODE3_RACE_RPC_A=http://10.0.0.5:8557|MODE3_RACE_RPC_B=http://10.0.0.5:8567'); assert.equal(run('1'), '@@|');
  for (const n of ['RP1', 'RP2']) assert.match(src, new RegExp(`"MODE3_RP_PORT=\\$${n}_PORT"[^\\n]*\\n[^\\n]*\\$\\{RACE_A_LINE:\\+"\\$RACE_A_LINE"\\} \\$\\{RACE_B_LINE:\\+"\\$RACE_B_LINE"\\}[^\\n]*put_env "\\$${n}"`), n);
  assert.ok(i < idx(/^\{ printf '%s\\n' "\$COMMON" "MODE3_RP_PORT=\$RP1_PORT"/), '서비스 설정 줄보다 먼저');
  const common = src.match(/\nCOMMON="([^"]*)"/); assert.ok(!/MODE3_RACE_RPC/.test(common[1]), 'zkIdP 에도 가는 COMMON 에 넣었다');
});
t('요약: 응용 체인의 구성 한 줄 — 노드 셋이면 세 포트·바인딩·geth attach 들어가는 법·되돌리기, 하나면 hardhat 한 줄', () => {
  const a = idx(/^if \[ "\$APP_NODES" = 3 \]; then$/, idx(/^printf -- "--- 체인 구성: "/)), e = idx(/^echo "SPLIT_DONE/);
  assert.ok(a > 0 && a < e, `순서: ${a + 1} < SPLIT_DONE ${e + 1}`);
  const body = lines.slice(a, a + 5).join('\n'); assert.match(body, /\nfi$/);
  const run = (n) => spawnSync('bash', ['-c', `${body}`], { encoding: 'utf8', env: { PATH: process.env.PATH, APP_NODES: n, APP_PORT: '8547', APP_N2_PORT: '8557', APP_N3_PORT: '8567', APP_CHAIN: '31339', APP_BIND: '127.0.0.1,10.0.0.5' } }).stdout.trim();
  const three = run('3');
  for (const s of [':8547', ':8557', ':8567', 'chainId 31339', '127.0.0.1,10.0.0.5', 'docker exec -it zkid-appchain-n1 geth attach --datadir /data /data/geth.ipc', 'APP_NODES=1']) assert.ok(three.includes(s), `${s}: ${three}`);
  assert.match(run('1'), /^--- 응용 체인: hardhat 노드 하나 :8547 \(chainId 31339\)$/);
});

console.log(fails ? `\n${fails} FAILED` : '\nall ok');
process.exit(fails ? 1 : 0);
