// lib/mode3_user_app_routes.js — 사용자 앱(브라우저 지갑)의 페이지·번들·회로·공개 설정 경로(계획 2026-11-20 zkwrapper Task 5).
// 정적 서버(mode3_user_static.js)와 zkWrapper 서버(cia.js, CIA_USER_APP=1)가 함께 쓴다 — 어느 쪽이든 내는 파일과 응답은 같다. 비밀·세션을 받는 경로는 없다.
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
export const USER_DIST = path.join(ROOT, 'mode3', 'user', 'dist');
const ZK = {
  'pi_cred.wasm': 'build/mode3/pi_cred_js/pi_cred.wasm', 'pi_cred_final.zkey': 'build/mode3/pi_cred_final.zkey', 'pi_cred_vkey.json': 'build/mode3/pi_cred_vkey.json',
  'pi_idp.wasm': 'build/mode3/pi_idp_js/pi_idp.wasm', 'pi_idp_final.zkey': 'build/mode3/pi_idp_final.zkey', 'pi_idp_vkey.json': 'build/mode3/pi_idp_vkey.json',
  // 거래 증명(2026-12-25 — circuits/pi_tx.circom): 체인에 나가는 증명. 로그인 때 브라우저가 받아 한 번 만든다
  'pi_tx.wasm': 'build/mode3/pi_tx_js/pi_tx.wasm', 'pi_tx_final.zkey': 'build/mode3/pi_tx_final.zkey', 'pi_tx_vkey.json': 'build/mode3/pi_tx_vkey.json',
  // 추적 기록(2026-11-26 스펙 ppid-account-trace) — 등록부가 켜져 있을 때만 브라우저가 받는다. 없으면 그 요청만 zk_assets_unavailable 이다
  'pi_trace.wasm': 'build/mode3/pi_trace_js/pi_trace.wasm', 'pi_trace_final.zkey': 'build/mode3/pi_trace_final.zkey', 'pi_trace_vkey.json': 'build/mode3/pi_trace_vkey.json',
  // zkLogin 비교 로그인(2026-12-10 스펙 zklogin-comparison-login §4·§7) — 서비스 화면(남의 오리진)이 받아 브라우저에서 증명한다. 증명 키는 서비스 VM 에 보내지 않는다
  'zklogin_like.wasm': 'build/zklogin/zklogin_like_js/zklogin_like.wasm', 'zklogin_like_final.zkey': 'build/zklogin/zklogin_like_final.zkey',
};
/** 서비스 오리진(설정의 rpOrigins)에 CORS 읽기를 여는 이름 — 이 둘뿐이다. 다른 이름의 응답은 그대로(같은 오리진 전용). */
const ZK_CROSS_ORIGIN = new Set(['zklogin_like.wasm', 'zklogin_like_final.zkey']);
/** /zklogin/prove 가 증명 서버의 응답을 기다리는 시간 — 증명 서버는 증명 자식을 5분에 끊는다(그보다 길게). 실제로는 Node fetch(undici)의 응답 대기 상한 300초가 먼저 걸린다 — 증명은 약 30초라 닿지 않는다. */
const ZKLOGIN_PROXY_TIMEOUT_MS = 6 * 60_000;
/** 번들(mode3/user/dist/user.js)이 있는가 — 없으면 서버가 기동을 거부한다(npm run user:build 먼저). */
export const userDistReady = () => fs.existsSync(path.join(USER_DIST, 'user.js'));
/** 지갑 오리진의 CSP(2026-11-17): 이 서버가 낸 스크립트만 돈다 — 인라인·남의 오리진 스크립트·eval 을 막고, wasm(snarkjs·Poseidon)과 blob: 워커(ffjavascript 스레드)만 허용한다.
 *  connect: 'self' 말고 이 페이지가 직접 부르는 오리진들(발급 서버·서비스·체인 노드). */
// scriptHashes: 더 허용할 인라인 스크립트의 'sha256-…'(관리자·운영자 화면 — 최종 검토 I-3). 없으면 인라인 스크립트는 하나도 돌지 않는다.
export function userAppCsp(connect = [], scriptHashes = []) {
  return [
    "default-src 'self'", `script-src 'self' 'wasm-unsafe-eval'${scriptHashes.length ? ' ' + scriptHashes.join(' ') : ''}`, "worker-src 'self' blob:", `connect-src ${["'self'", ...new Set(connect)].join(' ')}`,
    "img-src 'self' data:", "style-src 'self' 'unsafe-inline'", "object-src 'none'", "base-uri 'none'", "frame-ancestors 'none'", "form-action 'none'",
  ].join('; ');
}
/** 관리자·운영자 화면(지갑과 같은 오리진)의 정책 — 사용자 앱보다 좁다: wasm·워커가 없고, 연결은 자기 서버와 connect(상태 패널이 부르는 서비스)뿐이다. */
export function adminPageCsp(connect = [], scriptHashes = []) {
  return [
    "default-src 'self'", `script-src 'self'${scriptHashes.length ? ' ' + scriptHashes.join(' ') : ''}`, "worker-src 'none'", `connect-src ${["'self'", ...new Set(connect)].join(' ')}`,
    "img-src 'self' data:", "style-src 'self' 'unsafe-inline'", "object-src 'none'", "base-uri 'none'", "frame-ancestors 'none'", "form-action 'none'",
  ].join('; ');
}
/** 사용자 앱의 경로를 app 에 붙인다. config(): /user/config 의 본문(부를 때마다 — 서비스 목록이 바뀔 수 있다). csp: 문자열 또는 () => 문자열 — 주면 **이 경로들의 응답에만** 단다
 *  (같은 서버의 다른 페이지 — 관리자 화면 등 — 에는 달지 않는다. 워커 스크립트는 자기 응답의 정책을 따르므로 /dist 에도 단다).
 *  zkloginProverUrl: zkLogin 증명 서버의 주소(문자열 또는 () => 문자열, 기본 MODE3_ZKLOGIN_PROVER_URL) — 없으면 /zklogin/prove 가 503 zklogin_prover_unavailable.
 *  서비스 오리진은 config().rpOrigins 다(정적 서버는 MODE3_RP_ORIGIN, zkIdP 서버는 승인된 서비스) — zkLogin 증명 자료·중계의 CORS 가 이 목록만 연다. */
export function mountUserApp(app, { config, csp = null, sameOriginFrames = [], zkloginProverUrl = process.env.MODE3_ZKLOGIN_PROVER_URL || null }) {
  // sameOriginFrames(2026-12-28): 같은 오리진의 화면이 프레임에 실어도 되는 경로(글자 그대로 일치) — 그 응답만 frame-ancestors 를 'self' 로 낸다(남의 오리진은 여전히 못 싣는다). 기본은 없음(전부 'none')
  const guard = (req, res, next) => {
    if (csp) { const v = typeof csp === 'function' ? csp() : csp; res.set('Content-Security-Policy', sameOriginFrames.includes(req.baseUrl + req.path) ? v.replace("frame-ancestors 'none'", "frame-ancestors 'self'") : v); }
    next();
  };
  /** 요청의 Origin 이 서비스 오리진 목록에 있으면 ACAO 를 달고 그 값을 돌려준다(없으면 null). 응답이 Origin 에 따라 달라지므로 Vary: Origin 은 늘 단다. */
  const serviceCors = (req, res) => {
    res.vary('Origin');
    const o = req.get('Origin'), list = config()?.rpOrigins;
    if (!o || !Array.isArray(list) || !list.includes(o)) return null;
    res.set('Access-Control-Allow-Origin', o);
    return o;
  };
  const file = (...p) => (req, res) => res.sendFile(path.join(ROOT, ...p));
  app.get('/', guard, file('mode3', 'user', 'index.html'));
  // 2026-11-24(사용자 요청): 래퍼 방식에서는 홈(/)이 쓰는 법만 보이고 세션 관리는 /user 다(같은 페이지 — 화면은 주소로 가른다). 다른 방식이면 다음 처리기로 넘긴다
  // (zkWrapper 서버가 아닌 곳의 /user — 예전 zkIdP 사용자 화면 등 — 은 그대로).
  app.get('/user', (req, res, next) => (config()?.wrapper === true ? guard(req, res, () => file('mode3', 'user', 'index.html')(req, res)) : next()));
  app.use('/dist', guard, express.static(USER_DIST));
  app.use('/common', guard, express.static(path.join(ROOT, 'mode3', 'common')));
  // 속성 커밋먼트 도구 — 이 서버의 어떤 API 도 부르지 않는 독립 정적 페이지.
  // 래퍼 방식(2026-11-25 스펙 user-attr-card): 속성은 /user 에서 넣는다 — 표시를 붙여 내면 입력 칸(salt 포함)이 처음부터 숨는다. 다른 방식은 파일 그대로.
  app.get('/attr.html', guard, (req, res) => {
    if (config()?.wrapper !== true) return file('mode3', 'attr.html')(req, res);
    const html = fs.readFileSync(path.join(ROOT, 'mode3', 'attr.html'), 'utf8'), moved = html.replace('<html lang="ko">', '<html lang="ko" data-attr-moved="1">');
    if (moved === html) return res.status(500).type('text/plain').send('attr.html 의 html 태그를 찾지 못했다');   // 표시를 못 붙이면 입력 칸을 내지 않는다
    res.set('Cache-Control', 'no-cache').type('html').send(moved);
  });
  // Google 로그인 중계(2026-11-19): Google 이 받는 "돌아올 주소" 는 공개 도메인이나 localhost 뿐이라 이 서버의 /google-relay 를 등록한다 — 이 화면이 조각(#)에 실려 온
  // ID 토큰을 그 로그인을 시작한 창(서비스 페이지 또는 지갑 창)으로 넘긴다. 이 서버는 토큰을 보지 않는다(조각은 서버에 오지 않는다).
  app.get('/google-relay', guard, file('mode3', 'user', 'google_relay.html'));
  app.get('/google-relay.js', guard, file('mode3', 'user', 'google_relay.js'));
  app.use('/attr', guard, express.static(path.join(ROOT, 'mode3', 'attr'), { index: false }));
  app.get('/zk/:name', guard, (req, res) => {
    const rel = ZK[req.params.name];
    if (!rel) return res.status(404).json({ reason: 'not_found' });
    // zkLogin 자료: 서비스 화면이 읽을 수 있게 CORS(없는 파일의 404 사유도 읽힌다). 같은 이름으로 다시 만들 수 있어(키 생성) immutable 대신 no-cache — 브라우저는 이 크기(617MB)의 응답을 캐시하지 않아 시도마다 다시 받는다(스펙 §7)
    if (ZK_CROSS_ORIGIN.has(req.params.name)) { serviceCors(req, res); res.set('Cache-Control', 'no-cache'); }
    else res.set('Cache-Control', 'public, max-age=31536000, immutable');
    res.sendFile(path.join(ROOT, rel), (err) => { if (err && !res.headersSent) res.status(err.statusCode === 404 ? 404 : 500).json({ reason: err.statusCode === 404 ? 'zk_assets_unavailable' : 'internal' }); });
  });
  // zkLogin 증명 서버 중계(2026-12-10 스펙 zklogin-comparison-login §4·§7): 서비스 화면의 "증명 서버로 만들기" — 몸(토큰·salt·임시 공개키·난수)을 그대로 증명 서버
  // (mode3_zklogin_prover.js, 127.0.0.1)에 넘기고 그 응답을 그대로 돌려준다. 증명 계산은 그 프로세스가 한다(이 서버를 멈추지 않게). 몸은 저장하지도 로그에 남기지도 않는다.
  // 서비스 오리진만 받는다 — 그 밖(오리진 없음 포함)은 증명 서버로 넘기지 않는다(한 번에 수 GB 를 쓰는 계산이다). 이 검사는 브라우저의 남 오리진만 막는다 —
  // 브라우저 밖의 호출자는 Origin 을 마음대로 적는다. 그 경우는 증명 서버가 만료된 토큰·서비스의 ID 가 아닌 aud 를 증명 앞에서 거절해 줄인다(Task 4 검토 M-1).
  app.options('/zklogin/prove', (req, res) => {
    if (serviceCors(req, res)) res.set({ 'Access-Control-Allow-Methods': 'POST', 'Access-Control-Allow-Headers': 'Content-Type', 'Access-Control-Max-Age': '600' });
    res.sendStatus(204);
  });
  app.post('/zklogin/prove', express.json({ limit: '256kb' }), async (req, res) => {
    if (!serviceCors(req, res)) return res.status(403).json({ reason: 'zklogin_origin_not_allowed' });
    const base = typeof zkloginProverUrl === 'function' ? zkloginProverUrl() : zkloginProverUrl;
    if (!base) return res.status(503).json({ reason: 'zklogin_prover_unavailable' });
    if (!req.is('application/json') || req.body === undefined) return res.status(415).json({ reason: 'zklogin_json_only' });
    // 브라우저가 떠나면 증명 서버에 보낸 요청도 끊는다 — 증명 서버가 그 증명 자식을 내린다
    const ac = new AbortController(), timer = setTimeout(() => ac.abort(), ZKLOGIN_PROXY_TIMEOUT_MS);
    res.on('close', () => { if (!res.writableFinished) ac.abort(); });
    try {
      const up = await fetch(new URL('/prove', base), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(req.body), signal: ac.signal });
      const buf = Buffer.from(await up.arrayBuffer());
      res.status(up.status).type(up.headers.get('content-type') || 'application/json').send(buf);
    } catch { if (!res.headersSent && !res.destroyed) res.status(503).json({ reason: 'zklogin_prover_unavailable' }); }
    finally { clearTimeout(timer); }
  });
  // 몸 파서 오류(Task 4 검토 M-3): 깨진 JSON·256kb 넘는 몸은 라우트 앞의 파서(정적 서버는 이 경로 전용 파서, zkIdP 서버는 전역 파서)에서 난다 — 서버 공통 처리기까지 가면
  // zklogin_ 사유도 ACAO 도 없어 서비스 화면이 사유를 읽지 못한다. 이 경로의 오류만 여기서 받는다(두 서버 모두 파서 뒤에 mountUserApp 을 부르므로 여기 닿는다). 몸 조각은 찍지 않는다.
  app.use('/zklogin/prove', (err, req, res, next) => {
    if (res.headersSent) return next(err);
    if (err?.type === 'entity.parse.failed') { serviceCors(req, res); return res.status(400).json({ reason: 'zklogin_bad_request' }); }
    if (err?.type === 'entity.too.large') { serviceCors(req, res); return res.status(413).json({ reason: 'zklogin_payload_too_large' }); }
    next(err);
  });
  app.get('/user/config', guard, (req, res) => res.json(config()));
}
