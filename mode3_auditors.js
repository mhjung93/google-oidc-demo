// mode3_auditors.js — 데모용 감사자 프로세스(스펙 2026-11-26 ppid-account-trace §5·§9). **한 프로세스가 감사자 셋을 흉내 낸다** — 운영이라면 조각마다 다른 주체·다른 기계다.
//   MODE3_AUDITOR_DIR=.local/auditors MODE3_AUDITOR_RPC=http://127.0.0.1:8547 MODE3_TRACE_REGISTRY=0x… node mode3_auditors.js
// 하는 일: 등록부의 OpenRequested 를 지켜보다가, 요청을 본 **뒤에만** 자기 조각으로 부분 복호(D_i + DLEQ 증명)를 만들고, 냈다는 표시(noteShare 거래)를 체인에 남긴다.
// 부분 복호는 조합자(zkWrapper)가 GET /shares/:id 로 가져간다 — 이 프로세스는 auid 를 계산하지 않는다(조각 둘을 합치지 않는다).
//   MODE3_AUDITOR_ACTIVE   응답하는 감사자(기본 "1,2" — 셋 중 둘이면 열린다는 것을 보이려고 3번은 가만히 있는다. 분리 데모 시작 스크립트는 2026-12-21 부터 "1,2,3" 을 넘긴다)
//   거절(2026-12-21 사용자 결정 T7): POST /reject/:id/:i — 감사자 i 가 그 요청에 응답하지 않겠다는 결정. 이 프로세스의 메모리에만 남고(낸 조각과 같은 자리) 체인에는 표시가 없다
//                          (등록부 컨트랙트에 거절 칸이 없다 — 다시 띄우면 사라진다). 한 감사자의 결정은 요청마다 한 번: 승인(응답)한 뒤에는 거절할 수 없고 거절한 뒤에는 승인할 수 없다.
//   MODE3_AUDITOR_AUTO     1(기본): 요청을 보면 바로 응답 · 0: 사람이 승인할 때만 — POST /respond/:id(켜진 감사자 모두) 또는 /respond/:id/:i(감사자 i 한 명 — zkIdP 의 감사자 페이지가 부른다, 2026-12-18)
//                          (분리 데모 시작 스크립트는 2026-12-18 부터 0 을 기본으로 넘긴다 — AUDITOR_AUTO=1 이면 1)
//   MODE3_AUDITOR_SIGNERS  감사자의 체인 계정 번호(기본 "16,17,18" — 등록부를 배포할 때의 순서와 같아야 한다)
//   MODE3_AUDITOR_TOKEN    (필수, 32자 이상) 조합자(zkWrapper)와 나눠 갖는 토큰 — /health 말고는 X-Auditor-Token 헤더가 맞아야 답한다(2026-11-26 검토 I-3:
//                          부분 복호 둘과 /pk 가 있으면 누구나 조합할 수 있으므로, 같은 PC 의 다른 프로세스·브라우저가 연 페이지가 읽거나 승인을 누르지 못하게 한다)
//   MODE3_AUDITOR_CONFIRMATIONS  요청이 실린 블록 뒤로 이만큼 더 쌓인 뒤에만 응답한다(기본 0 — 데모 체인은 거래가 있을 때만 블록이 생긴다. 운영이라면 확정을 기다린다)
//   MODE3_AUDITOR_TX_WAIT_MS     응답 표시 거래(noteShare)를 보내고 블록에 실리기까지 기다리는 상한(기본 20000 — zkIdP 가 감사자를 기다리는 30초 안에 답하게) — 넘기면 그 응답은 trace_respond_failed
// 127.0.0.1 에만 듣는다. 조각의 값은 로그·응답 어디에도 내지 않는다.
// 전제(검토 I-4·M-6): 감사자는 **자기 노드가 보여 주는 체인**을 믿는다 — 노드가 요청·기록을 꾸미면 알림 없는 부분 복호가 나간다. 운영이라면 감사자마다 자기 노드를 쓰고 확정을 기다린다.
// 데모는 노드의 개발 계정으로 거래를 낸다(노드의 RPC 에 닿는 누구나 그 계정으로 낼 수 있다).
import fs from 'node:fs';
import path from 'node:path';
import { timingSafeEqual } from 'node:crypto';
import express from 'express';
import { ethers } from 'ethers';
import { partialDecryptTrace, partToJson, sharePublic } from './lib/mode3_trace_record.js';
import { traceRegistryAt, isAddress, listOpenRequests, traceCtx } from './lib/mode3_trace_chain.js';

const DIR = process.env.MODE3_AUDITOR_DIR || '.local/auditors';
const RPC = process.env.MODE3_AUDITOR_RPC || 'http://127.0.0.1:8547';
const REGISTRY = process.env.MODE3_TRACE_REGISTRY || '';
const PORT = Number(process.env.MODE3_AUDITOR_PORT || 5300);
const AUTO = process.env.MODE3_AUDITOR_AUTO !== '0';
const ACTIVE = (process.env.MODE3_AUDITOR_ACTIVE || '1,2').split(',').map((s) => Number(s.trim())).filter((n) => [1, 2, 3].includes(n));
const SIGNERS = (process.env.MODE3_AUDITOR_SIGNERS || '16,17,18').split(',').map((s) => Number(s.trim()));
const POLL_MS = Number(process.env.MODE3_AUDITOR_POLL_MS || 2000);
const CONF = Math.max(0, Number(process.env.MODE3_AUDITOR_CONFIRMATIONS || 0) | 0);
const TOKEN = process.env.MODE3_AUDITOR_TOKEN || '';
if (TOKEN.length < 32) { console.error('BLOCKED: MODE3_AUDITOR_TOKEN(32자 이상)이 필요하다 — 조합자와 나눠 갖는 토큰'); process.exit(2); }
if (!isAddress(REGISTRY)) { console.error('BLOCKED: MODE3_TRACE_REGISTRY(등록부 주소)가 필요하다'); process.exit(2); }

const pub = JSON.parse(fs.readFileSync(path.join(DIR, 'pk.json'), 'utf8'));
// 조각은 메모리에만 둔다(파일에서 한 번 읽는다). 감사자 i 의 조각은 shares[i].
const shares = Object.fromEntries([1, 2, 3].map((i) => { const j = JSON.parse(fs.readFileSync(path.join(DIR, `auditor${i}.json`), 'utf8')); return [i, { index: i, x: BigInt(j.x) }]; }));
// 조각 파일이 이 디렉터리의 공개 기록(pk.json 의 X_i)과 짝인가 — 다른 키의 조각이 섞여 있으면 낸 부분 복호가 전부 버려진다(검토 M-5)
for (const i of [1, 2, 3]) { const X = await sharePublic(shares[i].x), want = pub.shares.find((s) => s.index === i)?.X; if (!want || X.x.toString() !== want.x || X.y.toString() !== want.y) { console.error(`BLOCKED: 감사자 ${i} 의 조각이 pk.json 의 공개키와 다르다`); process.exit(2); } }
const provider = new ethers.JsonRpcProvider(RPC);
const registry = traceRegistryAt(REGISTRY, provider);
const CHAIN_ID = (await provider.getNetwork()).chainId;
const onchainPk = { x: (await registry.pkAudX()).toString(), y: (await registry.pkAudY()).toString() };
if (onchainPk.x !== pub.pk.x || onchainPk.y !== pub.pk.y) { console.error('BLOCKED: 등록부의 pk_aud 가 이 디렉터리의 키와 다르다 — 등록부를 다시 올리거나(scripts/mode3_trace_setup.mjs) 맞는 디렉터리를 준다'); process.exit(2); }
const signerOf = async (i) => provider.getSigner(SIGNERS[i - 1]);
for (const i of [1, 2, 3]) { const want = await registry.auditors(i - 1), have = await (await signerOf(i)).getAddress(); if (want.toLowerCase() !== have.toLowerCase()) { console.error(`BLOCKED: 감사자 ${i} 의 계정이 등록부의 주소와 다르다`); process.exit(2); } }

const parts = new Map();   // id → { [index]: part(JSON) }
const rejected = new Map();   // id → Set(감사자 번호) — 거절(2026-12-21 T7). 메모리에만 있다
const rejectedOf = (id) => [...(rejected.get(id) ?? [])].sort();
const log = (s) => console.log(`${new Date().toTimeString().slice(0, 8)} ${s}`);
// 응답 표시 거래의 상한(2026-12-19 점검 C#11): 블록에 실리지 않는 거래(노드 재시작·풀에서 사라짐) 하나가 한 줄(busy)에 선 뒤의 모든 응답을 막았다 — 넘기면 그 응답만 실패로 끝내고 줄을 푼다.
// 노드 계정의 거래는 ethers 가 해시를 받은 뒤 그 거래가 보일 때까지 따로 기다리므로(보내기 자체가 끝나지 않는다) 보내기와 기다림을 함께 묶는다. 다시 누르면 체인의 표시를 다시 읽는다.
const TX_WAIT_MS = Math.max(1000, Number(process.env.MODE3_AUDITOR_TX_WAIT_MS || 20_000) | 0);
const bounded = (p, ms) => new Promise((resolve, reject) => { const t = setTimeout(() => reject(new Error('note tx timeout')), ms); p.then((v) => { clearTimeout(t); resolve(v); }, (e) => { clearTimeout(t); reject(e); }); });
// 2026-12-19(L22 — C#11 이 남긴 것): signer.sendTransaction·tx.wait 는 상한이 지나도 그 거래를 묻는 폴러(4초마다)를 프로세스에 남겼다(실리지 않는 거래면 끝없이).
// 해시만 받고(sendUncheckedTransaction) 영수증은 마감까지만 직접 묻는다 — 마감이 지나면 더 묻지 않는다
const sleepMs = (ms) => new Promise((r) => setTimeout(r, ms));
// 셀프 피드백 4차 O20·O22: 승인 표시 거래의 해시를 남겨 답에 싣는다(감사자 i 의 요청 id → 해시). 실패는 시간 초과(나중에 실릴 수 있다 — 해시와 함께)와 되돌림(이름)을 가른다
const noteTxs = new Map();
const noteErr = (msg, extra) => Object.assign(new Error(msg), extra);
async function sendNote(signer, id, digest) {
  const deadline = Date.now() + TX_WAIT_MS;
  let hash;
  try { hash = await signer.sendUncheckedTransaction(await registry.connect(signer).noteShare.populateTransaction(id, digest)); }
  catch (e) { if (e?.code === 'CALL_EXCEPTION') throw noteErr('note tx reverted', { revertName: e?.revert?.name ?? 'unknown' }); throw e; }
  for (;;) {
    const rc = await provider.getTransactionReceipt(hash).catch(() => null);
    if (rc) { if (rc.status !== 1) throw noteErr('note tx reverted', { txHash: hash, revertName: 'unknown' }); return rc; }
    if (Date.now() >= deadline) throw noteErr('note tx timeout', { txHash: hash });
    await sleepMs(Math.min(500, Math.max(0, deadline - Date.now())));
  }
}
let busy = Promise.resolve();
/** 그 요청에 감사자 i 가 응답한다 — 체인에 요청이 있어야 하고(여기서 다시 읽는다), 이미 냈으면 그대로. */
async function respond(id, i) {
  const have = parts.get(id) ?? {};
  if (have[i]) return have[i];
  if (rejected.get(id)?.has(i)) throw new Error('already rejected');   // 거절한 감사자는 승인하지 못한다(결정은 요청마다 한 번)
  const q = await registry.requestOf(id);   // 없는 번호면 던진다 — 체인의 요청 없이는 조각을 쓰지 않는다
  if (CONF > 0 && Number(q.requestedAt) + CONF > await provider.getBlockNumber()) throw new Error('not final yet');
  const r = await registry.recordOf(q.account);   // 2026-12-04: 요청·기록의 키는 계정 주소
  const part = partToJson(await partialDecryptTrace(shares[i], { x: r.c1x, y: r.c1y }, traceCtx({ chainId: CHAIN_ID, registry: REGISTRY, id })));
  if (!((Number(q.shareBits) >> (i - 1)) & 1)) { const rc = await bounded((async () => sendNote(await signerOf(i), id, ethers.id(JSON.stringify(part))))(), TX_WAIT_MS + 2000); noteTxs.set(`${id}:${i}`, rc.hash); }
  have[i] = part; parts.set(id, have);
  log(`요청 ${id}: 감사자 ${i} 가 부분 복호를 냈다`);
  return part;
}
const respondAll = (id) => (busy = busy.then(async () => { for (const i of ACTIVE) if (!rejected.get(id)?.has(i)) await respond(id, i); }).catch((e) => log(`WARN 요청 ${id}: ${String(e?.shortMessage ?? e?.message ?? e).slice(0, 160)}`)));
/** 감사자 한 명만(2026-12-18 감사자 페이지) — 같은 줄(busy)에 세운다. 실패는 부른 쪽에 돌려주고 줄은 끊지 않는다. */
function respondOne(id, i) { const p = busy.then(() => respond(id, i)); busy = p.catch(() => {}); return p; }
/** 감사자 한 명의 거절(2026-12-21 T7) — 같은 줄(busy)에 세워 승인과 엇갈리지 않게. 이미 승인했으면(낸 조각 또는 체인의 표시) 던진다. 이미 거절했으면 그대로. */
function rejectOne(id, i) {
  const p = busy.then(async () => {
    if (rejected.get(id)?.has(i)) return;
    if ((parts.get(id) ?? {})[i] || ((Number((await registry.requestOf(id)).shareBits) >> (i - 1)) & 1)) throw new Error('already approved');
    if (!rejected.has(id)) rejected.set(id, new Set());
    rejected.get(id).add(i);
    log(`요청 ${id}: 감사자 ${i} 가 거절했다(메모리에만 — 체인 표시 없음)`);
  });
  busy = p.catch(() => {}); return p;
}
let seen = 0;
async function tick() {
  const n = Number(await registry.requestCount());
  if (CONF > 0 && seen < n) { const head = await provider.getBlockNumber(); if (Number((await registry.requestOf(seen)).requestedAt) + CONF > head) return; }   // 확정 전이면 다음에 다시 본다
  for (; seen < n; seen++) { log(`요청 ${seen} 을 봤다${AUTO ? '' : ' — 승인 대기(POST /respond/' + seen + ')'}`); if (AUTO) respondAll(seen); if (CONF > 0) { seen++; break; } }
}

const app = express();
app.get('/health', (req, res) => res.json({ ok: true, role: 'auditors', registry: REGISTRY, active: ACTIVE, auto: AUTO, seen }));
// /health 말고는 토큰이 맞아야 한다. Host 도 본다 — 브라우저의 페이지가 이름을 127.0.0.1 로 돌려(DNS 리바인딩) 읽는 길을 막는다. 사용자 지정 헤더라 교차 사이트 폼으로 승인이 눌리지도 않는다.
const tokenOk = (t) => typeof t === 'string' && t.length === TOKEN.length && timingSafeEqual(Buffer.from(t), Buffer.from(TOKEN));
app.use((req, res, next) => {
  if (!['127.0.0.1', 'localhost'].includes(req.hostname)) return res.status(421).json({ error: 'misdirected', reason: 'auditor_misdirected' });
  if (!tokenOk(req.get('X-Auditor-Token'))) return res.status(401).json({ error: 'unauthorized', reason: 'auditor_token_rejected' });
  next();
});
app.get('/pk', (req, res) => res.json({ pk: pub.pk, shares: pub.shares }));   // 공개키와 조각 공개키(X_i)뿐이다
app.get('/requests', async (req, res) => { try { res.json({ requests: (await listOpenRequests(registry)).map((q) => ({ ...q, ready: Object.keys(parts.get(q.id) ?? {}).map(Number), rejected: rejectedOf(q.id) })) }); } catch (e) { res.status(502).json({ error: e.message, reason: 'trace_unavailable' }); } });
app.get('/shares/:id', (req, res) => { const id = Number(req.params.id), have = parts.get(id); if (!Number.isInteger(id) || !have) return res.status(404).json({ error: 'no shares', reason: 'trace_shares_short' }); res.json({ id, parts: Object.values(have) }); });
// 감사자 한 명씩(2026-12-18 감사자 페이지 — 수동 방식의 버튼): i 는 켜진 감사자 번호. 이미 낸 감사자면 같은 결과를 돌려주고 체인에 다시 표시하지 않는다(respond 의 shareBits 검사).
/** 감사자 한 명의 요청(승인·거절)의 같은 검사 — 형식·켜진 감사자·체인의 요청. 막혔으면 답을 보내고 null, 아니면 { id, i }. */
async function oneAuditorReq(req, res) {
  const id = Number(req.params.id), i = Number(req.params.i);
  if (!/^[0-9]{1,9}$/.test(req.params.id)) { res.status(400).json({ error: 'bad id', reason: 'trace_bad_request' }); return null; }
  if (!/^[1-3]$/.test(req.params.i)) { res.status(400).json({ error: 'bad auditor index', reason: 'trace_bad_auditor' }); return null; }
  if (!ACTIVE.includes(i)) { res.status(409).json({ error: 'auditor not active', reason: 'trace_auditor_inactive' }); return null; }
  try { if (id >= Number(await registry.requestCount())) { res.status(404).json({ error: 'unknown request', reason: 'trace_unknown_request' }); return null; } }
  catch { res.status(502).json({ error: 'chain unavailable', reason: 'trace_unavailable' }); return null; }
  return { id, i };
}
const decided = (id) => ({ ready: Object.keys(parts.get(id) ?? {}).map(Number), rejected: rejectedOf(id) });
app.post('/respond/:id/:i', async (req, res) => {
  const a = await oneAuditorReq(req, res); if (!a) return;
  const { id, i } = a;
  try { await respondOne(id, i); }
  catch (e) {
    const msg = String(e?.shortMessage ?? e?.message ?? e).slice(0, 160); log(`WARN 요청 ${id} 감사자 ${i}: ${msg}`);
    if (msg === 'already rejected') return res.status(409).json({ error: 'already rejected', reason: 'trace_already_rejected' });
    // O22: 승인 표시 거래의 시간 초과(풀에 남아 나중에 실릴 수 있다 — 해시)와 되돌림(이름)을 가른다
    if (msg === 'note tx timeout') return res.status(502).json({ error: 'note pending', reason: 'trace_respond_pending', ...(e?.txHash ? { txHash: e.txHash } : {}) });
    if (msg === 'note tx reverted') return res.status(502).json({ error: 'note reverted', reason: 'trace_respond_reverted', revertName: e?.revertName ?? 'unknown', ...(e?.txHash ? { txHash: e.txHash } : {}) });
    return msg === 'not final yet' ? res.status(409).json({ error: 'not final yet', reason: 'trace_not_final' }) : res.status(502).json({ error: 'respond failed', reason: 'trace_respond_failed' });
  }
  res.json({ id, i, ...decided(id), noteTx: noteTxs.get(`${id}:${i}`) ?? null });   // O20: 승인 표시 거래(이번에 낸 것 — 이미 낸 표시면 그때의 해시, 프로세스를 다시 띄웠으면 null)
});
// 거절(2026-12-21 T7): 같은 검사 뒤 메모리에 남긴다 — 이미 승인했으면 409 trace_already_approved, 체인을 읽지 못하면 502 trace_unavailable
app.post('/reject/:id/:i', async (req, res) => {
  const a = await oneAuditorReq(req, res); if (!a) return;
  const { id, i } = a;
  try { await rejectOne(id, i); }
  catch (e) {
    const msg = String(e?.shortMessage ?? e?.message ?? e).slice(0, 160); log(`WARN 요청 ${id} 감사자 ${i} 거절: ${msg}`);
    return msg === 'already approved' ? res.status(409).json({ error: 'already approved', reason: 'trace_already_approved' }) : res.status(502).json({ error: 'chain unavailable', reason: 'trace_unavailable' });
  }
  res.json({ id, i, ...decided(id) });
});
app.post('/respond/:id', async (req, res) => { const id = Number(req.params.id); if (!Number.isInteger(id) || id < 0) return res.status(400).json({ error: 'bad id', reason: 'trace_bad_request' }); await respondAll(id); res.json({ id, ready: Object.keys(parts.get(id) ?? {}).map(Number) }); });
app.listen(PORT, '127.0.0.1', () => log(`감사자(데모 — 한 프로세스가 셋을 흉내) up :${PORT} · 등록부 ${REGISTRY} · 응답 ${ACTIVE.join(',')} · ${AUTO ? '자동' : '수동'}`));
for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => process.exit(0));
for (;;) { try { await tick(); } catch (e) { log(`WARN ${String(e?.shortMessage ?? e?.message ?? e).slice(0, 160)}`); } await new Promise((r) => setTimeout(r, POLL_MS)); }
