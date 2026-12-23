#!/usr/bin/env node
// 응용 체인 노드 셋(스펙 2026-12-23 attacks-counter-multinode §4.1·§4.2)의 재료와 확인 — scripts/app_chain_nodes.sh 가 부른다.
//   node scripts/app_chain_genesis.mjs make <폴더>                     # genesis·노드마다의 keystore·비밀 글 파일(0600)·공개 주소 목록
//   node scripts/app_chain_genesis.mjs check <폴더> <이름 머리> <url1> <url2> <url3>   # 셋을 잇고(IPC) 확인한다(틀리면 까닭 한 줄 + 끝 값 1)
// 계정: hardhat 이 주는 스무 계정(hardhat 패키지의 기본 설정에 든 시험용 문구·경로)과 같은 주소·같은 잔액. n1 은 스물을 번호 순서대로 풀고,
// 그 뒤에 이번 실행에 새로 뽑은 서명자(Clique 서명자 하나) — eth_accounts 는 21개이고 앞의 스물이 번호 순서다. n2 는 13번, n3 은 14번.
// 어떤 키·비밀 글도 출력하지 않는다. 데이터 폴더 밖에 쓰지 않는다.
import fs from 'node:fs';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { createRequire } from 'node:module';
import { execFileSync } from 'node:child_process';
import { ethers } from 'ethers';

const require = createRequire(import.meta.url);
const HH = require('hardhat/internal/core/config/default-config.js');
const CHAIN_ID = Number(process.env.APPCHAIN_ID || 31339);
const RACE = { n2: 13, n3: 14 };   // 다른 곳이 쓰지 않는 번호(0·1·2 중계, 15 배포, 16·17·18 감사자, 19 콘솔)
const GAS_LIMIT = 30_000_000;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const fail = (msg) => { console.error(`FAIL: ${msg}`); process.exit(1); };

/** hardhat 기본 계정 스물(주소·지갑) — 문구·경로·개수·잔액은 hardhat 패키지의 값 그대로. */
function hardhatAccounts() {
  const p = HH.defaultHardhatNetworkHdAccountsConfigParams;
  const root = ethers.HDNodeWallet.fromPhrase(p.mnemonic, p.passphrase || undefined, p.path);
  return Array.from({ length: p.count }, (_, i) => root.deriveChild(p.initialIndex + i));
}

function make(dir) {
  if (!dir) fail('폴더가 없다');
  if (fs.existsSync(path.join(dir, 'genesis.json'))) fail(`${dir} 에 이미 체인 재료가 있다 — 빈 폴더를 준다`);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const hh = hardhatAccounts();
  const signer = ethers.Wallet.createRandom();
  // 가벼운 scrypt(geth 의 --lightkdf 와 같은 N) — 시험용 계정을 노드마다 풀 때 기동이 늦지 않게. 서명자도 같은 데이터 폴더(0700) 안에만 있다.
  const enc = (w, pw) => ethers.encryptKeystoreJsonSync({ address: w.address, privateKey: w.privateKey }, pw, { scrypt: { N: 1 << 12 } });
  const node = (name, list) => {
    const d = path.join(dir, name), ks = path.join(d, 'keystore');
    fs.mkdirSync(ks, { recursive: true, mode: 0o700 });
    const pw = randomBytes(32).toString('hex');
    // 줄 바꿈 없이 — geth 는 이 파일을 줄로 나눠 i 번째 계정에 i 번째 줄을 쓰고 모자라면 마지막 줄을 쓴다(끝의 줄 바꿈은 빈 줄이 된다)
    fs.writeFileSync(path.join(d, 'pw'), pw, { mode: 0o600 });
    // geth 는 keystore 파일을 경로 순서로 늘어놓는다 — 이름 앞의 두 자리가 eth_accounts 의 순서다(check 가 다시 본다).
    list.forEach(([tag, w]) => fs.writeFileSync(path.join(ks, `${tag}-${w.address.slice(2).toLowerCase()}.json`), enc(w, pw), { mode: 0o600 }));
    fs.writeFileSync(path.join(d, 'unlock.txt'), list.map(([, w]) => w.address).join(',') + '\n');
  };
  node('n1', [...hh.map((w, i) => [String(i).padStart(2, '0'), w]), ['99', signer]]);
  node('n2', [['00', hh[RACE.n2]]]);
  node('n3', [['00', hh[RACE.n3]]]);
  const balance = '0x' + BigInt(HH.DEFAULT_HARDHAT_NETWORK_BALANCE).toString(16);
  const alloc = Object.fromEntries(hh.map((w) => [w.address.slice(2).toLowerCase(), { balance }]));
  const genesis = {
    config: {
      chainId: CHAIN_ID, homesteadBlock: 0, eip150Block: 0, eip155Block: 0, eip158Block: 0, byzantiumBlock: 0, constantinopleBlock: 0,
      petersburgBlock: 0, istanbulBlock: 0, berlinBlock: 0, londonBlock: 0, clique: { period: 0, epoch: 30000 },
    },
    difficulty: '0x1', gasLimit: '0x' + GAS_LIMIT.toString(16),
    extradata: '0x' + '00'.repeat(32) + signer.address.slice(2).toLowerCase() + '00'.repeat(65),   // 서명자 하나
    alloc,
  };
  fs.writeFileSync(path.join(dir, 'genesis.json'), JSON.stringify(genesis, null, 2));
  // 공개 값만(주소) — check 와 부르는 쪽이 읽는다.
  fs.writeFileSync(path.join(dir, 'accounts.json'), JSON.stringify({ chainId: CHAIN_ID, hardhat: hh.map((w) => w.address), signer: signer.address, n2: hh[RACE.n2].address, n3: hh[RACE.n3].address }, null, 2));
  console.log(`genesis: chainId ${CHAIN_ID} · 서명자 ${signer.address} · 계정 ${hh.length}(n2=${RACE.n2}번, n3=${RACE.n3}번)`);
}

async function rpc(url, method, params = []) {
  const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }), signal: AbortSignal.timeout(5000) });
  const j = await r.json();
  if (j.error) throw new Error(`${method}: ${j.error.message}`);
  return j.result;
}

/** 컨테이너 안의 IPC 로 관리 동작을 한다(admin·clique 는 HTTP 로 내지 않는다). 결과는 geth 콘솔이 찍은 값 — 문자열·배열·불은 JSON 으로 읽힌다. */
function ipc(container, expr) {
  const out = execFileSync('docker', ['exec', container, 'geth', 'attach', '--datadir', '/data', '--exec', expr, '/data/geth.ipc'], { encoding: 'utf8', timeout: 20_000 }).trim();
  try { return JSON.parse(out); } catch { throw new Error(`IPC ${expr} 의 답을 읽지 못했다: ${out.slice(0, 120)}`); }
}

async function check(dir, name, urls) {
  if (!name || urls.length !== 3) fail('check 에는 이름 머리와 url 셋이 든다');
  const acc = JSON.parse(fs.readFileSync(path.join(dir, 'accounts.json'), 'utf8'));
  const names = ['n1', 'n2', 'n3'].map((n) => `${name}-${n}`);
  const ips = names.map((c) => execFileSync('docker', ['inspect', '-f', `{{(index .NetworkSettings.Networks "${name}-net").IPAddress}}`, c], { encoding: 'utf8' }).trim());
  if (ips.some((x) => !/^\d+\.\d+\.\d+\.\d+$/.test(x))) fail(`컨테이너 IP 를 읽지 못했다(${ips.join(',')}) — 노드가 멈췄다`);
  // 응답을 기다린다(30초)
  for (const u of urls) {
    let ok = false;
    for (let t = 0; t < 60 && !ok; t++) { try { await rpc(u, 'eth_chainId'); ok = true; } catch { await sleep(500); } }
    if (!ok) fail(`${u} 가 30초 안에 답하지 않는다`);
  }
  const ids = await Promise.all(urls.map((u) => rpc(u, 'eth_chainId').then(Number)));
  if (ids.some((x) => x !== acc.chainId)) fail(`chainId 가 다르다: ${ids.join(',')} (기대 ${acc.chainId})`);
  // 잇기: enode 의 주소를 컨테이너 IP 로 바꿔 서로 더한다(--nodiscover 라 스스로 찾지 않는다).
  const enodes = [];
  for (let i = 0; i < 3; i++) enodes.push(String(ipc(names[i], 'admin.nodeInfo.enode')).replace(/@[^:]+:/, `@${ips[i]}:`).replace(/\?.*$/, ''));
  for (let i = 0; i < 3; i++) for (let j = 0; j < 3; j++) if (i !== j) ipc(names[i], `admin.addPeer(${JSON.stringify(enodes[j])})`);
  let peers = [];
  for (let t = 0; t < 40; t++) { peers = await Promise.all(urls.map((u) => rpc(u, 'net_peerCount').then(Number))); if (peers.every((n) => n === 2)) break; await sleep(500); }
  if (!peers.every((n) => n === 2)) fail(`서로 이어지지 않았다: peer ${peers.join('·')} (기대 2·2·2)`);
  const a1 = (await rpc(urls[0], 'eth_accounts')).map((a) => ethers.getAddress(a));
  const want = [...acc.hardhat, acc.signer];
  if (a1.length !== want.length || a1.some((a, i) => a !== want[i])) {
    const k = a1.findIndex((a, i) => a !== want[i]);
    fail(`n1 의 eth_accounts 순서가 hardhat 번호와 다르다(${a1.length}개, 처음 어긋난 자리 ${k})`);
  }
  const a2 = (await rpc(urls[1], 'eth_accounts')).map((a) => ethers.getAddress(a));
  const a3 = (await rpc(urls[2], 'eth_accounts')).map((a) => ethers.getAddress(a));
  if (a2[0] !== acc.n2 || a3[0] !== acc.n3) fail('n2·n3 의 eth_accounts[0] 이 13번·14번이 아니다');
  const signers = ipc(names[0], 'clique.getSigners()').map((a) => ethers.getAddress(a));
  // HTTP 로 낸 API 범위: 관리 이름공간은 답하지 않아야 한다(n1 은 debug 를 낸다 — 익스플로러의 추적용)
  for (const u of urls) for (const m of ['admin_nodeInfo', 'clique_getSigners', 'miner_stop', 'personal_listAccounts']) {
    let open = true; try { await rpc(u, m); } catch (e) { open = !/does not exist|not available/i.test(e.message); }
    if (open) fail(`${u} 가 HTTP 로 ${m} 을 낸다`);
  }
  if (signers.length !== 1 || signers[0] !== acc.signer) fail(`Clique 서명자가 하나(이번 서명자)가 아니다(${signers.length}개)`);
  const bal = BigInt(await rpc(urls[0], 'eth_getBalance', [acc.hardhat[0], 'latest']));
  if (bal !== BigInt(HH.DEFAULT_HARDHAT_NETWORK_BALANCE)) fail(`0번 계정 잔액이 ${bal} 이다`);
  const h0 = Number(await rpc(urls[0], 'eth_blockNumber')); await sleep(2000); const h1 = Number(await rpc(urls[0], 'eth_blockNumber'));
  if (h1 !== h0) fail(`거래가 없는데 블록이 늘었다(${h0} → ${h1}) — 블록 주기가 0 이 아니다`);
  const gl = Number((await rpc(urls[0], 'eth_getBlockByNumber', ['latest', false])).gasLimit);
  console.log(`OK chainId ${acc.chainId} · peer ${peers.join('·')} · n1 계정 ${a1.length}(앞 20 = hardhat 번호 순서, 21번째 = 서명자) · n2=13번 n3=14번 · 서명자 1 · 블록 ${h1}(2초 동안 그대로) · 가스 한도 ${gl}`);
}

const [cmd, dir, ...rest] = process.argv.slice(2);
if (cmd === 'make') make(dir);
else if (cmd === 'check') await check(dir, rest[0], rest.slice(1, 4)).catch((e) => fail(e.message));
else { console.error('쓰는 법: make <폴더> | check <폴더> <이름 머리> <url1> <url2> <url3>'); process.exit(2); }
