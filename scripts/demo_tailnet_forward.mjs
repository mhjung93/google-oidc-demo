#!/usr/bin/env node
// 다른 컴퓨터(시연용 노트북)가 Tailscale 로 분리 데모에 닿게 한다(2026-12-01 — 교내망에서 들어오는 문을 열지 않으려고 Tailscale 을 쓴다).
//   node scripts/demo_tailnet_forward.mjs            # 이 PC 에서 실행. 켜 둔 동안만 이어진다(Ctrl+C 로 끊는다)
// 이 PC 의 Tailscale 주소(100.x)에서만 듣고, 이 PC 밖으로는 닿지 않는 것들을 이어 준다:
//   :3100 → zkONE VM, :3101 → zkTWO VM(이 PC 의 VMware 네트워크 안), :4000·:4001 → 탐색기(이 PC 의 127.0.0.1 에서만 듣는다).
// :5100(zkIdP)·:8547·:8548(체인)은 이미 모든 주소에서 듣고 있어 여기서 잇지 않는다.
// 데모의 주소는 127.0.0.1 로 잡혀 있다(Google 이 돌아오는 https://127.0.0.1:5100/google-relay 등) — 노트북은 자기 127.0.0.1 의 그 포트들을
// 이 PC 의 Tailscale 주소로 넘겨야 한다(윈도우: netsh interface portproxy, 순서는 docs/MODE3_DEMO_SCRIPT.md). 데모 설정·서버는 바꾸지 않는다.
import net from 'node:net';
import { execFileSync } from 'node:child_process';

const RP1 = process.env.RP1_HOST ?? '192.168.226.11', RP2 = process.env.RP2_HOST ?? '192.168.226.12';
const ROUTES = [[3100, RP1, 3100], [3101, RP2, 3101], [4000, '127.0.0.1', 4000], [4001, '127.0.0.1', 4001]];

let bind = process.env.TAILNET_IP ?? null;
if (!bind) {
  try { bind = execFileSync('tailscale', ['ip', '-4'], { encoding: 'utf8' }).trim().split('\n')[0]; }
  catch (e) { console.error(`Tailscale 주소를 읽지 못했다(tailscale ip -4): ${e.message}`); process.exit(1); }
}
// 100.64.0.0/10 — Tailscale 이 주는 주소대. 다른 주소(교내망 등)에서 듣지 않게 확인한다
if (!/^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.\d{1,3}\.\d{1,3}$/.test(bind)) { console.error(`Tailscale 주소가 아니다: ${bind}`); process.exit(1); }

const servers = ROUTES.map(([port, host, to]) => {
  const srv = net.createServer((c) => {
    const up = net.connect({ host, port: to });
    c.pipe(up).pipe(c);
    const drop = () => { c.destroy(); up.destroy(); };
    c.on('error', drop); up.on('error', (e) => { console.error(`:${port} → ${host}:${to} 연결 실패: ${e.code ?? e.message}`); drop(); });
  });
  srv.on('error', (e) => { console.error(`${bind}:${port} 에서 듣지 못했다: ${e.code ?? e.message}`); process.exit(1); });
  srv.listen(port, bind, () => console.log(`${bind}:${port} → ${host}:${to}`));
  return srv;
});
const stop = () => { for (const s of servers) s.close(); process.exit(0); };
process.on('SIGINT', stop); process.on('SIGTERM', stop);
