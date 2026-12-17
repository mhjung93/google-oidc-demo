// 시험이 띄우는 오래 사는 자식을 시험 프로세스와 함께 끝낸다(2026-12-15 미뤄 둔 Minor C1, 후속 G4 에서 도우미 밖으로 꺼냈다 — Mode 2 도우미·시험 파일도 무거운 import 없이 쓴다).
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = fileURLToPath(new URL('../..', import.meta.url));
/** 자식 node 에 미리 읽히는 파일 — fd 3 파이프의 EOF(부모가 어떻게든 끝남)를 보면 끝낸다. spawnSync 로 띄울 때도 이 두 인자와 MODE3_TEST_PARENT_FD·fd 3 'pipe' 를 준다. */
export const EXIT_WITH_PARENT = fileURLToPath(new URL('./exit_with_parent.cjs', import.meta.url));

/** 시험 서버를 띄운다 — 시험 프로세스가 어떻게 끝나든 함께 끝나게. 그전에는 stop() 을 건너뛴 끝(처리되지 않은 오류·process.exit·
 *  감시자의 SIGKILL)에서 자식이 고아로 남았다 — 체인을 쓰는 서버는 hardhat 을 내리면 따라 죽지만 정적 서버(mode3_user_static.js)는 남았다.
 *  자식에게 fd 3 파이프를 주고 exit_with_parent.cjs 를 미리 읽혀, 파이프가 닫히면(부모가 끝남) 자식이 끝난다. 부모 쪽 끝은 unref — 시험의 끝을 붙잡지 않는다.
 *  args: 스크립트 뒤의 인자(hardhat CLI 의 'node --port …' 등). 자식은 한 프로세스여야 한다 — 손자를 띄우는 명령(npx 등)은 손자까지 묶이지 않는다. */
export function spawnTied(script, { cwd = REPO_ROOT, env, out, args = [] }) {
  // process.execPath(2026-12-15 후속 검토 M-6): PATH 의 node 가 시험을 돌리는 node 와 다른 머신(nvm 등)에서도 같은 Node 로 띄운다
  const child = spawn(process.execPath, ['-r', EXIT_WITH_PARENT, script, ...args], { cwd, env: { ...env, MODE3_TEST_PARENT_FD: '3' }, stdio: ['ignore', out, out, 'pipe'] });
  const tie = child.stdio[3];
  if (tie) { tie.on('error', () => {}); tie.unref?.(); }
  return child;
}
