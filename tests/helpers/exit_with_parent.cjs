// 시험이 띄운 서버를 시험 프로세스와 함께 끝낸다(2026-12-15 미뤄 둔 Minor C1) — 시험 도우미(spawnTied)가 `node -r <이 파일> <서버>` 로 미리 읽힌다. 서버 코드는 바꾸지 않는다.
// 부모(시험)가 이 프로세스의 fd 3 파이프의 쓰는 쪽을 쥐고 있다. 부모가 어떻게 끝나든(stop() 을 건너뛴 처리되지 않은 오류·process.exit·감시자의 SIGKILL 포함)
// 운영체제가 그 끝을 닫으므로 여기서 EOF 를 보고 끝낸다. unref: 이 읽기만으로는 프로세스를 붙잡지 않는다 — 스스로 끝나는 서버(기동 거부)는 그대로 끝난다.
// stdin 이 아니라 fd 3 인 까닭: 주 스레드가 process.stdin 을 건드리면 증명 라이브러리(ffjavascript)의 워커 스레드가 멈추거나 죽는다(Node 22 에서 확인 — 서비스의 증명 검증이 끝나지 않았다).
// MODE3_TEST_PARENT_FD 가 '3' 일 때만 — 도우미가 그 파이프를 줄 때만 붙는다.
// 2026-12-15 검토 M-1: Node 는 -r 을 워커 스레드에도 적용한다 — 워커에서 fd 3 을 열면 워커가 끝날 때 프로세스 전체의 fd 3 이 닫힌다. 주 스레드에서만.
if (process.env.MODE3_TEST_PARENT_FD === '3' && require('node:worker_threads').isMainThread) {
  const net = require('node:net');
  let s = null;
  try { s = new net.Socket({ fd: 3, readable: true, writable: false }); } catch { s = null; }
  if (s) { s.on('end', () => process.exit(0)); s.on('error', () => process.exit(0)); s.resume(); s.unref(); }
}
