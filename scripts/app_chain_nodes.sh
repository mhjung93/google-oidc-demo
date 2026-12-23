#!/usr/bin/env bash
# 응용 체인 노드 셋(스펙 2026-12-23 attacks-counter-multinode §4) — geth 1.10.21(이 PC 의 ethereum/client-go:stable) Clique, 블록 주기 0,
# 서명 노드 n1 + 일반 노드 n2·n3. 이 PC 의 도커 컨테이너 <이름>-n1..n3 와 네트워크 <이름>-net 이다. 내려받지 않는다(--pull never).
#   APPCHAIN_DIR=빈폴더 bash scripts/app_chain_nodes.sh up   # 새 체인 — 셋을 잇고 확인까지 마쳐야 0(틀리면 까닭 한 줄, 띄운 것은 내린다)
#   bash scripts/app_chain_nodes.sh down                      # 자기 컨테이너·네트워크만(이름 머리로). 데이터 폴더는 지우지 않는다(부르는 쪽 몫)
#   bash scripts/app_chain_nodes.sh status
# 환경 변수(괄호는 기본값): APPCHAIN_NAME(zkid-appchain) · APPCHAIN_ID(31339) · APPCHAIN_PORTS(8547,8557,8567 — n1·n2·n3) · APPCHAIN_DIR(up 에 필수)
#   APPCHAIN_BIND(127.0.0.1 — 쉼표로 여러 주소, 주소마다 -p 하나. 0.0.0.0 은 일부러 줄 때만 쓰고 경고한다)
#   APPCHAIN_VHOSTS(localhost,host.docker.internal — IP 로 온 Host 는 geth 가 따로 받는다) · APPCHAIN_CORS(빈 값 = 브라우저 오리진 없음, 쉼표로 오리진)
# 풀린 계정이 있는 노드다 — 믿는 망의 주소에만 연다. HTTP·WS 로는 n1 이 eth,net,web3,txpool,debug(debug 는 익스플로러의 추적용), n2·n3 이 eth,net,web3 만 낸다.
#   admin·clique·miner·personal 은 내지 않는다 — 잇기·서명자 확인은 컨테이너 안의 IPC 로 한다.
# 노드에 들어가기: docker exec -it zkid-appchain-n1 geth attach --datadir /data /data/geth.ipc   # n2·n3 도 같다(이름만 바꾼다, --datadir 이 없으면 /.ethereum 을 못 만들어 멈춘다)
set -u
cd "$(dirname "$0")/.." || exit 1
NAME="${APPCHAIN_NAME:-zkid-appchain}"; CHAIN="${APPCHAIN_ID:-31339}"; BIND="${APPCHAIN_BIND:-127.0.0.1}"
VHOSTS="${APPCHAIN_VHOSTS:-localhost,host.docker.internal}"; CORS="${APPCHAIN_CORS:-}"
IFS=, read -r P1 P2 P3 <<< "${APPCHAIN_PORTS:-8547,8557,8567}"
IMG="ethereum/client-go:stable"; WANT_VER="1.10.21"; NET="$NAME-net"; NODES="n1 n2 n3"
API1="eth,net,web3,txpool,debug"; API23="eth,net,web3"
IFS=, read -r -a BINDS <<< "$BIND"
HOSTADDR="${BINDS[0]}"; [ "$HOSTADDR" = 0.0.0.0 ] && HOSTADDR=127.0.0.1   # 이 PC 에서 노드를 부를 주소(첫 바인딩)

down() {
  local n
  for n in $NODES; do docker rm -f "$NAME-$n" >/dev/null 2>&1 || true; done
  docker network rm "$NET" >/dev/null 2>&1 || true
  [ -z "$(docker ps -aq --filter "name=^${NAME}-n[123]\$")" ] || { echo "FAIL: 컨테이너가 남았다($NAME-n*)" >&2; return 1; }
}

up() {
  local DIR="${APPCHAIN_DIR:-}" n p b urls="" i=0
  [ -n "$DIR" ] || { echo "FAIL: APPCHAIN_DIR 가 없다(부르는 쪽이 빈 데이터 폴더를 준다)" >&2; return 2; }
  command -v docker >/dev/null 2>&1 || { echo "BLOCKED: docker 가 없다" >&2; return 2; }
  docker image inspect "$IMG" >/dev/null 2>&1 || { echo "BLOCKED: 이미지 $IMG 가 이 PC 에 없다(내려받지 않는다)" >&2; return 2; }
  local ver; ver=$(docker run --rm --pull never "$IMG" version 2>/dev/null | sed -n 's/^Version: //p')
  case "$ver" in "$WANT_VER"*) ;; *) echo "BLOCKED: $IMG 의 geth 가 ${ver:-알 수 없음} 이다(기대 $WANT_VER)" >&2; return 2 ;; esac
  for b in "${BINDS[@]}"; do [ "$b" = 0.0.0.0 ] && echo "경고: APPCHAIN_BIND 에 0.0.0.0 이 있다 — 풀린 계정이 있는 노드를 모든 망에 연다" >&2; done
  [ -z "$(docker ps -aq --filter "name=^${NAME}-n[123]\$")" ] || { echo "FAIL: $NAME-n* 컨테이너가 이미 있다 — down 먼저" >&2; return 1; }
  for p in $P1 $P2 $P3; do ss -ltn | grep -qE "[:.]$p\s" && { echo "FAIL: 포트 $p 가 이미 쓰인다" >&2; return 1; }; done
  mkdir -p "$DIR" && DIR=$(cd "$DIR" && pwd) || return 1
  node scripts/app_chain_genesis.mjs make "$DIR" > "$DIR/make.log" 2>&1 || { echo "FAIL: genesis 를 만들지 못했다 — $DIR/make.log" >&2; return 1; }
  docker network create "$NET" >/dev/null || { echo "FAIL: 네트워크 $NET 를 만들지 못했다" >&2; return 1; }
  trap 'down' EXIT   # 아래에서 실패하면 띄운 것을 내린다(성공하면 trap 을 푼다)
  for n in $NODES; do
    docker run --rm --pull never --user "$(id -u):$(id -g)" -v "$DIR/$n:/data" -v "$DIR/genesis.json:/genesis.json:ro" "$IMG" --datadir /data init /genesis.json > "$DIR/init_$n.log" 2>&1 \
      || { echo "FAIL: $n genesis init 실패 — $DIR/init_$n.log" >&2; return 1; }
  done
  local U1 U2 U3 SIGNER
  U1=$(cat "$DIR/n1/unlock.txt"); U2=$(cat "$DIR/n2/unlock.txt"); U3=$(cat "$DIR/n3/unlock.txt"); SIGNER="${U1##*,}"
  local CORSARG=(); [ -n "$CORS" ] && CORSARG=(--http.corsdomain "$CORS")
  run() { # $1 노드 $2 포트 $3 API, 나머지는 geth 인자
    local n="$1" port="$2" api="$3" pub=() b; shift 3
    for b in "${BINDS[@]}"; do pub+=(-p "$b:$port:8545"); done
    docker run -d --name "$NAME-$n" --network "$NET" --user "$(id -u):$(id -g)" --pull never -v "$DIR/$n:/data" "${pub[@]}" "$IMG" \
      --datadir /data --networkid "$CHAIN" --port 30303 --nodiscover --syncmode full --gcmode archive \
      --http --http.addr 0.0.0.0 --http.port 8545 --http.vhosts "$VHOSTS" "${CORSARG[@]}" --http.api "$api" \
      --password /data/pw --allow-insecure-unlock --miner.gaslimit 30000000 --verbosity 3 "$@" > /dev/null \
      || { echo "FAIL: $n 컨테이너를 띄우지 못했다" >&2; return 1; }
  }
  local WSARG=(--ws --ws.addr 0.0.0.0 --ws.port 8545 --ws.api "$API1"); [ -n "$CORS" ] && WSARG+=(--ws.origins "$CORS")
  run n1 "$P1" "$API1" "${WSARG[@]}" --unlock "$U1" --mine --miner.etherbase "$SIGNER" --miner.gasprice 1 || return 1
  run n2 "$P2" "$API23" --unlock "$U2" || return 1
  run n3 "$P3" "$API23" --unlock "$U3" || return 1
  for n in $NODES; do i=$((i+1)); eval "p=\$P$i"; urls="$urls http://$HOSTADDR:$p"; done
  # 21 계정을 푸는 데 몇 초 걸린다 — check 가 응답을 30초까지 기다린다. 잇기·서명자 확인은 IPC(docker exec … geth attach)로 한다.
  if ! timeout 120 node scripts/app_chain_genesis.mjs check "$DIR" "$NAME" $urls; then
    for n in $NODES; do   # 내리기 전에 멈춘 노드의 마지막 로그 몇 줄을 데이터 폴더에 남긴다(geth 로그에 키는 없다)
      [ "$(docker inspect -f '{{.State.Running}}' "$NAME-$n" 2>/dev/null)" = true ] || { docker logs --tail 20 "$NAME-$n" > "$DIR/dead_$n.log" 2>&1; echo "  $n 이 멈춰 있었다 — $DIR/dead_$n.log" >&2; }
    done
    echo "FAIL: 확인 실패 — 내린다" >&2; return 1
  fi
  trap - EXIT
  echo "up: $NAME-n1(서명) :$P1 · $NAME-n2 :$P2 · $NAME-n3 :$P3 (바인딩 $BIND, vhosts $VHOSTS, CORS ${CORS:-없음}, chainId $CHAIN, 데이터 $DIR)"
}

status() {
  local i=0 n p r
  docker ps -a --filter "name=^${NAME}-n[123]\$" --format '{{.Names}}\t{{.Status}}\t{{.Ports}}'
  for n in $NODES; do i=$((i+1)); eval "p=\$P$i"
    r=$(curl -s -m 3 -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' "http://$HOSTADDR:$p")
    echo "$n :$p ${r:-응답 없음}"
  done
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  status) status ;;
  *) sed -n '2,13p' "$0"; exit 2 ;;
esac
