#!/usr/bin/env bash
# zkLogin 비교 로그인의 회로(circuits/zklogin_like.circom, 스펙 2026-12-10 zklogin-comparison-login §3) 빌드. 산출물은 전부 build/zklogin/ 아래.
#
#   bash scripts/build_zklogin_circuit.sh compile   # r1cs·sym·wasm + zklogin_like_info.json { constraints, maxBlocks, maxBytes, piCredConstraints }
#   bash scripts/build_zklogin_circuit.sh setup     # Groth16 키(zklogin_like_final.zkey·zklogin_like_vkey.json) — pot21_final.ptau, 메모리 약 10GB
#   bash scripts/build_zklogin_circuit.sh all       # 둘 다
#
# 다른 회로(build/mode3/ 의 pi_cred·pi_idp·pi_trace, Mode 1)의 산출물은 건드리지 않는다 — pi_cred.r1cs 는 제약 수를 읽기만 한다.
# 무거운 단계라 사용 가능 메모리를 먼저 본다: compile 은 6GB, setup 은 10GB 미만이면 BLOCKED 로 멈춘다(FORCE=1 로 넘긴다).
# circuits/lib/circom-rsa-verify 는 git 이 무시하는 중첩 저장소(GPL-3.0)다 — 없으면 컴파일이 include 에서 멈춘다.
#
# == 신뢰 설정에 관한 경고 ==
# snarkjs contribute 는 난수를 섞으므로 빌드마다 키가 바뀐다(재현 불가). 시연용이다(Sui 는 여러 사람의 ceremony 를 거쳤다).
set -euo pipefail
cd "$(dirname "$0")/.."

NAME=zklogin_like
OUT=build/zklogin
PTAU="${PTAU:-pot21_final.ptau}"
SNARKJS=(node --max-old-space-size=16384 node_modules/snarkjs/build/cli.cjs)

avail_gb() { free -g | awk '/^Mem:/ { print $7 }'; }
need_mem() {
  local need=$1 what=$2 have
  have=$(avail_gb || true)
  # free 의 출력을 읽지 못하면(빈 값·숫자 아님) 검사가 조용히 통과하지 않게 멈춘다(리뷰 M4)
  if ! [[ "$have" =~ ^[0-9]+$ ]] && [ "${FORCE:-}" != "1" ]; then
    echo "BLOCKED: $what 전에 사용 가능 메모리를 읽지 못했다(free -g 의 available 칸: '${have}'). 메모리를 직접 확인하고 FORCE=1 로 넘긴다." >&2
    exit 3
  fi
  if [[ "$have" =~ ^[0-9]+$ ]] && [ "$have" -lt "$need" ] && [ "${FORCE:-}" != "1" ]; then
    echo "BLOCKED: $what 에는 사용 가능 메모리 ${need}GB 가 필요하다(지금 ${have}GB). 다른 무거운 프로세스(라이브 데모 등)를 내리거나 FORCE=1 로 넘긴다." >&2
    exit 3
  fi
}

compile() {
  [ -f circuits/lib/circom-rsa-verify/circuits/rsa_verify.circom ] || { echo "circuits/lib/circom-rsa-verify 가 없다(중첩 저장소 — 메인 폴더의 것을 링크한다)" >&2; exit 1; }
  need_mem 6 "컴파일"
  mkdir -p "$OUT"
  rm -f "$OUT/${NAME}.r1cs" "$OUT/${NAME}.sym" "$OUT/${NAME}_info.json"
  rm -rf "$OUT/${NAME}_js"
  echo "=== compile $NAME ==="
  circom "circuits/${NAME}.circom" --r1cs --wasm --sym -o "$OUT" -l circuits/lib
  local maxb constraints pic
  maxb=$(sed -nE 's/^component main .*= *ZkLoginLike\(([0-9]+)\);.*/\1/p' "circuits/${NAME}.circom")
  [ -n "$maxb" ] || { echo "circuits/${NAME}.circom 의 component main 에서 MAXB 를 읽지 못했다" >&2; exit 1; }
  constraints=$("${SNARKJS[@]}" r1cs info "$OUT/${NAME}.r1cs" | sed -nE 's/.*# of Constraints: *([0-9]+).*/\1/p')
  pic=null
  if [ -f build/mode3/pi_cred.r1cs ]; then
    pic=$("${SNARKJS[@]}" r1cs info build/mode3/pi_cred.r1cs | sed -nE 's/.*# of Constraints: *([0-9]+).*/\1/p')
  fi
  printf '{ "constraints": %s, "maxBlocks": %s, "maxBytes": %s, "piCredConstraints": %s }\n' \
    "$constraints" "$maxb" "$((maxb * 64 - 9))" "${pic:-null}" > "$OUT/${NAME}_info.json"
  echo "제약 $constraints (MAXB $maxb, 서명 대상 최대 $((maxb * 64 - 9))바이트) → $OUT/${NAME}_info.json"
}

setup() {
  [ -f "$OUT/${NAME}.r1cs" ] || { echo "$OUT/${NAME}.r1cs 가 없다 — 먼저 compile" >&2; exit 1; }
  [ -f "$PTAU" ] || { echo "$PTAU 가 없다(2^21 이 필요하다)" >&2; exit 1; }
  need_mem 10 "키 생성(groth16 setup)"
  rm -f "$OUT/${NAME}_0000.zkey" "$OUT/${NAME}_final.zkey" "$OUT/${NAME}_vkey.json"
  echo "=== groth16 setup $NAME ==="
  "${SNARKJS[@]}" groth16 setup "$OUT/${NAME}.r1cs" "$PTAU" "$OUT/${NAME}_0000.zkey"
  "${SNARKJS[@]}" zkey contribute "$OUT/${NAME}_0000.zkey" "$OUT/${NAME}_final.zkey" --name=zklogin-like -v -e="zklogin-like-$(date +%s%N)"
  "${SNARKJS[@]}" zkey export verificationkey "$OUT/${NAME}_final.zkey" "$OUT/${NAME}_vkey.json"
  rm -f "$OUT/${NAME}_0000.zkey"
  echo "완료: $OUT/${NAME}_final.zkey, $OUT/${NAME}_vkey.json"
}

case "${1:-}" in
  compile) compile ;;
  setup) setup ;;
  all) compile; setup ;;
  *) echo "사용법: bash scripts/build_zklogin_circuit.sh compile|setup|all" >&2; exit 2 ;;
esac
