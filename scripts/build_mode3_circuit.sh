#!/usr/bin/env bash
# Mode 3 회로 셋(pi_cred·pi_idp·pi_tx) 컴파일 + Groth16 셋업. 산출물은 전부 build/mode3/ 아래.
#
#   bash scripts/build_mode3_circuit.sh [pi_cred|pi_idp|pi_tx] [pot21_final.ptau]
#   bash scripts/build_mode3_circuit.sh pi_tx               # (2026-12-25) 거래용 회로만 — 2^14 안이라 pot14_final.ptau 로 된다. 계정 컨트랙트의 검증기 contracts/PiTxVerifier.sol 을 함께 뽑는다
#   bash scripts/build_mode3_circuit.sh pi_trace            # (2026-11-26) 추적 기록 회로만 — 작아서 pot14_final.ptau 로 된다. pi_cred·pi_idp 의 산출물은 건드리지 않는다
#
# 첫 인자가 회로 이름이면 그 회로만 빌드한다(2026-11-13, 스펙 2026-11-12 no-pk-u P7 — pi_idp 만 바꿀 때 pi_cred 의 zkey 를
# 건드리면 배포된 온체인 검증자와 어긋난다). 없으면 지금처럼 둘 다.
#
# 회로를 바꾸면 반드시 이 스크립트로 zkey·vkey·wasm 을 **한 세트로** 다시 만든다 — 셋이 어긋나면 지갑의 로그인이 전부
# bad_proof 가 된다(tests/test_mode3_artifacts.mjs 가 소스와 산출물의 공개 입력 수·순서를 대조한다).
# V11(2026-10-12): pi_idp(세션마다 IdP 에 내는 π_IdP)가 추가됐다. 온체인에 가지 않는다.
# 2026-12-25: 체인에 가는 증명은 거래용 pi_tx 하나다 — solidity 검증기는 pi_tx(PiTxVerifier)와 pi_trace(TraceVerifier)만 만든다. pi_cred 는 서비스가 체인 밖에서만 검증한다(PiCredVerifier.sol 은 없앴다).
#
# == 신뢰 설정에 관한 경고 ==
# snarkjs contribute 는 난수를 섞으므로 빌드마다 키가 바뀐다(재현 불가). 운영이라면 ceremony 가 필요하다.
set -euo pipefail
cd "$(dirname "$0")/.."

NAMES=(pi_cred pi_idp pi_tx)
case "${1:-}" in
  pi_cred|pi_idp|pi_tx|pi_trace) NAMES=("$1"); shift ;;
esac
# pi_trace(스펙 2026-11-26 ppid-account-trace §4.2)는 이름을 줘야만 빌드한다(인자 없는 빌드에는 들어가지 않는다). 2^14 안이라 작은 ptau 를 기본으로 쓴다.
# pi_tx 만 빌드할 때도 작은 ptau 가 기본이다(13,212 제약 — 2^14 안). 셋을 함께 빌드할 때는 큰 ptau 하나로 셋 다 한다.
DEFAULT_PTAU=pot21_final.ptau; case "${NAMES[*]}" in pi_trace|pi_tx) DEFAULT_PTAU=pot14_final.ptau ;; esac
PTAU="${1:-$DEFAULT_PTAU}"
if [ ! -f "$PTAU" ]; then
  echo "$PTAU 가 없습니다. pi_cred 는 2^14 를 넘어 pot21_final.ptau(2^21) 가 필요합니다." >&2
  exit 1
fi

OUT=build/mode3
mkdir -p "$OUT"
rm -f "$OUT/MANIFEST.sha256"   # pack_mode3_build.sh 가 다시 만든다 — 묵은 매니페스트를 새 빌드와 섞어 두지 않는다

for NAME in "${NAMES[@]}"; do
  rm -f "$OUT/${NAME}_0000.zkey" "$OUT/${NAME}_final.zkey" "$OUT/${NAME}_vkey.json"
  echo "=== compile $NAME ==="
  circom "circuits/${NAME}.circom" --r1cs --wasm --sym -o "$OUT" \
    -l circuits -l circuits/lib -l node_modules/circomlib/circuits
  echo "=== groth16 setup $NAME ==="
  npx snarkjs groth16 setup "$OUT/${NAME}.r1cs" "$PTAU" "$OUT/${NAME}_0000.zkey"
  npx snarkjs zkey contribute "$OUT/${NAME}_0000.zkey" "$OUT/${NAME}_final.zkey" --name=mode3 -v -e=mode3-bench
  npx snarkjs zkey export verificationkey "$OUT/${NAME}_final.zkey" "$OUT/${NAME}_vkey.json"

  # pi_tx 의 zkey 가 막 나온 직후, 같은 반복 안에서 솔리디티 검증기를 뽑는다(부분 실패 보호 — 뒤의 회로가 실패해도 PiTxVerifier.sol 은
  # 이 pi_tx_final.zkey 와 짝이 맞은 채로 남는다). 2026-12-25 전에는 pi_cred 의 검증기(PiCredVerifier.sol)를 여기서 뽑았다 — 이제 pi_cred 는 체인에 가지 않는다.
  if [ "$NAME" = "pi_tx" ]; then
    echo "=== solidity verifier (pi_tx) ==="
    # snarkjs 0.7 템플릿의 컨트랙트 이름은 Groth16Verifier 다 — 저장소 관례(PiPkIVerifier)대로 회로 이름으로 바꾼다.
    npx snarkjs zkey export solidityverifier "$OUT/pi_tx_final.zkey" contracts/PiTxVerifier.sol
    sed -i -E 's/contract (Groth16Verifier|Verifier) /contract PiTxVerifier /' contracts/PiTxVerifier.sol
    grep -q 'contract PiTxVerifier' contracts/PiTxVerifier.sol || { echo "PiTxVerifier 이름 치환 실패" >&2; exit 1; }
    grep -q 'uint\[9\] calldata _pubSignals' contracts/PiTxVerifier.sol || { echo "PiTxVerifier 의 공개 입력이 9개가 아니다 — circuits/pi_tx.circom 을 확인" >&2; exit 1; }
  fi
  # pi_trace 도 온체인 검증기를 같은 반복 안에서 뽑는다(contracts/TraceRegistry.sol 이 부른다). 공개 입력 9개(2026-12-04: 계정 주소가 더해졌다).
  if [ "$NAME" = "pi_trace" ]; then
    echo "=== solidity verifier (pi_trace) ==="
    npx snarkjs zkey export solidityverifier "$OUT/pi_trace_final.zkey" contracts/TraceVerifier.sol
    sed -i -E 's/contract (Groth16Verifier|Verifier) /contract TraceVerifier /' contracts/TraceVerifier.sol
    grep -q 'contract TraceVerifier' contracts/TraceVerifier.sol || { echo "TraceVerifier 이름 치환 실패" >&2; exit 1; }
    grep -q 'uint\[9\] calldata _pubSignals' contracts/TraceVerifier.sol || { echo "TraceVerifier 의 공개 입력이 9개가 아니다 — circuits/pi_trace.circom 을 확인" >&2; exit 1; }
  fi
done

for NAME in "${NAMES[@]}"; do
  echo "완료: $OUT/${NAME}_final.zkey, $OUT/${NAME}_vkey.json, $OUT/${NAME}_js/${NAME}.wasm"
done
case " ${NAMES[*]} " in
  *" pi_trace "*) echo "      contracts/TraceVerifier.sol"
                  echo "다음: npx hardhat compile (artifacts/ 의 TraceVerifier·TraceRegistry 갱신)" ;;
  *" pi_tx "*) echo "      contracts/PiTxVerifier.sol"
               echo "다음: npx hardhat compile (artifacts/ 의 PiTxVerifier 갱신) — 그 뒤 검증기·팩토리 재배포(docs/MODE3_DEMO.md '처음 한 번')" ;;
esac
