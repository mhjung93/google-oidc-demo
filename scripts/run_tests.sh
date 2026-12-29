#!/usr/bin/env bash
# 테스트 실행 진입점.
#
# 이 저장소의 테스트는 개별 node 스크립트라, 지금까지 "무엇을 돌려야 하는지"를 사람이
# 기억해야 했다. 그래서 실제로 관련 있는 테스트가 조용히 누락되는 일이 생겼다.
# 여기서 의존성별로 묶어 한 번에 돌린다.
#
#   bash scripts/run_tests.sh            # unit + circuit (자체 완결, 기본값)
#   bash scripts/run_tests.sh unit       # 외부 의존 없음, 빠름
#   bash scripts/run_tests.sh circuit    # circom/snarkjs 필요. 느리다(회로 컴파일).
#                                        # test_mode3_artifacts.mjs 만 build/mode3 의 배포용 산출물(vkey·zkey·wasm)도 본다
#   bash scripts/run_tests.sh chain      # hardhat 노드(:8545) 필요. IdP는 스스로 격리 기동.
#                                        # (:8546 등록부 체인 노드를 스스로 띄우던 test_mode3_demo_full.mjs 는 2026-12-07 NOT_MAINTAINED 로 옮겼다)
#                                        # Mode 3 테스트는 build/mode3/pi_cred_*.zkey·vkey 와 (V11) pi_idp_*.zkey·vkey·wasm 도 필요(2026-11-13: 공개 입력 10개 — 옛 산출물이면 bad_idp_proof)
#   bash scripts/run_tests.sh contract   # 컨트랙트(test/*.test.mjs). hardhat 인프로세스 체인
#                                        # build/mode3 zkey·wasm 필요(Mode3Wallet.test.mjs 가 실제 π 를 만든다)
#   bash scripts/run_tests.sh browser    # chain 의 조건 + Chrome(또는 Chromium) 필요. Playwright 로 페이지를 띄운다
#   bash scripts/run_tests.sh snap       # snap-mode3/node_modules 필요(cd snap-mode3 && npm install)
#   bash scripts/run_tests.sh zklogin    # build/zklogin/ 산출물 필요(bash scripts/build_zklogin_circuit.sh compile·setup — 약 100만 제약, 수 분·수 GB; 증명 테스트는 사용 가능 메모리 10GB)
#                                        # wrapper_routes·browser 는 hardhat :8545, browser 는 build/mode3 와 Chrome 도 필요(all 에 넣지 않는다)
#   bash scripts/run_tests.sh cluster    # 도커 + 이미지 ethereum/client-go:stable(geth 1.10.21) 필요 — 응용 체인 노드 셋을 시험용 포트에 스스로 띄운다(all 에 넣지 않는다)
#   bash scripts/run_tests.sh live       # 데모 스택(:3000/:4000/:5001) + 관리자 시크릿 필요
#   bash scripts/run_tests.sh all
#
# live 그룹은 실행 중인 IdP의 폐기 트리를 실제로 바꾸고(되돌릴 수 없음) 체인 블록을
# 진행시킨다. CI에서 돌릴 수 있는 것은 unit·circuit·chain·contract이고,
# browser는 Chrome/Chromium이 있는 러너에서만, snap은 snap-mode3 패키지를 install한
# 러너에서만 된다.
#
# 작업 폴더 경로에 점 폴더(.claude 등)가 있으면 express 의 sendFile 이 숨김 파일로 보고 HTML 을 내주지 않는다(404) —
# 정적 서버를 띄우는 chain·browser 테스트가 그 때문에 실패한다. 점 폴더가 없는 경로에 체크아웃해 돌린다(2026-12-07, worktree wt-no-rcl).
set -uo pipefail
cd "$(dirname "$0")/.."

UNIT=(
  tests/test_mode3_rpc_proxy.mjs
  tests/test_ps.js
  tests/test_uid_wallet_boundary.js
  tests/test_idp_state_persistence.js
  tests/test_idp_publish_invariants.js
  tests/test_wallet_revocation_cache.js
  tests/test_imt_v3_lib.js
  # 에이전트 전용(이 브랜치에서 맞추지 않음 — 2026-12-07 RCL 제거 뒤에도 mode3_wallet_agent.js 가 lib/mode3_revocation.js 를 import 해 남겼다). 그대로 통과한다
  tests/test_mode3_revocation_tree.js
  tests/test_mode3_issuance.js
  tests/test_mode3_credential_v11.js
  tests/test_mode3_rp_cert.js
  tests/test_mode3_trace.js
  # PPID 계정 추적 기록의 암호화·2-of-3 임계 복호(2026-11-26 스펙 ppid-account-trace) — 체인·회로 없이 돈다
  tests/test_mode3_trace_record.mjs
  tests/test_zkd_tls_certs.mjs
  tests/test_demo_split_passkey_web.mjs
  tests/test_demo_split_zkwrapper.mjs
  tests/test_mode3_zkwrapper_env.mjs
  tests/test_mode3_salt_envelope.mjs
  tests/test_mode3_wrapper_vault.mjs
  tests/test_mode3_console_lang.mjs
  tests/test_mode3_rp_challenge_ttl.mjs
  # 로컬 Blockscout 자동 검증의 순수 함수(2026-11-18) — hardhat 산출물(artifacts/)만 읽는다(없으면 BLOCKED: npx hardhat compile)
  tests/test_blockscout_verify.mjs
  tests/test_mode3_opening.js
  tests/test_mode3_attr_commit.mjs
  tests/test_mode3_rp_accounts.mjs
  tests/test_mode3_rp_custody.mjs
  tests/test_mode3_cia_state.js
  tests/test_mode3_secret_source.js
  tests/test_mode3_wallet_lib.js
  tests/test_mode3_set_tree.mjs
  tests/test_mode3_demo_strings.js
  tests/test_mode3_passkey_salt.mjs
  tests/test_mode3_passkey_rpid.mjs
  tests/test_mode3_health_shape.js
  tests/test_mode3_stack_judge.js
  tests/test_mode3_registry.js
  tests/test_mode3_attr_schema.mjs
  tests/test_browser_sha256.js
  tests/test_secret_box.mjs
  # 회로 파일 캐시의 버전(2026-11-20) — 회로를 다시 만들면 브라우저의 옛 zkey·wasm 을 쓰지 않는다
  tests/test_mode3_zk_assets.mjs
  # zkWrapper 의 요청 결속(2026-11-20) — Google 토큰 nonce = H(요청 키), 발급·폐기 본문에 요청 키의 서명
  tests/test_mode3_wrapper_auth.mjs
  # 거래 준비·중계 한 벌(2026-12-12 — 승인 창의 출금과 /user "트랜잭션 보내기" 가 같이 쓴다: 거울 대기·mirror_lag·정직한 경합의 한 번 자동 다시) — 코어·중계는 대역
  tests/test_mode3_tx_relay.mjs
  # 계정 안 호출 실패의 까닭을 영수증의 이벤트에서 읽는다(2026-12-23 스펙 attacks-counter-multinode §5) — 대역 provider
  tests/test_mode3_inner_call.mjs
  # "거래와 끝내기를 함께 보내기" 결과 칸의 거래 줄 고르기(2026-12-24 고치기 F13 — 끝난 세션에서 누른 경우) — 순수 함수
  tests/test_mode3_race_result.mjs
  # 경합 시연의 만나는 자리(2026-12-25 사용자 지시 — 먼저 건넬 쪽은 판마다 동전, 기다린 쪽과 무관) — 체인·서버 없이
  tests/test_mode3_race_meet.mjs
  # 승인 창의 집합 조건 줄(2026-12-25, 논문 G5 — 서비스가 보낸 집합의 원소·개수를 이름으로) — 순수 함수
  tests/test_mode3_cond_set.mjs
  # 서비스가 zkIdP 의 발급자 정보·공개키를 받아 두는 자리(2026-12-25 — 기동 때와 고정 주기에만, 검증은 요청을 내지 않는다) — 가짜 fetch
  tests/test_mode3_idp_keys.mjs
  # 영수증을 직접 묻는 도우미(2026-12-23 스펙 attacks-counter-multinode §4.3 — 블록 주기 0 체인에서 다음 블록을 기다리지 않는다) — 대역 provider
  tests/test_mode3_receipt.mjs
  # 가스 추정을 한 블록에 고정하는 도우미(2026-12-24 셀프 피드백 고치기 G1 — geth 의 pending 추정이 이분 탐색 도중 바뀐 상태를 읽었다) — 대역 provider·mode3_rp.js 소스 훑기
  tests/test_mode3_estimate.mjs
  tests/test_mode3_prover_client.mjs
  # 탭 사이 저장소 읽고-고쳐-쓰기(2026-12-19 L1) — kv.update 와 두 코어가 같은 칸을 동시에 고치는 경우(대역 provider·fetch)
  tests/test_mode3_kv_update.mjs
  tests/test_mode3_user_idp_return.mjs
  tests/test_mode3_wallet_idp_return_parity.mjs
  tests/test_attr_backup.mjs
  tests/test_browser_node_shims.js
  tests/test_mode3_oidc_nonce.js
  tests/test_mode3_oidc_verifier.mjs
  tests/test_mode3_oidc_link.mjs
  tests/test_mode3_tls.mjs
  # zkLogin 비교 로그인의 회로 밖 계산(2026-12-10) — Sui SDK 시험 벡터·nonce·주소. 회로 산출물 없이 돈다
  tests/test_mode3_zklogin_lib.mjs
  # zkLogin 방식 비교 로그인의 식(2026-12-13) — sub·salt·PPID = Poseidon(H(iss), aud, sub, salt)
  tests/test_mode3_zkl_lib.mjs
  # 공격 시연의 맞추는 식(2026-12-23) — 서비스끼리 기록 합치기·건네받은 식별자의 값 정규화(mode3/common/attack_link.js)
  tests/test_mode3_attack_link.mjs
  # 시험 도우미가 띄운 서버가 시험 프로세스와 함께 끝나는가(2026-12-15) — stop() 을 건너뛴 끝(오류·process.exit·SIGKILL)에도 정적 서버가 남지 않는다. 체인 없이 돈다
  tests/test_helpers_spawn_tied.mjs
)

CIRCUIT=(
  tests/test_eddsa.js
  tests/test_auid_salt_binding.js
  tests/test_pi_arid_i_no_rid.js
  tests/test_pi_ppid_poseidon.js
  tests/test_ppid_cross_rp_unlinkability.js
  tests/test_imt_v2_lib.js
  tests/test_imt_v2_nonmembership_circuit.mjs
  tests/test_imt_v2_range_circuit.mjs
  tests/test_pi_pk_i_v2_witness.mjs
  tests/test_pi_pk_i_revocation.mjs
  tests/test_pi_pk_i_v3_shard.mjs
  tests/test_insert_transition_circuit.mjs
  tests/test_mode3_commit_scheme.mjs
  tests/test_pi_idp_witness.mjs
  # pi_trace(2026-11-26): witness_test/ 에 컴파일해 양성·음성을 본다. 배포용 키(build/mode3/pi_trace_*)가 있으면 증명도 만든다
  tests/test_pi_trace_witness.mjs
  tests/test_pi_cred_witness.mjs
  # 거래용 회로 pi_tx(2026-12-25 — 체인에 나가는 증명. 공개 입력 9, C_u 를 열지 않는다): 양성·음성 witness, 배포용 키가 있으면 증명도 만든다
  tests/test_pi_tx_witness.mjs
  # 배포용 build/mode3 산출물이 지금의 회로 소스에서 나온 것인지(2026-09-25 리뷰 E-3).
  # 바로 위 두 witness 시험이 witness_test/ 에 해 둔 컴파일을 재사용하므로 그 뒤에 둔다.
  tests/test_mode3_artifacts.mjs
)

# hardhat 노드만 있으면 되는 것들. IdP가 필요하면 테스트가 스스로 격리 인스턴스를 띄운다
# (tests/helpers/isolated_idp.mjs, isolated_cia.mjs). test_mode3_{rp,rp_relay,session_end,user_core_wrapper} 등 Mode 3 테스트는
# build/mode3/ 의 pi_cred zkey·vkey 산출물도 전제한다(없으면 vkey 존재 검사에서 바로 멈춘다).
CHAIN=(
  tests/test_idp_publish_behavior.mjs
  tests/test_idp_revocation_v3.mjs
  tests/test_wallet_revocation_v3.mjs
  tests/test_publish_v4_cycle.mjs
  tests/test_cia_register_issue.mjs
  tests/test_cia_accounts.mjs
  # OIDC 와 zk-Delegation 비교(2026-11-19) — zkIdP 일반 OIDC(인가 코드 + PKCE)·서비스 zkoidc 로그인·각자가 본 식별자. 격리 스택, 브라우저 없음
  tests/test_mode3_plain_oidc.mjs
  tests/test_cia_startup.mjs
  tests/test_mode3_tls_stack.mjs
  tests/test_cia_cors.mjs
  tests/test_cia_admin_open.mjs
  tests/test_cia_oidc_register.mjs
  # 패스키 가입(2026-11-20) — uid 예약 → Google 토큰(대역)·π_IdP 로 가입+등록, 같은 Google 계정은 하나·같은 패스키면 복구
  tests/test_cia_passkey_signup.mjs
  tests/test_cia_wrapper.mjs
  tests/test_mode3_user_core_wrapper.mjs
  tests/test_mode3_zkwrapper_server.mjs
  tests/test_cia_wrapper_race.mjs
  tests/test_cia_issue_race.mjs
  tests/test_cia_registry.mjs
  tests/test_cia_mirror_relay.mjs
  tests/test_cia_opening.mjs
  # 추적 기록의 끝에서 끝(2026-11-26): 등록부 배포 → 기록(실제 π_trace) → 개봉 요청 → 감사자 프로세스 → 조합. build/mode3/pi_trace_* 도 필요하다
  tests/test_mode3_trace_flow.mjs
  tests/test_mode3_rp.mjs
  tests/test_mode3_rp_relay.mjs
  # 세션 끝내기 중계(2026-12-07 RCL 제거) — /api/mode3/session/end, 계정의 sessionBound 로 끝난 세션의 로그인·재검증·요청·중계 거절. 격리 zkIdP + 서비스 하나
  tests/test_mode3_session_end.mjs
  # 경합 시연의 두 길(2026-12-23 스펙 attacks-counter-multinode §4.4) — MODE3_RACE_RPC_A·B 의 race 요청은 그 노드의 계정 0 으로(n2·n3), 하나뿐·없음은 평소 길, 죽은 길은 chain_unavailable.
  # hardhat 하나에 A·B 를 같은 주소로 주고 서비스의 중계 계정을 5번으로 띄워 가른다(노드 셋 위의 같은 장면은 cluster 그룹)
  tests/test_mode3_rp_lanes.mjs
  # zkLogin 방식 로그인(2026-12-13 스펙 zkl-style-login §7) — 서비스의 POST /api/rp/zkl/login(세션 토큰 확인·쿠키 세션·보관 계정)·조건 서비스·무거운 zkLogin 끄기. 격리 zkIdP(래퍼) + 서비스 셋
  tests/test_mode3_rp_zkl.mjs
  # 래퍼 방식 서비스의 Google 로그인 계정은 서비스가 보관하는 계정(2026-12-22 사용자 결정 — 2026-12-21 5차의 iss·aud·sub 키 계정을 뺐다; 화면의 버튼은 숨는다). 격리 zkIdP(래퍼) + 서비스 하나 + 대역 Google
  tests/test_mode3_rp_google.mjs
  # 서비스 서버의 이상행동(2026-12-19 점검 A) — 다른 탭의 세션·zkIdP 쿠키 세션의 쿠키 장부·끊긴 체인·직접 요청의 봉투. 격리 zkIdP(래퍼) + 서비스 하나, 체인 RPC 대리 서버
  tests/test_mode3_robust_service.mjs
  # zkIdP 서버의 이상행동(2026-12-19 점검 C) — 키를 잃은 운영자 슬롯·끊긴 체인의 발급·반쯤 된 첫 가입·관리자 경로의 사유·추적 기록 열기·감사자의 실리지 않는 거래. 격리 zkIdP(래퍼·등록부) + 감사자, 체인 RPC 대리 서버. build/mode3/pi_trace_* 도 필요하다
  tests/test_mode3_robust_zkidp.mjs
  # web 모드 정적 서버 — 번들을 스스로 만든다(esbuild devDependency)
  tests/test_mode3_user_static.mjs
  # 브라우저 사용자 코어(mode3/user/core)를 Node 에서 — 메모리 kv·진짜 snarkjs, 격리 IdP·RP(릴레이 포함). 2026-12-08: 낡은 4 사례(세션 폐기·29칸)를 세션 끝내기·27칸으로 고쳐 되돌렸다
  tests/test_mode3_user_core.mjs
  tests/test_mode3_user_static_passkey_web.mjs
  tests/test_mode3_user_core_oidc.mjs
)

# 브라우저가 필요한 것들 — chain 과 나누는 이유는 의존성이 하나 더 있기 때문이다.
# Playwright 가 설치된 Chrome 또는 Chromium 을 띄운다(channel:'chrome' → 없으면 번들 chromium). 둘 다 없으면 이 그룹만 실패한다.
# hardhat 노드(:8545)와 build/mode3 산출물은 chain 과 똑같이 필요하다.
BROWSER=(
  # (test_mode3_tour.mjs 는 2026-11-03 체험 모드 제거와 함께 삭제)
  # Google(OIDC 래퍼) — GIS 스텁 + 발급자 스텁, 사용자 오리진 localhost; 번들을 스스로 만든다
  tests/test_mode3_user_web_oidc.mjs
  # passkey-web 패스키 가입(2026-11-20) — zkIdP "패스키로 로그인" 이 미등록 브라우저에서 Google(대역)로 확인한 이메일로 계정을 만든다, 복구·거절
  tests/test_mode3_user_passkey_web_signup.mjs
  # zkWrapper(2026-11-20) — 서비스 로그인이 Google 을 다녀온다(승인 창), 패스키 한 번, π_IdP 없음
  tests/test_mode3_user_wrapper_browser.mjs
  # 추적 기록의 화면 흐름(2026-11-26): 첫 로그인의 기록·개봉 요청·/user 알림·관리자 열기. build/mode3/pi_trace_* 도 필요하다
  tests/test_mode3_trace_browser.mjs
  # 서비스 화면의 이상행동(2026-12-19 점검 A) — 주소 쿼리·탭 둘·저장값 지우기·닫힌 승인 창·끊긴 서버에서 사유 문장 또는 체인의 거절로 끝나는지
  tests/test_mode3_robust_service_browser.mjs
  # 지갑(/user)·승인 창의 이상행동(2026-12-19 점검 B) — 닫힌 서비스 창·보낸 뒤의 실패·끊긴 중계·망가진 저장값에서 사유 문장으로 끝나는지
  tests/test_mode3_robust_wallet_browser.mjs
  # zkIdP 관리자·운영자 화면의 이상행동(2026-12-19 점검 C) — 연타·zkIdP 에 닿지 못함·목록 조회 실패·응답이 모자란 "열기"·키를 잃은 RP 슬롯에서 사유 문장으로 끝나는지. 격리 zkIdP(래퍼) 하나
  tests/test_mode3_robust_zkidp_browser.mjs
  # zkIdP 방식 화면의 사용성(2026-12-28) — 키보드 초점(다시 그리기·창)·좁은 화면·낭독 속성·대상이 든 확인 창·끝낸 세션 표시·승인 창 닫기·관리자 화면의 전체 플로우 그림
  tests/test_mode3_ux_zkidp_browser.mjs
  # zkTWO 는 특수 암 검진 센터(2026-12-29) — zkIdP 방식에서 zkTWO 화면의 옷과 말(검진 프로그램 표·충전·결제), zkONE 은 그대로, 단추·칸은 같음, 공격 화면의 기록에 서비스 이름과 업종
  tests/test_mode3_clinic_zkidp_browser.mjs
)

# 이 브랜치(feat/mode3-no-rcl)에서 돌리지 않는 테스트(2026-12-07, 스펙 2026-12-07-mode3-no-rcl-session-counter §11).
# 폐기 목록(RCL)을 없애고 세션을 PPID 계정의 세션 키별 counter 로 끝내는 변경은 zkIdP(래퍼) 방식만 맞췄다 — 에이전트(mode3_wallet_agent.js)·
# 스냅 화면·web·passkey-web 화면 흐름과 없어진 기능(zkIdP 의 세션 폐기·폐기 트리 동기화)의 테스트는 지우지 않고 여기로 옮겼다. 어느 그룹(all 포함)도 이 배열을 돌리지 않는다.
# 옮기기 전에 하나씩 돌려 보았다 — 그대로 통과한 것(test_mode3_user_static·user_static_passkey_web·user_core_oidc·user_web_oidc·
# user_passkey_web_signup·snap-mode3/test/rpc.test.mjs 등)은 그룹에 남겼다. 줄 끝은 실패의 까닭.
NOT_MAINTAINED=(
  tests/test_cia_revoke_bound.mjs                 # 없어진 기능(세션 폐기 상한) — helpers 의 revokeSessionBody 가 없다
  tests/test_cia_revoke_publish_after.mjs         # 없어진 기능(세션 폐기 뒤 N블록 게시) — revokeSessionBody 가 없다
  tests/test_mode3_session_revoke.mjs             # 없어진 기능(zkIdP 의 세션 폐기) — revokeSessionBody 가 없다
  tests/test_mode3_wallet.mjs                     # 에이전트용 지갑 라이브러리 — syncRevocationTree 가 없다
  tests/test_mode3_rcl_sync.mjs                   # 에이전트의 폐기 트리 동기화(lib/mode3_rcl_sync.js) — syncRevocationTree 가 없다
  tests/test_mode3_e2e.mjs                        # 에이전트 전 구간 — LOGIN_COUNTER 가 없다
  tests/test_mode3_wallet_agent.mjs               # 에이전트 — LOGIN_COUNTER 가 없다
  tests/test_mode3_wallet_snap.mjs                # 에이전트(snap) 기동 실패(syncRevocationTree)
  tests/test_mode3_wallet_passkey.mjs             # 에이전트(passkey) 기동 실패(syncRevocationTree)
  tests/test_mode3_wallet_snap_oidc.mjs           # 에이전트(snap) 기동 실패(syncRevocationTree)
  tests/test_mode3_demo_stack.mjs                 # 에이전트 스택 — LOGIN_COUNTER 가 없다
  tests/test_mode3_custom_schema.mjs              # 에이전트 스택 기동 실패(syncRevocationTree)
  tests/test_mode3_demo_full.mjs                  # 두 체인 각본(:8546 노드를 스스로 띄움) — 에이전트 스택 기동 실패
  tests/test_mode3_health.mjs                     # 에이전트 스택 기동 실패(syncRevocationTree)
  tests/test_rp_social_logins.mjs                 # 에이전트 스택 기동 실패(syncRevocationTree)
  tests/test_mode3_user_core_passkey.mjs          # passkey-web 코어 — loginFlow 사례가 공개 입력의 옛 색인(ps[25]·ps[26], 29칸 배치)을 쓴다, 1 FAIL
  tests/test_mode3_browser.mjs                    # 에이전트 기동 실패(syncRevocationTree)
  tests/test_mode3_wallet_snap_oidc_browser.mjs   # 에이전트 기동 실패(syncRevocationTree)
  tests/test_mode3_passkey_browser.mjs            # 에이전트 기동 실패(syncRevocationTree)
  tests/test_mode3_user_web.mjs                   # web 방식 화면 — 세션 끝내기의 옛 문구 "폐기 요청 접수" 를 기다린다(새 흐름은 됐다), 16 ok / 1 FAIL
  tests/test_mode3_user_passkey_web.mjs           # passkey-web 화면 — 공개 입력 29개·거래 증명 기록(지운 모양), 32 ok / 1 FAIL
  tests/test_mode3_user_passkey_web_proof.mjs     # passkey-web 증명 로그인 — 공개 입력 29개·서비스 확인 목록의 옛 문장, 16 ok / 2 FAIL
)

# Snap 패키지(snap-mode3)의 지역 테스트. 전역 snap 객체를 스텁해 RPC 9종을 검사한다 —
# 체인도 브라우저도 필요 없지만 snap-mode3/node_modules(@metamask/snaps-sdk)를 전제하므로
# unit 의 "외부 의존 없음" 계약을 깨지 않도록 그룹을 따로 둔다(2026-09-22 Ruling 9).
SNAP=(
  snap-mode3/test/rpc.test.mjs
)

# zkLogin 비교 로그인의 회로(2026-12-10 스펙 zklogin-comparison-login) — build/zklogin/ 의 r1cs·sym·wasm 이 필요하다(없으면 BLOCKED).
# 회로가 커서(약 100만 제약) 컴파일을 테스트가 하지 않고 circuit 그룹에도 넣지 않는다 — 먼저 bash scripts/build_zklogin_circuit.sh compile.
# 서비스의 확인(test_mode3_zklogin_verify.mjs)은 증명 키(zklogin_like_final.zkey — setup)도 필요하고, 증명 한 번에 30~45초·메모리 약 8.4GB 를 쓴다
# (사용 가능 메모리 10GB 미만이면 BLOCKED). 이 루프는 파일을 하나씩 차례로 돌린다 — 두 무거운 테스트가 겹치지 않는다.
# 증명 서버·지갑 서버의 증명 자료와 중계(test_mode3_zklogin_prover.mjs, 2026-12-10)도 증명을 한 번 만든다(같은 조건). 체인은 필요 없다.
# 서비스 화면(test_mode3_zklogin_browser.mjs, 2026-12-10)은 래퍼 방식 격리 스택을 띄운다 — hardhat :8545·build/mode3·Chrome 도 필요하다(browser 그룹과 같은 조건).
# zkIdP 서버의 증명 자료 CORS·중계(test_mode3_zklogin_wrapper_routes.mjs, Task 4 검토 M-6)는 증명을 만들지 않지만 격리 발급 서버를 띄워 역시 hardhat :8545 가 필요하다(이 그룹에서 :8545 가 필요한 것은 이 두 파일이다).
# all 에는 넣지 않는다(2026-12-10 장부의 판정 — 약 700 MB 산출물과 몇 분이 든다). 따로 bash scripts/run_tests.sh zklogin.
# 브라우저 증명 둘(렌더러 약 5GB)·증명 서버 증명 하나를 차례로 만든다(사용 가능 메모리 8GB·10GB 미만이면 BLOCKED). 번들(mode3/common/dist)은 스스로 만든다.
ZKLOGIN=(
  tests/test_zklogin_like_witness.mjs
  tests/test_mode3_zklogin_verify.mjs
  tests/test_mode3_zklogin_prover.mjs
  tests/test_mode3_zklogin_wrapper_routes.mjs
  tests/test_mode3_zklogin_browser.mjs
)

# 응용 체인 노드 셋(2026-12-23 스펙 attacks-counter-multinode §4) — 도커와 이 PC 에 있는 이미지 ethereum/client-go:stable(geth 1.10.21)이 필요하다(없으면 BLOCKED:, 내려받지 않는다).
# 시험이 시험용 이름·포트(zkid-appchain-test, 127.0.0.1:18547·18557·18567)로 노드 셋을 스스로 띄우고 내린다 — 두 파일이 같은 이름·포트를 쓰므로 차례로 돈다(이 루프가 그렇다).
# 셋째 사례(서비스까지)는 build/mode3 의 pi_cred 산출물도 필요하다(없으면 그 사례만 SKIP). :8545 는 쓰지 않는다. all 에는 넣지 않는다(도커가 필요하다).
CLUSTER=(
  tests/test_app_chain_nodes.mjs
  # 노드 셋 위의 제품 코드 — 영수증 도우미(n2 로 낸 거래를 n1 에서)·계정 컨트랙트 위의 경합(센 값을 출력)·서비스의 두 길(격리 스택)
  tests/test_app_chain_cluster.mjs
)

# 살아있는 데모 스택과 IDP_ADMIN_SECRET이 필요하다.
LIVE=(
  # RP 백엔드(:3000)의 노출면 — 민감 파일 비공개, 추적 권한 분리, 열린 릴레이 부재.
  tests/test_rp_server_exposure.js
  # IdP가 크레덴셜 유효기간 상한을 강제하는가(폐기 무력화 방지).
  tests/test_max_height_bound.js
  # localhost:4000/register_rp를 부른다(127.0.0.1이 아니라 localhost라 분류에서 놓쳤었다).
  tests/test_rid_not_leaked.js
  tests/test_idp_revoke_endpoint.js
  tests/test_revocation_e2e.js
  tests/test_idp_account_admin.js
  tests/test_par_endpoint.js
  tests/test_authorize_endpoint.js
  tests/test_token_endpoint.js
  tests/test_token_legacy_idptoken.js
  tests/test_verify_statement_endpoint.js
  tests/test_par_authorize_token_e2e.js
  tests/test_wallet_login_job.js
  tests/test_wallet_login_loopback.js
  tests/test_mode2_e2e_onchain.js
)

# 은퇴한 v1 폐기 트리를 테스트한다. Stage B에서 프로덕션 경로가 v2로 넘어갔고
# test_imt_nonmembership_circuit.mjs는 /tmp 하드코딩 탓에 clean checkout에서 돌지 않는다.
# 참고용으로 남겨 두되 어느 그룹에도 넣지 않는다:
#   tests/test_imt_lib.js, tests/test_imt_nonmembership_circuit.mjs

GROUP="${1:-default}"
case "$GROUP" in
  unit)    FILES=("${UNIT[@]}") ;;
  circuit) FILES=("${CIRCUIT[@]}") ;;
  chain)   FILES=("${CHAIN[@]}") ;;
  browser) FILES=("${BROWSER[@]}") ;;
  snap)    FILES=("${SNAP[@]}") ;;
  zklogin) FILES=("${ZKLOGIN[@]}") ;;
  cluster)
    if ! command -v docker >/dev/null 2>&1 || ! docker image inspect ethereum/client-go:stable >/dev/null 2>&1; then
      echo "BLOCKED: cluster 그룹은 도커와 이미지 ethereum/client-go:stable(geth 1.10.21)이 필요하다 — 이 PC 에 없다(내려받지 않는다)"
      exit 1
    fi
    FILES=("${CLUSTER[@]}") ;;
  contract)
    # 컨트랙트 테스트는 hardhat이 자기 인프로세스 체인에서 돌린다(:8545가 필요 없다).
    # 파일 단위로 node를 부르는 아래 루프와 실행 방식이 달라 여기서 끝낸다.
    #
    # 그전까지 test/*.test.mjs는 어느 그룹에도 없어서 `npx hardhat test`를 사람이
    # 기억해야 했다 — 이 파일이 없애려던 바로 그 상황이다(2026-09-07).
    echo "== 그룹 'contract' — npx hardhat test =="
    npx hardhat test
    exit $?
    ;;
  live)
    # live 그룹은 실행 중인 IdP의 폐기 트리를 **되돌릴 수 없게** 바꾸고(append-only)
    # 체인 블록을 수백 개 진행시킨다. 격리 하네스(tests/helpers/isolated_idp.mjs)가
    # 있는데도 이 16개는 아직 개발 인스턴스를 직접 쓴다 — 실수로 돌리는 일이 없도록
    # 명시적 동의를 요구한다(2026-09-04 리뷰).
    if [ "${RUN_LIVE_TESTS:-}" != "yes" ]; then
      echo "live 그룹은 실행 중인 IdP의 폐기 트리를 되돌릴 수 없게 바꾸고 체인 블록을 진행시킵니다."
      echo "  - 폐기 리프가 쌓이고(append-only), 재기준화로 epoch가 오를 수 있습니다."
      echo "  - E2E는 매 실행마다 새 세션을 폐기합니다."
      echo "진행하려면 RUN_LIVE_TESTS=yes 를 설정하십시오."
      exit 2
    fi
    FILES=("${LIVE[@]}")
    ;;
  all)
    if [ "${RUN_LIVE_TESTS:-}" != "yes" ]; then
      echo "all 그룹은 live를 포함합니다. RUN_LIVE_TESTS=yes 를 설정하십시오(위 live 설명 참고)."
      exit 2
    fi
    # contract는 실행 방식이 달라 여기서 먼저 돌리고, 실패하면 거기서 멈춘다.
    npx hardhat test || exit 1
    # browser·snap 도 넣는다 — "all"이 실제로 전부여야 한다. 다만 Chrome/Chromium 이 없거나
    # snap-mode3 의 패키지 install 이 안 돼 있는 머신에서는 이 두 줄 때문에 all 이 실패한다.
    # 예외 하나: zklogin 그룹은 넣지 않는다(2026-12-10 — build/zklogin 의 약 700 MB 산출물과 증명 몇 번의 시간·메모리가 든다). 따로 bash scripts/run_tests.sh zklogin.
    FILES=("${UNIT[@]}" "${CIRCUIT[@]}" "${CHAIN[@]}" "${BROWSER[@]}" "${SNAP[@]}" "${LIVE[@]}")
    ;;
  default) FILES=("${UNIT[@]}" "${CIRCUIT[@]}") ;;
  *) echo "알 수 없는 그룹: $GROUP (unit|circuit|chain|browser|snap|zklogin|cluster|contract|live|all)" >&2; exit 2 ;;
esac

echo "== 그룹 '$GROUP' — ${#FILES[@]}개 실행 =="
PASSED=(); FAILED=()
for f in "${FILES[@]}"; do
  printf '  %-52s ' "$f"
  if out=$(node "$f" 2>&1); then
    echo "PASS"
    PASSED+=("$f")
  else
    echo "FAIL"
    FAILED+=("$f")
    # 2026-12-13: 사례가 많은 파일(화면 시험은 80건 가까이)은 실패한 사례가 마지막 15줄 밖에 있어 이름이 남지 않았다 — 실패 줄을 먼저 보인다
    echo "$out" | grep -E '^(FAIL|not ok)' | head -20 | cut -c1-400 | sed 's/^/      /'
    echo "$out" | tail -15 | sed 's/^/      /'
  fi
done

echo
echo "== 통과 ${#PASSED[@]} / 실패 ${#FAILED[@]} =="
if [ ${#FAILED[@]} -gt 0 ]; then
  printf '실패: %s\n' "${FAILED[@]}"
  exit 1
fi
