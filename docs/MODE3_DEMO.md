# Mode 3 데모 — 기동과 시연

설계: `docs/superpowers/specs/2026-09-09-mode3-cia-revocation-design.md`
UI 스펙: `docs/superpowers/specs/2026-09-10-mode3-demo-ui-design.md`
온체인 실행: `docs/superpowers/specs/2026-09-18-mode3-onchain-execution-design.md`

Mode 2 데모(:3000/:4000/:5001)와 **공존**한다. 포트·상태 파일이 다르고 코드를 공유하지 않는다.

## 프로세스와 포트

| 프로세스 | 포트 | 명령 | 상태 파일 |
|---|---|---|---|
| hardhat 노드 | :8545 | `npx hardhat node` | — |
| 등록부 체인 노드 (선택, V10) | :8546 | `HARDHAT_CHAIN_ID=31338 npx hardhat node --port 8546` | — — 아래 "등록부 체인을 별도 노드로" 절. 기본 데모는 :8545 하나에 로그와 거울을 함께 둔다 |
| IdP | :4100 | `node cia.js` | `cia_state.json`, `cia_keys.json` |
| 스냅 에이전트 | :5100 | `node mode3_wallet_agent.js` | `mode3_wallet_state.json` |
| 사용자 페이지(web 모드, 선택) | :5100 | `npm run user:build && node mode3_user_static.js` | — (비밀은 브라우저 IndexedDB 에 암호문) — 에이전트 대신 띄운다 |
| RP | :3100 | `node mode3_rp.js` | `mode3_rp_registration.json`, `mode3_rp_logins.jsonl` |
| RP #2 (선택) | :3101 | `bash scripts/run_mode3_rp2.sh` | `mode3_rp2_registration.json`, `mode3_rp2_logins.jsonl` — 아래 "두 번째 RP" 절 |
| 스냅 serve (`snap` 모드에만) | :8082 | `cd snap-mode3 && npm run serve` | — (비밀은 MetaMask 안에) |
| zkLogin 증명 서버 (zkIdP 방식, 선택 — 2026-12-10) | :5400 (127.0.0.1 만) | `node mode3_zklogin_prover.js` — 분리 데모는 시작 스크립트가 `build/zklogin/` 의 증명 키·wasm·검증 키가 모두 있을 때만 띄운다. 서비스 화면은 :5100 의 `/zklogin/prove` 중계로만 닿는다 | — (받은 토큰·salt 는 저장하지도 로그에 남기지도 않는다) |
| 응용 체인 노드 셋 (분리 데모의 zkIdP 방식 기본, 2026-12-23) | :8547(n1 서명) · :8557(n2) · :8567(n3) | 시작 스크립트가 `scripts/app_chain_nodes.sh up` 으로 띄운다(`APP_NODES=1` 이면 지금까지의 hardhat 노드 하나) — 아래 "응용 체인 노드 셋" 절 | `$LOGS/appchain`(전체 재기동마다 새 체인) |
| (상태 확인) | 세 서버 공통 | `curl -s http://127.0.0.1:4100/mode3/health` (`:3100`·`:5100` 도 같다) | — |

`GET /mode3/health` 는 2026-09-25 에 붙은 상태 엔드포인트다 — 페이지 위쪽의 상태 점 4개가 이것을 읽는다(아래 "상태 패널" 절).

로그 컨트랙트는 `Mode3Log`(V9, 2026-10-01) 하나다 — 폐기 root(`revRoot`)와 등록부 root(`regRoot`) 둘을 들고 있다.

**V10(2026-10-02, 설계 `docs/superpowers/specs/2026-10-02-mode3-revocation-chain-design.md`)**: 그 `Mode3Log` 는 **폐기 체인의
캐노니컬(정본)** 이 되고, 응용 체인마다 **거울(`Mode3Mirror`)** 이 그 두 root 를 받아 적는다. RP·PPID 계정은 **자기 체인의
거울만** 읽고, IdP 가 캐노니컬 게시를 거울로 중계(릴레이)한다. 회로·증명은 바뀌지 않았다. 기본 데모는 :8545 하나에 로그와 거울을
함께 둔다(같은 체인이어도 RP 는 거울만 읽으므로 "게시 → 릴레이 → RP 가 본다" 순서는 그대로 보인다).

## 두 번째 RP — 같은 사용자, 다른 주소 (2026-09-30)

같은 스냅으로 RP 둘에 로그인하면 **RP 마다 다른 PPID 계정**을 받고, IdP 는 어느 쪽인지 모른다는 것을 눈으로 보이는 구성이다.
RP 서버는 포트·이름·오리진·등록 파일이 전부 환경 변수라 인스턴스를 하나 더 띄우면 되고, IdP 는 오리진별로 RP 를 여럿 등록한다.
막고 있던 것은 스냅의 CORS 허용 오리진이 하나뿐이던 점이었고, 이제 `MODE3_RP_ORIGIN` 이 쉼표 목록을 받는다.

1. 스냅을 두 오리진으로 띄운다(이미 떠 있으면 재시작):
   `MODE3_RP_ORIGIN=http://127.0.0.1:3100,http://127.0.0.1:3101 node mode3_wallet_agent.js`
2. 두 번째 RP 를 띄운다: `bash scripts/run_mode3_rp2.sh` — `:3101`, 이름 `demo-rp2`, 등록 파일 `mode3_rp2_registration.json`, 릴레이어 계정 인덱스 1
   (첫 RP 와 같은 계정을 쓰면 팩토리 배포 nonce 가 겹칠 수 있다). 허용 국가·최소 나이도 바꿔 두면 정책이 RP 마다 다르다는 것까지 보인다.
3. 관리자 페이지(`:4100`)에서 두 번째 RP 등록을 승인한다 — 승인되면 RP 가 자기 팩토리·검증자를 배포한다(`:3101` 로그).
4. `http://127.0.0.1:3101` 을 열어 같은 사용자로 로그인한다. 세션 카드의 PPID 와 계정 주소가 `:3100` 의 것과 다르다.
   zk 스냅 페이지의 세션 목록에는 두 RP 가 나란히 보이고, 각 세션을 따로 폐기할 수 있다.

`GET /mode3/health` 의 스냅 응답에는 허용 목록이 `rpOrigins` 로 실린다(`rpOrigin` 은 첫 항목).
스냅의 세션 라우트는 요청 오리진과 세션의 RP 오리진을 대조하므로(9/25 리뷰 D-4·F-1) 한 RP 페이지가 다른 RP 의 세션을 쓸 수 없다.

## 처음 한 번: 배포와 `.env`

0. `bash scripts/build_mode3_circuit.sh pot21_final.ptau` — `build/mode3/` 의 zkey·vkey·wasm 을 한 세트로 만든다(수 분).
   회로를 바꾼 뒤에는 반드시 다시 돌린다. 다른 기계에 `build/` 를 복사해 뒀다면 그것도 다시 옮긴다.
   2026-09-16 회로 변경(트레이스 태그)으로 build/mode3 를 다시 만들었다 — 노트북 등 다른 기계의 build/mode3 도 다시 복사해야 한다.
   회로 V4(2026-09-18)로 build/mode3 를 다시 만들었다 — 다른 기계의 build/mode3 도 다시 복사. 이 스크립트가
   `contracts/PiCredVerifier.sol` 도 만든다.
   회로 V5(2026-09-21, 자격증명 이중 구조)로 build/mode3 를 또 다시 만들었다. **운영 주의 — 회로가 바뀐 뒤의 순서**(하나라도 빠지면
   새 π 가 온체인에서 `InvalidProof` 나 root 불일치로 막힌다):
   (1) `bash scripts/build_mode3_circuit.sh …` — zkey·vkey·wasm 과 `contracts/PiCredVerifier.sol` 재생성.
   (2) `npx hardhat compile` — `artifacts/` 의 `PiCredVerifier` 를 다시 만든다(옛 아티팩트로 배포한 검증기는 새 π 를 `InvalidProof` 로 거절한다).
   (3) IdP: `RevocationLog` 재배포는 필수가 아니다 — 옛 TAG 3 리프는 Poseidon(4, Cf_u) 와 겹치지 않으므로 옛 로그를 그대로 써도 된다.
       새로 배포한다면(아래 3, `.env` 의 `CIA_LOG_ADDRESS` 갱신) `cia_state.json` 도 함께 지워야 한다 — v5→v6 이행은 폐기·pending·epoch 를
       그대로 두므로, 남아 있으면 기동 시 빈 로그와의 root 대조 실패로 종료한다(아래 "재시연 세트" 와 같은 이유).
   (4) RP: `mode3_rp_registration.json` 에서 **`verifierAddress` 와 `factoryAddress` 를 둘 다 지운 뒤** 재시작한다. `factoryAddress` 만 지우면
       RP 가 옛 `verifierAddress`(V4 검증기)를 그대로 다시 써 새 팩토리가 옛 검증기를 가리키고 π 는 여전히 `InvalidProof` 다(`mode3_rp.js` `ensureFactory`).
       env 에 `MODE3_VERIFIER_ADDRESS` 가 있으면 새로 배포한 V5 검증기 주소로 바꾸거나 지운다.
   (5) 상태 파일: 옛 로그를 그대로 쓰면 `cia_state.json` 은 기동 시 v6 로 자동 이행되고(발급 기록만 비움, 폐기 트리 유지) 스냅의
       `mode3_wallet_state.json` 도 v6 로 자동 이행된다(세션·userCred 비움, 등록 유지 — 다음 로그인이 새 C_u 를 받는다). 로그를 새로
       배포했다면 (3) 대로 `cia_state.json` 을 지운다 — 그러면 계정 등록도 사라지므로 스냅 상태 파일도 같이 지우는 편이 맞다.
   로그를 새로 배포하는 쪽을 택하면 아래 "재시연 세트" 를 통째로 한 번 하는 것과 같다.
   회로 V6(2026-09-22, 선택 공개)로 build/mode3 를 또 다시 만들었다 — 순서: (1) `bash scripts/build_mode3_circuit.sh …` (2)
   `npx hardhat compile` (3) RP 등록 파일(`mode3_rp_registration.json`)에서 `verifierAddress`·`factoryAddress`·`attrGateAddress`
   를 **셋 다** 지운 뒤 재시작 — `attrGateAddress` 를 안 지워도 RP 가 알아서 다시 배포하지만(팩토리 주소가 바뀌면 자동으로
   재배포한다, `ensureAttrGate`), 옛 `verifierAddress`·`factoryAddress` 를 남기면 V5 와 같은 문제(새 π 가 옛 검증기에서
   `InvalidProof`)가 난다. (4) IdP 상태는 v7 로 **자동 마이그레이션**된다(코드 변경 불필요) — 계정마다 활성 C_u 를 물려(pending
   에 리프로 넣어) 다음 게시에 나가게 한다. **IdP 기동이 이 v7 이행 리프를 자동 게시한다** — 옛 C_u 로 여전히 증명 가능한
   창이 다음 하트비트까지 열려 있지 않게 한다(2026-09-22 최종 리뷰 Important, Ruling 8). 체인 RPC 가 아직 없으면 게시를
   건너뛰고 경고만 남기므로, 그때는 체인이 뜬 뒤 `/cia/publish` 를 수동으로 호출한다. (5) 스냅 상태도 v7 로 **자동 이행**된다(옛 C_u·세션을 비운다, 등록 자체는 유지) —
   다음 로그인에서 스냅이 새 사용자 자격증명을 자동으로 다시 받는다(`userCredMs > 0`). `RevocationLog` 재배포는 V5 와 같은 이유로
   필수가 아니다.
   회로 V7(2026-09-23, 집합 소속)로 build/mode3 를 다시 만들었다 — 다른 기계의 build/mode3 도 다시 복사. 팩토리·AttrGate 재배포
   필요(V6 증명과 호환 없음).
   회로 V8(2026-09-24, 세션 폐기 — 비멤버십 2개)로 build/mode3 를 또 다시 만들었다(설계
   `docs/superpowers/specs/2026-09-24-mode3-session-revocation-design.md`). **공개 입력은 25개 그대로**라 RP·컨트랙트
   인터페이스는 안 바뀌지만 `contracts/PiCredVerifier.sol` 이 다시 생성되므로 **검증기·팩토리·AttrGate 재배포가 필요하다**
   (V7 검증기는 V8 π 를 `InvalidProof` 로 거절한다). 순서는 V6·V7 과 같다: (1) `bash scripts/build_mode3_circuit.sh …`
   (2) `npx hardhat compile` (3) `mode3_rp_registration.json` 의 `verifierAddress`·`factoryAddress`·`attrGateAddress` 를
   셋 다 지운 뒤 RP 재시작(**팩토리가 바뀌면 PPID 계정 주소도 바뀐다** — 아래 6 의 경고와 같다). (4) IdP 상태는 v8 로 자동
   이행된다(`accounts[uid].sessions = []` — 아래 "세션 폐기(V8)" 절의 주의). 다른 기계의 build/mode3 도 다시 복사한다.
   회로 V9(2026-10-01, 등록부·속성 6슬롯·공개 입력 30)로 build/mode3 를 또 다시 만들었다(설계
   `docs/superpowers/specs/2026-10-01-mode3-v9-registry-design.md`). 사용자 자격증명의 활성 여부가 폐기 트리에서
   **등록부(슬롯 트리)** 로 옮겨갔다 — 폐기 트리에는 이제 세션 리프(`Poseidon(5, Cf_s)`)만 남는다(아래 "세션 폐기(V8)"
   절 끝 참고). 순서: (1) `bash scripts/build_mode3_circuit.sh …` (2) `npx hardhat compile` (3) **로그 재배포가 필수다**
   (V5~V8 과 달리 선택이 아니다 — 등록부 root 를 실을 새 컨트랙트가 필요하다): `CIA_ETH_ADDRESS=<ethAddress> npx hardhat
   run scripts/deploy_mode3_log.cjs --network localhost` 가 (로그 이름이 바뀌어) `Mode3Log`(폐기 root·등록부 root 둘을
   들고 있다)를 배포한다 → 출력의 `CIA_LOG_ADDRESS=0x…` 를 `.env` 에 반영한다. (4) `cia_state.json` 은 지우지 않는다 —
   기동 시 v9 로 자동 이행된다(계정마다 슬롯을 배정하고 활성 자격증명의 리프를 계산해 채운 뒤 게시한다). **단** 로그를
   새로 배포했으므로 폐기 트리 쪽(`revoked`)이 빈 새 로그와 어긋나면 IdP 가 기동을 거부한다 — 이때는 "옛 폐기 리프는
   유지한 채 로그 주소만 바꾼 상태 파일"을 쓸 방법이 없으므로(등록부는 새로 시작해도 폐기 트리 쪽은 옛 리프 그대로라
   마찬가지로 어긋난다) 아래 "재시연 세트"(상태 파일을 백업해 두고 새로 시작)를 탄다. (5) `mode3_rp_registration.json`
   의 `verifierAddress`·`factoryAddress`·`attrGateAddress` 셋을 지운 뒤 RP 재시작(**팩토리가 바뀌므로 PPID 계정 주소도
   바뀐다** — 아래 6 의 경고와 같다). (6) 스냅 상태는 v8 로 자동 이행된다(세션·사용자 자격증명을 비우고 등록은 유지) —
   옛 등록(슬롯 번호가 없다)은 첫 로그인 때 `/cia/slot` 으로 슬롯을 되찾는다. **`snap` 모드로 시연한다면** 등록 키 생성이
   Task 13 에서 스냅 쪽(`snap-mode3/src/index.js`)으로 옮겨 가 `src/` 가 바뀌었으므로, `cd snap-mode3 && npm run build`
   로 `dist/` 를 다시 만든 뒤에 MetaMask 에 스냅을 다시 설치한다(아래 "준비 (처음 한 번)" 절 2). 스냅을 다시
   설치하면 저장된 등록(`snap_manageState`)도 함께 지워지므로 등록부터 다시 해야 한다 — v8 시절의 4속성 등록이
   남아 있었다면 로그인 witness 검사(`validateWitness`)가 `attrs 길이` 로 `bad_witness` 를 던졌을 것이다.
   **V10(2026-10-02, 폐기 체인·거울)은 회로를 바꾸지 않는다** — build/mode3 는 그대로다. 대신 컨트랙트가 바뀌었다: `Mode3Log` 의
   게시 다이제스트가 체인 id·로그 주소를 덮고 접수증 대기열(`requestRevocation`·`pendingSlots`·`isRetired`)이 붙었으며, 거울
   `Mode3Mirror` 가 새로 생겼다. 순서: (1) `npx hardhat compile` (2) 아래 3 으로 **로그와 거울을 새로 배포**하고 출력의 세 줄을
   `.env` 에 반영한다(옛 V9 로그는 새 서명 형식을 받지 않는다) (3) 로그가 바뀌었으므로 아래 "재시연 세트" 를 탄다(상태 파일
   삭제) (4) `mode3_rp_registration.json` 의 `verifierAddress`·`factoryAddress`·`attrGateAddress` 를 지운다 — 팩토리는 이제
   **거울 주소**를 로그 주소로 받으므로 새로 배포해야 한다(**PPID 계정 주소가 바뀐다** — 아래 6 의 경고).
   **V11(2026-10-12, 그림 프로토콜 — 설계 `docs/superpowers/specs/2026-10-12-mode3-v11-figure-protocol-design.md`)**: 회로 둘(`pi_cred`
   공개 입력 33·신규 `pi_idp`)이 바뀌었다. 순서: (1) `bash scripts/build_mode3_circuit.sh pot21_final.ptau`(이제 `pi_idp_*` 도 함께
   만든다) (2) `npx hardhat compile` (3) **로그·거울 재배포 + `cia_state.json`·`mode3_wallet_state.json` 새로 시작** — v11 이하
   IdP 상태 파일은 기동을 거부한다(이행이 없다. 이유: auid 는 스냅만 계산할 수 있어 IdP 가 옛 계정의 auid 를 모르고, 등록부 리프
   식·PPID 식이 바뀌었다). 스냅 상태도 재시연 세트와 같게 지운다 — `cia_state.json` 만 새로 시작하면 `file` 모드 스냅이 등록을
   유지한 채 v9 로 자동 이행되는데, 새 IdP 에는 그 계정이 없어 로그인이 502 `issue_failed`, 재등록이 409 `already_registered` 로
   막힌다. (4) `mode3_rp_registration.json` 의 `verifierAddress`·`factoryAddress`·`attrGateAddress` 를 지운다 — PPID 식이 바뀌어
   **모든 계정 주소가 바뀐다**(위 6 의 경고와 같다) (5) 스냅 상태도 함께 새로 시작한다(`mode3_wallet_state.json` 삭제, 위 (3)) —
   v9 자동 이행 코드(`file` 모드는 등록을 유지하고 `snap` 모드는 등록이 비워지는 것)는 IdP 는 그대로 두고 스냅 상태 파일만 옛
   버전으로 남아 있는 경우를 위한 것이다. (6) 다른 기계라면 `bash scripts/pack_mode3_build.sh` 로 `pi_idp` 가 포함된 세트를
   다시 복사한다 (7) `snap` 모드라면 `cd snap-mode3 && npm run build` 뒤 MetaMask 에 스냅을 다시 설치한다.
   **2026-12-25(거래용 회로 `pi_tx` — 사용자 지시 "거래용 회로를 하나 더 만들어서 해결하자. 필요없는 시그널들 다 빼고, 최대한 간결하게.")**: 체인에 나가는 증명이
   로그인용 `pi_cred` 에서 거래용 `pi_tx`(공개 입력 9개 · 13,212 제약 — 조건과 까닭은 `circuits/pi_tx.circom` 머리말)로 바뀌었다. `pi_cred`·`pi_idp` 는 그대로다(다시 빌드하지 않는다 — 로그인은 그대로).
   순서: (1) `bash scripts/build_mode3_circuit.sh pi_tx`(작은 ptau `pot14_final.ptau` 로 된다) — `build/mode3/pi_tx_*` 와 `contracts/PiTxVerifier.sol` 을 **한 세트로** 만든다.
   저장소의 `PiTxVerifier.sol` 은 그것을 만든 빌드의 키와 짝이다 — 그 빌드의 `build/mode3/pi_tx_final.zkey`·`pi_tx_vkey.json`·`pi_tx_js/` 를 복사해 쓰는 것이 기본이고(`bash scripts/pack_mode3_build.sh` 가 함께 묶는다),
   다시 빌드하면 `PiTxVerifier.sol` 도 바뀐다(커밋해야 한다). (2) `npx hardhat compile` (3) `mode3_rp_registration.json` 의 `verifierAddress`·`factoryAddress` 를 지운 뒤 RP 재시작 — 계정의 검증기가
   `PiTxVerifier` 로 바뀌므로 **모든 PPID 계정 주소가 바뀐다**(아래 6 의 경고). 분리 데모의 시작 스크립트는 재기동마다 등록 파일을 새로 만들고, 아무것도 내리기 전에 이 산출물 셋과 검증기 소스의 짝을 검사한다
   (없거나 어긋나면 `BLOCKED:`). 없어진 것: `contracts/PiCredVerifier.sol`(로그인 증명은 체인에 가지 않는다)·`contracts/AttrGate.sol`(체인 위 속성 공개 — 사용자 결정으로 뺐다)·
   등록 파일의 `attrGateAddress`·`attrGateFactory`·`attrGatePolicy`(남아 있어도 읽지 않는다). 아래 본문의 `PiCredVerifier`·`AttrGate`·"꼬리 15워드"·`Disclosure` 이벤트는 그 날짜 전의 기록이다.
1. `npx hardhat node` (다른 터미널에 상주).
2. `CIA_ADMIN_SECRET=<아무 문자열> node cia.js` — 처음 기동에서 `cia_keys.json`을 만든다. `curl -s 127.0.0.1:4100/cia/public_keys`의 `ethAddress`를 적어 두고 종료한다.
3. `CIA_ETH_ADDRESS=<ethAddress> npx hardhat run scripts/deploy_mode3_log.cjs --network localhost` — `Mode3Log` 와 그것을 가리키는
   `Mode3Mirror`(V10, 같은 체인)를 배포하고 IdP 주소에 1 ETH를 넣는다. 출력의 **세 줄**을 `.env`에 추가한다:
   ```
   CIA_LOG_ADDRESS=0x…          # 캐노니컬 로그 — IdP 가 게시하고, 스냅이 이벤트를 재생해 트리를 만든다
   MODE3_MIRROR_ADDRESS=0x…     # 거울 — RP·스냅 필수(없으면 기동하지 않는다). RP 팩토리도 이 주소를 로그로 받는다
   CIA_MIRRORS=31337=0x…        # IdP 가 중계할 거울 목록(chainid=주소, 쉼표로 여럿)
   ```
   **`CIA_CHAIN_RPCS` 에 그 chainid 항목이 반드시 있어야 한다**(예: `CIA_CHAIN_RPCS=31337=http://127.0.0.1:8545`) — IdP 는 거울의
   RPC 를 거기서 찾고, 없으면 `CIA_MIRRORS 의 chainid 31337 에 대한 RPC 가 CIA_CHAIN_RPCS 에 없다` 로 기동하지 않는다. 스크립트도
   마지막 줄에 같은 주의를 찍는다.
3'. `npx hardhat compile` — RP 가 기동 시 `PiTxVerifier`(2026-12-25 — 그전에는 `PiCredVerifier`)·`Mode3WalletFactory` 를 아티팩트에서 읽어 배포하고, **스냅도 같은 아티팩트로 팩토리·검증자 코드를 대조한다**(2026-09-23 — 스냅 기계에도 `artifacts/` 가 있어야 한다)(`artifacts/` 가
   없으면 RP 로그에 "팩토리 배포 실패", 오프체인 로그인만 된다).
4. `.env`에 `CIA_ADMIN_SECRET=<2의 값>`도 넣는다. (세 서버 모두 `dotenv`로 `.env`를 읽는다. `CIA_*`·`MODE3_*` 키는 이 데모만 쓴다.)
5. RP(mode3_rp.js)는 첫 기동에서 서명키·태그 조각을 만들어 IdP 에 등록하고 **등록 대기** 상태로 뜬다. IdP 관리자 페이지
   (`/admin` → 등록된 RP → 승인)에서 승인하면 5초 안에 arid·pk_trace·cert_s 를 받아 mode3_rp_registration.json 에 두고
   활성화된다. IdP 키를 바꾸거나 cia_state.json 을 지웠으면 이 파일도 지운다(그러면 새 키로 다시 승인받아야 한다).
6. RP 는 승인 뒤 팩토리를 배포해 `mode3_rp_registration.json` 에 `factoryAddress` 를 둔다. 재배포하려면 그 필드를 지우거나
   `MODE3_RP_FACTORY_ADDRESS` 로 덮어쓴다. **주의**: 회로를 다시 빌드한 뒤라면 `verifierAddress` 도 함께 지워야 한다 — 그 필드가 남아 있으면
   새 팩토리가 옛 검증기를 그대로 가리킨다(위 0 의 (4)).
   **경고**: 팩토리를 다시 배포하거나 팩토리 생성자 인자 중 하나라도(`MODE3_MAX_ROOT_AGE`, `MODE3_MAX_LIFETIME_BLOCKS`, 검증기
   주소, `arid`(RP 식별자 — RP 를 다시 등록하면 새로 배정된다), 로그 주소, IdP 키, RP 조합 키 — 생성자 9인자 전부) 바꾸면 모든 PPID 계정 주소가 바뀐다 — 옛 계정의 잔액은 옛 팩토리 주소로만
   접근할 수 있으니, 잔액이 있는 데모를 진행 중이면 먼저 빼낸다. 팩토리가 이미 있으면 RP 는 env 대신 **팩토리의 값**을
   쓰고 경고한다(2026-09-23) — env 를 바꿨는데 안 먹는다면 그 경고를 보라.

V10 환경 변수(2026-10-02). **`CIA_RPC_URL` 의 뜻이 프로세스마다 다르다** — IdP 에게는 캐노니컬(등록부 체인) RPC, RP·스냅에게는
자기가 검증·실행하는 응용 체인 RPC 다. 체인 하나 데모에서는 둘 다 :8545 라 차이가 안 보이지만, 등록부 체인을 따로 띄우면 `.env` 에
넣지 말고 프로세스마다 준다(아래 "등록부 체인을 별도 노드로").

| 키 | 누가 | 뜻 |
|---|---|---|
| `CIA_RPC_URL` | IdP | 캐노니컬 `Mode3Log` 가 있는 등록부 체인 RPC(기본 `http://127.0.0.1:8545`). 게시·접수증 서명의 chainid 가 여기서 나온다 |
| `CIA_RPC_URL` | RP·스냅 | 자기 응용 체인 RPC(거울·팩토리·계정이 있는 곳, 기본 같음) |
| `CIA_LOG_ADDRESS` | IdP·RP·스냅 | 캐노니컬 로그. RP 는 `rp_info` 에 **표시만** 하고 읽지 않는다 |
| `MODE3_MIRROR_ADDRESS` | RP·스냅(필수) | 이 체인의 거울. RP 검증기·팩토리·스냅의 증명 root 가 전부 이것 기준 |
| `MODE3_REV_CHAIN_RPC` | 스냅·`hardhat.config.cjs` | 스냅: 캐노니컬을 읽을 RPC(기본 `CIA_RPC_URL`). 트리는 캐노니컬 이벤트를 **거울 epoch 까지만** 재생해 만든다. hardhat: `--network revchain` 의 URL(기본 `http://127.0.0.1:8546`) |
| `HARDHAT_CHAIN_ID` | `hardhat.config.cjs` | `npx hardhat node` 의 chainid(기본 31337). 두 번째 노드(등록부 체인)를 31338 로 띄울 때만 |
| `CIA_MIRRORS` | IdP | `chainid=거울주소,…` — 중계 대상. 각 chainid 가 `CIA_CHAIN_RPCS` 에 있어야 한다 |
| `CIA_CHAIN_RPCS` | IdP | 응용 체인 RPC 맵(세션 발급 + 거울 중계). 비어 있으면 지금처럼 `CIA_RPC_URL` 의 체인 하나로 채워지지만, 그 기본값은 `CIA_MIRRORS` 검사보다 늦게 생기므로 **거울을 쓰면 응용 체인을 명시적으로 적어야 한다** |
| `CIA_MIRROR_HEARTBEAT_BLOCKS` | IdP | 거울 릴레이 안전망 주기 H_X(그 거울 체인의 블록 수, 기본 50, `0` = 릴레이 전체 끔). 뒤처진 거울을 이 주기 안에 옮긴다. 따라잡은 거울을 위해 캐노니컬 하트비트를 새로 만들지는 않는다(2026-10-05) |
| `CIA_MIRROR_RELAY_ON_PUBLISH` | IdP | 캐노니컬 게시 직후 뒤처진 거울에 바로 중계(기본 `1`). `0` 이면 주기 틱만 — 거울 지연을 눈으로 보이는 시연용(2026-10-05) |
| `CIA_MIRROR_POLL_MS` | IdP | 릴레이 틱 간격(기본 5000) |
| `CIA_PUBLISH_TX_WAIT_MS` | IdP(zkIdP 만) | 게시·거울 거래가 블록에 실리기를 기다리는 상한(기본 30000). 그 기다림은 게시 잠금 안이라, 넘기면 그 게시·릴레이만 실패로 끝나고 잠금을 푼다 — 실리지 않는 거래 하나가 뒤의 발급·저장을 끝없이 세우지 않게(2026-12-15). 다른 방식은 상한 없음 |
| `MODE3_CANONICAL_LOG_ADDRESS`·`MODE3_CANONICAL_CHAIN_ID` | 배포 스크립트 | 둘 다 주면 **거울만** 배포한다(남의 체인의 캐노니컬을 가리킴). 별도 노드 구성 전용 — **`.env` 에 넣지 말 것**(배포 명령에만 붙인다. `.env` 에 있으면 단일 노드 재배포가 거울 전용으로 바뀐다) |

`MODE3_MAX_ROOT_AGE`(RP·계정이 받아들이는 root 나이)는 이제 **거울**의 `lastPublishedBlock` 기준이다 — 거울 릴레이 주기보다
2~3배 크게 둔다(설계 §5, 기본 100 > 50).

선택 env: 스냅의 `MODE3_TTL_BLOCKS`(credential 만료, 기본 300)·`MODE3_HEIGHT_GRID`(max_height 양자화 그리드 — 두 데모 스크립트는 5 로 띄운다: hardhat 은 거래가 있을 때만 블록을 만들어 100 이면 데모 내내 같은 값이 보인다. 5 는 IdP 가 발급 시각을 5블록 창까지 좁힐 수 있어 데모 전용이다, 2026-10-21; 기본 100 — 만료는 스냅이 정하고 IdP 는 그대로 서명), RP·컨트랙트의 `MODE3_MAX_LIFETIME_BLOCKS`(스냅이 정한 만료의 상한 L, 기본 400; TTL+GRID 이상이어야 로그인이 된다)·
`CIA_HEARTBEAT_BLOCKS`(하트비트 재게시 주기, 기본 50, 0=끔)·`CIA_HEARTBEAT_POLL_MS`(기본 5000)·
`CIA_CHAIN_RPCS`(발급을 허용할 체인의 RPC 맵, 기본 `"31337=http://127.0.0.1:8545"`, 비면 자기 RPC 하나 — V10 에서 `CIA_MIRRORS` 를 쓰면 명시 필수, 위 표)·
`MODE3_MAX_ROOT_AGE`(스냅과 **RP 오프체인 로그인·재검증·세션 요청도 같은 상한**으로 받아들이는 게시 root 의 최대 나이,
블록, 기본 100 — 온체인 `RootTooOld` 와 같은 값, 하트비트 주기보다 커야 한다)·
`MODE3_RELAYER_INDEX`(트랜잭션 릴레이어로 쓸 hardhat 계정 인덱스, 기본 0)·`MODE3_RP_FACTORY_ADDRESS`·`MODE3_VERIFIER_ADDRESS`,
`MODE3_VKEY_PATH`(IdP 의 개봉 검증용 vkey, 기본 `build/mode3/pi_cred_vkey.json`), `MODE3_RP_LOGIN_LOG`(RP 로그인 로그, 기본
`mode3_rp_logins.jsonl`, 0600 — 개봉 요청의 재료라 비밀로 둔다). 옛 `CIA_TTL_SECONDS`·`CIA_REVOKE_SKEW_SECONDS`·`CIA_CHAIN_IDS`·`CIA_REVOKE_SKEW_BLOCKS` 는
경고와 함께 무시된다(skew 는 2026-09-21 자격증명 이중 구조에서 제거됐다 — 폐기는 리프 하나라 세션 기록이 필요 없다).
`MODE3_ALLOWED_COUNTRIES`(서비스의 로그인 조건 — 허용 국가 집합. 2026-12-25 전에는 체인의 AttrGate 정책도 같은 값이었다. 쉼표 구분 — 국가 이름(KR,JP) 또는 ISO 3166 numeric(410,392), 스키마 표에
없으면 기동 실패, 기본 `410,392,840,276,250`(= KR,JP,US,DE,FR))·
`MODE3_MIN_AGE`(로그인 조건의 최소 나이, 연 단위, 기본 19).

선택: 운영이라면 RP의 `pk_CIA`를 TOFU가 아니라 env로 박는다 — `curl -s 127.0.0.1:4100/cia/public_keys`의 `pk_CIA.x/y`를 `MODE3_PK_CIA_X`/`MODE3_PK_CIA_Y`에. 단 env 로 박으면 RP 는 기동 때 IdP 에 묻지 않으므로 IdP 하트비트 주기와
`MODE3_MAX_ROOT_AGE` 의 대조 경고(하트비트 ≥ maxRootAge 면 전원이 `root_too_old`)가 나오지 않는다 — 두 값은 사람이 맞춘다(2026-09-23 최종 리뷰 M4).

## 다른 기계에 설치 — Windows 11 + WSL2 (2026-10-09)

데모 스택은 전부 로컬(체인·IdP·스냅·RP 가 `127.0.0.1` 에 묶임)이라 **다른 기계에서도 그 기계 안에서 그대로 띄우면 된다.** 외부 주소로
노출하는 길은 없다 — RP 오리진이 `cert_s` 에 서명돼 있고, 스냅의 허용 오리진(`snap-mode3/src/index.js` `WALLET_ORIGINS`)이
`127.0.0.1:5100`/`localhost:5100` 상수이며, 세 서버가 `app.listen(PORT, '127.0.0.1')` 이기 때문이다. 다른 PC 에서 보기만
하려면 SSH 포트 포워딩(`ssh -L 3100:127.0.0.1:3100 -L 4100:127.0.0.1:4100 -L 5100:127.0.0.1:5100 -L 8545:127.0.0.1:8545 …`)이
코드 변경 없이 된다 — 그쪽 브라우저의 오리진도 `127.0.0.1` 이라 인증서·CORS·스냅이 그대로 맞는다.

**WSL2 에서.** WSL 안에서 리슨하는 포트는 Windows 의 `localhost`/`127.0.0.1` 로 자동 포워딩되므로(루프백 바인딩이어도) Windows 쪽
브라우저·MetaMask 로 `http://127.0.0.1:3100`(RP)·`:5100`(스냅)·`:4100/admin`(관리자)·RPC `http://127.0.0.1:8545`·스냅 `localhost:8082` 에
그대로 닿는다. 주의 네 가지:
1. 저장소는 **WSL 파일시스템**(`~/google-oidc-demo`)에 둔다 — `/mnt/c/...` 는 느리고, 상태 파일을 `0600` 으로 쓰는 코드·심링크가
   NTFS 마운트에서 어긋난다.
2. **clone 도 WSL 안에서** 한다 — Windows git 의 `autocrlf` 가 `scripts/*.sh` 를 CRLF 로 바꾸면 `bash scripts/run_tests.sh` 가 깨진다.
3. Node 22 는 WSL 안에 nvm 으로(`nvm install 22`). circom 은 필요 없다(아래처럼 build 를 복사한다).
4. 페이지는 `localhost` 가 아니라 **`127.0.0.1`** 로 연다(이 머신에서와 같은 규칙 — 스냅의 CORS 허용 목록이 `http://127.0.0.1:3100`).

**git 에 없는 것을 챙긴다**(`.gitignore`: `build/`, `artifacts/`, `*.ptau`, `*.zkey`, `.env`, 상태 파일).
- `build/mode3/` — 회로 재빌드는 circom 2.1.9 + `pot21_final.ptau`(2.3GB) 가 필요하니 **복사**한다. 이 머신에서
  `bash scripts/pack_mode3_build.sh` 가 런타임이 읽는 셋(`pi_cred_final.zkey`·`pi_cred_vkey.json`·`pi_cred_js/`, 약 27MB)만 묶고
  `MANIFEST.sha256` 을 넣는다. 받는 쪽은 저장소 루트에서 `tar -xzf … && sha256sum -c build/mode3/MANIFEST.sha256`.
- `artifacts/` — 받는 쪽에서 `npx hardhat compile` 한 번(RP 의 팩토리 배포, 스냅의 참조 코드 대조가 읽는다).
- `.env` — **복사하지 않는다**(비밀값·이 머신의 컨트랙트 주소). 위 "처음 한 번" 1~4 로 새로 만든다. Mode 1/2 키(Google OAuth, V4 주소)는
  Mode 3 에 필요 없다.
- 상태 파일(`cia_keys.json`·`cia_state.json`·`mode3_wallet_state.json`·`mode3_rp_registration.json`) — 가져가지 않는다. 새 체인이라
  새로 시작하고, RP 는 첫 기동에서 등록 → 관리자 승인 → 팩토리 자동 배포 순서로 활성화된다(위 5·6).

```bash
# WSL Ubuntu
nvm install 22
git clone https://github.com/mhjung93/google-oidc-demo.git && cd google-oidc-demo && git checkout feat/mode3-v11 && npm install
tar -xzf ~/mode3_build_YYYYMMDD.tar.gz && sha256sum -c build/mode3/MANIFEST.sha256   # 이 머신의 pack_mode3_build.sh 산출물
npx hardhat compile
# 이어서 위 "처음 한 번: 배포와 .env" 1~6, 그다음 "매번: 기동 순서"
```
스냅 모드는 `cd snap-mode3 && npm install && npm run build` 와 MetaMask Flask(아래 "준비 (처음 한 번)")를 더 전제한다. WSL 안에
Chrome 이 없으면 `browser` 테스트 그룹은 `BLOCKED` 로 끝나지만 데모와는 무관하다.

## 매번: 기동 순서

```
npx hardhat node                # 이미 떠 있으면 생략
node cia.js                     # :4100
node mode3_wallet_agent.js      # :5100
node mode3_rp.js                # :3100 (기동 시 IdP 에서 pk_CIA 를 받아 고정 — IdP 가 먼저 떠 있어야 한다)
```

RP 는 등록 파일이 없거나 승인 전이면 IdP 에 등록/조회하므로 IdP 가 먼저 떠 있어야 한다.

**거울 릴레이(V10, 2026-10-05 개정).** IdP 는 캐노니컬 게시(발급·폐기에 따른 등록부 변경, 세션 리프, 정규 하트비트)가 성공하면
**곧바로** 뒤처진 거울에 그 게시를 옮긴다(`CIA_MIRROR_RELAY_ON_PUBLISH`, 기본 켬). 그래서 폐기·발급이 RP 에 보이는 시점은
"캐노니컬 게시 + 거울 체인 tx 하나" 다. 거울마다 `CIA_MIRROR_POLL_MS`(5초) 틱은 안전망으로 남아, 중계가 실패했거나 누가 중간
epoch 만 올려 둔 거울을 `CIA_MIRROR_HEARTBEAT_BLOCKS`(50블록) 안에 따라잡게 한다. **따라잡은 거울을 위해 캐노니컬 하트비트를 새로
만들지는 않는다** — 거울의 신선도는 캐노니컬 정규 하트비트(`CIA_HEARTBEAT_BLOCKS`, 등록부 체인 블록)가 정한다. 그러므로
`CIA_HEARTBEAT_BLOCKS` 의 시간(등록부 체인 블록 × 블록 시간)이 각 응용 체인의 `MODE3_MAX_ROOT_AGE` 시간(응용 체인 블록 × 블록
시간)보다 짧아야 한다 — 아니면 그 체인의 거울이 늙어 전원 `root_too_old`·`RootTooOld` 로 막힌다. hardhat 은 tx 가 있을 때만
블록을 만들므로, 한가한 데모에서 하트비트 주기를 보려면 블록을 따로 캐야 한다. 시연 중 즉시 중계를 손으로 하고 싶으면
관리자 시크릿으로 부른다:

```
curl -s -X POST -H "X-CIA-Admin-Secret: $CIA_ADMIN_SECRET" http://127.0.0.1:4100/cia/admin/relay   # → {"mirrors":[{chainId, epoch, …}]}
```

거울이 이미 캐노니컬을 따라잡았는데 누르면 캐노니컬 하트비트를 하나 더 올리고 그것을 중계한다(epoch +1, 블록·가스를 쓴다 —
관리자용 강제 경로라 주기 릴레이와 달리 하트비트를 만든다).
**첫 로그인(새 사용자 자격증명)** 은 거울이 내 등록부 리프를 실을 때까지 스냅이 최대 30초 기다린다(`registry_unpublished`).
즉시 중계가 켜져 있으면 발급 게시 직후 거울이 따라오므로 보통 몇 초 안에 끝난다. **거울 지연을 시연하려면**
`CIA_MIRROR_RELAY_ON_PUBLISH=0` 으로 IdP 를 띄운다 — 그러면 계정 폐기 직후 거울이 뒤처진 동안 RP 가 옛 root 로 요청을
받다가, 다음 주기 틱이나 위 relay 뒤에 `revalidate_required` 로 바뀌는 장면을 볼 수 있다(자동 각본 13 과 같다).

### 등록부 체인을 별도 노드로 (선택, V10)

> 한 번에(2026-10-16): `TWO_CHAINS=1 bash scripts/demo_web_reset.sh` — 아래 1~4단계를 web 모드(localhost 오리진)로 돈다.

> 2026-10-03 실행 확인: `tests/test_mode3_demo_full.mjs` 가 이 구성(폐기 체인 :8546 chainId 31338 + 응용 체인 :8545, RP 둘)을
> 격리 스택으로 처음부터 끝까지 돌린다 — 등록·로그인·거래소 술어·온체인 출금·개봉·세션 폐기·계정 폐기(거울 지연)·접수증·복구.
> 4단계 기동 env 는 그 테스트가 자식에게 주는 값과 같다. 2·3단계 배포 스크립트도 같은 날 별도 :8546 노드에 돌려 출력대로 동작함을 확인했다.

설계의 원래 그림(폐기 전용 체인 + 응용 체인의 거울)을 그대로 보이려면 노드를 둘 띄운다. 기본 데모·테스트는 체인 하나로
충분하다(`tests/test_mode3_demo_full.mjs` 를 뺀 모든 테스트는 :8545 하나에 로그와 거울을 함께 둔다). chainid 가 같으면 서명이 두 체인을 구분하지 못하므로
`hardhat.config.cjs` 가 `HARDHAT_CHAIN_ID` 로 두 번째 노드의 chainid 를 바꾼다(기본 31337).

**전제 — 체인 하나 구성에서 옮겨 오면 재시연 세트를 탄다**(아래 "하지 말 것 / 재시연" 의 재시연 세트, 위 "처음 한 번" 0 의 V10
(4)와 같은 이유). 로그를 새로 배포하므로 `cia_state.json` 과 스냅 상태·캐시 파일(`mode3_wallet_state.json`·`mode3_wallet_rcl.json`)을
지우고, `mode3_rp_registration.json` 의 `factoryAddress`·`verifierAddress`·`attrGateAddress` 를 지운다. 이유: IdP 는 빈 새 로그와
로컬 상태(epoch·root)가 어긋나면 기동을 거부하고, RP 는 등록 파일의 옛 팩토리(로그 주소 = 옛 거울)를 그대로 물고 떠서 스냅이 새
거울과 맞지 않는 팩토리를 `bad_factory` 로 거절한다.

1. 등록부 체인: `HARDHAT_CHAIN_ID=31338 npx hardhat node --port 8546` (다른 터미널에 상주).
2. 로그를 등록부 체인에 배포: `CIA_ETH_ADDRESS=<ethAddress> npx hardhat run scripts/deploy_mode3_log.cjs --network revchain`
   (`revchain` = `http://127.0.0.1:8546`, `MODE3_REV_CHAIN_RPC` 로 바꿀 수 있다). 이 단계에서는 `CIA_LOG_ADDRESS` 를 `.env` 에
   넣는다. 스크립트는 한 흐름이라 등록부 체인 위에도 거울을 하나 배포하지만 무해하고, 거울 관련 `.env` 줄은 3단계의 출력으로 채운다.
3. 거울을 응용 체인(:8545)에 배포: `CIA_ETH_ADDRESS=<ethAddress> MODE3_CANONICAL_LOG_ADDRESS=<2의 로그> MODE3_CANONICAL_CHAIN_ID=31338
   npx hardhat run scripts/deploy_mode3_log.cjs --network localhost` — 이 모드는 로그를 배포하지 않고 `canonicalChainId=31338`
   을 가리키는 거울만 배포한다. 이 모드의 출력은 두 노드 구성용이다 — `MODE3_MIRROR_ADDRESS`·`CIA_MIRRORS=31337=…` 와
   "`CIA_CHAIN_RPCS` 에 `31337=http://127.0.0.1:8545` 가 있어야" 만 찍고 `CIA_LOG_ADDRESS` 줄은 찍지 않는다(캐노니컬은 2의 것). (스크립트 없이 손으로 하려면
   `Mode3Mirror(cia, 31338, <로그>, emptyRev, emptyReg)` 를 :8545 에 배포하면 같다 — 빈 root 두 값은 스크립트가 찍는다.)
4. 기동 — `CIA_RPC_URL` 은 `.env` 에 두지 말고 프로세스마다 준다:
   ```
   CIA_RPC_URL=http://127.0.0.1:8546 CIA_CHAIN_RPCS=31337=http://127.0.0.1:8545 node cia.js
   CIA_RPC_URL=http://127.0.0.1:8545 MODE3_REV_CHAIN_RPC=http://127.0.0.1:8546 node mode3_wallet_agent.js
   CIA_RPC_URL=http://127.0.0.1:8545 node mode3_rp.js
   ```
   IdP 는 :8546 에 게시하고 :8545 의 거울로 중계한다(IdP 계정은 두 체인 모두에 가스가 필요하다 — 2·3 이 각각 1 ETH 를 넣는다).
   스냅은 캐노니컬 이벤트를 :8546 에서 읽어 :8545 거울의 epoch 까지만 재생한다. RP 는 :8545 만 본다.

노드 둘이면 블록 높이가 서로 독립이다 — 거울의 root 나이·세션 만료(`max_height`)는 응용 체인(:8545) 블록 기준이고, 캐노니컬
하트비트(`CIA_HEARTBEAT_BLOCKS`)는 등록부 체인 블록 기준이다. 재시연할 때는 두 노드를 함께 다시 띄운다.

스냅 에이전트를 `MODE3_WALLET_SECRETS=snap` 으로 띄우면 MetaMask/Snap 경로가 된다(아래 "MetaMask / 스냅 경로" 절). 기본은 `file` 이다.

페이지: 스냅 `http://127.0.0.1:5100/`, RP `http://127.0.0.1:3100/`, IdP 관리자 `http://127.0.0.1:4100/admin`, IdP 사용자 `http://127.0.0.1:4100/account`.

RP 페이지는 반드시 `127.0.0.1`로 연다 — 스냅 에이전트의 CORS 허용 오리진이 `http://127.0.0.1:3100`(`MODE3_RP_ORIGIN`, 쉼표로 여럿 가능)이라 `localhost`로 열면 스냅 호출이 막힌다.

## 언어·전문가 보기 (2026-09-24 UX 개선)

> **2026-11-05:** 전문가 보기 스위치(`?expert=`, `Demo.setExpert`)는 없앴다 — 화면은 하나다. 아래 "전문가 요소" 는 DOM 에 `.expert` 로 남아 늘 숨겨지며(테스트·디버깅용), 켤 방법은 없다. "AI 에이전트 허용" 체크박스·표시도 같은 날 뺐다(프로토콜 값 allowAgent 는 늘 '0'). 언어 `?lang=` 은 그대로다.

**2026-11-04 부터 맨 위 안내 바(`#demoBar`)는 모든 페이지에서 숨긴다**(`mode3/common/demo.js` `init()` — 마크업은 남아 있고 `hidden`).
언어와 전문가 보기는 URL 매개변수로 바꾼다: `?lang=en`·`?lang=ko`, `?expert=1`·`?expert=0` (예: `http://localhost:3100/?expert=1`).
한 번 주면 아래 `localStorage` 키에 남아 다음 열기에도 유지되므로, 끄려면 `?expert=0` 을 한 번 준다. 콘솔의 `Demo.setLang()`·`Demo.setExpert()` 도 그대로다.
아래 "토글" 설명은 바가 있던 때의 기록이다.

모든 페이지 맨 위 바 오른쪽에 토글 둘이 있었다. **2026-11-03 부터 이 바에는 토글 둘만 남았다** — 9단계 칩·"다음 할 일"·다른 창 링크·체험 모드 스위치는 화면을 어지럽혀 뺐다(아래 "체험 모드" 절 참고).

| 토글 | 하는 일 | `localStorage` 키 | 기본값 |
|---|---|---|---|
| `EN` / `한국어` 버튼 | 화면 문구를 한국어 ↔ English 로 바꾼다 | `mode3.lang` (`ko`\|`en`) | `ko` |
| "전문가 보기" 체크박스 | 아래의 전문가 요소를 켠다 | `mode3.expert` (`1`\|`0`) | 꺼짐 |

둘 다 페이지·오리진마다 브라우저에 기억된다(같은 오리진의 관리자·내 계정 페이지는 설정을 공유하고, 스냅·RP 는 각자
기억한다). 콘솔에서 `Demo.setLang('en')`·`Demo.setExpert(true)` 로도 바꿀 수 있다 — 스크린샷 스크립트가 쓰는 길이다.

**전문가 보기가 켜면 보이는 것**

- 원문 로그 요소 — RP `#log`·`#sessionLog`·`#openLog`, 스냅 `#status`·`#sessionLog`·`#txLog`·`#authLog`,
  관리자·내 계정 `#out`. 이 요소들은 꺼져 있어도 DOM 에 그대로 있다(`textContent` 를 보는 테스트는 영향받지 않는다).
- 결과 카드의 "자세히"(원본 JSON)가 접히지 않고 펼쳐진 채 뜬다.
- 용어 라벨에 원래 기호가 붙는다 — "이 RP 에서의 내 주소 (PPID = Poseidon(uid, salt, chainid, arid))",
  "로그인 세션 (r_s, pk_i, max_height)", "공개할 속성 조건 (disc_mask, lo[6], hi[6], set_sel, set_root)" 등.
- RP 의 RP 상태 카드에 `arid`·`cert_s`·`pk_trace`·`Mode3Log`·팩토리·`AttrGate` 주소 한 줄, 로그인 기록 표에
  `세션 r_s`·`폐기 목록 root` 열, 관리자 RP 표에 `RP 식별자`(arid) 열이 더 나온다.
- RP (내 세션) 카드의 **"skipSync (stale_root 시연)" 체크박스**(UI 라벨은 그대로다) — 각본 5 시연은 이제 **전문가 보기를
  먼저 켜야** 보인다. 체크박스 이름은 `stale_root` 지만 V9 에서 각본 5(계정 폐기 뒤)의 실제 결과는 등록부만 바뀐
  `stale_registry_root` 다 — 폐기 목록(revocation list) 쪽이 낡았을 때라면 이름 그대로 `stale_root` 가 나온다.

## 페이지 구성 (2026-09-24 UX 개선)

페이지마다 맨 위 안내 바(7단계 진행 표시 + "다음에 할 일" 한 줄 + 다른 페이지로 가는 링크) 아래에 카드가 놓인다.

| 페이지 | 카드 |
|---|---|
| 스냅 `:5100/` | (2026-11-03 재구성) 상단 바(zk 스냅 · 탭 · 연결 상태 · 새로고침) + 탭 4개 — **계정**(내 신원·내 속성·상세[auid·salt]) · **연결된 서비스**(로그인 세션, 대기 건이 있을 때만 "체인 반영 대기" 절) · **보내기**(트랜잭션, "공개할 속성 조건" 은 접힘·집합 조건은 전문가 보기) · **설정**(MetaMask · 스냅, 위험 구역: 계정 자기 폐기·스냅 초기화; 전문가 보기면 시연 카드). `snap` 모드는 "MetaMask 연결" 카드를 지나야 탭이 보인다. 아래 표들의 괄호 이름은 그대로 쓴다 — (내 신원)=계정 탭, (로그인 세션)·(체인 반영 대기)=연결된 서비스 탭, (트랜잭션 보내기)=보내기 탭(버튼 이름은 "보내기"), (MetaMask · 스냅)=설정 탭. `?authorize=1` 팝업은 "로그인 승인" 카드 하나만 |
| RP `:3100/` | RP 상태 · 로그인 · 내 세션 · 로그인 기록 · 승인 개봉 |
| 관리자 `:4100/admin` | 인증 · 최근 결과 / 계정 / RP / 개봉 요청 / 폐기 목록 |
| 내 계정 `:4100/account` | 내 계정 폐기 (하나) |

알아 둘 것:

- 조작 결과는 **결과 카드**(판정 배지 + 한 줄 요약 + 접힌 "자세히")로 뜬다. 세션 폐기도 마찬가지다 — 원문은 전문가
  보기의 로그 요소에 그대로 남는다.
- **되돌릴 수 없는 버튼**은 빨간 테두리로 표시하고 누르면 확인창이 한 번 뜬다 — 관리자의 "계정 폐기"·세션 목록의
  "폐기"·"게시(체인에 올리기)", 스냅의 "이 세션 끝내기(폐기)"·"계정 자기 폐기"·"스냅 초기화", 내 계정 페이지의
  "내 계정 폐기". (RP·개봉 요청의 "거절" 도 되돌릴 수 없지만 확인창은 없다.)
  **브라우저 자동화는 이 대화상자를 받아야 한다**(`page.on('dialog', d => d.accept())`).
- 관리자 페이지의 **계정 폐기는 경로가 하나다** — (계정) 카드의 uid 칸에 값을 넣고 "계정 폐기" 를 누른다. 목록 행의
  "선택" 버튼은 그 uid 를 칸에 채워 줄 뿐이다. 같은 자리의 **"계정 삭제"**(2026-11-06)는 등록된 계정이면 먼저 폐기(슬롯 0·게시)한 뒤
  레코드·아이디 색인을 지운다 — 같은 아이디로 다시 가입할 수 있고 관리자 목록에서 사라진다(등록부 슬롯은 uid 없는 빈 칸으로 남아 재사용되지
  않는다). 스냅 쪽 스냅의 등록 비밀은 서버가 지울 수 없으므로 사용자가 zk 스냅 화면 "내 계정" 탭의 "스냅 초기화"(2026-11-14 — 설정 탭은 11-11 에 없어졌다)를 눌러야 새로 등록할 수 있다. 시드
  계정(`CIA_DEMO_ACCOUNTS=1`)은 다음 기동 때 다시 생긴다.
- 관리자 (인증 · 최근 결과) 카드에 **대기 배지**("승인 대기 RP N", "개봉 요청 N", 없으면 "대기 중인 건 없음")가
  있어 승인할 것이 남았는지 한눈에 보인다. RP 페이지에도 "승인 대기"/"활성" 배지가 있다.
- 관리자 시크릿은 요청 헤더로만 나가고 화면·결과 카드·원문 로그 어디에도 실리지 않는다. "이 창에서 기억"(기본 꺼짐)을
  켠 동안만 `sessionStorage` 에 둔다.
- 공통 레이어(`mode3/common/{strings.js,demo.js,demo.css}`)는 세 서버가 각자 **`/common`** 으로 정적 제공한다
  (`cia.js`, `mode3_wallet_agent.js`, `mode3_rp.js`). 이 경로가 404 여도 페이지는 마크업에 박아 둔 **한국어 기본
  문구**로 계속 돈다 — 토글과 안내 바만 사라진다(설계 §5).

## 상태 패널 (2026-09-25 UX 2차)

네 페이지 모두 안내 바 오른쪽, 언어·전문가 토글 왼쪽에 **점 4개**가 있다. 색만으로 구분하지 않는다 — 점마다 라벨이
붙고 `title`·`aria-label` 에 판정 문구가 들어간다.

| 점 | 무엇을 읽는가 |
|---|---|
| IdP | IdP 의 `GET /mode3/health` |
| RP | RP 의 `GET /mode3/health` |
| 스냅 | 스냅 에이전트의 `GET /mode3/health` |
| 체인 | IdP → RP → 스냅 **고정 순서**로 처음 `chain` 을 준 응답의 값(체인 id·블록 높이). 먼저 도착한 응답이 아니라 이 순서다 |

점을 누르면 안내 바 아래에 **상태 패널**(`#stackPanel`)이 전폭으로 펼쳐진다 — 역할마다 판정 한 줄, 노랑·빨강이면
원인·조치·사유 코드(`root_too_old`·`registration_pending`·`cia_unavailable`, RP 비활성은 서버가 준
`inactiveReason`), 전문가 보기에서는 그 역할의 원본 JSON 까지. 바깥을 누르거나 Esc 로 닫는다.

읽기는 **5초 폴링**, 요청마다 3초 예산이다(서버 쪽 체인 조회 예산 1.2초보다 넉넉하고 폴링 간격보다는 짧다). 탭이 숨겨져 있으면 읽지 않고 다시 보이면 즉시 한 번 읽는다. 실패는
콘솔에 남기지 않고 점 색과 패널 문구로만 말한다. 자기 서버는 상대 주소 없이 `/mode3/health` 로 부르고(같은
오리진이라 CORS 를 타지 않는다), 상대 주소는 `rp_info`·`/wallet/status`·상대 health 응답에서 알아낸다. **아직 주소를
모르는 역할은 빨강이 아니라 회색(모름)** 이다. 응답의 `role` 이 기대와 다르면 오류로 본다(엉뚱한 서버를 초록으로
속이지 않는다).

**판정(설계 §2.2, `tests/test_mode3_stack_judge.js` 가 고정)**

| 점 | 초록 | 노랑 | 빨강 | 회색 |
|---|---|---|---|---|
| IdP | 아래 어느 것도 아님 | root 나이가 상한의 절반 이상(`rootAge ≥ maxRootAge/2`, 또는 하트비트 간격이 상한 이상), 아직 게시 안 한 폐기가 있음 | root 게시가 상한(`maxRootAge`) 이상으로 오래됨, 응답 없음 | 첫 폴링 전 |
| RP | 승인됨 + 활성 | 승인 대기 | 비활성(사유는 `inactiveReason`), 응답 없음 | 첫 폴링 전 |
| 스냅 | 등록됨 + IdP 에 닿음 | IdP 에 못 닿음 | 응답 없음 | 아직 등록 전, 주소 모름 |
| 체인 | 셋 중 하나라도 `chain` 을 줌(블록 높이를 보인다) | — | 아무도 체인을 못 읽음 | 첫 폴링 전 |

상한(`maxRootAge`)은 RP 가 체인에서 읽은 값이 정본이고, RP 가 없으면 IdP 의 하트비트 간격 2배를 임시로 쓴다.

### `GET /mode3/health`

세 서버(`cia.js`·`mode3_rp.js`·`mode3_wallet_agent.js`)가 모두 연다. 응답 조립은 `lib/mode3_health.js` 한 곳이고,
**민감한 값은 어느 깊이에도 넣지 않는다** — `uid`·PPID·비밀·`sk_u`/`pk_u`·`pk_CIA`·`arid`·`r_s` 가 없다
(`tests/test_mode3_health_shape.js` 가 고정한다). root 는 앞 12자만 남겨 축약한다. 싣는 것은 **이 데모가 공개로 다루기로
한 개수와 오리진뿐이다**(`rpOrigins`·`pendingOpenings`·`accounts`·아래 카운터 등) — 설계상의 선택이다(스펙 §1.1).

```
aa     {"role":"aa","ok":true,"now":…,"chain":{"id":"31337","head":"13"},"root":"1810138…","epoch":0,
        "lastPublishedBlock":"11","rootAge":2,"heartbeatBlocks":0,"pendingLeaves":0,"pendingRps":0,
        "pendingOpenings":0,"accounts":0,"walletOrigin":…,"rpOrigins":[…],
        "mirrors":[{"chainId":"31337","address":"0x…","epoch":"4","lastPublishedBlock":"40","rootAge":3,"behind":1}]}
rp     {"role":"rp",…,"status":"approved","active":true,"inactiveReason":null,"maxRootAge":100,"rootAge":null,
        "sessions":0,"requests":0,"disclosures":0,"predicates":{"countries":5,"minAge":19},"walletAgentOrigin":…,"ciaUrl":…}
wallet {"role":"wallet",…,"secrets":"file","registered":false,"hasCred":false,"sessions":0,"txs":0,"disclosedTxs":0,
        "ciaReachable":true,"rpOrigin":…,"ciaUrl":…}
```

- **V10 `mirrors`(IdP)**: `CIA_MIRRORS` 의 거울마다 `epoch`·`lastPublishedBlock`·`rootAge`(그 체인 head − 마지막 게시 블록)·`behind`
  (캐노니컬 epoch − 거울 epoch). RP 는 거울만 읽으므로 **`behind > 0` 이면 그만큼의 폐기·발급이 아직 RP 에 안 보인다**.
  거울을 못 읽으면 항목을 빼지 않고 값을 `null` 로 낸다. 같은 목록이 `GET /cia/public_keys` 의 `mirrors`(`{chainId, address}`)와
  `canonicalChainId` 로도 나온다.
- **V10 카드 한 줄씩**: 관리자 (폐기 목록) 카드 아래 "거울 chain X: epoch E (캐노니컬 대비 −n), 마지막 게시 블록 B"(`/mode3/health`
  의 `mirrors`), RP (RP 상태) 카드 "거울 주소 … / 캐노니컬 로그 …"(`rp_info` 의 `mirrorAddress`·`logAddress`), 스냅
  (로그인 세션) 카드 "거울 epoch E / 캐노니컬 epoch E′"(`/wallet/status` 의 `mirror{address, epoch, lastPublishedBlock}`·
  `canonical{rpc, logAddress, epoch}`). 문구 키는 `admin_mirror_line`·`admin_mirror_unreadable`·`rp_mirror_line`·`wallet_mirror_line`.
- 응답에는 **`Cache-Control: no-store`** 와 `Vary: Origin` 이 늘 붙는다.
- `Access-Control-Allow-Origin` 은 **허용 목록에 있는 `Origin` 으로 물었을 때만** 붙는다(다른 오리진에는 아예 없다).

| 서버 | 허용 오리진 |
|---|---|
| IdP `:4100` | 승인된 RP 들의 origin + 스냅 오리진(`MODE3_WALLET_AGENT_ORIGIN`, 기본 `http://127.0.0.1:5100`) |
| RP `:3100` | 스냅 오리진(`MODE3_WALLET_AGENT_ORIGIN`) + `MODE3_CIA_URL` |
| 스냅 `:5100` | RP 오리진 목록(`MODE3_RP_ORIGIN`, 쉼표 구분) + `MODE3_CIA_URL` |

IdP 는 스냅 오리진을 알 방법이 없으므로 **`MODE3_WALLET_AGENT_ORIGIN`** 으로 받는다(승인된 RP origin 은 IdP 가
스스로 안다). 기본값이 아닌 포트로 스냅을 띄웠다면 IdP 에도 같은 값을 줘야 한다 — 관리자·내 계정 페이지는 IdP health 의
`walletOrigin` 으로 스냅을 찾으므로, 값이 없으면 스냅 점이 회색(주소 모름)에 머물고 값이 틀리면 CORS 에 막혀 빨강이 된다. 스냅의 `ciaReachable` 은 health 를 줄 때 IdP 의 `/cia/public_keys` 를 1.5초 예산으로 **뒤에서** 찔러 본 결과다 —
응답은 기다리지 않고(그래야 IdP 가 느려도 health 가 늦지 않는다) 결과를 10초 동안 재사용한다. 그래서 IdP 를 내리면
스냅 점은 두세 번의 폴링 뒤에 노랑이 된다.

`requests`·`disclosures`(RP)와 `txs`·`disclosedTxs`(스냅)는 체험 모드의 4·5단계 판정에 쓰는 **프로세스 안 카운터**다.
개수만 싣고(무엇을 공개했는지는 싣지 않는다) **서버를 다시 띄우면 0 부터** 센다 — 그러면 그 두 단계는 다시 "안 한 것"으로
보인다(화면 표시만 그렇고 실제 세션·트랜잭션과는 무관하다). RP 쪽 `requests` 는 세션 요청(`/api/mode3/request`)만
세고 재검증은 세지 않는다 — 재검증은 RP 페이지가 자기 메모리로 안다.

## 체험 모드 (2026-09-25 UX 2차 — **2026-11-03 제거**)

> **2026-11-03: 체험 모드와 안내 바의 단계 표시를 뺐다.** `mode3/common/demo.js` 의 `Demo.init` 이 `Demo.tour.init()` 을 더 부르지 않고 바에는
> 언어·전문가 토글만 그린다. 페이지들의 `renderGuide()`·`Demo.tour.evaluate()` 호출은 그대로 남아 있지만 아무것도 그리지 않는다(잠금·말풍선·카드
> 전부 빈 동작). `tests/test_mode3_tour.mjs` 는 삭제했고 `localStorage` 의 `mode3.tour` 는 더 읽지 않는다. 아래는 제거 전 동작의 기록이다.

안내 바 오른쪽의 **"체험 모드"** 스위치. 기본은 꺼짐이고 `localStorage` 의 `mode3.tour`(`1` 또는 빈 값)에 기억된다.
켜면 (1) 지금 눌러야 할 버튼에 말풍선 하나(`#tourBubble`)가 붙고, (2) 순서를 앞지르는 버튼이 잠기고 사유 배지가
붙는다. 끄면 말풍선·잠금·배지가 즉시 사라지고 버튼은 페이지의 원래 규칙으로 돌아간다.

**다른 창으로 나른다** — 켜져 있으면 안내 바·카드의 링크에 `?tour=1` 이 붙는다. 그 링크로 열린 창은 값을 자기
저장소에 새기고 **주소창에서는 쿼리를 지운다**(`?tour=0` 이면 끈다). 오리진마다 저장소가 다르기 때문이다. 스냅의
승인 팝업(`?authorize=1`)에는 체험 모드를 만들지 않는다.

**잠금 규칙**

| 페이지·버튼 | 잠기는 조건(상대 health) | 배지 문구 |
|---|---|---|
| 스냅 "등록"(`#registerBtn`) | RP 가 아직 승인 전(`rp.status !== 'approved'`) | "먼저 관리자가 RP 를 승인해야 합니다" |
| RP "로그인"(`#loginBtn`) | 스냅이 아직 등록 전(`wallet.registered === false`) | "먼저 스냅에서 등록하세요" |

그 밖의 버튼(재검증·요청·트랜잭션·폐기·개봉)은 잠그지 않는다 — 원래 규칙 그대로다. 처리 중인 버튼(`data-tour-busy`)도
폴링이 건드리지 않는다.

**health 를 모르면 잠그지 않는다.** 아직 한 번도 못 읽었거나 그 역할의 응답이 없으면 조건은 "모름"이고, 그때는
페이지의 원래 활성 규칙을 쓴다(막히는 것보다 열려 있는 편이 안전하다). 그래서 상대 서버가 꺼져 있어도 체험 모드가
시연을 멈추지 않는다.

**말풍선과 카드**

- 대상이 이 페이지에 있으면 말풍선이 그 요소 바로 아래에 앉는다(누를 것이 깔려 있으면 오른쪽, 그래도 막히면 그 카드
  아래). 누를 수 있는 요소는 덮지 않지만 **바로 아래 카드의 제목 줄은 가린다** — 배경막 없는 코치마크라 의도된
  겹침이다. 좁은 창(≤900px)에서는 전폭이다.
- 대상이 다른 창에 있으면 안내 바 안에 카드가 뜬다 — "지금은 {당사자} 창에서 진행할 차례입니다" + `?tour=1` 이 붙은
  **"다음 단계로"** 링크.
- 7단계를 모두 마치면 같은 자리에 **"체험 완료"** 카드가 뜬다.

**단계 판정** — 체험 모드가 **켜져 있을 때만** 7단계를 한 곳(`Demo.tour.evaluate`)에서 판정한다. 꺼져 있으면 각
페이지가 1차(2026-09-24)의 자기 규칙으로 안내 바를 그린다.

1~3 단계는 서버 사실(health: RP 승인·사용자 속성 등록·세션 수)과 페이지가 자기 눈으로 본 사실을 OR 한다. 4·5 단계도
마찬가지로 페이지 메모리와 서버 카운터(`rp.requests`/`wallet.txs`, `rp.disclosures`/`wallet.disclosedTxs`)를 OR 한다 —
관리자·계정 페이지에는 이용·공개의 페이지 메모리가 없기 때문이다. 6 은 `aa.pendingLeaves > 0` 또는 **이 창이 열려 있는
동안** 관측한 epoch 상승, 7 은 RP 의 개봉 결과(페이지 메모리) 또는 관리자의 `pendingOpenings` 가 1 이상에서 0 으로
떨어지는 관측이다.

> **알려진 비대칭(그대로 두는 것)**: 6단계(폐기·복구)는 **게시하고 나서 새로고침하면 다시 "안 한 것"으로 돌아간다.**
> 게시하면 `pendingLeaves` 가 0 이 되고 epoch 상승은 그 창이 열려 있는 동안에만 기억하기 때문이다. 화면 표시만
> 그렇고 실제 폐기 효력과는 무관하다.

## 시연 각본

> **발표자용 한 장(2026-11-14)**: snap 모드·VM 분리 데모를 발표자가 따라가는 순서 — 어느 탭에서 무엇을 누르고 어디서 다시 로그인하는지 — 는 `docs/MODE3_DEMO_SCRIPT.md` 에 따로 있다. 아래 표는 file 모드 시절의 각본이고, snap 모드의 단계별 확인은 "수동 체크리스트(`snap` 모드)" 다.

> **2026-11-11(사용자 결정) 화면 정리**: zk 스냅 화면(localhost:5100)은 "연결된 서비스" 탭 하나만 남았다(계정·보내기·설정 탭 제거 — 스냅에서 직접 보내는 거래·AttrGate claim·스냅 초기화·스냅 자기 폐기·시연 카드가 화면에서 빠졌다). 첫 등록은 속성 도구(attr.html)의 uid·salt·속성 기록을 쓰고, 인증 창에 속성 도구가 보여 준 auid 를 붙여 넣는다. 스냅을 비우려면 MetaMask 에서 다시 설치한다. zkIdP 관리자 화면의 계정 카드도 뺐다(목록은 "uid ↔ auid 대응"·"등록부 DB").
>
> **2026-11-11(사용자 결정)**: RP 의 "로그인 상태"(내 세션) 카드 — "세션 재검증"(지금 확인)·skipSync — 는 화면에서 뺐다. 아래 3·5·6, F3, S5·S8 처럼 RP 에서 재검증을 누르는 단계는 화면으로 할 수 없다(API `/wallet/revalidate`·`/api/mode3/revalidate` 는 남아 있다). 로그인 유효성은 RP 화면이 2초마다 자동으로 본다. 스냅 에이전트를 재기동하면 다시 로그인한다(재승인 팝업 경로 없음).

버튼 이름은 2026-09-24 UX 개선(설계 `docs/superpowers/specs/2026-09-24-mode3-demo-ux-design.md`) 뒤의 화면 문구다.
괄호 안은 그 버튼이 있는 카드다. 5 의 "skipSync (stale_root 시연)" 처럼 **전문가 보기에서만 보이는** 것은 따로 적었다.

| # | 어디서 | 조작 | 기대 |
|---|---|---|---|
| 0 | 관리자 | (RP) "목록 불러오기" → 해당 행의 "승인" (RP 첫 기동 뒤 한 번) | RP 페이지가 "승인 대기" → "활성" |
| 1 | 스냅 | (내 신원) "등록" — uid `12345` / pwd `password123` | 결과 카드 `등록됨`, 속성은 내가 등록 폼에 넣은 값(기본 출생연도 1990·국가 KR → `[1990, 410, 0, 0, 0, 0]`) — IdP 는 받지 않는다(D15) — "속성과 선택 공개" 절 참고 |
| 2 | RP | (로그인) "로그인" ("AI 에이전트 허용" 체크 여부) | 결과 카드 `로그인 성공` 과 한 줄 요약("새 세션 …") — PPID·r_s·allowAgent·`새 발급=true` 는 카드의 '자세히'(전문가 보기에서는 펼쳐진 채)와 (로그인 기록) 표에서 본다. 스냅 (내 신원) 카드의 등록부 확인 줄이 `등록부에서 확인됨`(슬롯 N)으로 바뀐다(V9 §8.2). 공개 입력 33(끝의 auid_s·arid_s·r_s 는 RP 만 본다) |
| 2a | 스냅 | (트랜잭션 보내기) "보낼 세션" 선택 → "트랜잭션 보내기" | 첫 번째 `deployed=true`·`ok=true`, 두 번째 캐시 히트·`nonce=1` |
| 2a′ | RP → 스냅 팝업 | (2a 대신, 2026-11-04) RP (온체인 출금) "온체인 출금 실행" → 스냅 팝업 → 스냅 동의 → 승인 | snap 모드에서도 된다(그전에는 web 모드 전용). 가스는 RP 릴레이어가 내므로 스냅 EOA 가 체인에 남지 않는다. 결과는 RP 카드와 `/admin` 트랜잭션 기록에 |
| 2b | 스냅 → RP → 관리자 → RP | zk 스냅 페이지의 txHash 를 RP (승인 개봉) "트랜잭션 해시" 에 붙여 넣고 "해시로 요청" → 관리자에서 승인 → RP "결과 확인" | `uid=12345`, AI 에이전트 허용 여부 |
| 3 | RP | (내 세션) "세션 재검증" | `캐시 히트=true`, 증명 0 ms, 결과 카드 `재검증 성공` |
| 3′ | RP | (내 세션) "세션 요청 보내기" | 세션키 서명 검증 ok |
| 3″ | RP | (로그인) "로그인" (다시) | 새 세션 = `새 발급=true`, **같은 PPID** |
| 4 | 관리자 | (계정) uid 를 넣고 "계정 폐기" → (폐기 목록) "게시(체인에 올리기)" | V9: 계정 폐기 자체가 **등록부 슬롯을 0 으로 즉시 게시**한다(`published:true`, epoch +1) — 뒤이은 "게시" 는 더 낼 것이 없어 `published:false` |
| 4′ | 사용자 페이지 → 관리자 | (4 대신) 내 계정 페이지의 "내 계정 폐기" → 관리자 "게시(체인에 올리기)" | `disabled:true`, 이후 5~8 동일 |
| 4″ | 스냅 → 관리자 → RP | (4 대신, V8) 세션 둘을 만든 뒤 스냅 (로그인 세션) 목록에서 한 세션의 "이 세션 끝내기(폐기)" → 관리자 "게시(체인에 올리기)" → RP 에서 두 세션을 각각 재검증 | **세션 하나만 죽는다** — 폐기한 세션은 스냅에서 이미 사라져 재검증이 404 `no_session`(스냅 밖에서 관리자가 폐기했으면 403 `revoked_session`), 다른 세션은 그대로 ok, 새 로그인도 ok(같은 PPID). 계정 폐기(4)와 달리 `account_disabled` 가 아니다 |
| 5 | RP | **전문가 보기를 켜고** (내 세션) "skipSync (stale_root 시연)" 체크 → "세션 재검증" | 거절 `stale_registry_root`(체크박스 이름은 `stale_root` 지만, V9 의 계정 폐기(4)는 등록부만 바꾸므로 실제 결과는 이것이다 — 아래 "RP 거절 사유" 참고). "세션 요청 보내기" 는 `revalidate_required` |
| 5a | 스냅 | (폐기·게시 뒤) "트랜잭션 보내기" | `revoked` |
| 6 | RP | 체크 해제 → "세션 재검증" → "로그인" | 스냅 `revoked` → 새 로그인은 `account_disabled` |
| 7 | 관리자 | (계정) "복구(다시 쓰게)" | `disabled:false` |
| 8 | RP | (로그인) "로그인" | `새 발급=true`, 성공, **PPID 가 2 와 같다** |
| 9 | RP → 관리자 → RP | (로그인 기록) 행의 "개봉 요청"(또는 (승인 개봉) 카드에 PPID 를 넣고 "개봉 요청") → 관리자 (개봉 요청) "목록 불러오기" → "승인" → RP "결과 확인" | 202 pending → approved → uid=12345 |
| 10 | 관리자 → 스냅 | (계정) 목록 행의 "슬롯 바꿔치기(시연)" → 스냅 "로그인" → 관리자 "되돌리기" → 스냅 "로그인" | 바꿔친 뒤 로그인은 `로그인 실패`(`registry_mismatch`) — 스냅이 로그인을 시도조차 하지 않는다. 되돌린 뒤 로그인은 다시 성공하고 PPID 는 그대로다 |
| 11 | 스냅 → 스냅(전문가 보기) | (내 신원) 속성(예비 1)을 바꿔 "속성 저장" → "로그인"(새 C_u, 같은 PPID) → (시연: 비밀 바꾸기) salt 를 바꾸고 범위 "다음 발급" → "적용" → "로그인"; uid 로 같은 절차 반복; "원래대로" → 정상 로그인으로 복구 → 범위 "다음 증명" 으로 salt 를 바꾸고 "적용" → "로그인" | 속성 저장 뒤 "로그인"은 새 C_u 위에서 성공하고 PPID 는 그대로다. salt·uid 덮어쓰기(발급)는 둘 다 `로그인 실패`(`user_cred_failed` — IdP 가 π_IdP 거절: `bad_idp_proof`). 증명 덮어쓰기는 `demo_proof_failed` 로 구분된다. 둘 다 "원래대로" 로 덮어쓰기를 풀고 다시 로그인하면 복구된다 |
| 12 | 관리자 | (계정) 목록의 "슬롯" 열(2026-11-03: "아이디" 열도 — 아이디로 가입한 계정만, 옛 계정은 `-`) | testuser(`12345`)는 슬롯 0, alice(`67890`)는 슬롯 1 — 등록 순서대로 배정되고, 각자 로그인하면 서로 다른 PPID 를 받는다. V10: 계정 폐기(4·4′)를 거쳐 복구된 계정은 **새 슬롯**(다음 빈 번호)을 받고 스냅 (내 신원) 카드의 슬롯도 그것으로 바뀐다 — 은퇴한 슬롯은 다시 쓰지 않는다 |
| 13 | 스냅 → 관리자 → RP → 관리자 → RP | (V10 거울 지연) 세션 둘을 만든 뒤 관리자 (계정) "세션" 에서 하나를 "폐기" → "게시(체인에 올리기)" → RP 에서 살아 있는 세션 "세션 재검증"·"세션 요청 보내기" → `POST /cia/admin/relay`(위 "매번: 기동 순서") → 다시 "세션 요청 보내기" → "세션 재검증" → 폐기한 세션 재검증 | 게시 직후 관리자 카드의 거울 줄이 "캐노니컬 대비 −1" — 이때 재검증은 `캐시 히트=true` 로 성공하고 세션 요청도 통과한다(RP 는 거울만 본다 = **지연 창**). relay 뒤 거울 줄이 −0 이 되고, 세션 요청은 `revalidate_required` — "세션 요청 보내기" 는 누를 때마다 새로 서명하므로 서명이 낡아서가 아니라 세션에 묶인 root 와 거울 root 의 비교가 실패한 것이다. 재검증은 새 π(`캐시 히트=false`)로 성공, 폐기한 세션은 스냅 403 `revoked_session` |
| 14 | 사용자 페이지 → 체인 → 관리자 → 관리자 → RP | (V10 접수증 강제) 내 계정 페이지의 "내 계정 폐기" — 응답(전문가 보기 원문)의 `receipt` 를 복사 → 아래 "계정 폐기 접수증" 절의 콘솔 명령으로 `requestRevocation` → 관리자 "게시(체인에 올리기)" → (계정) "복구(다시 쓰게)" → RP "로그인" | `pendingSlots()` 가 `[slot]` → 게시가 그 슬롯을 0 으로 실어 통과(`published:true`) 뒤 `[]`, `isRetired(slot)=true`. 복구 뒤 로그인은 성공·**PPID 동일**, 슬롯은 새 번호 |

온체인 실행은 트랜잭션마다 π 를 첨부하고 컨트랙트가 매번 검증한다(가스 실측, `Mode3Wallet.execute()` 정상 실행 — EOA 로 value 0
호출, 계정 배포 제외: V4 회로 387,675, V5 회로 356,441~356,477, V6 회로(2026-09-22, 선택 공개, 공개 입력 23개, 이전 baseline)
mask=0 캐시 π 402,079(402,035–402,091), mask=3(선택 공개) + `AttrGate.claim` 444,973(444,881–444,997) —
`results/mode3_disclosure_bench_20260922.md`. **V7 회로(2026-09-23, 집합 소속 술어, 공개 입력 25개, V8 이전 판)
mask=0 캐시 π 415,991(415,991–416,035), 범위만(mask=1, set 없음) 421,052(420,996–421,076), 집합만(mask=0 + set)
421,436(421,388–421,460), 범위+집합 + `AttrGate.claim`(새 π) 455,138(455,094–455,174)** — `results/mode3_predicates_20260923.md`,
`node scripts/bench_mode3_onchain.mjs` 출력).
**V8 회로(2026-09-24, 세션 폐기, 공개 입력 25개 그대로 — 지금 데모가 쓰는 회로) — gas 는 V7 과 사실상 같다**: mask=0 캐시 π
416,015(416,003–416,059), 범위만 421,076(421,020–421,100), 집합만 421,428(421,368–421,484), 범위+집합 + `AttrGate.claim`
455,162(455,142–455,174), 계정 배포 908,232, `PiCredVerifier` 배포 874,396, `Mode3WalletFactory` 배포 1,483,740
(`results/mode3_session_revocation_20260924.md`). **오프체인 비용은 올랐다**: 제약 27,329 → **37,130**, 증명 시간(pi_cred)
832.8 ms → **1,191.7 ms**, zkey 16.4 MB → **23.4 MB**(검증 10.0 ms 는 그대로). 비멤버십 증명이 하나 더 붙은 값이다.
**컨트랙트 변경 뒤 재측정(2026-09-25 — 지금 값)**: 회로·zkey·`PiCredVerifier.sol` 은 V8 그대로이고, 커밋 `4aa5589` 가 마스크 밖
슬롯 거절(`BadDisclosure`)과 σ_tx 다이제스트 5워드 확장(`max_height`·`allowAgent`·태그)을 넣어 gas 가 조금 올랐다. mask=0 캐시 π
**417,533**(417,509–417,577), 첫 tx **434,665**, 범위만 **422,366**(422,298–422,378), 집합만 **422,982**(422,946–423,026),
범위+집합 + `AttrGate.claim` **456,439**(456,383–456,463), 계정 배포 **939,808**, `Mode3WalletFactory` 배포 **1,517,288**,
`PiCredVerifier` 배포 **874,396**(`results/mode3_review_fixes_20260925.md`). 실행당 +1,300~1,550(+0.31~0.37%)은 다이제스트의
`abi.encode`·keccak 입력이 160바이트 커진 것과 마스크 위생 루프의 calldata 읽기 8회가 합쳐진 값이다 — 공개 입력 수(25)가
그대로라 Groth16 검증 비용은 바뀌지 않았다. 배포 gas 가 3만대 오른 것은 `Mode3Wallet` 바이트코드가 커졌기 때문이고, 팩토리는
그 `creationCode` 를 품고 있어 같이 오른다. `PiCredVerifier` 가 **정확히 0 차이**인 것은 생성된 검증자를 건드리지 않았다는
증거다. 오프체인 비용(제약 37,130, 증명 1,191.7 ms, zkey 23.4 MB)은 회로가 그대로라 V8 과 같다.
root 게시가 `MAX_ROOT_AGE` 블록보다 오래되면 `RootTooOld` 로 멈추므로 IdP 하트비트를 켜 둔다.
트랜잭션은 zk 스냅 페이지에서만 시작한다 — RP 페이지는 스냅의 `/wallet/tx` 를 부를 수 없다(CORS).

성명은 로그인마다 새로 발급되고(설계 2026-09-15 §5) 세션 r_s 안에서만 재사용된다. RP 는 r_s 를 로그인 때 한 번 소비하고 그 뒤 세션 식별자로 쓴다. 폐기는 재검증에서 효력을 갖는다.

자격증명은 이중 구조다(설계 2026-09-21, V11 에서 발급 경로 통합 — 설계 2026-10-12 §5.2, D11). 스냅은 **사용자 자격증명**(C_u, 사용자당
하나 — 속성을 담고 IdP 는 값을 모른다)과 **세션 자격증명**(C_s, 로그인마다)을 `POST /cia/issue` 요청 하나로 함께 받는다 — 들고 있는
C_u 가 활성 자격증명과 같으면 그대로 쓰고, 다르면(첫 로그인·속성 변경) 그 자리에서 교체·게시한 뒤 서명한다. 세션마다 π_IdP 를
검증하므로 더 이상 "ZKP 없음"이 아니다(V5~V10 과 다르다). **계정 폐기 = 사용자 자격증명 리프 하나**이고, 그 사용자의 모든 세션(모든
RP)이 다음 게시에 함께 무효가 된다. 스냅은 폐기된 사용자 자격증명을 다음 로그인의 동기화에서 알아채 새로 받는다(복구 뒤 8 의
`userCredMs > 0` — `issueMs` 의 별칭이다). 상태 페이지의 "사용자 자격증명" 줄이 있음/없음/폐기됨을 보인다.

9 는 승인된 개봉(설계 2026-09-16 §6)이다. 로그인마다 스냅이 RP 의 조합 키 pk_trace 로 uid 를 암호화한 태그를 증명에 넣고
(조건 ⑤), RP 는 자기 조각으로 반만 풀어 IdP 에 낸다. 운영자가 승인하면 IdP 가 자기 조각으로 마저 풀어 uid 를 돌려준다 —
RP 혼자도, IdP 혼자도 열 수 없고, 열리는 것은 그 세션의 uid 하나다. IdP 는 로그인당 아무것도 저장하지 않는다.

0~9·3′·3″·4″·10·12·13·14 는 `tests/test_mode3_demo_stack.mjs`(HTTP)로, 2·3·4 의 라이브러리 판은 `tests/test_mode3_e2e.mjs` 로 고정돼 있다.
11(시연 카드)은 같은 파일의 "각본 11(V9)" 하나로 묶여 있다(UI 버튼 대신 `/wallet/demo/override` 를 직접 부른다).

credential 은 발급 시점 head 기준 300~400 블록(그리드 양자화)에 만료되며 스냅 상태 페이지에 `max_height` 로 보인다.

4′ 은 관리자 없이 사용자가 스스로 폐기하는 경로다(설계 §6.5.1). 인증은 계정 비밀번호이고 스냅 키가 아니다 —
장치를 잃은 사용자에게 스냅 키는 없고 공격자에게는 있기 때문이다. 처리와 게시는 4 와 같고, 복구는 여전히 관리자만 한다.

### 체험 모드로 한 번에

처음 보여 주는 자리라면 위 표를 외우지 않고 체험 모드를 켜고 말풍선만 따라가도 된다.

1. 관리자(`:4100/admin`)를 열고 안내 바의 **"체험 모드"** 를 켠다. 시크릿을 넣고, 말풍선이 가리키는 (RP)
   "목록 불러오기" → 해당 행 "승인" (1단계).
2. 카드가 "지금은 스냅 창에서 진행할 차례입니다" 로 바뀌면 **"다음 단계로"** 를 누른다 — 새로 열린 스냅 창도
   체험 모드가 켜진 채 뜬다.
3. 스냅에서 말풍선이 가리키는 **"등록"** (2단계).
4. 카드의 링크로 RP 창을 연다. 등록 전에 열었다면 "로그인" 이 잠긴 채 "먼저 스냅에서 등록하세요" 배지가 붙어
   있고, 등록이 끝나면 **다음 폴링(최대 5초)에 저절로 풀린다**. 말풍선이 가리키는 **"로그인"** (3단계).
5. 그다음은 말풍선을 따라간다 — 세션 재검증(4단계) → 공개할 속성 조건을 골라 트랜잭션(5단계) → 폐기 뒤 관리자에서
   게시(6단계) → 개봉 요청·승인(7단계). 일곱 단계를 마치면 "체험 완료" 카드가 뜬다.

정확한 조작과 기대 결과는 위 표(0~9)가 정본이다. 체험 모드는 순서를 잡아 줄 뿐 새로운 조작을 만들지 않는다.

### 실패 각본 (2026-10-11)

위 0~14 는 의도된 실패(`revoked`·`account_disabled`·`stale_registry_root`·`registry_mismatch` 등 11가지)만 보여 준다. 다음 여섯은 테스트로는
고정돼 있지만 각본에 없던 실패다 — 질문이 나오는 순서대로 적었다. 결과 카드의 문구는 `strings.js` 의 reasons 사전에 있다.

| # | 실패 | 재현 | 기대 |
|---|---|---|---|
| F1 | 피싱 RP `bad_rp_cert` | 브라우저에서는 CORS 가 먼저 막으므로(스냅은 `MODE3_RP_ORIGIN` 오리진만 허용) 콘솔로: `I=$(curl -s 127.0.0.1:3100/api/mode3/rp_info)` 로 arid·cert_s·pk_trace 를 받은 뒤 `origin` 만 `http://evil.example` 로 바꿔 `curl -s -X POST 127.0.0.1:5100/wallet/login -H 'Origin: http://127.0.0.1:3100' -H 'Content-Type: application/json' -d '{"arid":…,"origin":"http://evil.example","cert_s":…,"pk_trace":…,"r_s":"1"}'` | 403 `bad_rp_cert` — 인증서는 (arid, origin, pk_trace) 위의 IdP 서명이라 오리진을 바꾸면 검증이 깨진다(G6). 증명은 만들지 않는다 |
| F2 | 하트비트 중단 `root_too_old` | `cia.js` 를 끄고 블록을 `MODE3_MAX_ROOT_AGE`(100)보다 많이 민다: `curl -s -X POST 127.0.0.1:8545 -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"hardhat_mine","params":["0x65"]}'` → RP (내 세션) "세션 재검증" | `root_too_old` — 폐기 목록이 100블록 넘게 게시되지 않으면 **오프체인 로그인·재검증도** 막힌다(fail-closed, 점검 C-1). `cia.js` 를 다시 띄우면 다음 하트비트(5초 폴링)가 게시해 재검증이 다시 통과한다 |
| F3 | 세션 만료 `expired` | `cia.js` 를 켠 채 블록을 400 넘게 민다(`"params":["0x1a0"]`, 416블록) → 몇 초 뒤(하트비트가 root 를 새로 게시한 뒤) RP "세션 재검증" → "로그인" | 재검증 `expired`(`head > max_height`, 스냅이 정한 만료 300~400블록). 새 로그인은 성공하고 **PPID 는 같다** |
| F4 | 잘못된 공개 조건 `bad_disclosure` / `disclosure_unsatisfiable` / `predicate_type` | 스냅 (트랜잭션 보내기) "공개할 속성 조건": 출생연도 최소 `2000`·최대 `1990` 으로 "트랜잭션 보내기"; 다음 최소 `0`·최대 `1980`; 국가 슬롯의 범위 체크박스는 비활성이라 콘솔로 `curl -s -X POST 127.0.0.1:5100/wallet/tx -H 'Content-Type: application/json' -d '{"r_s":"<세션>","to":"0x000000000000000000000000000000000000dEaD","disclose":[null,{"lo":"410","hi":"410"}]}'` | 차례로 400 `bad_disclosure`(최소 > 최대), 400 `disclosure_unsatisfiable`(1990 ∉ [0, 1980] — 체인에 보내기 전), 400 `predicate_type`(enum 슬롯에 범위 조건). 셋 다 증명을 만들지 않는다 |
| F5 | 스냅의 잘못된 속성 `bad_attr` | 스냅 (내 신원) 출생연도를 비우고 "속성 저장"; `1800` 으로 "속성 저장"; 콘솔로 `curl -X PUT 127.0.0.1:5100/wallet/profile -H 'Content-Type: application/json' -d '{"profile":{"birthYear":"1800","country":"KR"}}'` | 400 `bad_attr`(reason `empty` — 빈 출생연도는 나이 조건을 통과시키므로 거절, 논의 2 / `range`), IdP 는 부르지 않는다. 어느 것도 자격증명을 물리지 않는다(거절된 요청은 속성을 바꾸지 않음) |
| F6 | 스냅 동의 거부 `user_denied` | `snap` 모드(아래 "MetaMask / 스냅 경로")에서 RP "온체인 출금 실행" → 스냅 팝업의 스냅 동의 창(받는 주소·금액)에서 **거부** (2026-11-05: 로그인에는 더 이상 스냅 동의 창이 없다 — 중복 확인 제거) | 결과 카드 `user_denied`, 거래는 보내지 않는다. 다시 누르면 정상 |

F2·F3 는 공유 :8545 의 블록을 밀어 올리므로 다른 데모 세션의 만료를 앞당긴다(테스트 그룹 `chain` 과 같은 성질). F1·F4·F5 의 콘솔 경로는
`tests/test_mode3_wallet_agent.mjs`, F2·F3 는 `tests/test_mode3_demo_stack.mjs` 가 고정한다.

## 속성과 선택 공개 (설계 2026-09-22, V11 출처 변경 D15 2026-10-12)

**속성 출처와 스키마(D15).** 속성은 **스냅의 `profile`**(사용자가 등록·로그인 전에 입력한 값, 기본 `{birthYear: '1990', country: 'KR'}`)이고
IdP(`cia.js`)는 값을 받지도 저장하지도 않는다(V6 이전의 "IdP 가 속성 값을 모른다" 는 뜻으로 되돌아간다). 정본은 사람이 읽는 `profile`
(스키마 이름 → 값)이고, 회로·서명·스냅이 쓰는 `attrs`(10진 문자열 6개)는 **공개 스키마**가 정한 규칙으로 **스냅이** 인코딩한 값이다.
기본 스키마 `zkd-attrs` v1: `a₀ birthYear`(int 1900~2100, 범위 술어 가능), `a₁ country`(enum — ISO 3166-1 숫자 코드: KR 410, JP 392,
US 840, DE 276, FR 250, GB 826, CN 156, CA 124, AU 36, SG 702), `a₂ extra1`·`a₃ extra2`(string — NFC·UTF-8 을 Poseidon 으로
64비트(1 ≤ v < 2^64)로 줄인 값, 일방향이라 화면은 `profile` 원문을 보인다), `a₄`·`a₅` 미사용(항상 0). 범위 술어는 int 슬롯에만, 집합
술어는 int·enum·string 슬롯에만 걸 수 있다 — 어기면 스냅이 400 `predicate_type`. 스키마는 IdP 가 `GET /cia/attr_schema`(인증 없음)로
공개한다 — **인코딩 규칙의 공통 기준일 뿐 값과는 무관**하다. 스키마와 해시는 `/mode3/health.attrSchema`·`/wallet/status.attrSchema`·
`rp_info.predicates.attrSchema` 에도 id·version·hash 가 실린다. IdP 는 `CIA_ATTR_SCHEMA_FILE`(JSON)로 다른 스키마를 쓸 수 있다(검증
실패는 기동 거부). 스냅은 스키마에 안 맞는 `profile`(범위 밖 연도, 표에 없는 국가, 124바이트 넘는 문자열)을 400 `bad_attr`(슬롯·이유)로
거절하고, 빈 출생연도·국가도 거절한다(이유 `empty` — 출생연도 0 은 "값 없음"인데 온체인 나이 검사를 통과한다, 아래 "수용한 한계"). 스냅은
검증 실패면 술어가 있는 로그인·tx 를 503 `schema_invalid` 로 거절하고(술어 없는 요청은 그대로), IdP 에 닿지 못하면 기본 스키마 + 경고로
두고 60초마다 뒤에서 다시 받아 본다(요청마다 IdP 를 부르지 않는다). 스냅 기본값(데모): `{birthYear: '1990', country: 'KR'}` →
`[1990, 410, 0, 0, 0, 0]`. 슬롯 하나는 **64비트**(`[0, 2^64)`, 회로 `Num2Bits(64)`·`LessEqThan(64)`) 범위다 — `lib/mode3_credential.js`
의 `ATTR_MAX`.

**스냅의 속성 변경(`PUT /wallet/profile { profile }`).** zk 스냅 페이지의 "속성 저장" 이 스키마로 재인코딩하고, 인코딩한
`attrs` 가 지금과 다르면 그 자리에서 **옛 `C_u`·세션·π 캐시를 지운다**(이 호출에서 IdP 는 전혀 불려가지 않는다) — 같으면(예: `410` ↔ `KR`)
`profile` 만 갱신하고 아무것도 지우지 않는다. 다음 **로그인**의 `/cia/issue` 가 새 `C_u` 를 활성 자격증명으로 올려(등록부 슬롯 갱신) 즉시
게시한다 — **PPID 는 그대로다**(auid·arid·chainid 가 안 바뀌므로). snap 모드는 바뀐 `attrs`(`attrsChanged`)를 저장과 동시에 스냅에
반영하고, 증인의 `attrs` 가 스냅 파일과 어긋난 채로 로그인하면 스냅이 파일 값으로 맞춰 새 `C_u` 를 받는 자가 치유 경로를 탄다(아래
"MetaMask / 스냅 경로" S8′). 저장하는 `profile` 은 정규형이다(국가 코드 `410` 으로 보내도 `KR`, 연도 앞자리 0·앞뒤 공백 제거).

**값의 보증은 없다(D15).** 술어(나이·국가)는 "사용자가 주장한 값" 위의 증명이다 — IdP 는 속성을 보지 않으므로 보증할 수 없다. 거래소
데모의 "나이 ≥ 19" 는 선택 공개·집합 소속·온체인 검사라는 메커니즘의 시연이지 값의 진위 보증이 아니다(스펙 §3.3·§13). 보증 주체(IdP 와
분리된 속성 발급자)는 §10 의 후속이다.

**트랜잭션의 선택 공개.** zk 스냅 페이지 (트랜잭션 보내기) 카드의 "공개할 속성 조건" 을 펼치면 슬롯별 체크박스(미사용 슬롯은 숨고, 정수가 아닌 슬롯의 범위 조건은 비활성) +
"최소"/"최대" 입력, "내 실제 값으로 채우기(체크한 조건)" 버튼(최소 = 최대 = 내 값)이 있다. `POST /wallet/tx` 의 `disclose`(길이 6, 각 원소 `{lo, hi}` 또는 `null`)가 회로 공개 입력 `disc_mask`·`disc_lo[6]`·`disc_hi[6]`
가 된다(V9, PUB_INDEX 15·16..21·22..27 — `lib/mode3_onchain.js`). 스냅은 제출 전에 `lo ≤ 내 속성 ≤ hi` 를 스스로 검사한다 —
안 맞으면 증명을 만들기 전에 400 `disclosure_unsatisfiable`, 형식·범위가 잘못됐으면 400 `bad_disclosure`. `disclose` 가
있으면(mask ≠ 0) 캐시된 π 를 못 쓰고 매번 새로 증명한다.

`set: { slot, members }`(선택, 슬롯 하나) — 화면에서는 같은 카드의 "집합 소속 조건" 고르개 + "허용 원소" 입력이다.
스냅이 `members` 로 root 를 계산해 회로 공개 입력 `set_sel`·`set_root`([28],[29], V9)에
넣는다. 비소속이면(내 속성이 `members`에 없으면) 역시 증명을 만들기 전에 400 `disclosure_unsatisfiable`, 형식이 잘못됐으면
400 `bad_disclosure`. 나이는 "나이 ≥" 입력 옆의 "이 나이 조건으로 채우기" 버튼으로 지정한다 — 이 버튼은
`hi[0] = 올해 − N`(연 단위)로 슬롯 0 을 공개한다(`lo[0]` 는 스키마의 출생연도 min, 기본 1900 — RP 가 `lo ≥ min` 도 요구한다).

**`AttrGate` v2 (데모 대상).** RP 가 팩토리 다음에 한 번 배포하는 컨트랙트로(`rp_info.attrGateAddress`), 정책은 국가(a₁) ∈
`allowedCountriesRoot`(집합 소속, env `MODE3_ALLOWED_COUNTRIES`)·출생연도(a₀) 기준 나이 ≥ `minAge`(env `MODE3_MIN_AGE`)이다.
`claim()` 은 `Mode3Wallet.execute()` 가 호출 데이터 끝에 붙인 (mask, lo[6], hi[6], set_sel, set_root) 15워드(V9)를 읽어
`mask & 1 == 1`(슬롯 0 공개 필요)·`set_sel == 2 && set_root == allowedCountriesRoot`(집합 소속)·`hi[0] + minAge ≤ yearOf(block.timestamp)`
(나이는 `block.timestamp` 를 연 단위로 바꾼 `yearOf` 기준)를 확인하고 `Claimed` 이벤트를 낸다. 팩토리가 배포한 스냅에서 온
호출만 받는다(`factory.isWallet(msg.sender)`). `mode3_rp.js` 의 `ensureAttrGate` 는 `attrGateFactory` 뿐 아니라 등록 파일의
`attrGatePolicy`(root·minAge)가 지금의 env 값과 다를 때도 재배포한다.

`mode3_rp_registration.json` 에는 `attrGateAddress`(배포된 주소)·`attrGateFactory`(그 배포가 실제로 물린 `factoryAddress`)·
`attrGatePolicy`(그 배포가 물린 `{root, minAge}`) 필드가 있다(`mode3_rp.js` `ensureAttrGate`). **`AttrGate` 는 `attrGateFactory`
가 지금의 `factoryAddress` 와 다르거나 `attrGatePolicy` 가 지금의 env(`MODE3_ALLOWED_COUNTRIES`·`MODE3_MIN_AGE`)와 다를 때만
재배포된다** — 팩토리가 바뀌거나 정책 env 가 바뀐 경우에만 다시 배포하고, 둘 다 같으면 재기동을 반복해도 재배포하지 않는다.
`attrGateFactory`·`attrGatePolicy` 가 없는 옛 등록 파일(이 필드들이 생기기 전)은 이 대조가 항상 "다르다"로 나와 **첫 기동에
`AttrGate` 를 한 번 재배포한다**(주소가 바뀐다 — 이전에 그 주소를 써 둔 데모 스크립트·문서가 있다면 갱신해야 한다).

**로그인 경로 술어(V7).** 온체인 `AttrGate.claim()` 과 별개로, RP 페이지 (로그인) 카드의 "조건 요구(국가·나이)" 체크박스를 켜면 로그인
요청(`POST /api/mode3/login`)에 `require: { countrySet, minAge }` 를 함께 보낸다. RP 는 로그인 성명이 이미 제출한
disclosure(`set`·`disc_lo[0]`·`disc_hi[0]`)로 그 술어를 만족하는지 오프체인에서 검사하고, 만족하지 못하면 로그인 자체를 `{ok:false,
reason: 'predicate_unmet'}` 로 거절한다(200, 컨트랙트 호출 없이 오프체인 판정 — RP env `MODE3_ALLOWED_COUNTRIES`·
`MODE3_MIN_AGE` 기준). 나이는 `hi[0] + minAge ≤ 올해` 에 더해 `lo[0] ≥ 스키마의 출생연도 min`(`rp_info.predicates.birthYearMin`, 기본 1900)을
요구한다 — 출생연도 0("값 없음")인 계정은 스냅이 `lo ≤ 내 값` 을 강제하므로 이 술어를 만들 수 없다. 페이지는 `lo` 로 그 값을 보낸다.

**시나리오 1~6**(설계 §6.3, 위 0~9 각본과 별도로 확인; V7 이후 `AttrGate` 는 국가 **범위** 공개가 아니라 슬롯 1 **집합 소속**을 요구한다 —
문구는 `tests/test_mode3_demo_stack.mjs` 케이스 10–11 에서 그대로 가져왔다):

| # | 조작 | 기대 |
|---|---|---|
| 1 | testuser 등록 | 속성 `[1990, 410, 0, 0, 0, 0]` 은 스냅의 기본 `profile`(zk 스냅 화면에는 `출생연도 1990 · 국가 KR` 로 보이고 편집 가능하다, D15) |
| 2 | 로그인(mask 0) → (트랜잭션 보내기) "공개할 속성 조건" 에서 슬롯 0 을 `[0, 올해−minAge]` 로 공개 + "집합 소속 조건"=국가(슬롯 1)·"허용 원소"=`MODE3_ALLOWED_COUNTRIES` → "받는 주소"=`attrGateAddress`, "데이터"=`claim()` 셀렉터(`0x4e71d92d`, 스냅 폼 기본값) | `Claimed` 이벤트, `AttrGate.claimed(wallet) == true` |
| 3 | alice(2005, 840)로 같은 슬롯 0 범위 + 허용 집합이 아닌 임의 집합(예: `{840, 392}`)으로 시도 | 840 은 이 임의 집합 안에 있어 스냅의 setPath 는 성공하지만 그 root 가 `allowedCountriesRoot` 와 달라 `claim()` 이 `country` 로 revert(`Executed` success=false, nonce 는 소모). 허용 집합에서 840 을 빼면 스냅이 온체인에 내기 전에 `disclosure_unsatisfiable` 로 막는다 |
| 4 | 슬롯 0 을 `[0, 1980]` 으로 공개 시도(집합 없이) | 스냅이 `disclosure_unsatisfiable`(1990 ∉ [0, 1980], 체인에 보내기 전에 막힌다) |
| 5 | alice(2005, 840): 허용 집합은 그대로 공개하되 슬롯 0 을 정책보다 넓은 구간(`[0, 올해−5]`)으로 공개 | 국가는 실제 허용 집합이라 `country` 는 통과하지만 minAge 를 증명하지 못해 `claim()` 이 `age` 로 revert |
| 6 | 스냅에서 testuser 의 예비 1(extra1) 에 문자열을 입력해 "속성 저장" → 다음 로그인 | 속성 저장이 옛 C_u 를 그 자리에서 지우고, 로그인이 새 C_u 를 받아 성공, **PPID 동일** |

### 사용자 속성 커밋먼트 → zkIdP 프로필 → RP 고정 (Phase 1, 2026-11-09)

> **2026-11-13(사용자 결정, 스펙 `2026-11-12-mode3-no-pk-u-design.md`) 등록 키(sk_u·pk_u) 제거 — 스냅 0.4.0·IdP 상태 v13**: IdP 는 사용자 키를 갖지 않는다. 등록·슬롯 조회·발급·세션 폐기 요청을 서명 대신 π_IdP(공개 입력 `ctx`·`tag`, 공개 10개)로 인증한다 — 계정의 비밀은 s_u 하나다. auid·PPID·s_u 유도는 그대로라 **재등록이 없다**.
> - **스냅 0.4.0 재설치**: MetaMask 에서 스냅을 지운 뒤 zk 스냅 화면(http://localhost:5100)에서 다시 연결한다. 0.3.x 스냅도 새 화면과 그대로 돌지만 저장소에 옛 `sk_u` 가 남는다(0.4.0 은 읽을 때 버린다). "내 계정" 탭에서 `sk_u` 줄이 사라진다.
> - **IdP 상태 12 → 13**: 기동 때 저절로 올라가고(계정의 `pk_u` 삭제, 기동 로그에 한 줄) 등록·슬롯은 그대로다. **옛 코드는 v13 파일을 열지 못한다** — 되돌리려면 반영 전 상태 파일 사본이 필요하므로 배포 전에 IdP VM 의 상태 파일을 떠 둔다. 에이전트 상태 파일의 `pk_u`·`sk_u` 는 기동 때 버리고 바로 다시 쓴다.
> - **`pi_idp` 산출물이 함께 가야 한다**: 회로가 바뀌어(`ctx`·`tag`) `build/mode3/pi_idp_*`(zkey·vkey·wasm)를 새로 빌드했다(`bash scripts/build_mode3_circuit.sh pi_idp` — `pi_cred`·`PiCredVerifier.sol` 은 그대로). 지갑과 IdP 가 서로 다른 산출물을 쓰면 모든 요청이 `bad_idp_proof` 다.
> - **배포 순서**(스펙 §6): IdP VM 상태 파일 사본 → VM 에 rsync(코드 + `build/mode3/pi_idp_*`) → IdP 재시작 → 스냅 에이전트 재시작 → 스냅 0.4.0 재설치 → 데모 리셋(아직 배포 안 된 스냅 0.3.0 의 유도 규칙 변경 때문에 함께 한다).
> - **대가**: 등록·슬롯 조회·세션 폐기에도 π_IdP 증명 하나가 든다(발급과 같은 회로 — 시간은 따로 재지 않았다). π_IdP vkey 를 못 읽는 IdP 는 등록부터 503 `idp_vkey_unavailable` 이다.
> - **발급 요청의 `n`**: `/cia/issue` 본문에 지갑이 뽑는 난수 `n` 이 든다(tag 의 ctx 에 들어가 요청마다 tag 가 다르다). Google 계정은 nonce 를 만들 때 쓴 `n` 을 로그인에 다시 싣는다.
> - **기존 결함 수정**: "지갑 연결 해제" 를 한 계정이 있으면 IdP 가 재시작 때 기동을 거부하던 문제를 함께 고쳤다(연결 해제는 `auid` 를 비우고 옛 슬롯 번호를 `slotRetired` 로 남긴다 — 로더가 그 모양을 받는다).
>
> **2026-11-12(사용자 요청) 스냅 0.3.1 — "내 계정" 탭**: zk 스냅 화면(http://localhost:5100)의 "내 계정" 탭이 스냅에 저장된 값 전부(등록·사용자 자격증명·동의 기록·다음 가입 번호)를 보인다(스냅 RPC `getStoredState`). 비밀(salt·sk_u·blind_u)은 가려 두고 "비밀 값 보기" 로 한꺼번에 열며, 탭을 떠나면 다시 가린다. **0.3.1 재설치 필요** — 0.3.0 이하 스냅이면 "스냅이 옛 버전입니다"(`snap_outdated_store`)가 뜬다. 로그인 세션은 스냅이 아니라 스냅 에이전트가 들고 있어 "연결된 서비스" 탭에 그대로 있다.
>
> **2026-11-12(사용자 결정) IdP 가 최신 auid_s 하나를 둔다**: IdP 는 발급에 성공할 때마다 그 계정의 `lastAuidS = { value, at }` 를 덮어쓴다(설계 D1 수정 — 이력은 없고, 세션 기록에는 여전히 auid_s·arid_s 가 없다). IdP 관리자 페이지 "uid ↔ auid 대응" 표의 "최신 auid_s" 열에 보인다. 스냅 연결을 해제하면 지운다. 아래 "한계" 의 D1 신뢰 가정은 이만큼 약해진다 — IdP 는 계정마다 마지막 세션 가명을 실제로 들고 있다.

> **2026-11-14(사용자 요청) 화면 리뷰 반영** — 동작은 그대로, 보이는 것만 바뀌었다:
> - **속성 도구**: salt 는 기본 가림이고 "보기" 로만 연다(스냅의 모든 서비스 주소를 정하는 비밀이다). "커밋먼트 재료" 는 접혀 있고 계정(uid·auid)이 먼저 보인다. 상단 바가 생겨 zk 스냅 화면과 오간다(zk 스냅 화면 상단에도 "속성 도구" 링크).
> - **설정 전 스냅으로 로그인**: 스냅 팝업이 zkIdP 인증 창으로 가기 **전에** 스냅 설정(설치·salt·백업 확인)을 조용히 보고 "스냅 설정이 끝나지 않았습니다" 로 멈춘다 — 아이디·비밀번호·auid 를 넣은 뒤에야 막히지 않는다.
> - **zk 스냅 화면**: 설정 카드의 비밀번호 칸은 라벨 위·입력칸 아래, 고른 방법(새로 만들기·백업에서 불러오기)만 채운 버튼, 입력 검증 실패는 한 줄, 완료 알림은 탭 위에 따로. "내 계정" 의 가림 문자는 길이가 늘 같고, "백업 다시 만들기" 는 salt 묶음 안에 있다(그 카드의 제목은 "salt 백업 다시 만들기").
> - **zkIdP**: 인증 창의 첫 칸 이름은 "아이디". 관리자 "uid ↔ auid 대응" 표에 상태 열(활성·계정 폐기됨) — 폐기된 계정과 새 계정에 같은 auid 가 보일 때 어느 쪽이 폐기인지 가린다. 사용자 페이지(/user)는 카드가 한 칸으로 선다.
>
> **2026-11-14(사용자 요청) 화면 리뷰 2차** — 막다른 길 둘과 화면·문구:
> - **"스냅 초기화" 는 zk 스냅 화면 "내 계정" 탭 맨 아래에 있다.** 11-11 에 설정 탭이 빠진 뒤로 버튼에 갈 길이 없었는데 안내 문구(`already_registered`·`account_disabled`)는 초기화하라고 했다. 동작은 그대로다(스냅의 등록·동의 기록과 에이전트의 등록·세션을 지우고 salt 는 남긴다).
> - **IdP 가 거절한 등록은 스냅에 uid 를 남기지 않는다.** 등록 코드 등록(`codeRegister`)이 스냅에 보류 등록(`prepareRegister`, uid 없음)만 먼저 두고, uid 는 IdP 가 받은 뒤 `storeRegistration` 이 채운다. 전에는 스냅 `register({uid})` 가 IdP 응답 전에 uid 를 적어, `auid_taken` 같은 거절 뒤 거절된 계정의 uid 가 스냅에 남고 다음 등록이 `already_registered` 로 막혔다. 보류 등록만 남은 스냅은 "내 계정" 에 "끝나지 않은 등록이 있습니다" 로 보이고, 다시 로그인하면 이어서 등록한다. 스냅 번들은 바뀌지 않았다(`register` RPC 는 남아 있으나 화면이 부르지 않는다).
> - **zkIdP 사용자 페이지(/user)**: "스냅 연결 해제" 와 "내 계정 폐기" 가 묶음·설명·비밀번호 칸을 따로 갖는다(카드 제목 "스냅 연결 해제 · 계정 폐기"). 연결 해제의 결과는 카드 밖에 보인다 — 전에는 해제가 되면 카드가 숨으면서 결과도 함께 사라졌다. 해제 뒤 스냅 쪽은 MetaMask 재설치가 아니라 "스냅 초기화" 로 비운다(재설치는 salt 를 지운다). "내 정보"(/user/info)도 좁은 한 칸이고, 두 페이지는 상단 메뉴의 왼쪽 끝이 카드와 맞는다.
> - **문구**: `auid_taken`(어느 계정으로 로그인할지), `auid_mismatch`(인증 창에 넣은 auid 가 이 계정의 것과 다르다는 뜻으로), 실패한 스냅 팝업의 작은 제목("요청을 끝내지 못했습니다."), "내 정보" 의 uid 설명(속성 도구는 uid 를 묻지 않는다). 좁은 폭(640px 이하)의 zk 스냅 화면 탭은 한 줄에 서고, 연결된 서비스의 허용 거래 수 설명은 칸 아래로 갔다.
>
> **2026-11-14(사용자 요청) 일관성 점검**: (1) 아래 "수동 체크리스트(`snap` 모드)" 표를 지금 화면에 맞게 다시 썼다(S0~S18 — MetaMask 가 띄워야 할 창이 넷뿐임을 머리에 적었다). (2) 서버·화면이 내는데 문구 사전에 없던 사유 23개(`bad_witness`·`user_cred_mismatch`·`session_expired`·`bad_challenge`·`no_transcript` 등)에 제목·원인·조치를 채웠고, 소스의 `reason` 리터럴이 전부 사전에 있는지 보는 테스트를 넣었다. (3) `revalidate_required`·`needs_consent` 의 조치가 11-11 에 없어진 "세션 재검증" 버튼을 가리키던 것을 "다시 로그인" 으로 고쳤다. 남은 것: 쓰이지 않는 문구 키 48개(옛 탭·중지된 web 모드), HTML 기본 문구가 사전과 다른 49곳(사전이 덮어쓴다), 호출되지 않는 스냅 RPC `selfRevoke`·`consentRevokeSession`, 시연에서 없어진 "동기화 생략" 을 말하는 `stale_root`·`allow_agent_mismatch`·`bad_counter` 의 조치 문구.
>
> **2026-11-14(사용자 요청) MetaMask 의존성 점검 — 스냅 0.5.1**:
> - **연결은 스냅만 요청한다.** zk 스냅 화면은 `wallet_requestSnaps`/`wallet_getSnaps` 만으로 연결하고 계정 권한(`eth_requestAccounts`)을 요구하지 않는다 — 신원은 스냅의 salt 에 묶여 있고 MetaMask 계정과 무관하다. 상단 알약은 계정 주소 대신 "MetaMask 스냅 연결됨 · 버전" 을 보인다. 계정은 MetaMask 로 트랜잭션을 보낼 때("체인 반영 대기" 의 "지금 반영")만 그때 요청한다.
> - **새로 고쳐도 다시 누르지 않는다.** 이미 이 오리진에 허용된 스냅이면 화면을 열 때 창 없이 다시 이어진다("MetaMask 연결" 카드는 처음이거나 스냅이 없을 때만).
> - **옛 스냅을 알아본다.** 스냅 에이전트의 `/wallet/config` 가 이 저장소의 번들 버전(`snapVersion` — `snap-mode3/snap.manifest.json`)을 주고, 화면이 MetaMask 에 설치된 버전과 견준다. 다르면 탭 위에 안내가 뜨고, 로그인·등록 팝업은 `snap_outdated`("스냅이 옛 버전입니다")로 일찍 멈춘다. **그래서 번들을 바꾸면 버전도 올린다** — 이번에 `register` RPC 를 뺀 번들이 0.5.1 이다(0.5.0 으로 남겨 두면 견줄 수 없었다). 에이전트를 다시 띄우기 전에는 `snapVersion` 이 없어 견주지 않는다.
> - **"스냅 업데이트"**("내 계정" 탭): MetaMask 에 스냅을 다시 요청한다(`wallet_requestSnaps` — `local:` 스냅은 번들을 새로 받는다). 숨은 설정 패널을 걷어내며 없어진 "스냅 다시 설치" 의 자리다. **다시 요청한 뒤 스냅의 저장 값(salt)이 남는지는 실제 MetaMask Flask 에서 아직 확인하지 못했다** — 이 문서도 두 가지로 적고 있다(아래 "스냅 재설치" 절의 11-06 메모는 "그대로 남는다", V8 이행 메모는 "다시 설치하면 등록도 지워진다"). 그래서 버튼은 누르기 전에 salt 백업 파일과 비밀번호를 확인하라고 말하고, salt 가 없어졌으면 설정 카드("백업에서 불러오기")가 열린다. MetaMask 에서 스냅을 **삭제** 하면 salt 는 확실히 지워진다.
>
> **2026-11-14(사용자 요청) 셀프 리뷰 반영** — 위 두 차례 화면 수정을 다시 읽고 고친 것:
> - **스냅 RPC `register` 는 없어졌다**(번들 다시 빌드 — 처음에는 버전을 0.5.0 으로 두었다가 같은 날 0.5.1 로 올렸다, 위 "MetaMask 의존성 점검"). 화면은 `prepareRegister`(보류 등록) → `storeRegistration`(uid 를 채운다)만 쓴다. 보낸 salt 를 맞춰 보던 `salt_mismatch` 도 함께 없다 — 다른 스냅의 속성 기록은 화면이 `attr_record_salt_mismatch` 로 먼저 막는다. 보류 등록은 `provider` 줄을 미리 두지 않는다(아이디 계정의 "내 계정" 에 빈 "로그인 방식 -" 줄이 생겼었다).
> - **zk 스냅 화면의 숨은 설정 패널을 걷어냈다**("스냅 상태 보기"·"스냅 다시 설치"·"계정 자기 폐기" — 11-11 에 탭이 빠진 뒤 갈 길이 없었다). 스냅 초기화는 "내 계정" 탭에, 계정 폐기는 zkIdP 사용자 페이지(/user)에 있다. 에이전트의 `POST /wallet/self_revoke` 와 스냅 RPC `selfRevoke` 는 남아 있지만 이 화면에서는 부르지 않는다. "스냅 초기화 완료" 는 탭을 떠나거나 "새로 고침" 을 누르면 지워진다.
> - **멈춘 등록의 안내**(`registration_incomplete`)가 없는 버튼("스냅 연결해 등록")을 가리키지 않는다 — 서비스에서 다시 로그인하면 팝업이 등록을 이어서 끝내고, 계속 실패하면 스냅 초기화 뒤 다시 로그인한다.
> - **zkIdP 사용자 페이지(/user)**: 연결 해제·폐기의 **실패** 는 누른 묶음 안에 보인다(전에는 둘 다 카드 맨 아래 한 칸). **성공** 은 카드 밖에 보인다(카드가 숨으므로 — 폐기 성공은 아래 3차에서 이쪽으로 옮겼다).
>
> **2026-11-14(사용자 요청) 화면 리뷰 3차** — 폐기 뒤의 화면과 묵은 문구:
> - **폐기된 계정**: zkIdP 사용자 페이지(/user)는 "폐기된 계정" 카드 하나만 보인다(등록 정보·프로필·연결 해제/폐기 카드는 숨는다) — 새로 고쳐도 같다. "내 정보"(/user/info)에는 "계정 상태" 줄이 생겼다. 폐기 결과("폐기 요청 접수")는 카드 밖에 뜨고 무슨 일이 생기는지 한 줄을 붙인다.
> - **서비스(zkONE·zkTWO)의 닫힌 로그인**: IdP 가 폐기를 게시해 root 가 바뀌면 서버는 그 전의 zkIdP 로그인을 재검증 전까지 받지 않고 쿠키 세션도 닫는다. 재검증 화면은 11-11 에 없앴으므로, 페이지는 이때 내 자산 위에 "이 로그인은 닫혔습니다 … 로그아웃한 뒤 다시 로그인하세요" 와 "로그아웃하고 다시 로그인" 버튼을 보이고 "내 계정"(연결 수단) 카드는 숨긴다(새로 고칠 때 한 번, 그 뒤 10초마다 확인). 화면을 로그아웃으로 바꾸지는 않는다 — 처음에는 자동 로그아웃으로 만들었는데, 시연 Race (2)가 세션 폐기 직후 보여 주는 출금 결과 카드가 지워져 같은 날 바꿨다. 전에는 상단은 로그인 상태인데 "내 계정" 카드가 "zkIdP 연결 안 됨"·버튼 없음으로 남았다. **누구의 폐기든 게시되면 그 서비스에 로그인해 있던 모두가 다시 로그인해야 한다** — 이것은 서버의 기존 규칙이고 화면이 이제 그것을 말할 뿐이다.
> - **zk 스냅 화면(localhost:5100)**: 등록부에 이 스냅의 자격증명이 없으면(계정 폐기·스냅 연결 해제·속성 변경 뒤) 탭 위에 안내가 뜬다. 화면을 열 때와 "내 계정" 탭의 "새로 고침" 때 체인에서 다시 확인한다. "연결된 서비스" 의 PPID 계정 주소는 자르지 않고 복사 버튼이 붙는다. "내 계정" 탭: 끝나지 않은 등록은 값이 든 줄만 "끝나지 않은 등록" 묶음으로, 저장된 0·국가 코드 옆에 뜻을 붙이고, 지울 것이 없으면 "스냅 초기화" 구획이 없다.
> - **문구**: 비밀번호만 받는 폼(연결 해제·폐기)의 실패는 "비밀번호가 맞지 않습니다". 속성 도구의 "서비스가 이 커밋먼트를 내 계정에 고정합니다" 는 지웠다(11-11 부터 서비스는 커밋먼트를 받지 않는다). auid 는 로그인할 때마다 인증 창에 직접 넣는다고 세 곳이 같게 말한다.
> - **배치**: 서비스 화면의 "내 계정" 카드가 시세표 바로 아래에 붙고, 출금 폼의 출처·받는 주소 칸이 열 폭을 쓰며, 시연(Race (2)) 줄은 출금 묶음 맨 아래로 내려갔다. zk 스냅 화면의 상단 바는 카드 폭에 맞췄고, 속성 도구의 페이지 링크는 zk 스냅 화면처럼 오른쪽에 있다.
>
> **2026-11-13(사용자 결정, 스펙 `2026-11-13-mode3-snap-random-salt-backup-design.md`) 스냅 기준 신원 — 스냅 0.5.0, 무작위 salt + salt 만 든 백업**: 스냅 하나에 salt 하나다. 시드 유도(`snap_getEntropy`)와 계정 번호는 없어졌다.
> - **식 셋이 바뀌었다**: `auid = Poseidon(T_AUID2, salt)`, `PPID = Poseidon(salt, arid, chainid)`, `C_attr = Poseidon(T_ATTRC4, salt, attrs[0..5])` — uid 가 auid·PPID 에서, blind 가 C_attr 에서 빠졌다. RP 쪽 신원 단위는 IdP 계정이 아니라 스냅(salt)이다. `pi_idp`·`pi_cred` 를 다시 빌드했고(`bash scripts/build_mode3_circuit.sh`) 검증자·팩토리를 다시 배포해야 한다.
> - **0.5.0 재설치 필요**: 권한이 줄어(`snap_getEntropy` 삭제) MetaMask 에서 스냅을 지운 뒤 zk 스냅 화면(http://localhost:5100)에서 다시 연결해 설치한다. 옛 스냅 상태·IdP 상태(13 이하)는 이어 쓰지 않는다 — **데모 리셋이 필요하다**(IdP 는 상태 14 만 받고 옛 파일은 기동을 거부한다. 파일은 지우지 않고 옮겨 둔다).
> - **설치 직후 설정**: 연결하면 탭 대신 "스냅 설정 — salt 와 백업" 카드가 먼저 보인다. "새로 만들기" → 백업 비밀번호(8자 이상) 두 번 → "백업 파일 저장"(파일 고르기, Chrome·Edge) → 화면이 파일을 다시 열어 확인한 뒤에야 스냅이 쓸 수 있게 된다. 그 전에는 가입·로그인·속성 도구가 "스냅 설정이 끝나지 않았습니다" 로 멈춘다. 파일을 고르기 전에는 salt 를 만들지 않는다.
> - **백업에는 salt 만 든다**(`{ version: 4, s_u }`, 봉인 형식은 그대로 `zkd-attr-backup`). **백업 파일과 비밀번호를 모두 잃으면 복구할 수 없다** — PPID 지갑 자산이 잠기고 RP 계정이 끊긴다. 파일은 PC 밖에도 둔다. "내 계정" 탭의 "백업 다시 만들기" 로 새 파일·새 비밀번호의 백업을 만들 수 있다.
> - **복구 시연**: MetaMask 에서 스냅 제거 → zk 스냅 화면에서 다시 연결(설치) → "백업에서 불러오기"(파일 + 비밀번호, 스냅 확인 창) → RP 로그인 → 팝업이 스냅 등록을 되살리고 **같은 PPID** → 속성 도구에서 같은 속성을 넣으면 **같은 C_attr**(프로필을 다시 붙여 넣지 않는다). 속성이 든 옛 형식 백업 파일도 salt 만 꺼내 받는다.
> - **한 스냅은 같은 IdP 에서 계정 하나**: 같은 스냅으로 다른 계정을 등록하면 IdP 가 `auid_taken`(409)으로 거절하고 팝업에 "이 스냅은 이 IdP 에 이미 다른 계정으로 등록돼 있습니다" 가 보인다. 계정에서 스냅 연결을 해제하거나 관리자가 그 계정을 삭제하면 그 스냅을 다른 계정에 쓸 수 있다. **2026-11-21 변경**: 폐기된 계정(자기 폐기·관리자 폐기)도 스냅을 쥔다 — 놓아 주면 장치를 훔친 사람이 새 계정으로 같은 PPID 에 돌아올 수 있었다(zkWrapper 방식에서는 Google 계정 하나로). "스냅 초기화" 는 등록·동의 기록만 지우고 salt 는 남긴다.
> - **속성 도구**: 백업 내려받기·불러오기·"3. 자동 백업(암호화)"(D20)가 없어졌다. 기록 version 4(blind·계정 번호 없음). 같은 스냅·같은 속성이면 항상 같은 커밋먼트라 기록을 잃어도 다시 만들면 된다. 대가: 속성을 A → B → A 로 바꾸면 IdP 가 예전 값으로 돌아갔다는 것을 안다.
> - **파일 선택 직후의 클릭 무시**: 파일 선택 창에서 파일을 더블클릭하면 두 번째 클릭이 창이 닫힌 뒤 페이지로 떨어져 "취소" 를 눌러 버리던 문제 — 불러오기 영역은 파일을 고른 뒤 0.7초 동안 클릭을 받지 않는다.
> - 아래 11-13 오전·11-12·11-11 메모의 "계정 번호", "시드에서 유도", "시드 복구 시연", "자동 암호화 백업(D20)", "blind" 는 이 메모로 대체됐다.
>
> **2026-11-13(사용자 결정) 속성 도구는 속성만 묻는다**: 속성 도구(http://localhost:5100/attr.html)의 입력은 출생연도·국가·예비 1·2 뿐이다 — uid·계정 번호·salt 칸, "스냅에서 가져오기"·"salt 복사" 버튼, salt 설명을 뺐다. "커밋먼트 만들기" 를 누르면 도구가 ① zkIdP 로그인 세션에서 uid 를 읽고(`GET {ciaUrl}/cia/user/uid`, 쿠키 — IdP 는 uid 만 돌려주고, 스냅 에이전트 오리진에만 CORS 를 연다) ② 스냅에서 salt 와 계정 번호를 받는다(`getSalt({})` — 번호는 스냅이 고른다).
> - **식에서 uid 가 빠졌다**: `C_attr = Poseidon(T_ATTRC3, s_u, attrs[0..5], blind)`(도메인 `"MODE3ATTRC3"`). uid 는 기록(version 3)과 화면의 "계정" 칸(uid·auid)에만 남는다 — 스냅 팝업이 기록의 uid 로 로그인한 계정과 맞춰 본다. 같은 속성·blind·salt 라도 옛 식(`MODE3ATTRC2`)의 커밋먼트와 값이 다르므로 zkIdP 프로필에 다시 붙여 넣어야 한다.
> - **zkIdP 로그인이 먼저다**: 같은 브라우저에서 `{ciaUrl}/user`(스냅 에이전트의 `/wallet/config` 가 알려 주는 주소)에 로그인해 둔다. 로그인하지 않았으면 "zkIdP 에 먼저 로그인…" 으로 멈추고 아무것도 만들지 않는다. 속성·blind·salt 는 여전히 어디에도 보내지 않는다.
> - **옛 기록·백업**: 저장된 version 1·2 기록은 "다시 만드세요" 로 보인다. version 2 백업 파일은 불러올 때 새 식으로 바꿔 계산한다(커밋먼트 값이 달라진다 — 안내가 뜬다). version 1 은 거부한다.
> - 아래 11-12·11-11 메모의 "계정 번호 칸"·"스냅에서 가져오기"·"시드로 복구할 수 없는 salt 경고"·"uid·salt 는 그대로 두고" 는 이 메모로 대체됐다(칸·버튼·경고가 없다).
>
> **2026-11-12(사용자 결정, 리뷰 I-3·`2026-11-12-mode3-snap-account-index-design.md`) 스냅 0.3.0 — 계정 번호**: 비밀을 계정 번호 k 마다 따로 유도한다(`zkd/mode3/s_u/v2/<k>`). 한 MetaMask 로 계정을 여러 개 만들어도 s_u·sk_u 가 달라 IdP 가 pk_u 로 계정을 묶지 못한다(0.2.0 은 같은 시드면 계정이 달라도 같은 값이었다).
> - **0.3.0 재설치 필요.** 유도 규칙이 v1 → v2 로 바뀌어 0.2.0 으로 등록한 계정은 시드로 되찾을 수 없다 — 데모 리셋 뒤 새로 등록한다. 0.2.0 스냅이 남아 있으면 스냅 창·속성 도구가 `snap_outdated`("스냅이 옛 버전입니다")로 멈춘다.
> - **번호가 남는 곳**: 속성 도구(`/attr.html`)의 "계정 번호" 칸과 그 기록(자동 백업 포함), 에이전트 등록 기록. 칸을 비워 두면 스냅이 고른다(등록된 계정이 있으면 그 번호, 없으면 다음 가입 번호). 번호를 바꾸면 salt 칸이 비므로 "스냅에서 가져오기" 를 다시 누른다.
> - **zk 스냅 화면(http://localhost:5100)**: "연결된 서비스" 아래 "계정 번호" 를 열면 이 계정 번호와 다음 가입 번호가 보이고, 다음 가입 번호를 바꿀 수 있다(Google 가입·새 PC 복구용). "스냅 초기화" 를 해도 다음 가입 번호는 남아, 초기화 뒤 다른 계정은 새 번호를 받는다.
> - **한계**: 상태를 다 잃은 PC 에서 새 계정을 만들면 번호가 0 부터다 — 이미 쓴 번호면 그 계정과 키가 겹친다(번호를 직접 골라야 한다). 기록 없이 0번이 아닌 계정을 되살리려면 번호를 기억해 넣어야 한다.

> **2026-11-12(사용자 결정, 스펙 D21·`2026-11-12-mode3-snap-derived-secrets-design.md`) 스냅 시드 유도 비밀·시드 복구**: 스냅 0.2.0 은 s_u·sk_u 를 MetaMask 시드(`snap_getEntropy`)에서 만든다.
> - **갱신**: `snap_getEntropy` 권한이 늘어 MetaMask 가 새 권한을 승인받아야 한다 — MetaMask 에서 스냅을 지운 뒤 zk 스냅 화면(http://localhost:5100)에서 다시 연결해 0.2.0 을 설치한다(설정 탭의 "스냅 다시 설치" 는 지금 숨겨져 있다). 옛 스냅이 남아 있으면 속성 도구·첫 등록이 "스냅이 옛 버전입니다" 로 안내한다. 이미 등록된 스냅은 저장된 옛(무작위) 비밀을 그대로 쓴다 — 시드 복구를 쓰려면 재시연 세트로 비우고 새로 등록한다. 갱신 때 Flask 가 스냅 상태를 유지하는지: (확인 대기 — 사용자 확인 결과를 여기에 적는다).
> - **속성 도구**: salt 칸은 읽기 전용이고 "스냅에서 가져오기" 로 채운다(직접 입력·새로 뽑기 없음). 옛 기록의 salt 가 스냅 salt 와 다르면 "시드로 복구할 수 없는 salt" 경고.
> - **시드 복구 시연**: 등록·로그인 → MetaMask 에서 스냅 제거(또는 같은 SRP 로 새 브라우저 프로필에 복원) → RP 로그인 → 팝업이 시드에서 같은 비밀을 만들어 등록을 되살리고 **같은 PPID·같은 RP 계정**. 에이전트 상태까지 지운 경우(`/wallet/reset`, 새 PC 역할)도 같다 — 인증 창 등록 모드에 속성 도구의 auid 를 넣으면 IdP 가 같은 비밀 재등록을 복구(201 `restored`)로 받는다.
> - **한계**: 스냅 ID(`local:http://localhost:8082`)가 바뀌면(포트 변경·npm 배포판) 유도값이 바뀐다. 속성(attrs·blind)은 시드에서 나오지 않는다 — 속성 도구 기록·D20 백업에서. 다른 시드의 MetaMask 로는 복구하지 않는다("이 스냅의 비밀이 등록과 다릅니다").

> **2026-11-11(사용자 결정, 스펙 D20) 자동 암호화 백업**: 속성 도구 "3. 자동 백업(암호화)" 에서 백업 비밀번호(8자 이상)를 두 번 넣고 "백업 설정" → 저장할 파일을 한 번 고른다. 그 뒤 커밋먼트를 만들거나 불러올 때마다 그 파일이 암호문으로 덮어써진다(상태 줄에 "마지막 백업"). Chrome·Edge 에서만 된다. 브라우저를 다시 열면 첫 저장 때 파일 쓰기 권한을 한 번 더 물을 수 있다. 복원은 "백업 불러오기" → 그 파일 → 비밀번호. "암호화 백업 내려받기" 도 암호문이다(평문 내려받기 없음). **비밀번호를 잊으면 복원할 수 없다.**

> **2026-11-11(사용자 결정, 스펙 D19) 속성 변경**: 속성 도구(http://localhost:5100/attr.html)에서 **salt 는 그대로 두고** 속성만 바꿔 새 커밋먼트를 만든 뒤, zkIdP 내 정보의 프로필에 붙여 넣고 저장한다. 저장된 값이 바뀌면 IdP 가 기존 세션을 모두 폐기 트리(RCL)에 넣어 게시하고 사용자 자격증명을 은퇴시킨다(등록부 슬롯 0 — 관리자 화면 "등록부 DB"·RCL 에서 보인다). 다음 서비스 로그인 때 스냅 팝업이 속성 도구 기록의 속성을 스냅 에이전트·스냅에 맞추고 새 자격증명을 받아 슬롯을 다시 채운다. 기록의 salt 가 등록과 다르면 `attr_record_salt_mismatch` 로 멈춘다.

> **2026-11-11(사용자 결정, 스펙 D18)**: RP 로 보내는 부분은 걷어냈다 — zkIdP ID 토큰에 `name`(C_attr)을 싣지 않고, RP 는 받지도 고정·표시하지도 않는다(RP 마다 같은 값이라 두 RP 가 맞대면 같은 사람임을 안다). 속성 도구·zkIdP 프로필 저장은 그대로다. 아래의 "ID 토큰 name"·"RP 고정"·`attrCommitChanged` 서술과 시연 순서의 RP 단계는 옛 내용이다.

설계: `docs/superpowers/specs/2026-11-06-mode3-attr-commitment-id-token-design.md`(11-09 개정). 원칙(사용자 결정): **IdP 는 사용자 속성 커밋먼트를
저장하는 것 말고는 zk-Delegation 에 관여하지 않는다.** 커밋먼트 등록은 MetaMask·스냅과 완전히 별개 흐름이고, 커밋먼트에는 RP 관련 값이 없다.

- **속성 도구** `http://localhost:5100/attr.html` — 스냅 에이전트가 서빙하는 **정적 페이지**. 에이전트 상태·RP 와 무관하다. 밖으로 나가는 요청은 uid 를 읽는 `GET {ciaUrl}/cia/user/uid` 하나뿐이고(2026-11-13), salt·계정 번호는 스냅에서 받는다.
  속성(출생연도·국가·예비 1·2)을 넣고 "커밋먼트 만들기" → `C_attr = Poseidon(T_ATTRC4, s_u, attrs[0..5])`(10진, 2026-11-13 — uid·blind 는 식에 없다). 속성은 이 브라우저의
  localStorage(`mode3_attr_tool_v1`)에만 남는다. 지우기만 있다 — 백업 기능은 2026-11-13 에 없앴다(백업은 zk 스냅 화면이 만드는 salt 백업 하나). 번들은 `npm run attr:build`
  (`mode3/attr/dist/`, ignore) — **에이전트를 띄우는 기계에서 한 번** 만들어 둔다(없으면 페이지가 `bundle_missing` 을 보인다).
- **zkIdP 프로필** `/user` → 로그인 → "프로필" 카드(스냅 등록 여부와 무관하게 보인다) → "이름(속성 커밋먼트)" 에 붙여 넣고 저장(`POST /cia/user/profile`).
  IdP 는 한 줄·256자 이하 문자열로만 보고 뜻을 모른다. 프로필 카드의 "속성 도구 열기" 링크는 2026-11-13 에 뺐다(사용자 요청) — 속성 도구는 `http://localhost:5100/attr.html` 로 직접 연다.
- **ID 토큰**: 발급(`POST /cia/issue`) 응답에 `id_token`(JWT ES256, `iss=CIA_PUBLIC_URL`, `sub=auid_s`, `aud=arid_s`, `name=프로필`, 10분) 이 함께 온다.
  키는 `cia_keys.json` 의 `idTokenJwk`(없으면 기동 때 더한다 — 다른 키는 그대로). `GET /.well-known/openid-configuration`·`GET /.well-known/jwks.json`.
  분리 데모는 `demo_split_start.sh` 가 IdP role.env 에 `CIA_PUBLIC_URL=http://192.168.226.10:4100` 을 넣는다.
- **스냅**은 토큰을 열어 보지 않고 `/wallet/login` 응답에 그대로 싣는다(팝업 → RP 페이지 → `POST /api/mode3/login { …, id_token }`). 스냅·zk 스냅 페이지 변경 없음.
- **RP** 는 `MODE3_CIA_URL` 의 JWKS·discovery 로 토큰을 검증하고 `sub`·`aud` 를 증명의 `auid_s`·`arid_s` 와 맞춘 뒤 `name` 을 계정(PPID)에 고정한다
  (`mode3_rp_accounts.json`, `new_rp.sh` 는 `mode3_rp_<name>_accounts.json`). 응답 `attrCommit`·`attrCommitChanged`(바뀌면 교체하고 알린다). 세션 카드
  "속성 커밋먼트" 줄(앞 12자…뒤 6자, 툴팁 전체). 틀린 토큰은 `bad_id_token` 으로 로그인 거절; 토큰이 없으면(옛 스냅·web 모드) 예전처럼 로그인된다.

시연 순서: 속성 도구에서 만들기 → 복사 → zkIdP `/user` 프로필 저장 → zkONE "zkIdP 로 로그인" → 세션 카드에 커밋먼트 → 도구에서 다시 만들어 프로필을 바꾸고
다시 로그인하면 `attrCommitChanged`. **한계**: 커밋먼트가 실제 속성을 여는지는 아직 보이지 않는다(2단계 `pi_attr`, 사용자 승인 뒤). `C_attr` 는 RP 마다 같으므로
두 RP 가 `name` 을 맞대면 같은 사용자임을 알 수 있다(사용자 결정으로 수용 — 설계 §3·§11). 도구의 비밀은 localStorage 평문이다(같은 오리진의 zk 스냅 페이지가 읽을 수 있다).

## 세션 폐기 (V8, 설계 2026-09-24)

계정 폐기(4·4′)는 사용자 자격증명 리프 하나로 그 사용자의 **모든** 세션을 죽인다. V8 은 그 아래 단위를 더한다 — **세션 하나만**
폐기한다. 폐기 트리(RCL)에 세션 리프 `Poseidon(5, Cf_s)` 를 넣고(사용자 리프는 `Poseidon(4, Cf_u)`, **같은 트리·같은 root**),
회로가 비멤버십을 하나 더 증명한다(④′). 공개 입력은 25개 그대로라 RP·컨트랙트 인터페이스는 바뀌지 않는다.

**누가 폐기하나.** 사용자(스냅)는 `s_u` 로 만든 π_IdP(ctx = `Cf_s`·`bound`·`nonce`)로 자기 세션의 `Cf_s` 를 지정하고, 운영자는 관리자 시크릿으로 한다(2026-11-13 부터 — 전에는 등록 키 `sk_u` 서명).
RP 는 `Cf_s` 를 모르므로 세션을 폐기할 수 없다.

- zk 스냅 페이지(`/`) (로그인 세션) 카드의 각 세션 요약 아래 **"이 세션 끝내기(폐기)"** 버튼 → `POST /wallet/session/revoke {r_s}`.
  누르면 확인창이 한 번 뜬다(되돌릴 수 없는 조작). 에이전트가 서명을 만들어
  IdP `/cia/revoke scope=session` 으로 보내고, IdP 가 받아들이면 **게시 전이라도 그 세션을 로컬에서 지운다**.
  결과는 결과 카드로 뜨고(원문은 전문가 보기의 `#sessionLog`), zk 스냅 페이지는 스스로 팝업을 열지 않는다.
- IdP 관리자 페이지(`/admin`) (계정) 카드 행의 **"세션"** 버튼 → `GET /cia/admin/sessions?uid=` 목록(활성/폐기됨/만료) + 행마다 "폐기".

**IdP 가 기록하는 것.** 발급 때 `{Cf_s, max_height, chainid, allowAgent, issuedAt, revokedAt}` 을 계정에 남긴다(상태 v8). 전부 발급
때 이미 본 값이라 IdP 가 새로 알게 되는 것은 없다 — `arid`·`pk_i` 는 여전히 `C_s` 안이라 못 본다. 남는 것은 **상태**(사용자별 세션
수·발급 시각)다. 만료된 기록은 **하트비트 틱마다, 그리고 그 계정의 다음 발급 때** 지운다(리프는 트리에 남는다 — append-only).
발급 쪽 정리가 같이 있는 이유는 하트비트가 꺼져 있으면(`CIA_HEARTBEAT_BLOCKS=0`) 틱 자체가 설치되지 않기 때문이다.

| 메서드/경로 | 프로세스 | 설명 |
|---|---|---|
| `POST /cia/revoke` `{uid, scope:'session', Cf_s, bound, nonce?, auid_s?, C_u_pt?, C_s_pt?, max_height?, tag?, proof_idp?}` | IdP | 세션 하나 폐기. **관리자 시크릿** 또는 **사용자 인증**(π_IdP — `ctx = Poseidon(D_CTX_REVOKE, Cf_s, bound, nonce)`, `tag = Poseidon(T_TAG, s_u, ctx)`; 2026-11-13 부터, 전에는 `sk_u` 서명). 성공 `{inserted, leaf, root, pending}` |
| `GET /cia/admin/sessions?uid=` | IdP(관리자) | 그 계정의 세션 기록 + `expired`(그 체인 head 기준, 못 읽으면 `null`) |
| `POST /wallet/session/revoke` `{r_s}` | 스냅 | 같은 오리진 전용(CORS 없음). 서명 후 IdP 로 중계하고 성공하면 로컬 세션 삭제. 응답 `{revoked:true, inserted, pending}`. 인증은 `r_s` 를 아는 것뿐이다(`/wallet/revalidate` 와 같은 bearer) — zk 스냅 페이지의 확인(confirm)은 페이지가 거치는 절차이고 에이전트는 검증하지 않는다(2026-11-05: 스냅 동의 창은 뺐다) |
| 스냅 RPC `consentRevokeSession` `{arid, issuedAt, maxHeight}` | 스냅 | 2026-11-05 부터 동의 창 없이 등록 여부만 보고 `{ ok:true }`(zk 스냅 페이지는 더 이상 부르지 않는다). 스냅 에는 Poseidon 이 없어 인증 증명은 에이전트가 세션의 메모리 증인 `s_u` 로 만든다 |

**사유.** "화면 문구" 는 `mode3/common/strings.js` 의 `reasons[코드].ko.title` — 페이지가 결과 카드 제목으로 쓰는 말이다
(원인·조치 두 줄이 그 아래 붙고, 코드 자체도 제목 옆에 작게 그대로 남는다).

| `reason` | 화면 문구 | 어디서 | 상태 코드 | 뜻 |
|---|---|---|---|---|
| `revoked_session` | 이 세션은 폐기됐습니다 | 스냅 `POST /wallet/revalidate`·`/wallet/tx`(`/tx/prepare`) | 403 | 이 **세션 리프**가 폐기 트리에 있다 — 그 세션만 죽는다(스냅이 그 세션을 지운다). 사용자 자격증명은 그대로라 다른 세션·새 로그인은 된다. 계정/자격증명 폐기는 지금까지처럼 `revoked` 다. `mode3/rp.html` 은 둘을 같은 분기로 처리한다(세션 버림) |
| `unknown_session` | IdP 에 그 세션 기록이 없습니다 | IdP `POST /cia/revoke scope=session` | 404 | 그 `Cf_s` 기록이 이 계정에 없다(옛 세션이거나 만료 정리로 사라졌다). **서명 검사를 먼저 하므로** 서명 없이 "이 Cf_s 가 이 계정 것인가" 를 떠볼 수는 없다 |
| `expired` | 세션이 만료됐습니다 | IdP `POST /cia/revoke scope=session` | 409 | 그 체인 head > `max_height` — 만료가 이미 막으므로 리프를 넣지 않는다. 경계는 컨트랙트(`block.number > pub[3]`)·RP 와 같다: `head == max_height` 는 아직 산 세션이라 폐기된다 |
| `unknown_session`(중계) | IdP 에 그 세션 기록이 없습니다 | 스냅 `POST /wallet/session/revoke` | 404 | IdP 의 404 를 그대로 옮긴 것 — 스냅은 그 `r_s` 세션을 들고 있는데 **IdP 쪽에 기록이 없다**(v8 이행 전 세션이거나 만료 정리로 사라졌다). 스냅이 세션 자체를 모르는 `no_session` 과 다르다 |
| `needs_consent` | 다시 승인해야 합니다 | 스냅 `POST /wallet/session/revoke`(snap 모드) | 409 | 그 세션의 메모리 증인이 없다(에이전트 재시작) — 인증 증명을 만들 `s_u` 가 없다. zk 스냅 페이지는 사유만 보이고 스스로 팝업을 열지 않는다. RP 페이지에서 그 세션을 한 번 재검증해 재승인(§4.3, 아래 S8)을 거친 뒤 다시 누른다 |
| `not_registered` | 스냅이 등록되지 않았습니다 | 스냅 `POST /wallet/session/revoke` | 409 | 이 에이전트에 등록이 없다 |
| `no_session` | 그 세션을 스냅이 들고 있지 않습니다 | 스냅 `POST /wallet/session/revoke` | 404 | 그 `r_s` 세션을 스냅이 들고 있지 않다(이미 폐기했거나 만료) |

같은 세션을 다시 폐기하면 IdP 는 200 `{inserted:false}` 로 멱등하게 답한다.

**한계(그대로 적는다).**

- **효력은 다음 게시(또는 하트비트) 뒤부터다.** 그 사이의 온체인 실행은 막지 못한다 — 스냅은 스스로 그 세션을 버리지만,
  이미 나간 π·서명을 계정 컨트랙트가 즉시 거부하게 하는 것(세션키 블랙리스트)은 후속이다.
- **상태 v8 이행 전에 발급된 세션은 폐기할 수 없다.** `v7→v8` 은 `sessions = []` 로 시작하므로 기록이 없고, `/cia/revoke` 는
  404 `unknown_session` 으로 답한다 — 그 세션들은 `max_height` 만료로만 끝난다.
- **`CIA_CHAIN_RPCS` 에 없는 chainid 의 세션은 폐기도 정리도 못 한다.** head 를 못 읽어 만료 판정이 실패하고(폐기는
  fail-closed, 정리는 건너뜀) 기록이 남는다. 체인 RPC 장애 때도 같다 — 그동안 세션 폐기는 503 으로 막힌다(안전 쪽 실패).
- **`nonce` 는 메시지 바인딩이지 재생 방지가 아니다.** 같은 요청을 재생해도 같은 세션을 다시 폐기할 뿐이라 멱등하다.
  `nonce` 형식이 잘못되면 401 이다.
- 스냅의 `POST /wallet/session/revoke` 는 이제 IdP 호출 실패만 502 `cia_unavailable` 이고, 서명·형식 같은 지역 오류는
  500 `{reason:'internal', detail}` 이다(2026-09-24 최종 리뷰 F3).
- **재검증은 술어를 다시 증명하지 않는다**(V7부터의 기존 한계, 세션 폐기와 무관).
- 폐기된 세션 리프는 만료 뒤 죽은 리프지만 트리에서 빠지지 않는다(append-only). 만료된 리프를 접는 **재기준화는 후속**이다
  (설계 §6) — 데모 규모에서는 문제없다.

**V9(2026-10-01)**: 사용자 리프는 더 이상 폐기 트리에 넣지 않는다 — 자격증명 은퇴·계정 폐기 = 등록부 슬롯 0. 이 절의
세션 리프(`Poseidon(5, Cf_s)`)만 지금도 이 폐기 트리를 쓴다("세션 폐기" 는 여기 그대로, "계정/자격증명 폐기" 는 위
"속성과 선택 공개" 절·"RP 거절 사유" 절의 등록부(`regRoot`) 쪽을 본다).

## 계정 폐기 접수증 (V10, 설계 2026-10-02 §4)

계정 폐기(관리자 4, 자기 폐기 4′·스냅 프록시 4″)의 응답에는 **접수증** `receipt` 가 붙는다 — "이 슬롯은 비어 있어야 한다" 는
IdP 의 약속이다:

```
"receipt": { "slot": 0, "epochAtRequest": "7", "requestedAt": "1790000000", "sig": "0x…",
             "canonicalChainId": "31337", "canonicalLogAddress": "0x…" }
```

`sig` 는 IdP 이더리움 키로 `keccak(D_RECEIPT, canonicalChainId, canonicalLogAddress, slot, epochAtRequest, requestedAt)` 에 한
**EIP-191 personal-sign**(`"\x19Ethereum Signed Message:\n32"` 접두)이다(다이제스트는 `Mode3Log.receiptDigestFor` 와 같은 값, uid 는 넣지 않는다). 평소에는 쓰이지 않는다 — IdP 가 폐기와 함께 그 슬롯을 0 으로
즉시 게시하기 때문이다. **IdP 가 미적댈 때** 사용자(또는 누구든)가 이것을 캐노니컬 로그에 올리면, 그 뒤 IdP 의 모든 게시(하트비트
포함)는 그 슬롯을 0 으로 싣지 않으면 체인이 거절한다(`PendingRevocationNotApplied`) — 게시를 멈추면 root 가 늙어 전원이
`root_too_old` 로 멈추므로 결국 따를 수밖에 없다.

- **어디에 있나.** 응답 본문에만 실린다 — 사용자 페이지는 전문가 보기의 원문(`#out`)에, 스냅 프록시(`POST /wallet/self_revoke`)는
  IdP 응답을 그대로 중계한다. IdP 는 마지막 접수증을 `cia_state.json` 의 `accounts[uid].receipt` 에 두고, 같은 슬롯의 폐기를 다시
  요청하면 같은 접수증을 돌려준다. 스냅은 따로 보관하지 않는다(보관 위치는 설계 §8 의 남은 질문 3).
- **`scope:'credential'`(자격증명만 은퇴 — 속성 변경 등)에는 접수증이 없다.** IdP 가 개시한 은퇴라 사용자가 강제할 요청이 없고,
  접수증이 있으면 같은 슬롯을 다시 채운 뒤에도 누구든 그 슬롯을 강제로 은퇴시킬 수 있기 때문이다.
- **올리는 법**(데모 — 체인 하나면 `--network localhost`, 별도 노드면 `--network revchain`):
  ```
  npx hardhat console --network localhost
  > const log = await ethers.getContractAt("Mode3Log", "<receipt.canonicalLogAddress>")
  > await (await log.requestRevocation(<slot>, "<epochAtRequest>", "<requestedAt>", "<sig>")).wait()
  > await log.pendingSlots()          // [slot]
  ```
  서명이 IdP 것이 아니면 `BadSignature`, 이미 대기 중이거나 은퇴한 슬롯이면 아무 일도 하지 않는다(재전송 안전). 그다음 IdP 게시(관리자
  "게시(체인에 올리기)" 또는 다음 하트비트)가 대기열을 읽어 `(slot, 0)` 을 싣고, 통과하면 `pendingSlots()` 는 `[]`, `isRetired(slot)` 은
  `true` 가 된다. 하트비트가 먼저 실었으면 수동 게시는 `published:false` 지만 결과는 같다.
- **은퇴한 슬롯은 영구다.** 계정 폐기는 IdP 로컬에서도 그 슬롯을 은퇴시키므로(`slotRetired`), 관리자가 복구(`set_disabled false`)한
  뒤의 재발급은 **새 슬롯**(다음 빈 번호)을 받는다. 스냅은 재발급 응답의 슬롯을 따르고 PPID 는 그대로다(PPID 는 슬롯과 무관).
  각본 12·14 가 이것을 본다.

## MetaMask / 스냅 경로 (`MODE3_WALLET_SECRETS`, 설계 2026-09-22 metamask-snap)

스냅 에이전트는 등록 비밀(uid·s_u·blind_u)을 어디서 얻을지 `MODE3_WALLET_SECRETS` 로 고른다. 기본은 `file` 이고,
지금까지의 헤드리스 데모·자동 테스트는 모두 `file` 이다. `snap` 은 브라우저 + MetaMask Flask 로 사람이 직접 하는 경로다.
회로·컨트랙트·IdP·RP 로직·증명 형식은 두 모드가 같다.

| | `file`(기본) | `snap` |
|---|---|---|
| 등록 비밀 보관 | `mode3_wallet_state.json` | MetaMask 스냅의 암호화 상태. 에이전트 파일에는 **공개 부분만**(uid·auid·attrs·profile·`Cf_u`) |
| 사용자 동의 | 없음(자동 처리) | 스냅 대화상자는 RP 릴레이 출금의 받는 주소·금액 확인, 자기 폐기 비밀번호, 등록 초기화 확인만(2026-11-05: 등록·로그인·속성 공개·세션 폐기의 동의 창은 중복이라 뺐다). 스냅 "보내기" 트랜잭션은 MetaMask 확인 창 |
| RP → 스냅 로그인 | RP 페이지가 `POST /wallet/login` 을 CORS 로 직접 부른다 | RP 페이지가 zk 스냅 페이지 팝업(`/?authorize=1`)을 열고 `postMessage` 로 결과만 받는다(`/wallet/login` 의 CORS 는 닫힌다) |
| 재검증·세션 요청 | RP 페이지가 CORS 로 직접 | 같다(비밀이 필요 없다). 증인이 없으면 `409 needs_consent` → RP 가 재승인 팝업을 연다 |
| 세션 증인 | 상태 파일 | **에이전트 메모리만** — `persist()` 가 제외한다. 에이전트를 재시작하면 재승인이 필요하다 |
| 트랜잭션 전송 | 릴레이어(hardhat 언락 계정 `MODE3_RELAYER_INDEX`), `POST /wallet/tx` | MetaMask `eth_sendTransaction`(사용자 EOA 가 가스). `POST /wallet/tx/prepare` → `/wallet/tx/record` |
| 등록 | 에이전트가 s_u 를 만든다 | 스냅이 s_u 를 만들고 페이지가 한 번 넘긴다(에이전트가 auid 와 등록용 π_IdP 계산) |
| 자동 테스트 | `chain` 그룹 전 구간 | `tests/test_mode3_wallet_snap.mjs`(시뮬레이터, `chain`) + `tests/test_mode3_browser.mjs`(`browser`) |

### 준비 (처음 한 번)

1. MetaMask **Flask** 를 설치한다 — 로컬 스냅(`local:…`)은 일반 MetaMask 로는 설치되지 않는다.
2. `cd snap-mode3 && npm install && npm run build` — `dist/bundle.js` 를 만들고 `snap.manifest.json` 의 `shasum` 을 갱신한다
   (빌드가 번들을 SES 에서 한 번 평가한다 — `스냅 bundle evaluated successfully`). 루트 `node_modules` 는 건드리지 않는다.
3. `cd snap-mode3 && npm run serve` — 포트 **8082** 로 manifest·번들을 띄운다. 스냅 ID 는 `local:http://localhost:8082` 이고
   에이전트의 기본값이다(바꾸려면 에이전트에 `MODE3_SNAP_ID`).
4. 스냅 에이전트를 snap 모드로 띄운다: `MODE3_WALLET_SECRETS=snap node mode3_wallet_agent.js`.
5. **zk 스냅 페이지는 `http://127.0.0.1:5100` 으로 연다**(`http://localhost:5100` 도 스냅은 받지만 에이전트가 127.0.0.1 에만 바인딩한다).
   `snap-mode3/src/index.js` 의 `WALLET_ORIGINS` 가 이 두 값 고정이라 **다른 오리진으로 열면 스냅이 모든 RPC 를
   `unauthorized_origin` 으로 거절한다** — 포트를 바꾸려면 그 상수도 같이 고쳐야 한다. RP 페이지는 기존대로 `http://127.0.0.1:3100`.
6. 스냅을 snap 모드로 처음 쓰기 전에 `mode3_wallet_state.json` 의 `registration` 이 이미 있으면 `already_registered` 로 막힌다 —
   비밀이 파일에 있는 옛 등록과 스냅의 등록은 서로 다른 보관소다. 새로 시연하려면 "하지 말 것 / 재시연" 의 재시연 세트를 탄다.

### 수동 체크리스트 (`snap` 모드)

자동 테스트가 없는 경로라 사람이 확인한다. 각 단계에서 **어느 창이 뜨는지**가 확인 포인트다.
(2026-11-14 다시 씀 — 그전 표는 11-05 이전 화면을 적고 있었다: 스냅 등록 대화상자, 인증 창의 숨은 auid, 스냅의 "보내기"·"계정 자기 폐기"·"세션 재검증". 옛 표는 `git show d7f0c5c:docs/MODE3_DEMO.md` 에 있다.)

MetaMask 가 띄우는 창은 넷뿐이다: **스냅 설치·권한 창**(S1·S15), **스냅 확인 창**("백업에서 salt 불러오기" S2b·S16, "등록 초기화" S13, 릴레이 출금의 받는 주소·금액 S8), **계정 연결 창**과 **트랜잭션 확인 창**(S10 의 "지금 반영" 만). 나머지 단계에서 MetaMask 창이 뜨면 그것이 결함이다.

| # | 어디서 | 조작 | 떠야 할 창 / 확인할 것 |
|---|---|---|---|
| S0 | zk 스냅 화면(:5100) | 페이지를 연다 | "MetaMask 를 연결하세요" 카드 하나(= 에이전트가 snap 모드, 이 오리진에 스냅이 아직 없다) |
| S1 | zk 스냅 화면 | "MetaMask 연결" | **스냅 설치·권한 창**(계정 선택 창은 뜨지 않는다 — 연결은 스냅만 요청한다). 상단 알약에 `MetaMask 스냅 연결됨 · 0.5.1`, 탭 대신 "스냅 설정 — salt 와 백업" 카드. 새로 고쳐도 "MetaMask 연결" 을 다시 누르지 않는다 |
| S2 | zk 스냅 화면 | (스냅 설정) "새로 만들기" → 백업 비밀번호(8자 이상) 두 번 → "백업 파일 저장" | 브라우저의 **파일 저장 창**(MetaMask 창 없음). 저장하면 카드가 닫히고 탭("연결된 서비스"·"내 계정")이 보인다. "내 계정" 에 salt 묶음만(값은 가림, 출처 `new`, 백업 확인 `true`), "스냅 초기화" 구획은 없다. 저장 창을 취소하면 "백업을 확인하지 못했습니다" 로 남고 탭이 열리지 않는다 |
| S2b | zk 스냅 화면 | (S2 대신) "백업에서 불러오기" → 파일 선택 → 비밀번호 → "불러오기" | **스냅 확인 창** "백업에서 salt 불러오기". 승인하면 탭이 보이고 출처 `import`. 틀린 비밀번호는 "백업 비밀번호가 맞지 않습니다" 한 줄 |
| S3 | zkIdP `/user` | "계정 만들기" → 아이디·비밀번호 → "가입" | 가입 직후 자동 로그인. 프로필 카드만 보인다(등록 정보·연결 해제/폐기 카드는 스냅 등록 뒤) |
| S4 | zk 스냅 화면 → 속성 도구(:5100/attr.html) | (2026-11-16: salt 를 입력받는다) "내 계정" → "비밀 값 보기" → salt 복사 → 속성 도구에 출생연도·국가·**salt** → "커밋먼트 만들기" | MetaMask 창 없음(속성 도구는 MetaMask·스냅을 부르지 않는다). salt 가 비면 "salt 를 넣어 주세요", 숫자가 아니면 "salt 값이 올바르지 않습니다". 스냅의 salt 와 다른 값이면 여기서는 만들어지고 S5(등록)에서 `attr_record_salt_mismatch` 로 거절된다. 커밋먼트와 auid 가 보인다. zkIdP 에 로그인하지 않았으면 "zkIdP 에 먼저 로그인" 안내, 스냅 설정 전이면 zk 스냅 화면으로 안내. (선택) 커밋먼트를 zkIdP `/user` 프로필 "이름" 에 저장 |
| S5 | 서비스(zkONE) → 팝업 | "로그인" → "zkIdP 로 로그인" | zk 스냅 오리진의 **팝업 창**이 곧 **zkIdP 로그인 페이지**("zkIdP 로그인 — 스냅 등록")로 바뀐다 → 아이디·비밀번호·**auid(S4 에서 복사)** → "등록하고 로그인" → 창이 스냅으로 돌아와 등록·자격증명 발급·증명을 끝내고 스스로 닫힌다. **스냅 창은 뜨지 않는다.** 서비스에 `로그인 성공`, 상단에 zkIdP 알약과 계정 주소. zk 스냅 화면 "연결된 서비스" 에 세션 한 줄(PPID 계정 주소 전체 + 복사), "내 계정" 에 등록·자격증명·동의 기록 |
| S6 | 서비스 → 팝업 | 로그아웃 뒤 다시 "로그인" → "zkIdP 로 로그인" | 이번에는 "zkIdP 로그인"(등록 아님) — 아이디·비밀번호·auid → 같은 계정 주소로 로그인. auid 를 틀리게 넣으면 인증 창에 사유가 뜨고 창이 닫히지 않는다 |
| S7 | 서비스 | "KRW 1,000,000 입금(시연)" → 수량 → "ETH 구매" | KRW 는 서비스 장부(시연), ETH 는 PPID 계정의 **실제 체인 잔액** — 구매하면 서비스 릴레이어가 그 수량을 계정으로 보낸다. 팝업·MetaMask 창 없음 |
| S8 | 서비스 → 팝업 | (ETH 출금) 받는 주소·금액 → "ETH 출금" | 팝업에 "{서비스} — 트랜잭션 승인" → **스냅 확인 창**(서비스 오리진·받는 주소·금액 — 릴레이 출금은 MetaMask 트랜잭션 창을 거치지 않아 여기가 확인 자리다) → 승인하면 서비스 릴레이가 보내고 팝업이 닫힌다. `전송 성공` 과 트랜잭션 해시. **거절** 하면 `전송 실패` + "요청을 거절했습니다" |
| S9 | 서비스 → 팝업 | (선택) "시연: Race (2) — 보내기 전에 멈춤" 체크 → "ETH 출금" → 팝업에서 "2블록 뒤 보내기" 또는 "5블록 뒤 보내기" | 2블록: 세션 폐기 뒤에도 거울 반영 전이라 통과. 5블록: `폐기된 세션의 거래가 막혔습니다`. 결과 카드는 화면에 남는다 — 10초 안에 내 자산 위에 "이 로그인은 닫혔습니다" 안내가 함께 뜬다(폐기가 게시됐다) |
| S10 | zk 스냅 화면 → 서비스 → zk 스냅 화면 | (연결된 서비스) "이 세션 끝내기(폐기)" → 서비스에서 다시 로그인 → (체인 반영 대기) "지금 반영" | 폐기는 페이지의 확인 창만(스냅 창 없음) → `폐기 요청 접수`, 세션 줄이 사라지고 "체인 반영 대기" 한 줄. "지금 반영" 에서 **MetaMask 계정 연결 창**(이 화면에서 처음 보낼 때 한 번) → **트랜잭션 확인 창** → 줄이 사라진다. 계정 연결을 거절하면 반영 실패로 남고 다시 누를 수 있다 |
| S11 | 터미널 → 서비스 | 스냅 에이전트를 재시작 → 서비스에서 출금 등 | 에이전트의 메모리 증인이 없어 `needs_consent` — 서비스에서 로그아웃 뒤 다시 로그인한다(재검증 화면은 11-11 에 없앴다) |
| S12 | 속성 도구 → 서비스 | 속성을 바꿔 "커밋먼트 만들기" → 서비스에서 다시 로그인 | 로그인 팝업이 에이전트·스냅의 속성을 새 값으로 맞추고 새 자격증명을 받는다(계정 주소 동일). "내 계정" 의 속성·`Cf_u` 가 바뀌었는지 본다. zkIdP 프로필의 커밋먼트를 다른 값으로 바꿔 저장하면 "속성 변경으로 저장 — 기존 세션 n개 폐기" |
| S13 | zkIdP `/user` → zk 스냅 화면 | (스냅 연결 해제) 비밀번호 → "스냅 연결 해제" → zk 스냅 화면 "내 계정" → "스냅 초기화" | 해제 결과가 카드 밖에 남고 스냅 초기화를 안내한다. zk 스냅 화면에는 탭 위에 "zkIdP 등록부에 이 스냅의 자격증명이 없습니다"(새로 고치면). "스냅 초기화" 는 페이지 확인 창 → **스냅 확인 창** "등록 초기화" → `스냅 초기화 완료`, salt 는 남는다. 다시 S5 를 하면 같은 계정 주소로 등록된다 |
| S14 | zkIdP `/user` → 서비스 → zk 스냅 화면 | (내 계정 폐기) 비밀번호 → "내 계정 폐기" | `/user` 는 "폐기된 계정" 카드 하나, "내 정보" 의 계정 상태 `폐기됨`. 서비스는 그 탭으로 돌아오거나 요청이 거절되는 즉시(늦어도 10초 안에) "이 로그인은 닫혔습니다" 안내. zk 스냅 화면은 등록부 안내. 그 계정으로 다시 로그인하면 `폐기된 계정입니다`. 새 zkIdP 계정 + 속성 도구에서 "커밋먼트 만들기" 다시(기록이 옛 계정의 uid 라 그대로면 `attr_record_uid_mismatch`) + 스냅 초기화 뒤 S5 를 하면 같은 계정 주소로 이어진다 |
| S15 | zk 스냅 화면 | (내 계정) "스냅 업데이트" | 페이지 확인 창 → **스냅 설치(갱신) 창** → `스냅 업데이트 완료` 와 버전 줄. **확인할 것(2026-11-14 현재 미확인): 업데이트 뒤 salt·등록이 남아 있는가.** 남으면 "내 계정" 이 그대로고, 지워졌으면 "스냅 설정" 카드가 열린다 — 그때는 S16 처럼 백업에서 불러온다. 결과를 이 줄과 "스냅 재설치" 절에 적는다 |
| S16 | MetaMask → zk 스냅 화면 → 서비스 | (복구) MetaMask 에서 스냅을 **삭제** → zk 스냅 화면에서 "MetaMask 연결" → "백업에서 불러오기" → 서비스에서 로그인 | 삭제하면 salt 가 지워진다. 설치 창 → 설정 카드 → S2b. 속성 도구에서 같은 속성으로 다시 만들면 **같은 auid**, 서비스 로그인은 **같은 계정 주소**(잔액 그대로). 에이전트에 옛 등록이 남아 있으면 팝업이 스냅의 등록을 그것으로 되살린다 |
| S17 | zk 스냅 화면 | (내 계정) "백업 다시 만들기" → 새 비밀번호 → "백업 파일 저장" | 설정 카드가 탭 위에 열린다(탭은 그대로). 새 파일이 저장되고 "백업 확인 시각" 이 바뀐다. 예전 백업 파일도 계속 쓸 수 있다 |
| S18 | zk 스냅 화면 | (옛 스냅) 에이전트를 새 코드로 띄운 채 MetaMask 에 옛 버전 스냅이 깔려 있다 | 탭 위에 "설치된 스냅은 x 인데 이 화면은 0.5.1 에 맞춰져 있습니다" 안내, 서비스 로그인 팝업은 `스냅이 옛 버전입니다` 로 멈춘다 → S15 |

`file` 모드에서 RP 페이지를 브라우저로 여는 경로(RP 페이지가 `/wallet/login` 을 CORS 로 직접 부르는 지금까지의 흐름)는
**자동 테스트가 덮지 않는다** — 브라우저 테스트는 snap 모드만 돌린다. `file` 모드로 데모를 바꿨다면 위 "시연 각본" 0~9 를 손으로 한 번 훑는다.

### `snap` 모드의 한계

- **EOA 가 드러난다.** 트랜잭션 수수료를 MetaMask 의 사용자 계정이 내므로 체인에서 그 EOA 와 PPID 스냅이 이어진다.
  릴레이어를 쓰는 `file` 모드에는 이 연결이 없다. Mode 2 와 같은 데모 한계다.
- **증인은 요청마다 스냅에서 온다.** 에이전트는 등록 비밀을 디스크에 쓰지 않지만, 세션 동안 `{ s_u, blind_u, attrs }` 를
  **메모리에** 들고 재검증·재증명·`tx/prepare` 에 쓴다. "스냅이 보관한다"는 영속 저장에 대한 보증이지 프로세스 메모리에 대한
  보증이 아니다.
- **에이전트 재시작 = 재승인.** 메모리 증인이 사라져 그 세션의 재검증이 `409 needs_consent` 가 된다(S8).
- 로컬 스냅 이라 **Flask 전용**이고 npm 게시·감사는 범위 밖이다.
- zk 스냅 페이지 오리진이 `WALLET_ORIGINS` 두 값으로 고정이다(위 준비 5).
- **에이전트 HTTP 는 같은 기계의 사용자 하나를 가정한다**(2026-10-26 리뷰 D2, 두 모드 공통). 에이전트는 `Host` 가
  `localhost:PORT`·`127.0.0.1:PORT`·`[::1]:PORT`·`MODE3_WALLET_PUBLIC_ORIGIN` 의 호스트·`MODE3_WALLET_ALLOWED_HOSTS`(쉼표 목록)
  가 아니면 `421 bad_host`, 공개 GET(`/`·`/common/*`·`/wallet/config`·`/mode3/health`·`/wallet/attr_schema`) 밖의 요청에
  남의 `Origin`(RP CORS 라우트 `/wallet/revalidate`·`/wallet/request`·file 모드 `/wallet/login` 은 허용 RP 오리진도 받는다)이나
  교차 사이트 `Sec-Fetch-Site` 가 오면 `403 bad_origin` 으로 막는다. 이것으로 **DNS 리바인딩 페이지와 교차 사이트 브라우저 요청**은
  `r_s`·`tx/prepare` 의 서명된 calldata·비밀에 닿지 못한다. 하지만 두 헤더가 없는 요청(curl·로컬 프로세스)은 그대로 통과하므로,
  **같은 기계의 다른 OS 사용자·프로세스는 루프백으로 여전히 에이전트를 부를 수 있다** — 다중 사용자 기계에서는 돌리지 않는다.

> **2026-11-17(사용자 결정) 속성 도구에 uid 칸이 없다**: 커밋먼트 식(`Poseidon(DOMAIN, salt, attrs)`)에 uid 가 없어 기록(version 5)에도 남기지 않는다. 옛 version 4 기록은 uid 를 무시하고 그대로 읽는다.
> 첫 등록·속성 변경의 대조는 salt(auid) 하나로 한다 — `attr_record_uid_mismatch`·`attr_uid_required`·`attr_bad_uid` 사유는 없어졌다. 새 zkIdP 계정으로 옮길 때 커밋먼트를 다시 만들 필요가 없다(같은 커밋먼트를 새 계정 프로필에 붙여 넣는다).

## 패스키 경로 (`MODE3_WALLET_SECRETS=passkey`, 2026-11-17)

스펙 `docs/superpowers/specs/2026-11-17-mode3-passkey-mode-design.md`. 스냅 모드 옆의 세 번째 비밀 공급 모드다 — MetaMask·스냅·salt 백업 파일이 없고,
salt 는 **패스키(WebAuthn PRF 확장)에서 그때그때 유도**해 어디에도 저장하지 않는다. 회로·컨트랙트·IdP 는 바뀌지 않는다(salt 의 출처를 모른다).

- **유도식(바꾸지 않는다)**: PRF 입력 `utf8("zkd-s_u-v1")`, `s_u = SHA-256(utf8("zkd-passkey-s_u-v1") ‖ PRF 출력) >> 6`(250비트). 버전 문자열을 바꾸면 모든 salt·auid·PPID 가 바뀐다.
- **기동**: `WALLET_MODE=passkey bash scripts/demo_web_reset.sh`(한 머신) 또는 `WALLET_MODE=passkey bash scripts/demo_split_start.sh`(분리 데모). 에이전트만 뜨고 스냅 서버(:8082)는 없다.
  에이전트는 지갑 오리진이 `localhost` 가 아니면 기동을 거부한다 — WebAuthn 은 IP 주소를 RP ID 로 받지 않는다.
- **`localhost` 전용과 `127.0.0.1` 규칙**: 패스키의 RP ID 는 호스트 단위라 **`localhost` 의 어느 포트 페이지든** 사용자가 패스키를 누르면 같은 salt 를 얻는다
  (스냅은 호출 오리진을 `:5100` 으로 검사했지만 패스키는 그러지 못한다). 그래서 패스키 모드에서는 **지갑만 `http://localhost:5100`**, IdP·서비스 페이지는
  `http://127.0.0.1:…` 로 연다 — 두 스크립트가 그렇게 띄우고(분리 데모는 터널을 `127.0.0.1` 로 연다) 마지막에 주소를 알려 준다. 대가: RP 소셜 로그인(localhost 전용)은 이 모드에서 쓰지 않는다.
  실제 배포라면 지갑 전용 도메인이 필요하다.
- **처음 설정**(zk 스냅 화면의 설정 카드): "패스키 만들기"(PRF 를 켜고 바로 한 번 더 계산해 같은 값인지 본다 — 백업 확인의 자리) 또는 "이미 있는 패스키 쓰기"
  (동기화된 패스키·지난 데모의 패스키 — 같은 salt). 에이전트 파일에는 credential ID(공개값)만 적는다. 에이전트 하나에 패스키 하나.
- **로그인·가입**: 승인 팝업은 스냅 모드와 같다. salt 가 필요한 곳에서 패스키를 **팝업 하나에 한 번** 누른다. 에이전트 파일에는 `blind_u`(C_u 전체)와 동의 기록이 더 남는다 — s_u 는 없다.
- **salt 10분 보관(스펙 §11, 2026-11-17)**: 패스키로 만든 salt 를 스냅 에이전트가 **메모리에만** 10분 들고 있다(`MODE3_PASSKEY_HOLD_SECONDS`, 0 이면 끔). 그동안의 로그인·salt 보기·세션 복구는 패스키를 묻지 않는다. 재시작·스냅 초기화·패스키 연결 끊기로 사라지고 파일에는 쓰지 않는다. 첫 등록·계정 복구는 등록 전이라 지금처럼 묻는다.
- **세션 복구(로그인과 분리)**: 에이전트가 재시작하면 세션의 메모리 증인이 사라진다. 스냅 모드는 `needs_consent`(다시 로그인)지만 패스키 모드는 **`session_restore_required`** 를 돌려주고,
  서비스는 "zk 스냅 화면의 세션 복구" 안내를 보인다. zk 스냅 화면의 "연결된 서비스" 탭에 **세션 복구 카드**가 뜨고, "세션 복구" 를 누르면 패스키 한 번으로 증인 없는 세션 전부를
  `/wallet/session/witness` 로 다시 채운다(세션별 결과). 다시 로그인할 필요가 없다.
- **예외 — 속성 커밋먼트 도구 기록(2026-11-17 리뷰 I-1 — 사용자 결정: 예외로 둔다)**: 첫 등록은 지금처럼 속성 도구의 기록(`localStorage` 의 `mode3_attr_tool_v1`, :5100 오리진)을 읽는데,
  그 기록에는 사용자가 붙여 넣은 salt 가 **평문으로** 남는다(스냅 모드와 같은 한계 — 스펙 §4.5 "속성 도구는 바뀌지 않는다"). 그래서 패스키 모드의 "어디에도 저장하지 않는다" 는
  에이전트 파일과 zk 스냅 화면 자체에 대한 말이고, 속성 도구 기록은 예외다.
- **계정 복구(스펙 §10, 2026-11-17)**: 에이전트 파일을 잃었거나 다른 PC 면 — 설정 카드 "이미 있는 패스키 쓰기" 로 같은 패스키를 연결한 뒤, 탭 위의 **계정 복구** 카드에서
  속성을 넣고 "auid 보기(패스키)" → auid 를 복사 → "zkIdP 인증 창으로"(아이디·비밀번호·auid) → zk 스냅 화면으로 돌아와 패스키를 한 번 더 확인하면 등록을 되찾는다.
  IdP 는 같은 계정·같은 auid 의 재등록에 기존 슬롯을 돌려주므로(`restored`) **같은 서비스 주소(PPID)** 다 — "계정을 되찾았습니다(같은 슬롯)". 그 계정에 등록이 없었으면 "새로 등록했습니다".
  서비스 로그인·속성 도구 기록이 필요 없고, IdP 를 다녀오는 동안 sessionStorage 에는 속성만 둔다(salt 없음). 속성은 IdP 가 보관하지 않으므로 다시 넣는다.
  다른 계정의 auid 를 넣으면 인증 창이 `already_registered` 로, 이 패스키와 다른 auid 면 돌아와 `register_auid_mismatch` 로 멈춘다.
- **"내 계정"**: salt 는 저장돼 있지 않아 "salt 보기" 로 패스키를 한 번 눌러야 보인다(속성 도구에 붙여 넣을 값). "패스키 연결 끊기" 는 등록이 없을 때만(먼저 "스냅 초기화").
- **데모 리셋**: 화면의 "스냅 초기화" 는 등록·세션·동의 기록만 지우고 패스키 연결은 남긴다 — 다시 로그인하면 같은 salt·같은 PPID. 리셋 스크립트는 에이전트 상태 파일을 통째로
  옮기므로 연결도 사라진다 — "이미 있는 패스키 쓰기" 로 같은 패스키를 고르면 된다.
- **보내기**: zk 스냅 화면에는 보내기 탭이 없다(스냅 모드와 같다). 서비스의 온체인 출금은 스냅 모드처럼 승인 팝업 → 서비스 릴레이로 가고, 받는 주소·금액 확인은 스냅 창 대신 팝업의 확인 상자가 묻는다.

| 사유 | 언제 |
|---|---|
| `passkey_wrong_origin` | 지갑을 `127.0.0.1:5100` 으로 열었다 — 카드 대신 localhost 링크만 |
| `passkey_unsupported` | WebAuthn 이 없는 브라우저·보안 컨텍스트가 아님 |
| `passkey_prf_unsupported` | 고른 인증기가 PRF 를 주지 않는다 |
| `passkey_unstable` | 만들 때와 다시 계산할 때 PRF 값이 다르다 |
| `passkey_cancelled` | 패스키 창을 닫았다·시간 초과 |
| `passkey_mismatch` | 연결된 패스키와 다른 패스키를 골랐다 |
| `passkey_setup_required` | 연결된 패스키가 없다 |
| `passkey_already_set` | 다른 패스키가 이미 연결돼 있다 |
| `passkey_bad_salt` | 유도값이 0(사실상 없음) |
| `session_restore_required` | 증인 없는 세션(에이전트 재시작) — zk 스냅 화면의 세션 복구 |

**미검증(2026-11-17)**: 실제 인증기에서 PRF 가 나오는지는 확인하지 않았다 — 자동 테스트는 CDP 가상 인증기와 결정적 WebAuthn 스텁으로 돈다. 시연 머신(Ubuntu 20.04)은 블루투스·USB 보안 키가 없어
쓸 수 있는 인증기가 Google 비밀번호 관리자 패스키뿐인데, 그것이 PRF 를 주는지·`localhost` 패스키를 저장하는지 아직 모른다. 분리 데모의 패스키 모드(IdP·RP 를 `127.0.0.1` 터널로 여는 것)도 실제 VM 에서 돌려 보지 않았다.

## zkWrapper 경로 (`WALLET_MODE=zkwrapper`, 2026-11-20)

스펙 `docs/superpowers/specs/2026-11-20-mode3-zkwrapper-design.md`, 계획 `docs/superpowers/plans/2026-11-20-mode3-zkwrapper.md`. 별도 IdP 를 두지 않고, 사용자가 접속하는 한 서버(zkWrapper)가
**Google ID 토큰을 받아 세션 토큰으로 바꿔 준다**. 회로·컨트랙트는 바뀌지 않는다(π_RP = `pi_cred` 그대로). π_IdP 는 쓰지 않는다.
(위 문장은 2026-11-20 의 것이다 — 2026-12-25 부터 체인에는 거래용 회로 `pi_tx` 의 증명 π_tx 를 낸다. 로그인 한 번이 π_RP(서비스에 낸다)와 π_tx(세션에 두었다가 거래에 싣는다) 둘을 만들고, 계정 컨트랙트의 검증기는 `PiTxVerifier` 다 — 아래 "수용한 한계" 의 거래용 회로 항목.)

- **서버**: `node mode3_zkwrapper.js` — `cia.js` 를 깃발 `CIA_WRAPPER=1`(래퍼 방식 발급)·`CIA_USER_APP=1`(사용자 앱을 같은 포트에)로 띄운다. 주요 env: `MODE3_ZKWRAPPER_PORT`(기본 5100)·`CIA_PUBLIC_URL`(https 이름 또는 localhost — IP 면 뜨지 않는다)·
  `MODE3_OIDC_CLIENT_ID`(래퍼 전용 Google 클라이언트 ID)·`MODE3_OIDC_REDIRECT_URI`(이 서버의 `/google-relay`)·`MODE3_RP_GOOGLE_CLIENT_ID_DENY`(서비스들의 ID, 쉼표 — 같으면 기동 거부)·`MODE3_CHAIN_RPC_BROWSER`·`MODE3_REV_RPC_BROWSER`(브라우저가 직접 부를 체인 노드).
- **로그인**: 서비스의 "zk 로그인" → 승인 창이 서비스 인증서를 확인하고 1회용 요청 키(P-256, 꺼낼 수 없다)를 만든다 → Google(`prompt` 없음 — 2026-11-30 부터, 이 브라우저가 아는 계정이 있으면 `login_hint`; `select_account` 는 "Google 계정 더하기" 의 둘째 왕복에서만. nonce = `wrap:` + SHA-256(요청 키)) → `/google-relay` → 창으로 돌아옴 →
  패스키 → salt → 가명·커밋먼트(`auid`·`auid_s`·`arid_s`·`C_u`·`C_s`) + Google 토큰 + 요청 키의 서명으로 `POST /cia/issue` → 세션 토큰 → π_RP → 서비스(2026-12-25 부터 같은 로그인이 거래 증명 π_tx 도 만들어 세션에 둔다). 요청 키·토큰·salt 는 저장하지 않는다(대기분은 공개값만, sessionStorage 1회용).
- **발급자가 지키는 것**(π_IdP 가 없으므로 — 스펙 §3·§10): 계정 = Google 계정(`uid = H(google|sub)`), 계정당 auid 는 첫 발급에서 고정(`auid_pinned`), 한 auid 는 한 계정(`auid_taken`), 세션 가명 전역 유일(`auid_s_taken`),
  남의 C_u 거절(`cf_u_taken`), C_u 교체의 최소 간격(10분, `cred_change_too_soon`)은 없앴다(2026-11-25 사용자 결정 — 포기한 것: 토큰 하나로 등록부 리프를 계속 갈아 끼우는 것을 막지 못한다. 속성을 바꿀 때마다 폐기·등록 리프가 하나씩 늘고 횟수 제한이 없다. 데모라 받아들인다), 토큰 1회(`wrapper_token_used`), 점의 부분군 검사. 세션·계정 폐기도 토큰 + 그 대상에 대한 서명이다.
  개봉은 지금처럼 발급 기록의 auid_s 로 uid 를 찾되, 기록이 두 계정에 있으면 답하지 않는다. 계정·비밀번호·등록·슬롯·증명 로그인·일반 OIDC 경로는 `403 wrapper_mode`.
- **새는 것을 줄인 자리(스펙 §5)**: 체인 읽기는 zkWrapper 를 거치지 않는다(`/rpc/*` 없음 — 다만 분리 데모에서 브라우저가 읽는 노드는 zkIdP 와 같은 PC 에 있고, 승인 창은 로그인마다 그 서비스의 팩토리·`computeAddress(PPID)`·`sessionBound(pk_i)` 를 그 노드에 묻는다. 스펙 §5 의 "계정 주소는 브라우저에서 계산(CREATE2)" 은 구현돼 있지 않다 — 아래 "수용한 한계" 의 논문 기준 점검). 서비스 페이지는 zkWrapper 서버에 요청을 보내지 않는다(창을 여는 것뿐 — 지갑 종류 `zkwrapper` 이면 `/wallet/config`·`/mode3/health` 를 부르지 않는다).
  지갑 페이지는 존재 신호(`/wallet/presence`)를 보내지 않는다. Google 중계는 래퍼 전용 ID 의 토큰을 서비스 페이지로 넘기지 않는다.
- **분리 데모**: `WALLET_MODE=zkwrapper ZKWRAPPER_GOOGLE_CLIENT_ID=… bash scripts/demo_split_start.sh` — zkWrapper 는 이 PC 에서 뜨고(상태·열쇠는 `.local/zkwrapper/`, 0.0.0.0:5100, 인증서 SAN 에 이 PC 의 IP), 서비스 VM 은 서버끼리 `https://<이 PC IP>:5100` 을 부른다.
  IdP VM 은 쓰지 않는다. zkWrapper 를 VM 에 올리는 것은 아직 하지 않았다(hosts·인증서 바꿈이 필요하다 — 스펙 §8-2).
- **테스트**: `tests/test_mode3_wrapper_auth.mjs`(unit) · `tests/test_cia_wrapper.mjs`·`tests/test_mode3_user_core_wrapper.mjs`·`tests/test_mode3_zkwrapper_server.mjs`(chain) · `tests/test_mode3_user_wrapper_browser.mjs`(browser, `MODE3_TEST_SPLIT=1` 이면 지갑 정적 서버 + 따로 뜬 발급 서버 배치) · `tests/test_demo_split_zkwrapper.mjs`(unit).
- **미검증**: 실제 Google·실제 Chrome·VM 으로 처음부터 끝까지 돌려 보지 않았다. 대역 Google(격리 발급자)·WebAuthn 대역으로만 확인했다.
- **속성 조건 서비스(2026-12-18 사용자 결정 둘)**: ① "zkone 로그인과 zktwo 로그인은 똑같은 순서로" — 조건을 거는 서비스(zkTWO)도 Google → 패스키 → 조건 증명이다. ② "구분하지 말고 속성 증명 만들기 실패로 그냥 실패 처리해줘" — 속성이 비어 있어도, 조건에 맞지 않아도
- **로그인 유지·실제 거래의 거절(2026-12-18 사용자 결정 — "멋대로 로그아웃하지 말고 로그아웃 버튼 누르기 전에는 항상 로그인 상태 유지하도록 해줘 … 출금을 초과해서 하면 rp에서 거절하는게 아니라 실제로 내고 거절당하는 걸로")**: ① 서비스 화면은 "로그아웃" 을 누르기 전까지 로그인 그대로다 — 끝낸·만료된 세션, 내려간 자격증명의 거래·요청이 거절돼도 그 동작의 결과 칸에 사유(거래면 링크)만 그리고 로그아웃된 화면으로 가지 않는다(2026-12-11 D11 의 "거절 뒤 로그아웃된 화면" 을 바꿨다). 서비스(`mode3_rp.js`)는 만료·끝난 세션을 잊지 않고 같은 사유(`expired`·`revoked_session`)로 계속 거절하며, 지갑도 거절을 보고 세션을 지우지 않는다 — 같은 버튼을 다시 누르면 같은 거절(2026-12-20 9부부터 출금은 누를 때마다 새 거래로 나가 계정이 다시 거절한다 — 그전에는 중계가 처음 거절 거래의 해시로 답했다), 새로 고쳐도 로그인 그대로. 다시 하려면 "로그아웃" → "로그인". 화면이 스스로 로그아웃하는 것은 데모 초기화(서비스 번호가 바뀜)뿐이다. ② 잔액보다 큰 출금을 미리 막지 않는다 — PPID 계정은 승인 창·패스키를 지나 거래가 블록에 실리고 계정 안 송금만 실패(`transfer_failed` + 거래 링크, 잔액 그대로), 보관 계정은 서비스가 그대로 내고 노드가 받지 않는다(`insufficient_custody` — 블록에 실린 거래 없음. 금액 + 수수료를 따로 보던 `insufficient_gas` 는 합쳤다). 주소·금액의 모양 검사는 그대로다.
- **버튼은 늘 활성 · /user 는 시간으로 잠기지 않는다(2026-12-18 사용자 결정)**: 상태 때문에 잠그던 버튼(`disabled`)을 없앴다 — 누르면 그 자리의 결과 칸에 까닭(서버가 답하는 사유와 같은 것 — 폐기된 계정 `account_disabled`, 가득 참 `link_limit`·`envelope_limit`, 등록이 있는 패스키 연결 끊기 `registered`, 쓸 수 없는 주소 `passkey_wrong_origin`, 꺼진 감사자 `trace_auditor_inactive`, 꺼진 zkLogin 증명), 처리 중 재클릭은 `data-busy` 표시로 무시한다. 입력 칸·체크박스·목록의 항목은 그대로다. `/user` 는 "잠그기" 를 누르거나 탭을 닫을 때까지 열려 있고(그전에는 10분 무동작 잠금), 그동안 코어가 패스키로 얻은 salt 를 메모리에 든다(그전에는 10분).
  같은 사유 `disclosure_unsatisfiable`(래퍼 화면 제목 "속성 증명을 만들지 못했습니다")로 발급 전에 끝나고, 승인 창·서비스 화면이 같은 문장을 보인다. `/user` "내 속성" 에 저장한 뒤 서비스에서 다시 로그인한다.
  그전(2026-11-24~12-17)에는 Google 로 가기 전에 멈췄고(사유 `attrs_unset`), 11-30 부터는 승인 창이 저장을 기다렸다가 이어 갔다 — `core.wrapperAttrsReady`·기다림 화면·`attrs_unset` 은 지웠다. 스펙 `docs/superpowers/specs/2026-11-26-mode3-profile-vault-design.md` 의 같은 날 줄.
- **이상행동은 사유 있는 실패로(2026-12-19 사용자 지시 — "내가 어떤 이상행동을 취해도 동작 후 실패로 되도록 해줘", 1부 서비스 화면·서버)**: 래퍼 서비스 주소의 `?social=`·`?social_error=`·`?linked=` 는 지우기만 한다(세션을 끝내지 않는다). 화면의 입금·구매·잔액은 그 탭이 아는 `r_s` 를 싣고, 다른 탭의 다시 로그인으로 쿠키의 세션이 바뀌었으면 서비스가 `session_switched`(401)로 거절한다(장부·저장값을 섞지 않는다 — 판정의 이름 `session_mismatch` 는 재검증의 다른 뜻으로 이미 쓰여 새 이름). zkIdP 로그인의 쿠키 세션은 쿠키 장부(`/api/rp/ledger`)의 입금·구매·출금을 쓰지 못한다(`use_zk_session`, 409 — 보관 주소·보관 키로 가지 않는다). 저장값을 지운 탭은 `/api/rp/me` 의 `r_s` 로 되살린다. 서비스에 닿지 못한 로그아웃은 `logout_unreachable`. 출금 승인 창은 중계에 보내기 직전·해시를 받은 뒤 서비스 화면에 `mode3-tx-progress`(stage `sending`·`sent`)를 알린다 — 그 뒤 창이 결과 없이 끝나면(닫힘·새로 고침·시간 초과) `tx_maybe_sent`(링크·잔액 다시 읽기), 그 전이면 "아무것도 보내지 않았습니다". 같은 출금 창이 새로 고쳐지면 요청을 다시 건네지 않는다. 영수증을 못 받은 출금은 "거래를 보냈습니다 — 결과는 아직 확인하지 못했습니다"(`tx_pending`·`tx_record_failed`).
  서비스 서버에서 답을 받지 못한 요청(장부·로그인 제출)은 `rp_unreachable_request`, 첫 로딩에 서비스 정보를 못 읽으면 `rp_unreachable_page`(5초마다 다시 읽는다), 승인 창의 "준비됨" 이 30초 안에 오지 않으면 창을 닫고 `cia_unavailable`.
  장부 본문의 시각이 서버와 5분 넘게 어긋나면 `request_clock_skew`(같은 본문의 재전송 `request_replayed` 와 가른다). 서비스 서버의 `/api` 아래 없는 경로는 JSON 404 `not_found`, 256kb 를 넘는 본문은 413 `payload_too_large`.
- **이상행동은 사유 있는 실패로(같은 지시, 2부 지갑 /user·승인 창)**: 승인 창은 Google 에서 돌아왔을 때 결과를 보낼 서비스 창(`window.opener`)이 없으면 패스키를 묻기 전에 멈춘다("서비스 창이 닫혀 로그인을 마치지 않았습니다"). 일을 마친 뒤에 없어졌으면 실제 결과를 그 창에 보인다. 이어받을 저장분이 없는 귀환(10분 지남·state 다름)은 안내를 보인 뒤 15초 안팎에 창을 닫는다. 로그인 패스키 확인이 두 번 취소되면 "패스키로 열 수 없나요?" 안내와 "그만두기"(`user_denied`).
  1회용 요청 키는 요청마다 따로(`wrapperKey:<key>` — 미리 한 서명도 `wrapperPre:<key>`) 둔다 — 동시에 한 두 로그인·계정 더하기가 서로의 키를 지우지 않는다. 수명이 지난 칸은 다음 시작이 치운다.
  거래를 보낸 뒤(중계가 해시를 준 뒤)의 실패는 승인 창·/user 모두 `tx_pending`(영수증이 제한 시간 안에 없다)·`tx_record_failed`(영수증을 읽거나 기록하지 못했다)로만 말하고 거래 링크를 보인다(코어의 `no_session`·`internal` 을 넘기지 않는다). 중계에 닿지 못했거나 답이 JSON 이 아니면 두 화면 모두 `relay_unavailable`. uint256 밖의 금액은 코어가 패스키 전에 `bad_amount`. 발급 답에 문자열 사유가 없으면 5xx 는 `cia_unavailable`, 그 밖은 `issue_failed`(사유 없는 403 을 `account_disabled` 로 읽지 않는다). /user 가 `/user/config` 를 못 읽으면 래퍼 카드에 `cia_unavailable`. (2026-12-25: 조건 증명 버튼 — "Selective disclosure proof 보내기" — 은 없앴다. 그전에는 세션이 없으면 `tx_no_session`, 그 서비스에 AttrGate 가 없으면 `claim_no_gate` 였다. 조건을 실은 거래 요청은 이제 `tx_disclosure_removed`.)
  보관 출금 금액은 uint256 안이면 미리 막지 않고 내고(밖이면 `bad_amount`), 관리자 로그인 기록은 계정 주소 계산이 실패한 줄만 주소를 비운다(목록 전체가 500 이 되지 않는다).
- **이상행동은 사유 있는 실패로(같은 지시, 3부 zkIdP 서버·관리 화면)**: 운영자가 RP 키를 복사하기 전에 잃었으면(새로 고침·로그아웃·재시작) **같은 이름·같은 서비스 주소로 다시 "만들기"** 하면 키를 새로 받는다(201 `rekeyed: true` — 그 슬롯이 아직 등록 요청을 받지 않은 `created` 일 때만, 옛 키는 `bad_rp_key`). 그 밖은 지금처럼 409 `name_taken`·`origin_taken`.
  래퍼 발급이 응용 체인을 못 읽으면 503 `chain_unavailable`(그전에는 사유 없음 → 승인 창이 일반 "로그인 실패"). 한 번도 발급을 끝내지 못한 계정(자격증명·봉투·사본·초안·연결 계정·접수증 없음)은 그 계정의 다른 발급이 돌고 있지 않으면 다른 패스키의 다음 발급이 auid·연결 열쇠를 새로 고정한다(그전에는 봉투 없는 `auid_pinned` 로 막혔다 — 슬롯 번호는 새로 받는다).
  관리자 경로의 실패에는 사유가 있다: `rp_already_decided`(다른 탭에서 먼저 승인·거절·회수)·`unknown_service`·`unknown_account`·`no_active_credential`(바꿔치기)·`publish_busy`(관리자 게시는 기다리지 않는다)·`publish_pending`(게시 거래가 상한 안에 실리지 않음, `txHash`)·`chain_unavailable`·`mirror_relay_failed`(거울 다시 맞추기 502)·`admin_unauthorized`·`admin_secret_required`. 본문 파서의 413 은 `payload_too_large`, 깨진 JSON 은 400 `malformed`, 그 밖의 500 은 `internal`.
  추적 기록 "열기": 없는 번호 404 `trace_unknown_request`, 등록부(감사자 키 포함)를 못 읽으면 502 `trace_unavailable`, 체인에는 둘이 응답했는데 감사자 프로세스가 다시 떠 조각이 없으면 409 `trace_shares_lost`(감사자 화면에서 그 감사자를 다시 누르면 체인 거래 없이 조각만 다시 만든다). 감사자 프로세스는 응답 표시 거래를 `MODE3_AUDITOR_TX_WAIT_MS`(기본 20초) 안에 보내고 싣지 못하면 그 응답만 `trace_respond_failed` 로 끝내고 줄을 푼다. 발급 기록 방식(TRACE=0)의 개봉 승인·거절도 `opening_already_decided`·`unknown_opening`.
  관리자 화면: 버튼은 처리 중 재클릭을 `data-busy` 로 무시한다(확인 창보다 먼저 — 두 번째 요청의 실패 카드가 첫 성공을 덮지 않는다). 열리지 않은 추적 기록 요청에는 늘 "열기" 가 있다(감사자 둘의 응답 전이면 서버의 `trace_shares_short` 를 보인다). 개봉 요청 목록을 읽지 못하면 상자를 남기고 사유 한 줄(등록부가 꺼진 구성만 숨긴다).
  운영자 화면: zkIdP 에 닿지 못하면 가입·로그인·만들기·로그아웃·인증서 요청이 `cia_unavailable` 문장으로 끝나고 로그인 상태는 그대로(5초 갱신도 로그아웃시키지 않는다), "만들기" 도 처리 중 재클릭을 무시한다.
- **답하지 않는 서버의 화면 대기 상한(같은 지시, 남긴 것 5부 L10·L13)**: 연결은 받고 답하지 않는 서버에 버튼이 끝없이 "처리 중" 이지 않게 화면의 서버 요청에 상한을 둔다(`Demo.stack.budget` — `AbortSignal.timeout`). 값은 그 서버가 스스로 기다리는 시간보다 길다:
  서비스 화면(`mode3/rp.html`, 래퍼 방식이거나 방식을 아직 모를 때만) 로그인 제출·입금·구매·보관 출금 120초(거울 15초·거래 확인 60초·추적 기록 등록), 챌린지·로그아웃·읽기 15초 · 서비스 관리자 화면(`rp_admin.html`) 개봉 요청 120초·읽기 30초 ·
  zkIdP 관리자 화면(`cia_admin.html`) 동작 90초(게시 거래 상한 30초의 두 배·감사자 30초)·읽기 30초 · 운영자 화면(`cia_rp.html`) 20초 · `/user` "트랜잭션 보내기" 의 중계 60초.
  상한을 넘긴 요청 가운데 반영됐을 수 있는 것(입금·구매·출금·로그인 제출·게시·승인·개봉·만들기·가입·로그아웃)은 "실패" 가 아니라 판정 제목 `request_unconfirmed`("처리됐는지 확인하지 못했습니다" — 보관·/user 출금은 `tx_unconfirmed`)과 닿지 못했다는 사유(`rp_unreachable_request`·`cia_unavailable`·`relay_unavailable`)로 끝내고 잔액·목록·로그인 상태를 다시 읽는다. 읽기는 지금처럼 닿지 못한 것과 같은 사유.
  zkIdP 관리자 화면의 uid 칸에서 엔터는 "계정 폐기" 와 같다(확인 창 그대로).
  구매 직전 PPID 계정 주소 계산(체인)이 실패하면 503 `chain_unavailable`(원화를 빼기 전 — 그전에는 사유 없는 500 `internal`, L11).
- **남은 "멈춤" 자리(같은 지시, 남긴 것 6부 L14~L17)**: `/user` 의 코어가 zkIdP 에 내는 요청에도 상한을 둔다 — 계정 폐기(`/cia/account/self_revoke`) 90초(zkIdP 의 게시 거래 상한 30초의 두 배 + 체인 읽기), 백업·로그인 계정 더하기/떼기·zkLogin 방식 토큰 20초(체인을 기다리지 않는다).
  넘기면 처리됐을 수 있는 요청(폐기·백업·로그인 계정)은 판정 제목 `request_unconfirmed` + 사유 `cia_unconfirmed`(504, "zkIdP 서버가 제한 시간 안에 답하지 않았습니다 — 그 요청이 처리됐는지는 알 수 없습니다"), zkLogin 방식 토큰은 로그인 실패 + `cia_unavailable`(답을 못 받았으니 로그인은 되지 않았다).
  승인 창의 출금 중계 요청도 `/user` 와 같은 60초 — 넘기면 승인 창이 `{ ok: false, reason: 'relay_unavailable', unconfirmed: true }` 로 답하고 서비스 화면은 `tx_unconfirmed` + `relay_unavailable` 로 끝나 잔액을 다시 읽는다(표시를 모르는 옛 서비스 화면은 지금처럼 "전송 실패").
  지갑 코어의 거울·등록부 동기화(`chain.syncAll` — 로그인·출금 준비·재검증이 먼저 부른다)는 20초 상한(되감기 재생은 15초 더) — 응용 체인이나 등록부 체인이 연결은 받고 답하지 않으면 503 `chain_unavailable`(그전에는 승인 창·/user 가 끝없이 기다렸다, L17).
  zkIdP 관리자 화면은 래퍼 방식에서 없는 uid 의 폐기·복구·삭제에 `unknown_account` 의 사용자 화면 문장 대신 `admin_unknown_uid`("그 uid 의 계정이 없습니다")를 보인다.
- **남은 것 8부(같은 지시, L18~L23)**: 지갑 코어의 `syncAll` 뒤 체인 읽기 — 출금 준비의 계정 주소·배포 여부·nonce(한 상한 5초), 첫 체인 id(`getNetwork` 5초), 발급 뒤 계정 주소(5초) — 가 답하지 않으면 503 `chain_unavailable`(L18).
  감사자 프로세스는 상한(`MODE3_AUDITOR_TX_WAIT_MS`)을 넘긴 응답 표시 거래를 그 뒤 더 묻지 않는다 — 해시만 받고 영수증은 마감까지만 직접 묻는다(그전에는 ethers 의 폴러가 4초마다 끝없이 물었다, L22).
  서버끼리 부르는 경로의 거절에도 사유가 있다(아래 "서버끼리 부르는 경로의 사유" 표, L23). 화면의 상한 자리(서비스 화면 다섯·서비스 관리자의 추적 기록 개봉 요청·zkIdP 관리자 넷·운영자 셋·`/user` 로그인 계정 셋), 실제 IndexedDB 의 두 탭 경쟁, 서비스 정보를 늦게 읽은 화면의 "zkLogin 방식" 버튼은 고치기 전에도 맞았다 — 시험으로만 남겼다(L19~L21).
- **중계가 자르지 않는다(2026-12-20 사용자 지시 — "모든 동작들을 제한없이 보일 수 있게 됐어? 자체적으로 커트하지 않고 말이야" → "그래", 9부 M1~M9)**: 서비스의 중계(`POST /api/mode3/relay`)는 이 서비스에 로그인한 적 있는 (PPID, pk_i) 의 거래를 가스 추정이 무슨 이름으로 되돌려지든(`InvalidProof`·`BadSignature`·`NonceMismatch`·`WrongWallet`·`RootTooOld`·`Expired`·`SessionBounded`·이름 없는 되돌림 …) 실제 거래로 보내고 계정이 거절한다 — 응답 `{ ok: true, txHash, rejected: <이름> }`.
  그전의 증명 검증(`relay_bad_proof`)·세션 키 서명 검증(`relay_bad_sig`)·`arid` 대조(`relay_bad_calldata` `'arid'`)·"(계정, 세션 키)마다 한 번만"(`repeat`) 은 없앴다 — 누를 때마다 새 거래가 나가고 새 링크가 보인다(같은 본문이 보내는 중에 겹치면 하나만 보낸다). 양의 상한은 계정별 분당 횟수 하나다(거절될 거래도 한 칸).
  로그인한 적 없는 (PPID, pk_i) 의 거절될 거래는 그 거래·한도 소모 없이 400 `relay_unknown_session`(`detail` 은 되돌림 이름 — 증명이 맞는 미배포 계정이면 배포 하나는 먼저 나간다, 아래 릴레이 순서 6번. 2026-12-25 부터 추적 기록 등록부가 켜진 구성(기본)에서는 이 배포에 닿지 않는다: 중계는 배포보다 먼저 그 계정의 추적 기록을 보고 없으면 409 `trace_required` 로 끝내며, 기록이 있는 계정은 등록 거래 안에서 이미 배포됐다 — 중계의 배포 갈래는 등록부를 끈 구성(`TRACE=0`, 열린 팩토리)에서만 쓰인다). 표시 없는 `StaleRegistryRoot`(정직한 경합)는 지금처럼 400 `relay_gas` 이고 지갑이 한 번 자동으로 다시 보낸다.
  거절 거래의 실행 가스 기본값은 600,000(`MODE3_RELAY_REJECT_GAS`, 중계 상한 이하 — 그전 200,000 은 증명 검증까지 가는 `InvalidProof`(잰 값 421,922)에 모자랐다). 한도 = max(실행 가스 600,000 + 표준 기본 가스, EIP-7623 바닥값)이다 — 표준 기본 가스는 21000 + 호출 데이터 0 바이트 4·그 밖 16, 바닥값은 21000 + 10 × (0 바이트 + 4 × 그 밖). 그 한도가 중계 상한을 넘으면(hardhat 에서 잰 경계: 0 아닌 바이트의 `payload.data` 28,640 바이트면 한도 1,199,780, 28,672 바이트면 1,201,030 — 이 크기에서는 바닥값이 정한다) 거래 없이 400 `relay_gas`(cap)이며 자리를 돌려준다(9부 검토 판정 N1 — 그전에는 노드가 받지 않아 500 이 되거나 가스 부족으로 되돌려졌다). 세션 끝내기의 거절 거래도 같은 식이다(2차 판정 Q1 — 그전에는 `MODE3_RELAY_REJECT_GAS` 를 한도로 그대로 써서, 바닥값보다 낮게 주면 500 이었다). 상한 바로 아래 크기에서 증명 검증까지 가는 거절도 `InvalidProof` 로 끝난다(2차 Q18 — 같은 한도로 그 블록에 다시 건 이름). 상한을 600,000 + 작은 본문의 기본 가스(잰 값 34,236)보다 낮게 띄우면 거절될 거래가 모두 `relay_gas`(cap) 로 끝나므로 서비스가 기동 때 경고를 한 줄 남긴다(Q2 — 막지는 않는다).
  관리자 거래 목록의 `rejected` 는 영수증을 따른다 — 추정 때 거절이었는데 실려 성공했으면 비우고, 추정은 통과했는데 블록에서 되돌려졌으면 그 블록 상태에 보낸 거래의 한도로 다시 걸어 이름을 채운다(N3·2차 Q4). 세션 끝내기의 줄도 같은 규칙이고, 504 `session_end_timeout`·503 `chain_unavailable` 로 끝난 끝내기도 영수증이 나중에 오면 그때 채운다(2차 Q3). 영수증 전(`pending`)의 줄은 추정 때의 이름이 있어도 관리자 화면에 "대기" 로 보인다(Q12). 목록은 최근 5000건(`MODE3_RELAY_TXS_MAX`, N4).
  세션 끝내기(`POST /api/mode3/session/end`)도 같다 — 로그인한 키 검사가 서명보다 먼저이고(모르면 409 `session_end_unknown`), 틀린 서명·이미 끝낸 세션도 거래로 나가 계정이 `BadSignature`·`SessionAlreadyEnded` 로 거절한다(`already: true` 없음).
  2026-12-23(스펙 `2026-12-23-mode3-attacks-counter-multinode-design.md` §3): 본문에 `c`(10진 글자열, 필수 — 세션 키가 서명한 값, 없거나 틀리면 400 `malformed`)가 있고, 계정은 nonce < c 인 그 세션 키의 거래만 받는다. 이미 끝난 세션에 더 낮은 c 의 끝내기는 다시 끝나고(낮추기), 같거나 높은 c 는 `SessionAlreadyEnded` 다. 응답의 `atNonce` 는 계정에 적힌 c 다.
  두 경로 모두 본문의 `race: true`(불리언만 — 아니면 형식 오류)를 받으면 **준비(검사·필요한 배포·한 블록에 고정한 가스 추정·한도)를 마친 뒤 (PPID, pk_i) 의 만나는 자리에서 짝을 기다렸다가 같은 틱에 낸다**(2026-12-24 사용자 결정 D2 "같은 순간에 내기" — 짝이 `MODE3_RACE_MEET_MS`(기본 3000ms) 안에 오지 않으면 혼자 내고, 한쪽이 거래를 내기 전에 끝나면 기다리는 짝을 곧바로 풀어 준다. 그전에는 각자 준비를 마치는 대로 냈다 — 중계 쪽 준비가 길어 노드 셋에서 서비스를 거치면 12번 중 11번 끝내기가 먼저였다). 만나면 먼저 건넬 쪽을 판마다 동전으로 고르고 같은 틱에 다른 쪽을 건넨다(2026-12-25 사용자 지시 "순서는 랜덤이어야" — 서비스가 순서를 정해 두지 않는다. 그전: 12-24 지시문 3 H1 은 누가 기다렸든 늘 거래를 먼저, 그 전에는 기다리던 끝내기를 먼저 건넸다. race 의 전송은 `sendUncheckedTransaction` — `sendTransaction` 은 앞에 블록 번호를 한 번 더 물어 건넨 순서가 뒤바뀔 수 있다). 응답에 `met`(짝과 같은 순간에 냈는가)과, 만났으면 `meetFirst`(동전이 고른 먼저 건넨 쪽 `'tx'`·`'end'` — 두 응답이 같은 값), 채굴을 기다린 `blockNumber`·`txIndex`·`lane`(낸 길 — 서비스에 `MODE3_RACE_RPC_A/B` 가 있으면 중계 `'n2'`·끝내기 `'n3'`, 없으면 `'main'` — 아래 "응용 체인 노드 셋")을 싣는다(`/user` 의 "거래와 끝내기를 함께 보내기" 가 쓴다 — `docs/MODE3_DEMO_SCRIPT.md`). `/user` 의 끝낸 세션 상자에도 "이 세션 끝내기" 가 빨간 버튼으로 남아(2026-12-24 — 그전에는 테두리 버튼), 누르면(확인 창 — 2026-12-24 지시문 3 H4: 보낸 거래까지 세어 더 낮은 c 로 열린 자리를 닫을 수 있어 되돌릴 수 없는 동작이다, 그전에는 확인 창이 없었다. 래퍼는 세션 키를 꺼내려고 패스키를 한 번 묻는다) 결과 칸에 "세션 끝내기가 체인에서 거절됐습니다" 와 그 거래 링크가 보인다. 지갑은 그 해시가 이 세션 키의 끝내기로 체인에서 확인될 때만 링크를 보이고, 아니면 "체인에서 확인하지 못했습니다" 라고 말한다(N6). 확인한 거래의 이름도 서비스의 말을 옮기지 않고 그 블록 상태에 다시 걸어 읽은 것을 쓴다 — 읽지 못했을 때만 서비스가 댄 이름이다(2차 Q8). "이 세션 키는 이미 끝나 계정에 적혀 있습니다(c = …)" 는 다시 읽은 세션이 끝나 있을 때만 쓰고(2026-12-24 — 그전 문장은 "이 세션은 이미 nonce … 에서 끝났습니다")(이름이 `SessionAlreadyEnded` 여도 살아 있으면 "되돌림 이름: SessionAlreadyEnded." — Q9), 다시 읽은 세션이 살아 있으면 "세션은 끝나지 않았습니다 — 같은 버튼으로 다시 할 수 있습니다. 되풀이되면 계정을 폐기해 막을 수 있습니다" 를 붙인다(N12·Q14). 서비스 쪽의 영수증 뒤 읽기(이름 다시 읽기·계정에 적힌 c)는 3초 상한 안이다 — 넘기면 다시 읽던 이름은 "이름 모름"(`unknown`)이고 적힌 c(`atNonce`)는 싣지 않는다(Q5). 중계의 이름 다시 읽기도(`race` 여부와 상관없이 — 응답 뒤에 기록을 채울 때도) 같은 3초 상한이다. `race: true` 중계가 거래를 보낸 뒤 영수증 읽기가 실패하면 끝내기처럼 503 `chain_unavailable` 에 낸 해시(`txHash`)를 싣고(중계는 낸 길 `lane` 도 — 끝내기의 503 에는 `lane` 이 없다) 관리자 목록의 그 줄은 영수증이 오는 대로 채운다(2026-12-24). 거래를 **보내는 중에** 체인 실패로 끝나 해시가 없으면 `maybeSent: true` 를 싣는다 — 나갔는지 모른다(셀프 피드백 고치기 G2: `/user` 결과 칸이 "보내지 않았습니다" 라고 하지 않고 "나갔는지 알 수 없습니다" 라고 한다).
  중계·세션 끝내기·보관 출금의 가스 추정은 두 걸음이다(`lib/mode3_estimate.js` `estimateGasPinned` — 2026-12-24 셀프 피드백 고치기 G1): 되돌림은 다음 블록의 문맥(`eth_call` 'pending' — block.number 가 실제로 실릴 블록과 같다) **한 번의 실행**으로 가리고, 가스는 **마지막 블록 번호에 고정해** `eth_estimateGas(거래, 그 번호)` 로 묻는다(처음 고친 판은 둘째 걸음만 써서 block.number 가 하나 작았다 — root 유효 창 0 에서 그 블록에 대체된 옛 root 를 추정이 받아 줘, 정직한 경합이 relay_gas 대신 체인 실패 거래가 됐다. 끝 확인에서 잡았다). ethers 의 `provider.estimateGas` 는 블록 인자를 싣지 않아 geth(노드 셋)가 pending 상태에서 이분 탐색의 시도마다 상태를 다시 읽었다 — 탐색 도중 끝내기가 실리면 엉뚱한 값(잰 값 3,768,374)이 나와 c = n 의 함께 보내기가 12번 중 9번 거래 없이 `relay_gas`(cap) 로 끝났다. hardhat 은 한 번에 답해 드러나지 않았다.
  화면은 세 사유 밖의 거절을 "체인(계정 컨트랙트)이 거절했습니다 — <까닭>"(+ 거래 링크, 로그인 그대로)으로 보인다 — 지갑 코어가 그 블록 상태에 같은 호출을 다시 걸어 이름을 읽는다(세션의 counter 만 보고 틀린 nonce 를 "끝난 세션" 으로 가리지 않는다). 읽은 이름이 세 사유 가운데 하나면 그 사유의 판정만 본다(N8).
  할 일은 이름마다 고른다(N10): `RootTooOld` 는 "로그아웃할 필요는 없습니다 — zkIdP 가 등록부를 다시 게시한 뒤 같은 버튼으로 다시 보내세요", `UntrustedKeys` 는 "다시 로그인해도 같습니다"(로그인은 서비스가 믿는 키를(`lib/mode3_rp.js` 의 `untrusted_cia`), 계정은 배포 때 새긴 키를 본다 — 둘이 다르면 다시 로그인해도 다음 거래가 같은 이름으로 거절된다. `RootTooOld` 는 로그인도 같은 root 나이를 본다 — `root_too_old`), 그 밖은 "같은 버튼으로 다시 보낼 수 있습니다 — 되풀이되면 … 로그아웃 … 다시 로그인". 목록("보낸 트랜잭션"·서비스 관리자)은 이름을 읽지 못한 거절을 "거절됨(이름 모름)" 으로 보인다(N11).
  한계(N15 — B M14): 지갑·서버의 되돌림 이름 다시 읽기는 그 블록이 끝난 **뒤의** 상태에 건다 — 한 블록에 같은 계정의 거래가 여럿이면(앞 거래가 nonce 를 올림 등) 읽은 이름이 실제와 다를 수 있다. hardhat 자동 채굴(블록당 거래 하나)에서는 드러나지 않는다. 그러나 응용 체인 노드 셋(아래 — 블록 주기 0 이라 그 사이에 닿은 거래가 한 블록에 함께 든다. 작업 3a 의 기록으로는 시험 노드 셋에 동시에 낸 20번 가운데 14~17번이 같은 블록이었다)에서는 한 블록에 같은 계정의 거래가 둘 이상 들 수 있어(빠른 연속 출금 등) **읽은 이름이 실제와 다를 수 있다**(2026-12-24 적음). 코드는 바꾸지 않았다 — 거래 하나만의 까닭을 읽는 길(n1 의 `debug_traceTransaction`)은 후속이다.
- **패스키 "있다/없다" 를 고르게 하지 않는다(2026-12-19 사용자 지시 — "패스키가 있다 없다 구분은 어떻게 해? 그 구분도 없으면 좋겠는데", 7부)**: 연결된 패스키가 없는 브라우저의 승인 창은 Google 에서 돌아온 뒤 "패스키 만들고 로그인 / 이미 있는 패스키로 로그인" 두 버튼을 보이지 않는다.
  zkIdP 에 `POST /cia/wrapper/has_account`(`{ id_token, pk_e, sig }` — 다른 래퍼 경로와 같은 결속: 요청 키에 묶인 Google 토큰 + 그 키의 서명 `zkwrapper|has_account|<aud>`)로 묻고, 답 `{ exists, backup }` 의 `exists` 가 거짓이면 곧바로 패스키를 만들고 참이면 곧바로 브라우저의 고르기 창을 연다(다른 기기·휴대폰은 그 창에서 QR). 승인 창이 패스키 창을 연 동안 그 아래에 "Google 이 확인한 계정: <이메일>" 을 글로 보인다(링크 없음, 2차 K9).
  이 경로는 읽기만 한다 — 토큰·요청 키를 쓰지 않아 바로 뒤의 발급이 같은 토큰으로 된다. "있다" 는 그 Google 계정(연결한 로그인 계정 포함)의 신원에 auid 가 고정돼 다른 패스키의 발급이 `auid_pinned` 로 갈리는 경우다(폐기된 계정도 있다 — 그 뒤 로그인이 `account_disabled`, 한 번도 발급을 끝내지 못한 계정은 없다).
  닿지 못하거나 20초 안에 답이 없으면 로그인 실패 + `cia_unavailable`. 패스키 창을 닫으면 같은 길을 다시 하는 버튼 하나(만들기 길 "패스키 만들고 로그인" — 만든 뒤 확인에서 멈췄으면 "방금 만든 패스키로 확인하고 로그인", 고르기 길 "패스키 다시 확인")와 "다른 계정으로" 링크만 남는다.
  묻고 나서 다른 기기가 먼저 가입한 경합이면 지금처럼 `auid_pinned` → 연결을 끊고 같은 창에서 버튼 하나("이미 있는 패스키로 로그인")로 다시 고른다. 백업이 있으면 복구 화면.
  패스키를 잃은 사람(2차 K8): `backup` 은 다른 패스키의 발급이 받을 `auid_pinned` 답에 복구 목록(봉투)이 실리는가다(폐기된 계정은 거짓). 참이면 곧바로 연 고르기 창이 닫힌 자리에 링크 `#authWrapLostPasskeyBtn`("이 계정의 패스키를 잃었나요? 새 패스키를 만들어 백업으로 되찾기") — 누르면 만들기 길로 바꿔 새 패스키 → `auid_pinned` + 복구 목록 → 복구 화면.
  거짓이면 링크가 없고, 고르기 창을 두 번째 닫은 뒤부터 "이 계정에는 백업이 없어 되찾을 수 없습니다" 안내(`user_wrap_pick_cancelled_again`)와 "그만두기"(`user_denied`). `auid_pinned` 뒤의 다시 고르기에는 둘 다 없다.
  `/user` 잠금 카드의 "패스키 만들기" 로 먼저 만든 뒤 로그인해도 같은 복구 화면이다. `/user` 잠금 카드의 "패스키 만들기 / 이미 있는 패스키 쓰기" 는 Google 확인 없이 패스키만 묻는 자리라 그대로다.
- **zkLogin 방식(2026-12-13, 스펙 `docs/superpowers/specs/2026-12-13-mode3-zkl-style-login-design.md`)**: 서비스 선택 창의 둘째 버튼 "zkLogin 방식으로 로그인" — 같은 승인 창 걸음(Google → 패스키 한 번)으로 zkIdP 의
  `POST /cia/wrapper/zkl_token` 이 aud 를 가리지 않은 세션 토큰(`zkl_style: true`, sub = Poseidon(T, auid))을 내고, 지갑(승인 창 `mode3-zkl`)이 PPID = Poseidon(H(iss), aud, sub, salt) 를 계산해, 서비스의 `POST /api/rp/zkl/login` 이 쿠키 세션(수단 `zkl`, 서비스가 보관하는 계정)을 연다.
  증명은 없다 — 서비스는 PPID 를 검증하지 못한다. 조건 서비스(`MODE3_REQUIRE_DISCLOSURE`)도 세션을 만든다(2026-12-21 — 조건은 확인하지 않는다). 등록부·자격증명·지갑의 세션은 건드리지 않는다. 식은 `lib/mode3_zkl.js`, 서비스 쪽은 `lib/mode3_rp_zkl.js`.
  2026-12-23(스펙 `docs/superpowers/specs/2026-12-23-mode3-attacks-counter-multinode-design.md` §2): 서비스 화면의 비교 카드와 zkIdP 관리자 화면의 "본 서비스" 열을 걷었다 — 로그인된 서비스 화면은 다른 로그인과 같은 틀의 받은 토큰 칸(iss·sub·aud·본문)만 보이고,
  무엇이 드러나는지는 운영자 화면이 실제로 해 보인다: ① zkIdP 관리자 "발급 기록으로 본 사용자의 RP 이용"(`GET /cia/admin/attack/visits` — 메모리, 가장 최근 `CIA_VISITS_MAX`(기본 500)줄 — 답의 `max` 가 그 값이고 카드 설명이 그 수를 말한다; zkLogin 방식 줄은 서비스 이름, "zkIdP 로 로그인" 줄은 `{ at, uid, kind }` 만 — 2026-12-24 사용자 결정 D1 로 결과가 정해진 대조(`candidates`·`matched`)를 걷었다: 발급 요청에 온 가려진 값(arid_s)을 RP 로 되돌릴 r_rp 는 zkIdP 에 오지 않는다)
  ② 서비스 관리자 "다른 RP 와 기록 합치기"(`GET /api/mode3/admin/attack/export` 를 복사해 다른 서비스 화면에 붙이고 "맞춰 보기" — 맞추는 식은 `mode3/common/attack_link.js`) ③ zkIdP 관리자 "RP 가 건넨 식별자로 사용자 찾기"(`POST /cia/admin/attack/whois { value, r_rp? }` — 계정마다 zkLogin 방식의 sub·auid·uid 와, 발급 기록에 auid_s 를 남기는 `TRACE=0` 구성이면 그 기록과도 견준다. 2026-12-24 사용자 결정 D1: 서비스가 그 로그인에 정한 `r_rp` 를 함께 건네면 계정(auid) × 승인된 RP(arid) 마다 auid_s 를 다시 계산해 견준다 — 같으면 `matched: 'auid_s_recomputed'` 와 그 RP(`service: { arid, name }`), 없으면 `compared` 에 그것과 `recomputed: { accounts, rps }`. `r_rp` 형식이 틀리면 400 `whois_bad_r_rp`. 서비스의 내보내기와 "auid_s ↔ PPID 대응" 표가 그 로그인의 `r_rp` 를 싣는다 — 로그인 기록 파일의 새 줄부터). 순서는 `docs/MODE3_DEMO_SCRIPT.md` "zkLogin 방식과 나란히".
  **무거운 zkLogin 증명**("zkLogin 으로 로그인", 2026-12-10)은 서비스가 `MODE3_RP_ZKLOGIN_PROOF=1` 일 때만 셋째 버튼으로 보인다(아니면 `rp_info.zklogin.reason = not_shown` 이고 버튼이 숨는다) — 분리 데모는 `ZKLOGIN_PROOF=1` 이면 그 표시를 서비스에 주고 증명 서버(:5400)를 띄운다. 기본은 꺼짐.
  테스트: `tests/test_mode3_zkl_lib.mjs`·`tests/test_mode3_attack_link.mjs`(unit) · `tests/test_mode3_rp_zkl.mjs`(chain — 서비스의 로그인·토큰 혼동·조건 서비스·보관 계정·내보내기) · `tests/test_cia_wrapper.mjs`·`tests/test_mode3_user_core_wrapper.mjs`(chain, zkl 사례) · `tests/test_mode3_user_wrapper_browser.mjs`(browser, "zkLogin 방식" 사례 — `MODE3_CASES='zkLogin 방식'` 로 그 묶음만).

### 응용 체인 노드 셋 (`APP_NODES`, 2026-12-23 — 스펙 `docs/superpowers/specs/2026-12-23-mode3-attacks-counter-multinode-design.md` §4)

분리 데모를 zkIdP 방식(`WALLET_MODE=zkwrapper`)으로 띄우면 응용 체인(chainId 31339)은 hardhat 노드 하나가 아니라 **geth 노드 셋**이다 — "거래와 끝내기를 함께 보내기" 의 두 요청을 서로 다른 노드로 보낸다. 서명 노드는 하나라 노드 셋에서도 **서명 노드에 닿은 순서가 곧 채굴 순서**다 — 노드 셋이 보태는 것은 서명 노드까지의 지연이 길마다 다르다는 것뿐이다(2026-12-24 셀프 피드백 — 그전 문장 "순서가 저절로 엇갈리게 하려는 것" 은 계정 컨트랙트에 직접 낸 측정의 말이었다). 서비스를 거친 잰 값(시험 노드 셋 cluster): 2026-12-24 전 c = n + 1 12번에 끝내기 먼저 11·거래 먼저 1(중계가 보내기 전에 가스를 추정한다), 가스 추정을 한 블록에 고정하고(G1) 두 거래를 같은 순간에 낸 뒤(D2) c = n + 1 6번에 끝내기 먼저 6, c = n 6번에 끝내기 먼저 4·거래 먼저 2(다른 실행 c = n + 1 5·1, c = n 5·1 — 만나면 기다리던 끝내기를 먼저 건넸다), 거래를 먼저 건넨 뒤(지시문 3 H1) c = n + 1 거래 먼저 3·끝내기 먼저 3, c = n 3·3(다른 실행 8번씩 4·4, 3·5, 마지막 확인 12번씩 8·4, 10·2 — 실행마다 크게 갈린다), 먼저 건넬 쪽을 판마다 동전으로 고르게 바꾼 뒤(2026-12-25 사용자 지시 "순서는 랜덤이어야") 12번씩 c = n + 1 거래 먼저 7·끝내기 먼저 5, c = n 3·9(24판 중 5판은 건넨 순서와 다르게 실렸다), 다른 실행 3·9, 1·11(24판 중 9판 — 본문이 큰 거래 쪽이 늦게 닿아 끝내기가 먼저 실리는 쪽으로 기운다) — `docs/MODE3_DEMO_SCRIPT.md` "거래와 끝내기를 함께 보내기". 등록부 체인(:8548)은 hardhat 그대로다.

- 구성: 이 PC 의 도커 컨테이너 `zkid-appchain-n1`(서명 노드, Clique 서명자 하나) · `-n2` · `-n3`(일반 노드), 이미지 `ethereum/client-go:stable`(geth 1.10.21 — 이 PC 에 있는 것, 내려받지 않는다). **블록 주기 0**: 거래가 있을 때만 블록이 생긴다(hardhat 자동 채굴과 같은 성질이라 블록 수로 정한 값 — TTL·만료·root 나이 — 의 뜻이 그대로다). 가스 한도 3천만, London.
- 포트: n1 = :8547(HTTP·WS, 그전 hardhat 의 자리 — 서비스·zkIdP·감사자·감시자·배포·콘솔·브라우저는 모두 여기를 읽는다) · n2 = :8557 · n3 = :8567. p2p 는 컨테이너 네트워크 `zkid-appchain-net` 안에서만.
- `APP_NODES`: 래퍼 방식의 기본은 `3`. `APP_NODES=1 … bash scripts/demo_split_start.sh` 로 띄우면 지금까지의 hardhat 노드 하나로 돌아간다(경합 버튼은 한 노드에서도 돈다 — 그때 응답의 길은 `main`이고, 함께 보내기의 실린 순서는 대개 서비스의 동전이 고른 건넨 순서를 따른다(2026-12-25 조정자가 임시 hardhat 에서 잰 값 — 40판에 실린 순서 거래 먼저 20·끝내기 먼저 20, 그 가운데 6판은 건넨 순서와 다르게 실렸다) — c = n 은 끝내기가 먼저 실린 판에서만 거절된다(그전 12-24 지시문 3 H1 때는 서비스가 늘 거래를 먼저 건넸다)). 다른 방식은 늘 1이다. 내릴 때(`… stop` 과 다시 띄우기 전)는 어느 구성이었든 자기 컨테이너(`zkid-appchain-*`)와 hardhat 을 둘 다 정리한다.
- 사전 검사(라이브를 내리기 **전에**): 도커·이미지·geth 버전(1.10.21 — `scripts/app_chain_nodes.sh` 와 같은 값)·`SPLIT_HOST_IP` 가 이 PC 의 주소인지. 하나라도 아니면 `BLOCKED: … hardhat 노드 하나로 띄우려면 APP_NODES=1` 로 멈춘다.
- 계정: 미리 잔액을 주는 계정은 hardhat 이 주는 스무 계정과 같은 주소다(키는 hardhat 패키지의 시험용 문구에서 꺼내 저장소에 적지 않는다). n1 은 그 스물을 번호 순서대로 풀어 두고(`provider.getSigner(번호)` 를 쓰는 코드가 그대로 돈다) 21번째가 이번 실행의 서명자다 — 서명자 키는 시작마다 새로 뽑아 데이터 폴더에만 둔다. n2 는 13번, n3 은 14번 계정 하나씩을 풀어 둔다(경합 시연의 두 길).
- 묶는 주소(풀린 계정이 있는 노드라 `0.0.0.0` 에 열지 않는다): `127.0.0.1` · `$HOST`(서비스 VM 이 이 PC 를 부르는 주소) · 도커 기본 다리의 이 PC 쪽 주소(익스플로러 컨테이너의 `host.docker.internal`) · 이 PC 의 Tailscale 주소(있을 때 — `APPCHAIN_TAILNET=0` 이면 뺀다). HTTP·WS 로 내는 API 는 n1 = `eth,net,web3,txpool,debug`(debug 는 익스플로러의 추적용), n2·n3 = `eth,net,web3` — `admin`·`clique`·`miner`·`personal` 은 내지 않는다. CORS 는 zkIdP 서버 오리진 하나(브라우저가 체인을 직접 읽는 화면).
- **남는 노출**: 그 주소들에 닿는 쪽은 풀린 계정으로 거래를 낼 수 있고(시험용 ETH 뿐인 데모 망) n1 의 `debug` 를 부를 수 있다 — 그전 hardhat(`0.0.0.0`·풀린 계정·`hardhat_*`)보다 좁지만 0 은 아니다. 다리 주소는 이 PC 의 모든 컨테이너에, VM 망·Tailscale 주소는 그 망의 모두에게 열린다. 닫는 길(서비스가 중계 키를 스스로 쥐기·익스플로러 전용 노드)은 스펙 §8 의 후속이다. 데이터 폴더(`$LOGS/appchain`, 0700 — 노드 keystore 와 풀기 비밀 글)는 `stop` 뒤에도 남고 다음 띄우기가 지운다.
- 들어가는 법: `docker exec -it zkid-appchain-n1 geth attach --datadir /data /data/geth.ipc`(n2·n3 도 이름만 바꾼다 — `--datadir /data` 가 없으면 컨테이너 사용자 권한으로 멈춘다). 상태 한눈에: `bash scripts/app_chain_nodes.sh status`.
- 서비스 설정 `MODE3_RACE_RPC_A`·`MODE3_RACE_RPC_B`(시작 스크립트가 노드 셋일 때 두 서비스에 `http://$HOST:8557`·`http://$HOST:8567` 을 넣는다): 둘 다 http(s) 주소면 `race: true` 의 중계 거래는 A 의 계정 0(응답 `lane: 'n2'`, n2 의 13번), 세션 끝내기는 B 의 계정 0(`lane: 'n3'`, n3 의 14번)이 낸다. 가스 추정·nonce 확인·영수증·이름 다시 읽기는 모두 n1 에서 한다(일반 노드는 서명 노드보다 최대 0.5초쯤 늦다).
  하나만 있거나 주소가 아니면 기동 때 `[rp] 경고: 경합 시연의 두 길을 쓰지 않는다 — …` 한 줄을 남기고 평소 길(`main`)만 쓴다. 그 길의 노드가 답하지 않으면 평소 길로 돌리지 않고 그 요청은 503 `race_lane_unavailable` 에 닿지 못한 길의 이름(`lane: 'n2' | 'n3'`)을 싣고 끝난다(2026-12-24 셀프 피드백 고치기 G3 — 그전에는 `chain_unavailable`·길 없음. 거래를 내지 않았으므로 그 요청은 계정의 분당 자리를 쓰지 않는다). `race` 없는 요청과 중계의 다른 규칙(미리 자르지 않기·거절 가스·분당 창·`expectReject`)은 그대로다. 두 길을 쓰면 기동 줄에 `[rp] 경합 시연의 두 길: 거래 → …(n2) · 끝내기 → …(n3)` 이 보인다.
- 영수증 기다림: 블록 주기 0 체인에서는 ethers 의 `tx.wait()`·`waitForTransaction`·`waitForDeployment` 가 "다음 블록" 을 기다리다 멈춘다(다음 거래가 없으면 블록이 없다). 서비스·zkIdP·배포 스크립트·콘솔은 영수증을 짧은 간격으로 직접 묻는다(`lib/mode3_receipt.js` — 상한과 되돌린 거래의 다룸은 그전 그대로).
- 시험: `bash scripts/run_tests.sh cluster` — 도커와 그 이미지가 필요하다(없으면 `BLOCKED:`, `all` 에 넣지 않는다). 시험용 이름·포트(`zkid-appchain-test`, 127.0.0.1:18547·18557·18567)로 노드 셋을 스스로 띄우고 내린다: `tests/test_app_chain_nodes.mjs`(계정 순서·노출 범위·블록 주기 0·되돌림 값·계정 컨트랙트) · `tests/test_app_chain_cluster.mjs`(영수증 도우미 · 계정 컨트랙트 위의 경합 — n2 의 `execute`(nonce n)와 n3 의 `endSession(c)` 를 동시에 여러 번, 센 값을 출력 · 서비스까지 — 격리 스택을 n1 에 띄워 두 길, c = n + 1 · c = n 을 `CLUSTER_SERVICE_TRIALS`(기본 6)번씩 시도마다 새 로그인으로: 모든 시도에서 중계 200(`relay_gas` 없음)·`met` true, 결과가 계정의 식과 맞고 두 순서의 수를 출력 — 2026-12-24). 서비스의 길 설정 자체는 `tests/test_mode3_rp_lanes.mjs`(chain — hardhat 하나에 A·B 를 같은 주소로)가 본다.

## IdP 페이지·폐기 상한 (2026-10-22)

설계 `docs/superpowers/specs/2026-10-22-mode3-idp-pages-design.md`(사용자·RP 운영자의 입구를 IdP 페이지로 옮김), `docs/superpowers/specs/2026-10-22-mode3-revocation-counter-bound-design.md`(세션 폐기에 허용 거래 수). **`snap`·`file` 모드 기준이다 — web 모드(바로 위 "브라우저 전용 사용자 페이지" 절)는 아직 손대지 않았다**(설계 §10 비목표. §4·§5.3 을 사용자 코어로 옮겨야 web 모드가 따라온다).

### 무엇이 바뀌었나

- 사용자가 직접 찾아가는 입구가 zk 스냅 페이지(`:5100`)가 아니라 **IdP 페이지**로 옮겼다. zk 스냅 페이지는 그대로 있지만 이제는 팝업·관리 창 쪽에 가깝다. `/account`는 `/user`로 가지 않는다 — `/account`는 Google/OIDC 계정 관리(Google 재로그인·Google 계정 자기 폐기), `/user`는 데모 계정(가입·로그인·커밋먼트 등록·계정 폐기)이다(서로 상단 링크로 오간다).
- `/user`(새): 사용자 가입(2026-11-03 부터 아이디·비밀번호 — uid는 IdP가 순번으로 배정하고 아이디는 로그인 열쇠)·로그인·~~커밋먼트 등록~~(**2026-11-09 제거** — 스냅 등록은 서비스 첫 로그인 중 `/login?purpose=register` 로; `POST /cia/auth/code { purpose:'register' }` → 등록 코드·uid, `/cia/register`(code) 응답에 `issue_code`)·속성 커밋먼트 프로필(2026-11-09)·내 등록 상태·계정 폐기(옛 `/account` 기능). 2026-11-03 부터 로그인 화면으로 열리고 등록·폐기 카드는 로그인 뒤에만 보인다.
- 관리자 `/admin` RP 목록의 승인된 행에는 **"인증서 회수"**(2026-11-06)가 있다 — 그 RP 를 다시 승인 대기로 돌려(조합 키는 그대로라 팩토리·계정 주소 불변) "발급 요청 → 승인" 과정을 다시 보일 수 있다. RP 서버는 활성 중에도 30초마다(`MODE3_RP_RECHECK_MS`, 0 이면 끔) zkIdP 에 등록 상태를 다시 물어 회수를 알아채면 비활성으로 돌아가 폴링을 재개한다. 한계: 이미 받은 cert_s 자체는 IdP 서명이라 스냅에서는 계속 검증되고, 실제로 막히는 것은 공개 RP 목록(스냅 CORS)·개봉 요청·RP 자신의 비활성 전환이다.
- `/rp`(새): RP 운영자 가입·로그인·**새 RP 만들기**(이름 + **서비스 주소** → 1회용 RP 키 + 포트·호스트가 채워진 `scripts/new_rp.sh` 실행 명령) · **인증서 발급 요청**(2026-11-06). zkONE·zkTWO는 지금처럼 키 없이 자동 등록되지만, 운영자가 같은 이름·주소로 "새 RP 만들기"를 하면 그 등록이 운영자에게 묶이고, 표의 "인증서 발급 요청" → 관리자 `/admin` 승인 → "발급됨" 순으로 인증서가 나간다(승인 권한은 관리자에게만 있다).
  - 묶는 규칙: "새 RP 만들기"는 **이미 들어와 있는 운영자 없는 등록** 중 이름·주소가 둘 다 같은 것을 슬롯에 묶는다(이미 승인된 것이면 바로 "인증서 발급됨"). 반대로 슬롯을 먼저 만든 뒤 들어오는 **키 없는** 등록은 묶이지 않는다(묶이면 키로 쓸 슬롯을 가짜 서버가 차지할 수 있다) — 그 슬롯은 키(`MODE3_RP_KEY`)로 등록한 RP 만 차지하고, 슬롯 주소와 origin 이 다르면 `origin_mismatch`(400). 서비스 주소는 RP 가 보내는 origin 과 글자 그대로 같아야 하므로 정규형(소문자 호스트, 80·443 생략, 경로 없음)만 받고, `new_rp.sh` 기본값(`http://localhost:PORT`, `--host IP` 면 `http://IP:PORT`)과 다른 주소(127.0.0.1·https·기본 포트)는 명령에 `--public-origin` 이 붙는다.
  - 남는 위험(데모 범위): 운영자 없는 pending 등록은 **운영자 계정을 가진 누구나** 같은 이름·주소로 슬롯을 만들어 묶고 발급할 수 있고, 그 등록이 진짜 서버의 것인지 가짜 선점인지 화면만으로는 구별할 수 없다(발급 뒤 진짜 서버는 `service_key_mismatch` 로 막힌다). 운영자 가입이 열려 있으므로 관리자 승인과 동급의 권한이 가입만으로 생기는 셈이다 — 실서비스라면 운영자 계정 승인 또는 키 등록을 필수로 해야 한다. 거부된 주소는 다른 운영자가 넘겨받을 수 있고 그때 옛 슬롯은 "주소를 넘김"(retired)이 된다.
- `/login`: zkONE 등에 로그인할 때 **스냅 팝업 창이 갔다가 돌아오는** IdP 로그인 페이지(RP가 직접 IdP로 리디렉션하지 않는다 — RP-hiding 전제를 지킨다; 2026-11-05 전에는 스냅 팝업이 따로 여는 창이었고 그 postMessage 경로도 아직 받는다). 아이디·비밀번호 두 칸을 받는다 — **auid** 는 스냅이 쿼리(`auid=`)로 넘겨 칸이 숨겨진다(없으면 칸이 보인다). 1회용 인증 코드를 내어 `?return=1` 이면 스냅 `/?authorize=1&idp_nonce=…&idp_code=…` 로 돌려보내고, 그 코드가 있어야 `/cia/issue`가 발급한다(`CIA_ISSUE_AUTH=code`, 아래).
- zk 스냅 페이지의 "내 신원" 카드에 **auid·salt 복사 버튼**(2026-11-04 부터 라벨은 `salt`)이 생겼다 — 인증 창에 넣을 값이다.
- RP 허용 오리진이 **동적**이다 — 스냅 에이전트가 `GET /cia/rp_origins`를 10초마다 읽어 기동 env(`MODE3_RP_ORIGIN`)와 합친다. 새 RP가 승인되면 스냅을 재기동하지 않아도 그 RP에 로그인된다.

### 시연 순서(2026-10-22)

지금까지의 순서(승인 → 스냅에서 등록 → RP 로그인)에 입구가 하나 더 생겼다. zkONE·zkTWO는 리셋 스크립트가 그대로 띄우므로 ①(새 RP 만들기)은 **새 RP(zkTHREE 등)를 보일 때만** 필요하다. 다만 ②(관리자 승인)는 `AUTO_APPROVE`를 켜지 않은 기본값에서는 zkONE·zkTWO도 아직 승인 대기(pending)라 건너뛸 수 없다 — 그 둘만으로 시연한다면 ②부터 시작한다(먼저 zkONE·zkTWO를 승인).

1. `/rp`는 운영자 로그인 화면으로 열린다(2026-11-03 재구성, `/user`와 같은 모양). "운영자 계정 만들기"(아이디·비밀번호·확인) → 로그인 → "새 RP 만들기"에 이름(예: `zkTHREE`) 입력 → 받은 키와 명령(`bash scripts/new_rp.sh zkTHREE <port> <key> …`)을 복사해 터미널에서 실행.
2. RP 서버가 등록 요청을 보내면 `/rp`의 내 RP 표가 "등록됨"으로 바뀌고(5초마다 갱신) 인증서 열에 **"인증서 발급 요청"** 버튼이 나온다 — 누르면 "승인 대기"가 되고, **zkIdP 관리자가 `/admin`의 RP 목록("발급 요청됨" 배지)에서 승인**하면 IdP 가 조각·인증서를 내고 운영자 표는 "발급됨", RP 는 몇 초 안에 활성화된다(2026-11-06 — 운영자 자체 승인은 없다). 분리 데모의 zkONE·zkTWO 도 운영자 계정을 그때 만들어 같은 이름·주소(2026-11-10 RP 터널 뒤로는 브라우저로 여는 주소 그대로 `http://localhost:3100`, `http://localhost:3101` — `http://` 는 빼도 된다, 2026-11-11)로 "새 RP 만들기"를 하면 들어와 있던 등록이 묶여 같은 흐름을 탄다(이미 승인된 등록이면 바로 "발급됨"으로 보인다 — 요청→승인 장면을 보이려면 승인 전 등록이어야 한다).
3. `/user`는 **로그인 화면**으로 열린다(2026-11-03 재구성). "계정 만들기"를 눌러 **아이디·비밀번호·비밀번호 확인**을 넣고 가입한다(uid는 IdP가 배정하고 아이디는 로그인 열쇠다. 영문·숫자로 시작하는 3~32자, 대소문자 무시, 중복이면 `id_taken`).
4. 가입하면 바로 로그인된다(2026-11-06). **로그인한 뒤에만** 프로필(속성 커밋먼트)·계정 관리 카드가 보인다. **2026-11-09(사용자 결정): `/user` 에는 스냅 등록 카드가 없다** — zkIdP 가입·속성 커밋먼트에는 스냅이 끼지 않고, 스냅 등록은 아래 7 의 첫 로그인 중에 일어난다.
5. (2026-11-09 부터 이 단계 없음 — 예전 "커밋먼트 등록 → 스냅 팝업" 은 Google 등록(`?google=1`, 테스트·수동 확인용)에만 남았다.)
6. (2026-11-05 부터 auid 를 복사해 둘 필요가 없다 — 스냅이 IdP 로그인 페이지에 자동으로 넘긴다. salt 는 스냅 "계정" 탭의 상세에서 보이지만 어디에도 보내지 않는다.)
7. zkONE(또는 zkTHREE)에서 "로그인" → 스냅 팝업이 **MetaMask 를 연결**하고(미등록 스냅이면 **등록 모드** 인증 창 `/login?purpose=register` — auid 칸 없이 아이디·비밀번호만 → 등록 코드·uid 를 들고 돌아와 스냅이 비밀을 만들고 `/cia/register` → IdP 가 함께 준 발급 코드로 바로 발급) 곧 **IdP 로그인 페이지**로 바뀐다 → 아이디(또는 uid)·비밀번호를 넣고 제출 → 창이 스냅으로 돌아와 발급·증명을 끝내고 닫히며 로그인 성공(스냅 동의 창 없음).
8. 거래 2건을 보낸 뒤 그 세션을 스냅 "로그인 세션" 카드에서 **허용 거래 수(기본값은 현재 nonce)**를 넣어 폐기 → 관리자 "게시" → 같은 RP에 **새 세션으로 재로그인**(⑦와 같다) → 스냅의 "체인 반영 대기" 카드에서 "지금 반영"을 눌러 옛 세션키의 체인 쪽 상한도 올린다(아래 "폐기 상한" 절). 거울 중계 뒤 거울의 `sessionBoundOf(pk_i)`(관리자 "폐기 세션 목록"의 pk_i 로 조회) 가 c+1 인지로도 확인할 수 있다.
9. 이후 단계(세션 재검증·선택 공개·개봉 요청 등)는 위 "시연 각본" 0~14와 같다.

### 환경 변수

- `CIA_ISSUE_AUTH`(IdP — 데모 리셋 스크립트의 기본은 `code`, 코드 자체의 기본은 `key`): `code`면 데모 계정의 `/cia/issue`가 위 ⑤의 1회용 인증 코드(`auth_code`)를 요구한다. `key`면 옛 방식(서명만, 인증 창 없이 발급) — `demo_web_reset.sh`·`demo_split_start.sh`(와 그 둘을 부르는 스냅 리셋 둘) 모두 `ISSUE_AUTH=key`로 끌 수 있다(각 스크립트 상단 사용법 주석). Google(래퍼) 계정은 이 정책과 무관하게 지금처럼 `id_token`으로 발급한다.
- `CIA_DEMO_ACCOUNTS`(IdP, 기본 미설정): `1`이면 기동 때 데모 시드 계정(testuser/12345·alice/67890)을 심는다. 네 리셋 스크립트는 **설정하지 않는다** — 리셋한 데모는 `/user` 가입으로만 계정이 생긴다. 옛 데모 계정으로 손으로 확인하려면 `CIA_DEMO_ACCOUNTS=1`을 직접 얹어 띄운다.
- `MODE3_RP_KEY`(RP): `/rp`의 "새 RP 만들기"가 낸 1회용 키. `scripts/new_rp.sh`가 넣어 주므로 보통 손으로 줄 일은 없다 — `bash scripts/new_rp.sh --help`로 전체 옵션(이름·포트·키, `--host`로 분리 데모의 RP VM, `--relayer`·`--countries`·`--min-age`·`--require-disclosure`, `--stop`).
- `MODE3_ROOT_WINDOW`(RP, 기본 20): 계정 컨트랙트가 대체된 root 를 더 받는 블록 수(위 "root 유효 창" 절). 팩토리 immutable 이라 바꾸면 팩토리 재배포.

### 폐기 상한(카운터, 세션 폐기)

설계 `2026-10-22-mode3-revocation-counter-bound-design.md`. 세션을 폐기할 때 **허용 거래 수 c**를 함께 받는다 — 그 세션키로 보낸 거래 중 `nonce < c`인 것만 계속 유효하고(c=0이면 전부 차단), 로그인·재검증은 상한과 무관하게 폐기 리프가 있으면 바로 막힌다(지금과 같다). 공개 입력이 33개에서 34개(`counter`)로 늘어 **회로·zkey·검증 컨트랙트가 다시 생성됐다** — 위 "하지 말 것 / 재시연"의 재시연 세트가 다시 필요하다(V11과 같은 이유로 상태 파일 이행 없음).

전파 지연(캐노니컬 게시 → 거울 중계) 동안에는 옛 root를 보는 RP가 상한 반영 전 거래를 여전히 받아 줄 수 있어, 스냅은 **응용 체인의 계정 컨트랙트에도 같은 상한**을 올릴 수 있다 — 폐기한 세션과 같은 계정의 **살아 있는 다른 세션**으로 `setSessionBound`를 실행하는 보통의 거래 하나다(스냅 "체인 반영 대기" 카드 → "지금 반영", 위 시연 순서 ⑥). 살아 있는 다른 세션이 없으면(세션이 그 하나뿐이었다면) "같은 RP에 다시 로그인하면 반영할 수 있습니다"로 막힌다 — 그 경우 체인 쪽 상한은 중계가 끝날 때까지 기다리는 수밖에 없다.

### root 유효 창 + 거울 세션 counter (2026-10-25)

설계 `docs/superpowers/specs/2026-10-25-mode3-root-window-session-counter-design.md`. 그전에는 계정 컨트랙트가 두 root(폐기·등록부) 모두 **최신**만 받아, 내가 증명을 만든 뒤 MetaMask 승인 사이에 **다른 사용자**의 세션 폐기·신규 등록이 거울에 실리면 내 거래가 `StaleRevocationRoot`/`StaleRegistryRoot` 로 튕겼다(미팅 덱 "Race Condition (1)"). 이제:

- 로그·거울(`Mode3Log`·`Mode3Mirror`, 공통 베이스 `Mode3RootHistory`)이 **대체된 root 의 블록**을 최근 16개까지 기억하고, 계정 컨트랙트는 팩토리 생성자 `rootWindow`(G 블록, 기본 **20**, RP env `MODE3_ROOT_WINDOW`) 안의 옛 root 도 받는다. 창 안에서는 타인의 폐기·등록이 내 거래를 튕기지 않는다.
- 그 대신 **폐기된 세션**은 창과 무관하게 막힌다: 스냅이 세션을 폐기할 때 세션키 `pk_i` 를 세션키 서명으로 묶어 IdP 에 알리고, IdP 는 다음 게시 페이로드에 `(pk_i, 허용 거래 수 c)` 를 실어 거울이 `sessionBoundOf[pk_i]` 로 공개한다(낮추기만). 계정 컨트랙트는 자기 호출 상한(`setSessionBound`, 선택 기능)과 거울 값 중 **낮은 쪽**을 적용해 `nonce ≥ c` 를 `SessionBounded` 로 거절한다. 거울이 받기 전까지의 거래는 채굴 순서 문제(Race (2))로 남는다 — 지연 실행 큐가 별도 후속이다.
- 관리자 폐기(스냅을 거치지 않음)·옛 스냅의 폐기는 `pk_i` 가 없어 거울 counter 없이 RCL 리프만 — 그 세션은 **거울 반영 뒤에도 G(20) 블록 동안** 대체 직전 root 로 만든 증명으로 거래할 수 있고, 창이 닫힌 뒤 회로의 구간 검사로 막힌다. 계정 폐기·자격증명 은퇴(등록부만 바뀜)도 같다. 도난 세션을 운영자가 끊을 때는 이 G 블록을 감안하고, 사용자가 스냅에서 그 세션을 (같은 또는 더 낮은 허용 거래 수로) 다시 폐기하면 `pk_i` 가 붙어 즉시 막힌다.
- **재시연 세트가 필요하다**: 로그·거울 컨트랙트가 바뀌고(게시 다이제스트 도메인 `MODE3_LOG_V4`) 팩토리·계정 생성자 인자가 늘어 CREATE2 주소가 바뀐다 — 로그·거울 재배포(`scripts/deploy_mode3_log.cjs`), IdP 상태 파일 새로, RP 등록 파일의 `factoryAddress`·`verifierAddress` 삭제(RP 가 다시 배포한다). 옛 팩토리로 로그인하면 스냅이 `bad_factory`(rootWindow 조회 실패)로 거절한다.
- 스냅이 받아들이는 `rootWindow` 범위는 0..200 블록이다(0 = 최신 root 와, 같은 블록에서 대체된 직전 root 만). 창이 클수록 **은퇴한 자격증명**의 옛 π 가 그만큼 더 통과하므로(세션 폐기는 counter 가 막아 무관) 데모 외에는 블록 시간에 맞춰 줄인다(12 s 체인 ≈ 10).

### 시연: Race (2) — 폐기 전파 지연 (2026-11-12)

폐기한 세션키의 거래가 거울이 `(pk_i, c)` 를 받기 **전**에는 통과하고 **뒤**에는 `SessionBounded` 로 막히는 것(위 절의 Race (2))을 RP 출금 하나로 보인다.

- 켜는 것(분리 데모 스크립트 기본값): IdP `CIA_REVOKE_PUBLISH_AFTER_BLOCKS=3`(스냅의 세션 폐기를 받은 뒤 응용 체인 블록이 3개 지나면 IdP 가 스스로 게시·거울 중계, 스크립트 `REVOKE_PUBLISH_AFTER`, 0 = 끔), 스냅 에이전트 `MODE3_DEMO_RACE=1`(빈 블록을 만드는 `POST /wallet/demo/mine`, 스크립트 `DEMO_RACE`). 둘 다 시연 전용이고 코드 기본은 꺼짐이다. 에이전트를 손으로 띄우면 `MODE3_DEMO_RACE=1` 을 붙인다 — 없으면 팝업이 `demo_race_off` 로 멈춘다.
  - 부작용: 켜 두면 스냅 "로그인 세션" 카드의 세션 폐기도 3블록 뒤 자동 게시된다 — 위 "시연 순서" ⑧ 의 관리자 "게시" 를 보이려면 `REVOKE_PUBLISH_AFTER=0` 으로 띄운다.
  - 예약은 그 폐기가 아직 게시 대기일 때만 게시한다(2026-11-15) — 관리자 "게시" 로 이미 실린 폐기의 예약은 아무것도 올리지 않는다. 전에는 남은 예약이 뒤에 온 세션 폐기까지 올려, "세션 폐기 → 게시 → Race (2) 2블록" 순서에서 2블록 쪽이 막혔다. 앞 폐기를 게시하지 않고 넘어가면 지금도 그 예약이 뒤 폐기를 함께 올린다(게시는 대기열 전부).
  - 2026-11-15 Race 시연 점검(체인 두 개 격리 스택에서 2블록·5블록을 여러 순서로 반복): (1) 계정의 첫 거래가 Race 면 릴레이의 계정 배포가 블록 하나를 쓴다 — 팝업이 그 블록까지 넣어 센다(전에는 배포 블록이 3블록째가 돼 IdP 게시와 전송이 실제로 경주했다). (2) 세션 수명이 모자라면(`TTL_BLOCKS=5` 기본값) 팝업이 못 보내는 버튼을 끄고 남은 블록 수를 알린다 — 전에는 "릴레이의 가스 추정이 실패했습니다" 로 끝났다(지금은 `expired`). Race 를 시연하려면 `TTL_BLOCKS=30` 으로 띄운다. (3) 잔액보다 큰 금액이면 거래는 실려도 계정 안 송금이 실패한다 — 보통 출금·Race 모두 `transfer_failed` "계정 안 송금이 실패했습니다" 로 말한다(전에는 Race 쪽이 "보냈습니다 … 통과했습니다", 보통 출금은 "서버 오류"). RP `GET /api/mode3/relay/:txHash` 응답에 `executed`(Executed.success)가 생겼다.
  - 2026-11-15 화면의 폐기 목록 점검: (1) 서비스는 폐기 목록(root)뿐 아니라 **등록부(regRoot)가 바뀌어도** 그 전의 로그인을 닫는다(`mode3_rp.js` zkidCookieAlive·`revalidate_required`) — 다른 사용자의 첫 발급만으로도 닫힌다(격리 스택에서 확인: 폐기 목록 버전·폐기된 리프 0 그대로, 판 1→2). 동작은 그대로 두고 안내·사유·게시 카드 문구가 "폐기 목록이나 등록부" 를 말하게 했다. (2) zkIdP 관리자 화면은 탭으로 돌아올 때와 게시 1.5초 뒤 상태를 다시 읽는다(전에는 "게시 대기 리프 0"·"캐노니컬 대비 −1" 이 그대로 남았다). (3) `GET /cia/admin/registry` 는 계정 폐기·스냅 연결 해제로 비운 슬롯도 리프 0 으로 싣는다 — "활성 목록"·"등록부 DB" 에 "계정 폐기됨" 줄이 남는다. (4) zk 스냅 화면 "연결된 서비스" 탭에 에이전트가 받아 둔 폐기 목록 한 줄(리프 수·받은 블록).
  - 2026-11-16(사용자 결정): 속성 도구가 salt 를 **입력받는다** — 11-13 부터는 도구가 스냅에서 확인 창 없이 읽어 왔다(getSalt). 이제 `mode3/attr.html` 은 MetaMask·스냅을 부르지 않고, salt 는 사용자가 zk 스냅 화면 "내 계정" 탭에서 복사해 붙여 넣는다(가려진 칸, 기록이 있으면 그 값으로 채워 둔다). 스냅 설정 전·MetaMask 없음·옛 스냅일 때 도구가 내던 안내 셋은 없어졌다 — 그 상태는 등록·로그인 때 스냅 승인 창이 걸러 준다. 연결 카드·서비스 페이지의 "salt 는 스냅 안에(만) 있습니다" 문구는 "스냅이 보관하고, zkIdP·서비스로는 가지 않는다" 로 바꿨다(등록·로그인 때 이 PC 의 스냅 화면·스냅 에이전트로는 나온다).
  - 2026-11-16(사용자 결정, 이어서): (1) 속성 도구는 **uid 도 입력받는다** — zkIdP 에 묻던 `GET /cia/user/uid` 호출과 "다른 계정의 기록" 안내가 없어졌다(경로 자체는 zkIdP 에 남아 있고 쓰는 곳이 없다). 입력 폼에는 칸과 이름만 두고 안내 문장은 없다 — 칸을 비우면 사유가 어디서 복사하는지 말한다. (2) **상한(sessionBoundOf·허용 거래 수·체인 반영 대기) 관련 표시는 화면에 일체 없다** — zk 스냅 화면 세션 카드의 칸·설명과 "체인 반영 대기" 절, Race 창의 "거울 상한", 서비스 사유의 `sessionBoundOf`·`SessionBounded`, 관리자 "세션 — 폐기 목록" 의 "허용 거래 수" 열을 뺐다. **동작은 그대로다** — 폐기 때 그 세션의 지금 nonce 가 상한으로 가고, Race "5블록" 을 실제로 막는 것은 컨트랙트의 `SessionBounded` 다(옛 root 는 유효 창 안이라 아직 받아 준다). (3) Race (2) 가 막히면 스냅 창이 닫히지 않고 "RCL root 가 바뀌어 거래가 막혔습니다" 와 **root 의 생성 당시 값·현재 값**을 보인 채 "닫기" 를 기다린다. 서비스 결과 카드 아래에도 두 값이 남는다(통과한 쪽은 같은 값). 에이전트 `/wallet/demo/mine` 응답에 `mirrorRoot`·`mirrorEpoch` 가 생겼다. (4) zkIdP 가입은 **자동 로그인하지 않는다** — 로그인 화면에 아이디만 채워 둔다. (5) auid 가 틀렸을 때의 문구: zkIdP 인증 창은 "등록된 auid 와 다릅니다"(zkIdP 는 salt 를 몰라 계산하지 못한다), 스냅 창(첫 등록)은 "커밋먼트를 만든 salt 의 auid 와 다릅니다". **보류**: 인증 창이 auid 를 견주지 않고 발급 때 넣은 auid 를 공개 입력으로 π_IdP 를 검증해 "π_IdP 검증 실패" 로 끝나게 하는 안(사용자: 일단 보류).
- 순서: RP(zkONE) 에 zkIdP 로 로그인 → 출금 카드의 **"시연: Race (2) — 보내기 전에 멈춤"** 체크 → "ETH 출금" → 스냅 동의 창 확인 → 스냅 창이 증명·세션키 서명 뒤 멈춘다 →
  - **"2블록 뒤 보내기"**: 스냅 창이 이 세션을 폐기하고(허용 거래 수 = 현재 nonce — 들고 있는 거래가 대상) 블록을 2개 진행한 뒤 보낸다 → 거울 반영 전이라 **통과**(RP: "이 세션은 이미 폐기됐지만 거울 반영 전이라 통과했습니다").
  - 다시 로그인해 같은 순서로 **"5블록 뒤 보내기"** → 3블록째에 IdP 가 게시·중계해 거울이 상한을 받았으므로 **막힘**(RP: `session_bounded` "폐기된 세션의 거래가 막혔습니다", 자세히에 `SessionBounded`).
  - 스냅 창 진행 줄에 "폐기 뒤 k/N블록 · 거울 상한 c+1"(반영 전은 `-`)이 보인다.
- 줄은 평소 화면에 보이고 "시연 숨기기" 로 접는다(이 브라우저에만 기억). 숨겨 두면 체크돼 있어도 멈추지 않는다.
- 주의
  - **세션 수명**: 분리 데모는 `TTL_BLOCKS=5`·`HEIGHT_GRID=5` 가 기본이라(자연 만료 시연) max_height 가 로그인 헤드 + 5~9 다. "5블록 뒤" 가 그보다 늦으면 폐기 자체가 `expired` 로 거절되거나 거래가 만료로 막혀 `SessionBounded` 가 나오지 않는다. 이 시연을 할 때는 `TTL_BLOCKS` 를 늘려(예: 30) 띄우고, 로그인 직후 바로 출금한다.
  - 블록 사이에 1.5초를 둬 IdP 의 게시·중계가 끝날 틈을 준다(IdP 는 200 ms 마다 헤드를 본다). 체인이 아주 느리면 5블록 쪽이 통과할 수 있다 — 스냅 창의 거울 상한 표시로 확인한다.
  - root 유효 창(20블록) 안이라 옛 root 는 그대로 받아들여진다 — 막는 것은 세션 counter 뿐이다.
  - RP 는 승인 창을 5분(`POPUP_TIMEOUT_MS`) 기다린다 — 멈춘 채 그보다 오래 두면 RP 가 창을 닫고 `timeout` 으로 끝난다.
  - 자동 테스트: `tests/test_cia_revoke_publish_after.mjs`(chain), `tests/test_mode3_browser.mjs` 의 "시연 Race (2)" 두 케이스(browser).

### 스냅 재설치

스냅 번들이 다시 빌드됐다(등록 확인 창이 uid·비밀번호 프롬프트 없이 확인 하나로 줄었고, 세션 폐기 동의 창에 허용 거래 수가 추가됐다) — **체크섬이 바뀌었으므로** MetaMask에 이미 설치된 스냅은 자동으로 갱신되지 않는다. `cd snap-mode3 && npm install && npm run build` 뒤, MetaMask에서 기존 스냅을 지우고 zk 스냅 페이지에서 다시 연결/설치한다(위 "MetaMask / 스냅 경로" 준비 절과 같다). 리셋 스크립트의 요약 줄도 이 안내를 찍는다.

**2026-11-05 — 중복 확인 제거.** 스냅 번들이 다시 바뀌었다: 등록·Google 등록(`register`·`prepareRegister`)·로그인 동의(`consentLogin`)·세션 폐기(`consentRevokeSession`)·salt 표시(`showSalt`)의 확인 창을 뺐고, `consentDisclosure` 는 RP 릴레이 출금(`{ relay:true }`)만 묻는다(남은 대화상자: 릴레이 출금 확인, 자기 폐기 비밀번호, 등록 초기화 확인). 같은 이유로 `cd snap-mode3 && npm run build` 뒤 MetaMask 에서 스냅을 지우고 다시 설치해야 한다. 함께 바뀐 로그인 흐름: 스냅 팝업 창이 IdP 로그인 페이지(`/login?return=1&auid=…`)로 갔다가 `/?authorize=1&idp_nonce=…&idp_code=…` 로 돌아온다 — 별도 인증 창·"IdP 인증 창 열기" 버튼·auid 손 입력이 없어졌다.

**2026-11-06 — 스냅 설치 창 반복 제거.** zk 스냅 페이지·팝업이 연결할 때마다 `wallet_requestSnaps` 를 불렀고, `local:` 스냅은 그 요청마다 MetaMask 가 재설치 창을 띄워 로그인·등록·재승인마다 "스냅 설치" 가 반복됐다. 이제 `wallet_getSnaps` 로 이미 설치·허용돼 있으면 요청하지 않는다(설치 창은 처음 한 번만). 그 대신 **번들이 바뀐 뒤에는 자동으로 다시 깔리지 않으므로** 스냅 설정 탭의 **"스냅 다시 설치"** 버튼(또는 MetaMask 에서 스냅 삭제 뒤 재연결)으로 명시적으로 갱신한다 — 등록 비밀·동의 기록은 그대로 남는다. (2026-11-14: 그 버튼은 "내 계정" 탭의 **"스냅 업데이트"** 가 됐다. "그대로 남는다" 는 0.5.x 에서 다시 확인하지 못했다 — 위 2026-11-14 "MetaMask 의존성 점검" 메모.)

### Google 로 등록·로그인·자기 폐기(스냅 모드, 2026-10-26)

- 켜짐이 기본이다: 스크립트가 IdP 에 `MODE3_OIDC_CLIENT_ID` 를 넘긴다(환경변수 → 없으면 이 VM `.env` 의 `GOOGLE_CLIENT_ID`, Mode 1 공유 ID — 값은 출력하지 않는다). 끄려면 `OIDC=0`. 환경변수가 미설정이고 `.env` 에서 `GOOGLE_CLIENT_ID` 를 얻은 경우(공유 ID 폴백)에는 스크립트가 값 없는 경고 줄을 출력한다(IdP 기동 경고는 이 경로에서 발동하지 않는다). 공유 ID 의 위험은 선행 스펙 §5 에서 다룬다.
- Google 콘솔의 승인된 JavaScript 오리진에 `http://localhost:5100` 이 있어야 한다. Google 버튼은 zk 스냅 페이지·팝업(localhost:5100)에만 뜬다 — IdP(사설 IP)의 `/account` 에서는 안 된다.
  - (2026-11-06) `/user` 의 "Google 계정으로 등록" 은 Google 로그인이 **스냅 팝업**(localhost:5100) 안에서 일어나므로 IdP 를 VM 주소(`192.168.226.10`)로 열어도 동작한다 — 스냅 오리진(health 의 `walletOrigin`)이 localhost 가 아니면 숨는다. 스냅은 꼭 `http://localhost:5100` 이어야 한다(`127.0.0.1` 은 Google 이 다른 오리진으로 본다). **같은 날 사용자 결정으로 이 버튼은 평소 화면에서 뺐다** — `/user?google=1` 로 열 때만 보인다(자동 테스트·수동 확인용). Google 로그인(RP 로그인 팝업의 Google 버튼)과 스냅의 Google 자기 폐기는 그대로다.
  - 반면 `/account`(Google 재로그인·Google 계정 자기 폐기)는 IdP 페이지 자체에 Google 버튼을 그리므로 IdP 를 `localhost` 로 열어야 한다. VM 데모에서 보여 주려면 발표 PC 에서 `ssh -L 4100:localhost:4100 zkd@192.168.226.10` 을 열어 둔 채 `http://localhost:4100/account` 로 간다. (2026-11-11 사용자 결정: `/user` 의 "Google 로 등록한 계정 관리" 링크는 뺐다 — `/account` 는 주소로만 연다.) 스냅에도 Google 자기 폐기가 있으므로 `/account` 는 기기를 잃은 경우에만 필요하다.
- 스냅이 바뀌었다(보류 등록 `prepareRegister`). `cd snap-mode3 && npm run build` 뒤 MetaMask 에서 스냅을 다시 설치하고 zk 스냅 페이지 "스냅 초기화".
- 수동 확인(실제 Google, 1회):
  1. IdP `/user` → "Google 로 등록" → 팝업의 스냅 확인 → 팝업의 Google 버튼 → `/user` 에 "Google 계정 등록됨 — uid …".
  2. RP 로그인 → 팝업의 Google 버튼(IdP 로그인 페이지 없음; 2026-11-05 부터 스냅 동의 창도 없음) → 로그인 성공 → 거래.
  3. zk 스냅 페이지 "계정 자기 폐기" → Google 버튼 → 폐기 요청됨 → 다음 RP 로그인 거절(account_disabled).
- 등록이 Google 단계에서 끊기면 다시 "Google 로 등록" 하면 된다 — 스냅이 같은 보류 비밀을 다시 쓴다. 버리려면 "스냅 초기화".
  IdP 등록은 됐는데 스냅 저장 전에 끊겼으면(팝업이 닫힘 등) 'Google 로 등록'을 다시 누르면 Google 로그인 없이 스냅 저장을 마저 한다.
- IdP 만 다시 띄워 래퍼를 켜거나 끈 경우 에이전트도 다시 띄운다 — 에이전트는 IdP 의 oidc 설정을 처음 받은 값으로 고정한다(받지 못한 경우만 다시 읽는다).

### RP 계정에 Google·네이버 로그인 연결 (2026-11-10, 스펙 `docs/superpowers/specs/2026-11-10-mode3-rp-social-logins-design.md`)

> **2026-11-11(사용자 결정, 스펙 개정 1) Google 은 zkIdP 래퍼**: RP 로그인 창의 "Google 계정으로 로그인" 을 누르면 스냅 팝업이 열리고, 팝업 안의 Google 버튼으로 받은 토큰으로 zkIdP 와 같은 발급·증명을 거쳐 PPID 세션이 된다(IdP 로그인 페이지로 가지 않는다). 미등록 스냅이면 첫 로그인이 Google 등록이다 — Google 버튼을 두 번(등록·발급) 누른다. Google 계정마다 별도 zkIdP 계정이라 아이디 계정과 PPID 가 다르고, 아이디 계정으로 등록된 스냅은 `snap_other_account` 로 멈춘다(바꾸려면 MetaMask 에서 스냅 재설치). 첫 등록은 기본 속성이고 속성 도구 기록·D19 속성 맞추기는 쓰지 않는다. **Google Cloud Console 의 승인된 JavaScript 원본에 `http://localhost:5100` 이 있어야 한다**(버튼이 스냅 팝업에 뜬다). 네이버 로그인과 내 계정의 Google·네이버 "연결" 은 아래 그대로 RP 직접이다.

11-09 의 "zkIdP 계정에 Google·네이버 연결" 은 걷어냈다(사용자 지적: 연결된 로그인은 RP 가 지원하는 기능). zkIdP 인증 창은 다시 아이디·비밀번호만 받는다.

- **모델**: RP(zkONE·zkTWO)마다 계정이 따로다. 계정 하나에 로그인 수단 세 칸 — zkIdP(PPID)·Google·네이버. 처음 쓰는 수단으로 로그인하면 그 칸만 채운 새 계정이 생긴다.
  나머지는 로그인한 뒤 상단 메뉴 **"내 계정"** 탭에서 연결·해제한다(마지막 수단은 해제할 수 없다). 다른 계정에 이미 붙은 수단은 연결을 거부한다(계정 병합 없음).
  zkONE 에서 연결한 것은 zkTWO 에 아무 영향이 없다.
- **로그인 창**: "zkIdP 로 로그인" 은 지금처럼 스냅 팝업. "Google 계정으로 로그인" 은 그 자리에 Google 버튼(GIS), "네이버로 로그인" 은 네이버를 다녀온다 — 둘 다 스냅을 거치지 않는다.
  (RP 에 Google 설정이 없고 IdP 가 Google 래퍼를 켰으면 Google 버튼은 예전 래퍼 로그인 — web 모드가 쓴다.)
- **자산**: KRW · ETH(내 계정 = PPID 스마트 계정, zkIdP 로 연결돼 있을 때) · ETH(서비스 보관). Google·네이버 세션에서 산 ETH 는 **서비스가 키를 보관하는 체인 주소**로 들어온다(2026-11-25, 그전에는 장부 숫자였고 출금은 RP 릴레이어가
  자기 돈으로 보냈다). 보내면 `from` 이 그 주소이고 가스도 그 잔고에서 나간다. 계정·KRW·시드 지문은 `mode3_rp_accounts.json`(version 2)에, 시드는 `mode3_rp_custody_seed.json`(0600, 커밋 금지)에 남는다 — 두 파일은 **함께** 옮긴다(지문이 맞지 않으면 서비스가 뜨지 않는다).
  한계(스펙 `2026-11-25-mode3-rp-custody-address-design.md` §3): **시드 파일 하나가 그 서비스 보관 계정 전부의 키다** — 서버가 털리면 전부 잃고, 서비스는 사용자 동의 없이 돈을 옮길 수 있다(일반 OIDC 쪽의 의도된 대비). 주소와 거래 내역은 체인에 공개된다. 한 계정에 zk 와 Google 이 함께 연결돼도 두 주소는 따로다.
- **zk 를 거치지 않는 지점(데모 대비)**: zkIdP 자격증명을 폐기해도 Google·네이버 로그인은 된다(PPID 계정 출금만 막힌다) · zkTWO 의 국가·나이 요구는 소셜 로그인에 적용되지 않는다 ·
  두 RP 가 같은 Google 클라이언트·네이버 앱을 쓰면 sub 이 같아 두 RP 가 같은 사람임을 안다(zkIdP 는 RP 마다 다른 PPID) · 서비스 보관 주소는 수탁이다(키를 서비스가 쥔다) · localhost 에서 쿠키는 포트로 격리되지 않는다(이름만 다르다 — `zkone.sid`·`zktwo.sid`·`cia.sid`).
  zkIdP 로 로그인해 생긴 쿠키 세션은 그 zkIdP 세션(r_s)과 함께 끝난다(폐기·로그아웃).
- **주소(분리 데모, snap 모드)**: 브라우저는 zkONE `http://localhost:3100`, zkTWO `http://localhost:3101`, IdP `http://localhost:4100` 으로 연다 — `demo_split_start.sh` 가 이 VM 에 SSH 터널 셋을 연다
  (`SPLIT_RP_TUNNEL`·`SPLIT_IDP_TUNNEL`, 0 이면 VM 주소). RP 공개 주소가 바뀌면 RP 가 스스로 새로 등록한다 — IdP 관리자 페이지에서 다시 승인한다.
- **설정(사용자)**:
  - Google 콘솔 승인된 JavaScript 원본에 `http://localhost:3100`·`http://localhost:3101`(그리고 기존 `http://localhost:4100`·`http://localhost:5100`). 클라이언트 ID 는 IdP 래퍼와 같은 값을 RP 에도 준다.
  - 네이버 개발자센터 애플리케이션 Callback URL 에 `http://localhost:3100/api/rp/naver/callback`·`http://localhost:3101/api/rp/naver/callback`. Client ID·Secret 은 환경변수 또는 이 VM `.env` 의
    `MODE3_NAVER_CLIENT_ID`·`MODE3_NAVER_CLIENT_SECRET` — 스크립트가 **RP `role.env` 에만** `MODE3_RP_NAVER_*` 로 옮긴다(출력은 on/off 만).
  - RP env: `MODE3_RP_GOOGLE_CLIENT_ID`, `MODE3_RP_NAVER_CLIENT_ID`·`_SECRET`·`_REDIRECT_URI`(기본 `${MODE3_RP_PUBLIC_ORIGIN}/api/rp/naver/callback`), `MODE3_RP_SESSION_SECRET`(없으면 기동마다 무작위 — 재기동하면 다시 로그인).
- **시연 순서**: zkONE 에서 zkIdP 로 로그인 → 내 계정 → Google 연결 → 로그아웃 → Google 로 로그인(같은 계정·같은 잔고) → 네이버 연결 → zkTWO 에서 Google 로 로그인(새 계정 — RP 마다 따로).
- **미확인(실제 네이버)**: Callback 에 `http://localhost` 가 허용되는지, 토큰 교환에 `client_secret` 과 PKCE `code_verifier` 를 함께 보내도 되는지, 앱 하나에 Callback 을 여러 개 등록할 수 있는지 —
  자동 테스트는 네이버 흉내 발급자로만 돌렸다.

### 한계

- **에이전트(`file`) 모드에는 Google(OIDC 래퍼) 등록이 없다**(`/wallet/register` 가 `not_snap_mode` 로 거절) — 스냅 모드는 위 절, web 모드는 아래 "Google 로 등록·자기 폐기" 절.
- **전파 지연**: 거울이 `(pk_i, c)` 를 받기 전까지는 폐기한 세션키의 거래가 통과할 수 있다(Race (2), 채굴 순서) — 타 사용자의 폐기·등록이 내 거래를 튕기는 쪽(Race (1))은 root 유효 창으로 없앴다(위 절).
- **인증 창은 스냅이 열지만 피싱될 수 있다** — 악의적 페이지가 같은 `/login` URL을 새 창으로 열어 비밀번호를 입력하게 유도할 수 있다. 코드만으로는 발급이 되지 않으므로(등록 비밀·서명이 따로 필요하다) 그 1회 발급 시도는 막히지만, 빼낸 **uid·비밀번호 자체**로는 계정 자기 폐기(`/cia/account/self_revoke`)나 코드 재발급까지 할 수 있어 영향이 1회 발급 시도에 그치지 않는다 — 검증되지 않은 우려이며 별도 완화는 아직 없다.
- 분리 구성(IdP가 `192.168.226.10`처럼 사설 IP)에서는 Google 버튼이 뜨지 않는다(기존 한계, "Google로 등록" 절과 같다). 2026-11-09 부터 분리 데모는 IdP 를 `localhost:4100` 터널로 연다(위 "Google·네이버 로그인 연결" 절).
- **이 절의 시연 순서는 컨트롤러의 E2E 실행으로 아직 확인되지 않았다**(이 작업은 리셋·시연을 직접 돌리지 않는다) — 실제로 돌려 본 뒤 다른 점이 있으면 이 절을 고친다.

## 브라우저 전용 사용자 페이지 (web 모드, 2026-10-15)

설계 `docs/superpowers/specs/2026-10-15-mode3-browser-user-page-design.md`, 구현 계획
`docs/superpowers/plans/2026-10-15-mode3-browser-user-page.md`(스펙과 다른 결정은 그 계획의 "스펙 대비 결정 R1~R12" 가 우선한다).
스냅·Node 에이전트 설치 없이 **브라우저만**으로 사용자 쪽(등록·로그인 팝업·재검증·세션 요청·트랜잭션·선택 공개·세션 폐기)을 돌리는
세 번째 경로다 — 비밀은 이 브라우저의 IndexedDB 에 비밀번호로 암호화해 두고, 가스는 RP 의 릴레이가 댄다. 회로·토큰·컨트랙트·IdP
라우트의 의미는 `file`·`snap` 모드와 같다.

### 구성

스냅 자리에 에이전트(`mode3_wallet_agent.js`) 대신 정적 서버 `node mode3_user_static.js` 를 같은 포트(:5100)에 띄운다 — 포트가
같아 둘을 동시에 띄울 수 없다. env 이름은 에이전트와 같다: `MODE3_CIA_URL`, `MODE3_RP_ORIGIN`, `CIA_RPC_URL`,
`MODE3_REV_CHAIN_RPC`, `CIA_LOG_ADDRESS`, `MODE3_MIRROR_ADDRESS`, `MODE3_TTL_BLOCKS`, `MODE3_HEIGHT_GRID`, 선택
`MODE3_PK_CIA_X`/`MODE3_PK_CIA_Y`, `MODE3_RELAY_PATH`(web 모드 전용 — 에이전트는 읽지 않는다).

정적 서버의 라우트:

| 경로 | CORS | 설명 |
|---|---|---|
| `GET /` | — | `mode3/user/index.html` |
| `GET /dist/*` | — | `npm run user:build` 산출물(esbuild 번들, 커밋하지 않음) |
| `GET /common/*` | — | `mode3/common/`(strings.js 등) |
| `GET /zk/:name` | — | 회로 산출물 6개(`pi_cred`·`pi_idp` 의 wasm·zkey·vkey) — `Cache-Control: immutable` |
| `GET /user/config` | 같은 오리진만 | 페이지 부팅 설정(walletOrigin·ciaUrl·rpcUrl·chainId·logAddress·mirrorAddress·rpOrigins 등) |
| `GET /wallet/config` | RP 오리진 | `{ secrets: 'web', snapId: null, walletOrigin, rpcUrl, chainId }` — 비밀 없음 |
| `GET /mode3/health` | RP·IdP 오리진 | 존재 신호(등록·자격증명·세션 수 등 6개) — 위 "상태 패널" 절과 같은 형식 |
| `POST /wallet/presence` | 같은 오리진만 | 사용자 페이지가 `health` 에 실릴 불리언 2개·정수 4개를 알린다(재시작하면 초깃값) |

**COOP/COEP 헤더를 내지 않는다**(R1) — `same-origin`/`require-corp` 는 RP 가 연 팝업의 `window.opener` 를 끊어 아래 팝업
프로토콜이 깨진다. snarkjs·ffjavascript 의 브라우저 빌드는 `SharedArrayBuffer` 없이도 워커로 멀티스레드가 된다.

IdP(`cia.js`)는 사용자 오리진(`MODE3_WALLET_AGENT_ORIGIN`, 기본 `http://127.0.0.1:5100`)에만 CORS 를 연다 —
`POST`+`OPTIONS` `/cia/register`·`/cia/issue`·`/cia/slot`·`/cia/revoke`·`/cia/account/self_revoke`, `GET`
`/cia/public_keys`·`/cia/attr_schema`. 관리자 헤더가 필요한 라우트·관리자 전용 라우트는 CORS 가 없다(그대로).

RP(`mode3_rp.js`)는 사용자 오리진에만 `POST /api/mode3/relay`·`GET /api/mode3/relay/:txHash` 를 연다 — 아래 "릴레이" 절.

### 기동 순서

> **한 번에(2026-10-16):** `bash scripts/demo_web_reset.sh` — 전부 내림 → Mode 3 상태 파일 백업 → hardhat 새로 → 로그·거울 배포 → 번들 빌드 → IdP·사용자 페이지·zkONE·zkTWO 를 **localhost 오리진**으로 기동. RP 는 승인 대기로 두고(`AUTO_APPROVE=1` 이면 자동 승인), 로그는 `/tmp/mode3-demo/`. `TWO_CHAINS=1` 이면 아래 "등록부 체인을 별도 노드로" 구성(캐노니컬 로그 :8546 chainId 31338, 거울 :8545)으로 띄운다. 브라우저도 localhost 주소로 열고, IdP 를 초기화했으면 사용자 페이지의 "모두 지우기"로 등록을 맞춘다.
> **관리자 비밀번호(2026-11-05, 사용자 요청):** 관리자 페이지는 비밀번호 화면을 먼저 보인다. IdP `/admin` 은 `CIA_ADMIN_SECRET`(두 스크립트의 기본값 `idp`), RP `/admin` 은 `MODE3_RP_ADMIN_SECRET`(없으면 RP 이름 소문자 — zkONE `zkone`, zkTWO `zktwo`). RP 의 로그인 기록·거래 기록·개봉 요청/조회 API 는 `X-RP-Admin-Secret` 헤더가 없으면 401 이다(세션 목록 `GET /api/mode3/sessions` 는 고객 페이지가 쓰므로 그대로 열려 있다). 맞은 비밀번호는 그 탭의 sessionStorage 에만 남아 탭을 닫으면 다시 묻는다. `ADMIN_OPEN=1` 로 띄우면 IdP 관리자만 예전처럼 비밀번호 없이 열린다.
>
> **데모 설정(2026-10-21):** 두 스크립트(`demo_web_reset.sh`·`demo_split_start.sh`)는 데모 편의로 다음을 기본으로 켠다 — 모두 **데모 전용**이며 코드 기본값은 꺼짐이다. ① `CIA_ADMIN_OPEN=1`: IdP 관리자 경로가 시크릿을 묻지 않는다 — **2026-11-05 부터 기본은 끔(`ADMIN_OPEN=1` 로 켬)**, 위 관리자 비밀번호 참고. 2026-11-03 리뷰 뒤: 목록 GET 은 그대로 열려 있지만 상태를 바꾸는 POST 는 `X-CIA-Admin-Secret` 헤더가(자리표시 `open` 이라도) 있어야 한다 — 교차 사이트 폼으로 승인·게시가 눌리지 않게(관리자 페이지·데모 스크립트는 이미 헤더를 보낸다). ② `MODE3_HEIGHT_GRID=5`: 만료(max_height) 올림 단위(`HEIGHT_GRID=100` 으로 원래대로). ③ `MODE3_DEMO_GENERATION=<실행 시각>`: 사용자 페이지가 기억한 세대와 다르면 브라우저의 옛 등록·세션을 스스로 지운다(리셋마다 "모두 지우기"를 누르지 않게; 이 설정 이전에 등록한 브라우저만 처음 한 번 수동). ④ zkTWO 에 `MODE3_REQUIRE_DISCLOSURE=1`: 로그인 때 국가 집합·나이 술어를 서버가 요구한다(없으면 `predicate_unmet`) — zkONE 은 누구나. 2026-11-03 리뷰 뒤: **재검증에도** 같은 요구를 적용한다. 스냅 에이전트는 로그인 때의 술어를 재검증 π 에 다시 싣으므로 속성이 그대로면 통과하고, 바뀌었으면 `predicate_unmet` 으로 세션이 끝나 다시 로그인해야 한다(web 모드 코어는 술어 없이 재검증하므로 zkTWO 재검증이 실패한다 — web 모드는 일시 중지 상태). 그 밖에 RP 관리자 페이지의 거래 기록(`GET /api/mode3/txs`, 메모리만)·거래 해시 복사 버튼, RP 페이지의 "입금·구매(시연)"(옛 "출금 신청"→"현재 잔액 확인" 자리 — `body:'balance'` 세션 요청에 KRW 장부와 세션 계정의 실제 ETH 잔액을 돌려준다; 2026-11-05 B안, 위 S3′), 사용자 페이지 세션 폐기 → RP 로그아웃 알림, RP 가 모르는 세션의 로그아웃도 묘비(사용자 페이지가 지운다).
> **로컬 Blockscout — 리셋 대상과 컨트랙트 자동 검증(2026-11-18, 분리 데모):** `demo_split_start.sh` 는 체인을 새로 만들 때 로컬 Blockscout(`.local/blockscout`, `http://127.0.0.1:4000`, 응용 체인 색인)의 색인도 비우고 다시 띄운다. 초기화는 compose 프로젝트 **`zkid-blockscout`** 에 건다(`BLOCKSCOUT_PROJECT=이름` 으로 바꾼다 — 이름 없이 부르던 때는 디렉터리 이름의 다른 스택에 걸려 화면의 색인이 옛 체인 그대로였다). `BLOCKSCOUT_RESET=0` 이면 건너뛴다. 이어서 감시자 `scripts/blockscout_verify_watch.mjs` 를 띄운다 — 응용 체인을 0번 블록부터 따라가며 올라오는 컨트랙트(`Mode3Mirror`·`PiCredVerifier`·`Mode3WalletFactory`·`AttrGate`, 그리고 계정마다 팩토리가 만드는 `Mode3Wallet`)를 런타임 코드로 판별해 Blockscout 에 소스 검증(표준 입력 JSON = `artifacts/build-info`)으로 올린다. 서비스(VM)·에이전트가 실행 중에 배포하는 것도 체인에서 잡는다. `BLOCKSCOUT_VERIFY=0` 이면 띄우지 않고, 로그는 `/tmp/mode3-split/blockscout_verify.log`(한 줄 형식 `verify <이름> <주소> ok|submitted|skip(<이유>)|WARN(<이유>)` — `ok` 는 Blockscout 가 검증됨으로 표시한 것을 본 뒤에만 찍는다), `stop` 이 pid 파일(`blockscout_verify.pid`)로 함께 내린다. 로컬 `artifacts/` 가 배포된 코드와 다르면(VM 에 `SYNC=1` 을 안 했을 때) `skip(no_match)` 로 끝난다. verifier 컨테이너는 처음 검증 때 solc 0.8.24 를 `binaries.soliditylang.org` 에서 받는다(인터넷 필요) — 받아 둘 폴더(`SMART_CONTRACT_VERIFIER__SOLIDITY__COMPILERS_DIR`)는 컨테이너 사용자가 쓸 수 있어야 한다(`.local/blockscout/compose.yml` 은 저장소 밖 파일이다: root 소유 볼륨 `/compilers` 였을 때 검증이 `internal error` 로 실패해 `/tmp/solidity-compilers` 로 바꿨다). 한 머신 데모(`demo_web_reset.sh`)에는 이 단계가 없다.
> **폐기(RCL) 체인의 Blockscout(2026-11-25):** `http://127.0.0.1:4001` 이 폐기 체인(:8548, chainId 31340)을 색인한다 — 응용 체인 것(:4000)과 동시에 뜨고 컨테이너·볼륨·네트워크가 따로다(compose 프로젝트 `zkid-blockscout-rcl`, 메모리 약 0.7GB). 설정은 `.local/blockscout/compose.yml` 에 `scripts/blockscout_rcl.compose.yml` 을 덮어 쓴다. `demo_split_start.sh` 가 체인을 새로 만들 때 함께 초기화한다(`BLOCKSCOUT_RCL=0` 이면 안 함). 따로 부를 때는 `bash scripts/blockscout_rcl.sh up|reset|down|status`. 다른 스택과 볼륨 이름을 나눠 쓰게 되면 아무것도 지우지 않고 멈춘다. 캐노니컬 로그 `Mode3Log` 는 같은 감시자를 하나 더 띄워 소스 검증한다(`BLOCKSCOUT_VERIFY=0` 이면 안 함, 로그 `blockscout_verify_rcl.log`).
> **스냅 모드 한 번에(2026-10-22):** `bash scripts/demo_snap_reset.sh`(한 머신) / `bash scripts/demo_split_snap_reset.sh`(VM 분리 — 스냅 에이전트 :5100 은 스냅이 허용하는 오리진이라 한 머신 스냅 데모와 동시에 못 띄운다; web 분리 리셋은 `demo_split_reset.sh`) — 같은 순서로 스냅 자리에 에이전트(`MODE3_WALLET_SECRETS=snap`)와 스냅 서버(:8082)를 띄운다(`WALLET_MODE=snap` 의 demo_web_reset.sh). 브라우저에는 MetaMask Flask 가 필요하고, 리셋 뒤 MetaMask 안의 옛 등록은 zk 스냅 페이지의 "스냅 초기화" 로 지운다(데모 세대 자동 정리는 web 모드 전용).
> **복구 코드(2026-10-21, web 모드):** 등록 비밀 s_u 는 32바이트 시드에서 유도된다(`registrationSecretsFromSeed`, lib/mode3_wallet.js). 사용자 페이지 보관 상태 카드의 "복구 코드 보기"가 `zkd1.`+base64url(시드)를 보여 주고(어디에도 보내지 않는다), "복구 코드로 복구"는 uid + 코드로 비밀을 되살린 뒤 IdP 의 슬롯 되찾기(`POST /cia/slot`, π_IdP 인증)로 계정·비밀을 확인하고 등록 상태를 다시 만든다 — 같은 uid·s_u 라 모든 RP 의 PPID 가 그대로다(다음 로그인이 새 C_u). 시드 없는 옛 등록은 `zkd0.`+base64url(s_u‖32바이트 — 옛 sk_u 자리. 2026-11-13 부터 읽을 때 무시하고 쓸 때 0). Google(래퍼) 계정 복구는 아직 범위 밖(uid 를 토큰에서 얻어야 한다). 페이지는 기동 때 `navigator.storage.persist()` 도 요청한다(iOS 7일 삭제·Chrome 용량 정리 완화).
> **참고(2026-10-22, `snap`·`file` 모드):** 사용자·RP 운영자의 입구가 IdP 페이지(`/user`·`/rp`)로 옮겨 가고 세션 폐기에 허용 거래 수(카운터)가 붙었다 — **web 모드(이 절)는 아직 그대로다.** 위 "MetaMask / 스냅 경로" 절 뒤의 "IdP 페이지·폐기 상한" 절 참고.

```
npx hardhat node                       # 이미 떠 있으면 생략
node cia.js                            # :4100
npm run user:build                     # mode3/user/dist 번들(esbuild) — 소스를 바꿀 때마다 다시
node mode3_user_static.js              # :5100 (npm run user:static 도 같다) — 에이전트 대신
node mode3_rp.js                       # :3100
```

### 금고(비밀 보관)

등록할 때 **이 브라우저용 금고 비밀번호**를 정한다(8자 이상 권장). 비밀번호 → PBKDF2(SHA-256, 310,000회, salt 16바이트) →
AES-GCM-256 키이고, 이 키로 비밀(`s_u`·`blind_u`·세션 개인키)만 암호문으로 묶는다 — 그 밖의 등록·속성·세션 정보는
평문으로 IndexedDB(`mode3-user`)에 있다. 잠금 해제 키는 추출 불가(`extractable:false`) `CryptoKey` 로 IndexedDB 에 두고
30분(`UNLOCK_TTL_MS`) 뒤 자동으로 잠기며, "잠그기" 버튼으로 바로 잠글 수도 있다. 팝업과 메인 탭이 이 잠금 상태를 공유한다(R3).

- **비밀번호를 잊으면 복구할 수 없다.** IdP 에는 uid 가 그대로 남아 있어 재등록이 409 로 막힌다 — "하지 말 것 / 재시연" 의
  재시연 세트가 유일한 출구다.
- 기존 금고가 있는 상태에서 등록을 다시 시도하면, 넣은 비밀번호가 기존 금고 비밀번호와 다르면 `bad_password` 로 막힌다.
- **보안 메모(R3)**: 비밀 보관의 경계가 스냅(확장 샌드박스)에서 페이지(IndexedDB)로 내려온다 — XSS 한 건이면 비밀이
  유출되고, 이 사이트의 데이터를 지우면 비밀도 함께 사라지며, 해제돼 있는 동안의 키는 같은 오리진의 어떤 스크립트도 쓸 수
  있다. 아래 "한계" 절 참고.

### 팝업 프로토콜 (`?authorize=1`)

사용자 페이지를 `?authorize=1` 로 열면 준비되는 즉시 `window.opener` 에 `{ type: 'mode3-authorize-ready' }` 를 보낸다(스펙
§4.2). RP 페이지는 이 신호를 받은 뒤 아래 5종 중 하나를 `postMessage` 로 보내고, 팝업은 `${요청 type}-result` 로 답한다.
팝업은 **`window.opener` 가 보낸 메시지만** 받는다.

| 요청 `type` | 화면 | 응답 요지 |
|---|---|---|
| `mode3-config` | 없음 | RP 오리진만 실린 공개 설정 — **`uid` 를 싣지 않는다**(R5) |
| `mode3-precheck` | 없음 | 인증서·팩토리 검증(동의 창 전) |
| `mode3-authorize` | 승인·거절 버튼 | `reauth:true` 가 오면 승인 창 없이 세션·인증서만 확인하고 `{ ok:true, reauth:true }`(R12) |
| `mode3-revalidate` | 캐시 히트면 화면 없음 | `skipSync:true` 면 저장된 증명 캐시를 그대로 재제출 |
| `mode3-request` | 승인 버튼 | 세션 서명 |

`ev.origin` 이 요청에 적힌(인증서의) 오리진과 다르면 `origin_mismatch`, 내 세션이 아닌 RP 가 요청하면 `no_session` 으로
거절한다.

### 릴레이 (`POST /api/mode3/relay`)

사용자 페이지는 `Mode3Wallet.execute` calldata 를 만들기만 하고, RP 의 릴레이어 계정이 가스를 내고 대신 보낸다
(`{ to, data }`, `value` 는 0 으로 고정). 검사 순서:

1. 활성 — IdP 승인·팩토리 배포 전이면 503 `relay_inactive`
2. 본문 형식 — `value≠0`·주소/hex 형식 아님 → 400 `relay_bad_calldata`(`detail: 'value'|'format'`)
3. `execute` 선택자·공개 입력 개수 → 400 `relay_bad_calldata`(`detail: 'selector'`). 2026-12-20(9부): `pub[1]`(`arid`)은 대조하지 않는다 — 다르면 계정이 `WrongWallet` 으로 거절한다
4. `to === factory.computeAddress(pub[0])`(`pub[0]` 이 PPID — 보낸 쪽 계정) 가 아니면: `to` 가 이 팩토리가 배포한 다른 계정(코드가 있고 `computeAddress(to.ppid()) === to`)일 때만 남의 계정 갈래로 이어 가고(2026-12-21 사용자 결정 ③ — 아래 7), 그 밖(일반 주소·다른 컨트랙트·미배포 주소)은 거래 없이 400 `relay_bad_target`
5. 보낸 쪽 계정(`computeAddress(pub[0])`)으로 분당 `MODE3_RELAY_RATE`(기본 10) 초과면 429 `relay_rate_limited` — 거절될 거래도 한 칸을 쓴다. 남의 계정으로 보낸 거래도 보낸 쪽의 자리를 쓴다(받는 계정의 자리를 깎지 않는다)
6. (남의 계정 갈래가 아니고) 그 주소에 코드가 없으면 릴레이어가 `factory.deploy(ppid)` 를 먼저 보낸다(이 서비스에 로그인한 적 없는 세션 키면 증명이 맞을 때만 — 틀리면 배포 없이 400 `relay_unknown_session`)
7. `estimateGas` 가 되돌려지면(2026-12-20 9부): 로그인한 적 있는 (PPID, pk_i) 면 그 거래를 한도 max(실행 가스 `MODE3_RELAY_REJECT_GAS`(기본 600,000) + 표준 기본 가스, EIP-7623 바닥값)로 그대로 보내 계정이 거절한다(그 한도가 중계 상한을 넘으면 거래 없이 400 `relay_gas` — 판정 N1) —
   `{ ok: true, txHash, rejected: <되돌림 이름> }`. 로그인한 적 없으면 400 `relay_unknown_session`(`detail` 은 이름), 표시 없는 `StaleRegistryRoot` 는 400 `relay_gas`(정직한 경합), 되돌림이 아닌 추정 실패도 400 `relay_gas`.
   되돌려지지 않았는데 추정 가스가 `MODE3_RELAY_GAS_CAP`(기본 1,200,000)을 넘으면 400 `relay_gas`.
   남의 계정 갈래(2026-12-21 결정 ③): 받는 계정도 보낸 쪽 계정도 배포하지 않고, 추정이 되돌려질 때만 위와 같은 거절 거래로 보낸다(받는 계정이 거절한다 — 잰 이름: 보낸 쪽의 nonce 를 실은 본문은 `NonceMismatch`, nonce 가 맞고 서명이 보낸 쪽 계정에 묶였으면 `BadSignature`, 받는 계정에 묶인 서명이면 `WrongWallet`). 되돌려지지 않으면 남의 계정에서 실행될 거래라 보내지 않고 400 `relay_bad_target`(자리를 돌려준다). 관리자 거래 목록의 계정·PPID 는 보낸 쪽이고, 실제로 보낸 계정은 `sentTo` 에 있다
8. 전송 → `{ txHash, deployed, deployTxHash }`. 진행 상태는 `GET /api/mode3/relay/:txHash` 로 본다. 같은 본문이 보내는 중에 겹쳐 오면 하나만 보내고 같은 답을 돌려준다.

CORS 는 사용자 오리진만 연다.

### 한계

- **비밀 격리가 스냅(확장 샌드박스)에서 페이지(IndexedDB)로 내려간다.** XSS 한 건이면 비밀이 유출되고, 이 사이트의 데이터를
  지우면(사용자가 지우든, 브라우저가 지우든) 비밀도 함께 사라지며, 해제 중인 키는 같은 오리진 스크립트가 쓸 수 있다.
- **릴레이가 검열할 수 있다.** RP 가 `/api/mode3/relay` 요청을 거부하거나 지연시킬 수 있고, 사용자 페이지로서는 그것을
  강제할 방법이 없다.
- **릴레이가 증명을 검증하기 전에 계정을 배포한다.** 위 6번(배포)이 7번(가스 추정 — 여기서 컨트랙트가 증명·서명을 본다)보다
  앞이라, PPID 를 바꿔 보내면 매번 다른 `to` 가 나와 5번의 속도 제한을 우회하면서 릴레이어에게 배포 가스를 떠안길 수 있다.
  데모에서는 세 서버가 `127.0.0.1` 에 묶여 있고 hardhat 가스라 무해하지만, 실제 네트워크라면 치명적이다. 후속: 배포 전
  오프체인 Groth16 검증, 또는 배포 자체에 전역 한도.
  (2026-12-20 덧말: 2026-10-26 리뷰 E2 뒤로 이 줄은 맞지 않는다 — 로그인한 적 없는 세션 키가 미배포 계정에 보내면 6번이 배포 전에 증명을 오프체인으로 확인해, 틀리면 배포 없이 `relay_unknown_session` 이다(9부 전에는 `relay_bad_proof`). 남은 것: 맞는 증명 + 로그인한 적 없는 키 + 거절될 거래는 배포 하나를 쓴다.)
- **web 모드는 팩토리·검증자 참조 코드 대조(`verifyReferenceCode`)를 생략한다** — `file`/`snap` 모드의 `bad_factory`
  (`detail: factory_code_mismatch`/`verifier_code_mismatch`)에 해당하는 검사가 없다.
- **web 모드는 발급 코드 정책(`CIA_ISSUE_AUTH=code`)을 쓰지 않는다** — web 코어(사용자 페이지·`mode3_user_static.js`)는
  1회용 인증 코드(`auth_code`)를 보내지 않으므로, `ISSUE_AUTH=code`로 켜면 `/cia/issue` 로그인이 막힌다(두 리셋 스크립트
  모두 기본값을 `WALLET_MODE`에 따라 고른다 — `snap`은 `code`, `web`은 `key`, 2026-10-23).
- `auid_s`·`arid_s` 의 calldata 노출은 2026-12-25 에 닫았다 — 거래에는 거래 증명 `pi_tx` 가 실리고 그 공개 입력에 두 값이 없다("수용한 한계"의 "설계 노출" 항목). web 모드는 첫 거래 준비 때 그 증명을 만든다.
- **두 탭을 동시에 열면** read-modify-write 경쟁으로 한쪽의 쓰기가 유실될 수 있다.
- **증명 캐시는 세션당 1개**다 — 선택 공개 조건이 있는 트랜잭션을 보낸 뒤 재검증은 기본 π(조건 없는 증명)로 되돌아간다.

### 다른 기계에서 web 모드로

위 "다른 기계에 설치" 절의 `build/mode3/` 묶음(`scripts/pack_mode3_build.sh`)과 `npm install` 에 더해 `npm run user:build`
한 번이 필요하다(esbuild devDependency). 브라우저는 최신 Chrome·Edge·Firefox 면 된다 — 스냅·MetaMask 는 필요 없다.
회로 산출물은 Cache API(`mode3-zk-v1`)에 캐시되므로, `build/mode3` 를 다시 만들었다면 사용자 페이지의 "모두 지우기" 버튼이나
브라우저의 이 사이트 데이터 삭제로 캐시를 비운 뒤 새로고침한다. (페이지는 `/zk/*` 를 `cache: 'no-store'` 로 받아 브라우저 HTTP
캐시를 우회하므로, Cache API 만 비우면 된다)

### Google 로 등록·자기 폐기 (OIDC 래퍼, 2026-10-16)

설계 `docs/superpowers/specs/2026-10-16-mode3-oidc-wrapper-design.md`. web 모드(사용자 페이지) 전용이다 — 스냅·에이전트(file)
모드에는 없다.

IdP(`cia.js`)가 Google ID 토큰을 **체인 밖에서** `jose` 로 검증해(RS256, `iss`·`aud`·`exp` — 모르는 `kid` 는 JWKS 를 다시 받아본
뒤에도 없으면 무효로 본다) `uid = SHA-256("<provider>|<sub>") mod 2^250`(`provider` 는 설정값, 기본 `google`)으로 계정을
만든다. 회로·PS 토큰·로그인·폐기 트리는 바뀌지 않는다. 등록 nonce 는 `"reg:" + SHA-256(tag)` — `tag = Poseidon(T_TAG, s_u, Poseidon(D_CTX_REG, n))`(2026-11-13 부터; 전에는 `pk_u` 의 해시. auid 는 넣지 않는다 —
토큰 발급 전에는 알 수 없고, 등록용 π_IdP 가 uid·auid 와 같은 `s_u` 를 강제한다), 발급 nonce 는 `"issue:" + SHA-256(tag)`(ctx 에 `arid_s`·`chainid`·`allowAgent`·지갑 난수 `n`), 자기 폐기 nonce 는 `"revoke:" + 32바이트 hex` 다. Google
토큰은 등록·자기 폐기 요청에만 쓰고 저장·로그하지 않는다. IdP 는 토큰을 받는 순간 Google 계정과 uid 를 연결할 수 있다 —
데모 계정의 uid·비밀번호와 같은 신뢰 수준이다.

**준비**: Google 콘솔의 Mode 1 OAuth 클라이언트에 승인된 JavaScript 원본으로 `http://localhost:5100`·`http://localhost:4100`
을 추가한다(리다이렉트 URI 는 필요 없다 — Google 은 `127.0.0.1` 원본을 받지 않는다). env: IdP `MODE3_OIDC_CLIENT_ID`(없으면
`GOOGLE_CLIENT_ID`; 둘 다 없거나 빈 문자열이면 꺼짐 — Google 행이 숨고 데모 계정만 된다), 선택 `MODE3_OIDC_ISSUER`(기본
`https://accounts.google.com`)·`MODE3_OIDC_JWKS_URL`(기본 `https://www.googleapis.com/oauth2/v3/certs`)·
`MODE3_OIDC_PROVIDER`(기본 `google`). **Mode 3 전용 OAuth 클라이언트를 따로 만들어(같은 두 원본) `MODE3_OIDC_CLIENT_ID` 로
지정하기를 권한다** — `GOOGLE_CLIENT_ID` 폴백으로 Mode 1 클라이언트를 함께 쓰면 Mode 1 `server.js` 의 `/login?custom_nonce=` 가
고른 nonce 로 같은 `aud` 의 토큰을 받게 해 주므로, 그 토큰을 얻은 사람이 남의 Google 신원을 자기 키로 등록(`reg:`)하거나 되돌릴
수 없게 폐기(`revoke:`)할 수 있다(스펙 §5 "클라이언트 ID 공유 위험"). 폴백으로 켜지면 IdP 가 기동 때
`[cia] 경고: OIDC 래퍼가 Mode 1 의 클라이언트 ID(GOOGLE_CLIENT_ID)를 함께 쓴다 …` 를 남긴다. **사용자 오리진을 localhost 로 통일**한다: 정적 서버
`MODE3_WALLET_PUBLIC_ORIGIN=http://localhost:5100`, IdP·RP 의 `MODE3_WALLET_AGENT_ORIGIN=http://localhost:5100`; 브라우저도
사용자 페이지를 `http://localhost:5100/`, 계정 페이지를 `http://localhost:4100/account` 로 연다. IdP 의
`public_keys.oidc.enabled` 이고 hostname 이 `localhost` 일 때만 사용자 페이지에 "또는 Google 계정으로 등록:" 행(GIS 버튼)이
보인다. `127.0.0.1` 로 열면 IdP CORS 가 설정된 오리진에만 열려 있어 `oidc` 설정을 읽지 못하고, `walletOrigin` 이 localhost 로
설정돼 있으면 "Google 로그인은 http://localhost 주소에서만 됩니다 — http://localhost:5100/ 로 여세요" 안내만 보인다(Google
등록 행은 뜨지 않는다).

**켜고 끄기**: (1) RP(`mode3_rp.js`)는 IdP `/cia/public_keys` 의 `oidc` 를 기동 때 한 번만 읽는다(pk_CIA TOFU 와 같은 응답) —
IdP 에서 Google 을 켜거나 끈 뒤에는 RP 도 재시작해야 모달의 Google 버튼이 따라온다. (2) RP 에 `MODE3_PK_CIA_X/Y` 를 env 로
고정하면 그 조회를 건너뛰므로 `rp_info.oidc.enabled=false` 다 — Google 버튼은 꺼진 채로 남는다. (3) `.env` 에 (Mode 1 용)
`GOOGLE_CLIENT_ID` 가 있으면 라이브 IdP 는 **다음 재시작 때 Google 을 자동으로 켠다**(위 경고도 찍힌다). 켜지 않으려면 기동 env
에 `GOOGLE_CLIENT_ID=`(빈 값)을 준다 — dotenv 는 이미 있는 키를 덮지 않는다(격리 테스트 하네스가 쓰는 방법).

**수동 체크리스트**(스펙 §6): 사용자 페이지에서 "또는 Google 계정으로 등록:" 행으로 Google 로 등록 → zkONE 로그인(RP 모달의
Google 버튼) → zkTWO 로그인 → 계정 페이지(`:4100/account`)의 "Google 로 등록한 계정은 Google 로 폐기:" 행으로 자기 폐기 →
재검증이 `revoked`, 다음 로그인이 `account_disabled` 인지 본다. 재시연 세트에 "Google 로 등록한 브라우저의 모두 지우기" 를
추가한다.

**사유**(짧게):

| 사유 | HTTP | 설명 |
|---|---|---|
| `oidc_disabled` | 503 | IdP 에 클라이언트 ID 없음(Google 등록이 꺼짐) |
| `oidc_invalid` | 401 | 서명·`iss`·`aud`·`exp`·형식 오류, 모르는 `kid` 포함 |
| `oidc_nonce_mismatch` | 400 | 토큰의 nonce 가 이 요청에 묶여 있지 않음 |
| `oidc_unavailable` | 502 | JWKS 를 받지 못함 — 타임아웃·연결 거부·DNS·HTTP 오류(토큰을 확인하지 못한 경우는 무효로 보지 않는다) |
| `gsi_unavailable` | 페이지 전용 | GIS 스크립트 로드 실패 |
| `gsi_origin` | 페이지 전용 | hostname 이 `localhost` 가 아님 — 안내 문구로 대체 |

`completeRegistration` 의 로컬 형식 오류도 400 `oidc_invalid` 로 합친다. 다른 Google 계정의 토큰으로 자기 폐기를 시도하면
사용자 코어가 IdP 를 부르지 않고 403 `uid_mismatch` 로 막는다(이 스냅의 계정만 폐기할 수 있다).

**한계**(스펙 §8): Google 외 발급자는 확인하지 않았다(같은 env 로 OIDC 호환 발급자가 동작할 수는 있다). 이메일·이름은
표시하지 않는다. 스냅·에이전트(file) 모드에는 Google 등록이 없다. 계정 연결은 없다(한 uid 에 여러 발급자를 묶지 않는다).

## 엔드포인트 (2026-09-22 선택 공개, 2026-09-23 집합 소속 술어 V7 로 바뀌거나 추가된 것)

| 메서드/경로 | 프로세스 | 설명 |
|---|---|---|
| `GET /cia/accounts` | IdP(관리자) | 전 계정의 `disabled`·`activeCf_u`·`slot`·`tampered`·`registryLeaf`(더 이상 `attrs`·`profile` 없음 — D15) |
| `GET /cia/attr_schema` | IdP | 속성 스키마·해시(인증 없음) |
| `PUT /wallet/profile` (V11) | 스냅 | 사용자가 `profile` 을 바꾼다 — 스키마로 재인코딩하고, 바뀌었으면 옛 `C_u`·세션·π 캐시를 그 자리에서 지운다(IdP 는 부르지 않는다, 다음 로그인의 `/cia/issue` 가 새 `C_u` 를 받는다) |
| `GET /wallet/attr_schema` | 스냅 | 에이전트가 보관한 스키마(페이지용) |
| `POST /wallet/tx` (`disclose`·`set` 필드, V7) | 스냅 | 트랜잭션에 선택 공개 첨부 — `disclose`: `{lo,hi}\|null` × 1..6(int 슬롯만); `set`: `{slot, members}`(선택, 슬롯 하나 — root 를 스냅이 계산). 둘 중 하나라도 있으면(mask ≠ 0 또는 set_sel ≠ 0) 새 π |
| `GET /api/mode3/rp_info` (`attrGateAddress`·`predicates` 필드, V7) | RP | 배포된 `AttrGate` 주소, `predicates: { allowedCountries, allowedCountryNames, allowedCountriesRoot, minAge, birthYearMin, attrSchema }` |
| `POST /api/mode3/login` (`require` 필드, V7) | RP | 로그인 성명이 만족해야 할 오프체인 술어 — `{ countrySet, minAge }`, 미충족 시 `predicate_unmet` |
| `GET /attr.html`, `GET /attr/dist/attr.js` (2026-11-09) | 스냅(정적) | 속성 커밋먼트 도구 — 에이전트 상태를 읽지 않는 공개 GET (2026-11-13: 페이지가 `/wallet/config` 의 `ciaUrl` 로 IdP `GET /cia/user/uid` 를 부른다) |
| `GET /cia/user/uid` (2026-11-13) | IdP(사용자 세션) | `{ uid }` 만 — 속성 도구가 로그인한 uid 를 읽는다. 쿠키 CORS 는 스냅 에이전트 오리진(`WALLET_AGENT_ORIGIN`)에만, 로그인 안 했으면 401 |
| `POST /cia/user/profile` (2026-11-09) | IdP(사용자 세션) | `{ name }` — 한 줄·256자 이하, 빈 값이면 지움 → `profile`; `GET /cia/user/me` 에 `profile` |
| `GET /.well-known/openid-configuration`, `GET /.well-known/jwks.json` (2026-11-09) | IdP | ID 토큰(ES256) 발견 문서·공개 JWK — 인증·CORS 없음 |
| `POST /cia/issue` → 응답 `id_token` (2026-11-09) | IdP | `sub=auid_s`·`aud=arid_s`·`name=프로필`, 10분 |
| `POST /wallet/login` → 응답 `id_token` (2026-11-09) | 스냅 | IdP 토큰을 그대로 전달 |
| `POST /api/mode3/login` (`id_token` 필드) → 응답 `attrCommit`·`attrCommitChanged` (2026-11-09) | RP | 검증·결속(`sub`·`aud`) 뒤 `name` 을 계정에 고정; 틀리면 `bad_id_token` |

MetaMask/Snap 경로(2026-09-22 metamask-snap)로 새로 생긴 스냅 라우트:

| 메서드/경로 | 프로세스 | 설명 |
|---|---|---|
| `GET /wallet/config` | 스냅 | `{ secrets, snapId, walletOrigin, rpcUrl, chainId }` — RP 페이지가 로그인 경로(직접 호출/팝업)를 고르려고 CORS 로 읽는다. 비밀 없음 |
| `POST /wallet/authorize/precheck` | 스냅 | 승인 팝업이 스냅을 부르기 전에(IdP 로그인 페이지로 가기 전에도) 부르는 인증서·팩토리 검증(`{ arid, origin, cert_s, pk_trace, factoryAddress }`). 로그인·재승인이 함께 쓴다. 선택 `r_s` 를 실으면 응답에 `sessionAllowAgent`('0'\|'1')를 얹는다 — 세션이 없거나 `arid` 가 다르면 404 `no_session`(2026-09-23 점검 B-I1) |
| `POST /wallet/session/witness` | 스냅 | 재승인(§4.3) — 재시작으로 사라진 세션 메모리 증인을 `{ r_s, witness, allowAgent }` 로 다시 채운다. `allowAgent`('0'\|'1')는 **필수**이고 팝업이 precheck 에서 받은 세션 값이다 — 세션의 실제 값과 다르면 409 `allow_agent_mismatch`(2026-09-23 점검 B-I1) |
| `POST /wallet/tx/prepare` | 스냅 | snap 모드의 트랜잭션 1단계 — 증명·서명·`calldata`(필요하면 `deployCalldata`)까지만 만든다 |
| `POST /wallet/tx/record` | 스냅 | 2단계 — MetaMask 가 보낸 `txHash` 의 영수증을 파싱해 `/wallet/tx` 와 같은 형식으로 돌려준다(영수증 전이면 202) |
| `POST /wallet/self_revoke` | 스냅 | 자기 폐기 프록시 — `{ uid, pwd }` 를 IdP `/cia/account/self_revoke` 로 중계한다(`cia.js` 에 CORS 가 없어서). 등록 uid 가 아니면 403 `uid_mismatch` |

V10 폐기 체인·거울(2026-10-02)로 새로 생기거나 바뀐 것:

| 메서드/경로 | 프로세스 | 설명 |
|---|---|---|
| `POST /cia/admin/relay` | IdP(관리자) | 주기와 무관하게 모든 거울을 지금 갱신한다. `{mirrors:[{chainId, epoch, …}]}`, 거울 하나라도 실패하면 502. 따라잡은 거울에 누르면 캐노니컬 하트비트를 하나 더 올린다 |
| `GET /mode3/health` (`mirrors`) · `GET /cia/public_keys` (`canonicalChainId`·`mirrors`) | IdP | 위 "상태 패널" 절 |
| `POST /cia/revoke scope=account` · `POST /cia/account/self_revoke` · `POST /wallet/self_revoke` (`receipt`) | IdP·스냅 | 응답에 접수증 — 위 "계정 폐기 접수증" 절 |
| `GET /api/mode3/rp_info` (`mirrorAddress`) | RP | 검증기가 읽는 거울. `logAddress` 는 캐노니컬(표시용) |
| `GET /wallet/status` (`mirror`·`canonical`) | 스냅 | `mirror{address, epoch, lastPublishedBlock}`, `canonical{rpc, logAddress, epoch}` |
| `Mode3Log.requestRevocation(slot, epochAtRequest, requestedAt, sig)` · `pendingSlots()` · `isRetired(slot)` | 체인(캐노니컬) | 접수증 대기열 |

폐기 트리 증분 동기화(2026-09-23, `docs/superpowers/specs/2026-09-23-mode3-rcl-incremental-sync-design.md`)로 새로 생기거나 바뀐 것:

| 메서드/경로 | 프로세스 | 설명 |
|---|---|---|
| `GET /wallet/status` (`rcl` 필드) | 스냅 | `{ leaves, lastSyncedBlock, lastMode, cacheFile }` — 폐기 트리 캐시 상태(리프 수, 마지막 동기화 블록, `restore`\|`delta`\|`bootstrap`\|`fallback`, 캐시 파일 경로). `CIA_LOG_ADDRESS` 미설정이면 `null` |
| `POST /wallet/rcl/reset` | 스냅 | 같은 오리진만, 본문 `{confirm:true}` 필요(없으면 400) — 폐기 트리 캐시 파일을 버린다. 응답 `{ ok:true, deferred }`(진행 중인 동기화와 겹쳤으면 `deferred:true` — 그 동기화가 끝난 뒤 적용) |

`deferred:true` 로 답했다면 **그 동기화가 끝날 때까지는 아무것도 지워지지 않는다** — 그동안 `GET /wallet/status` 의 `rcl` 은 옛 `leaves`·`lastSyncedBlock`·`lastMode` 를 그대로 보이고 캐시 파일도 아직 있다. 실제로 적용됐는지는 `rcl.lastMode === null && rcl.leaves === 0` 으로 확인한다.

V11(그림 프로토콜, 2026-10-12)로 바뀌거나 추가된 것:

| 메서드/경로 | 프로세스 | 설명 |
|---|---|---|
| `POST /cia/issue` | IdP | 본문 `{ uid, auid_s, arid_s, C_u_pt, C_s_pt, chainid, allowAgent, max_height, n, tag, proof_idp }` — `(C_u, C_s, π_IdP)`, 요청은 `tag = Poseidon(T_TAG, s_u, Poseidon(D_CTX_ISSUE, arid_s, chainid, allowAgent, n))` 로 증명에 묶인다(2026-11-13 부터 — `sig_u` 는 없다. `n` 은 지갑이 요청마다 뽑는 난수). `C_u` 가 바뀌면(첫 로그인·속성 변경 뒤) 등록부 슬롯을 갱신·게시한 뒤 토큰을 낸다 — 옛 `/cia/user_cred` 를 흡수했다(D11) |
| `POST /api/mode3/challenge` | RP | 응답에 `r_rp`(250비트 난수, D6) 가 더해진다 — 세션 가명·`C_s` blind 의 재료, IdP 에는 보내지 않는다 |

web 모드(브라우저 전용 사용자 페이지, 2026-10-15)로 새로 생긴 것:

| 메서드/경로 | 프로세스 | 설명 |
|---|---|---|
| `POST /api/mode3/relay` | RP | `{ to, data }`(value 0 고정) — 사용자 페이지가 만든 `execute` calldata 를 릴레이어가 대신 보낸다. 위 "릴레이" 절의 검사 8단계, 응답 `{ txHash, deployed, deployTxHash }`. CORS 는 사용자 오리진만 |
| `GET /api/mode3/relay/:txHash` | RP | 영수증 조회 — 아직이면 `{ ok:true, pending:true }`, 끝나면 `{ ok:true, pending:false, status, blockNumber, gasUsed, to }` |
| `GET /user/config` | 사용자 정적 서버 | 같은 오리진만 — 페이지 부팅 설정(비밀 없음) |
| `POST /wallet/presence` | 사용자 정적 서버 | 같은 오리진만 — `GET /mode3/health` 에 실릴 불리언 2개·정수 4개(`registered`·`hasCred`·`sessions`·`rpCount`·`txs`·`disclosedTxs`) |

## RP 거절 사유 (2026-09-23 점검 C-1)

"화면 문구" 는 `mode3/common/strings.js` 의 `reasons[코드].ko.title`(결과 카드 제목)이다 — 원인·조치가 그 아래 두 줄로
붙고, 코드 자체도 제목 옆에 그대로 남는다.

| `reason` | 화면 문구 | 어디서 | 상태 코드 | 뜻 |
|---|---|---|---|---|
| `root_too_old` | 폐기 목록이 너무 오래 게시되지 않았습니다 | `POST /api/mode3/login`, `POST /api/mode3/revalidate` | 200 `{ok:false, reason}` | 게시된 root 가 `MODE3_MAX_ROOT_AGE` 보다 오래됐다 — IdP 가 하트비트(또는 `/cia/publish`)를 멈추면 온체인 `RootTooOld` 와 함께 오프체인 로그인·재검증도 막힌다. IdP 를 살리고 게시를 기다린다 |
| `bad_factory` | 팩토리 컨트랙트를 믿을 수 없습니다 | `POST /wallet/login`, `POST /wallet/authorize/precheck` | 409 `{reason, detail?}` | RP 가 준 `factoryAddress` 가 인증서·IdP 키·로그 주소와 다르거나(immutable 대조), **팩토리·검증자 코드가 스냅의 참조 빌드(`artifacts/`)와 다르다**(2026-09-23 참조 코드 대조 — `detail` 이 `factory_code_mismatch`·`verifier_code_mismatch`·`no_code`). 무엇이든 통과시키는 검증자를 가리키는 팩토리는 여기서 막힌다. 스냅 쪽 `artifacts/` 가 낡았으면(컨트랙트를 바꾸고 `npx hardhat compile` 을 안 했으면) 진짜 팩토리도 거절되니 먼저 컴파일한다 |
| `root_too_old` | 폐기 목록이 너무 오래 게시되지 않았습니다 | `POST /api/mode3/request` | 503 | 세션 요청도 같은 상한 — 다만 세션이 이미 있는데 체인 쪽 문제라 5xx 로 구분한다 |
| `factory_constants_unavailable` | RP 가 체인 설정을 읽지 못했습니다 | 검증기가 없는 동안 RP API 전부(`inactiveReason`) — `/api/mode3/challenge`·`/login`·`/revalidate`·`/request`·`/open` | 503 | 팩토리 `maxRootAge`·`maxLifetime` 조회 실패 — 등록 대기(`registration_pending`)와 구분한다. 아래 "하지 말 것" 의 함정 참고 |
| `predicate_unmet` | 요구한 조건을 만족하지 못했습니다 | `POST /api/mode3/login` (V7, `require` 필드가 있을 때만) | 200 `{ok:false, reason}` | 로그인 성명은 유효하지만 요구한 술어(국가 집합 소속·최소 나이)를 만족하지 못한다 — 컨트랙트 호출 없이 오프체인에서 판정한다. `RP 거절 사유` 절 위쪽 "로그인 경로 술어(V7)" 참고. **요구는 페이지가 `require` 로 싣는다 — 서버 정책 게이트가 아니다(데모 의미). 운영이라면 서버가 강제해야 한다.** **재검증(`revalidate`)은 술어를 다시 증명하지 않는다** — 로그인 때의 술어는 세션 기록에만 남고, 재검증 뒤 `disclosure` 는 갱신된다(후속: 세션에 `require` 를 기억하고 스냅이 같은 술어로 재증명) |
| `predicate_unavailable` | RP 가 이 조건을 요구할 수 없습니다 | `POST /api/mode3/login` (V7, `require` 필드가 있을 때만) | 200 `{ok:false, reason}` | RP 의 스키마에 country/birthYear 슬롯이 없어 요구 조건을 검사할 수 없다 — 요구를 끄거나 스키마를 확인 |
| `stale_registry_root` | 등록부 버전이 오래됐습니다 | `POST /api/mode3/login`, `POST /api/mode3/revalidate` | 200 `{ok:false, reason}` | V9 — 스냅이 낸 증명의 등록부 root(`regRoot`)가 RP 가 보는 최신 등록부 root 와 다르다. `stale_root`(b, 폐기 트리 쪽)와 같은 자리의 등록부 판(b‴, `lib/mode3_rp.js`) — 등록부가 바뀐 뒤(슬롯 바꿔치기·은퇴·재발급) 스냅이 옛 등록부로 만든 증명을 들고 온 경우다 |
| `bad_r_s` | 세션 난수가 맞지 않습니다 | `POST /api/mode3/login`, `POST /api/mode3/revalidate` | 200 `{ok:false, reason}` | V11(D6) — 토큰의 `r_s`(공개 입력 [32])가 RP 가 이 세션에서 소비한 챌린지 `r_s` 와 다르다. 토큰의 `C_s` 가 `r_s` 를 덮으므로 다른 세션용 토큰을 재전송할 수 없다 |
| `bad_arid_s` | 이 세션용 토큰이 아닙니다 | `POST /api/mode3/login`, `POST /api/mode3/revalidate` | 200 `{ok:false, reason}` | V11(D7) — `arid_s`(공개 입력 [31])가 RP 가 자기 `r_rp` 로 재계산한 값과 다르다 — 다른 RP 나 다른 챌린지용 토큰이다. IdP 는 `r_rp` 를 몰라 이 값을 못 만든다(G4) |
| `registry_mismatch` | 등록부의 내 자격증명이 바뀌었습니다 | 스냅 `POST /wallet/login`(`ensureUserCred`, 아직 세션이 없을 때만) | 403 | V9 — 체인에 게시된 내 슬롯의 리프가 스냅이 든 자격증명과 다르다. 내가 요청한 재발급이 아니라면 IdP 의 부정(각본 10 의 "슬롯 바꿔치기") — 스냅은 로그인을 시도하지 않는다. **이미 세션이 있는 상태의 재검증·트랜잭션**(`/wallet/revalidate`·`/wallet/tx`(`/tx/prepare`))이 같은 등록부 불일치를 만나면 `proveSession` 은 둘을 구분하지 않고 `revoked` 로 보고한다(위 "세션 폐기(V8)" 절의 `revoked_session` 행, "계정/자격증명 폐기는 지금까지처럼 `revoked`" 참고) |
| `registry_unpublished` | 등록부 게시 대기 | 스냅 `POST /wallet/login` | 503 | V9 — 방금 받은 새 사용자 자격증명의 슬롯이 30초 안에 체인 등록부에 오르지 않았다. IdP 의 게시(하트비트)를 기다렸다가 다시 로그인한다 |
| `registry_slot_unknown` | 슬롯 번호를 몰라 등록부를 확인할 수 없습니다 | 스냅 `POST /wallet/login`·`/wallet/revalidate`·`/wallet/tx`(`/tx/prepare`) | 403 | V9 — 등록에 슬롯 번호가 없다(옛 v8 이하 스냅 상태 파일). 로그인이 `/cia/slot` 으로 슬롯을 되찾기 전까지만 뜬다 |
| `user_cred_failed` | IdP 가 π_IdP 를 거절했습니다 | 스냅 `POST /wallet/login` | 502 | V11 — IdP 의 `/cia/issue` 가 π_IdP 를 거절했다(`bad_idp_proof`). 시연 카드(설계 §8.3)로 salt·uid 를 바꾼 경우(각본 11)가 흔한 원인 — "원래대로" 로 덮어쓰기를 풀고 다시 로그인한다 |
| `demo_proof_failed` | 증명 생성 실패(시연) | 스냅 `POST /wallet/login`·`/wallet/revalidate`·`/wallet/tx`(`/tx/prepare`) | 409 | V9 — 시연 카드의 증명 덮어쓰기(범위 `prove`)가 걸린 채 새로 증명해야 했다 — 서명된 자격증명·등록부 리프와 어긋난 witness 라 회로가 거절했다(각본 11). 덮어쓰기를 풀고 다시 시도한다 |
| `slot_failed` | 슬롯 번호를 받지 못했습니다 | 스냅 `POST /wallet/login` | 502 | V9 — 슬롯 없는 옛 등록이 IdP 의 `/cia/slot` 조회에 실패했다 |

web 모드(브라우저 전용 사용자 페이지, 2026-10-15)로 새로 생긴 사유 — RP 의 릴레이:

| `reason` | 화면 문구 | 어디서 | 상태 코드 | 뜻 |
|---|---|---|---|---|
| `relay_inactive` | RP 의 릴레이가 아직 동작하지 않습니다 | `POST /api/mode3/relay` | 503 | RP 가 IdP 의 승인·활성화 전이라 검증기나 계정 팩토리가 없다 |
| `relay_bad_calldata` | 릴레이가 트랜잭션 데이터를 거절했습니다 | `POST /api/mode3/relay` | 400 `{detail}` | `value≠0`(`detail:'value'`), `execute` 형식·공개 입력 개수가 아님(`'selector'`), 주소/hex 형식이 아님(`'format'`), 모르는 표시(`'expectReject'`). (2026-12-20 9부부터 `arid` 는 대조하지 않는다 — 계정의 `WrongWallet`) |
| `relay_bad_target` | 릴레이가 받는 주소를 거절했습니다 | `POST /api/mode3/relay` | 400 | `to` 가 calldata 의 PPID(`pub[0]`)로 이 RP 팩토리가 계산한 주소가 아니고, 이 팩토리가 배포한 다른 계정도 아니다(일반 주소·다른 컨트랙트·미배포 주소) — 또는 다른 계정인데 가스 추정이 되돌려지지 않았다(남의 계정에서 실행될 거래는 보내지 않는다). 이 팩토리의 배포된 다른 계정이면 2026-12-21(결정 ③)부터 거래로 보내 그 계정이 거절한다 |
| `relay_rate_limited` | 릴레이 요청이 너무 잦습니다 | `POST /api/mode3/relay`, `POST /api/mode3/session/end` | 429 | 같은 계정 주소(`to`)로 분당 `MODE3_RELAY_RATE`(기본 10) 초과 — 중계와 세션 끝내기가 같은 계정별 창을 쓴다(거절될 거래도 한 칸) |
| `relay_gas` | 릴레이의 가스 추정이 실패했습니다 | `POST /api/mode3/relay` | 400 `{detail}` | 2026-12-20(9부)부터 넷만: 표시 없는 `StaleRegistryRoot`(정직한 경합 — 지갑이 한 번 자동으로 다시 보낸다, 자리 돌려줌), 되돌림이 아닌 추정 실패, 추정 가스가 `MODE3_RELAY_GAS_CAP`(기본 1,200,000) 초과, 거절될 거래의 한도(max(실행 가스 + 표준 기본 가스, EIP-7623 바닥값))가 상한 초과(거래 없이 — `detail` `gas <한도> > cap <상한>`, 자리 돌려줌, 판정 N1). 그 밖의 되돌림은 실제 거래로 나가 계정이 거절한다(`rejected`) |
| `race_lane_unavailable` | 경합 길의 노드에 닿지 못해 보내지 않았습니다(래퍼 화면: "응용 체인의 노드 하나에 닿지 못해 보내지 않았습니다") | `POST /api/mode3/relay`, `POST /api/mode3/session/end`(`race: true` 만) | 503 `{lane, detail}` | 2026-12-24(셀프 피드백 고치기 G3): 서비스에 `MODE3_RACE_RPC_A/B` 가 있고 그 요청의 길(중계 n2 · 끝내기 n3)의 노드가 답하지 않았다 — 평소 길로 돌리지 않고 그 거래를 내지 않는다(분당 자리를 돌려준다). 그전에는 `chain_unavailable` 이라 `/user` 결과 칸이 "체인에 연결할 수 없습니다" 라고 했다(다른 길은 닿는다). 결과 칸은 "거래: 노드 2 에 닿지 못해 보내지 않았습니다." 꼴 |
| `relay_unknown_session` | 서비스가 모르는 세션 키라 보내지 않았습니다 | `POST /api/mode3/relay` | 400 `{detail}` | 2026-12-20(9부 M2): 체인에서 거절될 거래인데(`detail` 이 되돌림 이름 — 배포 전이면 `InvalidProof`) 그 (PPID, pk_i) 가 이 서비스에 로그인한 적이 없다 — 그 거래·한도 소모 없음(증명이 맞는 미배포 계정이면 배포 하나는 먼저 나간다) |

같은 web 모드로 새로 생긴 사유 — 사용자 페이지(`mode3/user`)와 승인 팝업(postMessage 결과, HTTP 상태 코드 없음):

| `reason` | 화면 문구 | 어디서 | 뜻 |
|---|---|---|---|
| `locked` | 사용자 금고가 잠겨 있습니다 | 사용자 페이지 — 등록 비밀·세션키가 필요한 동작 | 해제 뒤 30분이 지났거나 "잠그기" 를 눌렀거나 잠금 해제 창을 취소했다 |
| `bad_password` | 금고 비밀번호가 맞지 않습니다 | 사용자 페이지 — 금고 등록·잠금 해제 | 넣은 비밀번호로 금고가 열리지 않는다(확인값 복호화 실패) — 기존 금고가 있는 상태의 재등록도 같은 검사를 거친다 |
| `zk_assets_unavailable` | 증명 키를 쓸 수 없습니다 | 사용자 페이지 — 증명 생성 | `/zk/*` 에서 회로 파일(wasm·zkey·vkey)을 못 받았거나 받은 zkey·vkey 가 짝이 아니다 |
| `authorize_config_unavailable` | 승인 창이 설정을 읽지 못했습니다(래퍼: zkIdP 서버에 닿지 못했습니다) | 승인 창(`/?authorize=1`) — 기동 | 설정(`/user/config`)을 읽지 못했다(2026-12-19) — 방식을 모르는 순간이라 어느 방식의 문장으로도 참인 사유를 따로 둔다(그전에는 `internal`) |
| `attr_newer_elsewhere` | 다른 곳에서 저장한 더 새 값이 있어 저장하지 않았습니다 | 사용자 페이지 — 새로 고친 화면의 첫 "속성 저장" | 패스키 뒤 서버 사본을 먼저 읽었더니 이 화면이 바탕으로 삼은 값보다 더 새 값(다른 기기·탭이 저장)이 있었다(2026-12-19) — 그 값을 칸에 불러왔고, 다시 누르면 저장된다 |
| `proof_timeout` | 영지식 증명이 끝나지 않았습니다 | 사용자 페이지·승인 창 — 증명 생성 | 증명 워커가 요청 하나에 120초 안에 답하지 않았다(2026-12-19) — 그 워커를 버리고 다음 시도가 새로 띄운다 |
| `cia_unconfirmed` | zkIdP 가 제한 시간 안에 답하지 않았습니다(처리됐는지 알 수 없다) | 사용자 페이지 — 계정 폐기·백업·로그인 계정 더하기/떼기 | 코어가 zkIdP 에 보낸 요청이 상한(폐기 90초, 그 밖 20초) 안에 답을 받지 못했다(2026-12-19) — 판정 제목은 `request_unconfirmed`. 발급의 `cia_timeout` 과 따로 둔다(그 문장은 "이 로그인은 세션을 만들지 않았습니다") |
| `admin_unknown_uid` | 그 uid 의 계정이 없습니다 | zkIdP 관리자 화면(래퍼 방식) — uid 폐기·복구·삭제·바꿔치기·되돌리기 | 서버의 404 `unknown_account` 를 화면이 고쳐 읽는다(2026-12-19) — 그 사유의 래퍼 문장은 사용자 화면의 "이 Google 계정의 zkIdP 계정이 없습니다" 다 |
| `storage_unavailable` | 이 브라우저의 저장소를 쓸 수 없습니다 | 사용자 페이지 — 기동 | IndexedDB 를 열지 못했다(사이트 데이터 차단·시크릿 창 제한·미지원 브라우저) |
| `origin_mismatch` | 요청을 보낸 오리진이 맞지 않습니다 | 승인 팝업 — `mode3-config`·`mode3-precheck`·`mode3-authorize`·`mode3-revalidate`·`mode3-request` | 메시지 오리진이 요청에 적힌(인증서의) RP 오리진과 다르거나, 모르는 RP 가 설정을 물었다 |

서버끼리 부르는 경로의 사유(2026-12-19 이상행동 8부 L23 — 그전에는 `error` 글자만 있었다. `error`·상태 코드는 그대로다):

| `reason` | 화면 문구 | 어디서 | 상태 코드 | 뜻 |
|---|---|---|---|---|
| `service_not_approved` | 승인된 서비스가 아닙니다 | zkIdP `POST /cia/open/request` | 403 `{error:'not_approved'}` | 그 arid 의 등록이 승인 상태가 아니다(대기·거절·인증서 회수) |
| `service_ts_stale` | 요청의 시각이 맞지 않습니다 | zkIdP `POST /cia/open/request`, `GET /cia/open/:id` | 401 `{error:'stale'}` | 서비스가 붙인 ts 가 zkIdP 시계와 5분 넘게 다르다 |
| `service_bad_signature` | 그 서비스의 서명이 아닙니다 | zkIdP `POST /cia/open/request`, `GET /cia/open/:id` | 401 `{error:'bad_signature'}` | 그 arid 로 등록된 서비스 키의 서명이 아니다 |
| `open_proof_rejected` | zkIdP 가 개봉 요청의 로그인 증명을 받지 않았습니다 | zkIdP `POST /cia/open/request` | 403 `{error:'wrong_arid'·'untrusted_cia'·'wrong_chain'·'bad_allow_agent'·'bad_proof'}` | 실린 로그인 증명 한 벌의 공개 입력·Groth16 검증 실패 |
| `opening_denied` | 그 개봉 요청은 거절됐습니다 | zkIdP `GET /cia/open/:id`(서비스 관리자 `GET /api/mode3/open/:id` 가 그대로 옮긴다) | 403 `{id, status}` | 관리자가 거절했다 |
| `auditor_token_rejected` | 감사자 프로세스가 요청을 받지 않았습니다 | 감사자 프로세스(`mode3_auditors.js`) `/health` 밖의 모든 경로 | 401 `{error:'unauthorized'}` | `X-Auditor-Token` 이 없거나 틀리다 |
| `auditor_misdirected` | 감사자 프로세스가 다른 이름으로 온 요청을 받지 않았습니다 | 감사자 프로세스 | 421 `{error:'misdirected'}` | Host 가 127.0.0.1·localhost 가 아니다 |

같은 점검에서 이름만 단 것(있는 사유): zkIdP `POST /cia/register_rp` 의 형식 오류 400·부분군 밖의 점 400 은 `malformed`, 거절된 서비스 403 `{arid, status:'denied'}` 은 `rp_denied`, 바깥 catch 500 은 `internal`·`chain_unavailable`;
`POST /cia/revoke` 의 틀린 scope 400 은 `malformed`; 래퍼 방식 `POST /cia/account/self_revoke` 의 바깥 catch 는 `internal`·`chain_unavailable`; `POST /cia/open/request`·`GET /cia/open/:id` 의 형식 오류는 `malformed`, 없는 서비스 `unknown_service`, 없는 번호 `unknown_opening`, 바깥 catch `internal`;
감사자 프로세스의 `POST /respond/:id` 틀린 번호 400 은 `trace_bad_request`, `GET /requests` 의 체인 실패 502 는 `trace_unavailable`.

RP 는 RPC 실패 시 10분 안의 체인 뷰 캐시로 검증을 계속하는데(`headMaxAgeMs`), 그 창 동안은 root 나이(b′) 판정도 **캐시 시점 값에 얼어붙는다** — 실시간 게시 지연을 그동안은 못 본다.

`rp.html` 페이지는 응답 본문의 `{ ok, reason }` 만 읽고 상태 코드는 구분하지 않는다 — `/challenge` 도 같은 봉투를 쓴다(성공 `{ok:true, r_s, …}`, 거절 `{ok:false, reason}`. 2026-09-23 점검 M3 전에는 사유 대신 JS TypeError 가 보였다).

**함정(fail-closed)**: 체인을 새로 띄운(hardhat 재기동) 뒤 **옛 `mode3_rp_registration.json`**(예전 체인의 `factoryAddress`)으로 RP 를 올리면 팩토리 `maxRootAge()` 조회가 그 주소에 컨트랙트가 없어 실패하고, 위 표대로 모든 로그인·재검증·세션 요청이 `503 factory_constants_unavailable` 로 막힌다(5초마다 재시도, 새 체인에 맞는 팩토리가 없는 한 무기한). 증상은 RP 로그의 "팩토리 상수 조회 실패"(fail-closed) 줄로 보인다. 복구는 등록 파일의 `factoryAddress`·`verifierAddress` 를 지우고 재시작하거나(RP 가 새로 배포한다), 아래 재시연 세트를 탄다.

## 수용한 한계 (2026-09-25 전체 코드 리뷰)

2026-09-25 전체 코드 리뷰가 짚었지만 **고치지 않기로 한 것**들이다. 고칠 값이 있다고 본 지적은 커밋 `25d56fe`·`64bae37`·
`8854e87`·`8a7cb62`·`4aa5589`·`d9af457` 로 닫았고(형식 문서 `docs/paper/zkd/security_formal.md` §11), 아래는 남겼다.
각 줄에 왜 지금 안 고치는지를 같이 적는다.

- **uid 존재 열거.** `POST /cia/issue`·`POST /cia/slot` 는 증명을 보기 **전에** `state.accounts[uid]` 를 확인해 404
  `unknown account` 를 낸다 — 인증 없는 호출자가 "이 uid 가 등록됐는가" 를 응답 코드로 안다. **왜 지금 안 고치나**: 데모
  계정은 `DEMO_ACCOUNTS` 에 하드코딩된 둘(12345·67890)뿐이라 열거할 것이 없고, IdP 의 다른 무인증 라우트도 같은 수준이다.
  세션 폐기(`/cia/revoke scope=session`)만은 서명을 먼저 봐 이 누수가 없는데, 그 순서를 나머지 라우트로 넓히는 것은 후속이다.
- **상태가 무한히 자란다.** RP 의 `logins`·`sessions` 맵과 로그인 로그, 스냅의 증명 캐시, IdP 의 개봉 기록은 비우지 않는다
  (세션 폐기 리프도 append-only — 위 "세션 폐기" 절). **왜 지금 안 고치나**: 데모 규모에서 문제가 되지 않고, 보존 기간을
  정하는 일은 "언제 지워졌나" 라는 새 관측면을 만드는 설계 결정이라 운영 단계의 몫이다.
- **RPC 장애 때 10분 캐시.** RP 는 체인 뷰를 최대 10분(`headMaxAgeMs`) 캐시해 검증을 계속하고, 그동안 root 나이 판정도 캐시
  시점 값에 얼어붙는다(위 "RP 거절 사유" 절 끝에 이미 적혀 있다). **왜 지금 안 고치나**: 가용성 쪽으로 기운 **설계 선택**이다.
  없애면 RPC 가 흔들릴 때마다 로그인·재검증이 통째로 막힌다.
- **동의 창이 `data` 를 보이지 않는다.** 스냅·zk 스냅 페이지의 트랜잭션 동의 창은 RP·오리진·대상(`to`)·금액(`value`)·공개
  항목까지만 보이고 calldata 는 안 보인다. **왜 지금 안 고치나**: 원시 calldata 를 사람이 읽고 판단하게 하려면 ABI 디코딩과
  함수 서명 사전이 필요한 2차 UI 작업이고, 데모의 호출 대상은 `AttrGate.claim` 하나다.
- **snap 증인에 유휴 수명이 없다.** 세션의 메모리 증인(`{s_u, blind_u, attrs}`)은 에이전트가 살아 있는 한 남는다
  — 사라지는 경계는 **재시작**뿐이고 그때 `needs_consent` 로 재승인을 받는다. **왜 지금 안 고치나**: 유휴 만료를 넣으려면
  "언제부터 유휴인가, 만료를 사용자에게 어떻게 알리나" 를 정하는 타이머 설계가 먼저다.
- **스냅 `GET /mode3/health` 가 IdP 오리진에도 열려 있다.** 허용 오리진이 `RP_ORIGIN` 과 `CIA_URL` 둘이라, IdP 오리진의 페이지도
  스냅의 등록 여부·세션 수·트랜잭션 수를 읽을 수 있다. **왜 지금 안 고치나**: 상태 패널이 세 페이지 어디서나 같은 그림을
  그리게 하려는 **의도된 개방**이다. 응답에 비밀값은 없다 — `tests/test_mode3_health.mjs` 가 키 이름뿐 아니라 실제 값
  (등록 uid·`s_u`·`Cf_u`·`Cf_s`)이 세 응답 어디에도 없는지 확인한다.
- **`countedTxHashes` 가 자란다.** 스냅 에이전트가 `/wallet/tx/record` 의 중복 집계를 막으려고 처리한 트랜잭션 해시를 Set 에
  모은다. **왜 지금 안 고치나**: 메모리에만 있어 재시작이면 사라지고, 한 시연에서 보내는 트랜잭션 수는 손에 꼽는다.
- **세션 라우트의 RP 대조가 fail-open 이다.** `/wallet/revalidate`·`/wallet/request` 는 요청에 있는 RP 단서를 **전부**
  세션과 대조한다 — 요청 `Origin` 과 세션 오리진이 둘 다 있으면 같아야 하고, 본문 `arid` 가 있으면 세션 `arid` 와 같아야 한다
  (본문 `arid` 는 공개값이라 그것을 실어도 오리진 대조가 꺼지지 않는다). 남는 fail-open 은 **대조할 단서가 하나도 없을 때**다:
  오리진 쌍이 갖춰지지 않고(브라우저 밖의 서버-대-서버 호출, 또는 커밋 `8a7cb62` 이전에 만들어져 `origin` 이 적히지 않은 세션)
  본문 `arid` 도 없으면 `r_s` 만으로 판정한다. 브라우저는 교차 오리진 요청에 늘 `Origin` 을 붙이므로 브라우저 공격면은
  닫혀 있다. **왜 지금 안 고치나**: 더 조이려면 `arid` 를 필수로 만들어야 하고 그것은 `mode3/rp.html` 과의 계약을 바꾼다.
- **오류 이름의 우선순위.** 마스크 밖 공개 워드가 0 이 아니면서 root 도 낡은 입력은 이제 `StaleRevocationRoot` 가 아니라
  `BadDisclosure` 로 되돌아간다 — 마스크 위생 검사가 외부 `log.root()` 읽기보다 앞에 있기 때문이다(싼 검사를 먼저 하는 순서).
  **왜 지금 안 고치나**: 그 조합을 단언하는 테스트가 없고 어느 JS 도 오류 이름으로 분기하지 않아 관측되는 계약 차이가 없다.
  디버깅할 때 먼저 보이는 이름이 바뀐다는 것만 적어 둔다.

속성 매핑 계층(스펙 2, `docs/superpowers/specs/2026-10-07-mode3-attr-schema-design.md`)의 2026-10-07 최종 리뷰에서 남긴 것:

- **`AttrGate` 는 출생연도의 `hi` 만 본다.** 불변 컨트랙트라 `hi[0] + minAge ≤ 올해` 만 확인하고 `lo[0]` 는 보지 않는다 — 출생연도가
  0("값 없음")인 계정도 `[0, 올해 − minAge]` 를 증명해 온체인 나이 조건을 통과한다. 완화: 스냅 입력(`PUT /wallet/profile`)은
  출생연도·국가의 빈 값을 거절하고(400 `empty`), RP 의 오프체인 로그인 검사는 `lo[0] ≥ 스키마 min` 을 함께 요구한다. 그래도 0 은
  이행 경로로 생길 수 있다 — v10→v11 이행은 범위 밖 출생연도(예: 2150)를 0 으로 바꾼다. **왜 지금 안 고치나**: 스펙 2 는 회로·컨트랙트를 바꾸지 않는다(D3) —
  `AttrGate` 에 `lo[0] ≥ min` 을 더하는 것은 컨트랙트 변경·재배포가 필요한 후속이다.
- **스키마는 IdP 서명에 묶이지 않는다(D5).** IdP 가 스키마의 의미(enum 표 등)를 몰래 바꾸면 같은 숫자가 다른 뜻이 된다. 완화는 해시
  공개·대조·경고뿐이다(`/cia/attr_schema`, health·`rp_info`·`/wallet/status` 의 해시, 스냅의 `schemaHash` 대조). **왜 지금 안 고치나**:
  해시를 서명·공개 입력에 넣으려면 회로를 바꿔야 한다(스펙 §10).
- **문자열 해시는 64비트다.** 서로 같은 값을 내는 두 문자열(생일 충돌)은 약 2^32 번의 시도로 찾을 수 있다. 주어진 값과 같은 값을 내는
  다른 문자열(2차 원상)은 약 2^64 번이 든다. 속성 값은 사용자가 스냅 `profile`에 직접 입력하고(D15, 아래 "속성 값 보증 없음" 참고)
  IdP 는 값을 받지도 보지도 않으므로, 충돌을 노려도 바꿀 수 있는 건 자기 자신이 들고 있는 속성값뿐이다 — 애초에 그 값의 진위를
  보증하는 장치가 없다. **왜 지금 안 고치나**: 슬롯이 회로에서 64비트(`ATTR_MAX`)라 더 넓히려면 회로 변경이다.
- **스냅·RP 는 IdP 에 닿지 못하면 기본 스키마로 간다.** RP 는 기동 때 한 번 받은 스키마를 프로세스 수명 동안 쓰고 그 스키마로
  `MODE3_ALLOWED_COUNTRIES` 를 인코딩해 `AttrGate` root 를 계산한다 — IdP 가 사용자 정의 스키마인데 기동 때 닿지 못했다면 재기동해야
  맞춰진다. 스냅은 60초마다 뒤에서 다시 받아 본다. **왜 지금 안 고치나**: 기본 스키마가 데모의 유일한 스키마이고, 기동 순서(IdP 먼저)를
  지키면 생기지 않는다.
- **스키마 해시 변경 경고는 프로세스 안에서만 남는다.** 스냅의 `schemaHash` 불일치는 로그 경고뿐이고 상태 파일·화면에 기록되지 않는다.
  **왜 지금 안 고치나**: 스냅은 IdP 를 바꿀 수 없고(스펙 §7), 기록할 곳(스냅 상태·스냅)의 형식을 바꾸는 일이라 후속이다.
- **`CIA_ATTR_SCHEMA_FILE` 을 바꾸면 IdP 가 기동을 거부한다.** 상태 파일의 `attrSchemaHash` 와 다르면 계정 `attrs` 의 뜻이 달라지므로
  막는다. **왜 지금 안 고치나**: 옛 `attrs` 를 새 스키마로 다시 인코딩하는 경로(문자열 원문은 `profile` 에만 있다)는 비범위다.
  스키마를 되돌리거나 재시연 세트로 상태 파일을 새로 시작한다.
- **속성 값 보증 없음(V11 D15, 2026-10-12).** 속성은 스냅의 `profile`(사용자 입력)이고 IdP 는 값을 받지도 저장하지도 않는다 — 거래소
  데모의 "나이 ≥ 19" 는 선택 공개·집합 소속·온체인 검사라는 **메커니즘의 시연**이지 값의 진위를 보증하는 것이 아니다. **왜 지금 안
  고치나**: 값을 보증하려면 IdP 와 분리된 속성 발급자가 필요하고, 이는 범위 밖 후속이다(스펙 §10).
- **설계 노출 — 요청 본문을 남기는 IdP 라면 RP 협력 없이도 연결할 수 있다(V11, 2026-10-12, 컨트롤러 판정: 설계는 바꾸지 않는다).**
  π_RP 공개 입력 `auid_s`·`arid_s`(`pub[30]`·`pub[31]`)는 `/wallet/tx` → `Mode3Wallet.execute` 의 calldata 에 그대로 실리고,
  IdP 는 `/cia/issue` 요청 본문에서 같은 값을 받는다(D3). 요청 본문을 남기는 IdP 라면 그 값을 체인의 calldata 와
  맞춰 uid ↔ PPID 계정 ↔ RP ↔ 트랜잭션을 이을 수 있다 — V10 에는 없던 결정적 연결이다(후퇴). "IdP 는 이 값을 기록하지
  않는다"(설계 D1)는 코드가 강제하는 암호학적 보장이 아니라 신뢰 가정이다. **왜 지금 안 고치나**: 완화에는 설계 변경(공개 입력에서
  빼고 회로·컨트랙트를 재생성하거나, 요청 본문 비보존을 운영 정책·감사로 강제)이 필요하고 **사용자 결정 대기**다 — 후보는 스펙
  §9 참고.
  **2026-12-25 닫음(사용자 결정 — "거래용 회로를 하나 더 만들어서 해결하자. 필요없는 시그널들 다 빼고, 최대한 간결하게.")**: 체인에 나가는 것은 거래용 회로 `pi_tx` 의 증명이고
  그 공개 입력은 아홉 칸(PPID·arid·pk_i·max_height·chainid·allowAgent·regRoot·pk_CIA 둘)이다 — `auid_s`·`arid_s`·`r_s` 는 회로 안에서만 쓰인다. 로그인용 π_RP(`pi_cred`, 27칸)는 서비스에만 낸다.
  아래 "논문(v8) 기준 점검" 의 정의 3 항목에 다시 잰 결과가 있다. **원안(논문·발표 자료)과 달라진 점 — 사용자 결정**: (가) 한 세션의 증명이 하나에서 둘이 됐다(로그인용 하나 + 거래용 하나 — 거래용은
  래퍼 방식의 로그인 때 함께 만들어 그 세션의 거래에 계속 쓴다. 거래마다 새로 만들지 않는다). (나) 컨트랙트에 대한 속성 공개(논문 조건 7·8 의 체인 쪽 — `execute` 꼬리 15워드·`Disclosure` 이벤트·데모 대상 `AttrGate`)를
  프로토타입에서 뺐다 — 속성 조건은 서비스 로그인 때만 증명한다(`/user` 의 "Selective disclosure proof 보내기" 와 "공개할 속성 조건" 상자가 없어졌고, 조건을 실은 거래 요청은 `tx_disclosure_removed` 로 끝난다).
  잰 값(2026-12-25, 이 PC): 제약 20,529 → 13,212 · 공개 입력 27 → 9 · 같은 컨트랙트 시험 사례(첫 거래, 0.1 ETH 송금)의 `execute` 가스 481,237 → 353,804 · 증명 시간(node, 같은 입력, 다섯 번의 가운데 값)
  로그인용 약 0.74초·거래용 약 0.49초(다른 시험이 함께 도는 중에 잰 값이다) · 브라우저(화면 시험의 headless Chrome, 래퍼 로그인 두 번)에서는 로그인용 1.05~1.08초·거래용 0.74~0.83초 ·
  증명 키 13.1MB → 8.4MB(거래용). 로그인은 거래 증명 하나만큼(브라우저에서 약 0.8초) 길어진다 — 대신 출금은 증명을 기다리지 않는다. `/user` 의 "로그인 전체 플로우" 에 그 단계("거래 증명 π_tx 만들어 두기")와 시간이 따로 보이고,
  "영지식 증명" 카드에는 용도 "거래용(로그인 때 만들어 둠)" 으로 남는다(거래를 보내면 그 줄에 거래 링크가 붙는다).
- **논문(v8, `documents/2026-10-13_v8_zk-Delegation_research_article`) 기준 점검 — 2026-12-25 셀프 피드백(사용자 지시 "프라이버시나 보안 문제는 어디까지나 작성중이던 논문 기준").**
  기준은 논문 §III 의 공격자 모형(AA·서비스는 honest-but-curious — 받는 것을 전부 적고 체인을 읽는다, 서비스는 피싱만 예외, AA–서비스 공모·AA 의 능동 부정·트래픽 분석은 모형 밖)과 목표 G1~G11,
  `docs/paper/zkd/conditional_privacy_formal.md` 의 정의 1~5 다. 격리 스택에서 실제로 돌려 본 것(조정자, 임시 hardhat · 실제 브라우저):
  - **정의 3(AA 측 세션 익명성, 체인 채널 — G4 의 강화): 2026-12-25 에 닫았다(거래용 회로 `pi_tx`).** 닫기 전에는 발급 요청 4건을 적어 둔 zkIdP 가 체인의 `execute` 거래 하나(거절된 거래였다 — calldata 는 남는다)의
    공개 입력 `auid_s` 로 발급 기록 하나를 정확히 골랐다: 사용자 ↔ 서비스(공개 입력 arid) ↔ PPID ↔ 계정. 정의 3 은 "거래의 공개 입력 가운데 AA 가 발급 때 본 값은 (chainid, allowAgent, max_height) 뿐" 을
    전제하는데 V11 의 `auid_s`·`arid_s` 가 그 전제를 깼다. 이제 거래에는 거래 증명 π_tx 가 실린다(공개 입력 아홉 칸 — 위 "설계 노출" 항목). 같은 각본을 다시 돌린 값(조정자, 임시 hardhat · 실제 브라우저):
    zkIdP 가 발급 4건(사용자 A 셋·B 하나)의 요청 본문에서 얻는 수 전부(본문의 수 13개 + 받은 두 점에서 계산한 Cf_u·Cf_s)를 거래의 호출 데이터 워드 전부·계정 주소·영수증 로그와 견줬다 —
    거래 둘: (1) 로그인 직후의 거래(실행됨) (2) 속성을 바꿔 저장한 뒤 같은 세션의 거래(내려간 자격증명 — 옛 증명을 실어 체인이 거절). 둘 다 다시 보이는 칸은 네 기록 모두 `chainid`·`allowAgent`·`max_height` 셋뿐이고
    그 밖의 칸이 같은 기록은 0건이다 — **값으로는** 그 창의 4건 가운데 하나로 좁히지 못한다(1/4, 정의 3 의 W). 남는 것은 논문이 적은 그대로다: 같은 (chainid, allowAgent, max_height) 창의 크기
    (사용자가 적으면 작다 — `max_height` 는 지갑이 격자로 고른다)와 발급·거래의 시각(§IX). 회로가 사용자 커밋 C_u 를 열지 않고도 s_u 를 묶는 까닭과 음성 시험은 `circuits/pi_tx.circom` 머리말·
    `tests/test_pi_tx_witness.mjs`(제약을 하나씩 빼면 시험이 잡는다 — PPID·root·서명·arid 넷을 빼 봄). Opus 검토(회로·컨트랙트·발급 코드 읽기)는 회로 쪽에서 새로 생긴 건전성 구멍을 찾지 못했다.
    **닫지 못한 단서 — 내려간 자격증명의 옛 증명 거래(값이 아니라 사건으로 좁혀진다, 검토 지적 · 사용자 결정 대기).** 정직한 거래는 그때의 최신 등록부 root 를 싣는다((1) 의 거래: 그 root 뒤의 게시 0번).
    그런데 자격증명이 내려간 세션은 새 증명을 만들 수 없어 지갑이 일부러 로그인 때의 옛 증명을 내고 체인이 `StaleRegistryRoot` 로 거절한다(2026-12-11·12-19 결정 — "체인에서 거절된 거래로 보인다").
    그 거래의 `regRoot` 는 옛 root 이고((2) 의 거래: 그 뒤의 게시 4번, 그 사이 잎이 바뀐 슬롯 둘), 잎을 내린 것은 zkIdP 자신이다 — "그 root 에는 잎이 있었고 그 뒤에 빠진 계정" 으로 좁혀지고, 데모의 "속성 저장 뒤 출금" 에서는
    보통 한 계정이다(그 계정의 서비스·PPID·계정 주소가 zkIdP 에게 드러난다). 이 변경 전에도 있던 길이다(그때는 `auid_s` 가 더 직접 알려 줬다). 닫는 길: 옛 증명을 체인에 내지 않는다(위 결정과 부딪친다) /
    은퇴·교체 게시를 묶어 한 전이에 여러 계정이 들게 한다(아래 등록부 게시의 시각 채널과 같은 처방) / 한계로 둔다.
    **2026-12-25: 한계로 둔다(권고안 — 사용자 지시 "추천대로 쭉 진행", 뒤집을 수 있다).** 이 거래를 체인에 내는 것 자체가 사용자 결정(위)이고 논문의 정직한 지갑은 내지 않는 거래다 — 논문의 성질이 깨진 것이 아니라
    프로토타입이 "거절을 체인에서 보이려고" 더한 동작의 값이다. 게시를 묶는 길은 "속성 저장 즉시 등록부 반영"(2026-12-11)과 부딪친다. 시연에서 물으면 이렇게 답한다.
  - **추적 가능성(정의 4): 2026-12-25 에 닫았다(팩토리를 추적 기록 등록부에 묶음 — 사용자 지시 "추천대로 쭉 진행" 에 따라 권고안으로).** 닫기 전에는 계정 컨트랙트의 `execute` 와 팩토리의 `deploy` 가
    추적 기록 등록부를 보지 않아, 서비스 로그인을 거치지 않고 팩토리를 직접 불러 만든 계정(기록이 없어 열 수 없는 계정)의 거래가 받아들여졌다 — 기록을 요구한 곳은 서비스의 로그인·중계 검사뿐이었다.
    논문은 태그가 모든 증명 안에 있어(조건 5) 받아들여진 거래는 늘 열린다. 거래용 회로(위 정의 3) 뒤로는 호출 데이터에 `auid_s` 도 없어 체인의 거래를 여는 길이 추적 기록뿐이라, 기록 없는 계정의 거래는 누구도 열지 못했다.
    **지금**: `Mode3WalletFactory` 의 마지막 생성자 인자가 추적 기록 등록부(`traceRegistry`)다. 0 이 아니면 새 계정을 만드는 `deploy` 는 그 등록부만 부를 수 있고(`OnlyTraceRegistry`), 등록부는 `register` 안에서만 부른다 —
    배포와 기록이 한 거래라(증명이 틀리면 배포까지 되돌려진다) **이 팩토리의 계정은 기록과 함께만 생긴다**(스펙 ppid-account-trace §4.3 이 원래 적은 것). 계정 컨트랙트와 계정 주소 계산은 그대로다(계정의 생성자 인자가 아니다).
    세 곳이 같은 선을 긋는다: (가) 서비스는 등록부를 쓰는 설정(`MODE3_TRACE_REGISTRY`)이면 팩토리를 그 등록부에 묶어 배포하고, 이미 있는 팩토리의 등록부가 설정과 다르면(또는 `traceRegistry()` 가 없는
    옛 팩토리면) 까닭을 적고 멈춘다(immutable 이라 맞출 길이 없다). 대조는 팩토리를 처음 읽을 때다 — 등록 파일이 이미 승인된 재기동이면 HTTP 를 열기 전이고, 승인을 기다리다 활성화되는 첫 기동이면 그 시점에 내려간다.
    `MODE3_TRACE_REGISTRY` 가 주소 모양이 아니면 뜨지 않는다(조용히 "등록부 없음" 으로 떨어지지 않게). `tests/test_mode3_rp_relay.mjs` 의 마지막 사례가 네 갈래(열린 팩토리 + 등록부 설정 · 묶인 팩토리 + 등록부 없음 ·
    옛 팩토리 · 주소 모양이 아닌 설정)를 본다. (나) 지갑은 서비스 확인(`checkService`)에서 팩토리의 `traceRegistry()` 가 자기 설정(`config.trace.registry`)과 같은지 본다 — 열린 팩토리(0)나 다른 등록부에 묶인
    팩토리의 서비스는 `bad_factory`(detail `traceRegistry`) 로 로그인하지 않는다 — `traceRegistry()` 가 없는 옛 팩토리도 같다(`tests/test_mode3_user_core_wrapper.mjs` "서비스 확인: 팩토리의 추적 기록 등록부…"). (다) 컨트랙트 시험 `test/TraceRegistry.test.mjs` 의
    "등록부에 묶인 팩토리" 묶음: 직접 `deploy` → `OnlyTraceRegistry` · `register` 가 배포와 기록을 함께 · 증명이 틀리면 계정도 남지 않음 · 다른 등록부로는 계정을 만들지 못함.
    **남는 것**: 등록부를 끈 설정(`TRACE=0`)의 팩토리는 예전처럼 열려 있다(0 — 그 설정은 추적 기록 없이 2026-11-19 의 발급 기록 방식을 보이는 용도다). 팩토리가 어느 등록부에 묶였는지는 서비스가 배포 때 정하므로
    체인만으로는 "그 등록부가 진짜인가" 를 알 수 없다 — 지갑의 대조((나))가 그 자리를 맡는다(지갑이 견주는 등록부 주소는 zkIdP 의 설정 값이고, 감사자 키는 zkIdP 가 그 등록부에서 읽은 값이다). 가짜 계정 컨트랙트(같은 PPID 라고 답하는 다른 코드)는
    여전히 만들 수 있지만 그 주소는 어느 서비스의 계정도 아니다(주소가 팩토리와 계정 코드로 정해진다).
    추적 기록 등록부를 끈 설정의 "해시로 개봉 요청" 은 그 거래를 낸 세션이 이 RP 에 로그인한 적이 있을 때만 된다(그 세션의 로그인 증명으로 요청 — 받는 주소가 그 PPID 의 계정인지도 본다).
    토큰만 받고 체인에 직접 낸 세션의 거래는 `no_transcript` 다(`tests/test_mode3_rp_relay.mjs` 의 "해시로 개봉 요청" 사례).
  - **G5 "사용자가 고른 범위만" 과 승인 창 — 2026-12-25 에 창이 집합의 원소와 개수를 보이게 했다(권고안 — 사용자 지시 "추천대로 쭉 진행").** 래퍼 방식의 승인 창은 버튼 없이 진행한다(2026-11-30 사용자 결정 — 그대로다).
    그전에는 범위는 숫자로 보였지만 집합은 "국가: 서비스가 정한 값 중 하나" 한 줄뿐이라 원소도 개수도 보이지 않았다 — 허용 국가를 한 나라로 띄운 서비스는 그 나라인지를 정확히 아는데(논문 §VII-D 도
    "원소 하나짜리 집합은 정확한 값" 이라 적었다) 창에서는 넓은 요청과 구분되지 않았다. **지금**: "국가: KR, JP 중 하나(2개)" 처럼 서비스가 보낸 원소를 그 순서대로(스키마의 이름으로, 모르는 코드는 `#코드`) 보이고,
    원소가 하나면 "국가: KR 인지 증명합니다(값이 하나뿐이라, 증명이 통과하면 서비스가 정확한 값을 압니다)" 라고 말한다. 원소가 12개를 넘으면 앞의 12개와 "외 N개"(개수는 늘 전체).
    **가질 수 없는 값은 세지 않는다(검토 지적)**: 스키마에 없는 국가 코드·범위 밖의 수는 어떤 사용자의 값도 될 수 없다 — 그런 값을 섞어 보내면 "3개 중 하나" 로 보이는데 통과한 증명이 알리는 것은 정확한 값 하나다.
    창은 그런 원소를 개수에서 빼고 "… — 서비스가 보낸 값 가운데 이 속성이 가질 수 없는 값 2개는 세지 않았습니다" 라고 덧붙인다(이름과 이 판단은 zkIdP 에서 받은 스키마로만 한다 — 못 받았으면 전부 `#코드` 로 세어 보인다).
    창이 목록을 보이는 요청은 증명 단계가 받는 모양(정수 슬롯·정규형 10진·중복 없음·2^64 미만·256개 이하)일 때뿐이다. 원소 목록을 읽지 못하면(정규형이 아닌 원소 등) 옛 문장으로 돌아가고
    그 요청은 증명 단계가 `bad_disclosure` 로 거절한다. 만드는 곳은 순수 함수 `mode3/user/cond_set.js`(`tests/test_mode3_cond_set.mjs`), 문구는 `wallet_cond_set_list`·`wallet_cond_set_one`·`wallet_cond_set_rest`.
    창에 보이는 원소는 증명이 쓰는 원소와 같은 목록이다(지갑은 서비스가 준 root 를 믿지 않고 받은 원소로 root 를 계산한다 — `lib/mode3_wallet.js` normalizeSet).
    **2026-12-26(사용자 결정 "추천대로"): 창이 닫힌 뒤에도 볼 수 있게 `/user` 의 "연결된 서비스" 상자에 그 로그인의 "요청한 조건" 줄을 남긴다.** 세션에 남긴 요청 그대로(`loginPredicate` — 상태 응답의 세션에 싣는다)를
    창과 같은 함수(`mode3/user/cond_set.js` 의 `conditionLines`)로 그려 글자까지 같다: zkTWO 는 "출생연도 1900–2007 · 국가: KR, JP 중 하나(2개)", 조건 없는 zkONE 은 "없음 — 이 로그인 요청에는 조건이 없었습니다."(이 페이지가 열 때 스키마를 못 받았으면 원소는 새로 고칠 때까지 `#코드` 다).
    줄은 그 로그인의 **요청**을 말한다 — 서비스가 거절했거나 창을 닫아 멈춘 로그인의 세션도 목록에 남으므로 "증명했다"·"로그인했다" 고 하지 않는다(검토 지적). 상태 응답에는 조건 줄이 쓰는 칸만 싣는다(범위의 lo·hi, 집합의 slot·members).
    원소 이름은 zkIdP 에서 받은 스키마로만 붙인다(이 페이지가 "내 속성" 카드를 위해 늘 받는 것이라 조건 있는 세션 때문에 새 요청이 생기지 않는다). 그 칸이 없는 옛 세션에는 줄을 내지 않는다.
    이름을 붙이려고 속성 스키마(`/cia/attr_schema`)를 받는데, **서비스 로그인 요청마다 조건이 있든 없든 한 번** 받는다 — 조건 있는 요청에서만 받으면 zkIdP 가 그 요청의 유무로 조건 서비스의 로그인을 가려낸다(G4).
    **남는 것**: 술어(범위·집합)는 여전히 서비스가 요청마다 정하고 인증서(`cert_s` = arid·오리진·pk_trace)는 그것을 덮지 않는다 — 논문의 서비스는 honest-but-curious 라 요청을 바꿔 가며 좁히는 서비스는 모형 밖이다.
    사용자는 이제 무엇이 드러나는지 **보지만**, 승인 버튼이 없어 창을 닫는 것 말고는 고르지 않는다(걸음을 줄인 2026-11-30 결정의 값이다). 고르지 않은 길: 좁은 술어에만 확인 받기(걸음이 는다) ·
    zkIdP 가 승인 때 허용 술어를 인증서에 넣기(프로토콜 변경).
  - **G3 와 등록부 게시의 시각 채널(논문 §IX "Issuance has the same signature").** 로그인의 `regRoot`(공개 입력) → 등록부 체인의 그 게시(`Published`)에서 바뀐 슬롯(`SlotUpdated`)을 읽으면,
    새 자격증명 직후의 로그인에서 그 사용자의 슬롯 번호가 나온다. 잰 값: 사용자 A 의 zkONE 첫 로그인 → 슬롯 0, 속성 저장 뒤 zkTWO 로그인 → 슬롯 0, 사용자 B → 슬롯 1 — 두 서비스가 같은 슬롯으로 A 를 잇는다.
    공격 ② 의 "0쌍" 은 식별자 값이 같은 쌍의 수이고 이 채널은 견주지 않는다. 논문이 한계로 적은 것(게시를 묶으면 집합이 커진다)이고 프로토타입은 곧바로 게시한다.
    **2026-12-25: 한계로 둔다(권고안 — 사용자 지시 "추천대로 쭉 진행", 뒤집을 수 있다).** 게시를 주기로 묶으면 줄지만 새 자격증명 직후의 첫 로그인이 그 주기만큼 기다리고, "저장 즉시 반영" 과 부딪친다.
  - **G10 "서비스의 기록을 쥔 쪽도 열 수 없다" 와 §VII-H — 이 프로토타입(V11, 태그 없는 개봉)에서는 성립하지 않는다(2026-12-26 셀프 피드백에서 적음. 설계의 값이고 고친 것은 없다).**
    논문 v8 은 세션마다 꼬리표(서비스·AA 2-of-2 키로 잠근 값)를 두어 "서비스 혼자, AA 혼자, 서비스의 기록을 얻은 바깥 사람 누구도 열지 못한다" 고 하고(G10), §VII-H 는 그것을
    "새어 나간 서비스 기록으로 AA 가 혼자 잇는 기록 결합" 과 다른 점으로 든다. 프로토타입은 2026-11-19 에 꼬리표를 걷고(사용자 결정 "trace tag 없는 개봉") 서비스가 받는 가명을 `auid_s` 로 두었다 —
    zkIdP 는 발급 때 Google 계정과 `auid_s` 를 함께 보고 서명하며(`cia.js` 의 `/cia/issue`), 그 값이 토큰의 sub 로 서비스에 간다. 그래서
    (가) 받은 값을 전부 적는 zkIdP(논문의 공격자)는 서비스의 로그인 기록(`auid_s` ↔ PPID·계정)을 얻으면 — 건네받든 새어 나오든 — 서비스의 협조 없이 사용자를 찾는다.
    (나) 적지 않는 zkIdP(라이브 기본 — 추적 기록 전용)도 그 기록에 `r_rp` 가 함께 있으면 `auid_s = Poseidon(T_AUIDS, auid, arid, r_rp)` 를 계정 × RP 마다 다시 계산해 찾는다(공격 ③ 의 "공모" 장면이 이것이다).
    서비스의 기록과 내보내기에는 `auid_s`·`r_rp` 가 둘 다 있다. 논문 서론이 옛 프로토콜 PairCT 의 약점으로 적은 모양("발급자가 가명 관련 값을 직접 서명하고, 서비스의 기록과 합치면 세션이 열린다")과 같다.
    성립하는 쪽: 서비스 혼자(계정 목록·auid 가 없다), zkIdP 혼자(거래용 회로 뒤로 체인에 `auid_s` 가 없다 — 위 정의 3), zkIdP 가 아닌 바깥 사람이 서비스 기록만 쥔 경우는 여전히 찾지 못한다.
    사용자의 10-10 자료는 이 길을 "IdP + RP 공모: 같은 auid_s 로 uid ↔ PPID 연결 (의도된 추적성)" 이라 적었고 논문도 AA–서비스 공모를 모형 밖에 둔다 — 다만 논문이 주장한 "서비스 기록이 새어도 AA 는 못 연다" 는 이 구현의 성질이 아니다.
    시연 대본의 결론 표는 이에 맞춰 공격 ③ 을 "두 방식 모두 찾는다" 로 고쳤다(`docs/MODE3_DEMO_SCRIPT.md`). 닫으려면 논문의 꼬리표(서비스 몫의 키 없이는 열리지 않는 값)로 돌아가야 한다 — 프로토콜 변경이라 하지 않았다.
  - **G4 와 서비스의 요청(고침).** 서비스가 zkIdP 의 발급자 정보·공개키를 로그인 검증 중에 받아(재기동 뒤 첫 로그인·10분 캐시 뒤 — 잰 값: 발급 3.4초 뒤 `openid-configuration`·`jwks.json`),
    받는 것을 전부 적는 zkIdP 가 그 요청의 원 주소로 방금 발급한 로그인의 서비스를 알 수 있었다. 이제 기동 때와 고정 주기(`MODE3_IDP_KEYS_REFRESH_MS`, 기본 30000ms — 1000~3600000 밖이면 기동 거부)에만 받고,
    검증은 받아 둔 것만 쓴다(받아 둔 키에 없는 kid 의 토큰은 다음 주기까지 `bad_id_token`).
  - **G4 와 체인 노드.** 논문에서 지갑은 체인을 스스로 읽는다. 분리 데모에서는 브라우저·서비스가 읽는 노드(n1)가 zkIdP 와 같은 PC 에 있다 — 노드의 요청 본문까지 적는 운영자는 로그인마다 서비스(팩토리)·PPID·pk_i 를
    본다. 데모 배치의 한계다(실제 배치는 노드를 다른 주체가 돌린다). 스펙 2026-11-20 §5 의 "계정 주소는 브라우저에서 계산" 은 구현돼 있지 않고, 구현해도 팩토리 읽기는 남는다.
  - 깨지 못한 것(Opus 검토 다섯 — 코드 읽기): 남의 계정으로 증명·거래(G1·G2·G11), 서명·증명의 재사용과 바꿔치기(G7), 피싱 오리진(G6), 폐기 뒤의 옛 root(G8), 추적 기록의 위조·누명과 2-of-3 개봉(G10 가운데 "절차를 거친 개봉" 쪽 — 서비스의 기록을 쥔 zkIdP 는 아래 G10 항목),
    회로의 비트 폭·마스크·꼬리표, zkIdP 로 가는 요청의 꼴(같은 사용자가 두 서비스에 번갈아 로그인해도 발급 본문 19칸에 서비스마다 고정인 칸이 없다 — 실제 브라우저로 잼).
  - 논문의 모형 밖이라 따로 둔 것: 화면에서 뺀 "서비스의 Google 로그인" 의 서버 경로(`/api/rp/google`·`rp_info.social.google`)가 남아 있고 Google 중계가 토큰의 aud 를 돌아갈 서비스와 묶지 않는다
    (악의적 서비스가 다른 서비스의 클라이언트로 받은 토큰으로 그 서비스의 쿠키 계정에 들어가는 길 — 코드 읽기, 실행 확인 안 함), 인증 없는 `/cia/register_rp` 대기 200칸(가용성),
    인증 없는 `/api/mode3/sessions`(논문 §IX 가 데모 인터페이스로 적었다), 같은 `execute` 를 다른 계정으로 먼저 실으면 서비스가 준 해시는 `NonceMismatch` 인데 송금은 실행된 경우의 화면 문장,
    같은 서비스에 다시 로그인할 때 옛 세션 키를 체인에서 끝내지 않고 지우는 것(스펙 no-rcl §10 의 "사용자도 키를 쥐고 있다" 는 다시 로그인하기 전까지만 참이다).

## 하지 말 것 / 재시연

- **옛 상태 파일(cia_state.json version 2 이하, mode3_wallet_state.json version 5 이하, 키 없는 mode3_rp_registration.json)을 새 서버에 물리지 않는다.** IdP 는 기동을 거부하고 스냅은 세션을 비운다. `cia_state.json` v3·v4 는 기동 시 v5 로 이행된다(v3 의 used_rs 는 버려지고 기존 RP 등록은 승인된 것으로 남는다 — v4 의 발급 기록은 형식이 바뀌어 비워진다). `mode3_wallet_state.json` v5 이하는 등록은 유지하고 세션이 비워진다(v6 부터 `registration.userCred` — 없으면 다음 로그인이 새로 받는다). `mode3_rp_registration.json` v2 는 v3 로 이행된다(`X_svc`·`x_svc` 조각은 유지, `factoryAddress`·`verifierAddress` 는 비운다). 그 밖의 옛 형식이거나 origin 이 다른 `mode3_rp_registration.json`은 RP 가 기동 시 새로 등록한다 — 옛 RP 조각(x_svc)도 버려지므로 이전 로그인 로그의 태그는 더 이상 열 수 없다.
- **IdP 상태 v7 → v8 이행(2026-09-24)**: 기동 시 자동으로 `accounts[uid].sessions = []` 를 만든다(코드 변경 불필요, 폐기 트리·
  epoch·계정은 그대로). 이행 **전에** 발급된 세션은 기록이 없어 세션 단위로 폐기할 수 없다 — `max_height` 만료로만 끝난다.
  새로 발급받은 세션부터 스냅·관리자 페이지의 세션 폐기가 듣는다. 스냅 상태 파일은 이 이행에서 손대지 않는다.
- **옛 상태 파일(`cia_state.json` version 11 이하)을 새 IdP 에 물리지 않는다.** IdP 가 기동을 거부한다(V11 은 이행 없음) — 재시연 세트로 새로 시작한다.
- **`cia_state.json`을 지우지 않는다.** 체인의 `RevocationLog.root`와 어긋나 스냅의 `syncRevocationTree`가 root 불일치로 전원을 막는다(Mode 2의 `idp_state.json`과 같은 이유). IdP 는 기동 시 로컬 트리를 온체인 root 와 대조해 어긋나면 `root 불일치`로 기동을 거부하므로, 지웠다면 아래 재시연 세트를 통째로 다시 한다.
- 재시연은 **한 세트로만**: hardhat 노드 재시작 → 위 "처음 한 번" 2~3(재배포, `.env`의 `CIA_LOG_ADDRESS`·`MODE3_MIRROR_ADDRESS`·`CIA_MIRRORS` 갱신) →
  `mode3_rp_registration.json` 의 `factoryAddress`·`verifierAddress`·`attrGateAddress` 삭제(로그 주소가 바뀌면 팩토리도 새로 배포해야
  한다 — 셋을 지우면 RP 가 다시 배포한다. `factoryAddress` 만 지우면 옛 검증기를 다시 물린다) → `cia_state.json`·`mode3_wallet_state.json`·
  `mode3_wallet_rcl.json`·`mode3_rp_registration.json`·`mode3_rp_logins.jsonl` 삭제 → 세 서버 재시작.
  `cia_keys.json`은 그대로 둬도 된다 — 게시 서명이 로그 주소를 덮으므로 같은 키로 재배포해도 옛 로그의 게시를 새 로그에 재생할 수 없다.
  **`snap` 모드로 시연 중이었다면 zk 스냅 페이지의 "스냅 초기화"(`reset`)도 함께 누른다** — 등록 비밀은 상태 파일이 아니라 MetaMask 안에
  있어서 파일만 지우면 스냅 쪽에 옛 등록이 남고 다음 "등록" 이 `already_registered` 로 막힌다.
  **web 모드로 시연 중이었다면 사용자 페이지의 "모두 지우기"(또는 127.0.0.1:5100 의 사이트 데이터 삭제)도 함께 한다** —
  스냅 초기화에 해당한다.
- **등록 직후 스냅 저장 실패 복구 절차(2026-09-23 점검 주목 Minor)**: `snap` 모드에서 `POST /wallet/register` 가 201 로 이미
  끝난 뒤(에이전트 상태 파일에는 등록이 남았다) 탭이 닫히거나 MetaMask 를 거절해 스냅 쪽 `storeRegistration` 이 실패하면
  스냅은 `attrs` 가 빈 `registration_incomplete` 로 굳는다. **부분 복구는 안 된다** — "스냅 초기화" 만 하거나 상태
  파일만 지워도 다시 등록하면 IdP 쪽에 그 uid 가 이미 등록돼 있어 `/cia/register` 가 409 를 내고 같은 골목으로
  돌아온다. 유일한 출구는 **IdP·에이전트·스냅 세 보관소를 한꺼번에 비우는 재시연 세트**(위 문단)뿐이다.
- `mode3_wallet_rcl.json`(스냅의 폐기 트리 체크포인트, 공개 데이터)은 지워도 되고 안 지워도 된다 — 로그 주소가 바뀌면 자동으로
  무시되고, 지우면 첫 로그인이 창세기부터 재생한다. 강제로 다시 재생시키려면 `POST /wallet/rcl/reset`(본문 `{confirm:true}`).
  경로는 `MODE3_WALLET_RCL_CACHE` 로 바꿀 수 있다(기본값은 `MODE3_WALLET_STATE_FILE` 과 같은 디렉터리의 `mode3_wallet_rcl.json`).
- **커밋 `4aa5589`(2026-09-25) 이전에 배포된 RP 팩토리는 못 쓴다.** 그 커밋이 `Mode3Wallet` 바이트코드를 바꿔서, 스냅의
  참조 코드 대조가 옛 팩토리를 `bad_factory`(`detail: factory_code_mismatch`)로 거절한다. 전에 띄워 둔 데모 스택을 다시
  올린다면 `mode3_rp_registration.json` 의 `factoryAddress`·`verifierAddress` 를 지우고 RP 를 재시작해 **팩토리를 새로
  배포**한다(위 재시연 세트를 통째로 타도 된다). 스냅 쪽 참조는 `artifacts/` 를 런타임에 읽으므로 커밋된 해시 파일은
  없다 — 코드 쪽은 `npx hardhat compile` 이면 끝난다.
  **그 `npx hardhat compile` 이 첫 단계다**(2026-09-25 최종 리뷰 F-5). `artifacts/` 는 gitignore 대상인데 팩토리 **배포**
  (`lib/mode3_onchain.js` `deployFactory`)와 스냅의 **참조 코드 대조**(`verifyReferenceCode`)가 *같은* 디렉터리를 읽는다.
  컴파일하지 않고 띄우면 RP 가 옛 바이트코드로 팩토리를 배포하고 참조 대조는 같은 옛 산출물과 비교하므로 **통과해 버린다** —
  그런데 JS 의 `payloadDigest` 는 새 16워드 형식이라 `factory_code_mismatch` 가 아니라 **모든 `execute` 가 `BadSignature`**
  로 실패한다. 증상이 원인에서 멀어 훨씬 찾기 어렵다.
  같은 이유로 **재배포 기준선은 `4aa5589` 에 고정돼 있지 않다**: solc 가 소스 텍스트의 메타데이터 해시를 바이트코드에 넣으므로
  `Mode3Wallet.sol`·`Mode3WalletFactory.sol` 은 **주석만 고쳐도** 배포 코드가 바뀐다(실측: 최종 리뷰 F-4 의 주석 한 줄로
  `Mode3Wallet`·`Mode3WalletFactory` 의 `deployedBytecode` 가 길이는 그대로인 채 값이 달라졌다 — `PiCredVerifier` 는 그대로).
  그 두 파일을 건드린 커밋 뒤에는 팩토리를 다시 배포한다.
- 데모 계정은 `cia.js`의 `DEMO_ACCOUNTS`(`testuser`/`password123` → uid 12345, `alice`/`alicepw` → uid 67890). 스냅 에이전트는 한 계정만 등록한다.
- `CIA_ADMIN_SECRET` 없이 띄운 IdP 에서 사용자 페이지의 폐기를 누르지 않는다 — 자기 폐기는 시크릿 없이도 되지만 복구(`set_disabled`)와 게시는 503 이라 계정이 되돌릴 수 없게 비활성으로 남는다.
- **한계**: 트랜잭션 해시로 개봉을 요청하는 경로는 체인을 읽을 수 있는 누구나 이 RP 의 트랜잭션에 대해 개봉을 신청할 수 있게
  한다 — IdP 는 여전히 RP 서명·`wrong_arid`·운영자 승인으로 걸러내고 `D_svc` 는 응답에 나오지 않지만, 신청 자체는 막지 않는다.
  `GET /api/mode3/open/:id` 결과 조회도 인증이 없어 승인 뒤 누구나 uid 를 읽을 수 있다(데모 한정).

## 설치 없는 패스키 경로 (`passkey-web`, 2026-11-17)

스펙 `docs/superpowers/specs/2026-11-17-mode3-passkey-web-design.md`. MetaMask·스냅·에이전트 없이 **브라우저와 패스키만**으로 도는 네 번째 지갑 모드다. 사용자 페이지는 웹 모드 앱(`mode3/user/`)이고,
호스트 PC 의 비밀 없는 정적 서버(`mode3_user_static.js`, `MODE3_WALLET_SECRETS=passkey-web`)가 `https://wallet.zkd.test:5100` 으로 낸다. salt 는 패스키(PRF)에서 유도하고 금고에 두지 않는다(2026-11-20 부터 10분 보관도 없다 — 아래 "salt 를 저장하지 않는다") — 다만 아래
"예외 — 속성 커밋먼트 도구 기록"(평문)이 있으니 "어디에도 저장하지 않는다" 는 아니다(유도식은 위 "패스키 경로"와 같다 — 바뀌지 않는다). 회로·컨트랙트·IdP 는 바뀌지 않는다.

- **준비(처음 한 번, 사용자가 직접)**: `bash scripts/zkd_tls_setup.sh` — sudo 가 필요하다(`libnss3-tools` 설치·`/etc/hosts` 에 네 이름 추가·데모 CA 를 Chrome 신뢰 저장소에 등록). 끝나면 **Chrome 을 완전히 다시 시작**한다.
  데모 CA(`.local/zkd-ca/`, `ZKD_CA_DIR` 로 바꾼다)는 이름 제약(`zkd.test`·`127.0.0.0/8`·데모 망)이 있어 키가 새도 다른 사이트를 사칭하지 못한다. 데모 망(`ZKD_DEMO_NET`)을 바꾸면 CA 를 새로 만들고 Chrome 에 다시 등록해야 한다.
  `.local/` 은 `.gitignore` 에 있다(CA 개인키가 공개 저장소로 가지 않게). CA 위치가 저장소 안인데 ignore 되지 않으면 스크립트·`zkd_ca_create` 가 아무것도 바꾸기 전에 `BLOCKED: … .gitignore …`(종료 2)로 멈춘다.
  `/etc/hosts` 는 새 내용에 원래 블록 밖 줄이 그대로 있을 때만 설치한다(아니면 `BLOCKED`, 그대로 둔다).
  이 스크립트는 Claude 가 실행하지 않는다.
- **리셋(매번)**: `WALLET_MODE=passkey-web bash scripts/demo_split_start.sh`(`HEIGHT_GRID`·`TTL_BLOCKS`(기본 5)는 정적 서버의 환경변수로 넘어가고, `AUTO_APPROVE=1` 은 스크립트가 기동 뒤 IdP 관리자 API 로 RP 등록을 직접 승인하게 한다). 준비가 안 됐으면(`ca.crt`·`ca.key` 없음, `SPLIT_*_IP` 가 IPv4 가 아니거나 CA 의 이름 제약 망 밖, 네 이름이 hosts 에 없거나 현재 주소와 다름)
  **아무것도 내리기 전에** `BLOCKED: 먼저 bash scripts/zkd_tls_setup.sh` 로 멈춘다. 통과하면 사용자 앱·속성 도구 번들을 다시 빌드하고, 네 서버 인증서(30일, SAN = 이름 + IP)를 데모 CA 로 발급해
  VM 세 곳의 `~/zkd-demo/tls/` 에 CA 공개 인증서와 함께 보내고(개인키는 600), 각 `role.env` 에 `MODE3_TLS_CERT`·`MODE3_TLS_KEY`·`NODE_EXTRA_CA_CERTS` 를 넣는다. 터널(`SPLIT_IDP_TUNNEL`·`SPLIT_RP_TUNNEL`)은
  이 모드에서 **강제로 꺼진다**(브라우저가 이름으로 바로 간다). 발급 인증 정책은 기본 `key`(2026-11-19 — 아래 "패스키로 zkIdP 에 로그인"; `ISSUE_AUTH=code` 로 띄우면 11-18 까지처럼 로그인마다 인증 창을 거친다). 끝낼 때도 같은 모드로 `WALLET_MODE=passkey-web bash scripts/demo_split_start.sh stop`(정적 서버 :5100 을 찾는다). 이 모드의 내림 단계는 snap 이 :5100 에이전트를 내리듯 **한 머신 데모의 :5100 정적 서버도 함께 내린다**.
  지갑 인증서 SAN 은 `wallet.zkd.test`·`127.0.0.1` 뿐이다(정적 서버는 127.0.0.1 에만 열린다).
- **주소 넷(포트 포함, R-1)**: 지갑 `https://wallet.zkd.test:5100/`(속성 도구 `/attr.html`) · zkIdP `https://idp.zkd.test:4100/user` · zkONE `https://zkone.zkd.test:3100/` · zkTWO `https://zktwo.zkd.test:3101/`.
  IP 주소로 열면 패스키가 동작하지 않는다 — 반드시 이름으로. 서버 간 호출(RP→IdP)과 상태 확인은 IP 로 부르고 인증서의 IP SAN 으로 검증한다(`CIA_PUBLIC_URL`·RP 의 `MODE3_CIA_URL` = `https://<IdP IP>:4100`).
  정적 서버는 호스트 PC 에서만 열린다(`wallet.zkd.test` → `127.0.0.1`) — 다른 PC 의 브라우저에서는 이 데모 지갑을 열 수 없다.
- **흐름(스펙 §2 1~8)**: ① 준비 → ② 리셋 → ③ 지갑 페이지에서 "패스키 만들기"(PRF 를 켜고 한 번 더 계산해 같은 값인지 확인) 또는 "이미 있는 패스키 쓰기" → ④ 속성 도구에서 커밋먼트(salt 는 "salt 보기"에서 복사)
  → ⑤ 서비스에서 "zkIdP 로 로그인" → 팝업 → (미등록이면) zkIdP 인증 창에서 아이디·비밀번호·auid 로 등록 → 돌아와 패스키로 salt → 등록·발급·로그인(팝업 하나에 패스키 최대 한 번)
  → ⑥ 이후 **로그인은 zkIdP 인증 창 없이 패스키 한 번**(2026-11-19), 재검증·출금도 창마다 패스키 한 번(2026-11-20 — salt 를 보관하지 않는다. 세션 요청은 세션키 서명뿐이라 묻지 않는다) → ⑦ 저장소를 잃으면 "이미 있는 패스키 쓰기" 와 복구 카드 → ⑧ 데모 리셋은 데모 세대 규칙대로 옛 등록·세션을 지우고 **패스키 연결(credential ID)도 끊는다**(2026-11-18 사용자 요청 — 그전에는 연결을 남겼다). 리셋 뒤 지갑 페이지는 패스키 설정 카드부터 다시 보이고,
  패스키 자체는 인증기(Google 비밀번호 관리자 등)에 남아 있어 "이미 있는 패스키 쓰기" 로 같은 salt 를 다시 잇는다("패스키 만들기" 는 새 패스키 = 새 salt). 화면의 "모두 지우기" 는 지금처럼 연결을 남긴다(`core.wipe()` 기본값 — 리셋만 `keepPasskey: false`).
- **표기 — "zk 클라이언트"(2026-11-18)**: 이 모드에는 MetaMask 스냅이 없으므로 화면 어디에도 "스냅" 을 쓰지 않고 지갑 자리를 **zk 클라이언트**라 부른다. 문구 사전(`mode3/common/strings.js`)의 `noSnap` 이 켜지면
  항목의 `ko_pk`·`en_pk`(따로 쓴 문구)를, 없으면 낱말만 바꾼 문구(`noSnapText` — "zk 스냅"·"스냅 에이전트"·"스냅" → "zk 클라이언트", 조사도 함께)를 낸다. 켜는 것은 `Demo.setWalletKind`(`mode3/common/demo.js`)다 —
  `Demo.init` 이 같은 오리진의 `/mode3/health` 를 읽어 지갑 서버면 `secrets`, IdP·서비스면 `walletKind` 가 `passkey-web` 일 때 켠다(값은 `localStorage` 의 `mode3.walletKind` 에 남겨 다음 열기에는 처음부터 맞게 그린다.
  처음 한 번은 상태 응답이 오기 전 잠깐 옛 문구가 보일 수 있다). 속성 도구만은 상태 조회를 부르지 않는다(정적 자원만 받는다는 약속) —
  리셋 표시 파일 `/attr/dist/reset.json` 의 `walletKind`(분리 데모 스크립트가 `epoch` 와 함께 쓴다)와 지난 값으로 안다. IdP·서비스는 지갑 모드를 스스로 알 수 없어 기동 때 `MODE3_WALLET_KIND` 로 받는다(분리 데모 스크립트가 `WALLET_MODE` 를 그대로 넘긴다 — 문구에만 쓴다).
  속성 도구 상단 바의 "스냅" 메뉴는 이 모드에서 숨긴다(첫 화면으로는 왼쪽 이름이 간다). 다른 모드(snap·passkey·web)의 문구는 바뀌지 않는다.
- **이 모드에 없는 것은 화면에서 숨긴다(2026-11-18, 화면을 보고 정리)**: 서비스 페이지의 "시연: Race (2)" 체크박스(블록을 진행시키는 에이전트 전용 — 체크가 남아 있어도 "멈춤" 을 보내지 않는다)와
  로그인 창의 Google·네이버 버튼(이 모드에서 동작하지 않는다), 사용자 페이지 "연결된 서비스" 의 `allowAgent` 줄(대리 전송할 에이전트가 없다). 모두 `<html data-wallet-kind="passkey-web">` 를 보는 CSS·분기라 다른 모드에는 영향이 없다.
  "보관 상태"·"ETH 출금" 설명도 이 모드의 문구(`ko_pk`)를 쓴다(복구 코드·창에서 확인 대신 패스키·바로 진행).
- **승인 창에 승인·거절 단계 없음(2026-11-18)**: 이 모드의 승인 창은 요약만 보이고 **바로 진행한다** — 로그인·세션 요청·온체인 출금 모두. 서비스 페이지에서 누른 것이 곧 실행이므로, 출금도 창에서 한 번 더 묻지 않는다.
  `/user/config` 의 `popupConsent` 가 false 일 때의 동작이고, `MODE3_POPUP_CONSENT=1` 로 정적 서버를 띄우면 다시 켜진다(`0` 은 끔, web 모드의 기본은 켬). RP 인증서·오리진 검사와 IdP 인증 창(아이디·비밀번호·auid)은 그대로다.
- **패스키로 zkIdP 에 로그인(2026-11-19, 스펙 `docs/superpowers/specs/2026-11-19-mode3-passkey-proof-login-design.md`)**: 이 모드에서 zkIdP 의 본인 확인은 아이디·비밀번호가 아니라
  "이 계정 auid 의 s_u 를 안다" 는 증명(π_IdP)이다 — 패스키는 지금 것 하나 그대로이고 IdP 는 패스키를 보지 않는다. 스크립트가 이 모드의 IdP 를 `CIA_ISSUE_AUTH=key` 로 띄우고,
  IdP 는 그 정책을 `/cia/public_keys` 의 `issueAuth` 로 알린다. (1) **서비스 로그인**: 등록된 지갑은 인증 창으로 가지 않고 승인 창에서 패스키 한 번 → 발급·로그인으로 끝난다.
  로그인(새 세션 발급)은 패스키를 묻는다(`core.withSalt(fn, { fresh: true })` — 2026-11-20 부터는 저장된 보관분이 없어 `fresh` 가 아닌 창도 salt 가 필요하면 묻는다) — 승인 단계와 비밀번호 창이 없는 이 모드에서 로그인에 닿는 사람 손이 이 한 번이다.
  (2) **zkIdP 페이지**(`/user` 로그인 카드)에 "패스키로 로그인" 버튼: zkIdP 가 그 브라우저 세션에 1회용 챌린지를 내고(`POST /cia/user/login_challenge`, 180초) 지갑 창(`mode3-idp-login`)이
  `ctx = Poseidon("MODE3CTXLOGIN", nonce)` 로 증명을 만들어 돌려주면 `POST /cia/user/login_proof` 가 세션을 세운다. **지갑 창은 IdP 오리진이 연 창에만 답한다**(다른 사이트가 자기 챌린지로
  증명을 받아 가지 못하게 — `origin_mismatch`). (3) **그대로인 것**: 가입·첫 등록·계정 복구는 아이디·비밀번호(인증 창)이고 비밀번호 로그인 폼도 남는다 — 패스키를 잃었을 때 연결 해제·계정 삭제의 수단이다.
  `code` 정책의 IdP 는 증명 로그인을 받지 않는다(`403 proof_login_disabled`, 버튼도 숨는다) — 스냅 데모에서는 비밀번호가 계정 관리의 관문으로 남는다. 새 사유: `login_challenge_expired`·`proof_login_disabled`.
  대가: 본인 확인이 "비밀번호 + 패스키" 에서 "패스키" 하나로 줄고, 지갑 오리진의 코드가 닿는 범위가 zkIdP 계정 관리(속성 변경·연결 해제·삭제)까지 넓어진다(스펙 §5).
  테스트: `tests/test_mode3_user_passkey_web_proof.mjs`(browser, key 정책), `tests/test_cia_accounts.mjs`(챌린지·증명 로그인), `tests/test_mode3_user_core_passkey.mjs`(`fresh`·`idpLoginProof`).
- **OIDC 와 zk-Delegation 비교(2026-11-19, 스펙 `docs/superpowers/specs/2026-11-19-mode3-oidc-comparison-design.md`)**: 같은 사용자가 두 방식으로 로그인해 보면 각자가 **실제로 받은 값**이 화면에 찍힌다.
  (1) 서비스 로그인 창의 **"zkIdP 로 로그인 (일반 OIDC · 비교용)"**: zkIdP 가 보통의 OIDC 공급자로 동작한다(인가 코드 + PKCE, `/oidc/authorize`·`/oidc/token`) — 동의 화면이
  "〈서비스〉(rid …)에 내 uid 를 알려 줍니다" 를 보이고, 서비스는 `sub = uid`·`aud = rid` 인 ID 토큰을 받는다. (2) **서비스 화면**의 "zkIdP 가 이 서비스에 알려 준 것" 칸이 받은 토큰의
  sub·aud 를 보인다 — 일반 OIDC 는 `uid`·`rid` 그대로, zk-Delegation("zkIdP 로 로그인")은 `auid_s`·`arid_s`(로그인마다 다른 값)와 `PPID`(이 서비스에서만 같은 값). 토큰 본문을 펼쳐 볼 수 있다.
  (3) **zkIdP 관리자 화면**(`/admin` "uid ↔ auid 대응" 표)의 그 계정 줄에 "일반 OIDC 에서 본 서비스"(이름·`rid`)와 "zk-Delegation 에서 본 서비스"(`arid_s` — 어느 서비스인지 모름)가 나란히 있다.
  zkTWO 에서도 해 보면 일반 OIDC 는 두 서비스가 같은 `uid` 를 받고, zk-Delegation 은 `auid_s`·`PPID` 가 서비스마다 다르다. 일반 OIDC 는 `CIA_PLAIN_OIDC=1`(zkIdP)·`MODE3_RP_ZKOIDC=1`(서비스)일 때만 켜지고
  스크립트는 passkey-web 에서 기본으로 켠다(`PLAIN_OIDC=0` 으로 끔). zkIdP 는 계정마다 가장 최신 `lastOidc`·`lastAridS` 하나씩만 남긴다(이력 없음 — `arid_s` 를 남기는 것은 D1 의 예외).
  일반 OIDC 로 만든 서비스 계정과 zk-Delegation(PPID) 계정은 서로 다른 서비스 계정이다. 일반 OIDC 로그인에서는 zk 기능(내 계정에서 출금)을 쓸 수 없다(Google·네이버 로그인과 같다).
- **실제 Google 로그인(2026-11-19, 데모 시나리오 3·4)**: passkey-web 에서 서비스 로그인 창의 "Google 계정으로 로그인" 이 다시 보인다(Google 클라이언트 ID 가 있을 때). Google 은 `*.zkd.test` 를 돌아올 주소로 받지 않으므로
  서비스는 리디렉션식(암묵 흐름)으로 다녀오고, 돌아올 주소는 지갑 정적 서버의 **`https://127.0.0.1:5100/google-relay`** 다 — 그 화면이 토큰 조각을 로그인을 시작한 서비스 페이지로 넘긴다(아는 서비스 오리진으로만).
  **준비(사용자, 한 번)**: Google Cloud 콘솔 → 그 OAuth 클라이언트(웹 애플리케이션) → "승인된 리디렉션 URI" 에 `https://127.0.0.1:5100/google-relay` 추가. 서비스마다 다른 클라이언트를 쓰려면
  `RP1_GOOGLE_CLIENT_ID=… RP2_GOOGLE_CLIENT_ID=…` 로 띄운다(토큰의 `aud` 가 서비스마다 달라진다. 없으면 IdP 래퍼와 같은 공유 ID). 로그인 뒤 서비스 화면의 "Google 이 이 서비스에 알려 준 것" 칸에
  `sub = uid`·`aud = rid` 와 토큰 본문이 보인다 — zkTWO 에서도 같은 `sub` 다. 실제 Google 콘솔·계정으로는 아직 확인하지 못했다(자동 테스트는 대역 발급자: `tests/test_mode3_user_passkey_web_proof.mjs`).
- **"받은 것·검증한 것" 그림(2026-11-19, 데모 시나리오 6·7 — `mode3/common/flow_figure.js`)**: 로그인 때 각자가 무엇을 받아 무엇을 검증했고 무엇을 알 수 없는지를 각자의 화면에 그린다. 값은 그 로그인의 실제 값이다(공개값뿐).
  (1) **zkIdP 관리자 화면**(`/admin` "uid ↔ auid 대응" 표의 "그림" 버튼): 그 계정의 가장 최근 발급에서 받은 것(uid·auid_s·arid_s·C_u·C_s·만료 높이·π_IdP), 검증한 것(계정·π_IdP 의 네 가지·높이),
  알 수 없는 것(어느 서비스인지·s_u·속성 값·임시 공개키), 돌려준 것(토큰 서명·ID 토큰). zkIdP 는 계정마다 그 값 한 벌(`lastIssue`)을 덮어써 둔다(이력 없음, tag·증명은 남기지 않는다).
  (2) **서비스 화면**("알려 준 것" 칸 아래): zk-Delegation 로그인이면 받은 것(π_RP·PPID·arid·auid_s·arid_s·pk_i·만료 높이·두 root·챌린지·세션키 서명), 검증한 것, 알 수 없는 것(uid·auid·속성 값·s_u).
  Google·일반 OIDC 로그인이면 받은 ID 토큰(iss·sub·aud·nonce), 검증한 것, 그리고 **알게 되는 것**(uid 가 모든 서비스에서 같다·발급자가 어느 서비스인지 안다). 좁은 칸에서는 세 칸이 위아래로 쌓인다.
- **trace tag 없는 개봉(2026-11-19, 스펙 `docs/superpowers/specs/2026-11-19-mode3-trace-without-tag-design.md` — 모든 모드 공통)**: π_cred 와 거래에서 트레이스 태그(와 `pk_trace`)를 뺐다 — 공개 입력 34 → 29개
  (`[10]` disc_mask … `[25]` auid_s `[26]` arid_s `[27]` r_s `[28]` counter, 정본은 `lib/mode3_onchain.js` `PUB_INDEX`). `Mode3Wallet.execute` 의 배열·서명 다이제스트·`Mode3Auth` 이벤트에도 태그가 없다.
  개봉은 서비스 관리자가 요청하면 서비스가 **그 PPID 의 가장 최신 로그인(또는 그 거래)의 증명 한 벌**을 zkIdP 에 내고(공개 입력에 PPID·arid·auid_s), zkIdP 관리자가 승인하면 **발급 때 남긴 `auid_s → uid` 기록**
  (계정마다 최근 500개)에서 uid 를 찾아 돌려준다. 복호·조각이 없다. **zkIdP 가 기록을 가지므로 체인의 `auid_s` 만으로도 zkIdP 는 거래의 주인을 안다**(지금까지는 서비스 쪽 조각이 있어야 했다 — 사용자 결정).
  회로를 다시 빌드했으므로 **지금까지의 증명 키·배포된 검증자·지갑은 무효다 — 데모는 리셋(재배포)해야 한다.** 옛 키는 `build/mode3_backup_20261119_tag/` 에 있다. 서비스 등록의 조합 키(`pk_trace`)와 지갑 생성자의
  `pkTraceX`·`pkTraceY` 는 값만 남아 있고 검사에 쓰이지 않는다.
- **화면 셀프 리뷰 수정(2026-11-19)**: ① 서비스 화면의 "알려 준 것" 칸(`#seenBox`)을 오른쪽 좁은 "내 자산" 칸에서 시세표 아래의 넓은 카드로 옮겼다(그림이 가로 세 칸으로 펴진다). ② zkIdP 관리자의 "uid ↔ auid 대응" 표가
  카드 밖으로 넘치던 것을 고쳤다 — 값·설명·시각을 줄마다 쌓고, 일반 OIDC 열의 rid 는 줄여 보인다(전체는 title). ③ zkIdP 관리자의 개봉 요청 표에 "서비스가 낸 auid_s" 열. ④ 로그인 전체 플로우의 화살표가 보내는 쪽·받는 쪽 세로선에 맞닿는다.
  이어서 다듬은 것: 일반 OIDC 동의 화면의 rid 를 줄여 보인다(전체는 title) · 일반 OIDC 로 돌아온 뒤 그림의 받는 쪽 이름이 서비스 이름이다('RP' 가 아니다) · Google·일반 OIDC 로그인에는 "내 계정 주소" 줄과 상단 배지의 주소를 숨긴다 ·
  zkIdP 관리자 표의 "그림" 버튼은 로그인(발급)한 계정에만 · 옛 문구("RP 전용 추적 조각"·"추적용 봉인") 정리 · 서비스 로그인 카드 문구가 수단("zkIdP 로 로그인")을 밝힌다 · **화면 문구의 "IdP" → "zkIdP"**(문구 사전과 Mode 3 화면 파일
  359곳 — `π_IdP`·식별자·서버 로그는 그대로, 연결된 서비스 줄의 역할 이름표 `wallet_session_idp` 만 "IdP" 로 남긴다). 비교용 일반 OIDC 버튼은 실제 Google 확인 전까지 켜 둔다(`PLAIN_OIDC=0` 으로 끈다).
- **독립 리뷰(Opus 셋 — OIDC 비교·trace tag 없는 개봉·플로우 카드와 휴대폰 패스키, 2026-11-19) 뒤 수정**: Critical 0, Important 6 전부 수정 — Google nonce 를 브라우저 세션에 묶음, 데모를 다시 띄울 때 서비스 계정 파일도 `.bak` 으로, zkIdP 의 발급 기록(auid_s)을 밀어내지 않고 상한(5,000 — `CIA_AUID_S_LOG_MAX`)에서 발급 거절(`auid_log_full`), "zkIdP 는 서비스를 모른다" 의 대가(온체인 거래는 arid·PPID 까지 이어진다)를 스펙에 기록, 첫 로그인의 패스키 시간을 플로우 카드의 전체에서 뺌, 플로우 단계 설명 넷을 프로토콜에 맞게. 플로우 카드는 세션 카드 바로 아래로 올리고 발급 단계를 보낸 것·돌려받은 것으로 나눴다. 자세한 것과 고치지 않은 Minor 는 세 스펙(`2026-11-19-mode3-*-design.md`)의 "리뷰 뒤 바꾼 것".
  이어서 Minor 16건(2026-11-19): Google 에서 돌아온 길의 옛 zk 세션 끝내기 · nonce 수명 10분 · zk 로그인이 일반 OIDC 토큰 거절 · 승인 전에는 일반 OIDC 버튼 숨김 · 상태 파일의 `auidSLog` 모양 검사 · 남은 옛 표기(34개·`BadTag`·옛 개봉 설명) · 플로우 카드의 "재지 않은 나머지"·변조 로그인 미기록·정규형 r_s·재등록 때 기록 지움 · 휴대폰 힌트는 인증기의 답으로·보안 키를 "휴대폰" 이라 적지 않음·PRF 안내 · 접근성(radiogroup·방향 글자). 고치지 않은 것과 이유는 세 스펙에.
- **로그인 전체 플로우 카드(2026-11-19, 스펙 `docs/superpowers/specs/2026-11-19-mode3-login-flow-and-phone-passkey-design.md`)**: 사용자 페이지의 "로그인 전체 플로우" 카드가 "zkIdP 로 로그인" 한 번의 단계를
  세 주체(서비스 · zk 클라이언트 · zkIdP)의 줄 위에 순서도로 그린다(`mode3/common/flow_figure.js` `renderSequence`). 코어가 **성공한 로그인**의 단계별 시간을 kv `loginFlow` 에 가장 최근 것 하나만 남기고
  (`core.loginFlow()` — 단계 `check_service`·`passkey`·`sync`·`random`·`session_key`·`commit`·`pseudonym`·`prove_idp`·`issue`·`publish_wait`(기다렸을 때만)·`prove_session`·`sign`, 시간은 `performance.now()`),
  화면이 단계마다 의미(무엇을·왜)와 실제 값·걸린 시간을 편다. 기록은 공개값뿐이다(salt·blind·세션 개인키·난수 n 없음). 서비스의 로그인 요청과 증명 전달·검증은 코어 밖이라 시간을 재지 않는다.
  `lib/mode3_wallet.js` `buildIssueRequest` 에 선택 인자 `onStep(key, ms)` 가 생겼다(커밋먼트·가명·π_IdP 를 나눠 재려고 — 안 주면 지금과 같다).
- **휴대폰 패스키(QR)(2026-11-19, 같은 스펙 — passkey-web)**: 패스키 설정 카드의 "패스키를 둘 곳" 에서 휴대폰을 고르면 WebAuthn 요청에 `hints: ['hybrid']` 가 실려 Chrome 이 바로 QR 을 띄운다. 연결할 때 인증기가 알려 준
  공개 정보(`authenticatorAttachment`·`transports`·동기화 표시 BE/BS)와 고른 곳을 kv `passkey.info` 에 두고, 이후의 확인은 그 `transports`·힌트를 싣는다. 패스키 줄에 "이 기기의 패스키 / 다른 기기(휴대폰)의 패스키" 와
  동기화 여부가 보인다. **한계**: 시연 머신에 블루투스 어댑터가 없어 USB 동글이 필요하고, 실제 휴대폰에서 PRF 가 나오는지는 미확인이다(자동 테스트는 WebAuthn 스텁으로 옵션·저장·표시만 본다).
- **영지식 증명 카드(2026-11-18, web·passkey-web 사용자 페이지)**: 첫 화면의 "보낸 트랜잭션" 아래 "영지식 증명" 카드가 이 브라우저가 만든 증명을 보여 준다. 코어가 증명을 만들 때마다 증명과 공개 입력을
  IndexedDB(kv `proofs`)에 최근 30개 남기고(`core.proofs()`, 용도·대상 꼬리표와 함께 — 승인 창에서 만든 것도 같은 저장소라 첫 화면에서 보인다), "모두 지우기"·데모 리셋이 함께 지운다. 캐시에서 다시 쓴 증명(같은 조건의 재검증 등)은
  새 줄이 생기지 않는다. 화면에서 회로 `pi_cred` 의 증명은 **π_RP** 로 적는다(2026-11-20 사용자 결정 — 전에는 π_session(π_s). 서비스에 내는 증명이라 π_IdP 와 짝이 된다. 회로·코드 이름은 그대로 `pi_cred`). 기본은 π_RP 만 보이고 "zkIdP 에 낸 π_IdP 도 보기" 로 등록·세션 발급·슬롯 조회·세션 폐기의 π_IdP 를 더 본다.
  "보기" 창은 공개 입력을 묶음(좌표 쌍·배열은 한 줄)으로 보이는데, π_RP 은 **번호 1~7(arid·pk_i·max_height·chainid·allowAgent·revRoot·regRoot)만 기본**이고 "전체 보기" 가 34개를 다 편다(π_IdP 10개는 전부 보인다).
  "검증" 은 증명 워커가 `/zk/*_vkey.json` 으로 Groth16 검증을 다시 돌려 ✓/✗ 를 내고, "값 바꿔 보기" 로 보이는 칸을 고친 뒤 검증하면 ✗ 가 난다(검증은 숨긴 칸까지 포함한 전체 공개 입력으로 돈다). 출금 증명에는 그 증명이 실린
  거래 해시가 붙고(`recordTx` 가 호출 데이터의 공개 입력과 글자 그대로 같은 기록을 찾아 단다), `/user/config` 의 `explorerUrl`(`MODE3_EXPLORER_URL` — 분리 데모 스크립트가 로컬 Blockscout 주소를 넘긴다, `BLOCKSCOUT_URL` 로 바꾼다)이 있으면
  `<주소>/tx/<해시>` 링크를 건다. 기록은 공개값뿐이다(salt·blind·세션키 없음) — 다만 π_IdP 의 공개 입력에는 uid·auid 가 있고 서비스별 PPID 가 한 목록에 모인다(같은 저장소의 등록·세션 정보에 이미 있는 값이다).
- **salt 를 저장하지 않는다(2026-11-20 사용자 요청 — 그전의 "salt 10분 보관" 제거)**: 패스키로 만든 salt 는 IndexedDB·localStorage·sessionStorage 어디에도 쓰지 않는다. 한 동작(승인 창 하나 = `core.withSalt` 범위) 안에서만 메모리로 다시 쓰고, 범위가 끝나면 버린다.
  그래서 로그인·출금·재검증·"salt 보기"·세션 폐기·계정 복구의 auid 보기는 그때마다 패스키를 한 번 묻는다(세션키 서명뿐인 세션 요청은 묻지 않는다). 이 모드의 정적 서버는 `MODE3_PASSKEY_HOLD_SECONDS` 를 더 읽지 않고 `/user/config` 에 `passkeyHoldSeconds` 도 없다(에이전트 패스키 모드의 메모리 보관은 그대로다).
  예전 버전이 :5100 오리진의 IndexedDB 에 남긴 암호문(금고 kv `passkeyHold`)은 새 번들이 읽지 않고 지운다 — 페이지·승인 창이 뜬 뒤 처음 상태를 읽거나 salt 를 얻을 때, 그리고 "모두 지우기"·패스키 연결 끊기 때.
- **속성 커밋먼트 도구도 salt 를 저장하지 않는다(2026-11-20 사용자 요청 — 그전에는 기록에 평문으로 남았다)**: 도구는 붙여 넣은 salt 로 커밋먼트와 auid 를 계산한 뒤 입력 칸을 비우고,
  기록(`localStorage` 의 `mode3_attr_tool_v1`, version 6)에는 속성·커밋먼트와 **그 salt 의 auid(공개값)** 만 둔다. 첫 등록·속성 맞추기는 "이 기록이 내 salt 로 만든 것인가" 를 그 auid 로 대조한다(사유 이름은 그대로 `attr_record_salt_mismatch`).
  옛 기록(version 4·5 — salt 평문)은 도구를 열 때 version 6 으로 바꿔 쓰고(salt 삭제), 지갑·스냅 화면은 도구를 다시 열기 전의 옛 기록도 읽는다. 스냅·에이전트 모드도 같은 도구라 함께 바뀐다.
- **지갑 오리진 CSP(2026-11-17)**: 페이지 메모리의 salt 는(2026-11-20 부터 IndexedDB 보관분도 속성 도구 기록의 평문도 없다) :5100 오리진에서 도는 스크립트라면 누구나 읽을 수 있다. 그래서 이 모드의 정적 서버는 모든 응답에
  `Content-Security-Policy` 를 단다 — `script-src 'self' 'wasm-unsafe-eval'`(인라인 스크립트·`onclick` 같은 인라인 처리기·남의 오리진 스크립트·`eval` 금지, wasm 만 허용), `worker-src 'self' blob:`(증명 워커와
  그 안의 ffjavascript 스레드), `connect-src 'self'` + IdP(`MODE3_CIA_URL`)·서비스(`MODE3_RP_ORIGIN`) 오리진, `img-src 'self' data:`, `style-src 'self' 'unsafe-inline'`(인라인 style 속성이 있다),
  `object-src`·`base-uri`·`frame-ancestors`·`form-action` 은 `'none'`. 속성 도구의 인라인 스크립트는 `mode3/attr/attr_page.js` 로 옮겼다(동작은 같고, 에이전트도 같은 파일을 낸다). web·다른 모드에는 헤더가 없다.
  **막는 것**: 페이지에 끼워 넣어진 스크립트(HTML 주입·XSS)와 남의 오리진 스크립트의 실행. `connect-src` 는 `fetch`·XHR 로 보낼 곳을 위 오리진들로 줄인다. **막지 못하는 것**: 브라우저 확장(CSP 밖에서 페이지를 읽는다),
  이 PC 의 악성 코드·같은 OS 사용자, 이 서버가 내는 스크립트 자체의 결함. 허용된 IdP·서비스 오리진으로 보내는 길과
  페이지 이동·창 열기(주소에 실어 보내기)도 막지 않는다. 브라우저 테스트(`tests/test_mode3_user_passkey_web.mjs`)는 끼워 넣은 인라인·남의 오리진 스크립트가 돌지 않는 것과 정상 흐름 전체에서 위반이 0건인 것을 본다.
  주의: `MODE3_RP_ORIGIN` 에서 서비스를 뺀 뒤에도 그 서비스의 옛 세션이 금고에 남아 있으면, 그 세션의 `sessions/check`·`logout` 요청은 CSP 에 막혀 조용히 실패한다(화면은 깨지지 않고 세션만 남는다).
- **체인 RPC 프록시와 허용 목록(R-5)**: 브라우저는 체인 노드를 직접 부르지 않고 정적 서버의 `/rpc/app`·`/rpc/rev` 로 부른다. 허용 메서드는 읽기 12개 —
  `eth_chainId, net_version, eth_blockNumber, eth_call, eth_getLogs, eth_getCode, eth_getBalance, eth_getBlockByNumber, eth_getBlockByHash, eth_getTransactionByHash, eth_getTransactionReceipt, eth_getTransactionCount`.
  배치는 원소 하나라도 막히면 전체 403. 목록 밖 읽기 메서드를 코어가 새로 쓰면 그 기능이 403 으로 깨진다 — 브라우저 테스트가 잡는다. 트랜잭션은 RP 릴레이를 거친다.
  상류 부하 상한: 배치 하나는 **100건까지**(`lib/mode3_rpc_proxy.js` 의 `MAX_BATCH` — ethers `JsonRpcProvider` 의 기본 `batchMaxCount` 와 같아 사용자 페이지의 정상 흐름은 걸리지 않는다),
  본문은 `/rpc/*` 1mb·그 밖 경로 16kb 까지다.
- **사유**: `rpc_method_blocked`(허용 목록 밖 RPC — 위 프록시), `passkey_mode`(이 모드에서 쓰지 않는 기능 — 등록 폼·복구 코드·Google 로그인 대신 서비스 로그인 중의 인증 창 등록·패스키 계정 복구).
  정적 서버의 형식 사유(정상 흐름에서는 나오지 않는다): `rpc_batch_too_large`(400, 배치 100건 초과), `payload_too_large`(413, 본문 상한 초과), `method_not_allowed`(405, `/rpc/*` 에 POST 가 아닌 요청),
  `not_found`(404, `/zk/…` 목록에 없는 회로 파일).
  `passkey_*` 사유는 위 "패스키 경로" 표를 그대로 쓴다(`passkey_wrong_origin` 안내 주소만 `https://wallet.zkd.test:5100`).
- **RP 소셜 로그인은 쓰지 않는다**: 리셋 스크립트는 다른 모드처럼 RP 의 Google·네이버 설정 줄과 IdP 의 `MODE3_OIDC_CLIENT_ID` 를 그대로 쓰지만, 소셜 로그인은 `localhost` 오리진에서만 동작하므로
  이 모드(이름 주소 `https://*.zkd.test`)에서는 쓰지 않는다 — 리셋 끝 안내에도 같은 줄이 나온다.
- **에이전트 패스키와 다른 패스키다**: 패스키의 RP ID 는 호스트 이름이라 이 모드(`wallet.zkd.test`)와 에이전트 패스키 모드(`localhost`)는 **같은 패스키를 공유하지 않는다** — 서로 다른 salt·auid·PPID 다.
- **알려진 한계 — 게시 경합 중 `cred_revoked` 재시도는 `bad_code`**: 로그인 도중 IdP 의 폐기 게시와 겹쳐 발급이 `cred_revoked` 로 한 번 실패하면 사용자 페이지가 재시도하는데,
  그 재시도는 이미 쓴 인증 창의 1회용 코드(`auth_code`)를 다시 보내 IdP 가 `401 bad_code` 로 거절한다(에이전트 패스키 모드와 같은 한계). 서비스에서 **다시 로그인**하면(새 인증 창 → 새 코드) 풀린다.
- **없는 시연**: 에이전트 전용인 Race (2)(`MODE3_DEMO_RACE`·`/wallet/demo/mine`, 보내기 전에 멈춤)는 이 모드에 없다(스펙 §8 범위 밖) — 체크리스트·시연 순서의 Race (2) 단계는 건너뛴다.
- **한계·미검증**(스펙 §7): ① Chrome 이 이름 제약 CA(`zkd.test`·IP 범위)를 받아들이는지 — 실제 Chrome 에서 확인 전(R-3). ② VM 세 곳의 `https` 첫 기동·인증서 복사·서버 간 IP 검증이 한 번에 맞는지 —
  실제 VM 으로만 확인된다(경로가 틀리면 RP 등록 대기가 0건으로 드러난다). ③ `zkd_tls_setup.sh` 의 `apt`·hosts·`certutil` 은 이 머신(Ubuntu 20.04)에서만. ④ 증명이 브라우저에서 돌아 로그인에 수 초, zkey(수백 MB)는 첫 접속 때 한 번.
  ⑤ 실제 Chrome 비밀번호 관리자 PRF. 자동 테스트는 정적 검사·가상 인증기 스텁까지만 덮는다.

## 테스트

**이 브랜치에서 돌지 않는 테스트**(2026-12-07 — RCL 제거·세션 키별 counter): 에이전트·스냅·web·passkey-web 화면 흐름과 없어진 기능의 테스트는 `scripts/run_tests.sh` 의 `NOT_MAINTAINED` 배열로 옮겨 어느 그룹(`all` 포함)도 돌리지 않는다 — 아래 문단이 그룹의 테스트처럼 적은 것 가운데
`tests/test_mode3_rcl_sync.mjs`·`test_mode3_demo_stack.mjs`·`test_mode3_demo_full.mjs`·`test_mode3_browser.mjs`·`test_mode3_user_web.mjs`·`test_mode3_passkey_browser.mjs`·`test_mode3_wallet_passkey.mjs`·`test_mode3_user_passkey_web.mjs`·`test_mode3_user_core_passkey.mjs`·`test_mode3_session_revoke.mjs`·`test_mode3_wallet_agent.mjs`·`test_mode3_wallet_snap.mjs` 가 그렇다(목록과 까닭은 그 배열이 정본이다).

- `bash scripts/run_tests.sh zklogin`(2026-12-10, zkLogin 비교 로그인 — `all` 에 넣지 않는다. 2026-12-13 부터 화면의 버튼은 서비스의 `MODE3_RP_ZKLOGIN_PROOF=1` 일 때만 보인다 — 이 그룹의 테스트는 그 표시를 스스로 켠다) — `tests/test_zklogin_like_witness.mjs`(회로)·`test_mode3_zklogin_verify.mjs`(서비스의 확인)·`test_mode3_zklogin_prover.mjs`(증명 서버·중계)·`test_mode3_zklogin_wrapper_routes.mjs`(zkIdP 서버의 증명 자료 CORS·중계)·`test_mode3_zklogin_browser.mjs`(서비스 화면, `MODE3_SHOT_DIR=…` 이면 캡처)를 차례로(증명은 한 번에 하나).
  전제: `build/zklogin/` 의 산출물(`bash scripts/build_zklogin_circuit.sh compile`·`setup` — 약 100만 제약, 증명 키 약 607MB), 증명하는 파일은 사용 가능 메모리 10GB(브라우저 증명 약 5GB·증명 서버 약 8GB), 마지막 두 파일은 :8545 hardhat 노드, 화면 테스트는 `build/mode3/` 와 Chrome(`channel: 'chrome'`)도. 회로 단위 테스트(`tests/test_mode3_zklogin_lib.mjs`)는 `unit` 에 있다.
- `bash scripts/run_tests.sh chain` — 격리 스택(임시 포트)으로 전 구간. :8545 와 `build/mode3/`의 `pi_cred` zkey·vkey, (V11) `pi_idp` zkey·vkey·wasm 이 있으면 된다.
  `tests/test_mode3_rcl_sync.mjs` — 증분 동기화(복원·델타·불일치 fallback·fail-closed·동시성). `node scripts/bench_mode3_rcl_sync.mjs` 가 실측을 낸다(`results/mode3_rcl_sync_*.md`).
  격리 IdP(`tests/helpers/isolated_cia.mjs`)는 하트비트를 끄고 뜬다(`CIA_HEARTBEAT_BLOCKS: '0'`) — 게시 없이 `MODE3_MAX_ROOT_AGE`
  (기본 100) 블록을 넘기는 시나리오는 오프체인 로그인·재검증·세션 요청도 `root_too_old` 로 막힌다(정상 fail-closed, 2026-09-23
  점검 C-1). 그런 블록 수를 진행시키는 테스트를 새로 짜면 `publish([])` 로 하트비트를 대신 넣는다.
  **V10(2026-10-02)**: 격리 IdP 는 기본으로(`test_mode3_demo_full.mjs` 를 뺀 모든 테스트) :8545 **하나에 로그와 거울을 함께** 배포하고(`cia.logAddress`·`cia.mirrorAddress`) 거울 릴레이
  주기를 끈다(`CIA_MIRROR_HEARTBEAT_BLOCKS: '0'`) — 두 번째 노드는 띄우지 않는다. 거울은 `POST /cia/admin/relay` 로만 오르므로
  격리 스택(`tests/helpers/isolated_mode3_stack.mjs`)이 `relay()`·`relayIfBehind()`·`withRelay(fn)`(요청 동안 뒤처지면 릴레이)과
  `autoRelay` 옵션(브라우저 각본용 0.5초 펌프)을 준다. `tests/test_cia_mirror_relay.mjs` 는 릴레이 주기·캐노니컬 하트비트 선행·
  수동 relay·`mirrors` 건강 정보·동시성을 본다(주기를 켜고 뜬다). `tests/test_mode3_demo_stack.mjs` 각본 13(거울 지연)·14(접수증
  강제)가 전 구간이다.
  `tests/test_mode3_demo_full.mjs`(2026-10-03)는 **두 체인·두 RP** 전 구간 각본이다 — :8546 에 폐기 체인 노드(chainId 31338)를
  스스로 띄우고(이미 떠 있으면 chainId 만 확인하고 건드리지 않는다) 끝나면 끈다. 격리 헬퍼의 `twoChains`·`extraRps` 옵션을 쓴다.
  **web 모드(2026-10-15)** 의 `chain` 테스트 넷은 `tests/test_mode3_user_static.mjs`(정적 서버 라우트 — `/user/config`·
  `/wallet/config`·`/mode3/health`·`/wallet/presence`·`/zk/*`), `tests/test_cia_cors.mjs`(IdP 가 사용자 오리진에 연 CORS 7
  라우트), `tests/test_mode3_rp_relay.mjs`(`POST /api/mode3/relay` 검사 8단계와 `relay_*` 사유), `tests/test_mode3_user_core.mjs`
  (`mode3/user/core` — 메모리 kv·진짜 snarkjs 로 등록·로그인·재검증·세션 요청·트랜잭션을 Node 에서)다. 정적 서버·코어 테스트는
  esbuild 번들을 스스로 만든다. Google(OIDC 래퍼, 2026-10-16) 의 `chain` 테스트 둘은 `tests/test_cia_oidc_register.mjs`
  (IdP 의 id_token 등록·폐기 10케이스 — 격리 IdP 를 두 번 띄운다, `startIsolatedCia({ oidc: true })`)·
  `tests/test_mode3_user_core_oidc.mjs`(사용자 코어의 prepare/complete·id_token 자기 폐기·uid_mismatch, 7케이스 — 격리
  스택의 `oidc`·`walletHost` 옵션)다.
- 패스키 모드(2026-11-17): `tests/test_mode3_passkey_salt.mjs`(`unit` — 유도식), `tests/test_mode3_wallet_passkey.mjs`(`chain` — 에이전트 passkey 모드·`session_restore_required`·세션 증인 복구),
  `tests/test_mode3_passkey_browser.mjs`(`browser` — 결정적 WebAuthn 스텁 `tests/helpers/webauthn_stub.js` 로 설정·첫 로그인·다른 패스키·세션 복구·salt 보기·리셋, CDP 가상 인증기로 실제 Chrome WebAuthn 경로).
- passkey-web(2026-11-17) 새 테스트 11개 — `unit`: `tests/test_mode3_tls.mjs`(서버 TLS 기동 `MODE3_TLS_CERT`·`KEY`)·`tests/test_mode3_rpc_proxy.mjs`(RPC 허용 목록)·`tests/test_mode3_passkey_rpid.mjs`(패스키 RP ID 인자)·
  `tests/test_mode3_vault_hold.mjs`(10분 salt 보관 — 2026-11-20 보관 제거와 함께 지웠다)·`tests/test_mode3_user_idp_return.mjs`(인증 창 왕복)·`tests/test_zkd_tls_certs.mjs`(데모 CA·서버 인증서)·`tests/test_demo_split_passkey_web.mjs`(분리 데모 스크립트 정적 검사 —
  "사전 검사가 먼저" 줄 순서 단언이 통과했을 때만 스크립트를 두 경우, 잘못된 모드·CA 없음으로 실행한다; 내림·ssh 에는 닿지 않는다) / `chain`: `tests/test_mode3_tls_stack.mjs`(IdP·RP 만 https 로 띄워 RP→IdP 서버 간 호출까지 — 정적 서버는 https 로 띄우지 않는다. 정적 서버의 https 기동은 자동 테스트가 없고, `test_mode3_tls.mjs` 는 공통 도우미 `lib/mode3_tls.js` 만 본다)·
  `tests/test_mode3_user_static_passkey_web.mjs`(정적 서버 설정·`/rpc/*`·속성 도구·CSP 헤더)·`tests/test_mode3_user_core_passkey.mjs`(웹 코어 패스키 salt·코드 등록·계정 복구) / `browser`: `tests/test_mode3_user_passkey_web.mjs`(사용자 페이지 패스키 설정·salt 보기·연결 끊기·계정 복구).
- `bash scripts/run_tests.sh browser` — 팝업 로그인·`needs_consent` 재승인·MetaMask 트랜잭션을 실제 페이지로 돌린다
  (`tests/test_mode3_browser.mjs`). `chain` 과 같은 조건에 더해 **설치된 Google Chrome(또는 Chromium)** 이 필요하다 —
  Playwright 가 `channel: 'chrome'` 으로 띄우고, `window.ethereum` 을 스텁해 진짜 `snap-mode3/src/index.js` 의 `onRpcRequest` 를
  물린다. 그래서 `chain` 과 그룹을 나눴다. **스냅 경로(`snap-mode3/`, `mode3/wallet.html`, `mode3/rp.html`, 에이전트의 snap 분기)를
  건드렸으면 이 그룹도 돌린다.** (같은 그룹에 있던 `tests/test_mode3_tour.mjs` — 체험 모드·상태 점 — 는 2026-11-03 체험 모드 제거와 함께 삭제했다.) **web 모드**는 같은 그룹의
  `tests/test_mode3_user_web.mjs` — 각본 A(등록·로그인 팝업·재검증·세션 요청·트랜잭션·selective disclosure proof·세션 폐기, 7개)와
  각본 B(잠금·잠긴 상태의 팝업·시연 거절·오리진 위조·두 번째 RP·증명 키 캐시·모두 지우기, 7개)를 실제 Chrome 에서 돈다. 번들을 스스로 만든다.
  Google(OIDC 래퍼, 2026-10-16) 은 `tests/test_mode3_user_web_oidc.mjs` — 각본 G1~G10, GIS 를 `addInitScript` 스텁으로
  대체해 localhost 오리진의 사용자 페이지에서 돈다.
- `node scripts/screenshot_mode3.mjs` — 테스트는 아니고 **화면 캡처**다. `browser` 그룹과 같은 전제(:8545,
  `build/mode3`, Chrome)로 격리 스택을 file 모드로 띄워 네 페이지를 ko·en·전문가(+좁은 창)로 찍는다. 기본 출력은
  `results/mode3_ux_20260924/`(`--out` 으로 바꾼다). 스냅은 탭 구조(2026-11-03)라 스크립트가 보내기 탭과 접힌 조건을 열어
  찍는다. `--tour`(체험 모드 네 장면)는 체험 모드 제거와 함께 2026-11-03 에 삭제됐다. 끝나면 스택과 브라우저를 내린다.
- `bash scripts/run_tests.sh snap` — 스냅 RPC 9종의 단위 테스트(`snap-mode3/test/rpc.test.mjs`, 전역 `snap` 객체를 스텁).
  체인도 브라우저도 필요 없지만 `snap-mode3/node_modules` 를 전제하므로(`cd snap-mode3 && npm install`) `unit` 이 아니라
  별도 그룹이다. `node snap-mode3/test/rpc.test.mjs` 로 직접 돌려도 같다.
- `bash scripts/run_tests.sh contract` — `test/Mode3Wallet.test.mjs`(`execute()` 검사 순서·가스). hardhat 인프로세스 체인이라 :8545 가 필요 없다.
  단 `build/mode3/` 의 `pi_cred` zkey·wasm 은 필요하다(`test/Mode3Wallet.test.mjs` 가 실제 π 를 만든다) — 깨끗한 체크아웃에서
  그룹 전체가 실패하면 그 이유다.
- 세션 폐기(V8)는 `tests/test_mode3_session_revoke.mjs`(IdP 단독 — 404·409 `expired`·멱등·사용자 서명/관리자 두 갈래,
  `chain`), `tests/test_mode3_wallet_agent.mjs`·`tests/test_mode3_wallet_snap.mjs`(스냅 라우트·`revoked_session`·snap
  동의, `chain`), `tests/test_mode3_demo_stack.mjs` 각본 4″(전 구간), `tests/test_pi_cred_witness.mjs`(회로 ④′, `circuit`)로
  고정돼 있다.
- `bash scripts/run_tests.sh unit` 의 `tests/test_mode3_cia_state.js` — 상태 v13(2026-11-13: v12 는 `pk_u` 를 지우고 이행), v11 이하 기동 거부를 커버한다.
- `bash scripts/run_tests.sh unit` 의 web 모드(2026-10-15) 셋 — 외부 의존 없이 브라우저 공통 코드를 Node 에서 본다:
  `tests/test_browser_sha256.js`(순수 JS SHA-256·`node:crypto` shim, 오라클은 진짜 `node:crypto`), `tests/test_secret_box.mjs`
  (금고 암복호 — PBKDF2 310,000회 + AES-GCM-256, WebCrypto), `tests/test_browser_node_shims.js`(번들용 `node:fs`·`node:path`·
  `node:url` shim). Google(OIDC 래퍼, 2026-10-16) 유닛 둘도 외부 의존이 없다 — `tests/test_mode3_oidc_nonce.js`(uid·nonce
  유도 — `uidOf`·`regNonce`·`newRevokeNonce`, 3)·`tests/test_mode3_oidc_verifier.mjs`(jose 검증기 — 발급자 스텁
  `tests/helpers/oidc_issuer_stub.mjs`, 5).
- 개봉은 `tests/test_cia_opening.mjs`(IdP 단독)와 `test_mode3_demo_stack.mjs` 시나리오 9(전 구간)로 고정돼 있다.
- 속성 커밋먼트(Phase 1, 2026-11-09)는 `tests/test_mode3_attr_commit.mjs`(unit), `tests/test_cia_accounts.mjs` 마지막 케이스(프로필·discovery·JWKS·토큰 클레임),
  `tests/test_mode3_demo_stack.mjs` "속성 커밋먼트(Phase 1)"(운반·고정·변경·변조 거절·하위호환), `tests/test_mode3_browser.mjs`(도구 페이지 — 정적 자원 외 무요청·
  Node 재계산 일치·지우기·백업; `/user` 프로필 카드)로 고정돼 있다. 브라우저 테스트는 `scripts/build_attr_tool.mjs` 로 번들을 스스로 만든다.
- 등록부(V9, 2026-10-01)는 단위 셋 `tests/test_mode3_registry.js`(슬롯 트리 라이브러리)·`tests/test_mode3_credential_v11.js`·
  `tests/test_pi_idp_witness.mjs`·`tests/test_mode3_wallet_lib.js`(등록값·auid·π_IdP·인증 증명 등)·`tests/test_mode3_cia_state.js`
  (상태 v13·v12 이행·v11 이하 기동 거부, 모두 `unit`), `tests/test_cia_registry.mjs`
  (IdP 엔드포인트 — 등록·발급·교체·은퇴·계정 폐기·관리자 바꿔치기/되돌리기·재기동 백로그, `chain`), `test/Mode3Log.test.mjs`
  (컨트랙트 — 두 root 갱신·`SlotUpdated`·하트비트·서명 검사·재생 방지, `contract`), `tests/test_mode3_demo_stack.mjs`
  각본 10~12(전 구간)로 고정돼 있다.
