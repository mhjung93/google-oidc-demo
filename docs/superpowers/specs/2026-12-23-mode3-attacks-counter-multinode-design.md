# Mode 3 — 원안대로: zkLogin 방식의 공격 시연 · 세션 끝내기가 c 를 싣는다 · 응용 체인 노드 셋 · 익스플로러의 실패 까닭

2026-12-23. 대상은 zkIdP 방식(`WALLET_MODE=zkwrapper`)뿐이다. 작업 폴더 `wt-no-rcl`, 브랜치 `feat/mode3-attr-save-retire`, 기준 `5bb70e6`.

사용자 지시(2026-12-23, 그대로):

> 프로토타입은 원래 기능을 일부만 구현하는거지 다르게 구현하는게 아니야. 그러니까 zklOgin 식 로그인 했을 때 사용자 창에 저렇게 띄우지 말고, 실제로 privacy 관련 내 공격들이 idp, rp에서 가능함을 시연에서 보여야 해. 그리고 PPID counter를 통해 race condition을 없앨 수 있다면 실제로 없앨 수 있는 데모를 준비해야 해. 별도 버튼으로 넣는 한이 있덜라도. 마지막으로 ㅁ노드 1개인 블록체인에서 이걸 보이기 어렵다면 노드를 여러 개 두도록 해.

> 추가로, 트랜잭션 거절 사유가 execute에서 정확히무슨 이유로 거절됐는지 익스플로러에서도 표시할수 있도록 해줘. 영지식증명 거절인지, 서명 거절인지, 등등

같은 날 질문으로 정한 것(사용자가 고른 것):

- U1. zkLogin 방식 — 비교 카드를 없애고 공격 **세 가지 모두**(zkIdP 의 방문 기록 · 서비스끼리 연결 · 서비스와 zkIdP 의 공모)를 관리자 화면에서 실제로 돌린다.
- U2. 경합 — 10-30 발표 자료의 것("세션 끝내기와 진행 중 거래의 순서"). 끝내기가 **서명된 c** 를 싣는다. 등록부 root 유효 창(2026-12-04 에 0)은 건드리지 않는다.
- U3. 노드 — **서명 노드 1 + 일반 노드 2**, 이 PC 에 이미 있는 geth 이미지. 평소 흐름은 지금과 같은 주소의 노드로, 경합 시연의 두 요청만 서로 다른 노드로.
- U4. 익스플로러 — 오류 **이름은 그대로**, 계정 안 호출이 실패한 거래의 까닭을 이벤트로 남기고, 시연 문서에 이름 ↔ 뜻 표.

조정자가 정한 것은 본문에 **[정함]** 으로 적는다 — 사용자가 바꿀 수 있다.

## 1. 지금 상태(2026-12-23 에 확인한 사실)

- zkLogin 방식 로그인 뒤 서비스 화면(`mode3/rp.html` `#zklCard`)에 비교 카드가 뜬다. zkIdP 는 그 발급을 계정마다 가장 최근 하나(`lastZkl`, 메모리)만 남기고 관리자 화면의 열 하나로 보인다. 서비스는 계정에 `zkl: { sub, ppid }` 를 둔다.
- 세션 끝내기는 `Mode3Wallet.endSession(pk_i, sig)` 이고 c 는 그 거래가 실행되는 순간의 계정 nonce 다(2026-12-07 스펙 no-rcl §3.1 — 조정자가 "c 는 체인이 정한다" 로 올린 것). 그래서 끝내기가 먼저 채굴되면, 그전에 서명해 보낸 거래가 `SessionBounded` 로 거절된다. 10-30 발표 자료(`documents/261030_meeting_MHJ.pptx`)의 "폐기 트랜잭션 이전 트랜잭션은 모두 유효" 와 다르다.
- 응용 체인(:8547, chainId 31339)은 hardhat 노드 하나(자동 채굴)다 — 한 노드에 닿은 순서가 곧 채굴 순서라 경합이 저절로 생기지 않는다.
- 익스플로러(Blockscout :4000)의 거래 상세 화면은 실패한 거래의 "Revert reason" 에 계정 컨트랙트의 오류 이름과 값을 이미 보인다(라이브의 실패 거래 넷: `SessionAlreadyEnded`·`SessionBounded` 둘·`StaleRegistryRoot`). 목록에는 "Failed" 만 보인다. 계정 안 호출이 실패한 거래는 영수증 status 1 이라 "성공" 으로 보인다.
- 임시 노드로 잰 값(`.superpowers/sdd/2026-12-23-mode3-original-fidelity/` 의 `spike-notes.md`): geth 1.10.21(도커 이미지 `ethereum/client-go:stable` — 이미 있음) Clique·블록 주기 0 에서 한 건 9~22ms, 거래가 없으면 블록이 없다. 서로 다른 노드에 동시에 낸 두 거래의 순서는 서명 1 + 일반 2 구성에서 40번 중 27 대 13 으로 엇갈렸다. 컨트랙트는 solc 0.8.24·evmVersion paris 라 그대로 돈다.

## 2. A — zkLogin 방식: 비교 카드를 없애고 공격을 실제로

### 2.1 없애는 것

- 서비스 화면의 비교 카드(`#zklCard`·`renderZklCard`·이 탭의 표시 값 `rp.zklSeen`·`rp.zkidLast`·"닫기")와 그 문구 키. zkLogin 방식으로 로그인한 화면은 다른 쿠키 로그인과 같은 로그인된 화면(보관 계정·배지 "zkLogin 방식")이다. 견주는 문장·표는 사용자 화면 어디에도 없다.
- **[정함]** 선택 창의 버튼 아래 설명 한 줄과 승인 창의 요약 한 줄("zkIdP 가 이 서비스를 알게 되고, 서비스는 모든 서비스에서 같은 식별자를 받습니다")은 남긴다 — 누르기 전에 무엇이 드러나는지 알리는 줄이고 비교 카드가 아니다.
- zkIdP 관리자 화면의 열 "zkLogin 방식에서 본 서비스"(`lastZkl`)와 그 아래 안내 문장 — 2.2 의 기록이 대신한다.

### 2.2 공격 ① — zkIdP 가 사용자의 서비스 이용을 기록한다

- zkIdP(`cia.js`, 래퍼 방식만)가 발급마다 한 줄을 메모리에 쌓는다(가장 최근 500줄, 재시작하면 사라진다):
  - zkLogin 방식 발급(`/cia/wrapper/zkl_token` 성공): `{ at, uid, kind: 'zkl', arid, name }` — 토큰의 `aud` 가 그 서비스다.
  - zkIdP 로 로그인의 발급(`/cia/issue` 성공): `{ at, uid, kind: 'zkid', candidates, matched }` — 요청에 온 가려진 값(`arid_s`)을 등록된 서비스 `candidates` 개의 식별자와 그 자리에서 견준 결과(`matched` = 같은 것의 수). **값 자체는 남기지 않는다.**
- **[정함]** 이 기록은 zkIdP 로 로그인의 **발급 시각**을 계정별로 남긴다(지금은 남기지 않는다 — 추적 기록 전용 규칙의 `lastIssue`). 발급 시각은 zkIdP 가 어차피 보는 값이고, 그 규칙이 남기지 않기로 한 다른 값(`auid_s`·`arid_s`·`max_height`)은 여전히 남기지 않는다.
- 관리자 API `GET /cia/admin/attack/visits`(관리자 인증) → `{ visits: [...], services }`(계정의 이메일을 붙여서).
- 관리자 화면(`mode3/cia_admin.html`)의 새 카드 "발급 기록으로 본 사용자의 서비스 이용": 표(시각 · 계정 · 방식 · 서비스). zkLogin 방식 줄은 서비스 이름, zkIdP 줄은 "알 수 없음 — 가려진 값을 등록된 서비스 n개와 견줬으나 같은 것이 없음". 계정을 고르면 그 계정의 줄만.

### 2.3 공격 ② — 서비스끼리 기록을 합쳐 같은 사람을 찾는다

- 서비스(`mode3_rp.js`) `GET /api/mode3/admin/attack/export`(관리자 인증) → `{ service: { name, arid, origin }, exportedAt, records: [{ via, at, ids: { 이름: 값 } }] }`. `ids` 는 그 로그인에서 서비스가 받았거나 정한 식별자 전부다 — zkLogin 방식: `sub`·`ppid`·보관 계정 주소, zkIdP: `ppid`·계정 주소·세션 키(`pk_i`)·`auid_s`·`r_s` 가운데 서비스가 실제로 가진 것.
- 서비스 관리자 화면(`mode3/rp_admin.html`)의 새 카드 "다른 서비스와 기록 합치기": "내 기록 내보내기"(글자로 보이고 복사) · 붙여 넣는 칸 · "맞춰 보기". 맞춰 보기는 화면에서 한다 — 두 기록의 모든 쌍에서 식별자 값이 같은 것을 찾는다(이름이 달라도 값이 같으면 잡는다).
- 결과: 같은 값이 나온 쌍마다 한 줄(내 계정 ↔ 상대 계정, 같은 값의 이름과 값) + 방식별 요약 — "zkLogin 방식 기록 a × b 쌍 가운데 k쌍이 이어짐", "zkIdP 로 로그인 기록 c × d 쌍 가운데 0쌍 — 견준 값: …". 붙여 넣은 글이 형식에 맞지 않거나 같은 서비스의 기록이면 그 까닭을 한 문장으로.
- 맞추는 식은 한 곳(`mode3/common/` 의 새 파일 — 화면과 단위 시험이 함께 쓴다).
- 사람이 두 화면 사이에서 글을 옮긴다(운영자끼리 파일을 주고받는 것과 같다). 서비스끼리 직접 묻는 길은 만들지 않는다.

### 2.4 공격 ③ — 서비스가 건넨 식별자로 zkIdP 가 사용자를 찾는다

- zkIdP `POST /cia/admin/attack/whois { value }`(관리자 인증): 계정마다 `zklSub(auid)`(= zkLogin 방식의 `sub`)·`auid`·`uid` 와 견준다. 같으면 `{ found: true, matched: 'zkl_sub' | 'auid' | 'uid', uid, email, visits }`, 없으면 `{ found: false, accounts, compared }`.
- 관리자 화면의 새 카드 "서비스가 건넨 식별자로 사용자 찾기": 붙여 넣는 칸 · "찾기". 찾으면 이메일과 그 계정의 2.2 기록, 못 찾으면 무엇과 견줬는지.
- 서비스 관리자 화면의 식별자 값에는 복사 버튼이 있다(시연자가 `sub`·PPID 를 옮긴다).

### 2.5 문장이 참인 범위

- zkIdP 로 로그인의 식별자로는 ③ 이 답하지 못한다 — PPID 는 zkIdP 에 오지 않고, `auid_s` 는 zkIdP 가 발급 때 정하지만 남기지 않는다. **남기는 zkIdP 라면 답할 수 있다**(2026-12-04 발표 자료의 "세션 연결 — 일부 해당"; `auid_s`·`arid_s` 는 거래의 공개 입력 [24]·[25] 로 체인에도 보인다). 화면 문장은 "이 zkIdP 의 기록에 없습니다 — 견준 것: …" 까지만 말하고, "찾을 수 없다" 고 단정하지 않는다. 시연 문서에 이 한계와 정식 길(감사자 2-of-3 개봉)을 적는다.
- ① 의 zkIdP 줄도 같다: "견줬으나 같은 것이 없음" 은 그 자리에서 한 대조의 결과다.
- `auid_s`·`arid_s`·`r_s` 를 거래의 공개 입력에서 빼는 일(회로 변경)은 이 문서의 범위가 아니다 — 한계로 남긴다(§8).

## 3. B — 세션 끝내기가 c 를 싣는다

### 3.1 계정 컨트랙트(`contracts/Mode3Wallet.sol`)

```solidity
bytes32 public constant SESSION_END_DOMAIN = keccak256("MODE3_SESSION_END_V2");
event SessionEnded(uint256 indexed pk_i, uint256 c);
error CounterTooLarge();

/// c = 이 세션 키에 허용하는 거래 번호의 끝 — nonce < c 인 거래까지만 이 세션의 것이다. 세션 키가 c 까지 서명한다.
function endSession(uint256 pk_i, uint256 c, bytes calldata sig) external {
    if (c == type(uint256).max) revert CounterTooLarge();
    bytes32 digest = keccak256(abi.encode(SESSION_END_DOMAIN, block.chainid, address(this), pk_i, c));
    address signer = _recover(digest, sig);
    if (signer == address(0) || signer != address(uint160(pk_i))) revert BadSignature();
    uint256 b = sessionBound[pk_i];
    if (b != 0 && c + 1 >= b) revert SessionAlreadyEnded(pk_i);   // 낮추기만
    sessionBound[pk_i] = c + 1;
    emit SessionEnded(pk_i, c);
}
```

- c 는 **세션 키가 서명한 값**이다(10-30 자료·2026-10-22 폐기 상한 설계와 같다). 끝내기가 언제 채굴되든 `nonce < c` 인 거래는 통과하고 `nonce >= c` 인 거래는 `SessionBounded` 다 — 순서에 달리지 않는다.
- `execute` 의 검사(`bnd != 0 && payload.nonce + 1 >= bnd` → `SessionBounded(pk_i, bnd - 1)`)는 그대로다.
- **[정함]** 낮추기만 받는다(더 낮은 c 로 다시 끝내기는 되고, 같거나 높은 c 는 `SessionAlreadyEnded`). 2026-10-22 설계의 "낮추기만" 과 같다. 올리는 길은 없다.
- **[정함]** c 의 위쪽 한도는 두지 않는다 — 세션 키가 서명한 값이고, 키를 훔친 쪽이 큰 c 로 먼저 끝내도 주인이 더 낮은 c 로 다시 끝낼 수 있다.
- 2026-12-07 스펙 no-rcl §3.1 의 "c 는 체인이 정한다"·§13-2 는 이 절로 바뀐다(그 문서에 날짜를 적은 줄을 넣는다).

### 3.2 lib · 서비스 · 지갑

- `lib/mode3_onchain.js`: `sessionEndDigest({ chainId, wallet, pk_i, c })`, 서명 도우미, ABI 글자, 도메인 V2. `lib/mode3_rp.js` 의 끝내기 서명 검사도 c 를 받는다.
- 서비스 `POST /api/mode3/session/end` 의 본문에 `c`(10진 글자열, 필수). 없거나 형식이 틀리면 지금의 형식 오류 사유. "이미 끝난 세션이면 거래 없이 성공" 은 계정의 값이 요청의 c 이하일 때다.
- 체인 밖 판정(로그인·재검증·장부·쿠키)은 지금처럼 `sessionBound != 0` 이면 끝난 세션이다 — 끝내기가 실린 뒤에는 이미 서명된 거래(nonce < c)만 체인에서 통과한다.
- 지갑 코어 `endSession({ r_s, c })`: c 를 주지 않으면 **계정의 지금 nonce**(읽은 값). `/user` 의 "세션 끝내기" 는 걸음·문장이 그대로다.
- 체인 콘솔의 `session(x)` 는 c 를 보인다.

### 3.3 경합 시연 — 별도 버튼

- 자리: `/user` 의 세션 카드(래퍼 방식)에 "거래와 끝내기를 함께 보내기". 누르면 작은 칸: 받는 주소 · 금액(ETH) · 끝내기의 c 고르기 —
  - "c = n + 1 — 함께 보낸 거래까지 허용"(기본)
  - "c = n — 지금 nonce 그대로(함께 보낸 거래를 세지 않음)"
  (n = 지갑이 읽은 계정의 지금 nonce.)
- 걸음: 확인 창(끝내기는 그 화면에서 되돌릴 수 없다) → 패스키 한 번 → 지갑이 거래(nonce n)와 끝내기(c)에 서명 → 두 요청을 **동시에** 서비스에 보낸다(`/api/mode3/relay`·`/api/mode3/session/end`, 둘 다 본문에 `race: true`).
- 서비스: `race: true` 이고 경합용 길 둘이 설정돼 있으면(§4.4) 거래는 길 A 로, 끝내기는 길 B 로 낸다 — 서로 다른 계정, 서로 다른 노드. 설정이 없으면 평소 길 그대로다(한 노드에서도 두 요청은 동시에 간다). 두 응답에 그 거래의 블록 번호 · 블록 안 순번 · 낸 길의 이름을 싣는다.
- 결과 칸: 끝내기의 c 와 거래의 nonce, 어느 것이 먼저 채굴됐는지(블록·순번), 거래의 결과(성공 / 체인에서 거절 + 오류 이름), 두 거래의 익스플로러 링크, 낸 길. 그 세션의 뒤처리는 지금의 "세션 끝내기" 가 하는 그대로다.
- 보이는 것: c = n + 1 이면 어느 순서로 채굴돼도 거래는 통과하고 그 뒤 거래는 `SessionBounded`. c = n 이면 끝내기가 먼저 채굴된 때만 거래가 `SessionBounded`.
- 거절될 거래도 체인에 간다 — 서비스의 중계는 지금 규칙 그대로다(컨트랙트의 검사를 미리 자르지 않는다; 가스 추정이 `SessionBounded` 로 되돌아가도 정해진 가스로 보내 체인에서 거절되게 한다). 중계의 규칙은 바꾸지 않는다.

## 4. C — 응용 체인을 노드 셋으로

### 4.1 구성

- 노드 셋은 이 PC 의 도커 컨테이너다: `zkid-appchain-n1`(서명 노드) · `-n2` · `-n3`(일반 노드). 이미지 `ethereum/client-go:stable` — 시작할 때 버전 글자가 1.10.21 인지 확인하고 아니면 멈춘다. 새로 내려받지 않는다.
- 합의 Clique, 서명자 1, **블록 주기 0**(거래가 있을 때만 블록 — 지금의 자동 채굴과 같은 성질이라 블록 수로 정한 값(TTL·만료·root 나이)의 뜻이 그대로다), chainId 31339, 가스 한도 3천만, London.
- 포트: n1 = :8547(HTTP·WS 한 포트, 지금 hardhat 의 자리·같은 바인딩), n2 = :8557, n3 = :8567.
- 서명자 키는 시작할 때마다 새로 뽑아 그 노드의 데이터 폴더에만 둔다(출력하지 않는다). 데이터 폴더는 시작 스크립트의 로그 폴더 아래 — 전체 재기동마다 새 체인이다(지금과 같다).

### 4.2 계정

- 미리 잔액을 주는 계정은 지금 hardhat 이 주는 스무 계정과 같은 주소다. 주소·키는 hardhat 패키지가 가진 시험용 문구에서 꺼낸다(저장소에 키 글자를 적지 않는다).
- n1 은 그 스무 계정을 번호 순서대로 풀어 둔다 — `provider.getSigner(번호)` 를 쓰는 지금 코드(서비스의 중계·감사자·배포 스크립트·콘솔)가 그대로 돈다. 시작 스크립트는 `eth_accounts` 의 순서가 번호와 같은지 확인하고 다르면 멈춘다.
- n2·n3 은 경합용 계정을 하나씩 풀어 둔다(다른 곳이 쓰지 않는 번호 둘).

### 4.3 영수증 기다림 · 읽기

- 새 도우미 `lib/mode3_receipt.js` `waitReceipt(provider, hash, { timeoutMs, pollMs })` — 영수증을 짧은 간격으로 직접 묻는다. 제품 코드의 `.wait(`·`waitForTransaction`(서비스 7 · zkIdP 4 · 스크립트 2 · 콘솔 1)을 이것으로 바꾼다. 까닭: ethers 의 기다림은 첫 확인에서 영수증이 없으면 다음 블록이 와야 다시 보는데, 주기 0 체인은 다음 거래가 없으면 블록이 없다(실험에서 30초 시간 초과로 멈췄다). hardhat 에서도 같은 값을 낸다.
- 읽기는 모두 n1 이다(쓰고 바로 읽어도 옛 상태가 나오지 않는다). n2·n3 으로 낸 거래의 영수증도 n1 에서 기다린다.

### 4.4 경합 시연의 두 길

- 서비스 설정: `MODE3_RACE_RPC_A`·`MODE3_RACE_RPC_B`(n2·n3 의 주소). 둘 다 있으면 `race: true` 요청을 그 노드의 풀린 계정(번호 0)으로 낸다. 없으면 평소 길.
- 응답과 화면은 낸 길을 이름으로 말한다("노드 2"·"노드 3").

### 4.5 익스플로러

- :4000 의 Blockscout 은 n1(:8547)을 본다 — 주소가 같아 설정은 그대로일 것으로 본다. **확인이 필요하다**: 그 구성 파일은 `.local/` 아래라 읽지 않았다. 구현 때 바탕 구성 파일을 **열지 않고** 덮어쓰기 파일(`scripts/blockscout_rcl.compose.yml` 의 방식)로 시험용 스택을 따로 띄워 (1) 블록·거래 색인 (2) 실패 거래의 Revert reason 이 이름으로 풀리는지 (3) 새 이벤트가 Logs 에 풀려 보이는지를 본다. 되지 않으면 멈추고 사용자에게 `.local/blockscout` 를 봐도 되는지 묻는다.
- 컨트랙트 자동 검증 감시자는 그대로 쓴다.

### 4.6 시작 스크립트 · 되돌리기

- `scripts/demo_split_start.sh`: `APP_NODES`(래퍼 방식 기본 3, `APP_NODES=1` 이면 지금의 hardhat 노드 하나). 등록부 체인(:8548)은 hardhat 그대로다.
- 내릴 때는 자기 컨테이너(`zkid-appchain-*`)만.
- `APP_NODES=1` 로 재기동하면 지금 구성으로 돌아간다 — 경합 버튼은 한 노드에서도 돈다(§3.3).

### 4.7 시험

- 지금의 chain·browser 그룹은 hardhat :8545 그대로다.
- 새 그룹 `cluster`(`scripts/run_tests.sh` — 도커와 그 이미지가 필요, `all` 에는 넣지 않는다): 시험용 포트에 노드 셋을 띄우고 — 계정 순서, 영수증 도우미, 실패 거래의 오류 이름 읽기, c 를 실은 끝내기, 경합 버튼의 두 길(c = n + 1 이면 순서와 무관하게 거래 통과 · c = n 이면 끝내기가 먼저인 때만 거절 — 순서 자체는 단언하지 않고 센 값을 적는다).

## 5. D — 익스플로러에서 보이는 실패 까닭

- 오류 이름은 바꾸지 않는다. 증명 거절 `InvalidProof` · 서명 거절 `BadSignature` · 끝난 세션 `SessionBounded` · 등록부 root `StaleRegistryRoot` … 는 거래 상세의 "Revert reason" 에 지금처럼 나온다.
- 계정 안 호출이 실패한 거래(영수증 status 1, `Executed(success = false)`)에 까닭을 이벤트로 남긴다(`contracts/Mode3Wallet.sol`):

```solidity
event InnerCallInsufficientBalance(uint256 indexed nonceUsed, uint256 balance, uint256 value);
event InnerCallReverted(uint256 indexed nonceUsed, string reason, bytes returnData);
```

  - 호출 전 잔액보다 보낸 금액이 크면 앞의 것, 아니면 뒤의 것. `reason` 은 되돌림 값이 `Error(string)` 이면 그 글자, 아니면 빈 글자. 호출 자체와 nonce·`Executed` 는 그대로다.
- **[정함]** 서비스·지갑이 그 까닭을 읽는 곳(`lib/mode3_inner_call.js`)은 "그 블록에 다시 걸어 보기" 대신 이 이벤트를 읽는다 — 익스플로러와 우리 화면이 같은 사실을 말한다. 사유 이름(`transfer_failed`·`inner_reverted`·`inner_refused`·AttrGate 의 다섯)은 그대로다.
- 시연 문서에 표 "거절 이름 ↔ 뜻 ↔ 익스플로러에서 보는 자리".

## 6. 하지 않는 것

- 회로·증명 키·`build/`. 공개 입력 수(27). 등록부 root 유효 창(0). 오류 이름 바꾸기. 등록부 체인(:8548)의 노드 수.
- zkLogin 방식 로그인의 흐름·토큰·보관 계정, 무거운 zkLogin 증명 버튼.
- 서비스끼리·서비스와 zkIdP 가 직접 주고받는 새 통신.
- 다른 방식(스냅·에이전트·passkey-web)의 화면. `CLAUDE.md`.
- 받아들인 결정들(분당 10건·중계는 미리 자르지 않는다·스스로 로그아웃하지 않는다·버튼은 늘 켜져 있다·zkONE = zkTWO)은 그대로다.

## 7. 작업 순서

1. **작업 1 — counter 와 안쪽 호출 이벤트**(§3·§5): 컨트랙트 → lib → 서비스 → 지갑 → `/user` 의 버튼 → 시험.
2. **작업 2 — 공격 시연**(§2): zkIdP·서비스·두 관리자 화면·서비스 화면의 카드 걷기 → 시험.
3. **작업 3a — 노드 셋 스크립트와 익스플로러 확인**(§4.1·§4.2·§4.5, 새 파일만 — 작업 1·2 와 나란히 한다).
4. **작업 3b — 제품 코드 잇기**(§4.3·§4.4·§4.6·§4.7): 작업 1·2·3a 뒤에.
5. 문서 정리 · 전체 회귀 · 전체 검토(Opus) · 고치기 한 차례.

구현자·검토자는 Opus. 고치기 전에 실패하는 시험을 먼저, 시험 커밋과 고치기 커밋을 나눈다. 합치기·푸시·재기동은 끝난 뒤 사용자에게 묻는다.

## 8. 한계 · 위험

- zkIdP 가 `auid_s`·`arid_s` 를 남기도록 바뀌면 zkIdP 로 로그인도 ①·③ 에 답할 수 있다(§2.5). 막으려면 거래의 증명에서 그 값들을 빼야 한다(회로 변경 — 후속).
- c = n + 1 로 끝냈는데 함께 보낸 거래가 끝내 채굴되지 않으면 nonce n 의 자리가 그 세션 키에 열려 있다. 컨트랙트는 더 낮은 c 로 다시 끝내기를 받지만, 이번 화면은 그 걸음을 내지 않는다.
- 노드 셋은 서명 노드가 하나다 — 서명 노드가 서면 체인이 선다(지금의 노드 하나와 같다). 서명 노드를 셋으로 하면 블록이 자주 갈라져(실험) 1블록 확정을 믿는 지금 코드와 맞지 않는다.
- 일반 노드는 서명 노드보다 최대 0.5초쯤 늦다 — 그래서 읽기를 n1 에 모은다(§4.3).
- geth 1.10.21 은 2022년 판이다(London 까지). 컨트랙트를 Shanghai 이후로 컴파일하게 되면 다른 클라이언트가 필요하다.
- 지금의 chain·browser 시험은 hardhat 에서 돈다 — 노드 셋 위의 확인은 새 `cluster` 그룹과 라이브 확인에 기댄다.
