// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "./PiCredVerifier.sol";
import "./IMode3Roots.sol";

/// @title Mode 3 PPID 계정 — 설계 2026-09-18 §5.3 (V9: 등록부 — 2026-10-01-mode3-v9-registry-design.md §6)
/// @notice PPIDWallet(Mode 2)과 같은 구조다. 다른 점: 검증자가 pi_cred(공개 입력 27개 — 2026-11-19 스펙 trace-without-tag: pk_trace·tag 다섯 칸을, 2026-12-07 스펙 no-rcl: revRoot·counter 를 뺐다. [24..26] auid_s·arid_s·r_s 는 오프체인 검증기만 본다), 등록부 근거가 Mode3Log(등록부 root + 게시 블록), 세션 끝내기는 세션 키별 counter(endSession),
///   성명의 arid·pk_CIA 를 immutable 로 고정한다(서비스 검증기 lib/mode3_rp.js 의 d 단계와 같다 — pkTrace 는 생성자 인자로 값만
///   남아 있고 대조하지 않는다, 2026-11-19), 세션 키·max_height·allowAgent 를 이벤트(Mode3Auth)로 남긴다. 검사 순서는 싼 것부터다(§5.3).
/// @dev 등록부 근거 = IMode3Roots(캐노니컬 로그 또는 거울) — V10 폐기 전용 체인 설계 §2. 2026-12-07(스펙 no-rcl §3): 폐기 root·거울의 세션 상한은 보지 않는다.
contract Mode3Wallet {
    uint256 public immutable ppid;
    uint256 public immutable arid;
    uint256 public immutable pkCIAX;
    uint256 public immutable pkCIAY;
    uint256 public immutable pkTraceX;
    uint256 public immutable pkTraceY;
    PiCredVerifier public immutable verifier;
    IMode3Roots public immutable log;
    uint64 public immutable maxRootAge;   // 블록. root 가 이보다 오래됐으면 CIA 가 죽었거나 withholding 이다 — fail-closed
    uint64 public immutable maxLifetime;  // 블록. 지갑이 정한 max_height 의 상한(설계 §3.2 갱신) — 없으면 만료 없는 성명이 된다
    uint64 public immutable rootWindow;   // 블록. 대체된 등록부 root 를 이만큼 더 받는다(2026-10-25 root 유효 창 §3) — 타 사용자의 등록·은퇴가 내 진행 중 거래를 튕기지 않게. 0 = 최신 root 와, 같은 블록에서 대체된 직전 root 만
    uint256 public nonce;

    struct Payload {
        address to;
        uint256 value;
        bytes data;
        uint256 nonce;
    }

    error NonceMismatch(uint256 expected, uint256 got);
    error BadSignature();
    error WrongWallet();
    error UntrustedKeys();
    error BadAllowAgent();
    error StaleRegistryRoot(bytes32 root);
    error RootTooOld(uint256 lastPublished, uint256 current);
    error Expired(uint256 currentBlock, uint256 maxHeight);
    error TooFarExpiry(uint256 currentBlock, uint256 maxHeight);
    error InvalidProof();
    error BadDisclosure();

    /// @notice 세션 키별 counter(2026-12-07 스펙 no-rcl §3.1 → 2026-12-23 스펙 attacks-counter-multinode §3.1). 0 = 끝난 적 없음. 0 이 아니면 저장값 = c + 1,
    ///   c = 세션 키가 서명한 값 — nonce < c 인 거래까지만 그 세션의 것이다.
    mapping(uint256 => uint256) public sessionBound;
    event SessionEnded(uint256 indexed pk_i, uint256 c);
    error SessionBounded(uint256 pk_i, uint256 bound);
    error SessionAlreadyEnded(uint256 pk_i);
    error CounterTooLarge();

    bytes32 public constant SESSION_END_DOMAIN = keccak256("MODE3_SESSION_END_V2");

    /// c = 이 세션 키에 허용하는 거래 번호의 끝 — nonce < c 인 거래까지만 이 세션의 것이다. 세션 키가 c 까지 서명한다.
    /// @notice 끝내기가 언제 채굴되든 nonce < c 인 거래는 통과하고 nonce >= c 인 거래는 SessionBounded 다 — 순서에 달리지 않는다(2026-12-23 스펙 §3.1).
    ///   누구나 부를 수 있다(가스는 부른 쪽이 낸다) — 권한은 서명이다. 서명은 체인·계정 주소·세션 키·c 에 묶인다(lib/mode3_onchain.js sessionEndDigest).
    ///   증명은 요구하지 않는다 — 이 계정에서 거래한 적 없는 세션 키도 끝낼 수 있다. 낮추기만 받는다(같거나 높은 c 는 SessionAlreadyEnded) — 다시 살아나는 길은 없다.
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

    /// @dev 내부 호출의 성공 여부는 영수증에 남지 않으므로 이벤트로 낸다(PPIDWallet 과 같은 이유).
    event Executed(uint256 indexed nonceUsed, address indexed to, uint256 value, bool success);
    /// @dev 안쪽 호출이 실패한 까닭(2026-12-23 스펙 §5) — 영수증 status 1 이라 익스플로러에 "성공" 으로 보이는 거래의 Logs 에 남긴다.
    ///   호출 전 잔액보다 보낸 금액이 크면 앞의 것, 아니면 뒤의 것. reason 은 되돌림 값이 Error(string) 이면 그 글자, 아니면 빈 글자.
    event InnerCallInsufficientBalance(uint256 indexed nonceUsed, uint256 balance, uint256 value);
    event InnerCallReverted(uint256 indexed nonceUsed, string reason, bytes returnData);
    /// @dev 이 실행을 인가한 세션(임시 공개키·만료·에이전트 허용)을 남긴다. 2026-11-19(스펙 trace-without-tag T4): 트레이스 태그는 없다 — 개봉은 거래 calldata 의 공개 입력 auid_s(pub[24])로 한다.
    event Mode3Auth(uint256 indexed nonceUsed, uint256 pk_i, uint256 maxHeight, uint256 allowAgent);
    /// @notice 공개한 속성 구간(2026-09-22 선택 공개 §5.1) + V7 집합 소속(2026-09-23 §4.2, V9 속성 6슬롯). 대상 컨트랙트가 읽은 값과 같은 것을 이벤트로 남긴다.
    event Disclosure(uint256 indexed nonceUsed, uint256 mask, uint256[6] lo, uint256[6] hi, uint256 setSel, uint256 setRoot);

    constructor(
        uint256 _ppid, uint256 _arid,
        uint256 _pkCIAX, uint256 _pkCIAY, uint256 _pkTraceX, uint256 _pkTraceY,
        address _verifier, address _log, uint64 _maxRootAge, uint64 _maxLifetime, uint64 _rootWindow
    ) {
        ppid = _ppid; arid = _arid;
        pkCIAX = _pkCIAX; pkCIAY = _pkCIAY; pkTraceX = _pkTraceX; pkTraceY = _pkTraceY;
        verifier = PiCredVerifier(_verifier);
        log = IMode3Roots(_log);
        maxRootAge = _maxRootAge;
        maxLifetime = _maxLifetime;
        rootWindow = _rootWindow;
    }

    /// @param pub 공개 입력 27개(circuits/pi_cred.circom 의 순서 — 2026-12-07 스펙 no-rcl §3.2: revRoot·counter 가 빠졌다):
    ///   [0] PPID [1] arid [2] pk_i [3] max_height [4] chainid [5] allowAgent [6] regRoot
    ///   [7] pk_CIA_x [8] pk_CIA_y
    ///   [9] disc_mask [10..15] disc_lo [16..21] disc_hi [22] set_sel [23] set_root
    ///   [24] auid_s [25] arid_s [26] r_s (온체인에서는 보지 않는다 — RP 의 세션 바인딩 검사용. auid_s 는 개봉의 열쇠다)
    function execute(
        Payload calldata payload,
        bytes calldata sig,
        uint[2] calldata a,
        uint[2][2] calldata b,
        uint[2] calldata c,
        uint[27] calldata pub
    ) external returns (bool ok) {
        if (payload.nonce != nonce) revert NonceMismatch(nonce, payload.nonce);

        // 세션 키별 counter(2026-12-07 스펙 no-rcl §3.2) — 끝난 세션이면 nonce < c 만 통과. endSession 이 저장한 값은 c + 1.
        // (지역 변수명은 execute() 의 proof 인자 b 와 겹쳐 bnd 로 둔다.)
        uint256 bnd = sessionBound[pub[2]];
        if (bnd != 0 && payload.nonce + 1 >= bnd) revert SessionBounded(pub[2], bnd - 1);

        // 서명은 이 체인과 이 지갑에 묶인다(PPIDWallet 과 같은 도메인 분리). 같은 팩토리를 두 체인에 배포해도
        // PPID 가 chainid 를 포함해 주소가 다르지만, 서명까지 묶어 두는 편이 싸고 안전하다.
        // 다이제스트가 공개 값 17워드를 덮는다(꼬리 15워드 + 아래 A-2 의 둘 — 2026-11-19 에 태그 셋이 빠졌다) — 같은 세션키·같은 mask 의 π 가
        // 둘(예: 어떤 대상엔 정확한 값 공개, 다른 대상엔 구간 공개) 있어도 릴레이어가 lo/hi/setSel/setRoot 를
        // 바꿔 끼우지 못한다(§5.1).
        // 2026-09-25 리뷰 A-2: 여기에 max_height·allowAgent 도 넣는다. 그전에는 릴레이어가 σ 는 그대로 두고
        // 같은 사용자·같은 세션키의 **다른** π 로 바꿔 끼울 수 있었고, 그러면 Mode3Auth 가 이번 실행을 인가하지 않은
        // 만료·에이전트 허용을 남겼다. (2026-11-19: 트레이스 태그는 회로에서 빠져 다이제스트에도 없다.)
        bytes32 payloadHash = keccak256(
            abi.encode(
                block.chainid, address(this), payload.to, payload.value, payload.data, payload.nonce,
                pub[9], [pub[10], pub[11], pub[12], pub[13], pub[14], pub[15]], [pub[16], pub[17], pub[18], pub[19], pub[20], pub[21]], pub[22], pub[23],
                pub[3], pub[5]
            )
        );
        address recovered = _recover(payloadHash, sig);
        // ecrecover 는 잘못된 서명에 address(0) 을 돌려준다. 회로는 pk_i < 2^160 만 제약하므로 pk_i = 0 인
        // 성명이 있을 수 있고, 그때 비교가 공허하게 통과하지 않도록 0 을 먼저 거른다.
        if (recovered == address(0)) revert BadSignature();
        if (recovered != address(uint160(pub[2]))) revert BadSignature();

        _checkStatement(pub);
        if (!verifier.verifyProof(a, b, c, pub)) revert InvalidProof();

        // 검증 통과 후 실행 결과와 무관하게 nonce 를 올린다 — 실패한 payload 의 재생을 막는다.
        nonce += 1;
        // 꼬리 15워드(480바이트: mask, lo[6], hi[6], set_sel, set_root)는 값과 무관하게 항상 붙인다(전부 0 일 수도 있다).
        // payload.data 는 사용자가 임의로 채우는 필드라, 조건부로만 붙이면 사용자가 캐시된 빈 π 를 재사용하면서
        // payload.data 끝에 스스로 위조한 꼬리를 덧붙여 대상이 그것을 읽게 만들 수 있다(2026-09-22 최종 리뷰
        // Critical, PoC 로 재현). 항상 붙이면 calldata 끝 480바이트는 반드시 이번 실행에서 검증된 π 의 공개 입력이므로
        // payload.data 안의 위조 꼬리는 그 앞에 묻혀 대상이 읽지 못한다. 대상은 calldatasize 끝에서 읽는다(ERC-2771 방식).
        // Solidity ABI 디코더는 남는 calldata 를 무시하므로 함수 호출 대상과는 호환된다.
        // 예외 하나(2026-09-22 사용자 결정, V7 에서 set_sel 도 포함): payload.data 가 비어 있고 mask = 0, set_sel = 0 이면
        // 꼬리를 붙이지 않는다. 그래야 receive() 만 있는 컨트랙트(다른 Mode3Wallet·PPIDWallet 등)로의 단순 송금이 revert 하지
        // 않는다(receive 는 msg.data 가 비어야 실행된다). 이 예외는 위조 방어를 약화시키지 않는다: 위조 꼬리는 payload.data
        // 안에 있어야 하므로 data 가 비어 있지 않고 → 꼬리가 붙어 위조분이 묻히며, data 가 비어 있으면 셀렉터가 없어 어떤
        // 함수도 꼬리를 읽을 수 없다.
        bytes memory data = (payload.data.length == 0 && pub[9] == 0 && pub[22] == 0)
            ? payload.data
            : abi.encodePacked(payload.data, pub[9], pub[10], pub[11], pub[12], pub[13], pub[14], pub[15], pub[16], pub[17], pub[18], pub[19], pub[20], pub[21], pub[22], pub[23]);
        ok = _innerCall(payload.to, payload.value, data, payload.nonce);
        // 이벤트는 내부 호출 뒤에 낸다 — 호출 앞으로 옮기지 말 것(JS 는 발신 주소로도 거르지만 순서도 지킨다).
        emit Executed(payload.nonce, payload.to, payload.value, ok);
        emit Mode3Auth(payload.nonce, pub[2], pub[3], pub[5]);
        if (pub[9] != 0 || pub[22] != 0) {
            emit Disclosure(payload.nonce, pub[9], [pub[10], pub[11], pub[12], pub[13], pub[14], pub[15]], [pub[16], pub[17], pub[18], pub[19], pub[20], pub[21]], pub[22], pub[23]);
        }
    }

    /// @dev 안쪽 호출 하나(2026-12-23 스펙 §5). 호출 전 잔액을 재고, 실패하면 까닭 이벤트 둘 가운데 하나를 낸다 — 성공이면 아무것도 내지 않는다.
    ///   execute 의 지역 변수가 많아(stack too deep) 따로 둔다. 되돌리지 않는다.
    function _innerCall(address to, uint256 value, bytes memory data, uint256 nonceUsed) internal returns (bool ok) {
        uint256 balanceBefore = address(this).balance;
        bytes memory ret;
        (ok, ret) = to.call{value: value}(data);
        if (!ok) {
            if (value > balanceBefore) emit InnerCallInsufficientBalance(nonceUsed, balanceBefore, value);
            else emit InnerCallReverted(nonceUsed, _errorText(ret), ret);
        }
    }

    /// @dev 되돌림 값이 Error(string)(선택자 0x08c379a0 + abi.encode(string)) 이면 그 글자, 아니면 빈 글자. 형식이 어긋나도 되돌리지 않는다 —
    ///   이 함수가 되돌리면 execute 전체가 되돌려져 nonce 가 오르지 않는다(실패한 payload 의 재생을 막는 규칙이 깨진다).
    function _errorText(bytes memory ret) internal pure returns (string memory) {
        if (ret.length < 68) return "";
        uint256 head;
        uint256 off;
        assembly ("memory-safe") {
            head := mload(add(ret, 32))
            off := mload(add(ret, 36))
        }
        if (head >> 224 != 0x08c379a0 || off > ret.length) return "";
        uint256 start = 4 + off + 32;   // 글자 길이 칸 다음
        if (start > ret.length) return "";
        uint256 len;
        assembly ("memory-safe") { len := mload(add(add(ret, 36), off)) }
        if (len > ret.length - start) return "";
        bytes memory s = new bytes(len);
        for (uint256 i = 0; i < len; i++) s[i] = ret[start + i];
        return string(s);
    }

    /// @dev 성명의 공개 입력을 이 지갑의 고정값·체인 상태와 대조한다. 순서는 설계 §5.3 의 3~8(V9: regRoot 추가, 2026-10-01-mode3-v9-registry-design.md §6).
    ///   V11: 색인 24~26 은 검사하지 않는다(서비스가 r_s·arid_s 를 본다).
    function _checkStatement(uint[27] calldata pub) internal view {
        if (pub[0] != ppid || pub[1] != arid || pub[4] != block.chainid) revert WrongWallet();
        // 2026-11-19(스펙 trace-without-tag T2·T5): pk_trace 는 더 이상 공개 입력이 아니다 — pkTraceX·pkTraceY 는 생성자 인자로 남아 있을 뿐 여기서 대조하지 않는다.
        if (pub[7] != pkCIAX || pub[8] != pkCIAY) revert UntrustedKeys();
        if (pub[5] > 1) revert BadAllowAgent();
        if (pub[9] >= 64) revert BadDisclosure();   // ⑤′ mask 는 6비트(V9 속성 6슬롯). 회로도 막지만 이벤트·꼬리에 남는 값이라 한 번 더
        // V9: set_sel ∈ {0..6}, sel = 0 이면 root = 0 — 회로도 막지만 꼬리·이벤트·다이제스트에 남는 값이라 한 번 더
        if (pub[22] > 6 || (pub[22] == 0 && pub[23] != 0)) revert BadDisclosure();
        // 2026-09-25 리뷰 I-4: 마스크 비트가 0 인 슬롯의 lo/hi 에 회로는 64비트 범위 말고 아무 제약도 걸지 않는다
        // (pi_cred.circom 의 maskBits.out[k] * (1 - discOk[k]) === 0) — 증명자가 고른 값이다. 그대로 두면 꼬리·Disclosure
        // 이벤트를 읽는 쪽이 그것을 "CIA 가 보증한 공개" 로 오인한다. 지우지 않고 거절한다: 정직한 지갑은 늘 0 을 보내므로
        // (lib/mode3_wallet.js normalizeDisclosure) 깨질 것이 없고, 대신 "마스크 밖 워드는 항상 0" 을 믿을 수 있다.
        for (uint256 k = 0; k < 6; k++) {
            if (((pub[9] >> k) & 1) == 0 && (pub[10 + k] != 0 || pub[16 + k] != 0)) revert BadDisclosure();
        }
        // 2026-10-25 root 유효 창 §3: 최신 등록부 root 또는 대체된 지 rootWindow 블록 이내의 root.
        // 2026-12-07(스펙 no-rcl §3.2): 폐기 root 는 보지 않는다 — 끝난 세션은 위 execute 의 sessionBound 가 막는다.
        bytes32 reg = bytes32(pub[6]);
        if (!log.isAcceptableRegRoot(reg, rootWindow)) revert StaleRegistryRoot(reg);
        uint256 last = log.lastPublishedBlock();
        if (block.number - last > maxRootAge) revert RootTooOld(last, block.number);
        if (block.number > pub[3]) revert Expired(block.number, pub[3]);
        // 만료는 지갑이 정하므로 상한을 여기서 강제한다: 성명은 [max_height − maxLifetime, max_height] 창에서만 쓰인다.
        if (pub[3] > block.number + maxLifetime) revert TooFarExpiry(block.number, pub[3]);
    }

    /// @dev RevocationLog 와 같은 기준으로 서명 가변성을 막는다: s 의 상위 절반과 v ∉ {27,28} 을 거절한다.
    ///   안 그러면 릴레이어가 mempool 의 execute 를 가로채 s → n-s, v 를 뒤집어 같은 payload 를
    ///   다른 트랜잭션 해시로 먼저 올릴 수 있고, 원본은 nonce 가 이미 올라 NonceMismatch 로 실패한다 —
    ///   §6.2 의 해시 기반 개봉 장부가 어긋난다.
    function _recover(bytes32 hash, bytes calldata sig) internal pure returns (address) {
        if (sig.length != 65) revert BadSignature();
        bytes32 r = bytes32(sig[0:32]);
        bytes32 s = bytes32(sig[32:64]);
        uint8 v = uint8(sig[64]);
        if (uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) revert BadSignature();
        if (v != 27 && v != 28) revert BadSignature();
        return ecrecover(hash, v, r, s);
    }

    receive() external payable {}
}
