// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "./Mode3Wallet.sol";

/// @title Mode 3 PPID 계정 팩토리 — 설계 2026-09-18 §5.4. 서비스마다 하나(arid·pk_trace 가 박힌다).
/// @notice 주소 = CREATE2(salt = PPID). PPID 가 chainid 를 포함하므로 같은 팩토리를 다른 체인에 배포해도 계정은 체인마다 다르다.
///   2026-12-25(논문 정의 4 — 추적 가능성): traceRegistry 가 0 이 아니면 계정은 그 등록부의 register 안에서만 생긴다 — 배포와 추적 기록이 한 거래라 기록 없는 계정이 없고,
///   그래서 이 팩토리의 계정이 받아들인 거래는 늘 그 계정의 기록으로 열 수 있다(스펙 2026-11-26 ppid-account-trace §4.3 이 원래 적은 것). 그전에는 아무나 deploy 를 불러
///   기록 없는 계정을 만들 수 있었다(서비스의 로그인·중계 검사만 기록을 요구했다). 0 이면 예전처럼 아무나 배포한다 — 등록부를 끈 설정(TRACE=0)의 팩토리다.
contract Mode3WalletFactory {
    address public immutable verifier;   // 거래 증명의 검증기 PiTxVerifier(2026-12-25 — 그전에는 PiCredVerifier)
    uint256 public immutable arid;
    uint256 public immutable pkCIAX;
    uint256 public immutable pkCIAY;
    uint256 public immutable pkTraceX;
    uint256 public immutable pkTraceY;
    address public immutable log;   // IMode3Roots 주소 — 응용 체인의 Mode3Mirror(V10) 또는 같은 체인이면 캐노니컬 Mode3Log. 타입은 두지 않고 그대로 넘긴다 — 대조는 Mode3Wallet 생성자(IMode3Roots(_log))가 한다.
    uint64 public immutable maxRootAge;
    uint64 public immutable maxLifetime;
    uint64 public immutable rootWindow;   // 2026-10-25 root 유효 창 §3 — 지갑 생성자 마지막 인자
    address public immutable traceRegistry;   // 추적 기록 등록부(TraceRegistry) — 0 이 아니면 계정을 만드는 것은 그 등록부뿐이다. 계정의 생성자 인자가 아니다(계정 주소 계산은 그대로)

    error OnlyTraceRegistry();

    /// @notice 이 팩토리가 배포한 지갑. 대상 컨트랙트가 msg.sender 가 이 팩토리의 계정인지 확인하는 데 쓸 수 있다(2026-12-25 전에는 데모 대상 AttrGate 가 썼다 — 조건 꼬리와 함께 없앴다).
    mapping(address => bool) public isWallet;

    constructor(
        address _verifier, uint256 _arid,
        uint256 _pkCIAX, uint256 _pkCIAY, uint256 _pkTraceX, uint256 _pkTraceY,
        address _log, uint64 _maxRootAge, uint64 _maxLifetime, uint64 _rootWindow, address _traceRegistry
    ) {
        verifier = _verifier; arid = _arid;
        pkCIAX = _pkCIAX; pkCIAY = _pkCIAY; pkTraceX = _pkTraceX; pkTraceY = _pkTraceY;
        log = _log; maxRootAge = _maxRootAge; maxLifetime = _maxLifetime;
        rootWindow = _rootWindow;
        traceRegistry = _traceRegistry;
    }

    function _initCode(uint256 ppid) internal view returns (bytes memory) {
        return abi.encodePacked(
            type(Mode3Wallet).creationCode,
            abi.encode(ppid, arid, pkCIAX, pkCIAY, pkTraceX, pkTraceY, verifier, log, maxRootAge, maxLifetime, rootWindow)
        );
    }

    function computeAddress(uint256 ppid) public view returns (address) {
        return address(uint160(uint256(keccak256(
            abi.encodePacked(bytes1(0xff), address(this), bytes32(ppid), keccak256(_initCode(ppid)))
        ))));
    }

    function deploy(uint256 ppid) external returns (address wallet) {
        wallet = computeAddress(ppid);
        if (wallet.code.length > 0) { isWallet[wallet] = true; return wallet; }   // 다른 경로로 이미 있어도 이 팩토리 코드로 만든 주소다
        // 새로 만드는 것은 등록부만(묶인 팩토리) — 등록부는 register 안에서만 부르고, 그 거래가 검사·증명을 지나야 계정이 남는다(아니면 배포까지 되돌려진다)
        if (traceRegistry != address(0) && msg.sender != traceRegistry) revert OnlyTraceRegistry();
        Mode3Wallet deployed = new Mode3Wallet{salt: bytes32(ppid)}(
            ppid, arid, pkCIAX, pkCIAY, pkTraceX, pkTraceY, verifier, log, maxRootAge, maxLifetime, rootWindow
        );
        require(address(deployed) == wallet, "CREATE2 address mismatch");
        isWallet[wallet] = true;
    }
}
