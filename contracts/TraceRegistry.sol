// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import "./TraceVerifier.sol";

/// @dev 등록부가 계정 컨트랙트(Mode3Wallet)에게 묻는 것 — 그 계정이 스스로 말하는 PPID 와 서비스.
interface ITraceAccount {
    function ppid() external view returns (uint256);
    function arid() external view returns (uint256);
}
/// @dev 계정이 아직 없을 때 배포를 부탁하는 곳(Mode3WalletFactory.deploy — 이미 있으면 그 주소를 돌려준다). 믿지 않는다: 돌려준 값은 쓰지 않고, 그 뒤에 계정에게 직접 묻는다.
interface ITraceFactory {
    function deploy(uint256 ppid) external returns (address);
}

/// @title Mode 3 추적 기록 등록부(스펙 2026-11-26 ppid-account-trace §4.3·§5, 2026-12-04 §11 — 계정 주소 기준) — 응용 체인마다 하나.
/// @notice **PPID 스마트 계정 주소마다** 한 번, 감사자 키 pk_aud 로 잠근 auid(c1, c2)를 남긴다. 올바름은 π_trace 가 보증한다
///   ("이 암호문은 이 PPID 의 주인의 auid 이고, 이 계정 주소에 붙는 기록이다").
///   2026-12-04 까지는 PPID 값이 키였다 — 탐색기에서 계정 주소로는 기록을 찾을 수 없었다. 주소를 키로 하려면 두 가지를 함께 본다:
///     · 증명이 계정 주소에 묶여 있다(π_trace 의 공개 입력 [8]) — 체인에 공개된 남의 증명을 다른 주소 아래에 다시 낼 수 없다.
///       (묶지 않으면 가짜 계정 컨트랙트로 남의 암호문을 한 번 더 등록하고 그 주소로 개봉을 요청해, 주인에게 알림이 가지 않게 할 수 있다.)
///     · 그 주소의 계정이 스스로 말하는 PPID·arid 가 증명의 것과 같다 — 자기 증명을 남의 계정 주소 아래에 낼 수 없다.
///       계정이 배포돼 있어야 물을 수 있으므로, 없으면 이 거래가 팩토리에 배포를 부탁한다(첫 출금이 아니라 그 서비스의 첫 로그인 때 배포된다).
///   가짜 계정 컨트랙트로 자기 PPID 의 기록을 자기 주소에 남기는 것은 막지 않는다 — 그 주소는 어느 서비스의 계정도 아니다.
///   개봉은 누군가 requestOpen 거래를 내야 시작된다 — 그 이벤트(OpenRequested)를 사용자 화면이 받아 알린다. 감사자는 이 이벤트를 본 뒤에만
///   자기 조각으로 부분 복호를 내고(체인 밖), 냈다는 표시만 noteShare 로 남긴다. 조각·평문은 체인에 올리지 않는다.
///   알림의 보장은 감사자 셋 중 둘 이상이 "체인의 요청 없이는 조각을 쓰지 않는다" 를 지킬 때다 — 컨트랙트는 그것을 강제하지 못한다(체인 밖의 복호를 볼 수 없다).
contract TraceRegistry {
    struct Record { uint256 ppid; uint256 arid; uint256 c1x; uint256 c1y; uint256 c2; uint64 registeredAt; }
    struct Request { address account; address requester; bytes32 reasonHash; uint64 requestedAt; uint8 shareBits; }

    TraceVerifier public immutable verifier;
    uint256 public immutable pkAudX;
    uint256 public immutable pkAudY;
    /// 감사자마다 하나 — noteShare 를 낼 수 있는 주소. 순서가 조각의 index(1..3)다.
    address[3] public auditors;

    mapping(address => Record) private records;
    Request[] private requests;

    event TraceRegistered(address indexed account, uint256 indexed ppid, uint256 indexed arid);
    event OpenRequested(uint256 indexed id, address indexed account, address indexed requester, bytes32 reasonHash);
    event ShareSubmitted(uint256 indexed id, uint8 indexed auditorIndex, bytes32 shareHash);

    error AlreadyRegistered(address account);
    error InvalidProof();
    error NotRegistered(address account);
    error NotThatAccount(address account);
    error UnknownRequest(uint256 id);
    error NotAuditor();
    error AlreadySubmitted(uint256 id, uint8 auditorIndex);
    error BadAuditors();

    constructor(TraceVerifier _verifier, uint256 _pkAudX, uint256 _pkAudY, address[3] memory _auditors) {
        // 주소가 비었거나 겹치면 "셋 중 둘" 이 실제로는 그보다 적은 사람이 된다
        if (_auditors[0] == address(0) || _auditors[1] == address(0) || _auditors[2] == address(0)
            || _auditors[0] == _auditors[1] || _auditors[0] == _auditors[2] || _auditors[1] == _auditors[2]) revert BadAuditors();
        verifier = _verifier;
        pkAudX = _pkAudX;
        pkAudY = _pkAudY;
        auditors = _auditors;
    }

    /// @notice 계정 주소 account 에 추적 기록을 남긴다. 제출자는 아무나(서비스의 릴레이) — 증명이 PPID·암호문·계정 주소에 묶여 있어 남이 다시 내도 같은 기록이다.
    /// @param factory 계정이 아직 없을 때 배포를 부탁할 팩토리(그 서비스의 Mode3WalletFactory). 계정이 이미 있으면 부르지 않는다. 믿지 않는다 — 아래에서 계정에게 직접 묻는다.
    /// @dev 공개 입력은 이 컨트랙트가 조립한다: chainid 는 이 체인, pk_aud 는 고정값, 마지막은 계정 주소. 순서는 circuits/pi_trace.circom 의 main 과 같다.
    ///   검사(이미 있음·계정의 답·증명)를 모두 지난 뒤에만 쓴다. 팩토리가 이 함수로 다시 들어와도 같은 계정은 한 번만 남는다(뒤의 호출이 AlreadyRegistered 로 통째로 되돌려진다).
    function register(
        address account, address factory, uint256 ppid, uint256 arid, uint256 c1x, uint256 c1y, uint256 c2,
        uint[2] calldata a, uint[2][2] calldata b, uint[2] calldata c
    ) external {
        if (account == address(0)) revert NotThatAccount(account);
        if (records[account].registeredAt != 0) revert AlreadyRegistered(account);
        if (account.code.length == 0 && factory != address(0)) ITraceFactory(factory).deploy(ppid);
        if (account.code.length == 0) revert NotThatAccount(account);
        if (ITraceAccount(account).ppid() != ppid || ITraceAccount(account).arid() != arid) revert NotThatAccount(account);
        if (records[account].registeredAt != 0) revert AlreadyRegistered(account);   // 팩토리 호출 사이에 남겨졌을 수 있다
        uint[9] memory pub = [ppid, arid, block.chainid, pkAudX, pkAudY, c1x, c1y, c2, uint256(uint160(account))];
        if (!verifier.verifyProof(a, b, c, pub)) revert InvalidProof();
        records[account] = Record({ ppid: ppid, arid: arid, c1x: c1x, c1y: c1y, c2: c2, registeredAt: uint64(block.number) });
        emit TraceRegistered(account, ppid, arid);
    }

    function has(address account) external view returns (bool) { return records[account].registeredAt != 0; }

    function recordOf(address account) external view returns (uint256 ppid, uint256 arid, uint256 c1x, uint256 c1y, uint256 c2, uint64 registeredAt) {
        Record storage r = records[account];
        if (r.registeredAt == 0) revert NotRegistered(account);
        return (r.ppid, r.arid, r.c1x, r.c1y, r.c2, r.registeredAt);
    }

    /// @notice 그 계정의 개봉을 요청한다 — 이 거래의 이벤트가 사용자에게 가는 알림이다. 요청자는 아무나다: 누가 요청했는지(msg.sender)와 사유의 해시가 남고,
    ///   받아들일지는 감사자들이 체인 밖에서 정한다(서비스에는 체인 위의 신원이 없어 여기서 가르지 않는다).
    function requestOpen(address account, bytes32 reasonHash) external returns (uint256 id) {
        if (records[account].registeredAt == 0) revert NotRegistered(account);
        id = requests.length;
        requests.push(Request({ account: account, requester: msg.sender, reasonHash: reasonHash, requestedAt: uint64(block.number), shareBits: 0 }));
        emit OpenRequested(id, account, msg.sender, reasonHash);
    }

    /// @notice 감사자가 그 요청에 부분 복호를 냈다는 표시(조각의 해시). 감사자마다 요청당 한 번.
    function noteShare(uint256 id, bytes32 shareHash) external {
        if (id >= requests.length) revert UnknownRequest(id);
        uint8 idx = 0;
        for (uint8 i = 0; i < 3; i++) if (auditors[i] == msg.sender) idx = i + 1;
        if (idx == 0) revert NotAuditor();
        Request storage q = requests[id];
        uint8 bit = uint8(1) << (idx - 1);
        if (q.shareBits & bit != 0) revert AlreadySubmitted(id, idx);
        q.shareBits |= bit;
        emit ShareSubmitted(id, idx, shareHash);
    }

    function requestCount() external view returns (uint256) { return requests.length; }

    function requestOf(uint256 id) external view returns (address account, address requester, bytes32 reasonHash, uint64 requestedAt, uint8 shareBits) {
        if (id >= requests.length) revert UnknownRequest(id);
        Request storage q = requests[id];
        return (q.account, q.requester, q.reasonHash, q.requestedAt, q.shareBits);
    }
}
