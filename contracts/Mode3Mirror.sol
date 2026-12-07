// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import "./Mode3RootHistory.sol";
/// @title Mode 3 거울(V10 설계 §2·§3·§5) — 응용 체인에서 등록부 체인의 캐노니컬 Mode3Log 의 (regRoot, epoch) 를 받아 적는다.
/// @notice 신뢰 근거는 IdP 서명뿐이다(결정 1-A). 다이제스트는 캐노니컬 Mode3Log.digestFor 와 바이트 단위로 같다 — 슬롯 배열 대신
///   그 두 해시를 받으므로 같은 서명이 양쪽에 유효하다. 이 체인의 검증자(Mode3Wallet, RP)는 이 값만 본다.
/// @dev 2026-12-07(스펙 no-rcl §5): 폐기 root·리프 해시와 세션별 상한 배열을 뺐다(도메인 V5).
contract Mode3Mirror is Mode3RootHistory {
    bytes32 public constant DOMAIN = keccak256("MODE3_LOG_V5");
    address public immutable cia;
    uint256 public immutable canonicalChainId;
    address public immutable canonicalLog;
    event Mirrored(uint64 indexed epoch, bytes32 regRoot);
    error EpochNotIncreasing(uint64 got, uint64 have);
    error BadSignature();
    constructor(address cia_, uint256 canonicalChainId_, address canonicalLog_, bytes32 emptyRegRoot) Mode3RootHistory(emptyRegRoot) {
        cia = cia_; canonicalChainId = canonicalChainId_; canonicalLog = canonicalLog_;
    }
    /// @dev 캐노니컬 Mode3Log.digestFor 와 바이트 단위로 같다 — block.chainid/address(this) 대신 생성자로 받은
    ///   canonicalChainId/canonicalLog 를 넣는다. 2026-12-07(도메인 V5): (DOMAIN, chainid, log, newReg, newEpoch, hIdx, hSlots).
    function digestFor(bytes32 newReg, uint64 newEpoch, bytes32 hIdx, bytes32 hSlots) public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN, canonicalChainId, canonicalLog, newReg, newEpoch, hIdx, hSlots));
    }
    /// @notice 제출자는 아무나(릴레이어) — 신뢰 근거는 CIA 서명뿐이다. 슬롯은 해시 두 개로 받는다.
    ///   epoch 은 건너뛸 수 있다(거울은 뒤처질 수 있다, V10 §3).
    function publish(bytes32 newReg, uint64 newEpoch, bytes32 hIdx, bytes32 hSlots, bytes calldata sig) external {
        if (newEpoch <= epoch) revert EpochNotIncreasing(newEpoch, epoch);
        bytes32 inner = digestFor(newReg, newEpoch, hIdx, hSlots);
        bytes32 ethDigest = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", inner));
        if (_recover(ethDigest, sig) != cia) revert BadSignature();
        _setRoot(newReg, newEpoch);
        emit Mirrored(newEpoch, newReg);
    }
    /// @dev Mode3Log._recover 와 같은 본문(low-s, v∈{27,28}) — 서명 규칙을 양쪽이 바이트 단위로 공유한다.
    function _recover(bytes32 digest, bytes calldata sig) internal pure returns (address) {
        if (sig.length != 65) revert BadSignature();
        bytes32 r = bytes32(sig[0:32]);
        bytes32 s = bytes32(sig[32:64]);
        uint8 v = uint8(sig[64]);
        if (uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) revert BadSignature();
        if (v != 27 && v != 28) revert BadSignature();
        address a = ecrecover(digest, v, r, s);
        if (a == address(0)) revert BadSignature();
        return a;
    }
}
