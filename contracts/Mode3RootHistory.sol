// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "./IMode3Roots.sol";

/// @title Mode 3 등록부 root 이력 — 캐노니컬 Mode3Log 와 거울 Mode3Mirror 의 공통 베이스
///   (설계 2026-10-25 root 유효 창 §2). 둘이 같은 코드를 공유해야 검증자(Mode3Wallet)가 어느 쪽을 읽어도 같은 답을 얻는다.
/// @notice 최신 root 외에 "대체된 블록" 을 최근 ROOT_HISTORY 개까지 기억한다. isAcceptableRegRoot(root, G) 는 최신이거나
///   대체된 지 G 블록 이내인 root 만 참이다.
/// @dev 2026-12-07(스펙 no-rcl §5): 폐기 root 와 그 이력, 세션별 상한(과 그 적용)을 뺐다 — 세션은 계정의
///   세션 키별 counter(Mode3Wallet.endSession)가 끝낸다.
abstract contract Mode3RootHistory is IMode3Roots {
    uint256 public constant ROOT_HISTORY = 16;

    bytes32 public regRoot;
    uint64 public epoch;
    uint64 public lastPublishedBlock;

    /// @dev root → 그 root 가 대체된 블록 높이. 최신 root 와 이력 밖으로 밀린 root 는 0.
    mapping(bytes32 => uint64) public regSupersededAt;
    bytes32[ROOT_HISTORY] private regHist;
    uint256 private regPos;

    constructor(bytes32 emptyRegRoot) {
        regRoot = emptyRegRoot;
        lastPublishedBlock = uint64(block.number);
    }

    function isAcceptableRegRoot(bytes32 root, uint64 window) public view returns (bool) {
        if (root == regRoot) return true;
        uint64 at = regSupersededAt[root];
        return at != 0 && block.number <= uint256(at) + uint256(window);
    }

    /// @dev 링 버퍼에 옛 root 를 넣고 밀려난 root 의 기록을 지운다. 같은 root 가 다시 대체되면(등록부가 옛 값으로 돌아온 뒤
    ///   또 바뀜) 시각을 덮어쓴다 — 먼저 들어간 항목이 밀려날 때 새 기록까지 지워 liveness 만 조금 깎인다(안전과 무관).
    function _supersede(bytes32[ROOT_HISTORY] storage hist, uint256 pos, mapping(bytes32 => uint64) storage at, bytes32 old) private returns (uint256) {
        bytes32 evicted = hist[pos];
        if (evicted != bytes32(0)) delete at[evicted];
        hist[pos] = old;
        at[old] = uint64(block.number);
        return (pos + 1) % ROOT_HISTORY;
    }

    /// @dev 등록부 root·epoch·게시 블록을 갱신한다. 값이 바뀐 root 만 이력에 넣는다(하트비트 재게시는 이력을 건드리지 않는다).
    function _setRoot(bytes32 newReg, uint64 newEpoch) internal {
        if (newReg != regRoot) regPos = _supersede(regHist, regPos, regSupersededAt, regRoot);
        regRoot = newReg;
        epoch = newEpoch;
        lastPublishedBlock = uint64(block.number);
    }
}
