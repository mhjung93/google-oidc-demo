// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
/// @title 검증자가 읽는 등록부 상태 — 캐노니컬 Mode3Log(등록부 체인)와 Mode3Mirror(응용 체인)가 같은 모양으로 낸다(V10 설계 §2).
/// @dev 2026-12-07(스펙 no-rcl §5): 폐기 root 와 그 유효 창, 거울의 세션 상한을 뺐다 — 세션은 계정의 세션 키별 counter 가 끝낸다.
interface IMode3Roots {
    function regRoot() external view returns (bytes32);
    function epoch() external view returns (uint64);
    function lastPublishedBlock() external view returns (uint64);
    /// @notice 2026-10-25 root 유효 창: root 가 최신이거나 대체된 지 window 블록 이내인가.
    function isAcceptableRegRoot(bytes32 root, uint64 window) external view returns (bool);
}
