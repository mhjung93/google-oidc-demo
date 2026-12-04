// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @dev 테스트 전용(test/TraceRegistry.test.mjs) — 아무 PPID·arid 나 자기 것이라고 답하는 가짜 계정. 등록부가 "계정이 스스로 말하는 값" 만으로는
///   속지 않는다는 것(증명이 계정 주소에 묶여 있다)을 보이는 데 쓴다. 운영 컨트랙트가 아니다.
contract FakeTraceAccount {
    uint256 public ppid;
    uint256 public arid;
    constructor(uint256 _ppid, uint256 _arid) { ppid = _ppid; arid = _arid; }
}

/// @dev 테스트 전용 — 배포해 달라는 부탁에 아무것도 하지 않고 엉뚱한 주소를 돌려주는 가짜 팩토리. 등록부는 돌려준 값을 쓰지 않는다.
contract FakeTraceFactory {
    address public immutable lie;
    constructor(address _lie) { lie = _lie; }
    function deploy(uint256) external view returns (address) { return lie; }
}
