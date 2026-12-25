pragma circom 2.0.0;

include "lib/eddsaposeidon.circom";
include "lib/poseidon.circom";
include "lib/merkle_inclusion.circom";
include "lib/mode3_commit.circom";

// Mode 3 거래 증명 π_tx — 2026-12-25(사용자 지시: "거래용 회로를 하나 더 만들어서 해결하자. 필요없는 시그널들 다 빼고, 최대한 간결하게.").
// 계정 컨트랙트(contracts/Mode3Wallet.sol)의 execute 가 받는 증명은 이것 하나다. 로그인용 π_RP(circuits/pi_cred.circom)는 서비스가 체인 밖에서만 검증한다.
//
// 왜 따로 두는가(논문 정의 3 — AA 측 세션 익명성, 체인 채널): 거래의 공개 입력은 체인에 영구히 남고 zkIdP 도 읽는다. 로그인용 회로의 공개 입력
// auid_s·arid_s 는 zkIdP 가 발급 때 받아 적는 값이라, 같은 증명을 체인에 내면 zkIdP 가 그 거래를 발급 기록 하나로 정확히 고른다(2026-12-25 점검에서 재현).
// 여기서는 그 값들이 회로 안에서만 쓰인다 — 공개 입력 가운데 zkIdP 가 발급 요청에서 받은 값은 chainid·allowAgent·max_height 뿐이다(max_height 는 지갑이 격자로 고른다).
// regRoot 는 zkIdP 가 게시하는 공개 값이다: 정직한 거래는 그때의 최신 root(또는 창 안의 직전 root)를 실어 사용자를 가르지 않는다. 다만 자격증명이 내려간 세션이 일부러 내는
// 옛 증명 거래(지갑 코어 staleSessionProof — 체인이 StaleRegistryRoot 로 거절한다)는 옛 root 를 싣고, 내린 것은 zkIdP 자신이라 "그 root 뒤에 잎이 빠진 계정" 으로 좁혀진다 — 값이 아니라
// 사건으로 생기는 단서이고 이 회로가 닫지 못한다(docs/MODE3_DEMO.md "수용한 한계").
//
// 여섯 가지를 함께 증명한다. 하나라도 빠지면 뚫린다:
//   ① 토큰: zkIdP 가 (auid_s, arid_s, Cf_u, Cf_s, chainid, allowAgent) 에 서명했다 — 없으면 아무나 세션을 만든다
//   ② 가명: auid = Poseidon(T_AUID2, s_u), auid_s = Poseidon(T_AUIDS, auid, arid, r_rp), arid_s = Poseidon(T_ARIDS, arid, r_rp)
//      — 토큰이 서명한 auid_s 가 이 s_u·이 arid 의 것이다. 없으면 남의 토큰을 자기 비밀로, 또는 다른 서비스의 계정에 쓴다
//   ③ PPID = Poseidon(s_u, arid, chainid) — ② 와 같은 s_u·arid, ① 과 같은 chainid. 계정 주소가 이 값에서 나온다
//   ④ 세션: C_s = pk_i·G_PK + max_height·G_EXP + r_s·G_RS + r_rp·H, Cf_s = Poseidon(C_s) — 공개 입력 pk_i·max_height 가 토큰에 묶인다(② 와 같은 r_rp)
//   ⑤ 등록부: Poseidon(auid, Cf_u) ∈ Tree(regRoot) — ② 의 auid, ① 이 서명한 Cf_u. 없으면 내려간(은퇴한) 자격증명의 세션이 통과한다
//   ⑥ allowAgent ∈ {0, 1}
//
// 로그인용 회로에서 뺀 것과 그래도 되는 까닭:
//   · 사용자 커밋 C_u 열기(uid·blind_u·attrs[6]) — 거래는 속성을 보이지 않는다(체인 위 속성 공개는 2026-12-25 사용자 결정으로 뺐다). Cf_u 는 비공개 입력 하나로 받아 ①·⑤ 에만 쓴다.
//     s_u 는 C_u 를 열지 않아도 묶인다: 회로가 s_u 에서 계산한 auid 가 (가) 토큰이 서명한 auid_s 의 원상이고(②) (나) 등록부 잎 Poseidon(auid, Cf_u) 의 원상이다(⑤).
//     등록부의 잎은 zkIdP 가 그 계정으로 인증된 발급에서만, 그 계정에 고정된 auid 로 올린다(cia.js finishIssue — 계정당 auid 하나, 한 auid 는 한 계정). 그래서 통과하는
//     s_u 는 그 계정의 auid 의 원상 하나뿐이고(해시의 충돌 저항) PPID 도 계정·서비스·체인마다 하나다. C_u 안의 uid·속성은 거래가 쓰지 않는다.
//     이 논증은 zkIdP 가 발급 때 C_u·auid_s 의 모양을 확인하는지에 기대지 않는다 — 래퍼 방식의 발급에는 π_IdP 가 없다(cia.js issueWrapper). 모양은 로그인에서는 π_RP 가,
//     거래에서는 이 회로의 ②·⑤ 가 본다. 모양이 틀린 C_u 를 올린 계정은 서비스에 로그인하지 못할 뿐, 거래에서 얻는 것이 없다(계정 주소는 여전히 그 계정의 auid 의 원상에서만 나온다).
//   · 선택 공개·집합 소속(disc_*·set_*) — 위와 같은 결정.
//   · 공개 입력 auid_s·arid_s·r_s — auid_s·arid_s 는 안에서 계산하는 값, r_s 는 ④ 의 비공개 입력이 됐다.
// s_u 에 범위 검사가 없다: 로그인용 회로의 Num2Bits(250) 은 Pedersen 커밋의 묶음(e 와 e + r 이 같은 점)을 위한 것이고, 여기서 s_u 는 해시에만 들어가 값 하나로 정해진다.
// pk_i 160비트·max_height 64비트·r_s·r_rp 250비트 범위는 CommitSessionV11 안의 Num2Bits 가 잡는다.
template PiTx(regDepth) {
    // ---- Private ----
    signal input s_u;
    signal input r_rp;
    signal input r_s;
    signal input Cf_u;

    signal input S;
    signal input R8x;
    signal input R8y;

    // 등록부 경로. 슬롯 번호는 pathIndices 비트에만 있다 — 공개되지 않는다.
    signal input reg_pathElements[regDepth];
    signal input reg_pathIndices[regDepth];

    // ---- Public (순서 = lib/mode3_onchain.js TX_PUB_INDEX·contracts/Mode3Wallet.sol 의 계약) ----
    signal input PPID;
    signal input arid;
    signal input pk_i;
    signal input max_height;
    signal input chainid;
    signal input allowAgent;
    signal input regRoot;
    signal input pk_CIA_x;
    signal input pk_CIA_y;

    // lib/mode3_credential.js 의 같은 이름 상수(pi_cred.circom·pi_idp.circom 과 같은 값)
    var DOMAIN_MODE3_CRED_V11 = 23926173293433188795270181169;   // "MODE3CREDV11"
    var DOMAIN_MODE3_AUID  = 365084431357309404922930;           // "MODE3AUID2"
    var DOMAIN_MODE3_AUIDS = 365084431357309404922963;           // "MODE3AUIDS"
    var DOMAIN_MODE3_ARIDS = 365084431357309354591315;           // "MODE3ARIDS"

    // ---- ② 가명 ----
    component ah = Poseidon(2);
    ah.inputs[0] <== DOMAIN_MODE3_AUID;  ah.inputs[1] <== s_u;
    signal auid;
    auid <== ah.out;
    component ash = Poseidon(4);
    ash.inputs[0] <== DOMAIN_MODE3_AUIDS;  ash.inputs[1] <== auid;  ash.inputs[2] <== arid;  ash.inputs[3] <== r_rp;
    component arh = Poseidon(3);
    arh.inputs[0] <== DOMAIN_MODE3_ARIDS;  arh.inputs[1] <== arid;  arh.inputs[2] <== r_rp;

    // ---- ④ 세션 커밋 ----
    component cs = CommitSessionV11();
    cs.pk_i <== pk_i;  cs.max_height <== max_height;  cs.r_s <== r_s;  cs.r_rp <== r_rp;
    component cfs = Poseidon(2);
    cfs.inputs[0] <== cs.Cx;  cfs.inputs[1] <== cs.Cy;

    // ---- ⑥ · ① 토큰 ----
    allowAgent * (allowAgent - 1) === 0;
    component msgHasher = Poseidon(7);
    msgHasher.inputs[0] <== DOMAIN_MODE3_CRED_V11;
    msgHasher.inputs[1] <== ash.out;
    msgHasher.inputs[2] <== arh.out;
    msgHasher.inputs[3] <== Cf_u;
    msgHasher.inputs[4] <== cfs.out;
    msgHasher.inputs[5] <== chainid;
    msgHasher.inputs[6] <== allowAgent;
    component sigVerifier = EdDSAPoseidonVerifier();
    sigVerifier.enabled <== 1;
    sigVerifier.Ax <== pk_CIA_x;
    sigVerifier.Ay <== pk_CIA_y;
    sigVerifier.S <== S;
    sigVerifier.R8x <== R8x;
    sigVerifier.R8y <== R8y;
    sigVerifier.M <== msgHasher.out;

    // ---- ③ PPID ----
    component ppidHasher = Poseidon(3);
    ppidHasher.inputs[0] <== s_u;
    ppidHasher.inputs[1] <== arid;
    ppidHasher.inputs[2] <== chainid;
    PPID === ppidHasher.out;

    // ---- ⑤ 등록부 멤버십 (잎 Poseidon(auid, Cf_u)) ----
    component regLeaf = Poseidon(2);
    regLeaf.inputs[0] <== auid;  regLeaf.inputs[1] <== Cf_u;
    component inc = MerkleInclusion(regDepth);
    inc.leaf <== regLeaf.out;
    for (var i = 0; i < regDepth; i++) {
        inc.pathElements[i] <== reg_pathElements[i];
        inc.pathIndices[i] <== reg_pathIndices[i];
    }
    inc.root === regRoot;
}

// 공개 입력 9개. 순서는 lib/mode3_onchain.js(TX_PUB_INDEX)·contracts/Mode3Wallet.sol 가 의존한다. 바꾸지 말 것.
// 앞 아홉 칸은 로그인용 회로(pi_cred)의 앞 아홉 칸과 같은 뜻·같은 순서다.
// [0] PPID [1] arid [2] pk_i [3] max_height [4] chainid [5] allowAgent [6] regRoot [7,8] pk_CIA
// pk_CIA_x/y 는 공개 입력이다. 검증자(계정 컨트랙트)는 반드시 고정된 zkIdP 키와 비교해야 한다.
component main {public [PPID, arid, pk_i, max_height, chainid, allowAgent, regRoot, pk_CIA_x, pk_CIA_y]} = PiTx(20);
