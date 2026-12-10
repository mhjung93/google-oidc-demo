pragma circom 2.1.9;

// zkLogin 비교 로그인의 회로(스펙 2026-12-10 zklogin-comparison-login §3) — Sui zkLogin 과 같은 내용을 증명하도록 이 저장소에서 다시 만든 것이다(Sui 의 회로가 아니다).
//   ① 서명 대상(base64url 헤더 "." base64url 본문)의 SHA-256 을 회로 안에서 계산(가변 길이, 패딩 검사 포함)
//   ② 그 해시에 대한 RSA-2048 PKCS#1 v1.5 서명 검증 — modulus 는 비공개 조각 32개, 공개 값 modulus_F 로 묶는다
//   ③ 본문을 base64url 로 해독해 sub·aud·iss·nonce 를 꺼낸다(빈칸 없는 한 줄 JSON, 키 앞 글자는 '{' 나 ',', 값 안에 '"'·'\' 없음 — 시연용 수준의 해석)
//   ④ nonce = base64url(Poseidon(eph_hi, eph_lo, max_epoch, randomness) 의 아래 160비트, 빅엔디언 20바이트)
//   ⑤ addr_seed = Poseidon(H("sub",32), H(sub,115), H(aud,145), Poseidon(salt)) — H 는 lib/mode3_zklogin.js 의 hashAsciiStrToField
// 공개 값(이 순서 — lib 의 ZK_PUB_INDEX): addr_seed · iss_F · aud_F · eph_hi · eph_lo · max_epoch · modulus_F.
// 모든 circomlib 템플릿은 circom-rsa-verify 안의 사본에서 가져온다(node_modules/circomlib 와 같은 파일이지만 둘을 같이 넣으면 템플릿 이름이 겹친다).
include "circom-rsa-verify/circuits/rsa_verify.circom";
include "circom-rsa-verify/circomlib/circuits/sha256/sha256compression.circom";
include "circom-rsa-verify/circomlib/circuits/poseidon.circom";
include "circom-rsa-verify/circomlib/circuits/bitify.circom";

// 앞에서 len 개가 1, 나머지 0 인 표시. 0/1·단조 감소·합 = len 이 표시를 하나로 정한다(len > N 이면 만족할 수 없다).
template PrefixMask(N) {
    signal input len;
    signal output m[N];
    var sum = 0;
    for (var i = 0; i < N; i++) {
        m[i] <-- (i < len) ? 1 : 0;
        m[i] * (m[i] - 1) === 0;
        if (i > 0) m[i] * (1 - m[i - 1]) === 0;
        sum += m[i];
    }
    sum === len;
}

// out[j] = in[j + shift](범위 밖은 0). shift 는 T비트(Num2Bits 로 범위 확인). 큰 자리부터 한 단씩 민다 — 단마다 그 뒤에 필요한 자리만 만든다.
template VarShift(NI, NO, T) {
    signal input in[NI];
    signal input shift;
    signal output out[NO];
    component sb = Num2Bits(T);
    sb.in <== shift;
    var W0 = NO + (1 << T) - 1;
    signal st[T + 1][W0];
    for (var j = 0; j < W0; j++) {
        if (j < NI) st[0][j] <== in[j];
        else st[0][j] <== 0;
    }
    for (var t = 0; t < T; t++) {
        var sh = 1 << (T - 1 - t);
        var need = NO + sh - 1;
        for (var j = 0; j < W0; j++) {
            if (j < need && j < NI) {
                if (j + sh < NI) st[t + 1][j] <== st[t][j] + sb.out[T - 1 - t] * (st[t][j + sh] - st[t][j]);
                else st[t + 1][j] <== st[t][j] - sb.out[T - 1 - t] * st[t][j];
            } else {
                st[t + 1][j] <== 0;
            }
        }
    }
    for (var j = 0; j < NO; j++) out[j] <== st[T][j];
}

// base64url 글자 하나 → 6비트 값 v. v 의 비트로 글자를 다시 만들어 c 와 같아야 한다 — 알파벳 밖의 글자는 만족할 수 없다.
// 글자 = v + 65 + 6·[v≥26] − 75·[v≥52] − 13·[v≥62] + 49·[v=63]  ('A'..'Z' · 'a'..'z' · '0'..'9' · '-' · '_')
template B64UrlChar() {
    signal input c;
    signal output v;
    signal output bits[6];
    v <-- (c >= 65 && c <= 90) ? c - 65 : ((c >= 97 && c <= 122) ? c - 71 : ((c >= 48 && c <= 57) ? c + 4 : (c == 45 ? 62 : 63)));
    component nb = Num2Bits(6);
    nb.in <== v;
    for (var b = 0; b < 6; b++) bits[b] <== nb.out[b];
    signal p54 <== bits[5] * bits[4];
    signal p543 <== p54 * bits[3];
    signal p5432 <== p543 * bits[2];
    signal ge62 <== p5432 * bits[1];
    signal eq63 <== ge62 * bits[0];
    signal q32 <== bits[3] * bits[2];
    signal ge52 <== p54 * (bits[3] + bits[2] - q32);
    signal q43 <== bits[4] * bits[3];
    signal q21 <== bits[2] * bits[1];
    signal t26 <== q43 * (bits[2] + bits[1] - q21);
    signal b5t <== bits[5] * t26;
    c === v + 65 + 6 * (bits[5] + t26 - b5t) - 75 * ge52 - 13 * ge62 + 49 * eq63;
}

// 서명 대상의 SHA-256(가변 길이). padded 는 증명자가 패딩한 바이트 — 아래 제약이 표준 패딩(가장 작은 블록 수)만 받는다:
//   바이트 범위(Num2Bits(8)) · padded[msg_len] = 0x80 · 그 뒤 마지막 블록의 끝 2바이트 앞까지와 마지막 블록 뒤는 모두 0
//   · 마지막 블록의 끝 2바이트 = msg_len·8(빅엔디언; 그 앞 6바이트는 0 으로 위에서 확인) · 1 ≤ n_blocks ≤ MAXB
//   · msg_len ≤ 64·n_blocks − 9 · msg_len ≥ 64·(n_blocks−1) − 8
// 압축을 MAXB 번 잇고 n_blocks 번째 상태를 64비트 조각 4개(작은 쪽 먼저)로 고른다.
template Sha256Padded(MAXB) {
    var NB = MAXB * 64;
    signal input padded[NB];
    signal input msg_len;
    signal input n_blocks;
    signal output hashed[4];

    component nb[NB];
    component comp[MAXB];
    component hInit[8];
    for (var t = 0; t < 8; t++) hInit[t] = H(t);
    for (var k = 0; k < MAXB; k++) {
        comp[k] = Sha256compression();
        for (var j = 0; j < 64; j++) {
            nb[k * 64 + j] = Num2Bits(8);
            nb[k * 64 + j].in <== padded[k * 64 + j];
            for (var b = 0; b < 8; b++) comp[k].inp[j * 8 + b] <== nb[k * 64 + j].out[7 - b];
        }
        for (var t = 0; t < 8; t++) {
            for (var i = 0; i < 32; i++) {
                if (k == 0) comp[k].hin[t * 32 + i] <== hInit[t].out[i];
                else comp[k].hin[t * 32 + i] <== comp[k - 1].out[t * 32 + 31 - i];
            }
        }
    }

    component m = PrefixMask(NB);
    m.len <== msg_len;
    component bm = PrefixMask(MAXB);
    bm.len <== n_blocks;
    bm.m[0] === 1;

    // 바이트마다: 메시지 밖(마지막 블록의 길이 2바이트 제외)이면 padded = 128·[이 자리 = msg_len] — 0x80 한 자리와 0 들
    for (var i = 0; i < NB; i++) {
        var k = i \ 64;
        var r = i % 64;
        var lb = bm.m[k] - (k + 1 < MAXB ? bm.m[k + 1] : 0);
        var lp = (r == 62 || r == 63) ? lb : 0;
        var e = (i == 0 ? 1 : m.m[i - 1]) - m.m[i];
        padded[i] * (1 - m.m[i] - lp) === 128 * e;
    }
    for (var k = 0; k < MAXB; k++) {
        var lb = bm.m[k] - (k + 1 < MAXB ? bm.m[k + 1] : 0);
        lb * m.m[k * 64 + 55] === 0;
        if (k > 0) lb * (1 - m.m[k * 64 - 9]) === 0;
        lb * (256 * padded[k * 64 + 62] + padded[k * 64 + 63] - 8 * msg_len) === 0;
    }

    signal sel[MAXB][4];
    for (var j = 0; j < 4; j++) {
        var acc = 0;
        for (var k = 0; k < MAXB; k++) {
            var limb = 0;
            for (var b = 0; b < 64; b++) limb += comp[k].out[255 - 64 * j - b] * (1 << b);
            sel[k][j] <== (bm.m[k] - (k + 1 < MAXB ? bm.m[k + 1] : 0)) * limb;
            acc += sel[k][j];
        }
        hashed[j] <== acc;
    }
}

// 해독한 본문의 off 자리부터: '{' 또는 ',' · "<키>":" · 값 자리 LMAX+1 바이트(닫는 따옴표 자리까지)를 x 로 낸다.
template ClaimWindow(DL, KEYLEN, LMAX) {
    signal input payload[DL];
    signal input off;
    signal input key[KEYLEN];
    signal output x[LMAX + 1];
    component sh = VarShift(DL, 1 + KEYLEN + LMAX + 1, 10);
    sh.in <== payload;
    sh.shift <== off;
    (sh.out[0] - 123) * (sh.out[0] - 44) === 0;
    for (var i = 0; i < KEYLEN; i++) sh.out[1 + i] === key[i];
    for (var j = 0; j <= LMAX; j++) x[j] <== sh.out[1 + KEYLEN + j];
}

// JSON 글자열 값: x 의 처음 '"' 앞까지(길이 0..LMAX). 값 안에 '"'·'\' 가 없고, 길이 자리의 글자가 '"'. 값 뒤는 0 으로 채워 낸다.
template QuotedValue(LMAX) {
    signal input x[LMAX + 1];
    signal output val[LMAX];
    signal vm[LMAX];
    signal t[LMAX];
    signal inv[LMAX];
    signal u[LMAX];
    for (var j = 0; j < LMAX; j++) {
        vm[j] <-- (j == 0 ? 1 : vm[j - 1]) * (x[j] == 34 ? 0 : 1);
        vm[j] * (vm[j] - 1) === 0;
        if (j > 0) vm[j] * (1 - vm[j - 1]) === 0;
        t[j] <== (x[j] - 34) * (x[j] - 92);
        inv[j] <-- t[j] != 0 ? 1 / t[j] : 0;
        u[j] <== t[j] * inv[j];
        vm[j] * (u[j] - 1) === 0;
        val[j] <== vm[j] * x[j];
    }
    for (var j = 0; j <= LMAX; j++) {
        var e = (j == 0 ? 1 : vm[j - 1]) - (j < LMAX ? vm[j] : 0);
        e * (x[j] - 34) === 0;
    }
}

// lib 의 hashAsciiStrToField: 뒤를 0 으로 채운 MAXLEN 바이트를 끝에서부터 31바이트씩(맨 앞이 짧다) 빅엔디언 정수로 읽어 Poseidon.
template HashBytesToField(MAXLEN) {
    signal input in[MAXLEN];
    signal output out;
    var NC = (MAXLEN + 30) \ 31;
    var first = MAXLEN - 31 * (NC - 1);
    component p = Poseidon(NC);
    var pos = 0;
    for (var c = 0; c < NC; c++) {
        var len = c == 0 ? first : 31;
        var acc = 0;
        for (var k = 0; k < len; k++) {
            acc = acc * 256 + in[pos];
            pos++;
        }
        p.inputs[c] <== acc;
    }
    out <== p.out;
}

template ZkLoginLike(MAXB) {
    var NB = MAXB * 64;
    var W = ((NB - 10 + 3) \ 4) * 4;   // 본문 base64url 의 최대 글자 수(서명 대상 최대 NB−9 에서 '.' 하나를 뺀 것, 4의 배수로)
    var DL = (W \ 4) * 3;              // 해독한 본문의 최대 바이트 수
    var SUB_NAME_F = 9102752833182448263444250585012134730074321235810986230287216596098480554553;   // H("sub", 32) — lib 가 대조한다

    signal output addr_seed;
    signal output iss_F;
    signal output aud_F;
    signal input eph_hi;
    signal input eph_lo;
    signal input max_epoch;
    signal input modulus_F;

    signal input padded[NB];
    signal input msg_len;
    signal input n_blocks;
    signal input payload_start;
    signal input signature[32];
    signal input modulus[32];
    signal input sub_off;
    signal input aud_off;
    signal input iss_off;
    signal input nonce_off;
    signal input salt;
    signal input randomness;

    // ① SHA-256
    component sha = Sha256Padded(MAXB);
    sha.padded <== padded;
    sha.msg_len <== msg_len;
    sha.n_blocks <== n_blocks;

    // ② RSA — 지수는 65537 고정(PowerMod 가 exp 를 쓰지 않는다). 서명 조각은 64비트로 범위를 확인한다(라이브러리가 입력을 보지 않는다)
    component rsa = RsaVerifyPkcs1v15(64, 32, 17, 4);
    component sigBits[32];
    for (var i = 0; i < 32; i++) {
        rsa.exp[i] <== (i == 0 || i == 16) ? 1 : 0;
        sigBits[i] = Num2Bits(64);
        sigBits[i].in <== signature[i];
        rsa.sign[i] <== signature[i];
        rsa.modulus[i] <== modulus[i];
    }
    for (var j = 0; j < 4; j++) rsa.hashed[j] <== sha.hashed[j];
    component modH0 = Poseidon(16);
    component modH1 = Poseidon(16);
    for (var i = 0; i < 16; i++) {
        modH0.inputs[i] <== modulus[i];
        modH1.inputs[i] <== modulus[16 + i];
    }
    component modH = Poseidon(2);
    modH.inputs[0] <== modH0.out;
    modH.inputs[1] <== modH1.out;
    modH.out === modulus_F;

    // ③ 본문: padded[payload_start − 1] = '.', 그 뒤 msg_len − payload_start 글자는 base64url(나머지 자리는 'A' = 0 으로 바꿔 해독)
    component psh = VarShift(NB, W + 1, 8);
    psh.in <== padded;
    psh.shift <== payload_start - 1;
    psh.out[0] === 46;
    component pmask = PrefixMask(W);
    pmask.len <== msg_len - payload_start;
    signal pc[W];
    component ch[W];
    for (var j = 0; j < W; j++) {
        pc[j] <== 65 + pmask.m[j] * (psh.out[j + 1] - 65);
        ch[j] = B64UrlChar();
        ch[j].c <== pc[j];
    }
    signal payload[DL];
    for (var g = 0; g < W \ 4; g++) {
        var b0 = 0;
        var b1 = 0;
        var b2 = 0;
        for (var q = 0; q < 4; q++) {
            for (var b = 0; b < 6; b++) {
                var pos = 18 - 6 * q + b;
                if (pos >= 16) b0 += ch[4 * g + q].bits[b] * (1 << (pos - 16));
                else if (pos >= 8) b1 += ch[4 * g + q].bits[b] * (1 << (pos - 8));
                else b2 += ch[4 * g + q].bits[b] * (1 << pos);
            }
        }
        payload[3 * g] <== b0;
        payload[3 * g + 1] <== b1;
        payload[3 * g + 2] <== b2;
    }

    // 클레임 넷 — 증명자가 준 자리(off)의 앞 글자가 '{' 나 ',' 이고 "<키>":" 가 이어진다
    var KSUB[7] = [34, 115, 117, 98, 34, 58, 34];
    var KAUD[7] = [34, 97, 117, 100, 34, 58, 34];
    var KISS[7] = [34, 105, 115, 115, 34, 58, 34];
    var KNONCE[9] = [34, 110, 111, 110, 99, 101, 34, 58, 34];
    component subW = ClaimWindow(DL, 7, 115);
    component audW = ClaimWindow(DL, 7, 145);
    component issW = ClaimWindow(DL, 7, 62);
    component nonceW = ClaimWindow(DL, 9, 27);
    subW.payload <== payload;
    audW.payload <== payload;
    issW.payload <== payload;
    nonceW.payload <== payload;
    subW.off <== sub_off;
    audW.off <== aud_off;
    issW.off <== iss_off;
    nonceW.off <== nonce_off;
    for (var i = 0; i < 7; i++) {
        subW.key[i] <== KSUB[i];
        audW.key[i] <== KAUD[i];
        issW.key[i] <== KISS[i];
    }
    for (var i = 0; i < 9; i++) nonceW.key[i] <== KNONCE[i];

    component subV = QuotedValue(115);
    component audV = QuotedValue(145);
    component issV = QuotedValue(62);
    subV.x <== subW.x;
    audV.x <== audW.x;
    issV.x <== issW.x;

    // ⑤ addr_seed·iss_F·aud_F
    component subH = HashBytesToField(115);
    component audH = HashBytesToField(145);
    component issH = HashBytesToField(62);
    subH.in <== subV.val;
    audH.in <== audV.val;
    issH.in <== issV.val;
    component saltH = Poseidon(1);
    saltH.inputs[0] <== salt;
    component seed = Poseidon(4);
    seed.inputs[0] <== SUB_NAME_F;
    seed.inputs[1] <== subH.out;
    seed.inputs[2] <== audH.out;
    seed.inputs[3] <== saltH.out;
    addr_seed <== seed.out;
    iss_F <== issH.out;
    aud_F <== audH.out;

    // ④ nonce: 27글자(정확히 — 28번째 자리가 닫는 따옴표)를 6비트씩 이은 162비트 = Poseidon(…) 의 아래 160비트 × 4(남는 2비트 = 0)
    nonceW.x[27] === 34;
    component nch[27];
    var nval = 0;
    for (var i = 0; i < 27; i++) {
        nch[i] = B64UrlChar();
        nch[i].c <== nonceW.x[i];
        nval += nch[i].v * (1 << (6 * (26 - i)));
    }
    component nh = Poseidon(4);
    nh.inputs[0] <== eph_hi;
    nh.inputs[1] <== eph_lo;
    nh.inputs[2] <== max_epoch;
    nh.inputs[3] <== randomness;
    component nhb = Num2Bits_strict();
    nhb.in <== nh.out;
    var lo = 0;
    for (var k = 0; k < 160; k++) lo += nhb.out[k] * (1 << k);
    nval === 4 * lo;
}

component main { public [eph_hi, eph_lo, max_epoch, modulus_F] } = ZkLoginLike(14);
