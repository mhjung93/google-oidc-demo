// TraceRegistry — **계정 주소마다** 한 번 남기는 추적 기록과 개봉 요청(스펙 2026-11-26 ppid-account-trace §4.3·§5, 2026-12-04 §11 계정 주소 기준). hardhat 인프로세스 체인(contract 그룹).
// 실제 π_trace 를 만든다 — build/mode3/ 의 pi_trace zkey·wasm 이 필요하다(bash scripts/build_mode3_circuit.sh pi_trace). 계정은 실제 Mode3WalletFactory 가 배포한다.
// 2026-12-25(논문 정의 4): 팩토리의 마지막 생성자 인자가 추적 기록 등록부다 — 0 이면 아무나 배포하고(등록부를 끈 설정), 아니면 그 등록부의 register 안에서만 계정이 생긴다.
// 앞의 사례들은 열린 팩토리(0)로 등록부 자체를 보고, 끝의 묶음이 묶인 팩토리를 본다.
import { expect } from 'chai';
import hre from 'hardhat';
import fs from 'node:fs';
import * as snarkjs from 'snarkjs';
import { dealAuditorKey, traceWitness, partialDecryptTrace, verifyPartial, combineTrace } from '../lib/mode3_trace_record.js';
import { proofToCalldata } from '../lib/mode3_onchain.js';
import { randomScalar, ppid as ppidOf } from '../lib/mode3_credential.js';
const { ethers } = hre;
const WASM = 'build/mode3/pi_trace_js/pi_trace.wasm', ZKEY = 'build/mode3/pi_trace_final.zkey';

describe('TraceRegistry', function () {
  this.timeout(180_000);
  let reg, key, a1, a2, a3, service, stranger, chainid, factory, FA;
  const ARID = 4242n;
  /** 한 사용자의 기록 재료: 증명·호출 인자. account 를 주지 않으면 이 서비스의 팩토리가 계산한 그 PPID 의 계정 주소에 묶는다. over 로 회로 입력의 키·체인·주소를 바꾼다. */
  async function material({ s_u = randomScalar(), arid = ARID, pk = key.pk, chain = chainid, account = null, fac = FA } = {}) {
    const PPID = await ppidOf({ s_u, arid, chainid: chain });
    const acct = account ?? await factory.computeAddress(PPID);
    const w = await traceWitness({ s_u, arid, chainid: chain, pk_aud: pk, account: acct });
    const { proof, publicSignals } = await snarkjs.groth16.fullProve(w.input, WASM, ZKEY);
    const { a, b, c } = await proofToCalldata(proof, publicSignals);
    return { w, a, b, c, s_u, account: acct, args: [acct, fac, w.PPID, arid, w.c1.x, w.c1.y, w.c2, a, b, c] };
  }
  const code = (addr) => ethers.provider.getCode(addr);
  before(function () { if (!fs.existsSync(ZKEY) || !fs.existsSync(WASM)) { console.log('    BLOCKED: build/mode3/pi_trace_* 가 없다 — bash scripts/build_mode3_circuit.sh pi_trace'); this.skip(); } });
  beforeEach(async () => {
    [, a1, a2, a3, service, stranger] = await ethers.getSigners();
    key = await dealAuditorKey();
    chainid = (await ethers.provider.getNetwork()).chainId;
    const verifier = await (await ethers.getContractFactory('TraceVerifier')).deploy();
    reg = await (await ethers.getContractFactory('TraceRegistry')).deploy(await verifier.getAddress(), key.pk.x, key.pk.y, [a1.address, a2.address, a3.address]);
    // 그 서비스의 계정 팩토리(실제 컨트랙트) — 계정의 검증기·로그 주소는 이 테스트에서 쓰이지 않는다(거래를 내지 않는다)
    factory = await (await ethers.getContractFactory('Mode3WalletFactory')).deploy(stranger.address, ARID, 1n, 2n, 3n, 4n, stranger.address, 100n, 1000n, 0n, ethers.ZeroAddress);
    FA = await factory.getAddress();
  });

  it('올바른 증명이면 기록이 **계정 주소에** 남는다(제출자는 아무나) — 계정이 없으면 이 거래가 배포까지 하고, 같은 계정은 두 번 남기지 못한다', async () => {
    const m = await material();
    expect(await code(m.account)).to.equal('0x'); expect(await reg.has(m.account)).to.equal(false);
    await expect(reg.connect(stranger).register(...m.args)).to.emit(reg, 'TraceRegistered').withArgs(m.account, m.w.PPID, ARID);
    expect(await code(m.account)).to.not.equal('0x', '등록이 계정을 배포하지 않았다');
    expect(await (await ethers.getContractAt('Mode3Wallet', m.account)).ppid()).to.equal(m.w.PPID);
    expect(await reg.has(m.account)).to.equal(true);
    const r = await reg.recordOf(m.account);
    expect([r.ppid, r.arid, r.c1x, r.c1y, r.c2]).to.deep.equal([m.w.PPID, ARID, m.w.c1.x, m.w.c1.y, m.w.c2]);
    expect(r.registeredAt).to.equal(BigInt(await ethers.provider.getBlockNumber()));
    await expect(reg.register(...m.args)).to.be.revertedWithCustomError(reg, 'AlreadyRegistered').withArgs(m.account);
    // 탐색기에서 하는 일: 계정 주소로 등록 이벤트를 찾는다
    expect((await reg.queryFilter(reg.filters.TraceRegistered(m.account))).length).to.equal(1);
  });
  it('이미 배포된 계정은 팩토리 없이(0 주소) 등록된다 — 배포되지 않았고 팩토리도 없으면 NotThatAccount', async () => {
    const m = await material({ fac: ethers.ZeroAddress });
    await expect(reg.register(...m.args)).to.be.revertedWithCustomError(reg, 'NotThatAccount').withArgs(m.account);
    await (await factory.deploy(m.w.PPID)).wait();
    await expect(reg.register(...m.args)).to.emit(reg, 'TraceRegistered').withArgs(m.account, m.w.PPID, ARID);
  });
  it('증명은 계정 주소에 묶여 있다: 체인에 공개된 남의 증명을, 같은 PPID 라고 답하는 가짜 계정의 주소 아래에 다시 내면 InvalidProof — 그 주소로 개봉을 요청해 주인 모르게 여는 길이 없다', async () => {
    const m = await material(); await reg.register(...m.args);
    const fake = await (await ethers.getContractFactory('FakeTraceAccount')).deploy(m.w.PPID, ARID), W = await fake.getAddress();
    const replay = [...m.args]; replay[0] = W; replay[1] = ethers.ZeroAddress;
    await expect(reg.connect(stranger).register(...replay)).to.be.revertedWithCustomError(reg, 'InvalidProof');
    expect(await reg.has(W)).to.equal(false);
    await expect(reg.connect(stranger).requestOpen(W, ethers.ZeroHash)).to.be.revertedWithCustomError(reg, 'NotRegistered').withArgs(W);
    // 가짜 계정의 주소에 묶은 증명은 그 salt 를 아는 사람만 만든다 — 자기 PPID 를 자기 가짜 주소에 남기는 것은 막지 않는다(어느 서비스의 계정도 아니다)
    const own = await material({ s_u: m.s_u, account: W, fac: ethers.ZeroAddress });
    await expect(reg.register(...own.args)).to.emit(reg, 'TraceRegistered').withArgs(W, m.w.PPID, ARID);
  });
  it('자기 증명을 남의 계정 주소에 묶어 낼 수 없다: 그 계정이 스스로 말하는 PPID 가 다르다 → NotThatAccount — 남의 자리를 먼저 차지하지 못한다', async () => {
    const victim = await material(), attacker = await material({ account: victim.account });
    await (await factory.deploy(victim.w.PPID)).wait();   // 피해자의 계정이 이미 있다
    await expect(reg.connect(stranger).register(...attacker.args)).to.be.revertedWithCustomError(reg, 'NotThatAccount').withArgs(victim.account);
    // 피해자의 계정이 아직 없을 때: 공격자의 PPID 로 팩토리가 배포하는 것은 공격자의 계정이지 그 주소가 아니다 → 그 주소에는 코드가 없다
    const v2 = await material(), a2x = await material({ account: v2.account });
    await expect(reg.connect(stranger).register(...a2x.args)).to.be.revertedWithCustomError(reg, 'NotThatAccount').withArgs(v2.account);
    expect(await reg.has(victim.account)).to.equal(false); expect(await reg.has(v2.account)).to.equal(false);
    await expect(reg.register(...victim.args)).to.emit(reg, 'TraceRegistered');   // 주인은 그대로 등록한다
  });
  it('팩토리는 믿지 않는다: 엉뚱한 주소를 돌려주고 아무것도 배포하지 않는 팩토리를 넘기면 NotThatAccount, 다른 서비스(arid)의 팩토리로 만든 주소도 그 계정의 arid 가 달라 막힌다', async () => {
    const m = await material();
    const liar = await (await ethers.getContractFactory('FakeTraceFactory')).deploy(a1.address);
    const viaLiar = [...m.args]; viaLiar[1] = await liar.getAddress();
    await expect(reg.register(...viaLiar)).to.be.revertedWithCustomError(reg, 'NotThatAccount').withArgs(m.account);
    const other = await (await ethers.getContractFactory('Mode3WalletFactory')).deploy(stranger.address, ARID + 1n, 1n, 2n, 3n, 4n, stranger.address, 100n, 1000n, 0n, ethers.ZeroAddress);
    const s_u = randomScalar(), PPID = await ppidOf({ s_u, arid: ARID, chainid });
    const wrong = await material({ s_u, account: await other.computeAddress(PPID), fac: await other.getAddress() });   // 증명은 ARID 의 PPID, 계정은 ARID+1 의 팩토리 것
    await expect(reg.register(...wrong.args)).to.be.revertedWithCustomError(reg, 'NotThatAccount');
  });
  it('암호문을 바꾸면 InvalidProof, PPID·arid 를 바꾸면 그 계정의 것이 아니라 NotThatAccount', async () => {
    const m = await material(), other = await material();
    const swap = (i, v) => { const x = [...m.args]; x[i] = v; return x; };
    for (const args of [swap(6, m.w.c2 + 1n), swap(4, other.w.c1.x)]) await expect(reg.register(...args)).to.be.revertedWithCustomError(reg, 'InvalidProof');
    for (const args of [swap(3, ARID + 1n), swap(2, other.w.PPID)]) await expect(reg.register(...args)).to.be.revertedWithCustomError(reg, 'NotThatAccount');
    expect(await reg.has(m.account)).to.equal(false); expect(await reg.has(other.account)).to.equal(false);
  });
  it('다른 감사자 키로 잠근 암호문·다른 체인을 위한 증명은 InvalidProof(공개 입력의 키·체인은 컨트랙트가 넣는다)', async () => {
    const otherKey = await dealAuditorKey();
    await expect(reg.register(...(await material({ pk: otherKey.pk })).args)).to.be.revertedWithCustomError(reg, 'InvalidProof');
    // 다른 체인의 PPID 는 이 체인의 팩토리가 배포한 계정의 PPID 와 다르다 — 이 체인의 PPID 를 계정에 두고 증명만 다른 체인 것으로 낸다
    const s_u = randomScalar(), here = await ppidOf({ s_u, arid: ARID, chainid });
    const m = await material({ s_u, chain: chainid + 1n, account: await factory.computeAddress(here) });
    const args = [...m.args]; args[2] = here;
    await expect(reg.register(...args)).to.be.revertedWithCustomError(reg, 'InvalidProof');
  });
  it('개봉 요청: 그 계정의 기록이 있어야 하고, 이벤트에 계정 주소·요청자·사유 해시가 남는다 — 번호는 0부터', async () => {
    const m = await material(), reason = ethers.id('사유 1');
    await expect(reg.connect(service).requestOpen(m.account, reason)).to.be.revertedWithCustomError(reg, 'NotRegistered').withArgs(m.account);
    await reg.register(...m.args);
    await expect(reg.connect(service).requestOpen(m.account, reason)).to.emit(reg, 'OpenRequested').withArgs(0n, m.account, service.address, reason);
    await expect(reg.connect(stranger).requestOpen(m.account, ethers.id('사유 2'))).to.emit(reg, 'OpenRequested').withArgs(1n, m.account, stranger.address, ethers.id('사유 2'));
    expect(await reg.requestCount()).to.equal(2n);
    const q = await reg.requestOf(0n);
    expect([q.account, q.requester, q.reasonHash, q.shareBits]).to.deep.equal([m.account, service.address, reason, 0n]);
    await expect(reg.requestOf(2n)).to.be.revertedWithCustomError(reg, 'UnknownRequest');
    // 사용자 화면이 하는 일: 이벤트 전체를 받아 자기 계정 주소로 거른다
    const logs = await reg.queryFilter(reg.filters.OpenRequested());
    expect(logs.filter((l) => l.args.account === m.account).length).to.equal(2);
  });
  it('조각을 냈다는 표시: 감사자만, 요청마다 한 번 — 순서가 조각의 번호다', async () => {
    const m = await material(); await reg.register(...m.args); await reg.connect(service).requestOpen(m.account, ethers.ZeroHash);
    const h = ethers.id('share');
    await expect(reg.connect(stranger).noteShare(0n, h)).to.be.revertedWithCustomError(reg, 'NotAuditor');
    await expect(reg.connect(a2).noteShare(5n, h)).to.be.revertedWithCustomError(reg, 'UnknownRequest');
    await expect(reg.connect(a2).noteShare(0n, h)).to.emit(reg, 'ShareSubmitted').withArgs(0n, 2, h);
    await expect(reg.connect(a2).noteShare(0n, h)).to.be.revertedWithCustomError(reg, 'AlreadySubmitted').withArgs(0n, 2);
    await expect(reg.connect(a3).noteShare(0n, h)).to.emit(reg, 'ShareSubmitted').withArgs(0n, 3, h);
    expect((await reg.requestOf(0n)).shareBits).to.equal(6n);   // 2번·3번
  });
  it('체인의 기록을 읽어 감사자 둘의 부분 복호로 그 사용자의 auid 가 나온다 — 하나로는 안 된다', async () => {
    const m = await material(); await reg.register(...m.args);
    const r = await reg.recordOf(m.account), c1 = { x: r.c1x, y: r.c1y };
    const p1 = await partialDecryptTrace(key.shares[0], c1), p3 = await partialDecryptTrace(key.shares[2], c1);
    expect(await verifyPartial(key.shares[0].X, c1, p1)).to.equal(true); expect(await verifyPartial(key.shares[2].X, c1, p3)).to.equal(true);
    expect(await combineTrace(r.c2, p1, p3)).to.equal(m.w.auid);
    let threw = false; try { await combineTrace(r.c2, p1, p1); } catch { threw = true; } expect(threw).to.equal(true);
  });
  it('감사자 주소가 비었거나 겹치면 배포되지 않는다', async () => {
    const v = await reg.verifier(), F = await ethers.getContractFactory('TraceRegistry');
    for (const list of [[a1.address, a1.address, a3.address], [a1.address, a2.address, ethers.ZeroAddress]]) await expect(F.deploy(v, key.pk.x, key.pk.y, list)).to.be.revertedWithCustomError(reg, 'BadAuditors');
  });

  // 논문 정의 4(추적 가능성): 받아들여진 거래는 늘 열 수 있어야 한다 — 이 프로토타입에서 여는 길은 계정 주소의 추적 기록이다.
  // 팩토리가 등록부에 묶이면 계정은 register 안에서만 생기고(배포와 기록이 한 거래), 기록 없는 계정이 없다.
  describe('등록부에 묶인 팩토리 — 계정은 추적 기록과 함께만 생긴다', function () {
    let bound, BA;
    const boundMaterial = async (over = {}) => {
      const s_u = over.s_u ?? randomScalar(), PPID = await ppidOf({ s_u, arid: ARID, chainid });
      return material({ s_u, account: await bound.computeAddress(PPID), fac: BA, ...over });
    };
    beforeEach(async () => {
      bound = await (await ethers.getContractFactory('Mode3WalletFactory')).deploy(stranger.address, ARID, 1n, 2n, 3n, 4n, stranger.address, 100n, 1000n, 0n, await reg.getAddress());
      BA = await bound.getAddress();
    });
    it('팩토리가 자기 등록부를 말한다 — 열린 팩토리는 0', async () => {
      expect(await bound.traceRegistry()).to.equal(await reg.getAddress());
      expect(await factory.traceRegistry()).to.equal(ethers.ZeroAddress);
    });
    it('등록부를 거치지 않고 팩토리를 직접 부르면 OnlyTraceRegistry — 계정이 생기지 않는다(누가 불러도)', async () => {
      const m = await boundMaterial();
      for (const who of [stranger, service, a1]) await expect(bound.connect(who).deploy(m.w.PPID)).to.be.revertedWithCustomError(bound, 'OnlyTraceRegistry');
      expect(await code(m.account)).to.equal('0x');
      expect(await bound.isWallet(m.account)).to.equal(false);
    });
    it('register 가 배포와 기록을 한 거래로 한다 — 계정이 있으면 기록이 있다', async () => {
      const m = await boundMaterial();
      await expect(reg.connect(stranger).register(...m.args)).to.emit(reg, 'TraceRegistered').withArgs(m.account, m.w.PPID, ARID);
      expect(await code(m.account)).to.not.equal('0x');
      expect(await reg.has(m.account)).to.equal(true);
      expect(await bound.isWallet(m.account)).to.equal(true);
      // 이미 있는 계정의 주소는 누구나 다시 물을 수 있다(되돌리지 않는다 — 새로 만들지 않으므로)
      expect(await bound.connect(stranger).deploy.staticCall(m.w.PPID)).to.equal(m.account);
    });
    it('증명이 틀린 register 는 통째로 되돌려진다 — 기록 없이 계정만 남지 않는다', async () => {
      const m = await boundMaterial();
      const bad = [...m.args]; bad[6] = m.w.c2 + 1n;
      await expect(reg.register(...bad)).to.be.revertedWithCustomError(reg, 'InvalidProof');
      expect(await code(m.account)).to.equal('0x');
      expect(await reg.has(m.account)).to.equal(false);
    });
    it('다른 등록부(같은 감사자 키)로는 이 팩토리의 계정을 만들지 못한다 — 기록이 이 서비스의 등록부 밖에 남는 길이 없다', async () => {
      const other = await (await ethers.getContractFactory('TraceRegistry')).deploy(await reg.verifier(), key.pk.x, key.pk.y, [a1.address, a2.address, a3.address]);
      const m = await boundMaterial();
      await expect(other.register(...m.args)).to.be.revertedWithCustomError(bound, 'OnlyTraceRegistry');
      expect(await code(m.account)).to.equal('0x');
      expect(await other.has(m.account)).to.equal(false);
      await expect(reg.register(...m.args)).to.emit(reg, 'TraceRegistered');   // 제 등록부로는 된다
    });
  });
});
