// Mode3Wallet / Mode3WalletFactory — 설계 2026-09-18 §5. hardhat 인프로세스 체인(contract 그룹).
// 증명은 tests/helpers/mode3_fixture.mjs 의 픽스처로 실제로 만든다(build/mode3 산출물 필요).
import { expect } from 'chai';
import assert from 'node:assert';
import hre from 'hardhat';
import fs from 'node:fs';
import * as snarkjs from 'snarkjs';
import { buildValidInput } from '../tests/helpers/mode3_fixture.mjs';
import { signPublicationV3, rootToBytes32, entryHashes } from '../lib/mode3_log.js';
import { signPayload, signSessionEnd, SESSION_END_DOMAIN, payloadDigest, statementDigestFields, proofToCalldata, decodeExecuteCalldata, parseExecuteReceipt, PUB_INDEX, MAX_ROOT_AGE_DEFAULT, MAX_LIFETIME_DEFAULT, ROOT_WINDOW_DEFAULT } from '../lib/mode3_onchain.js';
import { setRoot } from '../lib/mode3_set_tree.js';

const { ethers } = hre;
const WASM = 'build/mode3/pi_cred_js/pi_cred.wasm', ZKEY = 'build/mode3/pi_cred_final.zkey';

describe('Mode3Wallet', function () {
  this.timeout(180_000);
  before(() => { if (!fs.existsSync(ZKEY)) throw new Error(`${ZKEY} 없음 — bash scripts/build_mode3_circuit.sh`); });

  const chainId = () => ethers.provider.getNetwork().then((n) => n.chainId);

  /** 세션키 + 픽스처 증명. 옵션은 픽스처로 전달. session 을 주면 그 세션키를 재사용한다(같은 pk_i 의 다른 성명 두 개를 만들 때). */
  async function statement({ session: reuse = null, ...opts } = {}) {
    const session = reuse ?? ethers.Wallet.createRandom();
    // 만료는 지갑이 정한다 — 컨트랙트가 head + maxLifetime 상한을 강제하므로 현재 블록 기준으로 정한다
    const maxHeight = opts.maxHeight ?? BigInt(await ethers.provider.getBlockNumber()) + 300n;
    const fx = await buildValidInput({ pk_i: BigInt(session.address), chainid: await chainId(), ...opts, maxHeight });
    const { proof, publicSignals } = await snarkjs.groth16.fullProve(fx.input, WASM, ZKEY);
    const cd = await proofToCalldata(proof, publicSignals);
    return { session, fx, proof, publicSignals, ...cd };
  }

  /** 픽스처의 등록부 root 로 Mode3Log 를 배포하고(초기 root = 픽스처 트리), 검증자·팩토리·지갑까지.
   *  2026-12-07(스펙 no-rcl §5): Mode3Log 는 빈 등록부 root 하나만 받는다(폐기 root 가 없다). */
  async function deployStack(st, { arid = st.fx.arid, maxRootAge = MAX_ROOT_AGE_DEFAULT, maxLifetime = MAX_LIFETIME_DEFAULT, rootWindow = ROOT_WINDOW_DEFAULT } = {}) {
    const [deployer, cia] = await ethers.getSigners();
    const Log = await ethers.getContractFactory('Mode3Log');
    const log = await Log.deploy(cia.address, rootToBytes32(BigInt(st.input().regRoot)));
    const Verifier = await ethers.getContractFactory('PiCredVerifier');
    const verifier = await Verifier.deploy();
    const Factory = await ethers.getContractFactory('Mode3WalletFactory');
    const factory = await Factory.deploy(await verifier.getAddress(), arid, st.fx.ciaPub.x, st.fx.ciaPub.y, st.fx.pk_trace.x, st.fx.pk_trace.y, await log.getAddress(), maxRootAge, maxLifetime, rootWindow);
    const ppid = BigInt(st.input().PPID);
    const walletAddr = await factory.computeAddress(ppid);
    await (await deployer.sendTransaction({ to: walletAddr, value: ethers.parseEther('1') })).wait();
    await (await factory.deploy(ppid)).wait();
    const wallet = await ethers.getContractAt('Mode3Wallet', walletAddr);
    return { deployer, cia, log, verifier, factory, wallet, walletAddr, ppid };
  }
  const withInput = (st) => ({ ...st, input: () => st.fx.input });
  /** 테스트용 게시 — 등록부 root 를 cia 서명으로 올린다(2026-12-07 스펙 no-rcl §5: 폐기 root·bound 배열이 빠졌다). */
  async function publishRoots(log, cia, { regRoot, epoch, slotIdx = [], slotLeaves = [] }) {
    const p = { regRoot, epoch, slotIdx, slotLeaves };
    const sig = await signPublicationV3(cia, { canonicalChainId: await chainId(), canonicalLogAddress: await log.getAddress(), ...p });
    await (await log.publish(regRoot, epoch, slotIdx, slotLeaves, sig)).wait();
  }

  /** 다이제스트의 성명 쪽 다섯 필드(2026-09-25 리뷰 A-2) 기본값 — π 의 공개 입력 그대로. 음성 테스트는 opts 로 덮어쓴다. */
  const stmtFields = (st) => statementDigestFields(st.publicSignals);
  const STMT_KEYS = ['maxHeight', 'allowAgent'];   // 2026-11-19(스펙 trace-without-tag T4): 다이제스트의 성명 쪽은 이 둘뿐이다 — 트레이스 태그 셋이 빠졌다

  async function signedPayload(st, wallet, opts = {}) {
    const { to = ethers.Wallet.createRandom().address, value = 0n, data = '0x', discMask = 0n, discLo = [0n, 0n, 0n, 0n, 0n, 0n], discHi = [0n, 0n, 0n, 0n, 0n, 0n], setSel = 0n, setRoot = 0n } = opts;
    const stmt = stmtFields(st);
    for (const k of STMT_KEYS) if (opts[k] !== undefined) stmt[k] = opts[k];
    const nonce = await wallet.nonce();
    const payload = { to, value, data, nonce };
    const sig = signPayload(st.session, { chainId: await chainId(), wallet: wallet.target, ...payload, discMask, discLo, discHi, setSel, setRoot, ...stmt });
    return { payload, sig };
  }

  let ST;   // 공통 성명 — 증명 생성이 1초쯤이라 케이스 간 공유한다(체인은 케이스마다 새로 배포)
  // 2026-12-07(스펙 no-rcl §4): π 에 counter 가 없다 — 같은 π 를 어느 nonce 에서나 다시 쓸 수 있다(nonce 는 세션 키 서명이 묶는다).
  // maxHeight 여유는 기본(head + 300)보다 넉넉히 둔다(head + 395, TooFarExpiry 상한인 head + maxLifetime(400)
  // 안) — 2026-10-22 수정 라운드 1 로 ST 를 쓰는 케이스 앞에 트랜잭션(블록)이 더 늘어, 300 여유로는 스위트
  // 뒤쪽(E-1 등)에서 전체 블록 소비가 누적돼 ST 의 π 가 먼저 Expired 로 꺼지는 일이 있었다.
  before(async () => {
    const head = BigInt(await ethers.provider.getBlockNumber());
    ST = withInput(await statement({ maxHeight: head + 395n }));
  });

  it('정상 실행: 값 전송, nonce 증가, Executed·Mode3Auth 이벤트, gas 기록', async () => {
    const { wallet } = await deployStack(ST);
    const recipient = ethers.Wallet.createRandom().address;
    const { payload, sig } = await signedPayload(ST, wallet, { to: recipient, value: ethers.parseEther('0.1') });
    const tx = await wallet.execute(payload, sig, ST.a, ST.b, ST.c, ST.pub);
    const receipt = await tx.wait();
    expect(await ethers.provider.getBalance(recipient)).to.equal(ethers.parseEther('0.1'));
    expect(await wallet.nonce()).to.equal(1n);
    const { executed, auth } = parseExecuteReceipt(receipt);
    expect(executed.success).to.equal(true);
    expect(auth.pk_i).to.equal(BigInt(ST.session.address));
    expect(auth.maxHeight).to.equal(BigInt(ST.fx.input.max_height));
    expect(auth.allowAgent).to.equal(0n);
    expect('tag' in auth).to.equal(false);   // 2026-11-19: Mode3Auth 에 트레이스 태그가 없다
    console.log(`      execute() gas: ${receipt.gasUsed}`);
    // 발신 주소 필터: 지갑 주소를 명시해도 같은 결과, 엉뚱한 주소를 주면 아무것도 안 찾는다
    // (payload.to 가 악의적이면 내부 호출 중 같은 이름의 가짜 이벤트를 낼 수 있다).
    const filtered = parseExecuteReceipt(receipt, wallet.target);
    expect(filtered.executed.success).to.equal(true);
    expect(filtered.auth.pk_i).to.equal(BigInt(ST.session.address));
    const wrongTarget = parseExecuteReceipt(receipt, ethers.Wallet.createRandom().address);
    expect(wrongTarget).to.deep.equal({ executed: null, auth: null, disclosure: null });
  });

  it('allowAgent = 1 성명은 이벤트에 1 로 남는다', async () => {
    const st = withInput(await statement({ allowAgent: 1n }));
    const { wallet } = await deployStack(st);
    const { payload, sig } = await signedPayload(st, wallet);
    const receipt = await (await wallet.execute(payload, sig, st.a, st.b, st.c, st.pub)).wait();
    expect(parseExecuteReceipt(receipt).auth.allowAgent).to.equal(1n);
  });

  it('같은 π 를 다음 nonce 에도 다시 쓴다 — 증명은 nonce 를 묶지 않고 세션 키 서명이 묶는다(2026-12-07 스펙 no-rcl §4); 옛 서명의 재생은 NonceMismatch', async () => {
    const s0 = withInput(await statement());
    const { wallet } = await deployStack(s0);
    const p0 = await signedPayload(s0, wallet);
    await (await wallet.execute(p0.payload, p0.sig, s0.a, s0.b, s0.c, s0.pub)).wait();
    await expect(wallet.execute(p0.payload, p0.sig, s0.a, s0.b, s0.c, s0.pub)).to.be.revertedWithCustomError(wallet, 'NonceMismatch').withArgs(1n, 0n);
    const p1 = await signedPayload(s0, wallet);   // nonce 1 로 새로 서명, π 는 그대로
    await (await wallet.execute(p1.payload, p1.sig, s0.a, s0.b, s0.c, s0.pub)).wait();
    expect(await wallet.nonce()).to.equal(2n);
  });

  it('nonce 재사용은 NonceMismatch', async () => {
    const { wallet } = await deployStack(ST);
    const { payload, sig } = await signedPayload(ST, wallet);
    await (await wallet.execute(payload, sig, ST.a, ST.b, ST.c, ST.pub)).wait();
    await expect(wallet.execute(payload, sig, ST.a, ST.b, ST.c, ST.pub)).to.be.revertedWithCustomError(wallet, 'NonceMismatch');
  });

  it('다른 키의 서명·손상된 서명은 BadSignature', async () => {
    const { wallet } = await deployStack(ST);
    const { payload } = await signedPayload(ST, wallet);
    const other = ethers.Wallet.createRandom();
    const wrong = signPayload(other, { chainId: await chainId(), wallet: wallet.target, ...payload, ...stmtFields(ST) });
    await expect(wallet.execute(payload, wrong, ST.a, ST.b, ST.c, ST.pub)).to.be.revertedWithCustomError(wallet, 'BadSignature');
    await expect(wallet.execute(payload, '0x' + '11'.repeat(64) + '00', ST.a, ST.b, ST.c, ST.pub)).to.be.revertedWithCustomError(wallet, 'BadSignature');
  });

  it('가변 서명(malleated: s → n-s, v 뒤집기)은 BadSignature (RevocationLog 와 같은 기준)', async () => {
    const { wallet } = await deployStack(ST);
    const { payload, sig } = await signedPayload(ST, wallet);
    const N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
    const r = sig.slice(0, 66);
    const s = BigInt('0x' + sig.slice(66, 130));
    const v = parseInt(sig.slice(130, 132), 16);
    const flippedS = (N - s).toString(16).padStart(64, '0');
    const flippedV = (v === 27 ? 28 : 27).toString(16).padStart(2, '0');
    const malleated = r + flippedS + flippedV;
    await expect(wallet.execute(payload, malleated, ST.a, ST.b, ST.c, ST.pub)).to.be.revertedWithCustomError(wallet, 'BadSignature');
  });

  it('다른 지갑 주소로 서명한 payload 는 BadSignature (도메인 분리)', async () => {
    const { wallet } = await deployStack(ST);
    const { payload } = await signedPayload(ST, wallet);
    const sig = signPayload(ST.session, { chainId: await chainId(), wallet: ethers.Wallet.createRandom().address, ...payload, ...stmtFields(ST) });
    await expect(wallet.execute(payload, sig, ST.a, ST.b, ST.c, ST.pub)).to.be.revertedWithCustomError(wallet, 'BadSignature');
  });

  it('공개 입력의 PPID·arid·chainid 가 지갑과 다르면 WrongWallet (다른 계정·다른 RP·다른 체인의 성명 재생)', async () => {
    const { wallet } = await deployStack(ST);
    const { payload, sig } = await signedPayload(ST, wallet);
    const otherPpid = [...ST.pub]; otherPpid[PUB_INDEX.PPID] = '0x1';
    await expect(wallet.execute(payload, sig, ST.a, ST.b, ST.c, otherPpid)).to.be.revertedWithCustomError(wallet, 'WrongWallet');
    const otherArid = [...ST.pub]; otherArid[PUB_INDEX.ARID] = '0x1';
    await expect(wallet.execute(payload, sig, ST.a, ST.b, ST.c, otherArid)).to.be.revertedWithCustomError(wallet, 'WrongWallet');
    const otherChain = [...ST.pub]; otherChain[PUB_INDEX.CHAINID] = '0x1';
    await expect(wallet.execute(payload, sig, ST.a, ST.b, ST.c, otherChain)).to.be.revertedWithCustomError(wallet, 'WrongWallet');
  });

  it('다른 arid 로 배포한 팩토리의 지갑에는 이 성명이 들어가지 않는다 (WrongWallet)', async () => {
    const { wallet } = await deployStack(ST, { arid: 5n });
    const { payload, sig } = await signedPayload(ST, wallet);
    await expect(wallet.execute(payload, sig, ST.a, ST.b, ST.c, ST.pub)).to.be.revertedWithCustomError(wallet, 'WrongWallet');
  });

  it('pk_CIA 가 다르면 UntrustedKeys(2026-11-19: pk_trace 는 더 이상 공개 입력이 아니다)', async () => {
    const { wallet } = await deployStack(ST);
    const { payload, sig } = await signedPayload(ST, wallet);
    const p = [...ST.pub]; p[PUB_INDEX.PK_CIA_Y] = '0x1';
    await expect(wallet.execute(payload, sig, ST.a, ST.b, ST.c, p)).to.be.revertedWithCustomError(wallet, 'UntrustedKeys');
  });

  it('allowAgent = 2 는 BadAllowAgent (증명 검증 전에 걸린다)', async () => {
    const { wallet } = await deployStack(ST);
    // 다이제스트가 allowAgent 를 덮으므로(2026-09-25 A-2) 그 값으로 서명해야 _checkStatement 까지 간다 —
    // 즉 세션키를 쥔 악의적 지갑이 스스로 2 를 실은 경우다. 남이 바꿔 끼우는 것은 이제 BadSignature 로 먼저 막힌다.
    const { payload, sig } = await signedPayload(ST, wallet, { allowAgent: 2n });
    const p = [...ST.pub]; p[PUB_INDEX.ALLOW_AGENT] = '0x2';
    await expect(wallet.execute(payload, sig, ST.a, ST.b, ST.c, p)).to.be.revertedWithCustomError(wallet, 'BadAllowAgent');
  });

  // 2026-11-19(스펙 trace-without-tag T2·T4·T5): BadTag·pkTrace 대조가 없다 — pkTrace 생성자 인자는 값만 남아 있고 execute 는 보지 않는다.
  it('트레이스 태그 없음: 컨트랙트에 BadTag 오류가 없고, 다른 pkTrace 로 배포한 지갑도 같은 증명을 받는다', async () => {
    const { wallet } = await deployStack(ST);
    expect(wallet.interface.fragments.some((f) => f.type === 'error' && f.name === 'BadTag')).to.equal(false);
    expect(wallet.interface.getEvent('Mode3Auth').inputs.map((x) => x.name)).to.deep.equal(['nonceUsed', 'pk_i', 'maxHeight', 'allowAgent']);
    const { payload, sig } = await signedPayload(ST, wallet);
    await (await wallet.execute(payload, sig, ST.a, ST.b, ST.c, ST.pub)).wait();
    expect(await wallet.nonce()).to.equal(1n);
  });

  it('rootWindow = 0 이면 최신 등록부 root 만 받는다(대체 다음 블록부터 StaleRegistryRoot)', async () => {
    const { wallet, log, cia } = await deployStack(ST, { rootWindow: 0n });
    await publishRoots(log, cia, { regRoot: rootToBytes32(777n), epoch: 1n, slotIdx: [7], slotLeaves: [rootToBytes32(424242n)] });
    const sp = await signedPayload(ST, wallet);
    await expect(wallet.execute(sp.payload, sp.sig, ST.a, ST.b, ST.c, ST.pub)).to.be.revertedWithCustomError(wallet, 'StaleRegistryRoot');
  });

  it('root 게시가 maxRootAge 블록보다 오래되면 RootTooOld, 하트비트(같은 root 재게시) 뒤엔 다시 된다', async () => {
    const { wallet, log, cia } = await deployStack(ST, { maxRootAge: 10n });
    await ethers.provider.send('hardhat_mine', ['0xb']);   // 11 블록
    const sp = await signedPayload(ST, wallet);
    await expect(wallet.execute(sp.payload, sp.sig, ST.a, ST.b, ST.c, ST.pub)).to.be.revertedWithCustomError(wallet, 'RootTooOld');
    const regRoot = await log.regRoot();
    await publishRoots(log, cia, { regRoot, epoch: 1n });
    await expect(wallet.execute(sp.payload, sp.sig, ST.a, ST.b, ST.c, ST.pub)).to.not.be.reverted;
  });

  it('V9 + 창: 등록부 root 가 바뀌어도(다른 사용자의 등록·은퇴) 창 안이면 통과, 창이 닫히면 StaleRegistryRoot', async () => {
    const { wallet, log, cia } = await deployStack(ST, { rootWindow: 5n });
    await publishRoots(log, cia, { regRoot: rootToBytes32(777n), epoch: 1n, slotIdx: [7], slotLeaves: [rootToBytes32(424242n)] });
    const sp = await signedPayload(ST, wallet);
    await expect(wallet.execute(sp.payload, sp.sig, ST.a, ST.b, ST.c, ST.pub)).to.not.be.reverted;
    await ethers.provider.send('hardhat_mine', ['0x6']);
    const sp1 = await signedPayload(ST, wallet);   // 같은 π(옛 등록부 root) — nonce 만 다음 것
    await expect(wallet.execute(sp1.payload, sp1.sig, ST.a, ST.b, ST.c, ST.pub)).to.be.revertedWithCustomError(wallet, 'StaleRegistryRoot');
  });

  // V10 거울(Mode3Mirror, 설계 §2·§3·§5): 지갑의 IMode3Roots 는 캐노니컬 Mode3Log 대신 거울을 가리킬 수 있다.
  // 지갑은 거울의 root 만 보므로, 캐노니컬이 앞서가도(거울이 뒤처져도) 영향이 없고, 거울 자체가 전진해야
  // 거기 안 실린 옛 π 가 거절된다. 같은 IdP 서명이 캐노니컬 publish 와 거울 publish 양쪽에 유효한지도 같이 본다.
  it('V10: 거울 위의 지갑 — 거울 root 와 같은 π 는 통과, 캐노니컬만 전진해도 거울이 그대로면 영향 없음, 거울이 전진하면 옛 π 는 StaleRegistryRoot (rootWindow 0)', async () => {
    // 2026-12-07(스펙 no-rcl §3.2·§5): 지갑은 폐기 root 를 보지 않는다 — 로그·거울에는 등록부 root 만 있다.
    const [deployer, cia] = await ethers.getSigners();
    const initReg = rootToBytes32(BigInt(ST.input().regRoot));
    const log = await (await ethers.getContractFactory('Mode3Log')).deploy(cia.address, initReg);
    const canonicalChainId = await chainId();
    const canonicalLogAddress = await log.getAddress();
    const mirror = await (await ethers.getContractFactory('Mode3Mirror')).deploy(cia.address, canonicalChainId, canonicalLogAddress, initReg);
    const verifier = await (await ethers.getContractFactory('PiCredVerifier')).deploy();
    const factory = await (await ethers.getContractFactory('Mode3WalletFactory')).deploy(
      await verifier.getAddress(), ST.fx.arid, ST.fx.ciaPub.x, ST.fx.ciaPub.y, ST.fx.pk_trace.x, ST.fx.pk_trace.y,
      await mirror.getAddress(), MAX_ROOT_AGE_DEFAULT, MAX_LIFETIME_DEFAULT, 0n);
    const ppid = BigInt(ST.input().PPID);
    const walletAddr = await factory.computeAddress(ppid);
    await (await deployer.sendTransaction({ to: walletAddr, value: ethers.parseEther('1') })).wait();
    await (await factory.deploy(ppid)).wait();
    const wallet = await ethers.getContractAt('Mode3Wallet', walletAddr);

    // (a) 거울의 초기 root 는 캐노니컬의 초기 root 와 같다(생성자에 같은 값을 넣었다) — 기존 π 가 통과한다.
    const sp1 = await signedPayload(ST, wallet);
    await expect(wallet.execute(sp1.payload, sp1.sig, ST.a, ST.b, ST.c, ST.pub)).to.not.be.reverted;

    // 캐노니컬 로그만 새 epoch 로 전진시킨다(거울에는 아직 중계하지 않는다) — 거울은 여전히 옛 root 이므로
    // 지갑은 영향받지 않는다(거울이 뒤처져도 검증에는 영향 없다, V10 §3). π 는 nonce 를 묶지 않아 ST 를 그대로 쓴다.
    const newReg = rootToBytes32(777n);
    const sigCanon = await signPublicationV3(cia, { canonicalChainId, canonicalLogAddress, regRoot: newReg, epoch: 1n, slotIdx: [], slotLeaves: [] });
    await (await log.publish(newReg, 1n, [], [], sigCanon)).wait();
    const sp2 = await signedPayload(ST, wallet);
    await expect(wallet.execute(sp2.payload, sp2.sig, ST.a, ST.b, ST.c, ST.pub)).to.not.be.reverted;

    // 그 캐노니컬 게시를 거울로 중계한다(같은 서명이 거울에도 유효하다) — 거울의 root 가 바뀌었으므로,
    // 그 root 를 담지 않은 옛 π 는 이제 거절된다. 지갑은 캐노니컬이 아니라 거울만 본다는 확인.
    const h = entryHashes({ slotIdx: [], slotLeaves: [] });
    await (await mirror.publish(newReg, 1n, h.hIdx, h.hSlots, sigCanon)).wait();
    const sp3 = await signedPayload(ST, wallet);
    await expect(wallet.execute(sp3.payload, sp3.sig, ST.a, ST.b, ST.c, ST.pub)).to.be.revertedWithCustomError(wallet, 'StaleRegistryRoot');
  });

  it('V9: 마스크 6비트·set_sel ≤ 6 — mask 64, set_sel 7 은 BadDisclosure', async () => {
    const { wallet } = await deployStack(ST);
    const a = await signedPayload(ST, wallet, { discMask: 64n });
    const p = [...ST.pub]; p[PUB_INDEX.DISC_MASK] = '0x40';
    await expect(wallet.execute(a.payload, a.sig, ST.a, ST.b, ST.c, p)).to.be.revertedWithCustomError(wallet, 'BadDisclosure');
    const b = await signedPayload(ST, wallet, { setSel: 7n });
    const q = [...ST.pub]; q[PUB_INDEX.SET_SEL] = '0x7';
    await expect(wallet.execute(b.payload, b.sig, ST.a, ST.b, ST.c, q)).to.be.revertedWithCustomError(wallet, 'BadDisclosure');
  });

  it('max_height 가 block.number + maxLifetime 을 넘으면 TooFarExpiry (지갑이 정한 만료의 상한)', async () => {
    const st = withInput(await statement({ maxHeight: BigInt(await ethers.provider.getBlockNumber()) + 10_000n }));
    const { wallet } = await deployStack(st);
    const { payload, sig } = await signedPayload(st, wallet);
    await expect(wallet.execute(payload, sig, st.a, st.b, st.c, st.pub)).to.be.revertedWithCustomError(wallet, 'TooFarExpiry');
  });

  it('block.number > max_height 면 Expired', async () => {
    const st = withInput(await statement({ maxHeight: BigInt(await ethers.provider.getBlockNumber()) }));
    const { wallet } = await deployStack(st);   // 배포로 블록이 지나 이미 만료
    const { payload, sig } = await signedPayload(st, wallet);
    await expect(wallet.execute(payload, sig, st.a, st.b, st.c, st.pub)).to.be.revertedWithCustomError(wallet, 'Expired');
  });

  // 2026-09-25 리뷰 E-6: 위 케이스는 "한참 지난" 만료만 본다. 부등호가 `>=` 로 바뀌어도(= 마지막 한 블록을
  // 잃어도) 빨개지지 않는다. 경계 두 칸을 같은 지갑·같은 max_height 의 새 π 로 붙여서 본다 — IdP(cia.js)·
  // RP(lib/mode3_rp.js)가 쓰는 부등호와 같아야 한다: head == max_height 는 아직 산 성명이다.
  it('E-6 만료 경계: block.number == max_height 는 유효, 그 다음 블록부터 Expired', async () => {
    const st = withInput(await statement({ maxHeight: BigInt(await ethers.provider.getBlockNumber()) + 30n }));
    const { wallet } = await deployStack(st);
    const maxHeight = BigInt(st.fx.input.max_height);
    // execute 는 "지금 head + 1" 블록에 들어간다. 그 블록이 정확히 max_height 가 되게 채운다.
    const gap = maxHeight - 1n - BigInt(await ethers.provider.getBlockNumber());
    assert.ok(gap >= 0n, `배포가 경계를 넘겨 버렸다(gap=${gap}) — maxHeight 여유를 늘려야 한다`);
    if (gap > 0n) await ethers.provider.send('hardhat_mine', ['0x' + gap.toString(16)]);
    const a = await signedPayload(st, wallet);
    const receipt = await (await wallet.execute(a.payload, a.sig, st.a, st.b, st.c, st.pub)).wait();
    expect(BigInt(receipt.blockNumber)).to.equal(maxHeight, '경계 블록에서 실행돼야 이 케이스가 의미가 있다');
    // 한 블록만 더 가면(= head == max_height 인 상태에서 보낸 다음 트랜잭션) 같은 π 가 만료된다(π 는 nonce 를 묶지 않아 다시 쓴다).
    const b = await signedPayload(st, wallet);
    await expect(wallet.execute(b.payload, b.sig, st.a, st.b, st.c, st.pub)).to.be.revertedWithCustomError(wallet, 'Expired');
  });

  it('증명을 손상하면 InvalidProof', async () => {
    const { wallet } = await deployStack(ST);
    const { payload, sig } = await signedPayload(ST, wallet);
    const a = [ST.a[1], ST.a[0]];
    await expect(wallet.execute(payload, sig, a, ST.b, ST.c, ST.pub)).to.be.revertedWithCustomError(wallet, 'InvalidProof');
  });

  it('pub[24]/[25]/[26](auid_s·arid_s·r_s) 를 하나씩 바꾸면 InvalidProof — 다이제스트가 덮지 않아 σ 는 그대로지만 증명이 그 공개 입력과 안 맞는다', async () => {
    const { wallet } = await deployStack(ST);
    const { payload, sig } = await signedPayload(ST, wallet);
    for (const i of [PUB_INDEX.AUID_S, PUB_INDEX.ARID_S, PUB_INDEX.R_S]) {
      const p = [...ST.pub];
      p[i] = '0x' + (BigInt(ST.pub[i]) + 1n).toString(16);
      await expect(wallet.execute(payload, sig, ST.a, ST.b, ST.c, p)).to.be.revertedWithCustomError(wallet, 'InvalidProof');
    }
  });

  it('내부 호출이 실패해도 revert 하지 않고 nonce 를 소모하며 Executed(success=false)', async () => {
    const { wallet } = await deployStack(ST);
    const { payload, sig } = await signedPayload(ST, wallet, { value: ethers.parseEther('1000') });
    const receipt = await (await wallet.execute(payload, sig, ST.a, ST.b, ST.c, ST.pub)).wait();
    expect(parseExecuteReceipt(receipt).executed.success).to.equal(false);
    expect(await wallet.nonce()).to.equal(1n);
  });

  it('decodeExecuteCalldata 가 제출한 인자를 그대로 되돌린다 (RP 의 해시 기반 개봉 재료)', async () => {
    const { wallet } = await deployStack(ST);
    const { payload, sig } = await signedPayload(ST, wallet);
    const tx = await wallet.execute(payload, sig, ST.a, ST.b, ST.c, ST.pub);
    await tx.wait();
    const d = decodeExecuteCalldata((await ethers.provider.getTransaction(tx.hash)).data);
    expect(d.pub).to.deep.equal(ST.publicSignals);
    expect(d.payload.nonce).to.equal(payload.nonce);
    expect(d.sig).to.equal(sig);
  });

  it('computeAddress 는 배포 전후 같고, deploy 는 멱등이다', async () => {
    const { factory, walletAddr, ppid } = await deployStack(ST);
    expect(await factory.computeAddress(ppid)).to.equal(walletAddr);
    await (await factory.deploy(ppid)).wait();
    expect(await ethers.provider.getCode(walletAddr)).to.not.equal('0x');
    expect(await factory.isWallet(walletAddr)).to.equal(true);
  });

  it('pub 은 27개이고 mask = 0 이고 set_sel = 0 이면 꼬리는 항상 붙지만 Disclosure 이벤트는 없음', async () => {
    const { wallet } = await deployStack(ST);
    const { payload, sig } = await signedPayload(ST, wallet);
    const rc = await (await wallet.execute(payload, sig, ST.a, ST.b, ST.c, ST.pub)).wait();
    assert.equal(ST.pub.length, PUB_INDEX.COUNT);
    assert.equal(PUB_INDEX.COUNT, 27);
    const { disclosure } = parseExecuteReceipt(rc, wallet.target);
    assert.equal(disclosure, null);
  });

  // 최종 리뷰 Critical(2026-09-22, Ruling 7) — reviewer PoC(scratchpad/poc_tail_forgery.test.mjs) 를 회귀 테스트로 옮긴 것.
  // 캐시된 mask = 0, set_sel = 0 의 π 로 payload.data 안에 직접 위조한 꼬리(mask=3, lo/hi, set_sel, set_root)를 실어
  // AttrGate.claim 을 속일 수 있는지 확인한다. 꼬리를 mask·set_sel 과 무관하게 항상 붙이면(고정 후) 지갑이 실제로 계산한
  // (mask=0, 0×12, set_sel=0, set_root=0) 꼬리가 위조 꼬리 뒤에 또 붙어 calldata 끝 480바이트는 항상 0 이 되므로
  // AttrGate 가 "need slot0"(또는 "country")로 거절해야 한다.
  it('V7(회귀): mask=0·set_sel=0 π + payload.data 안의 위조 꼬리로는 AttrGate.claim 을 속일 수 없다; 진짜 π 는 여전히 통과', async () => {
    const { wallet, factory } = await deployStack(ST);
    const Gate = await ethers.getContractFactory('AttrGate');
    const gate = await Gate.deploy(await factory.getAddress(), await setRoot([840n]), 19n);   // 정책 = 미국(840)만 허용 → ST(국가 410) 는 위조 없이는 통과 못 한다
    // 위조 꼬리: mask=3, lo=[0,840,0,0,0,0], hi=[2007,840,0,0,0,0], set_sel=2, set_root=FAKE_ROOT — 실제로는 mask=0,set_sel=0 π 라 회로가 이런 값을 검증하지 않았다.
    const FAKE_ROOT = await setRoot([840n]);
    const fakeTail = ethers.AbiCoder.defaultAbiCoder().encode(['uint256', 'uint256[6]', 'uint256[6]', 'uint256', 'uint256'], [3n, [0n, 840n, 0n, 0n, 0n, 0n], [2007n, 840n, 0n, 0n, 0n, 0n], 2n, FAKE_ROOT]);
    const data = gate.interface.encodeFunctionData('claim') + fakeTail.slice(2);
    const { payload, sig } = await signedPayload(ST, wallet, { to: await gate.getAddress(), data });   // discMask 0, setSel 0 — 진짜 π 와 일치
    const rc = await (await wallet.execute(payload, sig, ST.a, ST.b, ST.c, ST.pub)).wait();
    const { executed, disclosure } = parseExecuteReceipt(rc, wallet.target);
    assert.equal(executed.success, false, '위조 꼬리가 통과하면 안 된다');
    assert.equal(disclosure, null);
    assert.equal(await gate.claimed(wallet.target), false, 'claim 이 통과했다 = 위조 성공(회귀)');

    // 대조: 실제 속성(생년 1990, 국가 410 ∈ 허용집합)에 맞는 정책의 게이트에 진짜 π(슬롯0 공개 + 집합 소속)로 보내면 통과한다.
    const DS = withInput(await statement({ disclosure: { mask: 0b0001n, lo: [0n, 0n, 0n, 0n, 0n, 0n], hi: [1990n, 0n, 0n, 0n, 0n, 0n] }, set: { slot: 1, members: [410, 392, 840, 276, 250] } }));
    const { wallet: wallet2, factory: factory2 } = await deployStack(DS);
    const gate2 = await Gate.deploy(await factory2.getAddress(), await setRoot([410, 392, 840, 276, 250]), 19n);
    const data2 = gate2.interface.encodeFunctionData('claim');
    const real = await signedPayload(DS, wallet2, { to: await gate2.getAddress(), data: data2, discMask: 1n, discLo: DS.fx.disclosure.lo, discHi: DS.fx.disclosure.hi, setSel: 2n, setRoot: DS.fx.set.root });
    const rc2 = await (await wallet2.execute(real.payload, real.sig, DS.a, DS.b, DS.c, DS.pub)).wait();
    assert.equal(parseExecuteReceipt(rc2, wallet2.target).executed.success, true, '진짜 π 는 여전히 통과해야 한다');
    assert.equal(await gate2.claimed(wallet2.target), true);
  });

  // 2026-09-22 사용자 결정(Ruling 10): data 가 비어 있고 mask = 0 이면 꼬리를 붙이지 않는다 — receive() 만 있는 컨트랙트로의
  // 단순 송금이 살아야 한다. 다른 Mode3Wallet(receive() 만 있음)을 수신자로 써서 확인한다. 위조 방어는 위 회귀 테스트가 그대로 지킨다.
  it('V6: payload.data 가 비어 있고 mask = 0 이면 꼬리 없이 보내 receive()-only 컨트랙트(다른 Mode3Wallet)로 송금이 된다', async () => {
    const { wallet, factory, deployer } = await deployStack(ST);
    const other = await factory.computeAddress(BigInt(ST.input().PPID) + 1n);
    await (await factory.deploy(BigInt(ST.input().PPID) + 1n)).wait();
    assert.equal(await deployer.provider.getCode(other) !== '0x', true);
    const before = await deployer.provider.getBalance(other);
    const { payload, sig } = await signedPayload(ST, wallet, { to: other, value: ethers.parseEther('0.1'), data: '0x' });
    const rc = await (await wallet.execute(payload, sig, ST.a, ST.b, ST.c, ST.pub)).wait();
    assert.equal(parseExecuteReceipt(rc, wallet.target).executed.success, true, 'receive()-only 대상 송금은 성공해야 한다');
    assert.equal(await deployer.provider.getBalance(other) - before, ethers.parseEther('0.1'));
    // 같은 대상에 data 가 비어 있지 않으면(꼬리가 붙어) receive() 가 실행되지 않아 실패한다 — 예외의 경계 확인(같은 π, 다음 nonce)
    const withData = await signedPayload(ST, wallet, { to: other, value: 0n, data: '0x01' });
    const rc2 = await (await wallet.execute(withData.payload, withData.sig, ST.a, ST.b, ST.c, ST.pub)).wait();
    assert.equal(parseExecuteReceipt(rc2, wallet.target).executed.success, false);
  });

  it('V7: mask ≠ 0 이면 대상이 꼬리 15워드를 읽고 AttrGate.claim 이 통과한다; Disclosure 이벤트; 두 번째 claim 은 already claimed', async () => {
    const discOpts = { mask: 0b0001n, lo: [0n, 0n, 0n, 0n, 0n, 0n], hi: [1990n, 0n, 0n, 0n, 0n, 0n] };
    const setOpts = { slot: 1, members: [410, 392, 840, 276, 250] };
    const DS = withInput(await statement({ disclosure: discOpts, set: setOpts }));
    const { wallet, factory } = await deployStack(DS);
    const Gate = await ethers.getContractFactory('AttrGate');
    const gate = await Gate.deploy(await factory.getAddress(), await setRoot([410, 392, 840, 276, 250]), 19n);
    const data = gate.interface.encodeFunctionData('claim');
    const { payload, sig } = await signedPayload(DS, wallet, { to: await gate.getAddress(), data, discMask: 1n, discLo: DS.fx.disclosure.lo, discHi: DS.fx.disclosure.hi, setSel: 2n, setRoot: DS.fx.set.root });
    const rc = await (await wallet.execute(payload, sig, DS.a, DS.b, DS.c, DS.pub)).wait();
    const { executed, disclosure } = parseExecuteReceipt(rc, wallet.target);
    assert.equal(executed.success, true);
    assert.equal(disclosure.mask, 1n); assert.equal(disclosure.hi[0], 1990n);
    assert.equal(disclosure.setSel, 2n); assert.equal(disclosure.setRoot, DS.fx.set.root);
    assert.equal(await gate.claimed(wallet.target), true);
    // 두 번째 시도는 같은 π 를 다음 nonce 로 다시 서명해 보낸다.
    const again = await signedPayload(DS, wallet, { to: await gate.getAddress(), data, discMask: 1n, discLo: DS.fx.disclosure.lo, discHi: DS.fx.disclosure.hi, setSel: 2n, setRoot: DS.fx.set.root });
    const rc2 = await (await wallet.execute(again.payload, again.sig, DS.a, DS.b, DS.c, DS.pub)).wait();
    assert.equal(parseExecuteReceipt(rc2, wallet.target).executed.success, false, 'already claimed → 내부 호출 실패, nonce 는 소모');
  });

  it('V7: 나이가 정책(minAge)보다 어리면 claim 이 실패(success=false)', async () => {
    // 픽스처 속성은 [1990, 410, 2, 0] 이다. minAge 를 200 으로 잡으면 1990 + 200 은 어떤 현재 연도보다도 크므로
    // 나이 조건(hi[0] + minAge ≤ yearOf(now))이 성립하지 않는다.
    const wide = withInput(await statement({ disclosure: { mask: 1n, lo: [0n, 0n, 0n, 0n, 0n, 0n], hi: [1990n, 0n, 0n, 0n, 0n, 0n] }, set: { slot: 1, members: [410, 392, 840, 276, 250] } }));
    const { wallet, factory } = await deployStack(wide);
    const Gate = await ethers.getContractFactory('AttrGate');
    const gate = await Gate.deploy(await factory.getAddress(), await setRoot([410, 392, 840, 276, 250]), 200n);
    const data = gate.interface.encodeFunctionData('claim');
    const { payload, sig } = await signedPayload(wide, wallet, { to: await gate.getAddress(), data, discMask: 1n, discLo: wide.fx.disclosure.lo, discHi: wide.fx.disclosure.hi, setSel: 2n, setRoot: wide.fx.set.root });
    const rc = await (await wallet.execute(payload, sig, wide.a, wide.b, wide.c, wide.pub)).wait();
    assert.equal(parseExecuteReceipt(rc, wallet.target).executed.success, false);
    assert.equal(await gate.claimed(wallet.target), false);
  });

  it('V7: EOA 가 꼬리를 흉내 내 AttrGate.claim 을 직접 부르면 not a mode3 wallet', async () => {
    const { factory } = await deployStack(ST);
    const Gate = await ethers.getContractFactory('AttrGate');
    const gate = await Gate.deploy(await factory.getAddress(), await setRoot([410, 392, 840, 276, 250]), 19n);
    const [eoa] = await ethers.getSigners();
    const tail = ethers.AbiCoder.defaultAbiCoder().encode(['uint256', 'uint256[6]', 'uint256[6]', 'uint256', 'uint256'], [1n, [0n, 0n, 0n, 0n, 0n, 0n], [1990n, 0n, 0n, 0n, 0n, 0n], 2n, await setRoot([410, 392, 840, 276, 250])]);
    await expect(eoa.sendTransaction({ to: await gate.getAddress(), data: gate.interface.encodeFunctionData('claim') + tail.slice(2) })).to.be.revertedWith('not a mode3 wallet');
  });

  it('V6: 다이제스트가 mask 를 덮는다 — mask 0 으로 서명한 σ 로 mask 3 의 π 를 붙이면 BadSignature', async () => {
    const DS = withInput(await statement({ disclosure: { mask: 0b0011n, lo: [0n, 410n, 0n, 0n, 0n, 0n], hi: [2007n, 410n, 0n, 0n, 0n, 0n] } }));
    const { wallet } = await deployStack(DS);
    const { payload, sig } = await signedPayload(DS, wallet, { discMask: 0n });
    await assert.rejects(wallet.execute(payload, sig, DS.a, DS.b, DS.c, DS.pub), /BadSignature/);
  });

  it('V6: 다이제스트가 lo/hi 를 덮는다 — 같은 mask 로 서명하되 hi[0] 만 다르게 서명한 σ 는 BadSignature', async () => {
    const DS = withInput(await statement({ disclosure: { mask: 0b0011n, lo: [0n, 410n, 0n, 0n, 0n, 0n], hi: [2007n, 410n, 0n, 0n, 0n, 0n] } }));
    const { wallet } = await deployStack(DS);
    const wrongHi = [9999n, ...DS.fx.disclosure.hi.slice(1)];
    const { payload, sig } = await signedPayload(DS, wallet, { discMask: 0b0011n, discLo: DS.fx.disclosure.lo, discHi: wrongHi });
    await assert.rejects(wallet.execute(payload, sig, DS.a, DS.b, DS.c, DS.pub), /BadSignature/);
  });

  it('V6: pub[9](disc_mask) ≥ 64 는 BadDisclosure (증명 검증 전에 걸린다)', async () => {
    const { wallet } = await deployStack(ST);
    const { payload, sig } = await signedPayload(ST, wallet, { discMask: 64n });
    const pub = [...ST.pub]; pub[PUB_INDEX.DISC_MASK] = 64n;
    await assert.rejects(wallet.execute(payload, sig, ST.a, ST.b, ST.c, pub), /BadDisclosure/);
  });

  it('V6: factory.isWallet 은 배포한 지갑만 true', async () => {
    const { factory, walletAddr } = await deployStack(ST);
    assert.equal(await factory.isWallet(walletAddr), true);
    assert.equal(await factory.isWallet(ethers.Wallet.createRandom().address), false);
  });

  it('V7: 다이제스트가 set_sel·set_root 를 덮는다 — 서명은 sel 0 인데 π 는 sel 2 면 BadSignature', async () => {
    const DS = withInput(await statement({ set: { slot: 1, members: [410, 392, 840, 276, 250] } }));
    const { wallet } = await deployStack(DS);
    const { payload, sig } = await signedPayload(DS, wallet);   // setSel 0, setRoot 0 으로 서명
    await expect(wallet.execute(payload, sig, DS.a, DS.b, DS.c, DS.pub)).to.be.revertedWithCustomError(wallet, 'BadSignature');
  });
  it('V7: 단순 송금 예외는 mask = 0 이고 set_sel = 0 일 때만 — set_sel ≠ 0 이면 data 가 비어도 꼬리가 붙어 receive()-only 대상은 실패', async () => {
    const DS = withInput(await statement({ set: { slot: 1, members: [410, 392, 840, 276, 250] } }));
    const { wallet, factory } = await deployStack(DS);
    const other = await factory.computeAddress(BigInt(DS.input().PPID) + 1n);
    await (await factory.deploy(BigInt(DS.input().PPID) + 1n)).wait();
    const { payload, sig } = await signedPayload(DS, wallet, { to: other, value: 0n, data: '0x', setSel: 2n, setRoot: DS.fx.set.root });
    const rc = await (await wallet.execute(payload, sig, DS.a, DS.b, DS.c, DS.pub)).wait();
    assert.equal(parseExecuteReceipt(rc, wallet.target).executed.success, false);
  });

  // ── 2026-09-25 리뷰 ────────────────────────────────────────────────────────────────────────────

  it('E-1: 서명한 payload 와 다른 payload 를 제출하면 BadSignature (다이제스트가 to·value·data 를 덮는다)', async () => {
    const { wallet } = await deployStack(ST);
    const recipientA = ethers.Wallet.createRandom().address;
    const { payload, sig } = await signedPayload(ST, wallet, { to: recipientA, value: 1n, data: '0x1234' });
    for (const tampered of [
      { ...payload, to: ethers.Wallet.createRandom().address },
      { ...payload, value: payload.value + 1n },
      { ...payload, data: payload.data + 'ff' },
    ]) {
      await expect(wallet.execute(tampered, sig, ST.a, ST.b, ST.c, ST.pub)).to.be.revertedWithCustomError(wallet, 'BadSignature');
    }
    // 대조: 서명한 그대로면 통과한다 — 위 셋이 "아무 payload 나 막는다" 로 공허하게 통과하지 않게 한다.
    await expect(wallet.execute(payload, sig, ST.a, ST.b, ST.c, ST.pub)).to.not.be.reverted;
  });

  it('I-4: 마스크 비트가 0 인 슬롯의 lo/hi 가 0 이 아니면 BadDisclosure (회로가 제약하지 않는 값이라 꼬리·이벤트로 내보내지 않는다)', async () => {
    // mask = 0b0001 이라 회로가 검사하는 것은 슬롯 0 뿐이다(0 ≤ 1990 ≤ 2007). 슬롯 1 의 hi 에 1990 을 실어도
    // 회로는 64비트 범위 말고 아무 제약도 걸지 않아 π 는 정상적으로 만들어진다 — 즉 증명자가 고른 값이다.
    const DS = withInput(await statement({ disclosure: { mask: 0b0001n, lo: [0n, 0n, 0n, 0n, 0n, 0n], hi: [2007n, 1990n, 0n, 0n, 0n, 0n] } }));
    assert.equal(DS.publicSignals[PUB_INDEX.DISC_HI + 1], '1990', '픽스처가 마스크 밖 슬롯(pub[17] = disc_hi[1])에 값을 싣지 못했다 — 전제가 깨졌다');
    const { wallet } = await deployStack(DS);
    const { payload, sig } = await signedPayload(DS, wallet, { discMask: 0b0001n, discLo: [0n, 0n, 0n, 0n, 0n, 0n], discHi: [2007n, 1990n, 0n, 0n, 0n, 0n] });
    await expect(wallet.execute(payload, sig, DS.a, DS.b, DS.c, DS.pub)).to.be.revertedWithCustomError(wallet, 'BadDisclosure');
  });

  it('I-4: 마스크 밖 슬롯이 0 이면 그대로 통과한다 (정직한 지갑 normalizeDisclosure 의 출력)', async () => {
    const DS = withInput(await statement({ disclosure: { mask: 0b0001n, lo: [0n, 0n, 0n, 0n, 0n, 0n], hi: [2007n, 0n, 0n, 0n, 0n, 0n] } }));
    const { wallet } = await deployStack(DS);
    const { payload, sig } = await signedPayload(DS, wallet, { discMask: 0b0001n, discLo: [0n, 0n, 0n, 0n, 0n, 0n], discHi: [2007n, 0n, 0n, 0n, 0n, 0n] });
    await expect(wallet.execute(payload, sig, DS.a, DS.b, DS.c, DS.pub)).to.not.be.reverted;
  });

  it('A-2: 다이제스트가 allowAgent 를 덮는다 — 같은 사용자·같은 세션키의 다른 π 로 바꿔 끼우면 BadSignature', async () => {
    const S0 = withInput(await statement({ allowAgent: 0n }));
    const { wallet } = await deployStack(S0);
    // 같은 pk_i·같은 max_height 인데 allowAgent 만 1 인 두 번째 성명. PPID 가 같으니 같은 지갑에 들어간다.
    const S1 = withInput(await statement({ allowAgent: 1n, session: S0.session, maxHeight: BigInt(S0.fx.input.max_height) }));
    assert.equal(S1.publicSignals[PUB_INDEX.PPID], S0.publicSignals[PUB_INDEX.PPID], '같은 지갑이어야 바꿔 끼우기가 성립한다');
    assert.equal(S1.publicSignals[PUB_INDEX.ALLOW_AGENT], '1');
    assert.equal(S0.publicSignals[PUB_INDEX.ALLOW_AGENT], '0');
    const { payload, sig } = await signedPayload(S0, wallet);
    // 릴레이어가 σ 는 그대로 두고 π 만 바꾼다 — Mode3Auth 가 허가받지 않은 allowAgent = 1 을 남기게 된다.
    await expect(wallet.execute(payload, sig, S1.a, S1.b, S1.c, S1.pub)).to.be.revertedWithCustomError(wallet, 'BadSignature');
    // 대조: 서명한 그 π 는 같은 σ 로 통과한다(바뀐 것이 π 뿐임을 못 박는다).
    await expect(wallet.execute(payload, sig, S0.a, S0.b, S0.c, S0.pub)).to.not.be.reverted;
  });

  it('A-2: 다이제스트가 max_height·allowAgent 를 각각 덮는다 — pub 한 워드만 바꿔도 BadSignature(2026-11-19: 태그 세 워드는 없다)', async () => {
    const { wallet } = await deployStack(ST);
    const { payload, sig } = await signedPayload(ST, wallet);
    for (const i of [PUB_INDEX.MAX_HEIGHT, PUB_INDEX.ALLOW_AGENT]) {
      const p = [...ST.pub];
      p[i] = '0x' + (BigInt(ST.pub[i]) + 1n).toString(16);
      await expect(wallet.execute(payload, sig, ST.a, ST.b, ST.c, p)).to.be.revertedWithCustomError(wallet, 'BadSignature');
    }
  });

  it('A-2: payloadDigest 는 성명 두 필드를 기본값으로 채우지 않는다 — 빠뜨리면 던진다(조용히 틀린 σ 방지)', () => {
    const base = {
      chainId: 31337n, wallet: ethers.ZeroAddress, to: ethers.ZeroAddress, value: 0n, data: '0x', nonce: 0n,
      maxHeight: 1n, allowAgent: 0n,
    };
    expect(() => payloadDigest(base)).to.not.throw();
    for (const k of STMT_KEYS) {
      const missing = { ...base };
      delete missing[k];
      expect(() => payloadDigest(missing), k).to.throw(new RegExp(k));
    }
  });

  // ── 2026-12-07 스펙 no-rcl §3.1 → 2026-12-23 스펙 attacks-counter-multinode §3.1: 세션 키별 counter(endSession) ──────────
  // 세션 키가 c 까지 서명한다(저장값 c + 1) — 끝내기가 언제 채굴되든 nonce < c 인 그 세션의 거래는 통과하고 nonce ≥ c 는 막힌다. c 를 주지 않으면 지금 nonce.
  const endSig = async (session, wallet, { pk_i = BigInt(session.address), chainId: cid, walletAddr, c } = {}) =>
    signSessionEnd(session, { chainId: cid ?? await chainId(), wallet: walletAddr ?? wallet.target, pk_i, c: c ?? await wallet.nonce() });
  /** 끝내기를 c 로 보낸다(서명 = 그 세션 키). */
  const endWith = async (wallet, session, c, opts = {}) => wallet.endSession(BigInt(session.address), c, await endSig(session, wallet, { c, ...opts }));
  const eventsOf = (wallet, rc, name) => rc.logs.filter((l) => l.address.toLowerCase() === wallet.target.toLowerCase())
    .map((l) => { try { return wallet.interface.parseLog(l); } catch { return null; } }).filter((l) => l?.name === name);

  it('endSession: 맞는 서명이면 sessionBound = c + 1, SessionEnded(pk_i, c) — 누가 불러도 된다; 끝내기 전의 거래는 성공으로 남고 nonce 는 그만큼', async () => {
    const st = withInput(await statement());
    const { wallet } = await deployStack(st);
    const receipts = [];
    for (let i = 0; i < 2; i++) {
      const p = await signedPayload(st, wallet);
      receipts.push(await (await wallet.execute(p.payload, p.sig, st.a, st.b, st.c, st.pub)).wait());
    }
    const pk = BigInt(st.session.address);
    const [, , stranger] = await ethers.getSigners();
    const rc = await (await wallet.connect(stranger).endSession(pk, 2n, await endSig(st.session, wallet, { c: 2n }))).wait();
    const ended = rc.logs.map((l) => { try { return wallet.interface.parseLog(l); } catch { return null; } }).find((l) => l?.name === 'SessionEnded');
    expect(ended?.args.pk_i).to.equal(pk);
    expect(ended?.args.c).to.equal(2n);
    expect(await wallet.sessionBound(pk)).to.equal(3n);
    expect(await wallet.SESSION_END_DOMAIN()).to.equal(SESSION_END_DOMAIN);
    console.log(`      endSession() gas: ${rc.gasUsed}`);
    // (e) 끝내기 전에 실행된 거래는 그대로 성공이고, 끝내기는 nonce 를 올리지 않는다
    expect(await wallet.nonce()).to.equal(2n);
    for (const r of receipts) expect(parseExecuteReceipt(r, wallet.target).executed.success).to.equal(true);
  });

  it('endSession: 다른 키의 서명·다른 계정 주소로 만든 서명·다른 chainId 로 만든 서명·pk_i 0 은 BadSignature', async () => {
    const { wallet } = await deployStack(ST);
    const pk = BigInt(ST.session.address);
    const other = ethers.Wallet.createRandom();
    await expect(wallet.endSession(pk, 0n, await endSig(other, wallet, { pk_i: pk, c: 0n }))).to.be.revertedWithCustomError(wallet, 'BadSignature');
    await expect(wallet.endSession(pk, 0n, await endSig(ST.session, wallet, { walletAddr: ethers.Wallet.createRandom().address, c: 0n }))).to.be.revertedWithCustomError(wallet, 'BadSignature');
    await expect(wallet.endSession(pk, 0n, await endSig(ST.session, wallet, { chainId: (await chainId()) + 1n, c: 0n }))).to.be.revertedWithCustomError(wallet, 'BadSignature');
    // pk_i 0: 어떤 키의 서명도 주소 0 과 같지 않고, ecrecover 가 0 을 돌려주는 엉터리 서명(r = s = 0)도 통과시키지 않는다
    await expect(wallet.endSession(0n, 0n, await endSig(ST.session, wallet, { pk_i: 0n, c: 0n }))).to.be.revertedWithCustomError(wallet, 'BadSignature');
    await expect(wallet.endSession(0n, 0n, '0x' + '00'.repeat(64) + '1b')).to.be.revertedWithCustomError(wallet, 'BadSignature');
    expect(await wallet.sessionBound(pk)).to.equal(0n);
    expect(await wallet.sessionBound(0n)).to.equal(0n);
  });

  it('endSession: 서명이 c 를 덮는다 — c 만 바꾸면 BadSignature, 옛 도메인(V1·c 없음)의 서명도 BadSignature, c = 2^256 − 1 은 CounterTooLarge', async () => {
    const { wallet } = await deployStack(ST);
    const pk = BigInt(ST.session.address);
    const sig5 = await endSig(ST.session, wallet, { c: 5n });
    await expect(wallet.endSession(pk, 4n, sig5)).to.be.revertedWithCustomError(wallet, 'BadSignature');
    await expect(wallet.endSession(pk, 6n, sig5)).to.be.revertedWithCustomError(wallet, 'BadSignature');
    // 옛 도메인 V1 의 다이제스트(SESSION_END_DOMAIN_V1, chainid, wallet, pk_i) — 2026-12-07 판의 서명은 새 함수에서 쓰이지 않는다
    const v1 = ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(['bytes32', 'uint256', 'address', 'uint256'],
      [ethers.keccak256(ethers.toUtf8Bytes('MODE3_SESSION_END_V1')), await chainId(), wallet.target, pk]));
    const v1sig = ethers.Signature.from(ST.session.signingKey.sign(v1)).serialized;
    for (const c of [0n, 1n]) await expect(wallet.endSession(pk, c, v1sig)).to.be.revertedWithCustomError(wallet, 'BadSignature');
    expect(SESSION_END_DOMAIN).to.equal(ethers.keccak256(ethers.toUtf8Bytes('MODE3_SESSION_END_V2')));
    expect(await wallet.SESSION_END_DOMAIN()).to.equal(SESSION_END_DOMAIN);
    // 위쪽 끝: c + 1 이 넘치는 값은 서명이 맞아도 CounterTooLarge(서명보다 먼저 본다)
    const MAX = ethers.MaxUint256;
    await expect(endWith(wallet, ST.session, MAX)).to.be.revertedWithCustomError(wallet, 'CounterTooLarge');
    await expect(wallet.endSession(pk, MAX, '0x' + '00'.repeat(65))).to.be.revertedWithCustomError(wallet, 'CounterTooLarge');
    // MAX − 1 은 된다(저장값 MAX) — 위쪽 한도는 두지 않는다([정함] §3.1)
    await (await endWith(wallet, ST.session, MAX - 1n)).wait();
    expect(await wallet.sessionBound(pk)).to.equal(MAX);
  });

  it('endSession: 두 번 부르면 SessionAlreadyEnded — 같은 서명을 다시 내도, 값은 처음 그대로', async () => {
    const { wallet } = await deployStack(ST);
    const pk = BigInt(ST.session.address);
    const sig = await endSig(ST.session, wallet, { c: 0n });
    await (await wallet.endSession(pk, 0n, sig)).wait();
    await expect(wallet.endSession(pk, 0n, sig)).to.be.revertedWithCustomError(wallet, 'SessionAlreadyEnded').withArgs(pk);
    expect(await wallet.sessionBound(pk)).to.equal(1n);
  });

  it('endSession: 낮추기만 — 더 낮은 c 는 되고(SessionEnded 다시), 같거나 높은 c 는 SessionAlreadyEnded', async () => {
    const { wallet } = await deployStack(ST);
    const pk = BigInt(ST.session.address);
    await (await endWith(wallet, ST.session, 7n)).wait();
    expect(await wallet.sessionBound(pk)).to.equal(8n);
    for (const c of [7n, 8n, 100n]) await expect(endWith(wallet, ST.session, c)).to.be.revertedWithCustomError(wallet, 'SessionAlreadyEnded').withArgs(pk);
    const rc = await (await endWith(wallet, ST.session, 3n)).wait();
    expect(eventsOf(wallet, rc, 'SessionEnded').map((e) => [e.args.pk_i, e.args.c])).to.deep.equal([[pk, 3n]]);
    expect(await wallet.sessionBound(pk)).to.equal(4n);
    await expect(endWith(wallet, ST.session, 3n)).to.be.revertedWithCustomError(wallet, 'SessionAlreadyEnded');
    await expect(endWith(wallet, ST.session, 0n)).to.emit(wallet, 'SessionEnded').withArgs(pk, 0n);
    expect(await wallet.sessionBound(pk)).to.equal(1n);
    await expect(endWith(wallet, ST.session, 0n)).to.be.revertedWithCustomError(wallet, 'SessionAlreadyEnded');
  });

  // 스펙 §3.1·§3.3: c = n + 1 이면 끝내기와 nonce n 거래의 순서와 무관하게 거래가 통과하고 nonce n + 1 은 SessionBounded; c = n 이면 끝내기가 먼저일 때만 nonce n 이 막힌다
  it('경합: c = n + 1 — 끝내기 먼저 → nonce n 통과 → nonce n + 1 SessionBounded; 거래 먼저 → 끝내기 → 같은 끝 상태', async () => {
    const st = withInput(await statement());
    for (const order of ['end-first', 'tx-first']) {
      const { wallet } = await deployStack(st);
      const pk = BigInt(st.session.address);
      let p = await signedPayload(st, wallet);
      await (await wallet.execute(p.payload, p.sig, st.a, st.b, st.c, st.pub)).wait();   // nonce 0 → 1, n = 1
      const n = await wallet.nonce();
      const tx = await signedPayload(st, wallet);                                           // nonce n 에 서명
      const endS = await endSig(st.session, wallet, { c: n + 1n });
      if (order === 'end-first') {
        await (await wallet.endSession(pk, n + 1n, endS)).wait();
        const rc = await (await wallet.execute(tx.payload, tx.sig, st.a, st.b, st.c, st.pub)).wait();
        expect(parseExecuteReceipt(rc, wallet.target).executed.success, order).to.equal(true);
      } else {
        const rc = await (await wallet.execute(tx.payload, tx.sig, st.a, st.b, st.c, st.pub)).wait();
        expect(parseExecuteReceipt(rc, wallet.target).executed.success, order).to.equal(true);
        await (await wallet.endSession(pk, n + 1n, endS)).wait();
      }
      expect(await wallet.nonce(), order).to.equal(n + 1n);
      expect(await wallet.sessionBound(pk), order).to.equal(n + 2n);
      p = await signedPayload(st, wallet);                                                  // nonce n + 1
      await expect(wallet.execute(p.payload, p.sig, st.a, st.b, st.c, st.pub), order).to.be.revertedWithCustomError(wallet, 'SessionBounded').withArgs(pk, n + 1n);
    }
  });

  it('경합: c = n — 끝내기 먼저면 nonce n 거래가 SessionBounded, 거래 먼저면 통과(그 뒤 끝내기도 된다)', async () => {
    const st = withInput(await statement());
    for (const order of ['end-first', 'tx-first']) {
      const { wallet } = await deployStack(st);
      const pk = BigInt(st.session.address);
      const n = await wallet.nonce();
      const tx = await signedPayload(st, wallet);
      const endS = await endSig(st.session, wallet, { c: n });
      if (order === 'end-first') {
        await (await wallet.endSession(pk, n, endS)).wait();
        await expect(wallet.execute(tx.payload, tx.sig, st.a, st.b, st.c, st.pub)).to.be.revertedWithCustomError(wallet, 'SessionBounded').withArgs(pk, n);
        expect(await wallet.nonce()).to.equal(n);
      } else {
        const rc = await (await wallet.execute(tx.payload, tx.sig, st.a, st.b, st.c, st.pub)).wait();
        expect(parseExecuteReceipt(rc, wallet.target).executed.success).to.equal(true);
        await expect(wallet.endSession(pk, n, endS)).to.emit(wallet, 'SessionEnded').withArgs(pk, n);
        expect(await wallet.nonce()).to.equal(n + 1n);
      }
      expect(await wallet.sessionBound(pk), order).to.equal(n + 1n);
    }
  });

  it('endSession: 다른 세션 키는 영향이 없다 — 한 키를 끝내도 다른 키의 sessionBound 는 0 이고 그 키의 거래는 통과한다', async () => {
    const s1 = ethers.Wallet.createRandom(), s2 = ethers.Wallet.createRandom();
    const A = withInput(await statement({ session: s1 }));
    const B = withInput(await statement({ session: s2 }));
    const { wallet } = await deployStack(A);
    await (await endWith(wallet, s1, 0n)).wait();
    expect(await wallet.sessionBound(BigInt(s2.address))).to.equal(0n);
    const p = await signedPayload(B, wallet);
    const rc = await (await wallet.execute(p.payload, p.sig, B.a, B.b, B.c, B.pub)).wait();
    expect(parseExecuteReceipt(rc, wallet.target).executed.success).to.equal(true);
    // s1 의 서명은 s2 를 끝내지 못한다(다른 계정에 묶인 서명도 — 위 BadSignature 사례)
    await expect(wallet.endSession(BigInt(s2.address), 0n, await endSig(s1, wallet, { pk_i: BigInt(s2.address), c: 0n }))).to.be.revertedWithCustomError(wallet, 'BadSignature');
  });

  // ── 2026-12-23 스펙 attacks-counter-multinode §5: 안쪽 호출 실패의 까닭(익스플로러의 Logs 탭) ──────────────────────
  it('안쪽 호출: 잔액 초과 → InnerCallInsufficientBalance(nonce, 잔액, 금액) + Executed(false), InnerCallReverted 없음, nonce 오름', async () => {
    const S = withInput(await statement());   // 스위트 뒤쪽이라 공유 ST 의 maxHeight 가 지났을 수 있다
    const { wallet } = await deployStack(S);
    const bal = await ethers.provider.getBalance(wallet.target);
    const value = ethers.parseEther('1000');
    const { payload, sig } = await signedPayload(S, wallet, { value });
    const rc = await (await wallet.execute(payload, sig, S.a, S.b, S.c, S.pub)).wait();
    expect(parseExecuteReceipt(rc, wallet.target).executed.success).to.equal(false);
    expect(eventsOf(wallet, rc, 'InnerCallInsufficientBalance').map((e) => [e.args.nonceUsed, e.args.balance, e.args.value])).to.deep.equal([[0n, bal, value]]);
    expect(eventsOf(wallet, rc, 'InnerCallReverted')).to.have.length(0);
    expect(await wallet.nonce()).to.equal(1n);
  });

  it('안쪽 호출: Error(string) 으로 되돌리는 대상 → InnerCallReverted(nonce, 그 글자, 되돌림 값); 글자 없는 되돌림 → reason 빈 글자; 성공이면 두 이벤트 모두 없음', async () => {
    const S = withInput(await statement());
    const { wallet, factory } = await deployStack(S);
    const Gate = await ethers.getContractFactory('AttrGate');
    const gate = await Gate.deploy(await factory.getAddress(), await setRoot([410n]), 19n);
    // (가) AttrGate.claim — 이 성명은 mask 0 이라 "need slot0"
    let p = await signedPayload(S, wallet, { to: await gate.getAddress(), data: gate.interface.encodeFunctionData('claim') });
    let rc = await (await wallet.execute(p.payload, p.sig, S.a, S.b, S.c, S.pub)).wait();
    expect(parseExecuteReceipt(rc, wallet.target).executed.success).to.equal(false);
    let ev = eventsOf(wallet, rc, 'InnerCallReverted');
    expect(ev).to.have.length(1);
    expect(ev[0].args.nonceUsed).to.equal(0n);
    expect(ev[0].args.reason).to.equal('need slot0');
    expect(ev[0].args.returnData).to.equal('0x08c379a0' + ethers.AbiCoder.defaultAbiCoder().encode(['string'], ['need slot0']).slice(2));
    expect(eventsOf(wallet, rc, 'InnerCallInsufficientBalance')).to.have.length(0);
    // (나) receive() 만 있는 다른 계정에 data 를 실으면 글자 없이 되돌린다 → reason 빈 글자, returnData 0x
    const otherPpid = BigInt(S.input().PPID) + 1n;
    await (await factory.deploy(otherPpid)).wait();
    p = await signedPayload(S, wallet, { to: await factory.computeAddress(otherPpid), data: '0x01' });
    rc = await (await wallet.execute(p.payload, p.sig, S.a, S.b, S.c, S.pub)).wait();
    ev = eventsOf(wallet, rc, 'InnerCallReverted');
    expect(ev.map((e) => [e.args.nonceUsed, e.args.reason, e.args.returnData])).to.deep.equal([[1n, '', '0x']]);
    // (다) 성공 — 두 이벤트 모두 없음
    p = await signedPayload(S, wallet, { value: ethers.parseEther('0.01') });
    rc = await (await wallet.execute(p.payload, p.sig, S.a, S.b, S.c, S.pub)).wait();
    expect(parseExecuteReceipt(rc, wallet.target).executed.success).to.equal(true);
    expect(eventsOf(wallet, rc, 'InnerCallReverted')).to.have.length(0);
    expect(eventsOf(wallet, rc, 'InnerCallInsufficientBalance')).to.have.length(0);
    expect(await wallet.nonce()).to.equal(3n);
  });

  // 2026-12-24 고치기 F9(검토 m4): _errorText 의 글자 아닌 갈래 — Panic·사용자 정의 오류·형식이 깨진 Error(string)(오프셋·길이가 범위 밖)도 되돌리지 않고
  // Executed(false)·nonce 오름·InnerCallReverted(reason 빈 글자, returnData 는 되돌림 값 그대로). 대상은 contracts/ 에 두지 않고 시험 안에서 바이트코드로 배포한다
  /** 정한 바이트(blob)를 되돌림 값으로 내는 컨트랙트 — 런타임: CODECOPY(0, 15, len) · REVERT(0, len), 그 뒤에 blob. */
  async function deployRevertWith(blob) {
    const data = blob.slice(2), len = data.length / 2, h2 = (n) => n.toString(16).padStart(4, '0');
    const runtime = `61${h2(len)}61${h2(15)}600039` + `61${h2(len)}6000fd` + data;   // 15바이트 머리 + blob
    const rlen = runtime.length / 2;
    const init = `0x61${h2(rlen)}8061${h2(13)}6000396000f3` + runtime;   // 13바이트 머리: CODECOPY(0, 13, rlen) · RETURN(0, rlen)
    const [deployer] = await ethers.getSigners();
    const rc = await (await deployer.sendTransaction({ data: init })).wait();
    return rc.contractAddress;
  }
  it('안쪽 호출(F9 m4): Panic(0x11)·사용자 정의 오류·깨진 Error(string)(오프셋 범위 밖·길이 범위 밖) — 모두 되돌리지 않고 Executed(false)·nonce 오름·InnerCallReverted(reason 빈 글자, returnData 그대로)', async () => {
    const S = withInput(await statement());
    const { wallet } = await deployStack(S);
    const enc = (types, vals) => ethers.AbiCoder.defaultAbiCoder().encode(types, vals).slice(2);
    const cases = [
      ['Panic(0x11)', '0x4e487b71' + enc(['uint256'], [0x11n])],
      ['사용자 정의 오류', ethers.id('Nope(uint256)').slice(0, 10) + enc(['uint256'], [7n])],
      ['깨진 Error(string) — 오프셋 범위 밖', '0x08c379a0' + 'ff'.repeat(32) + '00'.repeat(32)],
      ['깨진 Error(string) — 길이 범위 밖', '0x08c379a0' + enc(['uint256', 'uint256'], [0x20n, 2n ** 255n]) + '41'.repeat(8)],
    ];
    let n = 0n;
    for (const [label, blob] of cases) {
      const target = await deployRevertWith(blob);
      // 대상이 그 값으로 되돌리는지는 아래 InnerCallReverted 의 returnData 로 본다(eth_call 로 미리 보면 hardhat-ethers 가 깨진 Error(string) 의 data 를 비운다)
      const p = await signedPayload(S, wallet, { to: target });
      const rc = await (await wallet.execute(p.payload, p.sig, S.a, S.b, S.c, S.pub)).wait();
      expect(rc.status, label).to.equal(1);
      expect(parseExecuteReceipt(rc, wallet.target).executed.success, label).to.equal(false);
      expect(eventsOf(wallet, rc, 'InnerCallReverted').map((e) => [e.args.nonceUsed, e.args.reason, e.args.returnData]), label).to.deep.equal([[n, '', blob]]);
      expect(eventsOf(wallet, rc, 'InnerCallInsufficientBalance'), label).to.have.length(0);
      n += 1n;
      expect(await wallet.nonce(), label).to.equal(n);
    }
  });

  it('endSession 뒤 그 세션 키의 execute 는 SessionBounded(pk_i, c); 같은 계정의 다른 세션 키는 계속 실행된다', async () => {
    const s1 = ethers.Wallet.createRandom(), s2 = ethers.Wallet.createRandom();
    const A = withInput(await statement({ session: s1 }));
    const B = withInput(await statement({ session: s2 }));
    const { wallet } = await deployStack(A);
    let p = await signedPayload(A, wallet);
    await (await wallet.execute(p.payload, p.sig, A.a, A.b, A.c, A.pub)).wait();   // nonce 0 → 1
    const pk1 = BigInt(s1.address);
    await (await wallet.endSession(pk1, 1n, await endSig(s1, wallet, { c: 1n }))).wait();   // c = 1
    p = await signedPayload(A, wallet);
    await expect(wallet.execute(p.payload, p.sig, A.a, A.b, A.c, A.pub)).to.be.revertedWithCustomError(wallet, 'SessionBounded').withArgs(pk1, 1n);
    p = await signedPayload(B, wallet);
    await (await wallet.execute(p.payload, p.sig, B.a, B.b, B.c, B.pub)).wait();   // 다른 세션 키 — nonce 1 → 2
    expect(await wallet.nonce()).to.equal(2n);
    // nonce 가 c 를 지나 더 올라가도 끝난 세션은 다시 살아나지 않는다
    p = await signedPayload(A, wallet);
    await expect(wallet.execute(p.payload, p.sig, A.a, A.b, A.c, A.pub)).to.be.revertedWithCustomError(wallet, 'SessionBounded').withArgs(pk1, 1n);
  });

  it('endSession: 이 계정에서 거래한 적 없는 세션 키(로그인만 한 세션)도 끝낼 수 있다 — 증명은 요구하지 않는다', async () => {
    const st = withInput(await statement());   // 스위트 뒤쪽이라 공유 ST 의 maxHeight 가 지났을 수 있어 새 성명을 쓴다
    const { wallet } = await deployStack(st);
    const fresh = ethers.Wallet.createRandom();
    const pk = BigInt(fresh.address);
    await expect(wallet.endSession(pk, 0n, await endSig(fresh, wallet, { c: 0n }))).to.emit(wallet, 'SessionEnded').withArgs(pk, 0n);
    expect(await wallet.sessionBound(pk)).to.equal(1n);
    expect(await wallet.sessionBound(BigInt(st.session.address))).to.equal(0n, '다른 세션의 칸은 그대로');
    const p = await signedPayload(st, wallet);
    await (await wallet.execute(p.payload, p.sig, st.a, st.b, st.c, st.pub)).wait();
  });

  it('옛 상한 경로는 없다 — setSessionBound·effectiveSessionBound·CounterMismatch·StaleRevocationRoot', async () => {
    const { wallet } = await deployStack(ST);
    const names = wallet.interface.fragments.map((f) => f.name);
    for (const n of ['setSessionBound', 'effectiveSessionBound', 'SessionBound', 'CounterMismatch', 'StaleRevocationRoot', 'BoundNotLowered', 'OnlySelf']) expect(names, n).to.not.include(n);
  });

  it('rootWindow 는 팩토리 생성자 인자 그대로 팩토리·지갑에 박힌다', async () => {
    const { wallet, factory } = await deployStack(ST, { rootWindow: 7n });
    expect(await factory.rootWindow()).to.equal(7n);
    expect(await wallet.rootWindow()).to.equal(7n);
  });
});
