// Mode3Mirror — 응용 체인에서 등록부 체인의 캐노니컬 Mode3Log 를 거울처럼 비추는 컨트랙트(V10 설계 §2·§3·§5; 2026-12-07 스펙 no-rcl §5: 폐기 root·세션 상한을 뺐다, 도메인 V5).
// hardhat 인프로세스 체인(contract 그룹). 신뢰 근거는 IdP(cia) 서명뿐 — 제출자는 아무나.
import { expect } from 'chai';
import hre from 'hardhat';
import { createRegistryTree } from '../lib/mode3_registry.js';
import { signPublicationV3, entryHashes, rootToBytes32 } from '../lib/mode3_log.js';
const { ethers } = hre;
const b32 = (n) => ethers.zeroPadValue(ethers.toBeHex(n), 32);
describe('Mode3Mirror', () => {
  let log, mirror, cia, relayer, stranger, emptyReg, canon;
  beforeEach(async () => {
    [, cia, relayer, stranger] = await ethers.getSigners();
    emptyReg = rootToBytes32((await createRegistryTree()).root());
    log = await (await ethers.getContractFactory('Mode3Log')).deploy(cia.address, emptyReg);
    canon = { canonicalChainId: (await ethers.provider.getNetwork()).chainId, canonicalLogAddress: await log.getAddress() };
    mirror = await (await ethers.getContractFactory('Mode3Mirror')).deploy(cia.address, canon.canonicalChainId, canon.canonicalLogAddress, emptyReg);
  });
  it('캐노니컬에 올린 서명을 그대로 거울에 올리면 같은 root·epoch 가 적힌다(제출자는 아무나); 다이제스트가 캐노니컬과 같다', async () => {
    const p = { regRoot: b32(8n), epoch: 1n, slotIdx: [7], slotLeaves: [b32(70n)] };
    const sig = await signPublicationV3(cia, { ...canon, ...p });
    await log.publish(p.regRoot, p.epoch, p.slotIdx, p.slotLeaves, sig);
    const h = entryHashes(p);
    await expect(mirror.connect(relayer).publish(p.regRoot, p.epoch, h.hIdx, h.hSlots, sig)).to.emit(mirror, 'Mirrored').withArgs(1n, p.regRoot);
    expect(await mirror.regRoot()).to.equal(p.regRoot); expect(await mirror.epoch()).to.equal(1n);
    expect(await mirror.lastPublishedBlock()).to.equal(BigInt(await ethers.provider.getBlockNumber()));
    expect(await mirror.digestFor(p.regRoot, p.epoch, h.hIdx, h.hSlots)).to.equal(await log.digestFor(p.regRoot, p.epoch, p.slotIdx, p.slotLeaves));
    expect(await mirror.DOMAIN()).to.equal(ethers.keccak256(ethers.toUtf8Bytes('MODE3_LOG_V5')));
    expect(await mirror.regSupersededAt(emptyReg)).to.equal(BigInt(await ethers.provider.getBlockNumber()));
    expect(await mirror.isAcceptableRegRoot(emptyReg, 5)).to.equal(true);
    for (const name of ['revRoot', 'isAcceptableRevRoot', 'sessionBoundOf']) expect(mirror.interface.getFunction(name), name).to.equal(null);
  });
  it('epoch 미증가·남의 서명·다른 캐노니컬(주소)의 서명·서명 뒤 바꾼 해시는 거절', async () => {
    const p = { regRoot: b32(2n), epoch: 1n, slotIdx: [], slotLeaves: [] };
    const h = entryHashes(p);
    await expect(mirror.publish(p.regRoot, 0n, h.hIdx, h.hSlots, await signPublicationV3(cia, { ...canon, ...p, epoch: 0n }))).to.be.revertedWithCustomError(mirror, 'EpochNotIncreasing');
    await expect(mirror.publish(p.regRoot, 1n, h.hIdx, h.hSlots, await signPublicationV3(stranger, { ...canon, ...p }))).to.be.revertedWithCustomError(mirror, 'BadSignature');
    await expect(mirror.publish(p.regRoot, 1n, h.hIdx, h.hSlots, await signPublicationV3(cia, { ...canon, canonicalLogAddress: stranger.address, ...p }))).to.be.revertedWithCustomError(mirror, 'BadSignature');
    const sig = await signPublicationV3(cia, { ...canon, ...p });
    await expect(mirror.publish(p.regRoot, 1n, h.hIdx, b32(1n), sig)).to.be.revertedWithCustomError(mirror, 'BadSignature');
    await expect(mirror.publish(b32(3n), 1n, h.hIdx, h.hSlots, sig)).to.be.revertedWithCustomError(mirror, 'BadSignature');
  });
  it('옛 도메인 V4 로 서명한 게시는 BadSignature', async () => {
    const h = entryHashes({ slotIdx: [], slotLeaves: [] });
    const abi = ethers.AbiCoder.defaultAbiCoder(), V4 = ethers.keccak256(ethers.toUtf8Bytes('MODE3_LOG_V4'));
    const empty = ethers.keccak256('0x');
    // 옛 V4: (DOMAIN, chainid, log, revRoot, regRoot, epoch, hLeaves, hIdx, hSlots, hBoundKeys, hBoundValues)
    const oldShape = ethers.keccak256(abi.encode(['bytes32', 'uint256', 'address', 'bytes32', 'bytes32', 'uint64', 'bytes32', 'bytes32', 'bytes32', 'bytes32', 'bytes32'],
      [V4, canon.canonicalChainId, canon.canonicalLogAddress, ethers.ZeroHash, b32(2n), 1n, empty, h.hIdx, h.hSlots, empty, empty]));
    const newShapeOldDomain = ethers.keccak256(abi.encode(['bytes32', 'uint256', 'address', 'bytes32', 'uint64', 'bytes32', 'bytes32'],
      [V4, canon.canonicalChainId, canon.canonicalLogAddress, b32(2n), 1n, h.hIdx, h.hSlots]));
    for (const d of [oldShape, newShapeOldDomain]) {
      await expect(mirror.publish(b32(2n), 1n, h.hIdx, h.hSlots, await cia.signMessage(ethers.getBytes(d)))).to.be.revertedWithCustomError(mirror, 'BadSignature');
    }
  });
  it('건너뛴 epoch 도 받는다(거울은 뒤처질 수 있다)', async () => {
    const p = { regRoot: b32(2n), epoch: 5n, slotIdx: [], slotLeaves: [] };
    const h = entryHashes(p);
    await mirror.publish(p.regRoot, 5n, h.hIdx, h.hSlots, await signPublicationV3(cia, { ...canon, ...p }));
    expect(await mirror.epoch()).to.equal(5n);
  });
  it('하트비트(같은 root 재중계)는 이력을 건드리지 않고 lastPublishedBlock 만 바뀐다', async () => {
    const p = { regRoot: emptyReg, epoch: 1n, slotIdx: [], slotLeaves: [] };
    const h = entryHashes(p);
    await ethers.provider.send('hardhat_mine', ['0x3']);
    await expect(mirror.publish(p.regRoot, 1n, h.hIdx, h.hSlots, await signPublicationV3(cia, { ...canon, ...p }))).to.emit(mirror, 'Mirrored').withArgs(1n, emptyReg);
    expect(await mirror.regSupersededAt(emptyReg)).to.equal(0n);
    expect(await mirror.lastPublishedBlock()).to.equal(BigInt(await ethers.provider.getBlockNumber()));
  });
});
