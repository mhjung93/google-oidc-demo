// Mode3Log — 등록부 root 게시(V9, 설계 2026-10-01 §4; 2026-12-07 스펙 no-rcl §5: 폐기 root·세션 상한을 뺐다, 도메인 V5). hardhat 인프로세스 체인(contract 그룹).
import { expect } from 'chai';
import assert from 'node:assert';
import hre from 'hardhat';
import { createRegistryTree } from '../lib/mode3_registry.js';
import { signPublicationV3, publicationDigestV3, entryHashes, rootToBytes32, signReceipt, receiptDigest } from '../lib/mode3_log.js';

const { ethers } = hre;
const b32 = (n) => ethers.zeroPadValue(ethers.toBeHex(n), 32);

describe('Mode3Log', () => {
  let log, cia, relayer, stranger, emptyReg;
  const canon = async () => ({ canonicalChainId: (await ethers.provider.getNetwork()).chainId, canonicalLogAddress: await log.getAddress() });
  const sign = async (wallet, p) => signPublicationV3(wallet, { ...(await canon()), ...p });
  beforeEach(async () => {
    [, cia, relayer, stranger] = await ethers.getSigners();
    emptyReg = rootToBytes32((await createRegistryTree()).root());
    log = await (await ethers.getContractFactory('Mode3Log')).deploy(cia.address, emptyReg);
  });

  it('초기 상태: 빈 등록부 root, epoch 0, lastPublishedBlock = 배포 블록; 폐기 root·세션 상한 함수는 없다', async () => {
    expect(await log.regRoot()).to.equal(emptyReg);
    expect(await log.epoch()).to.equal(0n);
    expect(await log.lastPublishedBlock()).to.equal(BigInt(await ethers.provider.getBlockNumber()));
    for (const name of ['revRoot', 'isAcceptableRevRoot', 'revSupersededAt', 'sessionBoundOf']) expect(log.interface.getFunction(name), name).to.equal(null);
    for (const name of ['Revoked', 'SessionBoundPublished']) expect(log.interface.getEvent(name), name).to.equal(null);
  });
  it('게시: 등록부 root 갱신, Published 1건 + SlotUpdated n건, 제출자는 아무나', async () => {
    const p = { regRoot: b32(8n), epoch: 1n, slotIdx: [7, 9], slotLeaves: [b32(70n), b32(90n)] };
    const sig = await sign(cia, p);
    const tx = log.connect(relayer).publish(p.regRoot, p.epoch, p.slotIdx, p.slotLeaves, sig);
    await expect(tx).to.emit(log, 'Published').withArgs(1n, p.regRoot);
    await expect(tx).to.emit(log, 'SlotUpdated').withArgs(1n, 7, b32(70n));
    await expect(tx).to.emit(log, 'SlotUpdated').withArgs(1n, 9, b32(90n));
    expect(await log.regRoot()).to.equal(p.regRoot); expect(await log.epoch()).to.equal(1n);
    expect(await log.lastPublishedBlock()).to.equal(BigInt(await ethers.provider.getBlockNumber()));
  });
  it('하트비트: 슬롯 없이 같은 root 를 새 epoch 로 재게시하면 lastPublishedBlock 만 바뀐다(Published 는 난다)', async () => {
    await ethers.provider.send('hardhat_mine', ['0x5']);
    const p = { regRoot: emptyReg, epoch: 1n, slotIdx: [], slotLeaves: [] };
    await expect(log.publish(p.regRoot, p.epoch, [], [], await sign(cia, p))).to.emit(log, 'Published').withArgs(1n, emptyReg);
    expect(await log.lastPublishedBlock()).to.equal(BigInt(await ethers.provider.getBlockNumber()));
    expect(await log.regRoot()).to.equal(emptyReg);
  });
  it('IdP 가 아닌 서명·epoch 미증가·길이 불일치·서명과 다른 인자는 거절', async () => {
    const p = { regRoot: b32(2n), epoch: 1n, slotIdx: [1], slotLeaves: [b32(5n)] };
    await expect(log.publish(p.regRoot, 1n, [1], [b32(5n)], await sign(stranger, p))).to.be.revertedWithCustomError(log, 'BadSignature');
    await expect(log.publish(p.regRoot, 0n, [1], [b32(5n)], await sign(cia, { ...p, epoch: 0n }))).to.be.revertedWithCustomError(log, 'EpochNotIncreasing');
    await expect(log.publish(p.regRoot, 1n, [1, 2], [b32(5n)], await sign(cia, p))).to.be.revertedWithCustomError(log, 'LengthMismatch');
    const sig = await sign(cia, p);
    await expect(log.publish(b32(3n), 1n, [1], [b32(5n)], sig)).to.be.revertedWithCustomError(log, 'BadSignature');
    await expect(log.publish(p.regRoot, 2n, [1], [b32(5n)], sig)).to.be.revertedWithCustomError(log, 'BadSignature');
    await expect(log.publish(p.regRoot, 1n, [2], [b32(5n)], sig)).to.be.revertedWithCustomError(log, 'BadSignature');
    await expect(log.publish(p.regRoot, 1n, [1], [b32(6n)], sig)).to.be.revertedWithCustomError(log, 'BadSignature');
  });
  it('다른 로그의 게시를 재생하면 거절 (digest 가 주소를 덮는다)', async () => {
    const other = await (await ethers.getContractFactory('Mode3Log')).deploy(cia.address, emptyReg);
    const p = { regRoot: b32(2n), epoch: 1n, slotIdx: [], slotLeaves: [] };
    const sig = await sign(cia, p);
    await log.publish(p.regRoot, 1n, [], [], sig);
    await expect(other.publish(p.regRoot, 1n, [], [], sig)).to.be.revertedWithCustomError(other, 'BadSignature');
  });
  it('digestFor 가 JS publicationDigestV3 와 같다 (chainid·주소를 덮는다, 도메인 MODE3_LOG_V5)', async () => {
    const p = { regRoot: b32(8n), epoch: 3n, slotIdx: [4], slotLeaves: [b32(44n)] };
    expect(await log.digestFor(p.regRoot, p.epoch, p.slotIdx, p.slotLeaves)).to.equal(publicationDigestV3({ ...(await canon()), ...p }));
    expect(await log.DOMAIN()).to.equal(ethers.keccak256(ethers.toUtf8Bytes('MODE3_LOG_V5')));
  });
  it('없어진 게시 인자(revRoot·revLeaves·boundKeys·boundValues)를 넘기면 publicationDigestV3·signPublicationV3·entryHashes 가 던진다(조용히 버리지 않는다)', async () => {
    const p = { ...(await canon()), regRoot: b32(8n), epoch: 3n, slotIdx: [4], slotLeaves: [b32(44n)] };
    for (const k of ['revRoot', 'revLeaves', 'boundKeys', 'boundValues']) {
      assert.throws(() => publicationDigestV3({ ...p, [k]: [] }), new RegExp(`publicationDigestV3: ${k} 는 없어졌다`));
      assert.throws(() => signPublicationV3(cia, { ...p, [k]: [] }), new RegExp(`signPublicationV3: ${k} 는 없어졌다`));   // 서명 전에 곧바로 던진다
      assert.throws(() => entryHashes({ slotIdx: [], slotLeaves: [], [k]: [] }), new RegExp(`entryHashes: ${k} 는 없어졌다`));
    }
  });
  it('옛 도메인 V4 로 서명한 게시는 BadSignature(옛 다이제스트 모양도, 새 모양에 V4 도메인만 넣은 것도)', async () => {
    const { canonicalChainId, canonicalLogAddress } = await canon();
    const abi = ethers.AbiCoder.defaultAbiCoder(), V4 = ethers.keccak256(ethers.toUtf8Bytes('MODE3_LOG_V4'));
    const empty = ethers.keccak256('0x'), hIdx = ethers.keccak256(ethers.solidityPacked(['uint256'], [7])), hSlots = ethers.keccak256(ethers.solidityPacked(['bytes32'], [b32(70n)]));
    // 옛 V4: (DOMAIN, chainid, log, revRoot, regRoot, epoch, hLeaves, hIdx, hSlots, hBoundKeys, hBoundValues)
    const oldShape = ethers.keccak256(abi.encode(['bytes32', 'uint256', 'address', 'bytes32', 'bytes32', 'uint64', 'bytes32', 'bytes32', 'bytes32', 'bytes32', 'bytes32'],
      [V4, canonicalChainId, canonicalLogAddress, ethers.ZeroHash, b32(8n), 1n, empty, hIdx, hSlots, empty, empty]));
    const newShapeOldDomain = ethers.keccak256(abi.encode(['bytes32', 'uint256', 'address', 'bytes32', 'uint64', 'bytes32', 'bytes32'],
      [V4, canonicalChainId, canonicalLogAddress, b32(8n), 1n, hIdx, hSlots]));
    for (const d of [oldShape, newShapeOldDomain]) {
      await expect(log.publish(b32(8n), 1n, [7], [b32(70n)], await cia.signMessage(ethers.getBytes(d)))).to.be.revertedWithCustomError(log, 'BadSignature');
    }
    await expect(log.publish(b32(8n), 1n, [7], [b32(70n)], await sign(cia, { regRoot: b32(8n), epoch: 1n, slotIdx: [7], slotLeaves: [b32(70n)] }))).to.not.be.reverted;
  });

  // 접수증 대기열 (V10 §4): IdP(cia)가 서명한 폐기 접수증을 누구나 올릴 수 있고, 다음 publish 는 그 슬롯을
  // 0 으로 실어야 통과한다. 통과하면 슬롯은 영구 은퇴돼 다시는 0 이 아닌 값을 받지 않는다.
  const receipt = async (wallet, slot, epochAtRequest, requestedAt) => signReceipt(wallet, { ...(await canon()), slot, epochAtRequest, requestedAt });
  it('접수증: IdP 서명만 받고 pendingSlots 에 적는다, 중복은 무해', async () => {
    const sig = await receipt(cia, 7, 0n, 1000n);
    await expect(log.connect(stranger).requestRevocation(7, 0n, 1000n, sig)).to.emit(log, 'RevocationRequested').withArgs(7, 0n);
    expect(await log.pendingSlots()).to.deep.equal([7n]);
    await log.requestRevocation(7, 0n, 1000n, sig);   // 두 번째는 no-op
    expect(await log.pendingSlots()).to.deep.equal([7n]);
    await expect(log.requestRevocation(8, 0n, 1000n, await receipt(stranger, 8, 0n, 1000n))).to.be.revertedWithCustomError(log, 'BadSignature');
    expect(await log.receiptDigestFor(7, 0n, 1000n)).to.equal(receiptDigest({ ...(await canon()), slot: 7, epochAtRequest: 0n, requestedAt: 1000n }));
  });
  it('강제: pending 슬롯이 0 으로 실리지 않은 publish 는 거절, 실리면 통과하고 슬롯은 은퇴', async () => {
    await log.requestRevocation(7, 0n, 1000n, await receipt(cia, 7, 0n, 1000n));
    const bad = { regRoot: b32(2n), epoch: 1n, slotIdx: [], slotLeaves: [] };
    await expect(log.publish(bad.regRoot, 1n, [], [], await sign(cia, bad))).to.be.revertedWithCustomError(log, 'PendingRevocationNotApplied').withArgs(7);
    const bad2 = { ...bad, slotIdx: [7], slotLeaves: [b32(5n)] };   // 0 이 아닌 값으로는 안 된다
    await expect(log.publish(bad2.regRoot, 1n, [7], [b32(5n)], await sign(cia, bad2))).to.be.revertedWithCustomError(log, 'PendingRevocationNotApplied').withArgs(7);
    const ok = { ...bad, slotIdx: [7], slotLeaves: [b32(0n)] };
    await expect(log.publish(ok.regRoot, 1n, [7], [b32(0n)], await sign(cia, ok))).to.emit(log, 'SlotRetired').withArgs(7, 1n);
    expect(await log.pendingSlots()).to.deep.equal([]);
    expect(await log.isRetired(7)).to.equal(true);
    const reuse = { ...bad, epoch: 2n, slotIdx: [7], slotLeaves: [b32(9n)] };
    await expect(log.publish(reuse.regRoot, 2n, [7], [b32(9n)], await sign(cia, reuse))).to.be.revertedWithCustomError(log, 'SlotIsRetired').withArgs(7);
    const zeroAgain = { ...bad, epoch: 2n, slotIdx: [7], slotLeaves: [b32(0n)] };   // 0 으로 다시 쓰는 건 허용(멱등)
    await log.publish(zeroAgain.regRoot, 2n, [7], [b32(0n)], await sign(cia, zeroAgain));
  });
  it('강제: pending 슬롯이 slotIdx 에 여러 번 실리면 전부 0 이어야 한다(중복 항목으로 우회 불가, 2026-10-02 수정)', async () => {
    await log.requestRevocation(7, 0n, 1000n, await receipt(cia, 7, 0n, 1000n));
    const decoy = { regRoot: b32(2n), epoch: 1n, slotIdx: [7, 7], slotLeaves: [b32(0n), b32(42n)] };   // 0 짜리를 먼저 넣고 진짜 값을 뒤에 넣는 미끼
    await expect(log.publish(decoy.regRoot, 1n, [7, 7], [b32(0n), b32(42n)], await sign(cia, decoy))).to.be.revertedWithCustomError(log, 'PendingRevocationNotApplied').withArgs(7);
    const dup = { ...decoy, slotLeaves: [b32(0n), b32(0n)] };   // 중복이라도 전부 0 이면 통과(멱등)
    await expect(log.publish(dup.regRoot, 1n, [7, 7], [b32(0n), b32(0n)], await sign(cia, dup))).to.emit(log, 'SlotRetired').withArgs(7, 1n);
    expect(await log.isRetired(7)).to.equal(true);
  });
  it('은퇴된 슬롯에 대한 접수증은 no-op', async () => {
    await log.requestRevocation(7, 0n, 1000n, await receipt(cia, 7, 0n, 1000n));
    const ok = { regRoot: b32(2n), epoch: 1n, slotIdx: [7], slotLeaves: [b32(0n)] };
    await log.publish(ok.regRoot, 1n, [7], [b32(0n)], await sign(cia, ok));
    expect(await log.isRetired(7)).to.equal(true);
    await expect(log.requestRevocation(7, 1n, 2000n, await receipt(cia, 7, 1n, 2000n))).to.not.emit(log, 'RevocationRequested');
    expect(await log.pendingSlots()).to.deep.equal([]);
  });

  // ── 2026-10-25 root 유효 창 §2.1: 등록부 root 이력 ──
  const P = (over) => ({ regRoot: emptyReg, slotIdx: [], slotLeaves: [], ...over });
  const pub = async (p) => log.publish(p.regRoot, p.epoch, p.slotIdx, p.slotLeaves, await sign(cia, p));

  it('root 이력: 대체된 root 는 대체 블록을 기억하고 isAcceptableRegRoot(root, G) 가 G 블록 동안 참, 최신 root 는 늘 참, 모르는 root 는 거짓', async () => {
    await (await pub(P({ regRoot: b32(7n), epoch: 1n }))).wait();
    const h = BigInt(await ethers.provider.getBlockNumber());
    expect(await log.regSupersededAt(emptyReg)).to.equal(h);
    expect(await log.regSupersededAt(b32(7n))).to.equal(0n);                 // 최신은 0
    expect(await log.isAcceptableRegRoot(b32(7n), 0)).to.equal(true);
    expect(await log.isAcceptableRegRoot(emptyReg, 3)).to.equal(true);        // 같은 블록
    await ethers.provider.send('hardhat_mine', ['0x3']);                      // h + 3 == 경계 — 포함
    expect(await log.isAcceptableRegRoot(emptyReg, 3)).to.equal(true);
    await ethers.provider.send('hardhat_mine', ['0x1']);                      // h + 4 — 창 밖
    expect(await log.isAcceptableRegRoot(emptyReg, 3)).to.equal(false);
    expect(await log.isAcceptableRegRoot(emptyReg, 0)).to.equal(false);
    expect(await log.isAcceptableRegRoot(b32(999n), 1000)).to.equal(false);
  });
  it('하트비트(같은 root 재게시)는 이력을 건드리지 않는다 — 현재 root 의 supersededAt 은 0 그대로, lastPublishedBlock 만 바뀐다', async () => {
    await (await pub(P({ epoch: 1n }))).wait();
    await ethers.provider.send('hardhat_mine', ['0x2']);
    await (await pub(P({ epoch: 2n }))).wait();
    expect(await log.regSupersededAt(emptyReg)).to.equal(0n);
    expect(await log.isAcceptableRegRoot(emptyReg, 0)).to.equal(true);
    expect(await log.lastPublishedBlock()).to.equal(BigInt(await ethers.provider.getBlockNumber()));
  });
  it('링 버퍼: 옛 root 는 최근 ROOT_HISTORY(16)개만 — 17번째 대체에서 가장 오래된 root 가 밀려나 창 안이라도 거절', async () => {
    expect(await log.ROOT_HISTORY()).to.equal(16n);
    for (let i = 1n; i <= 17n; i++) await (await pub(P({ regRoot: b32(i), epoch: i }))).wait();
    // 대체된 순서: emptyReg, 1, 2, …, 16 (17 은 최신). 17개 중 가장 오래된 emptyReg 가 밀려났다.
    expect(await log.regSupersededAt(emptyReg)).to.equal(0n);
    expect(await log.isAcceptableRegRoot(emptyReg, 1000)).to.equal(false);
    expect(await log.isAcceptableRegRoot(b32(1n), 1000)).to.equal(true);
    expect(await log.isAcceptableRegRoot(b32(16n), 1000)).to.equal(true);
    expect(await log.isAcceptableRegRoot(b32(17n), 0)).to.equal(true);
  });
});
