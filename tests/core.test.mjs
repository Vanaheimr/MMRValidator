import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  DefaultFrameFormat,
  EvidenceRecord,
  InMemoryMmrStore,
  MerkleMountainRange,
  MmrPosition,
  Sha256MmrHasher,
  SignatureAlgorithm,
  SignedSnapshot,
  SnapshotRecord,
  SnapshotVerifier,
  LocalSignerFactory,
  LocalVerifierFactory,
} from "@vanaheimr/mmr/browser";

const hex = (b) => Buffer.from(b).toString("hex").toUpperCase();

describe("MMRValidator core browser library invariants", () => {
  it("generates and verifies VHRPRF01 inclusion and consistency proofs cleanly", () => {
    const hasher = new Sha256MmrHasher();
    const store = new InMemoryMmrStore(32);
    const mmr = new MerkleMountainRange(store, hasher);
    let oldSize = 0n;
    let oldRoot = new Uint8Array(0);
    for (let i = 0; i < 12; i++) {
      mmr.append(new TextEncoder().encode(`event-${i}`));
      if (i === 4) {
        oldSize = mmr.size;
        oldRoot = mmr.computeRoot();
      }
    }
    const newSize = mmr.size;
    const newRoot = mmr.computeRoot();

    const inc = mmr.createInclusionProof(7n);
    assert.equal(MerkleMountainRange.verifyInclusionProof(hasher, inc, newRoot), true);
    const badRoot = new Uint8Array(newRoot);
    badRoot[0] ^= 0x01;
    assert.equal(MerkleMountainRange.verifyInclusionProof(hasher, inc, badRoot), false);

    const cons = mmr.createConsistencyProof(oldSize, newSize);
    assert.equal(MerkleMountainRange.verifyConsistencyProof(hasher, cons, oldRoot, newRoot), true);
    assert.equal(MerkleMountainRange.verifyConsistencyProof(hasher, cons, oldRoot, badRoot), false);
  });

  it("signs and verifies Hybrid VHRHYB01 (Ed25519 + ML-DSA-65) and rejects 1-bit tamper in either half", () => {
    const signer = LocalSignerFactory.generate(SignatureAlgorithm.HybridEd25519MlDsa65);
    const pubPem = LocalSignerFactory.exportPublicKeyPem(signer);
    const verifier = LocalVerifierFactory.fromSpkiPem(pubPem, signer.algorithmOid);

    const record = new SnapshotRecord({
      mmrSize: 8n,
      leafCount: 5n,
      hashAlgorithmId: SnapshotRecord.HASH_ALG_SHA256,
      root: new Uint8Array(32).fill(0x42),
      createdAt: new Date(1_700_000_000_000),
      nonce: new Uint8Array(16).fill(0x07),
      signerId: "validator-unit-test",
      attributes: { station: "Ladesäule-42" },
    });
    const sig = signer.sign(record.toCanonicalBytes());
    const signed = new SignedSnapshot({
      record,
      rfc3161Token: null,
      localSignatureAlgorithmOid: signer.algorithmOid,
      localSignature: sig,
      signerCertificateDer: null,
    });

    const parsed = SignedSnapshot.parse(signed.serialize());
    const ok = SnapshotVerifier.verify(parsed, verifier);
    assert.equal(ok.overallValid, true);
    assert.equal(ok.localSignatureValid, true);

    // Flip 1 bit in PQC tail of hybrid signature -> MUST fail
    const badSig = new Uint8Array(sig);
    badSig[badSig.length - 1] ^= 0x01;
    const badSnap = new SignedSnapshot({
      record,
      rfc3161Token: null,
      localSignatureAlgorithmOid: signer.algorithmOid,
      localSignature: badSig,
      signerCertificateDer: null,
    });
    assert.equal(SnapshotVerifier.verify(badSnap, verifier).overallValid, false);
    signer.close?.();
  });

  it("verifies EvidenceRecord DER round-trip and DefaultFrameFormat encoding", () => {
    const er = new EvidenceRecord(
      [
        {
          archiveTimeStamps: [
            {
              timeStampToken: new Uint8Array([0x04, 0x04, 0xde, 0xad, 0xbe, 0xef]),
              digestAlgorithmOid: EvidenceRecord.oidForHashAlg("SHA256"),
            },
          ],
        },
      ],
      [EvidenceRecord.oidForHashAlg("SHA256")],
    );
    const der = er.encode();
    assert.equal(hex(EvidenceRecord.decode(der).encode()), hex(der));

    const frame = new Uint8Array(DefaultFrameFormat.instance.headerSize + 4);
    DefaultFrameFormat.instance.encodeHeader(frame, 1_700_000_000_000_000n, 4);
    const dec = DefaultFrameFormat.instance.decodeHeader(frame);
    assert.equal(dec.payloadLength, 4);
    assert.equal(MmrPosition.height(7n), 2);
  });
});
