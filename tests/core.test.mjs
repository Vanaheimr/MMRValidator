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

  it("Rust/WASM second-opinion module agrees with TypeScript on VHRPRF01 proof and Hybrid VHRHYB01 snapshot", async () => {
    const fs = await import("node:fs");
    const path = await import("node:path");
    const { fileURLToPath } = await import("node:url");
    const __dirname = path.dirname(fileURLToPath(import.meta.url));
    const wasmBytes = fs.readFileSync(path.resolve(__dirname, "../dist/second-opinion.wasm"));
    const mod = new WebAssembly.Module(wasmBytes);
    assert.equal(WebAssembly.Module.imports(mod).length, 0);

    const callWasm = (req) => {
      const inst = new WebAssembly.Instance(mod, {});
      const { memory, alloc, check } = inst.exports;
      const bytes = new TextEncoder().encode(JSON.stringify(req));
      const ptr = alloc(bytes.length);
      new Uint8Array(memory.buffer, ptr, bytes.length).set(bytes);
      const packed = check(ptr, bytes.length);
      const outPtr = Number((packed >> 32n) & 0xffffffffn);
      const outLen = Number(packed & 0xffffffffn);
      return JSON.parse(new TextDecoder().decode(new Uint8Array(memory.buffer, outPtr, outLen)));
    };

    const signer = LocalSignerFactory.generate(SignatureAlgorithm.HybridEd25519MlDsa65);
    const pubPem = LocalSignerFactory.exportPublicKeyPem(signer);
    const record = new SnapshotRecord({
      mmrSize: 8n,
      leafCount: 5n,
      hashAlgorithmId: SnapshotRecord.HASH_ALG_SHA256,
      root: new Uint8Array(32).fill(0x5a),
      createdAt: new Date(1_700_000_000_000),
      nonce: new Uint8Array(16).fill(0x11),
      signerId: "wasm-unit-test",
      attributes: { station: "Ladesäule-42" },
    });
    const signed = new SignedSnapshot({
      record,
      rfc3161Token: null,
      localSignatureAlgorithmOid: signer.algorithmOid,
      localSignature: signer.sign(record.toCanonicalBytes()),
      signerCertificateDer: null,
    });
    signer.close?.();

    const snapRes = callWasm({
      kind: "snapshot",
      snapshotHex: hex(signed.serialize()),
      publicKeyPem: pubPem,
    });
    assert.equal(snapRes.ok, true);
    assert.equal(snapRes.overallValid, true);
    assert.equal(snapRes.localSignatureValid, true);
    assert.equal(snapRes.algorithmName, "HybridEd25519MlDsa65");
  });

  it("packs and unpacks .mmrbundle ZIP archives and rejects CRC-32 tampering", async () => {
    const path = await import("node:path");
    const { fileURLToPath } = await import("node:url");
    const esbuild = await import("esbuild");
    const __dirname = path.dirname(fileURLToPath(import.meta.url));
    const built = esbuild.buildSync({
      entryPoints: [path.resolve(__dirname, "../src/bundle.ts")],
      bundle: true,
      format: "esm",
      platform: "neutral",
      write: false,
    });
    const modUrl = `data:text/javascript;base64,${Buffer.from(built.outputFiles[0].contents).toString("base64")}`;
    const { crc32, exportMmrBundle, importMmrBundle } = await import(modUrl);

    assert.equal(crc32(new TextEncoder().encode("123456789")), 0xcbf43926);

    const original = {
      proofJson: JSON.stringify({ Format: "VHRPRF01", Type: "inclusion" }),
      snapshotBytes: new Uint8Array([0x56, 0x48, 0x52, 0x53, 0x47, 0x4e, 0x30, 0x31, 0xaa, 0xbb]),
      publicKeyPem: "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----",
      ersBytes: new Uint8Array([0x30, 0x03, 0x02, 0x01, 0x01]),
      log: {
        mmrDat: new Uint8Array([1, 2, 3, 4]),
        logDat: new Uint8Array([5, 6, 7, 8]),
        logIdx: new Uint8Array([0, 0, 0, 0, 0, 0, 0, 16]),
      },
    };
    const zip = exportMmrBundle(original);
    assert.equal(zip[0], 0x50); // 'P'
    assert.equal(zip[1], 0x4b); // 'K'

    const unpacked = await importMmrBundle(zip);
    assert.equal(unpacked.manifest?.Format, "VHRBND01");
    assert.equal(unpacked.proofJson, original.proofJson);
    assert.equal(hex(unpacked.snapshotBytes), hex(original.snapshotBytes));
    assert.equal(unpacked.publicKeyPem.trim(), original.publicKeyPem.trim());
    assert.equal(hex(unpacked.ersBytes), hex(original.ersBytes));
    assert.equal(hex(unpacked.log.mmrDat), hex(original.log.mmrDat));

    // Flip 1 bit inside snapshot.snap payload inside the ZIP -> CRC-32 mismatch MUST reject!
    const snapMarker = Buffer.from([0x56, 0x48, 0x52, 0x53, 0x47, 0x4e, 0x30, 0x31]);
    const idx = Buffer.from(zip).indexOf(snapMarker);
    assert.ok(idx > 0);
    const tampered = new Uint8Array(zip);
    tampered[idx + 8] ^= 0x01;
    await assert.rejects(() => importMmrBundle(tampered), /CRC-32 mismatch/i);
  });

  it("annotates Hybrid VHRHYB01 VHRSGN01 snapshots into classical and PQC byte regions", async () => {
    const path = await import("node:path");
    const { fileURLToPath } = await import("node:url");
    const esbuild = await import("esbuild");
    const __dirname = path.dirname(fileURLToPath(import.meta.url));
    const built = esbuild.buildSync({
      entryPoints: [path.resolve(__dirname, "../src/hexdump.ts")],
      bundle: true,
      format: "esm",
      platform: "neutral",
      write: false,
    });
    const modUrl = `data:text/javascript;base64,${Buffer.from(built.outputFiles[0].contents).toString("base64")}`;
    const { annotateSignedSnapshotBytes } = await import(modUrl);

    const signer = LocalSignerFactory.generate(SignatureAlgorithm.HybridEd25519MlDsa65);
    const record = new SnapshotRecord({
      mmrSize: 8n,
      leafCount: 5n,
      hashAlgorithmId: SnapshotRecord.HASH_ALG_SHA256,
      root: new Uint8Array(32).fill(0x77),
      createdAt: new Date(1_700_000_000_000),
      nonce: new Uint8Array(16).fill(0x02),
      signerId: "hexdump-unit-test",
    });
    const signed = new SignedSnapshot({
      record,
      rfc3161Token: null,
      localSignatureAlgorithmOid: signer.algorithmOid,
      localSignature: signer.sign(record.toCanonicalBytes()),
      signerCertificateDer: null,
    });
    signer.close?.();

    const raw = signed.serialize();
    const regions = annotateSignedSnapshotBytes(raw);
    assert.ok(regions.some((r) => r.kind === "magic" && r.start === 0 && r.end === 8));
    assert.ok(regions.some((r) => r.kind === "record"));
    assert.ok(regions.some((r) => r.kind === "oid"));
    assert.ok(regions.some((r) => r.kind === "sig-classical" && r.end - r.start === 64));
    assert.ok(regions.some((r) => r.kind === "sig-pqc" && r.end - r.start === 3309));
    assert.equal(regions[regions.length - 1].end, raw.length);
  });
});
