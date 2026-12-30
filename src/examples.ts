import {
  DefaultFrameFormat,
  EvidenceRecord,
  hashData,
  InMemoryMmrStore,
  LocalSignerFactory,
  MerkleMountainRange,
  oidForHashAlg,
  Sha256MmrHasher,
  SignatureAlgorithm,
  SignedSnapshot,
  SnapshotRecord,
} from "@vanaheimr/mmr/browser";
import {
  derAlgorithmIdentifier,
  derBoolean,
  derContextTag,
  derInteger,
  derOctetString,
  derOid,
  derSequence,
  derSet,
  derWrap,
  encodePem,
  parseDer,
  TAG_BIT_STRING,
  TAG_GENERALIZED_TIME,
  TAG_UTF8_STRING,
} from "@vanaheimr/mmr/asn1";
import { bytesToHex, utf8ToBytes } from "./bytes.js";
import { flipBitInSnapshot } from "./validator-core.js";

export interface BuiltInSnapshotExample {
  readonly snapshotHex: string;
  readonly publicKeyPem: string;
  readonly signerTrustPem?: string;
  readonly tsaTrustPem?: string;
  readonly ersHex?: string;
}

export interface BuiltInLogExample {
  readonly mmrDat: Uint8Array;
  readonly logDat: Uint8Array;
  readonly logIdx: Uint8Array;
  readonly producersIdx: Uint8Array;
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function writeInt32BE(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setInt32(0, n, false);
  return b;
}

function writeUint16BE(n: number): Uint8Array {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, n, false);
  return b;
}

function writeBigInt64BE(n: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigInt64(0, n, false);
  return b;
}

export function buildExampleInclusionProofJson(): string {
  const hasher = new Sha256MmrHasher();
  const store = new InMemoryMmrStore(hasher.hashSize);
  const mmr = new MerkleMountainRange(store, hasher);
  for (let i = 0; i < 12; i++) {
    mmr.append(utf8ToBytes(`charging-session-meter-reading-${i}: ${(12.45 + i * 1.15).toFixed(2)} kWh`));
  }
  const proof = mmr.createInclusionProof(7n);
  const root = mmr.computeRoot();
  return JSON.stringify(
    {
      Format: "VHRPRF01",
      Type: "inclusion",
      LeafIndex: Number(proof.leafIndex),
      LeafPosition: Number(proof.leafPosition),
      MmrSize: Number(proof.mmrSize),
      Root: bytesToHex(root),
      LeafHash: bytesToHex(proof.leafHash),
      Path: proof.path.map(bytesToHex),
      Peaks: proof.peaks.map(bytesToHex),
      PeakIndex: proof.peakIndex,
    },
    null,
    2,
  );
}

export function buildExampleConsistencyProofJson(): string {
  const hasher = new Sha256MmrHasher();
  const store = new InMemoryMmrStore(hasher.hashSize);
  const mmr = new MerkleMountainRange(store, hasher);
  let oldSize = 0n;
  let oldRoot: Uint8Array = new Uint8Array(0);
  for (let i = 0; i < 12; i++) {
    mmr.append(utf8ToBytes(`audit-event-${i}`));
    if (i === 4) {
      oldSize = mmr.size;
      oldRoot = mmr.computeRoot();
    }
  }
  const newSize = mmr.size;
  const newRoot = mmr.computeRoot();
  const proof = mmr.createConsistencyProof(oldSize, newSize);
  return JSON.stringify(
    {
      Format: "VHRPRF01",
      Type: "consistency",
      OldSize: Number(proof.oldSize),
      NewSize: Number(proof.newSize),
      OldRoot: bytesToHex(oldRoot),
      NewRoot: bytesToHex(newRoot),
      OldPeaks: proof.oldPeaks.map(bytesToHex),
      NewPeaks: proof.newPeaks.map(bytesToHex),
      ClimbHashes: proof.climbHashes.map(bytesToHex),
    },
    null,
    2,
  );
}

function encodeGenTime(d: Date): Uint8Array {
  const pad = (n: number, len = 2) => String(n).padStart(len, "0");
  const s =
    `${pad(d.getUTCFullYear(), 4)}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}` +
    `${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
  return derWrap(TAG_GENERALIZED_TIME, utf8ToBytes(s));
}

function buildSelfSignedEd25519Cert(opts: {
  cn: string;
  notBefore: Date;
  notAfter: Date;
  isTsa?: boolean;
  isCa?: boolean;
}) {
  const signer = LocalSignerFactory.generate(SignatureAlgorithm.Ed25519);
  const spki = signer.exportPublicKeyDer();
  const serial = BigInt(Math.floor(Math.random() * 0x7fffffff) + 1);
  const rdn = derSet([derSequence([derOid("2.5.4.3"), derWrap(TAG_UTF8_STRING, utf8ToBytes(opts.cn))])]);
  const name = derSequence([rdn]);
  const sigAlg = derAlgorithmIdentifier("1.3.101.112", false);
  const validity = derSequence([encodeGenTime(opts.notBefore), encodeGenTime(opts.notAfter)]);

  const exts = [
    derSequence([
      derOid("2.5.29.19"),
      derBoolean(true),
      derOctetString(derSequence(opts.isCa ? [derBoolean(true)] : [])),
    ]),
    derSequence([
      derOid("2.5.29.15"),
      derBoolean(true),
      derOctetString(derWrap(TAG_BIT_STRING, new Uint8Array(opts.isCa ? [2, 0x84] : [7, 0x80]))),
    ]),
  ];
  if (opts.isTsa) {
    exts.push(
      derSequence([
        derOid("2.5.29.37"),
        derBoolean(true),
        derOctetString(derSequence([derOid("1.3.6.1.5.5.7.3.8")])),
      ]),
    );
  }

  const tbs = derSequence([
    derContextTag(0, true, derInteger(2)),
    derInteger(serial),
    sigAlg,
    name,
    validity,
    name,
    spki,
    derContextTag(3, true, derSequence(exts)),
  ]);
  const sig = signer.sign(tbs);
  const bitSig = new Uint8Array(1 + sig.length);
  bitSig[0] = 0;
  bitSig.set(sig, 1);
  const certDer = derSequence([tbs, sigAlg, derWrap(TAG_BIT_STRING, bitSig)]);
  return {
    signer,
    certDer,
    certPem: encodePem("CERTIFICATE", certDer),
    pubPem: LocalSignerFactory.exportPublicKeyPem(signer),
    issuerDer: name,
    serial,
  };
}

function issueBrowserTsaToken(
  tsa: ReturnType<typeof buildSelfSignedEd25519Cert>,
  hash: Uint8Array,
  hashAlg: "SHA256" | "SHA512",
  genTime: Date,
  serial: bigint,
): Uint8Array {
  const hashOid = oidForHashAlg(hashAlg);
  const tstInfoDer = derSequence([
    derInteger(1),
    derOid("1.2.3.4.5.6.7"),
    derSequence([derAlgorithmIdentifier(hashOid, false), derOctetString(hash)]),
    derInteger(serial),
    encodeGenTime(genTime),
  ]);
  const sha256Oid = oidForHashAlg("SHA256");
  const tstDigest = hashData(tstInfoDer, "SHA256");
  const certSha256 = hashData(tsa.certDer, "SHA256");
  const essCertV2 = derSequence([derSequence([derSequence([derOctetString(certSha256)])])]);

  const attrCt = derSequence([derOid("1.2.840.113549.1.9.3"), derSet([derOid("1.2.840.113549.1.9.16.1.4")])]);
  const attrMd = derSequence([derOid("1.2.840.113549.1.9.4"), derSet([derOctetString(tstDigest)])]);
  const attrEss = derSequence([derOid("1.2.840.113549.1.9.16.2.47"), derSet([essCertV2])]);

  const signedAttrsSet = derSet([attrCt, attrMd, attrEss]);
  const signedAttrsContent = parseDer(signedAttrsSet).content;
  const sig = tsa.signer.sign(signedAttrsSet);

  const signerInfo = derSequence([
    derInteger(1),
    derSequence([tsa.issuerDer, derInteger(tsa.serial)]),
    derAlgorithmIdentifier(sha256Oid, false),
    derContextTag(0, true, signedAttrsContent),
    derAlgorithmIdentifier("1.3.101.112", false),
    derOctetString(sig),
  ]);
  const encap = derSequence([
    derOid("1.2.840.113549.1.9.16.1.4"),
    derContextTag(0, true, derOctetString(tstInfoDer)),
  ]);
  const sd = derSequence([
    derInteger(3),
    derSet([derAlgorithmIdentifier(sha256Oid, false)]),
    encap,
    derContextTag(0, true, tsa.certDer),
    derSet([signerInfo]),
  ]);
  return derSequence([derOid("1.2.840.113549.1.7.2"), derContextTag(0, true, sd)]);
}

function makeSampleRecord(signerId: string, attrs: Record<string, string>): SnapshotRecord {
  const hasher = new Sha256MmrHasher();
  const store = new InMemoryMmrStore(hasher.hashSize);
  const mmr = new MerkleMountainRange(store, hasher);
  for (let i = 0; i < 8; i++) mmr.append(utf8ToBytes(`charging-session-${i}`));
  return new SnapshotRecord({
    mmrSize: mmr.size,
    leafCount: mmr.leafCount,
    hashAlgorithmId: SnapshotRecord.HASH_ALG_SHA256,
    root: mmr.computeRoot(),
    createdAt: new Date(),
    nonce: crypto.getRandomValues(new Uint8Array(16)),
    signerId,
    attributes: attrs,
  });
}

export function buildExampleHybridSnapshot(tampered = false): BuiltInSnapshotExample {
  const signer = LocalSignerFactory.generate(SignatureAlgorithm.HybridEd25519MlDsa65);
  const record = makeSampleRecord("ladesaeule-42@vanaheimr", {
    operator: "alice@oca.example",
    station: "Ladesäule-42",
    profile: "VHRHYB01 (Ed25519 + ML-DSA-65)",
  });
  const sig = signer.sign(record.toCanonicalBytes());
  const signed = new SignedSnapshot({
    record,
    rfc3161Token: null,
    localSignatureAlgorithmOid: signer.algorithmOid,
    localSignature: sig,
    signerCertificateDer: null,
  });
  let bytes = signed.serialize();
  if (tampered) {
    bytes = flipBitInSnapshot(bytes, "pqc");
  }
  const pubPem = LocalSignerFactory.exportPublicKeyPem(signer);
  signer.close?.();
  return {
    snapshotHex: bytesToHex(bytes),
    publicKeyPem: pubPem,
  };
}

export function buildExampleSlhDsaSnapshot(): BuiltInSnapshotExample {
  const signer = LocalSignerFactory.generate(SignatureAlgorithm.SlhDsaSha2_128f);
  const record = makeSampleRecord("archive-node@vanaheimr", {
    operator: "auditor@vanaheimr",
    standard: "FIPS 205 SLH-DSA-SHA2-128f",
  });
  const sig = signer.sign(record.toCanonicalBytes());
  const signed = new SignedSnapshot({
    record,
    rfc3161Token: null,
    localSignatureAlgorithmOid: signer.algorithmOid,
    localSignature: sig,
    signerCertificateDer: null,
  });
  const pubPem = LocalSignerFactory.exportPublicKeyPem(signer);
  signer.close?.();
  return {
    snapshotHex: bytesToHex(signed.serialize()),
    publicKeyPem: pubPem,
  };
}

export function buildExampleErsBundle(): BuiltInSnapshotExample {
  const now = Date.now();
  const day = 86_400_000;
  const min = 60_000;

  const signerCert = buildSelfSignedEd25519Cert({
    cn: "Vanaheimr Browser Demo Signer",
    notBefore: new Date(now - 5 * day),
    notAfter: new Date(now + 30 * day),
    isCa: true,
  });
  const tsa1 = buildSelfSignedEd25519Cert({
    cn: "Demo TSA 1 (SHA-256)",
    notBefore: new Date(now - 10 * day),
    notAfter: new Date(now + 30 * day),
    isTsa: true,
  });
  const tsa2 = buildSelfSignedEd25519Cert({
    cn: "Demo TSA 2 (SHA-512 Renewal)",
    notBefore: new Date(now - 5 * day),
    notAfter: new Date(now + 90 * day),
    isTsa: true,
  });

  const record = makeSampleRecord("ers-demo@vanaheimr", {
    operator: "auditor@vanaheimr",
    station: "Ladesäule-42",
    retention: "RFC 4998 Long-Term Validation",
  });
  const canonical = record.toCanonicalBytes();
  const localSig = signerCert.signer.sign(canonical);
  const tst0 = issueBrowserTsaToken(tsa1, hashData(canonical, "SHA256"), "SHA256", new Date(now - 25 * min), 1n);

  const signed = new SignedSnapshot({
    record,
    rfc3161Token: tst0,
    localSignatureAlgorithmOid: signerCert.signer.algorithmOid,
    localSignature: localSig,
    signerCertificateDer: signerCert.certDer,
  });

  let er = EvidenceRecord.fromSignedSnapshot(signed, "SHA256");
  const tst1 = issueBrowserTsaToken(tsa1, hashData(tst0, "SHA256"), "SHA256", new Date(now - 15 * min), 2n);
  er = er.appendTimestampRenewal(tst1);

  const { rootHash, reducedHashtree } = er.prepareHashTreeRenewal(canonical, "SHA512");
  const tst2 = issueBrowserTsaToken(tsa2, rootHash, "SHA512", new Date(now - 5 * min), 3n);
  er = er.appendHashTreeRenewal(tst2, "SHA512", reducedHashtree);

  signerCert.signer.close?.();
  tsa1.signer.close?.();
  tsa2.signer.close?.();

  return {
    snapshotHex: bytesToHex(signed.serialize()),
    publicKeyPem: signerCert.pubPem,
    signerTrustPem: signerCert.certPem,
    tsaTrustPem: `${tsa1.certPem}\n${tsa2.certPem}`,
    ersHex: bytesToHex(er.encode()),
  };
}

export function buildExampleGoldenSecureLog(): BuiltInLogExample {
  const hasher = new Sha256MmrHasher();
  const store = new InMemoryMmrStore(32);
  const mmr = new MerkleMountainRange(store, hasher);

  const preamble = new Uint8Array(16);
  preamble.set(utf8ToBytes("VHRLOG01"), 0);
  const logParts: Uint8Array[] = [preamble];
  const idxParts: Uint8Array[] = [];
  const prodParts: Uint8Array[] = [];
  let offset = 16n;
  let ts = 1_700_000_000_000_000n;

  const samplePayloads = [
    "Ladesäule-42 | StartTransaction | 0.00 kWh",
    "Ladesäule-42 | MeterValues | 4.82 kWh",
    "Ladesäule-42 | MeterValues | 11.40 kWh",
    "Ladesäule-42 | MeterValues | 18.95 kWh",
    "Ladesäule-42 | StopTransaction | 22.10 kWh (signed)",
  ];

  for (let i = 0; i < samplePayloads.length; i++) {
    const payload = utf8ToBytes(samplePayloads[i]!);
    const frame = new Uint8Array(DefaultFrameFormat.instance.headerSize + payload.length);
    DefaultFrameFormat.instance.encodeHeader(frame, ts, payload.length);
    frame.set(payload, DefaultFrameFormat.instance.headerSize);

    mmr.append(frame);
    logParts.push(frame);
    idxParts.push(writeBigInt64BE(offset));
    offset += BigInt(frame.length);
    ts += 1_000_000n;

    const prodId = utf8ToBytes(i % 2 === 0 ? "cp-alpha" : "cp-beta");
    prodParts.push(writeUint16BE(prodId.length), prodId, writeBigInt64BE(BigInt(100 + i)), writeBigInt64BE(BigInt(i)));
  }

  const mmrParts: Uint8Array[] = [utf8ToBytes("VHRMMR01"), writeInt32BE(1), writeInt32BE(32)];
  for (let pos = 1n; pos <= mmr.size; pos++) {
    mmrParts.push(store.get(pos));
  }

  return {
    mmrDat: concatBytes(mmrParts),
    logDat: concatBytes(logParts),
    logIdx: concatBytes(idxParts),
    producersIdx: concatBytes(prodParts),
  };
}
