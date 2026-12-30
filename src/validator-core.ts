import {
  DefaultFrameFormat,
  EvidenceRecord,
  fixedTimeEquals,
  InMemoryMmrStore,
  LocalVerifierFactory,
  MerkleMountainRange,
  MmrPosition,
  parseX509Certificate,
  Rfc3161TimestampClient,
  Sha256MmrHasher,
  SignatureAlgorithmInfo,
  SignedSnapshot,
  SnapshotVerifier,
  tryMapHashOid,
  type MmrConsistencyProof,
  type MmrInclusionProof,
  type ParsedX509Certificate,
} from "@vanaheimr/mmr/browser";
import {
  base64ToBytes,
  bytesToHex,
  bytesToUtf8,
  hexToBytes,
  parseBinaryText,
  readBigInt64BE,
  readInt32BE,
  readUint16BE,
} from "./bytes.js";

function parsePemTrustAnchors(pemText: string): ParsedX509Certificate[] {
  const regex = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g;
  const certs: ParsedX509Certificate[] = [];
  let m: RegExpExecArray | null;
  while ((m = regex.exec(pemText)) !== null) {
    certs.push(parseX509Certificate(base64ToBytes(m[1]!)));
  }
  return certs;
}

function tryParseGenesisAnchor(bytes: Uint8Array): {
  previousSegmentId: number;
  previousMmrSize: string;
  previousLeafCount: string;
  previousRootHex: string;
} | null {
  if (bytes.length < 32 || bytesToUtf8(bytes.subarray(0, 8)) !== "VHRSEG01") return null;
  const previousSegmentId = readInt32BE(bytes, 8);
  const previousMmrSize = readBigInt64BE(bytes, 12).toString();
  const previousLeafCount = readBigInt64BE(bytes, 20).toString();
  const rootLen = readInt32BE(bytes, 28);
  if (rootLen < 0 || 32 + rootLen !== bytes.length) return null;
  return {
    previousSegmentId,
    previousMmrSize,
    previousLeafCount,
    previousRootHex: bytesToHex(bytes.subarray(32)),
  };
}

export interface ProofVerificationView {
  readonly verified: boolean;
  readonly type: "inclusion" | "consistency";
  readonly format: string;
  readonly leafIndex?: number;
  readonly leafPosition?: number;
  readonly mmrSize?: number;
  readonly leafHash?: string;
  readonly path?: string[];
  readonly peaks?: string[];
  readonly peakIndex?: number;
  readonly expectedRoot?: string;
  readonly oldSize?: number;
  readonly newSize?: number;
  readonly oldRoot?: string;
  readonly newRoot?: string;
  readonly oldPeaks?: string[];
  readonly newPeaks?: string[];
  readonly climbHashes?: string[];
  readonly error?: string;
  readonly report: Record<string, unknown>;
}

export function verifyProofJson(
  jsonText: string,
  overrides: { rootHex?: string; oldRootHex?: string; newRootHex?: string } = {},
): ProofVerificationView {
  let raw: Record<string, unknown>;
  try {
    raw = JSON.parse(jsonText) as Record<string, unknown>;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      verified: false,
      type: "inclusion",
      format: "unknown",
      error: `Invalid JSON: ${message}`,
      report: { schema: "mmr-validation-report/v1", verified: false, error: message },
    };
  }

  const format = typeof raw.Format === "string" ? raw.Format : "";
  const type = typeof raw.Type === "string" ? raw.Type : "";

  if (format !== "VHRPRF01") {
    const err = `Unsupported proof Format "${format}" (expected "VHRPRF01").`;
    return {
      verified: false,
      type: type === "consistency" ? "consistency" : "inclusion",
      format,
      error: err,
      report: { schema: "mmr-validation-report/v1", verified: false, error: err },
    };
  }

  const hasher = new Sha256MmrHasher();

  if (type === "inclusion") {
    try {
      const leafIndex = Number(raw.LeafIndex);
      const leafPosition = Number(raw.LeafPosition);
      const mmrSize = Number(raw.MmrSize);
      const peakIndex = Number(raw.PeakIndex);
      const leafHashHex = String(raw.LeafHash ?? "").toUpperCase();
      const rootHex = (overrides.rootHex?.trim() || String(raw.Root ?? "")).toUpperCase();
      const pathArr = Array.isArray(raw.Path) ? (raw.Path as string[]).map((h) => h.toUpperCase()) : [];
      const peaksArr = Array.isArray(raw.Peaks) ? (raw.Peaks as string[]).map((h) => h.toUpperCase()) : [];

      const proof: MmrInclusionProof = {
        leafIndex: BigInt(leafIndex),
        leafPosition: BigInt(leafPosition),
        mmrSize: BigInt(mmrSize),
        leafHash: hexToBytes(leafHashHex),
        path: pathArr.map(hexToBytes),
        peaks: peaksArr.map(hexToBytes),
        peakIndex,
      };
      const expectedRoot = hexToBytes(rootHex);
      const verified = MerkleMountainRange.verifyInclusionProof(hasher, proof, expectedRoot);

      return {
        verified,
        type: "inclusion",
        format,
        leafIndex,
        leafPosition,
        mmrSize,
        leafHash: leafHashHex,
        path: pathArr,
        peaks: peaksArr,
        peakIndex,
        expectedRoot: rootHex,
        report: {
          schema: "mmr-validation-report/v1",
          kind: "inclusion-proof",
          format,
          verified,
          leafIndex,
          leafPosition,
          mmrSize,
          expectedRoot: rootHex,
          peakCount: peaksArr.length,
          pathLength: pathArr.length,
          verifiedAt: new Date().toISOString(),
        },
      };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      return {
        verified: false,
        type: "inclusion",
        format,
        error: message,
        report: { schema: "mmr-validation-report/v1", kind: "inclusion-proof", verified: false, error: message },
      };
    }
  }

  if (type === "consistency") {
    try {
      const oldSize = Number(raw.OldSize);
      const newSize = Number(raw.NewSize);
      const oldRootHex = (overrides.oldRootHex?.trim() || String(raw.OldRoot ?? "")).toUpperCase();
      const newRootHex = (
        overrides.newRootHex?.trim() ||
        overrides.rootHex?.trim() ||
        String(raw.NewRoot ?? "")
      ).toUpperCase();
      const oldPeaks = Array.isArray(raw.OldPeaks) ? (raw.OldPeaks as string[]).map((h) => h.toUpperCase()) : [];
      const newPeaks = Array.isArray(raw.NewPeaks) ? (raw.NewPeaks as string[]).map((h) => h.toUpperCase()) : [];
      const climbHashes = Array.isArray(raw.ClimbHashes)
        ? (raw.ClimbHashes as string[]).map((h) => h.toUpperCase())
        : [];

      const proof: MmrConsistencyProof = {
        oldSize: BigInt(oldSize),
        newSize: BigInt(newSize),
        oldPeaks: oldPeaks.map(hexToBytes),
        newPeaks: newPeaks.map(hexToBytes),
        climbHashes: climbHashes.map(hexToBytes),
      };
      const verified = MerkleMountainRange.verifyConsistencyProof(
        hasher,
        proof,
        hexToBytes(oldRootHex),
        hexToBytes(newRootHex),
      );

      return {
        verified,
        type: "consistency",
        format,
        oldSize,
        newSize,
        oldRoot: oldRootHex,
        newRoot: newRootHex,
        oldPeaks,
        newPeaks,
        climbHashes,
        report: {
          schema: "mmr-validation-report/v1",
          kind: "consistency-proof",
          format,
          verified,
          oldSize,
          newSize,
          oldRoot: oldRootHex,
          newRoot: newRootHex,
          verifiedAt: new Date().toISOString(),
        },
      };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      return {
        verified: false,
        type: "consistency",
        format,
        error: message,
        report: { schema: "mmr-validation-report/v1", kind: "consistency-proof", verified: false, error: message },
      };
    }
  }

  const err = `Unknown proof Type "${type}" (expected "inclusion" or "consistency").`;
  return {
    verified: false,
    type: "inclusion",
    format,
    error: err,
    report: { schema: "mmr-validation-report/v1", verified: false, error: err },
  };
}

export interface SnapshotVerificationView {
  readonly parsed: boolean;
  readonly overallValid: boolean | null;
  readonly algorithmOid: string;
  readonly algorithmName: string;
  readonly algorithmFamily: "classical" | "pqc" | "hybrid" | "unknown";
  readonly hybridInfo?: {
    classicalName: string;
    pqcName: string;
    classicalSigBytes: number;
    pqcSigBytes: number;
  };
  readonly signatureBytes: number;
  readonly record?: {
    mmrSize: string;
    leafCount: string;
    hashAlgorithmId: number;
    rootHex: string;
    createdAtIso: string;
    nonceHex: string;
    signerId: string;
    attributes: Record<string, string>;
  };
  readonly localSignatureValid: boolean | null;
  readonly rfc3161?: {
    present: boolean;
    valid: boolean | null;
    timestampIso?: string;
    policyOid?: string;
    hashAlgorithm?: string;
    serialHex?: string;
  };
  readonly signerCert?: {
    present: boolean;
    trusted: boolean | null;
    notBeforeIso?: string;
    notAfterIso?: string;
    serialHex?: string;
    isCa?: boolean;
  };
  readonly ers?: {
    present: boolean;
    valid: boolean;
    chainCount: number;
    archiveTimeStamps: Array<{
      chainIndex: number;
      atsIndex: number;
      digestAlgorithm: string;
      timestampIso?: string;
      valid: boolean;
      error?: string;
    }>;
    warnings: string[];
  };
  readonly warnings: string[];
  readonly error?: string;
  readonly report: Record<string, unknown>;
}

export function verifySnapshotBundle(input: {
  snapshotBytes: Uint8Array;
  publicKeyPem?: string;
  signerTrustPem?: string;
  tsaTrustPem?: string;
  ersBytes?: Uint8Array | null;
}): SnapshotVerificationView {
  let signed: SignedSnapshot;
  try {
    signed = SignedSnapshot.parse(input.snapshotBytes);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      parsed: false,
      overallValid: false,
      algorithmOid: "",
      algorithmName: "Unknown",
      algorithmFamily: "unknown",
      signatureBytes: 0,
      localSignatureValid: false,
      warnings: [],
      error: `Failed to parse VHRSGN01 snapshot: ${message}`,
      report: { schema: "mmr-validation-report/v1", kind: "signed-snapshot", verified: false, error: message },
    };
  }

  const alg = SignatureAlgorithmInfo.fromOid(signed.localSignatureAlgorithmOid);
  const algorithmName = alg ?? signed.localSignatureAlgorithmOid;
  const algorithmFamily: "classical" | "pqc" | "hybrid" | "unknown" = !alg
    ? "unknown"
    : SignatureAlgorithmInfo.isHybrid(alg)
      ? "hybrid"
      : SignatureAlgorithmInfo.isPqc(alg)
        ? "pqc"
        : "classical";

  let hybridInfo: SnapshotVerificationView["hybridInfo"];
  if (alg && SignatureAlgorithmInfo.isHybrid(alg) && signed.localSignature.length >= 16) {
    const comps = SignatureAlgorithmInfo.getHybridComponents(alg);
    const sig = signed.localSignature;
    const magic = bytesToUtf8(sig.subarray(0, 8));
    if (magic === "VHRHYB01") {
      const cLen = readInt32BE(sig, 8);
      const pLen = 12 + cLen + 4 <= sig.length ? readInt32BE(sig, 12 + cLen) : 0;
      hybridInfo = {
        classicalName: comps.classical,
        pqcName: comps.pqc,
        classicalSigBytes: cLen,
        pqcSigBytes: pLen,
      };
    }
  }

  const warnings: string[] = [];
  let tsaAnchors: ParsedX509Certificate[] | null = null;
  let signerAnchors: ParsedX509Certificate[] | null = null;
  try {
    if (input.tsaTrustPem?.trim()) tsaAnchors = parsePemTrustAnchors(input.tsaTrustPem);
    if (input.signerTrustPem?.trim()) signerAnchors = parsePemTrustAnchors(input.signerTrustPem);
  } catch (err) {
    warnings.push(`Trust anchor PEM parse error: ${err instanceof Error ? err.message : String(err)}`);
  }

  let localSignatureValid: boolean | null = null;
  let overallValid: boolean | null = null;
  let rfc3161Valid: boolean | null = null;
  let certTrusted: boolean | null = null;

  if (input.publicKeyPem?.trim()) {
    try {
      const verifier = LocalVerifierFactory.fromSpkiPem(
        input.publicKeyPem.trim(),
        signed.localSignatureAlgorithmOid,
      );
      const res = SnapshotVerifier.verify(signed, verifier, {
        tsaTrustAnchors: tsaAnchors,
        signerTrustAnchors: signerAnchors,
      });
      localSignatureValid = res.localSignatureValid;
      overallValid = res.overallValid;
      rfc3161Valid = res.rfc3161TokenValid;
      certTrusted = res.signerCertificateTrusted;
      warnings.push(...res.warnings);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      localSignatureValid = false;
      overallValid = false;
      warnings.push(`Public key / verifier error: ${message}`);
    }
  }

  // Inspect RFC 3161 token details even if no public key was provided
  let rfc3161: SnapshotVerificationView["rfc3161"] = { present: false, valid: null };
  if (signed.rfc3161Token && signed.rfc3161Token.length > 0) {
    const info = Rfc3161TimestampClient.tryReadTokenInfo(signed.rfc3161Token);
    if (rfc3161Valid === null) {
      const tokRes = Rfc3161TimestampClient.verifyToken(signed.rfc3161Token, signed.getRecordBytes(), {
        trustAnchors: tsaAnchors,
      });
      rfc3161Valid = tokRes.valid;
      if (!tokRes.valid && tokRes.warnings.length > 0) {
        warnings.push(...tokRes.warnings.map((w) => `RFC 3161: ${w}`));
      }
    }
    rfc3161 = {
      present: true,
      valid: rfc3161Valid,
      timestampIso: info?.timestamp.toISOString(),
      hashAlgorithm: info ? (tryMapHashOid(info.hashAlgorithmOid) ?? info.hashAlgorithmOid) : undefined,
      serialHex: info?.signerCertificate ? bytesToHex(info.signerCertificate.serialBytes) : undefined,
    };
  }

  // Inspect embedded X.509 signer certificate details
  let signerCert: SnapshotVerificationView["signerCert"] = { present: false, trusted: null };
  if (signed.signerCertificateDer && signed.signerCertificateDer.length > 0) {
    try {
      const cert = parseX509Certificate(signed.signerCertificateDer);
      signerCert = {
        present: true,
        trusted: certTrusted,
        notBeforeIso: cert.validFrom.toISOString(),
        notAfterIso: cert.validTo.toISOString(),
        serialHex: bytesToHex(cert.serialBytes),
        isCa: cert.ca,
      };
    } catch (err) {
      signerCert = { present: true, trusted: false };
      warnings.push(`Embedded signer certificate parse error: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  // Inspect optional RFC 4998 EvidenceRecord
  let ers: SnapshotVerificationView["ers"];
  if (input.ersBytes && input.ersBytes.length > 0) {
    try {
      const er = EvidenceRecord.decode(input.ersBytes);
      const erRes = er.verify(signed.getRecordBytes(), {
        trustAnchors: tsaAnchors,
      });
      const erWarnings: string[] = [];
      const atsRows = erRes.details.map((d) => {
        erWarnings.push(...d.warnings);
        const chain = er.chains[d.chainIndex];
        const ats = chain?.archiveTimeStamps[d.atsIndex];
        const algOid = ats?.digestAlgorithmOid ?? er.digestAlgorithmOids[d.chainIndex] ?? "";
        return {
          chainIndex: d.chainIndex,
          atsIndex: d.atsIndex,
          digestAlgorithm: tryMapHashOid(algOid) ?? (algOid || "SHA256"),
          timestampIso: d.timestamp?.toISOString(),
          valid: d.valid,
          error: d.warnings[0],
        };
      });
      ers = {
        present: true,
        valid: erRes.valid,
        chainCount: er.chains.length,
        archiveTimeStamps: atsRows,
        warnings: erWarnings,
      };
      if (!erRes.valid) {
        overallValid = false;
      }
      warnings.push(...erWarnings);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      ers = {
        present: true,
        valid: false,
        chainCount: 0,
        archiveTimeStamps: [],
        warnings: [message],
      };
      overallValid = false;
      warnings.push(`ERS decode error: ${message}`);
    }
  }

  const record = {
    mmrSize: signed.record.mmrSize.toString(),
    leafCount: signed.record.leafCount.toString(),
    hashAlgorithmId: signed.record.hashAlgorithmId,
    rootHex: bytesToHex(signed.record.root),
    createdAtIso: signed.record.createdAt.toISOString(),
    nonceHex: bytesToHex(signed.record.nonce),
    signerId: signed.record.signerId,
    attributes: { ...(signed.record.attributes ?? {}) },
  };

  return {
    parsed: true,
    overallValid,
    algorithmOid: signed.localSignatureAlgorithmOid,
    algorithmName,
    algorithmFamily,
    hybridInfo,
    signatureBytes: signed.localSignature.length,
    record,
    localSignatureValid,
    rfc3161,
    signerCert,
    ers,
    warnings,
    report: {
      schema: "mmr-validation-report/v1",
      kind: "signed-snapshot",
      verified: overallValid,
      algorithm: algorithmName,
      algorithmOid: signed.localSignatureAlgorithmOid,
      algorithmFamily,
      record,
      localSignatureValid,
      rfc3161,
      signerCert,
      ers,
      warnings,
      verifiedAt: new Date().toISOString(),
    },
  };
}

export interface InspectedLogEntry {
  readonly leafIndex: number;
  readonly leafPosition: number;
  readonly timestampMicros: string;
  readonly timestampIso: string;
  readonly payloadUtf8: string;
  readonly payloadBytes: number;
  readonly leafHashHex: string;
  readonly hashMatches: boolean;
  readonly genesisAnchor?: {
    previousSegmentId: number;
    previousMmrSize: string;
    previousLeafCount: string;
    previousRootHex: string;
  };
}

export interface InspectedProducerRecord {
  readonly producerId: string;
  readonly producerSequence: string;
  readonly leafIndex: number;
}

export interface SecureLogInspectionView {
  readonly verified: boolean;
  readonly mmrSize: number;
  readonly leafCount: number;
  readonly rootHex: string;
  readonly legacyFormat: boolean;
  readonly internalConsistency: boolean;
  readonly entriesChecked: number;
  readonly entriesFailed: number;
  readonly entries: InspectedLogEntry[];
  readonly producers: InspectedProducerRecord[];
  readonly nodeHashes: Map<number, string>;
  readonly warnings: string[];
  readonly report: Record<string, unknown>;
}

/**
 * Pure-browser verifier for dropped SecureLog files (`mmr.dat`, `log.dat`, `log.idx`, optional `producers.idx`).
 */
export function inspectSecureLogFiles(files: {
  mmrDat: Uint8Array;
  logDat: Uint8Array;
  logIdx: Uint8Array;
  producersIdx?: Uint8Array | null;
}): SecureLogInspectionView {
  const warnings: string[] = [];
  const hasher = new Sha256MmrHasher();
  const nodeHashes = new Map<number, string>();

  // 1) Parse mmr.dat (VHRMMR01)
  if (files.mmrDat.length < 16 || bytesToUtf8(files.mmrDat.subarray(0, 8)) !== "VHRMMR01") {
    throw new Error("Invalid mmr.dat: missing VHRMMR01 magic header.");
  }
  const mmrVersion = readInt32BE(files.mmrDat, 8);
  const hashSize = readInt32BE(files.mmrDat, 12);
  if (mmrVersion !== 1 || hashSize !== 32) {
    throw new Error(`Unsupported mmr.dat header (version=${mmrVersion}, hashSize=${hashSize}).`);
  }
  const dataBytes = files.mmrDat.length - 16;
  if (dataBytes % 32 !== 0) {
    warnings.push(`mmr.dat has ${dataBytes % 32} trailing partial bytes (unrecovered crash tail).`);
  }
  const mmrSize = Math.floor(dataBytes / 32);
  if (!MmrPosition.isValidSize(BigInt(mmrSize))) {
    warnings.push(`mmr.dat node count ${mmrSize} is not a valid complete MMR size.`);
  }

  const store = new InMemoryMmrStore(32);
  for (let pos = 1; pos <= mmrSize; pos++) {
    const start = 16 + (pos - 1) * 32;
    const h = files.mmrDat.subarray(start, start + 32);
    store.append(h);
    nodeHashes.set(pos, bytesToHex(h));
  }

  const mmr = new MerkleMountainRange(store, hasher);
  const internalConsistency = mmr.verifyInternalConsistency();
  if (!internalConsistency) {
    warnings.push("MMR internal node hash consistency check FAILED.");
  }
  const rootHex = bytesToHex(mmr.computeRoot());
  const leafCount = Number(mmr.leafCount);

  // 2) Detect log.dat preamble (VHRLOG01 vs legacy preamble-less)
  let legacyFormat = true;
  let firstFrameOffset = 0;
  if (files.logDat.length >= 16 && bytesToUtf8(files.logDat.subarray(0, 8)) === "VHRLOG01") {
    legacyFormat = false;
    firstFrameOffset = 16;
    const fmtId = files.logDat[8]!;
    if (fmtId !== 0) {
      warnings.push(`log.dat uses non-default frameFormatId=${fmtId}; decoding with DefaultFrameFormat.`);
    }
  }

  // 3) Parse log.idx offsets and verify every leaf entry against mmr.dat
  if (files.logIdx.length % 8 !== 0) {
    warnings.push(`log.idx length ${files.logIdx.length} is not a multiple of 8.`);
  }
  const idxCount = Math.floor(files.logIdx.length / 8);
  if (idxCount !== leafCount) {
    warnings.push(`log.idx entry count (${idxCount}) != MMR leaf count (${leafCount}).`);
  }

  const checkCount = Math.min(idxCount, leafCount);
  const entries: InspectedLogEntry[] = [];
  let entriesFailed = 0;

  for (let i = 0; i < checkCount; i++) {
    const offset = Number(readBigInt64BE(files.logIdx, i * 8));
    const leafPos = Number(MmrPosition.leafIndexToPosition(BigInt(i)));
    const storedHash = store.get(BigInt(leafPos));

    if (offset < firstFrameOffset || offset + DefaultFrameFormat.instance.headerSize > files.logDat.length) {
      entriesFailed++;
      warnings.push(`Entry #${i}: invalid frame offset ${offset}.`);
      continue;
    }
    const header = files.logDat.subarray(offset, offset + DefaultFrameFormat.instance.headerSize);
    const decoded = DefaultFrameFormat.instance.decodeHeader(header);
    const frameEnd = offset + DefaultFrameFormat.instance.headerSize + decoded.payloadLength;
    if (decoded.payloadLength < 0 || frameEnd > files.logDat.length) {
      entriesFailed++;
      warnings.push(`Entry #${i}: truncated payload (len=${decoded.payloadLength}).`);
      continue;
    }

    const frame = files.logDat.subarray(offset, frameEnd);
    const payload = frame.subarray(DefaultFrameFormat.instance.headerSize);
    const computedHash = hasher.hashLeaf(BigInt(leafPos), frame);
    const hashMatches = fixedTimeEquals(computedHash, storedHash);
    if (!hashMatches) {
      entriesFailed++;
      warnings.push(`Entry #${i} (pos ${leafPos}): leaf hash mismatch!`);
    }

    const anchor = tryParseGenesisAnchor(payload);
    const tsMs = Number(decoded.timestamp / 1000n);
    const timestampIso = Number.isFinite(tsMs) ? new Date(tsMs).toISOString() : "invalid";

    entries.push({
      leafIndex: i,
      leafPosition: leafPos,
      timestampMicros: decoded.timestamp.toString(),
      timestampIso,
      payloadUtf8: anchor
        ? `[VHRSEG01 Genesis Anchor ← seg-${String(anchor.previousSegmentId).padStart(6, "0")}]`
        : bytesToUtf8(payload),
      payloadBytes: payload.length,
      leafHashHex: bytesToHex(computedHash),
      hashMatches,
      genesisAnchor: anchor ?? undefined,
    });
  }

  // 4) Parse optional producers.idx
  const producers: InspectedProducerRecord[] = [];
  if (files.producersIdx && files.producersIdx.length > 0) {
    let off = 0;
    while (off + 2 <= files.producersIdx.length) {
      const idLen = readUint16BE(files.producersIdx, off);
      if (idLen === 0 || idLen > 1024 || off + 2 + idLen + 16 > files.producersIdx.length) {
        warnings.push(`producers.idx has trailing/corrupted bytes at offset ${off}.`);
        break;
      }
      const producerId = bytesToUtf8(files.producersIdx.subarray(off + 2, off + 2 + idLen));
      const producerSequence = readBigInt64BE(files.producersIdx, off + 2 + idLen).toString();
      const leafIndex = Number(readBigInt64BE(files.producersIdx, off + 2 + idLen + 8));
      producers.push({ producerId, producerSequence, leafIndex });
      off += 2 + idLen + 16;
    }
  }

  const verified = internalConsistency && entriesFailed === 0 && warnings.length === 0 && idxCount === leafCount;

  return {
    verified,
    mmrSize,
    leafCount,
    rootHex,
    legacyFormat,
    internalConsistency,
    entriesChecked: checkCount,
    entriesFailed,
    entries,
    producers,
    nodeHashes,
    warnings,
    report: {
      schema: "mmr-validation-report/v1",
      kind: "secure-log",
      verified,
      mmrSize,
      leafCount,
      rootHex,
      legacyFormat,
      internalConsistency,
      entriesChecked: checkCount,
      entriesFailed,
      producerRecords: producers.length,
      warnings,
      verifiedAt: new Date().toISOString(),
    },
  };
}

/**
 * 1-bit tamper helper for VHRPRF01 proof JSON.
 */
export function flipBitInProofJson(
  jsonText: string,
  target: "leafHash" | "path" | "root",
): string {
  const obj = JSON.parse(jsonText) as Record<string, unknown>;
  const flipHex = (hex: string): string => {
    const b = hexToBytes(hex);
    if (b.length === 0) return hex;
    b[b.length - 1] = b[b.length - 1]! ^ 0x01;
    return bytesToHex(b);
  };

  if (target === "leafHash" && typeof obj.LeafHash === "string") {
    obj.LeafHash = flipHex(obj.LeafHash);
  } else if (target === "path") {
    if (Array.isArray(obj.Path) && obj.Path.length > 0 && typeof obj.Path[0] === "string") {
      obj.Path[0] = flipHex(obj.Path[0]);
    } else if (
      Array.isArray(obj.ClimbHashes) &&
      obj.ClimbHashes.length > 0 &&
      typeof obj.ClimbHashes[0] === "string"
    ) {
      obj.ClimbHashes[0] = flipHex(obj.ClimbHashes[0]);
    } else if (Array.isArray(obj.Peaks) && obj.Peaks.length > 0 && typeof obj.Peaks[0] === "string") {
      obj.Peaks[0] = flipHex(obj.Peaks[0]);
    }
  } else if (target === "root") {
    if (typeof obj.Root === "string") obj.Root = flipHex(obj.Root);
    else if (typeof obj.NewRoot === "string") obj.NewRoot = flipHex(obj.NewRoot);
  }

  return JSON.stringify(obj, null, 2);
}

/**
 * 1-bit tamper helper for VHRSGN01 snapshot bytes (supports flipping classical vs PQC half in VHRHYB01!).
 */
export function flipBitInSnapshot(
  snapshotBytes: Uint8Array,
  target: "record" | "classical" | "pqc" | "signature",
): Uint8Array {
  const copy = new Uint8Array(snapshotBytes);
  if (copy.length < 24) return copy;

  // Layout: [8B "VHRSGN01"][4B recLen][rec][4B tsaLen][tsa][4B oidLen][oid][4B sigLen][sig][4B certLen][cert]
  const recLen = readInt32BE(copy, 8);
  const tsaOff = 12 + recLen;
  const tsaLen = readInt32BE(copy, tsaOff);
  const oidOff = tsaOff + 4 + tsaLen;
  const oidLen = readInt32BE(copy, oidOff);
  const sigOff = oidOff + 4 + oidLen;
  const sigLen = readInt32BE(copy, sigOff);
  const sigDataStart = sigOff + 4;

  if (target === "record" && recLen > 12) {
    copy[12 + recLen - 2] = copy[12 + recLen - 2]! ^ 0x01;
    return copy;
  }

  if (sigLen > 16 && bytesToUtf8(copy.subarray(sigDataStart, sigDataStart + 8)) === "VHRHYB01") {
    const cLen = readInt32BE(copy, sigDataStart + 8);
    if (target === "classical" && cLen > 0) {
      copy[sigDataStart + 12 + Math.min(2, cLen - 1)] ^= 0x01;
      return copy;
    }
    if (target === "pqc") {
      const pStart = sigDataStart + 12 + cLen + 4;
      if (pStart < sigDataStart + sigLen) {
        copy[sigDataStart + sigLen - 1] ^= 0x01;
        return copy;
      }
    }
  }

  if (sigLen > 0) {
    copy[sigDataStart + sigLen - 1] ^= 0x01;
  }
  return copy;
}

export { parseBinaryText };
