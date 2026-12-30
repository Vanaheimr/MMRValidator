import type {
  ProofVerificationView,
  SecureLogInspectionView,
  SnapshotVerificationView,
} from "./validator-core.js";

export interface ComparisonRow {
  readonly labelEn: string;
  readonly labelDe: string;
  readonly typescript: string;
  readonly rust: string;
  readonly agree: boolean;
}

export interface SecondOpinionResult {
  readonly available: boolean;
  readonly allAgree: boolean;
  readonly disagreeCount: number;
  readonly rows: ComparisonRow[];
  readonly rustRaw?: Record<string, unknown>;
  readonly error?: string;
}

interface WasmExports {
  memory: WebAssembly.Memory;
  alloc(length: number): number;
  check(address: number, length: number): bigint;
}

/**
 * Compiles `./second-opinion.wasm` in the browser (using streaming compilation when supported).
 */
export async function loadRustSecondOpinionModule(url = "./second-opinion.wasm"): Promise<WebAssembly.Module> {
  const response = await fetch(url);
  if (!response.ok) {
    throw new Error(`HTTP ${response.status} fetching ${url}`);
  }
  const bytes = await response.arrayBuffer();
  return WebAssembly.compile(bytes);
}

/**
 * Invokes the Rust/WASM second-opinion verifier in a fresh isolated WebAssembly.Instance.
 */
export function callRustSecondOpinion(
  module: WebAssembly.Module,
  request: Record<string, unknown>,
): Record<string, unknown> {
  const instance = new WebAssembly.Instance(module, {});
  const exports = instance.exports as unknown as WasmExports;

  const payload = new TextEncoder().encode(JSON.stringify(request));
  const ptr = exports.alloc(payload.length);
  new Uint8Array(exports.memory.buffer, ptr, payload.length).set(payload);

  const packed = exports.check(ptr, payload.length);
  const outPtr = Number((packed >> 32n) & 0xffffffffn);
  const outLen = Number(packed & 0xffffffffn);
  const outBytes = new Uint8Array(exports.memory.buffer, outPtr, outLen);
  const outText = new TextDecoder("utf-8").decode(outBytes);
  return JSON.parse(outText) as Record<string, unknown>;
}

function fmtBool(v: boolean | null | undefined): string {
  if (v === true) return "true";
  if (v === false) return "false";
  return "n/a";
}

function makeResult(rows: ComparisonRow[], rustRaw: Record<string, unknown>): SecondOpinionResult {
  const disagreeCount = rows.filter((r) => !r.agree).length;
  return {
    available: true,
    allAgree: disagreeCount === 0,
    disagreeCount,
    rows,
    rustRaw,
  };
}

export function compareProofOpinion(
  module: WebAssembly.Module,
  tsView: ProofVerificationView,
  proofJson: string,
  overrides: { rootHex?: string; oldRootHex?: string; newRootHex?: string } = {},
): SecondOpinionResult {
  try {
    const rust = callRustSecondOpinion(module, {
      kind: "proof",
      proofJson,
      rootOverride: overrides.rootHex?.trim() || null,
      oldRootOverride: overrides.oldRootHex?.trim() || null,
      newRootOverride: overrides.newRootHex?.trim() || null,
    });

    const rows: ComparisonRow[] = [
      {
        labelEn: "Verification Verdict",
        labelDe: "Prüfergebnis",
        typescript: fmtBool(tsView.verified),
        rust: fmtBool(Boolean(rust.verified)),
        agree: tsView.verified === Boolean(rust.verified),
      },
      {
        labelEn: "Proof Type",
        labelDe: "Beweistyp",
        typescript: tsView.type,
        rust: String(rust.type ?? "unknown"),
        agree: tsView.type === String(rust.type ?? ""),
      },
    ];

    if (tsView.type === "inclusion") {
      const tsRoot = (tsView.expectedRoot ?? "").toUpperCase();
      const rsRoot = String(rust.expectedRoot ?? "").toUpperCase();
      rows.push(
        {
          labelEn: "MMR Size / Leaf Pos",
          labelDe: "MMR-Größe / Blatt-Pos.",
          typescript: `${tsView.mmrSize ?? "-"} / #${tsView.leafPosition ?? "-"}`,
          rust: `${rust.mmrSize ?? "-"} / #${rust.leafPosition ?? "-"}`,
          agree: tsView.mmrSize === rust.mmrSize && tsView.leafPosition === rust.leafPosition,
        },
        {
          labelEn: "Expected Root",
          labelDe: "Erwarteter Root",
          typescript: tsRoot || "—",
          rust: rsRoot || "—",
          agree: tsRoot === rsRoot,
        },
      );
    } else {
      const tsOld = (tsView.oldRoot ?? "").toUpperCase();
      const rsOld = String(rust.oldRoot ?? "").toUpperCase();
      const tsNew = (tsView.newRoot ?? "").toUpperCase();
      const rsNew = String(rust.newRoot ?? "").toUpperCase();
      rows.push(
        {
          labelEn: "Size Range",
          labelDe: "Größenbereich",
          typescript: `${tsView.oldSize ?? "-"} → ${tsView.newSize ?? "-"}`,
          rust: `${rust.oldSize ?? "-"} → ${rust.newSize ?? "-"}`,
          agree: tsView.oldSize === rust.oldSize && tsView.newSize === rust.newSize,
        },
        {
          labelEn: "Old Root",
          labelDe: "Alter Root",
          typescript: tsOld || "—",
          rust: rsOld || "—",
          agree: tsOld === rsOld,
        },
        {
          labelEn: "New Root",
          labelDe: "Neuer Root",
          typescript: tsNew || "—",
          rust: rsNew || "—",
          agree: tsNew === rsNew,
        },
      );
    }

    return makeResult(rows, rust);
  } catch (err) {
    return {
      available: false,
      allAgree: false,
      disagreeCount: 0,
      rows: [],
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export function compareSnapshotOpinion(
  module: WebAssembly.Module,
  tsView: SnapshotVerificationView,
  request: {
    snapshotHex: string;
    publicKeyPem?: string;
    signerTrustPem?: string;
    tsaTrustPem?: string;
    ersHex?: string;
  },
): SecondOpinionResult {
  try {
    const rust = callRustSecondOpinion(module, {
      kind: "snapshot",
      snapshotHex: request.snapshotHex,
      publicKeyPem: request.publicKeyPem?.trim() || null,
      signerTrustPem: request.signerTrustPem?.trim() || null,
      tsaTrustPem: request.tsaTrustPem?.trim() || null,
      ersHex: request.ersHex?.trim() || null,
    });

    const rsOverall = typeof rust.overallValid === "boolean" ? rust.overallValid : null;
    const rsLocal = typeof rust.localSignatureValid === "boolean" ? rust.localSignatureValid : null;
    const rsTsa = typeof rust.rfc3161Valid === "boolean" ? rust.rfc3161Valid : null;
    const rsCert = typeof rust.signerCertificateTrusted === "boolean" ? rust.signerCertificateTrusted : null;
    const rsErs = typeof rust.ersValid === "boolean" ? rust.ersValid : null;

    const rows: ComparisonRow[] = [
      {
        labelEn: "Overall Verdict",
        labelDe: "Gesamturteil",
        typescript: fmtBool(tsView.overallValid),
        rust: fmtBool(rsOverall),
        agree: tsView.overallValid === rsOverall,
      },
      {
        labelEn: "Envelope Parsed",
        labelDe: "Envelope geparst",
        typescript: fmtBool(tsView.parsed),
        rust: fmtBool(Boolean(rust.parsed)),
        agree: tsView.parsed === Boolean(rust.parsed),
      },
    ];

    if (tsView.parsed || rust.parsed) {
      rows.push(
        {
          labelEn: "Algorithm",
          labelDe: "Algorithmus",
          typescript: tsView.algorithmName,
          rust: String(rust.algorithmName ?? "—"),
          agree: tsView.algorithmOid === String(rust.algorithmOid ?? ""),
        },
        {
          labelEn: "Snapshot Root",
          labelDe: "Snapshot-Root",
          typescript: tsView.record?.rootHex ?? "—",
          rust: String(rust.rootHex ?? "—"),
          agree: (tsView.record?.rootHex ?? "") === String(rust.rootHex ?? ""),
        },
        {
          labelEn: "Local Signature",
          labelDe: "Lokale Signatur",
          typescript: fmtBool(tsView.localSignatureValid),
          rust: fmtBool(rsLocal),
          agree: tsView.localSignatureValid === rsLocal,
        },
      );

      if (tsView.rfc3161?.present || rust.rfc3161Present) {
        rows.push({
          labelEn: "RFC 3161 Timestamp",
          labelDe: "RFC-3161-Zeitstempel",
          typescript: fmtBool(tsView.rfc3161?.valid),
          rust: fmtBool(rsTsa),
          agree: (tsView.rfc3161?.valid ?? null) === rsTsa,
        });
      }

      if (tsView.signerCert?.present || rust.signerCertPresent) {
        rows.push({
          labelEn: "Signer Certificate Chain",
          labelDe: "Signierer-Zertifikatskette",
          typescript: fmtBool(tsView.signerCert?.trusted),
          rust: fmtBool(rsCert),
          agree: (tsView.signerCert?.trusted ?? null) === rsCert,
        });
      }

      if (tsView.ers?.present || rust.ersPresent) {
        rows.push({
          labelEn: "RFC 4998 Evidence Record",
          labelDe: "RFC-4998-Evidence-Record",
          typescript: `${fmtBool(tsView.ers?.valid)} (${tsView.ers?.chainCount ?? 0} chains, ${tsView.ers?.archiveTimeStamps.length ?? 0} ATS)`,
          rust: `${fmtBool(rsErs)} (${rust.ersChainCount ?? 0} chains, ${rust.ersAtsCount ?? 0} ATS)`,
          agree:
            (tsView.ers?.valid ?? null) === rsErs &&
            (tsView.ers?.chainCount ?? 0) === Number(rust.ersChainCount ?? 0) &&
            (tsView.ers?.archiveTimeStamps.length ?? 0) === Number(rust.ersAtsCount ?? 0),
        });
      }
    }

    return makeResult(rows, rust);
  } catch (err) {
    return {
      available: false,
      allAgree: false,
      disagreeCount: 0,
      rows: [],
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export function compareLogOpinion(
  module: WebAssembly.Module,
  tsView: SecureLogInspectionView,
  request: {
    mmrDatHex: string;
    logDatHex: string;
    logIdxHex: string;
    producersIdxHex?: string;
  },
): SecondOpinionResult {
  try {
    const rust = callRustSecondOpinion(module, {
      kind: "log",
      mmrDatHex: request.mmrDatHex,
      logDatHex: request.logDatHex,
      logIdxHex: request.logIdxHex,
      producersIdxHex: request.producersIdxHex ?? null,
    });

    const rows: ComparisonRow[] = [
      {
        labelEn: "Log Verified",
        labelDe: "Log verifiziert",
        typescript: fmtBool(tsView.verified),
        rust: fmtBool(Boolean(rust.verified)),
        agree: tsView.verified === Boolean(rust.verified),
      },
      {
        labelEn: "MMR Size / Leaves",
        labelDe: "MMR-Größe / Einträge",
        typescript: `${tsView.mmrSize} / ${tsView.leafCount}`,
        rust: `${rust.mmrSize ?? "-"} / ${rust.leafCount ?? "-"}`,
        agree: tsView.mmrSize === rust.mmrSize && tsView.leafCount === rust.leafCount,
      },
      {
        labelEn: "Recomputed Root",
        labelDe: "Berechneter Root",
        typescript: tsView.rootHex,
        rust: String(rust.rootHex ?? "—"),
        agree: tsView.rootHex === String(rust.rootHex ?? ""),
      },
      {
        labelEn: "Entries Checked / Failed",
        labelDe: "Einträge geprüft / fehlerhaft",
        typescript: `${tsView.entriesChecked} / ${tsView.entriesFailed}`,
        rust: `${rust.entriesChecked ?? "-"} / ${rust.entriesFailed ?? "-"}`,
        agree:
          tsView.entriesChecked === rust.entriesChecked &&
          tsView.entriesFailed === rust.entriesFailed,
      },
    ];

    return makeResult(rows, rust);
  } catch (err) {
    return {
      available: false,
      allAgree: false,
      disagreeCount: 0,
      rows: [],
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
