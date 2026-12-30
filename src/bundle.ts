import { bytesToUtf8, utf8ToBytes } from "./bytes.js";

/**
 * Pure-browser, zero-dependency standard ZIP codec for `.mmrbundle` audit archives.
 *
 * A `.mmrbundle` is a standard PKZIP archive (unzippable with any OS tool) containing:
 *   - `manifest.json` (`Format: "VHRBND01"`)
 *   - Optional `proof.vhrprf01.json`
 *   - Optional `snapshot.snap` (`VHRSGN01`)
 *   - Optional `public.pub.pem`
 *   - Optional `signer-trust.pem`, `tsa-trust.pem`
 *   - Optional `evidence.ers` (RFC 4998 DER)
 *   - Optional `log/mmr.dat`, `log/log.dat`, `log/log.idx`, `log/producers.idx`
 */

export interface MmrBundleContents {
  manifest?: Record<string, unknown>;
  proofJson?: string;
  snapshotBytes?: Uint8Array;
  publicKeyPem?: string;
  signerTrustPem?: string;
  tsaTrustPem?: string;
  ersBytes?: Uint8Array;
  log?: {
    mmrDat: Uint8Array;
    logDat: Uint8Array;
    logIdx: Uint8Array;
    producersIdx?: Uint8Array;
  };
}

// Standard IEEE 802.3 CRC-32 table
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    t[i] = c >>> 0;
  }
  return t;
})();

export function crc32(bytes: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    c = CRC_TABLE[(c ^ bytes[i]!) & 0xff]! ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

export interface ZipEntry {
  name: string;
  data: Uint8Array;
}

/**
 * Creates a standard PKZIP archive (Store method 0 — universal compatibility, zero external deps).
 */
export function createZipArchive(entries: ZipEntry[]): Uint8Array {
  const localParts: Uint8Array[] = [];
  const centralParts: Uint8Array[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBytes = utf8ToBytes(entry.name);
    const data = entry.data;
    const crc = crc32(data);

    // Local file header (30 bytes + name)
    const lfh = new Uint8Array(30 + nameBytes.length);
    const lv = new DataView(lfh.buffer);
    lv.setUint32(0, 0x04034b50, true); // signature
    lv.setUint16(4, 20, true); // version needed 2.0
    lv.setUint16(6, 0x0800, true); // UTF-8 filename flag
    lv.setUint16(8, 0, true); // compression: 0 = Store
    lv.setUint16(10, 0, true); // mod time
    lv.setUint16(12, 0, true); // mod date
    lv.setUint32(14, crc, true);
    lv.setUint32(18, data.length, true);
    lv.setUint32(22, data.length, true);
    lv.setUint16(26, nameBytes.length, true);
    lv.setUint16(28, 0, true);
    lfh.set(nameBytes, 30);

    localParts.push(lfh, data);

    // Central directory header (46 bytes + name)
    const cdh = new Uint8Array(46 + nameBytes.length);
    const cv = new DataView(cdh.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(8, 0x0800, true);
    cv.setUint16(10, 0, true);
    cv.setUint16(12, 0, true);
    cv.setUint16(14, 0, true);
    cv.setUint32(16, crc, true);
    cv.setUint32(20, data.length, true);
    cv.setUint32(24, data.length, true);
    cv.setUint16(28, nameBytes.length, true);
    cv.setUint16(30, 0, true);
    cv.setUint16(32, 0, true);
    cv.setUint16(34, 0, true);
    cv.setUint16(36, 0, true);
    cv.setUint32(38, 0, true);
    cv.setUint32(42, offset, true);
    cdh.set(nameBytes, 46);
    centralParts.push(cdh);

    offset += lfh.length + data.length;
  }

  const centralSize = centralParts.reduce((s, p) => s + p.length, 0);
  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(4, 0, true);
  ev.setUint16(6, 0, true);
  ev.setUint16(8, entries.length, true);
  ev.setUint16(10, entries.length, true);
  ev.setUint32(12, centralSize, true);
  ev.setUint32(16, offset, true);
  ev.setUint16(20, 0, true);

  const totalLen = offset + centralSize + eocd.length;
  const out = new Uint8Array(totalLen);
  let pos = 0;
  for (const p of localParts) {
    out.set(p, pos);
    pos += p.length;
  }
  for (const p of centralParts) {
    out.set(p, pos);
    pos += p.length;
  }
  out.set(eocd, pos);
  return out;
}

async function inflateRawBytes(compressed: Uint8Array): Promise<Uint8Array> {
  if (typeof DecompressionStream === "undefined") {
    throw new Error("ZIP deflate-raw entry requires DecompressionStream support.");
  }
  const ds = new DecompressionStream("deflate-raw");
  const writer = ds.writable.getWriter();
  const copy = new Uint8Array(compressed.length);
  copy.set(compressed);
  void writer.write(copy).then(() => writer.close());
  const reader = ds.readable.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    total += value.length;
    if (total > 64 * 1024 * 1024) {
      throw new Error("ZIP entry exceeds 64 MiB safety limit.");
    }
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

/**
 * Parses a PKZIP archive (supports Store method 0 and Deflate method 8 via native DecompressionStream).
 */
export async function parseZipArchive(zipBytes: Uint8Array): Promise<Map<string, Uint8Array>> {
  const view = new DataView(zipBytes.buffer, zipBytes.byteOffset, zipBytes.byteLength);
  // Find End of Central Directory signature 0x06054b50 from the end
  let eocdOff = -1;
  const minOff = Math.max(0, zipBytes.length - 65557);
  for (let i = zipBytes.length - 22; i >= minOff; i--) {
    if (view.getUint32(i, true) === 0x06054b50) {
      eocdOff = i;
      break;
    }
  }
  if (eocdOff < 0) {
    throw new Error("Invalid .mmrbundle archive: ZIP End-of-Central-Directory not found.");
  }

  const entryCount = view.getUint16(eocdOff + 10, true);
  const cdOffset = view.getUint32(eocdOff + 16, true);
  if (entryCount > 256) {
    throw new Error(`Archive contains too many entries (${entryCount}, max 256).`);
  }

  const files = new Map<string, Uint8Array>();
  let off = cdOffset;
  for (let i = 0; i < entryCount; i++) {
    if (off + 46 > zipBytes.length || view.getUint32(off, true) !== 0x02014b50) {
      throw new Error("Corrupted ZIP central directory header.");
    }
    const method = view.getUint16(off + 10, true);
    const expectedCrc = view.getUint32(off + 16, true);
    const compSize = view.getUint32(off + 20, true);
    const uncompSize = view.getUint32(off + 24, true);
    const nameLen = view.getUint16(off + 28, true);
    const extraLen = view.getUint16(off + 30, true);
    const commentLen = view.getUint16(off + 32, true);
    const localOff = view.getUint32(off + 42, true);

    if (uncompSize > 64 * 1024 * 1024) {
      throw new Error("ZIP entry exceeds 64 MiB limit.");
    }

    const name = bytesToUtf8(zipBytes.subarray(off + 46, off + 46 + nameLen)).replaceAll("\\", "/");
    off += 46 + nameLen + extraLen + commentLen;

    if (name.endsWith("/")) continue;
    if (localOff + 30 > zipBytes.length || view.getUint32(localOff, true) !== 0x04034b50) {
      throw new Error(`Corrupted local file header for "${name}".`);
    }
    const lNameLen = view.getUint16(localOff + 26, true);
    const lExtraLen = view.getUint16(localOff + 28, true);
    const dataStart = localOff + 30 + lNameLen + lExtraLen;
    if (dataStart + compSize > zipBytes.length) {
      throw new Error(`Truncated ZIP entry data for "${name}".`);
    }
    const rawSlice = zipBytes.subarray(dataStart, dataStart + compSize);

    let data: Uint8Array;
    if (method === 0) {
      data = new Uint8Array(rawSlice);
    } else if (method === 8) {
      data = await inflateRawBytes(rawSlice);
    } else {
      throw new Error(`Unsupported ZIP compression method ${method} for "${name}".`);
    }

    if (crc32(data) !== expectedCrc) {
      throw new Error(`CRC-32 mismatch for "${name}" inside .mmrbundle.`);
    }
    files.set(name, data);
  }

  return files;
}

/**
 * Packs a portable `.mmrbundle` ZIP archive (`VHRBND01`) containing any combination of
 * proof, signed snapshot, public key, trust anchors, RFC 4998 ERS, and SecureLog files.
 */
export function exportMmrBundle(bundle: MmrBundleContents): Uint8Array {
  const entries: ZipEntry[] = [];
  const included: string[] = [];

  if (bundle.proofJson) {
    entries.push({ name: "proof.vhrprf01.json", data: utf8ToBytes(bundle.proofJson) });
    included.push("proof.vhrprf01.json");
  }
  if (bundle.snapshotBytes && bundle.snapshotBytes.length > 0) {
    entries.push({ name: "snapshot.snap", data: bundle.snapshotBytes });
    included.push("snapshot.snap");
  }
  if (bundle.publicKeyPem?.trim()) {
    entries.push({ name: "public.pub.pem", data: utf8ToBytes(bundle.publicKeyPem.trim() + "\n") });
    included.push("public.pub.pem");
  }
  if (bundle.signerTrustPem?.trim()) {
    entries.push({ name: "signer-trust.pem", data: utf8ToBytes(bundle.signerTrustPem.trim() + "\n") });
    included.push("signer-trust.pem");
  }
  if (bundle.tsaTrustPem?.trim()) {
    entries.push({ name: "tsa-trust.pem", data: utf8ToBytes(bundle.tsaTrustPem.trim() + "\n") });
    included.push("tsa-trust.pem");
  }
  if (bundle.ersBytes && bundle.ersBytes.length > 0) {
    entries.push({ name: "evidence.ers", data: bundle.ersBytes });
    included.push("evidence.ers");
  }
  if (bundle.log) {
    entries.push({ name: "log/mmr.dat", data: bundle.log.mmrDat });
    entries.push({ name: "log/log.dat", data: bundle.log.logDat });
    entries.push({ name: "log/log.idx", data: bundle.log.logIdx });
    included.push("log/mmr.dat", "log/log.dat", "log/log.idx");
    if (bundle.log.producersIdx && bundle.log.producersIdx.length > 0) {
      entries.push({ name: "log/producers.idx", data: bundle.log.producersIdx });
      included.push("log/producers.idx");
    }
  }

  const manifest = {
    Format: "VHRBND01",
    CreatedAt: new Date().toISOString(),
    Generator: "Vanaheimr MMRValidator",
    Files: included,
    ...(bundle.manifest ?? {}),
  };
  entries.unshift({
    name: "manifest.json",
    data: utf8ToBytes(JSON.stringify(manifest, null, 2) + "\n"),
  });

  return createZipArchive(entries);
}

/**
 * Unpacks a `.mmrbundle` ZIP archive into structured validator inputs.
 */
export async function importMmrBundle(zipBytes: Uint8Array): Promise<MmrBundleContents> {
  const files = await parseZipArchive(zipBytes);
  const out: MmrBundleContents = {};

  const getByBasename = (exact: string, fallbackSuffix?: string): Uint8Array | undefined => {
    if (files.has(exact)) return files.get(exact);
    if (fallbackSuffix) {
      for (const [k, v] of files.entries()) {
        const lower = k.toLowerCase();
        if (lower === fallbackSuffix || lower.endsWith(`/${fallbackSuffix}`) || lower.endsWith(fallbackSuffix)) {
          return v;
        }
      }
    }
    return undefined;
  };

  const manifestBytes = getByBasename("manifest.json", "manifest.json");
  if (manifestBytes) {
    try {
      out.manifest = JSON.parse(bytesToUtf8(manifestBytes)) as Record<string, unknown>;
    } catch {
      // ignore non-JSON manifest
    }
  }

  const proofBytes = getByBasename("proof.vhrprf01.json", ".vhrprf01.json") ?? getByBasename("proof.json", "proof.json");
  if (proofBytes) out.proofJson = bytesToUtf8(proofBytes);

  const snapBytes = getByBasename("snapshot.snap", ".snap");
  if (snapBytes) out.snapshotBytes = snapBytes;

  const pubBytes = getByBasename("public.pub.pem", ".pub.pem");
  if (pubBytes) out.publicKeyPem = bytesToUtf8(pubBytes);

  const signerTrustBytes = getByBasename("signer-trust.pem", "signer-trust.pem");
  if (signerTrustBytes) out.signerTrustPem = bytesToUtf8(signerTrustBytes);

  const tsaTrustBytes = getByBasename("tsa-trust.pem", "tsa-trust.pem");
  if (tsaTrustBytes) out.tsaTrustPem = bytesToUtf8(tsaTrustBytes);

  const ersBytes = getByBasename("evidence.ers", ".ers");
  if (ersBytes) out.ersBytes = ersBytes;

  const mmrDat = getByBasename("log/mmr.dat", "mmr.dat");
  const logDat = getByBasename("log/log.dat", "log.dat");
  const logIdx = getByBasename("log/log.idx", "log.idx");
  if (mmrDat && logDat && logIdx) {
    out.log = {
      mmrDat,
      logDat,
      logIdx,
      producersIdx: getByBasename("log/producers.idx", "producers.idx"),
    };
  }

  return out;
}
