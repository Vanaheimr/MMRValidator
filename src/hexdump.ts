import { bytesToUtf8, readInt32BE } from "./bytes.js";

export type ByteRegionKind =
  | "magic"
  | "record"
  | "tsa"
  | "oid"
  | "sig"
  | "sig-classical"
  | "sig-pqc"
  | "cert"
  | "len";

export interface ByteRegion {
  readonly id: string;
  readonly labelEn: string;
  readonly labelDe: string;
  readonly kind: ByteRegionKind;
  readonly start: number;
  readonly end: number; // exclusive
}

/**
 * Splits a `VHRSGN01` SignedSnapshot byte buffer into exact annotated byte ranges
 * (including `VHRHYB01` classical vs PQC signature halves!).
 */
export function annotateSignedSnapshotBytes(bytes: Uint8Array): ByteRegion[] {
  const regions: ByteRegion[] = [];
  if (bytes.length < 8 || bytesToUtf8(bytes.subarray(0, 8)) !== "VHRSGN01") {
    return regions;
  }
  regions.push({
    id: "magic",
    labelEn: 'Magic ("VHRSGN01")',
    labelDe: 'Magic ("VHRSGN01")',
    kind: "magic",
    start: 0,
    end: 8,
  });

  let off = 8;
  const readSection = (
    id: string,
    labelEn: string,
    labelDe: string,
    kind: ByteRegionKind,
  ): { dataStart: number; dataLen: number } | null => {
    if (off + 4 > bytes.length) return null;
    const len = readInt32BE(bytes, off);
    regions.push({
      id: `${id}-len`,
      labelEn: `${labelEn} length (${len} B)`,
      labelDe: `${labelDe}-Länge (${len} B)`,
      kind: "len",
      start: off,
      end: off + 4,
    });
    off += 4;
    if (len < 0 || off + len > bytes.length) return null;
    const dataStart = off;
    if (len > 0) {
      regions.push({
        id,
        labelEn: `${labelEn} (${len} B)`,
        labelDe: `${labelDe} (${len} B)`,
        kind,
        start: off,
        end: off + len,
      });
    }
    off += len;
    return { dataStart, dataLen: len };
  };

  readSection("record", "SnapshotRecord", "SnapshotRecord", "record");
  readSection("tsa", "RFC 3161 Token", "RFC-3161-Token", "tsa");
  readSection("oid", "Algorithm OID", "Algorithmus-OID", "oid");

  // Signature section — split further if VHRHYB01 hybrid signature!
  if (off + 4 <= bytes.length) {
    const sigLen = readInt32BE(bytes, off);
    regions.push({
      id: "sig-len",
      labelEn: `Signature length (${sigLen} B)`,
      labelDe: `Signatur-Länge (${sigLen} B)`,
      kind: "len",
      start: off,
      end: off + 4,
    });
    off += 4;
    if (sigLen >= 0 && off + sigLen <= bytes.length) {
      const sigStart = off;
      if (sigLen >= 16 && bytesToUtf8(bytes.subarray(sigStart, sigStart + 8)) === "VHRHYB01") {
        regions.push({
          id: "hyb-magic",
          labelEn: 'Hybrid Magic ("VHRHYB01")',
          labelDe: 'Hybrid-Magic ("VHRHYB01")',
          kind: "magic",
          start: sigStart,
          end: sigStart + 8,
        });
        const cLen = readInt32BE(bytes, sigStart + 8);
        regions.push({
          id: "hyb-c-len",
          labelEn: `Classical sig len (${cLen} B)`,
          labelDe: `Klassische Sig-Länge (${cLen} B)`,
          kind: "len",
          start: sigStart + 8,
          end: sigStart + 12,
        });
        if (cLen >= 0 && sigStart + 12 + cLen + 4 <= sigStart + sigLen) {
          regions.push({
            id: "hyb-classical",
            labelEn: `Classical Signature (${cLen} B)`,
            labelDe: `Klassische Signatur (${cLen} B)`,
            kind: "sig-classical",
            start: sigStart + 12,
            end: sigStart + 12 + cLen,
          });
          const pOff = sigStart + 12 + cLen;
          const pLen = readInt32BE(bytes, pOff);
          regions.push({
            id: "hyb-p-len",
            labelEn: `PQC sig len (${pLen} B)`,
            labelDe: `PQC-Sig-Länge (${pLen} B)`,
            kind: "len",
            start: pOff,
            end: pOff + 4,
          });
          if (pLen >= 0 && pOff + 4 + pLen <= sigStart + sigLen) {
            regions.push({
              id: "hyb-pqc",
              labelEn: `Post-Quantum Signature (${pLen} B)`,
              labelDe: `Post-Quantum-Signatur (${pLen} B)`,
              kind: "sig-pqc",
              start: pOff + 4,
              end: pOff + 4 + pLen,
            });
          }
        }
      } else if (sigLen > 0) {
        regions.push({
          id: "sig",
          labelEn: `Local Signature (${sigLen} B)`,
          labelDe: `Lokale Signatur (${sigLen} B)`,
          kind: "sig",
          start: sigStart,
          end: sigStart + sigLen,
        });
      }
      off += sigLen;
    }
  }

  readSection("cert", "X.509 Signer Cert", "X.509-Signierer-Zertifikat", "cert");
  return regions;
}

function esc(s: string): string {
  return s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
}

/**
 * Renders an interactive, color-coded canonical hex + ASCII dump with clickable region legend.
 * Caps visible rows cleanly for huge PQC signatures (e.g. SLH-DSA) with an option to expand.
 */
export function renderAnnotatedHexdump(
  bytes: Uint8Array,
  regions: ByteRegion[],
  lang: "en" | "de",
  maxBytes = 512,
  activeRegionId?: string,
): string {
  if (bytes.length === 0) return "";
  const showLen = Math.min(bytes.length, maxBytes);

  // Build quick byte -> region lookup for the rendered slice
  const byByte = new Array<ByteRegion | undefined>(showLen);
  for (const r of regions) {
    const s = Math.max(0, r.start);
    const e = Math.min(showLen, r.end);
    for (let i = s; i < e; i++) byByte[i] = r;
  }

  const legendItems = regions
    .filter((r) => r.kind !== "len")
    .map((r) => {
      const label = lang === "de" ? r.labelDe : r.labelEn;
      const active = activeRegionId === r.id ? " hex-chip-active" : "";
      return `<button type="button" class="hex-chip hex-k-${r.kind}${active}" data-region-id="${esc(r.id)}" title="0x${r.start.toString(16)}..0x${r.end.toString(16)} (${r.end - r.start} B)">${esc(label)} <span class="hex-off">0x${r.start.toString(16)}</span></button>`;
    })
    .join("");

  const lines: string[] = [];
  for (let row = 0; row < showLen; row += 16) {
    const addr = row.toString(16).padStart(6, "0");
    let hexCols = "";
    let asciiCols = "";
    for (let c = 0; c < 16; c++) {
      const idx = row + c;
      if (c === 8) hexCols += " ";
      if (idx < showLen) {
        const b = bytes[idx]!;
        const reg = byByte[idx];
        const cls = reg
          ? `hex-b hex-k-${reg.kind}${activeRegionId === reg.id ? " hex-b-active" : ""}`
          : "hex-b";
        const tip = reg
          ? `0x${idx.toString(16)} (${idx}): ${lang === "de" ? reg.labelDe : reg.labelEn}`
          : `0x${idx.toString(16)} (${idx})`;
        hexCols += `<span class="${cls}" title="${esc(tip)}">${b.toString(16).padStart(2, "0")}</span> `;
        const ch = b >= 0x20 && b <= 0x7e ? esc(String.fromCharCode(b)) : ".";
        asciiCols += `<span class="${cls}">${ch}</span>`;
      } else {
        hexCols += "   ";
        asciiCols += " ";
      }
    }
    lines.push(`<div class="hex-row"><span class="hex-addr">${addr}</span>  <span class="hex-bytes">${hexCols}</span> <span class="hex-ascii">${asciiCols}</span></div>`);
  }

  const truncBanner =
    bytes.length > showLen
      ? `<div class="hex-trunc"><span>${
          lang === "de"
            ? `Zeige ${showLen} von ${bytes.length} Bytes.`
            : `Showing ${showLen} of ${bytes.length} bytes.`
        }</span> <button type="button" class="mini-btn" data-action="expand-hexdump">${
          lang === "de" ? "Alle Bytes anzeigen" : "Show all bytes"
        }</button></div>`
      : "";

  return `
    <div class="hexdump-box" data-testid="snapshot-hexdump">
      <div class="hex-legend">${legendItems}</div>
      <div class="hex-grid" role="region" aria-label="Hexdump">${lines.join("")}</div>
      ${truncBanner}
    </div>
  `;
}
