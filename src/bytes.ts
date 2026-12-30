/**
 * Browser-safe binary, hex, Base64, and UTF-8 helpers (zero Node.js Buffer dependency).
 */

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0").toUpperCase();
  }
  return out;
}

export function hexToBytes(input: string): Uint8Array {
  const cleaned = input.replace(/[\s:_-]+/g, "").replace(/^0x/i, "");
  if (cleaned.length === 0) return new Uint8Array(0);
  if (cleaned.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(cleaned)) {
    throw new Error("Invalid hexadecimal string.");
  }
  const out = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(cleaned.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

export function base64ToBytes(input: string): Uint8Array {
  const cleaned = input.replace(/\s+/g, "");
  const bin = atob(cleaned);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

/**
 * Parses hex (with optional spaces/colons/0x) OR PEM OR Base64 text into raw bytes.
 */
export function parseBinaryText(input: string): Uint8Array {
  const trimmed = input.trim();
  if (trimmed.length === 0) return new Uint8Array(0);

  // Strip PEM armour if present
  if (trimmed.includes("-----BEGIN ")) {
    const body = trimmed
      .replace(/-----BEGIN [^-]+-----/g, "")
      .replace(/-----END [^-]+-----/g, "")
      .replace(/\s+/g, "");
    return base64ToBytes(body);
  }

  // Try hex first if every non-whitespace/colon/dash char is hex and even length
  const hexCandidate = trimmed.replace(/[\s:_-]+/g, "").replace(/^0x/i, "");
  if (hexCandidate.length > 0 && hexCandidate.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(hexCandidate)) {
    return hexToBytes(hexCandidate);
  }

  // Fallback to Base64
  return base64ToBytes(trimmed);
}

export function utf8ToBytes(str: string): Uint8Array {
  return new TextEncoder().encode(str);
}

export function bytesToUtf8(bytes: Uint8Array): string {
  return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
}

export function shortHex(hex: string, head = 12, tail = 8): string {
  if (hex.length <= head + tail + 3) return hex;
  return `${hex.slice(0, head)}…${hex.slice(-tail)}`;
}

export function readUint16BE(b: Uint8Array, off: number): number {
  return ((b[off]! << 8) | b[off + 1]!) >>> 0;
}

export function readInt32BE(b: Uint8Array, off: number): number {
  return (b[off]! << 24) | (b[off + 1]! << 16) | (b[off + 2]! << 8) | b[off + 3]!;
}

export function readBigInt64BE(b: Uint8Array, off: number): bigint {
  const view = new DataView(b.buffer, b.byteOffset + off, 8);
  return view.getBigInt64(0, false);
}
