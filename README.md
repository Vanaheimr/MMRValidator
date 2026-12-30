# Merkle Mountain Range Validator

[![CI](https://github.com/Vanaheimr/MMRValidator/actions/workflows/ci.yml/badge.svg)](https://github.com/Vanaheimr/MMRValidator/actions/workflows/ci.yml)
[![Nightly](https://github.com/Vanaheimr/MMRValidator/actions/workflows/nightly.yml/badge.svg)](https://github.com/Vanaheimr/MMRValidator/actions/workflows/nightly.yml)
[![Conformance CI](https://img.shields.io/github/actions/workflow/status/Vanaheimr/MMRConformanceTests/ci.yml?branch=master&label=Conformance%20CI)](https://github.com/Vanaheimr/MMRConformanceTests/actions/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-vanaheimr.github.io%2FMMRValidator-2563eb)](https://vanaheimr.github.io/MMRValidator/)

**Live WebApp:** **[https://vanaheimr.github.io/MMRValidator/](https://vanaheimr.github.io/MMRValidator/)**

A static single-page browser validator for **Vanaheimr Merkle Mountain Range (MMR)** artifacts, in the spirit of [MetrologicalCBORValidator](https://github.com/Vanaheimr/MetrologicalCBORValidator). Everything runs 100% locally inside your browser with a strict Content Security Policy (`connect-src 'self'`; zero external requests); nothing is ever uploaded anywhere.

Built on **two independent implementations** running side-by-side in the browser:

- **TypeScript:** [`@vanaheimr/mmr/browser`](https://github.com/Vanaheimr/MerkleMountainRange.TS) (pure-TypeScript `@noble/*` cryptography)
- **Rust / WebAssembly Second Opinion:** [`vanaheimr-mmr`](https://github.com/Vanaheimr/MerkleMountainRange.RS) compiled to `wasm32-unknown-unknown` (`dist/second-opinion.wasm`, zero external imports) — automatically cross-checks every `VHRPRF01` proof, `VHRSGN01`/`VHRHYB01` snapshot, RFC 3161 timestamp, RFC 4998 Evidence Record, and `SecureLog` and flags any disagreement!

## Modes

1. **Verify Proof (`VHRPRF01`)** — Paste or drop an Inclusion or Consistency proof JSON exported by `vmmr prove` (`.NET`, `TypeScript`, or `Rust`):
   - Cryptographic verification against the embedded or overridden Expected Root / Old Root / New Root.
   - Interactive **SVG Merkle Mountain & Proof Diagram** highlighting the target leaf, sibling path nodes, peaks, and right-to-left peak bagging.
   - **1-Bit Tamper Lab** (`LeafHash` / `Path` / `Root`), one-click `.vhrprf01.json` download, and downloadable Validation Report JSON (`v1`).
2. **Signed Snapshot & ERS (`VHRSGN01` / RFC 3161 / RFC 4998)** — Drop or paste a `.snap` file (binary, hex, or Base64), SPKI public key PEM, optional X.509 trust anchors, and optional RFC 4998 `.ers` Evidence Record:
   - Verifies all **22 signature algorithms** — classical ECDSA (P-256/384/521), Ed25519, Ed448, FIPS 204 ML-DSA (44/65/87), FIPS 205 SLH-DSA-SHA2 (128s/f–256s/f), and all **8 Hybrid (`VHRHYB01`) Classical + Post-Quantum** algorithms.
   - Inspects `SnapshotRecord` (`VHRSNAP1` / `VHRSNAP2`) fields and canonical audit attributes, embedded RFC 3161 `TimeStampToken`, embedded X.509 signer certificate chain, and multi-chain RFC 4998 `EvidenceRecord` renewals (§5.1 + §5.2).
   - **Interactive Color-Coded Hexdump & Byte-Offset Inspector** breaking down every `VHRSGN01` envelope region (`Magic`, `SnapshotRecord`, `RFC 3161 Token`, `Algorithm OID`, `Classical Sig`, `Post-Quantum Sig`, `X.509 Cert`) with clickable highlight chips.
   - **1-Bit Tamper Lab** (`Record`, `Classical Sig`, `PQC Sig`) and one-click `.snap`, `.pub.pem`, `.ers`, and Validation Report downloads.
3. **MMR Playground & SecureLog Inspector** —
   - Drop real on-disk `SecureLog` files (`mmr.dat`, `log.dat`, `log.idx`, optional `producers.idx`) for 100% client-side hash verification and replay-protection inspection.
   - Or append live entries in the browser, click any SVG mountain node to inspect its 1-based position, height, and SHA-256 hash, export `VHRPRF01` proofs, sign snapshots directly in the browser, or download a complete self-contained verifiable **`.mmrbundle`** archive.

## Portable `.mmrbundle` Audit Archives (`VHRBND01`)

Click **Open `.mmrbundle`** (or drag-and-drop a `.mmrbundle` anywhere on the page) to load a standard PKZIP audit bundle containing `manifest.json`, `proof.vhrprf01.json`, `snapshot.snap`, `public.pub.pem`, trust anchors, `evidence.ers`, and `log/{mmr.dat,log.dat,log.idx,producers.idx}` in one step — or click **Export `.mmrbundle`** to package your active artifacts for offline sharing and verification.

## Language & Theme

- Switch between **English** and **Deutsch** in the header (persisted in `localStorage` under `mmr.language`; live in-place switching without re-running crypto).
- Automatic Light & Dark mode via `prefers-color-scheme`.

## Development & Verification

```bash
npm install

# Build static deployable site into dist/
npm run build

# Serve dist/ locally on http://127.0.0.1:4173/
npm run serve

# Full verification (lint, typecheck, build, check:dist, unit tests, Chromium E2E)
npm run verify
```

## Related Repositories

- [Vanaheimr/MMRConformanceTests](https://github.com/Vanaheimr/MMRConformanceTests) — Formal specification (`SPEC.md`), golden vectors, 3-way conformance tests, NIST ACVP KATs & benchmarks
- [Vanaheimr/MerkleMountainRange.NET](https://github.com/Vanaheimr/MerkleMountainRange.NET) — C# / .NET 11 implementation
- [Vanaheimr/MerkleMountainRange.TS](https://github.com/Vanaheimr/MerkleMountainRange.TS) — TypeScript (Node & Browser) implementation
- [Vanaheimr/MerkleMountainRange.RS](https://github.com/Vanaheimr/MerkleMountainRange.RS) — Rust implementation
