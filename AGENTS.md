# AGENTS.md

Guidance for AI coding agents working in this repository (`Vanaheimr/MMRValidator`).

## Project Overview

`MMRValidator` is a 100% static, zero-telemetry client-side browser validator for Vanaheimr **Merkle Mountain Range (MMR)** artifacts (in the visual and architectural spirit of `Vanaheimr/MetrologicalCBORValidator`), deployed to GitHub Pages (`https://vanaheimr.github.io/MMRValidator/`):

- Built on `@vanaheimr/mmr/browser` + `@vanaheimr/mmr/asn1` (pure-TS `@noble/*`) **and** an independent **Rust/WebAssembly Second Opinion** (`rust/second-opinion` → `dist/second-opinion.wasm`, `vanaheimr-mmr` compiled to `wasm32-unknown-unknown` with 0 imports)
- Bundled with `esbuild` + `cargo` into a minimal static `dist/` directory (`index.html`, `app.js`, `app.js.map`, `styles.css`, `second-opinion.wasm`, `LICENSE`, `NOTICE`)
- Three interactive modes plus global `.mmrbundle` (`VHRBND01` PKZIP) import/export:
  1. **Verify Proof (`VHRPRF01`)** — Inclusion & Consistency proof verification, interactive SVG mountain/proof diagram, 1-Bit Tamper Lab, `.vhrprf01.json` & JSON validation report export
  2. **Snapshot & ERS (`VHRSGN01` / RFC 3161 / RFC 4998)** — Verification across all 22 algorithms (Classical, PQC ML-DSA/SLH-DSA, and all 8 `VHRHYB01` Hybrids), X.509 certificate & trust-anchor inspection, RFC 3161 timestamp, multi-chain RFC 4998 ERS timeline, color-coded `VHRSGN01`/`VHRHYB01` byte-offset hexdump inspector, `.snap`/`.pub.pem`/`.ers` downloads, and 1-Bit Tamper Lab (`Record` / `Classical Sig` / `PQC Sig`)
  3. **MMR Playground & SecureLog Inspector** — Pure-browser verification of dropped `mmr.dat` / `log.dat` / `log.idx` / `producers.idx` files, interactive clickable SVG mountain visualizer, in-browser `VHRPRF01` proof export, in-browser snapshot signing, and complete self-contained `.mmrbundle` ZIP export
- Full live **English / Deutsch (`EN`/`DE`)** switching (`localStorage` key `mmr.language`) and automatic **Light / Dark** theme

## Repository Layout

```text
├── src/
│   ├── index.html                     # Single-page UI with strict CSP (connect-src 'self')
│   ├── styles.css                     # Vanaheimr Light/Dark theme + SVG mountain + hexdump styles
│   ├── app.ts                         # Browser UI controller, drag-and-drop, Tamper Lab, Playground, .mmrbundle
│   ├── validator-core.ts              # Pure verification engine (VHRPRF01, VHRSGN01/ERS, SecureLog files, tamper helpers)
│   ├── second-opinion.ts              # Rust/WASM second-opinion loader & verdict comparator
│   ├── hexdump.ts                     # Color-coded VHRSGN01 / VHRHYB01 byte-offset annotator & renderer
│   ├── bundle.ts                      # Zero-dependency PKZIP codec for .mmrbundle (VHRBND01) archives
│   ├── svg-mountain.ts                # Accessible interactive SVG MMR layout & renderer
│   ├── examples.ts                    # Deterministic in-browser cryptographic example generators
│   ├── i18n.ts                        # EN / DE DOM and message localization
│   └── bytes.ts / versions.d.ts       # Browser-safe hex/Base64/UTF-8/Big-Endian helpers
├── rust/second-opinion/               # Rust wasm32-unknown-unknown second-opinion verifier crate
├── scripts/
│   ├── build.mjs                      # esbuild browser bundle -> dist/
│   ├── build-rust.mjs                 # cargo build --release --locked --target wasm32-unknown-unknown -> dist/second-opinion.wasm
│   ├── check-dist.mjs                 # Verifies exact deployable dist/ file list, 0 Node leaks, 0 WASM imports, CSP
│   └── serve.mjs                      # Local static preview server (http://127.0.0.1:4173/)
├── tests/
│   ├── core.test.mjs                  # Node unit tests for proof/hybrid/ERS/WASM/ZIP/hexdump invariants
│   └── e2e.mjs                        # Real headless Chromium Playwright E2E test (0 external requests)
└── .github/workflows/                 # ci.yml, nightly.yml, pages.yml (GitHub Pages deploy)
```

## Build, Lint & Test Commands

```bash
npm ci
npm run lint             # ESLint (--max-warnings=0)
npm run typecheck        # tsc --noEmit (strict, DOM lib only, types: [])
npm run build            # typecheck + esbuild bundle + Rust WASM into dist/
npm run check:dist       # Validates dist/ contents, 0 node:* / Buffer leaks, 0 WASM imports, CSP meta tag
npm run test:unit        # Node unit tests
npm test                 # Headless Chromium E2E test against built dist/
npm run verify           # Full pipeline (lint + typecheck + build + check:dist + test:unit + test)
npm run serve            # Local preview at http://127.0.0.1:4173/
```

## Critical Invariants & Security Rules

- **Strict client-side privacy & CSP:** Keep `connect-src 'self'` (needed only for local `second-opinion.wasm` fetch) in `src/index.html`. Never introduce external fonts, CDNs, analytics, or network fetches. `tests/e2e.mjs` fails automatically if any external network request occurs.
- **Zero Node.js leaks in `dist/app.js`:** Only import `@vanaheimr/mmr/browser` and `@vanaheimr/mmr/asn1` in `src/`. Never import `node:*` or `Buffer`.
- **Clean static `dist/`:** `scripts/check-dist.mjs` enforces the exact list of deployable files in `dist/`; update it intentionally if new static assets are added.
- **Bilingual UI parity:** Any new visible text in `src/index.html` must include a `data-de="..."` attribute, and dynamic strings in `src/i18n.ts` must provide both `EN` and `DE` entries.
- **HTML escaping:** Escape every untrusted field (`signerId`, audit attributes, log payloads, warnings, errors) with `escapeHtml(...)` before inserting into `innerHTML`.

## Verification Checklist Before Finishing Changes

1. `npm run verify` passes completely (0 lint/typecheck errors, `check:dist` OK, unit tests pass, Chromium E2E passes with 0 page errors and 0 external requests).
2. Push commits to `origin`, `git1`, and `git2`.
