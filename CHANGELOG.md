# Changelog

All notable changes to `MMRValidator` are documented in this file.

## [1.0.0] - 2026-12-30

### Added
- Initial release of the static client-side **Merkle Mountain Range Validator** built on `@vanaheimr/mmr/browser`.
- **Verify Proof (`VHRPRF01`)** mode for Inclusion and Consistency proofs with SVG mountain/proof visualization, 1-bit Tamper Lab, and Validation Report JSON export.
- **Signed Snapshot & ERS (`VHRSGN01` / `VHRSNAP1` / `VHRSNAP2` / RFC 3161 / RFC 4998)** mode supporting all 22 signature algorithms (ECDSA P-256/384/521, Ed25519, Ed448, ML-DSA-44/65/87, SLH-DSA-SHA2-128s/f..256s/f, and all 8 `VHRHYB01` Hybrid Classical+PQC algorithms), X.509 certificate & trust-anchor inspection, multi-chain ERS timeline, and 1-bit Tamper Lab.
- **MMR Playground & SecureLog Inspector** mode supporting drag-and-drop verification of real `mmr.dat` / `log.dat` / `log.idx` / `producers.idx` files, live interactive SVG mountain rendering, in-browser `VHRPRF01` proof export, and in-browser snapshot signing.
- Full English / Deutsch (`EN` / `DE`) live in-place language switching and automatic Light / Dark theme.
- Unit tests, `check:dist` static bundle verification, Playwright headless Chromium E2E tests, and GitHub Actions CI + GitHub Pages deployment workflows.
