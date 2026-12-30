import {
  DefaultFrameFormat,
  InMemoryMmrStore,
  LocalSignerFactory,
  MerkleMountainRange,
  MmrPosition,
  Sha256MmrHasher,
  SignatureAlgorithm,
  SignedSnapshot,
  SnapshotRecord,
} from "@vanaheimr/mmr/browser";
import { exportMmrBundle, importMmrBundle, type MmrBundleContents } from "./bundle.js";
import { bytesToHex, shortHex, utf8ToBytes } from "./bytes.js";
import { annotateSignedSnapshotBytes, renderAnnotatedHexdump, type ByteRegion } from "./hexdump.js";
import {
  buildExampleConsistencyProofJson,
  buildExampleErsBundle,
  buildExampleGoldenSecureLog,
  buildExampleHybridSnapshot,
  buildExampleInclusionProofJson,
  buildExampleSlhDsaSnapshot,
} from "./examples.js";
import {
  applyDomLanguage,
  detectInitialLanguage,
  msg,
  saveLanguage,
  type Lang,
} from "./i18n.js";
import { computeInclusionSiblingPositions, renderMountainSvg } from "./svg-mountain.js";
import {
  compareLogOpinion,
  compareProofOpinion,
  compareSnapshotOpinion,
  loadRustSecondOpinionModule,
  type SecondOpinionResult,
} from "./second-opinion.js";
import {
  flipBitInProofJson,
  flipBitInSnapshot,
  inspectSecureLogFiles,
  parseBinaryText,
  verifyProofJson,
  verifySnapshotBundle,
  type ProofVerificationView,
  type SecureLogInspectionView,
  type SnapshotVerificationView,
} from "./validator-core.js";

type Mode = "proof" | "snapshot" | "playground";

let currentLang: Lang = detectInitialLanguage();
let rustWasmModule: WebAssembly.Module | null = null;
let lastProofView: ProofVerificationView | null = null;
let lastProofOpinion: SecondOpinionResult | null = null;
let lastSnapView: SnapshotVerificationView | null = null;
let lastSnapOpinion: SecondOpinionResult | null = null;
let lastSnapBytes: Uint8Array | null = null;
let lastSnapErsBytes: Uint8Array | null = null;
let lastSnapRegions: ByteRegion[] = [];
let lastHexMaxBytes = 512;
let lastHexActiveRegion: string | undefined;
let lastLogView: SecureLogInspectionView | null = null;
let lastLogOpinion: SecondOpinionResult | null = null;
let lastLogFilesBin: { mmrDat: Uint8Array; logDat: Uint8Array; logIdx: Uint8Array; producersIdx?: Uint8Array } | null =
  null;
let lastLogFilesHex: { mmrDatHex: string; logDatHex: string; logIdxHex: string; producersIdxHex?: string } | null =
  null;

// Interactive Playground state
const pgHasher = new Sha256MmrHasher();
let pgStore = new InMemoryMmrStore(32);
let pgMmr = new MerkleMountainRange(pgStore, pgHasher);
let pgPayloads: string[] = [];
let pgSelectedPos: number | undefined;

function el<T extends HTMLElement>(id: string): T {
  const node = document.getElementById(id);
  if (!node) throw new Error(`Missing DOM element #${id}`);
  return node as T;
}

function escapeHtml(s: string): string {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function downloadBlob(filename: string, data: Uint8Array | string, mime: string): void {
  const part = typeof data === "string" ? data : new Uint8Array(data);
  const blob = new Blob([part], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function downloadJson(filename: string, obj: unknown): void {
  downloadBlob(filename, JSON.stringify(obj, null, 2) + "\n", "application/json");
}

function setMode(mode: Mode): void {
  const panels: Record<Mode, HTMLElement> = {
    proof: el("panelProof"),
    snapshot: el("panelSnapshot"),
    playground: el("panelPlayground"),
  };
  for (const [m, panel] of Object.entries(panels) as Array<[Mode, HTMLElement]>) {
    panel.hidden = m !== mode;
  }
  const btns = document.querySelectorAll<HTMLButtonElement>(".mode-switch button");
  for (const b of btns) {
    const active = b.dataset.mode === mode;
    b.classList.toggle("active", active);
    b.setAttribute("aria-selected", String(active));
  }
}

// ============================================================================
// MODE 1: PROOF VERIFICATION RENDERER
// ============================================================================
function renderProofView(view: ProofVerificationView): void {
  const m = msg(currentLang);
  const container = el("proofResult");
  const svgWrap = el("proofSvgWrap");
  const dlBtn = el<HTMLButtonElement>("proofDownloadReport");
  dlBtn.disabled = false;
  el<HTMLButtonElement>("proofDownloadJson").disabled = false;

  const title = view.verified ? m.valid : m.invalid;
  const typeLabel = view.type === "inclusion" ? m.inclusionProof : m.consistencyProof;
  const verdictClass = view.verified ? "verdict-ok" : "verdict-error";
  const sub = view.error ? view.error : view.verified ? m.verifiedOk : m.tamperedDetected;

  let rowsHtml: string;
  if (view.type === "inclusion") {
    rowsHtml = `
      <tr><th>Format</th><td class="mono">${escapeHtml(view.format)}</td></tr>
      <tr><th>Leaf Index / Position</th><td class="mono">${view.leafIndex ?? "-"} / #${view.leafPosition ?? "-"}</td></tr>
      <tr><th>MMR Size</th><td class="mono">${view.mmrSize ?? "-"}</td></tr>
      <tr><th>Expected Root</th><td class="mono">${escapeHtml(view.expectedRoot ?? "-")}</td></tr>
      <tr><th>Leaf Hash</th><td class="mono">${escapeHtml(view.leafHash ?? "-")}</td></tr>
      <tr><th>Path Siblings (${view.path?.length ?? 0})</th><td class="mono">${(view.path ?? []).map((h) => escapeHtml(shortHex(h))).join("<br/>") || "—"}</td></tr>
      <tr><th>Peaks (${view.peaks?.length ?? 0}, idx=${view.peakIndex ?? "-"})</th><td class="mono">${(view.peaks ?? []).map((h) => escapeHtml(shortHex(h))).join("<br/>") || "—"}</td></tr>
    `;
  } else {
    rowsHtml = `
      <tr><th>Format</th><td class="mono">${escapeHtml(view.format)}</td></tr>
      <tr><th>Old Size → New Size</th><td class="mono">${view.oldSize ?? "-"} → ${view.newSize ?? "-"}</td></tr>
      <tr><th>Old Root</th><td class="mono">${escapeHtml(view.oldRoot ?? "-")}</td></tr>
      <tr><th>New Root</th><td class="mono">${escapeHtml(view.newRoot ?? "-")}</td></tr>
      <tr><th>Old Peaks (${view.oldPeaks?.length ?? 0})</th><td class="mono">${(view.oldPeaks ?? []).map((h) => escapeHtml(shortHex(h))).join("<br/>") || "—"}</td></tr>
      <tr><th>New Peaks (${view.newPeaks?.length ?? 0})</th><td class="mono">${(view.newPeaks ?? []).map((h) => escapeHtml(shortHex(h))).join("<br/>") || "—"}</td></tr>
      <tr><th>Climb Hashes (${view.climbHashes?.length ?? 0})</th><td class="mono">${(view.climbHashes ?? []).map((h) => escapeHtml(shortHex(h))).join("<br/>") || "—"}</td></tr>
    `;
  }

  container.innerHTML = `
    <div class="verdict ${verdictClass}" data-testid="proof-verdict" data-verified="${String(view.verified)}">
      <div>
        <div class="verdict-title">${escapeHtml(title)} — ${escapeHtml(typeLabel)}</div>
        <div class="verdict-sub">${escapeHtml(sub)}</div>
      </div>
      <div class="badge-row">
        <span class="badge ${view.verified ? "badge-ok" : "badge-err"}">${escapeHtml(title)}</span>
        <span class="badge badge-classical">SHA-256</span>
      </div>
    </div>
    <table class="kv-table">${rowsHtml}</table>
  `;

  // Render SVG Mountain diagram
  const mmrSize = view.type === "inclusion" ? (view.mmrSize ?? 0) : (view.newSize ?? 0);
  if (mmrSize > 0) {
    const siblings =
      view.type === "inclusion" && view.leafPosition
        ? computeInclusionSiblingPositions(view.leafPosition, mmrSize)
        : undefined;
    svgWrap.innerHTML = renderMountainSvg({
      mmrSize,
      targetLeafPos: view.type === "inclusion" ? view.leafPosition : undefined,
      proofSiblings: siblings,
      labels: {
        peak: m.peakLabel,
        leaf: m.leafLabel,
        internal: m.internalLabel,
        sibling: m.siblingLabel,
      },
    });
    svgWrap.hidden = false;
  } else {
    svgWrap.hidden = true;
  }
}

function renderSecondOpinion(
  containerId: string,
  opinion: SecondOpinionResult | null,
  testId: string,
): void {
  const wrap = el(containerId);
  if (!opinion) {
    wrap.hidden = true;
    wrap.innerHTML = "";
    return;
  }
  wrap.hidden = false;
  if (!opinion.available) {
    wrap.innerHTML = `<div class="opinion-card"><div class="opinion-head"><h3>Second Opinion (Rust/WASM)</h3><span class="badge badge-warn">${escapeHtml(opinion.error ?? "Unavailable")}</span></div></div>`;
    return;
  }

  const isDe = currentLang === "de";
  const badgeText = opinion.allAgree
    ? isDe
      ? `Übereinstimmung (${opinion.rows.length}/${opinion.rows.length})`
      : `Agreement (${opinion.rows.length}/${opinion.rows.length})`
    : isDe
      ? `Abweichung (${opinion.disagreeCount} von ${opinion.rows.length})`
      : `Disagreement (${opinion.disagreeCount} of ${opinion.rows.length})`;
  const badgeClass = opinion.allAgree ? "badge-ok" : "badge-err";
  const heading = isDe
    ? "Zweitmeinung — TypeScript vs. Rust (WebAssembly)"
    : "Second Opinion — TypeScript vs. Rust (WebAssembly)";

  const rowsHtml = opinion.rows
    .map((r) => {
      const lbl = isDe ? r.labelDe : r.labelEn;
      const tsDisplay = r.typescript.length > 26 ? shortHex(r.typescript, 12, 8) : r.typescript;
      const rsDisplay = r.rust.length > 26 ? shortHex(r.rust, 12, 8) : r.rust;
      return `<tr>
        <td>${escapeHtml(lbl)}</td>
        <td class="mono" title="${escapeHtml(r.typescript)}">${escapeHtml(tsDisplay)}</td>
        <td class="mono" title="${escapeHtml(r.rust)}">${escapeHtml(rsDisplay)}</td>
        <td class="${r.agree ? "agree-ok" : "agree-diff"}">${r.agree ? "✓" : "✗"}</td>
      </tr>`;
    })
    .join("");

  wrap.innerHTML = `
    <div class="opinion-card" data-testid="${testId}" data-agree="${String(opinion.allAgree)}">
      <div class="opinion-head">
        <h3>${escapeHtml(heading)}</h3>
        <span class="badge ${badgeClass}">${escapeHtml(badgeText)}</span>
      </div>
      <div class="entry-table-wrap">
        <table class="opinion-table">
          <thead>
            <tr>
              <th>${isDe ? "Prüfung" : "Check"}</th>
              <th>TypeScript (@vanaheimr/mmr)</th>
              <th>Rust (vanaheimr-mmr WASM)</th>
              <th>${isDe ? "Gleich" : "Match"}</th>
            </tr>
          </thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      </div>
    </div>
  `;
}

function runProofVerification(): void {
  const jsonText = el<HTMLTextAreaElement>("proofJsonInput").value.trim();
  if (!jsonText) return;
  const overrides = {
    rootHex: el<HTMLInputElement>("proofRootOverride").value,
    oldRootHex: el<HTMLInputElement>("proofOldRootOverride").value,
  };
  lastProofView = verifyProofJson(jsonText, overrides);
  lastProofOpinion = rustWasmModule
    ? compareProofOpinion(rustWasmModule, lastProofView, jsonText, overrides)
    : null;
  if (lastProofOpinion) {
    lastProofView.report.secondOpinion = {
      engine: "vanaheimr-mmr (Rust/wasm32)",
      allAgree: lastProofOpinion.allAgree,
      disagreeCount: lastProofOpinion.disagreeCount,
      rust: lastProofOpinion.rustRaw,
    };
  }
  renderProofView(lastProofView);
  renderSecondOpinion("proofSecondOpinion", lastProofOpinion, "proof-second-opinion");
}

// ============================================================================
// MODE 2: SNAPSHOT & ERS RENDERER
// ============================================================================
function renderSnapshotView(view: SnapshotVerificationView): void {
  const m = msg(currentLang);
  const container = el("snapResult");
  const dlBtn = el<HTMLButtonElement>("snapDownloadReport");
  dlBtn.disabled = false;

  const isWarnOnly = view.parsed && view.overallValid === null;
  const verdictClass = !view.parsed || view.overallValid === false
    ? "verdict-error"
    : isWarnOnly
      ? "verdict-warn"
      : "verdict-ok";
  const verdictTitle = !view.parsed || view.overallValid === false
    ? m.invalid
    : isWarnOnly
      ? m.warning
      : m.valid;
  const verdictSub = view.error
    ? view.error
    : isWarnOnly
      ? m.noPubKey
      : view.overallValid
        ? m.verifiedOk
        : m.verificationFailed;

  const famBadgeClass =
    view.algorithmFamily === "hybrid"
      ? "badge-hybrid"
      : view.algorithmFamily === "pqc"
        ? "badge-pqc"
        : "badge-classical";
  const famLabel =
    view.algorithmFamily === "hybrid"
      ? m.hybrid
      : view.algorithmFamily === "pqc"
        ? m.pqc
        : m.classical;

  let html = `
    <div class="verdict ${verdictClass}" data-testid="snapshot-verdict" data-verified="${String(view.overallValid)}">
      <div>
        <div class="verdict-title">${escapeHtml(verdictTitle)}</div>
        <div class="verdict-sub">${escapeHtml(verdictSub)}</div>
      </div>
      <div class="badge-row">
        <span class="badge ${famBadgeClass}">${escapeHtml(famLabel)}</span>
        <span class="badge badge-classical">${escapeHtml(view.algorithmName)}</span>
      </div>
    </div>
  `;

  if (view.parsed && view.record) {
    const sigBadge =
      view.localSignatureValid === true
        ? `<span class="badge badge-ok">${escapeHtml(m.localSigValid)}</span>`
        : view.localSignatureValid === false
          ? `<span class="badge badge-err">${escapeHtml(m.localSigInvalid)}</span>`
          : `<span class="badge badge-warn">${escapeHtml(m.noPubKey)}</span>`;

    const hybridRow = view.hybridInfo
      ? `<tr><th>Hybrid Components</th><td class="mono">${escapeHtml(view.hybridInfo.classicalName)} (${view.hybridInfo.classicalSigBytes} B) + ${escapeHtml(view.hybridInfo.pqcName)} (${view.hybridInfo.pqcSigBytes} B)</td></tr>`
      : "";

    const attrEntries = Object.entries(view.record.attributes);
    const attrHtml =
      attrEntries.length > 0
        ? attrEntries
            .map(([k, v]) => `<tr><th class="mono">${escapeHtml(k)}</th><td class="mono">${escapeHtml(v)}</td></tr>`)
            .join("")
        : `<tr><td colspan="2" class="empty-hint">—</td></tr>`;

    html += `
      <div class="sub-card">
        <h3>SnapshotRecord (VHRSNAP2) &amp; Signature</h3>
        <table class="kv-table">
          <tr><th>Signature Verdict</th><td>${sigBadge} (${view.signatureBytes} B)</td></tr>
          <tr><th>Algorithm OID</th><td class="mono">${escapeHtml(view.algorithmOid)}</td></tr>
          ${hybridRow}
          <tr><th>MMR Size / Leaves</th><td class="mono">${escapeHtml(view.record.mmrSize)} / ${escapeHtml(view.record.leafCount)}</td></tr>
          <tr><th>Root (SHA-256)</th><td class="mono">${escapeHtml(view.record.rootHex)}</td></tr>
          <tr><th>Created UTC</th><td class="mono">${escapeHtml(view.record.createdAtIso)}</td></tr>
          <tr><th>Signer ID</th><td class="mono">${escapeHtml(view.record.signerId)}</td></tr>
          <tr><th>Nonce</th><td class="mono">${escapeHtml(view.record.nonceHex)}</td></tr>
        </table>
      </div>
      <div class="sub-card">
        <h3>Audit Attributes (${attrEntries.length})</h3>
        <table class="kv-table">${attrHtml}</table>
      </div>
    `;

    if (view.rfc3161?.present) {
      const tsaBadge =
        view.rfc3161.valid === true
          ? `<span class="badge badge-ok">${escapeHtml(m.rfc3161Valid)}</span>`
          : `<span class="badge badge-err">${escapeHtml(m.rfc3161Invalid)}</span>`;
      html += `
        <div class="sub-card">
          <h3>RFC 3161 Timestamp Token</h3>
          <table class="kv-table">
            <tr><th>Verdict</th><td>${tsaBadge}</td></tr>
            <tr><th>GenTime UTC</th><td class="mono">${escapeHtml(view.rfc3161.timestampIso ?? "-")}</td></tr>
            <tr><th>Hash Algorithm</th><td class="mono">${escapeHtml(view.rfc3161.hashAlgorithm ?? "-")}</td></tr>
            <tr><th>Policy OID</th><td class="mono">${escapeHtml(view.rfc3161.policyOid ?? "-")}</td></tr>
            <tr><th>Serial</th><td class="mono">${escapeHtml(view.rfc3161.serialHex ?? "-")}</td></tr>
          </table>
        </div>
      `;
    }

    if (view.signerCert?.present) {
      const cBadge =
        view.signerCert.trusted === true
          ? `<span class="badge badge-ok">${escapeHtml(m.certTrusted)}</span>`
          : view.signerCert.trusted === false
            ? `<span class="badge badge-err">${escapeHtml(m.certUntrusted)}</span>`
            : `<span class="badge badge-warn">${escapeHtml(m.certNoAnchor)}</span>`;
      html += `
        <div class="sub-card">
          <h3>Embedded X.509 Signer Certificate</h3>
          <table class="kv-table">
            <tr><th>Trust Chain</th><td>${cBadge}</td></tr>
            <tr><th>Validity</th><td class="mono">${escapeHtml(view.signerCert.notBeforeIso ?? "-")} → ${escapeHtml(view.signerCert.notAfterIso ?? "-")}</td></tr>
            <tr><th>Serial</th><td class="mono">${escapeHtml(view.signerCert.serialHex ?? "-")}</td></tr>
          </table>
        </div>
      `;
    }

    if (view.ers?.present) {
      const eBadge = view.ers.valid
        ? `<span class="badge badge-ok">${escapeHtml(m.ersValid)}</span>`
        : `<span class="badge badge-err">${escapeHtml(m.ersInvalid)}</span>`;
      const atsRows = view.ers.archiveTimeStamps
        .map(
          (a) => `
          <tr>
            <td class="mono">Chain #${a.chainIndex} / ATS #${a.atsIndex}</td>
            <td class="mono">${escapeHtml(a.digestAlgorithm)}</td>
            <td class="mono">${escapeHtml(a.timestampIso ?? "-")}</td>
            <td><span class="badge ${a.valid ? "badge-ok" : "badge-err"}">${a.valid ? "OK" : escapeHtml(a.error ?? "FAIL")}</span></td>
          </tr>`,
        )
        .join("");
      html += `
        <div class="sub-card">
          <h3>RFC 4998 Evidence Record (${view.ers.chainCount} chain(s), ${view.ers.archiveTimeStamps.length} ATS)</h3>
          <div style="margin-bottom:8px">${eBadge}</div>
          <div class="entry-table-wrap">
            <table class="entry-table">
              <thead><tr><th>Chain / ATS</th><th>Digest</th><th>GenTime UTC</th><th>Status</th></tr></thead>
              <tbody>${atsRows}</tbody>
            </table>
          </div>
        </div>
      `;
    }
  }

  if (view.warnings.length > 0) {
    html += `
      <div class="sub-card">
        <h3>Diagnostics / Warnings</h3>
        <ul class="warn-list">${view.warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join("")}</ul>
      </div>
    `;
  }

  container.innerHTML = html;
}

function renderSnapshotHexdump(): void {
  const details = el<HTMLDetailsElement>("snapHexdumpDetails");
  const wrap = el("snapHexdumpWrap");
  if (!lastSnapBytes || lastSnapBytes.length === 0) {
    details.hidden = true;
    wrap.innerHTML = "";
    return;
  }
  details.hidden = false;
  wrap.innerHTML = renderAnnotatedHexdump(
    lastSnapBytes,
    lastSnapRegions,
    currentLang,
    lastHexMaxBytes,
    lastHexActiveRegion,
  );
  for (const chip of wrap.querySelectorAll<HTMLButtonElement>(".hex-chip")) {
    chip.addEventListener("click", () => {
      const id = chip.dataset.regionId;
      lastHexActiveRegion = lastHexActiveRegion === id ? undefined : id;
      renderSnapshotHexdump();
    });
  }
  const expandBtn = wrap.querySelector<HTMLButtonElement>('[data-action="expand-hexdump"]');
  if (expandBtn) {
    expandBtn.addEventListener("click", () => {
      lastHexMaxBytes = lastSnapBytes ? lastSnapBytes.length : 512;
      renderSnapshotHexdump();
    });
  }
}

function runSnapshotVerification(): void {
  const snapText = el<HTMLTextAreaElement>("snapHexInput").value.trim();
  if (!snapText) return;
  let snapshotBytes: Uint8Array;
  try {
    snapshotBytes = parseBinaryText(snapText);
  } catch (err) {
    lastSnapBytes = null;
    lastSnapErsBytes = null;
    lastSnapRegions = [];
    el<HTMLButtonElement>("snapDownloadBin").disabled = true;
    el<HTMLButtonElement>("snapDownloadPub").disabled = true;
    el<HTMLButtonElement>("snapDownloadErs").disabled = true;
    renderSnapshotHexdump();
    lastSnapView = {
      parsed: false,
      overallValid: false,
      algorithmOid: "",
      algorithmName: "Unknown",
      algorithmFamily: "unknown",
      signatureBytes: 0,
      localSignatureValid: false,
      warnings: [],
      error: `Invalid hex/Base64 snapshot input: ${err instanceof Error ? err.message : String(err)}`,
      report: { schema: "mmr-validation-report/v1", verified: false },
    };
    renderSnapshotView(lastSnapView);
    return;
  }

  let ersBytes: Uint8Array | null = null;
  const ersText = el<HTMLTextAreaElement>("ersHexInput").value.trim();
  if (ersText) {
    try {
      ersBytes = parseBinaryText(ersText);
    } catch (err) {
      lastSnapView = {
        parsed: false,
        overallValid: false,
        algorithmOid: "",
        algorithmName: "Unknown",
        algorithmFamily: "unknown",
        signatureBytes: 0,
        localSignatureValid: false,
        warnings: [],
        error: `Invalid ERS hex/Base64: ${err instanceof Error ? err.message : String(err)}`,
        report: { schema: "mmr-validation-report/v1", verified: false },
      };
      renderSnapshotView(lastSnapView);
      return;
    }
  }

  const pubKeyPem = el<HTMLTextAreaElement>("pubKeyInput").value;
  const signerTrustPem = el<HTMLTextAreaElement>("signerTrustInput").value;
  const tsaTrustPem = el<HTMLTextAreaElement>("tsaTrustInput").value;

  lastSnapBytes = snapshotBytes;
  lastSnapErsBytes = ersBytes;
  lastSnapRegions = annotateSignedSnapshotBytes(snapshotBytes);
  lastHexMaxBytes = 512;
  lastHexActiveRegion = undefined;
  el<HTMLButtonElement>("snapDownloadBin").disabled = false;
  el<HTMLButtonElement>("snapDownloadPub").disabled = pubKeyPem.trim().length === 0;
  el<HTMLButtonElement>("snapDownloadErs").disabled = !ersBytes || ersBytes.length === 0;

  lastSnapView = verifySnapshotBundle({
    snapshotBytes,
    publicKeyPem: pubKeyPem,
    signerTrustPem,
    tsaTrustPem,
    ersBytes,
  });
  lastSnapOpinion = rustWasmModule
    ? compareSnapshotOpinion(rustWasmModule, lastSnapView, {
        snapshotHex: bytesToHex(snapshotBytes),
        publicKeyPem: pubKeyPem,
        signerTrustPem,
        tsaTrustPem,
        ersHex: ersBytes ? bytesToHex(ersBytes) : undefined,
      })
    : null;
  if (lastSnapOpinion) {
    lastSnapView.report.secondOpinion = {
      engine: "vanaheimr-mmr (Rust/wasm32)",
      allAgree: lastSnapOpinion.allAgree,
      disagreeCount: lastSnapOpinion.disagreeCount,
      rust: lastSnapOpinion.rustRaw,
    };
  }
  renderSnapshotView(lastSnapView);
  renderSecondOpinion("snapSecondOpinion", lastSnapOpinion, "snapshot-second-opinion");
  renderSnapshotHexdump();
}

// ============================================================================
// MODE 3: INTERACTIVE PLAYGROUND & SECURELOG INSPECTOR
// ============================================================================
function renderPlayground(): void {
  const m = msg(currentLang);
  const mmrSize = Number(pgMmr.size);
  const leafCount = Number(pgMmr.leafCount);
  const rootHex = bytesToHex(pgMmr.computeRoot());
  const peaks = mmrSize > 0 ? MmrPosition.peaks(BigInt(mmrSize)).map(Number) : [];

  el("pgSummary").innerHTML = `
    <span><strong>Leaves:</strong> <code>${leafCount}</code></span>
    <span><strong>MMR Size:</strong> <code>${mmrSize}</code></span>
    <span><strong>Peaks:</strong> <code>[${peaks.join(", ")}]</code></span>
    <span><strong>Root:</strong> <code>${escapeHtml(shortHex(rootHex, 16, 12))}</code></span>
  `;

  const nodeHashes = new Map<number, string>();
  for (let p = 1; p <= mmrSize; p++) {
    nodeHashes.set(p, bytesToHex(pgStore.get(BigInt(p))));
  }

  const svgWrap = el("pgSvgWrap");
  svgWrap.innerHTML = renderMountainSvg({
    mmrSize,
    nodeHashes,
    selectedPos: pgSelectedPos,
    labels: {
      peak: m.peakLabel,
      leaf: m.leafLabel,
      internal: m.internalLabel,
      sibling: m.siblingLabel,
    },
  });

  // Wire node click inspection
  const nodeEls = svgWrap.querySelectorAll<SVGGElement>(".svg-node");
  for (const g of nodeEls) {
    g.addEventListener("click", () => {
      const pos = Number(g.dataset.pos);
      pgSelectedPos = pos;
      const h = MmrPosition.height(BigInt(pos));
      const hash = nodeHashes.get(pos) ?? "";
      const sel = el("pgSelectedNode");
      sel.textContent = `Node #${pos} | height=${h} | ${h === 0 ? "Leaf" : "Internal"} | SHA-256=${hash}`;
      sel.hidden = false;
      renderPlayground();
    });
  }

  // Render entry table (or SecureLog inspection if loaded)
  if (lastLogView) {
    renderLogInspection(lastLogView);
    renderSecondOpinion("logSecondOpinion", lastLogOpinion, "log-second-opinion");
  } else if (pgPayloads.length > 0) {
    renderSecondOpinion("logSecondOpinion", null, "log-second-opinion");
    const rows = pgPayloads
      .map((p, idx) => {
        const pos = Number(MmrPosition.leafIndexToPosition(BigInt(idx)));
        return `<tr><td class="mono">${idx}</td><td class="mono">#${pos}</td><td>${escapeHtml(p)}</td><td class="mono">${escapeHtml(shortHex(nodeHashes.get(pos) ?? ""))}</td></tr>`;
      })
      .join("");
    el("pgLogInspection").innerHTML = `
      <div class="entry-table-wrap">
        <table class="entry-table">
          <thead><tr><th>Leaf</th><th>Pos</th><th>Payload</th><th>Leaf Hash</th></tr></thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    `;
  } else {
    el("pgLogInspection").innerHTML = "";
  }
}

function renderLogInspection(view: SecureLogInspectionView): void {
  const m = msg(currentLang);
  const verdictClass = view.verified ? "verdict-ok" : "verdict-error";
  const rows = view.entries
    .map(
      (e) => `
      <tr>
        <td class="mono">${e.leafIndex}</td>
        <td class="mono">#${e.leafPosition}</td>
        <td class="mono">${escapeHtml(e.timestampIso)}</td>
        <td>${escapeHtml(e.payloadUtf8)}</td>
        <td><span class="badge ${e.hashMatches ? "badge-ok" : "badge-err"}">${e.hashMatches ? "OK" : "FAIL"}</span></td>
      </tr>`,
    )
    .join("");

  const prodHtml =
    view.producers.length > 0
      ? `<div class="sub-card"><h3>Replay Protection (producers.idx — ${view.producers.length} records)</h3>
          <table class="entry-table"><thead><tr><th>Producer</th><th>Sequence</th><th>Leaf</th></tr></thead><tbody>
          ${view.producers.map((p) => `<tr><td class="mono">${escapeHtml(p.producerId)}</td><td class="mono">${escapeHtml(p.producerSequence)}</td><td class="mono">${p.leafIndex}</td></tr>`).join("")}
          </tbody></table></div>`
      : "";

  const warnHtml =
    view.warnings.length > 0
      ? `<ul class="warn-list">${view.warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join("")}</ul>`
      : "";

  el("pgLogInspection").innerHTML = `
    <div class="verdict ${verdictClass}" data-testid="log-verdict" data-verified="${String(view.verified)}">
      <div>
        <div class="verdict-title">${view.verified ? m.valid : m.invalid} — SecureLog (${view.entriesChecked} entries, ${view.legacyFormat ? "legacy" : "VHRLOG01"})</div>
        <div class="verdict-sub">${view.verified ? m.logVerified : m.logInvalid}</div>
      </div>
      <span class="badge ${view.verified ? "badge-ok" : "badge-err"}">${view.verified ? "VERIFIED" : "FAILED"}</span>
    </div>
    ${warnHtml}
    <div class="entry-table-wrap">
      <table class="entry-table">
        <thead><tr><th>Leaf</th><th>Pos</th><th>Timestamp UTC</th><th>Payload</th><th>Hash</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
    ${prodHtml}
  `;
}

function resetPlayground(initialEntries: string[] = []): void {
  lastLogView = null;
  pgSelectedPos = undefined;
  el("pgSelectedNode").hidden = true;
  pgStore = new InMemoryMmrStore(32);
  pgMmr = new MerkleMountainRange(pgStore, pgHasher);
  pgPayloads = [];
  for (const text of initialEntries) {
    pgMmr.append(utf8ToBytes(text));
    pgPayloads.push(text);
  }
  renderPlayground();
}

// ============================================================================
// WIRE EVENTS & INIT
// ============================================================================
function init(): void {
  el("appVersion").textContent = `v${__APP_VERSION__}`;
  el("mmrVersion").textContent = `v${__MMR_VERSION__}`;

  // Language switcher
  const langSelect = el<HTMLSelectElement>("langSelect");
  langSelect.value = currentLang;
  applyDomLanguage(currentLang);
  langSelect.addEventListener("change", () => {
    currentLang = langSelect.value === "de" ? "de" : "en";
    saveLanguage(currentLang);
    applyDomLanguage(currentLang);
    updateWasmBadge();
    if (lastProofView) renderProofView(lastProofView);
    if (lastProofOpinion) renderSecondOpinion("proofSecondOpinion", lastProofOpinion, "proof-second-opinion");
    if (lastSnapView) renderSnapshotView(lastSnapView);
    if (lastSnapOpinion) renderSecondOpinion("snapSecondOpinion", lastSnapOpinion, "snapshot-second-opinion");
    if (lastSnapBytes) renderSnapshotHexdump();
    renderPlayground();
  });

  // Mode switcher
  for (const b of document.querySelectorAll<HTMLButtonElement>(".mode-switch button")) {
    b.addEventListener("click", () => {
      setMode(b.dataset.mode as Mode);
    });
  }

  // Mode 1: Proof
  el("proofVerifyBtn").addEventListener("click", runProofVerification);
  el("proofClearBtn").addEventListener("click", () => {
    el<HTMLTextAreaElement>("proofJsonInput").value = "";
    el<HTMLInputElement>("proofRootOverride").value = "";
    el<HTMLInputElement>("proofOldRootOverride").value = "";
    lastProofView = null;
    lastProofOpinion = null;
    el("proofSvgWrap").hidden = true;
    renderSecondOpinion("proofSecondOpinion", null, "proof-second-opinion");
    el<HTMLButtonElement>("proofDownloadReport").disabled = true;
    el<HTMLButtonElement>("proofDownloadJson").disabled = true;
    el("proofResult").innerHTML = "";
  });
  el("proofDownloadJson").addEventListener("click", () => {
    const raw = el<HTMLTextAreaElement>("proofJsonInput").value.trim();
    if (raw) downloadBlob("proof.vhrprf01.json", raw + "\n", "application/json");
  });
  el("proofDownloadReport").addEventListener("click", () => {
    if (lastProofView) downloadJson("mmr-proof-validation-report.json", lastProofView.report);
  });
  el<HTMLInputElement>("proofFileInput").addEventListener("change", async (ev) => {
    const file = (ev.target as HTMLInputElement).files?.[0];
    if (!file) return;
    el<HTMLTextAreaElement>("proofJsonInput").value = await file.text();
    runProofVerification();
  });

  const tamperProof = (target: "leafHash" | "path" | "root") => {
    const box = el<HTMLTextAreaElement>("proofJsonInput");
    if (!box.value.trim()) return;
    try {
      box.value = flipBitInProofJson(box.value, target);
      runProofVerification();
    } catch {
      // ignore invalid JSON
    }
  };
  el("tamperProofLeaf").addEventListener("click", () => tamperProof("leafHash"));
  el("tamperProofPath").addEventListener("click", () => tamperProof("path"));
  el("tamperProofRoot").addEventListener("click", () => tamperProof("root"));

  // Mode 2: Snapshot & ERS
  el("snapVerifyBtn").addEventListener("click", runSnapshotVerification);
  el("snapClearBtn").addEventListener("click", () => {
    el<HTMLTextAreaElement>("snapHexInput").value = "";
    el<HTMLTextAreaElement>("pubKeyInput").value = "";
    el<HTMLTextAreaElement>("signerTrustInput").value = "";
    el<HTMLTextAreaElement>("tsaTrustInput").value = "";
    el<HTMLTextAreaElement>("ersHexInput").value = "";
    lastSnapView = null;
    lastSnapOpinion = null;
    lastSnapBytes = null;
    lastSnapErsBytes = null;
    lastSnapRegions = [];
    renderSecondOpinion("snapSecondOpinion", null, "snapshot-second-opinion");
    renderSnapshotHexdump();
    el<HTMLButtonElement>("snapDownloadReport").disabled = true;
    el<HTMLButtonElement>("snapDownloadBin").disabled = true;
    el<HTMLButtonElement>("snapDownloadPub").disabled = true;
    el<HTMLButtonElement>("snapDownloadErs").disabled = true;
    el("snapResult").innerHTML = "";
  });
  el("snapDownloadBin").addEventListener("click", () => {
    if (lastSnapBytes) downloadBlob("snapshot.snap", lastSnapBytes, "application/octet-stream");
  });
  el("snapDownloadPub").addEventListener("click", () => {
    const pem = el<HTMLTextAreaElement>("pubKeyInput").value.trim();
    if (pem) downloadBlob("public.pub.pem", pem + "\n", "application/x-pem-file");
  });
  el("snapDownloadErs").addEventListener("click", () => {
    if (lastSnapErsBytes) downloadBlob("evidence.ers", lastSnapErsBytes, "application/octet-stream");
  });
  el("snapDownloadReport").addEventListener("click", () => {
    if (lastSnapView) downloadJson("mmr-snapshot-validation-report.json", lastSnapView.report);
  });

  el<HTMLInputElement>("snapFileInput").addEventListener("change", async (ev) => {
    const file = (ev.target as HTMLInputElement).files?.[0];
    if (!file) return;
    const buf = new Uint8Array(await file.arrayBuffer());
    el<HTMLTextAreaElement>("snapHexInput").value = bytesToHex(buf);
    runSnapshotVerification();
  });
  el<HTMLInputElement>("pubKeyFileInput").addEventListener("change", async (ev) => {
    const file = (ev.target as HTMLInputElement).files?.[0];
    if (!file) return;
    el<HTMLTextAreaElement>("pubKeyInput").value = await file.text();
    runSnapshotVerification();
  });
  el<HTMLInputElement>("ersFileInput").addEventListener("change", async (ev) => {
    const file = (ev.target as HTMLInputElement).files?.[0];
    if (!file) return;
    const buf = new Uint8Array(await file.arrayBuffer());
    el<HTMLTextAreaElement>("ersHexInput").value = bytesToHex(buf);
    el<HTMLDetailsElement>("advancedTrustDetails").open = true;
    runSnapshotVerification();
  });

  const tamperSnap = (target: "record" | "classical" | "pqc") => {
    const box = el<HTMLTextAreaElement>("snapHexInput");
    if (!box.value.trim()) return;
    try {
      const bytes = parseBinaryText(box.value);
      box.value = bytesToHex(flipBitInSnapshot(bytes, target));
      runSnapshotVerification();
    } catch {
      // ignore
    }
  };
  el("tamperSnapRecord").addEventListener("click", () => tamperSnap("record"));
  el("tamperSnapClassical").addEventListener("click", () => tamperSnap("classical"));
  el("tamperSnapPqc").addEventListener("click", () => tamperSnap("pqc"));

  // Drag & drop support on main textareas
  const attachDrop = (target: HTMLTextAreaElement, binaryAsHex: boolean, onLoaded: () => void) => {
    target.addEventListener("dragover", (e) => {
      e.preventDefault();
      target.classList.add("drag-over");
    });
    target.addEventListener("dragleave", () => target.classList.remove("drag-over"));
    target.addEventListener("drop", async (e) => {
      e.preventDefault();
      target.classList.remove("drag-over");
      const file = e.dataTransfer?.files?.[0];
      if (!file) return;
      target.value = binaryAsHex ? bytesToHex(new Uint8Array(await file.arrayBuffer())) : await file.text();
      onLoaded();
    });
  };
  attachDrop(el<HTMLTextAreaElement>("proofJsonInput"), false, runProofVerification);
  attachDrop(el<HTMLTextAreaElement>("snapHexInput"), true, runSnapshotVerification);
  attachDrop(el<HTMLTextAreaElement>("pubKeyInput"), false, runSnapshotVerification);

  // Mode 3: Playground & Log Inspector
  el("pgAppendBtn").addEventListener("click", () => {
    const input = el<HTMLInputElement>("pgEntryInput");
    const text = input.value.trim() || `audit-event-${pgPayloads.length}`;
    lastLogView = null;
    pgMmr.append(utf8ToBytes(text));
    pgPayloads.push(text);
    input.value = "";
    renderPlayground();
  });
  el("pgResetBtn").addEventListener("click", () => resetPlayground([]));

  el("pgProveBtn").addEventListener("click", () => {
    if (pgMmr.leafCount === 0n) return;
    const idx = pgMmr.leafCount - 1n;
    const proof = pgMmr.createInclusionProof(idx);
    const json = JSON.stringify(
      {
        Format: "VHRPRF01",
        Type: "inclusion",
        LeafIndex: Number(proof.leafIndex),
        LeafPosition: Number(proof.leafPosition),
        MmrSize: Number(proof.mmrSize),
        Root: bytesToHex(pgMmr.computeRoot()),
        LeafHash: bytesToHex(proof.leafHash),
        Path: proof.path.map(bytesToHex),
        Peaks: proof.peaks.map(bytesToHex),
        PeakIndex: proof.peakIndex,
      },
      null,
      2,
    );
    el<HTMLTextAreaElement>("proofJsonInput").value = json;
    el<HTMLInputElement>("proofRootOverride").value = "";
    el<HTMLInputElement>("proofOldRootOverride").value = "";
    setMode("proof");
    runProofVerification();
  });

  el("pgSignBtn").addEventListener("click", () => {
    const algName = el<HTMLSelectElement>("pgSignAlg").value as SignatureAlgorithm;
    const signer = LocalSignerFactory.generate(algName);
    const record = new SnapshotRecord({
      mmrSize: pgMmr.size,
      leafCount: pgMmr.leafCount,
      hashAlgorithmId: SnapshotRecord.HASH_ALG_SHA256,
      root: pgMmr.computeRoot(),
      createdAt: new Date(),
      nonce: crypto.getRandomValues(new Uint8Array(16)),
      signerId: "browser-playground@vanaheimr",
      attributes: {
        source: "MMRValidator Browser Playground",
        entries: String(pgMmr.leafCount),
      },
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

    el<HTMLTextAreaElement>("snapHexInput").value = bytesToHex(signed.serialize());
    el<HTMLTextAreaElement>("pubKeyInput").value = pubPem;
    el<HTMLTextAreaElement>("signerTrustInput").value = "";
    el<HTMLTextAreaElement>("tsaTrustInput").value = "";
    el<HTMLTextAreaElement>("ersHexInput").value = "";
    setMode("snapshot");
    runSnapshotVerification();
  });

  el<HTMLInputElement>("logFilesInput").addEventListener("change", async (ev) => {
    const files = Array.from((ev.target as HTMLInputElement).files ?? []);
    const byName = new Map<string, Uint8Array>();
    for (const f of files) {
      byName.set(f.name.toLowerCase(), new Uint8Array(await f.arrayBuffer()));
    }
    const mmrDat = byName.get("mmr.dat");
    const logDat = byName.get("log.dat");
    const logIdx = byName.get("log.idx");
    if (!mmrDat || !logDat || !logIdx) {
      el("pgLogInspection").innerHTML = `<div class="verdict verdict-error">Please select mmr.dat, log.dat, and log.idx together (optional: producers.idx).</div>`;
      return;
    }
    try {
      const view = inspectSecureLogFiles({
        mmrDat,
        logDat,
        logIdx,
        producersIdx: byName.get("producers.idx") ?? null,
      });
      lastLogFilesBin = {
        mmrDat,
        logDat,
        logIdx,
        producersIdx: byName.get("producers.idx"),
      };
      lastLogFilesHex = {
        mmrDatHex: bytesToHex(mmrDat),
        logDatHex: bytesToHex(logDat),
        logIdxHex: bytesToHex(logIdx),
        producersIdxHex: byName.has("producers.idx") ? bytesToHex(byName.get("producers.idx")!) : undefined,
      };
      loadInspectedLogIntoPlayground(view);
    } catch (err) {
      el("pgLogInspection").innerHTML = `<div class="verdict verdict-error">${escapeHtml(err instanceof Error ? err.message : String(err))}</div>`;
    }
  });

  // Built-in Examples
  el("exInclusion").addEventListener("click", () => {
    setMode("proof");
    el<HTMLTextAreaElement>("proofJsonInput").value = buildExampleInclusionProofJson();
    el<HTMLInputElement>("proofRootOverride").value = "";
    el<HTMLInputElement>("proofOldRootOverride").value = "";
    runProofVerification();
  });

  el("exConsistency").addEventListener("click", () => {
    setMode("proof");
    el<HTMLTextAreaElement>("proofJsonInput").value = buildExampleConsistencyProofJson();
    el<HTMLInputElement>("proofRootOverride").value = "";
    el<HTMLInputElement>("proofOldRootOverride").value = "";
    runProofVerification();
  });

  const loadSnapExample = (ex: ReturnType<typeof buildExampleHybridSnapshot>) => {
    setMode("snapshot");
    el<HTMLTextAreaElement>("snapHexInput").value = ex.snapshotHex;
    el<HTMLTextAreaElement>("pubKeyInput").value = ex.publicKeyPem;
    el<HTMLTextAreaElement>("signerTrustInput").value = ex.signerTrustPem ?? "";
    el<HTMLTextAreaElement>("tsaTrustInput").value = ex.tsaTrustPem ?? "";
    el<HTMLTextAreaElement>("ersHexInput").value = ex.ersHex ?? "";
    el<HTMLDetailsElement>("advancedTrustDetails").open = Boolean(ex.ersHex || ex.signerTrustPem);
    runSnapshotVerification();
  };

  el("exHybrid").addEventListener("click", () => loadSnapExample(buildExampleHybridSnapshot(false)));
  el("exSlhDsa").addEventListener("click", () => loadSnapExample(buildExampleSlhDsaSnapshot()));
  el("exErs").addEventListener("click", () => loadSnapExample(buildExampleErsBundle()));
  el("exTampered").addEventListener("click", () => loadSnapExample(buildExampleHybridSnapshot(true)));

  // .mmrbundle Import & Export
  const showBundleStatus = (text: string) => {
    const box = el("bundleStatus");
    box.textContent = text;
    box.hidden = false;
  };

  const applyImportedBundle = (bundle: MmrBundleContents) => {
    const loaded: string[] = [];
    if (bundle.proofJson) {
      el<HTMLTextAreaElement>("proofJsonInput").value = bundle.proofJson;
      el<HTMLInputElement>("proofRootOverride").value = "";
      el<HTMLInputElement>("proofOldRootOverride").value = "";
      runProofVerification();
      loaded.push("proof");
    }
    if (bundle.snapshotBytes) {
      el<HTMLTextAreaElement>("snapHexInput").value = bytesToHex(bundle.snapshotBytes);
      el<HTMLTextAreaElement>("pubKeyInput").value = bundle.publicKeyPem ?? "";
      el<HTMLTextAreaElement>("signerTrustInput").value = bundle.signerTrustPem ?? "";
      el<HTMLTextAreaElement>("tsaTrustInput").value = bundle.tsaTrustPem ?? "";
      el<HTMLTextAreaElement>("ersHexInput").value = bundle.ersBytes ? bytesToHex(bundle.ersBytes) : "";
      el<HTMLDetailsElement>("advancedTrustDetails").open = Boolean(bundle.ersBytes || bundle.signerTrustPem);
      runSnapshotVerification();
      loaded.push("snapshot");
    }
    if (bundle.log) {
      const view = inspectSecureLogFiles(bundle.log);
      lastLogFilesBin = bundle.log;
      lastLogFilesHex = {
        mmrDatHex: bytesToHex(bundle.log.mmrDat),
        logDatHex: bytesToHex(bundle.log.logDat),
        logIdxHex: bytesToHex(bundle.log.logIdx),
        producersIdxHex: bundle.log.producersIdx ? bytesToHex(bundle.log.producersIdx) : undefined,
      };
      loadInspectedLogIntoPlayground(view);
      loaded.push("log");
    }
    if (bundle.snapshotBytes) setMode("snapshot");
    else if (bundle.proofJson) setMode("proof");
    else if (bundle.log) setMode("playground");

    showBundleStatus(
      currentLang === "de"
        ? `.mmrbundle geladen (${loaded.join(", ") || "leer"}).`
        : `Loaded .mmrbundle (${loaded.join(", ") || "empty"}).`,
    );
  };

  el<HTMLInputElement>("bundleFileInput").addEventListener("change", async (ev) => {
    const input = ev.target as HTMLInputElement;
    const file = input.files?.[0];
    if (!file) return;
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const bundle = await importMmrBundle(bytes);
      applyImportedBundle(bundle);
    } catch (err) {
      showBundleStatus(`Error loading .mmrbundle: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      input.value = "";
    }
  });

  // Global drag-and-drop support for .mmrbundle / .zip archives anywhere on the page
  document.addEventListener("dragover", (e) => {
    if (e.dataTransfer?.types?.includes("Files")) e.preventDefault();
  });
  document.addEventListener("drop", async (e) => {
    const file = e.dataTransfer?.files?.[0];
    if (!file) return;
    const lower = file.name.toLowerCase();
    if (!lower.endsWith(".mmrbundle") && !lower.endsWith(".zip")) return;
    e.preventDefault();
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const bundle = await importMmrBundle(bytes);
      applyImportedBundle(bundle);
    } catch (err) {
      showBundleStatus(`Error loading .mmrbundle: ${err instanceof Error ? err.message : String(err)}`);
    }
  });

  el("bundleExportBtn").addEventListener("click", () => {
    const contents: MmrBundleContents = {};
    const proofText = el<HTMLTextAreaElement>("proofJsonInput").value.trim();
    if (proofText) contents.proofJson = proofText;
    if (lastSnapBytes) contents.snapshotBytes = lastSnapBytes;
    const pub = el<HTMLTextAreaElement>("pubKeyInput").value.trim();
    if (pub) contents.publicKeyPem = pub;
    const st = el<HTMLTextAreaElement>("signerTrustInput").value.trim();
    if (st) contents.signerTrustPem = st;
    const tt = el<HTMLTextAreaElement>("tsaTrustInput").value.trim();
    if (tt) contents.tsaTrustPem = tt;
    if (lastSnapErsBytes) contents.ersBytes = lastSnapErsBytes;
    if (lastLogFilesBin) contents.log = lastLogFilesBin;
    const zip = exportMmrBundle(contents);
    downloadBlob("audit.mmrbundle", zip, "application/zip");
    showBundleStatus(
      currentLang === "de"
        ? `audit.mmrbundle exportiert (${zip.length} Bytes).`
        : `Exported audit.mmrbundle (${zip.length} bytes).`,
    );
  });

  // Playground: build a complete self-contained verifiable .mmrbundle (SecureLog + Proof + Signed Snapshot)
  el("pgBundleBtn").addEventListener("click", () => {
    const algName = el<HTMLSelectElement>("pgSignAlg").value as SignatureAlgorithm;
    const signer = LocalSignerFactory.generate(algName);
    const hasher = new Sha256MmrHasher();
    const store = new InMemoryMmrStore(32);
    const mmr = new MerkleMountainRange(store, hasher);

    const preamble = new Uint8Array(16);
    preamble.set(utf8ToBytes("VHRLOG01"), 0);
    const logParts: Uint8Array[] = [preamble];
    const idxParts: Uint8Array[] = [];
    let offset = 16n;
    const baseTs = BigInt(Date.now()) * 1000n;
    const payloads = pgPayloads.length > 0 ? pgPayloads : ["empty-playground-entry-0"];

    for (let i = 0; i < payloads.length; i++) {
      const pBytes = utf8ToBytes(payloads[i]!);
      const frame = new Uint8Array(DefaultFrameFormat.instance.headerSize + pBytes.length);
      DefaultFrameFormat.instance.encodeHeader(frame, baseTs + BigInt(i) * 1000n, pBytes.length);
      frame.set(pBytes, DefaultFrameFormat.instance.headerSize);
      mmr.append(frame);
      logParts.push(frame);
      const offBuf = new Uint8Array(8);
      new DataView(offBuf.buffer).setBigInt64(0, offset, false);
      idxParts.push(offBuf);
      offset += BigInt(frame.length);
    }

    const mmrHdr = new Uint8Array(16);
    mmrHdr.set(utf8ToBytes("VHRMMR01"), 0);
    new DataView(mmrHdr.buffer).setInt32(8, 1, false);
    new DataView(mmrHdr.buffer).setInt32(12, 32, false);
    const mmrParts: Uint8Array[] = [mmrHdr];
    for (let pos = 1n; pos <= mmr.size; pos++) mmrParts.push(store.get(pos));

    const concat = (parts: Uint8Array[]) => {
      const total = parts.reduce((s, p) => s + p.length, 0);
      const out = new Uint8Array(total);
      let o = 0;
      for (const p of parts) {
        out.set(p, o);
        o += p.length;
      }
      return out;
    };

    const root = mmr.computeRoot();
    const proof = mmr.createInclusionProof(mmr.leafCount - 1n);
    const proofJson = JSON.stringify(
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

    const record = new SnapshotRecord({
      mmrSize: mmr.size,
      leafCount: mmr.leafCount,
      hashAlgorithmId: SnapshotRecord.HASH_ALG_SHA256,
      root,
      createdAt: new Date(),
      nonce: crypto.getRandomValues(new Uint8Array(16)),
      signerId: "playground-bundle@vanaheimr",
      attributes: { generator: "MMRValidator", entries: String(mmr.leafCount) },
    });
    const signed = new SignedSnapshot({
      record,
      rfc3161Token: null,
      localSignatureAlgorithmOid: signer.algorithmOid,
      localSignature: signer.sign(record.toCanonicalBytes()),
      signerCertificateDer: null,
    });
    const pubPem = LocalSignerFactory.exportPublicKeyPem(signer);
    signer.close?.();

    const bundle: MmrBundleContents = {
      proofJson,
      snapshotBytes: signed.serialize(),
      publicKeyPem: pubPem,
      log: {
        mmrDat: concat(mmrParts),
        logDat: concat(logParts),
        logIdx: concat(idxParts),
      },
    };
    const zip = exportMmrBundle(bundle);
    downloadBlob("playground-audit.mmrbundle", zip, "application/zip");
    applyImportedBundle(bundle);
  });

  el("exLog").addEventListener("click", () => {
    setMode("playground");
    const logEx = buildExampleGoldenSecureLog();
    const view = inspectSecureLogFiles(logEx);
    lastLogFilesBin = logEx;
    lastLogFilesHex = {
      mmrDatHex: bytesToHex(logEx.mmrDat),
      logDatHex: bytesToHex(logEx.logDat),
      logIdxHex: bytesToHex(logEx.logIdx),
      producersIdxHex: bytesToHex(logEx.producersIdx),
    };
    loadInspectedLogIntoPlayground(view);
  });

  // Start with a populated interactive Playground + initial Inclusion Proof example
  resetPlayground([
    "Ladesäule-42 | StartTransaction | 0.00 kWh",
    "Ladesäule-42 | MeterValue | 4.82 kWh",
    "Ladesäule-42 | MeterValue | 11.40 kWh",
    "Ladesäule-42 | StopTransaction | 18.95 kWh",
  ]);
  el<HTMLTextAreaElement>("proofJsonInput").value = buildExampleInclusionProofJson();
  runProofVerification();

  // Load independent Rust/WASM second-opinion verifier asynchronously
  void loadRustSecondOpinionModule("./second-opinion.wasm")
    .then((mod) => {
      rustWasmModule = mod;
      updateWasmBadge();
      if (lastProofView) runProofVerification();
      if (lastSnapView) runSnapshotVerification();
      if (lastLogView && lastLogFilesHex) {
        lastLogOpinion = compareLogOpinion(rustWasmModule, lastLogView, lastLogFilesHex);
        renderSecondOpinion("logSecondOpinion", lastLogOpinion, "log-second-opinion");
      }
    })
    .catch((err) => {
      const badge = el("wasmStatusBadge");
      badge.className = "wasm-pill wasm-err";
      badge.textContent = `Rust/WASM: ${err instanceof Error ? err.message : "unavailable"}`;
    });
}

function updateWasmBadge(): void {
  const badge = el("wasmStatusBadge");
  if (!rustWasmModule) return;
  badge.className = "wasm-pill wasm-ready";
  badge.dataset.ready = "true";
  badge.textContent =
    currentLang === "de" ? "Rust/WASM Zweitmeinung: aktiv" : "Rust/WASM Second Opinion: active";
}

function loadInspectedLogIntoPlayground(view: SecureLogInspectionView): void {
  lastLogView = view;
  lastLogOpinion =
    rustWasmModule && lastLogFilesHex
      ? compareLogOpinion(rustWasmModule, view, lastLogFilesHex)
      : null;
  pgStore = new InMemoryMmrStore(32);
  for (let p = 1; p <= view.mmrSize; p++) {
    const h = view.nodeHashes.get(p);
    if (h) {
      const b = new Uint8Array(32);
      for (let i = 0; i < 32; i++) b[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
      pgStore.append(b);
    }
  }
  pgMmr = new MerkleMountainRange(pgStore, pgHasher);
  pgPayloads = view.entries.map((e) => e.payloadUtf8);
  renderPlayground();
}

document.addEventListener("DOMContentLoaded", init);
