import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.resolve(__dirname, "../dist");

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".map": "application/json; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".wasm": "application/wasm",
};

function startStaticServer() {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const urlPath = (req.url ?? "/").split("?")[0];
      const rel = urlPath === "/" ? "index.html" : urlPath.replace(/^\/+/, "");
      const filePath = path.resolve(distDir, rel);
      if (!filePath.startsWith(distDir) || !fs.existsSync(filePath)) {
        res.writeHead(404);
        res.end("Not found");
        return;
      }
      res.writeHead(200, { "Content-Type": MIME[path.extname(filePath)] ?? "application/octet-stream" });
      fs.createReadStream(filePath).pipe(res);
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, url: `http://127.0.0.1:${addr.port}/` });
    });
  });
}

async function launchChromium() {
  const candidates = [];
  if (process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH) {
    candidates.push({ headless: true, executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH });
  }
  candidates.push({ headless: true });
  candidates.push({ headless: true, channel: "chrome" });
  candidates.push({ headless: true, channel: "msedge" });

  let lastErr;
  for (const opts of candidates) {
    try {
      return await chromium.launch(opts);
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr;
}

const { server, url } = await startStaticServer();
let browser;
try {
  browser = await launchChromium();
  const context = await browser.newContext();
  const page = await context.newPage();

  const pageErrors = [];
  const externalRequests = [];
  page.on("pageerror", (e) => pageErrors.push(e.message));
  page.on("request", (req) => {
    if (!req.url().startsWith(url) && !req.url().startsWith("blob:") && !req.url().startsWith("data:")) {
      externalRequests.push(req.url());
    }
  });

  await page.goto(url, { waitUntil: "networkidle" });

  // 0) Wait for independent Rust/WASM second-opinion module to load and verify agreement!
  await page.waitForSelector('[data-testid="wasm-status"][data-ready="true"]', { timeout: 15_000 });
  assert.equal(
    await page.getAttribute('[data-testid="proof-second-opinion"]', "data-agree"),
    "true",
    "TS and Rust WASM must agree on initial inclusion proof",
  );

  // 1) Initial load verifies Inclusion Proof example automatically
  const initVerdict = await page.getAttribute('[data-testid="proof-verdict"]', "data-verified");
  assert.equal(initVerdict, "true", "Initial inclusion proof should verify true");
  assert.ok((await page.locator("#proofSvgWrap svg .svg-node").count()) >= 12, "SVG mountain nodes rendered");

  // 2) 1-Bit Tamper Lab flips LeafHash -> immediately INVALID (and Rust WASM agrees it's INVALID!)
  await page.click("#tamperProofLeaf");
  assert.equal(
    await page.getAttribute('[data-testid="proof-verdict"]', "data-verified"),
    "false",
    "Tampered proof should be INVALID",
  );
  assert.equal(
    await page.getAttribute('[data-testid="proof-second-opinion"]', "data-agree"),
    "true",
    "TS and Rust WASM must agree on tampered proof rejection",
  );

  // 3) Consistency Proof example -> VALID + Rust WASM agrees
  await page.click("#exConsistency");
  assert.equal(
    await page.getAttribute('[data-testid="proof-verdict"]', "data-verified"),
    "true",
    "Consistency proof example should be VALID",
  );
  assert.equal(
    await page.getAttribute('[data-testid="proof-second-opinion"]', "data-agree"),
    "true",
    "TS and Rust WASM must agree on consistency proof",
  );

  // 4) Hybrid Snapshot (VHRHYB01: Ed25519 + ML-DSA-65) -> VALID + Rust WASM agrees, Hexdump inspector renders regions, then flip Classical -> both reject!
  await page.click("#exHybrid");
  assert.equal(
    await page.getAttribute('[data-testid="snapshot-verdict"]', "data-verified"),
    "true",
    "Hybrid VHRHYB01 snapshot should be VALID",
  );
  assert.equal(
    await page.getAttribute('[data-testid="snapshot-second-opinion"]', "data-agree"),
    "true",
    "TS and Rust WASM must agree on Hybrid VHRHYB01 snapshot",
  );
  const hybridText = await page.textContent("#snapResult");
  assert.ok(hybridText.includes("VHRHYB01"), "Hybrid badge should be shown");
  assert.equal(await page.isDisabled("#snapDownloadBin"), false, ".snap download button enabled");
  assert.equal(await page.isDisabled("#snapDownloadPub"), false, ".pub.pem download button enabled");

  // Open color-coded Hexdump inspector and verify Classical + PQC hybrid regions & interactive highlighting
  await page.click("#snapHexdumpDetails summary");
  assert.ok(
    (await page.locator('[data-testid="snapshot-hexdump"] .hex-chip.hex-k-sig-classical').count()) === 1,
    "Hexdump should show Classical signature chip",
  );
  assert.ok(
    (await page.locator('[data-testid="snapshot-hexdump"] .hex-chip.hex-k-sig-pqc').count()) === 1,
    "Hexdump should show Post-Quantum signature chip",
  );
  await page.click('[data-testid="snapshot-hexdump"] .hex-chip.hex-k-sig-classical');
  assert.ok(
    (await page.locator('[data-testid="snapshot-hexdump"] .hex-chip-active').count()) === 1,
    "Clicking a hexdump region chip highlights it",
  );

  await page.click("#tamperSnapClassical");
  assert.equal(
    await page.getAttribute('[data-testid="snapshot-verdict"]', "data-verified"),
    "false",
    "Tampered classical half of hybrid snapshot must be INVALID",
  );
  assert.equal(
    await page.getAttribute('[data-testid="snapshot-second-opinion"]', "data-agree"),
    "true",
    "TS and Rust WASM must agree on tampered hybrid snapshot rejection",
  );

  // 5) PQC SLH-DSA-SHA2-128f snapshot -> VALID + pure-Rust FIPS 205 WASM agrees!
  await page.click("#exSlhDsa");
  assert.equal(
    await page.getAttribute('[data-testid="snapshot-verdict"]', "data-verified"),
    "true",
    "SLH-DSA-128f snapshot should be VALID",
  );
  assert.equal(
    await page.getAttribute('[data-testid="snapshot-second-opinion"]', "data-agree"),
    "true",
    "TS and pure-Rust FIPS 205 WASM must agree on SLH-DSA-128f snapshot",
  );

  // 6) Snapshot + RFC 3161 + Multi-chain RFC 4998 ERS -> VALID + Rust WASM agrees!
  await page.click("#exErs");
  assert.equal(
    await page.getAttribute('[data-testid="snapshot-verdict"]', "data-verified"),
    "true",
    "Snapshot + RFC 3161 + RFC 4998 ERS example should be VALID",
  );
  assert.equal(
    await page.getAttribute('[data-testid="snapshot-second-opinion"]', "data-agree"),
    "true",
    "TS and Rust WASM must agree on RFC 3161 + multi-chain RFC 4998 ERS bundle",
  );
  const ersText = await page.textContent("#snapResult");
  assert.ok(ersText.includes("RFC 4998 Evidence Record (2 chain(s), 3 ATS)"), "ERS multi-chain timeline rendered");

  // 7) Tampered example -> INVALID + Rust WASM agrees
  await page.click("#exTampered");
  assert.equal(
    await page.getAttribute('[data-testid="snapshot-verdict"]', "data-verified"),
    "false",
    "Tampered example should be INVALID",
  );
  assert.equal(
    await page.getAttribute('[data-testid="snapshot-second-opinion"]', "data-agree"),
    "true",
    "TS and Rust WASM must agree on tampered example",
  );

  // 8) Golden SecureLog Inspector -> VALID + 5 entries + Rust WASM agrees!
  await page.click("#exLog");
  assert.equal(
    await page.getAttribute('[data-testid="log-verdict"]', "data-verified"),
    "true",
    "Golden SecureLog example should be VALID",
  );
  assert.equal(
    await page.getAttribute('[data-testid="log-second-opinion"]', "data-agree"),
    "true",
    "TS and Rust WASM must agree on Golden SecureLog verification",
  );

  // 9) Interactive Playground: append new entry + Sign Hybrid in-browser -> switches to Snapshot & verifies VALID!
  await page.fill("#pgEntryInput", "Ladesäule-99 | E2E Browser Event | 33.30 kWh");
  await page.click("#pgAppendBtn");
  await page.click("#pgSignBtn");
  assert.equal(
    await page.getAttribute('[data-testid="snapshot-verdict"]', "data-verified"),
    "true",
    "Playground-signed hybrid snapshot should verify VALID",
  );

  // 10) .mmrbundle ZIP export from Playground + full round-trip re-import via #bundleFileInput!
  await page.click('.mode-switch button[data-mode="playground"]');
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.click("#pgBundleBtn"),
  ]);
  assert.equal(download.suggestedFilename(), "playground-audit.mmrbundle");
  const dlPath = await download.path();
  assert.ok(dlPath && fs.existsSync(dlPath), "Downloaded .mmrbundle exists on disk");
  const zipMagic = fs.readFileSync(dlPath).subarray(0, 2).toString("ascii");
  assert.equal(zipMagic, "PK", ".mmrbundle is a valid PKZIP archive");

  // Clear everything and re-import the exact downloaded .mmrbundle file!
  await page.click("#snapClearBtn");
  await page.setInputFiles("#bundleFileInput", dlPath);
  await page.waitForSelector('[data-testid="snapshot-verdict"][data-verified="true"]', { timeout: 10_000 });
  assert.equal(
    await page.getAttribute('[data-testid="snapshot-second-opinion"]', "data-agree"),
    "true",
    "TS and Rust WASM must agree on re-imported .mmrbundle snapshot",
  );
  await page.click('.mode-switch button[data-mode="proof"]');
  assert.equal(
    await page.getAttribute('[data-testid="proof-verdict"]', "data-verified"),
    "true",
    "Re-imported .mmrbundle inclusion proof must verify VALID",
  );
  assert.equal(
    await page.getAttribute('[data-testid="proof-second-opinion"]', "data-agree"),
    "true",
    "TS and Rust WASM must agree on re-imported .mmrbundle proof",
  );
  await page.click('.mode-switch button[data-mode="playground"]');
  assert.equal(
    await page.getAttribute('[data-testid="log-verdict"]', "data-verified"),
    "true",
    "Re-imported .mmrbundle SecureLog must verify VALID",
  );
  assert.equal(
    await page.getAttribute('[data-testid="log-second-opinion"]', "data-agree"),
    "true",
    "TS and Rust WASM must agree on re-imported .mmrbundle SecureLog",
  );

  // 11) Language switcher EN <-> DE updates DOM in-place without errors
  await page.click('.mode-switch button[data-mode="snapshot"]');
  await page.selectOption("#langSelect", "de");
  assert.equal(await page.evaluate(() => document.documentElement.lang), "de");
  const deText = await page.textContent("#snapResult");
  assert.ok(deText.includes("GÜLTIG"), "German verdict label should render");

  assert.deepEqual(pageErrors, [], `Unexpected page errors: ${pageErrors.join("; ")}`);
  assert.deepEqual(externalRequests, [], `App must make zero external requests: ${externalRequests.join(", ")}`);

  console.log(`MMRValidator Chromium E2E PASS (${browser.version()} — all 11 browser checks passed, 0 external requests).`);
} finally {
  if (browser) await browser.close();
  server.close();
}
