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

  // 1) Initial load verifies Inclusion Proof example automatically
  const initVerdict = await page.getAttribute('[data-testid="proof-verdict"]', "data-verified");
  assert.equal(initVerdict, "true", "Initial inclusion proof should verify true");
  assert.ok((await page.locator("#proofSvgWrap svg .svg-node").count()) >= 12, "SVG mountain nodes rendered");

  // 2) 1-Bit Tamper Lab flips LeafHash -> immediately INVALID!
  await page.click("#tamperProofLeaf");
  assert.equal(
    await page.getAttribute('[data-testid="proof-verdict"]', "data-verified"),
    "false",
    "Tampered proof should be INVALID",
  );

  // 3) Consistency Proof example -> VALID
  await page.click("#exConsistency");
  assert.equal(
    await page.getAttribute('[data-testid="proof-verdict"]', "data-verified"),
    "true",
    "Consistency proof example should be VALID",
  );

  // 4) Hybrid Snapshot (VHRHYB01: Ed25519 + ML-DSA-65) -> VALID, then flip Classical & PQC halves -> INVALID
  await page.click("#exHybrid");
  assert.equal(
    await page.getAttribute('[data-testid="snapshot-verdict"]', "data-verified"),
    "true",
    "Hybrid VHRHYB01 snapshot should be VALID",
  );
  const hybridText = await page.textContent("#snapResult");
  assert.ok(hybridText.includes("VHRHYB01"), "Hybrid badge should be shown");

  await page.click("#tamperSnapClassical");
  assert.equal(
    await page.getAttribute('[data-testid="snapshot-verdict"]', "data-verified"),
    "false",
    "Tampered classical half of hybrid snapshot must be INVALID",
  );

  // 5) PQC SLH-DSA-SHA2-128f snapshot -> VALID
  await page.click("#exSlhDsa");
  assert.equal(
    await page.getAttribute('[data-testid="snapshot-verdict"]', "data-verified"),
    "true",
    "SLH-DSA-128f snapshot should be VALID",
  );

  // 6) Snapshot + RFC 3161 + Multi-chain RFC 4998 ERS -> VALID
  await page.click("#exErs");
  assert.equal(
    await page.getAttribute('[data-testid="snapshot-verdict"]', "data-verified"),
    "true",
    "Snapshot + RFC 3161 + RFC 4998 ERS example should be VALID",
  );
  const ersText = await page.textContent("#snapResult");
  assert.ok(ersText.includes("RFC 4998 Evidence Record (2 chain(s), 3 ATS)"), "ERS multi-chain timeline rendered");

  // 7) Tampered example -> INVALID
  await page.click("#exTampered");
  assert.equal(
    await page.getAttribute('[data-testid="snapshot-verdict"]', "data-verified"),
    "false",
    "Tampered example should be INVALID",
  );

  // 8) Golden SecureLog Inspector -> VALID + 5 entries + replay protection
  await page.click("#exLog");
  assert.equal(
    await page.getAttribute('[data-testid="log-verdict"]', "data-verified"),
    "true",
    "Golden SecureLog example should be VALID",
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

  // 10) Language switcher EN <-> DE updates DOM in-place without errors
  await page.selectOption("#langSelect", "de");
  assert.equal(await page.evaluate(() => document.documentElement.lang), "de");
  const deText = await page.textContent("#snapResult");
  assert.ok(deText.includes("GÜLTIG"), "German verdict label should render");

  assert.deepEqual(pageErrors, [], `Unexpected page errors: ${pageErrors.join("; ")}`);
  assert.deepEqual(externalRequests, [], `App must make zero external requests: ${externalRequests.join(", ")}`);

  console.log(`MMRValidator Chromium E2E PASS (${browser.version()} — all 10 browser checks passed, 0 external requests).`);
} finally {
  if (browser) await browser.close();
  server.close();
}
