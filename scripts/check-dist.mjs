import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.resolve(__dirname, "../dist");

const expectedFiles = ["LICENSE", "NOTICE", "app.js", "app.js.map", "index.html", "styles.css"];
const actualFiles = fs.readdirSync(distDir).sort();
assert.deepEqual(
  actualFiles,
  expectedFiles,
  `Unexpected files in dist/: got ${JSON.stringify(actualFiles)}, expected ${JSON.stringify(expectedFiles)}`,
);

const appJs = fs.readFileSync(path.join(distDir, "app.js"), "utf8");
assert.equal(/["']node:[a-z]+["']/.test(appJs), false, "dist/app.js must not import node:* built-ins");
assert.equal(/\bBuffer\.from\b/.test(appJs), false, "dist/app.js must not reference Node Buffer.from");

const html = fs.readFileSync(path.join(distDir, "index.html"), "utf8");
assert.ok(html.includes("Content-Security-Policy"), "index.html must include a CSP meta tag");
assert.ok(html.includes('src="./app.js"'), "index.html must reference ./app.js");
assert.ok(html.includes('href="./styles.css"'), "index.html must reference ./styles.css");

console.log(`check:dist OK (${actualFiles.length} deployable files, 0 Node leaks, CSP verified).`);
