import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");
const distDir = path.join(root, "dist");

const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
const mmrPkgPath = path.join(root, "node_modules/@vanaheimr/mmr/package.json");
const mmrPkg = fs.existsSync(mmrPkgPath)
  ? JSON.parse(fs.readFileSync(mmrPkgPath, "utf8"))
  : { version: "0.1.0" };

fs.rmSync(distDir, { recursive: true, force: true });
fs.mkdirSync(distDir, { recursive: true });

await esbuild.build({
  entryPoints: [path.join(root, "src/app.ts")],
  bundle: true,
  format: "esm",
  platform: "browser",
  target: ["es2022"],
  minify: true,
  sourcemap: true,
  outfile: path.join(distDir, "app.js"),
  define: {
    __APP_VERSION__: JSON.stringify(pkg.version),
    __MMR_VERSION__: JSON.stringify(mmrPkg.version),
  },
  banner: {
    js: `/*! Vanaheimr MMRValidator v${pkg.version} | Apache-2.0 | GraphDefined GmbH */`,
  },
});

// Copy static assets
fs.copyFileSync(path.join(root, "src/index.html"), path.join(distDir, "index.html"));
fs.copyFileSync(path.join(root, "src/styles.css"), path.join(distDir, "styles.css"));
for (const f of ["LICENSE", "NOTICE"]) {
  const src = path.join(root, f);
  if (fs.existsSync(src)) fs.copyFileSync(src, path.join(distDir, f));
}

const appSize = fs.statSync(path.join(distDir, "app.js")).size;
console.log(`Built MMRValidator v${pkg.version} (@vanaheimr/mmr ${mmrPkg.version}) -> dist/app.js (${(appSize / 1024).toFixed(1)} KB)`);
