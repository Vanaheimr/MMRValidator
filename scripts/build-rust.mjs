// Builds the independent Rust WebAssembly second-opinion module (`second-opinion.wasm`).
// Output is placed in `dist/second-opinion.wasm` with zero local-path leaks and zero JS imports.

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const TARGET = "wasm32-unknown-unknown";
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");
const crateDir = path.join(root, "rust/second-opinion");
const manifest = path.join(crateDir, "Cargo.toml");
const distDir = path.join(root, "dist");
const cargoHome = process.env.CARGO_HOME ?? path.join(os.homedir(), ".cargo");

const rustflags = [
  "--cfg",
  'getrandom_backend="custom"',
  `--remap-path-prefix=${cargoHome}=cargo`,
  `--remap-path-prefix=${crateDir}=second-opinion`,
];

const hasLockfile = fs.existsSync(path.join(crateDir, "Cargo.lock"));
const args = ["build", "--release", "--target", TARGET, "--manifest-path", manifest];
if (hasLockfile) args.push("--locked");

try {
  execFileSync("cargo", args, {
    cwd: crateDir,
    stdio: "inherit",
    maxBuffer: 64 * 1024 * 1024,
    env: {
      ...process.env,
      CARGO_TARGET_DIR: path.join(crateDir, "target"),
      CARGO_ENCODED_RUSTFLAGS: rustflags.join("\x1f"),
    },
  });
} catch (err) {
  console.error(
    err.code === "ENOENT"
      ? "Cargo was not found. Building Rust second-opinion WASM requires Rust (https://rustup.rs/)."
      : `Cargo build failed. Ensure target is installed: rustup target add ${TARGET}`,
  );
  process.exit(1);
}

const wasmSrc = path.join(crateDir, "target", TARGET, "release", "second_opinion.wasm");
const wasmBytes = fs.readFileSync(wasmSrc);

// Ensure no local home folder paths leaked into panic metadata
const home = os.homedir();
for (const folder of [home, home.replaceAll("\\", "/")]) {
  if (folder.length > 3 && wasmBytes.includes(Buffer.from(folder, "utf8"))) {
    throw new Error(`second_opinion.wasm leaked local path: ${folder}`);
  }
}

// Verify zero external WebAssembly imports (pure self-contained WASM!)
const mod = new WebAssembly.Module(wasmBytes);
const imports = WebAssembly.Module.imports(mod);
if (imports.length !== 0) {
  throw new Error(
    `second_opinion.wasm must have zero external imports, found: ${JSON.stringify(imports)}`,
  );
}

fs.mkdirSync(distDir, { recursive: true });
const wasmOut = path.join(distDir, "second-opinion.wasm");
fs.writeFileSync(wasmOut, wasmBytes);
console.log(
  `Built Rust/WASM second opinion -> dist/second-opinion.wasm (${(wasmBytes.length / 1024).toFixed(1)} KB, 0 imports)`,
);
