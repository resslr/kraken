import { execFileSync } from "node:child_process";
import { cpSync, mkdirSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ext = join(dirname(fileURLToPath(import.meta.url)), "..");
const root = join(ext, "..");
const run = (cmd, args, cwd = root) => execFileSync(cmd, args, { cwd, stdio: "inherit" });

run("cargo", ["build", "-p", "kraken-wasm", "--target", "wasm32-unknown-unknown", "--release"]);
rmSync(join(ext, "src/wasm"), { recursive: true, force: true });
run("wasm-bindgen", [
  "--target", "web",
  "--out-dir", join(ext, "src/wasm"),
  join(root, "target/wasm32-unknown-unknown/release/kraken_wasm.wasm"),
]);

rmSync(join(ext, "dist"), { recursive: true, force: true });
run(join(ext, "node_modules/.bin/tsc"), ["-p", "."], ext);
mkdirSync(join(ext, "dist/wasm"), { recursive: true });
for (const f of ["kraken_wasm.js", "kraken_wasm_bg.wasm"]) {
  cpSync(join(ext, "src/wasm", f), join(ext, "dist/wasm", f));
}
cpSync(join(ext, "public"), join(ext, "dist"), { recursive: true });
console.log("built extension/dist");
