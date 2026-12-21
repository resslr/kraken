import { execFileSync } from "node:child_process";
import { cpSync, mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";

const ext = join(import.meta.dir, "..");
const root = join(ext, "..");
const run = (cmd: string, args: string[], cwd = root) => execFileSync(cmd, args, { cwd, stdio: "inherit" });

run("cargo", ["build", "--locked", "-p", "kraken-wasm", "--target", "wasm32-unknown-unknown", "--release"]);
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
const mods = join(ext, "node_modules");
mkdirSync(join(ext, "dist/fonts"), { recursive: true });
cpSync(join(mods, "@fontsource-variable/archivo/files/archivo-latin-wdth-normal.woff2"), join(ext, "dist/fonts/archivo-var.woff2"));
for (const w of ["400", "500"]) {
  cpSync(join(mods, `@fontsource/jetbrains-mono/files/jetbrains-mono-latin-${w}-normal.woff2`), join(ext, `dist/fonts/jetbrains-mono-${w}.woff2`));
}
cpSync(join(mods, "@fontsource-variable/archivo/LICENSE"), join(ext, "dist/fonts/OFL-Archivo.txt"));
cpSync(join(mods, "@fontsource/jetbrains-mono/LICENSE"), join(ext, "dist/fonts/OFL-JetBrainsMono.txt"));
console.log("built extension/dist");
