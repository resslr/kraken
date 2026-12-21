import { execFileSync } from "node:child_process";
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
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

// Firefox runs the worker as a background page and has no offscreen API.
const firefox = join(ext, "dist-firefox");
rmSync(firefox, { recursive: true, force: true });
cpSync(join(ext, "dist"), firefox, { recursive: true });
const manifest = JSON.parse(readFileSync(join(ext, "public/manifest.json"), "utf8"));
delete manifest.minimum_chrome_version;
manifest.background = { scripts: ["background.js"], type: "module" };
manifest.permissions = manifest.permissions.filter((p: string) => p !== "offscreen");
manifest.host_permissions = ["http://*/*", "https://*/*"];
manifest.browser_specific_settings = {
  gecko: { id: "kraken@resslr.github.io", strict_min_version: "140.0", data_collection_permissions: { required: ["none"] } },
  gecko_android: { strict_min_version: "142.0" },
};
writeFileSync(join(firefox, "manifest.json"), JSON.stringify(manifest, null, 2));
console.log("built extension/dist and extension/dist-firefox");
