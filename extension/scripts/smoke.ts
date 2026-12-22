import { readFileSync } from "node:fs";
import { join } from "node:path";
import assert from "node:assert/strict";

const dir = join(import.meta.dir, "../src/wasm");
const { default: init, Session, generatePassword } = await import(join(dir, "kraken_wasm.js"));
await init({ module_or_path: readFileSync(join(dir, "kraken_wasm_bg.wasm")) });

const pw = "correct horse battery staple";
let t = performance.now();
const s = Session.create(pw, Date.now());
console.log(`create (Argon2id 64 MiB, t=3): ${(performance.now() - t).toFixed(0)} ms`);

const [personal] = JSON.parse(s.personas());
const id = s.createItem(personal.id, JSON.stringify({
  title: "GitHub", username: "me", password: "hunter2-but-longer", urls: ["https://github.com/login"],
}), Date.now());
s.updateItem(id, JSON.stringify({ password: "rotated-pw" }), Date.now());
assert.equal(JSON.parse(s.itemsForUrl("https://github.com/x")).length, 1);
assert.equal(JSON.parse(s.itemsForUrl("https://github.com.evil.test/")).length, 0);

const bytes = s.export();
t = performance.now();
const u = Session.unlock(bytes, pw);
console.log(`unlock: ${(performance.now() - t).toFixed(0)} ms`);
const d = JSON.parse(u.item(id));
assert.equal(d.password, "rotated-pw");
assert.deepEqual(d.password_history.map((c: { value: string }) => c.value), ["hunter2-but-longer"]);
assert.throws(() => Session.unlock(bytes, "wrong password here"), /wrong master password/);

const r = Session.resume(bytes, s.accountKey());
assert.equal(r.fingerprint(), s.fingerprint());
assert.equal(Session.resume(bytes, s.accountKey(), r.verifiedFile()).commitCount(), s.commitCount());

const g = generatePassword(32, true, true, true, false);
assert.match(g, /^[A-Za-z0-9]{32}$/);
console.log(`vault: ${bytes.length} bytes, ${u.commitCount()} signed commits`);
console.log("smoke ok");
