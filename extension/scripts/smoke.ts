import { readFileSync } from "node:fs";
import { join } from "node:path";
import assert from "node:assert/strict";

const dir = join(import.meta.dir, "../src/wasm");
const { default: init, Session, generatePassword, unpack1pux, wipeStack } = await import(join(dir, "kraken_wasm.js"));
const { memory } = await init({ module_or_path: readFileSync(join(dir, "kraken_wasm_bg.wasm")) });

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

assert.equal(JSON.parse(s.import("csv", "name,url,username,password\nEx,https://ex.test,me,\"p,w\"\n", undefined, Date.now())).added, 1);
assert.throws(() => s.import("xml", "", undefined, Date.now()), /unknown import format/);
assert.throws(() => unpack1pux(new Uint8Array(100)), /not a 1Password/);

// Locking frees the session, but wasm memory stays: no secret may be left in it.
// The resume comes last, because a later signature would overwrite what it left on the stack.
const key = s.accountKey();
const v = Session.resume(bytes, key, r.verifiedFile());
assert.equal(v.commitCount(), r.commitCount());
// Escaped, so parsers copy it through scratch space.
const escaped = 'say "cheese\\burger"';
v.updateItem(id, JSON.stringify({ password: escaped }), Date.now());
s.import("bitwarden", JSON.stringify({ items: [{ name: "x", login: { password: escaped } }] }), undefined, Date.now());
v.free();
const w = Session.resume(s.export(), key);
assert.equal(JSON.parse(w.item(id)).password, "rotated-pw");
for (const x of [s, u, r, w]) x.free();
wipeStack();
const left = (secret: Uint8Array | string) => Buffer.from(memory.buffer).includes(secret);
for (const [name, secret] of Object.entries({ pw, item: "rotated-pw", old: "hunter2-but-longer", imported: "p,w", escaped, json: JSON.stringify(escaped), key })) {
  assert.ok(!left(secret), `${name} is still in memory after a lock`);
}

const g = generatePassword(32, true, true, true, false);
assert.match(g, /^[A-Za-z0-9]{32}$/);
console.log(`vault: ${bytes.length} bytes`);
console.log("smoke ok");
