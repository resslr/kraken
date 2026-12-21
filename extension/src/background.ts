import init, { Session, generatePassword } from "./wasm/kraken_wasm.js";
import type { ItemDetail, ItemSummary, PersonaView, Request, Response, Status } from "./messages.js";

const AUTOLOCK_MINUTES = 15;
const ready = init({ module_or_path: chrome.runtime.getURL("wasm/kraken_wasm_bg.wasm") });
let session: Session | null = null;
// Bumped by every lock and unlock, so a resume that started before one is discarded.
let epoch = 0;
let resuming: Promise<Session | null> | null = null;

function toB64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

function fromB64(s: string): Uint8Array {
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

async function storedVault(): Promise<Uint8Array | null> {
  const { vault } = await chrome.storage.local.get("vault");
  return typeof vault === "string" ? fromB64(vault) : null;
}

async function persist(s: Session): Promise<void> {
  await chrome.storage.local.set({ vault: toB64(s.export()) });
}

function touch(): void {
  void chrome.alarms.create("autolock", { delayInMinutes: AUTOLOCK_MINUTES });
}

// The unlocked account key lives only in chrome.storage.session (memory-backed,
// cleared on browser exit) so the vault survives service-worker restarts.
async function remember(s: Session): Promise<void> {
  epoch++;
  session?.free();
  session = s;
  await chrome.storage.session.set({ accountKey: toB64(s.accountKey()) });
  touch();
}

async function current(): Promise<Session | null> {
  await ready;
  if (session) return session;
  resuming ??= resume().finally(() => { resuming = null; });
  return resuming;
}

async function resume(): Promise<Session | null> {
  const start = epoch;
  const { accountKey } = await chrome.storage.session.get("accountKey");
  const vault = await storedVault();
  if (typeof accountKey !== "string" || !vault || epoch !== start) return null;
  let s: Session;
  try {
    s = Session.resume(vault, fromB64(accountKey));
  } catch {
    await lock();
    return null;
  }
  if (epoch !== start) {
    s.free();
    return null;
  }
  session = s;
  return s;
}

async function lock(): Promise<void> {
  epoch++;
  session?.free();
  session = null;
  await chrome.storage.session.remove("accountKey");
  await chrome.alarms.clear("autolock");
}

async function unlocked(): Promise<Session> {
  const s = await current();
  if (!s) throw new Error("Vault is locked");
  touch();
  return s;
}

async function mutate<T>(fn: (s: Session, now: number) => T): Promise<T> {
  const s = await unlocked();
  const out = fn(s, Date.now());
  await persist(s);
  return out;
}

async function handle(req: Request): Promise<unknown> {
  await ready;
  switch (req.type) {
    case "status": {
      const s = await current();
      const status: Status = { hasVault: (await storedVault()) !== null, unlocked: s !== null };
      if (s) Object.assign(status, { fingerprint: s.fingerprint(), commits: s.commitCount(), rejected: s.rejectedCommits() });
      return status;
    }
    case "create": {
      if (await storedVault()) throw new Error("A vault already exists");
      const s = Session.create(req.password, Date.now());
      await persist(s);
      await remember(s);
      return;
    }
    case "unlock": {
      const vault = await storedVault();
      if (!vault) throw new Error("No vault yet");
      await remember(Session.unlock(vault, req.password));
      return;
    }
    case "lock":
      return lock();
    case "touch":
      await unlocked();
      return;
    case "copied":
      await chrome.alarms.create("clipboard", { delayInMinutes: 0.5 });
      return;
    case "clipboardCleared":
      await chrome.offscreen.closeDocument().catch(() => undefined);
      return;
    case "personas":
      return JSON.parse((await unlocked()).personas()) as PersonaView[];
    case "items":
      return JSON.parse((await unlocked()).items(req.persona ?? null, req.includeDeleted ?? false)) as ItemSummary[];
    case "itemsForUrl":
      return JSON.parse((await unlocked()).itemsForUrl(req.url)) as ItemSummary[];
    case "item":
      return JSON.parse((await unlocked()).item(req.id)) as ItemDetail;
    case "createPersona":
      return mutate((s, now) => s.createPersona(req.name, now));
    case "renamePersona":
      return mutate((s, now) => s.renamePersona(req.id, req.name, now));
    case "saveItem":
      return mutate((s, now) => {
        const input = JSON.stringify(req.input);
        if (req.id) {
          s.updateItem(req.id, input, now);
          return req.id;
        }
        return s.createItem(req.persona, input, now);
      });
    case "deleteItem":
      return mutate((s, now) => s.deleteItem(req.id, now));
    case "restoreItem":
      return mutate((s, now) => s.restoreItem(req.id, now));
    case "changePassword": {
      // The account key is replaced, so the stored session key must follow it.
      const s = await mutate((s, now) => { s.changePassword(req.current, req.next, now); return s; });
      await chrome.storage.session.set({ accountKey: toB64(s.accountKey()) });
      return;
    }
    case "generate": {
      const r = req.rules;
      return generatePassword(r.length, r.lowercase, r.uppercase, r.digits, r.symbols);
    }
  }
}

// Requests run one at a time so no two can interleave across their awaits.
let queue: Promise<unknown> = Promise.resolve();
function serial<T>(fn: () => Promise<T>): Promise<T> {
  const run = queue.then(fn, fn);
  queue = run.catch(() => undefined);
  return run;
}

chrome.runtime.onMessage.addListener((msg: Request, sender, sendResponse: (r: Response) => void) => {
  // Only the extension's own pages may talk to the vault; content scripts and web pages may not.
  if (sender.id !== chrome.runtime.id || !sender.url?.startsWith(chrome.runtime.getURL(""))) return false;
  serial(() => handle(msg)).then(
    (data) => sendResponse({ ok: true, data }),
    (e: unknown) => sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
  );
  return true;
});

async function clearClipboard(): Promise<void> {
  if (await chrome.offscreen.hasDocument()) await chrome.offscreen.closeDocument();
  await chrome.offscreen.createDocument({
    url: "offscreen.html",
    reasons: [chrome.offscreen.Reason.CLIPBOARD],
    justification: "Clear a copied password from the clipboard",
  });
}

chrome.alarms.onAlarm.addListener((a) => {
  if (a.name === "autolock") void lock();
  if (a.name === "clipboard") void clearClipboard();
});

chrome.idle.onStateChanged.addListener((state) => {
  if (state === "locked") void lock();
});
