import { fromB64, toB64 } from "./bytes.js";
import * as ceremonies from "./ceremonies.js";
import init, { Session, generatePassword, relyingParty, sameSite, wipeStack } from "./wasm/kraken_wasm.js";
import type { FillReply, FillResult, ImportReport, ItemDetail, ItemSummary, Offer, PageRequest, PasskeyAsk, PasskeyPrompt, PasskeyReply, PasskeyView, PersonaView, Request, Response, Status, TotpCode } from "./messages.js";

const AUTOLOCK_MINUTES = 15;
const ready = init({ module_or_path: chrome.runtime.getURL("wasm/kraken_wasm_bg.wasm") });
let session: Session | null = null;
// Bumped by every lock and unlock, so a resume that started before one is discarded.
let epoch = 0;
// Counts locks alone. An unlock that was already under way when one came must not win.
let locks = 0;
let resuming: Promise<Session | null> | null = null;

const OFFER_MS = 2 * 60_000;
const GRANT_MS = 10_000;
// Only the page's process can say that the user clicked Save. This stops one that lies
// from pushing a real password out of its history, which holds 32 values.
const MAX_SAVES = 10;
let saves = 0;
// Held in memory only, and dropped on lock.
let pending: { tabId: number; url: string; username: string; password: string; expires: number } | null = null;
let grant: { nonce: string; tabId: number; id: string | null; expires: number } | null = null;

// By default content scripts can read local storage, where the encrypted vault is.
// Chrome before 140 ignored this for local storage, so the manifest requires 140.
// Firefox has no such switch, so there they can read the encrypted file.
void chrome.storage.local.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" });

async function vaultText(): Promise<string | null> {
  const { vault } = await chrome.storage.local.get("vault");
  return typeof vault === "string" ? vault : null;
}

async function storedVault(): Promise<Uint8Array | null> {
  const text = await vaultText();
  return text === null ? null : fromB64(text);
}

// Decoding a large vault is slow, so do not do it only to learn that there is one.
const hasVault = async () => (await vaultText()) !== null;

async function persist(s: Session): Promise<void> {
  await chrome.storage.local.set({ vault: toB64(s.export()) });
}

function touch(): void {
  void chrome.alarms.create("autolock", { delayInMinutes: AUTOLOCK_MINUTES });
}

// The unlocked account key lives only in chrome.storage.session (memory-backed,
// cleared on browser exit) so the vault survives service-worker restarts. Beside it is
// the digest of the last fully verified file, which lets a restart skip its signatures.
function sessionKeys(s: Session): { accountKey: string; verified: string } {
  const verified = s.verifiedFile();
  return { accountKey: toB64(s.accountKey()), verified: verified ? toB64(verified) : "" };
}

// Wasm memory is not cleared by freeing it. The Rust side wipes the heap, this the stack.
function close(s: Session | null): void {
  // A lock may come before the module has loaded, and must still get to remove the stored key.
  if (!s) return;
  s.free();
  wipeStack();
}

async function remember(s: Session, since: number): Promise<void> {
  if (locks !== since) {
    close(s);
    throw new Error("Kraken was locked in the meantime. Unlock it again.");
  }
  epoch++;
  close(session);
  session = s;
  await chrome.storage.session.set(sessionKeys(s));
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
  const { accountKey, verified } = await chrome.storage.session.get(["accountKey", "verified"]);
  if (typeof accountKey !== "string") return null;
  const vault = await storedVault();
  if (!vault || epoch !== start) return null;
  let s: Session;
  try {
    s = Session.resume(vault, fromB64(accountKey), typeof verified === "string" ? fromB64(verified) : undefined);
  } catch {
    await lock();
    return null;
  }
  if (epoch !== start) {
    close(s);
    return null;
  }
  session = s;
  // Issued before any later lock can run, so it cannot bring the key back.
  if (sessionKeys(s).verified !== verified) await chrome.storage.session.set(sessionKeys(s));
  return session;
}

async function lock(): Promise<void> {
  epoch++;
  locks++;
  saves = 0;
  forget();
  grant = null;
  const s = session;
  session = null;
  // Whatever happens here, the stored key must go.
  try { close(s); } catch { /* the module has crashed */ }
  await chrome.storage.session.remove(["accountKey", "verified"]);
  await chrome.alarms.clear("autolock");
}

async function unlocked(): Promise<Session> {
  const s = await current();
  if (!s) throw new Error("Vault is locked");
  touch();
  return s;
}

async function change<T>(s: Session, fn: (s: Session, now: number) => T): Promise<T> {
  try {
    const out = fn(s, Date.now());
    await persist(s);
    return out;
  } catch (e) {
    // Memory may now hold a change that was reported as failed, so go back to the stored vault.
    if (session === s) {
      session = null;
      close(s);
    }
    throw e;
  }
}

const mutate = async <T>(fn: (s: Session, now: number) => T) => change(await unlocked(), fn);

async function handle(req: Request, since: number): Promise<unknown> {
  await ready;
  switch (req.type) {
    case "status": {
      const s = await current();
      const status: Status = { hasVault: s !== null || await hasVault(), unlocked: s !== null };
      if (s) Object.assign(status, { fingerprint: s.fingerprint(), commits: s.commitCount(), rejected: s.rejectedCommits() });
      return status;
    }
    case "create": {
      if (await hasVault()) throw new Error("A vault already exists");
      const s = Session.create(req.password, Date.now());
      await persist(s);
      await remember(s, since);
      return;
    }
    case "unlock": {
      const vault = await storedVault();
      if (!vault) throw new Error("No vault yet");
      await remember(Session.unlock(vault, req.password), since);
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
      await chrome.storage.session.set(sessionKeys(s));
      return;
    }
    case "grantFill":
      await unlocked();
      return newGrant(req.tabId, req.id);
    case "totp":
      return JSON.parse((await unlocked()).totp(req.id, Date.now())) as TotpCode;
    case "backup":
      return toB64((await unlocked()).export());
    case "restore": {
      if (await hasVault()) throw new Error("A vault already exists");
      const s = Session.unlock(fromB64(req.file), req.password);
      await persist(s);
      await remember(s, since);
      return;
    }
    case "mergeBackup":
      return mutate((s) => s.mergeBackup(fromB64(req.file), req.password));
    case "import":
      return JSON.parse(await mutate((s, now) => s.import(req.format, req.text, req.persona, now))) as ImportReport;
    case "removePasskey":
      return mutate((s, now) => s.removePasskey(req.item, req.credential, now));
    case "passkeyPrompt": {
      const { ask, origin, rpId } = ceremonies.find(req.id);
      const s = await unlocked();
      const known = JSON.parse(s.passkeys(rpId, ask.credentials)) as PasskeyView[];
      const create = ask.kind === "create";
      return {
        kind: ask.kind, host: new URL(origin).host, userName: ask.userName ?? "", verify: ask.verify,
        exists: create && ask.credentials.length > 0 && known.length > 0, accounts: create ? [] : known,
        items: create ? sameUserFirst(JSON.parse(s.itemsForUrl(origin)) as ItemSummary[], ask.userName) : [],
        personas: JSON.parse(s.personas()) as PersonaView[],
      } satisfies PasskeyPrompt;
    }
    case "passkeyApprove": {
      const { ask, origin, rpId, settle } = ceremonies.find(req.id);
      const s = await unlocked();
      if (ask.credentials.length && ask.kind === "create" && JSON.parse(s.passkeys(rpId, ask.credentials)).length) {
        return settle({ error: "InvalidStateError" });
      }
      if (ask.verify) s.verifyPassword(req.password ?? "");
      const ceremony = JSON.stringify({ origin, rpId, challenge: ask.challenge, verified: ask.verify });
      if (ask.kind === "get") {
        return settle({ assertion: JSON.parse(s.usePasskey(ceremony, req.item ?? "", req.credential ?? "", Date.now())) });
      }
      const made = await mutate((s, now) => s.createPasskey(ceremony, ask.userId ?? "", ask.userName ?? "", req.item, req.persona ?? "", now));
      return settle({ registration: JSON.parse(made) });
    }
    case "passkeyDecline":
      return ceremonies.find(req.id).settle(req.native ? { native: true } : { error: "NotAllowedError" });
    case "generate": {
      const r = req.rules;
      return generatePassword(r.length, r.lowercase, r.uppercase, r.digits, r.symbols);
    }
  }
}

function sameUserFirst(items: ItemSummary[], user = ""): ItemSummary[] {
  const same = (i: ItemSummary) => Number(i.username.toLowerCase() === user.toLowerCase());
  return items.sort((a, b) => same(b) - same(a));
}

const isText = (v: unknown, max: number): v is string => typeof v === "string" && v.length <= max;
const isB64 = (v: unknown, max: number): v is string => isText(v, max) && /^[\w-]*$/.test(v);

async function passkey(raw: PasskeyAsk, origin: string, tabId: number): Promise<PasskeyReply> {
  const { kind, challenge, rpId, userId = "", userName = "", verify, credentials } = raw;
  const valid = (kind === "create" || kind === "get") && isB64(challenge, 4096) && isB64(userId, 100) && isText(userName, 1024)
    && Array.isArray(credentials) && credentials.length <= 256 && credentials.every((c) => isB64(c, 2048));
  if (!valid) return { native: true };
  const ask: PasskeyAsk = { kind, challenge, userId, userName, verify: verify === true, credentials };
  const party = await serial(async () => {
    await ready;
    if (!session && !(await hasVault())) return null;
    let rp: string;
    try {
      rp = relyingParty(origin, typeof rpId === "string" ? rpId : undefined);
    } catch {
      return null;
    }
    const s = await current();
    // While locked Kraken cannot tell, so it asks the user to unlock.
    const nothing = s && kind === "get" && !(JSON.parse(s.passkeys(rp, credentials)) as unknown[]).length;
    return nothing ? null : rp;
  });
  return party === null ? { native: true } : ceremonies.start(tabId, origin, party, ask);
}

function onTabUpdated(tabId: number, change: { status?: string }): void {
  if (tabId !== pending?.tabId || change.status !== "complete") return;
  chrome.tabs.sendMessage(tabId, { type: "checkOffer" }, { frameId: 0 }).catch(() => undefined);
}

function forget(): void {
  pending = null;
  chrome.tabs.onUpdated.removeListener(onTabUpdated);
}

function newGrant(tabId: number, id: string | null): string {
  grant = { nonce: crypto.randomUUID(), tabId, id, expires: Date.now() + GRANT_MS };
  return grant.nonce;
}

type LoginMatch = { kind: "known" } | { kind: "update"; id: string; title: string } | { kind: "new" };
const matchLogin = (s: Session, p: { url: string; username: string; password: string }) =>
  JSON.parse(s.matchLogin(p.url, p.username, p.password)) as LoginMatch;

// Web pages are untrusted: url and tabId come from Chrome, never from the message.
// Only a fill, which needs a grant from the popup or the shortcut, counts as activity for auto-lock.
async function handlePage(req: PageRequest, url: string, tabId: number): Promise<unknown> {
  await ready;
  switch (req.type) {
    case "captured": {
      const s = await current();
      const { username, password } = req;
      if (!s || typeof username !== "string" || typeof password !== "string" || !password) return;
      if (username.length > 1024 || password.length > 1024) return;
      const login = { tabId, url, username: username.trim(), password, expires: Date.now() + OFFER_MS };
      forget();
      if (matchLogin(s, login).kind === "known") return;
      pending = login;
      chrome.tabs.onUpdated.addListener(onTabUpdated);
      // The next page may already have loaded if this worker had to start first.
      onTabUpdated(tabId, { status: "complete" });
      return;
    }
    case "offer": {
      const s = await current();
      if (pending && pending.expires < Date.now()) forget();
      if (!s || pending?.tabId !== tabId || !sameSite(pending.url, url)) return null;
      const match = matchLogin(s, pending);
      if (match.kind === "known") return forget(), null;
      const host = new URL(pending.url).host;
      return {
        kind: match.kind, host, username: pending.username, title: match.kind === "update" ? match.title || host : host,
        personas: match.kind === "new" ? (JSON.parse(s.personas()) as PersonaView[]).map(({ id, name }) => ({ id, name })) : [],
      } satisfies Offer;
    }
    case "decide": {
      const login = pending;
      if (!login || login.tabId !== tabId || !sameSite(login.url, url)) throw new Error("This login is no longer available to save");
      if (!req.accept) return forget();
      if (saves >= MAX_SAVES) throw new Error("Too many logins saved from pages. Lock and unlock Kraken to save more.");
      const s = await current();
      if (!s) throw new Error("Vault is locked");
      saves++;
      // Not activity for auto-lock, for the same reason.
      await change(s, (s, now) => {
        const match = matchLogin(s, login);
        if (match.kind === "update") return s.updateItem(match.id, JSON.stringify({ password: login.password }), now);
        if (match.kind === "known") return;
        const { host, origin } = new URL(login.url);
        const persona = req.persona ?? (JSON.parse(s.personas()) as PersonaView[])[0]?.id;
        if (!persona) throw new Error("No persona to save to");
        s.createItem(persona, JSON.stringify({ title: host.replace(/^www\./, ""), username: login.username, password: login.password, urls: [origin] }), now);
      });
      return forget();
    }
    case "takeFill": {
      const g = grant;
      grant = null;
      if (!g || g.nonce !== req.nonce || g.tabId !== tabId || g.expires < Date.now()) return "nomatch" satisfies FillReply;
      const s = await unlocked();
      const matches = JSON.parse(s.itemsForUrl(url)) as ItemSummary[];
      if (!g.id && matches.length > 1) return "choose" satisfies FillReply;
      const item = g.id ? matches.find((i) => i.id === g.id) : matches[0];
      if (!item) return "nomatch" satisfies FillReply;
      if (req.code) {
        if (!item.has_totp) return "nocode" satisfies FillReply;
        return { code: (JSON.parse(s.totp(item.id, Date.now())) as TotpCode).code } satisfies FillReply;
      }
      const { username, password } = JSON.parse(s.item(item.id)) as ItemDetail;
      return { username, password } satisfies FillReply;
    }
    case "passkeyCancel":
      return ceremonies.cancel(tabId);
  }
}

// Requests run one at a time so no two can interleave across their awaits.
let queue: Promise<unknown> = Promise.resolve();
function serial<T>(fn: () => Promise<T>): Promise<T> {
  const run = queue.then(fn, fn);
  queue = run.catch(() => undefined);
  return run;
}

// A sandboxed document keeps its site's URL but has an opaque origin, reported as "null".
// Sites sandbox content they do not trust, so it must not act as the site.
function isSite(url: string, origin?: string): boolean {
  return /^https?:/.test(url) && origin === new URL(url).origin;
}

chrome.runtime.onMessage.addListener((msg: Request | PageRequest, sender, sendResponse: (r: Response) => void) => {
  const { url, tab } = sender;
  if (sender.id !== chrome.runtime.id || !url) return false;
  let run: () => Promise<unknown>;
  let start = serial;
  // Read now, so that a lock is noticed even while this request waits its turn.
  const since = locks;
  // The full API is for the extension's own pages; a web page's top frame gets handlePage only.
  if (url.startsWith(chrome.runtime.getURL(""))) run = () => handle(msg as Request, since);
  else if (isSite(url, sender.origin) && tab?.id !== undefined && sender.frameId === 0) {
    const tabId = tab.id;
    run = () => handlePage(msg as PageRequest, url, tabId);
    // Waits for the user, so it must not hold up the queue.
    if (msg.type === "passkey") {
      run = () => passkey(msg.ask, new URL(url).origin, tabId);
      start = (fn) => fn();
    }
  } else return false;
  start(run).then(
    (data) => sendResponse({ ok: true, data }),
    (e: unknown) => sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
  );
  return true;
});

chrome.commands.onCommand.addListener(async (command, tab) => {
  if (command !== "fill-login" || tab?.id === undefined) return;
  const tabId = tab.id;
  const nonce = await serial(async () => (await current()) ? newGrant(tabId, null) : null);
  const result = nonce && await chrome.tabs.sendMessage(tabId, { type: "fill", nonce }, { frameId: 0 })
    .catch(() => null) as FillResult | null;
  // Locked, several logins, or nothing to fill: let the user continue in the popup.
  if (result !== "filled") await chrome.action.openPopup().catch(() => undefined);
});

async function clearClipboard(): Promise<void> {
  // Firefox runs this file in a page, which can reach the clipboard itself.
  if (!chrome.offscreen) return navigator.clipboard.writeText("");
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
