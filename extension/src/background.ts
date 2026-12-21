import init, { Session, generatePassword, sameSite } from "./wasm/kraken_wasm.js";
import type { FillReply, FillResult, ItemDetail, ItemSummary, Offer, PageRequest, PersonaView, Request, Response, Status } from "./messages.js";

const AUTOLOCK_MINUTES = 15;
const ready = init({ module_or_path: chrome.runtime.getURL("wasm/kraken_wasm_bg.wasm") });
let session: Session | null = null;
// Bumped by every lock and unlock, so a resume that started before one is discarded.
let epoch = 0;
let resuming: Promise<Session | null> | null = null;

const OFFER_MS = 2 * 60_000;
const GRANT_MS = 10_000;
// Held in memory only, and dropped on lock.
let pending: { tabId: number; url: string; username: string; password: string; expires: number } | null = null;
let grant: { nonce: string; tabId: number; id: string | null; expires: number } | null = null;

// By default content scripts can read local storage, where the encrypted vault is.
void chrome.storage.local.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });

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
  forget();
  grant = null;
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
    case "grantFill":
      await unlocked();
      return newGrant(req.tabId, req.id);
    case "generate": {
      const r = req.rules;
      return generatePassword(r.length, r.lowercase, r.uppercase, r.digits, r.symbols);
    }
  }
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
// Only a user's own action (a fill or a save) counts as activity for auto-lock.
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
      await mutate((s, now) => {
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
      const { username, password } = JSON.parse(s.item(item.id)) as ItemDetail;
      return { username, password } satisfies FillReply;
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

chrome.runtime.onMessage.addListener((msg: Request | PageRequest, sender, sendResponse: (r: Response) => void) => {
  const { url, tab } = sender;
  if (sender.id !== chrome.runtime.id || !url) return false;
  let run: () => Promise<unknown>;
  // The full API is for the extension's own pages; a web page's top frame gets handlePage only.
  if (url.startsWith(chrome.runtime.getURL(""))) run = () => handle(msg as Request);
  else if (/^https?:/.test(url) && tab?.id !== undefined && sender.frameId === 0) {
    const tabId = tab.id;
    run = () => handlePage(msg as PageRequest, url, tabId);
  } else return false;
  serial(run).then(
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
