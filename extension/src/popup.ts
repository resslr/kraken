import { copyTool, errorText, h, icon, mount, send, tool } from "./api.js";
import { liveCode, scan } from "./codes.js";
import type { FillResult, ItemDetail, ItemSummary, Status, TotpCode } from "./messages.js";

const app = document.getElementById("app")!;

function openVault(): void {
  void chrome.tabs.create({ url: chrome.runtime.getURL("vault.html") });
  window.close();
}

function header(unlocked: boolean): HTMLElement {
  return h("header", { class: "scale-bar" },
    h("span", { class: "wordmark" }, "Kraken"),
    unlocked
      ? h("div", { class: "bar-actions" },
          h("button", { class: "bar-btn", onclick: openVault }, icon("open"), "Vault"),
          h("button", { class: "bar-btn", onclick: async () => { await send({ type: "lock" }); await render(); } }, icon("lock"), "Lock"))
      : h("span", { class: "state" }, icon("lock"), "Locked"),
  );
}

async function render(): Promise<void> {
  const status = await send<Status>({ type: "status" });
  if (!status.hasVault) return renderSetup();
  if (!status.unlocked) return renderLocked();
  return paintUnlocked(await loadUnlocked());
}

function renderSetup(): void {
  mount(app, header(false), h("section", { class: "body stack" },
    h("p", {}, "No vault on this device yet."),
    h("button", { class: "btn primary", onclick: openVault }, "Create vault"),
  ));
}

function renderLocked(): void {
  const input = h("input", { class: "field-input", type: "password", placeholder: "Master password", autocomplete: "current-password", "aria-label": "Master password" });
  const error = h("p", { class: "error", role: "alert" });
  const button = h("button", { class: "btn primary", type: "submit" }, "Unlock");
  const form = h("form", { class: "body stack" }, input, button, error);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    button.disabled = true;
    button.textContent = "Unlocking…";
    try {
      await send({ type: "unlock", password: input.value });
      input.value = "";
      paintUnlocked(await loadUnlocked());
    } catch (err) {
      error.textContent = errorText(err);
      button.disabled = false;
      button.textContent = "Unlock";
    }
  });
  mount(app, header(false), form);
  input.focus();
}

const FILL_ERRORS: Record<Exclude<FillResult, "filled">, string> = {
  nofields: "No login fields found on this page.",
  nomatch: "This login does not match the page.",
  choose: "Choose which login to fill.",
  nocode: "This login has no two-factor code.",
};

async function fill(id: string, tabId: number): Promise<void> {
  const nonce = await send<string>({ type: "grantFill", id, tabId });
  let result: FillResult;
  try {
    result = await chrome.tabs.sendMessage(tabId, { type: "fill", nonce }, { frameId: 0 });
  } catch {
    throw new Error("Reload the page, then try again.");
  }
  if (result !== "filled") throw new Error(FILL_ERRORS[result]);
  window.close();
}

function row(item: ItemSummary, data: PopupData, tabId?: number): HTMLElement {
  const password = async () => (await send<ItemDetail>({ type: "item", id: item.id })).password;
  return h("li", { class: "row" },
    h("button", { class: "row-main", onclick: () => void openItem(item.id, data) },
      h("strong", {}, item.title || "(untitled)"),
      h("span", { class: "muted" }, item.username),
    ),
    tabId === undefined ? null
      : h("button", { class: "btn", "aria-label": `Fill ${item.title || "login"}`, onclick: () => void fill(item.id, tabId) }, "Fill"),
    h("div", { class: "tools pivot" },
      item.username ? copyTool(`Copy username for ${item.title}`, () => item.username, "user") : null,
      copyTool(`Copy password for ${item.title}`, password, "key"),
      item.has_totp ? copyTool(`Copy two-factor code for ${item.title}`, async () => (await send<TotpCode>({ type: "totp", id: item.id })).code, "clock") : null,
    ),
  );
}

// Allowed only because opening this popup granted activeTab for the page behind it.
async function scanPage(): Promise<string> {
  const shot = await chrome.tabs.captureVisibleTab({ format: "png" });
  const bytes = Uint8Array.from(atob(shot.slice(shot.indexOf(",") + 1)), (c) => c.charCodeAt(0));
  return (await scan(new Blob([bytes], { type: "image/png" }))).uri;
}

async function openItem(id: string, data: PopupData): Promise<void> {
  const item = await send<ItemDetail>({ type: "item", id });
  const name = item.title || "(untitled)";
  const { tabId } = data;
  const line = (label: string, value: HTMLElement | string, ...tools: HTMLElement[]) => h("div", { class: "item-line" },
    h("div", { class: "row-main" }, h("span", { class: "muted" }, label), h("span", {}, value)), h("div", { class: "tools" }, ...tools));

  const password = h("span", { class: "secret" }, "••••••••••");
  const reveal = tool("eye", "Show password", () => {
    const show = reveal.getAttribute("aria-pressed") !== "true";
    password.textContent = show ? item.password : "••••••••••";
    reveal.setAttribute("aria-pressed", String(show));
    reveal.title = show ? "Hide password" : "Show password";
    reveal.setAttribute("aria-label", reveal.title);
  });
  const scanButton = h("button", { class: "btn", onclick: async () => {
    if (item.has_totp && !confirm(`Replace the two-factor code saved for ${name}?`)) return;
    scanButton.disabled = true;
    try {
      const totp = await scanPage();
      await send({ type: "saveItem", id, persona: item.persona, input: { totp } });
      await openItem(id, { ...data, all: await send<ItemSummary[]>({ type: "items" }) });
    } finally {
      scanButton.disabled = false;
    }
  } }, icon("qr"), item.has_totp ? "Replace two-factor code" : "Scan QR code on this page");

  const back = h("button", { class: "bar-btn back", onclick: () => void render() }, "Back");
  mount(app, header(true), h("section", { class: "body stack" },
    back,
    h("div", { class: "item-head" }, h("h1", {}, name),
      tabId !== undefined && data.matches.some((m) => m.id === id)
        ? h("button", { class: "btn primary", "aria-label": `Fill ${name}`, onclick: () => void fill(id, tabId) }, "Fill") : null),
    h("div", { class: "item-lines" },
      item.username ? line("Username", item.username, copyTool("Copy username", () => item.username, "user")) : null,
      item.password ? line("Password", password, reveal, copyTool("Copy password", () => item.password, "key")) : null,
      item.has_totp ? h("div", { class: "item-line" }, h("div", { class: "row-main" }, h("span", { class: "muted" }, "Two-factor code"), liveCode(() => item.totp).box)) : null,
      ...item.passkey_list.map((p) => line("Passkey", p.user_name || p.rp_id))),
    scanButton));
  back.focus();
}

interface PopupData { matches: ItemSummary[]; all: ItemSummary[]; tabId?: number }

async function loadUnlocked(): Promise<PopupData> {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const [matches, all] = await Promise.all([
    tab?.url ? send<ItemSummary[]>({ type: "itemsForUrl", url: tab.url }) : Promise.resolve([]),
    send<ItemSummary[]>({ type: "items" }),
  ]);
  return { matches, all, tabId: tab?.id };
}

function paintUnlocked(data: PopupData): void {
  const { matches, all, tabId } = data;
  const list = h("ul", { class: "list" });
  const search = h("input", { class: "field-input", type: "search", placeholder: "Search vault", "aria-label": "Search vault" });
  const caption = h("p", { class: "caption" });
  const draw = () => {
    const q = search.value.trim().toLowerCase();
    const items = q
      ? all.filter((i) => [i.title, i.username, ...i.urls].some((s) => s.toLowerCase().includes(q)))
      : matches;
    caption.textContent = q ? `${items.length} result${items.length === 1 ? "" : "s"}` : "Saved for this site";
    const empty = q ? "No matches." : "Nothing saved for this site. Search to find any login.";
    mount(list, ...(items.length ? items.map((i) => row(i, data, q ? undefined : tabId)) : [h("li", { class: "empty" }, empty)]));
  };
  search.addEventListener("input", draw);
  draw();
  mount(app, header(true),
    h("section", { class: "body stack" },
      h("div", { class: "search" }, icon("search"), search),
      caption, list));
  search.focus();
}

render().catch((e) => mount(app, header(false), h("p", { class: "error body" }, errorText(e))));

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "session" && changes.accountKey && changes.accountKey.newValue === undefined) renderLocked();
});
