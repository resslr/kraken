import { copyTool, errorText, h, icon, mount, send } from "./api.js";
import type { FillResult, ItemDetail, ItemSummary, Status } from "./messages.js";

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

function row(item: ItemSummary, tabId?: number): HTMLElement {
  const password = async () => (await send<ItemDetail>({ type: "item", id: item.id })).password;
  return h("li", { class: "row" },
    h("div", { class: "row-main" },
      h("strong", {}, item.title || "(untitled)"),
      h("span", { class: "muted" }, item.username),
    ),
    tabId === undefined ? null
      : h("button", { class: "btn", "aria-label": `Fill ${item.title || "login"}`, onclick: () => void fill(item.id, tabId) }, "Fill"),
    h("div", { class: "tools pivot" },
      item.username ? copyTool(`Copy username for ${item.title}`, () => item.username, "user") : null,
      copyTool(`Copy password for ${item.title}`, password, "key"),
    ),
  );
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

function paintUnlocked({ matches, all, tabId }: PopupData): void {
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
    mount(list, ...(items.length ? items.map((i) => row(i, q ? undefined : tabId)) : [h("li", { class: "empty" }, empty)]));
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
