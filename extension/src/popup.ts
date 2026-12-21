import { copy, errorText, h, mount, send } from "./api.js";
import type { ItemDetail, ItemSummary, Status } from "./messages.js";

const app = document.getElementById("app")!;

function openVault(): void {
  void chrome.tabs.create({ url: chrome.runtime.getURL("vault.html") });
  window.close();
}

function brand(): HTMLElement {
  return h("header", { class: "bar" }, h("span", { class: "logo" }, "Kraken"));
}

async function render(): Promise<void> {
  const status = await send<Status>({ type: "status" });
  if (!status.hasVault) return renderSetup();
  if (!status.unlocked) return renderLocked();
  return renderUnlocked();
}

function renderSetup(): void {
  mount(app, brand(), h("section", { class: "stack" },
    h("p", {}, "No vault on this device yet."),
    h("button", { class: "primary", onclick: openVault }, "Create vault"),
  ));
}

function renderLocked(): void {
  const input = h("input", { type: "password", placeholder: "Master password", autocomplete: "current-password", autofocus: true });
  const error = h("p", { class: "error", role: "alert" });
  const button = h("button", { class: "primary", type: "submit" }, "Unlock");
  const form = h("form", { class: "stack" }, input, button, error);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    button.disabled = true;
    button.textContent = "Unlocking…";
    try {
      await send({ type: "unlock", password: input.value });
      input.value = "";
      await render();
    } catch (err) {
      error.textContent = errorText(err);
      button.disabled = false;
      button.textContent = "Unlock";
    }
  });
  mount(app, brand(), form);
  input.focus();
}

function row(item: ItemSummary, flash: (msg: string) => void): HTMLElement {
  const copyUser = async () => { await copy(item.username); flash("Username copied"); };
  const copyPass = async () => {
    const d = await send<ItemDetail>({ type: "item", id: item.id });
    await copy(d.password);
    flash("Password copied");
  };
  return h("li", { class: "row" },
    h("div", { class: "row-main" },
      h("strong", {}, item.title || "(untitled)"),
      h("span", { class: "muted" }, item.username),
    ),
    h("div", { class: "row-actions" },
      item.username ? h("button", { class: "ghost", title: "Copy username", onclick: copyUser }, "User") : null,
      h("button", { class: "ghost", title: "Copy password", onclick: copyPass }, "Pass"),
    ),
  );
}

async function renderUnlocked(): Promise<void> {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const matches = tab?.url ? await send<ItemSummary[]>({ type: "itemsForUrl", url: tab.url }) : [];
  const all = await send<ItemSummary[]>({ type: "items" });
  const toast = h("p", { class: "toast", role: "status" });
  const flash = (msg: string) => {
    toast.textContent = msg;
    setTimeout(() => { toast.textContent = ""; }, 1500);
  };
  const list = h("ul", { class: "list" });
  const search = h("input", { type: "search", placeholder: "Search vault", autofocus: true });
  const draw = () => {
    const q = search.value.trim().toLowerCase();
    const items = q
      ? all.filter((i) => [i.title, i.username, ...i.urls].some((s) => s.toLowerCase().includes(q)))
      : matches;
    const empty = q ? "No matches." : "Nothing saved for this site.";
    mount(list, ...(items.length ? items.map((i) => row(i, flash)) : [h("li", { class: "muted empty" }, empty)]));
  };
  search.addEventListener("input", draw);
  draw();
  mount(app,
    h("header", { class: "bar" },
      h("span", { class: "logo" }, "Kraken"),
      h("div", { class: "row-actions" },
        h("button", { class: "ghost", onclick: openVault }, "Vault"),
        h("button", { class: "ghost", onclick: async () => { await send({ type: "lock" }); await render(); } }, "Lock"),
      ),
    ),
    search, list, toast,
  );
  search.focus();
}

render().catch((e) => mount(app, brand(), h("p", { class: "error" }, errorText(e))));
