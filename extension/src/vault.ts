import { copyTool, errorText, h, icon, mount, report, send, tool } from "./api.js";
import { scan, totpCode } from "./codes.js";
import { dataPage, filePicker, readBackup } from "./data.js";
import type { ItemDetail, ItemInput, ItemSummary, PersonaView, Rules, Status } from "./messages.js";

const app = document.getElementById("app")!;

interface View { persona: string | null; item: string | "new" | null; query: string; trash: boolean; data: boolean }
const view: View = { persona: null, item: null, query: "", trash: false, data: false };
let pivotFor: string | null = null;
let dirty = false;
let lastTouch = 0;

function discardOk(): boolean {
  return !dirty || confirm("Discard unsaved changes to this item?");
}

// Typing counts as activity, so auto-lock cannot discard an edit in progress.
function keepAlive(): void {
  if (Date.now() - lastTouch < 30_000) return;
  lastTouch = Date.now();
  void send({ type: "touch" }).catch(() => undefined);
}

function showLocked(): void {
  dirty = false;
  void render().catch((e) => mount(app, h("p", { class: "error" }, errorText(e))));
}

async function render(): Promise<void> {
  const status = await send<Status>({ type: "status" });
  if (!status.hasVault) return renderSetup();
  if (!status.unlocked) return renderUnlock();
  return paintMain(await loadMain(status));
}

interface MainData { status: Status; personas: PersonaView[]; items: ItemSummary[]; detail: ItemDetail | null }

async function loadMain(status?: Status): Promise<MainData> {
  status ??= await send<Status>({ type: "status" });
  const [personas, items] = await Promise.all([
    send<PersonaView[]>({ type: "personas" }),
    send<ItemSummary[]>({ type: "items", persona: view.trash ? undefined : view.persona ?? undefined, includeDeleted: view.trash }),
  ]);
  let detail: ItemDetail | null = null;
  if (view.item && view.item !== "new") {
    try {
      detail = await send<ItemDetail>({ type: "item", id: view.item });
    } catch {
      view.item = null;
    }
  }
  return { status, personas, items, detail };
}

function card(title: string, form: HTMLFormElement): HTMLElement {
  return h("div", { class: "stage" },
    h("section", { class: "card" },
      h("div", { class: "card-scale" }, h("span", { class: "wordmark" }, "Kraken"), h("span", { class: "scale-note" }, "Local vault")),
      h("div", { class: "card-body" }, h("h1", {}, title), form)));
}

function passwordInput(placeholder: string, autocomplete: string): HTMLInputElement {
  return h("input", { class: "field-input", type: "password", placeholder, autocomplete, "aria-label": placeholder });
}

function renderSetup(): void {
  const pw = passwordInput("Master password (12+ characters)", "new-password");
  const confirm = passwordInput("Confirm master password", "new-password");
  const error = h("p", { class: "error", role: "alert" });
  const button = h("button", { class: "btn primary", type: "submit" }, "Create vault");
  const form = h("form", { class: "stack" },
    h("p", { class: "muted" }, "Your master password never leaves this device. If you forget it, the vault cannot be recovered."),
    pw, confirm, button, error);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (pw.value !== confirm.value) { error.textContent = "Passwords do not match."; return; }
    button.disabled = true;
    button.textContent = "Deriving keys…";
    try {
      await send({ type: "create", password: pw.value });
      pw.value = confirm.value = "";
      await render();
    } catch (err) {
      error.textContent = errorText(err);
      button.disabled = false;
      button.textContent = "Create vault";
    }
  });
  mount(app, card("Create your vault", form));
  app.querySelector(".card-body")?.append(restoreForm());
  pw.focus();
}

function restoreForm(): HTMLElement {
  const file = filePicker("Kraken backup", ".kraken");
  const pw = passwordInput("Master password of the backup", "current-password");
  const error = h("p", { class: "error", role: "alert" });
  const button = h("button", { class: "btn", type: "submit" }, "Restore");
  const form = h("form", { class: "stack" }, file, pw, button, error);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    button.disabled = true;
    error.textContent = "";
    try {
      await send({ type: "restore", file: await readBackup(file.files![0]!), password: pw.value });
      await render();
    } catch (err) {
      error.textContent = errorText(err);
      button.disabled = false;
    }
  });
  return h("details", { class: "history" }, h("summary", {}, "Restore from a backup"), form);
}

function renderUnlock(): void {
  const pw = passwordInput("Master password", "current-password");
  const error = h("p", { class: "error", role: "alert" });
  const button = h("button", { class: "btn primary", type: "submit" }, "Unlock");
  const form = h("form", { class: "stack" }, pw, button, error);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    button.disabled = true;
    button.textContent = "Unlocking…";
    try {
      await send({ type: "unlock", password: pw.value });
      pw.value = "";
      paintMain(await loadMain());
    } catch (err) {
      error.textContent = errorText(err);
      button.disabled = false;
      button.textContent = "Unlock";
    }
  });
  mount(app, card("Unlock", form));
  pw.focus();
}

function paintMain({ status, personas, items, detail: current }: MainData): void {
  if (view.persona && !personas.some((p) => p.id === view.persona)) view.persona = null;
  const go = (patch: Partial<View>) => {
    if (!discardOk()) return;
    dirty = false;
    Object.assign(view, { data: false }, patch);
    void render().catch((e) => mount(app, h("p", { class: "error" }, errorText(e))));
  };

  const newPersona = h("input", { class: "rail-input", placeholder: "New persona", maxlength: "100", "aria-label": "New persona name" });
  const personaForm = h("form", { class: "rail-add" }, icon("plus"), newPersona);
  personaForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!newPersona.value.trim()) return;
    const id = await send<string>({ type: "createPersona", name: newPersona.value });
    go({ persona: id, item: null, trash: false });
  });

  const extra = h("details", { class: "rail-extra" },
    h("summary", {}, "Identity"),
    h("div", { class: "rail-extra-body" },
      h("footer", { class: "identity" },
        h("span", { class: "label" }, "Identity"),
        h("code", { title: status.fingerprint ?? "" }, (status.fingerprint ?? "").slice(0, 16).replace(/(.{4})(?=.)/g, "$1 ")),
        h("span", {}, `${status.commits ?? 0} signed commit${status.commits === 1 ? "" : "s"}`),
        status.rejected ? h("span", { class: "error" }, `${status.rejected} unreadable commit${status.rejected === 1 ? "" : "s"} kept aside`) : null,
      )));
  extra.open = !matchMedia("(max-width: 900px)").matches;

  const nav = (label: string, active: boolean, onclick: () => void, count?: number) =>
    h("li", {}, h("button", { class: active ? "nav active" : "nav", "aria-current": active ? "true" : false, onclick },
      h("span", { class: "nav-label" }, label),
      count !== undefined ? h("span", { class: "count" }, String(count)) : null));

  const rail = h("aside", { class: "rail" },
    h("div", { class: "wordmark" }, "Kraken"),
    h("nav", { "aria-label": "Personas" },
      h("ul", { class: "navlist" },
        nav("All items", !view.persona && !view.trash && !view.data, () => go({ persona: null, trash: false, item: null })),
        ...personas.map((p) => nav(p.name, view.persona === p.id && !view.trash && !view.data, () => go({ persona: p.id, trash: false, item: null }), p.item_count)),
      ),
      personaForm,
      h("ul", { class: "navlist secondary" }, nav("Trash", view.trash && !view.data, () => go({ trash: true, item: null })),
        nav("Import and backup", view.data, () => go({ data: true, trash: false, item: null }))),
    ),
    extra,
  );

  const search = h("input", { class: "field-input", type: "search", placeholder: "Search", value: view.query, "aria-label": "Search items" });
  search.addEventListener("input", () => { view.query = search.value; renderList(); });
  const listEl = h("ul", { class: "list" });
  const renderList = () => {
    const q = view.query.toLowerCase();
    const filtered = items.filter((i) => i.deleted === view.trash &&
      (!q || [i.title, i.username, ...i.urls].some((s) => s.toLowerCase().includes(q))));
    mount(listEl, ...(filtered.length
      ? filtered.map((i) => listRow(i, view.item === i.id, () => go({ item: i.id })))
      : [h("li", { class: "empty" }, view.trash ? "Trash is empty." : "No items yet.")]));
  };
  renderList();

  const listPane = h("section", { class: "listpane", "aria-label": "Items" },
    h("div", { class: "toolbar" },
      h("div", { class: "search" }, icon("search"), search),
      view.trash ? null : h("button", { class: "btn primary", onclick: () => go({ item: "new" }) }, icon("plus"), "New item"),
      h("button", { class: "btn", onclick: async () => {
        if (!discardOk()) return;
        dirty = false;
        await send({ type: "lock" });
        await render();
      } }, icon("lock"), "Lock"),
    ),
    listEl,
  );

  const detail = h("section", { class: "detail", "aria-label": "Item" });
  if (view.data) {
    detail.append(dataPage(personas, async () => {
      const fresh = await loadMain();
      if (!view.data) return;
      // Keeps this page, with its result message, and updates everything around it.
      const page = detail.firstElementChild!;
      paintMain(fresh);
      app.querySelector(".detail")?.replaceChildren(page);
    }));
  } else if (view.item === "new") {
    const persona = view.persona ?? personas[0]?.id;
    if (persona) detail.append(editor(personas, persona, null, go));
  } else if (current) {
    detail.append(editor(personas, current.persona, current, go));
  }
  if (!detail.childNodes.length) {
    detail.append(h("p", { class: "empty" }, view.trash ? "Select an item to restore it." : "Select an item, or press New item."));
  }

  const navFocused = document.activeElement?.classList.contains("nav");
  mount(app, h("div", { class: "layout" }, rail, listPane, detail));
  if (navFocused) rail.querySelector<HTMLElement>(".nav.active")?.focus();
}

function listRow(i: ItemSummary, active: boolean, select: () => void): HTMLElement {
  const onclick = (e: Event) => {
    if ((e as UIEvent).detail === 0) pivotFor = i.id;
    select();
  };
  const main = h("button", { class: "row-main", onclick, "aria-current": active ? "true" : false },
    h("strong", {}, i.title || "(untitled)"),
    h("span", { class: "muted" }, i.username || i.urls[0] || ""));
  const li = h("li", { class: active ? "row active" : "row" }, main);
  if (active && !i.deleted) {
    const password = async () => (await send<ItemDetail>({ type: "item", id: i.id })).password;
    const tools = h("div", { class: pivotFor === i.id ? "tools" : "tools pivot" },
      i.username ? copyTool("Copy username", () => i.username, "user") : null,
      copyTool("Copy password", password, "key"));
    pivotFor = i.id;
    li.append(tools);
  }
  return li;
}

function field(label: string, control: HTMLElement, ...tools: Node[]): HTMLElement {
  return h("label", { class: "field" },
    h("span", { class: "label" }, label),
    h("div", { class: "field-group" }, control, h("div", { class: "tools" }, ...tools)));
}

const FIELD_NAMES: Record<string, string> = { title: "Title", username: "Username", password: "Password", notes: "Notes", totp: "Two-factor secret" };

function revealTool(input: HTMLInputElement, name: string): HTMLButtonElement {
  const btn = tool("eye", `Show ${name}`, () => {
    const hidden = input.type === "password";
    input.type = hidden ? "text" : "password";
    btn.setAttribute("aria-pressed", String(hidden));
    btn.setAttribute("aria-label", hidden ? `Hide ${name}` : `Show ${name}`);
    btn.title = hidden ? `Hide ${name}` : `Show ${name}`;
  });
  btn.setAttribute("aria-pressed", "false");
  return btn;
}

function liveCode(secret: HTMLInputElement): HTMLElement {
  const digits = h("code", {});
  const left = h("span", { class: "muted" });
  const box = h("div", { class: "live-code", hidden: true }, digits, left, copyTool("Copy two-factor code", async () => (await totpCode(secret.value)).code, "clock"));
  let code: { code: string; expires_ms: number } | null = null;
  const draw = async (changed = false) => {
    if (changed || !code || code.expires_ms <= Date.now()) {
      const from = secret.value;
      const next = from.trim() ? await totpCode(from).catch(() => null) : null;
      if (from !== secret.value) return;
      code = next;
    }
    box.hidden = !code;
    if (!code) return;
    const half = Math.ceil(code.code.length / 2);
    digits.textContent = `${code.code.slice(0, half)} ${code.code.slice(half)}`;
    left.textContent = `${Math.max(1, Math.ceil((code.expires_ms - Date.now()) / 1000))}s`;
  };
  secret.addEventListener("input", () => void draw(true));
  void draw(true);
  const timer = setInterval(() => box.isConnected ? void draw() : clearInterval(timer), 1000);
  return box;
}

function editor(personas: PersonaView[], personaId: string, item: ItemDetail | null, go: (p: Partial<View>) => void): HTMLElement {
  const title = h("input", { class: "title-input", value: item?.title ?? "", placeholder: "Title", "aria-label": "Title" });
  const username = h("input", { class: "field-input", value: item?.username ?? "", autocomplete: "off" });
  const password = h("input", { class: "field-input secret", type: "password", value: item?.password ?? "", autocomplete: "new-password" });
  const urls = h("textarea", { class: "field-input", rows: "2", placeholder: "One URL per line" });
  urls.value = item?.urls.join("\n") ?? "";
  const notes = h("textarea", { class: "field-input", rows: "4" });
  notes.value = item?.notes ?? "";
  const totp = h("input", { class: "field-input secret", type: "password", value: item?.totp ?? "", autocomplete: "off", placeholder: "Secret key or otpauth:// address" });
  const image = h("input", { type: "file", accept: "image/*", hidden: true });
  image.addEventListener("change", () => {
    const file = image.files?.[0];
    image.value = "";
    if (file) scan(file).then((found) => {
      totp.value = found.uri;
      totp.dispatchEvent(new Event("input", { bubbles: true }));
    }).catch(report);
  });
  const persona = h("select", { class: "field-input", "aria-label": "Persona" },
    ...personas.map((p) => {
      const o = h("option", { value: p.id }, p.name);
      o.selected = p.id === personaId;
      return o;
    }));
  const personaName = personas.find((p) => p.id === personaId)?.name ?? "";
  const personaSlot = item
    ? h("div", { class: "persona-tag" }, h("span", { class: "label" }, "Persona"), h("span", {}, personaName))
    : h("label", { class: "persona-pick" }, h("span", { class: "label" }, "Persona"), persona);
  const error = h("p", { class: "error", role: "alert" });

  const reveal = revealTool(password, "password");
  const revealTotp = revealTool(totp, "two-factor secret");
  const rules: Rules = { length: 24, lowercase: true, uppercase: true, digits: true, symbols: true };
  const generate = tool("regen", "Generate password", async () => {
    password.value = await send<string>({ type: "generate", rules });
    dirty = true;
    password.type = "text";
    reveal.setAttribute("aria-pressed", "true");
  });

  const form = h("form", { class: "editor" },
    h("div", { class: "editor-head" }, title, personaSlot),
    h("div", { class: "editor-fields" },
      field("Username", username, copyTool("Copy username", () => username.value, "user")),
      field("Password", password, reveal, generate, copyTool("Copy password", () => password.value, "key")),
      field("Websites", urls),
      field("Notes", notes),
      field("Two-factor secret", totp, revealTotp, tool("qr", "Read a QR code from an image", () => image.click())),
      image,
      liveCode(totp),
      ...(item?.passkey_list ?? []).map((p) => h("div", { class: "field" },
        h("span", { class: "label" }, "Passkey"),
        h("div", { class: "passkey" },
          h("span", {}, h("strong", {}, p.rp_id), h("span", { class: "muted" }, p.user_name)),
          item?.deleted ? null : tool("trash", `Remove the passkey for ${p.rp_id}`, async () => {
            if (!confirm(`Remove the passkey for ${p.rp_id}? You may lose access to the account if it is your only way to sign in.`) || !discardOk()) return;
            await send({ type: "removePasskey", item: p.item, credential: p.credential_id });
            dirty = false;
            go({ item: p.item });
          })))),
    ),
  );

  const input = (): ItemInput => ({
    title: title.value,
    username: username.value,
    password: password.value,
    notes: notes.value,
    totp: totp.value,
    urls: urls.value.split("\n"),
  });

  dirty = false;
  form.addEventListener("input", () => { dirty = true; keepAlive(); });

  const save = item?.deleted ? null : h("button", { class: "btn primary", type: "submit" }, item ? "Save" : "Create");
  const busy = async (action: () => Promise<void>) => {
    const buttons = [...form.querySelectorAll<HTMLButtonElement>(".actions button")];
    if (buttons.some((b) => b.disabled)) return;
    buttons.forEach((b) => { b.disabled = true; });
    error.textContent = "";
    try {
      await action();
    } catch (err) {
      error.textContent = errorText(err);
      buttons.forEach((b) => { b.disabled = false; });
    }
  };

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    void busy(async () => {
      const id = await send<string>({ type: "saveItem", id: item?.id, persona: item ? personaId : persona.value, input: input() });
      dirty = false;
      go({ item: id });
    });
  });

  form.append(h("div", { class: "editor-foot" }, error, h("div", { class: "actions" },
    save,
    item && !item.deleted ? h("button", { type: "button", class: "btn quiet", onclick: () => busy(async () => {
      await send({ type: "deleteItem", id: item.id });
      dirty = false;
      go({ item: null });
    }) }, icon("trash"), "Move to trash") : null,
    item?.deleted ? h("button", { type: "button", class: "btn primary", onclick: () => busy(async () => {
      await send({ type: "restoreItem", id: item.id });
      go({ trash: false });
    }) }, "Restore") : null,
  )));

  const wrap = h("div", { class: "editor-wrap" }, form);
  const history = item ? [
    ...item.password_history.map((c) => ({ field: "password", ...c })),
    ...item.field_history,
  ].sort((x, y) => y.changed_ms - x.changed_ms) : [];
  if (history.length) {
    wrap.append(h("details", { class: "history" },
      h("summary", {}, `History (${history.length})`),
      h("ul", {}, ...history.map((c) => {
        const masked = c.field === "password" || c.field === "totp" || c.field === "notes";
        const name = FIELD_NAMES[c.field] ?? c.field;
        const val = h("code", {}, masked ? "••••••••" : c.value || "(empty)");
        return h("li", {},
          h("div", { class: "history-meta" }, h("span", {}, name), h("time", {}, new Date(c.changed_ms).toLocaleString())), val,
          h("div", { class: "tools" },
            masked ? tool("eye", `Show previous ${name.toLowerCase()}`, () => { val.textContent = c.value || "(empty)"; }) : null,
            copyTool(`Copy previous ${name.toLowerCase()}`, () => c.value)));
      }))));
  }
  return wrap;
}

render().catch((e) => mount(app, h("p", { class: "error" }, errorText(e))));

// Any lock (button, alarm, screen lock) clears decrypted content from this tab.
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "session" && changes.accountKey && changes.accountKey.newValue === undefined) showLocked();
});
document.addEventListener("visibilitychange", () => {
  if (document.hidden) return;
  void send<Status>({ type: "status" }).then((s) => { if (!s.unlocked && document.querySelector(".layout")) showLocked(); });
});
window.addEventListener("beforeunload", (e) => { if (dirty) e.preventDefault(); });
