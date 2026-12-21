import { copy, errorText, h, mount, send } from "./api.js";
import type { ItemDetail, ItemInput, ItemSummary, PersonaView, Rules, Status } from "./messages.js";

const app = document.getElementById("app")!;

interface View { persona: string | null; item: string | "new" | null; query: string; trash: boolean }
const view: View = { persona: null, item: null, query: "", trash: false };

async function render(): Promise<void> {
  const status = await send<Status>({ type: "status" });
  if (!status.hasVault) return renderSetup();
  if (!status.unlocked) return renderUnlock();
  return renderMain(status);
}

function card(title: string, ...body: Node[]): HTMLElement {
  return h("section", { class: "card center" }, h("h1", { class: "logo big" }, "Kraken"), h("h2", {}, title), ...body);
}

function renderSetup(): void {
  const pw = h("input", { type: "password", placeholder: "Master password (12+ characters)", autocomplete: "new-password" });
  const confirm = h("input", { type: "password", placeholder: "Confirm master password", autocomplete: "new-password" });
  const error = h("p", { class: "error", role: "alert" });
  const button = h("button", { class: "primary", type: "submit" }, "Create vault");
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
  pw.focus();
}

function renderUnlock(): void {
  const pw = h("input", { type: "password", placeholder: "Master password", autocomplete: "current-password" });
  const error = h("p", { class: "error", role: "alert" });
  const button = h("button", { class: "primary", type: "submit" }, "Unlock");
  const form = h("form", { class: "stack" }, pw, button, error);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    button.disabled = true;
    button.textContent = "Unlocking…";
    try {
      await send({ type: "unlock", password: pw.value });
      pw.value = "";
      await render();
    } catch (err) {
      error.textContent = errorText(err);
      button.disabled = false;
      button.textContent = "Unlock";
    }
  });
  mount(app, card("Unlock", form));
  pw.focus();
}

async function renderMain(status: Status): Promise<void> {
  const personas = await send<PersonaView[]>({ type: "personas" });
  if (view.persona && !personas.some((p) => p.id === view.persona)) view.persona = null;
  const items = await send<ItemSummary[]>({ type: "items", persona: view.persona ?? undefined, includeDeleted: view.trash });
  const go = (patch: Partial<View>) => { Object.assign(view, patch); void render(); };

  const newPersona = h("input", { placeholder: "New persona", maxlength: "100" });
  const personaForm = h("form", { class: "inline" }, newPersona);
  personaForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!newPersona.value.trim()) return;
    const id = await send<string>({ type: "createPersona", name: newPersona.value });
    go({ persona: id, item: null, trash: false });
  });

  const nav = (label: string, active: boolean, onclick: () => void, count?: number) =>
    h("li", {}, h("button", { class: active ? "nav active" : "nav", onclick }, label,
      count !== undefined ? h("span", { class: "count" }, String(count)) : null));

  const sidebar = h("aside", { class: "sidebar" },
    h("div", { class: "logo" }, "Kraken"),
    h("ul", { class: "navlist" },
      nav("All items", !view.persona && !view.trash, () => go({ persona: null, trash: false, item: null })),
      ...personas.map((p) => nav(p.name, view.persona === p.id && !view.trash, () => go({ persona: p.id, trash: false, item: null }), p.item_count)),
      nav("Trash", view.trash, () => go({ trash: true, item: null })),
    ),
    personaForm,
    h("footer", { class: "muted small" },
      h("div", { title: status.fingerprint ?? "" }, `Identity ${status.fingerprint?.slice(0, 16) ?? ""}…`),
      h("div", {}, `${status.commits ?? 0} signed commits`),
    ),
  );

  const search = h("input", { type: "search", placeholder: "Search", value: view.query });
  search.addEventListener("input", () => { view.query = search.value; void renderList(); });
  const listEl = h("ul", { class: "list" });
  const renderList = async () => {
    const q = view.query.toLowerCase();
    const filtered = items.filter((i) => i.deleted === view.trash &&
      (!q || [i.title, i.username, ...i.urls].some((s) => s.toLowerCase().includes(q))));
    mount(listEl, ...(filtered.length
      ? filtered.map((i) => h("li", {}, h("button", { class: view.item === i.id ? "row active" : "row", onclick: () => go({ item: i.id }) },
          h("div", { class: "row-main" }, h("strong", {}, i.title || "(untitled)"), h("span", { class: "muted" }, i.username || i.urls[0] || "")))))
      : [h("li", { class: "muted empty" }, view.trash ? "Trash is empty." : "No items yet.")]));
  };
  await renderList();

  const listPane = h("section", { class: "listpane" },
    h("div", { class: "toolbar" },
      search,
      view.trash ? null : h("button", { class: "primary", onclick: () => go({ item: "new" }) }, "New item"),
      h("button", { class: "ghost", onclick: async () => { await send({ type: "lock" }); await render(); } }, "Lock"),
    ),
    listEl,
  );

  const detail = h("section", { class: "detail" });
  if (view.item === "new") {
    const persona = view.persona ?? personas[0]?.id;
    if (persona) detail.append(editor(personas, persona, null, go));
  } else if (view.item) {
    try {
      const d = await send<ItemDetail>({ type: "item", id: view.item });
      detail.append(editor(personas, d.persona, d, go));
    } catch {
      view.item = null;
    }
  }
  if (!detail.childNodes.length) detail.append(h("p", { class: "muted empty" }, "Select an item."));

  mount(app, h("div", { class: "layout" }, sidebar, listPane, detail));
}

function field(label: string, input: HTMLElement, ...extra: Node[]): HTMLElement {
  return h("label", { class: "field" }, h("span", {}, label), h("div", { class: "field-row" }, input, ...extra));
}

function editor(personas: PersonaView[], personaId: string, item: ItemDetail | null, go: (p: Partial<View>) => void): HTMLElement {
  const title = h("input", { value: item?.title ?? "", placeholder: "Title" });
  const username = h("input", { value: item?.username ?? "", autocomplete: "off" });
  const password = h("input", { type: "password", value: item?.password ?? "", autocomplete: "new-password" });
  const urls = h("textarea", { rows: "2", placeholder: "One URL per line" });
  urls.value = item?.urls.join("\n") ?? "";
  const notes = h("textarea", { rows: "4" });
  notes.value = item?.notes ?? "";
  const totp = h("input", { value: item?.totp ?? "", autocomplete: "off", placeholder: "otpauth:// or secret (stored only; codes not generated yet)" });
  const persona = h("select", { disabled: item !== null },
    ...personas.map((p) => {
      const o = h("option", { value: p.id }, p.name);
      o.selected = p.id === personaId;
      return o;
    }));
  const error = h("p", { class: "error", role: "alert" });

  const reveal = h("button", { type: "button", class: "ghost", onclick: () => {
    password.type = password.type === "password" ? "text" : "password";
    reveal.textContent = password.type === "password" ? "Show" : "Hide";
  } }, "Show");
  const rules: Rules = { length: 24, lowercase: true, uppercase: true, digits: true, symbols: true };
  const generate = h("button", { type: "button", class: "ghost", onclick: async () => {
    password.value = await send<string>({ type: "generate", rules });
    password.type = "text";
    reveal.textContent = "Hide";
  } }, "Generate");
  const copyPw = h("button", { type: "button", class: "ghost", onclick: () => copy(password.value) }, "Copy");

  const form = h("form", { class: "stack" },
    h("div", { class: "detail-head" }, title, persona),
    field("Username", username, h("button", { type: "button", class: "ghost", onclick: () => copy(username.value) }, "Copy")),
    field("Password", password, reveal, generate, copyPw),
    field("Websites", urls),
    field("Notes", notes),
    field("TOTP secret", totp),
    error,
  );

  const input = (): ItemInput => ({
    title: title.value,
    username: username.value,
    password: password.value,
    notes: notes.value,
    totp: totp.value,
    urls: urls.value.split("\n"),
  });

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const id = await send<string>({ type: "saveItem", id: item?.id, persona: persona.value, input: input() });
      go({ item: id });
    } catch (err) {
      error.textContent = errorText(err);
    }
  });

  const actions = h("div", { class: "actions" },
    item?.deleted ? null : h("button", { class: "primary", type: "submit" }, item ? "Save" : "Create"),
    item && !item.deleted ? h("button", { type: "button", class: "danger", onclick: async () => {
      await send({ type: "deleteItem", id: item.id });
      go({ item: null });
    } }, "Move to trash") : null,
    item?.deleted ? h("button", { type: "button", class: "primary", onclick: async () => {
      await send({ type: "restoreItem", id: item.id });
      go({ trash: false });
    } }, "Restore") : null,
  );
  form.append(actions);

  if (item && item.password_history.length) {
    const hist = h("details", { class: "history" },
      h("summary", {}, `Password history (${item.password_history.length})`),
      h("ul", {}, ...[...item.password_history].reverse().map((c) => {
        const val = h("code", {}, "••••••••");
        return h("li", {},
          h("span", { class: "muted" }, new Date(c.changed_ms).toLocaleString()), " ", val, " ",
          h("button", { type: "button", class: "ghost", onclick: () => { val.textContent = c.value; } }, "Show"),
          h("button", { type: "button", class: "ghost", onclick: () => copy(c.value) }, "Copy"));
      })));
    form.append(hist);
  }
  return form;
}

render().catch((e) => mount(app, h("p", { class: "error" }, errorText(e))));
