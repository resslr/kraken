import { errorText, h, mount, send } from "./api.js";
import type { PasskeyPrompt, Status } from "./messages.js";

const app = document.getElementById("app")!;
// A key press or click meant for the page must not approve anything here, so none counts until the
// window has had focus for a moment, nothing is focused that Enter would press, and held keys are ignored.
const SETTLE_MS = 500;
let focused = performance.now();
window.addEventListener("focus", () => { focused = performance.now(); });
window.addEventListener("keydown", (e) => { if (e.repeat && (e.key === "Enter" || e.key === " ")) e.preventDefault(); }, true);
const id = new URLSearchParams(location.search).get("id") ?? "";
// Kept only while this window is open, so unlocking also counts as verification.
let password = "";

chrome.runtime.connect({ name: id }).onDisconnect.addListener(() => window.close());

const bar = () => h("header", { class: "scale-bar" }, h("span", { class: "wordmark" }, "Kraken"));
const passwordField = () => h("input", { class: "field-input", type: "password", placeholder: "Master password", autocomplete: "current-password", "aria-label": "Master password" });

function form(title: string, action: string, submit: () => Promise<void>, ...content: Node[]): void {
  const error = h("p", { class: "error", role: "alert" });
  const go = h("button", { class: "btn primary", type: "submit" }, action);
  const other = h("button", { class: "btn quiet", type: "button", onclick: () => void send({ type: "passkeyDecline", id, native: true }).finally(() => window.close()) }, "Use another device");
  const el = h("form", { class: "body stack prompt" }, h("h1", { tabindex: "-1" }, title), ...content, h("div", { class: "actions" }, go, other), error);
  el.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (performance.now() - Math.max(shown, focused) < SETTLE_MS) return;
    go.disabled = true;
    error.textContent = "";
    try {
      await submit();
    } catch (err) {
      error.textContent = errorText(err);
      go.disabled = false;
    }
  });
  mount(app, bar(), el);
  const shown = performance.now();
  (el.querySelector<HTMLElement>("input[type=password]") ?? el.querySelector("h1")!).focus();
}

function choices(name: string, options: { value: string; title: string; note: string }[]): HTMLElement {
  return h("div", { class: "choices", role: "radiogroup", "aria-label": "Login" }, ...options.map((o, i) =>
    h("label", { class: "choice" },
      h("input", { type: "radio", name, value: o.value, checked: i === 0 }),
      h("span", {}, h("strong", {}, o.title), h("span", { class: "muted" }, o.note)))));
}
const chosen = () => app.querySelector<HTMLInputElement>("input[type=radio]:checked")?.value ?? "";

async function render(): Promise<void> {
  const status = await send<Status>({ type: "status" });
  if (!status.unlocked) {
    const input = passwordField();
    return form("Unlock to continue", "Unlock", async () => {
      await send({ type: "unlock", password: input.value });
      password = input.value;
      await render();
    }, h("p", { class: "muted" }, "A site is asking for a passkey."), input);
  }
  const p = await send<PasskeyPrompt>({ type: "passkeyPrompt", id });
  const site = h("p", { class: "muted" }, p.host);
  const check = p.verify && !password ? [h("p", { class: "muted" }, "This site asks to confirm it is you."), passwordField()] : [];
  const typed = () => password || app.querySelector<HTMLInputElement>("input[type=password]")?.value;
  const approve = async (rest: { item?: string; credential?: string; persona?: string }) => {
    await send({ type: "passkeyApprove", id, password: p.verify ? typed() : undefined, ...rest });
    window.close();
  };

  if (p.kind === "get") {
    if (!p.accounts.length) return void mount(app, bar(), h("section", { class: "body stack prompt" },
      h("h1", {}, "No passkey saved"), h("p", { class: "muted" }, `Kraken has no passkey for ${p.host}.`),
      h("button", { class: "btn primary", onclick: () => void send({ type: "passkeyDecline", id, native: true }).finally(() => window.close()) }, "Use another device")));
    return form("Sign in with a passkey", "Sign in", () => {
      const a = p.accounts[Number(chosen())]!;
      return approve({ item: a.item, credential: a.credential_id });
    }, site, choices("account", p.accounts.map((a, i) => ({ value: String(i), title: a.user_name || a.title, note: a.title }))), ...check);
  }
  if (p.exists) return form("You already have a passkey", "OK", () => approve({}), site,
    h("p", {}, "Kraken already holds a passkey for this account."));
  const persona = h("select", { class: "field-input", "aria-label": "Persona" }, ...p.personas.map((x) => h("option", { value: x.id }, x.name)));
  return form("Create a passkey", "Create", () => approve({ item: chosen() || undefined, persona: persona.value }), site,
    choices("item", [...p.items.map((i) => ({ value: i.id, title: i.title || "(untitled)", note: i.username })), { value: "", title: "New login", note: p.userName }]),
    ...(p.personas.length > 1 ? [h("label", { class: "persona-pick" }, h("span", { class: "label" }, "Persona for a new login"), persona)] : []), ...check);
}

const show = () => void render().catch((e) => mount(app, bar(), h("p", { class: "error body" }, errorText(e))));
show();

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "session" || !changes.accountKey || changes.accountKey.newValue !== undefined) return;
  password = "";
  mount(app, bar());
  show();
});
