// Runs in every web page. It never holds vault data: it reports logins the user
// submits, and receives one login only when the user asks Kraken to fill.
(() => {
  type PageRequest = import("./messages.js").PageRequest;
  type Offer = import("./messages.js").Offer;
  type FillReply = import("./messages.js").FillReply;
  type FillResult = import("./messages.js").FillResult;
  type PasskeyAsk = import("./messages.js").PasskeyAsk;
  type PasskeyReply = import("./messages.js").PasskeyReply;
  type Response = import("./messages.js").Response;

  async function ask<T>(req: PageRequest): Promise<T> {
    const res = (await chrome.runtime.sendMessage(req)) as Response | undefined;
    if (!res?.ok) throw new Error(res ? res.error : "Kraken is not responding");
    return res.data as T;
  }

  const visible = (el: Element) =>
    el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true }) && el.getBoundingClientRect().width > 0;
  const inputs = (root: ParentNode, selector: string) => [...root.querySelectorAll<HTMLInputElement>(selector)];
  const passwords = (root: ParentNode = document) => inputs(root, 'input[type="password"]').filter(visible);
  const editable = (el: HTMLInputElement) => !el.disabled && !el.readOnly;

  const TEXT = 'input[type="text"], input[type="email"], input[type="tel"], input:not([type])';
  const looksLikeUser = (el: HTMLInputElement) =>
    el.type === "email" || /username|email/.test(el.autocomplete) || /user|login|e-?mail/i.test(`${el.name} ${el.id}`);

  const wantsCode = (el: HTMLInputElement) =>
    el.autocomplete === "one-time-code" || /otp|2fa|mfa|one.?time|(verification|auth\w*|security).?code/i.test(`${el.name} ${el.id}`);

  function usernameFor(password: HTMLInputElement): HTMLInputElement | undefined {
    const before = inputs(password.form ?? document, TEXT).filter((el) =>
      visible(el) && password.compareDocumentPosition(el) & Node.DOCUMENT_POSITION_PRECEDING);
    return before.findLast(looksLikeUser) ?? before.at(-1);
  }

  // Page scripts can fill in and submit forms too, and would learn from the save prompt which
  // logins Kraken holds. So each click or key press allows one request of a kind, and a password
  // counts only if the user typed or pasted all of it, and only once.
  const gesture = { login: false, passkey: false };
  let armed = false;
  const arm = (e: Event) => { if (e.isTrusted) gesture.login = gesture.passkey = armed = true; };
  window.addEventListener("pointerdown", arm, true);
  window.addEventListener("keydown", (e) => { if (!e.repeat) arm(e); }, true);
  window.addEventListener("click", (e) => {
    // The press before a click has armed already. Assistive tools may click without one.
    if (!armed) arm(e);
    if (e.isTrusted) armed = false;
  }, true);

  // Text a script inserts with execCommand also causes a trusted input event, but no beforeinput.
  // A script can also change the field while the user types, so the new value must be the old one
  // with nothing added except the text this event brought.
  const entered = new WeakMap<HTMLInputElement, string>();
  let coming: { field: HTMLInputElement; before: string; text: string } | null = null;
  window.addEventListener("beforeinput", (e) => {
    const field = e.target;
    coming = e.isTrusted && field instanceof HTMLInputElement && field.value === (entered.get(field) ?? "")
      ? { field, before: field.value, text: e.data ?? "" } : null;
  }, true);
  window.addEventListener("input", (e) => {
    const field = e.target;
    if (!e.isTrusted || !(field instanceof HTMLInputElement)) return;
    const from = coming?.field === field ? coming : null;
    coming = null;
    if (!field.value || from && follows(from.before, field.value, from.text)) entered.set(field, field.value);
    else entered.delete(field);
  }, true);

  function follows(before: string, after: string, text: string): boolean {
    const most = Math.min(before.length, after.length);
    let start = 0;
    while (start < most && before[start] === after[start]) start++;
    let end = 0;
    while (end < most - start && before.at(-1 - end) === after.at(-1 - end)) end++;
    return text.includes(after.slice(start, after.length - end));
  }

  // Sites that ask for the username first show the password on a later step.
  let lastUsername = "";
  document.addEventListener("change", (e) => {
    const el = e.target;
    if (e.isTrusted && el instanceof HTMLInputElement && el.matches(TEXT) && looksLikeUser(el)) lastUsername = el.value;
  }, true);

  // On sign-up and change-password forms the new password is the one to keep.
  function chosen(fields: HTMLInputElement[]): HTMLInputElement | undefined {
    const filled = fields.filter((f) => f.value);
    const [a, b] = filled.slice(-2);
    return filled.find((f) => f.autocomplete === "new-password") ?? (a && b && a.value === b.value ? a : filled[0]);
  }

  let submitted: HTMLInputElement | null = null;
  function capture(scope: ParentNode): void {
    const password = chosen(passwords(scope));
    if (!password || !gesture.login || entered.get(password) !== password.value) return;
    gesture.login = false;
    entered.delete(password);
    submitted = password;
    void ask({ type: "captured", username: usernameFor(password)?.value || lastUsername, password: password.value })
      .catch(() => undefined);
  }

  document.addEventListener("submit", (e) => {
    if (e.isTrusted && e.target instanceof HTMLFormElement) capture(e.target);
  }, true);
  document.addEventListener("click", (e) => {
    const button = e.isTrusted && e.target instanceof Element && e.target.closest('button, input[type="submit"], [role="button"]');
    if (button) capture(button.closest("form") ?? document);
  }, true);
  document.addEventListener("keydown", (e) => {
    if (e.isTrusted && e.key === "Enter" && e.target instanceof HTMLInputElement && e.target.type === "password") {
      capture(e.target.form ?? document);
    }
  }, true);

  // A login counts as accepted once the page stops asking for a password.
  let watching = 0;
  function offerWhenDone(): void {
    clearInterval(watching);
    const until = Date.now() + 60_000;
    watching = window.setInterval(() => {
      if (Date.now() > until) return clearInterval(watching);
      if (document.readyState !== "complete" || submitted?.isConnected && visible(submitted) || passwords().length) return;
      clearInterval(watching);
      void ask<Offer | null>({ type: "offer" }).then((o) => { if (o) banner(o); }, () => undefined);
    }, 500);
  }

  function setValue(el: HTMLInputElement, value: string): void {
    // Frameworks override the value property, so use the native setter.
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  async function fill(nonce: string): Promise<FillResult> {
    const fields = passwords().filter((f) => editable(f) && f.autocomplete !== "new-password");
    const password = fields.find((f) => f.autocomplete === "current-password") ?? fields[0];
    const username = password ? usernameFor(password) : inputs(document, TEXT).find((el) => visible(el) && editable(el) && looksLikeUser(el));
    const code = password ? undefined : inputs(document, `${TEXT}, input[type="number"]`).find((el) => visible(el) && editable(el) && wantsCode(el));
    if (!password && !username && !code) return "nofields";
    const login = await ask<FillReply>({ type: "takeFill", nonce, code: code !== undefined });
    if (typeof login === "string") return login;
    if ("code" in login) {
      if (code) setValue(code, login.code);
      code?.focus();
      return "filled";
    }
    if (username && editable(username) && login.username) setValue(username, login.username);
    if (password) setValue(password, login.password);
    (password ?? username)?.focus();
    return "filled";
  }

  chrome.runtime.onMessage.addListener((msg: { type: string; nonce?: string }, _sender, reply: (r: FillResult) => void) => {
    if (msg.type === "checkOffer") offerWhenDone();
    if (msg.type !== "fill" || !msg.nonce) return false;
    fill(msg.nonce).then(reply, () => reply("nomatch"));
    return true;
  });

  // Passkey requests from webauthn.ts. A page may only open Kraken's window after a real click or key press.
  window.addEventListener("message", (e) => {
    const request = (e.data as { krakenPasskey?: PasskeyAsk } | null)?.krakenPasskey;
    const port = e.ports[0];
    if (e.source !== window || !request || !port) return;
    if (!navigator.userActivation.isActive || !gesture.passkey) return port.postMessage({ native: true });
    gesture.passkey = false;
    port.onmessage = () => cancel();
    const cancel = () => void ask({ type: "passkeyCancel" }).catch(() => undefined);
    window.addEventListener("pagehide", cancel);
    ask<PasskeyReply>({ type: "passkey", ask: request })
      .catch((): PasskeyReply => ({ native: true }))
      .then((reply) => {
        window.removeEventListener("pagehide", cancel);
        port.postMessage(reply);
      });
  });

  const STYLE = `
    :host { color-scheme: light dark; }
    .card {
      --panel: #f9f8f6; --line: #c2bfb8; --text: #1d1c1a; --text-2: #67645e; --field: #fff; --hover: #ebe9e5; --focus: #1d1c1a; --error: #b3232d;
      /* One size for every prompt: the page can measure it, and would learn what is saved. */
      box-sizing: border-box; width: 320px; height: 204px; overflow: auto; display: flex; flex-direction: column; padding: 16px; border: 1px solid var(--line); border-radius: 6px;
      background: var(--panel); color: var(--text); font: 14px/1.4 system-ui, sans-serif;
      box-shadow: 0 10px 28px -10px rgba(29, 28, 26, 0.3), 0 2px 5px rgba(29, 28, 26, 0.08);
    }
    p { flex: none; margin: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .title { font-weight: 600; font-size: 15px; }
    .sub { margin-top: 2px; font-size: 13px; color: var(--text-2); }
    label { display: flex; align-items: center; gap: 10px; margin-top: 12px; font-size: 13px; color: var(--text-2); }
    select { flex: 1; min-width: 0; height: 32px; padding: 0 8px; border: 1px solid var(--line); border-radius: 4px; background: var(--field); color: var(--text); font: inherit; }
    .actions { display: flex; gap: 8px; margin-top: auto; padding-top: 14px; }
    button { min-height: 32px; padding: 0 14px; border: 1px solid var(--line); border-radius: 4px; background: transparent; color: var(--text); font: inherit; font-weight: 500; cursor: pointer; }
    button.primary { border-color: #8f1a23; background: #b3232d; color: #fff; }
    button:disabled { opacity: 0.6; cursor: progress; }
    :focus-visible { outline: 2px solid var(--focus); outline-offset: 2px; }
    .error { margin-top: 10px; font-size: 13px; color: var(--error); white-space: normal; }
    .error:empty { display: none; }
    @media (hover: hover) and (pointer: fine) { button:hover { background: var(--hover); } button.primary:hover { background: #a01f28; } }
    @media (prefers-color-scheme: dark) {
      .card { --panel: #1d1d1c; --line: #45433f; --text: #ecebe7; --text-2: #a09d96; --field: #121211; --hover: #2a2927; --focus: #ecebe7; --error: #ea5a63; }
    }`;

  let host: HTMLElement | null = null;
  function banner(offer: Offer): void {
    if (host?.isConnected) return;
    host = document.createElement("div");
    host.popover = "manual";
    host.style.cssText = "position:fixed!important;inset:16px 16px auto auto!important;margin:0!important;padding:0!important;border:0!important;background:transparent!important;overflow:visible!important";
    const root = host.attachShadow({ mode: "closed" });
    const sheet = new CSSStyleSheet();
    sheet.replaceSync(STYLE);
    root.adoptedStyleSheets = [sheet];

    const make = (tag: string, className: string, text = "") => {
      const el = document.createElement(tag);
      el.className = className;
      el.textContent = text;
      return el;
    };
    const card = make("div", "card");
    card.setAttribute("role", "dialog");
    card.setAttribute("aria-label", "Kraken");
    const update = offer.kind === "update";
    const save = make("button", "primary", update ? "Update" : "Save") as HTMLButtonElement;
    const dismiss = make("button", "", "Not now") as HTMLButtonElement;
    const error = make("p", "error");
    error.setAttribute("role", "alert");
    const persona = document.createElement("select");
    for (const p of offer.personas) persona.append(new Option(p.name, p.id));

    const actions = make("div", "actions");
    actions.append(save, dismiss);
    card.append(
      make("p", "title", update ? `Update the password for ${offer.title}?` : "Save this login to Kraken?"),
      ...[offer.username, offer.host].filter(Boolean).map((line) => make("p", "sub", line)));
    if (!update && offer.personas.length > 1) {
      const label = make("label", "", "Persona");
      label.append(persona);
      card.append(label);
    }
    card.append(actions, error);
    root.append(card);

    // Only real clicks count, so page scripts cannot press these buttons.
    const decide = (accept: boolean) => async (e: Event) => {
      if (!e.isTrusted) return;
      save.disabled = dismiss.disabled = true;
      try {
        await ask({ type: "decide", accept, persona: persona.value || undefined });
        host?.remove();
      } catch (err) {
        error.textContent = err instanceof Error ? err.message : String(err);
        dismiss.disabled = false;
        if (!accept) host?.remove();
      }
    };
    save.addEventListener("click", decide(true));
    dismiss.addEventListener("click", decide(false));
    document.documentElement.append(host);
    host.showPopover();
  }
})();
