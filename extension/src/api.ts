import type { Request, Response } from "./messages.js";

export async function send<T = void>(req: Request): Promise<T> {
  const res = (await chrome.runtime.sendMessage(req)) as Response | undefined;
  if (!res) throw new Error("Kraken background is not responding");
  if (!res.ok) throw new Error(res.error);
  return res.data as T;
}

type Child = Node | string | null | undefined | false;

export function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: Partial<Record<string, string | boolean | ((e: Event) => void)>> = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === false) continue;
    if (typeof v === "function") el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (v === true) el.setAttribute(k, "");
    else if (k === "value") (el as HTMLInputElement).value = v;
    else el.setAttribute(k, v);
  }
  for (const c of children) if (c) el.append(c);
  return el;
}

export function mount(root: HTMLElement, ...nodes: Node[]): void {
  root.replaceChildren(...nodes);
}

export async function copy(text: string, secret = true): Promise<void> {
  await navigator.clipboard.writeText(text);
  // The service worker blanks the clipboard 30 seconds later, even if the page is gone.
  if (secret) await send({ type: "copied" });
}

let toastTimer = 0;
export function report(e: unknown): void {
  let toast = document.querySelector<HTMLElement>(".toast");
  if (!toast) {
    toast = h("div", { class: "toast", role: "alert" });
    document.body.append(toast);
  }
  toast.textContent = errorText(e);
  clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => toast.remove(), 5000);
}

if (typeof window !== "undefined") {
  window.addEventListener("unhandledrejection", (e) => report(e.reason));
}

export function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

const ICONS: Record<string, string[]> = {
  copy: ["M9 9h10a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H9a1 1 0 0 1-1-1V10a1 1 0 0 1 1-1z", "M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1"],
  check: ["M4.5 12.5l5 5 10-11"],
  eye: ["M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z", "M12 9.2a2.8 2.8 0 1 0 0 5.6 2.8 2.8 0 0 0 0-5.6z"],
  regen: ["M20 12a8 8 0 1 1-2.4-5.7L20 8.5", "M20 3.5v5h-5"],
  trash: ["M4 6.5h16", "M9 6.5V4h6v2.5", "M6.5 6.5l1 13.5h9l1-13.5"],
  lock: ["M6 11h12v10H6z", "M8.5 11V7.5a3.5 3.5 0 0 1 7 0V11"],
  plus: ["M12 5v14", "M5 12h14"],
  user: ["M12 4a4 4 0 1 0 0 8 4 4 0 0 0 0-8z", "M4.5 21a7.5 7.5 0 0 1 15 0"],
  key: ["M8 11.5a4.5 4.5 0 1 0 0 9 4.5 4.5 0 0 0 0-9z", "M11.2 12.8L20 4", "M16.5 7.5l2.5 2.5"],
  search: ["M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14z", "M20 20l-4-4"],
  qr: ["M4 4h6v6H4z", "M14 4h6v6h-6z", "M4 14h6v6H4z", "M14 14h2.5v2.5H14z", "M20 14v2.5", "M17.5 20H20", "M14 20v-.5"],
  clock: ["M12 3.5a8.5 8.5 0 1 0 0 17 8.5 8.5 0 0 0 0-17z", "M12 7.5V12l3 2"],
  open: ["M14 4h6v6", "M20 4l-9 9", "M18 14v6H4V6h6"],
};

export function icon(name: keyof typeof ICONS): SVGSVGElement {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class", "icon");
  svg.setAttribute("aria-hidden", "true");
  for (const d of ICONS[name] ?? []) {
    const path = document.createElementNS(ns, "path");
    path.setAttribute("d", d);
    svg.append(path);
  }
  return svg;
}

export function tool(name: keyof typeof ICONS, label: string, onclick: () => unknown): HTMLButtonElement {
  return h("button", { type: "button", class: "tool", title: label, "aria-label": label, onclick: () => void onclick() }, icon(name));
}

export function copyTool(label: string, text: () => string | Promise<string>, glyph: keyof typeof ICONS = "copy"): HTMLButtonElement {
  const btn = tool(glyph, label, async () => {
    await copy(await text(), glyph !== "user");
    btn.replaceChildren(icon("check"));
    btn.classList.add("done");
    btn.setAttribute("aria-label", "Copied");
    setTimeout(() => {
      btn.replaceChildren(icon(glyph));
      btn.classList.remove("done");
      btn.setAttribute("aria-label", label);
    }, 1200);
  });
  return btn;
}
