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

export async function copy(text: string): Promise<void> {
  await navigator.clipboard.writeText(text);
}

export function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}
