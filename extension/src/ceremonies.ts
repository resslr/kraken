import type { PasskeyAsk, PasskeyReply } from "./messages.js";

export interface Ceremony { id: string; tabId: number; origin: string; rpId: string; ask: PasskeyAsk; settle: (r: PasskeyReply) => void }

const DENIED: PasskeyReply = { error: "NotAllowedError" };
const open = new Map<string, Ceremony>();
const windows = new Map<string, chrome.runtime.Port>();

export function find(id: string): Ceremony {
  const c = open.get(id);
  if (!c) throw new Error("This passkey request has expired. Try again on the site.");
  return c;
}

export function cancel(tabId: number): void {
  for (const c of [...open.values()]) if (c.tabId === tabId) c.settle(DENIED);
}

/** Opens Kraken's own window, which a page can neither cover nor imitate from inside itself. */
export function start(tabId: number, origin: string, rpId: string, ask: PasskeyAsk): Promise<PasskeyReply> {
  for (const c of [...open.values()]) c.settle(DENIED);
  const id = crypto.randomUUID();
  const url = chrome.runtime.getURL(`passkey.html?id=${id}`);
  return new Promise((resolve) => {
    const settle = (r: PasskeyReply) => {
      if (!open.delete(id)) return;
      resolve(r);
      // The window closes itself when its port goes away.
      windows.get(id)?.disconnect();
      windows.delete(id);
    };
    open.set(id, { id, tabId, origin, rpId, ask, settle });
    // Firefox for Android has no windows API.
    const shown = chrome.windows ? chrome.windows.create({ url, type: "popup", width: 380, height: 480 }) : chrome.tabs.create({ url });
    (shown as Promise<unknown>).catch(() => settle({ native: true }));
  });
}

// The window holds this port for its whole life, so closing it cancels the request.
chrome.runtime.onConnect.addListener((port) => {
  if (!port.sender?.url?.startsWith(chrome.runtime.getURL("passkey.html"))) return port.disconnect();
  if (!open.has(port.name)) return port.disconnect();
  windows.set(port.name, port);
  port.onDisconnect.addListener(() => open.get(port.name)?.settle(DENIED));
});
