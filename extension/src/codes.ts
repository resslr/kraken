import type { TotpCode } from "./messages.js";

type Wasm = typeof import("./wasm/kraken_wasm.js");
let loading: Promise<Wasm> | null = null;

// The page's own copy of the module: images from the web are never decoded beside the unlocked vault.
function wasm(): Promise<Wasm> {
  return loading ??= import("./wasm/kraken_wasm.js").then(async (m) => {
    await m.default({ module_or_path: chrome.runtime.getURL("wasm/kraken_wasm_bg.wasm") });
    return m;
  });
}

export async function totpCode(secret: string): Promise<TotpCode> {
  return JSON.parse((await wasm()).totpCode(secret, Date.now())) as TotpCode;
}

export interface Scanned { uri: string; issuer: string; account: string }

/** Finds the first usable two-factor code in an image. */
export async function scan(image: Blob): Promise<Scanned> {
  const { readQr } = await wasm();
  const bitmap = await createImageBitmap(image);
  const read = (scale: number): string[] => {
    const canvas = new OffscreenCanvas(Math.round(bitmap.width * scale), Math.round(bitmap.height * scale));
    const ctx = canvas.getContext("2d", { willReadFrequently: true })!;
    ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
    return readQr(new Uint8Array(ctx.getImageData(0, 0, canvas.width, canvas.height).data.buffer), canvas.width);
  };
  const fit = Math.min(1, 4096 / Math.max(bitmap.width, bitmap.height));
  let texts = read(fit);
  if (!texts.length && Math.max(bitmap.width, bitmap.height) <= 2048) texts = read(2);
  bitmap.close();
  if (!texts.length) throw new Error("No QR code found. Make sure the whole code is visible.");
  if (texts.some((t) => t.startsWith("otpauth-migration:"))) throw new Error("Google Authenticator export codes are not supported yet.");
  let problem = "The QR code is not a two-factor code.";
  for (const uri of texts.filter((t) => /^otpauth:/i.test(t))) {
    try {
      await totpCode(uri);
    } catch (e) {
      problem = e instanceof Error ? e.message : String(e);
      continue;
    }
    const url = new URL(uri);
    let label = url.pathname.replace(/^\/+(totp\/)?/i, "");
    try { label = decodeURIComponent(label); } catch { /* keep it as written */ }
    const split = label.indexOf(":");
    return {
      uri, account: label.slice(split + 1).trim(),
      issuer: url.searchParams.get("issuer") ?? (split > 0 ? label.slice(0, split).trim() : ""),
    };
  }
  throw new Error(problem);
}
