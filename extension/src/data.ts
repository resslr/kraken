import { errorText, h, send } from "./api.js";
import type { ImportReport, PersonaView } from "./messages.js";

export async function readBackup(file: File): Promise<string> {
  if (file.size > 48 * 1024 * 1024) throw new Error("This backup is too large to restore here.");
  const bytes = new Uint8Array(await file.arrayBuffer());
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

function summary(r: ImportReport): string {
  const parts = [`Imported ${plural(r.added, "item")}${r.passkeys ? ` and ${plural(r.passkeys, "passkey")}` : ""}.`];
  if (r.duplicates) parts.push(`${plural(r.duplicates, "item was", "items were")} already here.`);
  if (r.skipped_passkeys) parts.push(`${plural(r.skipped_passkeys, "passkey")} could not be read.`);
  if (r.failed.length) parts.push(`Too large to import: ${r.failed.join(", ")}.`);
  parts.push("Delete the export file now: anyone who opens it can read your passwords.");
  return parts.join(" ");
}

function section(title: string, note: string, button: string, submit: () => Promise<string>, ...fields: Node[]): HTMLElement {
  const error = h("p", { class: "error", role: "alert" });
  const done = h("p", { class: "muted", role: "status" });
  const go = h("button", { class: "btn", type: "submit" }, button);
  const form = h("form", { class: "stack data-section" }, h("h2", {}, title), h("p", { class: "muted" }, note), ...fields, h("div", { class: "actions" }, go), done, error);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    go.disabled = true;
    error.textContent = done.textContent = "";
    try {
      done.textContent = await submit();
    } catch (err) {
      error.textContent = errorText(err);
    }
    go.disabled = false;
  });
  return form;
}

export function filePicker(label: string, accept: string): HTMLInputElement {
  return h("input", { class: "field-input", type: "file", accept, required: true, "aria-label": label });
}

export function dataPage(personas: PersonaView[], refresh: () => Promise<void>): HTMLElement {
  const json = filePicker("Bitwarden export", ".json,application/json");
  const target = h("select", { class: "field-input", "aria-label": "Import into" },
    h("option", { value: "" }, "One persona per Bitwarden folder"),
    ...personas.map((p) => h("option", { value: p.id }, p.name)));
  const backup = filePicker("Kraken backup", ".kraken");
  const password = h("input", { class: "field-input", type: "password", placeholder: "Master password of the backup", autocomplete: "off", "aria-label": "Master password of the backup", required: true });

  return h("div", { class: "editor-wrap" },
    h("h1", {}, "Import and backup"),
    section("Import from Bitwarden", "In Bitwarden, export your vault as .json, not the encrypted kind. Logins, notes, cards, passkeys and two-factor secrets come across. Attachments do not.", "Import", async () => {
      const report = await send<ImportReport>({ type: "import", text: await json.files![0]!.text(), persona: target.value || undefined });
      json.value = "";
      await refresh();
      return summary(report);
    }, json, target),
    section("Save a backup", "The backup is encrypted. It opens only with the master password you have today, so keep both.", "Save backup", async () => {
      const file = await send<string>({ type: "backup" });
      const url = URL.createObjectURL(new Blob([Uint8Array.from(atob(file), (c) => c.charCodeAt(0))]));
      h("a", { href: url, download: `kraken-${new Date().toISOString().slice(0, 10)}.kraken` }).click();
      setTimeout(() => URL.revokeObjectURL(url), 60_000);
      return "Backup saved to your downloads.";
    }),
    section("Restore a backup", "Adds back anything a backup of this vault has that is missing here. For each field, the latest edit wins.", "Restore", async () => {
      const added = await send<number>({ type: "mergeBackup", file: await readBackup(backup.files![0]!), password: password.value });
      password.value = backup.value = "";
      await refresh();
      return added ? `Restored ${plural(added, "change")}.` : "Nothing was missing.";
    }, backup, password));
}
