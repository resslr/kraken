import { errorText, h, send } from "./api.js";
import { fromB64, toB64 } from "./bytes.js";
import { wasm } from "./codes.js";
import type { ImportFormat, ImportReport, PersonaView } from "./messages.js";

const MIB = 1024 * 1024;
const SOURCES: Record<ImportFormat, { name: string; accept: string; max: number; note: string }> = {
  bitwarden: {
    name: "Bitwarden (.json)", accept: ".json,application/json", max: 32 * MIB,
    note: "In Bitwarden, export your vault as .json, not the encrypted kind. Logins, notes, cards, passkeys and two-factor secrets come across. Attachments do not.",
  },
  "1password": {
    name: "1Password (.1pux)", accept: ".1pux", max: 256 * MIB,
    note: "In the 1Password desktop app, export your account as .1pux. Logins, notes, two-factor secrets and all other fields come across. Attachments do not, and 1Password leaves passkeys out of this file.",
  },
  csv: {
    name: "Another manager or browser (.csv)", accept: ".csv,text/csv", max: 32 * MIB,
    note: "The first row must name the columns, as exports from Chrome, Firefox, Safari and most password managers do. Columns Kraken has no field for go into the notes.",
  },
};

// A 1Password export is an archive, so it is opened here and not beside the unlocked vault.
async function readExport(file: File, format: ImportFormat): Promise<string> {
  if (file.size > SOURCES[format].max) throw new Error("This export is too large to import here.");
  if (format !== "1password") return file.text();
  return (await wasm()).unpack1pux(new Uint8Array(await file.arrayBuffer()));
}

export async function readBackup(file: File): Promise<string> {
  if (file.size > 48 * 1024 * 1024) throw new Error("This backup is too large to restore here.");
  return toB64(new Uint8Array(await file.arrayBuffer()));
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
  const exported = filePicker("Export file", SOURCES.bitwarden.accept);
  const source = h("select", { class: "field-input", "aria-label": "Import from" },
    ...Object.entries(SOURCES).map(([value, s]) => h("option", { value }, s.name)));
  const format = () => source.value as ImportFormat;
  const target = h("select", { class: "field-input", "aria-label": "Import into" },
    h("option", { value: "" }, "One persona per folder or vault"),
    ...personas.map((p) => h("option", { value: p.id }, p.name)));
  const backup = filePicker("Kraken backup", ".kraken");
  const password = h("input", { class: "field-input", type: "password", placeholder: "Master password of the backup", autocomplete: "off", "aria-label": "Master password of the backup", required: true });

  const importing = section("Import from another manager", SOURCES.bitwarden.note, "Import", async () => {
    const text = await readExport(exported.files![0]!, format());
    const report = await send<ImportReport>({ type: "import", format: format(), text, persona: target.value || undefined });
    exported.value = "";
    await refresh();
    return summary(report);
  }, source, exported, target);
  source.addEventListener("change", () => {
    exported.value = "";
    exported.accept = SOURCES[format()].accept;
    importing.querySelector("p")!.textContent = SOURCES[format()].note;
  });

  return h("div", { class: "editor-wrap" },
    h("h1", {}, "Import and backup"),
    importing,
    section("Save a backup", "The backup is encrypted. It opens only with the master password you have today, so keep both.", "Save backup", async () => {
      const file = await send<string>({ type: "backup" });
      const url = URL.createObjectURL(new Blob([fromB64(file)]));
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
