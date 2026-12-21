export interface PersonaView { id: string; name: string; item_count: number }

export interface ItemSummary {
  id: string;
  persona: string;
  title: string;
  username: string;
  urls: string[];
  deleted: boolean;
  updated_ms: number;
}

export interface ItemDetail extends ItemSummary {
  password: string;
  notes: string;
  totp: string;
  created_ms: number;
  password_history: { value: string; changed_ms: number }[];
  field_history: { field: "title" | "username" | "notes" | "totp"; value: string; changed_ms: number }[];
}

export interface ItemInput {
  title?: string;
  username?: string;
  password?: string;
  notes?: string;
  totp?: string;
  urls?: string[];
}

export interface Status { hasVault: boolean; unlocked: boolean; fingerprint?: string; commits?: number; rejected?: number }

export interface Rules { length: number; lowercase: boolean; uppercase: boolean; digits: boolean; symbols: boolean }

export type Request =
  | { type: "status" }
  | { type: "create"; password: string }
  | { type: "unlock"; password: string }
  | { type: "lock" }
  | { type: "touch" }
  | { type: "copied" }
  | { type: "clipboardCleared" }
  | { type: "personas" }
  | { type: "items"; persona?: string; includeDeleted?: boolean }
  | { type: "itemsForUrl"; url: string }
  | { type: "item"; id: string }
  | { type: "createPersona"; name: string }
  | { type: "renamePersona"; id: string; name: string }
  | { type: "saveItem"; id?: string; persona: string; input: ItemInput }
  | { type: "deleteItem"; id: string }
  | { type: "restoreItem"; id: string }
  | { type: "changePassword"; current: string; next: string }
  | { type: "generate"; rules: Rules }
  | { type: "grantFill"; tabId: number; id: string };

/** The only requests a web page's content script may make. */
export type PageRequest =
  | { type: "captured"; username: string; password: string }
  | { type: "offer" }
  | { type: "decide"; accept: boolean; persona?: string }
  | { type: "takeFill"; nonce: string };

export interface Offer {
  kind: "new" | "update";
  title: string;
  username: string;
  host: string;
  personas: { id: string; name: string }[];
}

export type FillReply = { username: string; password: string } | "choose" | "nomatch";
export type FillResult = "filled" | "nofields" | "choose" | "nomatch";

export type Response = { ok: true; data: unknown } | { ok: false; error: string };
