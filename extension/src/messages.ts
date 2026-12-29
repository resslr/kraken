export interface PersonaView { id: string; name: string; item_count: number }

export interface ItemSummary {
  id: string;
  persona: string;
  title: string;
  username: string;
  urls: string[];
  has_totp: boolean;
  passkeys: number;
  deleted: boolean;
  updated_ms: number;
}

export interface PasskeyView { item: string; credential_id: string; rp_id: string; user_name: string; title: string }

export interface TotpCode { code: string; period: number; expires_ms: number }

export type ImportFormat = "bitwarden" | "1password" | "csv";

export interface ImportReport { added: number; duplicates: number; passkeys: number; skipped_passkeys: number; failed: string[] }

export interface ItemDetail extends ItemSummary {
  password: string;
  notes: string;
  totp: string;
  created_ms: number;
  password_history: { value: string; changed_ms: number }[];
  field_history: { field: "title" | "username" | "notes" | "totp"; value: string; changed_ms: number }[];
  passkey_list: PasskeyView[];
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
  | { type: "grantFill"; tabId: number; id: string }
  | { type: "totp"; id: string }
  | { type: "backup" }
  | { type: "restore"; file: string; password: string }
  | { type: "mergeBackup"; file: string; password: string }
  | { type: "import"; format: ImportFormat; text: string; persona?: string }
  | { type: "removePasskey"; item: string; credential: string }
  | { type: "passkeyPrompt"; id: string }
  | { type: "passkeyApprove"; id: string; password?: string; item?: string; credential?: string; persona?: string }
  | { type: "passkeyDecline"; id: string; native: boolean };

/** The only requests a web page's content script may make. */
export type PageRequest =
  | { type: "captured"; username: string; password: string }
  | { type: "offer" }
  | { type: "decide"; accept: boolean; persona?: string }
  | { type: "takeFill"; nonce: string; code?: boolean }
  | { type: "passkey"; ask: PasskeyAsk }
  | { type: "passkeyCancel" };

/** Byte strings are base64url. `credentials` is the allow list, or the exclude list when creating. */
export interface PasskeyAsk {
  kind: "create" | "get";
  challenge: string;
  rpId?: string;
  userId?: string;
  userName?: string;
  verify: boolean;
  credentials: string[];
}

export interface Registration { credential_id: string; client_data: string; authenticator_data: string; attestation_object: string; public_key: string }
export interface Assertion { credential_id: string; client_data: string; authenticator_data: string; signature: string; user_id: string }

/** `native` hands the request back to the browser. */
export type PasskeyReply = { native: true } | { error: string } | { registration: Registration } | { assertion: Assertion };

export interface PasskeyPrompt {
  kind: "create" | "get";
  host: string;
  userName: string;
  verify: boolean;
  exists: boolean;
  accounts: PasskeyView[];
  items: ItemSummary[];
  personas: PersonaView[];
}

export interface Offer {
  kind: "new" | "update";
  title: string;
  username: string;
  host: string;
  personas: { id: string; name: string }[];
}

export type FillReply = { username: string; password: string } | { code: string } | "choose" | "nomatch" | "nocode";
export type FillResult = "filled" | "nofields" | "choose" | "nomatch" | "nocode";

export type Response = { ok: true; data: unknown } | { ok: false; error: string };
