use serde::Deserialize;
use zeroize::Zeroizing;

use crate::passkey::{self, Passkey};
use crate::vault::ItemInput;
use crate::{Error, Result};

const MATCH_REGEX: u8 = 4;
const MATCH_NEVER: u8 = 5;

pub(crate) struct Imported {
    pub input: ItemInput,
    pub folder: Option<String>,
    pub old_passwords: Vec<String>,
    pub passkeys: Vec<Passkey>,
    pub skipped_passkeys: usize,
}

#[derive(Deserialize)]
struct Export {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    folders: Vec<Folder>,
    // Organization exports group items by collection instead of folder.
    #[serde(default)]
    collections: Vec<Folder>,
    #[serde(default)]
    items: Vec<Cipher>,
}

#[derive(Deserialize)]
struct Folder {
    id: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Cipher {
    folder_id: Option<String>,
    collection_ids: Option<Vec<String>>,
    name: Option<String>,
    notes: Option<String>,
    login: Option<Login>,
    card: Option<serde_json::Map<String, serde_json::Value>>,
    identity: Option<serde_json::Map<String, serde_json::Value>>,
    ssh_key: Option<serde_json::Map<String, serde_json::Value>>,
    fields: Option<Vec<Custom>>,
    password_history: Option<Vec<Old>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Login {
    username: Option<String>,
    password: Option<String>,
    uris: Option<Vec<Uri>>,
    totp: Option<String>,
    fido2_credentials: Option<Vec<Fido2>>,
}

#[derive(Deserialize)]
struct Uri {
    uri: Option<String>,
    r#match: Option<u8>,
}

#[derive(Deserialize)]
struct Custom {
    name: Option<String>,
    value: Option<String>,
}

#[derive(Deserialize)]
struct Old {
    password: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Fido2 {
    credential_id: String,
    key_curve: String,
    key_value: String,
    rp_id: String,
    user_handle: Option<String>,
    user_name: Option<String>,
    counter: Option<serde_json::Value>,
}

impl Fido2 {
    fn passkey(&self) -> Result<Passkey> {
        if self.key_curve != "P-256" {
            return Err(Error::InvalidInput("unsupported passkey type"));
        }
        let id = match self.credential_id.strip_prefix("b64.") {
            Some(b) => passkey::unb64(b)?,
            None => hex::decode(self.credential_id.replace('-', "")).map_err(|_| Error::Encoding)?,
        };
        let counter = match &self.counter {
            None => 0,
            Some(serde_json::Value::String(s)) => s.parse().map_err(|_| Error::Encoding)?,
            Some(v) => v.as_u64().and_then(|n| u32::try_from(n).ok()).ok_or(Error::Encoding)?,
        };
        Passkey::import(
            id,
            &self.rp_id,
            passkey::unb64(self.user_handle.as_deref().unwrap_or_default())?,
            self.user_name.as_deref().unwrap_or_default(),
            &Zeroizing::new(passkey::unb64(&self.key_value)?),
            counter,
        )
    }
}

// "expMonth" -> "Exp month"
fn label(key: &str) -> String {
    let mut out = String::new();
    for (i, c) in key.chars().enumerate() {
        match (i, c.is_uppercase()) {
            (0, _) => out.extend(c.to_uppercase()),
            (_, true) => {
                out.push(' ');
                out.extend(c.to_lowercase());
            }
            _ => out.push(c),
        }
    }
    out
}

/// Reads an unencrypted Bitwarden JSON export. Whatever Kraken has no field for goes into the notes.
pub(crate) fn bitwarden(text: &str) -> Result<Vec<Imported>> {
    let export: Export =
        serde_json::from_str(text).map_err(|_| Error::InvalidInput("this is not a Bitwarden JSON export"))?;
    if export.encrypted {
        return Err(Error::InvalidInput("this export is encrypted; export again from Bitwarden as plain .json"));
    }
    let group = |id: &str| {
        let found = export.folders.iter().chain(&export.collections).find(|f| f.id.as_deref() == Some(id));
        found.and_then(|f| f.name.clone())
    };
    let convert = |c: Cipher| {
        let mut notes: Vec<String> = c.notes.into_iter().filter(|n| !n.is_empty()).collect();
        for (key, value) in [c.card, c.identity, c.ssh_key].into_iter().flatten().flatten() {
            if let Some(v) = value.as_str().filter(|v| !v.is_empty()) {
                notes.push(format!("{}: {v}", label(&key)));
            }
        }
        for f in c.fields.into_iter().flatten() {
            let (name, value) = (f.name.unwrap_or_default(), f.value.unwrap_or_default());
            if !name.is_empty() || !value.is_empty() {
                notes.push(format!("{name}: {value}"));
            }
        }
        let folder = c.folder_id.iter().chain(c.collection_ids.iter().flatten()).find_map(|id| group(id));
        let mut out = Imported {
            input: ItemInput { title: c.name, ..Default::default() },
            folder,
            old_passwords: c.password_history.into_iter().flatten().filter_map(|h| h.password).collect(),
            passkeys: Vec::new(),
            skipped_passkeys: 0,
        };
        if let Some(l) = c.login {
            let mut urls = Vec::new();
            for u in l.uris.into_iter().flatten() {
                match (u.uri, u.r#match) {
                    (Some(uri), Some(MATCH_REGEX | MATCH_NEVER)) => {
                        notes.push(format!("Website, not for autofill: {uri}"))
                    }
                    (Some(uri), _) => urls.push(uri),
                    _ => {}
                }
            }
            for f in l.fido2_credentials.into_iter().flatten() {
                match f.passkey() {
                    Ok(p) => out.passkeys.push(p),
                    Err(_) => out.skipped_passkeys += 1,
                }
            }
            out.input.username = l.username;
            out.input.password = l.password;
            out.input.totp = l.totp;
            out.input.urls = Some(urls);
        }
        out.input.notes = Some(notes.join("\n"));
        out
    };
    Ok(export.items.into_iter().map(convert).collect())
}
