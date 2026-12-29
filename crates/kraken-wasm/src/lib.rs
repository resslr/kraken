use std::alloc::{GlobalAlloc, Layout, System};

use kraken_core::Vault;
use kraken_core::crypto::kdf::KdfParams;
use kraken_core::generator::{self, PasswordRules};
use kraken_core::import::Format;
use kraken_core::passkey::unb64;
use kraken_core::vault::{ImportTarget, ItemInput, PasskeyRequest, PasskeyTarget};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

/// Wasm memory outlives a lock, and freed blocks keep their contents. Clearing every block here
/// covers what no type can wipe: buffers JavaScript frees, growing vectors and parser scratch space.
struct Wiping;

// SAFETY: every call goes to `System` unchanged. `dealloc` only writes to the block it was given,
// which nothing else may use any more. `realloc` is the default one: allocate, copy, `dealloc`.
unsafe impl GlobalAlloc for Wiping {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe {
            ptr.write_bytes(0, layout.size());
            // Keeps the compiler from dropping a write nothing reads.
            std::hint::black_box(ptr);
            System.dealloc(ptr, layout);
        }
    }
}

#[global_allocator]
static ALLOCATOR: Wiping = Wiping;

fn err(e: impl std::fmt::Display) -> JsError {
    JsError::new(&e.to_string())
}

fn json<T: Serialize>(v: &T) -> Result<String, JsError> {
    serde_json::to_string(v).map_err(err)
}

fn input(s: &str) -> Result<ItemInput, JsError> {
    serde_json::from_str(s).map_err(err)
}

fn ms(now: f64) -> u64 {
    if now.is_finite() && now > 0.0 { now as u64 } else { 0 }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Ceremony {
    origin: String,
    rp_id: String,
    challenge: String,
    verified: bool,
}

impl Ceremony {
    fn request(&self) -> PasskeyRequest<'_> {
        PasskeyRequest { origin: &self.origin, rp_id: &self.rp_id, challenge: &self.challenge, verified: self.verified }
    }
}

#[wasm_bindgen]
pub struct Session {
    vault: Vault,
}

#[wasm_bindgen]
impl Session {
    pub fn create(password: &str, now: f64) -> Result<Session, JsError> {
        Ok(Session { vault: Vault::create(password, KdfParams::DEFAULT, ms(now)).map_err(err)? })
    }

    pub fn unlock(vault: &[u8], password: &str) -> Result<Session, JsError> {
        Ok(Session { vault: Vault::unlock(vault, password).map_err(err)? })
    }

    pub fn resume(vault: &[u8], account_key: &[u8], verified: Option<Vec<u8>>) -> Result<Session, JsError> {
        Ok(Session { vault: Vault::resume(vault, account_key, verified.as_deref()).map_err(err)? })
    }

    #[wasm_bindgen(js_name = verifiedFile)]
    pub fn verified_file(&self) -> Option<Vec<u8>> {
        self.vault.verified_file().map(Vec::from)
    }

    #[wasm_bindgen(js_name = accountKey)]
    pub fn account_key(&self) -> Vec<u8> {
        self.vault.account_key().to_vec()
    }

    pub fn export(&self) -> Result<Vec<u8>, JsError> {
        self.vault.export().map_err(err)
    }

    pub fn fingerprint(&self) -> String {
        self.vault.fingerprint_hex()
    }

    #[wasm_bindgen(js_name = commitCount)]
    pub fn commit_count(&self) -> usize {
        self.vault.log().len()
    }

    #[wasm_bindgen(js_name = rejectedCommits)]
    pub fn rejected_commits(&self) -> usize {
        self.vault.rejected_commits()
    }

    pub fn personas(&self) -> Result<String, JsError> {
        json(&self.vault.personas())
    }

    pub fn items(&self, persona: Option<String>, include_deleted: bool) -> Result<String, JsError> {
        json(&self.vault.items(persona.as_deref(), include_deleted))
    }

    #[wasm_bindgen(js_name = itemsForUrl)]
    pub fn items_for_url(&self, url: &str) -> Result<String, JsError> {
        json(&self.vault.items_for_url(url))
    }

    #[wasm_bindgen(js_name = matchLogin)]
    pub fn match_login(&self, url: &str, username: &str, password: &str) -> Result<String, JsError> {
        json(&self.vault.match_login(url, username, password))
    }

    pub fn item(&self, id: &str) -> Result<String, JsError> {
        json(&self.vault.item(id).map_err(err)?)
    }

    pub fn totp(&self, id: &str, now: f64) -> Result<String, JsError> {
        json(&kraken_core::totp::code(&self.vault.item(id).map_err(err)?.totp, ms(now)).map_err(err)?)
    }

    #[wasm_bindgen(js_name = verifyPassword)]
    pub fn verify_password(&self, password: &str) -> Result<(), JsError> {
        self.vault.verify_password(password).map_err(err)
    }

    #[wasm_bindgen(js_name = mergeBackup)]
    pub fn merge_backup(&mut self, backup: &[u8], password: &str) -> Result<usize, JsError> {
        self.vault.merge_backup(backup, password).map_err(err)
    }

    /// Without a persona, each folder or vault in the export becomes one.
    pub fn import(&mut self, format: &str, text: &str, persona: Option<String>, now: f64) -> Result<String, JsError> {
        let target = persona.as_deref().map_or(ImportTarget::Folders, ImportTarget::Persona);
        let format: Format = format.parse().map_err(err)?;
        json(&self.vault.import(format, text, target, ms(now)).map_err(err)?)
    }

    pub fn passkeys(&self, rp_id: &str, allowed: Vec<String>) -> Result<String, JsError> {
        let allowed = allowed.iter().map(|id| unb64(id)).collect::<Result<Vec<_>, _>>().map_err(err)?;
        json(&self.vault.passkeys(rp_id, &allowed))
    }

    #[wasm_bindgen(js_name = createPasskey)]
    pub fn create_passkey(
        &mut self,
        ceremony: &str,
        user_id: &str,
        user_name: &str,
        item: Option<String>,
        persona: &str,
        now: f64,
    ) -> Result<String, JsError> {
        let c: Ceremony = serde_json::from_str(ceremony).map_err(err)?;
        let target = item.as_deref().map_or(PasskeyTarget::NewIn(persona), PasskeyTarget::Item);
        let user_id = unb64(user_id).map_err(err)?;
        json(&self.vault.create_passkey(&c.request(), user_id, user_name, target, ms(now)).map_err(err)?)
    }

    #[wasm_bindgen(js_name = usePasskey)]
    pub fn use_passkey(&self, ceremony: &str, item: &str, credential: &str, now: f64) -> Result<String, JsError> {
        let c: Ceremony = serde_json::from_str(ceremony).map_err(err)?;
        let id = unb64(credential).map_err(err)?;
        json(&self.vault.use_passkey(&c.request(), item, &id, ms(now)).map_err(err)?)
    }

    #[wasm_bindgen(js_name = removePasskey)]
    pub fn remove_passkey(&mut self, item: &str, credential: &str, now: f64) -> Result<(), JsError> {
        self.vault.remove_passkey(item, &unb64(credential).map_err(err)?, ms(now)).map_err(err)
    }

    #[wasm_bindgen(js_name = createPersona)]
    pub fn create_persona(&mut self, name: &str, now: f64) -> Result<String, JsError> {
        self.vault.create_persona(name, ms(now)).map_err(err)
    }

    #[wasm_bindgen(js_name = renamePersona)]
    pub fn rename_persona(&mut self, id: &str, name: &str, now: f64) -> Result<(), JsError> {
        self.vault.rename_persona(id, name, ms(now)).map_err(err)
    }

    #[wasm_bindgen(js_name = createItem)]
    pub fn create_item(&mut self, persona: &str, item_json: &str, now: f64) -> Result<String, JsError> {
        self.vault.create_item(persona, &input(item_json)?, ms(now)).map_err(err)
    }

    #[wasm_bindgen(js_name = updateItem)]
    pub fn update_item(&mut self, id: &str, item_json: &str, now: f64) -> Result<(), JsError> {
        self.vault.update_item(id, &input(item_json)?, ms(now)).map_err(err)
    }

    #[wasm_bindgen(js_name = deleteItem)]
    pub fn delete_item(&mut self, id: &str, now: f64) -> Result<(), JsError> {
        self.vault.delete_item(id, ms(now)).map_err(err)
    }

    #[wasm_bindgen(js_name = restoreItem)]
    pub fn restore_item(&mut self, id: &str, now: f64) -> Result<(), JsError> {
        self.vault.restore_item(id, ms(now)).map_err(err)
    }

    #[wasm_bindgen(js_name = changePassword)]
    pub fn change_password(&mut self, current: &str, new: &str, now: f64) -> Result<(), JsError> {
        self.vault.change_password(current, new, KdfParams::DEFAULT, ms(now)).map_err(err)
    }
}

/// Clears what finished calls left on the stack, such as keys passed by value. Call it right after
/// freeing a session, straight from JavaScript, so that it covers the frames the session used.
#[wasm_bindgen(js_name = wipeStack)]
pub fn wipe_stack() {
    // Half of the 1 MiB stack; the smoke test checks that nothing lies deeper.
    std::hint::black_box(&mut [0u8; 512 * 1024]);
}

#[wasm_bindgen(js_name = unpack1pux)]
pub fn unpack_1pux(file: &[u8]) -> Result<String, JsError> {
    kraken_core::import::unpack_1pux(file).map(|text| text.to_string()).map_err(err)
}

#[wasm_bindgen(js_name = relyingParty)]
pub fn relying_party(origin: &str, rp_id: Option<String>) -> Result<String, JsError> {
    kraken_core::vault::relying_party(origin, rp_id.as_deref()).map_err(err)
}

#[wasm_bindgen(js_name = totpCode)]
pub fn totp_code(secret: &str, now: f64) -> Result<String, JsError> {
    json(&kraken_core::totp::code(secret, ms(now)).map_err(err)?)
}

#[wasm_bindgen(js_name = readQr)]
pub fn read_qr(rgba: &[u8], width: usize) -> Vec<String> {
    kraken_core::qr::read(rgba, width)
}

#[wasm_bindgen(js_name = sameSite)]
pub fn same_site(from: &str, to: &str) -> bool {
    kraken_core::vault::same_site(from, to)
}

#[wasm_bindgen(js_name = generatePassword)]
pub fn generate_password(
    length: usize,
    lowercase: bool,
    uppercase: bool,
    digits: bool,
    symbols: bool,
) -> Result<String, JsError> {
    generator::generate(PasswordRules { length, lowercase, uppercase, digits, symbols }).map_err(err)
}
