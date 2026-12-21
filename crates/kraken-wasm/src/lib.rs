use kraken_core::Vault;
use kraken_core::crypto::kdf::KdfParams;
use kraken_core::generator::{self, PasswordRules};
use kraken_core::vault::ItemInput;
use serde::Serialize;
use wasm_bindgen::prelude::*;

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

    pub fn resume(vault: &[u8], account_key: &[u8]) -> Result<Session, JsError> {
        Ok(Session { vault: Vault::unlock_with_account_key(vault, account_key).map_err(err)? })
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
