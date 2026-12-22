use std::collections::{BTreeMap, btree_map::Entry};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::crypto::Key32;
use crate::passkey::Passkey;

pub type Id = String;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Field {
    Title,
    Username,
    Password,
    Notes,
    Totp,
}

#[derive(Clone, Serialize, Deserialize)]
pub enum AccountOp {
    CreatePersona {
        id: Id,
        name: String,
        #[serde(with = "crate::serde_util::key32")]
        key: Key32,
    },
    RenamePersona {
        id: Id,
        name: String,
    },
    RotatePersonaKey {
        id: Id,
        #[serde(with = "crate::serde_util::key32")]
        key: Key32,
    },
}

#[derive(Clone, Serialize, Deserialize)]
pub enum PersonaOp {
    CreateItem {
        id: Id,
    },
    SetField {
        item: Id,
        field: Field,
        value: String,
    },
    SetUrls {
        item: Id,
        urls: Vec<String>,
    },
    DeleteItem {
        item: Id,
    },
    RestoreItem {
        item: Id,
    },
    AddPasskey {
        item: Id,
        passkey: Passkey,
    },
    RemovePasskey {
        item: Id,
        #[serde(with = "serde_bytes")]
        credential_id: Vec<u8>,
    },
}

impl PersonaOp {
    pub(crate) fn wipe(&mut self) {
        if let PersonaOp::SetField { value, .. } = self {
            value.zeroize();
        }
    }
}

#[derive(Clone, Serialize)]
pub struct Change<T> {
    pub value: T,
    pub changed_ms: u64,
}

pub const HISTORY_LIMIT: usize = 32;

/// (timestamp, lamport, commit id). Local commits are stamped above every commit
/// already seen, so only truly concurrent writes are decided by wall clock.
pub type Stamp = (u64, u64, [u8; 32]);

#[derive(Clone, Serialize)]
pub struct Register<T> {
    pub value: T,
    pub changed_ms: u64,
    #[serde(skip)]
    stamp: Stamp,
    pub history: Vec<Change<T>>,
}

impl<T: Clone + PartialEq + Zeroize> Register<T> {
    fn new(value: T, stamp: Stamp) -> Self {
        Self { value, changed_ms: stamp.0, stamp, history: Vec::new() }
    }

    fn set(&mut self, mut value: T, stamp: Stamp) {
        if stamp > self.stamp {
            if value != self.value {
                let old = std::mem::replace(&mut self.value, value);
                self.record(old, self.changed_ms);
                self.changed_ms = stamp.0;
            } else {
                value.zeroize();
            }
            self.stamp = stamp;
        } else if value != self.value {
            self.record(value, stamp.0);
        } else {
            value.zeroize();
        }
    }

    fn record(&mut self, value: T, at: u64) {
        self.history.push(Change { value, changed_ms: at });
        self.history.sort_by_key(|c| c.changed_ms);
        if self.history.len() > HISTORY_LIMIT {
            self.history.remove(0).value.zeroize();
        }
    }
}

pub struct Persona {
    pub id: Id,
    pub name: String,
    // Oldest first; only the last one encrypts new writes.
    pub(crate) keys: Vec<Key32>,
    pub created_ms: u64,
}

impl Persona {
    pub(crate) fn key(&self) -> &Key32 {
        self.keys.last().expect("a persona always has a key")
    }
}

// No Debug: items hold decrypted secrets.
#[derive(Clone)]
pub struct Item {
    pub id: Id,
    pub persona: Id,
    pub fields: BTreeMap<Field, Register<String>>,
    pub urls: Register<Vec<String>>,
    pub passkeys: Vec<Passkey>,
    pub deleted: bool,
    pub created_ms: u64,
    pub updated_ms: u64,
}

impl Drop for Item {
    fn drop(&mut self) {
        for r in self.fields.values_mut() {
            r.value.zeroize();
            r.history.iter_mut().for_each(|c| c.value.zeroize());
        }
        self.urls.value.iter_mut().for_each(Zeroize::zeroize);
        self.urls.history.iter_mut().for_each(|c| c.value.iter_mut().for_each(Zeroize::zeroize));
    }
}

impl Item {
    pub fn get(&self, field: Field) -> &str {
        self.fields.get(&field).map(|r| r.value.as_str()).unwrap_or("")
    }
}

#[derive(Default)]
pub struct State {
    pub personas: BTreeMap<Id, Persona>,
    pub items: BTreeMap<Id, Item>,
}

impl State {
    pub(crate) fn apply_account(&mut self, op: AccountOp, at: u64) {
        match op {
            AccountOp::CreatePersona { id, name, key } => {
                self.personas.entry(id.clone()).or_insert(Persona { id, name, keys: vec![key], created_ms: at });
            }
            AccountOp::RenamePersona { id, name } => {
                if let Some(p) = self.personas.get_mut(&id) {
                    p.name = name;
                }
            }
            AccountOp::RotatePersonaKey { id, key } => {
                if let Some(p) = self.personas.get_mut(&id) {
                    p.keys.push(key);
                }
            }
        }
    }

    // Ops that target an item outside the envelope's persona are ignored, so a
    // persona key can only ever modify that persona's items.
    pub(crate) fn apply_persona(&mut self, persona: &Id, op: PersonaOp, stamp: Stamp) {
        let at = stamp.0;
        match op {
            PersonaOp::CreateItem { id } => {
                self.items.entry(id.clone()).or_insert(Item {
                    id,
                    persona: persona.clone(),
                    fields: BTreeMap::new(),
                    urls: Register::new(Vec::new(), (at, 0, [0; 32])),
                    passkeys: Vec::new(),
                    deleted: false,
                    created_ms: at,
                    updated_ms: at,
                });
            }
            PersonaOp::SetField { item, field, value } => {
                if let Some(i) = in_scope(&mut self.items, persona, &item) {
                    match i.fields.entry(field) {
                        Entry::Occupied(mut r) => r.get_mut().set(value, stamp),
                        Entry::Vacant(r) => {
                            r.insert(Register::new(value, stamp));
                        }
                    }
                    i.updated_ms = i.updated_ms.max(at);
                }
            }
            PersonaOp::SetUrls { item, urls } => {
                if let Some(i) = in_scope(&mut self.items, persona, &item) {
                    i.urls.set(urls, stamp);
                    i.updated_ms = i.updated_ms.max(at);
                }
            }
            PersonaOp::DeleteItem { item } => {
                if let Some(i) = in_scope(&mut self.items, persona, &item) {
                    i.deleted = true;
                    i.updated_ms = i.updated_ms.max(at);
                }
            }
            PersonaOp::AddPasskey { item, passkey } => {
                if let Some(i) = in_scope(&mut self.items, persona, &item) {
                    if i.passkeys.iter().all(|p| p.credential_id != passkey.credential_id) {
                        i.passkeys.push(passkey);
                    }
                    i.updated_ms = i.updated_ms.max(at);
                }
            }
            PersonaOp::RemovePasskey { item, credential_id } => {
                if let Some(i) = in_scope(&mut self.items, persona, &item) {
                    i.passkeys.retain(|p| p.credential_id != credential_id);
                    i.updated_ms = i.updated_ms.max(at);
                }
            }
            PersonaOp::RestoreItem { item } => {
                if let Some(i) = in_scope(&mut self.items, persona, &item) {
                    i.deleted = false;
                    i.updated_ms = i.updated_ms.max(at);
                }
            }
        }
    }
}

fn in_scope<'a>(items: &'a mut BTreeMap<Id, Item>, persona: &Id, id: &Id) -> Option<&'a mut Item> {
    items.get_mut(id).filter(|i| &i.persona == persona)
}
