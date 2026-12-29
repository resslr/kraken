use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{
    Key32, aead,
    kdf::{self, KdfParams},
    sha256,
};
use crate::identity::{Identity, IdentitySeeds, PublicIdentity};
use crate::log::{COMMIT_VERSION, Check, CommitBody, CommitId, Envelope, Log, Scope, SignedCommit};
use crate::model::{AccountOp, Change, Field, Id, Item, PersonaOp, State};
use crate::passkey::{Assertion, Passkey, Registration};
use crate::serde_util::{from_cbor, to_cbor, to_secret_cbor};
use crate::{
    Error, Result,
    import::{self, Format},
    rand,
};

pub const FORMAT_VERSION: u32 = 1;
pub const MIN_PASSWORD_CHARS: usize = 12;
pub const MAX_FILE_BYTES: usize = if cfg!(test) { 4 } else { 128 } * 1024 * 1024;
// A larger file could be written but never opened again. New content stops earlier,
// so that a full vault can still delete items and change its password.
const MAX_LOG_BYTES: usize = MAX_FILE_BYTES - MAX_FILE_BYTES / 128;
const MAX_CONTENT_BYTES: usize = MAX_FILE_BYTES - MAX_FILE_BYTES / 8;
const FULL: Error = Error::InvalidInput("the vault is full");
const AAD_ACCOUNT_KEY: &[u8] = b"kraken/v1/account-key";
const AAD_IDENTITY: &[u8] = b"kraken/v1/identity-seeds";
const AAD_PREVIOUS_KEYS: &[u8] = b"kraken/v1/previous-account-keys";

#[derive(Serialize, Deserialize)]
struct VaultFile {
    format: u32,
    kdf: KdfParams,
    #[serde(with = "serde_bytes")]
    salt: Vec<u8>,
    #[serde(with = "serde_bytes")]
    wrapped_account_key: Vec<u8>,
    identity: PublicIdentity,
    #[serde(with = "serde_bytes")]
    wrapped_identity: Vec<u8>,
    // Absent in files whose password never changed.
    #[serde(default, with = "serde_bytes")]
    wrapped_previous_keys: Vec<u8>,
    commits: Vec<SignedCommit>,
}

#[derive(Clone, Default, Deserialize, Zeroize)]
pub struct ItemInput {
    pub title: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub notes: Option<String>,
    pub totp: Option<String>,
    pub urls: Option<Vec<String>>,
}

impl ItemInput {
    fn fields(&self) -> [(Field, &Option<String>); 5] {
        [
            (Field::Title, &self.title),
            (Field::Username, &self.username),
            (Field::Password, &self.password),
            (Field::Notes, &self.notes),
            (Field::Totp, &self.totp),
        ]
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PersonaView {
    pub id: Id,
    pub name: String,
    pub item_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ItemSummary {
    pub id: Id,
    pub persona: Id,
    pub title: String,
    pub username: String,
    pub urls: Vec<String>,
    pub has_totp: bool,
    pub passkeys: usize,
    pub deleted: bool,
    pub updated_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PasskeyView {
    pub item: Id,
    pub credential_id: String,
    pub rp_id: String,
    pub user_name: String,
    pub title: String,
}

/// Where a new passkey goes: an existing item, or a new one in a persona.
pub enum PasskeyTarget<'a> {
    Item(&'a str),
    NewIn(&'a str),
}

pub struct PasskeyRequest<'a> {
    pub origin: &'a str,
    pub rp_id: &'a str,
    pub challenge: &'a str,
    // True only if the master password was just checked.
    pub verified: bool,
}

pub enum ImportTarget<'a> {
    Persona(&'a str),
    // One persona per folder or vault in the export; items without one go to the first persona.
    Folders,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct ImportReport {
    pub added: usize,
    pub duplicates: usize,
    pub passkeys: usize,
    pub skipped_passkeys: usize,
    pub failed: Vec<String>,
}

#[derive(Clone, Serialize)]
pub struct ItemDetail {
    #[serde(flatten)]
    pub summary: ItemSummary,
    pub password: String,
    pub notes: String,
    pub totp: String,
    pub created_ms: u64,
    pub password_history: Vec<Change<String>>,
    pub field_history: Vec<FieldChange>,
    pub passkey_list: Vec<PasskeyView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum LoginMatch {
    Known,
    Update { id: Id, title: String },
    New,
}

#[derive(Clone, Serialize)]
pub struct FieldChange {
    pub field: Field,
    pub value: String,
    pub changed_ms: u64,
}

pub struct Vault {
    kdf: KdfParams,
    salt: [u8; 16],
    wrapped_account_key: Vec<u8>,
    wrapped_identity: Vec<u8>,
    account_key: Key32,
    // Newest first; only used to read history.
    previous_keys: Vec<Key32>,
    identity: Identity,
    log: Log,
    state: State,
    // Commits that failed to load, written back unchanged on export.
    quarantine: Vec<SignedCommit>,
    // Digest of the file this was loaded from, if every signature in it verified.
    verified_file: Option<[u8; 32]>,
}

impl Drop for ItemDetail {
    fn drop(&mut self) {
        self.password.zeroize();
        self.notes.zeroize();
        self.totp.zeroize();
        self.password_history.iter_mut().for_each(|c| c.value.zeroize());
        self.field_history.iter_mut().for_each(|c| c.value.zeroize());
    }
}

fn file_digest(bytes: &[u8]) -> [u8; 32] {
    sha256(&[b"kraken/v1/vault-file", bytes])
}

fn envelope_aad(scope: &Scope) -> Result<Vec<u8>> {
    let mut aad = b"kraken/v1/envelope/".to_vec();
    aad.extend(to_cbor(scope)?);
    Ok(aad)
}

fn check_text(s: &str, max: usize) -> Result<()> {
    if s.len() > max { Err(Error::InvalidInput("text too long")) } else { Ok(()) }
}

// Counted in characters to agree with the page's input limit.
fn check_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(Error::InvalidInput("persona name is empty"));
    }
    if name.chars().count() > 100 { Err(Error::InvalidInput("persona name is too long")) } else { Ok(()) }
}

impl Vault {
    pub fn create(password: &str, kdf_params: KdfParams, now_ms: u64) -> Result<Self> {
        if password.chars().count() < MIN_PASSWORD_CHARS {
            return Err(Error::InvalidInput("master password must be at least 12 characters"));
        }
        let salt = rand::bytes::<16>()?;
        let master = kdf::derive(password, &salt, kdf_params)?;
        let account_key = Key32::new(rand::bytes()?);
        let seeds = IdentitySeeds::generate()?;
        let seed_bytes = to_secret_cbor(&seeds)?;
        let mut vault = Self {
            kdf: kdf_params,
            salt,
            wrapped_account_key: aead::seal(&master.encryption, AAD_ACCOUNT_KEY, account_key.as_ref())?,
            wrapped_identity: aead::seal(&account_key, AAD_IDENTITY, &seed_bytes)?,
            account_key,
            previous_keys: Vec::new(),
            identity: Identity::from_seeds(seeds)?,
            log: Log::default(),
            state: State::default(),
            quarantine: Vec::new(),
            verified_file: None,
        };
        vault.create_persona("Personal", now_ms)?;
        Ok(vault)
    }

    pub fn unlock(bytes: &[u8], password: &str) -> Result<Self> {
        let file = Self::parse(bytes)?;
        let salt: [u8; 16] = file.salt.as_slice().try_into().map_err(|_| Error::Encoding)?;
        let master = kdf::derive(password, &salt, file.kdf)?;
        let key = aead::open(&master.encryption, AAD_ACCOUNT_KEY, &file.wrapped_account_key)
            .map_err(|_| Error::WrongPassword)?;
        Self::finish(file, Zeroizing::new(key), file_digest(bytes), Check::Full)
    }

    pub fn unlock_with_account_key(bytes: &[u8], account_key: &[u8]) -> Result<Self> {
        Self::resume(bytes, account_key, None)
    }

    /// Reopens a file. `verified` is a `verified_file` digest from an earlier load, kept
    /// where only holders of the account key can write. If it matches these exact bytes,
    /// their signatures are not checked again; every other rule still applies.
    pub fn resume(bytes: &[u8], account_key: &[u8], verified: Option<&[u8]>) -> Result<Self> {
        let digest = file_digest(bytes);
        let check = if verified == Some(digest.as_slice()) { Check::SkipSignatures } else { Check::Full };
        Self::finish(Self::parse(bytes)?, Zeroizing::new(account_key.to_vec()), digest, check)
    }

    pub fn verified_file(&self) -> Option<[u8; 32]> {
        self.verified_file
    }

    fn parse(bytes: &[u8]) -> Result<VaultFile> {
        if bytes.len() > MAX_FILE_BYTES {
            return Err(Error::InvalidInput("vault file too large"));
        }
        let file: VaultFile = from_cbor(bytes)?;
        if file.format != FORMAT_VERSION {
            return Err(Error::UnsupportedFormat(file.format));
        }
        Ok(file)
    }

    fn finish(file: VaultFile, key: Zeroizing<Vec<u8>>, digest: [u8; 32], check: Check) -> Result<Self> {
        let account_key = Key32::new(key.as_slice().try_into().map_err(|_| Error::Crypto)?);
        let seed_bytes = Zeroizing::new(aead::open(&account_key, AAD_IDENTITY, &file.wrapped_identity)?);
        let identity = Identity::from_seeds(from_cbor(&seed_bytes)?)?;
        // The cleartext public identity is only a cache; trust what the sealed seeds derive.
        if identity.public != file.identity {
            return Err(Error::Crypto);
        }
        let previous_keys = if file.wrapped_previous_keys.is_empty() {
            Vec::new()
        } else {
            let bytes = Zeroizing::new(aead::open(&account_key, AAD_PREVIOUS_KEYS, &file.wrapped_previous_keys)?);
            from_cbor::<Vec<serde_bytes::ByteBuf>>(&bytes)?
                .into_iter()
                .map(|mut k| {
                    let key = k.as_slice().try_into().map(Key32::new).map_err(|_| Error::Encoding);
                    k.zeroize();
                    key
                })
                .collect::<Result<_>>()?
        };
        let mut vault = Self {
            kdf: file.kdf,
            salt: file.salt.as_slice().try_into().map_err(|_| Error::Encoding)?,
            wrapped_account_key: file.wrapped_account_key,
            wrapped_identity: file.wrapped_identity,
            account_key,
            previous_keys,
            identity,
            log: Log::default(),
            state: State::default(),
            quarantine: Vec::new(),
            verified_file: None,
        };
        vault.load(file.commits, check);
        vault.verified_file = vault.quarantine.is_empty().then_some(digest);
        Ok(vault)
    }

    // Unlike merge, sets bad commits aside so one corrupt commit cannot lock the user out.
    fn load(&mut self, commits: Vec<SignedCommit>, check: Check) {
        let authors = [self.identity.public.clone()];
        let mut parsed = Vec::with_capacity(commits.len());
        for c in commits {
            match from_cbor::<CommitBody>(&c.body) {
                Ok(b) => parsed.push((b.lamport, c)),
                Err(_) => self.quarantine.push(c),
            }
        }
        parsed.sort_by_key(|(lamport, c)| (*lamport, c.id()));
        for (_, c) in parsed {
            if self.log.insert_with(c.clone(), &authors, check).is_err() {
                self.quarantine.push(c);
            }
        }
        self.rebuild();
    }

    pub fn rejected_commits(&self) -> usize {
        self.quarantine.len()
    }

    pub fn export(&self) -> Result<Vec<u8>> {
        to_cbor(&VaultFile {
            format: FORMAT_VERSION,
            kdf: self.kdf,
            salt: self.salt.to_vec(),
            wrapped_account_key: self.wrapped_account_key.clone(),
            identity: self.identity.public.clone(),
            wrapped_identity: self.wrapped_identity.clone(),
            wrapped_previous_keys: self.wrapped_previous_keys()?,
            commits: self.log.signed().chain(&self.quarantine).cloned().collect(),
        })
    }

    fn wrapped_previous_keys(&self) -> Result<Vec<u8>> {
        if self.previous_keys.is_empty() {
            return Ok(Vec::new());
        }
        let list: Vec<_> = self.previous_keys.iter().map(|k| serde_bytes::ByteBuf::from(k.as_ref().to_vec())).collect();
        let bytes = to_secret_cbor(&list)?;
        let mut list = list;
        list.iter_mut().for_each(|k| k.zeroize());
        aead::seal(&self.account_key, AAD_PREVIOUS_KEYS, &bytes)
    }

    // Rotates every key, so the old password plus an old file cannot read later writes.
    pub fn change_password(&mut self, current: &str, new: &str, kdf_params: KdfParams, now_ms: u64) -> Result<()> {
        let old = kdf::derive(current, &self.salt, self.kdf)?;
        aead::open(&old.encryption, AAD_ACCOUNT_KEY, &self.wrapped_account_key).map_err(|_| Error::WrongPassword)?;
        if new.chars().count() < MIN_PASSWORD_CHARS {
            return Err(Error::InvalidInput("master password must be at least 12 characters"));
        }
        let salt = rand::bytes::<16>()?;
        let master = kdf::derive(new, &salt, kdf_params)?;
        let seeds = Zeroizing::new(aead::open(&self.account_key, AAD_IDENTITY, &self.wrapped_identity)?);
        let next = Key32::new(rand::bytes()?);
        let rotations = self
            .state
            .personas
            .keys()
            .map(|id| Ok(AccountOp::RotatePersonaKey { id: id.clone(), key: Key32::new(rand::bytes()?) }))
            .collect::<Result<Vec<_>>>()?;

        let wrapped_account_key = aead::seal(&master.encryption, AAD_ACCOUNT_KEY, next.as_ref())?;
        let wrapped_identity = aead::seal(&next, AAD_IDENTITY, &seeds)?;
        let previous = std::mem::replace(&mut self.account_key, next);
        self.previous_keys.insert(0, previous);
        self.wrapped_account_key = wrapped_account_key;
        self.wrapped_identity = wrapped_identity;
        self.salt = salt;
        self.kdf = kdf_params;
        if !rotations.is_empty() {
            self.commit(vec![(Scope::Account, to_secret_cbor(&rotations)?)], now_ms)?;
        }
        Ok(())
    }

    pub fn account_key(&self) -> &[u8; 32] {
        &self.account_key
    }

    pub fn identity(&self) -> &PublicIdentity {
        self.identity.public()
    }

    pub fn fingerprint_hex(&self) -> String {
        hex::encode(self.identity.fingerprint())
    }

    pub fn log(&self) -> &Log {
        &self.log
    }

    pub fn commits(&self) -> Vec<SignedCommit> {
        self.log.signed().cloned().collect()
    }

    // All-or-nothing: if any commit is invalid, the vault is left unchanged.
    pub fn merge(&mut self, commits: Vec<SignedCommit>) -> Result<usize> {
        let authors = [self.identity.public.clone()];
        let mut parsed = commits
            .into_iter()
            .map(|c| Ok((from_cbor::<CommitBody>(&c.body)?.lamport, c)))
            .collect::<Result<Vec<_>>>()?;
        parsed.sort_by_key(|(lamport, c)| (*lamport, c.id()));
        let mut log = self.log.clone();
        let mut added = 0;
        for (_, c) in parsed {
            if log.insert(c, &authors)? {
                added += 1;
            }
        }
        if added > 0 {
            if log.size() + self.quarantine.iter().map(SignedCommit::size).sum::<usize>() > MAX_LOG_BYTES {
                return Err(FULL);
            }
            self.log = log;
            // A merge can supply the parent a set-aside commit was missing.
            let held = std::mem::take(&mut self.quarantine);
            let mut held: Vec<_> = held
                .into_iter()
                .map(|c| (from_cbor::<CommitBody>(&c.body).map(|b| b.lamport).unwrap_or(u64::MAX), c))
                .collect();
            held.sort_by_key(|(lamport, c)| (*lamport, c.id()));
            for (_, c) in held {
                if self.log.insert(c.clone(), &authors).is_err() {
                    self.quarantine.push(c);
                }
            }
            self.rebuild();
        }
        Ok(added)
    }

    fn rebuild(&mut self) {
        let mut state = State::default();
        for (id, _, body) in self.log.ordered() {
            apply(&mut state, &self.account_keys(), &id, body);
        }
        self.state = state;
    }

    fn account_keys(&self) -> Vec<Key32> {
        std::iter::once(self.account_key.clone()).chain(self.previous_keys.iter().cloned()).collect()
    }

    fn commit(&mut self, changes: Vec<(Scope, Zeroizing<Vec<u8>>)>, now_ms: u64) -> Result<()> {
        let mut envelopes = Vec::with_capacity(changes.len());
        for (scope, plaintext) in changes {
            let key = match &scope {
                Scope::Account => self.account_key.clone(),
                Scope::Persona(id) => self.state.personas.get(id).ok_or(Error::UnknownPersona)?.key().clone(),
            };
            let ciphertext = aead::seal(&key, &envelope_aad(&scope)?, &plaintext)?;
            envelopes.push(Envelope { scope, ciphertext });
        }
        let body = CommitBody {
            version: COMMIT_VERSION,
            author: self.identity.fingerprint(),
            parents: self.log.heads().into_iter().map(|h| serde_bytes::ByteBuf::from(h.to_vec())).collect(),
            lamport: self.log.next_lamport(),
            timestamp_ms: now_ms.max(self.log.max_timestamp() + 1),
            envelopes,
        };
        let signed = SignedCommit::sign(&self.identity, &body)?;
        if self.commit_bytes() + signed.size() > MAX_LOG_BYTES {
            return Err(FULL);
        }
        let id = signed.id();
        self.log.insert(signed, std::slice::from_ref(&self.identity.public))?;
        let keys = self.account_keys();
        apply(&mut self.state, &keys, &id, &body);
        Ok(())
    }

    fn commit_bytes(&self) -> usize {
        self.log.size() + self.quarantine.iter().map(SignedCommit::size).sum::<usize>()
    }

    fn account_change(&mut self, op: AccountOp, now_ms: u64) -> Result<()> {
        let bytes = to_secret_cbor(&[op])?;
        self.commit(vec![(Scope::Account, bytes)], now_ms)
    }

    fn persona_change(&mut self, persona: &Id, mut ops: Vec<PersonaOp>, now_ms: u64) -> Result<()> {
        if ops.is_empty() {
            return Ok(());
        }
        let bytes = to_secret_cbor(&ops);
        let adds = !ops.iter().all(|op| matches!(op, PersonaOp::DeleteItem { .. } | PersonaOp::RemovePasskey { .. }));
        ops.iter_mut().for_each(PersonaOp::wipe);
        let bytes = bytes?;
        if adds && self.commit_bytes() + bytes.len() > MAX_CONTENT_BYTES {
            return Err(FULL);
        }
        self.commit(vec![(Scope::Persona(persona.clone()), bytes)], now_ms)
    }

    pub fn create_persona(&mut self, name: &str, now_ms: u64) -> Result<Id> {
        let name = name.trim();
        check_name(name)?;
        let id = rand::id()?;
        let key = Key32::new(rand::bytes::<32>()?);
        self.account_change(AccountOp::CreatePersona { id: id.clone(), name: name.into(), key }, now_ms)?;
        Ok(id)
    }

    pub fn rename_persona(&mut self, id: &str, name: &str, now_ms: u64) -> Result<()> {
        let current = self.state.personas.get(id).ok_or(Error::UnknownPersona)?;
        let name = name.trim();
        check_name(name)?;
        if current.name == name {
            return Ok(());
        }
        self.account_change(AccountOp::RenamePersona { id: id.into(), name: name.into() }, now_ms)
    }

    pub fn create_item(&mut self, persona: &str, input: &ItemInput, now_ms: u64) -> Result<Id> {
        if !self.state.personas.contains_key(persona) {
            return Err(Error::UnknownPersona);
        }
        let id = rand::id()?;
        let mut ops = vec![PersonaOp::CreateItem { id: id.clone() }];
        ops.extend(self.diff(None, &id, input)?);
        self.persona_change(&persona.to_string(), ops, now_ms)?;
        Ok(id)
    }

    pub fn update_item(&mut self, id: &str, input: &ItemInput, now_ms: u64) -> Result<()> {
        let item = self.state.items.get(id).ok_or(Error::UnknownItem)?;
        let persona = item.persona.clone();
        let ops = self.diff(Some(item), id, input)?;
        self.persona_change(&persona, ops, now_ms)
    }

    fn diff(&self, current: Option<&Item>, id: &str, input: &ItemInput) -> Result<Vec<PersonaOp>> {
        let mut ops = Vec::new();
        for (field, value) in input.fields() {
            let Some(value) = value else { continue };
            check_text(value, 64 * 1024)?;
            if current.map_or(value.is_empty(), |i| i.get(field) == value) {
                continue;
            }
            ops.push(PersonaOp::SetField { item: id.into(), field, value: value.clone() });
        }
        if let Some(urls) = &input.urls {
            let urls: Vec<String> = urls.iter().map(|u| u.trim().to_string()).filter(|u| !u.is_empty()).collect();
            if urls.len() > 64 || urls.iter().any(|u| u.len() > 2048) {
                return Err(Error::InvalidInput("too many or too long urls"));
            }
            if current.map_or(!urls.is_empty(), |i| i.urls.value != urls) {
                ops.push(PersonaOp::SetUrls { item: id.into(), urls });
            }
        }
        Ok(ops)
    }

    pub fn delete_item(&mut self, id: &str, now_ms: u64) -> Result<()> {
        let item = self.state.items.get(id).ok_or(Error::UnknownItem)?;
        if item.deleted {
            return Ok(());
        }
        let persona = item.persona.clone();
        self.persona_change(&persona, vec![PersonaOp::DeleteItem { item: id.into() }], now_ms)
    }

    pub fn restore_item(&mut self, id: &str, now_ms: u64) -> Result<()> {
        let item = self.state.items.get(id).ok_or(Error::UnknownItem)?;
        if !item.deleted {
            return Ok(());
        }
        let persona = item.persona.clone();
        self.persona_change(&persona, vec![PersonaOp::RestoreItem { item: id.into() }], now_ms)
    }

    pub fn personas(&self) -> Vec<PersonaView> {
        let mut v: Vec<PersonaView> = self
            .state
            .personas
            .values()
            .map(|p| PersonaView {
                id: p.id.clone(),
                name: p.name.clone(),
                item_count: self.state.items.values().filter(|i| i.persona == p.id && !i.deleted).count(),
            })
            .collect();
        v.sort_by_key(|p| (self.state.personas[&p.id].created_ms, p.id.clone()));
        v
    }

    pub fn items(&self, persona: Option<&str>, include_deleted: bool) -> Vec<ItemSummary> {
        let mut v: Vec<ItemSummary> = self
            .state
            .items
            .values()
            .filter(|i| persona.is_none_or(|p| i.persona == p) && (include_deleted || !i.deleted))
            .map(summary)
            .collect();
        v.sort_by_key(|i| i.title.to_lowercase());
        v
    }

    pub fn item(&self, id: &str) -> Result<ItemDetail> {
        let i = self.state.items.get(id).ok_or(Error::UnknownItem)?;
        Ok(ItemDetail {
            summary: summary(i),
            password: i.get(Field::Password).into(),
            notes: i.get(Field::Notes).into(),
            totp: i.get(Field::Totp).into(),
            created_ms: i.created_ms,
            password_history: i.fields.get(&Field::Password).map(|r| r.history.clone()).unwrap_or_default(),
            field_history: {
                let mut h: Vec<_> = [Field::Title, Field::Username, Field::Notes, Field::Totp]
                    .into_iter()
                    .flat_map(|f| {
                        i.fields.get(&f).into_iter().flat_map(move |r| {
                            r.history.iter().map(move |c| FieldChange {
                                field: f,
                                value: c.value.clone(),
                                changed_ms: c.changed_ms,
                            })
                        })
                    })
                    .collect();
                h.sort_by_key(|c| c.changed_ms);
                h
            },
            passkey_list: i.passkeys.iter().map(|p| passkey_view(i, p)).collect(),
        })
    }

    pub fn items_for_url(&self, url: &str) -> Vec<ItemSummary> {
        let Some(page) = site(url, false) else { return Vec::new() };
        self.items(None, false)
            .into_iter()
            .filter(|i| i.urls.iter().filter_map(|u| site(u, true)).any(|s| site_matches(&page, &s)))
            .collect()
    }

    pub fn verify_password(&self, password: &str) -> Result<()> {
        let master = kdf::derive(password, &self.salt, self.kdf)?;
        aead::open(&master.encryption, AAD_ACCOUNT_KEY, &self.wrapped_account_key)
            .map(|key| drop(Zeroizing::new(key)))
            .map_err(|_| Error::WrongPassword)
    }

    /// Brings back everything a backup of this same vault holds and this copy lacks.
    pub fn merge_backup(&mut self, bytes: &[u8], password: &str) -> Result<usize> {
        let other = Self::unlock(bytes, password)?;
        if other.identity.public != self.identity.public {
            return Err(Error::InvalidInput("this backup belongs to a different vault"));
        }
        let known = self.previous_keys.len();
        for key in other.account_keys() {
            if !self.account_keys().contains(&key) {
                self.previous_keys.push(key);
            }
        }
        let added = self.merge(other.commits());
        if added.is_err() {
            self.previous_keys.truncate(known);
        }
        added
    }

    /// Saved passkeys a page may use. An empty `allowed` list means any for that site.
    pub fn passkeys(&self, rp_id: &str, allowed: &[Vec<u8>]) -> Vec<PasskeyView> {
        let items = self.state.items.values().filter(|i| !i.deleted);
        items
            .flat_map(|i| i.passkeys.iter().map(move |p| (i, p)))
            .filter(|(_, p)| p.rp_id == rp_id && (allowed.is_empty() || allowed.contains(&p.credential_id)))
            .map(|(i, p)| passkey_view(i, p))
            .collect()
    }

    pub fn create_passkey(
        &mut self,
        req: &PasskeyRequest,
        user_id: Vec<u8>,
        user_name: &str,
        target: PasskeyTarget,
        now_ms: u64,
    ) -> Result<Registration> {
        let rp_id = relying_party(req.origin, Some(req.rp_id))?;
        check_text(user_name, 1024)?;
        let passkey = Passkey::generate(&rp_id, user_id, user_name)?;
        let done = passkey.register(req.origin, req.challenge, req.verified)?;
        let (persona, mut ops, item) = match target {
            PasskeyTarget::Item(id) => {
                let item = self.state.items.get(id).ok_or(Error::UnknownItem)?;
                (item.persona.clone(), Vec::new(), id.to_string())
            }
            PasskeyTarget::NewIn(persona) => {
                let id = rand::id()?;
                let input = ItemInput {
                    title: Some(rp_id.clone()),
                    username: Some(user_name.into()),
                    urls: Some(vec![req.origin.into()]),
                    ..Default::default()
                };
                let mut ops = vec![PersonaOp::CreateItem { id: id.clone() }];
                ops.extend(self.diff(None, &id, &input)?);
                (persona.to_string(), ops, id)
            }
        };
        ops.push(PersonaOp::AddPasskey { item, passkey });
        self.persona_change(&persona, ops, now_ms)?;
        Ok(done)
    }

    pub fn use_passkey(
        &self,
        req: &PasskeyRequest,
        item: &str,
        credential_id: &[u8],
        now_ms: u64,
    ) -> Result<Assertion> {
        let rp_id = relying_party(req.origin, Some(req.rp_id))?;
        let item = self.state.items.get(item).filter(|i| !i.deleted).ok_or(Error::UnknownItem)?;
        let passkey = item.passkeys.iter().find(|p| p.credential_id == credential_id && p.rp_id == rp_id);
        passkey.ok_or(Error::UnknownPasskey)?.sign(req.origin, req.challenge, req.verified, now_ms)
    }

    pub fn remove_passkey(&mut self, item: &str, credential_id: &[u8], now_ms: u64) -> Result<()> {
        let found = self.state.items.get(item).ok_or(Error::UnknownItem)?;
        if found.passkeys.iter().all(|p| p.credential_id != credential_id) {
            return Ok(());
        }
        let persona = found.persona.clone();
        let op = PersonaOp::RemovePasskey { item: item.into(), credential_id: credential_id.to_vec() };
        self.persona_change(&persona, vec![op], now_ms)
    }

    pub fn import(&mut self, format: Format, text: &str, target: ImportTarget, now_ms: u64) -> Result<ImportReport> {
        let items = import::read(format, text)?;
        let fallback = match target {
            ImportTarget::Persona(id) => id.to_string(),
            ImportTarget::Folders => self.personas().first().ok_or(Error::UnknownPersona)?.id.clone(),
        };
        if !self.state.personas.contains_key(&fallback) {
            return Err(Error::UnknownPersona);
        }
        let mut report = ImportReport::default();
        let mut changes: std::collections::BTreeMap<Id, Vec<PersonaOp>> = Default::default();
        for mut entry in items {
            if let Some((held, persona)) = self.held(&entry).map(|i| (i.id.clone(), i.persona.clone())) {
                report.duplicates += 1;
                report.skipped_passkeys += entry.skipped_passkeys;
                // The login is here, but the export may hold passkeys added to it since.
                let missing: Vec<_> = std::mem::take(&mut entry.passkeys)
                    .into_iter()
                    .filter(|p| !self.has_passkey(&p.credential_id))
                    .collect();
                if !missing.is_empty() {
                    report.passkeys += missing.len();
                    let add = missing.into_iter().map(|passkey| PersonaOp::AddPasskey { item: held.clone(), passkey });
                    changes.entry(persona).or_default().extend(add);
                }
                continue;
            }
            let id = rand::id()?;
            let mut ops = vec![PersonaOp::CreateItem { id: id.clone() }];
            match self.diff(None, &id, &entry.input) {
                Ok(fields) => ops.extend(fields),
                Err(_) => {
                    report.failed.push(entry.input.title.clone().unwrap_or_default());
                    continue;
                }
            }
            // Written after the current password with the same stamp, so they land in its history.
            if entry.input.password.as_ref().is_some_and(|p| !p.is_empty()) {
                ops.extend(
                    entry
                        .old_passwords
                        .iter()
                        .filter(|p| check_text(p, 64 * 1024).is_ok())
                        .map(|p| PersonaOp::SetField { item: id.clone(), field: Field::Password, value: p.clone() }),
                );
            }
            report.added += 1;
            report.passkeys += entry.passkeys.len();
            report.skipped_passkeys += entry.skipped_passkeys;
            ops.extend(
                std::mem::take(&mut entry.passkeys)
                    .into_iter()
                    .map(|passkey| PersonaOp::AddPasskey { item: id.clone(), passkey }),
            );
            let folder = entry.folder.as_deref().map(str::trim).filter(|f| check_name(f).is_ok());
            let persona = match (&target, folder) {
                (ImportTarget::Folders, Some(name)) => {
                    match self.state.personas.values().find(|p| p.name == name).map(|p| p.id.clone()) {
                        Some(id) => id,
                        None => self.create_persona(name, now_ms)?,
                    }
                }
                _ => fallback.clone(),
            };
            changes.entry(persona).or_default().extend(ops);
        }
        for (persona, ops) in changes {
            self.persona_change(&persona, ops, now_ms)?;
        }
        Ok(report)
    }

    // Lets the same export be imported twice without doubling every login.
    fn held(&self, entry: &import::Imported) -> Option<&Item> {
        self.state.items.values().filter(|i| !i.deleted).find(|i| {
            entry.input.fields().iter().all(|(f, v)| i.get(*f) == v.as_deref().unwrap_or_default())
                && i.urls.value.iter().map(String::as_str).eq(entry
                    .input
                    .urls
                    .iter()
                    .flatten()
                    .map(|u| u.trim())
                    .filter(|u| !u.is_empty()))
        })
    }

    fn has_passkey(&self, credential_id: &[u8]) -> bool {
        let mut items = self.state.items.values().filter(|i| !i.deleted);
        items.any(|i| i.passkeys.iter().any(|p| p.credential_id == credential_id))
    }

    /// Compares a login typed on a page with the ones saved for that page.
    pub fn match_login(&self, url: &str, username: &str, password: &str) -> LoginMatch {
        let username = username.trim();
        let saved = self.items_for_url(url);
        // A page that asks only for a password gives no username to compare.
        let same_user: Vec<_> =
            saved.iter().filter(|i| username.is_empty() || i.username.trim().eq_ignore_ascii_case(username)).collect();
        let has_password =
            |i: &&&ItemSummary| self.state.items.get(&i.id).is_some_and(|s| s.get(Field::Password) == password);
        if same_user.iter().any(|i| has_password(&i)) {
            return LoginMatch::Known;
        }
        match same_user.as_slice() {
            [only] => LoginMatch::Update { id: only.id.clone(), title: only.title.clone() },
            _ => LoginMatch::New,
        }
    }
}

/// True if a login typed at `from` may be mentioned on `to`: the same host, or
/// two hosts under one registrable domain, and never a step down to http.
pub fn same_site(from: &str, to: &str) -> bool {
    let (Some(from), Some(to)) = (site(from, false), site(to, false)) else { return false };
    if from.https && !to.https || from.port != to.port {
        return false;
    }
    match (&from.host, &to.host) {
        (url::Host::Domain(a), url::Host::Domain(b)) => {
            a == b || psl::domain_str(a).is_some_and(|d| psl::domain_str(b) == Some(d))
        }
        (a, b) => a == b,
    }
}

fn passkey_view(i: &Item, p: &Passkey) -> PasskeyView {
    PasskeyView {
        item: i.id.clone(),
        credential_id: crate::passkey::b64(&p.credential_id),
        rp_id: p.rp_id.clone(),
        user_name: p.user_name.clone(),
        title: i.get(Field::Title).into(),
    }
}

/// The WebAuthn relying party a page may use: its own host or a parent domain
/// that is not a public suffix, over https (or on localhost).
pub fn relying_party(origin: &str, rp_id: Option<&str>) -> Result<String> {
    let denied = Error::InvalidInput("this site may not use that passkey domain");
    let Some(Site { https, host: url::Host::Domain(host), .. }) = site(origin, false) else { return Err(denied) };
    if !https && host != "localhost" && !host.ends_with(".localhost") {
        return Err(denied);
    }
    let rp = rp_id.unwrap_or(&host);
    let parent = || host.strip_suffix(rp).is_some_and(|rest| rest.ends_with('.')) && !is_public_suffix(rp);
    if host == rp || parent() { Ok(rp.into()) } else { Err(denied) }
}

fn summary(i: &Item) -> ItemSummary {
    ItemSummary {
        id: i.id.clone(),
        persona: i.persona.clone(),
        title: i.get(Field::Title).into(),
        username: i.get(Field::Username).into(),
        urls: i.urls.value.clone(),
        has_totp: !i.get(Field::Totp).is_empty(),
        passkeys: i.passkeys.len(),
        deleted: i.deleted,
        updated_ms: i.updated_ms,
    }
}

// Undecryptable envelopes are skipped, not fatal, so every replica derives the same
// state. A wrong key fails AEAD authentication, so trying several is safe.
fn open_with(keys: &[Key32], aad: &[u8], ciphertext: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    keys.iter().find_map(|k| aead::open(k, aad, ciphertext).ok()).map(Zeroizing::new)
}

fn apply(state: &mut State, account_keys: &[Key32], id: &CommitId, body: &CommitBody) {
    let stamp = (body.timestamp_ms, body.lamport, *id);
    for env in &body.envelopes {
        let Ok(aad) = envelope_aad(&env.scope) else { continue };
        match &env.scope {
            Scope::Account => {
                let Some(pt) = open_with(account_keys, &aad, &env.ciphertext) else { continue };
                let Ok(ops) = from_cbor::<Vec<AccountOp>>(&pt) else { continue };
                for op in ops {
                    state.apply_account(op, body.timestamp_ms);
                }
            }
            Scope::Persona(pid) => {
                let Some(keys) = state.personas.get(pid).map(|p| p.keys.iter().rev().cloned().collect::<Vec<_>>())
                else {
                    continue;
                };
                let Some(pt) = open_with(&keys, &aad, &env.ciphertext) else { continue };
                let Ok(ops) = from_cbor::<Vec<PersonaOp>>(&pt) else { continue };
                for op in ops {
                    state.apply_persona(pid, op, stamp);
                }
            }
        }
    }
}

// Unlisted TLDs hit the default `*` rule, so `localhost` counts as a suffix too.
fn is_public_suffix(host: &str) -> bool {
    psl::suffix(host.as_bytes()).is_some_and(|s| s.as_bytes() == host.as_bytes())
}

struct Site {
    https: bool,
    host: url::Host<String>,
    port: Option<u16>,
}

// Pages must be http(s). A saved URL without a scheme is taken as https.
fn site(raw: &str, saved: bool) -> Option<Site> {
    let raw = raw.trim();
    let parsed =
        if saved && !raw.contains("://") { url::Url::parse(&format!("https://{raw}")) } else { url::Url::parse(raw) }
            .ok()?;
    let https = match parsed.scheme() {
        "https" => true,
        "http" => false,
        _ => return None,
    };
    let host = match parsed.host()? {
        url::Host::Domain(d) => {
            let d = d.trim_end_matches('.');
            if d.is_empty() {
                return None;
            }
            url::Host::Domain(d.to_string())
        }
        other => other.to_owned(),
    };
    Some(Site { https, host, port: parsed.port() })
}

// An https login is never offered on http. A saved public suffix (`github.io`)
// matches only itself, never the sites registered under it.
fn site_matches(page: &Site, saved: &Site) -> bool {
    if saved.https && !page.https || page.port != saved.port {
        return false;
    }
    match (&page.host, &saved.host) {
        (url::Host::Domain(p), url::Host::Domain(s)) => {
            p == s || (!is_public_suffix(s) && p.strip_suffix(s.as_str()).is_some_and(|rest| rest.ends_with('.')))
        }
        (p, s) => p == s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "correct horse battery staple";

    fn vault() -> Vault {
        Vault::create(PW, KdfParams::MINIMUM, 1_000).unwrap()
    }

    fn login(title: &str, user: &str, pass: &str, url: &str) -> ItemInput {
        ItemInput {
            title: Some(title.into()),
            username: Some(user.into()),
            password: Some(pass.into()),
            urls: Some(vec![url.into()]),
            ..Default::default()
        }
    }

    fn personal(v: &Vault) -> Id {
        v.personas()[0].id.clone()
    }

    #[test]
    fn create_lock_unlock() {
        let mut v = vault();
        let p = personal(&v);
        let id = v.create_item(&p, &login("Mail", "me", "s3cret", "https://mail.example.com"), 2_000).unwrap();
        let bytes = v.export().unwrap();
        let u = Vault::unlock(&bytes, PW).unwrap();
        assert_eq!(u.item(&id).unwrap().password, "s3cret");
        assert_eq!(u.fingerprint_hex(), v.fingerprint_hex());
        assert_eq!(Vault::unlock(&bytes, "wrong password!!").err(), Some(Error::WrongPassword));
        let r = Vault::unlock_with_account_key(&bytes, v.account_key()).unwrap();
        assert_eq!(r.items(None, false).len(), 1);
    }

    #[test]
    fn rejects_short_master_password() {
        assert!(Vault::create("short", KdfParams::MINIMUM, 0).is_err());
    }

    #[test]
    fn export_contains_no_plaintext() {
        let mut v = vault();
        let p = personal(&v);
        v.create_item(&p, &login("UniqueTitleXYZ", "user@x", "PlaintextPassword123", "https://x.test"), 2).unwrap();
        let bytes = v.export().unwrap();
        for needle in ["UniqueTitleXYZ", "PlaintextPassword123", "user@x", "x.test", "Personal"] {
            assert!(!bytes.windows(needle.len()).any(|w| w == needle.as_bytes()), "{needle} leaked");
        }
    }

    #[test]
    fn update_keeps_password_history() {
        let mut v = vault();
        let p = personal(&v);
        let id = v.create_item(&p, &login("A", "u", "one", "a.test"), 2_010).unwrap();
        v.update_item(&id, &ItemInput { password: Some("two".into()), ..Default::default() }, 2_020).unwrap();
        v.update_item(&id, &ItemInput { password: Some("three".into()), ..Default::default() }, 2_030).unwrap();
        let d = v.item(&id).unwrap();
        assert_eq!(d.password, "three");
        let hist: Vec<_> = d.password_history.iter().map(|c| c.value.as_str()).collect();
        assert_eq!(hist, ["one", "two"]);
        assert_eq!(d.summary.updated_ms, 2_030);
    }

    #[test]
    fn unchanged_update_makes_no_commit() {
        let mut v = vault();
        let p = personal(&v);
        let id = v.create_item(&p, &login("A", "u", "pw", "a.test"), 10).unwrap();
        let before = v.log().len();
        v.update_item(&id, &login("A", "u", "pw", "a.test"), 20).unwrap();
        assert_eq!(v.log().len(), before);
    }

    #[test]
    fn delete_restore_and_personas() {
        let mut v = vault();
        let work = v.create_persona("Work", 1_005).unwrap();
        let id = v.create_item(&work, &login("Jira", "me", "pw", "jira.test"), 1_006).unwrap();
        assert_eq!(v.items(Some(&work), false).len(), 1);
        assert_eq!(v.items(Some(&personal(&v)), false).len(), 0);
        v.delete_item(&id, 1_007).unwrap();
        assert!(v.items(None, false).is_empty());
        assert_eq!(v.items(None, true).len(), 1);
        v.restore_item(&id, 1_008).unwrap();
        assert_eq!(v.personas().iter().find(|p| p.id == work).unwrap().item_count, 1);
        v.rename_persona(&work, "Job", 1_009).unwrap();
        assert!(v.personas().iter().any(|p| p.name == "Job"));
        assert_eq!(v.create_item("nope", &ItemInput::default(), 1).err(), Some(Error::UnknownPersona));
    }

    #[test]
    fn replicas_converge_after_concurrent_edits() {
        let mut a = vault();
        let p = personal(&a);
        let id = a.create_item(&p, &login("Bank", "alice", "pw0", "bank.test"), 10).unwrap();
        let mut b = Vault::unlock(&a.export().unwrap(), PW).unwrap();

        a.update_item(&id, &ItemInput { username: Some("alice2".into()), ..Default::default() }, 20).unwrap();
        b.update_item(&id, &ItemInput { notes: Some("from b".into()), ..Default::default() }, 21).unwrap();
        a.update_item(&id, &ItemInput { password: Some("pa".into()), ..Default::default() }, 22).unwrap();
        b.update_item(&id, &ItemInput { password: Some("pb".into()), ..Default::default() }, 23).unwrap();
        b.create_item(&p, &login("Other", "o", "o", "o.test"), 24).unwrap();

        let from_a = a.commits();
        let from_b = b.commits();
        assert!(a.merge(from_b).unwrap() > 0);
        assert!(b.merge(from_a).unwrap() > 0);

        assert_eq!(a.log().heads(), b.log().heads());
        assert_eq!(a.log().heads().len(), 2);
        let (da, db) = (a.item(&id).unwrap(), b.item(&id).unwrap());
        assert_eq!(da.summary.username, "alice2");
        assert_eq!(da.notes, "from b");
        assert_eq!(da.password, db.password);
        assert!(["pa", "pb"].contains(&da.password.as_str()));
        let loser = if da.password == "pa" { "pb" } else { "pa" };
        assert!(da.password_history.iter().any(|c| c.value == loser));
        assert_eq!(a.items(None, false).len(), 2);
        assert_eq!(b.items(None, false).len(), 2);

        a.update_item(&id, &ItemInput { title: Some("Bank 2".into()), ..Default::default() }, 30).unwrap();
        assert_eq!(a.log().heads().len(), 1);
        b.merge(a.commits()).unwrap();
        assert_eq!(b.item(&id).unwrap().summary.title, "Bank 2");
    }

    #[test]
    fn merge_rejects_tampered_and_foreign_commits_atomically() {
        let mut a = vault();
        let p = personal(&a);
        let mut b = Vault::unlock(&a.export().unwrap(), PW).unwrap();
        a.create_item(&p, &login("X", "x", "x", "x.test"), 10).unwrap();

        let mut tampered = a.commits();
        let last = tampered.last_mut().unwrap();
        let n = last.body.len() - 1;
        last.body[n] ^= 1;
        assert!(b.merge(tampered).is_err());
        assert!(b.items(None, false).is_empty());

        let mut stranger = Vault::create(PW, KdfParams::MINIMUM, 1).unwrap();
        let sp = personal(&stranger);
        stranger.create_item(&sp, &login("S", "s", "s", "s.test"), 2).unwrap();
        assert!(b.merge(stranger.commits()).is_err());

        a.create_item(&p, &login("Y", "y", "y", "y.test"), 11).unwrap();
        assert_eq!(b.merge(vec![a.commits().pop().unwrap()]).err(), Some(Error::MissingParent));
        assert!(b.items(None, false).is_empty());
        assert_eq!(b.merge(a.commits()).unwrap(), 2);
        assert_eq!(b.merge(a.commits()).unwrap(), 0);
    }

    #[test]
    fn change_password_keeps_data() {
        let mut v = vault();
        let p = personal(&v);
        let id = v.create_item(&p, &login("A", "u", "pw", "a.test"), 10).unwrap();
        assert_eq!(
            v.change_password("wrong wrong wrong", "new master password", KdfParams::MINIMUM, 2_000).err(),
            Some(Error::WrongPassword)
        );
        v.change_password(PW, "new master password", KdfParams::MINIMUM, 2_000).unwrap();
        let bytes = v.export().unwrap();
        assert!(Vault::unlock(&bytes, PW).is_err());
        assert_eq!(Vault::unlock(&bytes, "new master password").unwrap().item(&id).unwrap().password, "pw");
    }

    #[test]
    fn url_matching_is_exact_or_subdomain() {
        let mut v = vault();
        let p = personal(&v);
        v.create_item(&p, &login("GH", "u", "p", "https://github.com/login"), 1).unwrap();
        assert_eq!(v.items_for_url("https://github.com/settings").len(), 1);
        assert_eq!(v.items_for_url("https://gist.github.com/").len(), 1);
        assert_eq!(v.items_for_url("https://GitHub.com.:443/").len(), 1);
        assert!(v.items_for_url("https://github.com.evil.test/").is_empty());
        assert!(v.items_for_url("https://evilgithub.com/").is_empty());
        assert!(v.items_for_url("https://user@evil.test/@github.com").is_empty());
    }
    #[test]
    fn url_matching_checks_scheme_port_and_idn() {
        let mut v = vault();
        let p = personal(&v);
        v.create_item(&p, &login("GH", "u", "p", "https://github.com/login"), 2_000).unwrap();
        assert!(v.items_for_url("about:blank#://github.com").is_empty());
        assert!(v.items_for_url("http://github.com/").is_empty());
        assert!(v.items_for_url("https://github.com:8443/").is_empty());
        assert!(v.items_for_url("chrome://newtab/").is_empty());
        assert!(v.items_for_url("https://evil.test\\@github.com/").is_empty());

        v.create_item(&p, &login("Dev", "u", "p", "localhost:3000"), 2_001).unwrap();
        assert_eq!(v.items_for_url("https://localhost:3000/").len(), 1);
        assert!(v.items_for_url("https://localhost:8080/").is_empty());

        v.create_item(&p, &login("Plain", "u", "p", "http://intranet.test"), 2_002).unwrap();
        assert_eq!(v.items_for_url("http://intranet.test/").len(), 1);
        assert_eq!(v.items_for_url("https://intranet.test/").len(), 1);

        v.create_item(&p, &login("Books", "u", "p", "https://bücher.de"), 2_003).unwrap();
        assert_eq!(v.items_for_url("https://xn--bcher-kva.de/").len(), 1);

        v.create_item(&p, &login("Bare", "u", "p", "io"), 2_004).unwrap();
        assert!(v.items_for_url("https://evil.github.io/").is_empty());
    }

    #[test]
    fn later_edit_wins_over_device_with_more_commits() {
        let mut a = vault();
        let p = personal(&a);
        let id = a.create_item(&p, &login("Bank", "u", "base", "bank.test"), 2_000).unwrap();
        let mut b = Vault::unlock(&a.export().unwrap(), PW).unwrap();
        for n in 0..5 {
            a.update_item(&id, &ItemInput { notes: Some(format!("note {n}")), ..Default::default() }, 2_100 + n)
                .unwrap();
        }
        a.update_item(&id, &ItemInput { password: Some("from-a".into()), ..Default::default() }, 2_200).unwrap();
        b.update_item(&id, &ItemInput { password: Some("from-b".into()), ..Default::default() }, 9_000).unwrap();

        let (from_a, from_b) = (a.commits(), b.commits());
        a.merge(from_b).unwrap();
        b.merge(from_a).unwrap();
        for v in [&a, &b] {
            let d = v.item(&id).unwrap();
            assert_eq!(d.password, "from-b");
            let hist: Vec<_> = d.password_history.iter().map(|c| c.value.as_str()).collect();
            assert_eq!(hist, ["base", "from-a"]);
        }

        // A causally later edit wins even if this device's clock is behind.
        a.update_item(&id, &ItemInput { password: Some("after".into()), ..Default::default() }, 1).unwrap();
        b.merge(a.commits()).unwrap();
        assert_eq!(b.item(&id).unwrap().password, "after");
    }

    #[test]
    fn corrupt_commit_is_set_aside_not_fatal() {
        let mut v = vault();
        let p = personal(&v);
        let keep = v.create_item(&p, &login("Keep", "u", "p1", "a.test"), 2_000).unwrap();
        let lost = v.create_item(&p, &login("Lost", "u", "p2", "b.test"), 2_001).unwrap();
        let mut file = Vault::parse(&v.export().unwrap()).unwrap();
        let last = file.commits.last_mut().unwrap();
        let n = last.body.len() - 1;
        last.body[n] ^= 1;
        let damaged = to_cbor(&file).unwrap();

        let u = Vault::unlock(&damaged, PW).unwrap();
        assert_eq!(u.rejected_commits(), 1);
        assert_eq!(u.item(&keep).unwrap().password, "p1");
        assert!(u.item(&lost).is_err());

        let again = Vault::unlock(&u.export().unwrap(), PW).unwrap();
        assert_eq!(again.rejected_commits(), 1);
    }

    #[test]
    fn a_verified_file_resumes_without_signature_checks_only_if_unchanged() {
        let mut v = vault();
        let p = personal(&v);
        v.create_item(&p, &login("A", "u", "p1", "a.test"), 2_000).unwrap();
        let good = v.export().unwrap();
        let key = v.account_key().to_vec();
        let digest = Vault::unlock(&good, PW).unwrap().verified_file().unwrap();
        let r = Vault::resume(&good, &key, Some(&digest)).unwrap();
        assert_eq!((r.items(None, false).len(), r.verified_file()), (1, Some(digest)));

        // Only the signature is damaged, so nothing but the signature check can notice.
        let mut file = Vault::parse(&good).unwrap();
        file.commits.last_mut().unwrap().signature.ed25519[0] ^= 1;
        let bad = to_cbor(&file).unwrap();
        for verified in [None, Some(digest.as_slice()), Some(&[][..])] {
            let r = Vault::resume(&bad, &key, verified).unwrap();
            assert_eq!((r.rejected_commits(), r.verified_file()), (1, None));
        }
    }

    #[test]
    fn other_fields_keep_history_and_noop_ops_make_no_commit() {
        let mut v = vault();
        let p = personal(&v);
        let id = v.create_item(&p, &login("A", "old-user", "pw", "a.test"), 2_000).unwrap();
        v.update_item(&id, &ItemInput { username: Some("new-user".into()), ..Default::default() }, 2_010).unwrap();
        let d = v.item(&id).unwrap();
        assert_eq!(d.field_history.len(), 1);
        assert_eq!((d.field_history[0].field, d.field_history[0].value.as_str()), (Field::Username, "old-user"));

        let before = v.log().len();
        v.restore_item(&id, 2_020).unwrap();
        v.rename_persona(&p, "Personal", 2_030).unwrap();
        v.delete_item(&id, 2_040).unwrap();
        v.delete_item(&id, 2_050).unwrap();
        assert_eq!(v.log().len(), before + 1);
    }

    #[test]
    fn oversized_file_and_kdf_params_are_refused() {
        assert!(Vault::unlock(&vec![0u8; MAX_FILE_BYTES + 1], PW).is_err());
        let heavy = KdfParams { memory_kib: 512 * 1024, ..KdfParams::DEFAULT };
        assert_eq!(heavy.validate().err(), Some(Error::KdfParamsOutOfRange));
        assert!(KdfParams::DEFAULT.validate().is_ok());
    }

    #[test]
    fn password_change_locks_old_password_out_of_new_data() {
        let mut v = vault();
        let p = personal(&v);
        let old_item = v.create_item(&p, &login("Old", "u", "before", "a.test"), 2_000).unwrap();
        let stale = v.export().unwrap();
        let stale_key = Vault::unlock(&stale, PW).unwrap().account_key().to_vec();

        v.change_password(PW, "new master password", KdfParams::MINIMUM, 2_100).unwrap();
        assert_ne!(v.account_key().as_slice(), stale_key.as_slice());
        let new_item = v.create_item(&p, &login("New", "u", "after", "b.test"), 2_200).unwrap();
        v.update_item(&old_item, &ItemInput { password: Some("changed".into()), ..Default::default() }, 2_300).unwrap();
        let fresh = v.export().unwrap();

        let owner = Vault::unlock(&fresh, "new master password").unwrap();
        assert_eq!(owner.item(&new_item).unwrap().password, "after");
        assert_eq!(owner.item(&old_item).unwrap().password, "changed");
        assert_eq!(owner.item(&old_item).unwrap().password_history[0].value, "before");
        assert_eq!(owner.rejected_commits(), 0);
        let resumed = Vault::unlock_with_account_key(&fresh, owner.account_key()).unwrap();
        assert_eq!(resumed.item(&new_item).unwrap().password, "after");

        assert!(Vault::unlock(&fresh, PW).is_err());
        assert!(Vault::unlock_with_account_key(&fresh, &stale_key).is_err());
        let mut attacker = Vault::unlock(&stale, PW).unwrap();
        attacker.merge(owner.commits()).unwrap();
        assert!(attacker.item(&new_item).is_err());
        assert_eq!(attacker.item(&old_item).unwrap().password, "before");

        let mut again = Vault::unlock(&fresh, "new master password").unwrap();
        again.change_password("new master password", "third master password", KdfParams::MINIMUM, 2_400).unwrap();
        let third = Vault::unlock(&again.export().unwrap(), "third master password").unwrap();
        assert_eq!(third.item(&old_item).unwrap().password, "changed");
        assert_eq!(third.item(&new_item).unwrap().password, "after");
    }

    #[test]
    fn edits_from_a_device_on_the_old_password_still_merge() {
        let mut a = vault();
        let p = personal(&a);
        let id = a.create_item(&p, &login("A", "u", "pw", "a.test"), 2_000).unwrap();
        let mut b = Vault::unlock(&a.export().unwrap(), PW).unwrap();
        a.change_password(PW, "new master password", KdfParams::MINIMUM, 2_100).unwrap();
        b.update_item(&id, &ItemInput { notes: Some("from b".into()), ..Default::default() }, 2_200).unwrap();
        a.merge(b.commits()).unwrap();
        assert_eq!(a.item(&id).unwrap().notes, "from b");
    }

    #[test]
    fn saved_public_suffix_matches_only_itself() {
        let mut v = vault();
        let p = personal(&v);
        v.create_item(&p, &login("Pages", "u", "p", "https://github.io"), 2_000).unwrap();
        v.create_item(&p, &login("UK", "u", "p", "co.uk"), 2_001).unwrap();
        v.create_item(&p, &login("Mine", "u", "p", "alice.github.io"), 2_002).unwrap();
        assert!(v.items_for_url("https://evil.github.io/").is_empty());
        assert!(v.items_for_url("https://bank.co.uk/").is_empty());
        assert_eq!(v.items_for_url("https://github.io/").len(), 1);
        let mine: Vec<_> = v.items_for_url("https://docs.alice.github.io/").into_iter().map(|i| i.title).collect();
        assert_eq!(mine, ["Mine"]);
        assert_eq!(v.items_for_url("https://gist.github.com/").len(), 0);
    }

    #[test]
    fn typed_logins_are_known_updated_or_new() {
        let mut v = vault();
        let p = personal(&v);
        let url = "https://github.com/session";
        assert_eq!(v.match_login(url, "octo", "pw"), LoginMatch::New);
        let id = v.create_item(&p, &login("GH", "octo", "pw", "https://github.com"), 2_000).unwrap();
        let update = LoginMatch::Update { id: id.clone(), title: "GH".into() };
        assert_eq!(v.match_login(url, " Octo ", "pw"), LoginMatch::Known);
        assert_eq!(v.match_login(url, "octo", "changed"), update);
        assert_eq!(v.match_login(url, "other", "pw"), LoginMatch::New);
        assert_eq!(v.match_login(url, "", "pw"), LoginMatch::Known);
        assert_eq!(v.match_login(url, "", "changed"), update);
        assert_eq!(v.match_login("https://evil.test/", "octo", "pw"), LoginMatch::New);

        v.create_item(&p, &login("GH 2", "second", "pw2", "https://github.com"), 2_001).unwrap();
        assert_eq!(v.match_login(url, "", "changed"), LoginMatch::New);
        v.delete_item(&id, 2_002).unwrap();
        assert_eq!(v.match_login(url, "octo", "pw"), LoginMatch::New);
    }

    #[test]
    fn same_site_stays_within_one_registrable_domain() {
        assert!(same_site("https://login.example.com/", "https://app.example.com/home"));
        assert!(same_site("http://127.0.0.1:8080/a", "http://127.0.0.1:8080/b"));
        assert!(!same_site("https://alice.github.io/", "https://mallory.github.io/"));
        assert!(!same_site("https://example.com/", "http://example.com/"));
        assert!(!same_site("https://example.com/", "https://example.com:8443/"));
        assert!(!same_site("https://example.com/", "https://example.org/"));
        assert!(!same_site("https://example.com/", "about:blank"));
    }

    const CHALLENGE: &str = "dGVzdC1jaGFsbGVuZ2U";

    fn request<'a>(origin: &'a str, rp_id: &'a str, verified: bool) -> PasskeyRequest<'a> {
        PasskeyRequest { origin, rp_id, challenge: CHALLENGE, verified }
    }

    #[test]
    fn relying_party_is_the_host_or_a_registrable_parent() {
        let ok = |o, r| relying_party(o, r).ok();
        assert_eq!(ok("https://login.example.com", None).as_deref(), Some("login.example.com"));
        assert_eq!(ok("https://login.example.com", Some("example.com")).as_deref(), Some("example.com"));
        assert_eq!(ok("http://localhost:8080", None).as_deref(), Some("localhost"));
        for (origin, rp) in [
            ("https://example.com", Some("login.example.com")),
            ("https://evilexample.com", Some("example.com")),
            ("https://example.com", Some("com")),
            ("https://alice.github.io", Some("github.io")),
            ("http://example.com", None),
            ("https://127.0.0.1", None),
            ("https://example.com", Some("")),
        ] {
            assert_eq!(ok(origin, rp), None, "{origin} {rp:?}");
        }
    }

    #[test]
    fn passkeys_register_sign_and_survive_reload() {
        use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
        use sha2::{Digest, Sha256};
        let raw = |s: &str| crate::passkey::unb64(s).unwrap();

        let mut v = vault();
        let p = personal(&v);
        let origin = "https://login.example.com";
        let made = v
            .create_passkey(&request(origin, "example.com", false), vec![7; 16], "me", PasskeyTarget::NewIn(&p), 2_000)
            .unwrap();
        let auth = raw(&made.authenticator_data);
        assert_eq!(auth[..32], Sha256::digest(b"example.com")[..]);
        assert_eq!(auth[32], 0b0100_1001);
        let object: ciborium::Value = ciborium::from_reader(raw(&made.attestation_object).as_slice()).unwrap();
        assert_eq!(object.as_map().unwrap()[2].1.as_bytes(), Some(&auth));

        let v = Vault::unlock(&v.export().unwrap(), PW).unwrap();
        let found = v.passkeys("example.com", &[]);
        assert_eq!(found.len(), 1);
        assert!(v.passkeys("example.com", &[vec![1]]).is_empty());
        assert!(v.passkeys("other.com", &[]).is_empty());

        let id = raw(&found[0].credential_id);
        let used = v.use_passkey(&request(origin, "example.com", true), &found[0].item, &id, 3_000).unwrap();
        let (auth, client) = (raw(&used.authenticator_data), raw(&used.client_data));
        assert_eq!(auth[32], 0b0000_1101);
        assert_eq!(auth[33..37], [0; 4]);
        let key = VerifyingKey::from_sec1_bytes(&raw(&made.public_key)[26..]).unwrap();
        let sig = Signature::from_der(&raw(&used.signature)).unwrap();
        key.verify(&[auth.as_slice(), &Sha256::digest(&client)].concat(), &sig).unwrap();
        assert!(String::from_utf8(client).unwrap().contains(r#""origin":"https://login.example.com""#));

        let evil = request("https://evil.test", "example.com", true);
        assert!(v.use_passkey(&evil, &found[0].item, &id, 3_000).is_err());
        assert!(v.use_passkey(&request("https://evil.test", "evil.test", true), &found[0].item, &id, 3_000).is_err());
    }

    #[test]
    fn a_removed_passkey_is_gone_and_a_trashed_one_unusable() {
        let mut v = vault();
        let p = personal(&v);
        let id = v.create_item(&p, &login("Ex", "me", "pw", "https://example.com"), 2_000).unwrap();
        let req = request("https://example.com", "example.com", false);
        for _ in 0..2 {
            v.create_passkey(&req, vec![1], "me", PasskeyTarget::Item(&id), 2_001).unwrap();
        }
        let cred = crate::passkey::unb64(&v.passkeys("example.com", &[])[0].credential_id).unwrap();
        v.remove_passkey(&id, &cred, 2_002).unwrap();
        assert_eq!(v.item(&id).unwrap().passkey_list.len(), 1);
        v.delete_item(&id, 2_003).unwrap();
        assert!(v.passkeys("example.com", &[]).is_empty());
    }

    fn github_passkey(v: &Vault) -> (Id, Vec<u8>) {
        let p = v.passkeys("github.com", &[]).remove(0);
        (p.item, crate::passkey::unb64(&p.credential_id).unwrap())
    }

    const EXPORT: &str = r#"{"encrypted":false,"folders":[{"id":"f1","name":"Work"}],"items":[
      {"id":"1","folderId":"f1","type":1,"name":"GitHub","notes":"hi","favorite":false,"reprompt":0,
       "fields":[{"name":"PIN","value":"1234","type":1,"linkedId":null}],
       "passwordHistory":[{"password":"older","lastUsedDate":"2026-01-01T00:00:00.000Z"}],
       "login":{"username":"octo","password":"pw","totp":"GEZDGNBVGY3TQOJQ",
        "uris":[{"match":null,"uri":"https://github.com"},{"match":5,"uri":"https://never.test"}],
        "fido2Credentials":[
         {"credentialId":"00112233-4455-6677-8899-aabbccddeeff","keyType":"public-key","keyAlgorithm":"ECDSA",
          "keyCurve":"P-256","keyValue":"KEY","rpId":"github.com","userHandle":"AQID","userName":"octo",
          "counter":"9","rpName":"GitHub","userDisplayName":null,"discoverable":"true","creationDate":"2026-01-01T00:00:00.000Z"},
         {"credentialId":"b64.AQI","keyType":"public-key","keyAlgorithm":"ECDSA","keyCurve":"P-256","keyValue":"bad","rpId":"x.test","counter":"0"}]}},
      {"id":"2","folderId":null,"type":3,"name":"Visa","notes":null,"card":{"cardholderName":"Me","expMonth":"4","number":"4111","code":null}},
      {"id":"3","folderId":null,"type":2,"name":"Note","notes":"text","secureNote":{"type":0}}]}"#;

    #[test]
    fn imports_a_bitwarden_export_once() {
        use p256::pkcs8::EncodePrivateKey;
        let key = p256::SecretKey::from_slice(&[7; 32]).unwrap().to_pkcs8_der().unwrap();
        let text = EXPORT.replace("KEY", &crate::passkey::b64(key.as_bytes()));
        let mut v = vault();
        let r = v.import(Format::Bitwarden, &text, ImportTarget::Folders, 2_000).unwrap();
        assert_eq!((r.added, r.duplicates, r.passkeys, r.skipped_passkeys, r.failed.len()), (3, 0, 1, 1, 0));
        assert_eq!(
            v.personas().iter().map(|p| (p.name.as_str(), p.item_count)).collect::<Vec<_>>(),
            [("Personal", 2), ("Work", 1)]
        );

        let v2 = Vault::unlock(&v.export().unwrap(), PW).unwrap();
        let hub = v2.item(&v2.items_for_url("https://github.com/login")[0].id).unwrap();
        assert_eq!((hub.password.as_str(), hub.password_history[0].value.as_str()), ("pw", "older"));
        assert_eq!(hub.notes, "hi\nPIN: 1234\nWebsite, not for autofill: https://never.test");
        assert!(hub.summary.has_totp);
        assert!(v2.items_for_url("https://never.test").is_empty());
        let visa = v2.items(None, false).into_iter().find(|i| i.title == "Visa").unwrap();
        assert_eq!(v2.item(&visa.id).unwrap().notes, "Cardholder name: Me\nExp month: 4\nNumber: 4111");

        // An imported counter must keep rising past what the site has seen.
        let pk = &v2.passkeys("github.com", &[])[0];
        let req = request("https://github.com", "github.com", false);
        let id = crate::passkey::unb64(&pk.credential_id).unwrap();
        assert_eq!(id[..2], [0x00, 0x11]);
        let auth = v2.use_passkey(&req, &pk.item, &id, 1_800_000_000_000).unwrap().authenticator_data;
        assert_eq!(crate::passkey::unb64(&auth).unwrap()[33..37], 1_800_000_000u32.to_be_bytes());

        let again = v.import(Format::Bitwarden, &text, ImportTarget::Folders, 3_000).unwrap();
        assert_eq!((again.added, again.duplicates), (0, 3));

        // A passkey added in Bitwarden after the first import still comes across.
        let (item, credential) = github_passkey(&v);
        v.remove_passkey(&item, &credential, 3_001).unwrap();
        let late = v.import(Format::Bitwarden, &text, ImportTarget::Folders, 3_002).unwrap();
        assert_eq!((late.added, late.duplicates, late.passkeys, late.skipped_passkeys), (0, 3, 1, 1));
        assert_eq!(v.passkeys("github.com", &[])[0].item, item);
        assert!(v.import(Format::Bitwarden, r#"{"encrypted":true}"#, ImportTarget::Folders, 3_000).is_err());
        assert!(v.import(Format::Bitwarden, "name,password", ImportTarget::Folders, 3_000).is_err());
    }

    #[test]
    fn a_full_vault_still_opens_deletes_and_changes_its_password() {
        let mut v = vault();
        let p = personal(&v);
        let notes = "n".repeat(64 * 1024);
        let filler: Vec<_> = (0..10).map(|_| format!(r#"{{"name":"f","notes":"{notes}"}}"#)).collect();
        let text = format!(r#"{{"items":[{}]}}"#, filler.join(","));
        let refused = (0..20).find_map(|n| {
            // A new title each time, so nothing counts as a duplicate.
            let text = text.replace(r#""name":"f""#, &format!(r#""name":"{n}""#));
            v.import(Format::Bitwarden, &text, ImportTarget::Persona(&p), 2_000 + n).err()
        });
        assert_eq!(refused, Some(FULL));
        let item = v.items(None, false)[0].id.clone();
        v.delete_item(&item, 3_000).unwrap();
        v.change_password(PW, "another long password", KdfParams::MINIMUM, 3_001).unwrap();
        let file = v.export().unwrap();
        assert!(file.len() < MAX_FILE_BYTES);
        assert!(Vault::unlock(&file, "another long password").unwrap().item(&item).unwrap().summary.deleted);
    }

    #[test]
    fn a_backup_restores_lost_items_even_across_password_changes() {
        let mut v = vault();
        let p = personal(&v);
        let old = v.export().unwrap();
        v.change_password(PW, "another long password", KdfParams::MINIMUM, 2_000).unwrap();
        v.create_item(&p, &login("Later", "me", "pw", "https://example.com"), 2_001).unwrap();
        let newer = v.export().unwrap();

        let mut back = Vault::unlock(&old, PW).unwrap();
        assert!(matches!(back.merge_backup(&newer, PW), Err(Error::WrongPassword)));
        assert_eq!(back.merge_backup(&newer, "another long password").unwrap(), 2);
        assert_eq!(back.items(None, false).len(), 1);
        let reloaded = Vault::unlock(&back.export().unwrap(), PW).unwrap();
        assert_eq!(reloaded.items(None, false).len(), 1);
        assert_eq!(back.merge_backup(&newer, "another long password").unwrap(), 0);
        assert!(back.merge_backup(&vault().export().unwrap(), PW).is_err());
        assert!(back.verify_password(PW).is_ok() && back.verify_password("nope").is_err());
    }
}
