use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{
    Key32, aead,
    kdf::{self, KdfParams},
};
use crate::identity::{Identity, IdentitySeeds, PublicIdentity};
use crate::log::{COMMIT_VERSION, CommitBody, Envelope, Log, Scope, SignedCommit};
use crate::model::{AccountOp, Change, Field, Id, Item, PersonaOp, State};
use crate::serde_util::{from_cbor, to_cbor};
use crate::{Error, Result, rand};

pub const FORMAT_VERSION: u32 = 1;
pub const MIN_PASSWORD_CHARS: usize = 12;
const AAD_ACCOUNT_KEY: &[u8] = b"kraken/v1/account-key";
const AAD_IDENTITY: &[u8] = b"kraken/v1/identity-seeds";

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
    commits: Vec<SignedCommit>,
}

#[derive(Debug, Clone, Default, Deserialize)]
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
    pub deleted: bool,
    pub updated_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ItemDetail {
    #[serde(flatten)]
    pub summary: ItemSummary,
    pub password: String,
    pub notes: String,
    pub totp: String,
    pub created_ms: u64,
    pub password_history: Vec<Change<String>>,
}

pub struct Vault {
    kdf: KdfParams,
    salt: [u8; 16],
    wrapped_account_key: Vec<u8>,
    wrapped_identity: Vec<u8>,
    account_key: Key32,
    identity: Identity,
    log: Log,
    state: State,
}

fn envelope_aad(scope: &Scope) -> Result<Vec<u8>> {
    let mut aad = b"kraken/v1/envelope/".to_vec();
    aad.extend(to_cbor(scope)?);
    Ok(aad)
}

fn check_text(s: &str, max: usize) -> Result<()> {
    if s.len() > max { Err(Error::InvalidInput("text too long")) } else { Ok(()) }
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
        let seed_bytes = Zeroizing::new(to_cbor(&seeds)?);
        let mut vault = Self {
            kdf: kdf_params,
            salt,
            wrapped_account_key: aead::seal(&master.encryption, AAD_ACCOUNT_KEY, account_key.as_ref())?,
            wrapped_identity: aead::seal(&account_key, AAD_IDENTITY, &seed_bytes)?,
            account_key,
            identity: Identity::from_seeds(seeds)?,
            log: Log::default(),
            state: State::default(),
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
        Self::finish(file, Zeroizing::new(key))
    }

    pub fn unlock_with_account_key(bytes: &[u8], account_key: &[u8]) -> Result<Self> {
        Self::finish(Self::parse(bytes)?, Zeroizing::new(account_key.to_vec()))
    }

    fn parse(bytes: &[u8]) -> Result<VaultFile> {
        let file: VaultFile = from_cbor(bytes)?;
        if file.format != FORMAT_VERSION {
            return Err(Error::UnsupportedFormat(file.format));
        }
        Ok(file)
    }

    fn finish(file: VaultFile, key: Zeroizing<Vec<u8>>) -> Result<Self> {
        let account_key = Key32::new(key.as_slice().try_into().map_err(|_| Error::Crypto)?);
        let seed_bytes = Zeroizing::new(aead::open(&account_key, AAD_IDENTITY, &file.wrapped_identity)?);
        let identity = Identity::from_seeds(from_cbor(&seed_bytes)?)?;
        // The cleartext public identity is only a cache; trust what the sealed seeds derive.
        if identity.public != file.identity {
            return Err(Error::Crypto);
        }
        let mut vault = Self {
            kdf: file.kdf,
            salt: file.salt.as_slice().try_into().map_err(|_| Error::Encoding)?,
            wrapped_account_key: file.wrapped_account_key,
            wrapped_identity: file.wrapped_identity,
            account_key,
            identity,
            log: Log::default(),
            state: State::default(),
        };
        vault.merge(file.commits)?;
        Ok(vault)
    }

    pub fn export(&self) -> Result<Vec<u8>> {
        to_cbor(&VaultFile {
            format: FORMAT_VERSION,
            kdf: self.kdf,
            salt: self.salt.to_vec(),
            wrapped_account_key: self.wrapped_account_key.clone(),
            identity: self.identity.public.clone(),
            wrapped_identity: self.wrapped_identity.clone(),
            commits: self.log.signed().cloned().collect(),
        })
    }

    pub fn change_password(&mut self, current: &str, new: &str, kdf_params: KdfParams) -> Result<()> {
        let old = kdf::derive(current, &self.salt, self.kdf)?;
        aead::open(&old.encryption, AAD_ACCOUNT_KEY, &self.wrapped_account_key).map_err(|_| Error::WrongPassword)?;
        if new.chars().count() < MIN_PASSWORD_CHARS {
            return Err(Error::InvalidInput("master password must be at least 12 characters"));
        }
        let salt = rand::bytes::<16>()?;
        let master = kdf::derive(new, &salt, kdf_params)?;
        self.wrapped_account_key = aead::seal(&master.encryption, AAD_ACCOUNT_KEY, self.account_key.as_ref())?;
        self.salt = salt;
        self.kdf = kdf_params;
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
            self.log = log;
            self.rebuild();
        }
        Ok(added)
    }

    fn rebuild(&mut self) {
        let mut state = State::default();
        for (_, _, body) in self.log.ordered() {
            apply(&mut state, &self.account_key, body);
        }
        self.state = state;
    }

    fn commit(&mut self, changes: Vec<(Scope, Vec<u8>)>, now_ms: u64) -> Result<()> {
        let mut envelopes = Vec::with_capacity(changes.len());
        for (scope, plaintext) in changes {
            let plaintext = Zeroizing::new(plaintext);
            let key = match &scope {
                Scope::Account => self.account_key.clone(),
                Scope::Persona(id) => self.state.personas.get(id).ok_or(Error::UnknownPersona)?.key.clone(),
            };
            let ciphertext = aead::seal(&key, &envelope_aad(&scope)?, &plaintext)?;
            envelopes.push(Envelope { scope, ciphertext });
        }
        let body = CommitBody {
            version: COMMIT_VERSION,
            author: self.identity.fingerprint(),
            parents: self.log.heads().into_iter().map(|h| serde_bytes::ByteBuf::from(h.to_vec())).collect(),
            lamport: self.log.next_lamport(),
            timestamp_ms: now_ms,
            envelopes,
        };
        let signed = SignedCommit::sign(&self.identity, &body)?;
        self.log.insert(signed, std::slice::from_ref(&self.identity.public))?;
        apply(&mut self.state, &self.account_key, &body);
        Ok(())
    }

    fn account_change(&mut self, op: AccountOp, now_ms: u64) -> Result<()> {
        let bytes = to_cbor(&vec![op])?;
        self.commit(vec![(Scope::Account, bytes)], now_ms)
    }

    fn persona_change(&mut self, persona: &Id, ops: Vec<PersonaOp>, now_ms: u64) -> Result<()> {
        if ops.is_empty() {
            return Ok(());
        }
        let bytes = to_cbor(&ops)?;
        self.commit(vec![(Scope::Persona(persona.clone()), bytes)], now_ms)
    }

    pub fn create_persona(&mut self, name: &str, now_ms: u64) -> Result<Id> {
        let name = name.trim();
        if name.is_empty() {
            return Err(Error::InvalidInput("persona name is empty"));
        }
        check_text(name, 100)?;
        let id = rand::id()?;
        let key = Zeroizing::new(rand::bytes::<32>()?);
        self.account_change(AccountOp::CreatePersona { id: id.clone(), name: name.into(), key: *key }, now_ms)?;
        Ok(id)
    }

    pub fn rename_persona(&mut self, id: &str, name: &str, now_ms: u64) -> Result<()> {
        if !self.state.personas.contains_key(id) {
            return Err(Error::UnknownPersona);
        }
        let name = name.trim();
        if name.is_empty() {
            return Err(Error::InvalidInput("persona name is empty"));
        }
        check_text(name, 100)?;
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
        let persona = item.persona.clone();
        self.persona_change(&persona, vec![PersonaOp::DeleteItem { item: id.into() }], now_ms)
    }

    pub fn restore_item(&mut self, id: &str, now_ms: u64) -> Result<()> {
        let item = self.state.items.get(id).ok_or(Error::UnknownItem)?;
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
        })
    }

    pub fn items_for_url(&self, url: &str) -> Vec<ItemSummary> {
        let Some(page) = host_of(url) else { return Vec::new() };
        self.items(None, false)
            .into_iter()
            .filter(|i| i.urls.iter().filter_map(|u| host_of(u)).any(|h| host_matches(&page, &h)))
            .collect()
    }
}

fn summary(i: &Item) -> ItemSummary {
    ItemSummary {
        id: i.id.clone(),
        persona: i.persona.clone(),
        title: i.get(Field::Title).into(),
        username: i.get(Field::Username).into(),
        urls: i.urls.value.clone(),
        deleted: i.deleted,
        updated_ms: i.updated_ms,
    }
}

// Envelopes that fail to decrypt or decode are skipped rather than aborting the
// replay, so every replica derives the same state from the same log.
fn apply(state: &mut State, account_key: &Key32, body: &CommitBody) {
    for env in &body.envelopes {
        let Ok(aad) = envelope_aad(&env.scope) else { continue };
        match &env.scope {
            Scope::Account => {
                let Ok(pt) = aead::open(account_key, &aad, &env.ciphertext) else { continue };
                let pt = Zeroizing::new(pt);
                let Ok(ops) = from_cbor::<Vec<AccountOp>>(&pt) else { continue };
                for op in ops {
                    state.apply_account(op, body.timestamp_ms);
                }
            }
            Scope::Persona(pid) => {
                let Some(key) = state.personas.get(pid).map(|p| p.key.clone()) else { continue };
                let Ok(pt) = aead::open(&key, &aad, &env.ciphertext) else { continue };
                let pt = Zeroizing::new(pt);
                let Ok(ops) = from_cbor::<Vec<PersonaOp>>(&pt) else { continue };
                for op in ops {
                    state.apply_persona(pid, op, body.timestamp_ms);
                }
            }
        }
    }
}

fn host_of(url: &str) -> Option<String> {
    let url = url.trim();
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if host_port.starts_with('[') {
        host_port.split_inclusive(']').next()?
    } else {
        host_port.split(':').next()?
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

// Exact host or a subdomain of the saved host. Lookalike domains never match.
fn host_matches(page: &str, saved: &str) -> bool {
    page == saved || page.strip_suffix(saved).is_some_and(|p| p.ends_with('.'))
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
        let id = v.create_item(&p, &login("A", "u", "one", "a.test"), 10).unwrap();
        v.update_item(&id, &ItemInput { password: Some("two".into()), ..Default::default() }, 20).unwrap();
        v.update_item(&id, &ItemInput { password: Some("three".into()), ..Default::default() }, 30).unwrap();
        let d = v.item(&id).unwrap();
        assert_eq!(d.password, "three");
        let hist: Vec<_> = d.password_history.iter().map(|c| c.value.as_str()).collect();
        assert_eq!(hist, ["one", "two"]);
        assert_eq!(d.summary.updated_ms, 30);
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
            v.change_password("wrong wrong wrong", "new master password", KdfParams::MINIMUM).err(),
            Some(Error::WrongPassword)
        );
        v.change_password(PW, "new master password", KdfParams::MINIMUM).unwrap();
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
}
