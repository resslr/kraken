use data_encoding::BASE64URL_NOPAD;
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use p256::pkcs8::DecodePrivateKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::Key32;
use crate::{Error, Result, rand};

const USER_PRESENT: u8 = 1;
const USER_VERIFIED: u8 = 1 << 2;
const BACKUP_ELIGIBLE: u8 = 1 << 3;
const HAS_CREDENTIAL: u8 = 1 << 6;
const SPKI_P256: &[u8] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

// No Debug: holds a private key.
#[derive(Clone, Serialize, Deserialize)]
pub struct Passkey {
    #[serde(with = "serde_bytes")]
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    #[serde(with = "serde_bytes")]
    pub user_id: Vec<u8>,
    pub user_name: String,
    #[serde(with = "crate::serde_util::key32")]
    key: Key32,
    // Zero for passkeys made here. Imported ones may carry a count the site has seen.
    counter: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct Registration {
    pub credential_id: String,
    pub client_data: String,
    pub authenticator_data: String,
    pub attestation_object: String,
    pub public_key: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Assertion {
    pub credential_id: String,
    pub client_data: String,
    pub authenticator_data: String,
    pub signature: String,
    pub user_id: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ClientData<'a> {
    r#type: &'a str,
    challenge: &'a str,
    origin: &'a str,
    cross_origin: bool,
}

pub fn b64(bytes: &[u8]) -> String {
    BASE64URL_NOPAD.encode(bytes)
}

pub fn unb64(text: &str) -> Result<Vec<u8>> {
    BASE64URL_NOPAD.decode(text.trim_end_matches('=').as_bytes()).map_err(|_| Error::Encoding)
}

fn client_data(kind: &str, challenge: &str, origin: &str) -> Result<Vec<u8>> {
    unb64(challenge)?;
    let data = ClientData { r#type: kind, challenge, origin, cross_origin: false };
    serde_json::to_vec(&data).map_err(|_| Error::Encoding)
}

impl Passkey {
    pub fn generate(rp_id: &str, user_id: Vec<u8>, user_name: &str) -> Result<Self> {
        if user_id.is_empty() || user_id.len() > 64 {
            return Err(Error::InvalidInput("the site sent an invalid user handle"));
        }
        let key = loop {
            let key = Key32::new(rand::bytes()?);
            if SigningKey::from_slice(key.as_ref()).is_ok() {
                break key;
            }
        };
        Ok(Self {
            credential_id: rand::bytes::<32>()?.to_vec(),
            rp_id: rp_id.into(),
            user_id,
            user_name: user_name.into(),
            key,
            counter: 0,
        })
    }

    pub fn import(
        credential_id: Vec<u8>,
        rp_id: &str,
        user_id: Vec<u8>,
        user_name: &str,
        pkcs8: &[u8],
        counter: u32,
    ) -> Result<Self> {
        // The limits WebAuthn sets, and the ones used for passkeys made here.
        let fits = (1..=1023).contains(&credential_id.len())
            && user_id.len() <= 64
            && rp_id.len() <= 253
            && user_name.len() <= 1024;
        if !fits {
            return Err(Error::InvalidInput("passkey fields are too long"));
        }
        let secret = p256::SecretKey::from_pkcs8_der(pkcs8).map_err(|_| Error::Crypto)?;
        let bytes = Zeroizing::new(<[u8; 32]>::from(secret.to_bytes()));
        Ok(Self {
            credential_id,
            rp_id: rp_id.into(),
            user_id,
            user_name: user_name.into(),
            key: Key32::new(*bytes),
            counter,
        })
    }

    fn signer(&self) -> Result<SigningKey> {
        SigningKey::from_slice(self.key.as_ref()).map_err(|_| Error::Crypto)
    }

    fn header(&self, flags: u8, now_ms: u64) -> Vec<u8> {
        // Clock seconds keep an imported count rising on every device without a shared counter.
        let count = match self.counter {
            0 => 0,
            seen => seen.saturating_add(1).max(u32::try_from(now_ms / 1000).unwrap_or(u32::MAX)),
        };
        let mut out = Sha256::digest(self.rp_id.as_bytes()).to_vec();
        out.push(flags);
        out.extend(count.to_be_bytes());
        out
    }

    pub fn register(&self, origin: &str, challenge: &str, verified: bool) -> Result<Registration> {
        let point = self.signer()?.verifying_key().to_sec1_point(false);
        let point = point.as_bytes();
        let mut auth = self.header(flags(verified) | HAS_CREDENTIAL, 0);
        auth.extend([0; 16]);
        auth.extend((self.credential_id.len() as u16).to_be_bytes());
        auth.extend(&self.credential_id);
        // COSE key: {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
        auth.extend([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
        auth.extend(&point[1..33]);
        auth.extend([0x22, 0x58, 0x20]);
        auth.extend(&point[33..]);

        let mut object = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x59".to_vec();
        object.extend((auth.len() as u16).to_be_bytes());
        object.extend(&auth);
        Ok(Registration {
            credential_id: b64(&self.credential_id),
            client_data: b64(&client_data("webauthn.create", challenge, origin)?),
            authenticator_data: b64(&auth),
            attestation_object: b64(&object),
            public_key: b64(&[SPKI_P256, point].concat()),
        })
    }

    pub fn sign(&self, origin: &str, challenge: &str, verified: bool, now_ms: u64) -> Result<Assertion> {
        let client = client_data("webauthn.get", challenge, origin)?;
        let auth = self.header(flags(verified), now_ms);
        let signature: Signature = self.signer()?.sign(&[auth.as_slice(), &Sha256::digest(&client)].concat());
        Ok(Assertion {
            credential_id: b64(&self.credential_id),
            client_data: b64(&client),
            authenticator_data: b64(&auth),
            signature: b64(signature.to_der().as_bytes()),
            user_id: b64(&self.user_id),
        })
    }
}

fn flags(verified: bool) -> u8 {
    USER_PRESENT | BACKUP_ELIGIBLE | if verified { USER_VERIFIED } else { 0 }
}
