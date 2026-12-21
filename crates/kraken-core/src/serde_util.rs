use crate::{Error, Result};
use serde::{Serialize, de::DeserializeOwned};

pub(crate) fn to_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).map_err(|_| Error::Encoding)?;
    Ok(out)
}

pub(crate) fn from_cbor<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    ciborium::from_reader(bytes).map_err(|_| Error::Encoding)
}

pub(crate) mod key32 {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};
    use zeroize::Zeroizing;

    use crate::crypto::Key32;

    pub fn serialize<S: Serializer>(v: &Key32, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v.as_ref())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Key32, D::Error> {
        let v = Zeroizing::new(serde_bytes::ByteBuf::deserialize(d)?.into_vec());
        let key: [u8; 32] = v.as_slice().try_into().map_err(|_| D::Error::invalid_length(v.len(), &"32 bytes"))?;
        Ok(Key32::new(key))
    }
}

pub(crate) mod bytes32 {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let v: serde_bytes::ByteBuf = Deserialize::deserialize(d)?;
        v.as_slice().try_into().map_err(|_| D::Error::invalid_length(v.len(), &"32 bytes"))
    }
}
