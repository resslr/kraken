use hmac::{Hmac, KeyInit, Mac};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::{Error, Result};

const STEAM: &[u8] = b"23456789BCDFGHJKMNPQRTVWXY";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

struct Totp {
    secret: Zeroizing<Vec<u8>>,
    algorithm: Algorithm,
    digits: u32,
    period: u64,
    steam: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Code {
    pub code: String,
    pub period: u64,
    pub expires_ms: u64,
}

fn secret(text: &str) -> Result<Zeroizing<Vec<u8>>> {
    let clean: Zeroizing<String> = Zeroizing::new(
        text.chars().filter(|c| !c.is_whitespace() && !matches!(c, '-' | '=')).collect::<String>().to_uppercase(),
    );
    let bytes = data_encoding::BASE32_NOPAD
        .decode(clean.as_bytes())
        .map_err(|_| Error::InvalidInput("not a valid two-factor secret"))?;
    if bytes.is_empty() {
        return Err(Error::InvalidInput("the two-factor secret is empty"));
    }
    Ok(Zeroizing::new(bytes))
}

fn parse(text: &str) -> Result<Totp> {
    let text = text.trim();
    let plain = |secret| Totp { secret, algorithm: Algorithm::Sha1, digits: 6, period: 30, steam: false };
    let lower = text.to_ascii_lowercase();
    if lower.starts_with("steam://") {
        return Ok(Totp { digits: 5, steam: true, ..plain(secret(&text[8..])?) });
    }
    if !lower.starts_with("otpauth://") {
        return Ok(plain(secret(text)?));
    }
    let uri = url::Url::parse(text).map_err(|_| Error::InvalidInput("not a valid otpauth address"))?;
    if uri.host_str().is_none_or(|h| !h.eq_ignore_ascii_case("totp")) {
        return Err(Error::InvalidInput("only time-based codes are supported"));
    }
    let get = |name: &str| uri.query_pairs().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v);
    let number = |name: &str, default: u64| get(name).map_or(Some(default), |v| v.parse().ok());
    let mut t = plain(secret(&get("secret").ok_or(Error::InvalidInput("the code has no secret"))?)?);
    t.algorithm = match get("algorithm").map(|a| a.to_ascii_uppercase()).as_deref() {
        None | Some("SHA1") => Algorithm::Sha1,
        Some("SHA256") => Algorithm::Sha256,
        Some("SHA512") => Algorithm::Sha512,
        Some(_) => return Err(Error::InvalidInput("unsupported two-factor algorithm")),
    };
    t.digits = match number("digits", 6) {
        Some(d @ 6..=8) => d as u32,
        _ => return Err(Error::InvalidInput("unsupported number of digits")),
    };
    t.period = match number("period", 30) {
        Some(p @ 1..=3600) => p,
        _ => return Err(Error::InvalidInput("unsupported code period")),
    };
    Ok(t)
}

fn hmac(t: &Totp, counter: u64) -> Vec<u8> {
    fn run<M: Mac + KeyInit>(key: &[u8], msg: &[u8]) -> Vec<u8> {
        let mut mac = <M as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
        mac.update(msg);
        mac.finalize().into_bytes().to_vec()
    }
    let msg = counter.to_be_bytes();
    match t.algorithm {
        Algorithm::Sha1 => run::<Hmac<sha1::Sha1>>(&t.secret, &msg),
        Algorithm::Sha256 => run::<Hmac<sha2::Sha256>>(&t.secret, &msg),
        Algorithm::Sha512 => run::<Hmac<sha2::Sha512>>(&t.secret, &msg),
    }
}

/// Accepts a base32 secret, an `otpauth://totp` address or a `steam://` secret.
pub fn code(text: &str, now_ms: u64) -> Result<Code> {
    let t = parse(text)?;
    let step = now_ms / 1000 / t.period;
    let mac = hmac(&t, step);
    let at = usize::from(mac[mac.len() - 1] & 15);
    let mut n = u32::from_be_bytes([mac[at], mac[at + 1], mac[at + 2], mac[at + 3]]) & 0x7fff_ffff;
    let code = if t.steam {
        (0..t.digits)
            .map(|_| {
                let c = STEAM[n as usize % STEAM.len()];
                n /= STEAM.len() as u32;
                char::from(c)
            })
            .collect()
    } else {
        format!("{:0width$}", n % 10u32.pow(t.digits), width = t.digits as usize)
    };
    Ok(Code { code, period: t.period, expires_ms: (step + 1) * t.period * 1000 })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uri(secret: &str, algorithm: &str) -> String {
        let s = data_encoding::BASE32_NOPAD.encode(secret.as_bytes());
        format!("otpauth://totp/Test:me?secret={s}&algorithm={algorithm}&digits=8")
    }

    // RFC 6238, appendix B.
    #[test]
    fn matches_the_rfc_vectors() {
        let s1 = uri("12345678901234567890", "SHA1");
        let s256 = uri("12345678901234567890123456789012", "SHA256");
        let s512 = uri("1234567890123456789012345678901234567890123456789012345678901234", "SHA512");
        for (t, a, b, c) in [
            (59, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ] {
            assert_eq!(code(&s1, t * 1000).unwrap().code, a);
            assert_eq!(code(&s256, t * 1000).unwrap().code, b);
            assert_eq!(code(&s512, t * 1000).unwrap().code, c);
        }
    }

    #[test]
    fn accepts_loose_secrets_and_rejects_bad_ones() {
        let c = code("gezd gnbv-gy3t qojq GEZDGNBVGY3TQOJQ", 59_000).unwrap();
        assert_eq!((c.code.as_str(), c.period, c.expires_ms), ("287082", 30, 60_000));
        assert_eq!(code("steam://GEZDGNBVGY3TQOJQ", 0).unwrap().code.len(), 5);
        for bad in [
            "",
            "not base32!",
            "otpauth://hotp/x?secret=GEZDGNBV",
            "otpauth://totp/x",
            "otpauth://totp/x?secret=GEZDGNBV&digits=20",
            "otpauth://totp/x?secret=GEZDGNBV&period=0",
            "otpauth://totp/x?secret=GEZDGNBV&algorithm=MD5",
        ] {
            assert!(code(bad, 0).is_err(), "{bad}");
        }
    }
}
