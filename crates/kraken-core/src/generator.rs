use crate::{Error, Result, rand};

const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS: &[u8] = b"23456789";
const SYMBOLS: &[u8] = b"!@#$%^&*-_=+?";

#[derive(Debug, Clone, Copy)]
pub struct PasswordRules {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Default for PasswordRules {
    fn default() -> Self {
        Self { length: 24, lowercase: true, uppercase: true, digits: true, symbols: true }
    }
}

fn uniform_index(n: usize) -> Result<usize> {
    let limit = 256 - (256 % n);
    loop {
        let [b] = rand::bytes::<1>()?;
        if (b as usize) < limit {
            return Ok(b as usize % n);
        }
    }
}

pub fn generate(rules: PasswordRules) -> Result<String> {
    if !(8..=128).contains(&rules.length) {
        return Err(Error::InvalidInput("length must be 8..=128"));
    }
    let classes: Vec<&[u8]> = [
        (rules.lowercase, LOWER),
        (rules.uppercase, UPPER),
        (rules.digits, DIGITS),
        (rules.symbols, SYMBOLS),
    ]
    .into_iter()
    .filter_map(|(on, set)| on.then_some(set))
    .collect();
    if classes.is_empty() {
        return Err(Error::InvalidInput("select at least one character class"));
    }
    let alphabet: Vec<u8> = classes.concat();
    // Rejection sampling keeps the output uniform over all passwords that contain every class.
    loop {
        let pw = (0..rules.length)
            .map(|_| uniform_index(alphabet.len()).map(|i| alphabet[i]))
            .collect::<Result<Vec<u8>>>()?;
        if classes.iter().all(|set| pw.iter().any(|c| set.contains(c))) {
            return Ok(String::from_utf8(pw).expect("alphabet is ASCII"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn respects_rules() {
        let pw = generate(PasswordRules { length: 40, symbols: false, ..Default::default() }).unwrap();
        assert_eq!(pw.len(), 40);
        assert!(pw.bytes().all(|c| c.is_ascii_alphanumeric()));
        assert!(pw.bytes().any(|c| c.is_ascii_digit()));
        assert!(generate(PasswordRules { length: 4, ..Default::default() }).is_err());
        let none = PasswordRules { lowercase: false, uppercase: false, digits: false, symbols: false, length: 12 };
        assert!(generate(none).is_err());
    }
}
