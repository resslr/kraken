use miniz_oxide::inflate::decompress_slice_iter_to_slice;
use zeroize::Zeroizing;

use crate::{Error, Result};

const BROKEN: Error = Error::InvalidInput("this is not a 1Password .1pux export");
const END: &[u8] = b"PK\x05\x06";
const END_LEN: usize = 22;
const CENTRAL: &[u8] = b"PK\x01\x02";
const CENTRAL_LEN: usize = 46;
const LOCAL: &[u8] = b"PK\x03\x04";
const LOCAL_LEN: usize = 30;

fn number(b: &[u8], at: usize, len: usize) -> usize {
    b[at..at + len].iter().rev().fold(0, |n, b| n << 8 | usize::from(*b))
}

fn part(b: &[u8], at: usize, len: usize) -> Result<&[u8]> {
    at.checked_add(len).and_then(|end| b.get(at..end)).ok_or(BROKEN)
}

fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0, |crc, b| {
        (0..8).fold(crc ^ u32::from(*b), |c, _| if c & 1 == 1 { c >> 1 ^ 0xedb8_8320 } else { c >> 1 })
    })
}

/// Reads one file from a zip archive. Sizes come from the archive, so each is checked before use,
/// and the output buffer is allocated once: the file can neither expand past `max` nor leave copies.
pub(super) fn entry(zip: &[u8], name: &str, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    let last = zip.len().checked_sub(END_LEN).ok_or(BROKEN)?;
    // Only a comment of up to 64 KiB can follow the end record.
    let end = (last.saturating_sub(0xffff)..=last)
        .rev()
        .find(|&i| zip[i..].starts_with(END) && i + END_LEN + number(zip, i + 20, 2) == zip.len())
        .ok_or(BROKEN)?;
    let mut at = number(zip, end + 16, 4);
    for _ in 0..number(zip, end + 10, 2) {
        let head = part(zip, at, CENTRAL_LEN)?;
        if !head.starts_with(CENTRAL) {
            return Err(BROKEN);
        }
        let name_len = number(head, 28, 2);
        if part(zip, at + CENTRAL_LEN, name_len)? != name.as_bytes() {
            at += CENTRAL_LEN + name_len + number(head, 30, 2) + number(head, 32, 2);
            continue;
        }
        let (flags, method) = (number(head, 8, 2), number(head, 10, 2));
        let (packed, size, start) = (number(head, 20, 4), number(head, 24, 4), number(head, 42, 4));
        if flags & 1 != 0 {
            return Err(Error::InvalidInput("this export is encrypted"));
        }
        if size > max {
            return Err(Error::InvalidInput("the export is too large"));
        }
        let local = part(zip, start, LOCAL_LEN)?;
        if !local.starts_with(LOCAL) {
            return Err(BROKEN);
        }
        let data = part(zip, start + LOCAL_LEN + number(local, 26, 2) + number(local, 28, 2), packed)?;
        let mut out = Zeroizing::new(vec![0; size]);
        let written = match method {
            0 if packed == size => {
                out.copy_from_slice(data);
                size
            }
            8 => decompress_slice_iter_to_slice(&mut out, std::iter::once(data), false, true).map_err(|_| BROKEN)?,
            _ => return Err(BROKEN),
        };
        if written != size || crc32(&out) as usize != number(head, 16, 4) {
            return Err(Error::InvalidInput("this export file is damaged; export it again"));
        }
        return Ok(out);
    }
    Err(BROKEN)
}

#[cfg(test)]
mod tests {
    use super::*;

    // "hello hello hello hello\n", deflated.
    const PACKED: &[u8] = &[0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8, 0x40, 0x27, 0xb9, 0x00];
    const TEXT: &[u8] = b"hello hello hello hello\n";

    fn archive(files: &[(&str, u16, &[u8], &[u8])]) -> Vec<u8> {
        let (mut out, mut central) = (Vec::new(), Vec::new());
        for (name, method, text, data) in files {
            let start = out.len() as u32;
            let mut common = vec![20, 0, 0, 0];
            common.extend(method.to_le_bytes());
            common.extend([0; 4]);
            common.extend(crc32(text).to_le_bytes());
            common.extend((data.len() as u32).to_le_bytes());
            common.extend((text.len() as u32).to_le_bytes());
            common.extend((name.len() as u16).to_le_bytes());
            common.extend([0; 2]);
            out.extend([LOCAL, &common, name.as_bytes(), data].concat());
            central.extend([CENTRAL, &[20, 0], &common, &[0; 10], &start.to_le_bytes(), name.as_bytes()].concat());
        }
        let start = out.len() as u32;
        let count = (files.len() as u16).to_le_bytes();
        out.extend(&central);
        out.extend(
            [END, &[0; 4], &count, &count, &(central.len() as u32).to_le_bytes(), &start.to_le_bytes()].concat(),
        );
        out.extend([0; 2]);
        out
    }

    #[test]
    fn reads_stored_and_deflated_files() {
        let zip = archive(&[("a", 0, b"hi", b"hi"), ("b", 8, TEXT, PACKED)]);
        assert_eq!(*entry(&zip, "a", 100).unwrap(), b"hi");
        assert_eq!(*entry(&zip, "b", 100).unwrap(), TEXT);
        assert!(entry(&zip, "c", 100).is_err());
        assert!(entry(&zip, "b", TEXT.len() - 1).is_err());
    }

    #[test]
    fn a_file_larger_than_it_claims_is_refused() {
        assert!(entry(&archive(&[("b", 8, &TEXT[..5], PACKED)]), "b", 100).is_err());
        assert!(entry(&archive(&[("b", 8, &[b'x'; 50], PACKED)]), "b", 100).is_err());
        assert!(entry(&archive(&[("b", 0, &[b'x'; 50], b"hi")]), "b", 100).is_err());
    }

    #[test]
    fn a_changed_byte_is_noticed() {
        let mut wrong = TEXT.to_vec();
        wrong[0] = b'j';
        assert!(entry(&archive(&[("b", 8, &wrong, PACKED)]), "b", 100).is_err());
        assert!(entry(&archive(&[("b", 0, &wrong, TEXT)]), "b", 100).is_err());
    }

    #[test]
    fn damaged_archives_fail_without_panicking() {
        let zip = archive(&[("a", 0, b"hi", b"hi"), ("b", 8, TEXT, PACKED)]);
        for cut in 0..zip.len() {
            let _ = entry(&zip[..cut], "b", 100);
            let _ = entry(&zip[cut..], "b", 100);
        }
        for at in 0..zip.len() {
            for value in [0x00, 0x7f, 0xff] {
                let mut bad = zip.clone();
                bad[at] = value;
                let _ = entry(&bad, "b", 100);
            }
        }
    }
}
