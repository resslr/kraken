use zeroize::Zeroizing;

use super::Imported;
use crate::{Error, Result};

#[derive(Clone, Copy, PartialEq)]
enum Column {
    Title,
    Url,
    Username,
    Email,
    Password,
    Notes,
    Totp,
    Folder,
    // Bookkeeping of the other manager.
    Ignored,
    // Kept in the notes under its own name.
    Other,
}

// Names used by 1Password, Bitwarden, Chrome, Firefox, Safari, KeePassXC, LastPass, Dashlane, NordPass and Proton Pass.
fn column(name: &str) -> Column {
    let key: String = name.chars().filter(|c| c.is_alphanumeric()).flat_map(char::to_lowercase).collect();
    match key.as_str() {
        "title" | "name" => Column::Title,
        "url" | "urls" | "uri" | "website" | "websites" | "loginuri" | "loginurl" | "additionalurls" => Column::Url,
        "username" | "loginusername" | "login" | "user" => Column::Username,
        "email" => Column::Email,
        "password" | "loginpassword" => Column::Password,
        "notes" | "note" | "extra" | "comments" => Column::Notes,
        "totp" | "logintotp" | "otpauth" | "otp" | "otpurl" | "otpsecret" | "onetimepassword" => Column::Totp,
        "folder" | "group" | "grouping" | "vault" => Column::Folder,
        "favorite"
        | "fav"
        | "archived"
        | "type"
        | "reprompt"
        | "icon"
        | "guid"
        | "formactionorigin"
        | "timecreated"
        | "timelastused"
        | "timepasswordchanged"
        | "createtime"
        | "modifytime"
        | "lastmodified"
        | "created" => Column::Ignored,
        _ => Column::Other,
    }
}

// RFC 4180. Lenient about line endings, strict about quotes: a guess here could cut a password short.
fn rows(text: &str) -> Result<Vec<Vec<String>>> {
    const QUOTES: Error = Error::InvalidInput("the quotes in this CSV file do not match up");
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut rest = text.strip_prefix('\u{feff}').unwrap_or(text);
    while !rest.is_empty() {
        let cell;
        if let Some(quoted) = rest.strip_prefix('"') {
            let mut end = 0;
            loop {
                end += quoted[end..].find('"').ok_or(QUOTES)?;
                if !quoted[end + 1..].starts_with('"') {
                    break;
                }
                end += 2;
            }
            // Sized up front, so no partial copy of a password is freed unwiped.
            let mut text = String::with_capacity(end);
            for (i, piece) in quoted[..end].split("\"\"").enumerate() {
                if i > 0 {
                    text.push('"');
                }
                text.push_str(piece);
            }
            cell = text;
            rest = &quoted[end + 1..];
            if !rest.is_empty() && !rest.starts_with([',', '\r', '\n']) {
                return Err(QUOTES);
            }
        } else {
            let end = rest.find([',', '\r', '\n']).unwrap_or(rest.len());
            cell = rest[..end].to_string();
            rest = &rest[end..];
        }
        row.push(cell);
        if let Some(next) = rest.strip_prefix(',') {
            rest = next;
            if rest.is_empty() {
                row.push(String::new());
            }
            // A comma before a line break leaves one last empty cell, read on the next pass.
            continue;
        }
        rest = rest.strip_prefix("\r\n").or_else(|| rest.strip_prefix(['\r', '\n'])).unwrap_or(rest);
        rows.push(std::mem::take(&mut row));
    }
    if !row.is_empty() {
        rows.push(row);
    }
    Ok(rows)
}

// Bitwarden joins several addresses with commas, which may also occur inside one.
fn urls(cell: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in cell.lines() {
        let mut fresh = true;
        for piece in line.split(',') {
            match out.last_mut() {
                Some(last) if !fresh && !piece.contains("://") => {
                    last.push(',');
                    last.push_str(piece);
                }
                _ => out.push(piece.trim().to_string()),
            }
            fresh = false;
        }
    }
    // LastPass marks secure notes with this address.
    out.retain(|u| !u.is_empty() && u != "http://sn");
    out
}

fn host(address: &str) -> Option<String> {
    let host = url::Url::parse(address).ok()?.host_str()?.to_string();
    Some(host.strip_prefix("www.").map(String::from).unwrap_or(host))
}

/// Reads a CSV export whose first row names its columns.
pub(super) fn read(text: &str) -> Result<Vec<Imported>> {
    let mut rows = rows(text)?.into_iter().filter(|r| r.iter().any(|c| !c.trim().is_empty()));
    let header = rows.next().unwrap_or_default();
    let columns: Vec<Column> = header.iter().map(|h| column(h)).collect();
    let has = |c: Column| columns.contains(&c);
    if !has(Column::Password) || !(has(Column::Title) || has(Column::Url) || has(Column::Username)) {
        return Err(Error::InvalidInput(
            "the first row of this CSV file must name its columns, such as url and password",
        ));
    }
    rows.map(|row| {
        // Stray cells mean a value was split somewhere, so the passwords in this file cannot be trusted.
        if row.len() < columns.len() || row[columns.len()..].iter().any(|c| !c.is_empty()) {
            return Err(Error::InvalidInput("a row in this CSV file does not match its header; nothing was imported"));
        }
        let mut out = Imported::default();
        let mut notes = Zeroizing::new(Vec::new());
        let (mut email, mut addresses) = (String::new(), Vec::new());
        let input = &mut out.input;
        for ((name, column), cell) in header.iter().zip(&columns).zip(row) {
            if cell.is_empty() || *column == Column::Ignored {
                continue;
            }
            let slot = match column {
                Column::Url => {
                    addresses.extend(urls(&cell));
                    continue;
                }
                Column::Notes => {
                    notes.push(cell);
                    continue;
                }
                Column::Email if email.is_empty() => {
                    email = cell;
                    continue;
                }
                Column::Title => &mut input.title,
                Column::Username => &mut input.username,
                Column::Password => &mut input.password,
                Column::Totp => &mut input.totp,
                Column::Folder => &mut out.folder,
                _ => &mut None,
            };
            if slot.is_none() && !matches!(column, Column::Other | Column::Email) {
                *slot = Some(cell);
            } else {
                notes.push(format!("{}: {cell}", name.trim()));
            }
        }
        if !email.is_empty() {
            if input.username.is_none() {
                input.username = Some(email);
            } else if input.username.as_ref() != Some(&email) {
                notes.push(format!("Email: {email}"));
            }
        }
        if input.title.is_none() {
            input.title = addresses.first().and_then(|u| host(u));
        }
        input.urls = Some(addresses);
        input.notes = Some(notes.join("\n"));
        Ok(out)
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::ItemInput;

    fn one(text: &str) -> ItemInput {
        let mut all = read(text).unwrap();
        assert_eq!(all.len(), 1);
        std::mem::take(&mut all[0].input)
    }

    #[test]
    fn keeps_every_character_of_a_quoted_password() {
        let i = one("\u{feff}Title,Password,Notes\r\n\"a \"\"b\"\", c\",\" p,\"\"w\"\"\r\n\",\r\n\r\n");
        assert_eq!(i.title.as_deref(), Some("a \"b\", c"));
        assert_eq!(i.password.as_deref(), Some(" p,\"w\"\r\n"));
        assert_eq!(rows("a,b,\nc").unwrap(), [vec!["a", "b", ""], vec!["c"]]);
        assert_eq!(rows("a,").unwrap(), [["a", ""]]);
    }

    #[test]
    fn refuses_files_it_could_misread() {
        for bad in [
            "",
            "https://a.test,me,pw\n",
            "title,username\nA,me\n",
            "title,password\nA,\"pw\n",
            "title,password\nA,\"pw\"x\n",
            "title,password\nA,p,w\n",
            "title,password,notes\nA,pw\n",
        ] {
            assert!(read(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn reads_the_layouts_of_other_managers() {
        let i = one("name,url,username,password,note\nEx,https://ex.test/,me,pw,hi\n");
        assert_eq!(
            (i.username.as_deref(), i.password.as_deref(), i.notes.as_deref()),
            (Some("me"), Some("pw"), Some("hi"))
        );

        let i = one("\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\"\n\
                     \"https://www.ex.test\",\"me\",\"pw\",,\"https://ex.test\",\"{1}\",\"17\"\n");
        assert_eq!((i.title.as_deref(), i.notes.as_deref()), (Some("ex.test"), Some("")));

        let i = one("Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n\
                     Ex,https://ex.test,me,pw,otpauth://totp/x?secret=GEZDGNBV,false,false,work,hi\n");
        assert_eq!(i.totp.as_deref(), Some("otpauth://totp/x?secret=GEZDGNBV"));
        assert_eq!(i.notes.as_deref(), Some("Tags: work\nhi"));

        let text = "type,name,url,email,username,password,note,totp,vault\n\
                    login,Ex,\"https://ex.test/a,b,https://two.test\",me@ex.test,,pw,,,Work\n\
                    login,Ex,http://sn,me@ex.test,me,pw,,,Work\n";
        let all = read(text).unwrap();
        assert_eq!(all[0].input.username.as_deref(), Some("me@ex.test"));
        assert_eq!(all[0].input.urls.as_deref().unwrap(), ["https://ex.test/a,b", "https://two.test"]);
        assert_eq!(all[0].folder.as_deref(), Some("Work"));
        assert_eq!(all[1].input.notes.as_deref(), Some("Email: me@ex.test"));
        assert!(all[1].input.urls.as_deref().unwrap().is_empty());
    }
}
