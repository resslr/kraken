use serde::Deserialize;
use serde_json::Value;
use zeroize::Zeroizing;

use super::Imported;
use crate::vault::ItemInput;
use crate::{Error, Result};

#[derive(Deserialize)]
struct Export {
    accounts: Vec<Account>,
}

#[derive(Deserialize)]
struct Account {
    #[serde(default)]
    vaults: Vec<Vault>,
}

#[derive(Deserialize)]
struct Vault {
    #[serde(default)]
    attrs: Attrs,
    #[serde(default)]
    items: Vec<Item>,
}

#[derive(Default, Deserialize)]
struct Attrs {
    name: Option<String>,
}

#[derive(Deserialize)]
struct Item {
    #[serde(default)]
    overview: Overview,
    #[serde(default)]
    details: Details,
}

#[derive(Default, Deserialize)]
struct Overview {
    title: Option<String>,
    url: Option<String>,
    urls: Option<Vec<Address>>,
    tags: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct Address {
    url: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Details {
    login_fields: Option<Vec<LoginField>>,
    notes_plain: Option<String>,
    // Where items of the Password type keep it.
    password: Option<String>,
    sections: Option<Vec<Section>>,
    password_history: Option<Vec<Old>>,
    document_attributes: Option<Document>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoginField {
    value: Option<String>,
    name: Option<String>,
    field_type: Option<String>,
    designation: Option<String>,
}

#[derive(Deserialize)]
struct Section {
    title: Option<String>,
    fields: Option<Vec<Field>>,
}

#[derive(Deserialize)]
struct Field {
    title: Option<String>,
    value: Option<Value>,
}

#[derive(Deserialize)]
struct Old {
    value: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Document {
    file_name: Option<String>,
}

fn attachment(name: &str) -> String {
    format!("Attachment, not imported: {name}")
}

// Days since 1970 to a calendar date (Hinnant's civil_from_days).
fn date(unix: i64) -> String {
    let z = unix.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{:02}", doy - (153 * mp + 2) / 5 + 1)
}

// The kinds of value are not all documented, so unknown ones are written out rather than dropped.
fn text(kind: &str, value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Number(n) => match (kind, n.as_i64()) {
            // The bound keeps the date within four-digit years.
            ("date", Some(t)) if t.abs() < 200_000_000_000 => date(t),
            ("monthYear", Some(m)) if m > 0 => format!("{:04}-{:02}", m / 100, m % 100),
            _ => n.to_string(),
        },
        Value::Bool(b) => b.to_string(),
        Value::Array(list) => join(list.iter().map(|v| text("", v))),
        Value::Object(map) => join(map.iter().map(|(k, v)| text(k, v))),
    }
}

// Some values, such as SSH keys, repeat parts of themselves.
fn join(parts: impl Iterator<Item = String>) -> String {
    let mut out: Vec<String> = Vec::new();
    for p in parts {
        if !p.is_empty() && !out.contains(&p) {
            out.push(p);
        }
    }
    out.join(", ")
}

/// Reads the `export.data` file of a 1Password .1pux export.
pub(super) fn read(json: &str) -> Result<Vec<Imported>> {
    let export: Export =
        serde_json::from_str(json).map_err(|_| Error::InvalidInput("this is not a 1Password .1pux export"))?;
    let vaults = export.accounts.into_iter().flat_map(|a| a.vaults);
    Ok(vaults.flat_map(|v| v.items.into_iter().map(move |i| convert(i, v.attrs.name.clone()))).collect())
}

fn convert(item: Item, folder: Option<String>) -> Imported {
    let Item { overview, details } = item;
    let mut input = ItemInput { title: overview.title, ..Default::default() };
    let mut notes = Zeroizing::new(Vec::from_iter(details.notes_plain.filter(|n| !n.is_empty())));

    for f in details.login_fields.into_iter().flatten() {
        let Some(value) = f.value.filter(|v| !v.is_empty()) else { continue };
        let slot = match f.designation.as_deref() {
            Some("username") => &mut input.username,
            Some("password") => &mut input.password,
            _ => &mut None,
        };
        // Saved web forms also hold their checkboxes and buttons.
        if matches!(f.field_type.as_deref(), Some("C" | "B" | "I" | "S" | "R")) {
            continue;
        }
        if slot.is_none() && matches!(f.designation.as_deref(), Some("username" | "password")) {
            *slot = Some(value);
        } else {
            notes.push(format!("{}: {value}", f.name.unwrap_or_default()));
        }
    }
    if let Some(password) = details.password.filter(|p| !p.is_empty()) {
        match &input.password {
            None => input.password = Some(password),
            Some(p) if *p == password => {}
            Some(_) => notes.push(format!("Password: {password}")),
        }
    }

    for section in details.sections.into_iter().flatten() {
        let mut heading = section.title.filter(|t| !t.is_empty());
        for f in section.fields.into_iter().flatten() {
            let Some(Value::Object(value)) = f.value else { continue };
            for (kind, value) in &value {
                let shown = text(kind, value);
                if shown.is_empty() {
                    continue;
                }
                if kind == "totp" && input.totp.is_none() {
                    input.totp = Some(shown);
                    continue;
                }
                notes.extend(heading.take());
                notes.push(match (kind.as_str(), value.get("fileName").and_then(Value::as_str)) {
                    ("file", Some(name)) => attachment(name),
                    _ => format!("{}: {shown}", f.title.as_deref().filter(|t| !t.is_empty()).unwrap_or(kind)),
                });
            }
        }
    }
    notes.extend(details.document_attributes.and_then(|d| d.file_name).map(|n| attachment(&n)));
    let tags = overview.tags.unwrap_or_default();
    if !tags.is_empty() {
        notes.push(format!("Tags: {}", tags.join(", ")));
    }

    let mut urls: Vec<String> = Vec::new();
    for u in overview.url.into_iter().chain(overview.urls.into_iter().flatten().filter_map(|a| a.url)) {
        if !urls.contains(&u) {
            urls.push(u);
        }
    }
    input.urls = Some(urls);
    input.notes = Some(notes.join("\n"));
    Imported {
        input,
        folder,
        old_passwords: details.password_history.into_iter().flatten().filter_map(|h| h.value).collect(),
        passkeys: Vec::new(),
        skipped_passkeys: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The shape documented at https://support.1password.com/1pux-format/, with more kinds of field.
    const EXPORT: &str = r#"{"accounts":[{"attrs":{"accountName":"Me"},"vaults":[{"attrs":{"uuid":"v","name":"Work","type":"U"},"items":[
      {"uuid":"a","favIndex":0,"createdAt":1,"updatedAt":2,"state":"active","categoryUuid":"001",
       "details":{"loginFields":[
          {"value":"me","id":"","name":"user","fieldType":"T","designation":"username"},
          {"value":"p\"w","id":"","name":"pass","fieldType":"P","designation":"password"},
          {"value":"✓","id":"","name":"remember","fieldType":"C","designation":""},
          {"value":"42","id":"","name":"branch","fieldType":"T"}],
         "notesPlain":"hi",
         "sections":[{"title":"More","name":"s","fields":[
          {"title":"code","id":"1","value":{"totp":"otpauth://totp/x?secret=GEZDGNBV"},"guarded":false},
          {"title":"PIN","id":"2","value":{"concealed":"12345"}},
          {"title":"born","id":"3","value":{"date":951782400}},
          {"title":"expires","id":"4","value":{"monthYear":202711}},
          {"title":"mail","id":"5","value":{"email":{"email_address":"a@b.test","provider":null}}},
          {"title":"empty","id":"6","value":{"string":""}},
          {"title":"","id":"7","value":{"file":{"fileName":"scan.png","documentId":"d","decryptedSize":3}}}]}],
         "passwordHistory":[{"value":"older","time":1458322355}]},
       "overview":{"subtitle":"","title":"Ex","url":"https://ex.test","urls":[{"label":"w","url":"https://ex.test"},{"label":"x","url":"https://two.test"}],"tags":["t1","t2"]}},
      {"uuid":"b","state":"archived","categoryUuid":"005","details":{"password":"solo"},"overview":{"title":"Pw"}}]}]}]}"#;

    #[test]
    fn reads_logins_and_keeps_the_rest_in_the_notes() {
        let all = read(EXPORT).unwrap();
        let i = &all[0].input;
        assert_eq!(
            (i.title.as_deref(), i.username.as_deref(), i.password.as_deref()),
            (Some("Ex"), Some("me"), Some("p\"w"))
        );
        assert_eq!(i.totp.as_deref(), Some("otpauth://totp/x?secret=GEZDGNBV"));
        assert_eq!(i.urls.as_deref().unwrap(), ["https://ex.test", "https://two.test"]);
        assert_eq!(
            i.notes.as_deref().unwrap(),
            "hi\nbranch: 42\nMore\nPIN: 12345\nborn: 2000-02-29\nexpires: 2027-11\nmail: a@b.test\n\
             Attachment, not imported: scan.png\nTags: t1, t2"
        );
        assert_eq!((all[0].folder.as_deref(), all[0].old_passwords[0].as_str()), (Some("Work"), "older"));
        assert_eq!(all[1].input.password.as_deref(), Some("solo"));
        assert!(read("{}").is_err() && read("name,password").is_err());
    }

    #[test]
    fn formats_dates() {
        for (t, d) in
            [(0, "1970-01-01"), (-1, "1969-12-31"), (1_798_416_000, "2026-12-28"), (-2_203_891_200, "1900-03-01")]
        {
            assert_eq!(date(t), d);
        }
    }
}
