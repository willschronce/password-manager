// The export holds passwords in plain text, so nothing here writes it anywhere,
// logs it or puts a value from it into an error message.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs::File;
use std::hash::BuildHasher;
use std::io::Read;
use std::path::Path;

use zeroize::Zeroizing;

use crate::error::VaultError;
use crate::totp;
use crate::vault::{Entry, Vault};

// Far more than any real export, but small enough not to freeze the app.
const MAX_BYTES: u64 = 5_000_000;
const MAX_ROWS: usize = 20_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CsvFormat {
    ChromeEdge,
    Firefox,
    Bitwarden,
    // Has an address, username and password column, but isn't one of the above.
    Other,
}

// What LastPass, 1Password, KeePassXC, Dashlane and Apple call these columns.
const OTHER_NAMES: [(&str, &str); 6] = [
    ("title", "name"),
    ("notes", "note"),
    ("extra", "note"),
    ("otpauth", "totp"),
    ("otpsecret", "totp"),
    ("otpurl", "totp"),
];

impl CsvFormat {
    pub fn label(self) -> &'static str {
        match self {
            CsvFormat::ChromeEdge => "Chrome/Edge",
            CsvFormat::Firefox => "Firefox",
            CsvFormat::Bitwarden => "Bitwarden",
            CsvFormat::Other => "generic CSV",
        }
    }

    // The columns that need no mention: those read into a login, and the ones
    // Firefox keeps for itself.
    fn known_columns(self) -> &'static [&'static str] {
        match self {
            CsvFormat::ChromeEdge => &["name", "url", "username", "password", "note"],
            CsvFormat::Other => &["name", "url", "username", "password", "note", "totp"],
            CsvFormat::Firefox => &[
                "url",
                "username",
                "password",
                "httprealm",
                "formactionorigin",
                "guid",
                "timecreated",
                "timelastused",
                "timepasswordchanged",
            ],
            CsvFormat::Bitwarden => &[
                "type",
                "name",
                "notes",
                "fields",
                "login_uri",
                "login_username",
                "login_password",
                "login_totp",
            ],
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ImportError {
    Read(String),
    NotText,
    Empty,
    TooBig,
    UnknownFormat,
    BadCsv { line: usize },
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ImportError::Read(why) => write!(f, "couldn't read the file: {why}"),
            ImportError::NotText => write!(f, "that isn't a UTF-8 text (CSV) file"),
            ImportError::Empty => write!(f, "the file is empty"),
            ImportError::TooBig => write!(f, "the file is too big to be a password export"),
            ImportError::UnknownFormat => write!(
                f,
                "this doesn't look like a Chrome/Edge, Firefox or Bitwarden password export"
            ),
            ImportError::BadCsv { line } => {
                write!(
                    f,
                    "the file isn't valid CSV (a quoted value starting on line {line} never ends)"
                )
            }
        }
    }
}

impl std::error::Error for ImportError {}

pub struct ParsedCsv {
    pub format: CsvFormat,
    entries: Vec<Entry>,
    skipped: Vec<String>,
    lost_columns: Vec<String>,
    odd_codes: Vec<String>,
}

pub struct ImportPlan {
    pub format: CsvFormat,
    entries: Vec<Entry>,
    merge: Merge,
    // Rows that can't be imported, like: line 4, Name: no password
    pub skipped: Vec<String>,
    // Columns with values that have no place in a login, like: "totp" (3 logins)
    pub lost_columns: Vec<String>,
    // Logins whose two-factor key is kept, though pm can't make codes from it.
    pub odd_codes: Vec<String>,
}

impl ImportPlan {
    pub fn new_logins(&self) -> usize {
        self.merge.new.len()
    }

    // Saved logins that would gain something they lack, like a two-factor key.
    pub fn filled_logins(&self) -> usize {
        self.merge.filled.len()
    }

    pub fn duplicates(&self) -> usize {
        self.merge.duplicates.len()
    }

    pub fn has_changes(&self) -> bool {
        self.new_logins() + self.filled_logins() > 0
    }

    // What to show above the question, one line each, the important ones last.
    pub fn details(&self) -> Vec<String> {
        let mut lines: Vec<String> =
            self.merge.duplicates.iter().map(|d| format!("Duplicate: {d}")).collect();
        for (entry, gains) in &self.merge.filled {
            lines.push(format!("Adds to {}: {}", shown(&entry.name), gains.join(", ")));
        }
        lines.extend(self.odd_codes.iter().map(|name| {
            format!("Two-factor key kept as it is, but pm can't make codes from it: {name}")
        }));
        lines.extend(self.lost_columns.iter().map(|c| format!("Not imported: the column {c}")));
        lines.extend(self.skipped.iter().map(|s| format!("Not imported: {s}")));
        lines
    }

    pub fn question(&self) -> String {
        let mut parts = Vec::new();
        if self.new_logins() > 0 || self.filled_logins() == 0 {
            parts.push(format!("import {}", count(self.new_logins(), "login")));
        }
        if self.filled_logins() > 0 {
            let logins = count(self.filled_logins(), "saved login");
            parts.push(format!("add missing details to {logins}"));
        }
        let mut skips = Vec::new();
        if self.duplicates() > 0 {
            skips.push(count(self.duplicates(), "duplicate"));
        }
        if !self.skipped.is_empty() {
            skips.push(count(self.skipped.len(), "unusable row"));
        }
        if !skips.is_empty() {
            parts.push(format!("skip {}", skips.join(" and ")));
        }
        if !self.lost_columns.is_empty() {
            parts.push(format!("leave out {}", count(self.lost_columns.len(), "column")));
        }
        let text = parts.join(", ");
        format!("{}{}?", text[..1].to_uppercase(), &text[1..])
    }

    // Compares with the vault again, since it may have changed while the question
    // was on screen. The vault still has to be saved: see Outcome.
    pub fn apply(&self, vault: &mut Vault) -> Applied {
        let Merge { new, filled, .. } = merge(vault, &self.entries);
        let applied = Applied {
            added: new.len(),
            filled: filled.len(),
            rows_left_out: self.skipped.len(),
            columns_left_out: self.lost_columns.len(),
            odd_codes: self.odd_codes.len(),
        };
        for (entry, _) in filled {
            let name = entry.name.clone();
            vault.replace_entry(&name, entry);
        }
        for entry in new {
            vault.add_entry(entry);
        }
        applied
    }
}

pub struct Applied {
    pub added: usize,
    pub filled: usize,
    rows_left_out: usize,
    columns_left_out: usize,
    odd_codes: usize,
}

// How an import ended, once the save has worked or failed. The export may be the
// only other copy of these logins, so advice to delete it comes from here alone.
pub enum Outcome {
    Saved(Applied),
    NotSaved(String),
}

impl From<Result<Applied, VaultError>> for Outcome {
    fn from(saved: Result<Applied, VaultError>) -> Self {
        match saved {
            Ok(applied) => Outcome::Saved(applied),
            Err(e) => Outcome::NotSaved(e.to_string()),
        }
    }
}

impl Outcome {
    pub fn may_delete_file(&self) -> bool {
        match self {
            Outcome::Saved(applied) => applied.rows_left_out + applied.columns_left_out == 0,
            Outcome::NotSaved(_) => false,
        }
    }

    pub fn message(&self, file: &str) -> String {
        let applied = match self {
            Outcome::Saved(applied) => applied,
            Outcome::NotSaved(why) => {
                return format!(
                    "Nothing was imported, because the vault wasn't saved: {why}. Keep {file}."
                );
            }
        };
        let mut text = match (applied.added, applied.filled) {
            (0, filled) if filled > 0 => {
                format!("Added missing details to {}.", count(filled, "saved login"))
            }
            (added, 0) => format!("Imported {}.", count(added, "login")),
            (added, filled) => format!(
                "Imported {} and added missing details to {}.",
                count(added, "login"),
                count(filled, "saved login")
            ),
        };
        if self.may_delete_file() {
            text.push_str(&format!(
                "\nNow delete {file}. It holds your passwords unencrypted, and anyone who finds it \
                 can read them."
            ));
        } else {
            let rows = (applied.rows_left_out, "row");
            let columns = (applied.columns_left_out, "column");
            let left_out: Vec<String> = [rows, columns]
                .into_iter()
                .filter(|(n, _)| *n > 0)
                .map(|(n, what)| count(n, what))
                .collect();
            text.push_str(&format!(
                "\nKeep {file} for now. Not imported from it: {}. It holds your passwords \
                 unencrypted, so delete it once you have what you need.",
                left_out.join(" and ")
            ));
        }
        if applied.odd_codes > 0 {
            text.push_str(&format!(
                "\nKeep your other two-factor app too: pm can't make codes for {} in this file.",
                count(applied.odd_codes, "login")
            ));
        }
        text
    }
}

// For when nothing was changed: there was nothing new, or the user said no.
pub fn file_reminder(file: &str) -> String {
    format!("{file} still holds passwords unencrypted. Delete it when you no longer need it.")
}

fn count(n: usize, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

// Control characters, and the ones that reorder text on screen, become spaces.
fn one_line(text: &str) -> String {
    let harmful = |c: char| {
        c.is_control()
            || matches!(c, '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    text.replace(harmful, " ").trim().to_string()
}

// Text from the file, made fit for a message.
fn shown(text: &str) -> String {
    let clean = one_line(text);
    match clean.char_indices().nth(60) {
        Some((end, _)) => format!("{}...", &clean[..end]),
        None => clean,
    }
}

pub fn parse_file(path: &Path) -> Result<ParsedCsv, ImportError> {
    let unreadable = |e: std::io::Error| ImportError::Read(e.to_string());
    let file = File::open(path).map_err(unreadable)?;
    let size = file.metadata().map_err(unreadable)?.len();
    if size > MAX_BYTES {
        return Err(ImportError::TooBig);
    }
    // Room for all of it from the start, so no half-read copies are left behind.
    let mut bytes = Zeroizing::new(Vec::with_capacity(size as usize + 1));
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes).map_err(unreadable)?;
    parse(&bytes)
}

pub fn parse(bytes: &[u8]) -> Result<ParsedCsv, ImportError> {
    if bytes.len() as u64 > MAX_BYTES {
        return Err(ImportError::TooBig);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ImportError::NotText)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let rows = read_rows(text)?;
    let (header, data) = rows.split_first().ok_or(ImportError::Empty)?;
    let mut header: Vec<String> = header.cells.iter().map(|h| h.trim().to_lowercase()).collect();
    let format = detect(&header).ok_or(ImportError::UnknownFormat)?;
    if format == CsvFormat::Other {
        for (theirs, ours) in OTHER_NAMES {
            if !header.iter().any(|h| h == ours)
                && let Some(column) = header.iter_mut().find(|h| *h == theirs)
            {
                *column = ours.to_string();
            }
        }
    }
    let cols = Columns(&header);

    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    let mut odd_codes = Vec::new();
    let mut lost = vec![0; header.len()];
    for row in data {
        // A stray comma or quote shifts every value after it, so nothing in such
        // a row can be trusted, not even to name it.
        if row.broken || row.cells.len() != header.len() {
            skipped.push(format!("line {}: its values don't line up with the header", row.line));
            continue;
        }
        match entry_from(format, &cols, &row.cells) {
            Ok(entry) => {
                let key = &entry.totp_secret;
                if !key.is_empty() && totp::decode_secret(key).is_err() {
                    odd_codes.push(shown(&entry.name));
                }
                entries.push(entry);
            }
            Err((name, why)) => {
                skipped.push(format!("line {}, {}: {why}", row.line, shown(&name)));
                continue;
            }
        }
        for (i, cell) in row.cells.iter().enumerate() {
            lost[i] += usize::from(cols.is_lost(format, i, cell));
        }
    }
    let lost_columns = (0..header.len())
        .filter(|&i| lost[i] > 0)
        .map(|i| {
            let name = match shown(&header[i]) {
                name if name.is_empty() => format!("number {}", i + 1),
                name => name,
            };
            format!("\"{name}\" ({})", count(lost[i], "login"))
        })
        .collect();
    Ok(ParsedCsv { format, entries, skipped, lost_columns, odd_codes })
}

// LastPass, 1Password, KeePassXC and Dashlane have url, username and password
// columns too, so those three alone don't make it Chrome or Firefox.
fn detect(header: &[String]) -> Option<CsvFormat> {
    let has = |name: &str| header.iter().any(|h| h == name);
    if has("login_uri") && has("login_username") && has("login_password") {
        return Some(CsvFormat::Bitwarden);
    }
    if !(has("url") && has("username") && has("password")) {
        return None;
    }
    if has("guid") || has("httprealm") {
        return Some(CsvFormat::Firefox);
    }
    let chrome = CsvFormat::ChromeEdge.known_columns();
    let all_known = header.iter().all(|h| chrome.contains(&h.as_str()));
    let no_repeats = header.iter().collect::<HashSet<_>>().len() == header.len();
    Some(if has("name") && all_known && no_repeats {
        CsvFormat::ChromeEdge
    } else {
        CsvFormat::Other
    })
}

struct Columns<'a>(&'a [String]);

impl Columns<'_> {
    fn position(&self, name: &str) -> Option<usize> {
        self.0.iter().position(|h| h == name)
    }

    fn get<'r>(&self, row: &'r [Zeroizing<String>], name: &str) -> &'r str {
        self.position(name).and_then(|i| row.get(i)).map_or("", |s| s.as_str())
    }

    // Does this cell hold something that won't be in the imported login?
    fn is_lost(&self, format: CsvFormat, i: usize, cell: &str) -> bool {
        let name = self.0[i].as_str();
        // With two columns of one name, only the first is read.
        let is_read = format.known_columns().contains(&name) && self.position(name) == Some(i);
        let is_off = matches!(name, "favorite" | "fav" | "archived" | "reprompt")
            && matches!(cell.trim(), "0" | "false");
        !is_read && !is_off && !cell.trim().is_empty()
    }
}

// The login in a row, or the row's name and why it can't be one.
fn entry_from(
    format: CsvFormat,
    cols: &Columns,
    row: &[Zeroizing<String>],
) -> Result<Entry, (String, &'static str)> {
    let get = |name: &str| cols.get(row, name);
    let bitwarden = format == CsvFormat::Bitwarden;
    let (name, uris, username, password, notes, totp) = match format {
        CsvFormat::ChromeEdge | CsvFormat::Other => (
            get("name"),
            vec![get("url")],
            get("username"),
            get("password"),
            get("note"),
            get("totp"),
        ),
        CsvFormat::Firefox => ("", vec![get("url")], get("username"), get("password"), "", ""),
        CsvFormat::Bitwarden => (
            get("name"),
            addresses(get("login_uri")),
            get("login_username"),
            get("login_password"),
            get("notes"),
            get("login_totp"),
        ),
    };
    // Only names and addresses are trimmed: a space can be part of a password.
    let url = uris.first().map_or("", |uri| uri.trim());
    let name = match (one_line(name), one_line(&site_key(url))) {
        (name, site) if name.is_empty() && site.is_empty() => "Imported login".to_string(),
        (name, site) if name.is_empty() => site,
        (name, _) => name,
    };
    if bitwarden && !matches!(get("type").to_lowercase().trim(), "" | "login") {
        return Err((name, "not a login"));
    }
    if password.is_empty() {
        return Err((name, "no password"));
    }
    let mut entry = Entry::new(&name, username, password);
    entry.url = url.to_string();
    entry.notes = notes.to_string();
    // What a login has no field for goes into its notes.
    if uris.len() > 1 {
        add_note(&mut entry.notes, "Other addresses:\n", &uris[1..].join("\n"));
    }
    if bitwarden {
        add_note(&mut entry.notes, "Custom fields:\n", get("fields"));
    }
    if format == CsvFormat::Firefox {
        add_note(&mut entry.notes, "HTTP realm: ", get("httprealm"));
    }
    entry.totp_secret = two_factor_key(totp);
    Ok(entry)
}

// Adds a paragraph to the notes, unless there is nothing to add.
fn add_note(notes: &mut String, title: &str, text: &str) {
    let text = text.trim();
    if text.is_empty() {
        return;
    }
    notes.truncate(notes.trim_end().len());
    if !notes.is_empty() {
        notes.push_str("\n\n");
    }
    notes.push_str(title);
    notes.push_str(text);
}

// Bitwarden puts all addresses of a login in one cell, separated by commas. A
// comma can also be part of an address, so it only counts before a new "scheme://".
fn addresses(cell: &str) -> Vec<&str> {
    let mut found = Vec::new();
    for line in cell.lines() {
        let mut start = 0;
        for (comma, _) in line.match_indices(',') {
            let next = line[comma + 1..].trim_start();
            let scheme = next.find(|c: char| !c.is_ascii_alphanumeric() && !"+-.".contains(c));
            if scheme.is_some_and(|end| end > 0 && next[end..].starts_with("://")) {
                found.push(line[start..comma].trim());
                start = comma + 1;
            }
        }
        found.push(line[start..].trim());
    }
    found.retain(|address| !address.is_empty());
    found
}

// The bare key, when that is all pm needs to make the right codes. Otherwise the
// text as it was: 8 digits, SHA-256 or a steam:// key can't be worked out again
// once the rest of the link is gone.
fn two_factor_key(text: &str) -> String {
    let text = text.trim();
    let is_link = text.get(..10).is_some_and(|s| s.eq_ignore_ascii_case("otpauth://"));
    let key = if is_link { key_of_plain_link(text) } else { Some(text.to_string()) };
    match key.map(Zeroizing::new) {
        Some(key) if totp::decode_secret(&key).is_ok() => {
            let key = key.replace(|c: char| c.is_whitespace() || c == '-', "");
            key.trim_end_matches('=').to_uppercase()
        }
        _ => text.to_string(),
    }
}

// The key in an otpauth:// link, if all its settings are the usual ones.
fn key_of_plain_link(link: &str) -> Option<String> {
    let (path, query) = link.split_once('?')?;
    if !path[10..].split('/').next()?.eq_ignore_ascii_case("totp") {
        return None;
    }
    let mut key = None;
    for pair in query.split('#').next()?.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let usual: &[&str] = match name.to_ascii_lowercase().as_str() {
            "secret" if key.is_none() => {
                key = Some(value.replace("%3D", "=").replace("%3d", "="));
                continue;
            }
            "secret" | "encoder" => &[],
            "algorithm" => &["sha1", "sha-1", "hmacsha1"],
            "digits" => &["6"],
            "period" => &["30"],
            _ => continue,
        };
        if !value.is_empty() && !usual.contains(&value.to_ascii_lowercase().as_str()) {
            return None;
        }
    }
    key
}

// The host alone, so "https://www.Example.com/login" and "example.com" count as
// the same site.
fn site_key(text: &str) -> String {
    let lower = text.trim().to_lowercase();
    let rest = lower.split_once("://").map_or(lower.as_str(), |(_, rest)| rest);
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    host.strip_prefix("www.").unwrap_or(host).to_string()
}

// A login typed in by hand may have no address, only a site for a name. The
// ending that unique_name gives isn't part of it, or importing the same file
// again would add that login once more.
fn entry_site(entry: &Entry) -> String {
    if !entry.url.trim().is_empty() {
        return site_key(&entry.url);
    }
    let name = entry.name.trim();
    let by_user = name.strip_suffix(&format!(" ({})", one_line(&entry.username)));
    let by_number = name
        .strip_suffix(')')
        .and_then(|rest| rest.rsplit_once(" ("))
        .filter(|(_, n)| n.bytes().all(|b| b.is_ascii_digit()))
        .map(|(base, _)| base);
    site_key(by_user.or(by_number).unwrap_or(name))
}

pub fn plan(vault: &Vault, parsed: ParsedCsv) -> ImportPlan {
    let ParsedCsv { format, entries, skipped, lost_columns, odd_codes } = parsed;
    let merge = merge(vault, &entries);
    ImportPlan { format, entries, merge, skipped, lost_columns, odd_codes }
}

struct Merge {
    new: Vec<Entry>,
    // Saved logins as they would be afterwards, and what each one gains.
    filled: Vec<(Entry, Vec<&'static str>)>,
    duplicates: Vec<String>,
}

// Two logins are the same when site, username and password match. The one that
// is kept takes on what only the other has. New logins get a name that doesn't
// replace anything.
fn merge(vault: &Vault, incoming: &[Entry]) -> Merge {
    let saved = vault.entries().len();
    let mut logins = vault.entries().to_vec();
    let mut taken: HashSet<String> = logins.iter().map(|e| e.name.to_lowercase()).collect();
    let mut next_number = HashMap::new();
    // Looked up by hash, so there are no more copies of the passwords to wipe.
    let hasher = RandomState::new();
    let id = |e: &Entry| hasher.hash_one((entry_site(e), &e.username, &e.password));
    let id_with_key = |id: u64, key: &str| hasher.hash_one((id, key));
    let mut by_id = HashMap::new();
    let mut by_key = HashMap::new();
    for (i, entry) in logins.iter().enumerate() {
        let key = Zeroizing::new(two_factor_key(&entry.totp_secret));
        by_id.entry(id(entry)).or_insert(i);
        by_key.entry(id_with_key(id(entry), &key)).or_insert(i);
    }

    let mut gained: BTreeMap<usize, Vec<&'static str>> = BTreeMap::new();
    let mut duplicates = Vec::new();
    for entry in incoming {
        let id = id(entry);
        let key = Zeroizing::new(two_factor_key(&entry.totp_secret));
        // Two different two-factor keys can't share one login, so those stay apart.
        let without_key = id_with_key(id, "");
        let with_key = id_with_key(id, &key);
        let same = if key.is_empty() {
            by_id.get(&id)
        } else {
            by_key.get(&with_key).or_else(|| by_key.get(&without_key))
        };
        let matches = |i: &usize| {
            logins[*i].password == entry.password && logins[*i].username == entry.username
        };
        if let Some(i) = same.copied().filter(matches) {
            if by_key.get(&without_key) == Some(&i) {
                by_key.remove(&without_key);
            }
            by_key.entry(with_key).or_insert(i);
            let gains = fill_gaps(&mut logins[i], entry);
            if i < saved && !gains.is_empty() {
                let list = gained.entry(i).or_default();
                list.extend(gains);
                list.sort_unstable();
                list.dedup();
            } else {
                let (name, kept) = (shown(&entry.name), shown(&logins[i].name));
                let known_as =
                    if name == kept { String::new() } else { format!(", same as {kept}") };
                duplicates.push(name + &known_as);
            }
            continue;
        }
        let mut entry = entry.clone();
        entry.name = unique_name(&entry.name, &entry.username, &taken, &mut next_number);
        taken.insert(entry.name.to_lowercase());
        by_id.entry(id).or_insert(logins.len());
        by_key.insert(with_key, logins.len());
        logins.push(entry);
    }
    let new = logins.split_off(saved);
    let filled = gained.into_iter().map(|(i, gains)| (logins[i].clone(), gains)).collect();
    Merge { new, filled, duplicates }
}

// Copies over what `login` lacks and says what that was.
fn fill_gaps(login: &mut Entry, from: &Entry) -> Vec<&'static str> {
    let mut gains = Vec::new();
    if login.url.trim().is_empty() && !from.url.is_empty() {
        login.url = from.url.clone();
        gains.push("address");
    }
    if login.totp_secret.trim().is_empty() && !from.totp_secret.is_empty() {
        login.totp_secret = from.totp_secret.clone();
        gains.push("two-factor key");
    }
    let notes = from.notes.trim();
    if !login.notes.contains(notes) {
        add_note(&mut login.notes, "", notes);
        gains.push("notes");
    }
    gains
}

fn unique_name(
    name: &str,
    username: &str,
    taken: &HashSet<String>,
    next_number: &mut HashMap<String, usize>,
) -> String {
    let free = |n: &str| !taken.contains(&n.to_lowercase());
    if free(name) {
        return name.to_string();
    }
    if !username.is_empty() {
        let with_user = format!("{name} ({})", one_line(username));
        if free(&with_user) {
            return with_user;
        }
    }
    // Goes on where the last login of this name stopped, not from 2 each time.
    let next = next_number.entry(name.to_lowercase()).or_insert(2);
    loop {
        let numbered = format!("{name} ({next})");
        *next += 1;
        if free(&numbered) {
            return numbered;
        }
    }
}

struct Row {
    line: usize,
    cells: Vec<Zeroizing<String>>,
    // Something other than a comma or a line end followed a closing quote.
    broken: bool,
}

#[derive(PartialEq)]
enum Quote {
    None,
    Open(usize),
    Closed,
}

// Quoted values may hold commas, line breaks and doubled quotes. Rows with
// nothing in them are left out.
fn read_rows(text: &str) -> Result<Vec<Row>, ImportError> {
    let new_row = |line| Row { line, cells: Vec::new(), broken: false };
    let mut rows = Vec::new();
    let mut row = new_row(1);
    let mut cell = Zeroizing::new(String::new());
    let mut quote = Quote::None;
    let mut line = 1;
    let mut chars = text.chars().peekable();

    while let Some(c) = chars.next() {
        let line_end = c == '\n' || (c == '\r' && chars.peek() != Some(&'\n'));
        line += usize::from(line_end);
        match (&quote, c) {
            (Quote::Open(_), '"') if chars.peek() == Some(&'"') => {
                chars.next();
                cell.push('"');
            }
            (Quote::Open(_), '"') => quote = Quote::Closed,
            (_, '\r') if !line_end => {}
            (Quote::Open(_), _) => cell.push(c),
            (Quote::None, '"') if cell.is_empty() => quote = Quote::Open(line),
            (_, ',') => {
                row.cells.push(std::mem::take(&mut cell));
                quote = Quote::None;
            }
            _ if line_end => {
                row.cells.push(std::mem::take(&mut cell));
                quote = Quote::None;
                rows.push(std::mem::replace(&mut row, new_row(line)));
                if rows.len() > MAX_ROWS {
                    return Err(ImportError::TooBig);
                }
            }
            _ => {
                row.broken |= quote == Quote::Closed;
                cell.push(c);
            }
        }
    }
    if let Quote::Open(line) = quote {
        return Err(ImportError::BadCsv { line });
    }
    row.cells.push(cell);
    rows.push(row);
    rows.retain(|row| match row.cells.as_slice() {
        [only] => !only.trim().is_empty(),
        cells => cells.iter().any(|c| !c.is_empty()),
    });
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::KdfParams;

    const CHROME: &[u8] = include_bytes!("../tests/fixtures/chrome.csv");
    const FIREFOX: &[u8] = include_bytes!("../tests/fixtures/firefox.csv");
    const BITWARDEN: &[u8] = include_bytes!("../tests/fixtures/bitwarden.csv");

    fn vault() -> Vault {
        Vault::create("a long test master password", KdfParams::fast_for_tests()).unwrap()
    }

    #[test]
    fn the_format_comes_from_the_header_row() {
        assert_eq!(parse(CHROME).unwrap().format, CsvFormat::ChromeEdge);
        assert_eq!(parse(FIREFOX).unwrap().format, CsvFormat::Firefox);
        assert_eq!(parse(BITWARDEN).unwrap().format, CsvFormat::Bitwarden);
    }

    #[test]
    fn chrome_and_edge_logins_are_read() {
        let parsed = parse(CHROME).unwrap();
        assert_eq!(parsed.entries.len(), 3);
        let shop = &parsed.entries[0];
        assert_eq!(
            (shop.name.as_str(), shop.username.as_str(), shop.password.as_str()),
            ("Example Shop", "ann@example.com", "fake-chrome-pass-1")
        );
        assert_eq!(shop.url, "https://shop.example.com/login");
        // A comma, a quote and a line break inside quoted values survive.
        let news = &parsed.entries[1];
        assert_eq!(news.password, "fake,\"quoted\" pass");
        assert_eq!(news.notes, "first line\nsecond line");
        // A row without a name takes its site as the name.
        assert_eq!(parsed.entries[2].name, "bank.example.org");
    }

    #[test]
    fn firefox_logins_are_named_after_their_site() {
        let parsed = parse(FIREFOX).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.entries[0].name, "mail.example.com");
        assert_eq!(parsed.entries[0].username, "bob@example.com");
        assert_eq!(parsed.entries[0].password, "fake-firefox-pass-1");
    }

    #[test]
    fn bitwarden_keeps_only_logins_and_reads_the_two_factor_secret() {
        let parsed = parse(BITWARDEN).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        // A secure note and a login with no password can't become logins.
        assert_eq!(
            parsed.skipped,
            ["line 4, Fake Note: not a login", "line 5, Fake Empty: no password"]
        );
        let first = &parsed.entries[0];
        assert_eq!(first.name, "Fake Forum");
        assert_eq!(first.url, "https://forum.example.net");
        assert_eq!(first.totp_secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(parsed.entries[1].totp_secret, "KRSXG5CTMVRXEZLU");
    }

    #[test]
    fn what_a_login_has_no_field_for_goes_into_the_notes() {
        let text = "type,name,notes,fields,login_uri,login_username,login_password,login_totp\n\
            login,A,my note,\"PIN: 1234\nPet: Rex\",\"https://a.example,androidapp://com.a\",me,pw,\n\
            login,B,,,https://b.example,me,pw,\n";
        let result = plan(&vault(), parse(text.as_bytes()).unwrap());
        assert!(result.details().is_empty());
        let a = &result.entries[0];
        assert_eq!(a.url, "https://a.example");
        assert_eq!(
            a.notes,
            "my note\n\nOther addresses:\nandroidapp://com.a\n\nCustom fields:\nPIN: 1234\nPet: Rex"
        );
        assert_eq!(result.entries[1].notes, "");

        let text =
            "url,username,password,httpRealm,guid\nhttp://router.example,me,pw,Admin area,{1}\n";
        let result = plan(&vault(), parse(text.as_bytes()).unwrap());
        assert_eq!(result.entries[0].notes, "HTTP realm: Admin area");
        assert!(result.details().is_empty());
    }

    #[test]
    fn a_comma_only_splits_addresses_before_a_new_scheme() {
        for (cell, expected) in [
            ("", vec![]),
            ("a.example", vec!["a.example"]),
            ("https://a.example,https://b.example", vec!["https://a.example", "https://b.example"]),
            ("https://a.example, http://b.example", vec!["https://a.example", "http://b.example"]),
            (
                "https://a.example\r\nhttps://b.example",
                vec!["https://a.example", "https://b.example"],
            ),
            ("https://a.example/?at=1,2,b", vec!["https://a.example/?at=1,2,b"]),
            ("https://a.example/x,://y", vec!["https://a.example/x,://y"]),
            ("a.example,androidapp://com.a", vec!["a.example", "androidapp://com.a"]),
            (",,https://a.example,", vec![",", "https://a.example,"]),
        ] {
            assert_eq!(addresses(cell), expected, "{cell}");
        }
    }

    #[test]
    fn two_factor_links_are_only_shortened_when_nothing_is_lost() {
        let key = "JBSWY3DPEHPK3PXP";
        for link in [
            "jbsw y3dp-ehpk 3pxp".to_string(),
            format!("{key}===="),
            format!("otpauth://totp/A:me?secret={key}&issuer=A"),
            format!("OTPAUTH://TOTP/A?issuer=A&SECRET={key}&algorithm=SHA1&digits=6&period=30"),
            format!("otpauth://totp/A?secret={key}%3D%3D&algorithm=&period="),
        ] {
            assert_eq!(two_factor_key(&link), key, "{link}");
        }
        for link in [
            format!("otpauth://totp/A?secret={key}&algorithm=SHA256"),
            format!("otpauth://totp/A?digits=8&secret={key}"),
            format!("otpauth://totp/A?secret={key}&period=60"),
            format!("otpauth://totp/A?secret={key}&encoder=steam"),
            format!("otpauth://totp/A?secret={key}&secret=KRSXG5CTMVRXEZLU"),
            format!("otpauth://hotp/A?secret={key}&counter=5"),
            format!("steam://{key}"),
            "otpauth://totp/A".to_string(),
            "Not a key, 1890".to_string(),
            String::new(),
        ] {
            assert_eq!(two_factor_key(&link), link);
        }
    }

    #[test]
    fn two_factor_links_with_other_settings_are_kept_and_the_unusable_listed() {
        let link = "otpauth://totp/A?secret=JBSWY3DPEHPK3PXP&digits=8";
        let text = format!(
            "name,login_uri,login_username,login_password,login_totp\n\
             A,https://a.example,me,pw,{link}\n\
             A,https://a.example,me,pw,JBSWY3DPEHPK3PXP\n\
             B,https://b.example,me,pw,steam://JBSWY3DPEHPK3PXP\n"
        );
        let mut vault = vault();
        let result = plan(&vault, parse(text.as_bytes()).unwrap());
        // The same key makes other codes without the setting, so both are kept.
        assert_eq!(result.new_logins(), 3);
        assert_eq!(result.odd_codes, ["B"]);
        assert!(result.details()[0].ends_with("can't make codes from it: B"));
        assert!(!result.details()[0].contains("steam"));
        result.apply(&mut vault);
        assert_eq!(vault.find("A").unwrap().totp_secret, link);
        assert!(!plan(&vault, parse(text.as_bytes()).unwrap()).has_changes());
    }

    #[test]
    fn deleting_the_file_is_only_advised_when_everything_was_saved() {
        let mut vault = vault();
        let outcome = |vault: &mut Vault, file| {
            Outcome::from(Ok(plan(vault, parse(file).unwrap()).apply(vault)))
        };
        let clean = outcome(&mut vault, CHROME);
        assert!(clean.may_delete_file());
        assert!(clean.message("a.csv").starts_with("Imported 3 logins.\nNow delete a.csv."));

        // A row and columns stayed behind.
        let partial = outcome(&mut vault, BITWARDEN);
        assert!(!partial.may_delete_file());
        let text = partial.message("a.csv");
        assert!(text.contains("Keep a.csv for now. Not imported from it: 2 rows and 2 columns."));
        assert!(!text.contains("Now delete"));

        let failed = Outcome::from(Err(VaultError::Io(std::io::Error::other("disk full"))));
        assert!(!failed.may_delete_file());
        assert!(failed.message("a.csv").ends_with("Keep a.csv."));
        assert!(!failed.message("a.csv").to_lowercase().contains("delete"));

        // Everything is saved, but the codes still have to come from elsewhere.
        let odd = b"type,login_uri,login_username,login_password,login_totp\nlogin,b.example,me,pw,steam://ABC\n";
        let text = outcome(&mut vault, odd).message("a.csv");
        assert!(text.contains("Now delete") && text.contains("can't make codes for 1 login"));
    }

    #[test]
    fn oversized_files_are_refused() {
        let header = "name,url,username,password\n";
        let rows = |n: usize| format!("{header}{}", "A,,,pw\n".repeat(n));
        assert!(parse(rows(MAX_ROWS - 1).as_bytes()).is_ok());
        assert_eq!(parse(rows(MAX_ROWS).as_bytes()).err(), Some(ImportError::TooBig));
        let long = format!("{header}A,,,{}\n", "x".repeat(MAX_BYTES as usize));
        assert_eq!(parse(long.as_bytes()).err(), Some(ImportError::TooBig));
    }

    #[test]
    fn many_logins_of_one_name_are_numbered_quickly() {
        let mut text = "name,url,username,password\n".to_string();
        for i in 0..19_000 {
            text.push_str(&format!("A,,,pw-{i}\n"));
        }
        let started = std::time::Instant::now();
        let result = plan(&vault(), parse(text.as_bytes()).unwrap());
        assert_eq!(result.new_logins(), 19_000);
        assert_eq!(result.merge.new[18_999].name, "A (19000)");
        // Counting from 2 each time took far longer.
        assert!(started.elapsed().as_secs() < 20);
    }

    #[test]
    fn a_byte_order_mark_and_windows_line_endings_are_fine() {
        let text = "\u{feff}name,url,username,password\r\nSite,https://s.example,me,pw-1\r\n";
        let parsed = parse(text.as_bytes()).unwrap();
        assert_eq!(parsed.entries.len(), 1);
        assert_eq!(parsed.entries[0].password, "pw-1");
    }

    #[test]
    fn spaces_in_a_password_are_kept() {
        let text = "name,url,username,password\n A , https://a.example ,me,\" pw \"\nB,https://b.example,me,  \n";
        let parsed = parse(text.as_bytes()).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.entries[0].password, " pw ");
        assert_eq!(parsed.entries[0].name, "A");
        assert_eq!(parsed.entries[0].url, "https://a.example");
        assert_eq!(parsed.entries[1].password, "  ");
    }

    #[test]
    fn other_managers_are_not_taken_for_chrome_or_firefox() {
        // Header rows as each manager's documentation or source code has them,
        // with invented logins.
        for (header, row, lost) in [
            // LastPass, 1Password, KeePassXC and Dashlane.
            (
                "url,username,password,totp,extra,name,grouping,fav",
                "https://a.example,me,pw,JBSWY3DPEHPK3PXP,a note,A,Work,0",
                vec!["grouping"],
            ),
            (
                "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes",
                "A,https://a.example,me,pw,otpauth://totp/x?secret=JBSWY3DPEHPK3PXP,false,false,home,a note",
                vec!["tags"],
            ),
            (
                "Group,Title,Username,Password,URL,Notes,TOTP,Icon,Last Modified,Created",
                "Root,A,me,pw,https://a.example,a note,JBSWY3DPEHPK3PXP,0,2026-01-01T00:00:00Z,",
                vec!["group", "icon", "last modified"],
            ),
            (
                "username,username2,username3,title,password,note,url,category,otpSecret",
                "me,also me,,A,pw,a note,https://a.example,,JBSWY3DPEHPK3PXP",
                vec!["username2"],
            ),
            // A column that a later Chrome might add, and one that comes twice.
            ("name,url,username,password,note,pin", "A,https://a.example,me,pw,,1234", vec!["pin"]),
            (
                "name,url,username,password,password",
                "A,https://a.example,me,pw,other pw",
                vec!["password"],
            ),
        ] {
            let result = plan(&vault(), parse(format!("{header}\n{row}\n").as_bytes()).unwrap());
            assert_eq!(result.format, CsvFormat::Other, "{header}");
            assert_eq!(result.new_logins(), 1);
            let login = &result.entries[0];
            assert_eq!((login.name.as_str(), login.password.as_str()), ("A", "pw"), "{header}");
            if row.contains("a note") {
                assert_eq!(login.notes, "a note", "{header}");
                assert_eq!(login.totp_secret, "JBSWY3DPEHPK3PXP", "{header}");
            }
            let expected: Vec<_> = lost.iter().map(|c| format!("\"{c}\" (1 login)")).collect();
            assert_eq!(result.lost_columns, expected, "{header}");
            assert!(result.details()[0].contains(lost[0]));
            let end = format!(", leave out {}?", count(lost.len(), "column"));
            assert!(result.question().ends_with(&end), "{}", result.question());
        }
    }

    #[test]
    fn columns_without_values_are_not_mentioned() {
        let text = "name,url,username,password,pin\nA,https://a.example,me,pw,\n";
        let result = plan(&vault(), parse(text.as_bytes()).unwrap());
        assert!(result.details().is_empty());
        assert_eq!(result.question(), "Import 1 login?");
        // Bitwarden writes 0 for a login that isn't a favorite.
        let result = plan(&vault(), parse(BITWARDEN).unwrap());
        assert_eq!(result.lost_columns, ["\"folder\" (1 login)", "\"favorite\" (1 login)"]);
        assert!(plan(&vault(), parse(FIREFOX).unwrap()).details().is_empty());
    }

    #[test]
    fn rows_that_do_not_line_up_are_listed_by_line_only() {
        let text = "name,url,username,password\n\
            A,https://a.example,me,hush,hush\n\
            B,https://b.example,hush-hush\n\
            C,https://c.example,me,\"hush\"hush\n\
            ,,,\n\
            D,https://d.example,me,pw\n \n";
        let result = plan(&vault(), parse(text.as_bytes()).unwrap());
        let why = "its values don't line up with the header";
        assert_eq!(result.skipped, [2, 3, 4].map(|n| format!("line {n}: {why}")));
        assert_eq!(result.question(), "Import 1 login, skip 3 unusable rows?");
    }

    #[test]
    fn names_cannot_carry_escape_codes_or_line_breaks() {
        let text = "name,url,username,password\n\
            \"a\u{1b}]0;x\u{7}\nb\u{202e}\",https://a.example,me,pw\n\
            \u{1b}[2J,,,\n";
        let parsed = parse(text.as_bytes()).unwrap();
        assert_eq!(parsed.entries[0].name, "a ]0;x  b");
        assert_eq!(parsed.skipped, ["line 4, [2J: no password"]);
    }

    #[test]
    fn files_that_are_not_exports_are_refused_without_quoting_them() {
        assert_eq!(parse(b"").err(), Some(ImportError::Empty));
        assert_eq!(parse(&[0xff, 0xfe, 0x00]).err(), Some(ImportError::NotText));
        assert_eq!(parse(b"colour,size\nred,large\n").err(), Some(ImportError::UnknownFormat));
        let broken = parse(b"name,url,username,password\nA,b,c,\"hush-hush\n").err().unwrap();
        assert_eq!(broken, ImportError::BadCsv { line: 2 });
        assert!(!broken.to_string().contains("hush-hush"));
    }

    #[test]
    fn exact_duplicates_are_skipped_but_other_accounts_are_kept() {
        let mut vault = vault();
        // Already saved under a hand-typed name with no address.
        vault.add_entry(Entry::new("mail.example.com", "bob@example.com", "fake-firefox-pass-1"));
        let result = plan(&vault, parse(FIREFOX).unwrap());
        assert_eq!((result.new_logins(), result.filled_logins()), (1, 1));
        assert_eq!(result.details(), ["Adds to mail.example.com: address"]);
        result.apply(&mut vault);
        let result = plan(&vault, parse(FIREFOX).unwrap());
        assert_eq!((result.new_logins(), result.duplicates()), (0, 2));
        assert_eq!(result.question(), "Import 0 logins, skip 2 duplicates?");

        // Same site and username but a different password is not a duplicate.
        let mut vault = self::vault();
        vault.add_entry(Entry::new("mail.example.com", "bob@example.com", "an older password"));
        let result = plan(&vault, parse(FIREFOX).unwrap());
        assert_eq!((result.new_logins(), result.duplicates()), (2, 0));
    }

    #[test]
    fn repeats_inside_the_file_count_as_duplicates() {
        let text = "name,url,username,password\nA,https://a.example,me,pw\nA,https://www.a.example/,me,pw\n";
        let result = plan(&vault(), parse(text.as_bytes()).unwrap());
        assert_eq!((result.new_logins(), result.duplicates()), (1, 1));
    }

    #[test]
    fn a_duplicate_brings_what_the_saved_login_lacks() {
        // The same login from Chrome first, then from Bitwarden.
        let mut vault = vault();
        let chrome = "name,url,username,password,note\n\
            a.example,https://a.example/login,me,pw,from Chrome\n";
        plan(&vault, parse(chrome.as_bytes()).unwrap()).apply(&mut vault);
        let bitwarden = "type,name,notes,login_uri,login_username,login_password,login_totp\n\
            login,Site A,from Bitwarden,https://a.example,me,pw,JBSWY3DPEHPK3PXP\n";
        let result = plan(&vault, parse(bitwarden.as_bytes()).unwrap());
        assert_eq!(result.details(), ["Adds to a.example: notes, two-factor key"]);
        assert!(result.has_changes());
        assert_eq!(result.apply(&mut vault).added, 0);

        assert_eq!(vault.entries().len(), 1);
        let saved = vault.find("a.example").unwrap();
        assert_eq!(saved.totp_secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(saved.notes, "from Chrome\n\nfrom Bitwarden");
        assert_eq!(saved.url, "https://a.example/login");

        // Neither file has anything more to add.
        for file in [chrome, bitwarden] {
            let again = plan(&vault, parse(file.as_bytes()).unwrap());
            assert!(!again.has_changes());
            assert_eq!(again.duplicates(), 1);
        }
    }

    #[test]
    fn repeats_in_the_file_fill_each_other_and_two_factor_keys_never_clash() {
        let mut vault = vault();
        let text = "type,name,notes,login_uri,login_username,login_password,login_totp\n\
            login,A,,https://a.example,me,pw,\n\
            login,A,,https://a.example,me,pw,jbsw y3dp ehpk 3pxp\n\
            login,A,,https://a.example,me,pw,KRSXG5CTMVRXEZLU\n\
            login,A,,https://a.example,me,pw,JBSWY3DPEHPK3PXP\n";
        let result = plan(&vault, parse(text.as_bytes()).unwrap());
        assert_eq!((result.new_logins(), result.duplicates()), (2, 2));
        result.apply(&mut vault);
        assert_eq!(vault.find("A").unwrap().totp_secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(vault.find("A (me)").unwrap().totp_secret, "KRSXG5CTMVRXEZLU");
    }

    #[test]
    fn a_login_added_while_the_question_was_open_is_not_replaced() {
        let mut vault = vault();
        let result = plan(&vault, parse(CHROME).unwrap());
        vault.add_entry(Entry::new("Example Shop", "someone", "keep me"));
        result.apply(&mut vault);
        assert_eq!(vault.find("Example Shop").unwrap().password, "keep me");
        assert!(vault.find("Example Shop (ann@example.com)").is_some());
    }

    #[test]
    fn importing_the_same_file_again_adds_nothing() {
        // Without an address the name says which site it is, and these get new names.
        let mut vault = vault();
        vault.add_entry(Entry::new("Router", "someone", "keep me"));
        let text =
            "name,url,username,password\nRouter,,a (b),pw-1\nRouter,,,pw-2\nRouter,,a (b),pw-3\n";
        assert_eq!(plan(&vault, parse(text.as_bytes()).unwrap()).apply(&mut vault).added, 3);
        assert!(vault.find("Router (a (b))").is_some() && vault.find("Router (3)").is_some());
        let again = plan(&vault, parse(text.as_bytes()).unwrap());
        assert_eq!((again.has_changes(), again.duplicates()), (false, 3));
    }

    #[test]
    fn imported_logins_never_replace_existing_ones() {
        let mut vault = vault();
        vault.add_entry(Entry::new("Example Shop", "someone", "keep me"));
        let text = "name,url,username,password\nExample Shop,https://shop.example,ann,pw-a\nExample Shop,https://shop.example,bea,pw-b\nExample Shop,https://shop.example,ann,pw-c\n";
        let result = plan(&vault, parse(text.as_bytes()).unwrap());
        assert_eq!(result.apply(&mut vault).added, 3);
        assert_eq!(vault.find("Example Shop").unwrap().password, "keep me");
        let mut names: Vec<_> = vault.entries().iter().map(|e| e.name.clone()).collect();
        names.sort();
        assert_eq!(
            names,
            ["Example Shop", "Example Shop (2)", "Example Shop (ann)", "Example Shop (bea)"]
        );
    }

    #[test]
    fn the_question_names_what_will_be_skipped() {
        let entry = |i: usize| Entry::new(&format!("n{i}"), "", "p");
        let make = |new: usize, filled: usize, duplicates, unusable| ImportPlan {
            format: CsvFormat::Firefox,
            entries: Vec::new(),
            merge: Merge {
                new: (0..new).map(entry).collect(),
                filled: (0..filled).map(|i| (entry(i), vec!["notes"])).collect(),
                duplicates: vec![String::new(); duplicates],
            },
            skipped: vec![String::new(); unusable],
            lost_columns: Vec::new(),
            odd_codes: Vec::new(),
        };
        assert_eq!(make(42, 0, 3, 0).question(), "Import 42 logins, skip 3 duplicates?");
        assert_eq!(make(2, 0, 0, 0).question(), "Import 2 logins?");
        assert_eq!(
            make(1, 0, 1, 2).question(),
            "Import 1 login, skip 1 duplicate and 2 unusable rows?"
        );
        assert_eq!(make(0, 1, 0, 0).question(), "Add missing details to 1 saved login?");
        assert_eq!(
            make(2, 2, 0, 0).question(),
            "Import 2 logins, add missing details to 2 saved logins?"
        );
    }
}
