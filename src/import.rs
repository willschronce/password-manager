//! Bringing logins in from another password manager's CSV export.
//!
//! Chrome and Edge, Firefox and Bitwarden are recognised from the header row.
//! The export holds passwords in plain text, so nothing here writes it
//! anywhere, logs it or puts a row into an error message; what was read is
//! wiped from memory once it is no longer needed.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;

use zeroize::{Zeroize, Zeroizing};

use crate::vault::{Entry, Vault};

/// Which manager the CSV came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CsvFormat {
    ChromeEdge,
    Firefox,
    Bitwarden,
}

impl CsvFormat {
    pub fn label(self) -> &'static str {
        match self {
            CsvFormat::ChromeEdge => "Chrome/Edge",
            CsvFormat::Firefox => "Firefox",
            CsvFormat::Bitwarden => "Bitwarden",
        }
    }
}

/// Why a file couldn't be read as an export. Messages never include its contents.
#[derive(Debug, PartialEq, Eq)]
pub enum ImportError {
    Read(String),
    NotText,
    Empty,
    UnknownFormat,
    BadCsv { line: usize },
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ImportError::Read(why) => write!(f, "couldn't read the file: {why}"),
            ImportError::NotText => write!(f, "that isn't a UTF-8 text (CSV) file"),
            ImportError::Empty => write!(f, "the file is empty"),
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

/// Logins read from a CSV, not yet compared with the vault.
pub struct ParsedCsv {
    pub format: CsvFormat,
    entries: Vec<Entry>,
    /// Rows that can't become a login: no password, or not a login item.
    unusable: usize,
}

impl ParsedCsv {
    pub fn unusable(&self) -> usize {
        self.unusable
    }
}

/// What an import would do, to show before anything is changed.
pub struct ImportPlan {
    pub format: CsvFormat,
    entries: Vec<Entry>,
    pub duplicates: usize,
    pub unusable: usize,
}

impl ImportPlan {
    /// How many logins would be added.
    pub fn new_logins(&self) -> usize {
        self.entries.len()
    }

    /// The question to ask first, like "Import 42 logins, skip 3 duplicates?".
    pub fn question(&self) -> String {
        let n = self.entries.len();
        let mut text = format!("Import {n} login{}", plural(n));
        let mut skips = Vec::new();
        if self.duplicates > 0 {
            skips.push(format!("{} duplicate{}", self.duplicates, plural(self.duplicates)));
        }
        if self.unusable > 0 {
            skips.push(format!("{} unusable row{}", self.unusable, plural(self.unusable)));
        }
        if !skips.is_empty() {
            text.push_str(", skip ");
            text.push_str(&skips.join(" and "));
        }
        text.push('?');
        text
    }

    /// Add the logins to the vault and return how many were added. The caller saves.
    pub fn apply(self, vault: &mut Vault) -> usize {
        let added = self.entries.len();
        for entry in self.entries {
            vault.add_entry(entry);
        }
        added
    }
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

/// Read and parse an export file.
pub fn parse_file(path: &Path) -> Result<ParsedCsv, ImportError> {
    let bytes = Zeroizing::new(std::fs::read(path).map_err(|e| ImportError::Read(e.to_string()))?);
    parse(&bytes)
}

/// Parse the bytes of an export, picking the format from its header row.
pub fn parse(bytes: &[u8]) -> Result<ParsedCsv, ImportError> {
    let text = std::str::from_utf8(bytes).map_err(|_| ImportError::NotText)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let rows = read_rows(text)?;
    let (header, data) = rows.0.split_first().ok_or(ImportError::Empty)?;
    let header: Vec<String> = header.iter().map(|h| h.trim().to_lowercase()).collect();
    let format = detect(&header).ok_or(ImportError::UnknownFormat)?;
    let cols = Columns::new(&header);

    let mut entries = Vec::new();
    let mut unusable = 0;
    for row in data {
        match entry_from(format, &cols, row) {
            Some(entry) => entries.push(entry),
            None => unusable += 1,
        }
    }
    Ok(ParsedCsv { format, entries, unusable })
}

fn detect(header: &[String]) -> Option<CsvFormat> {
    let has = |name: &str| header.iter().any(|h| h == name);
    if has("login_uri") && has("login_password") {
        Some(CsvFormat::Bitwarden)
    } else if has("url") && has("username") && has("password") {
        Some(if has("name") { CsvFormat::ChromeEdge } else { CsvFormat::Firefox })
    } else {
        None
    }
}

/// Column positions by header name.
struct Columns<'a>(&'a [String]);

impl<'a> Columns<'a> {
    fn new(header: &'a [String]) -> Self {
        Columns(header)
    }

    /// The value in the named column, or "" if the column or the cell is missing.
    fn get<'r>(&self, row: &'r [String], name: &str) -> &'r str {
        self.0.iter().position(|h| h == name).and_then(|i| row.get(i)).map_or("", |s| s.trim())
    }
}

fn entry_from(format: CsvFormat, cols: &Columns, row: &[String]) -> Option<Entry> {
    let (name, url, username, password, notes, totp) = match format {
        CsvFormat::ChromeEdge => (
            cols.get(row, "name"),
            cols.get(row, "url"),
            cols.get(row, "username"),
            cols.get(row, "password"),
            cols.get(row, "note"),
            "",
        ),
        CsvFormat::Firefox => {
            ("", cols.get(row, "url"), cols.get(row, "username"), cols.get(row, "password"), "", "")
        }
        CsvFormat::Bitwarden => {
            let kind = cols.get(row, "type");
            if !kind.is_empty() && !kind.eq_ignore_ascii_case("login") {
                return None;
            }
            // More than one address comes as lines; the first is the main one.
            let uri = cols.get(row, "login_uri").lines().next().unwrap_or("");
            (
                cols.get(row, "name"),
                uri,
                cols.get(row, "login_username"),
                cols.get(row, "login_password"),
                cols.get(row, "notes"),
                cols.get(row, "login_totp"),
            )
        }
    };
    if password.is_empty() {
        return None;
    }
    let name = if name.is_empty() {
        match site_key(url) {
            site if site.is_empty() => "Imported login".to_string(),
            site => site,
        }
    } else {
        name.to_string()
    };
    let mut entry = Entry::new(&name, username, password);
    entry.url = url.to_string();
    entry.notes = notes.to_string();
    entry.totp_secret = totp_secret(totp);
    Some(entry)
}

/// The secret from an `otpauth://` link, or the text itself if it's a bare key.
fn totp_secret(text: &str) -> String {
    let text = text.trim();
    let secret = match text.split_once("secret=") {
        Some((_, rest)) => rest.split('&').next().unwrap_or(""),
        None => text,
    };
    secret.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_uppercase()
}

/// A site reduced to its host, so "https://www.Example.com/login" and
/// "example.com" count as the same site.
fn site_key(text: &str) -> String {
    let lower = text.trim().to_lowercase();
    let rest = lower.split_once("://").map_or(lower.as_str(), |(_, rest)| rest);
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    host.strip_prefix("www.").unwrap_or(host).to_string()
}

/// The site an existing entry belongs to: its address, or its name if it has none.
fn entry_site(entry: &Entry) -> String {
    site_key(if entry.url.is_empty() { &entry.name } else { &entry.url })
}

/// Compare the parsed logins with the vault: drop exact duplicates (same site,
/// username and password) and give the rest names that don't replace anything.
pub fn plan(vault: &Vault, parsed: ParsedCsv) -> ImportPlan {
    enum Seen {
        Vault(usize),
        New(usize),
    }
    let mut taken: HashSet<String> =
        vault.entries().iter().map(|e| e.name.to_lowercase()).collect();
    let mut seen: HashMap<(String, String), Vec<Seen>> = HashMap::new();
    for (i, e) in vault.entries().iter().enumerate() {
        seen.entry((entry_site(e), e.username.clone())).or_default().push(Seen::Vault(i));
    }

    let ParsedCsv { format, entries, unusable } = parsed;
    let mut accepted: Vec<Entry> = Vec::new();
    let mut duplicates = 0;
    for mut entry in entries {
        let key = (entry_site(&entry), entry.username.clone());
        let same = seen.get(&key).is_some_and(|list| {
            list.iter().any(|s| {
                let other = match s {
                    Seen::Vault(i) => &vault.entries()[*i],
                    Seen::New(i) => &accepted[*i],
                };
                other.password == entry.password
            })
        });
        if same {
            duplicates += 1;
            continue;
        }
        entry.name = unique_name(&entry.name, &entry.username, &taken);
        taken.insert(entry.name.to_lowercase());
        seen.entry(key).or_default().push(Seen::New(accepted.len()));
        accepted.push(entry);
    }
    ImportPlan { format, entries: accepted, duplicates, unusable }
}

/// `name`, or "name (username)", or "name (2)" and so on, whichever is free.
fn unique_name(name: &str, username: &str, taken: &HashSet<String>) -> String {
    let free = |n: &str| !taken.contains(&n.to_lowercase());
    if free(name) {
        return name.to_string();
    }
    if !username.is_empty() {
        let with_user = format!("{name} ({username})");
        if free(&with_user) {
            return with_user;
        }
    }
    (2..)
        .map(|n| format!("{name} ({n})"))
        .find(|candidate| free(candidate))
        .expect("an unused number exists")
}

/// The rows of a CSV file. Wiped when dropped, since they hold passwords.
struct Rows(Vec<Vec<String>>);

impl Drop for Rows {
    fn drop(&mut self) {
        for row in &mut self.0 {
            for cell in row {
                cell.zeroize();
            }
        }
    }
}

/// Split CSV text into rows: quoted values may hold commas, line breaks and
/// doubled quotes. Blank lines are skipped.
fn read_rows(text: &str) -> Result<Rows, ImportError> {
    let mut rows = Rows(Vec::new());
    let mut row: Vec<String> = Vec::new();
    let mut cell = String::new();
    let mut in_quotes = false;
    let mut quote_line = 1;
    let mut line = 1;
    let mut chars = text.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '\n' {
            line += 1;
        }
        if in_quotes {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    chars.next();
                    cell.push('"');
                }
                '"' => in_quotes = false,
                '\r' if chars.peek() == Some(&'\n') => {}
                _ => cell.push(c),
            }
            continue;
        }
        match c {
            '"' if cell.is_empty() => {
                in_quotes = true;
                quote_line = line;
            }
            ',' => row.push(std::mem::take(&mut cell)),
            '\r' => {}
            '\n' => {
                row.push(std::mem::take(&mut cell));
                finish_row(&mut rows, std::mem::take(&mut row));
            }
            _ => cell.push(c),
        }
    }
    if in_quotes {
        cell.zeroize();
        return Err(ImportError::BadCsv { line: quote_line });
    }
    if !cell.is_empty() || !row.is_empty() {
        row.push(cell);
        finish_row(&mut rows, row);
    }
    Ok(rows)
}

fn finish_row(rows: &mut Rows, row: Vec<String>) {
    let blank = row.len() == 1 && row[0].trim().is_empty();
    if !blank {
        rows.0.push(row);
    }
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
        assert_eq!(parsed.unusable(), 2);
        let first = &parsed.entries[0];
        assert_eq!(first.name, "Fake Forum");
        assert_eq!(first.url, "https://forum.example.net");
        assert_eq!(first.totp_secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(parsed.entries[1].totp_secret, "KRSXG5CTMVRXEZLU");
    }

    #[test]
    fn a_byte_order_mark_and_windows_line_endings_are_fine() {
        let text = "\u{feff}name,url,username,password\r\nSite,https://s.example,me,pw-1\r\n";
        let parsed = parse(text.as_bytes()).unwrap();
        assert_eq!(parsed.entries.len(), 1);
        assert_eq!(parsed.entries[0].password, "pw-1");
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
        assert_eq!((result.new_logins(), result.duplicates), (1, 1));
        assert_eq!(result.question(), "Import 1 login, skip 1 duplicate?");

        // Same site and username but a different password is not a duplicate.
        let mut vault = self::vault();
        vault.add_entry(Entry::new("mail.example.com", "bob@example.com", "an older password"));
        let result = plan(&vault, parse(FIREFOX).unwrap());
        assert_eq!((result.new_logins(), result.duplicates), (2, 0));
    }

    #[test]
    fn repeats_inside_the_file_count_as_duplicates() {
        let text = "name,url,username,password\nA,https://a.example,me,pw\nA,https://www.a.example/,me,pw\n";
        let result = plan(&vault(), parse(text.as_bytes()).unwrap());
        assert_eq!((result.new_logins(), result.duplicates), (1, 1));
    }

    #[test]
    fn imported_logins_never_replace_existing_ones() {
        let mut vault = vault();
        vault.add_entry(Entry::new("Example Shop", "someone", "keep me"));
        let text = "name,url,username,password\nExample Shop,https://shop.example,ann,pw-a\nExample Shop,https://shop.example,bea,pw-b\nExample Shop,https://shop.example,ann,pw-c\n";
        let result = plan(&vault, parse(text.as_bytes()).unwrap());
        assert_eq!(result.apply(&mut vault), 3);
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
        let make = |entries: usize, duplicates, unusable| ImportPlan {
            format: CsvFormat::Firefox,
            entries: (0..entries).map(|i| Entry::new(&format!("n{i}"), "", "p")).collect(),
            duplicates,
            unusable,
        };
        assert_eq!(make(42, 3, 0).question(), "Import 42 logins, skip 3 duplicates?");
        assert_eq!(make(2, 0, 0).question(), "Import 2 logins?");
        assert_eq!(
            make(1, 1, 2).question(),
            "Import 1 login, skip 1 duplicate and 2 unusable rows?"
        );
    }
}
