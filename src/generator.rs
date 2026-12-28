use std::sync::LazyLock;

use chacha20poly1305::aead::OsRng;
use chacha20poly1305::aead::rand_core::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

const CHARACTERS: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&*+-=?@^_~";

const LETTERS_END: usize = 52;
const DIGITS_END: usize = 62;

pub const MIN_LENGTH: usize = 8;
pub const MAX_LENGTH: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordOptions {
    pub digits: bool,
    pub symbols: bool,
}

// The EFF large word list as published: a dice roll and a word on each line. No
// word is the start of another, so two different picks never spell the same phrase.
const WORD_FILE: &str = include_str!("../assets/words/eff_large_wordlist.txt");
const WORD_LENGTHS: std::ops::RangeInclusive<usize> = 3..=9;

static WORDS: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
    let mut words: Vec<&str> =
        WORD_FILE.lines().filter_map(|line| line.split_once('\t')).map(|(_, word)| word).collect();
    words.sort_unstable();
    words
});

pub const MIN_WORDS: usize = 4;
pub const MAX_WORDS: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Separator {
    Dash,
    Space,
    Dot,
    Underscore,
}

impl Separator {
    pub fn as_char(self) -> char {
        match self {
            Separator::Dash => '-',
            Separator::Space => ' ',
            Separator::Dot => '.',
            Separator::Underscore => '_',
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassphraseOptions {
    pub words: usize,
    pub separator: Separator,
    pub capitals: bool,
    pub number: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        PassphraseOptions { words: 6, separator: Separator::Dash, capitals: false, number: false }
    }
}

impl PassphraseOptions {
    fn count(self) -> usize {
        self.words.clamp(MIN_WORDS, MAX_WORDS)
    }

    // How much there is to guess for someone who knows the list and these options.
    // Capitals add nothing, because every word gets one.
    pub fn bits(self) -> f64 {
        let words = self.count() as f64;
        let number = if self.number { (10.0 * words).log2() } else { 0.0 };
        words * word_bits() + number
    }
}

pub fn word_bits() -> f64 {
    (WORDS.len() as f64).log2()
}

// The length of the listed word that `text` starts with. It has to be lower case.
pub(crate) fn word_at(text: &str) -> Option<usize> {
    let listed = |word: &str| WORDS.binary_search(&word).is_ok();
    WORD_LENGTHS.into_iter().find(|&length| text.get(..length).is_some_and(listed))
}

pub fn generate_passphrase(opts: PassphraseOptions) -> Zeroizing<String> {
    let count = opts.count();
    // Big enough from the start, so that growing never leaves a copy behind.
    let mut phrase = Zeroizing::new(String::with_capacity(count * (WORD_LENGTHS.end() + 1) + 1));
    let numbered = opts.number.then(|| rand_below(count));
    for at in 0..count {
        if at > 0 {
            phrase.push(opts.separator.as_char());
        }
        let (first, rest) = WORDS[rand_below(WORDS.len())].split_at(1);
        if opts.capitals {
            phrase.extend(first.chars().map(|c| c.to_ascii_uppercase()));
        } else {
            phrase.push_str(first);
        }
        phrase.push_str(rest);
        if numbered == Some(at) {
            phrase.push(char::from(b'0' + rand_below(10) as u8));
        }
    }
    phrase
}

impl Default for PasswordOptions {
    fn default() -> Self {
        PasswordOptions { digits: true, symbols: true }
    }
}

// How much there is to guess in the likeliest password these options make. One
// character of each kind is certain, which costs a little compared with a free
// choice for every place.
pub fn password_bits(length: usize, opts: PasswordOptions) -> f64 {
    let length = length.clamp(MIN_LENGTH, MAX_LENGTH);
    let mut groups = vec![LETTERS_END];
    if opts.digits {
        groups.push(DIGITS_END - LETTERS_END);
    }
    if opts.symbols {
        groups.push(CHARACTERS.len() - DIGITS_END);
    }
    let kinds = groups.len();
    let alphabet: usize = groups.iter().sum();
    let mut bits = (length - kinds) as f64 * (alphabet as f64).log2();
    for (at, group) in groups.iter().enumerate() {
        // The certain ones can sit in (length - at) places. The likeliest password
        // has equally many of each kind, so that many of those places look alike.
        let alike = (length + at) / kinds;
        bits += (*group as f64).log2() + ((length - at) as f64 / alike as f64).log2();
    }
    bits
}

pub fn generate_password(length: usize) -> Zeroizing<String> {
    generate_password_with(length, PasswordOptions::default())
}

pub fn generate_password_with(length: usize, opts: PasswordOptions) -> Zeroizing<String> {
    let length = length.clamp(MIN_LENGTH, MAX_LENGTH);

    let letters = &CHARACTERS[..LETTERS_END];
    let digits = &CHARACTERS[LETTERS_END..DIGITS_END];
    let symbols = &CHARACTERS[DIGITS_END..];

    // Letters are always on; add the others if asked.
    let mut groups: Vec<&[u8]> = vec![letters];
    if opts.digits {
        groups.push(digits);
    }
    if opts.symbols {
        groups.push(symbols);
    }

    // The full alphabet is every enabled group joined together.
    let mut alphabet: Vec<u8> = Vec::new();
    for g in &groups {
        alphabet.extend_from_slice(g);
    }

    // Start with one guaranteed character from each group, then fill the rest
    // from the whole alphabet.
    let mut chars: Vec<u8> = Vec::with_capacity(length);
    for g in &groups {
        chars.push(g[rand_below(g.len())]);
    }
    while chars.len() < length {
        chars.push(alphabet[rand_below(alphabet.len())]);
    }

    // Fisher-Yates shuffle, so position doesn't leak which group a character
    // came from.
    for i in (1..chars.len()).rev() {
        let j = rand_below(i + 1);
        chars.swap(i, j);
    }

    let mut password = Zeroizing::new(String::with_capacity(chars.len()));
    for b in &chars {
        password.push(*b as char);
    }
    // Wipe the working buffer; the Zeroizing password is handed back.
    chars.zeroize();
    alphabet.zeroize();
    password
}

fn rand_below(n: usize) -> usize {
    below(n, || OsRng.next_u32())
}

// A plain remainder would favor the low numbers. The few draws at the top that
// cause this are thrown away.
fn below(n: usize, mut draw: impl FnMut() -> u32) -> usize {
    let n = n as u32;
    debug_assert!(n > 0);
    let limit = u32::MAX - u32::MAX % n;
    loop {
        let drawn = draw();
        if drawn < limit {
            return (drawn % n) as usize;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classes_present(pw: &str) -> (bool, bool, bool) {
        (
            pw.chars().any(|c| c.is_ascii_alphabetic()),
            pw.chars().any(|c| c.is_ascii_digit()),
            pw.chars().any(|c| !c.is_ascii_alphanumeric()),
        )
    }

    #[test]
    fn default_uses_all_three_groups() {
        // Over a long password, every enabled group should appear.
        let pw = generate_password(60);
        let (letters, digits, symbols) = classes_present(&pw);
        assert!(letters && digits && symbols);
        assert_eq!(pw.chars().count(), 60);
    }

    #[test]
    fn letters_only_has_no_digits_or_symbols() {
        let opts = PasswordOptions { digits: false, symbols: false };
        let pw = generate_password_with(40, opts);
        let (letters, digits, symbols) = classes_present(&pw);
        assert!(letters);
        assert!(!digits);
        assert!(!symbols);
    }

    #[test]
    fn no_symbols_still_has_letters_and_digits() {
        let opts = PasswordOptions { digits: true, symbols: false };
        let pw = generate_password_with(40, opts);
        let (_, _, symbols) = classes_present(&pw);
        assert!(!symbols);
        // With one guaranteed digit, a 40-char password will contain a digit.
        assert!(pw.chars().any(|c| c.is_ascii_digit()));
    }

    #[test]
    fn length_is_clamped() {
        assert_eq!(generate_password(2).chars().count(), MIN_LENGTH);
        assert_eq!(generate_password(9999).chars().count(), MAX_LENGTH);
    }

    #[test]
    fn the_word_list_is_the_published_one() {
        use sha2::{Digest, Sha256};
        // Git may have changed the line endings on Windows.
        let file = WORD_FILE.replace("\r\n", "\n");
        let digest = data_encoding::HEXLOWER.encode(&Sha256::digest(file));
        assert_eq!(digest, "addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e");
        assert_eq!(WORDS.len(), 7776);
        assert!(WORDS.iter().all(|word| WORD_LENGTHS.contains(&word.len())));
        // The strength figure counts on both. In a sorted list, a word that starts
        // another one comes right before a word that it starts.
        assert!(WORDS.windows(2).all(|pair| pair[0] < pair[1] && !pair[1].starts_with(pair[0])));
    }

    #[test]
    fn every_number_comes_from_equally_many_draws() {
        for n in [1u32, 2, 10, 52, 76, 7776] {
            let limit = u32::MAX - u32::MAX % n;
            assert_eq!(limit % n, 0);
            assert!(u32::MAX - limit < n, "it throws away too much for {n}");
            for start in [0, limit - n] {
                let mut seen: Vec<usize> =
                    (start..start + n).map(|drawn| below(n as usize, || drawn)).collect();
                seen.sort_unstable();
                assert!(seen.into_iter().eq(0..n as usize));
            }
            let mut draws = [u32::MAX, limit, 0].into_iter();
            assert_eq!(below(n as usize, || draws.next().unwrap()), 0);
            assert_eq!(draws.next(), None, "both draws at the top were thrown away");
        }
    }

    #[test]
    fn every_word_gets_picked() {
        let mut seen = vec![0u32; WORDS.len()];
        for _ in 0..WORDS.len() * 40 {
            seen[rand_below(WORDS.len())] += 1;
        }
        let (least, most) = (seen.iter().min().unwrap(), seen.iter().max().unwrap());
        assert!(*least > 5 && *most < 110, "40 each on average, but got {least} to {most}");
    }

    // Splits a phrase back into its words, and says if each had a capital.
    fn read_back(phrase: &str, separator: char) -> Vec<(String, bool)> {
        let mut rest = phrase;
        let mut found = Vec::new();
        while !rest.is_empty() {
            let length = word_at(&rest.to_ascii_lowercase()).expect(phrase);
            let (word, after) = rest.split_at(length);
            found.push((word.to_ascii_lowercase(), word.starts_with(|c: char| c.is_uppercase())));
            let after = after.trim_start_matches(|c: char| c.is_ascii_digit());
            rest = after.strip_prefix(separator).unwrap_or(after);
        }
        found
    }

    #[test]
    fn a_passphrase_is_what_the_options_say() {
        for separator in [Separator::Dash, Separator::Space, Separator::Dot, Separator::Underscore]
        {
            for words in MIN_WORDS..=MAX_WORDS {
                for (capitals, number) in
                    [(false, false), (true, false), (false, true), (true, true)]
                {
                    let opts = PassphraseOptions { words, separator, capitals, number };
                    let phrase = generate_passphrase(opts);
                    let found = read_back(&phrase, separator.as_char());
                    assert_eq!(found.len(), words, "{}", *phrase);
                    assert!(found.iter().all(|(_, capital)| *capital == capitals));
                    let digits = phrase.chars().filter(char::is_ascii_digit).count();
                    assert_eq!(digits, usize::from(number));
                }
            }
        }
        let count = |words| {
            let opts = PassphraseOptions { words, ..Default::default() };
            read_back(&generate_passphrase(opts), '-').len()
        };
        assert_eq!((count(0), count(99)), (MIN_WORDS, MAX_WORDS));
    }

    #[test]
    fn the_passphrase_figure_counts_only_what_is_random() {
        let plain = PassphraseOptions::default();
        assert!((plain.bits() - 6.0 * 7776f64.log2()).abs() < 1e-9);
        let styled = PassphraseOptions { capitals: true, separator: Separator::Dot, ..plain };
        assert_eq!(styled.bits(), plain.bits());
        // Ten digits after any of six words.
        let numbered = PassphraseOptions { number: true, ..plain };
        assert!((numbered.bits() - plain.bits() - 60f64.log2()).abs() < 1e-9);
    }

    #[test]
    fn the_password_figure_matches_the_likeliest_password() {
        let letters = PasswordOptions { digits: false, symbols: false };
        assert!((password_bits(20, letters) - 20.0 * 52f64.log2()).abs() < 1e-9);

        // Follows the generator for one password with these many of each kind: which
        // of its characters were the certain ones, and where the shuffle put them.
        let chance = |counts: [usize; 3]| {
            let length: usize = counts.iter().sum();
            let certain = counts.iter().product::<usize>() as f64
                / (length * (length - 1) * (length - 2)) as f64;
            let free = 76f64.powi(length as i32 - 3);
            certain / (52.0 * 10.0 * 14.0) / free
        };
        for length in [8, 9, 10, 20] {
            let likeliest = (1..length - 1)
                .flat_map(|a| (1..length - a).map(move |b| [a, b, length - a - b]))
                .map(chance)
                .fold(0.0, f64::max);
            let bits = password_bits(length, PasswordOptions::default());
            assert!((bits + likeliest.log2()).abs() < 1e-6, "{length}: {bits}");
            assert!(bits < length as f64 * 76f64.log2());
        }
    }
}
