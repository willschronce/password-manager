use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::generator::{
    MAX_WORDS, MIN_LENGTH, MIN_WORDS, PassphraseOptions, PasswordOptions, Separator, password_bits,
};
use crate::location;

pub const FILE_NAME: &str = "settings.json";
pub const LONGEST_PASSWORD: usize = 64;
pub const SMALLEST_WINDOW: [u32; 2] = [760, 520];
const LARGEST_WINDOW: [u32; 2] = [7680, 4320];
const LARGEST_FILE: u64 = 64 * 1024;

// Only choices that say nothing about the logins. There is no text in here on
// purpose, so a path, a name or a secret has no place to go.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub theme: Theme,
    pub generator: Generator,
    pub window: [u32; 2],
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    #[default]
    Password,
    Words,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Generator {
    pub kind: Kind,
    pub length: usize,
    pub digits: bool,
    pub symbols: bool,
    pub words: usize,
    pub separator: Separator,
    pub capitals: bool,
    pub number: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { theme: Theme::default(), generator: Generator::default(), window: [900, 600] }
    }
}

impl Default for Generator {
    fn default() -> Self {
        let password = PasswordOptions::default();
        let PassphraseOptions { words, separator, capitals, number } = PassphraseOptions::default();
        Generator {
            kind: Kind::default(),
            length: 20,
            digits: password.digits,
            symbols: password.symbols,
            words,
            separator,
            capitals,
            number,
        }
    }
}

impl Generator {
    pub fn password(&self) -> PasswordOptions {
        PasswordOptions { digits: self.digits, symbols: self.symbols }
    }

    pub fn passphrase(&self) -> PassphraseOptions {
        PassphraseOptions {
            words: self.words,
            separator: self.separator,
            capitals: self.capitals,
            number: self.number,
        }
    }

    pub fn bits(&self) -> f64 {
        match self.kind {
            Kind::Password => password_bits(self.length, self.password()),
            Kind::Words => self.passphrase().bits(),
        }
    }
}

impl Settings {
    // Whatever is wrong with the file, the app has to start.
    pub fn load(folder: &Path) -> Settings {
        read(&folder.join(FILE_NAME)).unwrap_or_default().within_limits()
    }

    pub fn save(&self, folder: &Path) -> io::Result<()> {
        let path = folder.join(FILE_NAME);
        // Saving puts a new file in its place, which some systems allow even then.
        if fs::metadata(&path).is_ok_and(|file| file.permissions().readonly()) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "the file is read-only"));
        }
        location::write_private(&path, &serde_json::to_vec_pretty(self)?)
    }

    fn within_limits(mut self) -> Settings {
        let generator = &mut self.generator;
        generator.length = generator.length.clamp(MIN_LENGTH, LONGEST_PASSWORD);
        generator.words = generator.words.clamp(MIN_WORDS, MAX_WORDS);
        for (side, size) in self.window.iter_mut().enumerate() {
            *size = (*size).clamp(SMALLEST_WINDOW[side], LARGEST_WINDOW[side]);
        }
        self
    }
}

fn read(path: &Path) -> Option<Settings> {
    // Opening something else, such as a pipe, could wait forever.
    if !fs::metadata(path).ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    File::open(path).ok()?.take(LARGEST_FILE).read_to_end(&mut bytes).ok()?;
    serde_json::from_slice(&bytes).ok()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn folder(name: &str) -> PathBuf {
        let folder =
            std::env::temp_dir().join(format!("pm-settings-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(&folder).unwrap();
        folder
    }

    fn changed() -> Settings {
        Settings {
            theme: Theme::Light,
            generator: Generator {
                kind: Kind::Words,
                length: 32,
                digits: false,
                symbols: false,
                words: 8,
                separator: Separator::Underscore,
                capitals: true,
                number: true,
            },
            window: [1200, 800],
        }
    }

    #[test]
    fn choices_come_back_the_next_time() {
        let folder = folder("round").join("made on the first save");
        assert_eq!(Settings::load(&folder), Settings::default());
        changed().save(&folder).unwrap();
        assert_eq!(Settings::load(&folder), changed());
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 1, "no leftovers");
    }

    #[test]
    fn a_damaged_file_means_the_defaults() {
        let folder = folder("damaged");
        let path = folder.join(FILE_NAME);
        let good = serde_json::to_vec(&changed()).unwrap();
        for bytes in [
            &b""[..],
            b"\0\0\0\0",
            b"\xff\xfe{}",
            b"null",
            b"[]",
            &good[..good.len() / 2],
            br#"{"theme":"purple"}"#,
            br#"{"window":[1]}"#,
            br#"{"window":[-5,1e999]}"#,
            br#"{"generator":{"words":"many"}}"#,
        ] {
            fs::write(&path, bytes).unwrap();
            assert_eq!(Settings::load(&folder), Settings::default(), "{bytes:?}");
        }
        changed().save(&folder).unwrap();
        assert_eq!(Settings::load(&folder), changed(), "a damaged file can be replaced");

        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert_eq!(Settings::load(&folder), Settings::default());
        assert!(changed().save(&folder).is_err());
    }

    #[test]
    fn odd_values_are_brought_within_limits_and_missing_ones_filled_in() {
        let folder = folder("limits");
        let text = r#"{"theme":"dark","window":[1,999999],"later":"unknown",
                       "generator":{"words":900,"length":0}}"#;
        fs::write(folder.join(FILE_NAME), text).unwrap();
        let settings = Settings::load(&folder);
        assert_eq!(settings.theme, Theme::Dark);
        assert_eq!(settings.window, [SMALLEST_WINDOW[0], LARGEST_WINDOW[1]]);
        assert_eq!((settings.generator.words, settings.generator.length), (MAX_WORDS, MIN_LENGTH));
        assert!(settings.generator.digits);
    }

    #[test]
    fn a_read_only_file_is_read_but_never_replaced() {
        let folder = folder("read-only");
        let path = folder.join(FILE_NAME);
        changed().save(&folder).unwrap();
        let writable = fs::metadata(&path).unwrap().permissions();
        let mut locked = writable.clone();
        locked.set_readonly(true);
        fs::set_permissions(&path, locked).unwrap();

        assert_eq!(Settings::load(&folder), changed());
        assert!(Settings::default().save(&folder).is_err());
        assert_eq!(Settings::load(&folder), changed());
        fs::set_permissions(&path, writable).unwrap();
    }

    #[test]
    fn the_file_holds_these_choices_and_nothing_else() {
        let folder = folder("contents");
        changed().save(&folder).unwrap();
        let text = fs::read_to_string(folder.join(FILE_NAME)).unwrap();
        let saved: serde_json::Value = serde_json::from_str(&text).unwrap();
        let expected = serde_json::json!({
            "theme": "light",
            "generator": {
                "kind": "words", "length": 32, "digits": false, "symbols": false,
                "words": 8, "separator": "underscore", "capitals": true, "number": true,
            },
            "window": [1200, 800],
        });
        assert_eq!(saved, expected);
    }
}
