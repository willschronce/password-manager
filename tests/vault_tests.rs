//! The four tests for milestone 1.
//!
//! A "test" is a small function that uses our code and then checks that the
//! result is what we expect. If a check fails, the test fails, and `cargo test`
//! tells you which one and why. Run them all with:
//!
//!     cargo test
//!
//! Each test below proves one promise the vault makes:
//!   1. Creating a vault works, and the file it writes contains no plain secrets.
//!   2. The right master password unlocks it and gives back what we saved.
//!   3. A wrong master password does NOT unlock it.
//!   4. If anyone edits even one byte of the file, it refuses to open.

// Bring in the pieces of our library that these tests use.
// `password_manager` is our project's name (Cargo swaps the dash for an underscore).
use password_manager::{Entry, KdfParams, Vault, VaultError};

// The master password we use in every test. In real life this would come from
// the person typing it in, never from the code.
const MASTER: &str = "correct horse battery staple";

/// A small helper so each test doesn't repeat the same setup.
/// It makes a brand-new vault with one entry in it and returns the vault file's
/// bytes (exactly what would be written to disk).
fn make_vault_file() -> Vec<u8> {
    // `KdfParams::fast_for_tests()` uses light Argon2 settings so the tests run
    // in a blink. Real vaults use `KdfParams::recommended()`, which is much
    // heavier on purpose. See src/format.rs for why.
    let mut vault =
        Vault::create(MASTER, KdfParams::fast_for_tests()).expect("creating a vault should work");

    vault.add_entry(Entry {
        name: "Email".to_string(),
        username: "will@example.com".to_string(),
        password: "hunter2-but-longer".to_string(),
        url: "https://mail.example.com".to_string(),
        notes: "my test entry".to_string(),
        totp_secret: String::new(),
        updated_at: 0,
    });

    // `to_bytes` encrypts everything and lays it out in the vault file format.
    vault.to_bytes().expect("saving a vault should work")
}

/// Small helper: does `haystack` contain the bytes of `needle` anywhere?
fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle.as_bytes())
}

// `#[test]` marks a function as a test, so `cargo test` knows to run it.

/// Test 1: create a vault, save it to a real file, and check the file looks right.
#[test]
fn create_writes_a_vault_file_with_no_plain_secrets() {
    let bytes = make_vault_file();

    // The file starts with our "magic bytes", the label that says
    // "this is one of our vault files".
    assert_eq!(&bytes[0..4], b"PWVT");

    // None of the secrets should appear anywhere in the file in readable form.
    assert!(!contains(&bytes, MASTER), "master password leaked into the file");
    assert!(!contains(&bytes, "hunter2-but-longer"), "entry password leaked");
    assert!(!contains(&bytes, "will@example.com"), "username leaked");

    // Also save it through the real file-saving code and read it back,
    // to prove the "write to disk" path works too.
    let path = std::env::temp_dir().join("pm-test-create.vault");
    let mut vault = Vault::create(MASTER, KdfParams::fast_for_tests()).unwrap();
    vault.add_entry(Entry::new("Bank", "will", "s3cret!"));
    vault.save_to_file(&path).expect("saving to a file should work");

    let on_disk = std::fs::read(&path).expect("the file should exist");
    assert_eq!(&on_disk[0..4], b"PWVT");
    assert!(!contains(&on_disk, "s3cret!"), "entry password leaked to disk");

    // Clean up after ourselves.
    std::fs::remove_file(&path).ok();
}

/// Test 2: the right password unlocks the vault and we get our entry back.
#[test]
fn right_password_unlocks_and_returns_entries() {
    let bytes = make_vault_file();

    let vault = Vault::unlock(&bytes, MASTER).expect("the right password should unlock");

    assert_eq!(vault.entries().len(), 1);
    let entry = &vault.entries()[0];
    assert_eq!(entry.name, "Email");
    assert_eq!(entry.username, "will@example.com");
    assert_eq!(entry.password, "hunter2-but-longer");
    assert_eq!(entry.url, "https://mail.example.com");
    assert_eq!(entry.notes, "my test entry");
}

/// Test 3: a wrong password must fail, with the one deliberately vague error.
#[test]
fn wrong_password_fails() {
    let bytes = make_vault_file();

    let result = Vault::unlock(&bytes, "correct horse battery stapler");

    // `matches!` checks that the result is exactly this kind of error.
    assert!(
        matches!(result, Err(VaultError::WrongPasswordOrDamaged)),
        "a wrong password must not unlock the vault"
    );
}

/// Test 4: change one byte of the file and it must refuse to open,
/// even with the right password.
#[test]
fn edited_file_fails() {
    let original = make_vault_file();

    // First, flip one byte near the end, inside the encrypted entries.
    let mut edited = original.clone();
    let last = edited.len() - 1;
    edited[last] ^= 0x01; // `^=` flips bits; 0x01 flips the lowest bit.
    assert!(
        matches!(Vault::unlock(&edited, MASTER), Err(VaultError::WrongPasswordOrDamaged)),
        "an edited entries section must be detected"
    );

    // Second, flip one byte in the header (the data nonce, at byte 112).
    // The header is protected too, because it's the "associated data"
    // checked along with the encrypted entries.
    let mut edited = original.clone();
    edited[112] ^= 0x01;
    assert!(
        matches!(Vault::unlock(&edited, MASTER), Err(VaultError::WrongPasswordOrDamaged)),
        "an edited header must be detected"
    );

    // Third, cut the file short. That must fail cleanly, not crash.
    let truncated = &original[..50];
    assert!(Vault::unlock(truncated, MASTER).is_err(), "a cut-off file must not open");
}

/// Test 5: a two-factor secret survives saving and unlocking, and an entry
/// saved before 2FA existed (no secret) still loads, with an empty secret.
#[test]
fn totp_secret_round_trips_and_old_entries_still_load() {
    let mut vault = Vault::create(MASTER, KdfParams::fast_for_tests()).unwrap();

    // One login with a 2FA secret, one without (standing in for an old entry).
    let mut with_2fa = Entry::new("Email", "will@example.com", "pw");
    with_2fa.totp_secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_string();
    vault.add_entry(with_2fa);
    vault.add_entry(Entry::new("Bank", "will", "pw2"));

    let bytes = vault.to_bytes().unwrap();
    // The secret must not sit in the file in readable form.
    assert!(!contains(&bytes, "GEZDGNBVGY3TQOJQ"), "2FA secret leaked into the file");

    let reopened = Vault::unlock(&bytes, MASTER).unwrap();
    assert_eq!(reopened.find("Email").unwrap().totp_secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    assert_eq!(
        reopened.find("Bank").unwrap().totp_secret,
        "",
        "a login with no 2FA has an empty secret"
    );
}
