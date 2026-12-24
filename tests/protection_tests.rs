use std::thread;
use std::time::Duration;

use password_manager::{
    Entry, HardwareKey, HardwareMethod, KdfParams, Session, Vault, VaultError, generate_password,
};
use zeroize::Zeroizing;

const MASTER: &str = "correct horse battery staple";

struct FakeKey {
    secret: u8,
    method: HardwareMethod,
}

impl FakeKey {
    fn fido2(secret: u8) -> Self {
        FakeKey { secret, method: HardwareMethod::Fido2 }
    }

    fn challenge_response(secret: u8) -> Self {
        FakeKey { secret, method: HardwareMethod::ChallengeResponse }
    }
}

impl HardwareKey for FakeKey {
    fn method(&self) -> HardwareMethod {
        self.method
    }

    fn enroll(&self) -> Result<Vec<u8>, VaultError> {
        match self.method {
            // Pretend the key created a credential id when the vault was set up.
            HardwareMethod::Fido2 => Ok(vec![0xAB, 0xCD, self.secret]),
            // Challenge-response keys need no handle.
            HardwareMethod::ChallengeResponse => Ok(Vec::new()),
        }
    }

    fn respond(&self, handle: &[u8], challenge: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let answer: Vec<u8> = challenge
            .iter()
            .chain(handle.iter())
            .map(|b| b ^ self.secret)
            .chain([self.secret; 4])
            .collect();
        Ok(Zeroizing::new(answer))
    }
}

fn vault_with_one_entry() -> Vault {
    let mut vault = Vault::create(MASTER, KdfParams::fast_for_tests()).unwrap();
    vault.add_entry(Entry::new("Email", "alex", "hunter2-but-longer"));
    vault
}

// ----- Auto-lock -----

#[test]
fn session_locks_itself_after_the_idle_time() {
    let mut session = Session::new(vault_with_one_entry(), Duration::from_millis(100));

    // Used straight away: still unlocked.
    assert!(session.vault().is_some());

    // Wait longer than the idle time, then try again: it must be locked.
    thread::sleep(Duration::from_millis(200));
    assert!(session.vault().is_none(), "the session should have locked itself");
    assert!(session.is_locked());
}

#[test]
fn using_the_session_resets_the_idle_timer() {
    let mut session = Session::new(vault_with_one_entry(), Duration::from_millis(300));

    // Use it every 100 ms for half a second. Each use resets the timer, so it
    // never reaches 300 ms of idleness and stays unlocked.
    for _ in 0..5 {
        thread::sleep(Duration::from_millis(100));
        assert!(session.vault().is_some(), "regular use should keep it unlocked");
    }
}

#[test]
fn peeking_does_not_reset_the_idle_timer() {
    // The desktop app looks at the vault on every redraw. That must NOT keep
    // it unlocked forever.
    let mut session = Session::new(vault_with_one_entry(), Duration::from_millis(300));
    for _ in 0..3 {
        thread::sleep(Duration::from_millis(100));
        let _ = session.peek();
    }
    thread::sleep(Duration::from_millis(100));
    assert!(session.peek().is_none(), "peeking should not have kept it unlocked");
    assert!(session.is_locked());
}

#[test]
fn touching_resets_the_timer_but_cannot_revive_an_expired_session() {
    let mut session = Session::new(vault_with_one_entry(), Duration::from_millis(300));

    // Activity every 100 ms keeps it open.
    for _ in 0..5 {
        thread::sleep(Duration::from_millis(100));
        session.touch();
        assert!(!session.check_idle(), "activity should keep it unlocked");
    }

    // Once the time runs out, a late touch must not bring it back.
    thread::sleep(Duration::from_millis(400));
    session.touch();
    assert!(session.is_locked());
    assert!(session.peek().is_none());
}

#[test]
fn locking_by_hand_works() {
    let mut session = Session::new(vault_with_one_entry(), Duration::from_secs(60));
    session.lock();
    assert!(session.vault().is_none());
}

// ----- Hardware key -----

#[test]
fn hardware_key_vault_needs_the_key() {
    let key = FakeKey::fido2(42);
    let mut vault =
        Vault::create_with_key(MASTER, KdfParams::fast_for_tests(), Some(&key)).unwrap();
    vault.add_entry(Entry::new("Email", "alex", "hunter2-but-longer"));
    let file = vault.to_bytes().unwrap();

    // The header says a key is needed.
    assert!(Vault::needs_hardware_key(&file).unwrap());

    // Password + the right key: opens.
    let opened = Vault::unlock_with_key(&file, MASTER, Some(&key)).expect("right key should work");
    assert_eq!(opened.entries()[0].password, "hunter2-but-longer");

    // Password but no key: refused, with a clear reason.
    assert!(matches!(Vault::unlock(&file, MASTER), Err(VaultError::HardwareKeyRequired)));

    // Password + a different key: refused.
    let other_key = FakeKey::fido2(7);
    assert!(matches!(
        Vault::unlock_with_key(&file, MASTER, Some(&other_key)),
        Err(VaultError::WrongPasswordOrDamaged)
    ));

    // The right key but the wrong password: refused.
    assert!(matches!(
        Vault::unlock_with_key(&file, "wrong password here", Some(&key)),
        Err(VaultError::WrongPasswordOrDamaged)
    ));
}

#[test]
fn switching_off_the_hardware_key_flag_does_not_help_an_attacker() {
    // Use the older challenge-response method here, where a single flag bit is
    // set, so we can test clearing just that bit.
    let key = FakeKey::challenge_response(42);
    let vault = Vault::create_with_key(MASTER, KdfParams::fast_for_tests(), Some(&key)).unwrap();
    let mut file = vault.to_bytes().unwrap();

    // The flags live at byte 6. Clear the "needs a hardware key" bit, as an
    // attacker might, hoping the app then skips asking for the key.
    file[6] &= !0x01;
    assert!(!Vault::needs_hardware_key(&file).unwrap());

    // It still can't be opened with just the password, because the flags are
    // part of the protected header and the key answer was mixed into the key.
    assert!(matches!(Vault::unlock(&file, MASTER), Err(VaultError::WrongPasswordOrDamaged)));
}

#[test]
fn a_fido2_vault_records_its_method_and_a_handle() {
    let key = FakeKey::fido2(42);
    let vault = Vault::create_with_key(MASTER, KdfParams::fast_for_tests(), Some(&key)).unwrap();
    let file = vault.to_bytes().unwrap();

    // The file knows it was made with FIDO2, and unlocking reports the same.
    assert_eq!(Vault::hardware_method(&file).unwrap(), Some(HardwareMethod::Fido2));
    let opened = Vault::unlock_with_key(&file, MASTER, Some(&key)).unwrap();
    assert_eq!(opened.hardware_method_used(), Some(HardwareMethod::Fido2));
}

#[test]
fn clearing_just_the_hardware_flag_on_a_fido2_vault_is_rejected() {
    // A FIDO2 vault sets two flag bits. Clearing only the "needs a hardware
    // key" bit leaves the FIDO2 bit on with nothing to back it, which is not a
    // combination we ever write, so the file is rejected as damaged rather than
    // quietly opened without the key.
    let key = FakeKey::fido2(42);
    let vault = Vault::create_with_key(MASTER, KdfParams::fast_for_tests(), Some(&key)).unwrap();
    let mut file = vault.to_bytes().unwrap();

    file[6] &= !0x01;
    assert!(Vault::needs_hardware_key(&file).is_err());
    assert!(Vault::unlock(&file, MASTER).is_err());
}

#[test]
fn password_only_vault_needs_no_key() {
    let file = vault_with_one_entry().to_bytes().unwrap();
    assert!(!Vault::needs_hardware_key(&file).unwrap());
    assert!(Vault::unlock(&file, MASTER).is_ok());
}

// ----- Changing the master password -----

#[test]
fn changing_the_master_password_keeps_the_entries() {
    let mut vault = vault_with_one_entry();
    vault.change_master_password("a brand new master password", None).unwrap();
    let file = vault.to_bytes().unwrap();

    // The old password no longer works...
    assert!(matches!(Vault::unlock(&file, MASTER), Err(VaultError::WrongPasswordOrDamaged)));

    // ...the new one does, and the entry is still there.
    let opened = Vault::unlock(&file, "a brand new master password").unwrap();
    assert_eq!(opened.entries()[0].password, "hunter2-but-longer");
}

#[test]
fn an_old_copy_no_longer_reads_what_is_saved_after_a_password_change() {
    let mut vault = vault_with_one_entry();
    let old_copy = Vault::unlock(&vault.to_bytes().unwrap(), MASTER).unwrap();

    vault.change_master_password("a brand new master password", None).unwrap();
    vault.add_entry(Entry::new("Bank", "alex", "added later"));
    let file = vault.to_bytes().unwrap();

    assert_eq!(old_copy.count_entries_in(&file), None, "the old vault key still works");
    assert_eq!(vault.count_entries_in(&file), Some(2));
}

#[test]
fn a_password_change_that_fails_leaves_the_old_password_working() {
    struct Unplugged;
    impl HardwareKey for Unplugged {
        fn method(&self) -> HardwareMethod {
            HardwareMethod::Fido2
        }
        fn respond(&self, _: &[u8], _: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
            Err(VaultError::HardwareKey("unplugged".into()))
        }
    }

    let key = FakeKey::fido2(42);
    let mut vault =
        Vault::create_with_key(MASTER, KdfParams::fast_for_tests(), Some(&key)).unwrap();
    vault.add_entry(Entry::new("Email", "alex", "hunter2-but-longer"));
    let before = vault.to_bytes().unwrap();

    let new_master = "a brand new master password";
    assert!(vault.change_master_password(new_master, None).is_err());
    assert!(vault.change_master_password(new_master, Some(&Unplugged)).is_err());

    assert_eq!(vault.count_entries_in(&before), Some(1));
    let after = vault.to_bytes().unwrap();
    assert!(Vault::unlock_with_key(&after, MASTER, Some(&key)).is_ok());

    vault.change_master_password(new_master, Some(&key)).unwrap();
    assert_eq!(vault.count_entries_in(&before), None);
    let after = vault.to_bytes().unwrap();
    assert!(Vault::unlock_with_key(&after, new_master, Some(&key)).is_ok());
}

// ----- Finding, replacing and removing entries -----

#[test]
fn find_replace_and_remove_entries() {
    let mut vault = vault_with_one_entry();

    // Case doesn't matter when finding.
    assert!(vault.find("email").is_some());

    // Adding with the same name replaces the old entry instead of duplicating it.
    vault.add_entry(Entry::new("EMAIL", "alex", "a-newer-password"));
    assert_eq!(vault.entries().len(), 1);
    assert_eq!(vault.find("Email").unwrap().password, "a-newer-password");

    assert!(vault.remove_entry("email"));
    assert!(vault.find("Email").is_none());
    assert!(!vault.remove_entry("email"), "removing twice finds nothing the second time");
}

// ----- Secrets don't leak through debug printing -----

#[test]
fn debug_printing_hides_the_password() {
    let entry = Entry::new("Email", "alex", "hunter2-but-longer");
    let printed = format!("{entry:?}");
    assert!(printed.contains("Email"));
    assert!(!printed.contains("hunter2"), "the password must never be printed");
}

// ----- Password generator -----

#[test]
fn generated_passwords_are_the_right_length_and_all_different() {
    let a = generate_password(20);
    let b = generate_password(20);
    assert_eq!(a.chars().count(), 20);
    assert_ne!(*a, *b, "two random passwords should never match");

    // Lengths are kept within sensible limits.
    assert_eq!(generate_password(3).len(), 8);
    assert_eq!(generate_password(1000).len(), 128);
}

#[test]
fn every_vault_save_uses_a_fresh_nonce() {
    // Saving twice must never reuse the data nonce (bytes 108 to 131).
    let vault = vault_with_one_entry();
    let first = vault.to_bytes().unwrap();
    let second = vault.to_bytes().unwrap();
    assert_ne!(first[108..132], second[108..132]);
}
