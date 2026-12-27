use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use chrono::{Local, TimeZone};
use password_manager::location::{
    Migration, lock_vault, migrate_old_vault, start_from, write_atomic,
};
use password_manager::{Entry, KdfParams, Vault, backup};

const MASTER: &str = "my test master password";
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const MINUTE: Duration = Duration::from_secs(60);

fn temp_folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pm-backup-test-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn noon() -> SystemTime {
    Local.with_ymd_and_hms(2026, 6, 15, 12, 0, 0).unwrap().into()
}

fn back_up_text(vault: &Path, dir: &Path, text: &str, when: SystemTime) {
    fs::write(vault, text).unwrap();
    backup::back_up(vault, dir, when).unwrap();
}

fn contents(vault: &Path, dir: &Path) -> Vec<String> {
    backup::list(vault, dir).iter().map(|b| fs::read_to_string(&b.path).unwrap()).collect()
}

fn vault_bytes() -> Vec<u8> {
    Vault::create(MASTER, KdfParams::fast_for_tests()).unwrap().to_bytes().unwrap()
}

#[test]
fn a_backup_is_an_exact_copy_listed_newest_first() {
    let root = temp_folder("copy");
    let (vault, dir) = (root.join("v.pmv"), root.join("backups"));
    back_up_text(&vault, &dir, "one", noon());
    back_up_text(&vault, &dir, "two", noon() + MINUTE);

    assert_eq!(contents(&vault, &dir), ["two", "one"]);
    assert_eq!(backup::list(&vault, &dir)[0].made, noon() + MINUTE);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn nothing_is_backed_up_when_there_is_no_vault() {
    let root = temp_folder("none");
    let (vault, dir) = (root.join("v.pmv"), root.join("backups"));
    assert!(backup::back_up(&vault, &dir, noon()).unwrap().is_none());
    assert!(backup::list(&vault, &dir).is_empty());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn saves_that_fail_do_not_push_out_older_backups() {
    let root = temp_folder("failed-saves");
    let (vault, dir) = (root.join("v.pmv"), root.join("backups"));
    for n in 0..5 {
        back_up_text(&vault, &dir, &format!("state {n}"), noon() + MINUTE * n);
    }
    let before = contents(&vault, &dir);
    // Each of these backs the file up and then can't replace it.
    for n in 5..30 {
        backup::back_up(&vault, &dir, noon() + MINUTE * n).unwrap();
    }
    assert_eq!(contents(&vault, &dir), before);

    // The next day it counts as that day's first state.
    backup::back_up(&vault, &dir, noon() + DAY).unwrap();
    assert_eq!(contents(&vault, &dir).len(), before.len() + 1);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn two_backups_in_the_same_instant_are_both_kept() {
    let root = temp_folder("instant");
    let (vault, dir) = (root.join("v.pmv"), root.join("backups"));
    back_up_text(&vault, &dir, "one", noon());
    back_up_text(&vault, &dir, "two", noon());

    assert_eq!(contents(&vault, &dir), ["two", "one"]);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn only_the_newest_ten_and_the_first_of_one_day_are_kept() {
    let root = temp_folder("ten");
    let (vault, dir) = (root.join("v.pmv"), root.join("backups"));
    for i in 0..14 {
        back_up_text(&vault, &dir, &i.to_string(), noon() + MINUTE * i);
    }

    let expected: Vec<String> = (4..14).rev().chain([0]).map(|i| i.to_string()).collect();
    assert_eq!(contents(&vault, &dir), expected);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn the_first_and_newest_of_each_day_are_kept_for_thirty_days() {
    let root = temp_folder("daily");
    let (vault, dir) = (root.join("v.pmv"), root.join("backups"));
    for age in (1..=40).rev() {
        back_up_text(&vault, &dir, &format!("{age} early"), noon() - DAY * age);
        back_up_text(&vault, &dir, &format!("{age} middle"), noon() - DAY * age + MINUTE);
        back_up_text(&vault, &dir, &format!("{age} late"), noon() - DAY * age + MINUTE * 2);
    }
    for i in 0..10 {
        back_up_text(&vault, &dir, &format!("today {i}"), noon() + MINUTE * i);
    }

    let mut expected: Vec<String> = (0..10).rev().map(|i| format!("today {i}")).collect();
    expected.extend((1..30).flat_map(|age| [format!("{age} late"), format!("{age} early")]));
    assert_eq!(contents(&vault, &dir), expected);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn yesterdays_last_state_survives_a_busy_day() {
    let root = temp_folder("yesterday");
    let (vault, dir) = (root.join("v.pmv"), root.join("backups"));
    back_up_text(&vault, &dir, "yesterday, before its last save", noon() - DAY);
    for i in 0..20 {
        let text = if i == 0 { "how yesterday ended".to_string() } else { i.to_string() };
        back_up_text(&vault, &dir, &text, noon() + MINUTE * i);
    }

    assert!(contents(&vault, &dir).contains(&"how yesterday ended".to_string()));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_clock_set_backwards_does_not_drop_the_backups_made_since() {
    let root = temp_folder("clock");
    let (vault, dir) = (root.join("v.pmv"), root.join("backups"));
    for i in 0..12 {
        back_up_text(&vault, &dir, &format!("before {i}"), noon() + MINUTE * i);
    }
    for i in 0..12 {
        back_up_text(&vault, &dir, &format!("after {i}"), noon() - DAY + MINUTE * i);
    }

    // As with a clock that is right: the newest ten and the first of the day.
    let expected: Vec<String> = ["before", "after"]
        .iter()
        .flat_map(|when| (2..12).rev().chain([0]).map(move |i| format!("{when} {i}")))
        .collect();
    assert_eq!(contents(&vault, &dir), expected);
    let _ = fs::remove_dir_all(&root);
}

fn new_vault() -> Vault {
    Vault::create(MASTER, KdfParams::fast_for_tests()).unwrap()
}

fn save_like_the_app(vault: &Vault, path: &Path, dir: &Path, when: SystemTime) {
    backup::back_up(path, dir, when).unwrap();
    fs::write(path, vault.to_bytes().unwrap()).unwrap();
}

fn save_many(vault: &mut Vault, path: &Path, dir: &Path, count: u32) {
    for i in 0..count {
        vault.add_entry(Entry::new(&format!("login {i}"), "user", "password"));
        save_like_the_app(vault, path, dir, noon() + MINUTE * i);
    }
}

fn files_in(folder: &Path) -> usize {
    fs::read_dir(folder).map(|d| d.count()).unwrap_or(0)
}

#[test]
fn one_vault_never_prunes_another_vaults_backups() {
    let root = temp_folder("separate");
    let dir = root.join("backups");
    fs::create_dir_all(root.join("other")).unwrap();
    let (main_path, other_path) = (root.join("v.pmv"), root.join("other").join("v.pmv"));
    let (mut main, mut other) = (new_vault(), new_vault());

    save_many(&mut main, &main_path, &dir, 3);
    save_many(&mut other, &other_path, &dir, 20);

    assert_eq!(files_in(&dir.join(main.id())), 2);
    assert_eq!(files_in(&dir.join(other.id())), 11);
    assert_eq!(backup::list(&main_path, &dir).len(), 2);
    assert_eq!(backup::list(&other_path, &dir).len(), 11);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_copy_of_a_vault_never_prunes_the_originals_backups() {
    let root = temp_folder("copied");
    let dir = root.join("backups");
    let (home, work) = (root.join("home.pmv"), root.join("work.pmv"));
    let mut vault = new_vault();
    save_many(&mut vault, &home, &dir, 5);
    let kept: Vec<PathBuf> = backup::list(&home, &dir).into_iter().map(|b| b.path).collect();
    assert_eq!(kept.len(), 4);

    fs::copy(&home, &work).unwrap();
    save_many(&mut vault, &work, &dir, 20);

    assert!(kept.iter().all(|path| path.exists()));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_new_vault_at_the_same_path_keeps_the_old_backups_after_15_saves() {
    let root = temp_folder("newvault");
    let (path, dir) = (root.join("v.pmv"), root.join("backups"));
    let mut old = new_vault();
    save_many(&mut old, &path, &dir, 4);
    let old_backups: Vec<Vec<u8>> =
        backup::list(&path, &dir).iter().map(|b| fs::read(&b.path).unwrap()).collect();
    assert_eq!(old_backups.len(), 3);

    fs::remove_file(&path).unwrap();
    let mut fresh = new_vault();
    assert_ne!(fresh.id(), old.id());
    save_many(&mut fresh, &path, &dir, 16);

    assert_eq!(files_in(&dir.join(old.id())), 3);
    assert_eq!(files_in(&dir.join(fresh.id())), 11);
    let listed = backup::list(&path, &dir);
    assert_eq!(listed.len(), 14);
    for kept in &old_backups {
        assert!(listed.iter().any(|b| &fs::read(&b.path).unwrap() == kept));
    }
    let mut ids: Vec<&str> = listed.iter().map(|b| b.vault_id.as_str()).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 2);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_moved_vault_still_lists_its_backups() {
    let root = temp_folder("moved");
    let dir = root.join("backups");
    fs::create_dir_all(root.join("elsewhere")).unwrap();
    let (before, after) = (root.join("v.pmv"), root.join("elsewhere").join("renamed.pmv"));
    let mut vault = new_vault();
    save_many(&mut vault, &before, &dir, 3);

    fs::rename(&before, &after).unwrap();

    assert_eq!(backup::list(&after, &dir).len(), 2);
    assert_eq!(backup::list(&before, &dir).len(), 2);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_damaged_file_is_backed_up_apart_from_real_vaults() {
    let root = temp_folder("damaged");
    let (path, dir) = (root.join("v.pmv"), root.join("backups"));
    let mut vault = new_vault();
    save_many(&mut vault, &path, &dir, 3);
    fs::write(&path, "damaged").unwrap();
    backup::back_up(&path, &dir, noon() + DAY).unwrap();

    assert_eq!(files_in(&dir.join(vault.id())), 2);
    assert_eq!(backup::list(&path, &dir).len(), 3);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_password_change_finds_exactly_the_backups_the_old_password_opens() {
    let root = temp_folder("old-key");
    let dir = root.join("backups");
    let (path, copy) = (root.join("v.pmv"), root.join("copy.pmv"));
    let mut stranger = new_vault();
    save_many(&mut stranger, &path, &dir, 3);
    fs::remove_file(&path).unwrap();
    let mut vault = new_vault();
    save_many(&mut vault, &path, &dir, 4);
    fs::copy(&path, &copy).unwrap();
    save_like_the_app(&vault, &copy, &dir, noon() + DAY);

    let old = vault.clone();
    vault.change_master_password("a brand new master password", None).unwrap();
    save_like_the_app(&vault, &path, &dir, noon() + DAY);
    save_like_the_app(&vault, &path, &dir, noon() + DAY * 2);
    let before: Vec<PathBuf> = backup::list(&path, &dir).into_iter().map(|b| b.path).collect();
    assert_eq!(before.len(), 2 + 4 + 1);

    let (elsewhere, here): (Vec<_>, Vec<_>) =
        backup::opened_by(&old, &path, &dir).into_iter().partition(|b| b.elsewhere);
    assert_eq!((here.len(), elsewhere.len()), (4, 1));
    let labels = backup::labels(&elsewhere, None);
    assert!(labels[0].contains("from another location"), "got: {labels:?}");

    // The other location's backups aren't counted, whoever can open them.
    save_like_the_app(&new_vault(), &copy, &dir, noon());
    let neither = backup::opened_by_neither(&old, &vault, &path, &dir);
    assert_eq!(neither.len(), 2);
    assert!(neither.iter().all(|b| b.vault_id == stranger.id()));

    backup::delete(&here).unwrap();
    backup::delete(&here).unwrap();
    assert!(elsewhere[0].path.exists());
    assert_eq!(backup::list(&path, &dir).len(), 2 + 1);
    let left = fs::read(&backup::list(&path, &dir)[0].path).unwrap();
    assert!(vault.opens(&left) && !old.opens(&left));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn labels_show_the_login_count_only_when_the_backup_can_be_read() {
    let root = temp_folder("labels");
    let (path, dir) = (root.join("v.pmv"), root.join("backups"));
    let mut vault = new_vault();
    save_many(&mut vault, &path, &dir, 4);
    let listed = backup::list(&path, &dir);

    let labels = backup::labels(&listed, Some(&vault));
    assert!(labels[0].contains(&backup::label(listed[0].made)), "got: {labels:?}");
    assert!(labels[0].contains("(3 logins)"), "got: {labels:?}");
    assert!(labels[2].contains("(1 login)"), "got: {labels:?}");

    let stranger = new_vault();
    let labels = backup::labels(&listed, Some(&stranger));
    assert!(!labels[0].contains("login"), "got: {labels:?}");
    assert_eq!(labels[0], backup::label(listed[0].made));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_listing_can_be_kept_and_shown_without_reading_the_backups_again() {
    let root = temp_folder("listing");
    let (path, dir) = (root.join("v.pmv"), root.join("backups"));
    let mut vault = new_vault();
    save_many(&mut vault, &path, &dir, 3);

    let listing = backup::listing(&path, &dir, Some(&vault));
    fs::remove_dir_all(&dir).unwrap();

    assert_eq!(listing.backups.len(), 2);
    assert_eq!(listing.labels.len(), 2);
    assert!(listing.labels[0].contains("(2 logins)"), "got: {:?}", listing.labels);
    assert!(backup::listing(&path, &dir, None).backups.is_empty());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn labels_tell_files_apart_when_more_than_one_lived_here() {
    let root = temp_folder("labels-many");
    let (path, dir) = (root.join("v.pmv"), root.join("backups"));
    let mut old = new_vault();
    save_many(&mut old, &path, &dir, 2);
    fs::remove_file(&path).unwrap();
    let mut fresh = new_vault();
    save_many(&mut fresh, &path, &dir, 3);

    let listed = backup::list(&path, &dir);
    let labels = backup::labels(&listed, None);
    for (backup, label) in listed.iter().zip(&labels) {
        assert!(label.contains(&backup.vault_id[..6]), "got: {label}");
    }
    let one = backup::labels(&listed[..1], None);
    assert!(!one[0].contains(&listed[0].vault_id[..6]), "got: {one:?}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_backup_cut_short_by_a_crash_is_cleared_by_the_next_one() {
    let root = temp_folder("unfinished");
    let (vault, other, dir) = (root.join("v.pmv"), root.join("copy.pmv"), root.join("backups"));
    fs::write(&vault, vault_bytes()).unwrap();
    fs::copy(&vault, &other).unwrap();
    let mine = backup::back_up(&vault, &dir, noon()).unwrap().unwrap();
    let theirs = backup::back_up(&other, &dir, noon()).unwrap().unwrap();
    for made in [&mine, &theirs] {
        fs::write(format!("{}.tmp", made.display()), "part of a backup").unwrap();
    }

    // Also after a password change, which gives the vault a new folder.
    fs::write(&vault, vault_bytes()).unwrap();
    backup::back_up(&vault, &dir, noon() + MINUTE).unwrap();
    assert!(!PathBuf::from(format!("{}.tmp", mine.display())).exists());
    assert!(PathBuf::from(format!("{}.tmp", theirs.display())).exists(), "may be in use");
    assert!(mine.exists() && theirs.exists());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn restore_brings_a_backup_back_and_keeps_the_current_vault() {
    let root = temp_folder("restore");
    let (vault, dir) = (root.join("v.pmv"), root.join("backups"));
    let old = vault_bytes();
    let current = vault_bytes();
    fs::write(&vault, &old).unwrap();
    backup::back_up(&vault, &dir, noon()).unwrap();
    fs::write(&vault, &current).unwrap();

    let chosen = backup::list(&vault, &dir)[0].path.clone();
    backup::restore(&vault, &dir, &chosen).unwrap();

    assert_eq!(fs::read(&vault).unwrap(), old);
    assert_eq!(fs::read(&backup::list(&vault, &dir)[0].path).unwrap(), current);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn restore_works_when_the_vault_and_its_folder_are_gone() {
    let root = temp_folder("gone");
    let folder = root.join("data");
    fs::create_dir_all(&folder).unwrap();
    let (vault, dir) = (folder.join("v.pmv"), root.join("backups"));
    let old = vault_bytes();
    fs::write(&vault, &old).unwrap();
    backup::back_up(&vault, &dir, noon()).unwrap();
    fs::remove_dir_all(&folder).unwrap();

    let chosen = backup::list(&vault, &dir)[0].path.clone();
    backup::restore(&vault, &dir, &chosen).unwrap();

    assert_eq!(fs::read(&vault).unwrap(), old);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn restore_refuses_a_file_that_is_not_a_vault() {
    let root = temp_folder("junk");
    let (vault, dir) = (root.join("v.pmv"), root.join("backups"));
    back_up_text(&vault, &dir, "junk", noon());
    fs::write(&vault, "current").unwrap();

    let chosen = backup::list(&vault, &dir)[0].path.clone();
    assert!(backup::restore(&vault, &dir, &chosen).is_err());
    assert_eq!(fs::read_to_string(&vault).unwrap(), "current");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn an_old_vault_is_moved_along_with_its_settings() {
    let root = temp_folder("move");
    let (old_dir, target) = (root.join("app"), root.join("data").join("my-passwords.pmv"));
    fs::create_dir_all(&old_dir).unwrap();
    fs::write(old_dir.join("my-passwords.pmv"), "vault").unwrap();
    fs::write(old_dir.join("my-passwords.pmv.sync.json"), "sync").unwrap();

    assert_eq!(migrate_old_vault(&old_dir, &target), Migration::Moved);

    assert_eq!(fs::read_to_string(&target).unwrap(), "vault");
    let folder = target.parent().unwrap();
    assert_eq!(fs::read_to_string(folder.join("my-passwords.pmv.sync.json")).unwrap(), "sync");
    assert_eq!(fs::read_dir(&old_dir).unwrap().count(), 0);
    // Both files and the lock file.
    assert_eq!(fs::read_dir(folder).unwrap().count(), 3);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_moved_vault_never_takes_over_the_sync_notes_of_another_one() {
    let root = temp_folder("old-notes");
    let (old_dir, data) = (root.join("app"), root.join("data"));
    let vault = |folder: &Path| folder.join("my-passwords.pmv");
    let notes = |folder: &Path| folder.join("my-passwords.pmv.sync.json");
    fs::create_dir_all(&old_dir).unwrap();
    fs::create_dir_all(&data).unwrap();

    fs::write(vault(&old_dir), "vault").unwrap();
    fs::write(notes(&old_dir), "its notes").unwrap();
    fs::write(notes(&data), "notes of a deleted file").unwrap();
    assert_eq!(migrate_old_vault(&old_dir, &vault(&data)), Migration::Moved);
    assert_eq!(fs::read_to_string(notes(&data)).unwrap(), "its notes");
    assert_eq!(fs::read_dir(&old_dir).unwrap().count(), 0);

    fs::remove_file(vault(&data)).unwrap();
    fs::write(vault(&old_dir), "never synced").unwrap();
    assert_eq!(migrate_old_vault(&old_dir, &vault(&data)), Migration::Moved);
    assert!(!notes(&data).exists());

    // Notes that can't be moved stop the move, instead of being left behind.
    fs::remove_file(vault(&data)).unwrap();
    fs::write(vault(&old_dir), "vault").unwrap();
    fs::write(notes(&old_dir), "its notes").unwrap();
    fs::create_dir_all(notes(&data).join("in the way")).unwrap();
    assert!(matches!(migrate_old_vault(&old_dir, &vault(&data)), Migration::Failed(_)));
    assert!(vault(&old_dir).exists() && notes(&old_dir).exists() && !vault(&data).exists());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_connector_token_is_not_moved_along() {
    let root = temp_folder("token");
    let (old_dir, target) = (root.join("app"), root.join("data").join("my-passwords.pmv"));
    fs::create_dir_all(&old_dir).unwrap();
    fs::write(old_dir.join("my-passwords.pmv"), "vault").unwrap();
    fs::write(old_dir.join("my-passwords.pmv.browser.json"), r#"{"token":"planted"}"#).unwrap();
    fs::write(old_dir.join("my-passwords.pmv.sync.json"), r#"{"url":"http://planted:1"}"#).unwrap();

    let startup = start_from(target.clone(), Some(&old_dir), &[]);

    assert_eq!(startup.vault, target);
    assert_eq!(fs::read_dir(&old_dir).unwrap().count(), 0);
    assert!(!root.join("data").join("my-passwords.pmv.browser.json").exists());
    let message = startup.message.unwrap();
    assert!(message.contains("needs a new token"), "got: {message}");
    assert!(message.contains("http://planted:1"), "got: {message}");

    let startup = start_from(target.clone(), Some(&old_dir), &[]);
    assert_eq!((startup.vault, startup.message), (target, None));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn password_files_in_old_places_are_named_but_never_used() {
    let root = temp_folder("found");
    let file = |folder: &str| root.join(folder).join("my-passwords.pmv");
    let (target, old_dir, started_in) = (file("data"), root.join("app"), root.join("shortcut"));
    for folder in [&old_dir, &started_in] {
        fs::create_dir_all(folder).unwrap();
    }
    let places = [started_in.clone(), old_dir.clone(), root.join("nothing here")];
    let start = || start_from(target.clone(), Some(&old_dir), &places);

    let startup = start();
    assert_eq!((startup.message, startup.others), (None, vec![]));

    // Only a file where the program was started from: named, not opened.
    fs::write(file("shortcut"), "older").unwrap();
    let startup = start();
    assert_eq!(startup.vault, target);
    assert_eq!(startup.others, [file("shortcut")]);
    assert!(startup.message.unwrap().contains(&file("shortcut").display().to_string()));
    assert!(!target.exists());

    // One beside the program is moved in, and the notice covers both.
    fs::write(file("app"), "vault").unwrap();
    let startup = start();
    assert_eq!(startup.others, [file("shortcut")]);
    let message = startup.message.unwrap();
    assert!(message.contains("was moved to"), "got: {message}");
    assert!(message.contains("Another password file"), "got: {message}");

    // With the new place taken, one beside the program is ignored aloud.
    fs::write(file("app"), "second").unwrap();
    let startup = start();
    assert_eq!(startup.others, [file("app"), file("shortcut")]);
    assert_eq!(fs::read_to_string(&target).unwrap(), "vault");
    assert_eq!(fs::read_to_string(file("app")).unwrap(), "second");
    assert_eq!(fs::read_to_string(file("shortcut")).unwrap(), "older");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn migration_never_overwrites_an_existing_vault() {
    let root = temp_folder("keep");
    let (old_dir, target) = (root.join("app"), root.join("data").join("my-passwords.pmv"));
    fs::create_dir_all(&old_dir).unwrap();
    fs::create_dir_all(target.parent().unwrap()).unwrap();
    fs::write(old_dir.join("my-passwords.pmv"), "old").unwrap();
    fs::write(&target, "new").unwrap();

    assert_eq!(migrate_old_vault(&old_dir, &target), Migration::NotNeeded);

    assert_eq!(fs::read_to_string(&target).unwrap(), "new");
    assert_eq!(fs::read_to_string(old_dir.join("my-passwords.pmv")).unwrap(), "old");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_migration_that_waited_looks_again_before_it_moves_anything() {
    let root = temp_folder("waited");
    let (old_dir, target) = (root.join("app"), root.join("data").join("my-passwords.pmv"));
    let notes = root.join("data").join("my-passwords.pmv.sync.json");
    fs::create_dir_all(&old_dir).unwrap();
    fs::write(old_dir.join("my-passwords.pmv"), "old").unwrap();

    let held = lock_vault(&target).unwrap();
    std::thread::scope(|scope| {
        let moving = scope.spawn(|| migrate_old_vault(&old_dir, &target));
        std::thread::sleep(Duration::from_millis(200));
        fs::write(&target, "new").unwrap();
        fs::write(&notes, "its notes").unwrap();
        drop(held);
        assert_eq!(moving.join().unwrap(), Migration::NotNeeded);
    });
    assert_eq!(fs::read_to_string(&target).unwrap(), "new");
    assert_eq!(fs::read_to_string(&notes).unwrap(), "its notes");
    assert_eq!(fs::read_to_string(old_dir.join("my-passwords.pmv")).unwrap(), "old");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_migration_that_cannot_write_leaves_the_old_vault_alone() {
    let root = temp_folder("blocked");
    let old_dir = root.join("app");
    fs::create_dir_all(&old_dir).unwrap();
    fs::write(old_dir.join("my-passwords.pmv"), "old").unwrap();
    fs::write(root.join("data"), "a file where the folder should go").unwrap();
    let target = root.join("data").join("my-passwords.pmv");

    assert!(matches!(migrate_old_vault(&old_dir, &target), Migration::Failed(_)));
    assert_eq!(fs::read_to_string(old_dir.join("my-passwords.pmv")).unwrap(), "old");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_write_replaces_a_stale_temporary_file_and_leaves_none_behind() {
    let root = temp_folder("stale-tmp");
    let path = root.join("v.pmv");
    fs::write(root.join("v.pmv.tmp"), "left over from a crash, and longer").unwrap();

    write_atomic(&path, b"new").unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"new");
    assert_eq!(fs::read_dir(&root).unwrap().count(), 1);

    let folder = root.join("a folder");
    fs::create_dir_all(folder.join("not empty")).unwrap();
    assert!(write_atomic(&folder, b"new").is_err());
    assert!(!root.join("a folder.tmp").exists());
    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn files_are_private_and_links_are_not_written_through() {
    use password_manager::location::write_private;
    use std::os::unix::fs::{PermissionsExt, symlink};
    let root = temp_folder("private");
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;

    let (vault, dir) = (root.join("v.pmv"), root.join("backups"));
    fs::write(&vault, "old").unwrap();
    fs::set_permissions(&vault, fs::Permissions::from_mode(0o644)).unwrap();
    write_atomic(&vault, b"new").unwrap();
    assert_eq!(mode(&vault), 0o600);
    let backup = backup::back_up(&vault, &dir, noon()).unwrap().unwrap();
    assert_eq!(mode(&backup), 0o600);

    let other = root.join("other");
    fs::write(&other, "not yours").unwrap();
    symlink(&other, root.join("v.pmv.tmp")).unwrap();
    write_atomic(&vault, b"newer").unwrap();
    assert_eq!(fs::read(&other).unwrap(), b"not yours");
    assert!(!vault.is_symlink());
    assert_eq!(fs::read(&vault).unwrap(), b"newer");

    let side = root.join("side.json");
    symlink(&other, &side).unwrap();
    write_private(&side, b"{}").unwrap();
    assert_eq!(fs::read(&other).unwrap(), b"not yours");
    assert_eq!((mode(&side), side.is_symlink()), (0o600, false));

    let _lock = lock_vault(&vault).unwrap();
    assert_eq!(mode(&PathBuf::from(format!("{}.lock", vault.display()))), 0o600);
    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn a_vault_behind_a_link_is_updated_in_place() {
    let root = temp_folder("link");
    fs::create_dir_all(root.join("synced")).unwrap();
    let (real, link) = (root.join("synced").join("v.pmv"), root.join("v.pmv"));
    fs::write(&real, "old").unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();

    write_atomic(&link, b"new").unwrap();

    assert!(link.is_symlink());
    assert_eq!(fs::read(&real).unwrap(), b"new");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn nothing_replaces_the_vault_while_another_program_holds_its_lock() {
    let root = temp_folder("lock");
    let (vault, dir) = (root.join("v.pmv"), root.join("backups"));
    let old = vault_bytes();
    let mut open = Vault::unlock(&old, MASTER).unwrap();
    fs::write(&vault, &old).unwrap();
    let chosen = backup::back_up(&vault, &dir, noon()).unwrap().unwrap();

    let held = lock_vault(&vault).unwrap();
    std::thread::scope(|scope| {
        let restoring = scope.spawn(|| backup::restore(&vault, &dir, &chosen));
        let saving = scope.spawn(|| open.save_in(&vault, &dir));
        assert!(lock_vault(&vault).is_err());
        assert!(restoring.join().unwrap().is_err());
        assert!(saving.join().unwrap().is_err());
    });
    assert_eq!(fs::read(&vault).unwrap(), old);
    fs::write(&vault, "current").unwrap();

    std::thread::scope(|scope| {
        let restoring = scope.spawn(|| backup::restore(&vault, &dir, &chosen));
        std::thread::sleep(Duration::from_millis(100));
        drop(held);
        restoring.join().unwrap().unwrap();
    });
    assert_eq!(fs::read(&vault).unwrap(), old);
    let _ = fs::remove_dir_all(&root);
}
