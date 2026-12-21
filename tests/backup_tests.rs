use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use chrono::{Local, TimeZone};
use password_manager::location::{Migration, migrate_old_vault};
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
fn two_backups_in_the_same_instant_are_both_kept() {
    let root = temp_folder("instant");
    let (vault, dir) = (root.join("v.pmv"), root.join("backups"));
    back_up_text(&vault, &dir, "one", noon());
    back_up_text(&vault, &dir, "two", noon());

    assert_eq!(contents(&vault, &dir), ["two", "one"]);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn only_the_newest_ten_of_one_day_are_kept() {
    let root = temp_folder("ten");
    let (vault, dir) = (root.join("v.pmv"), root.join("backups"));
    for i in 0..14 {
        back_up_text(&vault, &dir, &i.to_string(), noon() + MINUTE * i);
    }

    let expected: Vec<String> = (4..14).rev().map(|i| i.to_string()).collect();
    assert_eq!(contents(&vault, &dir), expected);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn the_newest_of_each_day_is_kept_for_thirty_days() {
    let root = temp_folder("daily");
    let (vault, dir) = (root.join("v.pmv"), root.join("backups"));
    for age in (1..=40).rev() {
        back_up_text(&vault, &dir, &format!("{age} early"), noon() - DAY * age);
        back_up_text(&vault, &dir, &format!("{age} late"), noon() - DAY * age + MINUTE);
    }
    for i in 0..10 {
        back_up_text(&vault, &dir, &format!("today {i}"), noon() + MINUTE * i);
    }

    let mut expected: Vec<String> = (0..10).rev().map(|i| format!("today {i}")).collect();
    expected.extend((1..30).map(|age| format!("{age} late")));
    assert_eq!(contents(&vault, &dir), expected);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_clock_set_backwards_does_not_drop_the_backup_just_made() {
    let root = temp_folder("clock");
    let (vault, dir) = (root.join("v.pmv"), root.join("backups"));
    for i in 0..10 {
        back_up_text(&vault, &dir, &i.to_string(), noon() + MINUTE * i);
    }
    back_up_text(&vault, &dir, "after the clock moved", noon() - MINUTE);

    assert!(contents(&vault, &dir).contains(&"after the clock moved".to_string()));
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
    assert_eq!(files_in(&dir.join(other.id())), 10);
    assert_eq!(backup::list(&main_path, &dir).len(), 2);
    assert_eq!(backup::list(&other_path, &dir).len(), 10);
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
    assert_eq!(files_in(&dir.join(fresh.id())), 10);
    let listed = backup::list(&path, &dir);
    assert_eq!(listed.len(), 13);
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
    fs::write(old_dir.join("my-passwords.pmv.browser.json"), "browser").unwrap();

    assert_eq!(migrate_old_vault(&old_dir, &target), Migration::Moved);

    assert_eq!(fs::read_to_string(&target).unwrap(), "vault");
    let folder = target.parent().unwrap();
    assert_eq!(fs::read_to_string(folder.join("my-passwords.pmv.sync.json")).unwrap(), "sync");
    assert_eq!(
        fs::read_to_string(folder.join("my-passwords.pmv.browser.json")).unwrap(),
        "browser"
    );
    assert_eq!(fs::read_dir(&old_dir).unwrap().count(), 0);
    assert_eq!(fs::read_dir(folder).unwrap().count(), 3);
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
