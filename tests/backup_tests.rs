use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use chrono::{Local, TimeZone};
use password_manager::location::{Migration, migrate_old_vault};
use password_manager::{KdfParams, Vault, backup};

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

#[test]
fn one_vault_never_prunes_or_lists_another_vaults_backups() {
    let root = temp_folder("separate");
    let dir = root.join("backups");
    fs::create_dir_all(root.join("other")).unwrap();
    let main = root.join("v.pmv");
    let other = root.join("other").join("v.pmv");
    back_up_text(&main, &dir, "main", noon());
    for i in 0..15 {
        back_up_text(&other, &dir, &i.to_string(), noon() + MINUTE * (i + 1));
    }

    assert_eq!(contents(&main, &dir), ["main"]);
    assert_eq!(backup::list(&other, &dir).len(), 10);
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
