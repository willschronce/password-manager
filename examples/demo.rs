//! A tiny demo you can run to watch the vault work, start to finish.
//!
//!     cargo run --release --example demo
//!
//! It creates a vault with the real Argon2id settings, saves it to a temporary
//! file, unlocks it again and prints how long the unlock took, which should be
//! around half a second to a second on a typical PC. Without `--release` it
//! still works, just more slowly.

use std::time::Instant;

use password_manager::{Entry, KdfParams, Vault};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let master = "demo master password, not a real one";
    let path = std::env::temp_dir().join("demo.vault");

    println!("Creating a vault with the recommended settings...");
    let mut vault = Vault::create(master, KdfParams::recommended())?;
    vault.add_entry(Entry::new("Example site", "alex", "a-long-random-password"));
    vault.save_to_file(&path)?;
    let size = std::fs::metadata(&path)?.len();
    println!("Saved {} bytes to {}", size, path.display());

    println!("Unlocking it again with the right password...");
    let start = Instant::now();
    let unlocked = Vault::open_file(&path, master)?;
    let took = start.elapsed();
    println!(
        "Unlocked in {:.2} seconds. Entries inside: {}",
        took.as_secs_f64(),
        unlocked.entries().len()
    );
    // Entry's Debug output hides the password.
    println!("First entry: {:?}", unlocked.entries()[0]);

    println!("Trying a wrong password...");
    match Vault::open_file(&path, "wrong password") {
        Ok(_) => println!("Unexpected: the wrong password was accepted"),
        Err(e) => println!("Refused, as it should be: {e}"),
    }

    std::fs::remove_file(&path)?;
    Ok(())
}
