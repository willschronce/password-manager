//! A tiny demo you can run to watch the vault work, start to finish.
//!
//!     cargo run --release --example demo
//!
//! (`--release` builds with full speed optimizations. Leave it off and the
//! demo still works, just more slowly.)
//!
//! It creates a vault with the real, heavy Argon2id settings, saves it to a
//! temporary file, unlocks it again, and tells you how long unlocking took.
//! That timing matters: the plan says to tune the settings until an unlock
//! takes roughly half a second to one second on your PC.

use std::time::Instant;

use password_manager::{Entry, KdfParams, Vault};

// `main` is where a Rust program starts running.
// Returning `Result<..., Box<dyn Error>>` lets us use `?` to stop on any error.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A demo password. Never put a real master password in code!
    let master = "demo master password, not a real one";
    let path = std::env::temp_dir().join("demo.vault");

    println!("Creating a vault with the recommended settings...");
    let mut vault = Vault::create(master, KdfParams::recommended())?;
    vault.add_entry(Entry::new("Example site", "will", "a-long-random-password"));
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
    // `{:?}` uses our custom Debug, which hides the password.
    println!("First entry: {:?}", unlocked.entries()[0]);

    println!("Trying a wrong password...");
    match Vault::open_file(&path, "wrong password") {
        Ok(_) => println!("Uh oh, that should not have worked!"),
        Err(e) => println!("Refused, as it should be: {e}"),
    }

    std::fs::remove_file(&path)?;
    Ok(())
}
