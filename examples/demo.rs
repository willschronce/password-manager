use std::time::Instant;

use password_manager::{Entry, KdfParams, Vault};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let master = "demo master password, not a real one";
    // A folder of its own, so nothing goes into the real backups folder and an
    // earlier run is never in the way.
    let dir = std::env::temp_dir().join(format!("pm-demo-{}", std::process::id()));
    let path = dir.join("demo.vault");

    println!("Creating a vault with the recommended settings...");
    let mut vault = Vault::create(master, KdfParams::recommended())?;
    vault.add_entry(Entry::new("Example site", "alex", "a-long-random-password"));
    vault.save_in(&path, &dir.join("backups"))?;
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

    std::fs::remove_dir_all(&dir)?;
    Ok(())
}
