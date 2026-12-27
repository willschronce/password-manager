// Temporary, for the windows-shots branch: writes a vault full of made-up logins.
use password_manager::{Entry, KdfParams, Vault};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::path::PathBuf::from(std::env::args_os().nth(1).ok_or("give a path")?);
    let backups = path.parent().ok_or("no folder")?.join("backups");
    let mut vault = Vault::create("correct horse battery staple", KdfParams::recommended())?;
    let mail = "morgan.keller@example.com";
    for (name, user, code) in [
        ("Airline", mail, false),
        ("Allotment Club", mail, false),
        ("Archive", mail, false),
        ("Bank", mail, true),
        ("Broadband", mail, false),
        ("City Library", "mkeller-2204", false),
        ("Cloud Drive", mail, false),
        ("Dentist", mail, false),
        ("Email", mail, true),
        ("Home Wi-Fi", "", false),
        ("Movie Night", mail, false),
        ("Train Tickets", "mkeller7", false),
        (
            "University Student Portal and Library Account",
            "morgan.keller.long.address@students.example.edu",
            true,
        ),
    ] {
        let password = format!("made-up {name} 41!");
        let mut entry = Entry::new(name, user, &password);
        entry.url = format!("https://{}.example.com", name.to_lowercase().replace(' ', "-"));
        if code {
            entry.totp_secret = "JBSWY3DPEHPK3PXP".into();
            entry.notes = "Recovery codes are in the desk drawer.".into();
        }
        vault.add_entry(entry);
    }
    vault.save_in(&path, &backups)?;
    Ok(())
}
