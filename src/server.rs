use std::process::ExitCode;

use clap::Parser;
use password_manager::location;
use password_manager::sync::{ServerStorage, listen, serve, short_token_warning};

#[derive(Parser)]
#[command(
    name = "pm-server",
    version,
    about = "A tiny server that stores your encrypted password vault so your devices can sync it."
)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:8080", help = "Address and port to listen on.")]
    addr: String,
    #[arg(long, default_value = "pm-server-data", help = "Folder the encrypted vault is kept in.")]
    data: String,
    #[arg(
        long,
        help = "Listen beyond this computer without an access token. Anyone who can reach the \
                server can then read or replace the stored vault."
    )]
    allow_no_token: bool,
}

fn main() -> ExitCode {
    location::load_dlls_from_system32_only();

    let args = Args::parse();

    // The access token, if any, comes from the environment so it never shows
    // up in the list of running programs.
    // Spaces around it get lost on the way, and `set PM_SERVER_TOKEN=x && pm-server`
    // leaves one behind.
    let token = std::env::var_os("PM_SERVER_TOKEN")
        .map(|t| t.to_string_lossy().trim().to_string())
        .filter(|t| !t.is_empty());
    if token.as_ref().is_some_and(|t| !t.chars().all(|c| matches!(c, '\t' | ' '..='~'))) {
        eprintln!(
            "Couldn't start the server: PM_SERVER_TOKEN has characters that no device can send. \
             Use only plain letters, digits and signs."
        );
        return ExitCode::FAILURE;
    }

    let storage = ServerStorage::new(&args.data);

    let listening = listen(&args.addr, token.is_some(), args.allow_no_token)
        .and_then(|listener| Ok((listener.local_addr().map_err(|e| e.to_string())?, listener)));
    let (address, listener) = match listening {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Couldn't start the server on {}: {e}", args.addr);
            return ExitCode::FAILURE;
        }
    };

    println!("pm-server is listening on http://{address}");
    println!("Storing the encrypted vault in: {}", args.data);
    if let Some(token) = &token {
        println!("An access token is required (set from PM_SERVER_TOKEN).");
        if let Some(warning) = short_token_warning(token, address) {
            eprintln!("{warning}");
        }
    } else if args.allow_no_token {
        println!(
            "No access token set (--allow-no-token). Anyone who can reach this address can read \
             or replace the stored vault."
        );
    } else {
        println!("No access token set, so only this computer can connect.");
    }

    serve(listener, storage, token);
    ExitCode::SUCCESS
}
