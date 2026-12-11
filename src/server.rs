//! `pm-server`: the little sync server you run yourself.
//!
//! It holds exactly one thing - your **encrypted** vault file - plus a version
//! number, and hands it back to `pm sync` when asked. It never sees your master
//! password or any password inside the vault; everything it stores is already
//! locked by the time it arrives.
//!
//! Run it like this:
//!
//! ```text
//! pm-server                       # listens on 127.0.0.1:8080, no token
//! pm-server --addr 0.0.0.0:8080   # listen on every network interface
//! pm-server --data ./vault-data   # where to keep the stored file
//! ```
//!
//! Set a token to stop strangers reading or overwriting your file:
//!
//! ```text
//! PM_SERVER_TOKEN=some-long-secret pm-server
//! ```
//!
//! The matching client reads the same value from `PM_SYNC_TOKEN`.

use std::process::ExitCode;

use clap::Parser;
use password_manager::sync::{BASE_VERSION_HEADER, ServerStorage, VERSION_HEADER, handle};
use tiny_http::{Header, Response, Server};

#[derive(Parser)]
#[command(
    name = "pm-server",
    version,
    about = "A tiny server that stores your encrypted password vault so your devices can sync it."
)]
struct Args {
    /// Address and port to listen on.
    #[arg(long, default_value = "127.0.0.1:8080")]
    addr: String,
    /// Folder to keep the stored vault file in.
    #[arg(long, default_value = "pm-server-data")]
    data: String,
}

fn main() -> ExitCode {
    let args = Args::parse();

    // The access token, if any, comes from the environment so it never shows
    // up in the list of running programs.
    let token = std::env::var("PM_SERVER_TOKEN").ok().filter(|t| !t.is_empty());

    let storage = ServerStorage::new(&args.data);

    let server = match Server::http(&args.addr) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Couldn't start the server on {}: {e}", args.addr);
            return ExitCode::FAILURE;
        }
    };

    println!("pm-server is listening on http://{}", args.addr);
    println!("Storing the encrypted vault in: {}", args.data);
    if token.is_some() {
        println!("An access token is required (set from PM_SERVER_TOKEN).");
    } else {
        println!(
            "No access token set. Fine on your own machine; set PM_SERVER_TOKEN if you host it."
        );
    }

    for mut request in server.incoming_requests() {
        // Pull out the pieces the handler needs.
        let method = request.method().as_str().to_string();
        let url = request.url().to_string();
        let auth = header_value(&request, "Authorization");
        let base_version = header_value(&request, BASE_VERSION_HEADER);

        let mut body = Vec::new();
        if let Err(e) = request.as_reader().read_to_end(&mut body) {
            let _ = request.respond(
                Response::from_string(format!("bad request body: {e}")).with_status_code(400),
            );
            continue;
        }

        let result = handle(
            &storage,
            token.as_deref(),
            &method,
            &url,
            auth.as_deref(),
            base_version.as_deref(),
            &body,
        );

        let mut response = Response::from_data(result.body).with_status_code(result.status);
        if let Some(version) = result.version
            && let Ok(header) =
                Header::from_bytes(VERSION_HEADER.as_bytes(), version.to_string().as_bytes())
        {
            response.add_header(header);
        }
        let _ = request.respond(response);
    }

    ExitCode::SUCCESS
}

/// Read one header's value off a request, case-insensitively.
fn header_value(request: &tiny_http::Request, name: &str) -> Option<String> {
    request
        .headers()
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str().to_string())
}
