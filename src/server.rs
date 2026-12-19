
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
    #[arg(long, default_value = "127.0.0.1:8080")]
    addr: String,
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

fn header_value(request: &tiny_http::Request, name: &str) -> Option<String> {
    request
        .headers()
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str().to_string())
}
