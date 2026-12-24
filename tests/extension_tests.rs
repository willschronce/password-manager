use std::process::Command;

use password_manager::browser::{ConnectorServer, LoginRecord};

// The extension's own scripts, run by node, talking to the real connector.
#[test]
fn the_extension_and_the_connector_understand_each_other() {
    if Command::new("node").arg("--version").output().is_err() {
        assert!(std::env::var_os("CI").is_none(), "node is needed for this test");
        eprintln!("skipped: node is not installed");
        return;
    }
    let token = "a-token-for-the-test";
    let login = LoginRecord {
        name: "Bank".into(),
        url: "https://bank.example/login".into(),
        username: "zoë@bank.example".into(),
        password: "pä\"ss\\wörd €1".into(),
    };
    let connector =
        ConnectorServer::start("127.0.0.1:0", token.to_string().into(), vec![login]).unwrap();

    let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/extension");
    for script in ["real_connector.mjs", "extension.test.mjs"] {
        let result = Command::new("node")
            .arg(format!("{folder}/{script}"))
            .env("PM_TEST_CONNECTOR", connector.url())
            .env("PM_TEST_TOKEN", token)
            .output()
            .unwrap();
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stdout));
    }
}
