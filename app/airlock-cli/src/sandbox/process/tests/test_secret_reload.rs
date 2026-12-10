//! Tests for `airlock secrets reload`: the client and the CLI server of a
//! running sandbox, over a real Unix socket, with a real upstream server
//! behind the network of the sandbox. Only the guest is fake.

use std::sync::{Arc, Mutex};

use airlock_common::network_capnp::network_proxy;
use axum::Router;
use axum::http::HeaderMap;
use axum::routing::get;

use crate::sandbox::MaskedSecret;
use crate::sandbox::process::secrets::{ReloadReport, reload_secrets};
use crate::test_cfg::cli_server::{CliClient, CliSandbox};
use crate::test_cfg::network::TestConnection;
use crate::test_cfg::{block_on_local, host_env_vault, serve};

const OLD_TOKEN: &str = "token-old-0123456789";
// A longer value than the old one, as a renewed token can be.
const NEW_TOKEN: &str = "token-new-renewed-0123456789abcdef";
const OLD_OPT: &str = "optional-old-0123";

/// Config with a required and an optional masked secret, which a rule
/// injects on `127.0.0.1`.
const CONFIG: &str = r#"
[env.TOKEN]
value = "Bearer ${TOKEN}"
mask = true

[env.OPT]
value = "${OPT}"
mask = true
optional = true

[network.rules.api]
allow = ["127.0.0.1"]
inject = ["TOKEN", "OPT"]
"#;

/// Upstream that records the `authorization` and `x-opt` headers of the
/// last request, and copies `authorization` into the `x-echo` response
/// header.
/// Returns:
///   The upstream, and the recorded headers.
fn recording_app() -> (Router, Arc<Mutex<(String, String)>>) {
    let seen = Arc::new(Mutex::new((String::new(), String::new())));
    let last = seen.clone();
    let app = Router::new().route(
        "/",
        get(move |headers: HeaderMap| async move {
            let header = |name: &str| {
                headers
                    .get(name)
                    .map_or(String::new(), |v| v.to_str().unwrap().to_string())
            };
            *last.lock().unwrap() = (header("authorization"), header("x-opt"));
            ([("x-echo", header("authorization"))], "ok")
        }),
    );
    (app, seen)
}

/// Surrogate that the guest sees for `name`, with the start value `real`.
fn surrogate(name: &str, real: &str) -> String {
    MaskedSecret::new(name, real.to_string(), &[]).surrogate
}

/// A guest with a keep-alive connection to the upstream on `port`, which
/// sends the start surrogates of `TOKEN` and `OPT`.
struct Guest {
    conn: TestConnection,
    port: u16,
}

impl Guest {
    async fn connect(proxy: &network_proxy::Client, port: u16) -> Self {
        Self {
            conn: TestConnection::local(proxy, port).await,
            port,
        }
    }

    /// Send one request on the open connection.
    /// Returns:
    ///   The response that the guest got.
    async fn request(&mut self) -> String {
        let token = surrogate("TOKEN", &format!("Bearer {OLD_TOKEN}"));
        let opt = surrogate("OPT", OLD_OPT);
        let request = format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: {token}\r\nX-Opt: {opt}\r\n\r\n",
            self.port
        );
        self.conn.send(request.as_bytes()).await;
        // A masked value of a new length changes the body length. Then the
        // body comes chunked.
        self.conn
            .recv_until(|text| text.ends_with("ok") || text.ends_with("\r\n0\r\n\r\n"))
            .await
    }
}

/// Run the reload command against `sandbox` with the host values `env`.
async fn reload(sandbox: &CliSandbox, env: &[(&str, &str)]) -> anyhow::Result<ReloadReport> {
    let client = CliClient::connect(&sandbox.sock).await;
    reload_secrets(&client.service, &host_env_vault(env)).await
}

/// Test that a reload gives the new value of a secret to the next request,
/// also on a connection that stays open, and that the guest still never
/// sees the real value. A token that the host renews must reach a running
/// agent with no restart.
///   1. Start the sandbox with the old token
///   2. Send a request and check that the upstream gets the old token
///   3. Reload with a new token of a different length, and check the report
///   4. Send a request on the same connection, and check that the upstream
///      gets the new token and the guest gets the surrogate back
///   5. Reload again with the same token, and check that nothing changed
#[test]
fn reload_gives_new_value_to_next_request_on_open_connection() {
    block_on_local(async {
        let start = [("TOKEN", OLD_TOKEN), ("OPT", OLD_OPT)];
        let (sandbox, proxy) = CliSandbox::start_with_vault(CONFIG, host_env_vault(&start)).await;
        let (app, seen) = recording_app();
        let mut guest = Guest::connect(&proxy, serve(app).await.port()).await;

        guest.request().await;
        assert_eq!(seen.lock().unwrap().0, "Bearer token-old-0123456789");

        let renewed = [("TOKEN", NEW_TOKEN), ("OPT", OLD_OPT)];
        let report = reload(&sandbox, &renewed).await.unwrap();
        assert_eq!(
            report,
            ReloadReport {
                changed: vec!["TOKEN".into()],
                unchanged: vec!["OPT".into()],
                undefined: vec![],
            }
        );

        let response = guest.request().await;
        assert_eq!(
            seen.lock().unwrap().0,
            "Bearer token-new-renewed-0123456789abcdef"
        );
        let echoed = format!(
            "x-echo: {}",
            surrogate("TOKEN", &format!("Bearer {OLD_TOKEN}"))
        );
        assert!(response.contains(&echoed), "{response}");
        assert!(!response.contains(NEW_TOKEN), "{response}");

        let report = reload(&sandbox, &renewed).await.unwrap();
        assert_eq!(report.changed, Vec::<String>::new());
    });
}

/// Test that a reload with a value that the network cannot inject fails
/// and changes no value. A half update would mix old and new credentials.
///   1. Start the sandbox with the old values
///   2. Reload with a new optional value and a token that is too short
///   3. Check that the reload fails
///   4. Send a request and check that the upstream gets the old values
#[test]
fn reload_with_value_that_cannot_be_injected_changes_nothing() {
    block_on_local(async {
        let start = [("TOKEN", OLD_TOKEN), ("OPT", OLD_OPT)];
        let (sandbox, proxy) = CliSandbox::start_with_vault(CONFIG, host_env_vault(&start)).await;
        let (app, seen) = recording_app();
        let mut guest = Guest::connect(&proxy, serve(app).await.port()).await;

        // "Bearer " makes the value long enough, so the optional entry is
        // the bad one here.
        let bad = [("TOKEN", NEW_TOKEN), ("OPT", "short")];
        let err = reload(&sandbox, &bad).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("env.OPT: injected value is shorter than 8 bytes"),
            "{err:#}"
        );

        guest.request().await;
        assert_eq!(
            *seen.lock().unwrap(),
            (
                "Bearer token-old-0123456789".to_string(),
                "optional-old-0123".to_string()
            )
        );
    });
}

/// Test that an optional secret whose variable is not defined at the reload
/// keeps its old value, and that the other secrets still change. A removed
/// host value must not break the agent until the next start.
///   1. Start the sandbox with both values
///   2. Reload with a new token and no optional value
///   3. Check that the report names the optional secret as undefined
///   4. Send a request and check that the upstream gets the new token and
///      the old optional value
#[test]
fn reload_without_optional_value_keeps_old_value() {
    block_on_local(async {
        let start = [("TOKEN", OLD_TOKEN), ("OPT", OLD_OPT)];
        let (sandbox, proxy) = CliSandbox::start_with_vault(CONFIG, host_env_vault(&start)).await;
        let (app, seen) = recording_app();
        let mut guest = Guest::connect(&proxy, serve(app).await.port()).await;

        let report = reload(&sandbox, &[("TOKEN", NEW_TOKEN)]).await.unwrap();
        assert_eq!(
            report,
            ReloadReport {
                changed: vec!["TOKEN".into()],
                unchanged: vec![],
                undefined: vec!["OPT".into()],
            }
        );

        guest.request().await;
        assert_eq!(
            *seen.lock().unwrap(),
            (
                "Bearer token-new-renewed-0123456789abcdef".to_string(),
                "optional-old-0123".to_string()
            )
        );
    });
}
