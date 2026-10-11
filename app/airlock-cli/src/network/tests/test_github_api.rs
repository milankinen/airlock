//! GitHub API and git use through the proxy: the credential swap in the
//! `Bearer`, `token` and `Basic` schemes, the refusals, the answer scan,
//! and the SSH port of the GitHub host.

use std::rc::Rc;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http_body_util::Full;
use hyper::Request;

use crate::network::interceptor::Interceptor;
use crate::network::target::{InjectedSecret, NetworkTarget};
use crate::services::ServiceId;
use crate::services::github::{Endpoints, Github};
use crate::test_cfg::network::{TestNetworkConfig, build_network};
use crate::test_cfg::provider::*;
use crate::test_cfg::services::{GotLog, answering, masked, production_services, request};
use crate::test_cfg::{block_on_local, test_store, tls_trusting};

/// A GET of `path` with the `Authorization` value `authorization`.
fn get_with(path: &str, authorization: &str) -> Request<Full<Bytes>> {
    Request::get(path)
        .header("authorization", authorization)
        .body(Full::new(Bytes::new()))
        .unwrap()
}

/// A `Basic` value of `user` and `password`.
fn basic(user: &str, password: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{user}:{password}")))
}

/// Test that a surrogate in each scheme that GitHub clients use is swapped
/// for the real token, and that the scheme and the user name stay. `gh`
/// sends `token`, git sends `Basic`, the Copilot CLI sends `Bearer`.
///   1. Sign in
///   2. Call the API with `token` and `Bearer`, and git over HTTPS on
///      github.com with `Basic`
///   3. Check each answer and the header that the provider got
#[test]
fn surrogate_in_token_bearer_and_basic_schemes_is_swapped_keeping_scheme() {
    Setup::new(ServiceId::Github, Options::default()).run(|r| async move {
        let surrogate = r.github_sign_in().await["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let real = r.fake.access();
        let cases = [
            (
                r.api_port,
                "/user",
                format!("token {surrogate}"),
                format!("token {real}"),
            ),
            (
                r.api_port,
                "/graphql",
                format!("Bearer {surrogate}"),
                format!("Bearer {real}"),
            ),
            (
                r.token_port,
                "/octocat/hello.git/info/refs",
                basic(GH_LOGIN, &surrogate),
                basic(GH_LOGIN, &real),
            ),
        ];
        for (port, path, sent, want) in cases {
            let resp = r.request(port, false, get_with(path, &sent)).await;
            assert_eq!(resp.status, 200, "{path}: {}", resp.body);
            assert_eq!(r.last_seen().header("authorization"), Some(want.as_str()));
        }
    });
}

/// Test that a credential that is no surrogate and no injected secret is
/// refused locally in each scheme. The sandbox must not use its own GitHub
/// tokens through the swap.
///   1. Send a personal token in `token`, `Bearer` and `Basic`, and a
///      `Basic` value with no password
///   2. Check the local 401 `airlock_foreign_credential`
///   3. Check that nothing went upstream
#[test]
fn foreign_credential_in_any_scheme_is_refused_locally() {
    Setup::new(ServiceId::Github, Options::default()).run(|r| async move {
        let pat = format!("ghp_{}", "x".repeat(36));
        for (port, value) in [
            (r.api_port, format!("token {pat}")),
            (r.api_port, format!("Bearer {pat}")),
            (r.token_port, basic("x-access-token", &pat)),
            (
                r.token_port,
                format!("Basic {}", STANDARD.encode("no-colon")),
            ),
        ] {
            let resp = r.request(port, false, get_with("/user", &value)).await;
            assert_eq!(resp.status, 401, "{value}: {}", resp.body);
            assert_eq!(
                resp.json()["error"]["code"],
                "airlock_foreign_credential",
                "{value}"
            );
        }
        assert_eq!(r.upstream_requests(), 0);
    });
}

/// Test that an injected masked secret passes unchanged as the token of the
/// `token` and `Basic` schemes. A user can inject a token of their own
/// with an inject rule.
///   1. Send the real value of an injected secret in `token` and `Basic`
///   2. Check that each request goes upstream with its header unchanged
#[test]
fn injected_secret_in_token_and_basic_schemes_goes_upstream_unchanged() {
    block_on_local(async {
        let services = production_services();
        let real = "ghp_injectedusertoken0123456789abcdef";
        let injected = [InjectedSecret::new(masked("GH_TOKEN", real, "masked"))];
        for (host, value) in [
            ("api.github.com", format!("token {real}")),
            ("github.com", basic("x-access-token", real)),
        ] {
            let log = GotLog::default();
            let req = request("GET", "/user", &[("authorization", &value)], "");
            let next = answering(&log, "text/plain", "ok");
            let answer = services
                .send(ServiceId::Github, host, req, &injected, next)
                .await;
            assert_eq!(answer.status, 200, "{host}: {}", answer.body);
            assert_eq!(log.all()[0].header("authorization"), Some(value.as_str()));
        }
    });
}

/// Test that an API answer with the real token of the grant is refused. The
/// sandbox must never see a real token.
///   1. Sign in
///   2. Get an answer that contains the real access token
///   3. Check the local 502 and that the body has no real token
#[test]
fn answer_with_real_token_is_refused() {
    Setup::new(ServiceId::Github, Options::default()).run(|r| async move {
        let surrogate = r.github_sign_in().await["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let resp = r
            .on_api(get_with("/leak/access", &format!("token {surrogate}")))
            .await;
        assert_eq!(resp.status, 502, "{}", resp.body);
        assert!(!resp.body.contains("REAL"), "{}", resp.body);
    });
}

/// Test that the Copilot token is refused locally. Its answer has a
/// credential that the answer scan does not know.
///   1. Sign in and ask for the Copilot token with the surrogate
///   2. Check the local 403 and that nothing went upstream after the
///      sign-in
#[test]
fn copilot_token_request_is_refused_locally() {
    Setup::new(ServiceId::Github, Options::default()).run(|r| async move {
        let surrogate = r.github_sign_in().await["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let before = r.upstream_requests();
        for path in ["/copilot_internal/v2/token", "/Copilot_Internal//v2/token/"] {
            let resp = r
                .on_api(get_with(path, &format!("token {surrogate}")))
                .await;
            assert_eq!(resp.status, 403, "{path}: {}", resp.body);
        }
        assert_eq!(r.upstream_requests(), before);
    });
}

/// Test that the SSH port of the GitHub host goes to the normal rules, but
/// that the service still denies the other ports of its hosts. Git over SSH
/// needs a passthrough rule, and another port must not reach the real
/// service around the swap.
///   1. Allow all hosts and check that github.com:22 is allowed, but
///      github.com:80 and api.github.com:22 are denied
///   2. With no allow rule, check that github.com:22 is denied
///   3. Add a passthrough rule for github.com:22 and check the passthrough
///   4. Check that the config check accepts this rule with the service on
#[test]
fn github_ssh_port_goes_to_rules_and_other_ports_stay_denied() {
    let (_home, store) = test_store();
    let service: Rc<dyn Interceptor> = Rc::new(Github::new(
        Endpoints::production(),
        store,
        Arc::new(tls_trusting("")),
    ));
    let cfg = |allowed: &[&str]| TestNetworkConfig {
        allowed_hosts: allowed.iter().map(ToString::to_string).collect(),
        interceptors: vec![service.clone()],
        ..Default::default()
    };
    let (_log, _ca, network) = build_network(cfg(&["*"]));
    let t = network.resolve_target("github.com", 22);
    assert!(t.allowed && t.interceptor.is_none());
    assert!(!network.resolve_target("github.com", 80).allowed);
    assert!(!network.resolve_target("api.github.com", 22).allowed);
    assert!(
        network
            .resolve_target("github.com", 443)
            .interceptor
            .is_some()
    );

    let (_log, _ca, mut network) = build_network(cfg(&[]));
    assert!(!network.resolve_target("github.com", 22).allowed);
    let ssh = NetworkTarget {
        host: "github.com".into(),
        port: Some(22),
    };
    network.allow_targets = vec![ssh.clone()];
    network.passthrough_targets = vec![ssh];
    let t = network.resolve_target("GitHub.com.", 22);
    assert!(t.allowed && t.is_passthrough());

    let config = crate::test_cfg::resolve_project_toml(
        "[network.services]\ngithub = true\n\
         [network.rules.ssh]\nallow = [\"github.com:22\"]\npassthrough = true\n",
    )
    .unwrap();
    crate::network::check_passthrough(&config.values.network).unwrap();
}
