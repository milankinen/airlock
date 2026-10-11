//! GitHub API and git use through the proxy: the credential swap in the
//! `Bearer`, `token` and `Basic` schemes, the refusals and the answer
//! scan.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http_body_util::Full;
use hyper::Request;

use crate::network::target::InjectedSecret;
use crate::services::ServiceId;
use crate::services::tokens::TokenKind;
use crate::test_cfg::block_on_local;
use crate::test_cfg::provider::*;
use crate::test_cfg::services::{
    GotLog, answering, insert_grant, masked, production_services, request,
};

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
///   1. Send a personal token in `token`, `Bearer` and `Basic`, and
///      `Basic` values with no colon or with no UTF-8 text
///   2. Send two `Authorization` values: a surrogate and a personal token
///   3. Check the local 401 `airlock_foreign_credential` for each request
///   4. Check that nothing went upstream after the sign-in
#[test]
fn foreign_credential_in_any_scheme_is_refused_locally() {
    Setup::new(ServiceId::Github, Options::default()).run(|r| async move {
        let surrogate = r.github_sign_in().await["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let before = r.upstream_requests();
        let pat = format!("ghp_{}", "x".repeat(36));
        for (port, value) in [
            (r.api_port, format!("token {pat}")),
            (r.api_port, format!("Bearer {pat}")),
            (r.token_port, basic("x-access-token", &pat)),
            (
                r.token_port,
                format!("Basic {}", STANDARD.encode("no-colon")),
            ),
            (
                r.token_port,
                format!("Basic {}", STANDARD.encode(b"\xff\xfe:\xff")),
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
        let ours = format!("token {surrogate}");
        let foreign = format!("token {pat}");
        for (first, second) in [(&ours, &foreign), (&foreign, &ours)] {
            let req = Request::get("/user")
                .header("authorization", first)
                .header("authorization", second)
                .body(Full::new(Bytes::new()))
                .unwrap();
            let resp = r.on_api(req).await;
            assert_eq!(resp.status, 401, "{first}, {second}: {}", resp.body);
            assert_eq!(resp.json()["error"]["code"], "airlock_foreign_credential");
        }
        assert_eq!(r.upstream_requests(), before);
    });
}

/// Test that an injected masked secret passes unchanged as the token of the
/// `token` and `Bearer` schemes. A user can inject a token of their own
/// with an inject rule.
///   1. Send the real value of an injected secret in `token` and `Bearer`
///   2. Check that each request goes upstream with its header unchanged
#[test]
fn injected_secret_in_token_and_bearer_schemes_goes_upstream_unchanged() {
    block_on_local(async {
        let services = production_services();
        let real = "ghp_injectedusertoken0123456789abcdef";
        let injected = [InjectedSecret::new(masked("GH_TOKEN", real, "masked"))];
        for (host, value) in [
            ("api.github.com", format!("token {real}")),
            ("api.githubcopilot.com", format!("Bearer {real}")),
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

/// Test that the Copilot token is refused locally for a grant, but goes
/// upstream for an injected secret. Its answer has a credential that the
/// scan does not know, but the user's own token is not a secret of
/// airlock.
///   1. Sign in and ask for the Copilot token with the surrogate, in two
///      spellings of the path
///   2. Check the local 403 and that nothing went upstream after the
///      sign-in
///   3. Ask with an injected secret and check that the request goes
///      upstream
#[test]
fn copilot_token_is_refused_for_grant_and_passes_for_injected_secret() {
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
    block_on_local(async {
        let services = production_services();
        let real = "ghu_userowncopilottoken0123456789abcd";
        let injected = [InjectedSecret::new(masked(
            "COPILOT_GITHUB_TOKEN",
            real,
            "m",
        ))];
        let log = GotLog::default();
        let value = format!("Bearer {real}");
        let req = request(
            "GET",
            "/copilot_internal/v2/token",
            &[("authorization", &value)],
            "",
        );
        let next = answering(&log, "application/json", r#"{"token":"tid=1;exp=2"}"#);
        let answer = services
            .send(ServiceId::Github, "api.github.com", req, &injected, next)
            .await;
        assert_eq!(answer.status, 200, "{}", answer.body);
        assert_eq!(log.len(), 1);
    });
}

/// Test that a surrogate is swapped on a Copilot API host. The Copilot CLI
/// sends its GitHub token there as `Bearer`.
///   1. Store a grant
///   2. Send its surrogate to api.githubcopilot.com
///   3. Check that the upstream got the real token
#[test]
fn surrogate_is_swapped_on_copilot_host() {
    block_on_local(async {
        let services = production_services();
        let real = "gho_REALcopilot00000000000000000000000000";
        let surrogate = "gho_airlockcopilot000000000000000000000";
        insert_grant(
            &services.store,
            ServiceId::Github,
            &[(TokenKind::Access, real, surrogate)],
        )
        .await;
        let log = GotLog::default();
        let value = format!("Bearer {surrogate}");
        let req = request(
            "POST",
            "/chat/completions",
            &[("authorization", &value)],
            "{}",
        );
        let next = answering(&log, "text/plain", "ok");
        let answer = services
            .send(ServiceId::Github, "api.githubcopilot.com", req, &[], next)
            .await;
        assert_eq!(answer.status, 200, "{}", answer.body);
        assert_eq!(
            log.all()[0].header("authorization"),
            Some(format!("Bearer {real}").as_str())
        );
    });
}

/// Test that requests that make a credential the guest keeps are refused
/// locally, but that similar requests go upstream. Runner tokens and new
/// keys stay valid after a sign-out, and the scan does not know them.
///   1. POST to the runner token, runner config and key paths with the
///      surrogate
///   2. Check the local 403 and that nothing went upstream
///   3. Send a GET of the keys, another POST and a git LFS batch request,
///      and check that they go upstream
#[test]
fn credential_minting_requests_are_refused_locally() {
    block_on_local(async {
        let services = production_services();
        let real = "gho_REALminting00000000000000000000000000";
        let surrogate = "gho_airlockminting000000000000000000000";
        insert_grant(
            &services.store,
            ServiceId::Github,
            &[(TokenKind::Access, real, surrogate)],
        )
        .await;
        let value = format!("token {surrogate}");
        let send = async |host: &str, method: &str, path: &str| {
            let log = GotLog::default();
            let req = request(method, path, &[("authorization", &value)], "{}");
            let next = answering(&log, "text/plain", "ok");
            let answer = services.send(ServiceId::Github, host, req, &[], next).await;
            (answer.status.as_u16(), log.len())
        };
        for path in [
            "/repos/o/r/actions/runners/registration-token",
            "/repos/o/r/actions/runners/remove-token",
            "/repos/o/r/actions/runners/generate-jitconfig",
            "/orgs/o/actions/runners/registration-token",
            "/orgs/o/actions/runners/generate-jitconfig",
            "/user/keys",
            "/user/gpg_keys",
            "/User/SSH_Signing_Keys/",
            "/repos/o/r/keys",
            "/repositories/42/actions/runners/registration-token",
            "/repositories/42/actions/runners/generate-jitconfig",
            "/repositories/42/keys",
            "/organizations/7/actions/runners/remove-token",
        ] {
            assert_eq!(
                send("api.github.com", "POST", path).await,
                (403, 0),
                "{path}"
            );
        }
        for (host, method, path) in [
            ("api.github.com", "GET", "/user/keys"),
            ("api.github.com", "POST", "/repos/o/r/issues"),
            ("github.com", "POST", "/o/r.git/info/lfs/objects/batch"),
        ] {
            assert_eq!(send(host, method, path).await, (200, 1), "{method} {path}");
        }
    });
}
