//! GitHub sign-ins and refreshes through the proxy: the device-code flow of
//! `gh auth login`, the surrogates that keep the token shape, the answer
//! formats, and the device page in the host browser.

use serde_json::{Value, json};
use url::Url;

use crate::rpc::browser::{BrowserGrant as _, GrantAnswer};
use crate::services::ServiceId;
use crate::services::github::{DEVICE_PAGE_HOST, DEVICE_PAGE_PARAMS, DEVICE_PAGE_PATH};
use crate::services::sign_in::DevicePage;
use crate::services::tokens::TokenKind;
use crate::test_cfg::provider::*;
use crate::test_cfg::upstream::{get_with_bearer, post};

/// A GitHub token request body as a form.
fn form(fields: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields)
        .finish()
}

/// Test that the start of the device flow goes upstream with its fixed path
/// and asks for JSON, and that the guest gets the answer in the format that
/// it asked for. `gh` sends no `Accept` and reads a form.
///   1. Ask for a device code with a query and no `Accept`
///   2. Check that the provider got the path without the query and
///      `Accept: application/json`
///   3. Check that the guest gets a form with the device and user codes
///   4. Ask again with `Accept: application/json` and check the JSON answer
#[test]
fn device_code_goes_upstream_with_fixed_path_and_answers_in_guest_format() {
    Setup::new(ServiceId::Github, Options::default()).run(|r| async move {
        let body = form(&[("client_id", GH_CLIENT_ID), ("scope", "repo read:org")]);
        let req = post(
            "/login/device/code?x=1",
            "application/x-www-form-urlencoded",
            &body,
        );
        let resp = r.on_token_host(req).await;
        assert_eq!(resp.status, 200, "{}", resp.body);
        let seen = r.last_seen();
        assert_eq!(seen.path, "/login/device/code");
        assert_eq!(seen.header("accept"), Some("application/json"));
        assert_eq!(seen.body, body);
        let fields = form_fields(&resp.body);
        assert_eq!(fields["device_code"], GH_DEVICE_CODE);
        assert_eq!(fields["user_code"], GH_USER_CODE);
        assert_eq!(fields["interval"], "5");

        let mut req = post(
            "/login/device/code",
            "application/x-www-form-urlencoded",
            &body,
        );
        req.headers_mut()
            .insert("accept", "application/json".parse().unwrap());
        let answer = r.on_token_host(req).await.json();
        assert_eq!(answer["device_code"], GH_DEVICE_CODE);
        assert_eq!(answer["expires_in"], 899);
    });
}

/// Test that a pending device poll goes to the guest as an error and stores
/// nothing. GitHub answers the wait for the user with `200` and an error,
/// and `gh` polls again.
///   1. Poll with a device code that waits for the user, with no `Accept`
///   2. Check the `200` form answer with `authorization_pending`
///   3. Check that the provider got `Accept: application/json` and that the
///      store has no grant
#[test]
fn pending_device_poll_is_relayed_and_stores_nothing() {
    Setup::new(ServiceId::Github, Options::default()).run(|r| async move {
        let resp = r
            .poll_device(GH_CLIENT_ID, GH_PENDING_DEVICE_CODE, None)
            .await;
        assert_eq!(resp.status, 200, "{}", resp.body);
        let fields = form_fields(&resp.body);
        assert_eq!(fields["error"], "authorization_pending");
        assert!(fields.contains_key("error_uri"), "{}", resp.body);
        assert_eq!(r.last_seen().header("accept"), Some("application/json"));
        assert!(r.grants().await.is_empty());
    });
}

/// Test that an approved device poll stores the real token with the account
/// from the profile and gives the guest a surrogate with the shape of the
/// real token. A second sign-in of the same account replaces the first.
///   1. Poll with JSON answers and check the `gho_` surrogate: prefix and
///      length of the real token
///   2. Check the stored grant: real token, client, comma-separated scopes,
///      and the account from `GET /user` with the real token
///   3. Poll again as `gh` does (form answer) and check the new surrogate
///   4. Check that one grant is left and that the first surrogate is unknown
#[test]
fn approved_device_poll_stores_grant_and_gives_shaped_surrogate_in_json_and_form() {
    Setup::new(ServiceId::Github, Options::default()).run(|r| async move {
        let answer = r.github_sign_in().await;
        let first = answer["access_token"].as_str().unwrap().to_string();
        let real = r.fake.access();
        assert!(first.starts_with("gho_") && first != real, "{first}");
        assert_eq!(first.len(), real.len());
        assert_eq!(answer["scope"], GH_SCOPE);
        assert_eq!(answer["token_type"], "bearer");

        let profile = r.last_seen();
        assert_eq!(profile.path, "/user");
        assert_eq!(
            profile.header("authorization"),
            Some(format!("Bearer {real}").as_str())
        );
        let grant = r
            .store
            .grant_of(ServiceId::Github, &first, &[TokenKind::Access])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(grant.real(TokenKind::Access), Some(real.as_str()));
        assert_eq!(grant.account_id, GH_USER_ID.to_string());
        assert_eq!(grant.client_id, GH_CLIENT_ID);
        assert_eq!(grant.scopes, ["gist", "read:org", "repo"]);
        assert_eq!(r.grants().await[0].account.as_deref(), Some(GH_LOGIN));

        let resp = r.poll_device(GH_CLIENT_ID, GH_DEVICE_CODE, None).await;
        assert_eq!(resp.status, 200, "{}", resp.body);
        assert!(!resp.body.contains("REAL"), "{}", resp.body);
        let second = form_fields(&resp.body)["access_token"].clone();
        assert!(second.starts_with("gho_") && second != first, "{second}");
        assert_eq!(second.len(), real.len());
        assert_eq!(r.grants().await.len(), 1);
        assert_eq!(r.api_get("/user", &first).await.status, 401);
        assert_eq!(r.api_get("/user", &second).await.status, 200);
    });
}

/// Test that the refresh of a GitHub App sign-in relays a `ghr_` surrogate
/// and rotates the real tokens. The surrogates stay the same, so the copies
/// in other sandboxes stay valid.
///   1. Sign in with GitHub App tokens and check the `ghu_` and `ghr_`
///      surrogates
///   2. Refresh with the refresh surrogate, with no `Accept`
///   3. Check the form answer: the same surrogates, and the provider got
///      the real refresh token
///   4. Check that the access surrogate now stands for the new real token
#[test]
fn refresh_with_ghr_surrogate_rotates_real_tokens_and_keeps_surrogates() {
    let opts = Options {
        github_app: true,
        ..Options::default()
    };
    Setup::new(ServiceId::Github, opts).run(|r| async move {
        let answer = r.github_sign_in().await;
        let access = answer["access_token"].as_str().unwrap().to_string();
        let refresh = answer["refresh_token"].as_str().unwrap().to_string();
        assert!(access.starts_with("ghu_"), "{access}");
        assert!(refresh.starts_with("ghr_"), "{refresh}");
        assert_eq!(refresh.len(), r.fake.refresh().len());
        let old_refresh = r.fake.refresh();

        let body = form(&[
            ("client_id", GH_CLIENT_ID),
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh),
        ]);
        let resp = r
            .on_token_host(post(
                "/login/oauth/access_token",
                "application/x-www-form-urlencoded",
                &body,
            ))
            .await;
        assert_eq!(resp.status, 200, "{}", resp.body);
        assert!(!resp.body.contains("REAL"), "{}", resp.body);
        let fields = form_fields(&resp.body);
        assert_eq!(fields["access_token"], access);
        assert_eq!(fields["refresh_token"], refresh);
        assert_eq!(r.fake.refreshes(), 1);
        assert_eq!(r.last_body()["refresh_token"], old_refresh);

        let resp = r.on_api(get_with_bearer("/user", &access)).await;
        assert_eq!(resp.status, 200, "{}", resp.body);
        assert_eq!(
            r.last_seen().header("authorization"),
            Some(format!("Bearer {}", r.fake.access()).as_str())
        );
    });
}

/// Test that the web flow and the other OAuth routes of github.com are
/// refused locally. Only the device flow is supported, and an unknown route
/// can give real tokens.
///   1. Send a code exchange (web flow) and check `unsupported_grant_type`
///   2. Send requests to other `/login/oauth` paths and a GET of the device
///      code, and check the local 403
///   3. Check that nothing went upstream
#[test]
fn web_flow_and_other_oauth_routes_are_refused_locally() {
    Setup::new(ServiceId::Github, Options::default()).run(|r| async move {
        let body = form(&[
            ("client_id", GH_CLIENT_ID),
            ("grant_type", "authorization_code"),
            ("code", "c"),
        ]);
        let resp = r
            .on_token_host(post(
                "/login/oauth/access_token",
                "application/x-www-form-urlencoded",
                &body,
            ))
            .await;
        assert_eq!(resp.status, 400, "{}", resp.body);
        assert_eq!(
            form_fields(&resp.body)["error"],
            "unsupported_grant_type",
            "{}",
            resp.body
        );
        for (method, path) in [
            ("GET", "/login/oauth/authorize?client_id=x"),
            ("POST", "/login/oauth/Access_Token/x"),
            ("GET", "/login/oauth/access_token"),
            ("GET", "/login/device/code"),
        ] {
            let req = hyper::Request::builder()
                .method(method)
                .uri(path)
                .body(http_body_util::Full::new(bytes::Bytes::new()))
                .unwrap();
            let resp = r.on_token_host(req).await;
            assert_eq!(resp.status, 403, "{method} {path}: {}", resp.body);
        }
        assert_eq!(r.upstream_requests(), 0);
    });
}

/// Test that the device page opens in the host browser only at its exact
/// address, with no parameter other than one `user_code`. The sandbox must
/// not open other GitHub pages through the bridge.
///   1. Check that the page with and without `user_code` opens
///   2. Check that other parameters, a second `user_code`, another scheme,
///      a port, a user name or a fragment are refused
///   3. Check that other paths and hosts are not the page's
#[test]
fn device_page_opens_only_at_exact_address_with_user_code() {
    let page = DevicePage {
        host: DEVICE_PAGE_HOST,
        path: DEVICE_PAGE_PATH,
        params: DEVICE_PAGE_PARAMS,
    };
    let answer = |url: &str| page.allow(&Url::parse(url).unwrap());
    for url in [
        "https://github.com/login/device",
        "https://github.com/login/device?user_code=ABCD-1234",
    ] {
        assert_eq!(answer(url), GrantAnswer::Allow, "{url}");
    }
    for url in [
        "https://github.com/login/device?return_to=https://x.example",
        "https://github.com/login/device?user_code=A&user_code=B",
        "http://github.com/login/device",
        "https://github.com:8443/login/device",
        "https://user@github.com/login/device",
        "https://github.com/login/device#x",
    ] {
        assert!(
            matches!(answer(url), GrantAnswer::Refuse(_)),
            "{url}: {:?}",
            answer(url)
        );
    }
    for url in [
        "https://github.com/login/device/select_account",
        "https://github.com/login/oauth/authorize?client_id=x",
        "https://gist.github.com/login/device",
    ] {
        assert_eq!(answer(url), GrantAnswer::NotMine, "{url}");
    }
}

/// Test that a refresh with a refresh token that airlock does not know gets
/// GitHub's error locally. The guest must not use a real refresh token of
/// its own through the proxy.
///   1. Refresh with an unknown `ghr_` surrogate and with a real-shaped token
///   2. Check the `bad_refresh_token` answer and that nothing went upstream
#[test]
fn refresh_with_unknown_token_gets_bad_refresh_token_locally() {
    Setup::new(ServiceId::Github, Options::default()).run(|r| async move {
        for token in ["ghr_airlockUNKNOWN0000000000000000", "ghr_RealLookingToken"] {
            let body = json!({
                "client_id": GH_CLIENT_ID,
                "grant_type": "refresh_token",
                "refresh_token": token,
            });
            let mut req = post(
                "/login/oauth/access_token",
                "application/json",
                &body.to_string(),
            );
            req.headers_mut()
                .insert("accept", "application/json".parse().unwrap());
            let resp = r.on_token_host(req).await;
            let answer: Value = resp.json();
            assert_eq!(answer["error"], "bad_refresh_token", "{token}");
        }
        assert_eq!(r.upstream_requests(), 0);
    });
}

/// Test that a device poll answer with an error and a token is refused. An
/// error answer goes to the guest, so it must not carry a real token.
///   1. Poll with a device code whose answer has `error` and `access_token`
///   2. Check the local 502 with no real token
///   3. Check that the store has no grant
#[test]
fn device_poll_with_error_and_token_is_refused_and_stores_nothing() {
    Setup::new(ServiceId::Github, Options::default()).run(|r| async move {
        let resp = r
            .poll_device(GH_CLIENT_ID, GH_MIXED_DEVICE_CODE, Some("application/json"))
            .await;
        assert_eq!(resp.status, 502, "{}", resp.body);
        assert!(!resp.body.contains("REAL"), "{}", resp.body);
        assert!(r.grants().await.is_empty());
    });
}

/// Test that a sign-in still works when the profile read fails. The grant
/// then gets a random account, so a later sign-in never replaces it.
///   1. Make the profile answer `500` and sign in
///   2. Check that the grant has a random account id and no account name
///   3. Sign in again and check that both grants stay
#[test]
fn failed_profile_read_stores_grant_with_random_account() {
    let opts = Options {
        profile_status: 500,
        ..Options::default()
    };
    Setup::new(ServiceId::Github, opts).run(|r| async move {
        let access = r.github_sign_in().await["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let grant = r
            .store
            .grant_of(ServiceId::Github, &access, &[TokenKind::Access])
            .await
            .unwrap()
            .unwrap();
        assert!(
            grant.account_id.starts_with("airlock-random-"),
            "{}",
            grant.account_id
        );
        assert_eq!(r.grants().await[0].account, None);
        r.github_sign_in().await;
        assert_eq!(r.grants().await.len(), 2);
    });
}
