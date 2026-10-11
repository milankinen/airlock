//! The `github` network service.
//!
//! Supports the device-code sign-in of the GitHub CLI (`gh auth login`)
//! and of the Copilot CLI, and their use of GitHub: the REST and GraphQL
//! API, git over HTTPS and the Copilot API hosts.
//!
//! The surrogates keep the prefix and the length of the real tokens,
//! because the clients check the token shape. GitHub has no revoke that
//! the proxy can call, so a sign-out only deletes the grant in the store.
//!
//! The service does not own SSH. A rule can allow git over SSH to the
//! GitHub host.

use std::sync::Arc;

use bytes::Bytes;
use futures::future::LocalBoxFuture;
use hyper::header::{ACCEPT, ACCEPT_ENCODING, CONTENT_TYPE, HeaderMap, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use serde_json::{Map, Value, json};

use super::oauth::{
    self, Account, AuthScheme, Credential, Grants, Provider, TokenRequest, Upstream,
};
use super::store::{Grant, TokenStore};
use super::tokens::{self, Format, Formats, TokenKind};
use super::{ServiceId, scan};
use crate::network::http::ResponseBody;
use crate::network::interceptor::{Interceptor, Next};
use crate::network::target::{Endpoint, InjectedSecret, NetworkTarget};

const DEVICE_CODE_PATH: &str = "/login/device/code";
const TOKEN_PATH: &str = "/login/oauth/access_token";
/// The OAuth paths of the web host. Only [`TOKEN_PATH`] is served.
const OAUTH_PATHS: &str = "/login/oauth";
/// The profile of the signed-in user on the API host.
const PROFILE_PATH: &str = "/user";
/// The Copilot token. Its answer has a credential that the scan does not
/// know.
const COPILOT_TOKEN_PATH: &str = "/copilot_internal/v2/token";
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// Identifiers of the device-code sign-in. They have no value without the
/// user's approval.
const DEVICE_IDS: &[&str] = &["device_code", "user_code"];

/// Host of the device page, where the user types the code.
pub const DEVICE_PAGE_HOST: &str = "github.com";
/// Path of the device page.
pub const DEVICE_PAGE_PATH: &str = "/login/device";
/// Query parameters that the device page URL can have.
pub const DEVICE_PAGE_PARAMS: &[&str] = &["user_code"];

/// The SSH port of the web host. The service does not own it.
const SSH_PORT: u16 = 22;

/// The fixed start of the surrogates of each prefix. The marker after the
/// prefix identifies a surrogate.
const GHO_SURROGATE: &str = "gho_airlock";
const GHU_SURROGATE: &str = "ghu_airlock";
const GHR_SURROGATE: &str = "ghr_airlock";
const ACCESS_PREFIX: &str = "airlock-at-";
const REFRESH_PREFIX: &str = "airlock-rt-";

/// Minimum number of token characters after the prefix of an installation
/// token in the scan of API answers. Real tokens have 36 or more.
const REAL_SHAPE_MIN: usize = 30;

/// Whether `v` is `prefix` and one or more token characters (base62 and
/// `_`).
fn has_body(v: &str, prefix: &str) -> bool {
    v.strip_prefix(prefix)
        .is_some_and(|b| !b.is_empty() && b.bytes().all(is_body_char))
}

/// Whether `c` is a character of a GitHub token after its prefix.
fn is_body_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Whether a run of the scan has the shape of a real token: `prefix` and
/// at least [`REAL_SHAPE_MIN`] token characters.
fn is_real_shape(run: &str, prefix: &str) -> bool {
    run.strip_prefix(prefix)
        .is_some_and(|b| b.bytes().take_while(|c| is_body_char(*c)).count() >= REAL_SHAPE_MIN)
}

/// A format of GitHub tokens that the proxy only finds: no surrogate.
/// Such a token in a token answer refuses the answer.
macro_rules! found_only {
    ($prefix:literal, $shape:expr) => {
        Format {
            kind: TokenKind::ApiKey,
            recognize: |_, v| has_body(v, $prefix),
            is_surrogate: |_| false,
            mint: |_| {
                Err(anyhow::anyhow!(
                    crate::messages::services::TOKEN_HAS_NO_SURROGATE
                ))
            },
            starts: &[$prefix],
            shape: $shape,
            carries_claims: false,
        }
    };
}

/// GitHub's token formats.
///
/// First the OAuth access tokens (`gho_`, `ghu_` of GitHub Apps) and the
/// refresh tokens (`ghr_`), each by its prefix. Their surrogates keep the
/// prefix and the length of the real token, and are base62. The surrogate
/// stays the same for the life of a grant.
///
/// Then the other token kinds of GitHub (`ghs_`, `ghp_`, `github_pat_`).
/// They are never issued to a sign-in, so they get no surrogate. A token
/// answer with one is refused.
///
/// The scan of API answers finds the real tokens of the store by value.
/// It searches by shape only for installation tokens (`ghs_`), which a
/// workflow can print. Other shapes are off, because example tokens in
/// documents and in Copilot answers must not end an answer.
///
/// Last, by key, any other value of the `access_token` or `refresh_token`
/// of a token answer. It gets an opaque surrogate.
pub static FORMATS: Formats = Formats(&[
    Format {
        kind: TokenKind::Access,
        recognize: |_, v| has_body(v, "gho_"),
        is_surrogate: |v| v.starts_with(GHO_SURROGATE),
        mint: |real| tokens::same_length_surrogate(GHO_SURROGATE, real.len()),
        starts: &["gho_"],
        shape: |_| false,
        carries_claims: false,
    },
    Format {
        kind: TokenKind::Access,
        recognize: |_, v| has_body(v, "ghu_"),
        is_surrogate: |v| v.starts_with(GHU_SURROGATE),
        mint: |real| tokens::same_length_surrogate(GHU_SURROGATE, real.len()),
        starts: &["ghu_"],
        shape: |_| false,
        carries_claims: false,
    },
    Format {
        kind: TokenKind::Refresh,
        recognize: |_, v| has_body(v, "ghr_"),
        is_surrogate: |v| v.starts_with(GHR_SURROGATE),
        mint: |real| tokens::same_length_surrogate(GHR_SURROGATE, real.len()),
        starts: &["ghr_"],
        shape: |_| false,
        carries_claims: false,
    },
    found_only!("ghs_", |run| is_real_shape(run, "ghs_")),
    found_only!("ghp_", |_| false),
    found_only!("github_pat_", |_| false),
    // By key: the answer's own token fields, whatever their format.
    Format {
        kind: TokenKind::Access,
        recognize: |k, v| k == "access_token" && !v.is_empty(),
        is_surrogate: |v| v.starts_with(ACCESS_PREFIX),
        mint: |_| tokens::surrogate(ACCESS_PREFIX),
        starts: &[],
        shape: |_| false,
        carries_claims: false,
    },
    Format {
        kind: TokenKind::Refresh,
        recognize: |k, v| k == "refresh_token" && !v.is_empty(),
        is_surrogate: |v| v.starts_with(REFRESH_PREFIX),
        mint: |_| tokens::surrogate(REFRESH_PREFIX),
        starts: &[],
        shape: |_| false,
        carries_claims: false,
    },
]);

/// The hosts of the service.
pub struct Endpoints {
    /// Sign-in, token endpoint, git over HTTPS and the web
    /// (`github.com`).
    pub github: Endpoint,
    /// The REST and GraphQL API (`api.github.com`). It also has the
    /// profile of a new grant.
    pub api: Endpoint,
    /// The Copilot API hosts.
    pub copilot: Vec<Endpoint>,
}

impl Endpoints {
    /// The production hosts.
    pub fn production() -> Self {
        Self {
            github: Endpoint::new("github.com", 443),
            api: Endpoint::new("api.github.com", 443),
            copilot: [
                "api.githubcopilot.com",
                "api.individual.githubcopilot.com",
                "api.business.githubcopilot.com",
                "api.enterprise.githubcopilot.com",
            ]
            .into_iter()
            .map(|host| Endpoint::new(host, 443))
            .collect(),
        }
    }

    /// The network targets of the hosts.
    pub fn targets(&self) -> Vec<NetworkTarget> {
        let mut all = vec![&self.github, &self.api];
        all.extend(&self.copilot);
        crate::network::target::targets_of(&all)
    }

    /// Whether `to` is a host where the proxy swaps credentials.
    fn is_api(&self, to: &Endpoint) -> bool {
        *to == self.github || *to == self.api || self.copilot.contains(to)
    }
}

/// Exchange and refresh at GitHub.
struct GithubOauth;

static PROVIDER: GithubOauth = GithubOauth;

impl Provider for GithubOauth {
    fn id(&self) -> ServiceId {
        ServiceId::Github
    }

    fn formats(&self) -> &'static Formats {
        &FORMATS
    }

    fn token_path(&self) -> &'static str {
        TOKEN_PATH
    }

    /// GitHub's revoke needs the client secret, which the agents do not
    /// have.
    fn revoke_path(&self) -> Option<&'static str> {
        None
    }

    /// The access token. Only the tokens of GitHub Apps expire and have a
    /// refresh token.
    fn exchange_requires(&self) -> &'static [TokenKind] {
        &[TokenKind::Access]
    }

    /// The token answer names no account. It comes from the profile.
    fn account(&self, _answer: &Map<String, Value>) -> Account {
        Account {
            id: None,
            email: None,
            organization: None,
        }
    }

    /// Makes the refresh with the grant's client id.
    fn refresh_body(&self, grant: &Grant, refresh_token: &str) -> Value {
        json!({
            "client_id": grant.client_id,
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
        })
    }

    fn revokes_access_tokens(&self) -> bool {
        false
    }

    /// `gh` sends `token`, git sends `Basic`, the Copilot CLI sends
    /// `Bearer`.
    fn auth_schemes(&self) -> &'static [AuthScheme] {
        &[AuthScheme::Bearer, AuthScheme::Token, AuthScheme::Basic]
    }

    /// The device poll answers `authorization_pending` and other errors
    /// with `200`.
    fn errors_with_ok(&self) -> bool {
        true
    }

    fn profile_path(&self) -> Option<&'static str> {
        Some(PROFILE_PATH)
    }

    /// Get the numeric user id and the login name.
    fn profile_account(&self, profile: &Map<String, Value>) -> Account {
        let id = match profile.get("id") {
            Some(Value::Number(n)) => Some(n.to_string()),
            Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
            _ => None,
        };
        Account {
            id,
            email: profile
                .get("login")
                .and_then(Value::as_str)
                .map(String::from),
            organization: None,
        }
    }
}

/// The interceptor of the `github` service.
///
/// On the web host (`github.com`), these routes are served on the
/// normalized path ([`oauth::normalize_path`]):
///  * `POST /login/device/code`: forwarded with that path and no query,
///    with `Accept: application/json`. Its answer goes through
///    [`oauth::backstop`]. The `device_code` and `user_code` pass.
///  * `POST /login/oauth/access_token` (parsed strictly, see
///    [`TokenRequest`]):
///    - Device-code poll: forwarded with `Accept: application/json`. An
///      answer with an `error` (also with `200`, for example
///      `authorization_pending`) goes to the guest after a check for
///      tokens. A token answer is stored as a new grant with the poll's
///      `client_id` ([`Grants::exchange`]). The account comes from
///      `GET /user` on the API host. The guest gets surrogates.
///    - `refresh_token`: relayed ([`Grants::relay_refresh`]).
///    - Other grant types (also the web flow's `authorization_code`):
///      refused locally (`unsupported_grant_type`).
///
///    The guest gets the answer as JSON if its `Accept` names JSON, else
///    as a form. GitHub does the same.
///  * Other `/login/oauth` paths, and other methods on the two paths
///    above: local `403` ([`oauth::route_not_allowed`]).
///  * Every other path (git over HTTPS, the web): served as on the API
///    hosts.
///
/// On the API host (`api.github.com`) and the Copilot hosts, every path
/// is served with the credential swap of [`Grants::swap_headers`]
/// (`Bearer`, `token` and `Basic`). Answers stream through
/// [`super::scan::scan_answer`]. These requests get a local `403`:
///  * `/copilot_internal/v2/token` on the API host with a surrogate of a
///    grant (see [`Self::copilot_token`]).
///  * A `POST` that makes a credential that the guest keeps (see
///    [`mints_credential`]).
///
/// Known limits:
///  * The guest acts as the user with the swapped token, within its
///    scopes.
///  * Git LFS batch answers contain short-lived LFS tokens. The scan does
///    not know them, so they get to the guest.
///
/// Any other host passes [`oauth::backstop`].
pub struct Github {
    endpoints: Endpoints,
    grants: Grants,
    targets: Vec<NetworkTarget>,
    open_ports: Vec<NetworkTarget>,
}

impl Github {
    /// Make the interceptor.
    /// Args:
    ///  - `endpoints`: The hosts of the service
    ///  - `store`: The shared token store
    ///  - `tls`: TLS config for the proxy's own calls to the web host and
    ///    the API host.
    pub fn new(
        endpoints: Endpoints,
        store: Arc<TokenStore>,
        tls: Arc<rustls::ClientConfig>,
    ) -> Self {
        let grants = Grants::new(
            &PROVIDER,
            store,
            Upstream::new(tls.clone(), endpoints.github.clone()),
        )
        .with_profile(Upstream::new(tls, endpoints.api.clone()));
        Self {
            grants,
            targets: endpoints.targets(),
            open_ports: vec![NetworkTarget {
                host: endpoints.github.host().to_string(),
                port: Some(SSH_PORT),
            }],
            endpoints,
        }
    }

    async fn handle(
        &self,
        to: &Endpoint,
        mut req: Request<ResponseBody>,
        injected: &[InjectedSecret],
        next: Next,
    ) -> anyhow::Result<Response<ResponseBody>> {
        oauth::pin_authority(&mut req, to)?;
        let path = oauth::normalize_path(req.uri().path());
        let post = req.method() == Method::POST;
        if *to == self.endpoints.github {
            match path.as_str() {
                DEVICE_CODE_PATH if post => return self.device_code(req, next).await,
                TOKEN_PATH if post => return self.token(req, next).await,
                DEVICE_CODE_PATH => {
                    return Ok(oauth::route_not_allowed(ServiceId::Github, to, &req));
                }
                p if p == OAUTH_PATHS || p.starts_with("/login/oauth/") => {
                    return Ok(oauth::route_not_allowed(ServiceId::Github, to, &req));
                }
                _ => {}
            }
        }
        if *to == self.endpoints.api && path == COPILOT_TOKEN_PATH {
            return self.copilot_token(to, req, injected, next).await;
        }
        if post && mints_credential(&path) {
            return Ok(credential_minting_refused(&path));
        }
        if self.endpoints.is_api(to) {
            return self
                .grants
                .forward_api(to, req, injected, next, sign_in_again)
                .await;
        }
        oauth::forward_auth_host(req, next, &FORMATS, &[]).await
    }

    /// Handle a request of the Copilot token. With a surrogate of a grant,
    /// refuse it locally (`403`): the answer has a Copilot token, which
    /// the scan does not know. A request with an injected secret (the
    /// user's own token) or with no credential goes upstream.
    async fn copilot_token(
        &self,
        to: &Endpoint,
        mut req: Request<ResponseBody>,
        injected: &[InjectedSecret],
        next: Next,
    ) -> anyhow::Result<Response<ResponseBody>> {
        let swapped = match self
            .grants
            .swap_headers(to, req.headers_mut(), injected, sign_in_again)
            .await?
        {
            Ok(swapped) => swapped,
            Err(refused) => return Ok(refused),
        };
        if matches!(swapped.credential, Credential::Grant(_)) {
            return Ok(copilot_token_refused());
        }
        let known = self.grants.known_reals(&swapped, injected).await?;
        req.headers_mut()
            .insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
        scan::scan_answer(next(req).await?, &FORMATS, known).await
    }

    /// Forward the start of a device-code sign-in.
    async fn device_code(
        &self,
        mut req: Request<ResponseBody>,
        next: Next,
    ) -> anyhow::Result<Response<ResponseBody>> {
        let json = accepts_json(req.headers());
        oauth::route_to(&mut req, DEVICE_CODE_PATH)?;
        req.headers_mut()
            .insert(ACCEPT, HeaderValue::from_static("application/json"));
        let resp = oauth::forward_auth_host(req, next, &FORMATS, DEVICE_IDS).await?;
        in_guest_format(resp, json).await
    }

    async fn token(
        &self,
        req: Request<ResponseBody>,
        next: Next,
    ) -> anyhow::Result<Response<ResponseBody>> {
        let json = accepts_json(req.headers());
        let (mut parts, token) = match TokenRequest::read(req).await? {
            Ok(read) => read,
            Err(refused) => return in_guest_format(refused, json).await,
        };
        let resp = match token.field("grant_type") {
            Some(DEVICE_GRANT) => {
                // Without it, GitHub answers with a form, which the
                // exchange cannot read.
                parts
                    .headers
                    .insert(ACCEPT, HeaderValue::from_static("application/json"));
                self.grants.exchange(parts, token, next).await?
            }
            Some("refresh_token") => self.grants.relay_refresh(token, bad_refresh_token).await?,
            other => oauth::token_error(
                StatusCode::BAD_REQUEST,
                "unsupported_grant_type",
                format_args!("github: a token request with grant_type {other:?}"),
            ),
        };
        in_guest_format(resp, json).await
    }
}

impl Interceptor for Github {
    fn name(&self) -> &str {
        ServiceId::Github.name()
    }

    fn targets(&self) -> &[NetworkTarget] {
        &self.targets
    }

    /// SSH on the web host. Git over SSH carries no token of the service.
    fn open_ports(&self) -> &[NetworkTarget] {
        &self.open_ports
    }

    fn send<'a>(
        &'a self,
        to: &'a Endpoint,
        req: Request<ResponseBody>,
        injected: &'a [InjectedSecret],
        next: Next,
    ) -> LocalBoxFuture<'a, anyhow::Result<Response<ResponseBody>>> {
        Box::pin(self.handle(to, req, injected, next))
    }
}

/// Whether an `Accept` value of the request names JSON.
fn accepts_json(headers: &HeaderMap) -> bool {
    headers.get_all(ACCEPT).iter().any(|v| {
        v.to_str()
            .is_ok_and(|v| v.to_ascii_lowercase().contains("json"))
    })
}

/// Give `resp` to the guest in the format that it asked for.
///
/// A JSON object answer becomes a form (`application/x-www-form-urlencoded`)
/// if the guest does not accept JSON. The form has the string, number and
/// boolean fields of the object. Other answers do not change.
async fn in_guest_format(
    resp: Response<ResponseBody>,
    json: bool,
) -> anyhow::Result<Response<ResponseBody>> {
    if json || !oauth::is_json(resp.headers()) {
        return Ok(resp);
    }
    let (mut parts, body) = resp.into_parts();
    let body = oauth::read_body(body).await?;
    let Ok(Value::Object(fields)) = serde_json::from_slice::<Value>(&body) else {
        return Ok(oauth::rebuilt(parts, body));
    };
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in &fields {
        match v {
            Value::String(s) => {
                form.append_pair(k, s);
            }
            Value::Number(_) | Value::Bool(_) => {
                form.append_pair(k, &v.to_string());
            }
            _ => {}
        }
    }
    parts.headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded; charset=utf-8"),
    );
    Ok(oauth::rebuilt(parts, Bytes::from(form.finish())))
}

/// Make the answer for a refresh with a surrogate that airlock does not
/// know (no stored sign-in, or no refresh token). GitHub answers this
/// error with `200`.
fn bad_refresh_token() -> Response<ResponseBody> {
    oauth::token_error(
        StatusCode::OK,
        "bad_refresh_token",
        "github: a refresh with a refresh token that is no surrogate of a stored sign-in",
    )
}

/// Make the answer for an API request with an unknown sign-in.
fn sign_in_again() -> Response<ResponseBody> {
    tracing::warn!(
        "refused: github: an API request with a surrogate of no stored sign-in (answered 401)"
    );
    oauth::json_response(
        StatusCode::UNAUTHORIZED,
        &json!({
            "message": "airlock: the sign-in has expired; sign in again",
        }),
    )
}

/// Whether a `POST` to the normalized `path` makes a credential that the
/// guest keeps: a runner registration or removal token, a just-in-time
/// runner config, or a new SSH or GPG key of the user or a deploy key.
/// Such a credential stays valid after a sign-out, and the scan does not
/// know it.
fn mints_credential(path: &str) -> bool {
    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let runner = |rest: &[&str]| {
        matches!(
            rest,
            [
                "actions",
                "runners",
                "registration-token" | "remove-token" | "generate-jitconfig"
            ]
        )
    };
    match segments.as_slice() {
        ["repos", _, _, rest @ ..] | ["repositories", _, rest @ ..] => {
            runner(rest) || rest == ["keys"]
        }
        ["orgs" | "organizations" | "enterprises", _, rest @ ..] => runner(rest),
        ["user", "keys" | "gpg_keys" | "ssh_signing_keys"] => true,
        _ => false,
    }
}

/// Make the local answer for a request that makes a credential (see
/// [`mints_credential`]).
fn credential_minting_refused(path: &str) -> Response<ResponseBody> {
    tracing::warn!("refused: github: POST {path} makes a credential (answered 403)");
    oauth::json_response(
        StatusCode::FORBIDDEN,
        &json!({
            "message": "airlock: with [network.services] github enabled, requests that make \
                        runner tokens or keys are not allowed",
        }),
    )
}

/// Make the local answer for a request of the Copilot token.
fn copilot_token_refused() -> Response<ResponseBody> {
    tracing::warn!(
        "refused: github: the Copilot token on {COPILOT_TOKEN_PATH} is not supported (answered \
         403)"
    );
    oauth::json_response(
        StatusCode::FORBIDDEN,
        &json!({
            "message": "airlock: with [network.services] github enabled, the Copilot token \
                        is not supported",
        }),
    )
}

#[cfg(test)]
mod tests {
    //! GitHub token formats: real tokens, surrogates that keep the length,
    //! and the shapes of the answer scan.

    use super::*;

    /// A real token: `prefix` and `n` base62 characters.
    fn real(prefix: &str, n: usize) -> String {
        format!("{prefix}{}", "aB3".repeat(n).get(..n).unwrap())
    }

    /// Test that each surrogate keeps the prefix and the length of its real
    /// token, has only base62 characters after the prefix, and is not
    /// real. `gh` and the Copilot CLI check the token shape.
    ///   1. Mint surrogates for real `gho_`, `ghu_` and longer `ghr_` tokens
    ///   2. Check the prefix, the length, the alphabet and the format
    ///   3. Check that two surrogates of one real token differ
    ///   4. Check that a short real token gets enough random characters
    #[test]
    fn surrogate_keeps_prefix_and_length_and_is_base62() {
        for (prefix, len) in [("gho_", 36), ("ghu_", 36), ("ghr_", 76)] {
            let real = real(prefix, len);
            let format = FORMATS.recognize("", &real).expect("real token");
            let a = (format.mint)(&real).unwrap();
            let b = (format.mint)(&real).unwrap();
            assert_ne!(a, b);
            assert_eq!(a.len(), real.len(), "{a}");
            let body = a.strip_prefix(prefix).unwrap();
            assert!(body.bytes().all(|c| c.is_ascii_alphanumeric()), "{a}");
            assert!(FORMATS.is_surrogate(&a) && !FORMATS.is_real(&a), "{a}");
        }
        let short = (FORMATS.0[0].mint)("gho_x").unwrap();
        assert_eq!(short.len(), GHO_SURROGATE.len() + tokens::MIN_BASE62_RANDOM);
    }

    /// Test which strings count as real GitHub tokens and which runs the
    /// answer scan finds by shape. Only installation tokens have a shape,
    /// so that example tokens in documents do not end an answer.
    ///   1. Check that each GitHub prefix with a body is real
    ///   2. Check that only the `ghs_` shape is found, and only with a
    ///      realistic length
    ///   3. Check that bare prefixes and other text are not real
    #[test]
    fn github_prefixes_are_real_and_only_installation_tokens_have_shape() {
        let has_shape = |run: &str| {
            FORMATS
                .0
                .iter()
                .any(|f| f.starts.iter().any(|s| run.starts_with(s)) && (f.shape)(run))
        };
        for (real, shaped) in [
            (real("gho_", 36), false),
            (real("ghu_", 36), false),
            (real("ghr_", 76), false),
            (real("ghs_", 36), true),
            (real("ghp_", 36), false),
            (
                format!("github_pat_{}_{}", real("", 22), real("", 59)),
                false,
            ),
        ] {
            assert!(FORMATS.is_real(&real), "{real}");
            assert_eq!(has_shape(&real), shaped, "{real}");
        }
        assert!(!has_shape(&real("ghs_", 12)));
        for other in ["gho_", "gho-abc", "token", "ghx_abcdef", "gho_a-b"] {
            assert!(!FORMATS.is_real(other), "{other}");
        }
    }

    /// Test that the tokens of a GitHub App token answer get their kinds, and
    /// that a personal token in a token answer refuses the answer.
    ///   1. Collect the tokens of a `ghu_`/`ghr_` answer
    ///   2. Check their kinds
    ///   3. Collect an answer with a `ghp_` token and check the refusal
    #[test]
    fn token_answer_tokens_get_kinds_and_personal_token_is_refused() {
        let answer = json!({
            "access_token": real("ghu_", 36),
            "refresh_token": real("ghr_", 76),
            "expires_in": 28800,
            "scope": "",
            "token_type": "bearer",
        });
        let found = tokens::collect(
            &FORMATS,
            answer.as_object().unwrap(),
            &[TokenKind::Access, TokenKind::Refresh],
            true,
        )
        .unwrap();
        let kinds: Vec<TokenKind> = found.iter().map(|f| f.kind).collect();
        assert_eq!(kinds, [TokenKind::Access, TokenKind::Refresh]);
        let answer = json!({ "access_token": real("gho_", 36), "x": real("ghp_", 36) });
        assert!(
            tokens::collect(
                &FORMATS,
                answer.as_object().unwrap(),
                &[TokenKind::Access, TokenKind::Refresh],
                true,
            )
            .is_err()
        );
    }
}
