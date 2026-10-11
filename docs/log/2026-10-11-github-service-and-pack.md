# GitHub network service and `github` pack

Design and protocol research: `docs/plans/2026-10-11-github-service.md`.

## Summary

- New network service `github` (`services/github.rs`). The GitHub CLI
  and the Copilot CLI sign in with the OAuth device flow inside the
  sandbox. The real token stays in the token store on the host. The
  sandbox gets a surrogate with the prefix and length of the real token
  (`gho_airlock…`, `ghu_airlock…`, `ghr_airlock…`).
- New tool pack `github@1`. Args `cli` (install `gh` and git, enable the
  service, share `~/.config/gh`, set `gh` as the git credential helper
  for github.com) and `allow-ssh` (SSH client, the GitHub Ed25519 host
  key, passthrough for `github.com:22` and `ssh.github.com:443`).
- `copilot@1` enables the `github` service. The `COPILOT_GITHUB_TOKEN`
  inject stays. The change is in place (config only, no disk change).

## Owned hosts and routes

`github.com`, `api.github.com`, and the Copilot API hosts
`api.githubcopilot.com`, `api.{individual,business,enterprise}.githubcopilot.com`.

`github.com` is the token host and also the git and web host:

- `POST /login/device/code`: constant path, upstream with
  `Accept: application/json`, backstop with `device_code` and `user_code`
  passed.
- `POST /login/oauth/access_token`: device-code grant goes to the
  exchange, `refresh_token` to the refresh relay, other grant types
  (also the web flow) get `unsupported_grant_type`. GitHub answers poll
  errors with HTTP 200, so the provider sets `errors_with_ok`: a 2xx
  answer with `error` goes to the guest as an error, after the token
  check. `authorization_pending` and `slow_down` log at debug level.
- The guest gets the answer as JSON if its `Accept` names JSON, else as
  a form. `gh` sends no `Accept` and reads both.
- Other `/login/oauth/*` paths: local 403. Every other path: API forward
  with the credential swap and the answer scan.

Local 403 for requests that mint credentials that the guest would keep:
runner registration, remove and JIT config tokens (repos, orgs,
enterprises, also the ID forms), and POST on user, GPG, SSH signing and
deploy keys. `copilot_internal/v2/token` is refused when the request
uses a stored sign-in. An injected secret passes.

## Framework changes

- `Provider`: `revoke_path` is optional (GitHub has no revoke for these
  clients). New hooks with defaults: `auth_schemes`, `errors_with_ok`,
  `profile_path`, `profile_account`.
- Account: when the token answer names no account, `Grants` reads the
  profile (`GET /user`) with the real token. The user id is the account
  id, the login is the account name. A failed read gives a random
  account id, and such a grant is never replaced.
- `scopes_of` also splits on commas (GitHub scopes).
- Credential swap: `oauth::AuthScheme` (`Bearer`, `Token`, `Basic`). The
  swap keeps the scheme and the Basic user name. Injected secrets work
  in `Bearer` and `token`. The inject step does not decode base64, so
  not in `Basic`.
- `tokens::same_length_surrogate`: base62, at least 22 random characters.
- `sign_in::DevicePage`: a browser grant for an exact https page with no
  port, user info or fragment, and only the allowed query keys.
  `ServiceAdapter` holds a list of grants and an optional loopback
  sign-in.
- `Interceptor::open_ports`: ports of an owned host that the service does
  not own (GitHub: 22). The normal rules decide for them. If the service
  cannot run, all ports of its hosts stay denied.

## Scan

The answer scan finds the real tokens of the store by value. Only `ghs_`
has a shape search. Shapes for `gho_`, `ghu_`, `ghr_`, `ghp_` and
`github_pat_` would cut answers that show example tokens (READMEs,
issues, Copilot output). Token answers with any of them are still
refused.

## Known limits

- With the token, the sandbox acts as the user within the scopes.
- Git LFS batch answers carry short-lived LFS tokens to the sandbox.
- `gh auth logout` and Copilot `/logout` clear only the shared config.
  airlock keeps the grant until a new sign-in of the same account,
  client and scopes. There is no command to remove it.
- Not supported: the Copilot CLI web flow, the Copilot session token,
  GitHub Enterprise hosts, GitHub App refresh with a client secret.
- Not checked against the real clients (no network in the development
  environment): Copilot CLI device flow and its `Bearer` use on the
  Copilot hosts.
