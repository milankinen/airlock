# GitHub network service and `github` pack

## Context

`anthropic` and `openai` services let agents sign in inside the sandbox
while the real tokens stay on the host. GitHub needs the same for the
GitHub CLI (`gh auth login`) and the Copilot CLI (`/login`). A new
`github` tool pack installs `gh`, enables the service and optionally
allows git over SSH. The `copilot` pack also enables the service.

## Protocol facts (research, 2026-10-11)

- `gh auth login` (also `--web`) uses the OAuth device flow on github.com:
  - `POST https://github.com/login/device/code`, form body `client_id`,
    `scope`. Answer: `device_code` (40 hex), `user_code` (`XXXX-XXXX`),
    `verification_uri` (`https://github.com/login/device`), `expires_in`,
    `interval`.
  - Poll `POST https://github.com/login/oauth/access_token`, form body
    `client_id`, `device_code`,
    `grant_type=urn:ietf:params:oauth:grant-type:device_code`.
  - GitHub answers **HTTP 200** also for `{"error":"authorization_pending"}`,
    `slow_down`, `expired_token`, `access_denied`, ...
  - Without `Accept: application/json` the answer is form-urlencoded
    (`access_token=gho_...&scope=repo%2Cgist&token_type=bearer`). gh sends
    no Accept and parses both forms (branch on Content-Type).
  - Success: `access_token` (`gho_` + 36 base62), `token_type=bearer`,
    `scope` (comma-separated). GitHub App user tokens: `ghu_` access,
    `ghr_` refresh, `expires_in`, `refresh_token_expires_in`. Refresh:
    same path, `grant_type=refresh_token`, rotates both tokens.
  - gh client_id `178c6fc778ccc68e1d6a`. gh opens `verification_uri` in
    the browser (`$BROWSER`). gh never refreshes and `gh auth logout`
    does not revoke.
- gh sends `Authorization: token <t>` to api.github.com (REST and
  `POST /graphql`). Its git credential helper makes git send
  `Authorization: Basic base64(<login>:<t>)` to github.com.
- gh stores the token in the keyring, else plaintext `oauth_token` in
  `~/.config/gh/hosts.yml` (`GH_CONFIG_DIR`).
- Copilot CLI: `/login` has a web flow (loopback callback, details not
  known) and a device flow (`--device-code`, same github.com endpoints).
  It sends `Authorization: Bearer <github token>` to `api.github.com`
  (`/user`, `/copilot_internal/user`) and to the Copilot API hosts
  `api.githubcopilot.com`, `api.individual.githubcopilot.com`,
  `api.business.githubcopilot.com`, `api.enterprise.githubcopilot.com`.
  UNVERIFIED: whether it uses `copilot_internal/v2/token` (a short-lived
  `tid=...;exp=...` Copilot token).
- No revoke that an agent can call (GitHub revoke needs the client
  secret).
- SSH: `github.com:22`, `ssh.github.com:443`. Ed25519 host key:
  `github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl`.

## Design

### Service `github` (`services/github.rs`)

Owned hosts (port 443): `github.com`, `api.github.com` and the four
Copilot API hosts above.

`github.com` is both the token host and the git/web host:

- `POST /login/device/code`: forward with constant path, no query,
  through the backstop. `device_code` and `user_code` are passed ids.
- `POST /login/oauth/access_token` (strict `TokenRequest`):
  - `grant_type=urn:ietf:params:oauth:grant-type:device_code`: forward
    with `Accept: application/json`. An answer with `error` (any status)
    goes to the guest through the backstop. A success answer goes to
    the normal exchange (store grant, give surrogates).
  - `grant_type=refresh_token`: refresh relay (`ghr_` surrogate).
  - Other grant types (also `authorization_code`, the web flow): refused
    with `unsupported_grant_type`. The web flow is not supported yet.
  - The answer goes to the guest in the format that the guest asked for:
    JSON if its `Accept` names JSON, else form-urlencoded.
- Other `/login/oauth/*` paths: local 403.
- Every other path (git smart HTTP, web, releases): API forward with the
  credential swap and the answer scan.

`api.github.com` and the Copilot hosts: API forward, every path.
`GET api.github.com/copilot_internal/v2/token` is refused locally (403)
until the Copilot token is supported: the answer has a real credential
that the scan does not know (fail closed).

Account: after a successful exchange, the service reads
`GET https://api.github.com/user` with the real token (its own upstream
call, `Authorization: Bearer`) and takes `id` as the account id and
`login` as the account name. If the call fails, the grant gets a random
account id (as today). A new sign-in of the same account, client and
scopes replaces the old grant, so grants do not pile up. GitHub scopes
are comma-separated.

Token formats (length-preserving, prefix kept, base62 body):

- Access: `gho_`, `ghu_` (36 base62 after the prefix, 40 total).
- Refresh: `ghr_` (real length may be longer; keep length of the real).
- Surrogates keep the prefix and the length of the real token. They have
  a fixed base62 marker after the prefix (for `is_surrogate`) and random
  base62 for the rest (at least 128 bits).
- Scan shapes: `gho_`, `ghu_`, `ghr_`, `ghs_`, `ghp_`, `github_pat_`.
- By-key fallback for `access_token` / `refresh_token` values of other
  formats (as OpenAI).

Revoke: none. `Provider::revoke_path` becomes optional.

### Framework changes

- Credential swap: besides `Bearer` and `x-api-key`, a provider can
  allow `Authorization: token <t>` and `Authorization: Basic
  base64(<user>:<t>)`. The swap keeps the scheme and the user name.
  Injected masked secrets are accepted in the same places. Anthropic and
  OpenAI stay `Bearer` only.
- Browser grant for a device page: exact `https://github.com/login/device`
  (any query allowed only for `user_code`), no callback. The service
  adapter holds a list of grants.
- Service host ports: a service can name ports of its hosts that it does
  not own (GitHub: `github.com:22`). The network does not deny these
  ports. Normal rules decide (deny by default, passthrough allowed).

### Pack `github@1` (tool)

| Arg         | Default | Effect |
|-------------|---------|--------|
| `cli`       | `true`  | Install `gh`, enable the `github` service, share `~/.config/gh` from the pack directory, set the git credential helper for github.com. |
| `allow-ssh` | `true`  | Install the SSH client, add the GitHub host keys, allow `github.com:22` and `ssh.github.com:443` as passthrough. |

SSH keys are not part of the pack. The user forwards an SSH agent
socket (`[network.sockets]`) or puts a key in the sandbox.

### Pack `copilot@1`

Enables the `github` service. The `COPILOT_GITHUB_TOKEN` inject stays.

## Not in scope

- The Copilot CLI web flow (loopback callback).
- The Copilot token (`copilot_internal/v2/token`).
- GitHub Enterprise hosts.
