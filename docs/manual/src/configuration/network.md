# Network

The VM has no network interfaces of its own. All TCP traffic from the guest
routes back to the host. There, airlock evaluates
it against the configured network rules. This gives the host full control
over what the sandbox can reach.

## Policy

The network `policy` controls the overall behaviour before airlock evaluates
rules:

```toml
[network]
policy = "deny-by-default"
```

Available policies:

| Policy             | Behavior                                                              |
|--------------------|-----------------------------------------------------------------------|
| `allow-always`     | Skip rules, allow all connections                                     |
| `deny-always`      | Skip rules, deny everything (including guest → host forwards/sockets) |
| `allow-by-default` | Allow unless explicitly denied by a rule                              |
| `deny-by-default`  | Deny unless explicitly allowed by a rule (default)                    |

With `deny-by-default`, airlock permits only connections that match an
explicit `allow` rule. This is the default policy. With `deny-always`,
airlock blocks all network access from the guest. This includes exposed host
ports and Unix socket forwarding. Published sandbox ports still work (see
[Port forwarding](#port-forwarding)).

## Network rules

Rules are named entries under `[network.rules]`. Each rule defines allow
and/or deny patterns:

```toml
[network.rules.package-registry]
allow = [
    "registry.npmjs.org",
    "registry.yarnpkg.com",
]
```

Patterns support wildcards for both host and port:

```toml
[network.rules.company-services]
allow = [
    "*.prod.example.com", # any subdomain
    "registry.example.com:443", # specific port
    "*:80", # any host on port 80
]
deny = [
    "internal.prod.example.com", # except this one
]
```

The port part must be a number or `*` (or left out to match all ports).
In the host part, `*` must be the full host or a `*.` prefix.

airlock always checks deny patterns first, and they win unconditionally,
regardless of allow rules. This makes it safe to use broad wildcards in
allow lists while still blocking specific destinations.

Host matching is case-insensitive and ignores a trailing dot. A rule for
`secret.example.com` also matches `SECRET.example.com` and
`secret.example.com.` — a destination cannot evade a deny rule with a
change of letter case.

You can disable rules without removing them:

```toml
[network.rules.debug-access]
enabled = false
allow = ["*"]
```

### IP addresses and ranges

A pattern can also be an IP address or an IP range:

```toml
[network.rules.lan]
allow = ["192.168.1.0/24"]
deny = ["192.168.1.1", "[fd00::/8]:443"]
```

airlock compares IP addresses as addresses, not as text. Thus a deny of
`169.254.169.254` also blocks `::ffff:169.254.169.254`.

A name pattern matches only host names, and an address or a range
matches only connections to an IP address. To allow a host name, add the
name. A deny of an address or a range also blocks the host names that
resolve to an address in it.

To block the local network and the other private addresses, use the
[private network pack](../packs/private-network.md).

### Passthrough

By default, airlock peeks at the first bytes of every allowed connection to
detect TLS and HTTP. This lets it intercept the traffic and show it in the
monitor. For non-HTTP protocols whose first bytes are neither ASCII request
lines nor a TLS `ClientHello`, that detection would deadlock. It would wait
for input the protocol will never send (Postgres' 8-byte `SSLRequest` is
the classic example).

Mark such rules with `passthrough = true` to skip all detection and relay
the connection as plain TCP:

```toml
[network.rules.database]
allow = ["db.example.com:5432"]
passthrough = true
```

A passthrough target cannot also be covered by middleware, by an
injecting rule or by a [network service](#network-services) — all need
interception. airlock refuses to start and
names the conflict.

Port and unix socket forwards are always passthrough: the guest-side
`localhost:<port>` may carry arbitrary traffic to whatever service runs
on the host port, so airlock suppresses interception automatically.

### Injecting masked secrets

`inject` lists [masked](env.md#masking) variables. For HTTP traffic to the
rule's `allow` targets, airlock replaces the surrogate with the real value
in request headers. It also replaces the real value with the surrogate in
response headers and response bodies.

```toml
[env]
CLAUDE_CODE_OAUTH_TOKEN = { value = "${CLAUDE_CODE_OAUTH_TOKEN}", mask = true }

[network.rules.claude-code]
inject = ["CLAUDE_CODE_OAUTH_TOKEN"]
allow = ["api.anthropic.com:443", "claude.ai:443"]
```

The sandboxed program sends `Authorization: Bearer $CLAUDE_CODE_OAUTH_TOKEN`
as it would on the host. airlock inserts the real token at the host boundary.

- Names must be `[env]` entries with `mask = true`.
- Values must be at least 8 characters and valid in an HTTP header.
- Injecting rules cannot be `passthrough`.
- In requests, airlock rewrites only header values — every header, every
  occurrence. It does not rewrite header names, paths, or request bodies.
- In responses, airlock rewrites header values and the body. It finds a
  real value also when the server splits it across two body chunks.
- airlock asks the server for an uncompressed response
  (`Accept-Encoding: identity`). If the server still sends a compressed
  body, airlock replaces the response with HTTP 502. airlock cannot find
  a real value in compressed data.
- airlock does not find an encoded real value, for example in base64 or
  URL encoding. It also does not check WebSocket data after an upgrade.
- airlock unmasks request headers before [middleware](#middleware) runs
  and masks the response after it, so scripts see real values. The
  monitor shows surrogates.
- To change a real value while the sandbox runs, for example after a
  token renewal, use `airlock secrets reload` (see
  [Update a secret of a running sandbox](../secrets.md#update-a-secret-of-a-running-sandbox)).

## Temporary network grants

An agent in the sandbox can ask for network access to a list of hosts
for one command. Enable this to allow temporary network access:

```toml
[network.grants]
enabled = true
```

Airlock connects to the agent harness and gives the agent the necessary
instructions. The `claude@2`, `codex@2` and `copilot@2` packs do this.

You must approve each network access on the host. By default, airlock
asks with a system notification. You can change this in the
[user settings](../configuration.md#user-settings).

> [!TIP]
> On macOS, the notification style is "Temporary" by default. A
> temporary notification goes away after some seconds. To keep the
> notification on the screen, open **System Settings > Notifications >
> Airlock** and set the style to **"Persistent"**.

> [!WARNING]
> A grant applies only to one command. But while the command runs, a
> root process in the sandbox can also use the open network. Deny rules
> and the other host limits still apply.

### Rule editing

In addition to `true` and `false`, a rule's `enabled` accepts
`"on-demand"`. An on-demand rule does not apply to normal sandbox
traffic. The agent can use the rule for one command. With
`network.rule_editing`, the agent can also add and change rules:

```toml
[network]
rule_editing = "on-demand"

[network.rules.npm-publish]
enabled = "on-demand"
description = "Publish packages to the npm registry"
allow = ["registry.npmjs.org"]
```

- `"none"` (default): the agent cannot see or use rules.
- `"on-demand"`: the agent can use, add and change on-demand rules.
- `"all"`: the agent can change all rules.

You must approve each rule change on the host. Airlock writes the
approved change to the project config file.

Use on-demand rules to automate common project tool installs, for
example package registries. The agent harness instructions also tell the
agent how to update these rules.

## Network services

A network service lets a coding agent sign in inside the sandbox, but
keeps the real tokens on the host. The [agent packs](../packs/agents.md)
turn on their service. You can also set it yourself:

```toml
[network.services]
anthropic = true
```

| Service     | Agent       | Hosts                                       |
|-------------|-------------|---------------------------------------------|
| `anthropic` | Claude Code | `platform.claude.com`, `api.anthropic.com`  |
| `openai`    | Codex       | `auth.openai.com`, `chatgpt.com`            |

When a service is on:

- airlock allows the hosts of the service, also with `deny-by-default`.
  `deny-always` and `deny` patterns still block them.
- airlock allows these hosts only on port 443. It denies the other ports
  of these hosts with all policies.
- The sign-in page opens in the browser of the host. If your `[env]` sets
  `BROWSER`, airlock does not change it.
- airlock keeps the real tokens on the host and gives the agent
  surrogates. On the API hosts, airlock replaces the surrogate with the
  real token.
- An API request must use a surrogate of the service or an
  [injected](#injecting-masked-secrets) masked secret. airlock answers
  other credentials with HTTP 401.
- airlock refuses an answer that contains a real token (HTTP 502).
- All sandboxes share the sign-ins. A logout in one sandbox signs out all
  sandboxes. `airlock info` lists the sign-ins.

airlock encrypts the tokens with a key from the [secret vault](../secrets.md).
If the vault is `disabled` or airlock cannot read the key, the service is
not available. Then airlock blocks its hosts and shows a warning. To let
the agent sign in without airlock, turn off the service:

```toml
[network.services]
anthropic = false
```

Then the real tokens are in the sandbox, and you must allow the hosts with
your own rules.

## Middleware

When you need to do more than just allow or deny connections — for example,
injecting authentication headers or inspecting request paths — you can define
middleware. Middleware is separate from rules and matches connections by its
own `target` patterns. It triggers transparent TLS interception for matching
hosts, letting airlock read and change HTTP traffic.

```toml
[network.middleware.my-api-auth]
target = ["api.example.com:443"]
env.TOKEN = "${MY_API_KEY}"
script = '''
req:setHeader("Authorization", "Bearer " .. env.TOKEN)
'''
```

The `target` field uses the same pattern syntax as rule `allow`/`deny` lists.
Middleware only runs for connections that have been allowed (by policy or rules)
— denied connections never reach middleware.

The `env` table maps names to values. airlock resolves `${VAR}` first from
the host environment and then from the [secret vault](../secrets.md), as in
[`[env]`](./env.md#variable-substitution). Inside the Lua script, the values
are in the `env` table, for example `env.TOKEN`. If a variable is not
defined in either source, the sandbox does not start. Use
`${VAR:default}` to give a fallback value.

airlock automatically generates a CA certificate for each sandbox and installs
it in the VM's system trust store. TLS interception is therefore
transparent to processes inside the container — they see valid
certificates.

You can disable middleware without removing it:

```toml
[network.middleware.my-api-auth]
enabled = false
target = ["api.example.com:443"]
script = '...'
```

For a complete guide to the scripting API — including request/response
inspection, body manipulation, and chaining multiple middleware layers — see
[Network scripting](../advanced/network-scripting.md).

## Unix socket forwarding

airlock can forward host Unix sockets into the guest container. A common
use is Docker socket access:

```toml
[network.sockets.docker]
host = "/var/run/docker.sock"
```

When the host and guest paths differ, use `"source:target"` syntax
(host path : guest path):

```toml
[network.sockets.docker]
host = "~/.docker/run/docker.sock:/var/run/docker.sock"
```

The socket appears at the specified guest path. airlock relays connections
back to the host socket transparently. Like other config entries, you can
disable socket forwards with `enabled = false`.

## Port forwarding

Port forwards bridge TCP between the host and the guest in either
direction. You declare each forward under `[network.ports.<group>]`, and
every entry uses the same `"host:guest"` string syntax — the **left
side is always the host port, the right side is always the guest
port**, regardless of which direction the forward runs.

A plain integer shorthand (`[5432]`, `[3000]`) means the same port on
both sides.

### Publish sandbox port to host

Use `guest = [...]` to make a service in the sandbox available on the
host. airlock listens on host `127.0.0.1:<host_port>` and sends each
connection to `127.0.0.1:<guest_port>` in the sandbox.

```toml
[network.ports.web]
guest = ["5000:4000"]  # host `127.0.0.1:5000` → sandbox `localhost:4000`
```

Notes:

- **Loopback only.** The listeners use `127.0.0.1`. Other computers on
  the LAN cannot connect to them.
- **No rules, no policy.** airlock trusts the host. Rules, middleware and
  `deny-always` do not apply to published ports.
- **Port in use at start.** If the host port is already in use, the
  sandbox does not start and shows an error.
- **Same host port two times.** airlock refuses two `guest` entries
  with the same host port.

### Expose host port to sandbox

Use `host = [...]` when a process in the sandbox must use a service on
the host, for example a local PostgreSQL, Redis or a dev backend. In the
sandbox, `localhost:<port>` then connects to the host service. All other
loopback ports stay in the sandbox.

```toml
[network.ports.local-services]
host = [5432, 6379]
```

With this config, the sandbox reaches the host's PostgreSQL and Redis on
`localhost:5432` and `localhost:6379`. Network rules do not apply to
exposed host ports. airlock always allows them, except with the policy
`deny-always`.

Each entry is a port (same port on both sides) or a `"host:guest"`
string:

```toml
[network.ports.dev]
host = [8080, "9000:3000"]  # sandbox `localhost:3000` → host port 9000
```

> [!WARNING]
> An exposed host port gives the sandbox all the access that the service
> on that port gives. For example, an exposed Docker daemon or database
> admin port lets the sandbox control that service, and possibly the
> host. Expose only ports of services that you trust the sandbox with.

### Combined example

You can declare both directions side by side in the same group:

```toml
[network.ports.dev]
host = ["9000:3000"]   # host :9000 ← guest :3000
guest = ["5000:4000"]   # host :5000 → guest :4000
```

Like other config entries, you can disable port forward groups with
`enabled = false`.

To forward ports for a short time without a config change, use
[`airlock network forward`](../usage/running-commands.md#port-forwarding).

