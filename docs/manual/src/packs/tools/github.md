# GitHub

The `github` pack installs the [GitHub CLI](https://cli.github.com)
(`gh`) into the sandbox. It also sets up Git access to GitHub over HTTPS
and over SSH.

```toml
[packs]
github = { version = "1" }
```

```bash
airlock start --monitor -- gh auth login
```

| Arg         | Default | Description                                        |
|-------------|---------|----------------------------------------------------|
| `cli`       | `true`  | Install `gh` and Git, enable the `github` network service, share the `gh` sign-in between sandboxes, and set `gh` as the Git credential helper for `github.com`. |
| `allow-ssh` | `true`  | Install the SSH client, add the GitHub host keys, and allow `github.com:22` and `ssh.github.com:443`. |

## Authentication

### Login in the application

Run `gh auth login` in the sandbox. `gh` prints a one-time code. The
sign-in page opens in the browser of the host. Type the code there.

airlock keeps the real token on the host, encrypted with a key from the
[secret vault](../../secrets.md). `gh` gets only a surrogate token. If the
vault is disabled, airlock denies the GitHub hosts. It also denies SSH to
`github.com:22`, even with `allow-ssh`.

The sign-in is shared:

- A sign-in in one sandbox applies to all sandboxes with the `github`
  pack.
- `gh auth logout` in one sandbox removes the surrogate from the shared
  config. All sandboxes with the pack are then signed out.

`gh auth logout` does not revoke anything at GitHub. GitHub has no revoke
route for these clients. airlock keeps the grant on the host until a new
sign-in of the same GitHub account, client and scopes replaces it. airlock
has no command to remove the grant. To revoke it, remove the application
in your [GitHub settings][apps] (Applications, Authorized OAuth Apps).

[apps]: https://github.com/settings/applications

### Git over HTTPS

The pack sets `gh` as the Git credential helper for `https://github.com`.
After `gh auth login`, `git clone https://github.com/<owner>/<repo>` and
`git push` use the sign-in. No extra setup is necessary.

### Git over SSH

The pack does not contain an SSH key. The pack adds the GitHub host keys
and allows the SSH hosts. `ssh.github.com:443` is for SSH only. airlock
relays SSH traffic without inspection.

To use your keys, forward the SSH agent socket of the host into the
sandbox. The private keys stay on the host. Use the value of
`SSH_AUTH_SOCK` on the host as the host path. This example uses a Linux
path:

```toml
[network.sockets.ssh-agent]
host = "/run/user/1000/keyring/ssh:/run/ssh-agent.sock"

[env]
SSH_AUTH_SOCK = "/run/ssh-agent.sock"
```

Then `git clone git@github.com:<owner>/<repo>` works. Set `allow-ssh` to
`false` to block SSH.
