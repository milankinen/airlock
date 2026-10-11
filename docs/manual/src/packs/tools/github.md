# GitHub

The `github` pack installs the [GitHub CLI](https://cli.github.com)
(`gh`) into the sandbox. It also sets up Git access to GitHub over HTTPS
and over SSH.

```toml
[packs]
git = { version = "1" }
github = { version = "1" }
```

```bash
airlock start --monitor -- gh auth login
```

The `github` pack needs Git. Add the [`git`](./git.md) pack before it.

| Arg         | Default | Description                                        |
|-------------|---------|----------------------------------------------------|
| `cli`       | `true`  | Install `gh`, enable the `github` network service, share the `gh` sign-in between sandboxes, and set `gh` as the Git credential helper for `github.com`. |
| `allow-ssh` | `true`  | Install the SSH client, add the GitHub host keys, and allow `github.com:22` and `ssh.github.com:443`. |

## Authentication

### Login in the application

Run `gh auth login` in the sandbox. The sign-in page opens in the browser
of the host.

airlock keeps the real token on the host, encrypted with a key from the
[secret vault](../../secrets.md). `gh` gets only a surrogate token. If the
vault is disabled, airlock denies the GitHub hosts.

The sign-in is shared:

- A sign-in in one sandbox applies to all sandboxes with the `github`
  pack.
- `gh auth logout` in one sandbox signs out all sandboxes. It does not
  revoke the token at GitHub. To revoke it, remove the authorized
  application in your [GitHub settings][apps].

[apps]: https://github.com/settings/applications

### Git over HTTPS

The pack sets `gh` as the Git credential helper for `https://github.com`.
After `gh auth login`, `git clone https://github.com/<owner>/<repo>` and
`git push` use the sign-in. No extra setup is necessary.

### Git over SSH

The pack does not contain an SSH key. The pack adds the GitHub host keys
and allows the SSH hosts. SSH traffic goes through unchanged. airlock does
not inspect it.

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
