# GitHub Copilot CLI

The `copilot` pack installs the
[GitHub Copilot CLI](https://docs.github.com/en/copilot/concepts/agents/about-copilot-cli)
into the sandbox. The ACP support is built in (`copilot --acp`). See [editor integration](../../tips/editor-acp.md).

```toml
[packs]
copilot = { version = "1" }
```

```bash
airlock start --monitor -- copilot
```

The pack has no args.

## Authentication

### Login in the application

Run `/login` in the application, and choose the device code flow. You can
also run `copilot login --device-code` in the sandbox. The sign-in page
opens in the browser of the host. The web flow with a loopback callback
does not work in the sandbox.

airlock keeps the real token on the host, encrypted with a key from the
[secret vault](../../secrets.md). Copilot gets only a surrogate token.

The sign-in is shared:

- A sign-in in one sandbox applies to all sandboxes with the `copilot`
  pack.
- A logout in one sandbox signs out all sandboxes. It does not revoke
  the token at GitHub. To revoke it, remove the authorized application
  in your [GitHub settings](https://github.com/settings/applications).

### GitHub token

Create a [fine-grained personal access token][new-pat] with the
**Account > Copilot Requests** permission. Store it in the airlock
[secret vault](../../secrets.md):

[new-pat]: https://github.com/settings/personal-access-tokens/new

```bash
airlock secrets add COPILOT_GITHUB_TOKEN
```

airlock reads the token from the host environment first and then from the
vault. The token is optional. If neither has the token, the sandbox starts
without `COPILOT_GITHUB_TOKEN`.

If the token is set, the sandbox sees only a
[masked](../../configuration/env.md#masking) surrogate, so you do not need
`/login`. airlock puts the real token into the requests. For the supported
token types, see the [Copilot CLI authentication docs][copilot-auth].

[copilot-auth]: https://docs.github.com/en/copilot/how-tos/copilot-cli/set-up-copilot-cli/authenticate-copilot-cli#authenticating-with-environment-variables
