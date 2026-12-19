# Claude Code

The `claude` pack installs
[Claude Code](https://code.claude.com/docs/en/overview) into the sandbox.

```toml
[packs]
claude = { version = "2" }
```

```bash
airlock start --monitor -- claude --dangerously-skip-permissions
```

| Arg   | Default | Description                                               |
|-------|---------|-----------------------------------------------------------|
| `acp` | `false` | Install the ACP adapter as the `claude-agent-acp` command. See [editor integration](../../tips/editor-acp.md). |

## Authentication

### Login in the application

Start `claude` in the sandbox and sign in with `/login`. The sign-in page
opens in the browser of the host.

airlock keeps the real tokens on the host, encrypted with a key from the
[secret vault](../../secrets.md). Claude Code gets only surrogate tokens.

The sandboxes share the sign-in:

- A sign-in in one sandbox applies to all sandboxes with the `claude`
  pack and the same [pack share](../../packs.md#pack-shares).
- A logout in one sandbox signs out all sandboxes with the same pack
  share.
- To use a different account in a project, set a different pack share.

### Token or API key

Set `CLAUDE_CODE_OAUTH_TOKEN` (from `claude setup-token`) or
`ANTHROPIC_API_KEY` on the host, or store it in the
[secret vault](../../secrets.md):

```bash
airlock secrets add CLAUDE_CODE_OAUTH_TOKEN
```

Claude Code then uses it automatically. The real value stays on the host.
Claude Code gets only a surrogate.

## Airlock tools

Since version 2, the pack configures Claude Code to use the `airlock` MCP
server for advanced interactive sandbox control. See
[Temporary network grants](../../technical/networking.md#temporary-network-grants).

## Clipboard

The `claude` command sets `WAYLAND_DISPLAY` only when the
[clipboard](../../configuration/clipboard.md) `copy` permission is on.
Claude Code needs this variable to copy to your clipboard. You do not
need to set it in `[env]`.

## Updates

The pack turns off the background updates of Claude Code. A new sandbox
gets the newest version. You can also run `claude update`. The `claude`
command always runs the newest installed version.
