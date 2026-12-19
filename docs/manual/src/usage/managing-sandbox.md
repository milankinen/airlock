# Managing sandboxes

## View current sandbox

The `airlock info` command shows the sandbox and the configuration
of the current project. With an id, it shows that sandbox (see
`airlock ls`).

```bash
airlock info
airlock info k3x7q2ma   # Details of one sandbox, by id
airlock info --json     # Sandbox details as JSON, for scripts
```

The output includes the image name, CPU and memory allocation, disk usage,
the packs and their install status, configured mounts, network rules, the
sign-ins of the network services, and whether the sandbox is currently
running. Use it to see your configuration without opening the TOML
file.

Example output:

```
Path:     /Users/me/my-project
ID:       k3x7q2ma
Status:   running
Image:    debian:stable-slim
CPUs:     4
Memory:   2.0 GB
Last run: 2 minutes ago

Sandbox:  /Users/me/Library/Application Support/airlock/boxes/k3x7q2ma
Disk:     1.2 GB / 10.0 GB

Packs:
  debian 1 — config only
  claude 1 — installed
  rust 1 (toolchain = nightly) — installed

Mounts:
  claude-dir: /Users/me/Library/Application Support/airlock/share/all/packs/claude/claude → ~/.claude

Network policy: deny-by-default
Network rules:
  claude-code: allow 2 deny 0
  debian-packages: allow 7 deny 0
  rust-lang: allow 2 deny 0
  rust-packages: allow 3 deny 0
Services:
  (sign-ins are the user's: all sandboxes share them)
  anthropic:
    me@example.com (5 scopes), saved 2 days ago
```

The pack status is one of these:

| Status                           | Meaning                                         |
|----------------------------------|-------------------------------------------------|
| `installed`                      | The pack is on the sandbox disk                 |
| `pending`                        | The next `airlock start` installs the pack      |
| `install failed`                 | The last install failed. The next start tries again |
| `install not confirmed`          | The last install did not complete correctly. The next start tries again |
| `config only`                    | The pack installs nothing, it adds only config  |
| `installed, removed from config` | The pack is still on the disk, but not in the config |
| `kept, removed from config`      | You selected "Continue with current sandbox" after you removed the pack |

## Listing sandboxes

The `airlock ls` command shows the sandboxes in the airlock data
directory (see [Where airlock keeps sandbox data](#where-airlock-keeps-sandbox-data)):

```bash
airlock ls
```

The list shows the id, the status, the last run, the disk use and the
project directory of each sandbox. If the project directory no longer
exists, the list shows `(missing)` next to it.

The list does not show sandboxes in a project directory. `airlock info`
shows them when you run it in their project. If the project directory of
a sandbox is gone, `airlock info <id>` shows only the sandbox.

Do not use the old `airlock sandboxes` command. It still works but
prints a deprecation warning. Use `airlock ls`, `airlock info`,
`airlock config` and `airlock rm` instead.

## Export the config

In case you want to view or export the sandbox config, use `airlock config`:

```bash
airlock config                        # Show current sandbox config
airlock config k3x7q2ma               # Show config of a sandbox, by id
airlock config > stored.toml          # Export current sandbox config to file
airlock config --resolved             # Show fully resolved sandbox config
airlock config --format json          # Show config in JSON format
```

## Stopping sandbox

A sandbox stops by itself when its last command, shell or ACP session
ends. To stop it right away, use `airlock stop`. To stop any sandbox by its
id, use `airlock stop <id>`. This is useful, for
example, when an editor is connected and you want to apply config
changes: run `airlock stop` and then `airlock start`. The editor
usually reconnects its session.

```bash
airlock stop
airlock stop k3x7q2ma   # Stop a sandbox by id (see `airlock ls`)
```

## Removing sandbox

The `airlock rm` command removes the sandbox of the current project.
This removes the disk image, the CA certificate, the install records,
the local project config and the other runtime state:

```bash
airlock rm
```

With one or more ids, `airlock rm` removes those sandboxes from the data
directory (see `airlock ls`). Use it for the sandbox of a project
directory that no longer exists:

```bash
airlock rm k3x7q2ma
airlock rm k3x7q2ma x5bq7d2c   # Remove more than one
```

The command asks you to confirm before it removes each sandbox. To skip the
confirmation prompt (for example in scripts), pass `--force`. airlock
does not remove a sandbox that is running or booting, so stop it first.

After removal, `airlock start` makes a new sandbox: a new disk, a new CA
certificate, and a new image pull if necessary. Removal does not change
the project configuration files (`airlock.toml`, `airlock.local.toml`).
If the project has no other config, `airlock start` opens the setup
wizard again.

## Where airlock keeps sandbox data

airlock stores the sandbox data in the application data directory:

- macOS: `~/Library/Application Support/airlock`
- Linux: `$XDG_DATA_HOME/airlock` or `~/.local/share/airlock`

To use a different directory, set `data_dir` in `~/.airlock/settings.toml`:

```toml
data_dir = "~/airlock-data"
```

On Linux, the path of the data directory must be 70 bytes or shorter.
The VM uses Unix sockets in the data directory, and the length of a
socket path has a limit. If the path is longer, `airlock start` stops
with an error.

The data directory also holds the image cache.

Older airlock versions kept the image cache in `~/.cache/airlock`. If the
data directory does not exist, airlock moves this cache to the data
directory when it starts. If the data directory is on a different file
system, airlock shows a warning and uses `~/.cache/airlock` as the data
directory.

## Sandboxes of older versions

Older versions of airlock kept the sandbox in the project directory, in
`.airlock/sandbox`. airlock does not support this anymore. When
`airlock start` finds old sandbox data, it asks to delete it and makes a
new sandbox. The data of the old sandbox disk is lost. With `--yes`,
airlock deletes the old data without a question.
