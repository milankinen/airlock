# Configuration

You configure airlock through TOML files. The main configuration file is
`airlock.toml` at the project root. Commit it to version control so that
every team member gets the same sandbox setup.

## File hierarchy

airlock loads configuration from these locations. Later files override
earlier ones:

1. `~/.airlock/airlock.toml` — user-level settings (e.g. preferred CPU/memory)
2. `~/.airlock/config.toml` — alternative user-level settings file
3. `~/.airlock.toml` — alternative user-level settings file
4. `airlock.toml` — project config (checked into version control)
5. `airlock.local.toml` — local overrides (gitignored)

> [!WARNING]
> The user-level config files (1 to 3) are deprecated. `airlock start`
> shows a warning when one of them exists. Move their config to a
> [user pack](./packs.md#pack-sources), and add the pack to the
> `packs.defaults` setting.

This layering lets a company ship global defaults and each developer set
personal preferences. Each project defines its own sandbox, with room for
local tweaks that don't affect the team.

airlock also accepts JSON and YAML files (e.g. `airlock.json`, `airlock.yaml`).
For each slot, the first matching extension in the order `.toml`, `.json`,
`.yaml`, `.yml` wins.

## User settings

Personal settings that apply to all projects are in a different file:
`~/.airlock/settings.toml` (or `.json`, `.yaml`, `.yml`). airlock does not
merge this file with the configuration files. These settings are
available:

| Setting                    | Purpose                                         | Reference |
|----------------------------|-------------------------------------------------|-----------|
| `data_dir`                 | Directory for the sandboxes and the image cache | [Where airlock keeps sandbox data](./usage/managing-sandbox.md#where-airlock-keeps-sandbox-data) |
| `vmm`                      | VM backend: `"apple-virt"` (default on macOS), `"cloud-hypervisor"` (default on Linux) or `"libkrun"`. The start stops with an error if the host cannot run the backend | [Virtualization](./technical/virtualization.md) |
| `security.insecure_mounts` | Allow mounts that expose the home directory     | [Mounts](./configuration/mounts.md#mounts-that-expose-the-home-directory) |
| `vault.storage`            | Storage backend of the secret vault             | [Secrets](./secrets.md#choosing-a-storage-backend) |
| `[terminal.file_drop]`     | Files that a drop can copy into the sandbox     | [File attachments](./usage/file-attachments.md#settings) |
| `[monitor]`                | Monitor buffers and key bindings                | [Monitor dashboard](./usage/monitor.md#personal-settings) |
| `approvals.dialogs`        | Where airlock asks for your approval: `"system"` (default), `"monitor"` or `"none"` | [Approval dialogs](./technical/approvals.md#the-approvalsdialogs-setting) |
| `packs.dirs`               | User pack directories. `~` is the home directory. Default `["~/.airlock/packs"]` | [Pack sources](./packs.md#pack-sources) |
| `packs.defaults`           | Packs that the setup wizard selects at the start, for example `["claude", "~my-tools"]` | [Pack sources](./packs.md#pack-sources) |

For example:

```toml
# ~/.airlock/settings.toml
[packs]
dirs = ["~/.airlock/packs", "~/dotfiles/airlock-packs"]
defaults = ["claude", "~my-tools"]
```

Each `packs.dirs` entry must be an absolute path after the `~`
expansion. airlock shows a warning for a `packs.dirs` directory that
does not exist. The default `~/.airlock/packs` is optional, and airlock
shows no warning when it does not exist.

## Minimal example

A project that uses Debian with a Rust toolchain:

```toml
[packs]
debian = { version = "1" }
rust = { version = "1" }

[vm]
cpus = 4
memory = "4 GB"
```

This is enough to get a working sandbox. The `rust` [pack](./packs.md)
installs Rust and adds network rules for `crates.io` and related hosts, so
`cargo build` works with no extra rules.

## Merging behaviour

When multiple configuration files are present, airlock merges them with
these rules:

- Object fields merge recursively (e.g. `[vm]` settings from different
  files combine, they do not replace each other)
- Arrays concatenate (e.g. `allow` lists of the same rule from different levels stack)
- Later files override scalar values
- A `null` value never overwrites an existing value

This means you can set `vm.cpus = 2` in your user config and only override
`vm.image` in the project config — both settings apply.

## Overriding with `enabled`

Every named configuration entry — network rules, mounts, disk caches, and
socket forwards, daemons and [MCP servers](./configuration/mcp.md) — has
an `enabled` flag that defaults to `true`. Combined with the hierarchical config loading, this gives individuals full control over
shared configurations.

For example, a pack in the project `airlock.toml` can define a mount and
a network rule. A developer can disable either one in their
`airlock.local.toml` without modifying the shared config:

```toml
# airlock.local.toml — personal overrides, not committed

[mounts.ssh-config]
enabled = false

[network.rules.debian-packages]
enabled = false
```

This works at every level. A company-wide global config can define baseline
rules, and a project config can add its own. Any developer can selectively
disable what doesn't apply to them, without editing files that belong to
someone else.
