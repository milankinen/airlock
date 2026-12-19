# Flatten `airlock sandboxes` into top-level commands

## Problem

The CLI had two command sets for the same work: `airlock info`, `config`
and `rm` for the current project, and `airlock sandboxes info|config|remove|list`
for a sandbox by id. Users had to know which form to use.

## Change

- `info [ID]`, `config [ID]`, `rm [IDS...]` and `stop [ID]` take an
  optional sandbox id. Without it, they use the sandbox of the current
  project, as before.
- `ls` (alias `list`) is a new top-level command. `rm` is now the primary
  name, `remove` its alias.
- `stop <id>` is new. `--follow-git-worktree` conflicts with an id, because
  it only changes the lookup from the current directory.
- `sandboxes` / `sandbox` are hidden. Each subcommand prints
  "`airlock sandboxes` is deprecated, use `airlock <cmd>` instead" to stderr
  and then runs the new command with the same argument struct. Thus the old
  flags and completions stay the same, and `sandboxes config` now also
  works without an id.

## Implementation notes

- The list moved from `cmd_sandbox.rs` to the new `cmd_ls.rs`.
- The remove-by-id path moved into `cmd_rm.rs`. It keeps the old behavior:
  one confirmation per id, exit 1 if any id fails, one image GC sweep at the
  end if a sandbox was removed. Without ids, the old project lookup runs.
- `cmd_info::run` and `cmd_config::run` are gone. `main` reads the id from
  the args.
- The deprecation warning uses the normal status output, so `--quiet`
  hides it.
