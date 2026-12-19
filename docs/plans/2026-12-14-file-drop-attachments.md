# File drops and pastes into sandbox terminals

Issue: https://github.com/milankinen/airlock/issues/16

## Context

A file dropped into a sandbox terminal, or a copied file pasted there, gives
the agent a host path that the sandbox cannot read. A prototype and the issue
discussion settled the design:

- **Opt-in with a glob allowlist.** The feature is on only when `allow` is
  not empty. No file type filter.
- **Copies, never hard links.**
- **Storage inside the sandbox dir** (`<data_dir>/boxes/<id>`), which the
  guest cannot write. The VM stays the security boundary.
- **Hidden paths are a setting** (`allow_hidden`, default false), because a
  copy of a dev dotfile is a legitimate use. The settings are under
  `[terminal]`, not `[security]`.

## Commits

1. **Detect bracketed paste mode split across monitor output chunks.** The
   monitor adds paste markers only after it sees the guest enable bracketed
   paste. The scan must also find a sequence that is split between two
   output chunks, because full-screen programs send it one time only.
2. **Import dropped and pasted files into sandbox terminals.** The feature,
   unit and flow tests, manual, dev log.
3. **Test file drops through raw, monitor and exec terminals.** VM-level
   PTY tests.

## Settings

In `~/.airlock/settings.toml`. The project config cannot change them.

```toml
[terminal.file_drop]
allow = ["~/Downloads/*", "~/Pictures/**"]   # default [] = feature off
allow_hidden = false
max_file_size = "32 MiB"
max_total_size = "256 MiB"
max_files = 256
```

- Patterns are absolute `wax` globs. `~` at the start expands to the home
  directory, which is escaped so that its characters stay literal.
- A pattern that is relative or not a valid glob fails `airlock start`. A
  storage conflict only turns the feature off with a log line.
- The allowlist gates copies only. A file that a mount already shows keeps
  its guest path.

## Terminal input

The sandbox process runs each terminal session (`airlock start`, the monitor
and `airlock exec`) as an exec request on its CLI socket. The filter wraps
the stdin of each request that has a PTY. Input without a PTY is never
changed.

- Bracketed paste decoder: markers and all other bytes pass through at
  once, so Esc has no delay. Only the paste text waits for its end marker,
  up to 64 KiB. A larger paste passes through unchanged.
- An idle timeout (2 s in a paste, 50 ms for other partial state) ends an
  unfinished paste. The timeout keeps the source read pending, because a
  cancel can lose input that the source already consumed.
- The decoder tracks OSC, DCS, APC, PM and SOS strings and ignores paste
  markers in them. Terminal replies can contain text from the sandbox, and
  such text must not start an import.
- A paste is a path list when it is 1 to 16 shell-quoted absolute paths (a
  drop) or one literal absolute path on each line (a file manager copy, with
  CR, LF or CRLF). Any other paste passes through unchanged.
- If one file of a paste is refused, the whole paste passes through
  unchanged and the reason goes to the sandbox log.

## Path checks

Each dropped path resolves its symlinks first, so macOS paths such as `/tmp`
and `/var/folders` work. Then a walk from `/` opens each component without a
symlink follow, so a swap after the resolve only makes the open fail. The
walk is a `VerifiedPath` method and returns the file identity of each
component. The allowlist resolves the literal prefix of each glob the same
way.

Order of the checks for each path:

1. Blocked host paths: the data dir, the sandbox dir, `~/.airlock` and the
   paths of enabled masks. The check uses the path and the file identity,
   which also catches other names for the same directory.
2. Regular file only. A FIFO does not block the open.
3. Mount mapping: a file that a mount shows gets its guest path in that
   mount and no copy. A mapped path under a mask is refused. A mapped path
   under a cache overlay or a nested mount needs a copy instead.
4. For copies: the allowlist, the hidden-path rule and the file size limit.

## Store

- `<sandbox>/imports/files/` is the share. The guest sees it read-only at
  `/airlock/imports`. It is a normal dir mount that `vm::start` adds before
  it prepares the shares, so no guest-side change is necessary.
- Only the hosted boot turns file drops on. Pack install boots do not.
- The store belongs to the VM of the sandbox process. All terminal sessions
  of one sandbox run share it and its limits.
- A batch is copied to a staging dir outside the share and published with a
  rename to `files/<id>/<n>-<name>`. Names keep only safe characters and the
  extension.
- The store lock covers the checks, the reservation of the limits and the
  rename, but not the copy. A failed copy releases the reservation. A source
  that changes during the copy fails the batch.
- The store is reset at each start, under the sandbox lock, and removed
  after the VM stops. A copy that ends after the stop publishes nothing.
- The store check turns file drops off when a writable dir mount contains
  the store (possible with `security.insecure_mounts`), or when a mount, a
  mask or a cache conflicts with `/airlock/imports`.

## Tests

- Inline unit tests: the decoder and the path parser, the input filter
  (split pastes, Esc without delay, idle timeout, no PTY), the allowlist.
- Flow tests in `attachments/tests/`: copies and limits, mount mapping,
  refusals, the store.
- `tests/vm/attachments.bats` with a PTY driver: a two-file paste and a
  paste outside the allowlist through the raw terminal, the monitor and
  `airlock exec`. The drop dir is not under a hidden path.

## Docs

- Manual: `usage/file-attachments.md`, the settings table row in
  `configuration.md`, the share in `technical/mounts.md` and the store in
  `technical/project-layout.md`.
- Dev log: `docs/log/2026-12-14-file-drop-attachments.md`.

## Out of scope

- Terminals that send drops as typed text without paste markers (for
  example the VS Code terminal). The manual documents the limitation.
- Windows paths on WSL.
- Clipboard images. They need the clipboard bridge and are a separate
  change.

## Verification

`mise run lint`, `mise run test`, and `mise run build:release` with
`mise x -- bats tests/vm/attachments.bats`. Manual check with
`mise airlock -- start -- claude` and an allowlist in a test
`settings.toml`: a drop, a single paste, a two-file paste, and a paste
outside the allowlist that arrives unchanged with the reason in the log.
