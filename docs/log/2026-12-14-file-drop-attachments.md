# File drops and pastes in sandbox terminals

Issue: https://github.com/milankinen/airlock/issues/16
Plan: `docs/plans/2026-12-14-file-drop-attachments.md`

## Problem

A file that the user drops into a sandbox terminal arrives as its host
path, which the sandbox usually cannot read. The design came out of a
prototype on v2026.9.x and the discussion in the issue: opt-in through a
glob allowlist, copies (never hard links), and storage that the guest cannot
reach, so the VM stays the security boundary.

## Terminal input

The sandbox process runs each terminal session (`airlock start`, the
monitor and `airlock exec`) as an exec request on its CLI socket. A filter
wraps the stdin of each request that has a PTY. It finds bracketed pastes. Marker
bytes and all other input pass through at once, so Esc has no delay. Only
the text of a paste waits for its end marker (64 KiB at most). An idle
timeout ends an unfinished paste. The timeout keeps the source read
pending, because a cancel can lose input that the source already consumed.

The terminal answers some queries on stdin, and some terminals echo text
from the sandbox in the answer (for example a window title report). The
decoder tracks OSC, DCS, APC, PM and SOS strings and ignores paste markers
in them. Without this, the sandbox could start an import by itself.

A paste is a path list when it is 1 to 16 shell-quoted absolute paths (a
drop) or one literal absolute path on each line (a copy in a file manager).
Terminals send the line breaks of a paste as CR, so CR, LF and CRLF all
count. Any other paste passes through unchanged.

## Path checks

Each path resolves its symlinks first (`VerifiedPath::new_follow`). Then a
walk from `/` opens each component with `O_NOFOLLOW`, so a swap of a
component after the resolve only makes the open fail. The walk is a
`VerifiedPath` method and returns the file identity of each component for
the mask checks. This replaces the rule of the prototype
that refused any symlink, which broke macOS (`/tmp` and `/var/folders` are
symlinks). The allowlist, masks and mount mapping all use the resolved path,
and each glob resolves its literal prefix the same way.

Order of the checks: masked and airlock paths (data dir, sandbox dir,
`~/.airlock`, enabled masks) by path and by file identity, which also
catches other letter case on macOS. Then the regular
file check. A file that a mount shows gets its guest path in the most
specific mount, unless a cache overlay or a mask covers that path. Only
copies need the allowlist, the hidden-path rule (`allow_hidden`) and the
size limit.

The allowlist uses `wax`. `~` expands to the home directory, which is
escaped first so that its characters are literal. A pattern that is not
absolute or not valid stops `airlock start`.

## Store

The copies are in `<sandbox>/imports/`, which the guest sees read-only at
`/airlock/imports`. The share is a normal dir mount, so each VM backend
shares it and the guest mounts it like the others. The store belongs to the
VM of the sandbox process, so all terminal sessions of one sandbox run
share it and its limits. The store is reset at each start, under the sandbox lock,
and removed at shutdown. A copy goes to a staging dir first, and a rename
publishes the batch. The store lock covers the checks, the reservation of
the limits and the rename, but not the copy. A failed copy releases the
reservation. A copy that ends after shutdown publishes nothing.

The host writes copies while the guest runs. If a writable mount contains
the store, the guest could replace dirs with symlinks and redirect these
writes. The store check refuses this case and turns file drops off with a
log line. This covers `insecure_mounts` setups. Pack install boots never
turn file drops on.

## Terminal findings

From tests on WSL and Linux Mint with debug logs of the raw input:

* Drops arrive shell-quoted, file manager pastes as unquoted paths. Two
  copied files arrive with a CR between them.
* The VS Code terminal sends drops without paste markers, even when the
  guest enabled them. Its source confirms this (`sendPath` without bracketed
  paste). A heuristic for unbracketed input works only in raw mode, so the
  manual documents the limitation instead. A paste of a copied file works.
* On WSL, Windows apps such as VS Code send Windows paths. A `wslpath`
  conversion was tried and removed, because airlock has no other
  WSL-specific code.
* Clipboard images are not files. They need the clipboard bridge and are a
  separate change.

## Tests

Unit tests cover the decoder, the path parser and the allowlist. Flow tests
cover copies, limits, mount mapping, refusals and the store. VM tests drop
files through the raw terminal, the monitor and `airlock exec`.
