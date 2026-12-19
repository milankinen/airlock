# File imports

The host sandbox process handles [file attachments](../usage/file-attachments.md)
for all interactive sessions in a VM. Each session has its own input
decoder. They share one import directory and one set of copy limits.

## Detecting a paste

When the host allowlist is nonempty and the import store is available,
airlock wraps the stdin stream of each process with a pseudo-terminal
(PTY). The filter runs between the CLI client and the VM supervisor.
Piped input bypasses it.

The filter looks for the bracketed paste markers `ESC [ 200 ~` and
`ESC [ 201 ~`. It forwards the opening marker immediately and buffers up
to 64 KiB of paste text. A larger paste passes through unchanged. In the
monitor, airlock adds the markers only when the guest has enabled
bracketed paste. A terminal that sends a drop as ordinary keystrokes
gives the filter no way to identify it.

Terminal replies can contain text supplied by the guest. The decoder
ignores paste markers inside OSC, DCS, APC, PM and SOS control strings.
An idle timeout lets it recover from ambiguous input. For example,
Alt+] can send the same bytes as the start of an OSC reply.

| Partial input | Idle timeout | What happens on timeout |
| --- | --- | --- |
| Start of a paste marker | 50 ms | Stop matching the partial marker. |
| Unfinished paste | 2 s | Forward buffered text and skip import detection until the closing marker. |
| Control string | 5 s | Resume paste detection. |

These timeouts apply between reads. Ordinary keystrokes pass through
immediately. A reply split by a pause longer than the control-string
timeout can still be mistaken for a paste.

## Resolving paths

A paste can contain up to 16 shell-quoted absolute paths or one literal
absolute path per line. The parser accepts CR, LF and CRLF line endings.
It performs no variable or command expansion. If shell parsing would
change an existing literal path, airlock leaves the paste unchanged.
Relative paths, `file://` URLs and paths containing `..` are ineligible.

For each path, airlock performs these checks before publishing any copies.

1. Resolve symlinks, then open the resolved path one component at a
   time without following further symlinks. Check the path and the
   device and inode IDs of the opened components against masks and
   airlock's own data directories. Only regular files qualify.
2. Look for an existing [mount](./mounts.md) that exposes the file.
   Reject masked targets. A cache or nested mount can hide a candidate
   path. If a visible mapping exists, use its guest path after checking
   for control characters. This also works for hidden files.
3. For files that need copying, match the resolved host path against
   the host allowlist. Reject hidden components unless `allow_hidden`
   is enabled. Check the per-file limit, then reserve space and file
   count for the entire batch.

Allowlist patterns are absolute globs. A leading `~/` refers to the host
home directory. airlock resolves symlinks in the literal prefix of each
pattern at startup. Use a backslash to escape glob characters. For
example, the TOML literal string `'~/Pictures/shot\[1\].png'` matches
the file named `shot[1].png`.

## Publishing and removing copies

At startup, airlock mounts `<sandbox>/imports/files/` read-only at
`/airlock/imports`. A writable directory mount containing the store
would let the guest interfere with host writes, so airlock disables
imports in that case. Conflicting guest mount or overlay paths can
also disable imports.

For each batch, airlock copies the file contents into a new staging
directory outside the share. The copies have independent inodes, so
later writes to the original files do not change what the guest sees.
airlock checks the byte count, size and modification time after copying.
It sets files to mode `0444` and the batch directory to `0755`.

A single rename publishes the completed batch under
`/airlock/imports/<batch-id>/`. Each filename starts with its position
in the paste, followed by a sanitized name. If copying fails, airlock
discards the staging directory, releases the reservation and forwards
the original paste unchanged.

Closing a terminal leaves the copies available to other sessions.
After the VM stops, airlock removes the import store. If a crash or
cleanup failure leaves files behind, airlock removes them the next
time it initializes the store. Starting with file drops disabled skips
that cleanup.
