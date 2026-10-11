# File attachments

When you drop a file into a terminal, the terminal sends the host path of
the file. The sandbox cannot read most host paths. With file drops on,
airlock copies the file into the sandbox and gives the agent the path of the
copy. Agents that read image paths, such as Claude Code, then attach a
dropped image as usual.

File drops are off by default. You turn them on with an allowlist of the
host files that airlock can copy.

## Turn on file drops

Add an allowlist to `~/.airlock/settings.toml` on the host:

```toml
[terminal.file_drop]
allow = ["~/Downloads/*", "~/Pictures/Screenshots/**"]
```

Each entry is an absolute glob pattern. `~` at the start is your home
directory. `*` matches one path component and `**` matches all levels below
a directory. A pattern without glob characters matches one file. To use a
glob character, such as `[` or `(`, as text, put `\` before it.

Restart the sandbox to apply a change. The project configuration cannot
change these settings.

## How it works

File drops work in `airlock start`, in `airlock start --monitor` and in
`airlock exec` sessions with a terminal. The terminal must send the path as a
bracketed paste, which marks the start and the end of pasted text.

A paste of a file path has the same result as a drop. This includes files
that you copy in a file manager. A file manager pastes one path on each
line. Text with other words in it goes to the sandbox unchanged.

airlock does these steps for each path:

1. If a symlink is in the path, airlock uses the target of the symlink.
2. If a mount shows the file to the sandbox, airlock uses its sandbox path
   and makes no copy.
3. If the file matches the allowlist, airlock copies it to a read-only
   directory in the sandbox (`/airlock/imports`).

If airlock refuses one file of a paste, the paste goes to the sandbox
unchanged. The sandbox log (`airlock.log` in the sandbox directory) gives the
reason.

The copies stay until the sandbox stops. A resumed conversation in a new run
cannot read them.

> **Warning:** airlock cannot tell a paste from a drop. When you paste a host
> path that matches the allowlist, the sandbox gets a copy of that file. The
> sandbox can put text on your clipboard, so check a path before you paste
> it. Keep the allowlist small.

## Refused files

airlock does not copy these files:

- Files that do not match the allowlist
- Files in hidden paths, for example `~/.ssh/id_ed25519` or `.env`, unless
  you set `allow_hidden = true`. A hidden file in a mount keeps its sandbox
  path.
- Masked files and the data of airlock
- Directories, devices and other files that are not regular files
- Relative paths and `file://` URLs

airlock turns file drops off when a writable mount contains the sandbox
directory. The sandbox can change that directory, so the copies are not
safe there.

## Settings

All settings are in the `[terminal.file_drop]` table:

| Setting          | Default     | Purpose                                         |
|------------------|-------------|-------------------------------------------------|
| `allow`          | `[]`        | Glob patterns of the files to copy. Empty turns file drops off. |
| `allow_hidden`   | `false`     | Also copy files in hidden paths.                |
| `max_file_size`  | `"32 MiB"`  | Largest file to copy.                           |
| `max_total_size` | `"256 MiB"` | Total size of the copies in one sandbox run.    |
| `max_files`      | `256`       | Number of copies in one sandbox run.            |

All sessions of a sandbox run share the limits. Files in a mount do not count.
One paste can have up to 16 paths and up to 64 KiB of text.

## Terminals

Some terminals send a dropped file as typed text, not as a bracketed paste.
airlock does not change typed text. In such a terminal, copy the file in a
file manager and paste it.

On WSL, some Windows apps send Windows paths, for example
`'C:\Users\me\shot.png'`. airlock does not change Windows paths. Use a
terminal that sends WSL paths, such as `/mnt/c/Users/me/shot.png`.

An image on the clipboard, for example a screenshot, is not a file. Save it
to a file first, then drop the file.
