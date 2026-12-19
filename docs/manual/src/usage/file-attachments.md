# File attachments

When you drop a file into a terminal, the terminal sends the file's
path on the host. The sandbox cannot read most host paths.

With file drops enabled, airlock copies allowed files into the sandbox
and replaces the host path with the path of the read-only copy. If the
file is already available through a mount, airlock uses its sandbox
path without making a copy. Pasting a file path works the same way.

## Turn on file drops

File drops are off by default. To enable them, add this to
`~/.airlock/settings.toml` on your host and restart the sandbox.

```toml
[terminal.file_drop]
allow = ["~/Downloads/*", "~/Pictures/Screenshots/**"]
```

Adjust the list to match the folders you use. End a folder path with
`/*` to allow files directly inside it or `/**` to include subfolders.
You can also list individual files by their full paths.

> [!CAUTION]
> Pasting a path can share a file just like dropping it.
> The sandbox may be able to change your clipboard. Check what you're
> pasting and keep the list of allowed files small.

## Share a file

In `airlock start`, the monitor's Sandbox tab, or an interactive
`airlock exec` session, drop a file into the terminal. You can also
copy one or more files in your file manager and paste them together.

All sessions in the same sandbox can read the copies. If you edit the
original, drop it again to share the changes. When the sandbox stops,
the copies are removed. Drop the files again if you resume a conversation
in a new sandbox run.

## If the host path stays unchanged

- Try copying and pasting the full path by itself. Some terminals handle
  dragging a file differently from pasting its path.
- Save clipboard images to a file first. On WSL, use a path such as
  `/mnt/c/Users/me/shot.png`.
- Check that each file is allowed. If airlock refuses one file, it leaves
  the whole paste unchanged. Check `airlock.log` in the sandbox directory
  for the reason.

## Settings

These settings belong in `[terminal.file_drop]` on the host. A project
cannot change them. Restart the sandbox after editing them.

| Setting | Default | What it controls |
| --- | --- | --- |
| `allow` | `[]` | Host files airlock can copy. An empty list turns off file drops. |
| `allow_hidden` | `false` | Allow matching files whose names or parent folders start with a dot. |
| `max_file_size` | `"32 MiB"` | Largest file airlock can copy. |
| `max_total_size` | `"256 MiB"` | Total size of copies per sandbox run. |
| `max_files` | `256` | Number of copies per sandbox run. |

You can paste up to 16 paths at once. Files already available through a
mount don't count toward the copy limits.

See [How file imports work](../technical/file-imports.md) for path
matching, terminal support, and storage details.
