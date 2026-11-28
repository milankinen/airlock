# Re-create sandboxes of older versions instead of importing them

Older airlock versions kept the sandbox in `<project>/.airlock/sandbox`.
airlock imported it into the data dir. The import code was large. The
guest can write that dir, so the code parsed files that it must not
trust. The code had a high maintenance cost for a path that few users
need.

## Change

- `airlock start` no longer imports `.airlock/sandbox`. If the project has
  no registered sandbox and `.airlock/sandbox` exists, it prints an error
  that the old sandbox is not supported. It asks `Re-create` (default) or
  `Abort`.
- `--yes` re-creates without a question. Without a terminal and without
  `--yes`, start exits with 1 and a hint.
- Re-create removes all of `.airlock/`, also the local project config and
  unknown files. The start goes on as for a new sandbox.
- A local project config in `.airlock/` no longer moves into a new
  sandbox, and no command reads it. Only older versions put it there.
  `airlock config` and `airlock info` of a project without a sandbox use
  no local config, as `airlock start` does. The setup wizard writes a
  local config only into the sandbox directory.
- Only a directory at `.airlock/sandbox` is an old sandbox. A file or a
  symlink there, which the guest can make, does not start the re-create.
- A registered sandbox wins. A stale `.airlock/sandbox` next to it stays
  untouched and ignored.
- Sandboxes that an earlier version imported keep working. airlock still
  reads their `image.imported` marker.

## Pinned images from the cache

The bats helper `make_box` used the import to get a registered sandbox
without a VM boot. Now a start with a pinned digest (`name@sha256:…`)
takes the image from the cache when the cache has all of it, also for a
new sandbox. Before, a new sandbox always resolved the reference first.
`make_box` writes a fake cached image with one empty layer, and starts
with a mount whose source is missing. The start makes the disk and then
stops at the mount check before the VM boots, so the sandbox stays. A
missing `[env]` variable does not work: the start checks `[env]` before
the image step.
