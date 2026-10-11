# Mounts

## How VirtioFS shares work

Each mount becomes a [VirtioFS](https://virtio-fs.gitlab.io/) share
(one virtio device per share). Guest init mounts each share under
`/mnt/<tag>`, and the supervisor then bind-mounts from `/mnt/<tag>`
into the container rootfs after the overlayfs is composed.

The full set of shares present at boot:

| Tag               | Host path                          | Mode |
|-------------------|------------------------------------|------|
| `layers`          | `<data>/oci/layers/`               | ro   |
| `project`         | project CWD                        | rw   |
| `dir_0`, `dir_1`… | each `[mounts.*]` directory mount  | configurable |
| `files/rw`        | `<sandbox>/overlay/files/rw/`      | rw   |
| `files/ro`        | `<sandbox>/overlay/files/ro/`      | ro   |
| `imports`         | `<sandbox>/imports/files/`         | ro   |

airlock creates `files/rw` / `files/ro` only when the project has at
least one file mount of that kind. It creates `imports` only when file
drops are on (see [File attachments](../usage/file-attachments.md)). The
guest mounts it at `/airlock/imports`.

### File owners

The host user owns all shared files on the host. The guest sees these
files with the owners that follow:

- **Image files (`layers`)**: With libkrun, the guest sees the owners
  and the setuid and setgid bits from the image. With Cloud Hypervisor,
  root owns all image files. With the Apple Virtualization framework,
  the guest user that reads a file owns it. With these two backends,
  the image files have no setuid or setgid bits.
- **Other shares**: The container user owns the files. Thus tools such
  as git accept the project as owned by the user.

## Project directory

airlock always mounts the project directory at the same absolute path
as on the host. This means paths in build tools, error messages, and
scripts are identical inside and outside the sandbox. The container
shell's working directory starts at this path.

## Directory mounts

Each directory mount is a VirtioFS share that points directly at the
host directory, read-only or read-write as configured. airlock sorts
dir mounts by config key and assigns tags `dir_0`, `dir_1`, … so the
tag→host mapping is stable across boots of the same config.

## File mounts

File mounts want to expose a *single host file* at a chosen path
inside the container, with writes syncing back to the host. Getting
this to work on VirtioFS took a few iterations — the final design has
enough moving parts that it's worth explaining why each piece exists.

### Why not VirtioFS file-level bind mounts

The obvious approach — bind-mount the VirtioFS-exposed file directly
at its target path — does not work. `stat` and `ls` succeed, but reads
inside the container fail with `EACCES` regardless of uid, mode, or
capabilities. Directory bind mounts over VirtioFS are fine. File bind
mounts are the broken case. This is a VirtioFS/FUSE limitation, not
something we can fix host-side.

So file mounts need an indirection: the container has to see a
directory-level bind mount, and the expected file path has to resolve
into it.

### Why hard links into a staging directory

Files for a project come from arbitrary locations scattered across the
host filesystem. We can't expose each one as its own VirtioFS share
(one virtio device per share burns device slots fast) and we can't
point a single share at many different parent directories.

The fix: one staging directory per mode. airlock hard-links each mount
from its source into that staging dir under a unique key:

```
<sandbox>/overlay/files/rw/
  claude-json      ← hard link to ~/.claude.json
  mise-toml        ← hard link to <project>/mise.toml
```

Hard links share the inode with the source, so edits made inside the
container appear on the host and vice versa without any copying. The
two staging dirs (`rw/` and `ro/`) become the `files/rw` and
`files/ro` VirtioFS shares. All file mounts ride a single device each.

If hard-linking fails (cross-filesystem `EXDEV` — happens when the
project and the sandbox state live on different filesystems, e.g.
project on VirtioFS inside a nested VM, sandbox state on ext4) airlock
copies the file instead and warns that sync becomes one-way. This
is unavoidable — a hard link can't cross filesystem boundaries.

### Why symlinks in the upperdir

Each file mount has to appear at its user-chosen target path — e.g.
`~/.claude.json` or `/etc/app/config.json`. The container rootfs is a
composed overlayfs with the image layers on the bottom and a persistent
upperdir on the project disk. Before mounting the overlay, guest init
writes a symlink into the upperdir at the target's relative path:

```
upper/root/.claude.json  →  /airlock/.files/rw/claude-json
upper/etc/app/config.json →  /airlock/.files/rw/app-config
```

When the overlay mounts, the symlink appears at its target
path. A read on `~/.claude.json` inside the container follows the
symlink to `/airlock/.files/rw/claude-json`, which is the
directory-level bind mount of `/mnt/files/rw` — a VirtioFS directory,
where file-level access does work.

The full write path:

```
container: write ~/.claude.json
  → symlink in overlayfs upperdir
  → /airlock/.files/rw/claude-json           (bind mount)
  → /mnt/files/rw/claude-json                (VirtioFS)
  → overlay/files/rw/claude-json             (host, hard-linked)
  → ~/.claude.json                            (original source inode)
```

An earlier design used per-file bind mounts applied *after* the
overlay was composed, but that broke whenever a file mount's target
fell under a directory mount — the directory bind mount would cover
the file-mount target. Putting the indirection symlinks into the
upperdir *before* any other mount runs means directory mounts can sit
on top without hiding file mounts. File mounts can still target
paths inside mounted directories cleanly.

## CA certificate injection

The `caCert` field on the `boot` RPC delivers the project CA
certificate (used for TLS interception) to the guest. Guest init builds
a **tmpfs lowerdir** at `/mnt/ca-overlay` containing per-distro CA
bundle files with the project CA appended, and splices that tmpfs on
top of the image layers in the overlayfs `lowerdir` stack:

```
lowerdir=/mnt/ca-overlay:/mnt/layers/<top-digest>:…:/mnt/layers/<bottom-digest>
```

Because the CA layer is a tmpfs sitting *below* the overlay, the
injected bytes never land on the persistent upperdir — on the next
boot the same injection runs again against the pristine image content,
so there's no accumulation of duplicated cert blocks.

For each known bundle path (Debian/Ubuntu, Alpine, RHEL/Fedora,
openSUSE, Arch), the guest walks the image layers topmost-first, takes
the first non-empty copy of that bundle, appends the project CA, and
writes the result into the tmpfs at the same relative path. If no
layer ships any bundle, the guest writes the CA at
`etc/ssl/certs/ca-certificates.crt` as a fallback so `SSL_CERT_FILE`
can point at a predictable location.

The guest also places the raw CA at every well-known anchor directory
(`usr/local/share/ca-certificates/airlock.crt`, etc.) so distro
trust-update tools (`update-ca-certificates`, `update-ca-trust`,
`trust extract-compat`) regenerate bundles that still include it.
