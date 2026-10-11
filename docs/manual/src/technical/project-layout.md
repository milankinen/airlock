# Project layout

## Data directory

airlock keeps its shared data and the sandboxes in one data directory.
The default is `~/Library/Application Support/airlock` on macOS and
`$XDG_DATA_HOME/airlock` (or `~/.local/share/airlock`) on Linux. The
`data_dir` setting in `~/.airlock/settings.toml` changes it.

```
<data>/
  db/                            # airlock database (LMDB)
  boxes/
    <id>/                        # one sandbox (see below)
  vm/
    Image                        # Linux kernel (extracted on first run)
    initramfs.gz                 # initramfs
    cloud-hypervisor             # (Cloud Hypervisor backend) hypervisor binary
    virtiofsd                    # (Cloud Hypervisor backend) VirtioFS daemon
    libkrun.dylib                # (libkrun backend) VM library
    <file>.checksum              # checksum of one asset file, extracts it again after binary update
    lock                         # serializes the extraction across processes
  oci/
    images/<digest>              # schema-tagged JSON: the fully-baked OciImage
    layers/<digest>/             # extracted layer tree (whiteouts as xattrs)
    layers/<digest>.download.<pid>.<seq>.tmp
                                 # in-flight download, one per process (swept on next run)
    layers/<digest>.download     # complete tarball pending extraction
    layers/<digest>.tmp/         # in-flight extraction (swept on next run)
  templates/
    <name>/                      # one sandbox template (see below)
    .build-<name>/               # build directory of a template (temporary)
  share/all/packs/<pack>/        # host side of the pack mounts (local.<name>, project.<hash> for user and project packs)
  pack-approvals.json            # approved config.lua scripts of user and project packs
  pack-env.key                   # key for the hashes of the pack setup values
  sock/<hash>.sock               # CLI socket when the default path is too long
```

User-level state stays in `~/.airlock/`:

```
~/.airlock/
  settings.toml                  # application settings (vault, data_dir, packs)
  airlock.toml, config.toml      # user config (deprecated)
  packs/<name>/                  # user packs (default packs.dirs)
  vault.*                        # file vault backends
```

The `sandboxes` database in `db/` maps each sandbox id to its canonical
project directory. It is the registry of the sandboxes in `boxes/`.
`airlock sandboxes list` shows it. The id is 8 random lowercase base32
characters.

## Template directory

A template directory is `<data>/templates/<name>/`. See
[Templates](../templates.md). It holds only these files:

```
<template>/
  airlock.toml                   # wizard config, vm.image pinned to name@<digest>, if known
  disk.img                       # disk with the installed packs
  disk.id                        # identity of disk.img
  installs.json                  # pack install records
  pack-snapshots.json            # copies of the installed pack files
  ca.json                        # CA keypair of the build sandbox
```

The image record of the template keeps the cached image from cleanup
(see [Image cache](#image-cache)). A build runs in
`<data>/templates/.build-<name>/`. After a failed build, only the install
log (`sandbox/installs.log`) stays there.

## Sandbox directory

A sandbox directory is `<data>/boxes/<id>/`. The registry in the data
directory maps each project to its sandbox. The sandbox directory
holds:

```
<sandbox>/
  ca.json                        # CA certificate + key PEMs (single JSON file)
  run.json                       # last-run timestamp, guest_cwd, config files of the last start
  installs.json                  # pack install records
  pack-snapshots.json            # copies of the installed pack files
  airlock.toml                   # local project config
  overlay/
    files/rw/{key}               # hard-linked writable file mounts
    files/ro/{key}               # hard-linked read-only file mounts
  imports/                       # file drop copies of the current run
    files/<id>/<n>-<name>        # read-only share at /airlock/imports
  disk.img                       # virtio-blk ext4 volume
  disk.id                        # random identity of disk.img
  run.lock                       # flock: held while the sandbox process lives
  startup.lock                   # flock: one starter of the sandbox process at a time
  cli.sock                       # Unix socket of the sandbox process (CLI RPC)
  airlock.log                    # tracing log of the last runs
  installs.log                   # output of the last install boot
```

The sandbox directory is never in the project. The sandbox guest cannot
write it.

airlock writes the JSON files atomically (temp file and rename) under the
sandbox locks. Other processes (`airlock sandboxes list`, `airlock info`)
read them at the same time without a wait.

The local project config (`airlock.<ext>`) is the file that the setup
wizard writes when `Create airlock.toml` is off. `airlock start` saves it
in the sandbox directory. Thus it is never in the repository.

`airlock rm` uses only the registry. It removes the registry entry, the
sandbox directory and the local project config. If the project has no
sandbox, it prints "No sandbox to remove" and exits with 0. A sandbox
that runs or boots fails with exit code 1.

### Sandboxes of older versions

Older versions of airlock kept the sandbox in the project directory, in
`.airlock/sandbox/`. airlock does not support this anymore. When
`airlock start` finds old sandbox data, it asks to delete it.

## CA keypair

On the first `airlock start`, airlock generates a self-signed CA keypair
and writes it to `ca.json` in the sandbox directory, a JSON object with
`cert` and `key` PEM fields. airlock reads the PEM strings into memory
one time and keeps them on the `Project` struct. The `start` RPC gives
the PEM bytes to the guest, and the guest injects them after it mounts
overlayfs (see [Mounts / CA certificate injection](./mounts.md#ca-certificate-injection)).

## Image cache

All projects share the image cache. Layers are
content-addressable by digest, so two images that share a base layer
extract it only once. The platform follows the host architecture:
`linux/arm64` on ARM hosts, `linux/amd64` on x86_64 hosts.

Each `images/<digest>` entry is a single JSON file with the serialized
`OciImage` (in a `{"schema":"v2", …}` envelope for forward-compatible
schema changes). airlock writes it atomically with a `.tmp` rename.
Sandboxes with the same image digest share the entry. The entry has no
image name.

A `<digest>/` layer directory only exists through the atomic rename
from `<digest>.tmp/`. Thus its presence is the completion marker, and no
separate `.ok` file is necessary.

The airlock database has one image record for each sandbox, each
template and each template build. A record holds the image digest and
the configured image name. The record has these purposes:

* GC keeps the images that the records name. It removes the records of
  sandboxes and templates that are gone.
* `airlock start` compares the digest with the configured image. A
  different digest is an image change. When the digest changes, the
  guest resets the overlay upper layer.
* `airlock exec` gets the image of the last start from the record.
* A new sandbox from a template gets a copy of the template record.

Older versions kept an `image` file in each sandbox and template
directory. The first command of a newer version moves these files into
image records one time, and then removes them.

## Locking

Two lock files in the sandbox directory control the use of a sandbox:

* `run.lock` is held with an exclusive `flock` from the start of the
  sandbox process until it exits, and contains its PID for diagnostics.
  While it is held, the sandbox is booting, running or stopping.
  `airlock rm`, `airlock sandboxes remove` and the status list check it
  without waiting.
* `startup.lock` makes sure that only one process at a time starts the
  sandbox process. The starter holds it while it decides, and the
  sandbox process keeps it until its parent client has connected.

A client that finds `startup.lock` held waits for it. The kernel
releases a lock when its last holder exits, so locks never go stale.

## Sandbox process

A detached sandbox process owns the VM, the network and the `cli.sock`
socket of a sandbox. `airlock start`, `airlock exec` and `airlock acp`
start it when the sandbox is not running. See
[Technical implementation](../technical.md).
