# Update libkrun to the newest main commit

## Why

The pin moves from `1156ba7f` to `a6f41486` (139 commits). Most of the
commits are for Windows, GPU, and TSIv4, which airlock does not use. The
changes that matter on macOS arm64:

* vsock Unix proxies:
  * Packets can span several guest descriptors. Before, large packets
    used only part of the guest's buffer.
  * Host end of file becomes a send-only shutdown, not a reset.
  * A guest reset removes the proxy immediately.
  * Socket reads pause when the guest has no free receive buffers.
* virtio-fs on macOS:
  * Read-only handles of a file share one host descriptor. This stops
    fd exhaustion when many guest processes map the same libraries.
  * Guest `O_APPEND` writes go to the host end of file atomically.
  * POSIX ACL xattrs are refused, so `cp -p` sets the correct mode.
* Device shared memory windows are kept out of the virtio guest memory
  map.
* zstd security fix (x86_64 only).

## FFI change

None. The signatures of all functions that airlock calls, the constants
that it uses, and the string writer layout did not change. The changes to
the C API are in console, GPU and display functions, which airlock does
not call. The new libkrunfw ABI 6 check applies only to the libkrunfw
payload. airlock loads an external kernel, so the check does not apply.

The connect check of the libkrun backend still works: a refused guest
connection gives a reset, which closes the host socket.

## Seatbelt change

The new libkrun reads the metadata (`lstat`) of each vsock socket file
after the bind. It keeps the file identity, so that it removes only its
own file on drop. The Seatbelt policy of the VM process did not allow
this read. libkrun then logged `Failed to create listening proxy`,
closed the listener and kept the socket file. The boot failed after 30s
with `vsock connect to port 1024 failed ... Connection refused`,
because the file was there but nothing listened on it.

The policy now allows `file-read-metadata` on the socket file paths
only. libkrun also tries to remove a stale socket file on `EADDRINUSE`
and on drop. These need no new rules: airlock removes old socket files
before the start and after the stop.

## Testing

* The new libkrun passes `cargo check` for `aarch64-apple-darwin`.
* Manual boot on macOS with `airlock start`: the sandbox boots.
