# Serialize child process starts

## Reason

Follow-up to `2026-12-10-fix-acp-test-pipe-leak.md`. That change works
around the symptom in the ACP test launcher. This change removes the
cause.

On macOS, the standard library makes the stdio pipes of a child with
`pipe()` and then sets `FD_CLOEXEC` in a second step. Linux does both in
one step (`pipe2(O_CLOEXEC)`). If thread B starts a child between the two
steps of thread A, the child of B gets copies of the pipes of A. A pipe
gives EOF only when all copies of its write end close. Thus the child of
A does not see the end of its input, or the parent does not see the end
of its output, until the child of B stops.

`UnixStream::pair` has the same gap on macOS (`socketpair()`, then
`FD_CLOEXEC`).

## Changes

* `util/process.rs` has one process-wide `parking_lot::Mutex<()>`. The
  helpers `spawn`, `spawn_async`, `output`, `status` and `socket_pair`
  hold it while they make the descriptors and start the child.
  * The lock is held only for the start, never for the wait. `output` and
    `status` start the child under the lock, then call
    `wait_with_output()` or `wait()` without it.
  * `output` always sets stdin to null and stdout and stderr to pipes.
    The helper cannot read the stdio that the caller set, and the
    `Command::output` defaults apply only to stdio that is not set. The
    call sites in `oci/docker.rs` and `rpc/clipboard.rs` set stderr to
    null before. Now their stderr is read and dropped.
  * The tokio start is synchronous, so the lock is never held across an
    await point. There are no async `output` or `status` helpers: no
    call site needs them.
  * The lock is the same on all platforms. It costs one uncontended lock
    per start, and Linux CI then checks the same code.
* `util::fd::socket_pair` moved to `util::process::socket_pair`, so that
  the lock stays private to one module.
* All call sites in airlock-cli, test code included, use the helpers.
* `clippy.toml` refuses direct `spawn`, `output`, `status` of std and
  tokio commands and `UnixStream::pair`. The test-only allow of
  `clippy::disallowed_methods` in `main.rs` also covers these, so clippy
  does not check test code. A comment in `clippy.toml` tells to use the
  helpers in tests too.
* `airlock-test-utils` gets its own `clippy.toml` that refuses std child
  process starts. It cannot reach the lock in airlock-cli, but it links
  into the same test binary.

## Scope

Only multi-threaded processes on macOS can hit the leak. In practice this
is the airlock-cli test binary. Production starts children on the main
thread of the current-thread runtime, so its starts are already serial.
The lock protects production if a start moves to another thread.

## Limits

* Other descriptors that macOS makes in two steps (`socket()`,
  `accept()`) can still leak into a child. This change does not cover
  them.
* Child starts in third-party crates do not take the lock. None are known
  in airlock-cli.
