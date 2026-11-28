# Test VM backend

Bats and Rust tests could not run `airlock start` or `airlock exec`
without KVM (Linux) or a real VM. The CLI bats tests stopped before the
boot, and the Rust start tests faked the image and install steps but
never booted. The new `vmm = "test"` backend runs the sandbox commands
as host processes. Thus the full start, boot, spawn, daemon and network
flow of the host runs on any host, fast and without VM assets. It is
not a sandbox. See `docs/manual/src/technical/test-backend.md`.

## Design

- `Vmm::Test` is always in the build. `test_vmm::load()` refuses it
  unless `AIRLOCK_INTERNAL_TESTING` is set (not empty). Unit tests skip
  this check, because tests must not change the process env.
- The KVM check moved from `check_system_requirements` into
  `cloud_hypervisor::load()`. `require_kvm` (which called
  `process::exit`) became `check_kvm() -> anyhow::Result<()>`; the hint
  is the error context. `load_backend` also runs in the sandbox process
  and in template builds, so they check KVM too.
- `VmmBackend::needs_boot_files()` (default `true`). The test backend
  returns `false`, and `vm::start` then skips the kernel and initramfs
  extraction. The `VmConfig` paths get the sandbox dir.
- `boot_vm` makes a `UnixStream` pair for each guest port (1024
  supervisor, 1025 network). The fake guest serves `supervisor::Server`
  on one end and is the capnp client of the host `NetworkProxy` on the
  other, as airlockd does. `vsock_connect` gives each host end once.
  The host side (`vm::start` → `boot::connect` → `boot` → `spawn`) does
  not change.
- `spawn.rs`: `tokio::process` with pipes and `process_group(0)`, or
  `pty-process` (new session). A pre-exec hook changes to the cwd (`/`
  as fallback) and sets `PR_SET_PDEATHSIG` on Linux. `Groups` records
  the groups whose leader is not reaped. `Groups::wait` reaps and
  removes the group with no await between, so a kill never hits a new
  group with a reused PID. `stop()` aborts the fake guest tasks, kills
  all groups and waits until they are gone. Signals go through their own
  task, so a full output channel does not block a kill. Linux signal numbers from the host map to the
  host signals (USR1/USR2 and others differ on macOS).
- `daemons.rs`: restart policy, max restarts, linear backoff, graceful
  stop with the spec signal and timeout to the process group.
- `proxy.rs`: plain HTTP proxy on `127.0.0.1:0`, one request per client
  connection. The absolute-form request goes to `NetworkProxy.connect`;
  the host HTTP stack applies rules and middleware. `CONNECT` gets 501.
  It starts in `boot` before the daemons, so they get the proxy env.
- The install boot refuses all pack installers on this backend: the
  scripts expect root in a guest and would run on the host.
- `loopback.rs`: `connectToGuestPort` and `bindHostPort` on the host
  loopback. The code moved from the `LoopbackGuest` test fake, which now
  uses it.

## Tests

- `test_cfg/test_vm.rs`: `TestVmProject` makes a sandbox with the fake
  start steps, then boots it through `session_boot` and `sandbox::boot`
  with a real `Network`.
- E2E tests in `vm/test_vmm/tests/`: processes (pipes, PTY, stdin,
  signal, kill, stop), daemons, loopback forwards and the HTTP proxy.
- Bats: `use_test_vmm` (separate test home with `vmm = "test"`,
  `AIRLOCK_INTERNAL_TESTING=1`). `make_box` does a real start. The CLI
  tests that skipped without KVM now run (35 tests).
- The start test fixtures use `Vmm::Test`, because
  `cloud_hypervisor::load()` now fails on Linux without KVM.
