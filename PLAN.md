# SSH bridge: git over ssh from the sandbox with host credentials

## Context

Users want `git push`/`fetch` over ssh from the sandbox. Today the options are:
- mount `~/.ssh`: this exposes the keys (`docs/log/2026-10-10-refuse-home-mounts.md` refuses home mounts for this reason);
- forward `$SSH_AUTH_SOCK` with `[network.sockets]`: the keys stay hidden, but the sandbox can sign anything with the agent, and it does not use the host's `~/.ssh/config` or `known_hosts`.

Goal: ssh from the sandbox uses the host ssh config, keys, agent and known_hosts. No key, agent socket or ssh config goes into the sandbox.

User decisions:
- Scope is git only: `git-upload-pack`, `git-receive-pack`, `git-upload-archive`. No shells and no PTY.
- The host ssh runs with `BatchMode=yes`. Keys must be in the host agent (or have no passphrase), and hosts must already be in `known_hosts`. If not, the connection fails with a clear message.

## High-level design

```
git (guest, GIT_SSH) → /run/airlock/bin/ssh   symlink → /run/airlock/lib/airlockd (multicall, argv[0]="ssh")
   parses the ssh args git uses → Unix socket /run/airlock/ssh.sock (framed protocol)
airlockd ssh bridge → NetworkProxy.ssh(request, stdout, stderr)   (network vsock, port 1025)
host Network::ssh → SshBridge: policy check → spawn real `ssh` with host-built argv → pump stdio
```

- **Guest shim.** airlockd is a static musl binary. It is bind-mounted read-only into the per-boot `/run/airlock` tmpfs, before the sandbox namespace is created. When the exact basename of argv[0] is `ssh`, it acts as the client. It accepts only the ssh options that git uses. Any other option exits with 255.
- **Git hook-in.** The guest env sets `GIT_SSH=/run/airlock/bin/ssh`. The basename `ssh` makes git use the `ssh` variant. The shim is not put on `PATH`, so the image's own `ssh` stays usable for other uses. If the user's `[env]` sets `GIT_SSH` or `GIT_SSH_COMMAND`, the host does not set `GIT_SSH`. `GIT_SSH_COMMAND` and `core.sshCommand` take precedence over `GIT_SSH`, so either one bypasses the bridge.
- **Transport.** The method is `NetworkProxy.ssh` on the network vsock, not a capability in `Supervisor.boot`. Bulk bytes on the supervisor channel would stall the pty and stats traffic. `Supervisor.boot` gets only `SshConfig{enabled}`, which tells airlockd to install the shim, like the clipboard flags. The host checks access on every call. Stdin, stdout and stderr reuse `TcpSink` push streams for backpressure. `SshControl.wait` returns the exit code after all output. If the `SshControl` object is dropped, the host ssh is killed.
- **Host session.** A new module `network/ssh/` has three parts: `SshPolicy` (the allow-list), git command parse and re-quote, and `SshBridge` (spawn and pump). The host builds the full argv:
  - `-T -x -a`
  - `-o BatchMode=yes StrictHostKeyChecking=yes ConnectTimeout=30 ServerAliveInterval=30 ServerAliveCountMax=3 ClearAllForwardings=yes ForwardAgent=no ForwardX11=no PermitLocalCommand=no RemoteCommand=none RequestTTY=no Tunnel=no ControlMaster=no ControlPath=none SendEnv=-* LogLevel=ERROR EscapeChar=none`
  - optional `-p`, `-4`/`-6`, `-o SetEnv=GIT_PROTOCOL=<validated>`
  - `--`, `<dest>`, `<requoted git command>`

  Options given on the command line win over the user's ssh config.
- **Config.**
  ```toml
  [network.ssh.github]
  enabled = true          # default
  hosts = ["github.com"]  # "[user@]host-or-alias", exact match, host part not case-sensitive
  ```
  The feature is on when at least one enabled entry has hosts.
  - Matching compares the full `[user@]host` string. An entry without a user allows the host only with no user given or with the user `git`. Example: an entry `github.com` denies `root@github.com`, and an entry `git@github.com` denies `github.com`. The host part is made lowercase before the match. Bracketed IPv6 literals are not supported.
  - Trust model: the same as for `[network.sockets]` and `[mounts]`. The section is part of the final config, so the existing config change check (`start/config_change.rs`) asks the user before a run when sandbox code has edited it. `isolate` turns it off for pack install VMs. Limit: the first run of a new sandbox gets no config change question, so a project `airlock.toml` in a fresh clone gets ssh access with no question. `[network.sockets]` and `[mounts]` have the same gap. The docs must state this limit. A first-run notice in the report is a follow-up.
  - A live `deny-always` policy refuses all ssh calls. Denies go to the existing `deny_reporter`. The Monitor reuses the existing `ConnectInfo`/`DisconnectInfo` events with the target `ssh:<dest>`. No Monitor change is needed and there are no byte counters.

### Security properties
- The guest never sets ssh options. The host validates and re-quotes all values:
  - The destination must match `[user@]host`. The user must use a safe character set. The destination must have no leading `-`, no `%` and no `:`.
  - The command must be one of the 3 git commands with one sq-quoted path, at most 4 KiB, with no control characters.
  - `GIT_PROTOCOL` must start with `version=` and use a safe character set.
- `SendEnv=-*` does not clear `SendEnv` lines that the user's ssh config adds after it, so it is defense in depth only. The env clear limits what such lines can send.
- The host ssh environment is cleared. It keeps only `HOME USER LOGNAME PATH SSH_AUTH_SOCK TMPDIR KRB5CCNAME LANG`.
- Process controls:
  - The host ssh runs in its own session (`setsid`), so it cannot use the host terminal.
  - On drop, timeout or `SshControl` drop, the host sends `SIGKILL` to the whole process group (`kill(-pgid)`). This also stops `ProxyCommand` and `ProxyJump` children. If a signal kills ssh, `wait` returns 255.
  - A VM can have at most 16 concurrent sessions. Keepalives and the connect timeout stop idle sessions from filling the limit.
  - A request frame can be at most 64 KiB.
- The host ssh does not go through the network rules. The `[network.ssh]` allow-list is the only control, and the docs must say this.
- The guest can see the host ssh stderr at `LogLevel=ERROR`. This can show resolved host names or key paths. This is accepted and documented.
- OpenSSH must be 7.8 or later (for `SetEnv` and `SendEnv=-*`). The host checks the version once, when it creates the bridge.

## Detailed plan

Each phase builds and passes `mise run test`. Commit WIP after each phase.

### Phase 1: Schema and constants
- In `app/airlock-common/schema/network.capnp`, add:
  - `NetworkProxy.ssh @1 (request :SshRequest, stdout :TcpSink, stderr :TcpSink) -> (result :SshResult)`
  - `SshRequest{destination, port(0=default), family :IpFamily, command, protocol}`
  - `enum IpFamily{any,v4,v6}`
  - `SshResult union{session :SshSession; denied :Text}`
  - `SshSession{stdin :TcpSink; control :SshControl}`
  - `interface SshControl{wait () -> (exitCode :Int32)}`
- `supervisor.capnp`: `boot` gets `ssh :SshConfig{enabled :Bool}` (the shim flag only).
- `app/airlock-common/src/lib.rs`: add `SSH_SHIM`, `SSH_SOCKET`, `MULTICALL_BIN`, `SSH_MAX_SESSIONS`, `SSH_REQUEST_MAX`.
- Check the `build.rs` rerun paths for the changed schemas.
- Add a stub `network_proxy::Server::ssh` in `app/airlock-cli/src/network/server.rs` that returns `denied`.
- Gate: the workspace builds.

### Phase 2: Host config and policy (pure logic)
- `app/airlock-cli/src/config/config_values.rs`:
  - Add `SshForward{enabled (default true), hosts: Vec<String>}` with `WellKnown` via `de::Nested`.
  - Add `Network.ssh: BTreeMap<String, SshForward>` (default, skip if empty).
  - `merge_json` already concatenates arrays and merges maps, so `hosts` from several layers combine.
- Add `app/airlock-cli/src/network/ssh/{mod,policy,command}.rs`:
  - `SshPolicy::from_config`, `allows`
  - `check_destination`, `check_protocol`
  - `parse_git_command`, `GitCommand::to_remote`
  - `argv(req) -> Vec<OsString>`
- `packs/install/phase.rs::isolate`: disable `net.ssh` entries.
- `sandbox/report.rs`: add a verbose summary of the SSH hosts.
- `messages.rs`: add the deny, error and report texts: `ssh_host_not_allowed`, `ssh_command_not_allowed`, `ssh_denied_by_policy`, `ssh_no_program`, `ssh_too_many_sessions`, `ssh_too_old`.
- Tests:
  - Inline unit tests:
    - a quote round trip with git's `sq_quote_buf` escapes (`'\''` and `'\!'`)
    - injection attempts (`'; rm`, a leading `-`, a newline)
    - destination validation and `[user@]host` matching
    - the argv shape
  - Extend `config/tests/test_config_sections.rs` with a `[network.ssh.x]` parse.
  - `packs/tests/test_install_config.rs`: `isolate` turns off `net.ssh`.

### Phase 3: Host session runtime
- `network/ssh/session.rs`:
  - `SshBridge{policy, program, live}`. `program` is resolved with an `on_path` variant that returns the path. The version check happens here.
  - `open()` spawns `tokio::process::Command` with:
    - `env_clear` plus the keep list
    - `setsid` in `pre_exec`
    - a process group kill on drop
  - Stdin uses `io::ChannelSink` (`network/io.rs`). Stdout and stderr are pumped with `RELAY_CHUNK_SIZE` reads into the guest sinks, then closed.
  - `SshControl::wait` joins the pumps and the child.
- `Network` gets `ssh: Option<Rc<SshBridge>>` and a `with_ssh` builder. Build it in `sandbox/interactive.rs` after `Network::new`. The install VM stays off.
- `network/server.rs` implements `ssh`:
  1. Check `is_deny_always()`, then that the bridge exists, then the policy.
  2. On deny, send the Monitor connect/disconnect events with `allowed=false`, call `deny_reporter.report()`, and return `denied(msg)`.
  3. On allow, send the connect event now and the disconnect event when the session ends.
- `sandbox/boot.rs`:
  - Change `guest_env` to take `Shims{browser, ssh}`.
  - `PATH` handling for the browser shim stays as today.
  - For ssh, set `GIT_SSH=/run/airlock/bin/ssh`, unless the user `[env]` sets `GIT_SSH` or `GIT_SSH_COMMAND`.
  - Update the callers (`interactive.rs`, and `packs/install/setup.rs`, which passes `ssh: false`).
- `BootSpec` gets the `ssh` flag, and `rpc/supervisor.rs` sets `boot.ssh.enabled`. Update the boot test fixtures (`test_cfg/services.rs`, the airlockd `test_cfg`).
- Test `network/tests/test_ssh_git_session.rs`:
  - Use the `test_cfg/network.rs` harness.
  - The only fake is the `ssh` program, at the edge: a script that records argv and env, then runs `sh -c "$last"` against a real bare repo.
  - Cases:
    1. upload-pack advertisement and exit 0, with the argv hardening options and `--` before the destination
    2. a host not on the list is denied, and the fake does not run
    3. `deny-always` refuses the call
    4. dropping the control object kills the child and its process group
    5. session 17 is refused
    6. the host environment does not leak

### Phase 4: Guest init and bridge server (airlockd)
- `init/linux/mount.rs`: add `bind_file_ro`, which does a bind followed by a remount with `RDONLY|NOSUID|NODEV`.
- `init/linux/container.rs`:
  - After the `/run/airlock` tmpfs mount (step 8, before `sandbox_ns::create` at step 9), bind `current_exe()` to `{root}/run/airlock/lib/airlockd`.
  - Skip this step if the tmpfs was skipped (the symlink-attack path).
  - A failure only logs a warning, and the bridge is then not ready.
- `airlockd/src/rpc.rs` boot handler: read `ssh.enabled` into `BootConfig`.
- New `airlockd/src/ssh/mod.rs` with `start()`, called in `main.rs` after `browser::start`:
  - Unlink a stale socket, then bind `SSH_SOCKET` with mode 0666, using the `net/host_socket_forward.rs` pattern.
  - Create the symlink `bin/ssh → ../lib/airlockd`.
  - Run an accept loop with one task per connection. Each task:
    1. Reads the REQUEST frame.
    2. Calls `NetworkProxy.ssh` with `ChannelSink`s (`net/rpc_bridge.rs`).
    3. Relays the frames.
    4. Drops the session on socket EOF.
    5. Sends EXIT or ERROR.
- `airlockd/src/ssh/frame.rs`:
  - Frame format: `[u8 kind][u32 BE len][payload]`.
  - Kinds: REQUEST (JSON), STDIN, STDIN_EOF, STDOUT, STDERR, EXIT(i32), ERROR(text).
  - Provide both blocking and async read/write.
- Test `ssh/tests/test_bridge_session.rs`:
  - A fake host `NetworkProxy` echoes stdin and returns exit 3. Use a real `UnixStream` and the Phase 5 client.
  - Check the output order, the exit code, and that a client disconnect drops the host session.
- Gate: `mise run test`, `mise run build:airlockd`.

### Phase 5: Guest shim client
- `airlockd/src/main.rs`: replace `#[tokio::main]` with a plain `main`.
  - If the exact basename of argv[0] is `ssh`, call `ssh::client::main()`. It uses std only (no tokio, no tracing).
  - Otherwise, build the runtime as today.
- `ssh/client.rs`, `parse_args`. Check the accepted forms against git's real `connect.c` output:
  - Accept `-p N`/`-pN`, `-4`, `-6`, `-T`, `-x`, `-o SendEnv=GIT_PROTOCOL`, `-oX`, `--`.
  - Ignore the `ControlMaster`, `ControlPath` and `ControlPersist` options.
  - After the destination, join the remaining words with spaces.
  - Read `GIT_PROTOCOL` from the shim's own env only if `-o SendEnv=GIT_PROTOCOL` was given. Git omits that option for protocol v0.
  - Any other option: write `ssh: airlock SSH bridge supports only git (...)` and exit 255.
- Pump threads: stdin goes into STDIN frames. Incoming frames go to stdout and stderr. ERROR writes `ssh: <text>` and exits 255.
- Tests:
  - Inline unit tests for the git argv forms.
  - `tests/vm/ssh.bats` (following `clipboard.bats`):
    - `GIT_SSH` points to the shim. If the image has `ssh`, plain `ssh` is the image's ssh. If it does not, skip this check.
    - A host not on the list is denied with the right text.
    - An unsupported option exits 255.
    - A real round trip runs only if `AIRLOCK_TEST_SSH_REMOTE` is set. Otherwise skip it.
- Gate: `mise run test`, `mise run bats`, and a manual `git ls-remote`/`push` against GitHub with `mise airlock`.

### Phase 6: Docs (use `/asd-ste100`, lint)
- `configuration/network.md`: new "SSH bridge" section. It covers:
  - the config and the matching rules (exact `[user@]host`, no IPv6 literals)
  - BatchMode requirements (agent, known_hosts)
  - the bypass of the network rules, and `deny-always`
  - what is not exposed, and the stderr note
  - that `GIT_SSH_COMMAND`/`core.sshCommand` bypass the bridge
- Also update `technical/networking.md`, `technical/rpc.md`, `technical/vm-init.md` (`/run/airlock/lib`), and `packs/tools/git.md` (point to `[network.ssh]`).
- Add a dev log entry in `docs/log/`.

### Later (not in scope)
- git-lfs (`git-lfs-authenticate`, `git-lfs-transfer`).
- Optional check: compare `ssh -G` resolved host and port against the network rules.
- Make the session limit configurable.

## Risks / notes
- `mount::bind(.., true)` (`init/linux/mount.rs:39`) ignores `MS_RDONLY` in a bind call, so existing read-only masks and file mounts can be writable. This is an existing bug outside this feature: report it separately.
- `ControlPath=none` turns off the user's connection multiplexing. Each session is slower, but the kill behavior is reliable.
- The test hosts need OpenSSH 7.8 or later. Skip the version check test if the version is older.

## Verification
- `mise run test` (unit tests and host e2e tests with a fake ssh at the edge and real git).
- `mise run bats` (the vm `ssh.bats`).
- Manual, from `.tmp/test-ssh` with `[network.ssh.gh] hosts=["github.com"]`:
  - `mise airlock -- start -- git ls-remote git@github.com:<repo>.git` works.
  - A push to a test repo works.
  - `ls ~/.ssh` and `env | grep SSH` in the sandbox show nothing from the host.
- `mise format`, clippy clean.

After approval: copy this plan to `docs/plans/2026-10-11-ssh-bridge.md` first.
