# Test backend

> [!WARNING]
> The test backend is not a sandbox. The processes run on the host as
> the user, with no isolation. They see and can change all host files of
> the user. Use it only for the tests of airlock.

The `vmm = "test"` setting selects a backend that boots no VM. A fake
guest supervisor runs in the airlock process and serves the same RPC
as the real guest. The host side of the start, the boot, the processes
and the network runs as with a real VM. Thus tests can run the full
`airlock start` and `airlock exec` flow on a host with no KVM and no VM
assets, and the flow is fast.

airlock refuses the backend unless the env var
`AIRLOCK_INTERNAL_TESTING` has a value that is not empty.

## What the fake guest does

- **Processes.** Each process runs on the host with a terminal or with
  pipes, in its own process group. The host gets the output, the exit
  code and `-1` for an exit by a signal. A stop of the sandbox kills all
  process groups.
- **Env.** The process env is the guest env with these changes:
  - `HOME` is `<sandbox dir>/process/home`.
  - `PATH` is the guest `PATH` and then the host `PATH`.
  - The env has no `BROWSER` and no browser shim dir.
  - `HTTP_PROXY` and `http_proxy` point to the HTTP proxy.
    `NO_PROXY` and `no_proxy` are `localhost,127.0.0.1`.
- **Daemons.** The daemons run on the host with their restart policy
  and graceful stop. Their logs are in
  `<sandbox dir>/process/daemons/<name>/`.
- **HTTP proxy.** A proxy on `127.0.0.1` sends plain HTTP requests to
  the host network. The network rules and the middleware apply.
  The proxy refuses `CONNECT` with `501`.
- **Port forwards.** The guest loopback is the host loopback. Published
  ports and sandbox listeners use the same host ports.

## Limits

- No mounts, image layers, caches, disk, CA certificate, masks,
  clipboard, browser or MCP servers. An MCP server request fails.
- HTTPS traffic and programs that do not use the proxy env go to the
  network directly. No network rule applies to them.
- The uid, the gid and the hardening settings have no effect.
- Pack install scripts expect root in a guest. On this backend they run
  on the host. Tests use no packs or only harmless test packs.
