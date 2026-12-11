# Fix the random failure of the sign-in port tests

## Reason

`services::sign_in::tests::sign_in_on_busy_port_is_refused_and_keeps_forward`
failed one time in a full `mise run test` on macOS. The first sign-in on
a port from `free_claude_callback_port` got the refusal "port 50238 is in
use".

The first suspect was a race between the pick of the port and the bind.
The measurements did not show this:

* TCP ephemeral ports on macOS come in sequence
  (`net.inet.tcp.randomize_ports: 0`). A released port comes back only
  after the counter goes through the full range.
* `bind` to port 0 skips IPv4 ports with a listener, a connection, a
  wildcard listener of another process, or a `TIME_WAIT` entry. In 108,000
  picks it did not give such a port.

The cause is a mismatch between the check and the bind. The helper
checked the port only with an IPv4 bind to port 0. An IPv4 bind does not
see IPv6 sockets. The sign-in forward binds `127.0.0.1` and `[::1]`, and
on macOS it does not set `SO_REUSEADDR`. Thus the helper can give a port
that has an IPv6 listener, an IPv6 connection or an IPv6 `TIME_WAIT`
entry on `[::1]`. The forward then refuses the port. The other tests make
IPv6 loopback connections when a client connects to `localhost` on `::1`.

A scratch test held IPv6 sockets and then picked ports. The helper gave
each held port about two times in one second, and each exclusive bind
failed with `AddrInUse`.

## Changes

* `test_cfg::services::free_port_in` now accepts a port only if
  `reverse_forward::bind_exclusive` can bind it. This is the bind that the
  forward does. The helper must now run inside a Tokio runtime. All
  callers already do.
* No product code changed. The forward refuses a port that a host socket
  holds on IPv4 or IPv6. That is the expected behavior.

## Verification

A scratch stress test ran the body of the busy-port test on 8 threads,
while other threads made IPv6 loopback connections:

* Before the fix: 380 of 16,000 runs got the refusal "port N is in use"
  at the first sign-in.
* After the fix: 0 of 48,000 runs failed. With IPv4 noise, 0 of 40,000
  runs failed.

## Known limits

* On Linux, `bind` to port 0 gives random ports. Another test can still
  take the port between the check and the bind. The chance is very low.
