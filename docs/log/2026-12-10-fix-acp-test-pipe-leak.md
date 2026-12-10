# Fix flaky ACP agent exit in tests

## Reason

On macOS, ACP tests with the local fake agent sometimes failed with exit
code 137, for example
`test_mcp_remote_bridge::http_server_is_relayed_and_deleted_at_client_close`.

The standard library makes a pipe with `pipe()` and then sets the
close-on-exec flag. Linux does both in one step (`pipe2`), macOS does
not. A process that another test thread starts between the two steps
gets a copy of the pipe:

* A copy of the agent stdin: the agent does not see the end of its
  input. The proxy kills it after the grace time (exit code 137).
* A copy of the agent stdout or stderr: the launcher does not see the end
  of the output, thus it sends no exit event (exit code 1).

A scratch test ran the fake agent session 1500 to 3000 times while 8
threads started `sleep` processes. Without the fix: 2 of 1500 runs gave
137, and with longer `sleep` processes 3 of 3000 gave 1. With the fix:
0 of 3000. A scratch program that starts all processes under one lock
gave 0 of 6000 misses, against 13 of 6000 without the lock. Thus load
alone is not the cause.

## Changes

* The local launcher writes an end line to the agent when the proxy
  closes the agent input. The fake agent stops at that line.
* The launcher also waits for the agent exit. After the exit, it reads
  the output that is in the pipes, and stops after 50 ms without output.

Only the test launcher changes. The proxy and the sandbox launcher do not
change.
