# Revert the ACP test pipe leak workaround

## Reason

`2026-12-10-fix-acp-test-pipe-leak.md` added a workaround to the local
fake agent launcher of the ACP tests. On macOS, a child that another test
thread started could get copies of the agent pipes. Then the agent or the
launcher did not see the end of the data.

`2026-12-13-serialize-process-spawns.md` removes the cause: all child
process starts in airlock-cli hold one lock. A child cannot start between
the two steps that make a pipe. Thus the workaround is not necessary.

## Changes

The launcher in `test_cfg/acp.rs` is again as before the workaround:

* No `AGENT_INPUT_END` env var and end line. The fake agent stops at the
  real end of its input.
* The output loop reads until both pipes close, then waits for the agent
  exit. No exit wait in the loop, no drain timer, no `biased` select.

The tests now check the end of input path of the proxy end to end. The
exit event comes after the real end of both output pipes, as from the
sandbox.

## Verification

Linux cannot show the leak (`pipe2` is atomic). On macOS, run the stress
check of the old log entry again: the full fake agent session 1500 to
3000 times while 8 threads start `sleep` processes through the helper.
Expect no exit code 137 or 1.
