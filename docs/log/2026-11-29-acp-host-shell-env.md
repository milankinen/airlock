# Start ACP sandboxes with the environment of the user's shell

An editor starts `airlock acp` with the environment of the editor. Tools
such as mise set project variables only in an interactive shell where
they are active. Thus `${VAR}` references in the config, for example
secrets that mise loads, did not resolve when `airlock acp` started a
stopped sandbox. One proxy serves many projects, so a wrapper shell
around `airlock acp` cannot fix this: the project dir comes only in the
session request.

## Change

- New flag `airlock acp --host-shell-env`. The CLI reads `SHELL`. If it
  is not set (editors from a desktop launcher), the CLI uses the login
  shell of the account (`getpwuid_r`), else `/bin/sh`.
- Only a launch that starts the sandbox process runs the shell. A
  sandbox that runs keeps its environment. The shell runs while the
  startup and run locks are held, so only one shell runs per sandbox.
- The shell runs as `$SHELL -l -i -c '<script>'` in the project dir.
  `-i` because mise activates in the rc files of interactive shells. `-l`
  because macOS terminals start login shells. Checked: `mise activate
  bash` sets the env at once in `bash -i -c`, without a prompt hook.
- The shell runs `"$AIRLOCK_SHELL_ENV_WRITER" internal shell-env`: the
  airlock binary writes a marker, NUL-terminated `NAME=VALUE` entries
  and the marker again. The writer path is in a variable because shells
  quote in different ways (fish, csh). airlock writes the env itself
  because the `-0` option of `env` is not sure on all macOS versions.
  The writer skips its own variable. `main` runs the command before the
  context, so no other output mixes in. rc files can print banners, so
  the parse takes only the text between the markers.
- The shell runs in a new session (`setsid`). It has no controlling
  terminal, so an interactive shell cannot stop on SIGTTOU or read the
  terminal. stdin is `/dev/null`, stderr is dropped.
- The read stops at the end marker, not at EOF: jobs that the rc files
  start can keep the pipe open. After the read, airlock kills the
  process group of the shell and reaps the shell. A guard kills the
  group also when the session request is cancelled. Time limit 30 s,
  output limit 4 MiB.
- The sandbox process gets exactly the shell environment (`env_clear`).
  The vault takes its `${NAME}` snapshot from the env of the sandbox
  process, so no other code needs a change.
- Errors (shell does not start, no markers, timeout) fail the session
  request with a message. A silent fall back to the editor env would
  give confusing "variable not set" errors later.

## Test

`acp/tests/test_host_shell_env.rs` runs the ACP proxy with a fake user
shell that reads a value from a file in its working dir and prints a
banner, and a fake sandbox process that reports the value and its dir.
A second test checks the error for a shell that gives no env. The tests
use a script as env writer, because a unit test binary cannot run
`airlock internal`.
