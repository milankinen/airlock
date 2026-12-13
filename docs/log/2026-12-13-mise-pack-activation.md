# Activate mise in interactive login shells

## Reason

The mise pack put only the mise shims on the login-shell `PATH`. The
shims apply the project mise env only to the tools that mise manages.
Thus a sandbox shell did not get the `[env]` values of the project
`mise.toml`, for example `CARGO_TARGET_DIR` from an env script. Builds
with a tool that is not a mise shim (e.g. `cargo` from the rust pack)
then wrote to the wrong place.

## Changes

* The profile file of the pack (`/etc/profile.d/airlock-mise.sh`) also
  runs `mise activate` in interactive bash and zsh shells.
* Only interactive shells activate mise. mise starts its own child
  shells, for example for `_.source` env scripts and tasks. These shells
  are not interactive, thus they cannot activate mise again and loop.
  The `--login` wrapper of airlock (`bash -l -c ...`) is not interactive
  either, and keeps only the shims.
* A marker that is not exported stops a second activation in the same
  shell, for example when `~/.bashrc` also activates mise. A nested
  interactive shell does not get the marker, thus it activates again.
  This is necessary because shell functions (the mise hooks) are not
  inherited.

## Verification

The nested airlock VM did not boot in the development sandbox (reduced
IPA size of the nested KVM). Thus the test ran the real `lib.sh` and
`setup.sh` of the pack in `debian:stable-slim` and `alpine:latest`
containers. In both, an interactive login bash got the hook and the
project env (also from `_.source`). A non-interactive login bash, `sh`
and dash got only the shims. The env followed `cd`. On Alpine, zsh got
the hook too. Debian zsh does not read `/etc/profile`, thus it gets no
activation and no shims. This was also true before the change.
