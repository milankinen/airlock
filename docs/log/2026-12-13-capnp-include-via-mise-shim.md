# Find capnp standard schemas through the mise shim

## Reason

IntelliJ IDEA could not load the project on macOS. The `airlock-common`
build script failed:

```
schema/network.capnp:150:27-33: error: A method declaration uses
streaming, but '/capnp/stream.capnp' is not found in the import path.
```

## Cause

The build script gives capnp the include dir of its standard schemas.
It finds the dir as `<dir of first capnp on PATH>/../include`. Under
`mise x`, that is the real conda install of capnproto, so it works.

An IDE runs cargo outside mise. Its `PATH` has the mise shim dir
(`~/.local/share/mise/shims`) and not the install dir. The shim dir has
no `include` beside it, so the script gives no import path. On Linux,
capnp still finds its schemas relative to its own executable (through
`/proc/self/exe`), so the build passes. On macOS it does not.

## Change

* If the dir beside the `capnp` on `PATH` has no standard schemas, the
  build script runs `mise which capnp` and uses the include dir beside
  the real binary.
* If mise is not available or the command fails, the script gives no
  import path, as before.

## Verification

In the sandbox, `PATH` with the shim dir first and the install dir
removed: the fallback resolves
`~/.local/share/mise/installs/conda-capnproto/1.6.1/include`, and the
crate builds. The user confirmed that IntelliJ loads the project.
