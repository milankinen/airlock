# Install Cap'n Proto with mise

## Reason

A build on a new Mac failed because the `capnp` schema compiler was not
installed. CI and the sandbox install it with Homebrew or apt. mise has
no Cap'n Proto tool in its registry, but conda-forge has builds for macOS
and Linux, and the mise conda backend can install them.

With the conda build the schema compile failed:
"'/capnp/stream.capnp' is not found in the import path". capnp looks for
its standard schemas only in `/usr/include` and `/usr/local/include`. The
conda package keeps them in `<prefix>/include`. In the sandbox the build
did not fail, because apt also installs the schemas in `/usr/include`.

## Changes

* `mise.toml` installs `conda:capnproto`.
* The build script of `airlock-common` finds the first `capnp` on `PATH`
  and gives `<dir of capnp>/../include` to capnp as an import path when
  that dir has the standard schemas. This also fits Homebrew
  (`/opt/homebrew/include`) and apt (`/usr/include`). The script runs
  again when `PATH` changes.

## Verification

In the sandbox, a test moved the apt schemas out of `/usr/include` and
put the conda `capnp` first on `PATH`. The old build script failed with the
same error as on the Mac. The new script compiled the schemas.
