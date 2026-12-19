# Fix `airlock exec` for an image pinned by an index digest

## Reason

With an image pinned by the digest of a multi-platform index
(`ubuntu:24.04@sha256:<index digest>`), `airlock start` worked, but
`airlock exec` on the stopped sandbox failed:

```
the sandbox has no prepared image — run 'airlock start' first
```

A new `airlock start` did not help. v2026.11.6 did not have the problem.

## Cause

`resolve_image` accepts a pin that names the index or the platform
manifest. It gives the digest of the platform manifest, and `prepare`
writes that digest to the image record of the sandbox.

`sandbox_image` accepted the record of a pinned name only if the record
digest was equal to the pinned digest. With an index pin they are never
equal, thus the function gave no image. This had three effects:

* `airlock exec` found no image for a stopped sandbox.
* `airlock start` never used the cached image and resolved the image
  from the registry at each start.
* The offer to continue with the cached image when the registry is not
  available needs the same lookup. Thus the sandbox did not start
  offline.

A pinned image from a local engine (docker, podman) had the same
problem. Its record has the image ID of the engine, which is not equal
to a pin.

v2026.11.6 read the `image` link in the sandbox directory and did not
compare it with the config.

## Fix

`sandbox_image` now also accepts a record whose name is equal to the
configured name, also for a pinned name. The name contains the pin, and
`prepare` writes the record only after the pin check of the resolution.
Existing records with a resolved index work without a new start.

If the user keeps the old image, its record stays unchanged. The next
`start` resolves a changed reference again and asks only if the resolved
digest differs. If two references resolve to the same image, `start`
updates the name without asking.

`exec` and `acp` resume the recorded image even when the last saved
configuration requested another one. They require a record, a matching
cache entry with all layers present, and a sandbox disk.

## Test

`pinned_index_digest_uses_image_of_stored_platform_digest` gives a
sandbox a record with the platform digest and a name that pins an other
digest. It checks that the lookup and an offline `prepare` use the
cached image, and that an other pin finds no image. The test fails
without the fix.
