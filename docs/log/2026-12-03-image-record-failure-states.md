# Image record failure states

## Reason

A code review found three cases where a failed start or build leaves an
image record that does not match the disk or the cached images:

1. The image step writes the new digest to the record before the
   download, so that a sweep of another process keeps the new image.
   The disk reset came only after the download. If the pull failed or
   the user pressed Ctrl+C after "Re-create", the next start saw the
   same digest, reported no change, and booted the old disk with the
   new image. The sweep had removed the old image already.
2. A start from a template copies the template record to the sandbox
   after the seed. If the start failed later, the seed was undone and
   the disk went, but the record stayed. The next start compared the
   configured image with an image that the sandbox did not have.
3. If the copy of the build record to the template failed, the build
   only logged a warning (see `2026-12-03-image-record-simplification.md`)
   and then ran the sweep. Only the record keeps the template image, so
   the sweep removed it.

## Changes

* The image step compares the stored digest only if the sandbox has a
  disk. Without a disk, there is nothing to keep, so a left-over record
  does not matter. This fixes case 2.
* On "Re-create" of an existing disk, the image step resets the disk
  before it writes the record. If the download fails, the next start
  sees no disk and starts clean. The record still gets written before
  the download, so the protection against parallel sweeps stays. The
  caller still resets the disk after the image step. The reset is
  idempotent, and the test fake of the image step relies on it. This
  fixes case 1.
* A failed record copy in a template build is now an error, and the
  sweep does not run. The template files are saved, so the user can
  build it again with `--force`. This fixes case 3.

## Known limits

* After a failed record copy, the template exists without a record. A
  later sweep from another command can still remove its image, until the
  user re-creates the template.
