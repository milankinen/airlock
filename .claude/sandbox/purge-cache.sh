#!/bin/bash
# Free disk space on the sandbox build cache disk (/cache). Runs inside the
# sandbox:
#
#   mise cache:purge [age]
#
# The kache daemon cleans the targets once an hour. Use this command when
# the disk is low and you cannot wait. Removed build units come back from
# the cache or from a new compile.
set -euo pipefail

# Targets that no build used for this long go as a whole
AGE="${1:-3d}"
CACHE_DIR=/cache

if [[ "${IS_SANDBOX:-}" != "1" ]]; then
  echo "Run this command inside the airlock sandbox" >&2
  exit 1
fi

echo "Disk before:"
df -h "$CACHE_DIR" | tail -n 1

# kache skips each target that a running build holds. A failed step must
# not stop the steps after it.
echo "Removing targets of deleted worktrees..."
kache clean --orphans --yes || true
echo "Removing obsolete build units..."
kache clean --units --yes || true
echo "Removing targets that no build used for ${AGE}..."
kache clean --stale "$AGE" --yes || true
echo "Evicting cache entries over the budget..."
kache gc || true

echo "Disk after:"
df -h "$CACHE_DIR" | tail -n 1
