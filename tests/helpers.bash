# Helpers that all airlock bats tests share.
# The helpers.bash of each suite loads this file.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Find the airlock binary. Order: AIRLOCK_BIN, then CARGO_TARGET_DIR, then target/.
if [[ -n "${AIRLOCK_BIN:-}" ]]; then
    AIRLOCK="$AIRLOCK_BIN"
elif [[ -n "${CARGO_TARGET_DIR:-}" && -x "$CARGO_TARGET_DIR/release/airlock" ]]; then
    AIRLOCK="$CARGO_TARGET_DIR/release/airlock"
else
    AIRLOCK="$REPO_ROOT/target/release/airlock"
fi

# -- File-level setup (runs one time for each .bats file) --

# Stop the file if the release binary does not exist.
setup_file() {
    if [[ ! -x "$AIRLOCK" ]]; then
        echo "airlock binary not found at $AIRLOCK" >&2
        echo "run: mise run build:release" >&2
        return 1
    fi
}

# -- Per-test setup/teardown --

# Root of the test temp directories. It is in .tmp/tests/ to make
# debugging easy. Set AIRLOCK_TEST_KEEP=1 to keep the temp directories.
TEST_TEMP_ROOT="$REPO_ROOT/.tmp/tests"

# Make a new data home directory in /tmp and write its path to stdout.
# run_airlock uses it as XDG_DATA_HOME. The VM sockets are in the airlock
# data directory, and a Unix socket path has a limit of 108 bytes. A data
# directory under $TEST_TEMP_ROOT can be too deep for that.
make_data_home() {
    mktemp -d /tmp/airlock-test.XXXXXX
}

# Make a new $TEST_TEMP_DIR and go into it. run_airlock uses it as HOME.
# Also make the $TEST_DATA_HOME of the test.
setup_temp_dir() {
    mkdir -p "$TEST_TEMP_ROOT"
    TEST_TEMP_DIR="$(mktemp -d "$TEST_TEMP_ROOT/XXXXXXXX")"
    TEST_DATA_HOME="$(make_data_home)"
    cd "$TEST_TEMP_DIR" || return 1
}

# Give each test its own temp directory.
setup() {
    setup_temp_dir
}

# Remove the temp, test home and data home directories of the test, unless
# AIRLOCK_TEST_KEEP=1.
teardown() {
    if [[ -n "${TEST_TEMP_DIR:-}" && -d "$TEST_TEMP_DIR.home" ]]; then
        if [[ "${AIRLOCK_TEST_KEEP:-}" != "1" ]]; then
            rm -rf "$TEST_TEMP_DIR.home"
        fi
    fi
    if [[ -n "${TEST_DATA_HOME:-}" && -d "${TEST_DATA_HOME:-}" ]]; then
        if [[ "${AIRLOCK_TEST_KEEP:-}" != "1" ]]; then
            rm -rf "$TEST_DATA_HOME"
        fi
    fi
    if [[ -n "$TEST_TEMP_DIR" && -d "$TEST_TEMP_DIR" ]]; then
        if [[ "${AIRLOCK_TEST_KEEP:-}" != "1" ]]; then
            rm -rf "$TEST_TEMP_DIR"
        fi
    fi
}

# -- Run airlock in an isolated environment --

# Run airlock with HOME set to $TEST_HOME or the temp directory, so that it
# does not read ~/.airlock of the real home. XDG_DATA_HOME is set to
# $TEST_DATA_HOME or $FILE_DATA_HOME, so that it does not use the real
# airlock data directory. AIRLOCK_INTERNAL_TESTING is set only after
# use_test_vmm. Color output and backtraces are off. Stdin is /dev/null, so
# there is no terminal.
# Sets $status, $output and $lines, as the bats "run" command does.

run_airlock() {
    local _home="${TEST_HOME:-${TEST_TEMP_DIR:-$FILE_TEMP_DIR}}"
    local _output
    _output="$(env XDG_DATA_HOME="${TEST_DATA_HOME:-$FILE_DATA_HOME}" \
        AIRLOCK_INTERNAL_TESTING="${TEST_VMM:-}" \
        NO_COLOR=1 \
        HOME="$_home" \
        RUST_BACKTRACE=0 \
        "$AIRLOCK" "$@" </dev/null 2>&1)" && status=0 || status=$?
    # Remove carriage returns. airlock writes \r\n for raw terminal mode.
    output="${_output//$'\r'/}"
    IFS=$'\n' read -r -d '' -a lines <<< "$output" || true
}

# Write to stdout the airlock data directory that run_airlock uses. The VM
# tests set it in the user settings. Else macOS ignores XDG_DATA_HOME and
# uses a directory in HOME.
data_dir() {
    if [[ -n "${FILE_DATA_HOME:-}" ]]; then
        echo "$FILE_DATA_HOME/airlock"
    elif [[ "$(uname)" == "Darwin" ]]; then
        echo "${TEST_HOME:-${TEST_TEMP_DIR:-$FILE_TEMP_DIR}}/Library/Application Support/airlock"
    else
        echo "${TEST_DATA_HOME:-$FILE_DATA_HOME}/airlock"
    fi
}

# Use the VM backend `test` in the next airlock runs of the test. It runs
# the sandbox processes as host processes, so a start needs no KVM and no
# VM. It is NOT a sandbox: give it no packs or only harmless test packs,
# because their install scripts run on the host.
# Sets $TEST_HOME to a new home next to the project, with the backend and
# the current data directory in its settings. The home must not be the
# project directory or in it, else start refuses the project. Sets
# $TEST_VMM, so that run_airlock sets AIRLOCK_INTERNAL_TESTING.
use_test_vmm() {
    local data
    # Get the data directory before the change of home. On macOS it is in
    # the home.
    data="$(data_dir)"
    TEST_HOME="$TEST_TEMP_DIR.home"
    TEST_VMM=1
    mkdir -p "$TEST_HOME/.airlock"
    printf 'vmm = "test"\ndata_dir = "%s"\n' "$data" >"$TEST_HOME/.airlock/settings.toml"
}

# -- Assertions --

# Fail if the last command did not exit with 0.
assert_success() {
    if [[ "$status" -ne 0 ]]; then
        echo "expected success (exit 0), got exit $status" >&2
        echo "output: $output" >&2
        return 1
    fi
}

# Fail if the last command exited with 0. With an argument, fail if the
# exit code is not that value.
assert_failure() {
    local expected="${1:-}"
    if [[ -n "$expected" ]]; then
        if [[ "$status" -ne "$expected" ]]; then
            echo "expected exit $expected, got exit $status" >&2
            echo "output: $output" >&2
            return 1
        fi
    else
        if [[ "$status" -eq 0 ]]; then
            echo "expected failure (non-zero exit), got exit 0" >&2
            echo "output: $output" >&2
            return 1
        fi
    fi
}

# Fail if $output does not contain the text.
assert_output_contains() {
    local substr="$1"
    if [[ "$output" != *"$substr"* ]]; then
        echo "expected output to contain: $substr" >&2
        echo "actual output: $output" >&2
        return 1
    fi
}

# Fail if $output contains the text.
assert_output_not_contains() {
    local substr="$1"
    if [[ "$output" == *"$substr"* ]]; then
        echo "expected output NOT to contain: $substr" >&2
        echo "actual output: $output" >&2
        return 1
    fi
}

# Fail if no line of $output matches the extended regex.
assert_output_matches() {
    local pattern="$1"
    if ! echo "$output" | grep -qE "$pattern"; then
        echo "expected output to match: $pattern" >&2
        echo "actual output: $output" >&2
        return 1
    fi
}

# -- Config file helpers --

# Write the argument to airlock.toml in the current directory.
write_config() {
    printf '%s\n' "$1" > airlock.toml
}

# Write the argument to airlock.local.toml in the current directory.
write_local_config() {
    printf '%s\n' "$1" > airlock.local.toml
}

# -- Sandbox state helpers --
#
# All sandboxes are in the data directory, and the registry maps each project
# to its sandbox. Only "airlock start" makes a registry entry. Thus these
# helpers run start with the VM backend `test` and a cached fake image, so
# that no VM boots and no network is necessary. Then the helpers write the
# record files into the sandbox directory.

# Digest of the fake image that cache_test_image writes.
TEST_IMAGE_DIGEST="sha256:$(printf '0%.0s' {1..63})1"

# Image reference of the fake image, pinned to its digest. A start takes it
# from the cache with no network request.
TEST_IMAGE="airlock-test.invalid/cached@$TEST_IMAGE_DIGEST"

# Write the fake image $TEST_IMAGE to the image cache of the data directory.
# The image has one empty layer. A start with it does not boot a usable VM.
cache_test_image() {
    local oci layer hex="${TEST_IMAGE_DIGEST#sha256:}"
    oci="$(data_dir)/oci"
    layer="3.$(printf '0%.0s' {1..63})2"
    mkdir -p "$oci/images" "$oci/layers/$layer"
    printf '{"schema": "v3", "image_id": "%s", "name": "%s", "image_layers": ["%s"], "container_home": "/root", "uid": 0, "gid": 0, "cmd": ["/bin/sh"], "env": [], "user": ""}\n' \
        "$TEST_IMAGE_DIGEST" "$TEST_IMAGE" "$layer" >"$oci/images/$hex"
}

# Make the sandbox of the current project, with no disk, and set $BOX_DIR to
# its directory. Keep the sandbox if it exists. Keep airlock.toml of the
# project. The start uses the VM backend `test` and the home of
# use_test_vmm. The home and the user config of the test stay as they are
# for the next runs.
make_box() {
    run_airlock sandboxes info --json
    if [[ "$status" -ne 0 ]]; then
        local saved=""
        if [[ -e airlock.toml ]]; then
            saved="$(mktemp "$TEST_TEMP_DIR/config.XXXXXX")"
            mv airlock.toml "$saved"
        fi
        # The cached image lets start run with no network. The config has
        # no packs, so no install script runs on the host.
        cache_test_image
        write_config "[vm]
image = \"$TEST_IMAGE\""
        # Local copies keep the change of home and backend in this
        # function. run_airlock sees them.
        local TEST_HOME="${TEST_HOME:-}" TEST_VMM="${TEST_VMM:-}"
        use_test_vmm
        run_airlock --quiet start --yes -- true
        rm -f airlock.toml
        if [[ -n "$saved" ]]; then
            mv "$saved" airlock.toml
        fi
        assert_success || return 1
        run_airlock sandboxes info --json
        assert_success || return 1
        BOX_DIR="$(sed -n 's/^ *"dir": "\(.*\)",$/\1/p' <<<"$output")"
        [[ -d "$BOX_DIR" ]] || return 1
        # Remove the files of the run: the box must be as new, with no disk,
        # image or config of a last run.
        rm -rf "$BOX_DIR"/disk.* "$BOX_DIR/image" "$BOX_DIR/run.json" \
            "$BOX_DIR/ca.json" "$BOX_DIR/overlay"
        return 0
    fi
    BOX_DIR="$(sed -n 's/^ *"dir": "\(.*\)",$/\1/p' <<<"$output")"
    [[ -d "$BOX_DIR" ]] || return 1
}

# Make a sandbox disk in the sandbox of the current project, with the disk
# id [1, 2].
make_sandbox_disk() {
    make_box || return 1
    truncate -s 1M "$BOX_DIR/disk.img"
    echo 00000000000000010000000000000002 >"$BOX_DIR/disk.id"
}

# Write installs.json of the sandbox of the current project for the disk
# [1, 2], with one install record for each "pack=status" argument. A "kept"
# record is also confirmed.
write_installs() {
    local fp packs="" sep="" arg record
    make_box || return 1
    fp="$(printf 'a%.0s' {1..64})"
    for arg in "$@"; do
        record="\"status\": \"${arg#*=}\""
        if [[ "${arg#*=}" == kept ]]; then
            record+=", \"confirmed\": true"
        fi
        packs+="$sep\"${arg%%=*}\": { $record, \"fingerprint\": \"$fp\", \"at\": 1 }"
        sep=", "
    done
    printf '{ "version": 1, "disk": [1, 2], "image_id": "sha256:1", "packs": { %s } }\n' "$packs" \
        >"$BOX_DIR/installs.json"
}

# Make a sandbox in the project directory, as older airlock versions made
# it, with a disk that has the disk id [1, 2]. The next start offers to
# re-create it. It is not registered.
make_legacy_sandbox() {
    mkdir -p .airlock/sandbox
    truncate -s 1M .airlock/sandbox/disk.img
    echo 00000000000000010000000000000002 >.airlock/sandbox/disk.id
}
