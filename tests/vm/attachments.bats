#!/usr/bin/env bats

load helpers

# File drops through a sandbox terminal. A PTY driver pastes host paths and
# the guest checks what it gets.

setup_file() {
    vm_setup_file
    # The drop dir must not be under .tmp, because hidden paths are refused.
    # The data home is in /tmp and teardown_file removes it.
    DROP_DIR="$FILE_DATA_HOME/drops"
    OUTSIDE_FILE="$TEST_HOME/outside.png"
    export DROP_DIR OUTSIDE_FILE
    mkdir -p "$DROP_DIR" "$TEST_HOME/.airlock"
    echo "not allowed" > "$OUTSIDE_FILE"
    # Append, so that the data_dir of the shared setup stays.
    cat >> "$TEST_HOME/.airlock/settings.toml" <<EOF
[vault]
storage = "disabled"

[terminal.file_drop]
allow = ["$DROP_DIR/*"]
EOF
    cat > airlock.toml <<'EOF'
[vm]
EOF
}

# Run the PTY driver in the given terminal mode.
drop_files() {
    run python3 "$REPO_ROOT/tests/vm/attachments.py" "$AIRLOCK" "$1" \
        "$FILE_TEMP_DIR/project" "$TEST_HOME" "$FILE_DATA_HOME" \
        "$DROP_DIR" "$OUTSIDE_FILE"
}

# Test that the raw terminal copies allowed files and keeps other paths.
#   1. Paste two allowed files with a CR between them
#   2. Check that the guest gets two read-only copies
#   3. Paste a file outside the allowlist and check that it is unchanged
#   4. Check that no copy stays after shutdown
@test "file drops through raw terminal copy allowed files only" {
    drop_files raw
    assert_success
}

# Test the same flow through the monitor, which reads the paste itself and
# sends it to the sandbox again.
#   1. Do the raw terminal flow with --monitor
@test "file drops through monitor copy allowed files only" {
    drop_files monitor
    assert_success
}

# Test the same flow in an airlock exec session of a running sandbox.
#   1. Start a sandbox without a terminal
#   2. Do the raw terminal flow with airlock exec
@test "file drops through airlock exec copy allowed files only" {
    drop_files exec
    assert_success
}
