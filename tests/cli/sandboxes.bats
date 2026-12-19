#!/usr/bin/env bats

load helpers

# The `ls`, `info` and `rm` commands with ids. A sandbox needs a
# start, so the helpers make it with a start that stops at the image pull.

setup() {
    setup_temp_dir
}

# Test that the list is empty when there is no registered sandbox, also when
# the project has an old sandbox in its directory. The second run uses the
# `list` alias, so that scripts continue to work.
#   1. Run ls in an empty directory and check the message
#   2. Make an old sandbox in the project, run `list` and check the message
@test "ls without registered sandboxes is empty" {
    run_airlock ls
    assert_success
    assert_output_contains "No sandboxes in"

    make_legacy_sandbox
    run_airlock list
    assert_success
    assert_output_contains "No sandboxes in"
}

# Test that `airlock info` and its alias `show` print the same details of
# the sandbox, that the list has the sandbox and that JSON has the sandbox
# fields. Nothing changes.
#   1. Make a sandbox disk with an install record
#   2. Run info and check the sandbox directory and the pack
#   3. Run show and check that the output is the same
#   4. Run info --json and check the project and the pack
#   5. Check that the record file is still there and that the project has no
#      .airlock directory
#   6. Run ls and check that it has the project
@test "info and show print same sandbox details" {
    make_sandbox_disk
    write_installs mise=installed
    run_airlock info
    assert_success
    assert_output_contains "Sandbox:  $BOX_DIR"
    assert_output_contains "mise — installed, removed from config"
    local expected="$output"

    run_airlock show
    assert_success
    [[ "$output" == "$expected" ]]

    run_airlock info --json
    assert_success
    assert_output_contains "\"project\": \"$PWD\""
    assert_output_contains '"mise": "installed"'
    [[ -e "$BOX_DIR/installs.json" ]]
    [[ ! -e .airlock ]]

    run_airlock ls
    assert_success
    assert_output_contains "$PWD"
}

# Test that info, rm and stop fail for a sandbox that does not exist.
#   1. Run info in an empty directory and check the error
#   2. Run info, rm and stop with an id that is not registered, and with a
#      path in place of an id, and check the errors
@test "info, rm and stop of missing sandbox fail" {
    run_airlock info
    assert_failure 1
    assert_output_contains "no sandbox for $PWD"

    for id in abcdefgh ../etc; do
        run_airlock info "$id"
        assert_failure 1
        assert_output_contains "no sandbox $id"

        run_airlock rm -f "$id"
        assert_failure 1
        assert_output_contains "no sandbox $id"

        run_airlock stop "$id"
        assert_failure 1
        assert_output_contains "no sandbox $id"
    done
}

# Test that the deprecated `sandboxes` command still works and warns. Old
# scripts need it.
#   1. Run `sandboxes list` and check that it lists like `ls`
#   2. Check that the output has the deprecation warning
@test "deprecated sandboxes list works and prints deprecation warning" {
    run_airlock sandboxes list
    assert_success
    assert_output_contains "No sandboxes in"
    assert_output_contains "deprecated"
}

# Test that rm with an id removes that sandbox from another directory, and
# that the deprecated `sandboxes rm` names the new command in its warning.
#   1. Make a sandbox and go to another directory
#   2. Run `sandboxes rm -f <id>` and check the warning and the removal
#   3. Run ls and check that it is empty
@test "rm with id removes sandbox from other directory" {
    make_sandbox_disk
    local id
    id="$(basename "$BOX_DIR")"
    mkdir -p "$TEST_TEMP_DIR/other"
    cd "$TEST_TEMP_DIR/other"

    run_airlock sandboxes rm -f "$id"
    assert_success
    assert_output_contains "use \`airlock rm\` instead"
    assert_output_contains "Sandbox $id removed"
    [[ ! -e "$BOX_DIR" ]]

    run_airlock ls
    assert_output_contains "No sandboxes in"
}
