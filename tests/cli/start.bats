#!/usr/bin/env bats

load helpers

# The start command up to the image pull: config checks, pack changes and
# install state. Most tests use an image that does not exist, so start
# stops at the image pull and no VM boots. Tests with packs must stop
# there: the VM backend `test` runs install scripts on the host.

# A config with an image that does not exist. The lookup is in docker only,
# so start stops at the image step without network access.
BAD_IMAGE='[vm.image]
name = "airlock-test.invalid/no-such-image:1"
resolution = "docker"'

# Use the VM backend `test` in each test, so that start needs no KVM. The
# KVM test uses the default backend. The data directory test sets its data
# directory through XDG_DATA_HOME, and the settings of the test home would
# override it. It stops before the backend check.
setup() {
    setup_temp_dir
    if [[ "$BATS_TEST_DESCRIPTION" != *"without KVM"* &&
        "$BATS_TEST_DESCRIPTION" != *"too long data directory"* ]]; then
        use_test_vmm
    fi
}

# Test that start without a config and without a terminal fails and does
# not make a config.
#   1. Run start in an empty directory
#   2. Check exit code 2 and the message
#   3. Check that no config file exists and that no sandbox exists
@test "start without config fails in non-interactive mode" {
    run_airlock start
    assert_failure 2
    assert_output_contains "no airlock config in $PWD, run \`airlock start\` in a terminal, or create airlock.toml"
    [[ ! -e airlock.toml ]]
    run_airlock sandboxes list
    assert_output_contains "No sandboxes in"
}

# Test that start refuses to continue when a sandbox exists but its config
# is gone, so that it does not use a sandbox with the wrong config.
#   1. Make a sandbox disk, run start and check the error
#   2. Remove the disk and keep only install records
#   3. Run start again and check the same error
@test "start with sandbox state but no config fails" {
    make_sandbox_disk
    run_airlock start
    assert_failure 2
    assert_output_contains "sandbox in $PWD has no config, restore"
    assert_output_contains "restore airlock.toml or $BOX_DIR/airlock.toml, or run \`airlock rm\`"

    rm "$BOX_DIR"/disk.*
    echo '{}' >"$BOX_DIR/installs.json"
    run_airlock start
    assert_failure 2
    assert_output_contains "sandbox in $PWD has no config, restore"
}

# Test that start reports config errors and does not change the config
# file.
#   1. Run start with broken TOML, an unknown preset, a bad presets value
#      and an unknown pack key
#   2. Check exit code 2 and each error message
#   3. Check that airlock.toml is not changed
@test "start with invalid config fails without touching config" {
    assert_config_error start 'not valid toml [' "config error"
    assert_config_error start 'presets = ["does-not-exist"]' "unknown preset"
    assert_config_error start 'presets = true' \
        "$PWD/airlock.toml: \`presets\` must be a list of preset names, not true"
    assert_config_error start '[packs]
codex = { version = 1, auth = "api-key" }' \
        "\`packs.codex.auth\`: unknown key (known: version, enabled, args), put args in \`args\` (set in: $PWD/airlock.toml)"
    [[ "$(cat airlock.toml)" == '[packs]
codex = { version = 1, auth = "api-key" }' ]]
}

# Test that --quiet removes the log output of start.
#   1. Run start and check that the log shows
#   2. Run start --quiet and check that the log does not show
@test "start --quiet suppresses log output" {
    write_config "$BAD_IMAGE"
    run_airlock start
    assert_output_contains "Preparing sandbox"

    run_airlock --quiet start
    assert_failure
    assert_output_not_contains "Preparing sandbox"
}

# Test that start on Linux without /dev/kvm access fails with a clear
# message.
#   1. Skip if the host is not Linux or KVM is available
#   2. Run start and check exit code 1 and the KVM message
@test "start without KVM on Linux fails" {
    [[ "$(uname)" == "Linux" ]] || skip "Linux only"
    [[ ! -r /dev/kvm ]] || skip "KVM is available"
    write_config '[vm]'
    run_airlock start
    assert_failure 1
    assert_output_contains "KVM not available"
}

# Test that start refuses the VM backend `test` when the test env var is
# not set, because the backend is not a sandbox.
#   1. Set the backend `test` and remove the test env var
#   2. Run start and check exit code 1 and the message
@test "start with test backend and without test env var fails" {
    TEST_VMM=""
    write_config '[vm]'
    run_airlock start
    assert_failure 1
    assert_output_contains "the VM backend \`test\` is only for the tests of airlock and is not a sandbox: set AIRLOCK_INTERNAL_TESTING to use it"
}

# Test that start refuses a data directory that is too long for the VM
# sockets on Linux. Without the check, the boot fails later without a
# clear reason.
#   1. Set XDG_DATA_HOME to a deep directory
#   2. Run start
#   3. Check exit code 1 and the message with the fix
@test "start with too long data directory fails on Linux" {
    [[ "$(uname)" == "Linux" ]] || skip "Linux only"
    write_config '[vm]'
    # Keep the original value, so that teardown removes the whole directory.
    local data_home="$TEST_DATA_HOME"
    TEST_DATA_HOME="$data_home/$(printf 'd%.0s' {1..60})"
    run_airlock start
    TEST_DATA_HOME="$data_home"
    assert_failure 1
    assert_output_contains "too long"
    assert_output_contains "set a shorter data_dir"
}

# Test that --network replaces the network policy of the config.
#   1. Write a config with the cached test image and deny-by-default
#   2. Run start --verbose --network allow-always with the command `true`
#   3. Check that the rules summary shows allow-always
@test "start --network overrides config policy in verbose rules summary" {
    cache_test_image
    write_config "[vm]
image = \"$TEST_IMAGE\"

[network]
policy = \"deny-by-default\"

[network.rules.example]
allow = [\"example.com:443\"]"
    run_airlock start --verbose --network allow-always -- true
    assert_success
    assert_output_not_contains "config error"
    assert_output_contains "(policy: allow-always)"
}

# Test that a pack added to an existing disk needs a terminal or --yes,
# and start stops before the image pull.
#   1. Make a sandbox disk
#   2. Add a pack with the version as a number, then as a string
#   3. Run start (it accepts the config change) and check exit code 2, the
#      message and that no install records exist
@test "start with pack added to existing disk and no terminal fails before image pull" {
    make_sandbox_disk
    for version in '1' '"1"'; do
        write_config "$BAD_IMAGE

[packs]
python = { version = $version }"
        run_airlock start --allow-configuration-changes
        assert_failure 2
        assert_output_contains "tools changed in the sandbox (added: python), run in a terminal or pass --yes"
        assert_output_not_contains "Preparing sandbox"
        [[ ! -e "$BOX_DIR/installs.json" ]]
    done
}

# Test that a pack removed from the config needs a terminal or --yes, and
# start keeps the disk.
#   1. Make a sandbox disk with an installed mise record
#   2. Write a config without packs and run start (it accepts the config
#      change)
#   3. Check exit code 2, the message and that the disk still exists
@test "start with pack removed from existing disk and no terminal fails before image pull" {
    make_sandbox_disk
    write_installs mise=installed
    write_config "$BAD_IMAGE"
    run_airlock start --allow-configuration-changes
    assert_failure 2
    assert_output_contains "tools changed in the sandbox (removed: mise), run in a terminal or pass --yes"
    assert_output_not_contains "Preparing sandbox"
    [[ -e "$BOX_DIR/disk.img" ]]
}

# Test that packs on a new sandbox need no question, so start continues
# without a terminal. The run stops at the image pull, so no install
# script runs on the host. The VM tests check the install. A failed first
# start removes its new sandbox.
#   1. Write a config with a pack and make no disk
#   2. Run start
#   3. Check that there is no question and that the sandbox prepare starts
#   4. Check that the project has no .airlock directory and that
#      `sandboxes list` is empty
@test "start with packs and no sandbox disk asks no question without terminal" {
    write_config "$BAD_IMAGE

[packs]
python = { version = 1 }"
    run_airlock start
    assert_failure
    assert_output_not_contains "tools changed"
    assert_output_contains "Preparing sandbox"
    [[ ! -e .airlock ]]
    run_airlock sandboxes list
    assert_success
    assert_output_contains "No sandboxes in"
}

# Test that --yes re-creates a sandbox that an older version kept in the
# project directory. The old sandbox is not supported anymore. The start
# removes .airlock and goes on with a new sandbox in the data directory.
#   1. Make a legacy sandbox with install records and an unknown file, and
#      write a config
#   2. Run start with --yes and check the error, the remove message and
#      that the image step runs
#   3. Check that .airlock is gone
@test "start with --yes re-creates old project sandbox" {
    make_legacy_sandbox
    printf '{"version": 1}\n' >.airlock/sandbox/installs.json
    touch .airlock/unknown
    write_config "$BAD_IMAGE"
    run_airlock start --yes
    assert_failure
    assert_output_contains "sandbox in .airlock/sandbox is from an older airlock version and is not supported anymore"
    assert_output_contains "Old sandbox removed"
    assert_output_contains "Preparing sandbox"
    [[ ! -e .airlock ]]
}

# Test that without a terminal and without --yes, start refuses to remove a
# sandbox from the project directory, and changes nothing.
#   1. Make a legacy sandbox and write a config
#   2. Run start
#   3. Check exit code 1 and the hint
#   4. Check that the old sandbox stays and that `sandboxes list` is empty
@test "start without terminal refuses to re-create old project sandbox" {
    make_legacy_sandbox
    write_config "$BAD_IMAGE"
    run_airlock start
    assert_failure 1
    assert_output_contains "not supported anymore"
    assert_output_contains "run \`airlock start\` in a terminal, or with --yes, to remove .airlock and re-create the sandbox"
    [[ -e .airlock/sandbox/disk.img && -e .airlock/sandbox/disk.id ]]
    run_airlock sandboxes list
    assert_output_contains "No sandboxes in"
}

# Test that a list-form preset is not a pack change, so start asks no
# question on an existing disk.
#   1. Make a sandbox disk and write a config with presets = ["python"]
#   2. Run start (it accepts the config change)
#   3. Check that there is no question and that the sandbox prepare starts
@test "start with list preset on existing disk installs nothing" {
    make_sandbox_disk
    write_config "presets = [\"python\"]

$BAD_IMAGE"
    run_airlock start --allow-configuration-changes
    assert_failure
    assert_output_not_contains "tools changed"
    assert_output_contains "Preparing sandbox"
}

# Test that the claude-code list preset needs its token on the host, and
# start stops before the image pull without it.
#   1. Remove the token from the environment and write the preset
#   2. Run start
#   3. Check exit code 2 and the config error about the token
@test "start with claude-code preset and no token fails before image pull" {
    unset CLAUDE_CODE_OAUTH_TOKEN
    write_config "presets = [\"claude-code\"]

$BAD_IMAGE"
    run_airlock start
    assert_failure 2
    assert_output_contains "config error: env.CLAUDE_CODE_OAUTH_TOKEN"
    assert_output_not_contains "Preparing sandbox"
}

# Test that agent packs need no credentials in the host environment,
# because the tokens are optional. The user can sign in later.
#   1. Remove the tokens and write a config with the claude, codex and
#      copilot packs
#   2. Run start
#   3. Check that there is no config error, and that the
#      sandbox prepare starts
@test "start with agent packs and no credentials passes env check" {
    unset CLAUDE_CODE_OAUTH_TOKEN ANTHROPIC_API_KEY OPENAI_API_KEY COPILOT_GITHUB_TOKEN
    write_config "$BAD_IMAGE

[packs]
claude = { version = 1 }
codex = { version = 1 }
copilot = { version = 1 }"
    run_airlock start
    assert_failure
    assert_output_not_contains "config error"
    assert_output_contains "Preparing sandbox"
}

# Test that install records that are not valid stop start when there is
# no terminal to ask the user.
#   1. Write a config, make the sandbox and write an installs.json that is
#      not JSON
#   2. Run start
#   3. Check exit code 2 and the message, before the sandbox prepare
@test "start with corrupt install state and no terminal fails" {
    write_config "$BAD_IMAGE"
    make_box
    echo 'not json' >"$BOX_DIR/installs.json"
    run_airlock start
    assert_failure 2
    assert_output_contains "installs.json is not valid"
    assert_output_not_contains "Preparing sandbox"
}

# Test that a config that is different from the config of the last start
# stops start when there is no terminal to ask the user.
#   1. Write a config, and a copy of a different config of the last start
#   2. Run start
#   3. Check exit code 2 and the message, before the sandbox prepare
#   4. Run start --yes and check exit code 2
#   5. Run start --yes --allow-configuration-changes and check that the
#      sandbox prepare starts
@test "start with changed config and no terminal fails" {
    write_config "$BAD_IMAGE"
    make_box
    echo '{"last_run_config": {"user": [], "local": null, "project": [{"origin": "airlock.toml", "value": {"vm": {"cpus": 1}}, "legacy_presets": null}]}}' \
        >"$BOX_DIR/run.json"
    run_airlock start
    assert_failure 2
    assert_output_contains "sandbox config changed, run in a terminal"
    assert_output_not_contains "Preparing sandbox"
    run_airlock start --yes
    assert_failure 2
    assert_output_not_contains "Preparing sandbox"
    run_airlock start --yes --allow-configuration-changes
    assert_failure
    assert_output_not_contains "config changed"
    assert_output_contains "Preparing sandbox"
}
