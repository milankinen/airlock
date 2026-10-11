-- GitHub pack: the `gh` CLI with a host-side sign-in, and git over SSH.

if pack.args["cli"] then
    config.network = {
        -- The github service owns the sign-in and API hosts. airlock
        -- allows them, keeps the real tokens on the host and gives `gh`
        -- only surrogates. `gh auth login` opens the sign-in page in the
        -- host browser.
        services = {
            github = true,
        },
    }

    config.env = {
        -- The setup script installs `gh` in /usr/local/bin, which the
        -- sandbox user cannot change. Thus the update check cannot work.
        GH_NO_UPDATE_NOTIFIER = "1",
    }

    -- `gh` keeps its sign-in state in the pack directory on the host,
    -- shared by the sandboxes that use this pack.
    config.mounts = {
        ["gh-config"] = {
            source = pack.directory .. "/gh",
            target = "~/.config/gh",
            missing = "create-dir",
        },
    }
end

if pack.args["allow-ssh"] then
    config.network = config.network or {}
    config.network.rules = {
        -- SSH is not HTTP. Skip all detection and relay the bytes. The
        -- sandbox checks the host keys itself (see the setup script).
        -- Port 443 on ssh.github.com is for networks that block port 22.
        ["github-ssh"] = {
            allow = { "github.com:22", "ssh.github.com:443" },
            passthrough = true,
        },
    }
end
