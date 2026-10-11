# GitHub: the GitHub CLI (`gh`) from the official release, and the SSH
# client with the GitHub host keys.
#
# Sources:
# - https://github.com/cli/cli/releases (gh_<ver>_linux_<amd64|arm64>.tar.gz
#   with gh_<ver>_linux_<arch>/bin/gh, and gh_<ver>_checksums.txt)
# - https://cli.github.com/manual/gh_auth_setup-git (`gh auth setup-git`
#   writes an empty helper to reset the list, then
#   `!gh auth git-credential`, for github.com)
# - https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints
#   (the host keys. Only the Ed25519 key is added here. It is the key
#   that the page lists, and ssh prefers it.)
# - https://pkgs.alpinelinux.org/package/v3.24/main/x86_64/openssh-client-default
#   (provides the name "openssh-client")
#
# No sha pin: the script checks the download against the checksums file of
# the release.
#
# Args:
#  - cli: install gh and set it as the git credential helper for github.com
#  - allow-ssh: install the SSH client and add the GitHub host keys

_gh_bin=/usr/local/bin/gh
_gh_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

_cli=${AIRLOCK_PACK_ARG_CLI:-true}
_ssh=${AIRLOCK_PACK_ARG_ALLOW_SSH:-true}

case "$_cli" in
    true | false) ;;
    *) fail 13 "arg cli must be true or false" ;;
esac
case "$_ssh" in
    true | false) ;;
    *) fail 13 "arg allow-ssh must be true or false" ;;
esac

# fetch_gh <tag> <asset>: download a release asset to $PACK_TMP and check
# it against the checksums file of the release.
fetch_gh() {
    _fg_url="https://github.com/cli/cli/releases/download/$1"
    fetch "$_fg_url/$2" "$PACK_TMP/$2"
    if [ ! -f "$PACK_TMP/gh_checksums.txt" ]; then
        fetch "$_fg_url/gh_${1#v}_checksums.txt" "$PACK_TMP/gh_checksums.txt"
    fi
    _fg_want=$(awk -v f="$2" '$2 == f { print $1 }' "$PACK_TMP/gh_checksums.txt" 3>&-)
    _fg_got=$(sha256sum "$PACK_TMP/$2" 3>&-) || fail 12 "sha256sum failed: $2"
    _fg_got=${_fg_got%% *}
    if [ -z "$_fg_want" ] || [ "$_fg_got" != "$_fg_want" ]; then
        rm -f "$PACK_TMP/$2"
        fail 12 "checksum mismatch: $2 (want ${_fg_want:-none}, got $_fg_got)"
    fi
}

_n=0
[ "$_cli" = true ] && _n=$((_n + 1))
[ "$_ssh" = true ] && _n=$((_n + 1))
# At least one step: the host needs a count of 1 or more.
[ "$_n" -gt 0 ] || _n=1
airlock_steps "$_n"
if [ "$_n" = 1 ] && [ "$_cli" = false ] && [ "$_ssh" = false ]; then
    airlock_status "nothing to install"
fi

if [ "$_cli" = true ]; then
    airlock_status "installing cli"
    case "$ARCH" in
        x86_64) _gh_arch=amd64 ;;
        aarch64) _gh_arch=arm64 ;;
    esac
    pkg_install ca-certificates curl

    if [ -x "$_gh_bin" ] && "$_gh_bin" --version </dev/null >/dev/null 2>&1 3>&-; then
        log "gh is already installed"
    else
        # One tag for the asset and the checksums file.
        github_latest_tag cli/cli
        case "$TAG" in
            v[0-9]*) ;;
            *) fail 12 "unexpected latest gh release: $TAG" ;;
        esac
        _gh_dir="gh_${TAG#v}_linux_$_gh_arch"
        log "downloading gh $TAG"
        fetch_gh "$TAG" "$_gh_dir.tar.gz"
        log "installing gh $TAG"
        # tar as root keeps the owner of the archive. Thus write a new
        # root-owned file.
        mkdir -p /usr/local/bin
        rm -f "$_gh_bin.new"
        if ! tar -xzOf "$PACK_TMP/$_gh_dir.tar.gz" "$_gh_dir/bin/gh" >"$_gh_bin.new" 3>&-; then
            rm -f "$_gh_bin.new"
            fail 12 "could not unpack $_gh_dir.tar.gz"
        fi
        rm -f "$PACK_TMP/$_gh_dir.tar.gz"
        chmod 755 "$_gh_bin.new"
        mv -f "$_gh_bin.new" "$_gh_bin"
    fi
    "$_gh_bin" --version </dev/null 3>&- || fail 12 "gh --version failed"

    # Same config as `gh auth setup-git`, but system wide. The empty
    # value resets helpers from other config files. Replace the entries,
    # so a repeated run keeps one pair.
    if command -v git >/dev/null 2>&1; then
        for _gh_host in github.com gist.github.com; do
            _gh_cfg="credential.https://$_gh_host.helper"
            git config --system --unset-all "$_gh_cfg" 3>&- || :
            git config --system --add "$_gh_cfg" "" 3>&-
            git config --system --add "$_gh_cfg" "!$_gh_bin auth git-credential" 3>&-
        done
    else
        log "git is not installed: skip the git credential helper"
    fi
fi

if [ "$_ssh" = true ]; then
    airlock_status "installing ssh"
    # "openssh-client" is a virtual name on Alpine. apk picks
    # openssh-client-default.
    pkg_install openssh-client
    mkdir -p /etc/ssh
    # Add only the lines that are missing. The port 443 host has the same
    # key as github.com.
    for _gh_host in github.com "[ssh.github.com]:443"; do
        if ! grep -qsF "$_gh_host $_gh_key" /etc/ssh/ssh_known_hosts 3>&-; then
            printf '%s %s\n' "$_gh_host" "$_gh_key" >>/etc/ssh/ssh_known_hosts
        fi
    done
    chmod 644 /etc/ssh/ssh_known_hosts
    ssh -V </dev/null 3>&- || fail 11 "ssh -V failed"
fi
