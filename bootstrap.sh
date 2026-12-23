#!/usr/bin/env bash
# Keep the call at the end so a partial download cannot start installation.
set -euo pipefail
main() {
    [[ $EUID -eq 0 ]] || { echo "Bitte als root auf dem Proxmox-Host starten." >&2; exit 1; }
    umask 077
    tmp=$(mktemp -d)
    trap 'rm -rf -- "$tmp"' EXIT
    curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 \
        https://codeload.github.com/pfurpass/NatLatch/tar.gz/refs/heads/master -o "$tmp/source.tar.gz"
    tar -xzf "$tmp/source.tar.gz" -C "$tmp" --no-same-owner
    cd "$tmp/NatLatch-master"
    bash install.sh "$@"
}
main "$@"
