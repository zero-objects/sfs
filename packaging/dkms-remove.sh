#!/usr/bin/env bash
# dkms-remove.sh — take every version of the sfs module out of DKMS, and its
# sources.  Called by install.sh and uninstall.sh.
set -euo pipefail
command -v dkms > /dev/null || exit 0
for d in /var/lib/dkms/sfs/*/; do
    # Beside the versions there are links named after the kernels.
    [ -L "${d}source" ] || continue
    v=$(basename "$d")
    dkms remove -m sfs -v "$v" --all
    rm -rf "/usr/src/sfs-$v"
done
