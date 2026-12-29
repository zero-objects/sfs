#!/usr/bin/env bash
# uninstall.sh — remove the sfs OS-integration layer.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${1:-/usr/local}"
SBIN="$PREFIX/sbin"
[ "$(id -u)" = 0 ] || { echo "must run as root" >&2; exit 1; }

rm -f /sbin/mkfs.sfs /sbin/fsck.sfs /sbin/mount.sfs
rm -f "$PREFIX/bin/sfs" "$SBIN/sfsd" "$SBIN/sfs-blkid-probe" "$SBIN/sfs-maintain" "$SBIN/sfs-mount" "$SBIN/sfsctl"
[ ! -L /sbin/sfs-mount ] || rm -f /sbin/sfs-mount
rm -f /lib/udev/rules.d/62-sfs.rules
udevadm control --reload 2>/dev/null || true
for u in sfsd.socket sfsd.service sfs-maintain@.service sfs-maintain@.timer; do
    systemctl disable --now "$u" 2>/dev/null || true
    rm -f /etc/systemd/system/"$u"
done
systemctl daemon-reload 2>/dev/null || true
"$HERE/dkms-remove.sh"
echo "uninstall.sh: removed binaries, udev rule, units and the DKMS module (left /etc/sfs/*.conf and /var/lib/sfs in place)."
