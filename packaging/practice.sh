#!/usr/bin/env bash
# practice.sh — practice test of the installation, in a virtual machine and as
# root: installs, uses what was installed, uninstalls.
#
#   practice.sh <work directory>
#
# Needs the release binaries in target/release and kernel/tools/sfsctl
# (install.sh runs with --no-build), dkms, the headers of the running kernel,
# systemd and python3.  A line "FAIL" and exit code 1 on failure.
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p "$1" && W="$(cd "$1" && pwd)" || exit 2
M=$W/mnt; fail=0; mkdir -p "$M"
check() { local what=$1; shift; if "$@" > "$W/out" 2>&1; then echo "ok    $what"; else echo "FAIL  $what"; tail -n 8 "$W/out"; fail=1; fi; }
is() { [ "$1" = "$2" ] || { echo "is \"$1\", not \"$2\""; return 1; }; }
ask() { python3 - "$@" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(20); s.connect('/run/sfs/sfsd.sock'); f = s.makefile('rw')
for line in sys.argv[1:]:
    f.write(line + '\n'); f.flush(); print(f.readline().strip())
PY
}
V=$(sed -n 's/^PACKAGE_VERSION="\(.*\)"$/\1/p' "$HERE/../kernel/dkms.conf")

# An older version is there, as 1.0.0-rc.2 left it: module 0.1.
rmmod sfs 2> /dev/null; O=/usr/src/sfs-0.1; mkdir -p $O
printf '#include <linux/module.h>\nMODULE_LICENSE("GPL");\nMODULE_DESCRIPTION("old");\n' > $O/sfs.c; echo 'obj-m := sfs.o' > $O/Kbuild
cat > $O/dkms.conf <<'CONF'
PACKAGE_NAME="sfs"
PACKAGE_VERSION="0.1"
BUILT_MODULE_NAME[0]="sfs"
DEST_MODULE_LOCATION[0]="/kernel/fs/sfs"
AUTOINSTALL="yes"
MAKE[0]="make -C ${kernel_source_dir} M=${dkms_tree}/sfs/0.1/build modules"
CLEAN="true"
CONF
check "an older module" sh -c 'dkms add -m sfs -v 0.1 && dkms install -m sfs -v 0.1 && modinfo -F description sfs | grep -qx old'

for n in first second; do check "install.sh --dkms, $n time" "$HERE/install.sh" --no-build --dkms; done
check "only version $V in DKMS" is "$(dkms status | sed 's/[,:].*//' | sort -u)" "sfs/$V"
check "the module is the new one" sh -c 'modinfo -F alias sfs | grep -qx fs-sfs && ! modinfo -F description sfs | grep -qx old'

head -c 32 /dev/urandom > /etc/sfs/practice.key
check "mkfs.sfs" mkfs.sfs --key-file /etc/sfs/practice.key -L practice "$W/c.sfs" 256M
L=$(losetup -f --show "$W/c.sfs"); udevadm settle
check "lsblk -f names it" is "$(lsblk -dnro FSTYPE,LABEL "$L")" "sfs practice"
U=$(lsblk -dno UUID "$L"); check "/dev/disk/by-uuid" is "$(readlink -f "/dev/disk/by-uuid/$U")" "$L"
check "mount -t sfs UUID=…, the module loads itself" mount -t sfs -o key-file=/etc/sfs/practice.key "UUID=$U" "$M"
check "by the kernel module" is "$(findmnt -no FSTYPE "$M")" sfs
check "a file" sh -c "echo one > '$M/f' && sync '$M/f' && grep -qx one '$M/f'"
S="sfs-maintain@$(systemd-escape -p "$M")"
check "sfs-maintain@.service" systemctl start "$S.service"
check "it ran evict and trim" sh -c "journalctl -u '$S.service' --no-pager | grep 'rc=0'"
check "sfs-maintain@.timer" systemctl enable --now "$S.timer"; systemctl disable --now "$S.timer" 2> /dev/null
check "umount" umount "$M"

printf 'SFSD_CONTAINER=/dev/disk/by-uuid/%s\nSFSD_ARGS=--key-file /etc/sfs/practice.key --alias 1\n' "$U" > /etc/sfs/sfsd.conf
check "sfsd.socket" systemctl start sfsd.socket
check "sfsd starts with the first client" is "$(ask PING 'READ /f' 2>&1 | tr '\n' ' ')" "OK pong OK 4 6f6e650a "
P=$(systemctl show -p MainPID --value sfsd.service); [ "$P" -gt 1 ] && kill -KILL "$P"; sleep 4
check "and is there again after a crash" is "$(ask 'WRITE /f 0 74776f' 'READ /f' 2>&1 | tr '\n' ' ')" "OK written 3 OK 4 74776f0a "
systemctl stop sfsd.socket sfsd.service
check "sfs gc" sfs gc --key-file /etc/sfs/practice.key "$L"
check "fsck.sfs" fsck.sfs -n --key-file /etc/sfs/practice.key "$L"
losetup -d "$L"; mv /etc/sfs/practice.key "$W/key"

left() { dkms status; ls -d /usr/src/sfs-* /sbin/*.sfs /sbin/sfs-mount /usr/local/bin/sfs /usr/local/sbin/sfs* /etc/systemd/system/sfs* /lib/udev/rules.d/62-sfs.rules "$W"/p/*/* 2> /dev/null; modinfo -n sfs 2> /dev/null; }
rmmod sfs 2> /dev/null
check "uninstall.sh" "$HERE/uninstall.sh"
check "nothing is left" is "$(left)" ""
check "install.sh --prefix" "$HERE/install.sh" --no-build --prefix "$W/p"
check "units and udev rule name that place" is "$(grep -ho '[^ ="]*/sbin/sfs[a-z-]*' /etc/systemd/system/sfs* /lib/udev/rules.d/62-sfs.rules | sort -u | tr '\n' ' ')" "$W/p/sbin/sfs-blkid-probe $W/p/sbin/sfs-maintain $W/p/sbin/sfsd "
check "mount.sfs finds sfs-mount there" mount.sfs "$W/c.sfs" "$M" -o "fuse,ro,key-file=$W/key"; umount "$M"
check "uninstall.sh of it" "$HERE/uninstall.sh" "$W/p"
check "nothing is left of it" is "$(left)" ""
exit $fail
