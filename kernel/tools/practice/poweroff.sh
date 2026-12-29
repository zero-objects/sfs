#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
# Files that fsync() returned for are there after the machine stopped at once.
#
#   poweroff.sh write <programs> <work dir>   writes until the machine is gone;
#       prints "<cipher> <file> <sha256>" after each fsync.  Keep this output on
#       another machine, and stop this one hard (echo b > /proc/sysrq-trigger).
#   poweroff.sh check <programs> <work dir> < output of write
#       opens each container in the kernel, with FUSE and with fsck.sfs, and
#       compares.  Exit 0: everything is there.
#
# Only for a virtual machine.  Needs root, the module, and the programs sfs,
# mkfs.sfs, mount.sfs, fsck.sfs and sfs-mount in <programs>.
export LC_ALL=C
[ $# = 3 ] || { sed -n '3,14s/^# \{0,1\}//p' "$0"; exit 2; }
BIN=$(cd "$2" && pwd) || exit 2; W=$3; mkdir -p "$W"; W=$(cd "$W" && pwd); export PATH=$BIN:$PATH
CIPHERS="none xts gcm"; rc=0
ok() { echo "ok    $*"; }
bad() { echo "FAIL  $*"; rc=1; }
up() { # cipher [options]
  mkdir -p "$W/$1"; L=$(losetup -f --show "$W/$1.sfs") && mount.sfs "$L" "$W/$1" -o "key-file=$W/key$2"; }

writer() { # cipher: small and large files, each complete before its line; noise beside them
  local c=$1 m=$W/$1 i f
  ( i=0; while :; do i=$((i + 1)); head -c $((RANDOM * 40)) /dev/urandom > "$m/noise$((i % 9))"; mv "$m/noise$((i % 9))" "$m/moved$((i % 5))"
      [ $((i % 7)) = 0 ] && rm -f "$m/moved$((i % 5))"; done 2> /dev/null ) &
  i=0; while :; do i=$((i + 1)); f=d$((i % 13))/f$i; mkdir -p "$m/d$((i % 13))"
    head -c $((RANDOM * (i % 4 == 0 ? 90 : 1) + 1)) /dev/urandom > "$m/$f" && sync "$m/$f" "$m/d$((i % 13))" &&
      echo "$c $f $(sha256sum < "$m/$f" | cut -c1-64)"
    # Written over in place, longer and shorter: the last line for a file counts.
    [ $((i % 5)) = 0 ] && { head -c 5000 /dev/urandom | dd of="$m/$f" bs=1 seek=$((RANDOM % 9000)) conv=notrunc status=none; echo "$c $f changing"
      sync "$m/$f" && echo "$c $f $(sha256sum < "$m/$f" | cut -c1-64)"; }
  done; }

case $1 in
write)
  head -c 32 /dev/urandom > "$W/key"; sync "$W/key" "$W"
  for c in $CIPHERS; do mkfs.sfs -c $c --key-file "$W/key" "$W/$c.sfs" 500M > /dev/null && up $c || { bad "mount $c"; exit 1; }; done
  for c in $CIPHERS; do writer $c & done; wait ;;
check)
  cat > "$W/list"; dmesg -C
  # A file whose last line is "changing" is one of its two states: not compared.
  for c in $CIPHERS; do awk -v c=$c '$1 == c && NF == 3 {s[$2] = $3} END {for (f in s) if (length(s[f]) == 64) print s[f] "  " f}' "$W/list" > "$W/$c.sum"
    n=$(grep -c . "$W/$c.sum"); [ "$n" -gt 0 ] || bad "$c: no files in the list"
    cp "$W/$c.sfs" "$W/$c-fuse.sfs"
    if up $c; then
      (cd "$W/$c" && sha256sum --quiet -c "$W/$c.sum") > "$W/out" 2>&1 && ok "$c: kernel: $n files as fsync left them" || { bad "$c: kernel"; head -5 "$W/out"; }
      find "$W/$c" -type f -exec cat {} + > /dev/null 2> "$W/out" && ok "$c: kernel: every file can be read" || { bad "$c: kernel: read"; head -5 "$W/out"; }
      echo after > "$W/$c/after" && sync "$W/$c/after" && ok "$c: kernel: can be written" || bad "$c: kernel: write"
      umount "$W/$c"; losetup -d "$L"
    else bad "$c: kernel mount"; fi
    fsck.sfs -n --key-file "$W/key" "$W/$c.sfs" > "$W/out" 2>&1 && ok "$c: fsck.sfs" || { bad "$c: fsck.sfs"; tail -5 "$W/out"; }
    # The other copy never saw the kernel after the stop.
    sfs-mount "$W/$c-fuse.sfs" "$W/$c" --key-file "$W/key" > "$W/fuse.log" 2>&1 & p=$!
    for _ in $(seq 600); do grep -q " $W/$c fuse" /proc/mounts && break; kill -0 $p 2> /dev/null || break; sleep 0.1; done
    (cd "$W/$c" && sha256sum --quiet -c "$W/$c.sum") > "$W/out" 2>&1 && ok "$c: FUSE: $n files as fsync left them" || { bad "$c: FUSE"; head -5 "$W/out" "$W/fuse.log"; }
    kill -TERM $p; wait $p || bad "$c: sfs-mount: exit $?"
  done
  dmesg | grep -E "sfs: .*(error|cannot|could not|damaged)|BUG|WARNING|Oops|KASAN|possible" > "$W/out" && { bad "kernel log"; head "$W/out"; } || ok "nothing in the kernel log"
  exit $rc ;;
*) echo "write or check"; exit 2 ;;
esac
