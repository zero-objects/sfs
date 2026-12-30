#!/bin/bash
# Practice test of a real FUSE mount: the same operations in a mount and in a
# mirror on the disk, then both are compared.  Linux, needs /dev/fuse.
#
#   run.sh <programs> <work directory> [part…]
#
# <programs> holds sfs-mount, sfs, mkfs.sfs and fsck.sfs (the last two are the
# release binaries mkfs-sfs and fsck-sfs under the name they get when
# installed).  Parts: gcm, xts (everyday work, git, SQLite, a crash, gc),
# log (single synced blocks in a large file, and a crash; on a device only as
# root), rc2 (a container of 1.0.0-rc.2), limits (the largest file and its holes),
# full (a device without room, and a file on a full disk; only as root),
# user (a mount without root; only as root), helper (`mount.sfs -o fuse`, which
# needs mount.sfs among the programs; only as root), busy (a container that is in use
# through a file and a loop device, and by the kernel driver where it is
# loaded, which needs mount.sfs among the programs; only as root).  Without a
# part all of them run side by side, each in a directory of its own.
#
# SRC_TAR names a tar of a source tree to work on; by default it is made from
# the repository this script is in.  A line "FAIL" and exit code 1 on failure.
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=$(cd "$1" && pwd) || exit 2
mkdir -p "$2" && WORK=$(cd "$2" && pwd) || exit 2
shift 2
export PATH=$BIN:$PATH GIT_PROGRESS_DELAY=100000
SRC_TAR=${SRC_TAR:-$WORK/src.tar}
[ -e "$SRC_TAR" ] || git -C "$HERE" archive --format=tar -o "$SRC_TAR" "HEAD:$(git -C "$HERE" rev-parse --show-cdup)" || exit 2
export SRC_TAR

if [ $# != 1 ]; then
  [ $# = 0 ] && set -- gcm xts log rc2 limits full user helper busy
  rc=0 jobs=()
  for part; do mkdir -p "$WORK/$part"; bash "$0" "$BIN" "$WORK/$part" "$part" > "$WORK/$part.log" 2>&1 & jobs+=($!); done
  for job in "${jobs[@]}"; do wait "$job" || rc=1; done
  for part; do echo "== $part"; cat "$WORK/$part.log"; done
  exit $rc
fi

W=$WORK fail=0
ok() { echo "ok    $*"; }
bad() { echo "FAIL  $*"; fail=1; }
check() { local what=$1; shift; if "$@"; then ok "$what"; else bad "$what"; fi; }
mounted() { grep -q " $1 fuse" /proc/mounts; }
up() { # container mountpoint [option]
  sfs-mount "$1" "$2" $3 --key-file "$W/key" >> "$W/mount.log" 2>&1 & PID=$!
  for _ in $(seq 600); do mounted "$2" && return 0; kill -0 $PID 2> /dev/null || break; sleep 0.1; done
  bad "mount $1"; tail -3 "$W/mount.log"; return 1; }
down() { cd /; kill -TERM $PID; wait $PID; local r=$?; mounted "$1" && bad "still mounted: $1"; return $r; }
fsck() { # what container
  fsck.sfs -n --key-file "$W/key" "$2" > "$W/fsck.out" 2>&1 && ok "$1" || { bad "$1"; tail -5 "$W/fsck.out"; }; }
attrs() { (cd "$1" && find . -mindepth 1 -printf '%y %m %s %n %U %G %l %P\n' | awk '$1=="d"{$3=$4=0}1' | sort); }
same() { # what mount mirror
  local d; d=$(diff -r --no-dereference "$2" "$3" 2>&1 | head -5)
  [ -z "$d" ] && ok "$1: same content" || bad "$1: $d"
  d=$(diff <(attrs "$2") <(attrs "$3") | head -5)
  [ -z "$d" ] && ok "$1: same modes, sizes, owners, links" || bad "$1: $d"; }
expect() { # what file wanted (lines joined by a space)
  [ "$(tr '\n' ' ' < "$2")" = "$3" ] && ok "$1" || { bad "$1"; head -5 "$2"; }; }
git_as() { git -c user.name=t -c user.email=t@t "$@"; }
git_state() { git fsck --full 2>&1 | grep -v '^dangling'; git status --short | wc -l; }
mb() { echo $(($(stat -c %s "$1") / 1000000)); }

fill() ( # directory: the operations every mount and the mirror see
  cd "$1" && tar xf "$SRC_TAR" && mkdir -p a/b/c && cp -a crates/sfs-core/src a/b/c/src && mv a/b/c a/z &&
  mv crates/sfs-core crates/moved && mkdir -p crates/sfs-core && echo new > crates/sfs-core/new.txt &&
  rm -rf docs && mkdir docs && echo x > docs/x && ln -s ../README.md docs/link && ln README.md docs/hard &&
  chmod 600 README.md && chmod 750 docs && cp "$W/random" big &&
  dd if="$W/random" of=big bs=4096 count=100 seek=5000 skip=77 conv=notrunc status=none &&
  dd if="$W/random" of=big bs=777 count=300 seek=9001 conv=notrunc status=none &&
  truncate -s 60000001 big && cat "$W/random" >> big && truncate -s 70000000 big &&
  for i in $(seq 200); do echo "line $i" >> log.txt; done &&
  mkdir many && for i in $(seq 1500); do echo "$i" > "many/$i"; done && rm many/*7 && mv many more && : > empty )

part_everyday() { # cipher
  local c=$1 C=$W/c.sfs M=$W/mnt T=$W/mirror n r a b
  rm -rf "$T"; mkdir -p "$M" "$T"; rm -f "$C"
  check "mirror" fill "$T"
  mkfs.sfs -c "$c" --key-file "$W/key" "$C" 256M > /dev/null || bad "mkfs"
  up "$C" "$M" || return
  check "operations" fill "$M"
  same "mounted" "$M" "$T"
  check "unmount" down "$M"
  fsck "fsck.sfs" "$C"
  up "$C" "$M" || return
  same "mounted again" "$M" "$T"

  (cd "$M" && git init -q g && cd g && cp -a "$T/crates" . && git add -A && git_as commit -qm x && git_state) > "$W/out" 2>&1
  expect "git add, commit, fsck" "$W/out" "0 "
  (cd "$M/g" && git checkout -qb two && git mv crates c2 && git_as commit -qm mv && git rm -rq c2/moved/tests && git_as commit -qm rm &&
    git checkout -q - && git gc -q && git_as merge -q two && git_state && cd .. && git clone -q g g2 && diff -r --exclude .git g g2) > "$W/out" 2>&1
  expect "git branch, mv, merge, gc, clone" "$W/out" "0 "
  (cd "$M" && echo one > h1 && ln h1 h2 && cat h2 h1 && rm h1 && cat h2 && echo two >> h2 && cat h2 && ln h2 h3 && rm h3 && stat -c %h h2 && rm h2) > "$W/out" 2>&1
  expect "hard links" "$W/out" "one one one one two 1 "
  (cd "$M" && echo old > o && exec 7<>o && rm o && echo more >&7 && cat /dev/fd/7) > "$W/out" 2>&1
  expect "a removed file that is open" "$W/out" "more "
  (cd "$M" && echo old > o && exec 7<o && echo new > o.t && mv o.t o && cat <&7 && cat o; rm -f o) > "$W/out" 2>&1
  expect "a replaced file that is open" "$W/out" "old new "

  times() { (cd "$1" && find . -printf '%y %m %n %U %G %T@ %l %P\n' | awk '$1=="d"{$3=0}1' | sort); }
  cp -a "$T/crates" "$M/copy"; diff <(times "$T/crates") <(times "$M/copy") > "$W/out" 2>&1
  expect "cp -a with times" "$W/out" ""
  rm -rf "$M/copy"
  a=$(cd "$M" && find . \( -path ./g -o -path ./g2 \) -prune -o -type l -print | wc -l); b=$(cd "$T" && find . -type l | wc -l)
  check "find -type l" [ "$a" = "$b" ]
  check "mtime of a written file" bash -c "cd '$M' && echo 1 > p && sleep 0.05 && echo 1 > q && [ q -nt p ] && sleep 0.05 && echo 2 >> p && [ p -nt q ]"
  rm -f "$M/p" "$M/q"
  dir_times() ( # an entry that comes or goes sets the time of its directory, nothing else does
    d=$M/dt; old() { touch -d @1000 "$d"; }; t() { stat -c %Y "$d"; }
    mkdir "$d" && old && echo x > "$d/f" && [ "$(t)" -gt 1000 ] && old && echo y >> "$d/f" && chmod 700 "$d" && [ "$(t)" = 1000 ] &&
    mv "$d/f" "$d/g" && [ "$(t)" -gt 1000 ] && old && rm "$d/g" && [ "$(t)" -gt 1000 ] && old && mkdir "$d/u" && [ "$(t)" -gt 1000 ] &&
    old && rmdir "$d/u" && [ "$(t)" -gt 1000 ] )
  check "mtime of directories" dir_times; rm -rf "$M/dt"
  root() { stat -c '%a %u %g %Y' "$M"; python3 -c "import os,sys; m=sys.argv[1]; print(sorted((n, os.getxattr(m, n).hex()) for n in os.listxattr(m) if n.startswith('user.')))" "$M"; }
  chmod 1751 "$M"; [ "$(id -u)" = 0 ] && chown 12:34 "$M"; python3 -c "import os,sys; os.setxattr(sys.argv[1], 'user.root', b'x')" "$M"; touch -d @2000 "$M"
  root > "$W/root.1"; down "$M"; up "$C" "$M" || return; root > "$W/root.2"
  check "attributes of the root after a new mount" cmp "$W/root.1" "$W/root.2"
  chmod 755 "$M"; [ "$(id -u)" = 0 ] && chown 0:0 "$M"

  # Told to end while a file is open: the program waits for the file, and commits
  # what was written last.
  (exec 7> "$M/late" && echo one >&7 && : > "$W/open" && sleep 8 && echo two >&7) & n=$!
  until [ -e "$W/open" ]; do sleep 0.1; done; rm "$W/open"
  check "unmount while a file is open" down "$M"; wait $n
  up "$C" "$M" || return
  cat "$M/late" > "$W/out"; expect "what was written to it after that" "$W/out" "one two "; rm "$M/late"

  # The disk may have no ACLs (overlayfs, some containers).
  for n in "$T" /dev/shm /var/tmp; do
    n=$(mktemp -d "$n/acl.XXXXXX"); python3 "$HERE/acl.py" "$n" > "$W/acl.1" 2> "$W/acl.err"; r=$?; rm -rf "$n"; [ $r = 0 ] && break
  done
  mkdir "$M/x"; python3 "$HERE/acl.py" "$M/x" > "$W/acl.2" 2>&1; rm -rf "$M/x"
  if [ $r = 0 ]; then check "ACL, setgid and umask as on the disk" diff "$W/acl.1" "$W/acl.2"; else echo "skip  no file system with ACLs to compare with"; fi
  check "SQLite, temporary files, copytree" python3 "$HERE/sqlite.py" "$M"

  for _ in $(seq 18); do cat "$W/random"; done > "$M/large"
  a=$(sha256sum < "$M/large"); b=$(for _ in $(seq 18); do cat "$W/random"; done | sha256sum)
  check "1.4 GB written and read, at most $(awk '/VmHWM/{print int($2/1024)}' /proc/$PID/status) MB of memory" [ "$a" = "$b" ]
  rm "$M/large"
  mkdir "$M/par" "$W/par"; n=()
  for d in "$M/par" "$W/par"; do for j in 1 2 3 4 5 6; do
    (cd "$d" && for i in $(seq 150); do echo "$j $i" > "t$j"; mv "t$j" "f$j-$((i % 20))"; [ $((i % 7)) = 0 ] && rm -f "f$j-$((i % 20))"; ls > /dev/null; done) & n+=($!)
  done; done
  wait "${n[@]}"
  check "six processes at once" diff -r "$M/par" "$W/par"; rm -rf "$M/par" "$W/par"

  # A crash: what was synced, and what is a few seconds old, survives SIGKILL.
  echo synced > "$M/synced"; sync "$M/synced"; sync -f "$M/synced"
  (for i in $(seq 100000); do echo "$i" > "$M/load-$i" || break; done) 2> /dev/null & n=$!
  sleep 3; kill $n; wait $n 2> /dev/null; echo quiet > "$M/quiet"; a=$(head -c 8192 "$C" | sha256sum); b=$(date +%s%N)
  # The header changes with the commit, a second later; a busy disk takes its time for it.
  for i in $(seq 200); do [ "$(head -c 8192 "$C" | sha256sum)" = "$a" ] || break; sleep 0.1; done; b=$((($(date +%s%N) - b) / 1000000)); sleep 0.5
  kill -9 $PID; wait $PID 2> /dev/null; umount -l "$M" 2> /dev/null || fusermount3 -uz "$M"
  fsck "fsck.sfs after SIGKILL" "$C"
  up "$C" "$M" || return
  check "a synced file after SIGKILL" [ "$(cat "$M/synced")" = synced ]
  check "a file committed after $b ms, after SIGKILL" [ "$(cat "$M/quiet")" = quiet ]
  find "$M" -maxdepth 1 -name 'load-*' -delete; rm -rf "$M/g" "$M/g2" "$M/synced" "$M/quiet"
  same "after SIGKILL" "$M" "$T"; down "$M"

  n=$(mb "$C"); sfs gc --key-file "$W/key" "$C" > "$W/out" 2>&1; r=$?
  check "sfs gc: $n -> $(mb "$C") MB" [ $r = 0 ]
  sfs gc --key-file "$W/key" --removed-after 0 --forget-removed 0 "$C" > "$W/out" 2>&1; r=$?
  a=$(grep -o '([0-9]* free' "$W/out" | tr -dc 0-9); b=$(find "$T" -type f -printf '%s\n' | awk '{x+=$1}END{print int(x/1000000)}')
  check "sfs gc without removed files: $(mb "$C") MB for $b MB of content" [ $r = 0 -a $((${a:-0} * 6)) -lt "$(stat -c %s "$C")" ]
  fsck "fsck.sfs after gc" "$C"
  up "$C" "$M" && { same "after gc" "$M" "$T"; rm -rf "$M/more" "$M/big"; down "$M"; }
  up "$C" "$M" --gc && { check "sfs-mount --gc" [ ! -e "$M/big" -a -e "$M/crates" ]; down "$M"; }
}

part_log() {
  local c C M=$W/mnt i a b t L=
  mkdir -p "$M"
  for c in file device; do
    rm -f "$W/c.sfs"
    if [ $c = file ]; then C=$W/c.sfs; mkfs.sfs --key-file "$W/key" "$C" 1M > /dev/null || bad "$c: mkfs"
    else
      [ "$(id -u)" = 0 ] || { echo "skip  needs root for a loop device"; return; }
      truncate -s 600M "$W/c.sfs"; L=$(losetup -f --show "$W/c.sfs") || { bad "no loop device"; return; }; C=$L; mkfs.sfs --key-file "$W/key" "$C" > /dev/null || bad "$c: mkfs"
    fi
    cat "$W/random" "$W/random" > "$W/db"; up "$C" "$M" || return
    cp "$W/db" "$M/db"; sync -f "$M"; a=$(awk '/^wchar/ { print $2 }' /proc/$PID/io); t=$SECONDS
    for i in $(seq 60); do for b in "$M/db" "$W/db"; do dd if="$W/random" of="$b" bs=4096 count=1 skip=$i seek=$((i * 487)) conv=notrunc,fdatasync status=none || bad "$c: block $i"; done; done
    b=$((($(awk '/^wchar/ { print $2 }' /proc/$PID/io) - a) / 1000000))
    # Without the log it would be a fragment of 4 MiB each. After 30 seconds what is
    # in the log goes to the file, and each of its fragments is written.
    check "$c: 60 synced blocks wrote $b MB in $((SECONDS - t)) s" [ $b -lt 30 -o $((SECONDS - t)) -ge 28 ]
    kill -9 $PID; wait $PID 2> /dev/null; umount -l "$M" 2> /dev/null || fusermount3 -uz "$M"
    up "$C" "$M" || return
    check "$c: all of them are there after SIGKILL" cmp "$M/db" "$W/db"
    check "$c: unmount" down "$M"; fsck "$c: fsck.sfs" "$C"
    [ -z "$L" ] || losetup -d "$L"
  done
}

part_rc2() {
  local C=$W/rc2.sfs M=$W/mnt
  mkdir -p "$M"; cp "${RC2:-$HERE/../../../sfs-core/tests/fixtures/names_rc2.sfs}" "$C"; printf '\x22%.0s' $(seq 32) > "$W/key"
  fsck "fsck.sfs before the first write" "$C"
  up "$C" "$M" || return
  cat "$M/d/f" "$M/d/s/g" "$M/e/h" > "$W/out"; expect "content" "$W/out" "fgh"
  check "write and rename" bash -c "printf new > '$M/d/s/new' && mv '$M/d' '$M/D'"; down "$M"
  up "$C" "$M" || return
  cat "$M/D/f" "$M/D/s/g" "$M/D/s/new" > "$W/out"; expect "mounted again" "$W/out" "fgnew"; down "$M"
  fsck "fsck.sfs after it" "$C"
}

part_limits() {
  local c C=$W/c.sfs M=$W/mnt g o size=$((1 << 40))
  mkdir -p "$M"
  for c in gcm xts; do
    rm -f "$C"; mkfs.sfs -c $c --key-file "$W/key" "$C" 256M > /dev/null || bad "$c: mkfs"
    up "$C" "$M" || return
    echo content > "$M/f"
    for g in 1E 1025G; do
      o=$(LC_ALL=C truncate -s $g "$M/f" 2>&1); check "$c: truncate to $g is refused" [ "${o##*: }" = "File too large" ]
    done
    check "$c: the file is as it was" [ "$(stat -c %s "$M/f") $(head -c 7 "$M/f")" = "8 content" ]
    check "$c: a hole of 1 TiB" truncate -s $size "$M/hole"
    (echo end >> "$M/hole") 2> /dev/null && bad "$c: appended past the largest size"
    truncate -s 500G "$M/mid" && printf middle | dd of="$M/mid" bs=1 seek=400000000000 conv=notrunc status=none && truncate -s 501G "$M/mid" || bad "$c: write into a hole"
    check "$c: unmount" down "$M"
    fsck "$c: fsck.sfs" "$C"
    up "$C" "$M" || return
    dd if="$M/mid" bs=1 skip=399999999999 count=8 status=none | od -An -c | tr -d ' \n' > "$W/out"; expect "$c: content in the hole" "$W/out" '\0middle\0'
    check "$c: the size after a new mount" [ "$(stat -c %s "$M/hole")" = $size ]
    down "$M"
    check "$c: the container has $(mb "$C") MB" [ "$(mb "$C")" -lt 300 ]
  done
}

part_full() {
  [ "$(id -u)" = 0 ] || { echo "skip  needs root for a loop device and a small disk"; return; }
  local c C M=$W/mnt S=$W/small L i n o a R=$W/random K="--key-file $W/key"
  mkdir -p "$M" "$S"
  put() { head -c "$2" "$R" > "$M/$1" && sync "$M/$1"; }
  is() { cmp "$M/$1" <(head -c "$2" "$R"); }
  avail() { df --output=avail -B 1000000 "$M" | tail -1; }
  for c in device file; do
    if [ $c = device ]; then rm -f "$W/c.sfs"; truncate -s 200M "$W/c.sfs"; C=$(losetup -f --show "$W/c.sfs") || { bad "no loop device"; return; }; L=$C; mkfs.sfs $K "$C" > /dev/null || bad "$c: mkfs"
    else mount -t tmpfs -o size=200M small "$S"; C=$S/c.sfs; mkfs.sfs $K "$C" 1M > /dev/null || bad "$c: mkfs"; fi
    up "$C" "$M" || return
    for ((n = 0; n < 50; n++)); do o=$(LC_ALL=C put "f$n" 10000000 2>&1) || break; done
    check "$c: no room for file $n: $o" [ "$n" -gt 12 -a "$n" -le 20 ]; case $o in *"No space left on device"*) ;; *) bad "$c: another error" ;; esac
    rm "$M/f$n"; a=$(avail); rm "$M"/f[0-4]; for i in $(seq 50); do [ "$(avail)" -gt $((a + 40)) ] && break; sleep 0.1; done
    check "$c: df after rm of 50 MB: $a, then $(avail)" [ "$(avail)" -gt $((a + 40)) ]
    for i in 0 1 2; do put "new$i" 13000000 || bad "$c: no room for new file $i"; done
    # Who runs out of room empties a file as well.
    o=0; while put "more$o" 10000000 2> /dev/null; do o=$((o + 1)); done; rm "$M/more$o"
    put large 60000000 2> /dev/null; : > "$M/f5"; : > "$M/f6"; check "$c: room after two files are emptied" put new3 13000000
    # The same content 15 times over: old versions go on their own.
    rm "$M/large"; for i in $(seq 15); do put over 5000000 || { bad "$c: no room in round $i"; break; }; done
    # Many small files: what is there is whole, and all can be removed.
    mkdir "$M/s"; (cd "$M/s" && for i in $(seq 30000); do head -c 3000 "$R" 2> /dev/null > "$i" || break; done; sync -f .) 2> /dev/null
    down "$M" || bad "$c: unmount"; up "$C" "$M" || return
    for i in $(seq 7 $((n - 1))); do is "f$i" 10000000 || bad "$c: f$i"; done; for i in 0 1 2 3; do is "new$i" 13000000 || bad "$c: new$i"; done; check "$c: content after a new mount" is over 5000000
    a=$(find "$M/s" -type f -size +0 | wc -l); check "$c: $a small files are whole" [ -z "$(find "$M/s" -type f -size +0 -exec cmp -n 3000 {} "$R" \; 2>&1)" ]
    check "$c: rm of the small files" rm -r "$M/s"; check "$c: and room again" put last 1000000
    check "$c: unmount" down "$M"; fsck "$c: fsck.sfs" "$C"
    [ $c = device ] && losetup -d "$L" || umount "$S"
  done
}

part_user() {
  [ "$(id -u)" = 0 ] || { echo "skip  needs root to change to another user"; return; }
  local u g D U
  u=$(getent passwd 1000 > /dev/null && echo 1000 || id -u nobody); g=$(id -g "$u")
  D=$(mktemp -d /var/tmp/sfs-user.XXXXXX); mkdir "$D/m"; cp "$W/key" "$D/key"; cp -rL "$BIN" "$D/bin"; chown -R "$u:$g" "$D"
  U="setpriv --reuid $u --regid $g --clear-groups env HOME=$D PATH=$D/bin:$PATH ${LD_LIBRARY_PATH:+LD_LIBRARY_PATH=$LD_LIBRARY_PATH}"
  (cd "$D" && exec $U sfs-mount "$D/c.sfs" "$D/m" --key-file "$D/key") > "$D/log" 2>&1 & PID=$!
  for _ in $(seq 600); do mounted "$D/m" && break; sleep 0.1; done
  if mounted "$D/m"; then
    $U bash -c "cd '$D/m' && mkdir d && echo x > d/f && ln -s f d/l && git init -q g && cd g && echo y > y && git add y &&
      git -c user.name=t -c user.email=t@t commit -qm y && git status --short && stat -c '%u %g' ../d ../d/f ../d/l" > "$W/out" 2>&1
    expect "owner and git" "$W/out" "$u $g $u $g $u $g "
    check "unmount" down "$D/m"
  else bad "not mounted"; tail -3 "$D/log"; fi
  mounted "$D/m" || rm -rf "$D"
}

part_helper() {
  [ "$(id -u)" = 0 ] && command -v mount.sfs > /dev/null || { echo "skip  needs root and mount.sfs"; return; }
  local C=$W/c.sfs M u r; rm -f "$C"
  M=$(mktemp -d /var/tmp/sfs-helper.XXXXXX); chmod 755 "$M"; ln -sfn "$M" "$W/mnt"
  u=$(getent passwd 1000 > /dev/null && echo 1000 || id -u nobody)
  gone() { umount "$M"; while pgrep -f "sfs-mount $C" > /dev/null; do sleep 0.1; done; }
  mkfs.sfs --key-file "$W/key" "$C" 64M > /dev/null || bad "mkfs"
  check "mount.sfs -o fuse" mount.sfs "$C" "$M" -o "fuse,noexec,noatime,key-file=$W/key"
  check "the mount is there when it returns" mounted "$M"
  printf '#!/bin/sh\necho ran\n' > "$M/run"; echo secret > "$M/s"; chmod 755 "$M/run"; chmod 600 "$M/s"
  "$M/run" > "$W/out" 2>/dev/null; expect "noexec" "$W/out" ""
  grep " $M " /proc/mounts | grep -o -E 'noatime|nosuid|nodev' | sort > "$W/out"; expect "noatime, nosuid, nodev" "$W/out" "noatime nodev nosuid "
  (cd / && exec setpriv --reuid "$u" --clear-groups sh -c "cat '$M/run' | tail -1; cat '$M/s'; echo x > '$M/new'") > "$W/out" 2>/dev/null
  expect "another user: what the modes allow" "$W/out" "echo ran "
  gone; check "nothing went under the mount" [ -z "$(ls -A "$M")" ]
  head -c 32 /dev/urandom > "$W/wrong"
  mount.sfs "$C" "$M" -o "fuse,key-file=$W/wrong" > "$W/out" 2>&1; r=$?
  check "a wrong key is an error" [ $r = 32 -a -s "$W/out" ]
  mounted "$M" && bad "mounted with a wrong key"
  (cd "$W" && mount.sfs c.sfs mnt -o "fuse,ro,key-file=key"); check "relative paths" mounted "$M"
  check "read-only: the content" [ "$(cat "$M/s")" = secret ]
  touch "$M/s" 2> /dev/null && bad "a change in a read-only mount"
  gone
  for r in $(seq 20); do timeout 60 mount.sfs "$C" "$M" -o "fuse,key-file=$W/key" && echo "$r" > "$M/n" && gone || break; done
  mounted "$M" && gone; check "20 mounts in a row" [ "$r" = 20 -a -z "$(ls -A "$M")" ]
  rmdir "$M"; fsck "fsck.sfs" "$C"
}

part_busy() {
  [ "$(id -u)" = 0 ] || { echo "skip  needs root for loop devices"; return; }
  local C=$W/c.sfs E=$W/ext.img M=$W/mnt N=$W/mnt2 K="--key-file $W/key" L X
  mkdir -p "$M" "$N"; rm -f "$C" "$E"
  refused() { # what, words of the error, command
    local what=$1 words=$2 o; shift 2
    if o=$(timeout 20 "$@" 2>&1); then bad "$what: not refused"; else case $o in *"$words"*) ok "$what" ;; *) bad "$what: $o" ;; esac; fi; }
  mkfs.sfs $K "$C" 64M > /dev/null || bad "mkfs"
  L=$(losetup -f --show "$C") || { bad "no loop device"; return; }
  up "$C" "$M" && echo one > "$M/f"
  refused "file mounted: sfs-mount of the device" "locked by another" sfs-mount "$L" "$N" $K
  refused "file mounted: mkfs.sfs -f of the device" "locked by another" mkfs.sfs -f $K "$L"
  down "$M"; up "$L" "$M" && cat "$M/f" > "$W/out"; expect "the content through the device" "$W/out" "one "
  refused "device mounted: sfs-mount of the file" "locked by another" sfs-mount "$C" "$N" $K
  refused "device mounted: mkfs.sfs -f of the file" "locked by another" mkfs.sfs -f $K "$C" 64M
  refused "device mounted: sfs-mount of the device" "in use by another" sfs-mount "$L" "$N" $K
  down "$M"; fsck "fsck.sfs of the file" "$C"
  if grep -qw sfs /proc/filesystems && command -v mount.sfs > /dev/null; then
    check "kernel mount" mount.sfs "$L" "$M" -o "key-file=$W/key"
    refused "kernel mount: sfs-mount of the device" "in use by another" sfs-mount "$L" "$N" $K
    refused "kernel mount: sfs-mount of the file" "in use through $L" sfs-mount "$C" "$N" $K
    refused "kernel mount: reading the file" "in use through $L" sfs-mount "$C" "$N" --readonly $K
    refused "kernel mount: mkfs.sfs -f of the file" "in use through $L" mkfs.sfs -f $K "$C" 64M
    check "kernel mount: a second one" mount.sfs "$L" "$N" -o "key-file=$W/key"
    umount "$N"; umount "$M"; up "$C" "$M"
    refused "file mounted: kernel mount of the device" "locked by another" mount.sfs "$L" "$N" -o "key-file=$W/key"
    down "$M"; fsck "fsck.sfs after the kernel mount" "$C"
  else echo "skip  no kernel driver or no mount.sfs"; fi
  losetup -d "$L"
  # A mount of another filesystem holds its device the same way.
  if command -v mkfs.ext4 > /dev/null; then
    truncate -s 32M "$E"; mkfs.ext4 -q -F "$E"; X=$(losetup -f --show "$E"); mount "$X" "$N" && echo two > "$N/f"
    refused "ext4 mounted: mkfs.sfs -f of the device" "is mounted" mkfs.sfs -f $K "$X"
    refused "ext4 mounted: mkfs.sfs -f of the file" "in use through $X" mkfs.sfs -f $K "$E" 32M
    umount "$N"; losetup -d "$X"
    check "ext4 is as it was" bash -c "fsck.ext4 -fn '$E' > /dev/null 2>&1"
  fi
}

head -c 32 /dev/urandom > "$W/key"
case $1 in
  gcm|xts) head -c 80000000 /dev/urandom > "$W/random"; part_everyday "$1" ;;
  full) head -c 60000000 /dev/urandom > "$W/random"; part_full ;;
  log) head -c 60000000 /dev/urandom > "$W/random"; part_log ;;
  rc2|limits|user|helper|busy) "part_$1" ;;
  *) echo "unknown part: $1"; exit 2 ;;
esac
exit $fail
