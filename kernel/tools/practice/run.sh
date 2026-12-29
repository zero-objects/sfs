#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
# Practice test of the kernel driver, in a virtual machine and as root: the same
# operations in a kernel mount and in a mirror on the disk, then both are
# compared, checked with fsck.sfs and read through FUSE.
#
#   run.sh <programs> <work directory> [part…]
#
# sfs.ko has to be loaded. <programs> holds sfs-mount, sfs, fsck.sfs, mkfs.sfs and
# mount.sfs (the last three are the release binaries fsck-sfs, mkfs-sfs and
# mount-sfs under the name they get when installed), sfs-cat, sfsctl of
# kernel/tools, and of sfs-mkgolden golden-signed-empty-gcm.sfs, golden-sealed.sfs
# and golden-pinned-large.sfs with its manifest. <work directory> needs a file system with ACLs and some 10 GB. Parts:
#   none, gcm, xts, signed   everyday work, git, SQLite, FUSE in between
#   fsx      random reads, writes, truncates and mappings of a few files at once
#   limits   the largest file and its holes
#   old      containers of v12 and v13, sealed archives, wrong keys
#   full     a container without room
#   grow     files that grow through all fragment sizes
#   maint    evict, defrag and trim while files change
#   pages    single pages of a large file in no order, beside a writer
#   memory   many files with little memory
#   log      a crash with writes in the log of a full container, and a fragment
#            that does not open
#   crash    every state a crash can leave (dm-log-writes, crash.py)
#   nfs      an export and its handles (needs the NFS server)
# Without a part all of them run one after the other. SRC_TAR names a tar of a
# source tree to work on; by default it is made from this repository. RC2 names
# the directory with the containers of older formats (tests/fixtures of sfs-core).
# A line "FAIL" and exit code 1 on failure, also for a warning of the kernel.
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=$(cd "$1" && pwd) || exit 2
mkdir -p "$2" && WORK=$(cd "$2" && pwd) || exit 2
shift 2
FUSE=${FUSE_PRACTICE:-$HERE/../../../crates/sfs-mount/tests/practice}
OLD=${OLD:-$HERE/../../../crates/sfs-core/tests/fixtures}
export PATH=$BIN:$PATH GIT_PROGRESS_DELAY=100000
SRC_TAR=${SRC_TAR:-$WORK/src.tar}
[ -e "$SRC_TAR" ] || git -C "$HERE" archive --format=tar -o "$SRC_TAR" "HEAD:$(git -C "$HERE" rev-parse --show-cdup)" || exit 2
export SRC_TAR
[ "$(id -u)" = 0 ] && grep -qw sfs /proc/filesystems || { echo "needs root and sfs.ko"; exit 2; }

if [ $# != 1 ]; then
  [ $# = 0 ] && set -- none gcm xts signed fsx limits old full grow maint pages memory log crash nfs
  rc=0
  for part; do
    mkdir -p "$WORK/$part"; echo "== $part"
    bash "$0" "$BIN" "$WORK/$part" "$part" 2>&1 | tee "$WORK/$part.log"
    [ "${PIPESTATUS[0]}" = 0 ] || rc=1
  done
  echo "exit code $rc"
  exit $rc
fi

W=$WORK fail=0 L= SIGN=
ok() { echo "ok    $*"; }
bad() { echo "FAIL  $*"; fail=1; }
check() { local what=$1; shift; if "$@"; then ok "$what"; else bad "$what"; fi; }
new() { # container size [cipher]
  if [ "$3" = signed ]; then
    cp "$BIN/golden-signed-empty-gcm.sfs" "$1" && truncate -s "$2" "$1"
    printf '\x42%.0s' $(seq 32) > "$W/key"; printf '\x51%.0s' $(seq 32) > "$W/seed"; SIGN=1
  else rm -f "$1"; mkfs.sfs -c "${3:-gcm}" --key-file "$W/key" "$1" "$2" > "$W/out" 2>&1 || { bad mkfs; cat "$W/out"; }; fi; }
loop() { L=$(losetup -f --show "$1") || { bad "losetup"; return 1; }; }
up() { # container mountpoint [options]
  loop "$1" || return 1
  mount.sfs "$L" "$2" -o "key-file=$W/key${SIGN:+,sign-key-file=$W/seed}${3:+,$3}" > "$W/mount.out" 2>&1 && return 0
  bad "mount $1: $(cat "$W/mount.out")"; losetup -d "$L"; return 1; }
holders() { local p; for p in /proc/[0-9]*; do # the processes in a mount
  ls -l "$p/cwd" "$p/root" "$p/fd" 2> /dev/null | grep -qE -- "-> $1(/|\$)" && tr '\0' ' ' < "$p/cmdline"; done; }
down() { cd /; local n; for n in $(seq 50); do umount "$1" 2> "$W/umount.out" && break; sleep 0.1; done
  grep -q " $1 " /proc/mounts && { bad "umount: $(cat "$W/umount.out") $(holders "$1")"; return 1; }; losetup -d "$L"; }
again() { down "$2" && up "$1" "$2" "$3"; }
fuse() { # container mountpoint [option]
  sfs-mount "$1" "$2" $3 --key-file "$W/key" ${SIGN:+--sign-key-file "$W/seed"} >> "$W/fuse.log" 2>&1 & PID=$!
  for _ in $(seq 600); do grep -q " $2 fuse" /proc/mounts && return 0; kill -0 $PID 2> /dev/null || break; sleep 0.1; done
  bad "FUSE mount of $1"; tail -3 "$W/fuse.log"; return 1; }
fuse_down() { cd /; kill -TERM $PID; wait $PID; }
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
error_of() { LC_ALL=C "$@" 2>&1 | tail -1; }

fill() ( # directory: the operations the mount and the mirror see
  cd "$1" && tar xf "$SRC_TAR" && mkdir -p a/b/c && cp -a crates/sfs-core/src a/b/c/src && mv a/b/c a/z &&
  mv crates/sfs-core crates/moved && mkdir -p crates/sfs-core && echo new > crates/sfs-core/new.txt &&
  rm -rf docs && mkdir docs && echo x > docs/x && ln -s ../README.md docs/link && ln README.md docs/hard &&
  chmod 600 README.md && chmod 750 docs && cp "$W/random" big &&
  dd if="$W/random" of=big bs=4096 count=100 seek=5000 skip=77 conv=notrunc status=none &&
  dd if="$W/random" of=big bs=777 count=300 seek=9001 conv=notrunc status=none &&
  truncate -s 60000001 big && cat "$W/random" >> big && truncate -s 70000000 big &&
  for i in $(seq 200); do echo "line $i" >> log.txt; done &&
  mkdir many && for i in $(seq 1500); do echo "$i" > "many/$i"; done && rm many/*7 && mv many more && : > empty )

short() ( # directory step: files shorter than a block, which share one, and what comes behind their end
  cd "$1" && case $2 in
    1) mkdir -p short && for i in $(seq 60); do head -c $((i * 97 + 1)) "$W/random" > "short/$i"; done ;;
    2) for i in $(seq 1 3 60); do head -c 700 "$W/random" | dd of="short/$i" bs=1 seek=$((5000 + i * 300)) conv=notrunc status=none; done
       for i in $(seq 2 3 60); do truncate -s $((9000 + i)) "short/$i"; done ;;
  esac )

part_everyday() { # cipher
  local c=$1 C=$W/c.sfs M=$W/mnt T=$W/mirror n a b
  rm -rf "$T"; mkdir -p "$M" "$T"; new "$C" 1G "$c"
  check "mirror" fill "$T"
  up "$C" "$M" || return
  check "operations" fill "$M"
  same "mounted" "$M" "$T"
  echo 3 > /proc/sys/vm/drop_caches; same "read from the device" "$M" "$T"
  again "$C" "$M" || return
  same "mounted again" "$M" "$T"
  a=$(cd "$M" && find . -printf '%i %P\n' | sort | sha256sum); again "$C" "$M" || return
  b=$(cd "$M" && find . -printf '%i %P\n' | sort | sha256sum); check "inode numbers stay" [ "$a" = "$b" ]
  down "$M"; fsck "fsck.sfs" "$C"
  fuse "$C" "$M" || return
  same "through FUSE" "$M" "$T"
  for a in "$M" "$T"; do (cd "$a" && echo fuse > from-fuse && echo fuse >> log.txt && mv docs/x docs/y && mkdir -p f/g && ln big f/big &&
    dd if="$W/random" of=big bs=5000 count=50 seek=321 conv=notrunc status=none); done
  fuse_down; up "$C" "$M" || return
  same "changed through FUSE" "$M" "$T"
  for a in "$M" "$T"; do (cd "$a" && echo kernel >> from-fuse && mv f h && rm h/big && rm -r a/z && dd if="$W/random" of=big bs=3000 count=50 seek=621 conv=notrunc status=none); done
  same "changed again" "$M" "$T"

  for n in 1 2; do short "$M" $n; short "$T" $n; sync -f "$M"; echo 3 > /proc/sys/vm/drop_caches; same "short files, step $n" "$M/short" "$T/short"; done
  again "$C" "$M"; same "short files after a new mount" "$M/short" "$T/short"; again "$C" "$M"; check "nothing behind the end of a file" python3 "$HERE/tail.py" "$M/short"
  again "$C" "$M" ro; same "short files, read-only" "$M/short" "$T/short"; again "$C" "$M" ro; check "nothing behind the end of a file, read-only" python3 "$HERE/tail.py" "$M/short"; again "$C" "$M"

  check "read while it grows into larger fragments" python3 "$HERE/reread.py" "$M"

  (cd "$M" && git init -q g && cd g && cp -a "$T/crates" . && git add -A && git_as commit -qm x && git_state) > "$W/out" 2>&1
  expect "git add, commit, fsck" "$W/out" "0 "
  (cd "$M/g" && git checkout -qb two && git mv crates c2 && git_as commit -qm mv && git rm -rq c2/moved/tests && git_as commit -qm rm &&
    git checkout -q - && git gc -q && git_as merge -q two && git_state && cd .. && git clone -q g g2 && diff -r --exclude .git g g2) > "$W/out" 2>&1
  expect "git branch, mv, merge, gc, clone" "$W/out" "0 "
  again "$C" "$M"; (cd "$M/g" && git_state && cd ../g2 && git_state) > "$W/out" 2>&1; expect "git after a new mount" "$W/out" "0 0 "
  (cd "$M" && echo one > h1 && ln h1 h2 && cat h2 h1 && rm h1 && cat h2 && echo two >> h2 && cat h2 && ln h2 h3 && rm h3 && stat -c %h h2 && rm h2) > "$W/out" 2>&1
  expect "hard links" "$W/out" "one one one one two 1 "
  (cd "$M" && echo one > l1 && ln l1 l2 && python3 -c "import os; os.rename('l1', 'l2')" && ls l1 l2 | wc -l && rm l1 && cat l2 && rm l2) > "$W/out" 2>&1
  expect "rename between names of one file" "$W/out" "2 one "
  (cd "$M" && echo old > o && exec 7<>o && rm o && echo more >&7 && sync -f . && echo again >&7 && cat /dev/fd/7) > "$W/out" 2>&1
  expect "a removed file that is open" "$W/out" "more again "
  (cd "$M" && echo old > o && exec 7<o && echo new > o.t && mv o.t o && cat <&7 && cat o; rm -f o) > "$W/out" 2>&1
  expect "a replaced file that is open" "$W/out" "old new "
  (cd "$M" && mkdir -p r/a r/b/c && error_of mv -T r/a r/b; error_of mv r/b r/b/c; error_of rmdir r/b; error_of ln r r2; mv r/a r/b/c/ && rm -r r) > "$W/out" 2>&1
  a=$(sed 's/.*: //' "$W/out" | sort -u | tr '\n' ' ' | tr -d "'"); check "renames that are refused: $a" [ "$(wc -l < "$W/out")" = 4 -a ! -e "$M/r" ]
  (cd "$M" && echo a > x && echo b > y && mkdir d && python3 -c "
import ctypes,os; r=ctypes.CDLL(None,use_errno=True).renameat2
def ren(a,b,f): return 0 if r(-100,a.encode(),-100,b.encode(),f)==0 else ctypes.get_errno()
print(ren('x','y',1), open('y').read().strip(), ren('x','z',1), ren('d','y',2) and 'refused')" && ls -d x y z d 2> /dev/null; rm -rf y z d x) > "$W/out" 2>&1
  expect "RENAME_NOREPLACE, RENAME_EXCHANGE" "$W/out" "17 b 0 refused d y z "

  times() { (cd "$1" && find . -printf '%y %m %n %U %G %T@ %l %P\n' | awk '$1=="d"{$3=0}1' | sort); }
  cp -a "$T/crates" "$M/copy"; diff <(times "$T/crates") <(times "$M/copy") > "$W/out" 2>&1
  expect "cp -a with times" "$W/out" ""
  again "$C" "$M"; diff <(times "$T/crates") <(times "$M/copy") > "$W/out" 2>&1; expect "times after a new mount" "$W/out" ""
  rm -rf "$M/copy"
  check "mtime of a written file" bash -c "cd '$M' && echo 1 > p && sleep 0.05 && echo 1 > q && [ q -nt p ] && sleep 0.05 && echo 2 >> p && [ p -nt q ]"
  a=$(stat -c %.Y "$M/p"); again "$C" "$M"; check "mtime of a written file after a new mount" [ "$a" = "$(stat -c %.Y "$M/p")" ]
  (cd "$M" && echo x > p && sync p && sleep 0.05 && echo 12 > p); a=$(stat -c %.Y "$M/p"); again "$C" "$M"
  check "mtime of an overwritten file after a new mount" [ "$a" = "$(stat -c %.Y "$M/p")" ]
  rm -f "$M/p" "$M/q"
  dir_times() ( # an entry that comes or goes sets the time of its directory, nothing else does
    d=$M/dt; old() { touch -d @1000 "$d"; }; t() { stat -c %Y "$d"; }
    mkdir "$d" && old && echo x > "$d/f" && [ "$(t)" -gt 1000 ] && old && echo y >> "$d/f" && chmod 700 "$d" && [ "$(t)" = 1000 ] &&
    mv "$d/f" "$d/g" && [ "$(t)" -gt 1000 ] && old && rm "$d/g" && [ "$(t)" -gt 1000 ] && old && mkdir "$d/u" && [ "$(t)" -gt 1000 ] &&
    old && rmdir "$d/u" && [ "$(t)" -gt 1000 ] && old && sync -f "$d" && [ "$(t)" = 1000 ] )
  check "mtime of directories" dir_times
  a=$(stat -c %.Y "$M/dt"); echo x > "$M/dt/x"; b=$(stat -c %.Y "$M/dt"); again "$C" "$M"
  check "mtime of a directory after a new mount" [ "$a" = 1000.000000000 -a "$b" = "$(stat -c %.Y "$M/dt")" ]; rm -rf "$M/dt"
  root() { stat -c '%a %u %g %Y' "$M"; python3 -c "import os,sys; m=sys.argv[1]; print(sorted((n, os.getxattr(m, n).hex()) for n in os.listxattr(m)))" "$M"; }
  chmod 1751 "$M"; chown 12:34 "$M"; python3 -c "import os,sys; os.setxattr(sys.argv[1], 'user.root', b'x')" "$M"; touch -d @2000 "$M"
  root > "$W/root.1"; again "$C" "$M" || return; root > "$W/root.2"; check "attributes of the root after a new mount" cmp "$W/root.1" "$W/root.2"
  down "$M"; fuse "$C" "$M" && { root > "$W/root.2"; check "attributes of the root through FUSE" cmp "$W/root.1" "$W/root.2"; fuse_down; }; up "$C" "$M" || return
  chmod 755 "$M"; chown 0:0 "$M"

  mkdir "$W/acl" "$M/x"; python3 "$FUSE/acl.py" "$W/acl" > "$W/acl.1" 2>&1 || bad "the disk has no ACLs"; python3 "$FUSE/acl.py" "$M/x" > "$W/acl.2" 2>&1
  check "ACL, setgid and umask as on the disk" diff "$W/acl.1" "$W/acl.2"; rm -rf "$W/acl" "$M/x"
  check "SQLite, temporary files, copytree" python3 "$FUSE/sqlite.py" "$M"
  mkdir "$M/par" "$W/par"; n=()
  for d in "$M/par" "$W/par"; do for j in 1 2 3 4 5 6; do
    (cd "$d" && for i in $(seq 150); do echo "$j $i" > "t$j"; mv "t$j" "f$j-$((i % 20))"; [ $((i % 7)) = 0 ] && rm -f "f$j-$((i % 20))"; ls > /dev/null; [ $((i % 31)) = 0 ] && sync -f .; done) & n+=($!)
  done; done
  wait "${n[@]}"
  check "six processes at once" diff -r "$M/par" "$W/par"; rm -rf "$M/par" "$W/par"
  rm -rf "$M/g" "$M/g2"; same "at the end" "$M" "$T"; down "$M"; fsck "fsck.sfs at the end" "$C"
}

part_fsx() {
  local C=$W/c.sfs M=$W/mnt c s
  mkdir -p "$M"
  for c in none gcm xts; do
    new "$C" 2G $c; up "$C" "$M" || return
    for s in 1 2 3; do
      check "$c: random work, seed $s" python3 "$HERE/fsx.py" "$M" $s ${FSX_OPS:-3000}
      again "$C" "$M" || return
      check "$c: the same after a new mount" python3 "$HERE/fsx.py" "$M" $s 0
    done
    down "$M"; fsck "$c: fsck.sfs" "$C"
    fuse "$C" "$M" && { check "$c: the same through FUSE" python3 "$HERE/fsx.py" "$M" 3 0; fuse_down; }
  done
}

part_limits() {
  local c C=$W/c.sfs M=$W/mnt g o size=$((1 << 40))
  mkdir -p "$M"
  for c in gcm xts; do
    new "$C" 256M $c; up "$C" "$M" || return
    echo content > "$M/f"
    for g in 1E 1025G; do
      o=$(error_of truncate -s $g "$M/f"); check "$c: truncate to $g is refused" [ "${o##*: }" = "File too large" ]
    done
    check "$c: the file is as it was" [ "$(stat -c %s "$M/f") $(head -c 7 "$M/f")" = "8 content" ]
    check "$c: a hole of 1 TiB" truncate -s $size "$M/hole"
    (echo end >> "$M/hole") 2> /dev/null && bad "$c: appended past the largest size"
    truncate -s 500G "$M/mid" && printf middle | dd of="$M/mid" bs=1 seek=400000000000 conv=notrunc status=none && truncate -s 501G "$M/mid" || bad "$c: write into a hole"
    echo small > "$M/small" && sync "$M/small" && check "$c: a small file to 100 GiB" truncate -s 100G "$M/small" && check "$c: and to the device" sync "$M/small"
    down "$M"; fsck "$c: fsck.sfs" "$C"
    up "$C" "$M" || return
    dd if="$M/mid" bs=1 skip=399999999999 count=8 status=none | od -An -c | tr -d ' \n' > "$W/out"; expect "$c: content in the hole" "$W/out" '\0middle\0'
    check "$c: the size after a new mount" [ "$(stat -c %s "$M/hole")" = $size ]
    check "$c: the small file" [ "$(head -c 6 "$M/small" | tr -d '\0'; tail -c 4096 "$M/small" | tr -d '\0' | wc -c)" = "small
0" ]
    o=$(df -B1M --output=used "$M" | tail -1); check "$c: used: $((o)) MB" [ "$o" -lt 100 ]; down "$M"
    fuse "$C" "$M" && { check "$c: the sizes through FUSE" [ "$(stat -c %s "$M/hole" "$M/mid" "$M/small" | tr '\n' ' ')" = "$size $((501 << 30)) $((100 << 30)) " ]; fuse_down; }
  done
  up "$C" "$M" || return; mkdir "$M/n"; echo x > "$M/n/0"
  check "names of a file: 4096 and no more" python3 -c "
import os,sys,errno; os.chdir(sys.argv[1])
for i in range(1,4096): os.link('0',str(i))
try: os.link('0','x'); sys.exit(1)
except OSError as e: sys.exit(e.errno != errno.EMLINK)" "$M/n"
  o=$(printf 'n%.0s' $(seq 255)); check "a name of 255 bytes" touch "$M/$o"; (touch "$M/${o}n") 2> /dev/null && bad "a name of 256 bytes"
  again "$C" "$M"; check "after a new mount" [ -e "$M/$o" -a "$(stat -c %h "$M/n/5")" = 4096 ]
  down "$M"; fsck "fsck.sfs of it" "$C"
}

part_old() {
  local C=$W/c.sfs M=$W/mnt f o a said mark
  mkdir -p "$M"
  refuse() { # what container words
    a=$(sha256sum < "$2"); loop "$2"; mark="sfs practice: old $BASHPID $RANDOM"; echo "$mark" > /dev/kmsg
    if mount.sfs "$L" "$M" -o "key-file=$W/key" > "$W/mount.out" 2>&1; then bad "$1: mounted"; umount "$M"
    else # The program and the kernel log both say why.
      said=1; for o in "$(cat "$W/mount.out")" "$(dmesg | sed "1,/$mark\$/d")"; do case $o in *"$3"*) ;; *) said=; bad "$1: $o" ;; esac; done
      [ -z "$said" ] || ok "$1 is refused"
    fi
    losetup -d "$L"; [ "$a" = "$(sha256sum < "$2")" ] && ok "$1: unchanged" || bad "$1: changed"; }
  for f in names_rc2:22 v13:13; do
    cp "$OLD/${f%:*}.sfs" "$C"; printf "\\x${f#*:}%.0s" $(seq 32) > "$W/key"; refuse "${f%:*}" "$C" "sfs upgrade"
  done
  head -c 32 /dev/urandom > "$W/key"; new "$C" 64M; cp "$W/key" "$W/key.1"; head -c 32 /dev/urandom > "$W/key"
  refuse "a wrong key" "$C" "wrong key"
  cp "$W/key.1" "$W/key"; up "$C" "$M" && echo x > "$M/f"; down "$M"
  if [ -e "$BIN/golden-sealed.sfs" ]; then cp "$BIN/golden-sealed.sfs" "$C"; printf '\x42%.0s' $(seq 32) > "$W/key"; truncate -s %4096 "$C"; refuse "a sealed archive" "$C" "sealed archive"
  else echo "skip  no golden-sealed.sfs among the programs"; fi
  head -c 1000000 /dev/urandom > "$W/noise"; refuse "noise" "$W/noise" "no sfs container"
}

part_full() {
  local c C=$W/c.sfs M=$W/mnt i r
  mkdir -p "$M"
  for c in none gcm xts; do
    new "$C" 128M $c; up "$C" "$M" || return
    head -c 3000000 "$W/random" > "$M/a"; sync "$M/a"; head -c 3000000 "$W/random" | tail -c 1000000 | dd of="$M/a" bs=4096 seek=11 conv=notrunc status=none
    r=0; for i in $(seq 40); do head -c 8000000 "$W/random" 2> /dev/null > "$M/f$i" && sync "$M/f$i" 2> /dev/null || { r=$i; break; }; done
    check "$c: no room for file $r" [ "$r" -gt 5 ]
    # What was accepted is still there for this mount, and nothing is lost without a word.
    sync "$M/a" 2> /dev/null; a=$?
    (cd "$M" && for i in $(seq $((r - 1))); do cmp "f$i" <(head -c 8000000 "$W/random") || exit 1; done); check "$c: what is synced can be read" [ $? = 0 ]
    rm "$M/f$r" "$M/f1" "$M/f2"; check "$c: after rm there is room" bash -c "sync '$M/a' && head -c 5000000 '$W/random' > '$M/new' && sync '$M/new'"
    head -c 3000000 "$W/random" > "$W/a"; head -c 3000000 "$W/random" | tail -c 1000000 | dd of="$W/a" bs=4096 seek=11 conv=notrunc status=none
    again "$C" "$M"; check "$c: content after a new mount (fsync had said $a)" cmp "$M/a" "$W/a"; check "$c: the new file" cmp "$M/new" <(head -c 5000000 "$W/random")
    down "$M"; fsck "$c: fsck.sfs" "$C"
    # Many small files, until it is full: names and units come and go together.
    up "$C" "$M" || return; mkdir "$M/s"; python3 - "$M/s" <<'P'
import ctypes,os,sys; os.chdir(sys.argv[1]); n=0; here=os.open(".",os.O_RDONLY); libc=ctypes.CDLL(None)
try:
    while n < 200000:
        with open(str(n),"w") as f: f.write("x"*3000)
        n+=1
        if n % 500 == 0: libc.syncfs(here)
except OSError as e: print("full after", n, e.strerror)
P
    again "$C" "$M"; python3 -c "
import os,sys; os.chdir(sys.argv[1]); bad=[n for n in os.listdir('.') if os.stat(n).st_size not in (0,3000)]; print(len(os.listdir('.')),'files', bad[:3]); sys.exit(bool(bad))" "$M/s"; check "$c: small files are whole" [ $? = 0 ]
    # A removed file leaves a record and its attributes behind, 5 KB; its content comes back.
    rm -rf "$M/s"; check "$c: and room again" bash -c "head -c 1500000 '$W/random' > '$M/new2' && sync '$M/new2'"
    head -c 50000000 "$W/random" > "$M/new3" 2> /dev/null; check "$c: what write took, sync stores" sync "$M/new3"; i=$(stat -c %s "$M/new3")
    again "$C" "$M"; check "$c: $i bytes in what gaps there were" cmp "$M/new3" <(head -c "$i" "$W/random"); check "$c: and the file before it" cmp "$M/new2" <(head -c 1500000 "$W/random")
    down "$M"; fsck "$c: fsck.sfs of it" "$C"
    # Who runs out of room empties a file: its old content does not have to fit once more.
    new "$C" 200M $c; up "$C" "$M" || return
    for i in $(seq 9); do head -c 40000000 "$W/random" 2> /dev/null > "$M/f$i" && sync "$M/f$i" 2> /dev/null || break; done
    : > "$M/f1"; check "$c: a file is emptied in a full container" sync "$M/f1"
    check "$c: which makes room" bash -c "head -c 30000000 '$W/random' > '$M/new' && sync '$M/new'"
    truncate -s 5000000 "$M/f2"; check "$c: and one is cut" sync "$M/f2"
    again "$C" "$M"; check "$c: the new file after a new mount" cmp "$M/new" <(head -c 30000000 "$W/random"); check "$c: the one that was cut" cmp "$M/f2" <(head -c 5000000 "$W/random"); check "$c: the empty one" [ ! -s "$M/f1" ]
    down "$M"; fsck "$c: fsck.sfs after the cuts" "$C"
  done
  # What a commit names is kept: overwritten, its old content needs a place behind all other data, and only gaps are free.
  [ -e "$BIN/golden-pinned-large.sfs" ] || { echo "skip  no golden-pinned-large.sfs among the programs"; return; }
  cp "$BIN/golden-pinned-large.sfs" "$C"; truncate -s 200M "$C"; printf '\x42%.0s' $(seq 32) > "$W/key"; up "$C" "$M" || return
  for i in $(seq 20); do head -c 20000000 "$W/random" 2> /dev/null > "$M/f$i" && sync "$M/f$i" 2> /dev/null || break; done
  rm "$M/f$i" "$M/f1" "$M/f3" "$M/f4"; sync -f "$M"
  for i in 1 2; do for c in f5 pinned.bin; do
    head -c $((40000000 / i)) "$W/random" | tail -c 20000000 > "$W/src"
    check "commit: $c written over, round $i" dd if="$W/src" of="$M/$c" bs=1M conv=notrunc,fsync status=none; check "commit: its content" cmp "$W/src" "$M/$c"
  done; done
  again "$C" "$M"; check "commit: after a new mount" cmp "$W/src" "$M/pinned.bin"; check "commit: a file nobody touched" cmp "$M/f6" <(head -c 20000000 "$W/random"); down "$M"; fsck "commit: fsck.sfs" "$C"
  i=$(awk '$1=="#pinver"{print $2}' "$BIN/golden-pinned-large.manifest"); c=$(awk '$1=="/pinned.bin"{print $3}' "$BIN/golden-pinned-large.manifest")
  check "commit: the version it names" [ "$(sfs-cat --version "$i" "$C" /pinned.bin | sha256sum | cut -d' ' -f1)" = "$c" ]
}

part_grow() {
  local c C=$W/c.sfs M=$W/mnt a b
  mkdir -p "$M"; for _ in $(seq 10); do cat "$W/random"; done > "$W/src"
  for c in none gcm xts; do
    new "$C" 4G $c; up "$C" "$M" || return
    dd if="$W/src" of="$M/f" bs=1M count=8 conv=fsync status=none; dd if="$W/src" of="$M/f" bs=1M skip=8 seek=8 conv=notrunc,fsync status=none
    check "$c: 800 MB in one go" cmp "$W/src" "$M/f"
    (cd "$M" && for i in $(seq 0 40); do dd if="$W/src" of=g bs=500000 skip=$i seek=$i count=1 conv=notrunc,fsync status=none; done); check "$c: 20 MB with 40 fsync" cmp -n 20000000 "$W/src" "$M/g"
    again "$C" "$M"; check "$c: after a new mount" cmp "$W/src" "$M/f"; check "$c: the other one" cmp -n 20000000 "$W/src" "$M/g"
    truncate -s 123456789 "$M/f"; truncate -s 700000000 "$M/f"; a=$( (head -c 123456789 "$W/src"; head -c 576543211 /dev/zero) | sha256sum); b=$(sha256sum < "$M/f"); check "$c: cut and longer" [ "$a" = "$b" ]
    again "$C" "$M"; b=$(sha256sum < "$M/f"); check "$c: cut and longer after a new mount" [ "$a" = "$b" ]
    down "$M"; fsck "$c: fsck.sfs" "$C"
    fuse "$C" "$M" && { b=$(sha256sum < "$M/f"); check "$c: through FUSE" [ "$a" = "$b" ]; fuse_down; }
  done
}

ages() { # container: when its old versions were written
  python3 -c 'import struct, sys
d = open(sys.argv[1], "rb").read()
for a in range(0, len(d), 4096):
    if d[a:a + 8] == b"sfse\0b4\0": print(struct.unpack_from("<q", d, a + 44)[0])' "$1" | sort -un; }

part_maint() {
  local c C=$W/c.sfs M=$W/mnt i n a b
  mkdir -p "$M"
  # The version from before a mount keeps its age, also when others follow at once.
  new "$C" 64M; up "$C" "$M" || return; echo first > "$M/f"; sync -f "$M"; a=$(date +%s); again "$C" "$M"; sleep 3; chmod 600 "$M/f"; sync -f "$M"
  for i in 1 2 3; do echo "$i" > "$M/f"; sync -f "$M"; done; down "$M"; b=$(ages "$C")
  check "the time of an old version: $(echo $b), written until $a" [ "$(echo "$b" | head -1)" -le "$a" ]
  for c in none gcm xts; do
    new "$C" 600M $c; up "$C" "$M" || return
    (cd "$M" && for i in $(seq 60); do head -c $((i * 40000)) "$W/random" > "k$i"; done; sync -f .; for i in $(seq 1 2 60); do rm "k$i"; done; sync -f .)
    a=$(cd "$M" && sha256sum k*)
    python3 "$HERE/fsx.py" "$M" 1 ${FSX_OPS:-3000} > "$W/out" 2>&1 & n=$!
    for i in $(seq 30); do sfsctl defrag "$M" > "$W/defrag.out" || { bad "$c: defrag"; break; }; sfsctl evict --now $((2000000000 + i * 100000000)) "$M" > "$W/evict.out" || { bad "$c: evict"; break; }
      sfsctl trim "$M" > "$W/trim.out" 2>&1 || { bad "$c: trim: $(cat "$W/trim.out")"; break; }; kill -0 $n 2> /dev/null || break; done
    ok "$c: $i passes: $(tr '\n' ' ' < "$W/defrag.out" | cut -c1-60)"; wait $n; o=$?; check "$c: random work at the same time $(tail -1 "$W/out")" [ $o = 0 ]
    check "$c: files that were moved" [ "$a" = "$(cd "$M" && sha256sum k*)" ]
    echo 3 > /proc/sys/vm/drop_caches; check "$c: and from the device" [ "$a" = "$(cd "$M" && sha256sum k*)" ]
    again "$C" "$M"; check "$c: after a new mount" [ "$a" = "$(cd "$M" && sha256sum k*)" ]; check "$c: the random files" python3 "$HERE/fsx.py" "$M" 1 0
    down "$M"; fsck "$c: fsck.sfs" "$C"
    # Old versions make room on their own: 20 times the content of a full container.
    # Those of another second go in their order, the ones at its end first.
    up "$C" "$M"; for i in $(seq 20); do head -c 70000000 "$W/random" > "$W/src"; for o in 0 1 2 3; do dd if="$W/src" of="$M/over" bs=1M count=60 seek=$o conv=notrunc,fsync status=none || { bad "$c: no room in round $i"; break 2; }; [ $i -gt 5 ] || sleep 1; done; done
    ok "$c: written $i times over"; down "$M"; fsck "$c: fsck.sfs after it" "$C"
  done
}

part_pages() {
  local c C=$W/c.sfs M=$W/mnt
  mkdir -p "$M"
  for c in none gcm xts; do
    new "$C" 4G $c; up "$C" "$M" || return
    python3 "$HERE/pages.py" "$M" "$L"; check "$c: single pages of a large file" [ $? = 0 ]
    down "$M"; fsck "$c: fsck.sfs" "$C"
  done
}

part_memory() {
  local C=$W/c.sfs M=$W/mnt G=/sys/fs/cgroup/sfs-practice a b
  mkdir -p "$M"; new "$C" 3G; up "$C" "$M" || return
  mkdir -p $G && echo 60M > $G/memory.max || { echo "skip  no cgroup v2"; down "$M"; return; }
  (echo $BASHPID > $G/cgroup.procs; cd "$M" && for i in 1 2 3 4; do cat "$W/random" "$W/random" > "l$i" & done; wait; tar xf "$SRC_TAR") > "$W/out" 2>&1; check "work with 60 MB of memory" [ $? = 0 ]
  # fsx.py alone holds 130 MB: what the files should contain, and what it read.
  echo 400M > $G/memory.max; (echo $BASHPID > $G/cgroup.procs; python3 "$HERE/fsx.py" "$M" 5 1500) > "$W/out" 2>&1; check "random work with 400 MB of memory" [ $? = 0 ]
  a=$(cat "$W/random" "$W/random" | sha256sum); again "$C" "$M"; b=$(for i in 1 2 3 4; do sha256sum < "$M/l$i"; done | sort -u); check "content after a new mount" [ "$a" = "$b" ]
  rmdir $G; down "$M"; fsck "fsck.sfs" "$C"
}

page() { dd if="$W/random" of="$1" bs=4096 count=1 skip="$2" seek="$3" conv=notrunc,fdatasync status=none; }

part_log() {
  local c C=$W/c.sfs M=$W/mnt i n at
  mkdir -p "$M"
  for c in none gcm xts; do
    new "$C" 200M $c; up "$C" "$M" || return
    head -c 40000000 "$W/random" > "$W/db"; cp "$W/db" "$M/db"; sync -f "$M"
    page "$M/db" 1 7 && page "$W/db" 1 7
    for i in $(seq 40); do head -c 8000000 "$W/random" 2> /dev/null > "$M/f$i" && sync "$M/f$i" 2> /dev/null || break; done
    rm "$M/f$i" "$M/f1"; sync -f "$M"; n=0
    for i in $(seq 100 120); do page "$M/db" "$i" $((i * 73)) 2> /dev/null || break; page "$W/db" "$i" $((i * 73)); n=$((n + 1)); done
    check "$c: $n synced pages in a full container" [ $n -gt 5 ]
    # What the device has now is what a crash would leave.
    cp --sparse=always "$C" "$W/crash.sfs"; down "$M"; dmesg | grep -c 'writes from the WAL are in place' > "$W/before"
    up "$W/crash.sfs" "$M" || return
    check "$c: the log had them" [ "$(dmesg | grep -c 'writes from the WAL are in place')" -gt "$(cat "$W/before")" ]
    check "$c: all of them are there after a crash" cmp "$M/db" "$W/db"; check "$c: and it can be written" bash -c "echo x > '$M/new' && sync '$M/new'"
    check "$c: a file nobody touched" cmp "$M/f2" <(head -c 8000000 "$W/random"); down "$M"; fsck "$c: fsck.sfs" "$W/crash.sfs"; rm "$W/crash.sfs"
  done
  # Crashes in a row, each of which tears the first record in the log. A record takes
  # one block, so behind those of a session are the ones of the session before.
  new "$C" 200M gcm; up "$C" "$M" noatime || return
  head -c 3000000 "$W/random" > "$W/db"; cp "$W/db" "$M/db"; sync -f "$M"
  for n in 5 4 3 2; do
    check "torn log: nothing of it, $n more records" cmp "$M/db" "$W/db"
    for i in $(seq $n); do dd if="$W/random" of="$M/db" bs=4014 count=1 skip=$((n * 100 + i)) seek=$((i * 4096)) oflag=seek_bytes conv=notrunc,fdatasync status=none; done
    cp --sparse=always "$C" "$W/crash.sfs"; down "$M"; mv "$W/crash.sfs" "$C"
    [ $n = 2 ] || printf '\x5a\xa5%.0s' $(seq 8) | dd of="$C" bs=1 seek=$(((192 << 20) + 200)) conv=notrunc status=none
    up "$C" "$M" noatime || return
  done
  for i in 1 2; do dd if="$W/random" of="$W/db" bs=4014 count=1 skip=$((200 + i)) seek=$((i * 4096)) oflag=seek_bytes conv=notrunc status=none; done
  check "torn log: the records of the last session, and no others" cmp "$M/db" "$W/db"; down "$M"; fsck "torn log: fsck.sfs" "$C"
  # A fragment of 256 KiB that does not open: the others can still be written.
  EXPECTED='fragments cannot be read|cannot be read, the change is lost'
  new "$C" 400M gcm; up "$C" "$M" || return
  head -c 3000000 "$W/random" > "$W/db"; cp "$W/db" "$M/db"; sync -f "$M"; cp "$C" "$W/before"
  for f in "$M/db" "$W/db"; do dd if="$W/random" of="$f" bs=256K count=1 skip=20 seek=5 conv=notrunc,fsync status=none; done; down "$M"
  at=$(python3 - "$W/before" "$C" <<'P'
import sys
a, b, run = open(sys.argv[1], "rb"), open(sys.argv[2], "rb"), 0
for i in range(400 << 8):  # the old version of it goes to the end of the container
    run = run + 1 if a.read(4096) != b.read(4096) else 0
    if run == 64:
        sys.exit(print((i + 1 - run) * 4096))
P
  ); rm "$W/before"; check "damage: its place $at" [ -n "$at" ] || return
  printf '\xff%.0s' $(seq 64) | dd of="$C" bs=1 seek=$((at + 100000)) conv=notrunc status=none; up "$C" "$M" || return
  check "damage: a page of another fragment" page "$M/db" 1 130; page "$W/db" 1 130
  check "damage: fsync reports a page of this one" bash -c "! dd if='$W/random' of='$M/db' bs=4096 count=1 seek=330 conv=notrunc,fdatasync status=none 2> /dev/null"
  check "damage: one more of another" page "$M/db" 2 450; page "$W/db" 2 450
  check "damage: the file grows past 64 MiB" dd if="$W/random" of="$M/db" bs=1M count=70 seek=3 conv=notrunc,fsync status=none; dd if="$W/random" of="$W/db" bs=1M count=70 seek=3 conv=notrunc status=none
  again "$C" "$M"; check "damage: what is before it" cmp -n $((5 << 18)) "$M/db" "$W/db"; check "damage: what is behind it" cmp -i $((6 << 18)) "$M/db" "$W/db"
  check "damage: it is an error to read it" bash -c "! head -c $((330 * 4096)) '$M/db' > /dev/null 2>&1"
  check "damage: written as a whole it is good again" dd if="$W/db" of="$M/db" bs=256K count=1 skip=5 seek=5 conv=notrunc,fsync status=none
  again "$C" "$M"; check "damage: all of the file" cmp "$M/db" "$W/db"; down "$M"; fsck "damage: fsck.sfs" "$C"
}

part_crash() {
  local c
  for c in ${CRASH:-gcm xts none}; do
    python3 "$HERE/crash.py" "$W" "$c" "${CRASH_OPS:-600}" "${CRASH_POINTS:-120}"; check "$c: every state a crash leaves" [ $? = 0 ]
  done
}

part_nfs() {
  local C=$W/c.sfs M=$W/mnt N=$W/nfs a b
  command -v exportfs > /dev/null && command -v mount.nfs > /dev/null || { echo "skip  no NFS server"; return; }
  mkdir -p "$M" "$N"; new "$C" 512M; up "$C" "$M" || return
  # The kernel asks rpc.mountd for the exports, also with NFS 4. It hears the
  # questions only if the module was there when it started. A new server lets
  # nobody open a file for the grace time.
  modprobe nfsd 2>/dev/null; mountpoint -q /proc/fs/nfsd || mount -t nfsd nfsd /proc/fs/nfsd
  pgrep -x rpc.mountd > /dev/null || rpc.mountd || { echo "skip  no rpc.mountd"; down "$M"; return; }
  echo 10 > /proc/fs/nfsd/nfsv4leasetime; echo 10 > /proc/fs/nfsd/nfsv4gracetime
  exportfs -o rw,no_root_squash,fsid=77 "127.0.0.1:$M" && rpc.nfsd 4 && timeout 120 mount -t nfs -o vers=4.2 "127.0.0.1:$M" "$N" || { bad "export"; rpc.nfsd 0; exportfs -u "127.0.0.1:$M"; down "$M"; return; }
  mkdir "$N/a" && echo x > "$N/a/f" && exec 7< "$N/a/f" && mv "$M/a" "$M/b" && echo 3 > /proc/sys/vm/drop_caches; check "a handle after a rename of the directory" [ "$(cat <&7)" = x ]; exec 7<&-
  (cd "$N" && tar xf "$SRC_TAR" && mv crates c && rm -r docs); check "work over NFS" [ $? = 0 ]
  a=$(cd "$N" && find . -type f -exec sha256sum {} + | sort | sha256sum); b=$(cd "$M" && find . -type f -exec sha256sum {} + | sort | sha256sum); check "same content" [ "$a" = "$b" ]
  umount "$N"; exportfs -u "127.0.0.1:$M"; rpc.nfsd 0; down "$M"; fsck "fsck.sfs" "$C"
}

echo "sfs practice: $1" > /dev/kmsg; since=$(awk '{print $1}' /proc/uptime)
[ -e "$W/key" ] || head -c 32 /dev/urandom > "$W/key"
head -c 80000000 /dev/urandom > "$W/random"
case $1 in
  none|gcm|xts|signed) part_everyday "$1" ;;
  fsx|limits|old|full|grow|maint|pages|memory|log|crash|nfs) "part_$1" ;;
  *) echo "unknown part: $1"; exit 2 ;;
esac
dmesg | awk -v s="$since" -F'[][]' '$2 + 0 >= s + 0' > "$W/dmesg"
grep -E 'BUG|WARNING|KASAN|UBSAN|INFO: |possible|Oops|inconsistent|hung|sfs: .*(no more writes|commit failed|cannot be read|could not be written)' "$W/dmesg" | grep -vE "${EXPECTED:-^$}" > "$W/warnings"
expect "nothing in the kernel log" "$W/warnings" ""
rm -f "$W/random" "$W/src"
exit $fail
