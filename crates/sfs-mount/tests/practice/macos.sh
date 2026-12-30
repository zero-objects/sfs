#!/bin/bash
# Practice test of a real mount on macOS: the same operations in a mount and in
# a mirror on the disk, then both are compared.  Needs macOS 27 and macFUSE 5.5
# with its file system extensions enabled; no root.
#
#   macos.sh <directory with sfs-mount> <work directory> [cipher…]
#
# The work directory may lie anywhere; the mount point is made in $TMPDIR (macOS
# refuses one on a volume that ignores ownership).  By default gcm and xts run
# side by side.  A line "FAIL" and exit code 1 on failure.
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=$(cd "$1" && pwd) || exit 2
mkdir -p "$2" && WORK=$(cd "$2" && pwd) || exit 2
shift 2
[ $# = 0 ] && set -- gcm xts
if [ $# != 1 ]; then
  [ -e "$WORK/src.tar" ] || git -C "$(git -C "$HERE" rev-parse --show-toplevel)" archive --format=tar -o "$WORK/src.tar" HEAD || exit 2
  rc=0 jobs=()
  for c; do mkdir -p "$WORK/$c"; cp "$WORK/src.tar" "$WORK/$c/"; bash "$0" "$BIN" "$WORK/$c" "$c" > "$WORK/$c.log" 2>&1 & jobs+=($!); done
  for job in "${jobs[@]}"; do wait "$job" || rc=1; done
  for c; do echo "== $c"; cat "$WORK/$c.log"; done
  exit $rc
fi

W=$WORK CIPHER=$1 C=$WORK/c.sfs T=$WORK/mirror fail=0
[ -e "$W/src.tar" ] || git -C "$(git -C "$HERE" rev-parse --show-toplevel)" archive --format=tar -o "$W/src.tar" HEAD || exit 2
M=$(cd "$(mktemp -d)" && pwd -P)/mnt; rm -rf "$T" "$C"; mkdir "$M" "$T"
head -c 32 /dev/urandom > "$W/key"; head -c 20000000 /dev/urandom > "$W/random"
ok() { echo "ok    $*"; }
bad() { echo "FAIL  $*"; fail=1; }
check() { local what=$1; shift; if "$@"; then ok "$what"; else bad "$what"; fi; }
mounted() { mount | grep -q " on $M "; }
up() { # [option]
  "$BIN/sfs-mount" "$C" "$M" --cipher "$CIPHER" --key-file "$W/key" $1 >> "$W/mount.log" 2>&1 & PID=$!
  for _ in $(seq 150); do mounted && return 0; kill -0 $PID 2> /dev/null || break; sleep 0.1; done
  bad "mount"; tail -5 "$W/mount.log"; kill $PID 2> /dev/null; return 1; }
ended() { for _ in $(seq 300); do kill -0 $PID 2> /dev/null || { wait $PID; return; }; sleep 0.1; done; bad "sfs-mount still runs"; kill -9 $PID; return 1; }
down() { cd /; kill -TERM $PID; ended; local r=$?; mounted && bad "still mounted"; return $r; }
fill() ( # directory: the operations the mount and the mirror see
  cd "$1" && tar xf "$W/src.tar" && mkdir -p a/b && cp -R crates/sfs-core/src a/b/src && mv a/b a/z &&
  rm -rf docs && mkdir docs && ln -s ../README.md docs/link && chmod 600 README.md && cp "$W/random" big &&
  dd if="$W/random" of=big bs=4096 count=100 seek=2000 skip=77 conv=notrunc 2> /dev/null &&
  truncate -s 30000001 big && cat "$W/random" >> big &&
  mkdir many && for i in $(seq 500); do echo "$i" > "many/$i"; done && rm many/*7 && mv many more && : > empty )
# macOS puts files of its own into a volume.
attrs() { (cd "$1" && find . \( -name '.fseventsd' -o -name '.Spotlight-V100' -o -name '.Trashes' \) -prune -o ! -name '._*' ! -name .DS_Store ! -type d -exec stat -f '%Sp %z %Y %N' {} + | sort); }
same() {
  local d; d=$(diff -r -x '._*' -x .fseventsd -x .Spotlight-V100 -x .Trashes -x .DS_Store "$M" "$T" 2>&1 | head -5)
  [ -z "$d" ] && ok "$1: same content" || bad "$1: $d"
  d=$(diff <(attrs "$M") <(attrs "$T") | head -5); [ -z "$d" ] && ok "$1: same modes, sizes, links" || bad "$1: $d"; }

fill "$T" || bad "mirror"
up || exit 1
check "operations" fill "$M"; same "mounted"
check "unmount" down; up || exit 1; same "mounted again"
(cd "$M" && git init -q g && cd g && cp -R "$T/crates" . && git add -A && git -c user.name=t -c user.email=t@t commit -qm x &&
  git fsck --full 2>&1 | grep -v '^dangling'; git status --short | wc -l | tr -d ' ') > "$W/out" 2>&1
[ "$(cat "$W/out")" = 0 ] && ok "git add, commit, fsck" || { bad "git"; head -5 "$W/out"; }
python3 - "$M" <<'P' || fail=1
import ctypes, errno, os, sqlite3, sys
os.chdir(sys.argv[1]); good = True
def check(what, b):
    global good; good &= b; print(("ok    " if b else "FAIL  ") + what)
def write(n, s):
    with open(n, "w") as f: f.write(s)
c = ctypes.CDLL(None, use_errno=True); EXCL = 4
write("x1", "1"); write("x2", "2")
r = c.renamex_np(b"x1", b"x2", EXCL)
check("RENAME_EXCL keeps an existing file", r == -1 and open("x2").read() == "2")
# FSKit does not offer it to macFUSE 5.5: ENOTSUP, and programs do without.
r = c.renamex_np(b"x1", b"x3", EXCL); e = ctypes.get_errno()
check("RENAME_EXCL to a new name: " + ("done" if r == 0 else errno.errorcode[e]), r == 0 or e == errno.ENOTSUP)
os.utime("x2", (1000, 2000)); check("utime", os.stat("x2").st_mtime == 2000)
h = open("x2", "r+"); os.remove("x2"); h.write("more"); h.seek(0); check("a removed file that is open", h.read() == "more"); h.close()
for n in ("x1", "x3"):
    if os.path.exists(n): os.remove(n)
d = sqlite3.connect("db"); d.execute("create table t(a)"); d.executemany("insert into t values(?)", [(i,) for i in range(5000)]); d.commit()
check("SQLite", d.execute("pragma integrity_check").fetchone()[0] == "ok" and d.execute("select sum(a) from t").fetchone()[0] == 12497500); d.close(); os.remove("db")
sys.exit(not good)
P
xattr -w user.test value "$M/README.md"; check "extended attribute" [ "$(xattr -p user.test "$M/README.md" 2>&1)" = value ]
rm -rf "$M/g"
# Told to end while a file is open: macOS unmounts by force, what was written is there.
echo last > "$M/late"; (exec 7< "$M/late"; : > "$W/open"; exec sleep 20) & n=$!; until [ -e "$W/open" ]; do sleep 0.1; done; rm "$W/open"
check "unmount while a file is open" down; kill $n 2> /dev/null; wait $n 2> /dev/null
up || exit 1; check "what was written last" [ "$(cat "$M/late")" = last ]; rm "$M/late"
umount "$M"; check "umount from outside ends sfs-mount" ended
up --readonly || exit 1; (echo x > "$M/new") 2> /dev/null && bad "a change in a read-only mount"; same "read-only"; down
rmdir "$M"; exit $fail
