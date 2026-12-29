#!/usr/bin/env bash
# Scripted changes to a container, checked by both sides.
#
# For each fixture and script:
#   1. sfs_mut applies the script with the portable code of the module. At every
#      publish it compares the names a mount would show, and then the committed
#      container, with its model;
#   2. sfs_verify reads the container and compares it with the manifest;
#   3. sfs-fsck and sfs_cowcheck.sh: the Rust engine finds the container in order
#      and reads the same names, contents and attributes;
#   4. the Rust engine writes the same container, and the code of the module
#      finds it in order and reads the same content. sfs-write has no signing
#      key, so not for a signed container.
#
# A script puts many operations into one commit on purpose: a test that looks
# only after a new mount does not see errors in what a mount shows before.
#
# Usage: [OUT=<dir of the programs>] roundtrip.sh <fixtures> <Rust programs>
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
[ $# = 2 ] || { echo "usage: [OUT=<dir>] $0 <fixtures> <Rust programs>"; exit 2; }
GOLDEN="$(cd "$1" && pwd)"
BINS="$(cd "$2" && pwd)"
OUT="$(cd "${OUT:-$here}" && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/sfs-roundtrip.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
fail=0

# Many operations on few files. A committed file of length 0 has no fragment
# size yet: the one it gets comes from what is written then (rt_regrow,
# rt_a_moved).
cat > "$WORK/flat" <<'END'
create /rt_a 5000 11
create /rt_b 200000 12
create /rt_regrow 0 13
mkdir /rt_dir
symlink /rt_link /hello.txt
write /rt_a 100 300 21
write /rt_b 65000 8000 22
chmod /hello.txt 0640
publish
write /rt_a 0 40 31
truncate /rt_b 3000
extend /rt_b 90000
rename /rt_a /rt_a_moved
truncate /rt_a_moved 0
unlink /rt_dir
publish
write /rt_regrow 6169 13560 23
write /rt_a_moved 5000 30000 24
publish
defrag
trim
verify
END

# Directories in directories, moved with what is in them.
cat > "$WORK/deep" <<'END'
mkdir /deep
mkdir /deep/x
create /deep/x/f1 4096 41
create /deep/x/f2 100000 42
mkdir /deep/x/y
create /deep/x/y/f3 8192 43
symlink /deep/x/y/l1 /deep/x/f1
publish
write /deep/x/f2 50000 20000 44
truncate /deep/x/f2 12000
rename /deep/x/f1 /deep/x/f1r
unlink /deep/x/y/f3
rename /deep/x /moved
mkdir /deep/x
create /deep/x/f1 10 45
publish
rename /moved/y /deep/x/y
publish
verify
END

# Names of one unit, and replacing a file by another.
cat > "$WORK/links" <<'END'
mkdir /l
create /l/one 9000 51
link /l/one /l/two
link /l/one /three
publish
write /three 100 50 52
unlink /l/one
publish
create /l/new 300 53
rename /l/new /l/two
publish
unlink /three
publish
verify
END

# Closed and opened again, power cuts, and the maintenance of a mount.
cat > "$WORK/life" <<'END'
create /c1 300000 61
create /c2 5000 62
publish
reopen
write /c1 1000 90000 63
crash 3
write /c1 1000 90000 64
create /c3 70000 65
crash 40
write /c1 200000 5000 66
write /c2 0 5000 67
publish
write /c1 200000 5000 68
publish
evict 0
evict 400000000 1
defrag
reopen
trim
verify
END

run_script() { # <fixture> <script> [<seed to sign with>]
	local tag="$1-$2" seed="${3:-}"
	local img="$WORK/$1-$2.sfs" key=() probe at rust kernel

	printf '\n=== roundtrip: %s ===\n' "$tag"
	cp "$GOLDEN/golden-$1.sfs" "$img"
	[ -n "$seed" ] && key=(--sign-seed "$seed")

	"$OUT/sfs_mut" "$img" ${key[@]+"${key[@]}"} --script "$WORK/$2" \
		--manifest "$img.manifest" --expect "$img.expect" ||
		{ echo "  FAIL: sfs_mut ($tag)"; fail=1; return; }
	"$OUT/sfs_verify" --image "$img" "$img.manifest" ||
		{ echo "  FAIL: sfs_verify ($tag)"; fail=1; return; }
	"$here/sfs_cowcheck.sh" "$img" "$BINS" > "$img.log" ||
		{ grep -v '^  ok' "$img.log"; echo "  FAIL: Rust ($tag)"; fail=1; return; }

	if [ -z "$seed" ]; then
		probe=/big.bin at=5000
		# 300 bytes long: sfs-write leaves no gaps.
		[ "$1" = merged ] && probe=/l/two at=100
		"$BINS/sfs-write" "$img" write "$probe" "$at" 640 200 &&
		"$BINS/sfs-write" "$img" create /from/rust 20000 7 &&
		"$BINS/sfs-write" "$img" extend "$probe" 3000000 &&
		"$OUT/sfs_verify" --check "$img" ||
			{ echo "  FAIL: after a change by Rust ($tag)"; fail=1; return; }
		for probe in "$probe" /from/rust; do
			rust=$("$BINS/sfs-cat" "$img" "$probe" | shasum -a 256 | cut -d' ' -f1)
			kernel=$("$OUT/sfs_verify" --cat "$img" "$probe")
			[ "$rust" = "$kernel" ] ||
				{ echo "  FAIL: $probe: Rust $rust, kernel $kernel ($tag)"; fail=1; return; }
		done
	fi
	echo "  == roundtrip $tag: PASS =="
	rm -f "$img" "$img".*
}

for v in none xts gcm; do
	for s in flat deep links life; do
		run_script "$v" "$s"
	done
done
run_script merged links
for s in flat links life; do
	run_script signed-gcm "$s" \
		5151515151515151515151515151515151515151515151515151515151515151
done

echo
[ "$fail" = 0 ] && echo "== roundtrip: ALL PASS ==" || echo "== roundtrip: FAIL =="
exit "$fail"
